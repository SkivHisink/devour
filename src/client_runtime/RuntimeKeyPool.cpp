#include "client_runtime/RuntimeKeyPool.h"

#include "agent/CredentialEnvelope.h"
#include "client/NativeWireGuardImport.h"
#include "client/PoolWireGuardImport.h"

#include <QFile>
#include <QFileInfo>
#include <QDateTime>
#include <QPointer>
#include <QStringDecoder>
#include <QUuid>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace devour::client_runtime {
using app::KeyPoolControllerOptions;
using app::KeyPoolMutation;
namespace {
constexpr auto LocalDeviceId = "06a18d46-345e-4513-8e8d-868460e9185c";
constexpr qint64 MaximumImportBytes = 128 * 1024;

bool localFile(const QUrl& url)
{
#if defined(Q_OS_ANDROID)
    // Qt's native Android picker grants access to a scoped document URI.
    // QFile delegates it to the existing content file engine; it never turns
    // HTTP/SMB URLs into a network import.
    if (url.scheme() == QStringLiteral("content"))
        return url.isValid() && !url.host().isEmpty() && url.userInfo().isEmpty() && !url.hasFragment();
#endif
    if (!url.isLocalFile() || !url.host().isEmpty()) return false;
    const auto path = url.toLocalFile();
    return QFileInfo(path).isAbsolute() && !path.startsWith(QStringLiteral("//")) &&
        !path.startsWith(QStringLiteral("\\\\"));
}

QString importPath(const QUrl& url)
{
#if defined(Q_OS_ANDROID)
    if (url.scheme() == QStringLiteral("content")) return url.toString(QUrl::FullyEncoded);
#endif
    return url.toLocalFile();
}

struct ByteArrayWiper {
    QByteArray& bytes;
    ~ByteArrayWiper()
    {
        if (!bytes.isEmpty()) profile::secureWipe(std::span<std::uint8_t>(
            reinterpret_cast<std::uint8_t*>(bytes.data()), static_cast<std::size_t>(bytes.size())));
    }
};

struct StringWiper {
    QString& text;
    ~StringWiper()
    {
        if (!text.isEmpty()) profile::secureWipe(std::span<std::uint8_t>(
            reinterpret_cast<std::uint8_t*>(text.data()),
            static_cast<std::size_t>(text.size()) * sizeof(QChar)));
    }
};

struct StageWork {
    std::vector<client::SelfHostedConnectionPreparation> keys;
    agent::LocalAgentVpnProfileBinding binding;
    std::vector<failover::Candidate> candidates;
    QString error;
    std::uint64_t revision{0U};
};
} // namespace

RuntimeKeyPool::RuntimeKeyPool(KeyPoolControllerOptions options, QObject* parent)
    : app::ClientKeyPool(parent), options_(std::move(options))
{
    try {
        if (options_.load && options_.mutate) {
            auto loaded = options_.load();
            if (loaded.catalog) { catalog_ = std::move(*loaded.catalog); ready_ = true; }
            else if (loaded.missing) ready_ = true;
        }
    } catch (...) {}
    if (!ready_) error_ = QStringLiteral("storage_unavailable");
    worker_ = new QObject;
    worker_->moveToThread(&thread_);
    connect(&thread_, &QThread::finished, worker_, &QObject::deleteLater);
    thread_.start();
}

RuntimeKeyPool::~RuntimeKeyPool()
{
    thread_.quit();
    thread_.wait();
}

void RuntimeKeyPool::cancelInstaller() {}
void RuntimeKeyPool::resetInstaller() {}

QVariantList RuntimeKeyPool::keys() const
{
    QVariantList result;
    for (const auto& key : catalog_.keys()) {
        result.push_back(QVariantMap{{QStringLiteral("serverId"), QString::fromStdString(key.serverId)},
            {QStringLiteral("keyId"), QString::fromStdString(key.keyId)},
            {QStringLiteral("label"), QString::fromStdString(key.label)},
            {QStringLiteral("serverLabel"), QString::fromStdString(key.serverLabel)},
            {QStringLiteral("protocol"), QString::fromStdString(key.protocol)}});
    }
    return result;
}

QString RuntimeKeyPool::serverIdForKey(const QString& keyId) const
{
    for (const auto& key : catalog_.keys())
        if (key.keyId == keyId.toStdString()) return QString::fromStdString(key.serverId);
    return {};
}
std::optional<client::SelfHostedKeyMetadata> RuntimeKeyPool::metadataForKey(const QString& keyId) const
{
    for (const auto& key:catalog_.keys()) if (key.keyId==keyId.toStdString()) return key;
    return {};
}
client::OwnLocalNetworkOptions RuntimeKeyPool::localNetworkOptions() const
{
    auto options=options_.ownLocalNetworkOptions.value_or(client::OwnLocalNetworkOptions{});
    if (options.storageRoot.empty()) options.storageRoot=options_.ownLocalNetworkStorageRoot;
    if (!options.agentFactory) options.agentFactory=options_.clientFactory;
    if (options_.ownLocalNetworkStorageMutationAdmission)
        options.storageMutationAdmission=options_.ownLocalNetworkStorageMutationAdmission;
    return options;
}
bool RuntimeKeyPool::updateLocalNetworkRoutes(const QString& keyId,const QString& serverId,
    const QStringList& addresses,qint64 expiresAt,bool& changed)
{
    changed=false;
    if (!ready_ || busy_ || !options_.mutate || addresses.size()>31) return false;
    std::vector<std::string> members;for(const auto& address:addresses) members.push_back(address.toStdString());
    std::ranges::sort(members);
    const auto now=QDateTime::currentSecsSinceEpoch();
    if ((!members.empty() && expiresAt<=now) || expiresAt>now+60) return false;
    bool routesChanged=false;
    // Apply to the latest durable catalog under its mutation lease. A stale
    // window must neither restore deleted keys nor overwrite another window's
    // labels/imports while refreshing the authenticated member routes.
    if (!persistMutation([&](auto& catalog) {
            const auto metadata=catalog.keys();
            const auto selected=std::ranges::find_if(metadata,[&](const auto& key) {
                return key.keyId==keyId.toStdString();
            });
            if (selected==metadata.end() || !selected->localNetwork ||
                selected->serverId!=serverId.toStdString()) return false;
            const auto previous=catalog.wireGuardLocalNetworkMembers(keyId.toStdString());
            if (!previous) return false;
            routesChanged=*previous!=members;
            const auto lease=members.empty()?std::optional<std::uint64_t>{}:
                std::optional<std::uint64_t>{static_cast<std::uint64_t>(expiresAt)};
            return catalog.updateWireGuardLocalNetworkMembers(keyId.toStdString(),members,lease)==client::SelfHostedKeyError::None;
        })) return false;
    if (expiresAt>now) localNetworkRouteLeases_[keyId.toStdString()]={
        std::chrono::steady_clock::now()+std::chrono::seconds(expiresAt-now),members};
    else localNetworkRouteLeases_.erase(keyId.toStdString());
    changed=routesChanged;
    return true;
}

QString RuntimeKeyPool::protocolForKey(const QString& keyId) const
{
    for (const auto& key : catalog_.keys())
        if (key.keyId == keyId.toStdString()) return QString::fromStdString(key.protocol);
    return {};
}

bool RuntimeKeyPool::fail(const QString& code)
{
    error_ = code;
    emit changed();
    return false;
}

bool RuntimeKeyPool::mutate(const KeyPoolMutation& operation, const bool removal)
{
    if (!ready_ || busy_ || connectionActive_ || (removal && tunnelUp_))
        return fail(QStringLiteral("pool_unavailable"));
    return persistMutation(operation);
}

bool RuntimeKeyPool::persistMutation(const KeyPoolMutation& operation)
{
    try {
        auto result = options_.mutate(operation);
        if (!result.catalog) return fail(result.rejected ? QStringLiteral("key_rejected")
                                                       : QStringLiteral("storage_write_failed"));
        catalog_ = std::move(*result.catalog);
        error_.clear();
        emit changed();
        return true;
    } catch (...) { return fail(QStringLiteral("storage_write_failed")); }
}

bool RuntimeKeyPool::importKey(const QString& text, const QString& serverId, const QString& label)
{
    if (!ready_ || busy_ || connectionActive_) return fail(QStringLiteral("pool_unavailable"));
    if (text.size() > MaximumImportBytes) return fail(QStringLiteral("key_rejected"));
    const auto server = serverId.isEmpty() ? QUuid::createUuid().toString(QUuid::WithoutBraces) : serverId;
    const auto key = QUuid::createUuid().toString(QUuid::WithoutBraces);
    auto input = QStringView(text).trimmed().toUtf8();
    const ByteArrayWiper wipe{input};
    const std::string_view raw(input.constData(), static_cast<std::size_t>(input.size()));
    const auto first = raw.find_first_not_of(" \t\r\n");
    const bool vpn = first != std::string_view::npos && raw.substr(first).starts_with("vpn://");
    const bool configuration = first != std::string_view::npos &&
        (raw[first] == '[' || raw[first] == '#' || raw[first] == ';' ||
         raw.substr(first).starts_with("\xef\xbb\xbf"));
    if (vpn || configuration) {
        auto imported = client::parsePoolWireGuardImport(raw);
        if (!imported.parsed()) {
            const auto code = client::poolWireGuardImportErrorCode(imported.error);
            return fail(QString::fromLatin1(code.data(), static_cast<qsizetype>(code.size())));
        }
        return mutate([&](client::SelfHostedKeyCatalog& catalog) {
            if (catalog.importVpnConfiguration(server.toStdString(), key.toStdString(),
                    imported.key->protocol, std::move(imported.key->configuration)) !=
                client::SelfHostedKeyError::None) return false;
            return label.trimmed().isEmpty() || catalog.renameKey(key.toStdString(),
                label.trimmed().toStdString()) == client::SelfHostedKeyError::None;
        });
    }
    return mutate([&](client::SelfHostedKeyCatalog& catalog) {
        if (catalog.importKey(server.toStdString(), key.toStdString(),
                raw) !=
            client::SelfHostedKeyError::None) return false;
        return label.trimmed().isEmpty() || catalog.renameKey(key.toStdString(),
            label.trimmed().toStdString()) == client::SelfHostedKeyError::None;
    });
}

bool RuntimeKeyPool::importFile(const QUrl& url, const QString& serverId, const QString& label)
{
    if (!localFile(url)) return fail(QStringLiteral("file_rejected"));
    QFile file(importPath(url));
    if (!file.open(QIODevice::ReadOnly) || file.size() > MaximumImportBytes)
        return fail(QStringLiteral("file_rejected"));
    auto bytes = file.read(MaximumImportBytes + 1);
    const ByteArrayWiper wipe{bytes};
    if (bytes.isEmpty() || bytes.size() > MaximumImportBytes || !file.atEnd()) return fail(QStringLiteral("file_rejected"));
    QStringDecoder decoder(QStringDecoder::Utf8, QStringDecoder::Flag::Stateless);
    QString text = decoder.decode(bytes);
    const StringWiper textWipe{text};
    if (decoder.hasError()) return fail(QStringLiteral("file_rejected"));
    const bool result = importKey(text, serverId, label);
    return result;
}
bool RuntimeKeyPool::importWireGuardKey(const QString& configuration,const QString& metadataJson,
    const QString& serverId,const QString& label)
{
    if (configuration.size()>16384 || metadataJson.size()>8192) return fail(QStringLiteral("key_rejected"));
    const auto metadata=client::parseSelfHostedLocalNetworkMetadataJson(metadataJson.toStdString());
    if (!metadata || (!serverId.isEmpty() && serverId.toStdString()!=metadata->deploymentId)) return fail(QStringLiteral("key_rejected"));
    const auto key=QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
    auto input=configuration.toUtf8();const ByteArrayWiper wipe{input};
    return mutate([&](client::SelfHostedKeyCatalog& catalog) {
        if(catalog.importWireGuardKey(metadata->deploymentId,key,
            std::string_view(input.constData(),static_cast<std::size_t>(input.size())),*metadata)!=client::SelfHostedKeyError::None) return false;
        return label.trimmed().isEmpty() || catalog.renameKey(key,label.trimmed().toStdString())==client::SelfHostedKeyError::None;
    });
}

bool RuntimeKeyPool::renameKey(const QString& id, const QString& label)
{
    return mutate([&](auto& catalog) { return catalog.renameKey(id.toStdString(),
        label.trimmed().toStdString()) == client::SelfHostedKeyError::None; });
}

bool RuntimeKeyPool::renameServer(const QString& id, const QString& label)
{
    return mutate([&](auto& catalog) { return catalog.renameServer(id.toStdString(),
        label.trimmed().toStdString()) == client::SelfHostedKeyError::None; });
}

bool RuntimeKeyPool::removeKey(const QString& id)
{ return mutate([&](auto& catalog) { return catalog.removeKey(id.toStdString()); }, true); }

bool RuntimeKeyPool::removeServer(const QString& id)
{ return mutate([&](auto& catalog) { return catalog.removeServer(id.toStdString()) != 0U; }, true); }

bool RuntimeKeyPool::clearCatalog()
{ return mutate([](auto& catalog) { catalog.clear(); return true; }, true); }

void RuntimeKeyPool::stageForConnection(const QString& keyId)
{
    stageForConnectionImpl(keyId,{});
}
void RuntimeKeyPool::renewLocalNetworkLease(const QString& keyId,std::uint64_t manifestVersion)
{
    stageForConnectionImpl(keyId,manifestVersion);
}
void RuntimeKeyPool::stageForConnectionImpl(const QString& keyId,std::optional<std::uint64_t> renewalVersion)
{
    std::optional<quint64> stageSequence;
    const auto reject = [this, &keyId, renewalVersion, &stageSequence](const QString& error) {
        if(stageSequence && stageObservation_.sequence==*stageSequence) {
            stageObservation_.pending=false;stageObservation_.succeeded=false;
            stageObservation_.superseded=error==QStringLiteral("operation_superseded");
            stageObservation_.reason=error;
        }
        fail(error);
        if(renewalVersion) emit localNetworkLeaseRenewed(keyId,*renewalVersion,false);else emit stageFailed(keyId);
    };
    const auto stageAdmission=runtimeStageAdmission_;
    if(stageAdmission && !stageAdmission([]{})) { reject(QStringLiteral("operation_superseded"));return; }
    if (!ready_ || busy_) { reject(QStringLiteral("pool_unavailable")); return; }
    if(stageObservation_.sequence!=std::numeric_limits<quint64>::max()) ++stageObservation_.sequence;
    stageSequence=stageObservation_.sequence;
    stageObservation_={*stageSequence,keyId,true,false,false,{}};
    // Native WG/AWG engines exist, but the mobile activation store currently
    // binds staging to the enrolled subscription profile. Keep imported keys
    // protected and report the capability without attempting operator staging.
    const auto selectedProtocol = protocolForKey(keyId);
    if (!options_.wireGuardPoolConnectionsAvailable &&
        (selectedProtocol == QStringLiteral("wg_adaptive") || selectedProtocol == QStringLiteral("amneziawg"))) {
        reject(QStringLiteral("protocol_unavailable")); return;
    }
    if (!options_.clientFactory) { reject(QStringLiteral("pool_unavailable")); return; }
    auto work = std::make_shared<StageWork>();
    QString server;
    QString preparationError;
    // Read the selected keys and reserve their revision in the same store
    // transaction so another session cannot restore an older admission counter.
    busy_ = true;
    bool reserved=false;
    const auto reserve=[&] {
        reserved=persistMutation([&](auto& catalog) {
            auto metadata = catalog.keys();
            const auto selected = std::ranges::find_if(metadata, [&](const auto& key) {
                return key.keyId == keyId.toStdString();
            });
            if (selected == metadata.end()) return false;
            server = QString::fromStdString(selected->serverId);
            const bool native=selected->localNetwork.has_value();
            if (renewalVersion && (!native || *renewalVersion==0U || catalog.revision()!=*renewalVersion)) return false;
            if (native) {
                const auto members=catalog.wireGuardLocalNetworkMembers(keyId.toStdString());
                if (!members) return false;
                const auto lease=localNetworkRouteLeases_.find(keyId.toStdString());
                const bool freshLease=lease!=localNetworkRouteLeases_.end() &&
                    lease->second.expires>std::chrono::steady_clock::now() && lease->second.members==*members;
                // A fresh admission after restart has control routes only.
                // Renewal cannot extend an expired or different roster using
                // an existing service revision.
                if (!freshLease && !members->empty()) {
                    if (renewalVersion || catalog.updateWireGuardLocalNetworkMembers(keyId.toStdString(),{}, {})!=
                        client::SelfHostedKeyError::None) return false;
                }
            }
            std::stable_sort(metadata.begin(), metadata.end(), [&](const auto& a, const auto& b) {
                return a.keyId == keyId.toStdString() && b.keyId != keyId.toStdString();
            });
            for (const auto& key : metadata) {
                if (key.serverId != server.toStdString()) continue;
                // A general saved-key failover cannot activate an installer's
                // LAN roster or peer authority as a side effect.
                if (!native && key.localNetwork) continue;
                // Each native WG key identifies one peer. A different key on
                // this server cannot inherit its member routes or identity.
                if (native && key.keyId!=keyId.toStdString()) continue;
                if (work->keys.size() >= agent::MaximumAgentCandidates) {
                    preparationError = QStringLiteral("server_key_limit"); return false;
                }
                auto prepared = catalog.prepareConnection(key.keyId,
                    {client::ConnectionSourceKind::SelfHosted, key.serverId});
                if (!prepared) return false;
                work->keys.push_back(std::move(*prepared));
            }
            if (!renewalVersion && !catalog.advanceRevision()) return false;
            work->revision = renewalVersion.value_or(catalog.revision());
            return true;
        });
    };
    const bool reserveAdmitted=stageAdmission ? stageAdmission(reserve) : (reserve(),true);
    if (!reserveAdmitted || !reserved) {
        busy_ = false;
        reject(!reserveAdmitted?QStringLiteral("operation_superseded"):
            preparationError.isEmpty() ? error_ : preparationError);
        return;
    }
    error_.clear();
    emit changed();
    const auto factory = options_.clientFactory;
    const QPointer<RuntimeKeyPool> guard(this);
    QMetaObject::invokeMethod(worker_, [guard, factory, work, keyId, server, renewalVersion, stageAdmission, stageSequence] {
        // Admission checks are short. No owner mutex is held over a blocking
        // local-agent exchange, so ordinary Stop retains its independent lane.
        const auto check=[&] {
            if(stageAdmission && !stageAdmission([]{})) {
                work->error=QStringLiteral("operation_superseded");
                throw std::runtime_error("superseded");
            }
        };
        try {
            check();
            auto client = factory();
            if (!client) throw std::runtime_error("unavailable");
            check();
            const auto capabilities = client->capabilities();
            check();
            const auto identity = client->encryptionIdentity();
            if (!capabilities.available || !capabilities.sessionCommandsAvailable || !identity.succeeded())
                throw std::runtime_error("unavailable");
            agent::StageProfileRequest request;
            request.profileId = server.toStdString();
            request.deviceId = LocalDeviceId;
            request.manifestVersion = work->revision;
            request.expectedExitRegion = "local";
            request.localKeySource = agent::LocalKeySource{server.toStdString()};
            for (auto& key : work->keys) {
                if (std::ranges::find(capabilities.supportedProtocols, key.metadata.protocol) ==
                    capabilities.supportedProtocols.end()) {
                    if (key.metadata.keyId == keyId.toStdString()) work->error = QStringLiteral("protocol_unavailable");
                    continue;
                }
                agent::AgentProfileCandidate candidate;
                candidate.id = key.metadata.keyId;
                candidate.entryCode = "local";
                candidate.faultDomain = server.toStdString();
                candidate.protocol = key.metadata.protocol;
                candidate.priority = static_cast<std::uint32_t>(request.candidates.size());
                candidate.transport = key.metadata.transport;
                candidate.probePolicy = agent::AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
                candidate.recipientKeyId = identity.identity->keyId;
                request.candidates.push_back(std::move(candidate));
                auto& added = request.candidates.back();
                auto sealed = agent::sealCredentialEnvelope(*identity.identity,
                    agent::credentialEnvelopeContext(request, added), key.configuration);
                if (!sealed.sealed()) throw std::runtime_error("seal");
                added.encryptedConfiguration = std::move(*sealed.ciphertext);
                work->candidates.push_back({added.id, added.entryCode, added.protocol,
                    static_cast<int>(added.priority), added.faultDomain});
            }
            work->binding = {request.profileId, request.deviceId, request.manifestVersion};
            if (work->error.isEmpty()) {
                check();
                const auto result = client->stageLocalKeys(std::move(request));
                if (!result.succeeded()) work->error = result.error == agent::LocalAgentError::CapabilityUnavailable
                    ? QStringLiteral("agent_update_required") : QStringLiteral("local_stage_rejected");
            }
        } catch (...) {
            if(!stageAdmission || work->error!=QStringLiteral("operation_superseded"))
                work->error = QStringLiteral("agent_unavailable");
        }
        work->keys.clear();
        if (!guard) return;
        QMetaObject::invokeMethod(guard, [guard, work, keyId, renewalVersion, stageAdmission, stageSequence] {
            if (!guard) return;
            if(stageAdmission && !stageAdmission([]{})) {
                // Release metadata only; stale preparation grants no route,
                // roster lease or connection-ready authority.
                guard->busy_=false;guard->error_=QStringLiteral("operation_superseded");
                if(stageSequence && guard->stageObservation_.sequence==*stageSequence) {
                    guard->stageObservation_.pending=false;guard->stageObservation_.succeeded=false;
                    guard->stageObservation_.superseded=true;guard->stageObservation_.reason=guard->error_;
                }
                emit guard->changed();return;
            }
            guard->busy_ = false;
            guard->error_ = work->error;
            if(stageSequence && guard->stageObservation_.sequence==*stageSequence) {
                guard->stageObservation_.pending=false;guard->stageObservation_.succeeded=work->error.isEmpty();
                guard->stageObservation_.superseded=work->error==QStringLiteral("operation_superseded");
                guard->stageObservation_.reason=work->error;
            }
            emit guard->changed();
            if(renewalVersion) emit guard->localNetworkLeaseRenewed(keyId,*renewalVersion,work->error.isEmpty());
            else if (!work->error.isEmpty()) emit guard->stageFailed(keyId);
            else emit guard->connectionReady(keyId, work->binding, std::move(work->candidates), {});
        }, Qt::QueuedConnection);
    }, Qt::QueuedConnection);
}

} // namespace devour::client_runtime
