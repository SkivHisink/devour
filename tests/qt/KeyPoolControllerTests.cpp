#include "app/KeyPoolController.h"
#include "agent/AgentEncryptionIdentity.h"
#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "client/SelfHostedKeyCatalogCodec.h"
#include "client/NativeWireGuardImport.h"
#include "../fixtures/PoolWireGuardQrFixtures.h"

#include <QDir>
#include <QDateTime>
#include <QFile>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QtTest>

#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour;

const QString ServerA = QStringLiteral("11111111-1111-4111-8111-111111111111");
const QString ServerB = QStringLiteral("22222222-2222-4222-8222-222222222222");
constexpr std::string_view SyntheticPassword = "synthetic-pool-test-password";

QString trojanLink()
{
    return QStringLiteral("trojan://synthetic-pool-test-password@entry.example:443#Synthetic");
}

QString vmessLink()
{
    const QByteArray object = R"({"v":"2","ps":"Synthetic VMess","add":"entry.example","port":"443","id":"7b7dfcf4-3874-4efe-9af5-776a9abef622","aid":"0","scy":"auto","net":"tcp","type":"none","host":"","path":"","tls":"tls"})";
    return QStringLiteral("vmess://") + QString::fromLatin1(object.toBase64());
}

QString poolWireGuardConfiguration(const bool amnezia = false, const bool version2 = false)
{
    auto configuration = QStringLiteral(
        "[Interface]\nPrivateKey = %1\nAddress = 10.93.0.2/32, fd00:93::2/128\n"
        "DNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1380\n%4"
        "[Peer]\nPublicKey = %2\nPresharedKey = %3\nEndpoint = entry.example:51820\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n").arg(
            QString::fromLatin1(QByteArray(32, '\10').toBase64()),
            QString::fromLatin1(QByteArray(32, '\7').toBase64()),
            QString::fromLatin1(QByteArray(32, '\11').toBase64()),
            amnezia ? QStringLiteral("Jc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nS2 = 20\n"
                "H1 = 100\nH2 = 200\nH3 = 300\nH4 = 400\n") : QString{});
    if (version2) configuration.replace(QStringLiteral("S2 = 20\n"),
        QStringLiteral("S2 = 20\nS3 = 30\nS4 = 40\n"));
    return configuration;
}

QString poolVpnKey(const QString& configuration, const bool amnezia)
{
    const auto container = amnezia ? QStringLiteral("amnezia-awg") : QStringLiteral("amnezia-wireguard");
    const auto protocol = amnezia ? QStringLiteral("awg") : QStringLiteral("wireguard");
    const auto lastConfiguration = QString::fromUtf8(QJsonDocument(
        QJsonObject{{QStringLiteral("config"), configuration}}).toJson(QJsonDocument::Compact));
    const auto json = QJsonDocument(QJsonObject{{QStringLiteral("containers"), QJsonArray{
        QJsonObject{{QStringLiteral("container"), container}, {protocol,
            QJsonObject{{QStringLiteral("last_config"), lastConfiguration}}}}}}}).toJson(QJsonDocument::Compact);
    // Construct an Amnezia share key independently through Qt's qCompress:
    // four-byte big-endian uncompressed length followed by the zlib stream.
    return QStringLiteral("vpn://") + QString::fromLatin1(qCompress(json).toBase64(
        QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals));
}

bool importNativeKey(app::KeyPoolController& pool)
{
    const auto publicKey=QString::fromLatin1(QByteArray(32,'\7').toBase64());
    const auto configuration=QStringLiteral("[Interface]\nPrivateKey=%1\nAddress=10.90.0.2/32\nDNS=1.1.1.1\n"
        "[Peer]\nPublicKey=%2\nEndpoint=192.0.2.20:51820\nAllowedIPs=0.0.0.0/0,::/0\n").arg(
            QString::fromLatin1(QByteArray(32,'\10').toBase64()),publicKey);
    const auto metadata=QStringLiteral("{\"version\":1,\"deploymentId\":\"%1\",\"entryCode\":\"own\","
        "\"controlIpv4\":\"10.90.0.1\",\"controlPort\":8462,\"serverPublicKey\":\"%2\","
        "\"endpointIpv4\":\"192.0.2.20\",\"endpointPort\":51820}").arg(ServerA,publicKey);
    return pool.importWireGuardKey(configuration,metadata,ServerA,QStringLiteral("Native peer"));
}

bool contains(const std::span<const std::uint8_t> bytes, const std::string_view value)
{
    return std::search(bytes.begin(), bytes.end(), value.begin(), value.end()) != bytes.end();
}

// This is only an in-memory protected-store double. Real DPAPI encryption and
// current-user ownership have their own WindowsDpapiSelfHostedKeyStore tests.
// Keeping the reversible test encoding here makes restart/corruption/rollback
// independent of the account running the suite and never writes private bytes.
struct MemoryStore {
    std::vector<std::uint8_t> protectedBytes;
    bool exists{false};
    bool failWrites{false};
    bool throwWrites{false};
    int saveCalls{0};

    app::KeyPoolStorageLoad mutate(const app::KeyPoolMutation& operation)
    {
        auto current = load();
        if (current.missing) current.catalog.emplace();
        if (!current.catalog) return {};
        const auto revision = current.catalog->revision();
        if (!operation(*current.catalog) || current.catalog->revision() < revision)
            return {.rejected = true};
        if (!save(*current.catalog)) return {};
        return {.catalog = std::move(current.catalog)};
    }

    app::KeyPoolStorageLoad load() const
    {
        if (!exists) return {.missing = true};
        std::vector<std::uint8_t> plaintext;
        plaintext.reserve(protectedBytes.size());
        for (const auto byte : protectedBytes) plaintext.push_back(static_cast<std::uint8_t>(byte ^ 0xa5U));
        auto decoded = client::SelfHostedKeyCatalogCodec::decode(profile::SecretBytes(std::move(plaintext)));
        return {.catalog = std::move(decoded.catalog)};
    }

    bool save(const client::SelfHostedKeyCatalog& catalog)
    {
        ++saveCalls;
        if (throwWrites) throw std::runtime_error("synthetic storage failure");
        if (failWrites) return false;
        auto encoded = client::SelfHostedKeyCatalogCodec::encode(catalog);
        if (!encoded.encoded()) return false;
        std::vector<std::uint8_t> next;
        next.reserve(encoded.bytes.size());
        for (const auto byte : encoded.bytes.bytes()) next.push_back(static_cast<std::uint8_t>(byte ^ 0xa5U));
        protectedBytes = std::move(next);
        exists = true;
        return true;
    }
};

struct AgentState {
    std::mutex mutex;
    std::optional<agent::AgentEncryptionIdentityMaterial> identity;
    std::vector<std::string> supportedProtocols{
        "xray_client", "vless_tls", "vmess", "trojan", "shadowsocks", "hysteria2"};
    agent::LocalAgentError stageError{agent::LocalAgentError::None};
    bool available{true};
    bool sessionCommandsAvailable{true};
    bool throwStage{false};
    int factoryCalls{0};
    int operatorStageCalls{0};
    int localStageCalls{0};
    bool localStageValid{false};
    bool allConfigurationsTyped{false};
    bool envelopesHidePlaintext{false};
    std::optional<agent::StageProfileRequest> request;

    AgentState()
    {
        auto generated = agent::generateAgentEncryptionIdentity();
        if (generated.loaded()) identity = std::move(generated.material);
    }
};

class FakeAgent final : public agent::ILocalAgentClient {
public:
    explicit FakeAgent(std::shared_ptr<AgentState> state) : state_(std::move(state)) {}

    agent::LocalAgentCapabilities capabilities() override
    {
        const std::lock_guard lock(state_->mutex);
        return {.available = state_->available, .protocolVersion = agent::LocalAgentProtocolVersion,
            .maximumRequestBytes = agent::MaximumAgentRequestBytes,
            .supportedProtocols = state_->supportedProtocols,
            .sessionCommandsAvailable = state_->sessionCommandsAvailable};
    }

    agent::AgentEncryptionIdentityResult encryptionIdentity() override
    {
        const std::lock_guard lock(state_->mutex);
        if (!state_->identity) return {.error = agent::LocalAgentError::Unavailable};
        return {.identity = state_->identity->identity};
    }

    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    {
        const std::lock_guard lock(state_->mutex);
        ++state_->operatorStageCalls;
        return {.error = agent::LocalAgentError::Rejected};
    }

    agent::LocalAgentResult stageLocalKeys(agent::StageProfileRequest request) override
    {
        const std::lock_guard lock(state_->mutex);
        ++state_->localStageCalls;
        state_->localStageValid = agent::isValidLocalKeyStage(request);
        state_->allConfigurationsTyped = !request.candidates.empty();
        state_->envelopesHidePlaintext = !request.candidates.empty();
        for (const auto& candidate : request.candidates) {
            auto opened = agent::openCredentialEnvelope(*state_->identity,
                agent::credentialEnvelopeContext(request, candidate), candidate.encryptedConfiguration);
            state_->allConfigurationsTyped = state_->allConfigurationsTyped && opened.opened() &&
                agent::validateProtocolConfiguration(candidate, *opened.plaintext).validated();
            state_->envelopesHidePlaintext = state_->envelopesHidePlaintext &&
                !contains(candidate.encryptedConfiguration.bytes(), SyntheticPassword) &&
                !contains(candidate.encryptedConfiguration.bytes(), "entry.example");
        }
        state_->request = std::move(request);
        if (state_->throwStage) throw std::runtime_error("synthetic agent failure");
        return {.error = state_->stageError};
    }

private:
    std::shared_ptr<AgentState> state_;
};

app::KeyPoolControllerOptions options(const std::shared_ptr<MemoryStore>& store,
    const std::shared_ptr<AgentState>& state = {})
{
    app::KeyPoolControllerOptions result{
        .load = [store] { return store->load(); },
        .mutate = [store](const auto& operation) { return store->mutate(operation); }};
    if (state) result.clientFactory = [state] {
        const std::lock_guard lock(state->mutex);
        ++state->factoryCalls;
        return std::make_unique<FakeAgent>(state);
    };
    return result;
}

QString keyId(const app::KeyPoolController& pool, const QString& server = {}, const QString& protocol = {})
{
    QString result;
    for (const auto& value : pool.keys()) {
        const auto row = value.toMap();
        if ((!server.isEmpty() && row.value(QStringLiteral("serverId")).toString() != server) ||
            (!protocol.isEmpty() && row.value(QStringLiteral("protocol")).toString() != protocol)) continue;
        if (!result.isEmpty()) return {};
        result = row.value(QStringLiteral("keyId")).toString();
    }
    return result;
}

QVariantMap keyMetadata(const app::KeyPoolController& pool, const QString& id)
{
    for (const auto& value : pool.keys()) {
        const auto row = value.toMap();
        if (row.value(QStringLiteral("keyId")).toString() == id) return row;
    }
    return {};
}

QVariantList sortedKeys(const app::KeyPoolController& pool)
{
    auto result = pool.keys();
    std::sort(result.begin(), result.end(), [](const auto& left, const auto& right) {
        return left.toMap().value(QStringLiteral("keyId")).toString() <
            right.toMap().value(QStringLiteral("keyId")).toString();
    });
    return result;
}

struct ReadyObservation {
    int count{0};
    QString key;
    agent::LocalAgentVpnProfileBinding binding;
    std::vector<failover::Candidate> candidates;

    void observe(app::KeyPoolController& pool)
    {
        QObject::connect(&pool, &app::KeyPoolController::connectionReady, &pool,
            [this](QString id, agent::LocalAgentVpnProfileBinding value,
                std::vector<failover::Candidate> entries, failover::FailoverPolicy) {
                ++count;
                key = std::move(id);
                binding = std::move(value);
                candidates = std::move(entries);
            });
    }
};

} // namespace

class KeyPoolControllerTests final : public QObject {
    Q_OBJECT
private slots:
    void staleNativeRosterMutationPreservesLatestCatalogAndNeverResurrectsDeletedKey()
    {
        auto store=std::make_shared<MemoryStore>();
        app::KeyPoolController first(options(store));
        QVERIFY(importNativeKey(first));
        const auto selected=keyId(first);
        app::KeyPoolController stale(options(store));
        QVERIFY(first.importKey(trojanLink(),ServerB));
        const auto imported=keyId(first,ServerB);
        QVERIFY(first.renameKey(selected,QStringLiteral("Changed in another session")));
        bool changed=false;
        QVERIFY(stale.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.3")},
            QDateTime::currentSecsSinceEpoch()+60,changed));
        QVERIFY(changed);
        QCOMPARE(stale.keys().size(),2);
        QCOMPARE(keyMetadata(stale,selected).value(QStringLiteral("label")).toString(),
            QStringLiteral("Changed in another session"));
        QVERIFY(!keyMetadata(stale,imported).isEmpty());
        QVERIFY(first.removeKey(selected));
        QVERIFY(!stale.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.4")},
            QDateTime::currentSecsSinceEpoch()+60,changed));
        QVERIFY(!changed);
        const auto persisted=store->load();
        QVERIFY(persisted.catalog);
        QCOMPARE(persisted.catalog->size(),std::size_t(1U));
        QCOMPARE(persisted.catalog->keys().front().keyId,imported.toStdString());
    }

    void nativeStageCannotReuseAnotherSessionsRosterLease()
    {
        auto store=std::make_shared<MemoryStore>();
        auto state=std::make_shared<AgentState>();
        state->supportedProtocols.push_back("wg_adaptive");
        app::KeyPoolController first(options(store,state));
        QVERIFY(importNativeKey(first));
        const auto selected=keyId(first);
        app::KeyPoolController other(options(store,state));
        bool changed=false;
        QVERIFY(first.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.3")},
            QDateTime::currentSecsSinceEpoch()+60,changed));
        QVERIFY(other.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.4")},
            QDateTime::currentSecsSinceEpoch()+60,changed));
        QSignalSpy ready(&first,&app::KeyPoolController::connectionReady);
        first.stageForConnection(selected);
        QTRY_COMPARE_WITH_TIMEOUT(ready.size(),1,5000);
        std::uint64_t admittedRevision=0U;
        {
            const std::scoped_lock lock(state->mutex);
            QVERIFY(state->request);
            admittedRevision=state->request->manifestVersion;
            const auto& candidate=state->request->candidates.front();
            auto opened=agent::openCredentialEnvelope(*state->identity,
                agent::credentialEnvelopeContext(*state->request,candidate),candidate.encryptedConfiguration);
            QVERIFY(opened.opened());
            auto parsed=agent::parseWireGuardConfiguration(*opened.plaintext);
            QVERIFY(parsed.parsed());
            QCOMPARE(parsed.configuration->localNetworkMemberAddresses.size(),std::size_t(1U));
            QCOMPARE(client::selfHostedIpv4Text(parsed.configuration->localNetworkMemberAddresses.front()),std::string("10.90.0.1"));
        }
        QVERIFY(first.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.3")},
            QDateTime::currentSecsSinceEpoch()+60,changed));
        QVERIFY(store->mutate([](auto& catalog) {return catalog.advanceRevision();}).catalog);
        QSignalSpy renewed(&first,&app::KeyPoolController::localNetworkLeaseRenewed);
        first.renewLocalNetworkLease(selected,admittedRevision);
        QCOMPARE(renewed.size(),1);
        QVERIFY(!renewed.front()[2].toBool());
        QCOMPARE(ready.size(),1);
    }

    void staleSessionsReapplyRenameImportAndDeleteToLatestCatalog()
    {
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController first(options(store));
        QVERIFY(first.importKey(trojanLink(), ServerA));
        const auto original = keyId(first);
        app::KeyPoolController stale(options(store));
        QVERIFY(first.importKey(vmessLink(), ServerB));
        const auto added = keyId(first, ServerB);
        QVERIFY(stale.renameKey(original, QStringLiteral("Renamed in another session")));
        QCOMPARE(stale.keys().size(), 2);
        QVERIFY(!keyMetadata(stale, added).isEmpty());
        QVERIFY(first.removeKey(added));
        QCOMPARE(keyMetadata(first, original).value(QStringLiteral("label")).toString(),
            QStringLiteral("Renamed in another session"));
        QVERIFY(stale.importKey(vmessLink(), ServerA));
        QVERIFY(keyMetadata(stale, added).isEmpty());
        QCOMPARE(stale.keys().size(), 2);
        QVERIFY(first.renameServer(ServerA, QStringLiteral("Latest server")));
        QCOMPARE(first.keys().size(), 2);
        QVERIFY(stale.removeKey(original));
        QCOMPARE(stale.keys().size(), 1);
        QCOMPARE(stale.keys().front().toMap().value(QStringLiteral("serverLabel")).toString(),
            QStringLiteral("Latest server"));
        app::KeyPoolController reopened(options(store));
        QVERIFY(sortedKeys(reopened) == sortedKeys(stale));
    }

    void staleSessionsReserveIncreasingRevisionsAndNeverStageDeletedKeys()
    {
        auto store = std::make_shared<MemoryStore>();
        auto agent = std::make_shared<AgentState>();
        app::KeyPoolController first(options(store, agent));
        QVERIFY(first.importKey(trojanLink(), ServerA));
        const auto selected = keyId(first);
        app::KeyPoolController stale(options(store, agent));
        ReadyObservation one;
        ReadyObservation two;
        one.observe(first);
        two.observe(stale);
        first.stageForConnection(selected);
        QTRY_VERIFY_WITH_TIMEOUT(!first.busy(), 5000);
        QCOMPARE(one.count, 1);
        QVERIFY(first.importKey(vmessLink(), ServerA));
        stale.stageForConnection(selected);
        QTRY_VERIFY_WITH_TIMEOUT(!stale.busy(), 5000);
        QCOMPARE(two.count, 1);
        QCOMPARE(two.binding.manifestVersion, one.binding.manifestVersion + 1U);
        QCOMPARE(two.candidates.size(), std::size_t(2U));
        QVERIFY(first.removeKey(selected));
        QSignalSpy failed(&stale, &app::KeyPoolController::stageFailed);
        stale.stageForConnection(selected);
        QVERIFY(!stale.busy());
        QCOMPARE(failed.count(), 1);
        QCOMPARE(two.count, 1);
        const auto persisted = store->load();
        QVERIFY(persisted.catalog.has_value());
        QCOMPARE(persisted.catalog->revision(), two.binding.manifestVersion);
        QCOMPARE(persisted.catalog->size(), std::size_t(1U));
    }

    void clearCatalogUsesLatestSnapshotAndPreservesAdmissionRevision()
    {
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController first(options(store));
        QVERIFY(first.importKey(trojanLink(), ServerA));
        app::KeyPoolController stale(options(store));
        QVERIFY(first.importKey(vmessLink(), ServerB));
        QVERIFY(store->mutate([](auto& catalog) { return catalog.advanceRevision(); }).catalog);
        stale.setConnectionActive(true);
        QVERIFY(!stale.clearCatalog());
        stale.setConnectionActive(false);
        QVERIFY(stale.clearCatalog());
        QVERIFY(stale.keys().isEmpty());
        const auto saved = store->load();
        QVERIFY(saved.catalog.has_value());
        QCOMPARE(saved.catalog->size(), std::size_t(0U));
        QCOMPARE(saved.catalog->revision(), std::uint64_t(1U));
        QVERIFY(first.importKey(trojanLink(), ServerA));
        QCOMPARE(first.keys().size(), 1);
        const auto reopened = store->load();
        QCOMPARE(reopened.catalog->revision(), std::uint64_t(1U));
    }

    void nativeWireGuardRosterRestagesOnlyItsOwnPeerAndClearsColdLease()
    {
        auto store=std::make_shared<MemoryStore>();auto state=std::make_shared<AgentState>();
        state->supportedProtocols.push_back("wg_adaptive");
        const auto publicKey=QString::fromLatin1(QByteArray(32,'\7').toBase64());
        const auto config=QStringLiteral("[Interface]\nPrivateKey=%1\nAddress=10.90.0.2/32\nDNS=1.1.1.1\n[Peer]\nPublicKey=%2\nEndpoint=192.0.2.20:51820\nAllowedIPs=0.0.0.0/0,::/0\n").arg(
            QString::fromLatin1(QByteArray(32,'\10').toBase64()),publicKey);
        const auto metadata=QStringLiteral("{\"version\":1,\"deploymentId\":\"%1\",\"entryCode\":\"own\",\"controlIpv4\":\"10.90.0.1\",\"controlPort\":8462,\"serverPublicKey\":\"%2\",\"endpointIpv4\":\"192.0.2.20\",\"endpointPort\":51820}").arg(ServerA,publicKey);
        QString selected;
        {
            app::KeyPoolController pool(options(store,state));
            QVERIFY(pool.importWireGuardKey(config,metadata,ServerA,QStringLiteral("Mine")));
            selected=keyId(pool);QVERIFY(pool.importKey(trojanLink(),ServerA));
            bool changed=false;
            QVERIFY(!pool.updateLocalNetworkRoutes(selected,ServerB,{QStringLiteral("10.90.0.3")},QDateTime::currentSecsSinceEpoch()+60,changed));
            QVERIFY(pool.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.3")},QDateTime::currentSecsSinceEpoch()+60,changed));QVERIFY(changed);
            QSignalSpy ready(&pool,&app::KeyPoolController::connectionReady);pool.stageForConnection(selected);QTRY_COMPARE(ready.size(),1);
            std::uint64_t revision=0;
            {
            std::scoped_lock lock(state->mutex);QVERIFY(state->request);QCOMPARE(state->request->candidates.size(),1U);
            revision=state->request->manifestVersion;
            const auto& candidate=state->request->candidates.front();QCOMPARE(candidate.id,selected.toStdString());
            auto opened=agent::openCredentialEnvelope(*state->identity,agent::credentialEnvelopeContext(*state->request,candidate),candidate.encryptedConfiguration);
            QVERIFY(opened.opened());auto parsed=agent::parseWireGuardConfiguration(*opened.plaintext);QVERIFY(parsed.parsed());
            QCOMPARE(parsed.configuration->localNetworkMemberAddresses.size(),2U);
            for (const auto& address:parsed.configuration->localNetworkMemberAddresses) {
                QVERIFY(std::ranges::any_of(parsed.configuration->peer.allowedNetworks,[&](const auto& route){return route.prefixLength==32U && route.address==address;}));
            }
            }
            QSignalSpy renewed(&pool,&app::KeyPoolController::localNetworkLeaseRenewed);
            QVERIFY(pool.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.3")},QDateTime::currentSecsSinceEpoch()+60,changed));QVERIFY(!changed);
            pool.renewLocalNetworkLease(selected,revision);QTRY_COMPARE(renewed.size(),1);QVERIFY(renewed[0][2].toBool());QCOMPARE(ready.size(),1);
            {std::scoped_lock lock(state->mutex);QCOMPARE(state->request->manifestVersion,revision);}
            const auto before=store->protectedBytes;store->failWrites=true;
            QVERIFY(!pool.updateLocalNetworkRoutes(selected,ServerA,{QStringLiteral("10.90.0.4")},QDateTime::currentSecsSinceEpoch()+60,changed));
            QCOMPARE(store->protectedBytes,before);store->failWrites=false;
        }
        {
            app::KeyPoolController restarted(options(store,state));QSignalSpy ready(&restarted,&app::KeyPoolController::connectionReady);
            restarted.stageForConnection(selected);QTRY_COMPARE(ready.size(),1);
            std::scoped_lock lock(state->mutex);const auto& candidate=state->request->candidates.front();
            auto opened=agent::openCredentialEnvelope(*state->identity,agent::credentialEnvelopeContext(*state->request,candidate),candidate.encryptedConfiguration);
            auto parsed=agent::parseWireGuardConfiguration(*opened.plaintext);QVERIFY(parsed.parsed());
            QCOMPARE(parsed.configuration->localNetworkMemberAddresses.size(),1U);
            QCOMPARE(client::selfHostedIpv4Text(parsed.configuration->localNetworkMemberAddresses[0]),std::string("10.90.0.1"));
        }
    }
    void restartRestoresKeysAndOnlyMetadataIsExposed()
    {
        auto store = std::make_shared<MemoryStore>();
        QVariantList before;
        {
            app::KeyPoolController pool(options(store));
            QVERIFY(pool.available());
            QVERIFY(pool.importKey(trojanLink(), ServerA));
            QVERIFY(pool.renameKey(keyId(pool), QStringLiteral("Personal connection")));
            QVERIFY(pool.renameServer(ServerA, QStringLiteral("Personal server")));
            before = sortedKeys(pool);
            const auto metadata = before.front().toMap();
            const QStringList expectedFields{QStringLiteral("keyId"), QStringLiteral("label"),
                QStringLiteral("protocol"), QStringLiteral("serverId"), QStringLiteral("serverLabel")};
            QVERIFY(metadata.keys() == expectedFields);
            for (const auto& value : metadata) {
                QVERIFY(!value.toString().contains(QString::fromLatin1(SyntheticPassword.data(),
                    static_cast<qsizetype>(SyntheticPassword.size()))));
                QVERIFY(!value.toString().contains(QStringLiteral("entry.example")));
                QVERIFY(!value.toString().contains(QStringLiteral("trojan://")));
            }
            QVERIFY(!contains(store->protectedBytes, SyntheticPassword));
            QVERIFY(!contains(store->protectedBytes, "Personal server"));
        }
        app::KeyPoolController reopened(options(store));
        QVERIFY(reopened.available());
        QVERIFY(sortedKeys(reopened) == before);
        QVERIFY(reopened.serverIdForKey(keyId(reopened)) == ServerA);
    }

    void storeFailureRollsBackEveryMutation()
    {
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto before = sortedKeys(pool);
        const auto protectedBefore = store->protectedBytes;
        store->failWrites = true;
        QVERIFY(!pool.importKey(vmessLink(), ServerA));
        QVERIFY(!pool.renameKey(keyId(pool), QStringLiteral("Unpersisted name")));
        QVERIFY(!pool.renameServer(ServerA, QStringLiteral("Unpersisted server")));
        QVERIFY(!pool.removeKey(keyId(pool)));
        QVERIFY(!pool.removeServer(ServerA));
        QVERIFY(pool.error() == QStringLiteral("storage_write_failed"));
        QVERIFY(sortedKeys(pool) == before);
        QVERIFY(store->protectedBytes == protectedBefore);
        store->failWrites = false;
        store->throwWrites = true;
        QVERIFY(!pool.renameServer(ServerA, QStringLiteral("Thrown write")));
        QVERIFY(sortedKeys(pool) == before);
        store->throwWrites = false;
        QVERIFY(pool.renameServer(ServerA, QStringLiteral("Persisted server")));
        QVERIFY(pool.error().isEmpty());
    }

    void corruptOrUnavailableStorageFailsClosed()
    {
        auto store = std::make_shared<MemoryStore>();
        {
            app::KeyPoolController pool(options(store));
            QVERIFY(pool.importKey(trojanLink(), ServerA));
        }
        QVERIFY(!store->protectedBytes.empty());
        store->protectedBytes.pop_back();
        const auto corrupted = store->protectedBytes;
        const auto saves = store->saveCalls;
        app::KeyPoolController pool(options(store));
        QVERIFY(!pool.available());
        QVERIFY(pool.keys().isEmpty());
        QVERIFY(pool.error() == QStringLiteral("storage_unavailable"));
        QVERIFY(!pool.importKey(trojanLink()));
        QVERIFY(store->saveCalls == saves);
        QVERIFY(store->protectedBytes == corrupted);
        app::KeyPoolController noStore;
        QVERIFY(!noStore.available());
        QVERIFY(!noStore.importKey(trojanLink()));
    }

    void allShareLinkFamiliesReachTypedLocalStage_data()
    {
        QTest::addColumn<QString>("link");
        QTest::addColumn<QString>("protocol");
        QTest::newRow("vless-reality") << QStringLiteral(
            "vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@entry.example:443?security=reality&pbk=") +
            QString::fromLatin1(QByteArray(32, 'A').toBase64()) + QStringLiteral("#Synthetic")
            << QStringLiteral("xray_client");
        QTest::newRow("vless-tls") << QStringLiteral(
            "vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@entry.example:443?security=tls#Synthetic")
            << QStringLiteral("vless_tls");
        QTest::newRow("vmess") << vmessLink() << QStringLiteral("vmess");
        QTest::newRow("trojan") << trojanLink() << QStringLiteral("trojan");
        QTest::newRow("shadowsocks") << QStringLiteral(
            "ss://aes-128-gcm:synthetic-pool-test-password@entry.example:8388#Synthetic")
            << QStringLiteral("shadowsocks");
        QTest::newRow("hysteria2") << QStringLiteral(
            "hysteria2://synthetic-pool-test-password@entry.example:443#Synthetic")
            << QStringLiteral("hysteria2");
    }

    void allShareLinkFamiliesReachTypedLocalStage()
    {
        QFETCH(QString, link);
        QFETCH(QString, protocol);
        auto store = std::make_shared<MemoryStore>();
        auto agent = std::make_shared<AgentState>();
        QVERIFY(agent->identity.has_value());
        app::KeyPoolController pool(options(store, agent));
        QVERIFY(pool.importKey(link, ServerA));
        QVERIFY(pool.keys().front().toMap().value(QStringLiteral("protocol")).toString() == protocol);
        ReadyObservation ready;
        ready.observe(pool);
        QSignalSpy failures(&pool, &app::KeyPoolController::stageFailed);
        pool.stageForConnection(keyId(pool));
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QVERIFY(ready.count == 1);
        QVERIFY(failures.isEmpty());
        const std::lock_guard lock(agent->mutex);
        QVERIFY(agent->localStageCalls == 1);
        QVERIFY(agent->operatorStageCalls == 0);
        QVERIFY(agent->localStageValid);
        QVERIFY(agent->allConfigurationsTyped);
        QVERIFY(agent->envelopesHidePlaintext);
        QVERIFY(agent->request->localKeySource->serverId == ServerA.toStdString());
        QVERIFY(!agent->request->operatorEgressProbe.has_value());
        QVERIFY(!agent->request->validity.has_value());
        QVERIFY(ready.binding.profileId == ServerA.toStdString());
        QVERIFY(ready.binding.manifestVersion != 0U);
        QVERIFY(ready.candidates.size() == 1U);
        QVERIFY(ready.candidates.front().protocol == protocol.toStdString());
    }

    void renameAndRemoveKeepServerGroupsIndependent()
    {
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto first = keyId(pool);
        QVERIFY(pool.importKey(vmessLink(), ServerA));
        const auto second = keyId(pool, ServerA, QStringLiteral("vmess"));
        QVERIFY(pool.importKey(trojanLink(), ServerB));
        const auto other = keyId(pool, ServerB, QStringLiteral("trojan"));
        QVERIFY(!first.isEmpty() && !second.isEmpty() && !other.isEmpty());
        QVERIFY(first != second && first != other && second != other);
        const auto otherBefore = keyMetadata(pool, other);
        QVERIFY(pool.renameServer(ServerA, QStringLiteral("Group A")));
        QVERIFY(pool.renameKey(second, QStringLiteral("Reserve")));
        QVERIFY(keyMetadata(pool, first).value(QStringLiteral("serverLabel")).toString() == QStringLiteral("Group A"));
        QVERIFY(keyMetadata(pool, second).value(QStringLiteral("serverLabel")).toString() == QStringLiteral("Group A"));
        QVERIFY(keyMetadata(pool, second).value(QStringLiteral("label")).toString() == QStringLiteral("Reserve"));
        QVERIFY(keyMetadata(pool, other) == otherBefore);
        QVERIFY(pool.removeKey(first));
        QVERIFY(pool.serverIdForKey(first).isEmpty());
        QVERIFY(pool.serverIdForKey(second) == ServerA);
        QVERIFY(pool.removeServer(ServerA));
        QVERIFY(pool.keys().size() == 1);
        QVERIFY(keyId(pool) == other);
        QVERIFY(pool.serverIdForKey(other) == ServerB);
        QVERIFY(!pool.removeServer(ServerA));
        app::KeyPoolController reopened(options(store));
        QVERIFY(sortedKeys(reopened) == sortedKeys(pool));
    }

    void wireGuardAndAmneziaImportsRestartAndReachTypedSealedStage_data()
    {
        QTest::addColumn<QString>("input");
        QTest::addColumn<QString>("protocol");
        QTest::addColumn<int>("awgVersion");
        QTest::newRow("wireguard-text") << poolWireGuardConfiguration() << QStringLiteral("wg_adaptive") << 0;
        QTest::newRow("amnezia-v1-text") << poolWireGuardConfiguration(true) << QStringLiteral("amneziawg") << 1;
        QTest::newRow("amnezia-v2-text") << poolWireGuardConfiguration(true, true) << QStringLiteral("amneziawg") << 2;
        QTest::newRow("wireguard-vpn") << poolVpnKey(poolWireGuardConfiguration(), false)
            << QStringLiteral("wg_adaptive") << 0;
        QTest::newRow("amnezia-vpn") << poolVpnKey(poolWireGuardConfiguration(true), true)
            << QStringLiteral("amneziawg") << 1;
    }

    void wireGuardAndAmneziaImportsRestartAndReachTypedSealedStage()
    {
        QFETCH(QString, input);
        QFETCH(QString, protocol);
        QFETCH(int, awgVersion);
        auto store = std::make_shared<MemoryStore>();
        auto state = std::make_shared<AgentState>();
        state->supportedProtocols = {"wg_adaptive", "amneziawg"};
        QString selected;
        QVariantList before;
        {
            app::KeyPoolController pool(options(store));
            QVERIFY2(pool.importKey(input, ServerA), qPrintable(pool.error()));
            selected = keyId(pool, ServerA, protocol);
            QVERIFY(!selected.isEmpty());
            before = sortedKeys(pool);
            const auto row = keyMetadata(pool, selected);
            QCOMPARE(row.keys(), (QStringList{QStringLiteral("keyId"), QStringLiteral("label"),
                QStringLiteral("protocol"), QStringLiteral("serverId"), QStringLiteral("serverLabel")}));
            for (const auto& value : row) {
                QVERIFY(!value.toString().contains(QStringLiteral("entry.example")));
                QVERIFY(!value.toString().contains(QStringLiteral("PrivateKey")));
                QVERIFY(!value.toString().contains(QString::fromLatin1(QByteArray(32, '\10').toBase64())));
            }
            QVERIFY(!contains(store->protectedBytes, "entry.example"));
            QVERIFY(!contains(store->protectedBytes, std::string(32, '\10')));
            QVERIFY(!contains(store->protectedBytes, std::string(32, '\11')));
        }
        app::KeyPoolController restarted(options(store, state));
        QCOMPARE(sortedKeys(restarted), before);
        ReadyObservation ready;
        ready.observe(restarted);
        QSignalSpy failures(&restarted, &app::KeyPoolController::stageFailed);
        restarted.stageForConnection(selected);
        QTRY_VERIFY_WITH_TIMEOUT(!restarted.busy(), 5000);
        QCOMPARE(ready.count, 1);
        QVERIFY(failures.isEmpty());
        QCOMPARE(ready.binding.profileId, ServerA.toStdString());
        QCOMPARE(ready.candidates.size(), std::size_t(1));
        QCOMPARE(ready.candidates.front().protocol, protocol.toStdString());
        const std::lock_guard lock(state->mutex);
        QCOMPARE(state->localStageCalls, 1);
        QCOMPARE(state->operatorStageCalls, 0);
        QVERIFY(state->localStageValid && state->allConfigurationsTyped && state->envelopesHidePlaintext);
        const auto& request = *state->request;
        QVERIFY(request.localKeySource.has_value());
        QCOMPARE(request.localKeySource->serverId, ServerA.toStdString());
        QVERIFY(!request.validity && !request.operatorEgressProbe);
        const auto& candidate = request.candidates.front();
        QVERIFY(!contains(candidate.encryptedConfiguration.bytes(), std::string(32, '\10')));
        QVERIFY(!contains(candidate.encryptedConfiguration.bytes(), std::string(32, '\11')));
        auto opened = agent::openCredentialEnvelope(*state->identity,
            agent::credentialEnvelopeContext(request, candidate), candidate.encryptedConfiguration);
        QVERIFY(opened.opened());
        auto parsed = agent::validateProtocolConfiguration(candidate, *opened.plaintext);
        QVERIFY(parsed.validated());
        const auto& wg = awgVersion == 0 ? *parsed.wireGuard : parsed.amneziaWireGuard->wireGuard;
        QVERIFY(!wg.ownLocalNetwork);
        QVERIFY(wg.localNetworkMemberAddresses.empty());
        QCOMPARE(wg.interfaceConfiguration.addresses.size(), std::size_t(2));
        QCOMPARE(wg.interfaceConfiguration.dnsServers.size(), std::size_t(2));
        QCOMPARE(wg.interfaceConfiguration.mtu, std::uint16_t(1380));
        QCOMPARE(wg.interfaceConfiguration.privateKey.size(), std::size_t(32));
        QVERIFY(std::ranges::all_of(wg.interfaceConfiguration.privateKey.bytes(), [](auto byte) { return byte == 8U; }));
        QVERIFY(wg.peer.presharedKey.has_value());
        QVERIFY(std::ranges::all_of(wg.peer.presharedKey->bytes(), [](auto byte) { return byte == 9U; }));
        QCOMPARE(wg.peer.endpointHostname.value_or(""), std::string("entry.example"));
        QCOMPARE(wg.peer.endpoint.port, std::uint16_t(51820));
        QCOMPARE(wg.peer.persistentKeepaliveSeconds, std::uint16_t(25));
        QCOMPARE(wg.peer.allowedNetworks.size(), std::size_t(2));
        QVERIFY(std::ranges::all_of(wg.peer.allowedNetworks, [](const auto& prefix) { return prefix.prefixLength == 0U; }));
        if (awgVersion != 0) {
            const auto& obfuscation = parsed.amneziaWireGuard->obfuscation;
            QCOMPARE(obfuscation.version, static_cast<std::uint32_t>(awgVersion));
            QCOMPARE(obfuscation.junkPacketCount, std::uint32_t(4));
            QCOMPARE(obfuscation.junkPacketMinimumSize, std::uint32_t(40));
            QCOMPARE(obfuscation.junkPacketMaximumSize, std::uint32_t(70));
            QCOMPARE(obfuscation.initiationPadding, std::uint32_t(10));
            QCOMPARE(obfuscation.responsePadding, std::uint32_t(20));
            QCOMPARE(obfuscation.messageHeaders, (std::array<std::uint32_t, 4>{100U, 200U, 300U, 400U}));
            QCOMPARE(obfuscation.cookiePadding, std::uint32_t(awgVersion == 2 ? 30 : 0));
            QCOMPARE(obfuscation.dataPadding, std::uint32_t(awgVersion == 2 ? 40 : 0));
        }
    }

    void configurationFileImportsAcceptConfAndText()
    {
        const QDir root(QString::fromUtf8(DEVOUR_KEY_POOL_TEST_ROOT));
        QVERIFY(root.mkpath(QStringLiteral("out/diag/tmp")));
        QTemporaryDir temp(root.filePath(QStringLiteral("out/diag/tmp/pool-config-import-XXXXXX")));
        QVERIFY(temp.isValid());
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        const std::vector<std::pair<QString, QString>> inputs{
            {QStringLiteral("synthetic.conf"), poolWireGuardConfiguration()},
            {QStringLiteral("synthetic-awg.txt"), poolWireGuardConfiguration(true)},
            {QStringLiteral("synthetic-vpn.txt"), poolVpnKey(poolWireGuardConfiguration(true, true), true)}};
        for (const auto& [name, text] : inputs) {
            QFile file(temp.filePath(name));
            QVERIFY(file.open(QIODevice::WriteOnly));
            const auto bytes = text.toUtf8();
            QCOMPARE(file.write(bytes), bytes.size());
            file.close();
            QVERIFY2(pool.importFile(QUrl::fromLocalFile(file.fileName()), ServerA), qPrintable(pool.error()));
        }
        QCOMPARE(pool.keys().size(), qsizetype(3));
        app::KeyPoolController reopened(options(store));
        QCOMPARE(sortedKeys(reopened), sortedKeys(pool));
    }

    void qrImagesImportWireGuardAmneziaAndVpnKeys_data()
    {
        QTest::addColumn<int>("fixtureIndex");
        QTest::newRow("wireguard") << 0;
        QTest::newRow("amneziawg") << 1;
        QTest::newRow("vpn-amneziawg") << 2;
    }

    void qrImagesImportWireGuardAmneziaAndVpnKeys()
    {
        QFETCH(int, fixtureIndex);
        const QDir root(QString::fromUtf8(DEVOUR_KEY_POOL_TEST_ROOT));
        QVERIFY(root.mkpath(QStringLiteral("out/diag/tmp")));
        QTemporaryDir temp(root.filePath(QStringLiteral("out/diag/tmp/pool-qr-import-XXXXXX")));
        QVERIFY(temp.isValid());
        const auto& fixture = tests::pool_qr::fixtures[fixtureIndex];
        const auto image = tests::pool_qr::image(fixture);
        const auto path = temp.filePath(QStringLiteral("synthetic-config-qr.png"));
        QVERIFY(image.save(path));
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        QVERIFY2(pool.importQrImage(QUrl::fromLocalFile(path), ServerA), qPrintable(pool.error()));
        QCOMPARE(pool.keys().size(), qsizetype(1));
        const auto protocol = fixtureIndex == 0 ? QStringLiteral("wg_adaptive") : QStringLiteral("amneziawg");
        QVERIFY(!keyId(pool, ServerA, protocol).isEmpty());
        app::KeyPoolController reopened(options(store));
        QCOMPARE(sortedKeys(reopened), sortedKeys(pool));
        QVERIFY(!contains(store->protectedBytes, "198.51.100.2"));
    }

    void fileImportsAreLocalBoundedAndNeverAcceptHooks()
    {
        const QDir root(QString::fromUtf8(DEVOUR_KEY_POOL_TEST_ROOT));
        const auto rootPath = root.canonicalPath();
        QVERIFY(!rootPath.isEmpty() && QDir::isAbsolutePath(rootPath));
        QVERIFY(root.mkpath(QStringLiteral("out/diag/tmp")));
        const auto tempParent = QDir(root.filePath(QStringLiteral("out/diag/tmp"))).canonicalPath();
        QVERIFY(tempParent.startsWith(rootPath + QLatin1Char('/'), Qt::CaseInsensitive));
        QTemporaryDir temp(QDir(tempParent).filePath(QStringLiteral("key-pool-tests-XXXXXX")));
        QVERIFY(temp.isValid());
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        const auto write = [&temp](const QString& name, const QByteArray& bytes) {
            QFile file(temp.filePath(name));
            if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size()) return QUrl{};
            file.close();
            return QUrl::fromLocalFile(file.fileName());
        };
        const auto linkFile = write(QStringLiteral("synthetic.txt"), trojanLink().toUtf8());
        QVERIFY(!linkFile.isEmpty());
        QVERIFY(pool.importFile(linkFile, ServerA));
        const auto before = sortedKeys(pool);
        const auto unsafe = write(QStringLiteral("synthetic.conf"), QByteArray(
            "[Interface]\nAddress = 10.0.0.2/32\nPostUp = synthetic-hook\n[Peer]\nEndpoint = entry.example:443\n"));
        QVERIFY(!pool.importFile(unsafe));
        QVERIFY(pool.error() == QStringLiteral("wg_commands_forbidden"));
        const auto tooLarge = write(QStringLiteral("large.txt"), QByteArray(128 * 1024 + 1, 'A'));
        QVERIFY(!pool.importFile(tooLarge));
        QVERIFY(pool.error() == QStringLiteral("file_rejected"));
        auto invalidUtf8 = trojanLink().toUtf8();
        invalidUtf8.append(static_cast<char>(0xff));
        const auto invalidText = write(QStringLiteral("invalid-utf8.txt"), invalidUtf8);
        QVERIFY(!invalidText.isEmpty());
        QVERIFY(!pool.importFile(invalidText, ServerA));
        QVERIFY(pool.error() == QStringLiteral("file_rejected"));
        QVERIFY(!pool.importFile(QUrl(QStringLiteral("https://entry.example/synthetic.txt"))));
        QVERIFY(!pool.importFile(QUrl(QStringLiteral("file://remote.example/share/synthetic.txt"))));
        QVERIFY(!pool.importFile(QUrl(QStringLiteral("content://synthetic.documents/document/config"))));
        QVERIFY(!pool.importFile(QUrl(QStringLiteral("relative.txt"))));
        QVERIFY(sortedKeys(pool) == before);
        QImage blank(16, 16, QImage::Format_RGB32);
        blank.fill(Qt::white);
        const auto image = temp.filePath(QStringLiteral("blank.png"));
        QVERIFY(blank.save(image));
        QVERIFY(!pool.importQrImage(QUrl::fromLocalFile(image)));
        QVERIFY(pool.error() == QStringLiteral("qr_rejected"));
        QVERIFY(sortedKeys(pool) == before);
    }

    void malformedAndUnsupportedInputsLeaveCatalogUnchanged()
    {
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto before = sortedKeys(pool);
        const auto saves = store->saveCalls;
        const QStringList rejected{QString{}, QStringLiteral("vless://unsupported"),
            QStringLiteral("vmess://broken"), QStringLiteral("unknown://synthetic@entry.example:443"),
            QStringLiteral("{\"outbounds\":[]}"),
            QStringLiteral("trojan://synthetic@entry.example:443?allowInsecure=1"),
            QString(128 * 1024 + 1, QLatin1Char('A'))};
        for (const auto& input : rejected) {
            QVERIFY(!pool.importKey(input, ServerA));
            QVERIFY(pool.error() == QStringLiteral("key_rejected"));
            QVERIFY(sortedKeys(pool) == before);
        }
        QVERIFY(!pool.importKey(QStringLiteral("[Interface]\nPostUp = synthetic-hook\n"), ServerA));
        QCOMPARE(pool.error(), QStringLiteral("wg_commands_forbidden"));
        QCOMPARE(sortedKeys(pool), before);
        QVERIFY(store->saveCalls == saves);
    }

    void localStageSelectsOnlySameServerAndSelectedKeyComesFirst()
    {
        auto store = std::make_shared<MemoryStore>();
        auto agent = std::make_shared<AgentState>();
        QVERIFY(agent->identity.has_value());
        app::KeyPoolController pool(options(store, agent));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto reserve = keyId(pool);
        QVERIFY(pool.importKey(vmessLink(), ServerA));
        const auto selected = keyId(pool, ServerA, QStringLiteral("vmess"));
        QVERIFY(pool.importKey(trojanLink(), ServerB));
        const auto other = keyId(pool, ServerB, QStringLiteral("trojan"));
        QVERIFY(!reserve.isEmpty() && !selected.isEmpty() && !other.isEmpty());
        QVERIFY(reserve != selected && reserve != other && selected != other);
        const auto before = sortedKeys(pool);
        ReadyObservation ready;
        ready.observe(pool);
        QSignalSpy failures(&pool, &app::KeyPoolController::stageFailed);
        pool.stageForConnection(selected);
        QVERIFY(pool.busy());
        QVERIFY(!pool.removeServer(ServerA));
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QVERIFY(ready.count == 1);
        QVERIFY(ready.key == selected);
        QVERIFY(failures.isEmpty());
        QVERIFY(sortedKeys(pool) == before);
        QVERIFY(ready.candidates.size() == 2U);
        QVERIFY(ready.candidates[0].id == selected.toStdString());
        QVERIFY(ready.candidates[0].priority == 0);
        QVERIFY(ready.candidates[1].id == reserve.toStdString());
        QVERIFY(ready.candidates[1].priority == 1);
        for (const auto& candidate : ready.candidates) {
            QVERIFY(candidate.id != other.toStdString());
            QVERIFY(candidate.entryCode == "local");
            QVERIFY(candidate.faultDomain == ServerA.toStdString());
        }
        const std::lock_guard lock(agent->mutex);
        QVERIFY(agent->localStageCalls == 1);
        QVERIFY(agent->operatorStageCalls == 0);
        QVERIFY(agent->localStageValid && agent->allConfigurationsTyped);
        QVERIFY(agent->request->profileId == ServerA.toStdString());
        QVERIFY(agent->request->expectedExitRegion == "local");
        QVERIFY(agent->request->candidates.size() == 2U);
        QVERIFY(agent->request->candidates[0].id == selected.toStdString());
        for (const auto& candidate : agent->request->candidates) {
            QVERIFY(candidate.faultDomain == ServerA.toStdString());
            QVERIFY(candidate.probePolicy == agent::AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly);
        }
    }

    void importedProtocolsStageSameServerSelectedFirstWithoutInstallerMetadata()
    {
        auto store = std::make_shared<MemoryStore>();
        auto state = std::make_shared<AgentState>();
        state->supportedProtocols = {"trojan", "wg_adaptive", "amneziawg"};
        app::KeyPoolController pool(options(store, state));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto trojan = keyId(pool);
        QVERIFY(pool.importKey(poolWireGuardConfiguration(true), ServerA));
        const auto awg = keyId(pool, ServerA, QStringLiteral("amneziawg"));
        QVERIFY(pool.importKey(poolWireGuardConfiguration(), ServerA));
        const auto selected = keyId(pool, ServerA, QStringLiteral("wg_adaptive"));
        QVERIFY(pool.importKey(poolWireGuardConfiguration(), ServerB));
        const auto other = keyId(pool, ServerB);
        QVERIFY(!trojan.isEmpty() && !awg.isEmpty() && !selected.isEmpty() && !other.isEmpty());
        ReadyObservation ready;
        ready.observe(pool);
        pool.stageForConnection(selected);
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QCOMPARE(ready.count, 1);
        QCOMPARE(ready.key, selected);
        QCOMPARE(ready.binding.profileId, ServerA.toStdString());
        QCOMPARE(ready.candidates.size(), std::size_t(3));
        QCOMPARE(ready.candidates.front().id, selected.toStdString());
        for (std::size_t index = 0; index < ready.candidates.size(); ++index) {
            const auto& candidate = ready.candidates[index];
            QCOMPARE(candidate.priority, static_cast<int>(index));
            QCOMPARE(candidate.entryCode, std::string("local"));
            QCOMPARE(candidate.faultDomain, ServerA.toStdString());
            QVERIFY(candidate.id != other.toStdString());
        }
        QVERIFY(std::ranges::any_of(ready.candidates, [&](const auto& candidate) { return candidate.id == awg.toStdString(); }));
        QVERIFY(std::ranges::any_of(ready.candidates, [&](const auto& candidate) { return candidate.id == trojan.toStdString(); }));
        const std::lock_guard lock(state->mutex);
        QCOMPARE(state->localStageCalls, 1);
        QCOMPARE(state->operatorStageCalls, 0);
        QVERIFY(state->localStageValid && state->allConfigurationsTyped && state->envelopesHidePlaintext);
        QCOMPARE(state->request->candidates.size(), std::size_t(3));
        QCOMPARE(state->request->candidates.front().id, selected.toStdString());
    }

    void ordinaryFailoverCannotInheritInstallerLocalNetworkAuthority()
    {
        auto store = std::make_shared<MemoryStore>();
        auto state = std::make_shared<AgentState>();
        state->supportedProtocols = {"trojan", "wg_adaptive", "amneziawg"};
        app::KeyPoolController pool(options(store, state));
        QVERIFY(importNativeKey(pool));
        const auto native = keyId(pool);
        QVERIFY(!native.isEmpty());
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto ordinary = keyId(pool, ServerA, QStringLiteral("trojan"));
        QVERIFY(pool.importKey(poolWireGuardConfiguration(true), ServerA));
        QVERIFY(pool.importKey(poolWireGuardConfiguration(), ServerA));
        QVERIFY(!ordinary.isEmpty());
        ReadyObservation ready;
        ready.observe(pool);
        QSignalSpy failures(&pool, &app::KeyPoolController::stageFailed);
        pool.stageForConnection(ordinary);
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QCOMPARE(ready.count, 1);
        QVERIFY(failures.isEmpty());
        QCOMPARE(ready.key, ordinary);
        QCOMPARE(ready.candidates.size(), std::size_t(3));
        QCOMPARE(ready.candidates.front().id, ordinary.toStdString());
        QVERIFY(std::ranges::none_of(ready.candidates,
            [&](const auto& candidate) { return candidate.id == native.toStdString(); }));
        {
            const std::lock_guard lock(state->mutex);
            QVERIFY(state->localStageValid && state->allConfigurationsTyped);
            QCOMPARE(state->request->candidates.size(), std::size_t(3));
            for (const auto& candidate : state->request->candidates) {
                QVERIFY(candidate.id != native.toStdString());
                auto opened = agent::openCredentialEnvelope(*state->identity,
                    agent::credentialEnvelopeContext(*state->request, candidate), candidate.encryptedConfiguration);
                QVERIFY(opened.opened());
                auto parsed = agent::validateProtocolConfiguration(candidate, *opened.plaintext);
                QVERIFY(parsed.validated());
                if (parsed.wireGuard) QVERIFY(!parsed.wireGuard->ownLocalNetwork);
                if (parsed.amneziaWireGuard) QVERIFY(!parsed.amneziaWireGuard->wireGuard.ownLocalNetwork);
            }
        }
        // Selecting the installer peer preserves its deliberately isolated
        // activation path even when ordinary keys share the server group.
        pool.stageForConnection(native);
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QCOMPARE(ready.count, 2);
        QVERIFY(failures.isEmpty());
        QCOMPARE(ready.key, native);
        QCOMPARE(ready.candidates.size(), std::size_t(1));
        QCOMPARE(ready.candidates.front().id, native.toStdString());
        const std::lock_guard lock(state->mutex);
        QCOMPARE(state->localStageCalls, 2);
        QCOMPARE(state->operatorStageCalls, 0);
        QVERIFY(state->localStageValid && state->allConfigurationsTyped);
        QCOMPARE(state->request->candidates.size(), std::size_t(1));
        QCOMPARE(state->request->candidates.front().id, native.toStdString());
    }

    void unsafeConfigurationErrorsLeaveCatalogUnchanged_data()
    {
        QTest::addColumn<QString>("input");
        QTest::addColumn<QString>("expected");
        const auto wg = poolWireGuardConfiguration();
        const auto interfaceField = [&](const QString& field) {
            auto result = wg;
            result.replace(QStringLiteral("[Peer]"), field + QStringLiteral("\n[Peer]"));
            return result;
        };
        for (const auto* command : {"PreUp", "PostUp", "PreDown", "PostDown"}) {
            const auto name = QString::fromLatin1(command);
            QTest::newRow(command) << interfaceField(name + QStringLiteral(" = synthetic-hook"))
                << QStringLiteral("wg_commands_forbidden");
        }
        QTest::newRow("table") << interfaceField(QStringLiteral("Table = 123")) << QStringLiteral("wg_table_forbidden");
        QTest::newRow("save-config") << interfaceField(QStringLiteral("SaveConfig = true")) << QStringLiteral("wg_save_config_forbidden");
        QTest::newRow("fw-mark") << interfaceField(QStringLiteral("FwMark = 123")) << QStringLiteral("wg_fwmark_forbidden");
        QTest::newRow("unknown") << interfaceField(QStringLiteral("UnknownSetting = 1")) << QStringLiteral("wg_unknown_field");
        QTest::newRow("multiple-peers") << wg + QStringLiteral("[Peer]\n") << QStringLiteral("wg_multiple_peers");
        auto split = wg;
        split.replace(QStringLiteral("0.0.0.0/0, ::/0"), QStringLiteral("10.93.0.0/24"));
        QTest::newRow("split-routes") << split << QStringLiteral("wg_split_routes_unsupported");
        auto withoutDns = wg;
        withoutDns.remove(QStringLiteral("DNS = 1.1.1.1, 2606:4700:4700::1111\n"));
        QTest::newRow("missing-dns") << withoutDns << QStringLiteral("wg_dns_required");
        auto unsupportedAwg = poolWireGuardConfiguration(true);
        unsupportedAwg.replace(QStringLiteral("[Peer]"), QStringLiteral("I1 = synthetic\n[Peer]"));
        QTest::newRow("unsupported-awg") << unsupportedAwg << QStringLiteral("awg_unsupported_field");
    }

    void unsafeConfigurationErrorsLeaveCatalogUnchanged()
    {
        QFETCH(QString, input);
        QFETCH(QString, expected);
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto before = sortedKeys(pool);
        const auto protectedBefore = store->protectedBytes;
        const auto savesBefore = store->saveCalls;
        QVERIFY(!pool.importKey(input, ServerA));
        QCOMPARE(pool.error(), expected);
        QCOMPARE(sortedKeys(pool), before);
        QCOMPARE(store->protectedBytes, protectedBefore);
        QCOMPARE(store->saveCalls, savesBefore);
    }

    void stageRejectionPreservesCatalogAndReportsFixedErrors_data()
    {
        QTest::addColumn<int>("error");
        QTest::addColumn<bool>("throws");
        QTest::addColumn<QString>("expected");
        QTest::newRow("rejected") << int(agent::LocalAgentError::Rejected) << false
            << QStringLiteral("local_stage_rejected");
        QTest::newRow("old-agent") << int(agent::LocalAgentError::CapabilityUnavailable) << false
            << QStringLiteral("agent_update_required");
        QTest::newRow("unavailable") << int(agent::LocalAgentError::Unavailable) << false
            << QStringLiteral("local_stage_rejected");
        QTest::newRow("exception") << int(agent::LocalAgentError::None) << true
            << QStringLiteral("agent_unavailable");
    }

    void stageRejectionPreservesCatalogAndReportsFixedErrors()
    {
        QFETCH(int, error);
        QFETCH(bool, throws);
        QFETCH(QString, expected);
        auto store = std::make_shared<MemoryStore>();
        auto agent = std::make_shared<AgentState>();
        QVERIFY(agent->identity.has_value());
        agent->stageError = static_cast<agent::LocalAgentError>(error);
        agent->throwStage = throws;
        app::KeyPoolController pool(options(store, agent));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto before = sortedKeys(pool);
        const auto saved = store->protectedBytes;
        const auto storedBefore = store->load();
        QVERIFY(storedBefore.catalog.has_value());
        ReadyObservation ready;
        ready.observe(pool);
        QSignalSpy failures(&pool, &app::KeyPoolController::stageFailed);
        pool.stageForConnection(keyId(pool));
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QVERIFY(ready.count == 0);
        QVERIFY(failures.count() == 1);
        QVERIFY(pool.error() == expected);
        QVERIFY(sortedKeys(pool) == before);
        // Once reserved for agent admission, a revision stays consumed even
        // when staging fails or its result is lost. Retrying must use a new one.
        QVERIFY(store->protectedBytes != saved);
        const auto storedAfter = store->load();
        QVERIFY(storedAfter.catalog.has_value());
        QVERIFY(storedAfter.catalog->revision() == storedBefore.catalog->revision() + 1U);
        app::KeyPoolController reopened(options(store));
        QVERIFY(sortedKeys(reopened) == before);
        const std::lock_guard lock(agent->mutex);
        QVERIFY(agent->localStageCalls == 1);
        QVERIFY(agent->operatorStageCalls == 0);
    }

    void stageRevisionsIncreaseExactlyAcrossReconnectsAndRestart()
    {
        auto store = std::make_shared<MemoryStore>();
        auto agent = std::make_shared<AgentState>();
        QVERIFY(agent->identity.has_value());
        QString selected;
        QVariantList before;
        std::uint64_t previousRevision = 0U;
        {
            app::KeyPoolController pool(options(store, agent));
            QVERIFY(pool.importKey(trojanLink(), ServerA));
            selected = keyId(pool);
            before = sortedKeys(pool);
            const auto persisted = store->load();
            QVERIFY(persisted.catalog.has_value());
            previousRevision = persisted.catalog->revision();
            ReadyObservation ready;
            ready.observe(pool);
            QSignalSpy failures(&pool, &app::KeyPoolController::stageFailed);
            for (int attempt = 1; attempt <= 2; ++attempt) {
                pool.stageForConnection(selected);
                QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
                QVERIFY(ready.count == attempt);
                QVERIFY(failures.isEmpty());
                // Exact increments also distinguish the persisted counter
                // from a wall-clock timestamp or elapsed-time substitute.
                QVERIFY(ready.binding.manifestVersion == previousRevision + 1U);
                previousRevision = ready.binding.manifestVersion;
                const auto saved = store->load();
                QVERIFY(saved.catalog.has_value());
                QVERIFY(saved.catalog->revision() == previousRevision);
                QVERIFY(sortedKeys(pool) == before);
                const std::lock_guard lock(agent->mutex);
                QVERIFY(agent->request->manifestVersion == previousRevision);
            }
        }
        app::KeyPoolController reopened(options(store, agent));
        QVERIFY(sortedKeys(reopened) == before);
        ReadyObservation ready;
        ready.observe(reopened);
        QSignalSpy failures(&reopened, &app::KeyPoolController::stageFailed);
        reopened.stageForConnection(selected);
        QTRY_VERIFY_WITH_TIMEOUT(!reopened.busy(), 5000);
        QVERIFY(ready.count == 1);
        QVERIFY(failures.isEmpty());
        QVERIFY(ready.binding.manifestVersion == previousRevision + 1U);
        const auto persisted = store->load();
        QVERIFY(persisted.catalog.has_value());
        QVERIFY(persisted.catalog->revision() == ready.binding.manifestVersion);
        const std::lock_guard lock(agent->mutex);
        QVERIFY(agent->factoryCalls == 3);
        QVERIFY(agent->localStageCalls == 3);
        QVERIFY(agent->operatorStageCalls == 0);
        QVERIFY(agent->request->manifestVersion == previousRevision + 1U);
    }

    void failedRevisionSaveNeverContactsAgentAndRetryDoesNotSkipRevision_data()
    {
        QTest::addColumn<bool>("throws");
        QTest::newRow("save-refused") << false;
        QTest::newRow("save-exception") << true;
    }

    void failedRevisionSaveNeverContactsAgentAndRetryDoesNotSkipRevision()
    {
        QFETCH(bool, throws);
        auto store = std::make_shared<MemoryStore>();
        auto agent = std::make_shared<AgentState>();
        QVERIFY(agent->identity.has_value());
        app::KeyPoolController pool(options(store, agent));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto selected = keyId(pool);
        const auto before = sortedKeys(pool);
        const auto protectedBefore = store->protectedBytes;
        const auto persistedBefore = store->load();
        QVERIFY(persistedBefore.catalog.has_value());
        const auto revisionBefore = persistedBefore.catalog->revision();
        ReadyObservation ready;
        ready.observe(pool);
        QSignalSpy failures(&pool, &app::KeyPoolController::stageFailed);
        store->throwWrites = throws;
        store->failWrites = !throws;
        pool.stageForConnection(selected);
        QVERIFY(!pool.busy());
        QVERIFY(ready.count == 0);
        QVERIFY(failures.count() == 1);
        QVERIFY(pool.error() == QStringLiteral("storage_write_failed"));
        QVERIFY(sortedKeys(pool) == before);
        QVERIFY(store->protectedBytes == protectedBefore);
        const auto persistedAfterFailure = store->load();
        QVERIFY(persistedAfterFailure.catalog.has_value());
        QVERIFY(persistedAfterFailure.catalog->revision() == revisionBefore);
        {
            const std::lock_guard lock(agent->mutex);
            QVERIFY(agent->factoryCalls == 0);
            QVERIFY(agent->localStageCalls == 0);
            QVERIFY(agent->operatorStageCalls == 0);
        }
        store->throwWrites = false;
        store->failWrites = false;
        pool.stageForConnection(selected);
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QVERIFY(ready.count == 1);
        QVERIFY(failures.count() == 1);
        QVERIFY(pool.error().isEmpty());
        QVERIFY(sortedKeys(pool) == before);
        QVERIFY(ready.binding.manifestVersion == revisionBefore + 1U);
        const auto persistedAfterRetry = store->load();
        QVERIFY(persistedAfterRetry.catalog.has_value());
        QVERIFY(persistedAfterRetry.catalog->revision() == revisionBefore + 1U);
        const std::lock_guard lock(agent->mutex);
        QVERIFY(agent->factoryCalls == 1);
        QVERIFY(agent->localStageCalls == 1);
        QVERIFY(agent->operatorStageCalls == 0);
        QVERIFY(agent->request->manifestVersion == revisionBefore + 1U);
    }

    void unsupportedSelectedProtocolNeverStagesOtherKeys_data()
    {
        QTest::addColumn<QString>("input");
        QTest::addColumn<QString>("protocol");
        QTest::newRow("vmess") << vmessLink() << QStringLiteral("vmess");
        QTest::newRow("wireguard") << poolWireGuardConfiguration() << QStringLiteral("wg_adaptive");
        QTest::newRow("amnezia") << poolWireGuardConfiguration(true) << QStringLiteral("amneziawg");
    }

    void unsupportedSelectedProtocolNeverStagesOtherKeys()
    {
        QFETCH(QString, input);
        QFETCH(QString, protocol);
        auto store = std::make_shared<MemoryStore>();
        auto agent = std::make_shared<AgentState>();
        QVERIFY(agent->identity.has_value());
        agent->supportedProtocols = {"trojan"};
        app::KeyPoolController pool(options(store, agent));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        QVERIFY(pool.importKey(input, ServerA));
        const auto selected = keyId(pool, ServerA, protocol);
        QVERIFY(!selected.isEmpty());
        ReadyObservation ready;
        ready.observe(pool);
        QSignalSpy failures(&pool, &app::KeyPoolController::stageFailed);
        pool.stageForConnection(selected);
        QTRY_VERIFY_WITH_TIMEOUT(!pool.busy(), 5000);
        QVERIFY(ready.count == 0);
        QVERIFY(failures.count() == 1);
        QVERIFY(pool.error() == QStringLiteral("protocol_unavailable"));
        const std::lock_guard lock(agent->mutex);
        QVERIFY(agent->localStageCalls == 0);
        QVERIFY(agent->operatorStageCalls == 0);
    }

    void unavailableDeviceRetainsImportedWireGuardWithoutAgentOrRevision_data()
    {
        QTest::addColumn<QString>("input");
        QTest::addColumn<QString>("protocol");
        QTest::newRow("wireguard") << poolWireGuardConfiguration() << QStringLiteral("wg_adaptive");
        QTest::newRow("amneziawg") << poolWireGuardConfiguration(true) << QStringLiteral("amneziawg");
    }

    void unavailableDeviceRetainsImportedWireGuardWithoutAgentOrRevision()
    {
        QFETCH(QString, input);
        QFETCH(QString, protocol);
        auto store = std::make_shared<MemoryStore>();
        QString selected;
        QVariantList before;
        {
            auto unavailableDevice = options(store);
            unavailableDevice.wireGuardPoolConnectionsAvailable = false;
            QVERIFY(!unavailableDevice.clientFactory);
            app::KeyPoolController pool(std::move(unavailableDevice));
            QVERIFY2(pool.importKey(input, ServerA), qPrintable(pool.error()));
            selected = keyId(pool, ServerA, protocol);
            QVERIFY(!selected.isEmpty());
            before = sortedKeys(pool);
        }
        const auto storedBefore = store->protectedBytes;
        const auto savesBefore = store->saveCalls;
        const auto snapshot = store->load();
        QVERIFY(snapshot.catalog.has_value());
        const auto revisionBefore = snapshot.catalog->revision();
        auto unavailableDevice = options(store);
        unavailableDevice.wireGuardPoolConnectionsAvailable = false;
        QVERIFY(!unavailableDevice.clientFactory);
        app::KeyPoolController reopened(std::move(unavailableDevice));
        QVERIFY(reopened.available());
        QCOMPARE(sortedKeys(reopened), before);
        QCOMPARE(reopened.protocolForKey(selected), protocol);
        ReadyObservation ready;
        ready.observe(reopened);
        QSignalSpy failures(&reopened, &app::KeyPoolController::stageFailed);
        reopened.stageForConnection(selected);
        QVERIFY(!reopened.busy());
        QCOMPARE(reopened.error(), QStringLiteral("protocol_unavailable"));
        QCOMPARE(failures.count(), 1);
        QCOMPARE(failures.front().front().toString(), selected);
        QCOMPARE(ready.count, 0);
        QCOMPARE(sortedKeys(reopened), before);
        QCOMPARE(store->saveCalls, savesBefore);
        QCOMPARE(store->protectedBytes, storedBefore);
        const auto persisted = store->load();
        QVERIFY(persisted.catalog.has_value());
        QCOMPARE(persisted.catalog->revision(), revisionBefore);
    }

    void activeConnectionBlocksCatalogMutationsUntilDisconnected()
    {
        auto store = std::make_shared<MemoryStore>();
        app::KeyPoolController pool(options(store));
        QVERIFY(pool.importKey(trojanLink(), ServerA));
        const auto before = sortedKeys(pool);
        const auto saves = store->saveCalls;
        const auto selected = keyId(pool);
        pool.setConnectionActive(true);
        QVERIFY(!pool.importKey(vmessLink(), ServerA));
        QVERIFY(!pool.renameKey(selected, QStringLiteral("Blocked key")));
        QVERIFY(!pool.renameServer(ServerA, QStringLiteral("Blocked group")));
        QVERIFY(!pool.removeKey(selected));
        QVERIFY(!pool.removeServer(ServerA));
        QVERIFY(sortedKeys(pool) == before);
        QVERIFY(store->saveCalls == saves);
        pool.setConnectionActive(false);
        QVERIFY(pool.renameKey(selected, QStringLiteral("Allowed after disconnect")));
        QVERIFY(pool.error().isEmpty());
    }
};

QTEST_GUILESS_MAIN(KeyPoolControllerTests)
#include "KeyPoolControllerTests.moc"
