#include "app/SelfHostedInstallerController.h"

#include "app/KeyPoolController.h"
#include "client/Libssh2SelfHostedInstallRemote.h"

#include <QPointer>
#include <QJsonDocument>
#include <QJsonObject>
#include <QUuid>
#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <stop_token>
#include <stdexcept>
#include <utility>

namespace devour::app {
namespace {
std::string newId()
{
    return QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
}

// Exposes fixed stage codes only; remote output never reaches the UI.
class ProgressRemote final : public client::ISelfHostedInstallRemote {
public:
    ProgressRemote(client::ISelfHostedInstallRemote& remote,
        std::function<void(QString)> progress) : remote_(remote), progress_(std::move(progress)) {}
    client::SelfHostedInstallHost connect(std::string_view ip, std::uint16_t port,
        std::stop_token stop, std::chrono::seconds budget) override
    { progress_(QStringLiteral("connection")); return remote_.connect(ip, port, stop, budget); }
    bool authenticate(std::string_view login, const profile::SecretBytes& password,
        std::stop_token stop, std::chrono::seconds budget) override
    { progress_(QStringLiteral("authentication")); return remote_.authenticate(login, password, stop, budget); }
    client::SelfHostedInstallPreflight preflight(const client::SelfHostedInstallPlan& plan,
        std::stop_token stop, std::chrono::seconds budget) override
    { progress_(QStringLiteral("preflight")); return remote_.preflight(plan, stop, budget); }
    client::SelfHostedInstallReply install(const client::SelfHostedInstallPlan& plan,
        std::stop_token stop, std::chrono::seconds budget) override
    { progress_(QStringLiteral("installation")); return remote_.install(plan, stop, budget); }
    void close() noexcept override { remote_.close(); }
private:
    client::ISelfHostedInstallRemote& remote_;
    std::function<void(QString)> progress_;
};
} // namespace

struct SelfHostedInstallerController::Work {
    client::SelfHostedInstallRequest request;
    client::SelfHostedKeyCatalog catalog;
    client::SelfHostedInstallResult result;
    std::stop_source stop;
    std::mutex mutex;
    std::condition_variable confirmation;
    std::optional<bool> accepted;
};

SelfHostedInstallerController::SelfHostedInstallerController(KeyPoolController& pool,
    SelfHostedRemoteFactory factory, QObject* parent)
    : QObject(parent), pool_(pool), factory_(std::move(factory))
{
    if (!factory_) factory_ = [] { return std::make_unique<client::Libssh2SelfHostedInstallRemote>(); };
}

SelfHostedInstallerController::~SelfHostedInstallerController()
{
    cancel();
    if (thread_) thread_->wait();
}

void SelfHostedInstallerController::reset()
{
    if (busy_) return;
    awaitingHostKey_ = false;
    remoteMayHaveChanged_ = false;
    succeeded_ = false;
    importedKeys_ = 0;
    preparedWireGuardMode_ = false;
    publicServerMetadata_.clear();
    prerequisite_.clear();
    fingerprint_.clear();
    target_.clear();
    stage_.clear();
    error_.clear();
    emit changed();
}

bool SelfHostedInstallerController::start(const QString& ip, int sshPort, const QString& login,
    QString password, const QString& domain, bool vless, bool shadowsocks, bool vmess, bool trojan)
{
    return startInternal(ip, sshPort, login, std::move(password), domain, vless,
        shadowsocks, vmess, trojan, client::SelfHostedInstallMode::FreshXray, false);
}

bool SelfHostedInstallerController::startPreparedWireGuard(const QString& ip, int sshPort,
    const QString& login, QString password, bool enableDefaultIsolation)
{
    return startInternal(ip, sshPort, login, std::move(password), {}, false, false, false, false,
        client::SelfHostedInstallMode::PreparedWireGuardLan, enableDefaultIsolation);
}

bool SelfHostedInstallerController::startInternal(const QString& ip, int sshPort, const QString& login,
    QString password, const QString& domain, bool vless, bool shadowsocks, bool vmess, bool trojan,
    client::SelfHostedInstallMode mode, bool enableDefaultIsolation)
{
    if (busy_) { password.fill(QChar(0)); return false; }
    reset();
    preparedWireGuardMode_ = mode == client::SelfHostedInstallMode::PreparedWireGuardLan;
    const auto reject = [&](const QString& code) {
        password.fill(QChar(0));
        error_ = code;
        emit changed();
        return false;
    };
    if (!pool_.ready_ || pool_.busy_ || pool_.connectionActive_)
        return reject(QStringLiteral("pool_unavailable"));
    if (sshPort < 1 || sshPort > 65535 || password.size() > 1024)
        return reject(QStringLiteral("invalid_request"));
    auto work = std::make_shared<Work>();
    auto& request = work->request;
    request.plan = {.serverId = newId(), .ipv4 = ip.trimmed().toStdString(),
        .sshPort = static_cast<std::uint16_t>(sshPort), .login = login.trimmed().toStdString()};
    request.plan.domain = domain.trimmed().toLower().toStdString();
    request.plan.mode = mode;
    request.plan.enableDefaultIsolation = enableDefaultIsolation;
    const auto add = [&](bool selected, client::SelfHostedInstallProtocol protocol, std::uint16_t port) {
        if (selected) request.plan.selections.push_back({protocol, newId(), port});
    };
    add(vless, client::SelfHostedInstallProtocol::VlessReality, 443U);
    add(shadowsocks, client::SelfHostedInstallProtocol::Shadowsocks2022, 8388U);
    add(vmess, client::SelfHostedInstallProtocol::Vmess, 8443U);
    add(trojan, client::SelfHostedInstallProtocol::Trojan, 9443U);
    auto utf8 = password.toUtf8();
    password.fill(QChar(0));
    request.password = profile::SecretBytes(std::vector<std::uint8_t>(utf8.begin(), utf8.end()));
    profile::secureWipe(std::span(reinterpret_cast<std::uint8_t*>(utf8.data()),
        static_cast<std::size_t>(utf8.size())));
    const auto validation = client::validateSelfHostedInstallRequest(request);
    if (validation != client::SelfHostedInstallError::HostKeyRequired)
        return reject(QStringLiteral("invalid_request"));
    // The worker sees an empty catalog, so its capacity check cannot see the
    // saved keys. Refuse before any remote change if the new keys could never
    // be merged: an installed server whose credentials are lost is worse.
    // Another session may have added or removed keys: trust a fresh load and
    // fall back to this controller's snapshot only when storage cannot answer.
    std::size_t saved = pool_.catalog_.size();
    try {
        if (pool_.options_.load) {
            const auto latest = pool_.options_.load();
            if (latest.catalog) saved = latest.catalog->size();
            else if (latest.missing) saved = 0U;
        }
    } catch (...) {}
    if (saved > client::MaximumSelfHostedKeys ||
        request.plan.selections.size() > client::MaximumSelfHostedKeys - saved)
        return reject(QString::fromLatin1(client::selfHostedInstallErrorCode(
            client::SelfHostedInstallError::CatalogConflict)));
    // Keep only newly installed keys in the worker. Completion merges them
    // into the latest protected catalog under its cross-session lock.
    target_ = QString::fromStdString(request.plan.ipv4) + QLatin1Char(':') + QString::number(sshPort);
    busy_ = true;
    pool_.busy_ = true;
    stage_ = QStringLiteral("connection");
    work_ = work;
    emit pool_.changed();
    emit changed();
    const QPointer<SelfHostedInstallerController> guard(this);
    if (thread_) thread_->wait();
    thread_.reset(QThread::create([guard, work, factory = factory_] {
        try {
            auto remote = factory();
            if (!remote) throw std::runtime_error("remote_unavailable");
            ProgressRemote progress(*remote, [guard](QString stage) {
                if (guard) QMetaObject::invokeMethod(guard, [guard, stage] {
                    if (guard) guard->publishStage(stage);
                }, Qt::QueuedConnection);
            });
            const auto confirm = [guard, work](const client::SelfHostedInstallHost& host,
                std::stop_token stop) {
                const auto bytes = QByteArray(reinterpret_cast<const char*>(host.fingerprint.data()),
                    static_cast<qsizetype>(host.fingerprint.size()));
                const auto fingerprint = QStringLiteral("SHA256:") +
                    QString::fromLatin1(bytes.toBase64(QByteArray::OmitTrailingEquals));
                if (guard) QMetaObject::invokeMethod(guard, [guard, work, fingerprint] {
                    if (!guard || !guard->busy_ || guard->work_ != work || work->stop.stop_requested()) return;
                    guard->fingerprint_ = fingerprint;
                    guard->awaitingHostKey_ = true;
                    guard->stage_ = QStringLiteral("host_verification");
                    emit guard->changed();
                }, Qt::QueuedConnection);
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(120);
                std::unique_lock lock(work->mutex);
                while (!work->accepted && !stop.stop_requested() &&
                    std::chrono::steady_clock::now() < deadline)
                    work->confirmation.wait_for(lock, std::chrono::milliseconds(100));
                return !stop.stop_requested() && work->accepted.value_or(false);
            };
            work->result = client::runSelfHostedInstall(std::move(work->request), work->catalog,
                progress, work->stop.get_token(), confirm);
        } catch (...) { work->result.error = client::SelfHostedInstallError::InternalFailure; }
        if (guard) QMetaObject::invokeMethod(guard, [guard, work] {
            if (guard) guard->finish(work);
        }, Qt::QueuedConnection);
    }));
    thread_->setObjectName(QStringLiteral("SelfHostedInstaller"));
    thread_->start(QThread::LowPriority);
    return true;
}

void SelfHostedInstallerController::publishStage(const QString& stage)
{
    if (!busy_) return;
    awaitingHostKey_ = false;
    stage_ = stage;
    emit changed();
}

void SelfHostedInstallerController::confirmHostKey(bool accepted)
{
    if (!busy_ || !awaitingHostKey_ || !work_) return;
    {
        const std::lock_guard lock(work_->mutex);
        if (work_->accepted) return;
        work_->accepted = accepted;
    }
    awaitingHostKey_ = false;
    work_->confirmation.notify_all();
    emit changed();
}

void SelfHostedInstallerController::cancel()
{
    if (!work_ || !busy_) return;
    work_->stop.request_stop();
    work_->confirmation.notify_all();
    awaitingHostKey_ = false;
    emit changed();
}

void SelfHostedInstallerController::finish(const std::shared_ptr<Work>& work)
{
    if (work_ != work) return;
    remoteMayHaveChanged_ = work->result.remoteMayHaveChanged;
    prerequisite_ = QString::fromStdString(work->result.prerequisite);
    stage_ = QStringLiteral("complete");
    error_ = QString::fromLatin1(client::selfHostedInstallErrorCode(work->result.error));
    if (work->stop.stop_requested()) error_ = QStringLiteral("cancelled");
    else if (work->result.succeeded() && work->result.preparedServer) {
        const auto& server = *work->result.preparedServer;
        const auto key = QByteArray(reinterpret_cast<const char*>(server.serverPublicKey.data()), 32).toBase64();
        // This is a public descriptor for importing each device's independently
        // prepared configuration. It contains no VPN or DPoP private material.
        publicServerMetadata_ = QString::fromUtf8(QJsonDocument(QJsonObject{{"version", 1},
            {"deploymentId", QString::fromStdString(server.deploymentId)},
            {"entryCode", QString::fromStdString(server.entryCode)},
            {"controlIpv4", QString::fromStdString(server.controlIpv4)}, {"controlPort", 8462},
            {"serverPublicKey", QString::fromLatin1(key)},
            {"endpointIpv4", QString::fromStdString(server.endpointIpv4)},
            {"endpointPort", static_cast<int>(server.endpointPort)}}).toJson(QJsonDocument::Compact));
        succeeded_ = true;
        error_.clear();
    }
    else if (work->result.succeeded()) {
        stage_ = QStringLiteral("import");
        const bool saved = pool_.persistMutation([&](auto& catalog) {
            return catalog.appendKeys(work->catalog) == client::SelfHostedKeyError::None;
        });
        if (saved) {
            pool_.error_.clear();
            succeeded_ = true;
            importedKeys_ = static_cast<int>(work->result.importedKeys);
            error_.clear();
        } else error_ = QStringLiteral("storage_write_failed");
    }
    if (error_ == QStringLiteral("none")) error_.clear();
    stage_ = QStringLiteral("complete");
    busy_ = false;
    awaitingHostKey_ = false;
    pool_.busy_ = false;
    work_.reset();
    emit pool_.changed();
    emit changed();
}

} // namespace devour::app
