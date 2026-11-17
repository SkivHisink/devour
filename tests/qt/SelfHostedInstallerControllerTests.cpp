#include "app/KeyPoolController.h"
#include "app/SelfHostedInstallerController.h"
#include "client/SelfHostedKeyCatalogCodec.h"

#include <QElapsedTimer>
#include <QMetaMethod>
#include <QMetaProperty>
#include <QSignalSpy>
#include <QUuid>
#include <QJsonDocument>
#include <QJsonObject>
#include <QtTest>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <stdexcept>
#include <stop_token>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour;
using Protocol = client::SelfHostedInstallProtocol;

const QString ExistingServer = QStringLiteral("11111111-1111-4111-8111-111111111111");
constexpr std::string_view SshPassword = "synthetic-controller-ssh-password";
constexpr std::string_view InstalledPassword = "synthetic-installed-vpn-password";

profile::SecretBytes secret(const std::string_view value)
{
    return profile::SecretBytes(std::vector<std::uint8_t>(value.begin(), value.end()));
}

QString existingLink()
{
    return QStringLiteral("trojan://synthetic-existing-password@old.example:443?sni=old.example#Existing");
}

client::SelfHostedPreparedServer preparedServer(const client::SelfHostedInstallPlan& plan)
{
    client::SelfHostedPreparedServer result{plan.serverId, plan.entryCode, "10.22.0.1", 8462U,
        {}, plan.ipv4, 51820U, plan.enableDefaultIsolation};
    result.serverPublicKey.fill(0x41U);
    return result;
}

std::string installedLink(const client::SelfHostedInstallPlan& plan,
    const client::SelfHostedInstallSelection& selection)
{
    const auto endpoint = QString::fromStdString(plan.ipv4) + QLatin1Char(':') +
        QString::number(selection.port);
    const auto domain = QString::fromStdString(plan.domain);
    switch (selection.protocol) {
    case Protocol::Trojan:
        return (QStringLiteral("trojan://") + QString::fromLatin1(InstalledPassword.data(),
            static_cast<qsizetype>(InstalledPassword.size())) + QLatin1Char('@') + endpoint +
            QStringLiteral("?sni=") + domain + QStringLiteral("#Installed")).toStdString();
    case Protocol::Vmess: {
        const auto object = QStringLiteral(
            "{\"v\":\"2\",\"ps\":\"Installed\",\"add\":\"%1\",\"port\":\"%2\","
            "\"id\":\"7b7dfcf4-3874-4efe-9af5-776a9abef622\",\"aid\":\"0\","
            "\"scy\":\"auto\",\"net\":\"tcp\",\"type\":\"none\",\"host\":\"\","
            "\"path\":\"\",\"tls\":\"tls\",\"sni\":\"%3\"}")
            .arg(QString::fromStdString(plan.ipv4)).arg(selection.port).arg(domain).toUtf8();
        return "vmess://" + object.toBase64().toStdString();
    }
    case Protocol::VlessReality: {
        const auto publicKey = QByteArray(32, 'A').toBase64(
            QByteArray::Base64UrlEncoding | QByteArray::OmitTrailingEquals);
        return (QStringLiteral("vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@") + endpoint +
            QStringLiteral("?security=reality&encryption=none&fp=chrome&pbk=") +
            QString::fromLatin1(publicKey) +
            QStringLiteral("&sid=1234abcd&flow=xtls-rprx-vision&sni=tls.example")).toStdString();
    }
    case Protocol::Shadowsocks2022: {
        auto password = QByteArray(32, 'A').toBase64();
        password.replace("=", "%3D");
        return (QStringLiteral("ss://2022-blake3-aes-256-gcm:") +
            QString::fromLatin1(password) + QLatin1Char('@') + endpoint).toStdString();
    }
    }
    return {};
}

// A reversible in-memory store double; real DPAPI protection is checked by its
// own suite. No credential, installed key, or catalog is written to a file here.
struct MemoryStore {
    std::vector<std::uint8_t> protectedBytes;
    std::vector<std::size_t> savedSizes;
    std::function<void(const client::SelfHostedKeyCatalog&)> beforeWrite;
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
        if (beforeWrite) beforeWrite(catalog);
        if (throwWrites) throw std::runtime_error("synthetic storage failure");
        if (failWrites) return false;
        auto encoded = client::SelfHostedKeyCatalogCodec::encode(catalog);
        if (!encoded.encoded()) return false;
        std::vector<std::uint8_t> next;
        next.reserve(encoded.bytes.size());
        for (const auto byte : encoded.bytes.bytes()) next.push_back(static_cast<std::uint8_t>(byte ^ 0xa5U));
        protectedBytes = std::move(next);
        savedSizes.push_back(catalog.size());
        exists = true;
        return true;
    }
};

enum class InstallMode { Complete, WaitForCancellation, Fail, Throw };

struct RemoteState {
    std::atomic<int> factories{0};
    std::atomic<int> connects{0};
    std::atomic<int> authentications{0};
    std::atomic<int> preflights{0};
    std::atomic<int> installs{0};
    std::atomic<int> closes{0};
    std::atomic<bool> correctTarget{false};
    std::atomic<bool> correctPassword{false};
    std::atomic<bool> passwordClearedBeforePreflight{false};
    std::atomic<bool> sameConnection{true};
    std::atomic<bool> correctBudgets{true};
    std::mutex mutex;
    std::vector<std::string> calls;
    std::string installedServer;
    std::string installedDomain;
    InstallMode mode{InstallMode::Complete};
    bool connected{true};
    bool authenticated{true};
    client::SelfHostedInstallPreflight checks{true, true, true, true, true};

    void record(const std::string_view name)
    {
        const std::lock_guard lock(mutex);
        calls.emplace_back(name);
    }

    std::vector<std::string> callList()
    {
        const std::lock_guard lock(mutex);
        return calls;
    }
};

class FakeRemote final : public client::ISelfHostedInstallRemote {
public:
    explicit FakeRemote(std::shared_ptr<RemoteState> state) : state_(std::move(state)) {}

    client::SelfHostedInstallHost connect(const std::string_view ipv4,
        const std::uint16_t port, const std::stop_token, const std::chrono::seconds budget) override
    {
        ++state_->connects;
        state_->record("connect");
        state_->correctTarget = ipv4 == "203.0.113.10" && port == 2222U;
        checkBudget(budget, false);
        open_ = state_->connected;
        client::SelfHostedInstallHost host;
        host.connected = open_;
        host.fingerprint.fill(0x42U);
        return host;
    }

    bool authenticate(const std::string_view login, const profile::SecretBytes& password,
        const std::stop_token, const std::chrono::seconds budget) override
    {
        ++state_->authentications;
        state_->record("authenticate");
        if (!open_ || state_->connects != 1) state_->sameConnection = false;
        checkBudget(budget, false);
        state_->correctPassword = login == "root" && std::ranges::equal(password.bytes(), SshPassword);
        password_ = &password;
        return state_->authenticated;
    }

    client::SelfHostedInstallPreflight preflight(const client::SelfHostedInstallPlan& plan,
        const std::stop_token, const std::chrono::seconds budget) override
    {
        ++state_->preflights;
        state_->record("preflight");
        if (!open_ || state_->authentications != 1) state_->sameConnection = false;
        checkBudget(budget, false);
        state_->passwordClearedBeforePreflight = password_ && password_->size() == 0U;
        auto result = state_->checks;
        if (plan.mode == client::SelfHostedInstallMode::PreparedWireGuardLan) {
            result.preparedWireGuardReady = true;
            result.preparedServer = preparedServer(plan);
        }
        return result;
    }

    client::SelfHostedInstallReply install(const client::SelfHostedInstallPlan& plan,
        const std::stop_token stop, const std::chrono::seconds budget) override
    {
        state_->record("install");
        if (!open_ || state_->preflights != 1) state_->sameConnection = false;
        checkBudget(budget, true);
        {
            const std::lock_guard lock(state_->mutex);
            state_->installedServer = plan.serverId;
            state_->installedDomain = plan.domain;
        }
        ++state_->installs;
        if (state_->mode == InstallMode::WaitForCancellation) {
            std::mutex mutex;
            std::condition_variable_any changed;
            std::unique_lock lock(mutex);
            changed.wait(lock, stop, [] { return false; });
            return {};
        }
        if (state_->mode == InstallMode::Throw) throw std::runtime_error("synthetic remote failure");
        client::SelfHostedInstallReply reply;
        reply.completed = state_->mode == InstallMode::Complete;
        if (plan.mode == client::SelfHostedInstallMode::PreparedWireGuardLan)
            reply.preparedServer = preparedServer(plan);
        // Reverse the selected protocols so the GUI path also exercises typed
        // matching rather than relying on the order of remote results.
        for (auto it = plan.selections.rbegin(); it != plan.selections.rend(); ++it)
            reply.keys.push_back({it->protocol, secret(installedLink(plan, *it))});
        return reply;
    }

    void close() noexcept override
    {
        ++state_->closes;
        state_->record("close");
        open_ = false;
    }

private:
    void checkBudget(const std::chrono::seconds budget, const bool writing)
    {
        if (budget != (writing ? client::SelfHostedInstallWriteBudget : client::SelfHostedInstallReadBudget))
            state_->correctBudgets = false;
    }

    std::shared_ptr<RemoteState> state_;
    const profile::SecretBytes* password_{nullptr};
    bool open_{false};
};

app::KeyPoolControllerOptions options(const std::shared_ptr<MemoryStore>& store,
    const std::shared_ptr<RemoteState>& remote)
{
    return {.load = [store] { return store->load(); },
        .mutate = [store](const app::KeyPoolMutation& operation) { return store->mutate(operation); },
        .installerRemoteFactory = [remote] {
            ++remote->factories;
            return std::make_unique<FakeRemote>(remote);
        }};
}

QVariantList sortedKeys(const app::KeyPoolController& pool)
{
    auto keys = pool.keys();
    std::sort(keys.begin(), keys.end(), [](const auto& a, const auto& b) {
        return a.toMap().value(QStringLiteral("keyId")).toString() <
            b.toMap().value(QStringLiteral("keyId")).toString();
    });
    return keys;
}

bool startDefaults(app::SelfHostedInstallerController& installer)
{
    return installer.start(QStringLiteral(" 203.0.113.10 "), 2222, QStringLiteral(" root "),
        QString::fromLatin1(SshPassword.data(), static_cast<qsizetype>(SshPassword.size())),
        {}, true, true, false, false);
}

QString publicProperties(const app::SelfHostedInstallerController& installer)
{
    QString values;
    const auto* meta = installer.metaObject();
    for (int index = meta->propertyOffset(); index < meta->propertyCount(); ++index)
        values += meta->property(index).read(&installer).toString() + QLatin1Char('\n');
    return values;
}
} // namespace

class SelfHostedInstallerControllerTests final : public QObject {
    Q_OBJECT
private slots:
    void installerCompletionMergesIntoOtherSessionsLatestCatalog()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        QVERIFY(pool.importKey(existingLink(), ExistingServer));
        const auto original = pool.keys().front().toMap().value(QStringLiteral("keyId")).toString();
        app::KeyPoolController otherSession(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(startDefaults(*installer));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        QVERIFY(otherSession.removeKey(original));
        QVERIFY(otherSession.importKey(existingLink(), ExistingServer, QStringLiteral("Other session")));
        QVERIFY(store->mutate([](auto& catalog) {
            return catalog.advanceRevision() && catalog.advanceRevision();
        }).catalog);
        installer->confirmHostKey(true);
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QVERIFY(installer->succeeded());
        QCOMPARE(pool.keys().size(), 3);
        bool retainedOther = false;
        for (const auto& value : pool.keys()) {
            const auto key = value.toMap();
            QVERIFY(key.value(QStringLiteral("keyId")).toString() != original);
            retainedOther = retainedOther || key.value(QStringLiteral("label")).toString() ==
                QStringLiteral("Other session");
        }
        QVERIFY(retainedOther);
        const auto persisted = store->load();
        QVERIFY(persisted.catalog.has_value());
        QCOMPARE(persisted.catalog->revision(), std::uint64_t(2U));
        QCOMPARE(persisted.catalog->size(), std::size_t(3U));
    }

    void preparedModeReturnsPublicDescriptorWithoutImportingSharedKeys()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        QVERIFY(pool.available());
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        const auto saves = store->saveCalls;
        QVERIFY(installer->startPreparedWireGuard(QStringLiteral("203.0.113.10"), 2222,
            QStringLiteral("root"), QString::fromLatin1(SshPassword.data(),
                static_cast<qsizetype>(SshPassword.size())), false));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        QCOMPARE(remote->authentications.load(), 0);
        installer->confirmHostKey(true);
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QVERIFY(installer->succeeded());
        QVERIFY(installer->preparedWireGuardMode());
        QVERIFY(installer->remoteMayHaveChanged());
        QCOMPARE(installer->importedKeys(), 0);
        QCOMPARE(store->saveCalls, saves);
        QCOMPARE(pool.keys().size(), 0);
        const auto metadata = QJsonDocument::fromJson(installer->publicServerMetadata().toUtf8()).object();
        QCOMPARE(metadata.size(), 8);
        QCOMPARE(metadata.value("controlPort").toInt(), 8462);
        QCOMPARE(metadata.value("entryCode").toString(), QStringLiteral("own"));
        QCOMPARE(metadata.value("endpointIpv4").toString(), QStringLiteral("203.0.113.10"));
        QVERIFY(!installer->publicServerMetadata().contains(QString::fromLatin1(SshPassword.data(),
            static_cast<qsizetype>(SshPassword.size()))));
        QVERIFY(!installer->publicServerMetadata().contains(QStringLiteral("private"), Qt::CaseInsensitive));
        installer->reset();
        QVERIFY(installer->publicServerMetadata().isEmpty());
    }
    void firstUseConfirmsSameConnectionAndPublishesAllKeysAfterProtectedSave()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        std::vector<int> visibleCounts;
        app::KeyPoolController pool(options(store, remote));
        QVERIFY(pool.available());
        QVERIFY(pool.importKey(existingLink(), ExistingServer));
        const auto oldKeys = sortedKeys(pool);
        const auto savesBefore = store->saveCalls;
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        bool saveSawOldCatalog = false;
        bool saveSawBusyPool = false;
        std::size_t savedKeyCount = 0U;
        store->beforeWrite = [&](const auto& catalog) {
            saveSawOldCatalog = sortedKeys(pool) == oldKeys;
            saveSawBusyPool = pool.busy();
            savedKeyCount = catalog.size();
        };
        connect(&pool, &app::KeyPoolController::changed, &pool,
            [&] { visibleCounts.push_back(static_cast<int>(pool.keys().size())); });
        QSignalSpy changed(installer, &app::SelfHostedInstallerController::changed);
        QVERIFY(startDefaults(*installer));
        QVERIFY(installer->busy() && pool.busy());
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        QCOMPARE(installer->stage(), QStringLiteral("host_verification"));
        QCOMPARE(installer->target(), QStringLiteral("203.0.113.10:2222"));
        QCOMPARE(installer->fingerprint(), QStringLiteral("SHA256:") +
            QString::fromLatin1(QByteArray(32, 'B').toBase64(QByteArray::OmitTrailingEquals)));
        QCOMPARE(remote->connects.load(), 1);
        QCOMPARE(remote->authentications.load(), 0);
        QCOMPARE(remote->preflights.load(), 0);
        QCOMPARE(remote->installs.load(), 0);
        QCOMPARE(store->saveCalls, savesBefore);
        QVERIFY(sortedKeys(pool) == oldKeys);
        installer->confirmHostKey(true);
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QVERIFY(!pool.busy());
        QVERIFY(installer->succeeded());
        QVERIFY(installer->error().isEmpty());
        QVERIFY(installer->remoteMayHaveChanged());
        QCOMPARE(installer->importedKeys(), 2);
        QCOMPARE(pool.keys().size(), 3);
        QCOMPARE(store->saveCalls, savesBefore + 1);
        QCOMPARE(savedKeyCount, std::size_t(3U));
        QVERIFY(saveSawOldCatalog && saveSawBusyPool);
        QVERIFY(std::ranges::all_of(visibleCounts, [](const int count) { return count == 1 || count == 3; }));
        QVERIFY(remote->correctTarget && remote->correctPassword && remote->sameConnection);
        QVERIFY(remote->passwordClearedBeforePreflight && remote->correctBudgets);
        QCOMPARE(remote->factories.load(), 1);
        QCOMPARE(remote->closes.load(), 1);
        QVERIFY(remote->callList() == std::vector<std::string>({"connect", "authenticate", "preflight", "install", "close"}));
        QVERIFY(!changed.isEmpty());
        QString newServer;
        QStringList newProtocols;
        for (const auto& value : pool.keys()) {
            const auto key = value.toMap();
            if (key.value(QStringLiteral("serverId")).toString() == ExistingServer) continue;
            if (newServer.isEmpty()) newServer = key.value(QStringLiteral("serverId")).toString();
            QCOMPARE(key.value(QStringLiteral("serverId")).toString(), newServer);
            newProtocols.push_back(key.value(QStringLiteral("protocol")).toString());
        }
        QVERIFY(!newServer.isEmpty() && newServer != ExistingServer);
        newProtocols.sort();
        QVERIFY(newProtocols == QStringList({QStringLiteral("shadowsocks"), QStringLiteral("xray_client")}));
        const auto persisted = store->load();
        QVERIFY(persisted.catalog.has_value());
        for (const auto& key : persisted.catalog->keys()) {
            QVERIFY(persisted.catalog->prepareConnection(key.keyId,
                {client::ConnectionSourceKind::SelfHosted, key.serverId}).has_value());
            QVERIFY(!persisted.catalog->prepareConnection(key.keyId,
                {client::ConnectionSourceKind::Operator, "operator-exit"}).has_value());
        }
        app::KeyPoolController reopened(options(store, remote));
        QVERIFY(reopened.available());
        QVERIFY(sortedKeys(reopened) == sortedKeys(pool));
    }

    void tlsProtocolsUseCanonicalDomain_data()
    {
        QTest::addColumn<bool>("vmess");
        QTest::newRow("trojan-tls") << false;
        QTest::newRow("vmess-tls") << true;
    }

    void tlsProtocolsUseCanonicalDomain()
    {
        QFETCH(bool, vmess);
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(installer->start(QStringLiteral("203.0.113.10"), 2222, QStringLiteral("root"),
            QString::fromLatin1(SshPassword.data(), static_cast<qsizetype>(SshPassword.size())),
            QStringLiteral(" TLS.EXAMPLE "), false, false, vmess, !vmess));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        installer->confirmHostKey(true);
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QVERIFY(installer->succeeded());
        QCOMPARE(installer->importedKeys(), 1);
        QCOMPARE(pool.keys().size(), 1);
        QCOMPARE(pool.keys().front().toMap().value(QStringLiteral("protocol")).toString(),
            vmess ? QStringLiteral("vmess") : QStringLiteral("trojan"));
        const std::lock_guard lock(remote->mutex);
        QCOMPARE(remote->installedDomain, std::string("tls.example"));
    }

    void declinedHostKeyNeverAuthenticatesOrWrites()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(startDefaults(*installer));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        installer->confirmHostKey(false);
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QVERIFY(!installer->succeeded() && !installer->remoteMayHaveChanged());
        QCOMPARE(installer->error(), QStringLiteral("host_key_mismatch"));
        QCOMPARE(installer->importedKeys(), 0);
        QVERIFY(pool.keys().isEmpty());
        QCOMPARE(store->saveCalls, 0);
        QCOMPARE(remote->authentications.load(), 0);
        QCOMPARE(remote->installs.load(), 0);
        QCOMPARE(remote->closes.load(), 1);
        QVERIFY(!pool.busy());
    }

    void cancellationAtHostKeyPromptFinishesQuicklyWithoutCredentials()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(startDefaults(*installer));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        QElapsedTimer elapsed;
        elapsed.start();
        installer->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 2000);
        QVERIFY(elapsed.elapsed() < 2000);
        QVERIFY(!installer->awaitingHostKey() && !installer->succeeded());
        QVERIFY(!installer->remoteMayHaveChanged());
        QCOMPARE(installer->error(), QStringLiteral("cancelled"));
        QCOMPARE(remote->authentications.load(), 0);
        QCOMPARE(remote->installs.load(), 0);
        QCOMPARE(remote->closes.load(), 1);
        QCOMPARE(store->saveCalls, 0);
        QVERIFY(!pool.busy());
        installer->reset();
        QVERIFY(installer->fingerprint().isEmpty() && installer->target().isEmpty());
        QVERIFY(installer->stage().isEmpty() && installer->error().isEmpty());
    }

    void cancellationAfterRemoteWritesWarnsAndPreservesCatalog()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        remote->mode = InstallMode::WaitForCancellation;
        app::KeyPoolController pool(options(store, remote));
        QVERIFY(pool.importKey(existingLink(), ExistingServer));
        const auto before = sortedKeys(pool);
        const auto protectedBefore = store->protectedBytes;
        const auto savesBefore = store->saveCalls;
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(startDefaults(*installer));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        installer->confirmHostKey(true);
        QTRY_COMPARE_WITH_TIMEOUT(remote->installs.load(), 1, 5000);
        QElapsedTimer elapsed;
        elapsed.start();
        installer->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 2000);
        QVERIFY(elapsed.elapsed() < 2000);
        QCOMPARE(installer->error(), QStringLiteral("cancelled"));
        QVERIFY(installer->remoteMayHaveChanged());
        QVERIFY(!installer->succeeded() && !pool.busy());
        QCOMPARE(installer->importedKeys(), 0);
        QVERIFY(sortedKeys(pool) == before);
        QVERIFY(store->protectedBytes == protectedBefore);
        QCOMPARE(store->saveCalls, savesBefore);
        QCOMPARE(remote->closes.load(), 1);
    }

    void failedProtectedSaveKeepsOldPoolAndReportsRemoteChanges_data()
    {
        QTest::addColumn<bool>("throws");
        QTest::newRow("save-refused") << false;
        QTest::newRow("save-exception") << true;
    }

    void failedProtectedSaveKeepsOldPoolAndReportsRemoteChanges()
    {
        QFETCH(bool, throws);
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        QVERIFY(pool.importKey(existingLink(), ExistingServer));
        const auto before = sortedKeys(pool);
        const auto protectedBefore = store->protectedBytes;
        const auto savesBefore = store->saveCalls;
        store->throwWrites = throws;
        store->failWrites = !throws;
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(startDefaults(*installer));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        installer->confirmHostKey(true);
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QCOMPARE(installer->error(), QStringLiteral("storage_write_failed"));
        QVERIFY(installer->remoteMayHaveChanged());
        QVERIFY(!installer->succeeded() && !pool.busy());
        QCOMPARE(installer->importedKeys(), 0);
        QCOMPARE(store->saveCalls, savesBefore + 1);
        QVERIFY(sortedKeys(pool) == before);
        QVERIFY(store->protectedBytes == protectedBefore);
        app::KeyPoolController reopened(options(store, remote));
        QVERIFY(sortedKeys(reopened) == before);
    }

    void remoteFailureReportsWhetherWritesCouldHaveStarted_data()
    {
        QTest::addColumn<int>("failure");
        QTest::addColumn<QString>("expected");
        QTest::addColumn<bool>("remoteChanged");
        QTest::newRow("connect") << 0 << QStringLiteral("connection_failed") << false;
        QTest::newRow("authenticate") << 1 << QStringLiteral("authentication_failed") << false;
        QTest::newRow("preflight") << 2 << QStringLiteral("preflight_rejected") << false;
        QTest::newRow("install-incomplete") << 3 << QStringLiteral("installation_failed") << true;
        QTest::newRow("install-exception") << 4 << QStringLiteral("internal_failure") << true;
    }

    void remoteFailureReportsWhetherWritesCouldHaveStarted()
    {
        QFETCH(int, failure);
        QFETCH(QString, expected);
        QFETCH(bool, remoteChanged);
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        if (failure == 0) remote->connected = false;
        if (failure == 1) remote->authenticated = false;
        if (failure == 2) remote->checks.cleanTarget = false;
        if (failure == 3) remote->mode = InstallMode::Fail;
        if (failure == 4) remote->mode = InstallMode::Throw;
        app::KeyPoolController pool(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(startDefaults(*installer));
        if (failure != 0) {
            QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
            installer->confirmHostKey(true);
        }
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QCOMPARE(installer->error(), expected);
        QCOMPARE(installer->remoteMayHaveChanged(), remoteChanged);
        QVERIFY(!installer->succeeded() && !pool.busy());
        QVERIFY(pool.keys().isEmpty());
        QCOMPARE(store->saveCalls, 0);
        QCOMPARE(remote->closes.load(), 1);
    }

    void activeConnectionAndInvalidTlsPlanNeverCreateRemote()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        pool.setConnectionActive(true);
        QVERIFY(!startDefaults(*installer));
        QCOMPARE(installer->error(), QStringLiteral("pool_unavailable"));
        QVERIFY(!installer->busy() && !pool.busy());
        QCOMPARE(remote->factories.load(), 0);
        pool.setConnectionActive(false);
        for (const bool vmess : {false, true}) {
            QVERIFY(!installer->start(QStringLiteral("203.0.113.10"), 2222, QStringLiteral("root"),
                QString::fromLatin1(SshPassword.data(), static_cast<qsizetype>(SshPassword.size())),
                {}, false, false, vmess, !vmess));
            QCOMPARE(installer->error(), QStringLiteral("invalid_request"));
            QCOMPARE(remote->factories.load(), 0);
        }
        QCOMPARE(store->saveCalls, 0);
    }

    void nearlyFullCatalogRefusesBeforeAnyRemoteChange()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        const auto link = existingLink().toStdString();
        QVERIFY(store->mutate([&](auto& catalog) {
            for (std::size_t index = 0; index + 1U < client::MaximumSelfHostedKeys; ++index) {
                if (catalog.importKey(ExistingServer.toStdString(),
                        QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString(), link) !=
                    client::SelfHostedKeyError::None) return false;
            }
            return true;
        }).catalog);
        const int savesBefore = store->saveCalls;
        app::KeyPoolController pool(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        // Two protocols cannot fit into one free slot: no SSH, no server write.
        QVERIFY(!startDefaults(*installer));
        QCOMPARE(installer->error(), QStringLiteral("catalog_conflict"));
        QVERIFY(!installer->busy() && !pool.busy());
        QCOMPARE(remote->factories.load(), 0);
        QCOMPARE(store->saveCalls, savesBefore);
        QCOMPARE(pool.keys().size(), int(client::MaximumSelfHostedKeys - 1U));
        // Another session frees a slot: the fresh load, not this controller's
        // stale snapshot, decides, so two protocols fit again.
        QVERIFY(store->mutate([](auto& catalog) {
            const auto keys = catalog.keys();
            return !keys.empty() && catalog.removeKey(keys.front().keyId);
        }).catalog);
        QVERIFY(startDefaults(*installer));
        QVERIFY(installer->busy());
        installer->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
    }

    void installingBlocksPoolMutationsAndDuplicateStart()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        app::KeyPoolController pool(options(store, remote));
        QVERIFY(pool.importKey(existingLink(), ExistingServer));
        const auto before = sortedKeys(pool);
        const auto key = before.front().toMap().value(QStringLiteral("keyId")).toString();
        const auto savesBefore = store->saveCalls;
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        QVERIFY(startDefaults(*installer));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        QVERIFY(!startDefaults(*installer));
        QVERIFY(installer->awaitingHostKey());
        QVERIFY(!pool.importKey(existingLink()));
        QVERIFY(!pool.renameKey(key, QStringLiteral("Blocked")));
        QVERIFY(!pool.renameServer(ExistingServer, QStringLiteral("Blocked")));
        QVERIFY(!pool.removeKey(key));
        QVERIFY(!pool.removeServer(ExistingServer));
        QSignalSpy stageFailed(&pool, &app::KeyPoolController::stageFailed);
        pool.stageForConnection(key);
        QCOMPARE(stageFailed.count(), 1);
        QVERIFY(sortedKeys(pool) == before);
        QCOMPARE(store->saveCalls, savesBefore);
        QCOMPARE(remote->factories.load(), 1);
        installer->reset();
        QVERIFY(installer->busy() && installer->awaitingHostKey());
        installer->cancel();
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 2000);
        QVERIFY(pool.renameKey(key, QStringLiteral("Allowed after cancellation")));
        QVERIFY(!pool.busy());
    }

    void qmlSignalsAndPropertiesExposeMetadataOnly()
    {
        auto store = std::make_shared<MemoryStore>();
        auto remote = std::make_shared<RemoteState>();
        QStringList snapshots;
        app::KeyPoolController pool(options(store, remote));
        auto* installer = qobject_cast<app::SelfHostedInstallerController*>(pool.installer());
        QVERIFY(installer);
        const auto* meta = installer->metaObject();
        for (int index = meta->methodOffset(); index < meta->methodCount(); ++index) {
            const auto method = meta->method(index);
            if (method.methodType() == QMetaMethod::Signal) QCOMPARE(method.parameterCount(), 0);
        }
        for (int index = meta->propertyOffset(); index < meta->propertyCount(); ++index) {
            const auto name = QByteArray(meta->property(index).name()).toLower();
            QVERIFY(!name.contains("password") && !name.contains("credential") && !name.contains("sharelink"));
        }
        connect(installer, &app::SelfHostedInstallerController::changed, installer,
            [&] { snapshots.push_back(publicProperties(*installer)); });
        QSignalSpy changed(installer, &app::SelfHostedInstallerController::changed);
        QVERIFY(installer->start(QStringLiteral("203.0.113.10"), 2222, QStringLiteral("root"),
            QString::fromLatin1(SshPassword.data(), static_cast<qsizetype>(SshPassword.size())),
            QStringLiteral("tls.example"), false, false, false, true));
        QTRY_VERIFY_WITH_TIMEOUT(installer->awaitingHostKey(), 5000);
        installer->confirmHostKey(true);
        QTRY_VERIFY_WITH_TIMEOUT(!installer->busy(), 5000);
        QVERIFY(installer->succeeded());
        QVERIFY(!changed.isEmpty() && !snapshots.isEmpty());
        for (const auto& arguments : changed) QVERIFY(arguments.isEmpty());
        const auto sshPassword = QString::fromLatin1(SshPassword.data(), static_cast<qsizetype>(SshPassword.size()));
        const auto vpnPassword = QString::fromLatin1(InstalledPassword.data(), static_cast<qsizetype>(InstalledPassword.size()));
        for (const auto& values : snapshots) {
            QVERIFY(!values.contains(sshPassword));
            QVERIFY(!values.contains(vpnPassword));
            QVERIFY(!values.contains(QStringLiteral("trojan://")));
        }
        for (const auto& value : pool.keys()) {
            for (const auto& field : value.toMap()) {
                QVERIFY(!field.toString().contains(sshPassword));
                QVERIFY(!field.toString().contains(vpnPassword));
            }
        }
    }
};

QTEST_GUILESS_MAIN(SelfHostedInstallerControllerTests)
#include "SelfHostedInstallerControllerTests.moc"
