#include "client/Libssh2SelfHostedInstallRemote.h"

#include <QFile>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QtTest>

#include <deque>
#include <memory>
#include <stop_token>
#include <string>
#include <vector>

class Libssh2SelfHostedInstallRemoteTests : public QObject {
    Q_OBJECT
private slots:
    void defaultResourceIsEmbedded();
    void scriptGeneratedArtifacts();
    void sameConnectionAndPasswordOnlyInAuthentication();
    void requiresAuthenticationAndAcceptedPreflight();
    void preflightIsBoundToExactPlanAndConnection();
    void domainIsCanonicalizedBeforeRemoteExecution();
    void installIsNeverRetriedAfterFailure();
    void rejectsUnboundedMalformedAndUnexpectedReplies_data();
    void rejectsUnboundedMalformedAndUnexpectedReplies();
    void cancellationAndZeroBudgetNeverExecute();
    void invalidPlanNeverEntersShell();
    void absentBundleDoesNotRunRemoteCommands();
    void failedAuthenticationCannotRunCommands();
    void preparedWireGuardUsesReadOnlyPreflightAndPublicStdinBundle();
    void preparedWireGuardMissingPrerequisiteAndMetadataMutationFailClosed();
};

#ifndef Q_MOC_RUN
namespace {
using namespace devour;
using namespace devour::client;
constexpr auto Budget = std::chrono::seconds{1};
constexpr std::string_view Password = "synthetic-ssh-password-$(not-a-command)";

SelfHostedInstallPlan plan()
{
    SelfHostedInstallPlan result;
    result.serverId = "11111111-1111-4111-8111-111111111111";
    result.ipv4 = "192.0.2.51";
    result.login = "root";
    result.selections = {
        {SelfHostedInstallProtocol::VlessReality, "22222222-2222-4222-8222-222222222222", 443U},
        {SelfHostedInstallProtocol::Shadowsocks2022, "33333333-3333-4333-8333-333333333333", 8388U}};
    return result;
}

profile::SecretBytes password()
{
    return profile::SecretBytes(std::vector<std::uint8_t>(Password.begin(), Password.end()));
}

QByteArray preflightReply(const bool accepted = true)
{
    return QJsonDocument(QJsonObject{{"schema", 1}, {"supportedPlatform", accepted},
        {"administrativeAccess", true}, {"cleanTarget", true}, {"portsAvailable", true},
        {"approvedBundleAvailable", true}}).toJson(QJsonDocument::Compact);
}

QByteArray installReply()
{
    const QJsonArray keys{
        QJsonObject{{"protocol", 3}, {"shareLink", "vless://synthetic-result"}},
        QJsonObject{{"protocol", 4}, {"shareLink", "ss://synthetic-result"}}};
    return QJsonDocument(QJsonObject{{"schema", 1}, {"completed", true},
        {"keys", keys}})
        .toJson(QJsonDocument::Compact);
}

QJsonDocument commandPlan(const QByteArray& command)
{
    const QByteArray marker("' install ");
    const auto start = command.indexOf(marker);
    if (start < 0) return {};
    const auto encoded = command.mid(start + marker.size()).split('\n').front();
    return QJsonDocument::fromJson(QByteArray::fromBase64(encoded));
}

class FakeSession final : public ISelfHostedInstallSshSession {
public:
    int connects{0};
    int authentications{0};
    int closes{0};
    bool connectionSucceeds{true};
    bool authenticationSucceeds{true};
    bool passwordMatched{false};
    std::vector<QByteArray> commands;
    std::vector<QByteArray> inputs;
    std::deque<SelfHostedSshCommandReply> replies;

    SelfHostedInstallHost connect(std::string_view, std::uint16_t,
        const std::stop_token stop, std::chrono::seconds) override
    {
        ++connects;
        SelfHostedInstallHost result;
        result.connected = connectionSucceeds && !stop.stop_requested();
        result.fingerprint.fill(42U);
        return result;
    }
    bool authenticate(std::string_view login, const profile::SecretBytes& supplied,
        std::stop_token, std::chrono::seconds) override
    {
        ++authentications;
        const auto bytes = supplied.bytes();
        passwordMatched = login == "root" && std::string_view(
            reinterpret_cast<const char*>(bytes.data()), bytes.size()) == Password;
        return authenticationSucceeds;
    }
    SelfHostedSshCommandReply execute(const QByteArray& command,
        std::stop_token, std::chrono::seconds) override
    {
        commands.push_back(command);
        if (replies.empty()) return {};
        auto result = std::move(replies.front());
        replies.pop_front();
        return result;
    }
    SelfHostedSshCommandReply executeWithInput(const QByteArray& command, const QByteArray& input,
        std::stop_token stop, std::chrono::seconds budget) override
    { inputs.push_back(input); return execute(command, stop, budget); }
    void close() noexcept override { ++closes; }
};

struct Fixture {
    FakeSession* fake;
    Libssh2SelfHostedInstallRemote remote;
    Fixture()
        : Fixture(std::make_unique<FakeSession>())
    {
    }
    explicit Fixture(std::unique_ptr<FakeSession> session)
        : fake(session.get()), remote(std::move(session), QByteArray("print('embedded fixture')\n"))
    {
    }
    bool authenticate()
    {
        const auto selected = plan();
        const auto host = remote.connect(selected.ipv4, selected.sshPort, {}, Budget);
        return host.connected && remote.authenticate(selected.login, password(), {}, Budget);
    }
    void queue(QByteArray bytes)
    {
        fake->replies.push_back({true, 0, std::move(bytes)});
    }
    bool ready()
    {
        if (!authenticate()) return false;
        queue(preflightReply());
        const auto checks = remote.preflight(plan(), {}, Budget);
        return checks.supportedPlatform && checks.administrativeAccess && checks.cleanTarget &&
            checks.portsAvailable && checks.approvedBundleAvailable;
    }
};
}
#endif

void Libssh2SelfHostedInstallRemoteTests::defaultResourceIsEmbedded()
    {
        QFile source(QStringLiteral(":/devour/self-hosted/install-xray.py"));
        QVERIFY2(source.open(QIODevice::ReadOnly), "Embedded self-hosted installer is missing");
        QVERIFY(source.size() > 0 && source.size() <= 80 * 1024);
        const auto bytes = source.readAll();
        QVERIFY(bytes.contains("XRAY_VERSION = \"26.10.21\""));
        QVERIFY(bytes.contains("0eec3ed4163c273d8c8bf821f7d219e257921cf584aa3fb970715e458e631978"));
        QVERIFY(bytes.contains("d1304946c486d98e6b886e9b931eaaaebb23835b30e217638037b7f2721d4e9c"));
        QFile prepared(QStringLiteral(":/devour/self-hosted/enable-wireguard-lan.py"));
        QVERIFY(prepared.open(QIODevice::ReadOnly));
        QVERIFY(prepared.size() > 0 && prepared.size() <= 80 * 1024);
        QFile bundle(QStringLiteral(":/devour/self-hosted/local-network-bundle.json.gz"));
        QVERIFY(bundle.open(QIODevice::ReadOnly));
        QVERIFY(bundle.size() > 0 && bundle.size() <= 2 * 1024 * 1024);
    }

void Libssh2SelfHostedInstallRemoteTests::scriptGeneratedArtifacts()
    {
        const auto path = qEnvironmentVariable("DEVOUR_SELF_HOSTED_SCRIPT_FIXTURE");
        if (path.isEmpty()) QSKIP("Synthetic Python-generated installer fixture not supplied");
        QFile fixtureFile(path);
        QVERIFY2(fixtureFile.open(QIODevice::ReadOnly), "Cannot open synthetic installer fixture");
        QVERIFY(fixtureFile.size() <= MaximumSelfHostedInstallerReplyBytes);
        auto selected = plan();
        selected.ipv4 = "192.0.2.10";
        selected.domain = "vpn.example";
        selected.selections.push_back({SelfHostedInstallProtocol::Vmess,
            "44444444-4444-4444-8444-444444444444", 8443U});
        selected.selections.push_back({SelfHostedInstallProtocol::Trojan,
            "55555555-5555-4555-8555-555555555555", 9443U});
        Fixture fixture;
        fixture.queue(preflightReply());
        fixture.queue(fixtureFile.readAll());
        SelfHostedSshFingerprint trusted{};
        trusted.fill(42U);
        SelfHostedInstallRequest request;
        request.plan = selected;
        request.trustedHostKey = trusted;
        request.password = password();
        SelfHostedKeyCatalog catalog;
        const auto result = runSelfHostedInstall(std::move(request), catalog, fixture.remote);
        QVERIFY2(result.succeeded(), selfHostedInstallErrorCode(result.error).data());
        QCOMPARE(result.importedKeys, std::size_t(4));
        QCOMPARE(catalog.size(), std::size_t(4));
        QCOMPARE(fixture.fake->connects, 1);
        QCOMPARE(fixture.fake->authentications, 1);
    }

void Libssh2SelfHostedInstallRemoteTests::sameConnectionAndPasswordOnlyInAuthentication()
    {
        Fixture fixture;
        QVERIFY(fixture.ready());
        fixture.queue(installReply());
        const auto result = fixture.remote.install(plan(), {}, Budget);
        QVERIFY(result.completed);
        QCOMPARE(result.keys.size(), std::size_t(2));
        QCOMPARE(fixture.fake->connects, 1);
        QCOMPARE(fixture.fake->authentications, 1);
        QVERIFY(fixture.fake->passwordMatched);
        QCOMPARE(fixture.fake->commands.size(), std::size_t(2));
        const auto& preflight = fixture.fake->commands.front();
        QVERIFY(!preflight.contains("apt-get -o"));
        QVERIFY(!preflight.contains("python3"));
        QVERIFY(!preflight.contains("install "));
        const auto& install = fixture.fake->commands.back();
        QVERIFY(install.contains("apt-get -o"));
        QVERIFY(install.contains("python3 -c"));
        QVERIFY(install.contains(" install "));
        for (const auto& command : fixture.fake->commands) {
            QVERIFY(!command.contains(QByteArray(Password.data(), static_cast<qsizetype>(Password.size()))));
        }
        const auto document = commandPlan(install);
        QCOMPARE(document.object().size(), 5); // Existing strict Xray schema.
        QCOMPARE(document.object().value("ipv4").toString(), QStringLiteral("192.0.2.51"));
        QCOMPARE(document.object().value("selections").toArray().size(), 2);
    }

void Libssh2SelfHostedInstallRemoteTests::requiresAuthenticationAndAcceptedPreflight()
    {
        Fixture fixture;
        QVERIFY(!fixture.remote.preflight(plan(), {}, Budget).supportedPlatform);
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
        QVERIFY(fixture.fake->commands.empty());
        QVERIFY(fixture.authenticate());
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
        fixture.queue(preflightReply(false));
        QVERIFY(!fixture.remote.preflight(plan(), {}, Budget).supportedPlatform);
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
        QCOMPARE(fixture.fake->commands.size(), std::size_t(1));
    }

void Libssh2SelfHostedInstallRemoteTests::preflightIsBoundToExactPlanAndConnection()
    {
        Fixture fixture;
        QVERIFY(fixture.ready());
        auto changed = plan();
        changed.selections[0].port = 444U;
        QVERIFY(!fixture.remote.install(changed, {}, Budget).completed);
        changed = plan();
        changed.ipv4 = "192.0.2.52";
        QVERIFY(!fixture.remote.preflight(changed, {}, Budget).supportedPlatform);
        fixture.remote.close();
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
        QCOMPARE(fixture.fake->commands.size(), std::size_t(1));
    }

void Libssh2SelfHostedInstallRemoteTests::domainIsCanonicalizedBeforeRemoteExecution()
    {
        Fixture fixture;
        QVERIFY(fixture.authenticate());
        auto selected = plan();
        selected.domain = "VPN.Example";
        fixture.queue(preflightReply());
        QVERIFY(fixture.remote.preflight(selected, {}, Budget).supportedPlatform);
        fixture.queue(installReply());
        QVERIFY(fixture.remote.install(selected, {}, Budget).completed);
        const auto& command = fixture.fake->commands.back();
        const auto document = commandPlan(command);
        QCOMPARE(document.object().value("domain").toString(), QStringLiteral("vpn.example"));
    }

void Libssh2SelfHostedInstallRemoteTests::installIsNeverRetriedAfterFailure()
    {
        Fixture fixture;
        QVERIFY(fixture.ready());
        fixture.queue(R"({"schema":1,"completed":false,"changed":true,"error":"health_failed"})");
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
        QCOMPARE(fixture.fake->commands.size(), std::size_t(2));
        QCOMPARE(fixture.fake->connects, 1);
    }

void Libssh2SelfHostedInstallRemoteTests::rejectsUnboundedMalformedAndUnexpectedReplies_data()
    {
        QTest::addColumn<QByteArray>("reply");
        QTest::newRow("oversize") << QByteArray(MaximumSelfHostedInstallerReplyBytes + 1, 'x');
        QTest::newRow("raw-log") << QByteArray("unexpected raw log\n") + installReply();
        QTest::newRow("wrong-schema") << QByteArray(R"({"schema":2,"completed":true,"keys":[]})");
        QTest::newRow("fractional-schema") << QByteArray(R"({"schema":1.5,"completed":true,"keys":[]})");
        QTest::newRow("no-schema") << QByteArray(R"({"completed":true,"keys":[]})");
        QTest::newRow("not-json") << QByteArray("raw secret-like result");
        QTest::newRow("missing-key") << QByteArray(R"({"schema":1,"completed":true,"keys":[{"protocol":3,"shareLink":"vless://fixture"}]})");
        QTest::newRow("duplicate") << QByteArray(R"({"schema":1,"completed":true,"keys":[{"protocol":3,"shareLink":"vless://a"},{"protocol":3,"shareLink":"vless://b"}]})");
        QTest::newRow("unselected") << QByteArray(R"({"schema":1,"completed":true,"keys":[{"protocol":1,"shareLink":"vmess://a"},{"protocol":4,"shareLink":"ss://b"}]})");
        QTest::newRow("newline") << QByteArray(R"({"schema":1,"completed":true,"keys":[{"protocol":3,"shareLink":"vless://a\nlog"},{"protocol":4,"shareLink":"ss://b"}]})");
    }

void Libssh2SelfHostedInstallRemoteTests::rejectsUnboundedMalformedAndUnexpectedReplies()
    {
        QFETCH(QByteArray, reply);
        Fixture fixture;
        QVERIFY(fixture.ready());
        fixture.queue(reply);
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
    }

void Libssh2SelfHostedInstallRemoteTests::cancellationAndZeroBudgetNeverExecute()
    {
        Fixture fixture;
        std::stop_source cancelled;
        cancelled.request_stop();
        QVERIFY(!fixture.remote.connect(plan().ipv4, 22U, cancelled.get_token(), Budget).connected);
        QCOMPARE(fixture.fake->connects, 0);
        QVERIFY(fixture.ready());
        QVERIFY(!fixture.remote.install(plan(), cancelled.get_token(), Budget).completed);
        QVERIFY(!fixture.remote.install(plan(), {}, std::chrono::seconds::zero()).completed);
        QCOMPARE(fixture.fake->commands.size(), std::size_t(1));
    }

void Libssh2SelfHostedInstallRemoteTests::invalidPlanNeverEntersShell()
    {
        Fixture fixture;
        QVERIFY(fixture.authenticate());
        auto selected = plan();
        selected.domain = "example.com';touch injected";
        QVERIFY(!fixture.remote.preflight(selected, {}, Budget).supportedPlatform);
        selected = plan();
        selected.selections[0].port = selected.sshPort;
        QVERIFY(!fixture.remote.preflight(selected, {}, Budget).supportedPlatform);
        QVERIFY(fixture.fake->commands.empty());
    }

void Libssh2SelfHostedInstallRemoteTests::absentBundleDoesNotRunRemoteCommands()
    {
        auto session = std::make_unique<FakeSession>();
        const auto* fake = session.get();
        Libssh2SelfHostedInstallRemote remote(std::move(session), {});
        QVERIFY(remote.connect(plan().ipv4, 22U, {}, Budget).connected);
        QVERIFY(remote.authenticate("root", password(), {}, Budget));
        QVERIFY(!remote.preflight(plan(), {}, Budget).approvedBundleAvailable);
        QVERIFY(fake->commands.empty());
    }

void Libssh2SelfHostedInstallRemoteTests::failedAuthenticationCannotRunCommands()
    {
        Fixture fixture;
        fixture.fake->authenticationSucceeds = false;
        QVERIFY(!fixture.authenticate());
        QVERIFY(!fixture.remote.preflight(plan(), {}, Budget).supportedPlatform);
        QVERIFY(!fixture.remote.install(plan(), {}, Budget).completed);
        QVERIFY(fixture.fake->commands.empty());
    }

void Libssh2SelfHostedInstallRemoteTests::preparedWireGuardUsesReadOnlyPreflightAndPublicStdinBundle()
{
    auto selected = plan();
    selected.mode = SelfHostedInstallMode::PreparedWireGuardLan;
    selected.selections.clear();
    const QJsonObject server{{"deploymentId", QString::fromStdString(selected.serverId)},
        {"entryCode", "own"}, {"controlIpv4", "10.22.0.1"}, {"controlPort", 8462},
        {"serverPublicKey", QString::fromLatin1(QByteArray(32, 'A').toBase64())},
        {"endpointIpv4", QString::fromStdString(selected.ipv4)}, {"endpointPort", 51820},
        {"isolationEnabled", false}};
    auto session = std::make_unique<FakeSession>();
    auto* fake = session.get();
    Libssh2SelfHostedInstallRemote remote(std::move(session), {}, QByteArray("# prepared fixture"),
        QByteArray("public-bundle-fixture"));
    QVERIFY(remote.connect(selected.ipv4, selected.sshPort, {}, Budget).connected);
    QVERIFY(remote.authenticate(selected.login, password(), {}, Budget));
    auto checks = QJsonDocument::fromJson(preflightReply()).object();
    checks.insert("preparedWireGuardReady", true);
    checks.insert("server", server);
    fake->replies.push_back({true, 0, QJsonDocument(checks).toJson(QJsonDocument::Compact)});
    QVERIFY(remote.preflight(selected, {}, Budget).preparedWireGuardReady);
    QCOMPARE(fake->inputs.size(), std::size_t(1));
    QCOMPARE(fake->inputs.front(), QByteArray("public-bundle-fixture"));
    fake->replies.push_back({true, 0, QJsonDocument(QJsonObject{{"schema", 1}, {"completed", true},
        {"server", server}}).toJson(QJsonDocument::Compact)});
    const auto reply = remote.install(selected, {}, Budget);
    QVERIFY(reply.completed && reply.preparedServer.has_value() && reply.keys.empty());
    QCOMPARE(fake->inputs.size(), std::size_t(2));
    QCOMPARE(fake->inputs.front(), QByteArray("public-bundle-fixture"));
    QCOMPARE(fake->inputs.back(), QByteArray("public-bundle-fixture"));
    QCOMPARE(fake->commands.size(), std::size_t(2));
    QVERIFY(fake->commands.front().contains(" preflight "));
    QVERIFY(fake->commands.back().contains(" install "));
    const auto boundPlan = commandPlan(fake->commands.back()).object();
    QCOMPARE(boundPlan.value("mode").toString(), QStringLiteral("prepared_wireguard_lan"));
    QCOMPARE(boundPlan.value("deploymentId").toString(), QString::fromStdString(selected.serverId));
    QCOMPARE(boundPlan.value("expectedServer").toObject(), server);
    for (const auto& command : fake->commands) {
        QVERIFY(!command.contains("apt-get"));
        QVERIFY(!command.contains("pip "));
        QVERIFY(!command.contains("curl"));
        QVERIFY(!command.contains("public-bundle-fixture"));
        QVERIFY(!command.contains(QByteArray(Password.data(), static_cast<qsizetype>(Password.size()))));
    }
    QVERIFY(!remote.install(selected, {}, Budget).completed);
}

void Libssh2SelfHostedInstallRemoteTests::preparedWireGuardMissingPrerequisiteAndMetadataMutationFailClosed()
{
    auto selected = plan();
    selected.mode = SelfHostedInstallMode::PreparedWireGuardLan;
    selected.selections.clear();
    auto session = std::make_unique<FakeSession>();
    auto* fake = session.get();
    Libssh2SelfHostedInstallRemote remote(std::move(session), {}, QByteArray("# fixture"), QByteArray("bundle"));
    QVERIFY(remote.connect(selected.ipv4, selected.sshPort, {}, Budget).connected);
    QVERIFY(remote.authenticate(selected.login, password(), {}, Budget));
    fake->replies.push_back({true, 0, QByteArray(R"({"schema":1,"prerequisite":"cryptography"})")});
    const auto failure = remote.preflight(selected, {}, Budget);
    QCOMPARE(failure.prerequisite, std::string("cryptography"));
    QVERIFY(!failure.preparedWireGuardReady);
    QVERIFY(!remote.install(selected, {}, Budget).completed);
    QCOMPARE(fake->inputs.size(), std::size_t(1));
    fake->replies.push_back({true, 0, QByteArray(R"({"schema":1,"prerequisite":"raw remote text"})")});
    QVERIFY(remote.preflight(selected, {}, Budget).prerequisite.empty());
    QCOMPARE(fake->commands.size(), std::size_t(2));
}
QTEST_GUILESS_MAIN(Libssh2SelfHostedInstallRemoteTests)
#include "Libssh2SelfHostedInstallRemoteTests.moc"
