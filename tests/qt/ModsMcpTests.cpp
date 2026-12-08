#include "app/AgentMcp.h"
#include "app/ApplicationController.h"
#include "app/ModManager.h"

#include <QCryptographicHash>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkReply>
#include <QProcess>
#include <QSignalSpy>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QUuid>

#include <cstring>

namespace {

using devour::app::ModManager;

const QJsonObject Manifest{{"schema", 1}, {"name", "Fixture"}, {"version", "1.0.0"},
    {"tools", QJsonObject{{"route_test", "route_smoke"}}}};

QJsonObject mcpManifest()
{
    QFile file(QStringLiteral(DEVOUR_MCP_MOD_MANIFEST));
    if (!file.open(QIODevice::ReadOnly)) return {};
    return QJsonDocument::fromJson(file.readAll()).object();
}

QString toolNamed(const QJsonArray& tools, const QString& suffix)
{
    for (const auto& value : tools) {
        const auto name = value.toObject().value("name").toString();
        if (name.endsWith(suffix)) return name;
    }
    return {};
}

class FixtureReply final : public QNetworkReply {
public:
    FixtureReply(const QNetworkRequest& request, QByteArray body, QObject* parent)
        : QNetworkReply(parent), body_(std::move(body))
    {
        setRequest(request);
        setUrl(request.url());
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, 200);
        open(ReadOnly);
        QTimer::singleShot(0, this, [this] {
            setFinished(true);
            emit readyRead();
            emit finished();
        });
    }

    qint64 bytesAvailable() const override { return body_.size() + QNetworkReply::bytesAvailable(); }
    void abort() override {}

protected:
    qint64 readData(char* data, qint64 maxSize) override
    {
        const auto count = qMin(maxSize, body_.size());
        if (count == 0) return -1;
        std::memcpy(data, body_.constData(), static_cast<size_t>(count));
        body_.remove(0, count);
        return count;
    }

private:
    QByteArray body_;
};

class FixtureGitHub final : public QNetworkAccessManager {
public:
    QUrl calledUrl;
    bool corrupt{false};
    QJsonObject manifest{Manifest};

protected:
    QNetworkReply* createRequest(Operation, const QNetworkRequest& request, QIODevice*) override
    {
        calledUrl = request.url();
        const auto bytes = QJsonDocument(manifest).toJson(QJsonDocument::Compact);
        const auto blob = QByteArrayLiteral("blob ") + QByteArray::number(bytes.size()) + '\0' + bytes;
        const auto sha = corrupt ? QByteArray(40, 'b') :
            QCryptographicHash::hash(blob, QCryptographicHash::Sha1).toHex();
        const QJsonObject data{{"type", "file"}, {"path", "devour-mod.json"}, {"encoding", "base64"},
            {"sha", QString::fromLatin1(sha)}, {"content", QString::fromLatin1(bytes.toBase64())},
            {"size", bytes.size()}};
        return new FixtureReply(request, QJsonDocument(data).toJson(), this);
    }
};

class ModsMcpTests final : public QObject {
    Q_OBJECT
private slots:
    void validatesAndKeepsLastGoodInstall();
    void installsZapretWithoutChangingMcp();
    void bridgesStdioToRunningController();
    void installsPublicGitHubMods();
};

void ModsMcpTests::validatesAndKeepsLastGoodInstall()
{
    QCOMPARE(ModManager::repositoryName(" https://GitHub.com/Owner/Repo.git/ "), "owner/repo");
    for (const auto* url : {"http://github.com/a/b", "https://github.com.evil.test/a/b",
            "https://user@github.com/a/b", "https://github.com/a/b/tree/main", "https://github.com/a/.."}) {
        QVERIFY(ModManager::repositoryName(QString::fromLatin1(url)).isEmpty());
    }
    auto invalid = Manifest;
    invalid.insert("exec", "test");
    QVERIFY(!ModManager::validManifest(invalid));
    invalid = Manifest;
    invalid.insert("tools", QJsonObject{{"command", "exec"}});
    QVERIFY(!ModManager::validManifest(invalid));
    invalid = Manifest;
    invalid.insert("provides", "mcp-v2");
    QVERIFY(!ModManager::validManifest(invalid));
    invalid = Manifest;
    invalid.insert("tools", QJsonObject{{"status\n", "status"}});
    QVERIFY(!ModManager::validManifest(invalid));
    QVERIFY(ModManager::validManifest(mcpManifest()));

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto path = directory.filePath("mods.json");
    FixtureGitHub github;
    ModManager mods(path, true, &github);
    mods.install("https://github.com/Owner/Repo");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "");
    QCOMPARE(github.calledUrl, QUrl("https://api.github.com/repos/owner/repo/contents/devour-mod.json"));
    QCOMPARE(mods.installed().size(), 1);
    QCOMPARE(mods.tools().size(), 0);

    mods.setMcpProvider("owner/repo", true);
    QVERIFY(mods.mcpProvider().isEmpty());
    github.manifest = mcpManifest();
    mods.install("https://github.com/owner/mcp");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "");
    QCOMPARE(mods.tools().size(), 0);
    mods.setMcpProvider("owner/mcp", true);
    QCOMPARE(mods.tools().size(), 5);
    const auto modTool = toolNamed(mods.tools(), "_route_test");
    QCOMPARE(mods.operation(modTool), "route_smoke");
    QCOMPARE(mods.operation("devour_route_smoke"), "");

    github.corrupt = true;
    mods.install("https://github.com/owner/repo");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "manifest");
    QCOMPARE(mods.operation(modTool), "route_smoke");
    ModManager restored(path, true);
    QCOMPARE(restored.installed(), mods.installed());
    QCOMPARE(restored.operation(modTool), "route_smoke");
    restored.remove("owner/mcp");
    QCOMPARE(restored.tools().size(), 0);
    QVERIFY(restored.mcpProvider().isEmpty());
    mods.setMcpProvider("owner/mcp", false);
    QCOMPARE(mods.error(), "storage");
    ModManager afterRemoval(path, true);
    QCOMPARE(afterRemoval.installed().size(), 1);
    QVERIFY(afterRemoval.mcpProvider().isEmpty());
}

void ModsMcpTests::installsZapretWithoutChangingMcp()
{
    QFile manifestFile(QStringLiteral(DEVOUR_ZAPRET_MOD_MANIFEST));
    QVERIFY(manifestFile.open(QIODevice::ReadOnly));
    const auto zapret = QJsonDocument::fromJson(manifestFile.readAll()).object();
    QVERIFY(ModManager::validManifest(zapret));
    auto invalid = zapret;
    invalid.insert("command", "example");
    QVERIFY(!ModManager::validManifest(invalid));
    invalid = zapret;
    invalid.insert("schema", 1);
    QVERIFY(!ModManager::validManifest(invalid));
    invalid = zapret;
    invalid.insert("tools", Manifest.value("tools"));
    QVERIFY(!ModManager::validManifest(invalid));

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto storePath = directory.filePath("mods.json");
    FixtureGitHub github;
    ModManager mods(storePath, true, &github);
    QVERIFY(!mods.zapretModInstalled());
    github.manifest = mcpManifest();
    mods.install("https://github.com/owner/mcp");
    QTRY_VERIFY(!mods.busy());
    mods.setMcpProvider("owner/mcp", true);
    const auto priorTools = mods.tools();
    QVERIFY(!priorTools.isEmpty());

    github.manifest = zapret;
    mods.install("https://github.com/owner/zapret");
    QTRY_VERIFY(!mods.busy());
    QVERIFY2(mods.error().isEmpty(), qPrintable(mods.error()));
    QVERIFY(mods.zapretModInstalled());
    QCOMPARE(mods.installed().size(), 2);
    QVERIFY(mods.installed().back().toMap().value("providesZapret").toBool());
    QCOMPARE(mods.tools(), priorTools);
    mods.setMcpProvider("owner/zapret", true);
    QCOMPARE(mods.mcpProvider(), "owner/mcp");

    mods.install("https://github.com/owner/other-zapret");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "zapret_already_installed");
    QCOMPARE(mods.installed().size(), 2);

    QFile store(storePath);
    QVERIFY(store.open(QIODevice::ReadOnly));
    const auto json = QJsonDocument::fromJson(store.readAll()).object();
    store.close();
    QCOMPARE(json.value("mods").toArray().size(), 1);
    QCOMPARE(json.value("zapretMod").toObject().value("manifest").toObject(), zapret);
    ModManager restored(storePath, true, &github);
    QVERIFY(restored.zapretModInstalled());
    QCOMPARE(restored.tools(), priorTools);
    restored.remove("owner/zapret");
    QVERIFY(!restored.zapretModInstalled());
    QCOMPARE(restored.tools(), priorTools);
}

void ModsMcpTests::bridgesStdioToRunningController()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    FixtureGitHub github;
    ModManager mods(directory.filePath("mods.json"), true, &github);
    mods.install("https://github.com/owner/repo");
    QTRY_VERIFY(!mods.busy());
    github.manifest = mcpManifest();
    mods.install("https://github.com/owner/mcp");
    QTRY_VERIFY(!mods.busy());
    devour::app::ApplicationController controller;
    const auto scope = QUuid::createUuid().toString(QUuid::Id128);
    devour::app::AgentMcp bridge(scope, mods, controller);
    QVERIFY(bridge.isListening());

    QSignalSpy opened(&mods, &ModManager::openCatalogRequested);
    QProcess process;
    process.start(QCoreApplication::applicationFilePath(), {QStringLiteral("--fixture-mcp"), scope});
    QVERIFY(process.waitForStarted());
    const auto send = [&](const QByteArray& request) {
        const auto line = request + '\n';
        QCOMPARE(process.write(line), line.size());
    };
    const auto receive = [&] {
        return QJsonDocument::fromJson(process.readLine()).object();
    };

    send(R"({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})");
    QTRY_VERIFY(process.canReadLine());
    QCOMPARE(receive().value("error").toObject().value("code").toInt(), -32001);

    mods.setMcpProvider("owner/mcp", true);
    send(R"({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})");
    QTRY_VERIFY(process.canReadLine());
    QCOMPARE(receive().value("result").toObject().value("protocolVersion").toString(), "2025-11-25");
    send(R"({"jsonrpc":"2.0","method":"notifications/initialized"})");
    send(R"({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{}}})");
    QTRY_VERIFY(process.canReadLine());
    const auto tools = receive().value("result").toObject().value("tools").toArray();
    QCOMPARE(tools.size(), 5);
    const auto modTool = toolNamed(tools, "_route_test").toUtf8();
    const auto openTool = toolNamed(tools, "_open_catalog").toUtf8();
    QVERIFY(!modTool.isEmpty() && !openTool.isEmpty());
    send(R"({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":")" + modTool + R"("}})");
    QTRY_VERIFY(process.canReadLine());
    const auto route = receive().value("result").toObject().value("structuredContent").toObject();
    QCOMPARE(route.value("active_entry_listed").toString(), "not_applicable");

    send(R"({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":")" + openTool + R"(","arguments":{}}})");
    QTRY_VERIFY(process.canReadLine());
    QVERIFY(receive().value("result").toObject().value("structuredContent").toObject().value("opened").toBool());
    QCOMPARE(opened.count(), 1);
    send(R"({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":")" + openTool
        + R"(","arguments":{"unexpected":true}}})");
    QTRY_VERIFY(process.canReadLine());
    QCOMPARE(receive().value("error").toObject().value("code").toInt(), -32602);
    QCOMPARE(opened.count(), 1);
#ifdef _WIN32
    // Queue the next requests before consuming replies so the child opens
    // successive named pipes without waiting for the test runner to wake up.
    constexpr int FirstBurstId = 100;
    constexpr int BurstSize = 32;
    QByteArray burst;
    for (int id = FirstBurstId; id < FirstBurstId + BurstSize; ++id) {
        burst += R"({"jsonrpc":"2.0","method":"tools/list","id":)" + QByteArray::number(id) + "}\n";
    }
    QCOMPARE(process.write(burst), burst.size());
    for (int id = FirstBurstId; id < FirstBurstId + BurstSize; ++id) {
        QTRY_VERIFY(process.canReadLine());
        const auto line = process.readLine();
        const auto response = QJsonDocument::fromJson(line).object();
        QVERIFY2(response.value("id").toInt() == id &&
            response.value("result").toObject().value("tools").toArray().size() == 5, line.constData());
    }
#endif
    mods.remove("owner/mcp");
    send(R"({"jsonrpc":"2.0","id":7,"method":"tools/list"})");
    QTRY_VERIFY(process.canReadLine());
    QCOMPARE(receive().value("error").toObject().value("code").toInt(), -32001);
    process.closeWriteChannel();
    QVERIFY(process.waitForFinished());
    QCOMPARE(process.exitCode(), 0);
}

void ModsMcpTests::installsPublicGitHubMods()
{
    const auto toolsUrl = qEnvironmentVariable("DEVOUR_TEST_PUBLIC_TOOL_MOD_URL");
    const auto mcpUrl = qEnvironmentVariable("DEVOUR_TEST_PUBLIC_MCP_MOD_URL");
    if (toolsUrl.isEmpty()) QSKIP("Set DEVOUR_TEST_PUBLIC_TOOL_MOD_URL for the live GitHub check.");

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    ModManager mods(directory.filePath("mods.json"), true);
    mods.install(toolsUrl);
    QTRY_VERIFY_WITH_TIMEOUT(!mods.busy(), 17000);
    QVERIFY2(mods.error().isEmpty(), qPrintable(mods.error()));
    QCOMPARE(mods.installed().size(), 1);
    QCOMPARE(mods.installed().front().toMap().value("providesMcp").toBool(), false);
    QVERIFY(mods.tools().isEmpty());

    if (mcpUrl.isEmpty()) return;
    mods.install(mcpUrl);
    QTRY_VERIFY_WITH_TIMEOUT(!mods.busy(), 17000);
    QVERIFY2(mods.error().isEmpty(), qPrintable(mods.error()));
    QCOMPARE(mods.installed().size(), 2);
    const auto provider = ModManager::repositoryName(mcpUrl);
    mods.setMcpProvider(provider, true);
    QCOMPARE(mods.mcpProvider(), provider);
    QVERIFY(!toolNamed(mods.tools(), "_open_catalog").isEmpty());
    QVERIFY(!toolNamed(mods.tools(), "_check_route").isEmpty());
    mods.remove(provider);
    QVERIFY(mods.tools().isEmpty());
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() == 3 && args[1] == "--fixture-mcp") return devour::app::runAgentMcp(args[2], "test");
    ModsMcpTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "ModsMcpTests.moc"
