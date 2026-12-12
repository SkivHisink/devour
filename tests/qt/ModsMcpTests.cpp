#include "app/AgentMcp.h"
#include "app/ApplicationController.h"
#include "app/ModManager.h"

#include <QCryptographicHash>
#include <QDirIterator>
#include <QFile>
#include <QFileInfo>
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
#include <iostream>
#include <string>

namespace {

using devour::app::ModManager;

const QJsonObject Manifest{{"schema", 1}, {"name", "Fixture"}, {"version", "1.0.0"},
    {"tools", QJsonObject{{"route_test", "route_smoke"}}}};

QJsonObject mcpManifest()
{
    return {{"schema", 1}, {"name", "MCP fixture"}, {"version", "1.0.0"}, {"provides", "mcp"},
        {"tools", QJsonObject{{"status", "status"}, {"catalog", "catalog"},
            {"exit_check", "exit_check"}, {"open_catalog", "open_catalog"}}}};
}

QJsonObject externalManifest(const QByteArray& payload, const QString& version = QStringLiteral("1.0.0"),
    const QString& fileName = QStringLiteral("fixture.exe"))
{
    const auto sha = QCryptographicHash::hash(payload, QCryptographicHash::Sha256).toHex();
    const QJsonObject asset{{"tag", QStringLiteral("v") + version}, {"asset", fileName},
        {"sha256", QString::fromLatin1(sha)}};
    QJsonObject platforms;
    for (const auto* platform : {"windows-x64", "windows-arm64", "linux-x64", "linux-arm64",
             "macos-x64", "macos-arm64"})
        platforms.insert(QString::fromLatin1(platform), asset);
    return {{"schema", 4}, {"name", "External fixture"}, {"version", version}, {"companion", platforms}};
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
    QByteArray payload;

protected:
    QNetworkReply* createRequest(Operation, const QNetworkRequest& request, QIODevice*) override
    {
        calledUrl = request.url();
        if (calledUrl.host() == QStringLiteral("github.com"))
            return new FixtureReply(request, payload, this);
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
    void preservesPanelsAndUnknownFields();
    void validatesWindowsCompanionAssets();
    void installsPanelsWithoutChangingMcp();
    void readsLegacyCompanionsWithoutLaunching();
    void exchangesPanelEventsWithVerifiedWorker();
    void migratesLegacyExternalRecordWhenUpdated();
    void bridgesStdioToRunningController();
    void installsPublicGitHubMods();
    void installsPublicCompanion();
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

void ModsMcpTests::preservesPanelsAndUnknownFields()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto path = directory.filePath("mods.json");
    const auto record = [](const QString& repository, const QJsonObject& manifest) {
        return QJsonObject{{"repository", repository}, {"revision", QString(40, u'a')}, {"manifest", manifest}};
    };
    auto legacy = externalManifest("legacy");
    legacy.insert("schema", 3);
    const QJsonArray companions{record("owner/legacy", legacy)};
    const QJsonArray panels{record("owner/panel", externalManifest("panel"))};
    const QJsonArray tools{record("owner/mcp", mcpManifest()), record("owner/tool", Manifest)};
    const QJsonObject extra{{"options", QJsonArray{"one", "two"}}, {"enabled", true},
        {"manifest", QJsonObject{{"schema", 2}}}};
    const QJsonObject raw{{"schema", 1}, {"mcpProvider", ""}, {"mods", tools}, {"panels", panels},
        {"companions", companions}, {"futureSettings", extra}, {"futureList", QJsonArray{1, 2}}};
    QFile storage(path);
    QVERIFY(storage.open(QIODevice::WriteOnly));
    QVERIFY(storage.write(QJsonDocument(raw).toJson()) > 0);
    storage.close();

    FixtureGitHub github;
    ModManager mods(path, true, &github);
    QCOMPARE(mods.installed().size(), 4);
    mods.setMcpProvider("owner/mcp", true);
    QCOMPARE(mods.error(), "");
    mods.remove("owner/tool");
    QCOMPARE(mods.error(), "");
    QVERIFY(storage.open(QIODevice::ReadOnly));
    const auto saved = QJsonDocument::fromJson(storage.readAll()).object();
    storage.close();
    QCOMPARE(saved.value("panels").toArray(), panels);
    QCOMPARE(saved.value("companions").toArray(), companions);
    QCOMPARE(saved.value("futureSettings").toObject(), extra);
    QCOMPARE(saved.value("futureList"), raw.value("futureList"));

    ModManager restored(path, true, &github);
    QCOMPARE(restored.installed(), mods.installed());
    QCOMPARE(restored.mcpProvider(), "owner/mcp");
    restored.remove("owner/panel");
    QCOMPARE(restored.error(), "");
    QVERIFY(storage.open(QIODevice::ReadOnly));
    const auto afterRemoval = QJsonDocument::fromJson(storage.readAll()).object();
    QVERIFY(!afterRemoval.contains("panels"));
    QCOMPARE(afterRemoval.value("companions").toArray(), companions);
    QCOMPARE(afterRemoval.value("futureSettings").toObject(), extra);
}

void ModsMcpTests::validatesWindowsCompanionAssets()
{
    for (const int version : {3, 4}) {
        for (const auto& platform : {QStringLiteral("windows-x64"), QStringLiteral("windows-arm64")}) {
            auto manifest = externalManifest("asset");
            manifest.insert("schema", version);
            const auto asset = manifest.value("companion").toObject().value(platform).toObject();
            const auto accepts = [&](const QJsonObject& candidate) {
                manifest.insert("companion", QJsonObject{{platform, candidate}});
                return ModManager::validManifest(manifest);
            };
            QVERIFY(accepts(asset));
            for (const auto* field : {"asset", "tag", "sha256"}) {
                auto incomplete = asset;
                incomplete.remove(field);
                QVERIFY(!accepts(incomplete));
            }
            QVERIFY(!accepts(QJsonObject{{"asset", "fixture.exe"}}));
            auto other = asset;
            other.insert("asset", "fixture.bin");
            QVERIFY(!accepts(other));
            other.insert("asset", "fixture.ExE");
            QVERIFY(accepts(other));
            other.insert("sha256", "too-short");
            QVERIFY(!accepts(other));
        }
    }
}

void ModsMcpTests::installsPanelsWithoutChangingMcp()
{
    const QByteArray payload = "digest-verified fixture bytes";
    const auto companion = externalManifest(payload);
    QVERIFY(ModManager::validManifest(companion));
    auto invalid = companion;
    invalid.insert("command", "example");
    QVERIFY(!ModManager::validManifest(invalid));
    invalid = companion;
    invalid.insert("schema", 1);
    QVERIFY(!ModManager::validManifest(invalid));
    invalid = companion;
    auto assets = invalid.value("companion").toObject();
    auto unsafe = assets.value("windows-x64").toObject();
    unsafe.insert("asset", "../fixture.exe");
    assets.insert("windows-x64", unsafe);
    invalid.insert("companion", assets);
    QVERIFY(!ModManager::validManifest(invalid));

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto storePath = directory.filePath("mods.json");
    FixtureGitHub github;
    ModManager mods(storePath, true, &github);
    github.manifest = mcpManifest();
    mods.install("https://github.com/owner/mcp");
    QTRY_VERIFY(!mods.busy());
    mods.setMcpProvider("owner/mcp", true);
    const auto priorTools = mods.tools();
    QVERIFY(!priorTools.isEmpty());

    github.manifest = companion;
    github.payload = payload;
    mods.install("https://github.com/owner/external");
    QTRY_VERIFY(!mods.busy());
    QVERIFY2(mods.error().isEmpty(), qPrintable(mods.error()));
    QCOMPARE(mods.installed().size(), 2);
    const auto record = mods.installed().back().toMap();
    QVERIFY(record.value("external").toBool());
    if (record.value("canOpenPanel").toBool()) {
        QCOMPARE(github.calledUrl, QUrl("https://github.com/owner/external/releases/download/v1.0.0/fixture.exe"));
        QDirIterator cached(directory.path(), {"fixture.exe"}, QDir::Files, QDirIterator::Subdirectories);
        QVERIFY(cached.hasNext());
        QFile binary(cached.next());
        QVERIFY(binary.open(QIODevice::ReadOnly));
        QCOMPARE(binary.readAll(), payload);
        QVERIFY(!cached.hasNext());

        github.manifest = externalManifest("different verified bytes", "1.1.0");
        mods.install("https://github.com/owner/external");
        QTRY_VERIFY(!mods.busy());
        QCOMPARE(mods.error(), "integrity");
        QCOMPARE(mods.installed().back().toMap(), record);
    }
    QCOMPARE(mods.tools(), priorTools);
    mods.setMcpProvider("owner/external", true);
    QCOMPARE(mods.mcpProvider(), "owner/mcp");

    github.manifest = companion;
    mods.install("https://github.com/owner/other");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "");
    QCOMPARE(mods.installed().size(), 3);

    QFile store(storePath);
    QVERIFY(store.open(QIODevice::ReadOnly));
    const auto json = QJsonDocument::fromJson(store.readAll()).object();
    store.close();
    QCOMPARE(json.value("mods").toArray().size(), 1);
    QCOMPARE(json.value("panels").toArray().size(), 2);
    ModManager restored(storePath, true, &github);
    QCOMPARE(restored.installed(), mods.installed());
    QCOMPARE(restored.tools(), priorTools);
    restored.remove("owner/external");
    QCOMPARE(restored.installed().size(), 2);
    QCOMPARE(restored.tools(), priorTools);
}

void ModsMcpTests::readsLegacyCompanionsWithoutLaunching()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto path = directory.filePath("mods.json");
    FixtureGitHub github;
    github.manifest = externalManifest("legacy");
    github.manifest.insert("schema", 3);
    ModManager mods(path, false, &github);
    mods.install("https://github.com/owner/legacy");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "");
    QCOMPARE(github.calledUrl, QUrl("https://api.github.com/repos/owner/legacy/contents/devour-mod.json"));
    const auto card = mods.installed().front().toMap();
    QVERIFY(card.value("requiresPanelUpdate").toBool());
    QVERIFY(!card.value("canOpenPanel").toBool());
    QVERIFY(!mods.openPanel("owner/legacy"));
    QVERIFY(mods.panel().isEmpty());
    ModManager restored(path, false);
    QCOMPARE(restored.installed(), mods.installed());
}

void ModsMcpTests::exchangesPanelEventsWithVerifiedWorker()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    QFile executable(QCoreApplication::applicationFilePath());
    QVERIFY(executable.open(QIODevice::ReadOnly));
    const auto payload = executable.readAll();
    FixtureGitHub github;
    github.payload = payload;
    const auto path = directory.filePath("mods.json");
    ModManager mods(path, false, &github);
    github.manifest = externalManifest(payload);
    mods.install("https://github.com/owner/panel");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "");
    if (!mods.installed().front().toMap().value("canOpenPanel").toBool())
        QSKIP("No shipped worker platform for this host.");

    QVERIFY(mods.panel().isEmpty());
    QVERIFY(mods.openPanel("owner/panel"));
    if (mods.panel().value("message") == "launch_privileged")
        QSKIP("External panel processes must run from an ordinary user session.");
    QTRY_COMPARE(mods.panel().value("status"), "ready");
    QCOMPARE(mods.panel().value("repository"), "owner/panel");
    QCOMPARE(mods.panel().value("title"), "Fixture panel");
    const auto rowValue = [&](const QString& id) {
        return mods.panel().value("state").toMap().value(id).toMap().value("value").toString();
    };
    const auto output = [&] { return rowValue(QStringLiteral("status")); };
    QCOMPARE(output(), "idle");
    mods.panelEvent("owner/other", "start", {});
    mods.panelEvent("owner/panel", "action_hidden", {});
    mods.panelEvent("owner/panel", "profile", QStringLiteral("invalid"));
    mods.panelEvent("owner/panel", "start", {});
    QTRY_COMPARE(output(), "started");
    mods.panelEvent("owner/panel", "profile", QStringLiteral("alternate"));
    QTRY_COMPARE(output(), "alternate");

    const QString singleLine(4096, u'x');
    const auto multiline = QString(2500, u'a') + u'\n' + QString(2499, u'b');
    mods.panelEvent("owner/panel", "single", singleLine);
    QTRY_COMPARE(rowValue(QStringLiteral("single")), singleLine);
    mods.panelEvent("owner/panel", "single", singleLine + u'x');
    mods.panelEvent("owner/panel", "arguments", multiline);
    QTRY_COMPARE(rowValue(QStringLiteral("arguments")), multiline);
    QCOMPARE(rowValue(QStringLiteral("single")), singleLine);

    github.manifest = externalManifest(payload, QStringLiteral("1.0.0"), QStringLiteral("malformed-worker.exe"));
    mods.install("https://github.com/owner/invalid");
    QTRY_VERIFY(!mods.busy());
    QVERIFY(mods.openPanel("owner/invalid"));
    QTRY_COMPARE(mods.panel().value("status"), "error");
    QCOMPARE(mods.panel().value("message"), "protocol");
    QVERIFY(mods.openPanel("owner/panel"));
    QCOMPARE(mods.panel().value("status"), "ready");
    QCOMPARE(output(), "alternate");

    mods.remove("owner/panel");
    QVERIFY(mods.panel().isEmpty());
    QDirIterator marker(directory.path(), {"panel-closed"}, QDir::Files, QDirIterator::Subdirectories);
    QVERIFY(marker.hasNext());
}

void ModsMcpTests::migratesLegacyExternalRecordWhenUpdated()
{
    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto storagePath = directory.filePath("mods.json");
    const QJsonObject legacyManifest{{"schema", 2}, {"name", "Legacy fixture"},
        {"version", "1.0.0"}, {"provides", "legacy_utility"}};
    const QJsonObject legacyRecord{{"repository", "owner/legacy"}, {"revision", QString(40, u'0')},
        {"manifest", legacyManifest}};
    const QJsonObject raw{{"schema", 1}, {"mods", QJsonArray{}}, {"mcpProvider", ""},
        {"legacyExtension", legacyRecord}};
    QFile storage(storagePath);
    QVERIFY(storage.open(QIODevice::WriteOnly));
    QVERIFY(storage.write(QJsonDocument(raw).toJson()) > 0);
    storage.close();

    FixtureGitHub github;
    ModManager mods(storagePath, true, &github);
    QCOMPARE(mods.installed().size(), 1);
    QVERIFY(mods.installed().front().toMap().value("external").toBool());
    QVERIFY(!mods.installed().front().toMap().value("canOpenPanel").toBool());
    github.payload = "upgraded fixture payload";
    github.manifest = externalManifest(github.payload, "1.1.0");
    mods.install("https://github.com/owner/legacy");
    QTRY_VERIFY(!mods.busy());
    QCOMPARE(mods.error(), "");
    QCOMPARE(mods.installed().size(), 1);
    QCOMPARE(mods.installed().front().toMap().value("version"), "1.1.0");
    QVERIFY(storage.open(QIODevice::ReadOnly));
    const auto current = QJsonDocument::fromJson(storage.readAll()).object();
    QVERIFY(!current.contains("legacyExtension"));
    QCOMPARE(current.value("panels").toArray().size(), 1);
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

void ModsMcpTests::installsPublicCompanion()
{
    const auto repository = qEnvironmentVariable("DEVOUR_TEST_PUBLIC_COMPANION_URL");
    const auto expectedHash = qgetenv("DEVOUR_TEST_PUBLIC_COMPANION_SHA256");
    if (repository.isEmpty() || expectedHash.isEmpty())
        QSKIP("Set the public companion repository and expected executable digest for a live check.");

    QTemporaryDir directory;
    QVERIFY(directory.isValid());
    const auto storagePath = directory.filePath("mods.json");
    ModManager mods(storagePath, true);
    mods.install(repository);
    QTRY_VERIFY_WITH_TIMEOUT(!mods.busy(), 120000);
    QVERIFY2(mods.error().isEmpty(), qPrintable(mods.error()));
    QCOMPARE(mods.installed().size(), 1);
    const auto installed = mods.installed().front().toMap();
    QVERIFY(installed.value("external").toBool());
    QVERIFY(mods.tools().isEmpty());

    QDirIterator cached(directory.filePath("mod-assets"), QDir::Files, QDirIterator::Subdirectories);
    if (installed.value("requiresPanelUpdate").toBool()) {
        QVERIFY(!installed.value("canOpenPanel").toBool());
        QVERIFY(!cached.hasNext());
        return;
    }
    QVERIFY(installed.value("canOpenPanel").toBool());
    QVERIFY(cached.hasNext());
    QFile binary(cached.next());
    QVERIFY(binary.open(QIODevice::ReadOnly));
    QCryptographicHash sha(QCryptographicHash::Sha256);
    QVERIFY(sha.addData(&binary));
    QCOMPARE(sha.result().toHex(), expectedHash);
    QVERIFY(!cached.hasNext());
}

int runPanelFixture()
{
    const auto writeFrame = [](const QByteArray& frame) {
        std::cout << frame.constData() << '\n' << std::flush;
    };
    const auto writeValue = [&writeFrame](const QString& id, const QString& value) {
        writeFrame(QJsonDocument(QJsonObject{{"type", "state"}, {"rows",
            QJsonObject{{id, QJsonObject{{"value", value}}}}}}).toJson(QJsonDocument::Compact));
    };
    writeFrame(R"({"type":"panel","title":"Fixture panel","rows":[{"id":"status","kind":"text","label":""},)"
        R"({"id":"start","kind":"action","label":"Start"},{"id":"action_hidden","kind":"action","label":"Invisible"},)"
        R"({"id":"profile","kind":"select","label":"Profile"},{"id":"single","kind":"input","label":"Input"},)"
        R"({"id":"arguments","kind":"multiline","label":"Arguments"}]})");
    const auto fileName = QFileInfo(QCoreApplication::applicationFilePath()).fileName();
    if (fileName == QStringLiteral("malformed-worker.exe")) {
        writeValue(QStringLiteral("single"), QString(4097, u'x'));
    } else {
        writeFrame(R"({"type":"state","rows":{"status":{"value":"idle"},"action_hidden":{"visible":false},"profile":{"value":"standard","options":[{"value":"standard","label":"Standard"},{"value":"alternate","label":"Alternate"}]}}})");
    }
    for (std::string line; std::getline(std::cin, line);) {
        const auto event = QJsonDocument::fromJson(QByteArray::fromStdString(line)).object();
        const auto id = event.value("id").toString();
        if (id == QStringLiteral("arguments") || id == QStringLiteral("single")) {
            writeValue(id, event.value("value").toString());
            continue;
        }
        QString value;
        if (id == QStringLiteral("start") && event.value("value").isNull()) value = QStringLiteral("started");
        else if (id == QStringLiteral("profile") && event.value("value") == QStringLiteral("alternate"))
            value = QStringLiteral("alternate");
        else return 1;
        writeValue(QStringLiteral("status"), value);
    }
    if (fileName != QStringLiteral("malformed-worker.exe")) {
        QFile marker(QStringLiteral("panel-closed"));
        if (!marker.open(QIODevice::WriteOnly) || marker.write("closed") != 6) return 1;
    }
    return 0;
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    if (args.size() == 3 && args[1] == "--fixture-mcp") return devour::app::runAgentMcp(args[2], "test");
    if (args.size() == 2 && args[1] == "--devour-panel-v1") return runPanelFixture();
    ModsMcpTests tests;
    return QTest::qExec(&tests, argc, argv);
}

#include "ModsMcpTests.moc"
