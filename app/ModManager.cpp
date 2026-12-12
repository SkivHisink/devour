#include "app/ModManager.h"

#include "app/ModPanelSession.h"

#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLockFile>
#include <QNetworkCookieJar>
#include <QNetworkCookie>
#include <QNetworkReply>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <memory>

#ifdef Q_OS_WIN
#include <windows.h>
#elif defined(Q_OS_UNIX)
#include <unistd.h>
#endif

namespace devour::app {
namespace {

constexpr qint64 ManifestLimit = 8192;
constexpr qint64 ResponseLimit = 16384;
constexpr qint64 StoreLimit = 256 * 1024;
constexpr qint64 CompanionLimit = 100 * 1024 * 1024;
constexpr int ModLimit = 32;
constexpr int PanelSchema = 4;

const QJsonObject Operations{
    {"catalog", "List entry points, exit points and saved server groups visible in Devour."},
    {"exit_check", "Check whether Devour has exit alternatives and report the list source and plan restrictions."},
    {"open_catalog", "Open the server directory in the running Devour window."},
    {"route_smoke", "Check whether the active route is consistent with the server directory."},
    {"status", "Read the connection and profile state of the running Devour window."},
};

bool providesMcp(const QJsonObject& manifest)
{
    return manifest.value("schema") == 1 && manifest.value("provides") == QStringLiteral("mcp");
}

QString companionPlatform()
{
#if defined(Q_PROCESSOR_X86_64)
    const auto architecture = QStringLiteral("x64");
#elif defined(Q_PROCESSOR_ARM_64)
    const auto architecture = QStringLiteral("arm64");
#else
    return {};
#endif
#if (defined(Q_PROCESSOR_X86_64) || defined(Q_PROCESSOR_ARM_64)) && defined(Q_OS_WIN)
    return QStringLiteral("windows-") + architecture;
#elif (defined(Q_PROCESSOR_X86_64) || defined(Q_PROCESSOR_ARM_64)) && defined(Q_OS_MACOS)
    return QStringLiteral("macos-") + architecture;
#elif (defined(Q_PROCESSOR_X86_64) || defined(Q_PROCESSOR_ARM_64)) && defined(Q_OS_LINUX) && !defined(Q_OS_ANDROID)
    return QStringLiteral("linux-") + architecture;
#else
    return {};
#endif
}

QJsonObject companionAsset(const QJsonObject& manifest)
{
    return manifest.value("companion").toObject().value(companionPlatform()).toObject();
}

bool validCompanion(const QJsonObject& manifest)
{
    const auto assets = manifest.value("companion").toObject();
    if (manifest.size() != 4 || assets.isEmpty() || assets.size() > 6) return false;
    static const QRegularExpression platform(QStringLiteral(R"(\A(windows|linux|macos)-(x64|arm64)\z)"));
    static const QRegularExpression assetName(QStringLiteral(R"(\A[A-Za-z0-9][A-Za-z0-9_.-]{0,95}\z)"));
    static const QRegularExpression digest(QStringLiteral(R"(\A[0-9a-f]{64}\z)"));
    const auto tag = QStringLiteral("v") + manifest.value("version").toString();
    for (auto item = assets.constBegin(); item != assets.constEnd(); ++item) {
        const auto asset = item.value().toObject();
        const auto name = asset.value("asset").toString();
        if (!platform.match(item.key()).hasMatch() || asset.size() != 3 || asset.value("tag") != tag ||
            !assetName.match(name).hasMatch() || name.contains(QStringLiteral("..")) || name.endsWith(u'.') ||
            (item.key().startsWith(QStringLiteral("windows-")) && !name.endsWith(QStringLiteral(".exe"), Qt::CaseInsensitive)) ||
            !digest.match(asset.value("sha256").toString()).hasMatch())
            return false;
    }
    return true;
}

bool trustedAssetHost(const QUrl& url)
{
    return url.scheme() == QStringLiteral("https") && url.userInfo().isEmpty() && url.port() == -1 &&
        (url.host() == QStringLiteral("github.com") || url.host() == QStringLiteral("release-assets.githubusercontent.com") ||
            url.host() == QStringLiteral("objects.githubusercontent.com"));
}

bool userPrivileges()
{
#ifdef Q_OS_WIN
    HANDLE token{};
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD length{};
    const bool success = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &length);
    CloseHandle(token);
    return success && !elevation.TokenIsElevated;
#elif defined(Q_OS_UNIX)
    return geteuid() != 0;
#else
    return false;
#endif
}

bool matchesCompanion(const QString& path, const QJsonObject& asset)
{
    const QFileInfo metadata(path);
    if (!metadata.isFile() || metadata.isSymLink() || metadata.size() <= 0 ||
        metadata.size() > CompanionLimit) return false;
    QFile file(path);
    QCryptographicHash hash(QCryptographicHash::Sha256);
    return file.open(QIODevice::ReadOnly) && hash.addData(&file) &&
        hash.result().toHex() == asset.value("sha256").toString().toLatin1();
}

struct CompanionDownload {
    explicit CompanionDownload(const QString& destination) : file(destination) {}
    QSaveFile file;
    QCryptographicHash hash{QCryptographicHash::Sha256};
    qint64 size = 0;
    bool failed = false;

    void read(QNetworkReply* reply)
    {
        const auto bytes = reply->readAll();
        if (failed || bytes.isEmpty()) return;
        if (bytes.size() > CompanionLimit - size || file.write(bytes) != bytes.size()) {
            failed = true;
            reply->abort();
            return;
        }
        size += bytes.size();
        hash.addData(bytes);
    }
};

bool hasMcpProvider(const QJsonArray& mods, const QString& repository)
{
    return !repository.isEmpty() && std::ranges::any_of(mods, [&](const QJsonValue& value) {
        const auto record = value.toObject();
        return record.value("repository") == repository && providesMcp(record.value("manifest").toObject());
    });
}

bool exposesTools(const QJsonObject& record, const QString& provider)
{
    const auto manifest = record.value("manifest").toObject();
    return manifest.value("schema") == 1 && (!providesMcp(manifest) || record.value("repository") == provider);
}

class NoCookies final : public QNetworkCookieJar {
    QList<QNetworkCookie> cookiesForUrl(const QUrl&) const override { return {}; }
    bool setCookiesFromUrl(const QList<QNetworkCookie>&, const QUrl&) override { return false; }
};

QString modToolName(const QString& repository, const QString& name)
{
    const auto suffix = QCryptographicHash::hash(repository.toUtf8(), QCryptographicHash::Sha256)
                            .toHex().left(16);
    return QStringLiteral("mod_%1_%2").arg(QString::fromLatin1(suffix), name);
}

QJsonObject toolInfo(const QString& name, const QString& operation)
{
    return {{"name", name}, {"description", Operations.value(operation)},
        {"inputSchema", QJsonObject{{"type", "object"}, {"additionalProperties", false}}},
        {"annotations", QJsonObject{{"readOnlyHint", operation != QStringLiteral("open_catalog")},
            {"destructiveHint", false}, {"idempotentHint", true}, {"openWorldHint", false}}}};
}

} // namespace

ModManager::ModManager(QString storagePath, const bool agentAvailable, QNetworkAccessManager* network)
    : storagePath_(std::move(storagePath)), agentAvailable_(agentAvailable),
      downloads_(network ? *network : network_)
{
    network_.setCookieJar(new NoCookies);
    QFile file(storagePath_);
    if (!file.exists()) return;
    if (!file.open(QIODevice::ReadOnly) || file.size() > StoreLimit) {
        storeReadable_ = false;
        error_ = QStringLiteral("storage");
        return;
    }
    const auto bytes = file.read(StoreLimit + 1);
    storageDigest_ = QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
    const auto root = QJsonDocument::fromJson(bytes).object();
    auto records = root.value("mods").toArray();
    const auto companions = root.value("companions");
    for (const auto& value : companions.toArray()) records.append(value);
    const auto panels = root.value("panels");
    for (const auto& value : panels.toArray()) records.append(value);
    const auto provider = root.value("mcpProvider");
    const bool legacy = provider.isUndefined() && root.value("agent").isBool();
    for (auto field = root.constBegin(); field != root.constEnd(); ++field) {
        const auto key = field.key();
        if (key == "schema" || key == "mods" || key == "companions" || key == "panels" ||
            key == "mcpProvider" || (legacy && key == "agent")) continue;
        // Older releases stored a schema-2 descriptor in a separate field.
        const auto record = field.value().toObject();
        if (record.value("manifest").toObject().value("schema") == 2 &&
            record.contains("repository") && record.contains("revision"))
            records.append(record);
        else
            preservedStoreFields_.insert(key, field.value());
    }
    QSet<QString> repositories;
    storeReadable_ = root.value("schema") == 1 && root.value("mods").isArray() &&
        (legacy || provider.isString()) && (companions.isUndefined() || companions.isArray()) &&
        (panels.isUndefined() || panels.isArray()) && records.size() <= ModLimit;
    for (const auto& value : records) {
        const auto record = value.toObject();
        const auto name = record.value("repository").toString();
        const auto manifest = record.value("manifest").toObject();
        if (name.isEmpty() || repositoryName(QStringLiteral("https://github.com/") + name) != name ||
            repositories.contains(name) || !validManifest(manifest) ||
            !QRegularExpression(QStringLiteral("^[0-9a-f]{40}$")).match(record.value("revision").toString()).hasMatch()) {
            storeReadable_ = false;
            break;
        }
        repositories.insert(name);
    }
    if (!storeReadable_) {
        error_ = QStringLiteral("storage");
        return;
    }
    mods_ = records;
    if (hasMcpProvider(mods_, provider.toString())) mcpProvider_ = provider.toString();
}

ModManager::~ModManager()
{
    for (auto* session : std::as_const(panelSessions_)) session->closeInput();
    for (auto* session : std::as_const(panelSessions_)) session->shutdown();
}

QString ModManager::repositoryName(const QString& url)
{
    static const QRegularExpression pattern(
        QStringLiteral(R"(^https://github\.com/([a-z0-9][a-z0-9-]{0,38})/([a-z0-9_.-]{1,100})/?$)"),
        QRegularExpression::CaseInsensitiveOption);
    const auto match = pattern.match(url.trimmed());
    if (!match.hasMatch()) return {};
    QString repo = match.captured(2).toLower();
    if (repo.endsWith(QStringLiteral(".git"))) repo.chop(4);
    if (repo.isEmpty() || repo == "." || repo == "..") return {};
    return match.captured(1).toLower() + '/' + repo;
}

bool ModManager::validManifest(const QJsonObject& manifest)
{
    const auto name = manifest.value("name").toString();
    const auto version = manifest.value("version").toString();
    const auto tools = manifest.value("tools").toObject();
    static const QRegularExpression versionPattern(QStringLiteral(R"(\A[0-9]{1,9}\.[0-9]{1,9}\.[0-9]{1,9}\z)"));
    static const QRegularExpression toolPattern(QStringLiteral(R"(\A[a-z][a-z0-9_]{0,31}\z)"));
    static const QRegularExpression controls(QStringLiteral(R"([\p{Cc}\p{Cf}])"));
    if (name.trimmed().isEmpty() || name.toUcs4().size() > 80 || controls.match(name).hasMatch() ||
        !versionPattern.match(version).hasMatch()) return false;
    if (manifest.value("schema") == 3 || manifest.value("schema") == PanelSchema) return validCompanion(manifest);
    if (manifest.value("schema") == 2) {
        static const QRegularExpression legacyProvider(QStringLiteral(R"(\A[a-z][a-z0-9_-]{0,31}\z)"));
        return manifest.size() == 4 && legacyProvider.match(manifest.value("provides").toString()).hasMatch();
    }
    if (manifest.size() != (providesMcp(manifest) ? 5 : 4) || manifest.value("schema") != 1 ||
        tools.isEmpty() || tools.size() > 8) return false;
    for (auto item = tools.constBegin(); item != tools.constEnd(); ++item) {
        if (!toolPattern.match(item.key()).hasMatch() || !Operations.contains(item.value().toString()))
            return false;
    }
    return true;
}

QVariantList ModManager::installed() const
{
    QVariantList result;
    for (const auto& value : mods_) {
        const auto record = value.toObject();
        const auto manifest = record.value("manifest").toObject();
        result.append(QVariantMap{{"repository", record.value("repository").toString()},
            {"revision", record.value("revision").toString()}, {"name", manifest.value("name").toString()},
            {"version", manifest.value("version").toString()}, {"providesMcp", providesMcp(manifest)},
            {"external", manifest.value("schema") != 1}, {"requiresPanelUpdate", manifest.value("schema") == 3},
            {"canOpenPanel", manifest.value("schema") == PanelSchema && !companionAsset(manifest).isEmpty()},
            {"toolCount", manifest.value("tools").toObject().size()}});
    }
    return result;
}

QVariantMap ModManager::panel() const
{
    if (activePanel_.isEmpty()) return {};

    QVariantMap result{{"status", QStringLiteral("error")}, {"message", panelError_}};
    if (const auto* session = panelSessions_.value(activePanel_)) result = session->snapshot();
    result.insert(QStringLiteral("repository"), activePanel_);
    return result;
}

QJsonArray ModManager::tools() const
{
    QJsonArray result;
    if (!agentEnabled()) return result;
    for (const auto& value : mods_) {
        const auto record = value.toObject();
        if (!exposesTools(record, mcpProvider_)) continue;
        const auto repository = record.value("repository").toString();
        const auto bindings = record.value("manifest").toObject().value("tools").toObject();
        for (auto item = bindings.constBegin(); item != bindings.constEnd(); ++item)
            result.append(toolInfo(modToolName(repository, item.key()), item.value().toString()));
    }
    return result;
}

QString ModManager::operation(const QString& tool) const
{
    if (!agentEnabled()) return {};
    for (const auto& value : mods_) {
        const auto record = value.toObject();
        if (!exposesTools(record, mcpProvider_)) continue;
        const auto bindings = record.value("manifest").toObject().value("tools").toObject();
        for (auto item = bindings.constBegin(); item != bindings.constEnd(); ++item) {
            if (modToolName(record.value("repository").toString(), item.key()) == tool)
                return item.value().toString();
        }
    }
    return {};
}

void ModManager::install(const QString& repositoryUrl)
{
    if (busy_) return;
    if (!storeReadable_) { finish(QStringLiteral("storage")); return; }
    const auto repository = repositoryName(repositoryUrl);
    if (repository.isEmpty()) { finish(QStringLiteral("url")); return; }
    if (mods_.size() >= ModLimit &&
        std::ranges::none_of(mods_, [&](const QJsonValue& value) {
            return value.toObject().value("repository") == repository;
        })) { finish(QStringLiteral("limit")); return; }

    QNetworkRequest request(QUrl(QStringLiteral("https://api.github.com/repos/") + repository +
        QStringLiteral("/contents/devour-mod.json")));
    request.setRawHeader("Accept", "application/vnd.github+json");
    request.setRawHeader("User-Agent", "Devour-Mods");
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::ManualRedirectPolicy);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    auto* reply = downloads_.get(request);
    reply->setReadBufferSize(ResponseLimit);
    QTimer::singleShot(15000, reply, [reply] { if (reply->isRunning()) reply->abort(); });
    connect(reply, &QNetworkReply::readyRead, reply, [reply] {
        if (reply->bytesAvailable() >= ResponseLimit) reply->abort();
    });
    connect(reply, &QNetworkReply::finished, this, [this, reply, repository] {
        reply->deleteLater();
        const int status = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
        if (status == 404) { finish(QStringLiteral("missing")); return; }
        if (status == 403 || status == 429) { finish(QStringLiteral("access")); return; }
        if (status != 200 || reply->error() != QNetworkReply::NoError) {
            finish(QStringLiteral("download")); return;
        }
        const auto asset = QJsonDocument::fromJson(reply->read(ResponseLimit)).object();
        const auto revision = asset.value("sha").toString();
        auto base64 = asset.value("content").toString().toLatin1();
        base64.replace("\n", "");
        const auto decoded = QByteArray::fromBase64Encoding(base64, QByteArray::AbortOnBase64DecodingErrors);
        const auto bytes = decoded.decoded;
        const auto blob = QByteArrayLiteral("blob ") + QByteArray::number(bytes.size()) + '\0' + bytes;
        const auto manifest = QJsonDocument::fromJson(bytes).object();
        if (asset.value("type") != "file" || asset.value("path") != "devour-mod.json" ||
            asset.value("encoding") != "base64" || !decoded || bytes.size() > ManifestLimit ||
            asset.value("size").toDouble(-1) != bytes.size() ||
            QCryptographicHash::hash(blob, QCryptographicHash::Sha1).toHex() != revision.toLatin1() ||
            !validManifest(manifest)) { finish(QStringLiteral("manifest")); return; }

        const QJsonObject record{{"repository", repository}, {"revision", revision}, {"manifest", manifest}};
        const auto executable = manifest.value("schema") == PanelSchema ? companionAsset(manifest) : QJsonObject{};
        if (executable.isEmpty()) finishInstall(record);
        else installCompanion(record, executable);
    });
    busy_ = true;
    error_.clear();
    emit changed();
}

QString ModManager::companionPath(const QString& repository, const QJsonObject& asset) const
{
    const auto repositoryHash = QCryptographicHash::hash(repository.toUtf8(), QCryptographicHash::Sha256).toHex();
    return QDir(QFileInfo(storagePath_).absolutePath()).filePath(QStringLiteral("mod-assets/%1/%2/%3")
        .arg(QString::fromLatin1(repositoryHash), asset.value("sha256").toString(), asset.value("asset").toString()));
}

void ModManager::installCompanion(const QJsonObject& record, const QJsonObject& asset)
{
    const auto repository = record.value("repository").toString();
    const auto path = companionPath(repository, asset);
    if (matchesCompanion(path, asset)) { finishInstall(record); return; }
    if (storagePath_.isEmpty() || !QDir().mkpath(QFileInfo(path).absolutePath())) {
        finish(QStringLiteral("storage"));
        return;
    }
    auto transfer = std::make_shared<CompanionDownload>(path);
    if (!transfer->file.open(QIODevice::WriteOnly)) { finish(QStringLiteral("storage")); return; }
#ifdef Q_OS_UNIX
    if (!transfer->file.setPermissions(QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner)) {
        finish(QStringLiteral("storage"));
        return;
    }
#endif
    QNetworkRequest request(QUrl(QStringLiteral("https://github.com/%1/releases/download/%2/%3")
        .arg(repository, asset.value("tag").toString(), asset.value("asset").toString())));
    request.setRawHeader("User-Agent", "Devour-Mods");
    request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::UserVerifiedRedirectPolicy);
    request.setAttribute(QNetworkRequest::AuthenticationReuseAttribute, QNetworkRequest::Manual);
    request.setMaximumRedirectsAllowed(3);
    auto* reply = downloads_.get(request);
    reply->setReadBufferSize(64 * 1024);
    QTimer::singleShot(180000, reply, [reply] { if (reply->isRunning()) reply->abort(); });
    connect(reply, &QNetworkReply::redirected, reply, [reply](const QUrl& redirect) {
        if (trustedAssetHost(redirect)) reply->redirectAllowed();
        else reply->abort();
    });
    connect(reply, &QNetworkReply::readyRead, reply, [reply, transfer] { transfer->read(reply); });
    connect(reply, &QNetworkReply::finished, this, [this, reply, transfer, record, asset] {
        reply->deleteLater();
        transfer->read(reply);
        if (transfer->failed || reply->error() != QNetworkReply::NoError ||
            reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt() != 200) {
            finish(QStringLiteral("asset"));
            return;
        }
        if (transfer->size <= 0 || transfer->hash.result().toHex() != asset.value("sha256").toString().toLatin1()) {
            finish(QStringLiteral("integrity"));
            return;
        }
        if (!transfer->file.commit()) { finish(QStringLiteral("storage")); return; }
        finishInstall(record);
    });
}

void ModManager::finishInstall(const QJsonObject& record)
{
    const auto repository = record.value("repository").toString();
    QJsonArray next;
    bool changedAsset = false;
    const auto newManifest = record.value("manifest").toObject();
    for (const auto& value : mods_) {
        const auto previous = value.toObject();
        if (previous.value("repository") != repository) {
            next.append(value);
            continue;
        }
        const auto oldManifest = previous.value("manifest").toObject();
        changedAsset = oldManifest.value("schema") != newManifest.value("schema") ||
            companionAsset(oldManifest) != companionAsset(newManifest);
    }
    next.append(record);
    if (!save(next, mcpProvider_)) { finish(QStringLiteral("storage")); return; }
    if (changedAsset) stopPanel(repository);
    finish();
}

bool ModManager::openPanel(const QString& repository)
{
    if (busy_) return false;
    const auto installed = std::ranges::find_if(mods_, [&](const QJsonValue& value) {
        return value.toObject().value("repository") == repository;
    });
    if (installed == mods_.end()) return false;
    const auto manifest = installed->toObject().value("manifest").toObject();
    const auto asset = companionAsset(manifest);
    if (manifest.value("schema") != PanelSchema || asset.isEmpty()) return false;

    if (const auto* existing = panelSessions_.value(repository)) {
        if (!existing->failed()) {
            activePanel_ = repository;
            emit panelChanged();
            return true;
        }
        stopPanel(repository);
    }

    activePanel_ = repository;
    panelError_.clear();
    const auto path = companionPath(repository, asset);
    if (!userPrivileges()) {
        panelError_ = QStringLiteral("launch_privileged");
    } else if (!matchesCompanion(path, asset)) {
        panelError_ = QStringLiteral("integrity");
    } else {
        auto* session = new ModPanelSession(this);
        panelSessions_.insert(repository, session);
        connect(session, &ModPanelSession::changed, this, [this, repository] {
            if (activePanel_ == repository) emit panelChanged();
        });
        session->start(path);
    }
    emit panelChanged();
    return true;
}

void ModManager::panelEvent(const QString& repository, const QString& id, const QVariant& value)
{
    if (repository != activePanel_) return;
    if (auto* session = panelSessions_.value(repository)) session->sendEvent(id, value);
}

void ModManager::stopPanel(const QString& repository)
{
    if (auto* session = panelSessions_.take(repository)) {
        disconnect(session, nullptr, this, nullptr);
        session->shutdown();
        session->deleteLater();
    }
    if (activePanel_ == repository) {
        activePanel_.clear();
        panelError_.clear();
        emit panelChanged();
    }
}

void ModManager::remove(const QString& repository)
{
    if (busy_) return;
    QJsonArray next;
    for (const auto& value : mods_) {
        if (value.toObject().value("repository") != repository) next.append(value);
    }
    if (next.size() == mods_.size()) return;
    if (!save(next, mcpProvider_)) { finish(QStringLiteral("storage")); return; }
    stopPanel(repository);
    finish();
}

void ModManager::setMcpProvider(const QString& repository, const bool enabled)
{
    if (busy_ || !agentAvailable_ || (enabled ? repository == mcpProvider_ : repository != mcpProvider_))
        return;
    if (enabled && !hasMcpProvider(mods_, repository)) return;
    finish(save(mods_, enabled ? repository : QString{}) ? QString{} : QStringLiteral("storage"));
}

void ModManager::setAgentAvailable(const bool available)
{
    if (agentAvailable_ == available) return;
    agentAvailable_ = available;
    emit changed();
}

bool ModManager::save(const QJsonArray& mods, QString mcpProvider)
{
    if (!storeReadable_ || storagePath_.isEmpty() || !QDir().mkpath(QFileInfo(storagePath_).absolutePath()))
        return false;
    QLockFile lock(storagePath_ + QStringLiteral(".lock"));
    if (!lock.tryLock()) return false;
    QFile current(storagePath_);
    if (current.exists()) {
        if (!current.open(QIODevice::ReadOnly) || current.size() > StoreLimit ||
            QCryptographicHash::hash(current.read(StoreLimit + 1), QCryptographicHash::Sha256) != storageDigest_)
            return false;
        current.close();
    } else if (!storageDigest_.isEmpty()) {
        return false;
    }
    QSaveFile file(storagePath_);
    if (!hasMcpProvider(mods, mcpProvider)) mcpProvider.clear();
    // Older clients read the v1 array for MCP mods and tool packs.
    auto store = preservedStoreFields_;
    store.insert("schema", 1);
    store.insert("mcpProvider", mcpProvider);
    QJsonArray toolMods;
    QJsonArray companions;
    QJsonArray panels;
    for (const auto& value : mods) {
        const auto schema = value.toObject().value("manifest").toObject().value("schema");
        if (schema == 1) toolMods.append(value);
        else if (schema == PanelSchema) panels.append(value);
        else companions.append(value);
    }
    store.insert("mods", toolMods);
    if (!companions.isEmpty()) store.insert("companions", companions);
    if (!panels.isEmpty()) store.insert("panels", panels);
    const auto bytes = QJsonDocument(store).toJson(QJsonDocument::Compact);
    if (bytes.size() > StoreLimit) return false;
    if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit()) return false;
    storageDigest_ = QCryptographicHash::hash(bytes, QCryptographicHash::Sha256);
    mods_ = mods;
    mcpProvider_ = std::move(mcpProvider);
    return true;
}

void ModManager::finish(QString error)
{
    busy_ = false;
    error_ = std::move(error);
    emit changed();
}

} // namespace devour::app
