#include "app/ModManager.h"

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

namespace devour::app {
namespace {

constexpr qint64 ManifestLimit = 8192;
constexpr qint64 ResponseLimit = 16384;
constexpr qint64 StoreLimit = 256 * 1024;
constexpr int ModLimit = 32;

const QJsonObject Operations{
    {"catalog", "List entry points, exit points and saved server groups visible in Devour."},
    {"exit_check", "Check whether Devour has exit alternatives and report the list source and plan restrictions."},
    {"open_catalog", "Open the server directory in the running Devour window."},
    {"route_smoke", "Check whether the active route is consistent with the server directory."},
    {"status", "Read the connection and profile state of the running Devour window."},
};

bool providesMcp(const QJsonObject& manifest)
{
    return manifest.value("provides") == QStringLiteral("mcp");
}

bool providesZapret(const QJsonObject& manifest)
{
    return manifest.value("provides") == QStringLiteral("zapret");
}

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
    return !providesZapret(manifest) && (!providesMcp(manifest) || record.value("repository") == provider);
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
    const auto zapretRecord = root.value("zapretMod");
    if (!zapretRecord.isUndefined()) records.append(zapretRecord);
    QSet<QString> repositories;
    const auto provider = root.value("mcpProvider");
    const bool legacy = provider.isUndefined() && root.value("agent").isBool();
    storeReadable_ = root.value("schema") == 1 && root.value("mods").isArray() &&
        (legacy || provider.isString()) && records.size() <= ModLimit;
    if (!zapretRecord.isUndefined() && !providesZapret(zapretRecord.toObject().value("manifest").toObject()))
        storeReadable_ = false;
    for (const auto& value : records) {
        const auto record = value.toObject();
        const auto name = record.value("repository").toString();
        const auto manifest = record.value("manifest").toObject();
        if (name.isEmpty() || repositoryName(QStringLiteral("https://github.com/") + name) != name ||
            repositories.contains(name) || !validManifest(manifest) ||
            (providesZapret(manifest) && value != zapretRecord) ||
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
    if (providesZapret(manifest)) return manifest.value("schema") == 2 && manifest.size() == 4;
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
            {"providesZapret", providesZapret(manifest)},
            {"toolCount", manifest.value("tools").toObject().size()}});
    }
    return result;
}

bool ModManager::zapretModInstalled() const
{
    return std::ranges::any_of(mods_, [](const QJsonValue& value) {
        return providesZapret(value.toObject().value("manifest").toObject());
    });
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
        QJsonArray next;
        for (const auto& value : mods_) {
            const auto existing = value.toObject();
            if (existing.value("repository") == repository) continue;
            if (providesZapret(manifest) && providesZapret(existing.value("manifest").toObject())) {
                finish(QStringLiteral("zapret_already_installed"));
                return;
            }
            next.append(value);
        }
        next.append(record);
        finish(save(next, mcpProvider_) ? QString{} : QStringLiteral("storage"));
    });
    busy_ = true;
    error_.clear();
    emit changed();
}

void ModManager::remove(const QString& repository)
{
    if (busy_) return;
    QJsonArray next;
    for (const auto& value : mods_) {
        if (value.toObject().value("repository") != repository) next.append(value);
    }
    if (next.size() != mods_.size())
        finish(save(next, mcpProvider_) ? QString{} : QStringLiteral("storage"));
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
    // Keep the new manifest out of the v1 array so older clients can still read their mods.
    QJsonObject store{{"schema", 1}, {"mcpProvider", mcpProvider}};
    QJsonArray toolMods;
    for (const auto& value : mods) {
        if (providesZapret(value.toObject().value("manifest").toObject())) store.insert("zapretMod", value);
        else toolMods.append(value);
    }
    store.insert("mods", toolMods);
    const auto bytes = QJsonDocument(store).toJson(QJsonDocument::Compact);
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
