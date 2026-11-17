#include "app/KeyPoolController.h"

#include "app/KeyPoolQrDecoder.h"
#include "agent/CredentialEnvelope.h"
#include "client/NativeWireGuardImport.h"
#include "client/PoolWireGuardImport.h"

#include <QFile>
#include <QBuffer>
#include <QFileInfo>
#include <QDateTime>
#include <QImageReader>
#include <QPointer>
#include <QStringDecoder>
#include <QUuid>
#include <algorithm>
#include <stdexcept>
#include <utility>

namespace devour::app {
namespace {
constexpr qint64 MaximumImageBytes = 8 * 1024 * 1024;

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

} // namespace

KeyPoolController::KeyPoolController(KeyPoolControllerOptions options, QObject* parent)
    : RuntimeKeyPool(std::move(options), parent)
{
    installer_ = std::make_unique<SelfHostedInstallerController>(*this, options_.installerRemoteFactory);
}
KeyPoolController::~KeyPoolController() { installer_.reset(); }
void KeyPoolController::cancelInstaller()
{
    if (auto* installer = qobject_cast<SelfHostedInstallerController*>(this->installer())) installer->cancel();
}
void KeyPoolController::resetInstaller()
{
    if (auto* installer = qobject_cast<SelfHostedInstallerController*>(this->installer())) installer->reset();
}
QVariantList KeyPoolController::keys() const { return RuntimeKeyPool::keys(); }
QString KeyPoolController::serverIdForKey(const QString& id) const { return RuntimeKeyPool::serverIdForKey(id); }
QString KeyPoolController::protocolForKey(const QString& id) const { return RuntimeKeyPool::protocolForKey(id); }
std::optional<client::SelfHostedKeyMetadata> KeyPoolController::metadataForKey(const QString& id) const { return RuntimeKeyPool::metadataForKey(id); }
client::OwnLocalNetworkOptions KeyPoolController::localNetworkOptions() const { return RuntimeKeyPool::localNetworkOptions(); }
bool KeyPoolController::updateLocalNetworkRoutes(const QString& keyId, const QString& serverId, const QStringList& addresses, qint64 expiresAt, bool& changed)
{ return RuntimeKeyPool::updateLocalNetworkRoutes(keyId, serverId, addresses, expiresAt, changed); }
bool KeyPoolController::importKey(const QString& text, const QString& serverId, const QString& label)
{ return RuntimeKeyPool::importKey(text, serverId, label); }
bool KeyPoolController::importWireGuardKey(const QString& configuration, const QString& metadataJson, const QString& serverId, const QString& label)
{ return RuntimeKeyPool::importWireGuardKey(configuration, metadataJson, serverId, label); }
bool KeyPoolController::importFile(const QUrl& file, const QString& serverId, const QString& label)
{ return RuntimeKeyPool::importFile(file, serverId, label); }
bool KeyPoolController::renameKey(const QString& id, const QString& label) { return RuntimeKeyPool::renameKey(id, label); }
bool KeyPoolController::renameServer(const QString& id, const QString& label) { return RuntimeKeyPool::renameServer(id, label); }
bool KeyPoolController::removeKey(const QString& id) { return RuntimeKeyPool::removeKey(id); }
bool KeyPoolController::removeServer(const QString& id) { return RuntimeKeyPool::removeServer(id); }
bool KeyPoolController::clearCatalog() { return RuntimeKeyPool::clearCatalog(); }
void KeyPoolController::stageForConnection(const QString& id) { RuntimeKeyPool::stageForConnection(id); }
void KeyPoolController::renewLocalNetworkLease(const QString& id, std::uint64_t version) { RuntimeKeyPool::renewLocalNetworkLease(id, version); }

bool KeyPoolController::importQrImage(const QUrl& url, const QString& serverId, const QString& label)
{
    if (!localFile(url)) return fail(QStringLiteral("file_rejected"));
    QFile file(importPath(url));
    if (!file.open(QIODevice::ReadOnly) || file.size() > MaximumImageBytes)
        return fail(QStringLiteral("file_rejected"));
    auto bytes = file.read(MaximumImageBytes + 1);
    const ByteArrayWiper wipe{bytes};
    if (bytes.isEmpty() || bytes.size() > MaximumImageBytes || !file.atEnd())
        return fail(QStringLiteral("file_rejected"));
    QBuffer imageBuffer(&bytes);
    if (!imageBuffer.open(QIODevice::ReadOnly)) return fail(QStringLiteral("file_rejected"));
    QImageReader reader(&imageBuffer);
    const auto size = reader.size();
    if (!size.isValid() || size.width() > 4096 || size.height() > 4096 || reader.imageCount() > 1)
        return fail(QStringLiteral("qr_rejected"));
    auto payload = decodeKeyPoolQrImage(reader.read());
    if (!payload) return fail(QStringLiteral("qr_rejected"));
    const StringWiper payloadWipe{*payload};
    const bool result = importKey(*payload, serverId, label);
    return result;
}

} // namespace devour::app
