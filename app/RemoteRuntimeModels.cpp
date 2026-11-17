#include "app/RemoteRuntimeModels.h"

#include <QMetaProperty>

#include <cmath>
#include <limits>
#include <utility>

namespace devour::app {
namespace {

bool numericValue(const QVariant& value)
{
    switch (value.metaType().id()) {
    case QMetaType::Int:
    case QMetaType::UInt:
    case QMetaType::LongLong:
    case QMetaType::ULongLong:
    case QMetaType::Double:
    case QMetaType::Float:
        return true;
    default:
        return false;
    }
}

// Nested row fields are checked by the strict control projection. This seam
// additionally prevents accidental top-level property/type drift in C++ callers.
bool propertyValue(const QMetaProperty& property, const QVariant& input, QVariant* output)
{
    const int expected = property.metaType().id();
    const int actual = input.metaType().id();
    if (expected == QMetaType::QVariant) {
        *output = input;
        return true;
    }
    if (expected == QMetaType::Int || expected == QMetaType::Double) {
        if (!numericValue(input)) return false;
        const double number = input.toDouble();
        if (!std::isfinite(number)) return false;
        if (expected == QMetaType::Int) {
            if (number < std::numeric_limits<int>::min() || number > std::numeric_limits<int>::max() ||
                std::floor(number) != number) return false;
            *output = static_cast<int>(number);
        } else *output = number;
        return true;
    }
    if (expected != actual) return false;
    if (expected != QMetaType::Bool && expected != QMetaType::QString &&
        expected != QMetaType::QVariantList && expected != QMetaType::QVariantMap) return false;
    *output = input;
    return true;
}

} // namespace

RemoteObjectModel::RemoteObjectModel(QObject* parent) : QObject(parent) {}

void RemoteObjectModel::setActionSink(ActionSink sink)
{
    actionSink_ = std::move(sink);
}

bool RemoteObjectModel::stageMetadata(QVariantMap values)
{
    QVariantMap projected;
    for (auto it = values.cbegin(); it != values.cend(); ++it) {
        const auto encoded = it.key().toUtf8();
        const int index = metaObject()->indexOfProperty(encoded.constData());
        // objectName is QObject presentation, never runtime metadata.
        if (index < RemoteObjectModel::staticMetaObject.propertyCount()) continue;
        const auto property = metaObject()->property(index);
        if (!property.isReadable() || property.isConstant()) continue;
        QVariant checked;
        if (propertyValue(property, it.value(), &checked)) projected.insert(it.key(), std::move(checked));
    }
    if (projected == metadata_) return false;
    metadata_ = std::move(projected);
    pendingChanges_ = true;
    return true;
}

void RemoteObjectModel::publishMetadata()
{
    if (!pendingChanges_) return;
    pendingChanges_ = false;
    publishChanges();
}

bool RemoteObjectModel::applyMetadata(QVariantMap values)
{
    const bool changed = stageMetadata(std::move(values));
    publishMetadata();
    return changed;
}

QVariant RemoteObjectModel::value(const char* name) const
{
    return metadata_.value(QString::fromLatin1(name));
}

QString RemoteObjectModel::textValue(const char* name, const QString& fallback) const
{
    const auto found = metadata_.constFind(QString::fromLatin1(name));
    return found == metadata_.cend() ? fallback : found->toString();
}

bool RemoteObjectModel::requestAction(const QString& action, const QVariantMap& parameters)
{
    // Neither the request nor an accepted submission changes projected state.
    // The adapter validates the current A5 command/capability/fence and reports
    // unsupported families as a typed refusal.
    const auto sink = actionSink_;
    emit actionRequested(action, parameters);
    return sink && sink(action, parameters);
}

RemoteKeyPoolModel::RemoteKeyPoolModel(QObject* parent)
    : RemoteObjectModel(parent), installer_(new RemoteInstallerModel(this))
{
}

void RemoteKeyPoolModel::publishChanges() { emit changed(); }

void RemoteKeyPoolModel::setActionSink(ActionSink sink)
{
    RemoteObjectModel::setActionSink(sink);
    installer_->setActionSink(std::move(sink));
}

QObject* RemoteKeyPoolModel::installer() const { return installer_; }

bool RemoteKeyPoolModel::importKey(const QString& text, const QString& serverId, const QString& label)
{
    // Private input/file content requires a dedicated A5 protected-input contract.
    // Only the action identifier reaches the adapter until that contract exists.
    (void)text;
    (void)serverId;
    (void)label;
    return requestAction(QStringLiteral("keyPool.importKey"));
}

bool RemoteKeyPoolModel::importWireGuardKey(const QString& configuration, const QString& metadataJson, const QString& serverId, const QString& label)
{
    // Private input/file content requires a dedicated A5 protected-input contract.
    // Only the action identifier reaches the adapter until that contract exists.
    (void)configuration;
    (void)metadataJson;
    (void)serverId;
    (void)label;
    return requestAction(QStringLiteral("keyPool.importWireGuardKey"));
}

bool RemoteKeyPoolModel::importFile(const QUrl& file, const QString& serverId, const QString& label)
{
    // Private input/file content requires a dedicated A5 protected-input contract.
    // Only the action identifier reaches the adapter until that contract exists.
    (void)file;
    (void)serverId;
    (void)label;
    return requestAction(QStringLiteral("keyPool.importFile"));
}

bool RemoteKeyPoolModel::importQrImage(const QUrl& file, const QString& serverId, const QString& label)
{
    // Private input/file content requires a dedicated A5 protected-input contract.
    // Only the action identifier reaches the adapter until that contract exists.
    (void)file;
    (void)serverId;
    (void)label;
    return requestAction(QStringLiteral("keyPool.importQrImage"));
}

bool RemoteKeyPoolModel::renameKey(const QString& keyId, const QString& label)
{
    return requestAction(QStringLiteral("keyPool.renameKey"), {{QStringLiteral("keyId"), keyId}, {QStringLiteral("label"), label}});
}

bool RemoteKeyPoolModel::renameServer(const QString& serverId, const QString& label)
{
    return requestAction(QStringLiteral("keyPool.renameServer"), {{QStringLiteral("serverId"), serverId}, {QStringLiteral("label"), label}});
}

bool RemoteKeyPoolModel::removeKey(const QString& keyId)
{
    return requestAction(QStringLiteral("keyPool.removeKey"), {{QStringLiteral("keyId"), keyId}});
}

bool RemoteKeyPoolModel::removeServer(const QString& serverId)
{
    return requestAction(QStringLiteral("keyPool.removeServer"), {{QStringLiteral("serverId"), serverId}});
}

bool RemoteKeyPoolModel::clearCatalog()
{
    return requestAction(QStringLiteral("keyPool.clearCatalog"));
}

RemoteInstallerModel::RemoteInstallerModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteInstallerModel::publishChanges() { emit changed(); }

bool RemoteInstallerModel::start(const QString& ip, int sshPort, const QString& login, QString password, const QString& domain, bool vless, bool shadowsocks, bool vmess, bool trojan)
{
    // Private input/file content requires a dedicated A5 protected-input contract.
    // Only the action identifier reaches the adapter until that contract exists.
    (void)ip;
    (void)sshPort;
    (void)login;
    (void)password;
    (void)domain;
    (void)vless;
    (void)shadowsocks;
    (void)vmess;
    (void)trojan;
    return requestAction(QStringLiteral("keyPool.installer.start"));
}

bool RemoteInstallerModel::startPreparedWireGuard(const QString& ip, int sshPort, const QString& login, QString password, bool enableDefaultIsolation)
{
    // Private input/file content requires a dedicated A5 protected-input contract.
    // Only the action identifier reaches the adapter until that contract exists.
    (void)ip;
    (void)sshPort;
    (void)login;
    (void)password;
    (void)enableDefaultIsolation;
    return requestAction(QStringLiteral("keyPool.installer.startPreparedWireGuard"));
}

void RemoteInstallerModel::confirmHostKey(bool accepted)
{
    (void)requestAction(QStringLiteral("keyPool.installer.confirmHostKey"), {{QStringLiteral("accepted"), accepted}});
}

void RemoteInstallerModel::cancel()
{
    (void)requestAction(QStringLiteral("keyPool.installer.cancel"));
}

void RemoteInstallerModel::reset()
{
    (void)requestAction(QStringLiteral("keyPool.installer.reset"));
}

RemoteClientMetadataModel::RemoteClientMetadataModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteClientMetadataModel::publishChanges() { emit changed(); }

void RemoteClientMetadataModel::refresh()
{
    (void)requestAction(QStringLiteral("metadataController.refresh"));
}

bool RemoteClientMetadataModel::dismissNotice(const QString& id, const QString& revision)
{
    return requestAction(QStringLiteral("metadataController.dismissNotice"), {{QStringLiteral("id"), id}, {QStringLiteral("revision"), revision}});
}

bool RemoteClientMetadataModel::openNoticeAction(const QString& id, const QString& revision)
{
    return requestAction(QStringLiteral("metadataController.openNoticeAction"), {{QStringLiteral("id"), id}, {QStringLiteral("revision"), revision}});
}

void RemoteClientMetadataModel::requestReport(Resource resource)
{
    (void)requestAction(QStringLiteral("metadataController.requestReport"), {{QStringLiteral("resource"), static_cast<int>(resource)}});
}

void RemoteClientMetadataModel::setLocale(const QString& locale)
{
    (void)requestAction(QStringLiteral("metadataController.setLocale"), {{QStringLiteral("locale"), locale}});
}

RemoteDevicesModel::RemoteDevicesModel(QObject* parent)
    : RemoteObjectModel(parent)
{
    connect(this, &RemoteDevicesModel::changed, this, &RemoteDevicesModel::messageChanged);
}

void RemoteDevicesModel::publishChanges() { emit changed(); }

void RemoteDevicesModel::retranslate() { emit messageChanged(); }

bool RemoteDevicesModel::refresh()
{
    return requestAction(QStringLiteral("devicesController.refresh"));
}

bool RemoteDevicesModel::refreshIfOlderThan(int seconds)
{
    return requestAction(QStringLiteral("devicesController.refreshIfOlderThan"), {{QStringLiteral("seconds"), seconds}});
}

bool RemoteDevicesModel::rename(const QString& id, const QString& name)
{
    return requestAction(QStringLiteral("devicesController.rename"), {{QStringLiteral("id"), id}, {QStringLiteral("name"), name}});
}

bool RemoteDevicesModel::revoke(const QString& id, bool confirmed, const QString& expectedToken)
{
    return requestAction(QStringLiteral("devicesController.revoke"), {{QStringLiteral("id"), id}, {QStringLiteral("confirmed"), confirmed}, {QStringLiteral("expectedToken"), expectedToken}});
}

bool RemoteDevicesModel::retryPending()
{
    return requestAction(QStringLiteral("devicesController.retryPending"));
}

bool RemoteDevicesModel::discardPending(bool acknowledged, const QString& expectedToken)
{
    return requestAction(QStringLiteral("devicesController.discardPending"), {{QStringLiteral("acknowledged"), acknowledged}, {QStringLiteral("expectedToken"), expectedToken}});
}

RemoteLocalNetworkModel::RemoteLocalNetworkModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteLocalNetworkModel::publishChanges() { emit changed(); }

void RemoteLocalNetworkModel::retranslate() { emit changed(); }

bool RemoteLocalNetworkModel::refresh()
{
    return requestAction(QStringLiteral("localNetworkController.refresh"));
}

bool RemoteLocalNetworkModel::createNetwork(const QString& entryCode, const QString& name)
{
    return requestAction(QStringLiteral("localNetworkController.createNetwork"), {{QStringLiteral("entryCode"), entryCode}, {QStringLiteral("name"), name}});
}

bool RemoteLocalNetworkModel::joinNetwork(const QString& invitation)
{
    // Private input/file content requires a dedicated A5 protected-input contract.
    // Only the action identifier reaches the adapter until that contract exists.
    (void)invitation;
    return requestAction(QStringLiteral("localNetworkController.joinNetwork"));
}

bool RemoteLocalNetworkModel::leaveNetwork(const QString& id)
{
    return requestAction(QStringLiteral("localNetworkController.leaveNetwork"), {{QStringLiteral("id"), id}});
}

bool RemoteLocalNetworkModel::kickMember(const QString& id, const QString& deviceId)
{
    return requestAction(QStringLiteral("localNetworkController.kickMember"), {{QStringLiteral("id"), id}, {QStringLiteral("deviceId"), deviceId}});
}

bool RemoteLocalNetworkModel::rotateInvite(const QString& id)
{
    return requestAction(QStringLiteral("localNetworkController.rotateInvite"), {{QStringLiteral("id"), id}});
}

bool RemoteLocalNetworkModel::closeNetwork(const QString& id)
{
    return requestAction(QStringLiteral("localNetworkController.closeNetwork"), {{QStringLiteral("id"), id}});
}

bool RemoteLocalNetworkModel::setNetworkActive(const QString& id, bool active)
{
    return requestAction(QStringLiteral("localNetworkController.setNetworkActive"), {{QStringLiteral("id"), id}, {QStringLiteral("active"), active}});
}

bool RemoteLocalNetworkModel::renameNetwork(const QString& id, const QString& name)
{
    return requestAction(QStringLiteral("localNetworkController.renameNetwork"), {{QStringLiteral("id"), id}, {QStringLiteral("name"), name}});
}

RemoteSubscriptionModel::RemoteSubscriptionModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteSubscriptionModel::publishChanges() { emit changed(); }

void RemoteSubscriptionModel::refresh()
{
    (void)requestAction(QStringLiteral("subscriptionController.refresh"));
}

bool RemoteSubscriptionModel::renewSubscription()
{
    return requestAction(QStringLiteral("subscriptionController.renewSubscription"));
}

void RemoteSubscriptionModel::notificationActivated()
{
    (void)requestAction(QStringLiteral("subscriptionController.notificationActivated"));
}

void RemoteSubscriptionModel::reevaluateNotifications()
{
    (void)requestAction(QStringLiteral("subscriptionController.reevaluateNotifications"));
}

void RemoteSubscriptionModel::setLocale(const QString& locale)
{
    (void)requestAction(QStringLiteral("subscriptionController.setLocale"), {{QStringLiteral("locale"), locale}});
}

RemoteDiagnosticsModel::RemoteDiagnosticsModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteDiagnosticsModel::publishChanges() { emit changed(); }

void RemoteDiagnosticsModel::startCheck()
{
    (void)requestAction(QStringLiteral("diagnosticsController.startCheck"));
}

void RemoteDiagnosticsModel::preparePreview()
{
    (void)requestAction(QStringLiteral("diagnosticsController.preparePreview"));
}

bool RemoteDiagnosticsModel::send()
{
    return requestAction(QStringLiteral("diagnosticsController.send"));
}

bool RemoteDiagnosticsModel::retry()
{
    return requestAction(QStringLiteral("diagnosticsController.retry"));
}

void RemoteDiagnosticsModel::cancel()
{
    (void)requestAction(QStringLiteral("diagnosticsController.cancel"));
}

void RemoteDiagnosticsModel::close()
{
    (void)requestAction(QStringLiteral("diagnosticsController.close"));
}

bool RemoteDiagnosticsModel::discardPending(bool userConfirmedAmbiguousDelivery)
{
    return requestAction(QStringLiteral("diagnosticsController.discardPending"), {{QStringLiteral("userConfirmedAmbiguousDelivery"), userConfirmedAmbiguousDelivery}});
}

bool RemoteDiagnosticsModel::copyTicket()
{
    return requestAction(QStringLiteral("diagnosticsController.copyTicket"));
}

void RemoteDiagnosticsModel::open(Source source)
{
    (void)requestAction(QStringLiteral("diagnosticsController.open"), {{QStringLiteral("source"), static_cast<int>(source)}});
}

void RemoteDiagnosticsModel::setConsent(bool checked)
{
    (void)requestAction(QStringLiteral("diagnosticsController.setConsent"), {{QStringLiteral("checked"), checked}});
}

void RemoteDiagnosticsModel::setIncludeCounters(bool included)
{
    (void)requestAction(QStringLiteral("diagnosticsController.setIncludeCounters"), {{QStringLiteral("included"), included}});
}

RemoteProtectionModel::RemoteProtectionModel(QObject* parent)
    : RemoteObjectModel(parent)
{
    connect(this, &RemoteProtectionModel::changed, this, &RemoteProtectionModel::errorMessageChanged);
}

void RemoteProtectionModel::publishChanges() { emit changed(); }

void RemoteProtectionModel::retranslate() { emit errorMessageChanged(); }

bool RemoteProtectionModel::refreshStatus()
{
    return requestAction(QStringLiteral("protectionController.refreshStatus"));
}

bool RemoteProtectionModel::requestMode(bool strict)
{
    return requestAction(QStringLiteral("protectionController.requestMode"), {{QStringLiteral("strict"), strict}});
}

bool RemoteProtectionModel::requestProtectionMode(const QString& mode)
{
    return requestAction(QStringLiteral("protectionController.requestProtectionMode"), {{QStringLiteral("mode"), mode}});
}

bool RemoteProtectionModel::requestPause(int seconds, bool explicitConsent)
{
    return requestAction(QStringLiteral("protectionController.requestPause"), {{QStringLiteral("seconds"), seconds}, {QStringLiteral("explicitConsent"), explicitConsent}});
}

bool RemoteProtectionModel::requestResume()
{
    return requestAction(QStringLiteral("protectionController.requestResume"));
}

bool RemoteProtectionModel::requestRelease()
{
    return requestAction(QStringLiteral("protectionController.requestRelease"));
}

bool RemoteProtectionModel::requestReattach()
{
    return requestAction(QStringLiteral("protectionController.requestReattach"));
}

bool RemoteProtectionModel::retryLastMutation()
{
    return requestAction(QStringLiteral("protectionController.retryLastMutation"));
}

RemoteUpdateModel::RemoteUpdateModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteUpdateModel::publishChanges() { emit changed(); }

QString RemoteUpdateModel::signatureExplanation() const
{
    return QStringLiteral("Релиз проверяется подписью Devour. Windows может показать предупреждение SmartScreen, поскольку у приложения пока нет платной подписи издателя. Установка требует вашего подтверждения и UAC.");
}

bool RemoteUpdateModel::refresh()
{
    return requestAction(QStringLiteral("updateController.refresh"));
}

bool RemoteUpdateModel::download()
{
    return requestAction(QStringLiteral("updateController.download"));
}

bool RemoteUpdateModel::confirmInstall(bool userConsent, const QString& expectedToken)
{
    return requestAction(QStringLiteral("updateController.confirmInstall"), {{QStringLiteral("userConsent"), userConsent}, {QStringLiteral("expectedToken"), expectedToken}});
}

bool RemoteUpdateModel::cancel()
{
    return requestAction(QStringLiteral("updateController.cancel"));
}

bool RemoteUpdateModel::retry()
{
    return requestAction(QStringLiteral("updateController.retry"));
}

RemoteUpdateDiscoveryModel::RemoteUpdateDiscoveryModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteUpdateDiscoveryModel::publishChanges() { emit changed(); }

bool RemoteUpdateDiscoveryModel::openReleasePage()
{
    return requestAction(QStringLiteral("updateDiscoveryController.openReleasePage"));
}

RemoteWindowsUsersModel::RemoteWindowsUsersModel(QObject* parent)
    : RemoteObjectModel(parent)
{
}

void RemoteWindowsUsersModel::publishChanges() { emit changed(); }

bool RemoteWindowsUsersModel::reload()
{
    return requestAction(QStringLiteral("windowsUsersController.reload"));
}

bool RemoteWindowsUsersModel::requestChange(const QString& sid, bool allow)
{
    return requestAction(QStringLiteral("windowsUsersController.requestChange"), {{QStringLiteral("sid"), sid}, {QStringLiteral("allow"), allow}});
}

bool RemoteWindowsUsersModel::confirm(const QString& expectedToken)
{
    return requestAction(QStringLiteral("windowsUsersController.confirm"), {{QStringLiteral("expectedToken"), expectedToken}});
}

bool RemoteWindowsUsersModel::cancel()
{
    return requestAction(QStringLiteral("windowsUsersController.cancel"));
}

} // namespace devour::app
