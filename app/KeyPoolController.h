#pragma once

#include "agent/LocalAgentVpnAgent.h"
#include "client/SelfHostedKeyCatalog.h"
#include "client/OwnLocalNetwork.h"
#include "failover/FailoverTypes.h"
#include "app/SelfHostedInstallerController.h"
#include "client_runtime/RuntimeKeyPool.h"

#include <QObject>
#include <QThread>
#include <QUrl>
#include <QVariantList>
#include <functional>
#include <memory>
#include <optional>
#include <unordered_map>
#include <chrono>

namespace devour::app {

// The QML surface exposes metadata only. Private typed fields stay in the
// encrypted catalog and are sealed to the authenticated agent in a worker.
class KeyPoolController final : public client_runtime::RuntimeKeyPool {
    Q_OBJECT
    Q_PROPERTY(QVariantList keys READ keys NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool available READ available NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QObject* installer READ installer CONSTANT)
public:
    explicit KeyPoolController(KeyPoolControllerOptions options = {}, QObject* parent = nullptr);
    ~KeyPoolController() override;
    [[nodiscard]] QVariantList keys() const;
    [[nodiscard]] bool busy() const noexcept { return RuntimeKeyPool::busy(); }
    [[nodiscard]] bool available() const noexcept { return RuntimeKeyPool::available(); }
    [[nodiscard]] QString error() const { return RuntimeKeyPool::error(); }
    [[nodiscard]] QObject* installer() const noexcept { return installer_.get(); }
    [[nodiscard]] QString serverIdForKey(const QString& keyId) const;
    [[nodiscard]] QString protocolForKey(const QString& keyId) const;
    [[nodiscard]] std::optional<client::SelfHostedKeyMetadata> metadataForKey(const QString& keyId) const;
    [[nodiscard]] client::OwnLocalNetworkOptions localNetworkOptions() const;
    // Returns false on durable-storage/admission failure; changed is false
    // when an authenticated refresh has exactly the already-persisted roster.
    bool updateLocalNetworkRoutes(const QString& keyId,const QString& serverId,
        const QStringList& addresses,qint64 expiresAt,bool& changed);
    // connectionActive blocks every catalog edit (a stage, stop or reset owns
    // the source). An established tunnel only blocks removals: adding or
    // renaming saved keys never changes the keys already sealed to the agent.
    void setConnectionActive(bool active) noexcept { RuntimeKeyPool::setConnectionActive(active); }
    void setTunnelUp(bool up) noexcept { RuntimeKeyPool::setTunnelUp(up); }
    Q_INVOKABLE bool importKey(const QString& text, const QString& serverId = {}, const QString& label = {});
    Q_INVOKABLE bool importWireGuardKey(const QString& configuration,const QString& metadataJson,
        const QString& serverId={},const QString& label={});
    Q_INVOKABLE bool importFile(const QUrl& file, const QString& serverId = {}, const QString& label = {});
    Q_INVOKABLE bool importQrImage(const QUrl& file, const QString& serverId = {}, const QString& label = {});
    Q_INVOKABLE bool renameKey(const QString& keyId, const QString& label);
    Q_INVOKABLE bool renameServer(const QString& serverId, const QString& label);
    Q_INVOKABLE bool removeKey(const QString& keyId);
    Q_INVOKABLE bool removeServer(const QString& serverId);
    Q_INVOKABLE bool clearCatalog();
    // AppController holds the disconnected/source barrier for the whole stage.
    void stageForConnection(const QString& keyId);
    void renewLocalNetworkLease(const QString& keyId,std::uint64_t manifestVersion);
    void invalidateLocalNetworkRouteLease(const QString& keyId) {RuntimeKeyPool::invalidateLocalNetworkRouteLease(keyId);}
    void cancelInstaller() override;
    void resetInstaller() override;
private:
    friend class SelfHostedInstallerController;
    std::unique_ptr<SelfHostedInstallerController> installer_;
};

} // namespace devour::app
