#pragma once

#include "agent/LocalAgentVpnAgent.h"
#include "client/OwnLocalNetwork.h"
#include "client/SelfHostedKeyCatalog.h"
#include "failover/FailoverTypes.h"

#include <QObject>
#include <QString>
#include <QStringList>
#include <QVariantList>

#include <optional>
#include <vector>

namespace devour::app {

// Domain-facing port for the existing saved-key source. The GUI implementation
// retains QR/image import and installer presentation; connection orchestration
// needs only catalog metadata, staging and the existing durable roster barriers.
class ClientKeyPool : public QObject {
    Q_OBJECT
public:
    explicit ClientKeyPool(QObject* parent = nullptr) : QObject(parent) {}
    ~ClientKeyPool() override = default;

    [[nodiscard]] virtual QVariantList keys() const = 0;
    [[nodiscard]] virtual bool busy() const noexcept = 0;
    [[nodiscard]] virtual bool available() const noexcept = 0;
    [[nodiscard]] virtual QString error() const { return {}; }
    [[nodiscard]] virtual QString serverIdForKey(const QString& keyId) const = 0;
    [[nodiscard]] virtual QString protocolForKey(const QString& keyId) const = 0;
    [[nodiscard]] virtual std::optional<client::SelfHostedKeyMetadata>
        metadataForKey(const QString& keyId) const = 0;
    [[nodiscard]] virtual client::OwnLocalNetworkOptions localNetworkOptions() const = 0;
    virtual bool updateLocalNetworkRoutes(const QString& keyId, const QString& serverId,
        const QStringList& addresses, qint64 expiresAt, bool& changed) = 0;
    virtual void setConnectionActive(bool active) noexcept = 0;
    virtual void setTunnelUp(bool up) noexcept = 0;
    virtual bool removeKey(const QString& keyId) = 0;
    virtual bool removeServer(const QString& serverId) = 0;
    virtual bool clearCatalog() = 0;
    virtual void stageForConnection(const QString& keyId) = 0;
    virtual void renewLocalNetworkLease(const QString& keyId, std::uint64_t manifestVersion) = 0;
    virtual void invalidateLocalNetworkRouteLease(const QString& keyId) = 0;
    virtual void cancelInstaller() = 0;
    virtual void resetInstaller() = 0;

signals:
    void changed();
    void connectionReady(QString keyId, agent::LocalAgentVpnProfileBinding binding,
        std::vector<failover::Candidate> candidates, failover::FailoverPolicy policy);
    void stageFailed(QString keyId);
    void localNetworkLeaseRenewed(QString keyId, quint64 manifestVersion, bool succeeded);
};

} // namespace devour::app
