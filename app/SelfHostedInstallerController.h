#pragma once

#include "client/SelfHostedInstall.h"

#include <QObject>
#include <QThread>
#include <functional>
#include <memory>

namespace devour::app {

class KeyPoolController;
using SelfHostedRemoteFactory = std::function<std::unique_ptr<client::ISelfHostedInstallRemote>()>;

// Metadata-only QML facade. Passwords and installed keys never enter signals.
class SelfHostedInstallerController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool awaitingHostKey READ awaitingHostKey NOTIFY changed)
    Q_PROPERTY(QString fingerprint READ fingerprint NOTIFY changed)
    Q_PROPERTY(QString target READ target NOTIFY changed)
    Q_PROPERTY(QString stage READ stage NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(bool remoteMayHaveChanged READ remoteMayHaveChanged NOTIFY changed)
    Q_PROPERTY(bool succeeded READ succeeded NOTIFY changed)
    Q_PROPERTY(int importedKeys READ importedKeys NOTIFY changed)
    Q_PROPERTY(bool preparedWireGuardMode READ preparedWireGuardMode NOTIFY changed)
    Q_PROPERTY(QString publicServerMetadata READ publicServerMetadata NOTIFY changed)
    Q_PROPERTY(QString prerequisite READ prerequisite NOTIFY changed)
public:
    explicit SelfHostedInstallerController(KeyPoolController& pool,
        SelfHostedRemoteFactory factory = {}, QObject* parent = nullptr);
    ~SelfHostedInstallerController() override;
    bool busy() const noexcept { return busy_; }
    bool awaitingHostKey() const noexcept { return awaitingHostKey_; }
    QString fingerprint() const { return fingerprint_; }
    QString target() const { return target_; }
    QString stage() const { return stage_; }
    QString error() const { return error_; }
    bool remoteMayHaveChanged() const noexcept { return remoteMayHaveChanged_; }
    bool succeeded() const noexcept { return succeeded_; }
    int importedKeys() const noexcept { return importedKeys_; }
    bool preparedWireGuardMode() const noexcept { return preparedWireGuardMode_; }
    QString publicServerMetadata() const { return publicServerMetadata_; }
    QString prerequisite() const { return prerequisite_; }
    Q_INVOKABLE bool start(const QString& ip, int sshPort, const QString& login,
        QString password, const QString& domain, bool vless, bool shadowsocks,
        bool vmess, bool trojan);
    Q_INVOKABLE bool startPreparedWireGuard(const QString& ip, int sshPort,
        const QString& login, QString password, bool enableDefaultIsolation);
    Q_INVOKABLE void confirmHostKey(bool accepted);
    Q_INVOKABLE void cancel();
    Q_INVOKABLE void reset();
signals:
    void changed();
private:
    struct Work;
    void publishStage(const QString& stage);
    void finish(const std::shared_ptr<Work>& work);
    bool startInternal(const QString& ip, int sshPort, const QString& login,
        QString password, const QString& domain, bool vless, bool shadowsocks,
        bool vmess, bool trojan, client::SelfHostedInstallMode mode, bool enableDefaultIsolation);
    KeyPoolController& pool_;
    SelfHostedRemoteFactory factory_;
    std::shared_ptr<Work> work_;
    std::unique_ptr<QThread> thread_;
    bool busy_{false};
    bool awaitingHostKey_{false};
    bool remoteMayHaveChanged_{false};
    bool succeeded_{false};
    int importedKeys_{0};
    bool preparedWireGuardMode_{false};
    QString publicServerMetadata_;
    QString prerequisite_;
    QString fingerprint_;
    QString target_;
    QString stage_;
    QString error_;
};

} // namespace devour::app
