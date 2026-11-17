#pragma once

#include <QObject>
#include <QString>
#include <QTimer>
#include <memory>
#include <stop_token>
#include <thread>

namespace devour::app {

enum class ClientUpdateAction { Download, Install, Retry };
struct ClientUpdateSnapshot {
    QString phase{QStringLiteral("UnsupportedContract")};
    QString version, notes, errorMessage;
    QString operationId;
    quint64 artifactBytes{0};
    quint64 receivedBytes{0};
    bool releaseVerified{false};
    bool installCapability{false};
};

// Only a verified release runtime may supply availability. A client-config v1
// hint is deliberately absent from this authorization interface.
class IClientUpdateRuntime {
public:
    virtual ~IClientUpdateRuntime() = default;
    virtual ClientUpdateSnapshot snapshot() const = 0;
    virtual ClientUpdateSnapshot perform(ClientUpdateAction, const QString& operationId,
        std::stop_token) = 0;
};

class ClientUpdateController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString phase READ phase NOTIFY changed)
    Q_PROPERTY(QString version READ version NOTIFY changed)
    Q_PROPERTY(QString notes READ notes NOTIFY changed)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY changed)
    Q_PROPERTY(QString consentToken READ consentToken NOTIFY changed)
    Q_PROPERTY(QString signatureExplanation READ signatureExplanation CONSTANT)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool downloadAllowed READ downloadAllowed NOTIFY changed)
    Q_PROPERTY(bool installAllowed READ installAllowed NOTIFY changed)
    Q_PROPERTY(bool retryAllowed READ retryAllowed NOTIFY changed)
    Q_PROPERTY(bool productionInstallSupported READ productionInstallSupported NOTIFY changed)
    Q_PROPERTY(double progress READ progress NOTIFY changed)
public:
    explicit ClientUpdateController(QObject* parent = nullptr);
    explicit ClientUpdateController(std::shared_ptr<IClientUpdateRuntime>, QObject* parent = nullptr);
    ~ClientUpdateController() override;
    QString phase() const { return snapshot_.phase; }
    QString version() const { return snapshot_.version; }
    QString notes() const { return snapshot_.notes; }
    QString errorMessage() const { return snapshot_.errorMessage; }
    QString consentToken() const { return QString::number(revision_); }
    QString signatureExplanation() const;
    bool busy() const { return busy_; }
    bool downloadAllowed() const;
    bool installAllowed() const;
    bool retryAllowed() const;
    bool productionInstallSupported() const { return snapshot_.installCapability; }
    double progress() const;
    Q_INVOKABLE bool refresh();
    Q_INVOKABLE bool download();
    Q_INVOKABLE bool confirmInstall(bool userConsent, const QString& expectedToken);
    Q_INVOKABLE bool cancel();
    Q_INVOKABLE bool retry();
signals:
    void changed();
private:
    bool submit(ClientUpdateAction);
    void adopt(ClientUpdateSnapshot);
    std::shared_ptr<IClientUpdateRuntime> runtime_;
    ClientUpdateSnapshot snapshot_;
    std::jthread worker_;
    quint64 revision_{0}, request_{0};
    bool busy_{false};
    QTimer progressTimer_;
};
} // namespace devour::app
