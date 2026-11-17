#pragma once

#include "app/DiagnosticsUiSnapshot.h"

#include <QObject>
#include <QPointer>
#include <QString>
#include <QTimer>
#include <QVariant>
#include <QVariantList>

#include <chrono>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>

namespace devour::app {

class ClientLifecycleController;

struct DiagnosticsControllerOptions {
    std::function<std::chrono::system_clock::time_point()> wallNow;
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
    // Empty denies. The sink receives only the controller's checked ticket.
    std::function<bool(const QString&)> copyTicket;
    // Detached offline tests only. Attached instances use their lifecycle.
    std::function<bool(const DiagnosticUiCommand&)> dispatch;
    std::function<DiagnosticUiFence()> currentFence;
};

class DiagnosticsController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString state READ state NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool checking READ checking NOTIFY changed)
    Q_PROPERTY(bool sending READ sending NOTIFY changed)
    Q_PROPERTY(QVariantList stages READ stages NOTIFY changed)
    Q_PROPERTY(QString runningStage READ runningStage NOTIFY changed)
    Q_PROPERTY(QString preview READ preview NOTIFY changed)
    Q_PROPERTY(QString previewRevision READ previewRevision NOTIFY changed)
    Q_PROPERTY(bool previewAvailable READ previewAvailable NOTIFY changed)
    Q_PROPERTY(bool consent READ consent WRITE setConsent NOTIFY changed)
    Q_PROPERTY(bool includeCounters READ includeCounters WRITE setIncludeCounters NOTIFY changed)
    Q_PROPERTY(bool canCheck READ canCheck NOTIFY changed)
    Q_PROPERTY(bool canPreparePreview READ canPreparePreview NOTIFY changed)
    Q_PROPERTY(bool canSend READ canSend NOTIFY changed)
    Q_PROPERTY(bool canRetry READ canRetry NOTIFY changed)
    Q_PROPERTY(bool canCancel READ canCancel NOTIFY changed)
    Q_PROPERTY(bool canDiscardPending READ canDiscardPending NOTIFY changed)
    Q_PROPERTY(bool pending READ pending NOTIFY changed)
    Q_PROPERTY(QString ticket READ ticket NOTIFY changed)
    Q_PROPERTY(QVariant retentionUntil READ retentionUntil NOTIFY changed)
    Q_PROPERTY(bool receiptHistorical READ receiptHistorical NOTIFY changed)
    Q_PROPERTY(bool canCopyTicket READ canCopyTicket NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)

public:
    enum class Source { Connection, Notices, ServerStatus };
    Q_ENUM(Source)

    explicit DiagnosticsController(DiagnosticsControllerOptions options = {}, QObject* parent = nullptr);
    DiagnosticsController(ClientLifecycleController& lifecycle,
        DiagnosticsControllerOptions options = {}, QObject* parent = nullptr);

    [[nodiscard]] QString state() const;
    [[nodiscard]] bool busy() const;
    [[nodiscard]] bool checking() const;
    [[nodiscard]] bool sending() const;
    [[nodiscard]] QVariantList stages() const;
    [[nodiscard]] QString runningStage() const;
    [[nodiscard]] QString preview() const;
    [[nodiscard]] QString previewRevision() const;
    [[nodiscard]] bool previewAvailable() const;
    [[nodiscard]] bool consent() const;
    [[nodiscard]] bool includeCounters() const noexcept;
    [[nodiscard]] bool canCheck() const;
    [[nodiscard]] bool canPreparePreview() const;
    [[nodiscard]] bool canSend() const;
    [[nodiscard]] bool canRetry() const;
    [[nodiscard]] bool canCancel() const;
    [[nodiscard]] bool canDiscardPending() const;
    [[nodiscard]] bool pending() const;
    [[nodiscard]] QString ticket() const;
    [[nodiscard]] QVariant retentionUntil() const;
    [[nodiscard]] bool receiptHistorical() const;
    [[nodiscard]] bool canCopyTicket() const;
    [[nodiscard]] QString error() const;

    // Opening is presentation only: it never dispatches a command.
    void open(Source source);
    Q_INVOKABLE void startCheck();
    Q_INVOKABLE void preparePreview();
    void setConsent(bool checked);
    void setIncludeCounters(bool included);
    Q_INVOKABLE bool send();
    Q_INVOKABLE bool retry();
    Q_INVOKABLE void cancel();
    Q_INVOKABLE void close();
    Q_INVOKABLE bool discardPending(bool userConfirmedAmbiguousDelivery);
    Q_INVOKABLE bool copyTicket();

    // Typed runtime/test seam only; QML cannot supply JSON or receipt text.
    void setSnapshot(DiagnosticUiSnapshot snapshot);
    // Typed runtime projection only; no QML payload/fence setters are added.
    [[nodiscard]] const DiagnosticUiSnapshot& runtimeSnapshot() const noexcept { return snapshot_; }
    void reevaluate();

signals:
    void changed();

private:
    enum class PendingCommand { None, Check, Preview, Send, Retry, Cancel, Discard };
    [[nodiscard]] std::chrono::system_clock::time_point wallNow() const noexcept;
    [[nodiscard]] std::chrono::steady_clock::time_point steadyNow() const noexcept;
    [[nodiscard]] bool currentScope() const;
    [[nodiscard]] bool currentOperation() const;
    [[nodiscard]] bool validPreview() const;
    [[nodiscard]] bool validReceipt() const;
    [[nodiscard]] bool dispatch(const DiagnosticUiCommand& command, PendingCommand pending);
    void resetConsent();
    void synchronizeLifecycle();
    void scheduleExpiry();

    DiagnosticsControllerOptions options_;
    QPointer<ClientLifecycleController> lifecycle_;
    bool attached_{false};
    DiagnosticUiSnapshot snapshot_;
    bool consentChecked_{false};
    bool includeCounters_{false};
    std::uint64_t consentRevision_{0};
    std::string consentBody_;
    std::optional<DiagnosticUiFence> consentFence_;
    PendingCommand pendingCommand_{PendingCommand::None};
    bool dispatching_{false};
    std::optional<DiagnosticUiFence> cancelledFence_;
    std::string retainedTicket_;
    std::optional<std::chrono::system_clock::time_point> retainedExpiry_;
    std::optional<std::chrono::steady_clock::time_point> retainedDeadline_;
    QString localError_{QStringLiteral("none")};
    QTimer expiryTimer_;
};

} // namespace devour::app
