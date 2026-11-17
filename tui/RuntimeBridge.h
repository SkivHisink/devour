#pragma once

#include "cli/ControlClient.h"
#include <QObject>
#include <QTimer>
#include <QElapsedTimer>
#include <QThread>
#include <QHash>
#include <QQueue>
#include <functional>
#include <memory>

namespace devour::tui {
struct DispatchResult {
    bool ok{false};
    QString errorCode;
    QString operationId;
    QString operationState;
    bool confirmationRequired{false};
    bool draftStaged{false};
    bool outcomeUnknown{false};
    QJsonObject envelope; // Canonical public response; no private input or grants.
};
struct RouteDraft {
    control::RouteSnapshot route;
    quint64 baseRevision{0};
    bool present{false};
    bool conflict{false};
};
// Presentation-only A5 client. All blocking RPC runs on bounded worker lanes;
// owner Stop has an independent lane and navigation never constructs a runtime.
class RuntimeBridge : public QObject {
public:
    using Callback = std::function<void(const DispatchResult&)>;
    explicit RuntimeBridge(cli::ControlClientOptions options = {}, QObject* parent = nullptr);
    ~RuntimeBridge() override;
    // Queues the first read. attached() becomes true only on a valid A5 snapshot.
    bool attach();
    void detach();
    bool attached() const { return attached_; }
    bool busy() const { return queuedDispatches_ != 0; }
    const control::ClientSnapshot& snapshot() const { return snapshot_; }
    const RouteDraft& draft() const { return draft_; }
    QString lastError() const { return lastError_; }
    QString pendingCommand() const;
    QJsonObject pendingParameters() const;
    quint64 pendingRevision() const;
    quint64 snapshotAgeMilliseconds() const;
    int resnapshotCount() const { return resnapshotCount_; }
    // Bounded public workflow cache for real account/split/rooms/log panels.
    QJsonObject workflowPayload(const QString& command) const { return payloads_.value(command); }
    QJsonObject lastResponse() const { return lastResponse_; }
    void setChangedCallback(std::function<void()> callback) { changed_ = std::move(callback); }
    void dispatch(const QString& commandId, QJsonObject parameters, Callback callback = {},
        bool confirmed = false, control::SensitiveInput sensitiveInput = {}, QString operationId = {});
    void confirmPending(Callback callback = {});
    void cancelPending();
    void stageRoute(const QString& commandId, const QString& stableId);
    void applyDraft(Callback callback = {}, bool reviewedConflict = false);
    void discardDraft();
    void poll();
    void resnapshot();
private:
    struct PendingConfirmation;
    struct Lane;
    void submit(std::shared_ptr<PendingConfirmation>, Callback, bool ownerConfirmed);
    void observe(const QJsonObject&);
    void updateSnapshot(const control::ClientSnapshot&);
    void notify();
    bool mutationAvailable() const;
    cli::ControlClientOptions options_;
    std::unique_ptr<Lane> ordinary_, stop_;
    bool attached_{false}, attaching_{false}, polling_{false};
    control::ClientSnapshot snapshot_;
    RouteDraft draft_;
    std::unique_ptr<PendingConfirmation> pending_;
    QTimer pollTimer_;
    QString lastError_;
    int resnapshotCount_{0}, queuedDispatches_{0};
    quint64 generation_{0};
    QElapsedTimer snapshotClock_;
    quint64 ageAtReceipt_{0};
    QJsonObject lastResponse_;
    QHash<QString,QJsonObject> payloads_;
    QQueue<QString> payloadOrder_;
    std::function<void()> changed_;
};
} // namespace devour::tui
