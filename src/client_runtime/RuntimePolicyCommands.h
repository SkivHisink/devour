#pragma once

#include "client_runtime/RuntimeAdmission.h"
#include "client_runtime/RuntimeCommandTypes.h"
#include "app/ProtectionController.h"
#include "app/SplitTunnelController.h"
#include <QPointer>
#include <QObject>
#include <functional>
#include <optional>
#include <map>
#include <deque>

namespace devour::app { class ClientOrchestrator; }
namespace devour::client_runtime {

// Borrows the current controller services. Construction creates no settings,
// timer, transport or native dependency. The shipped GUI does not construct it.
class RuntimePolicyCommands final : public QObject {
public:
    using TicketSource = std::function<RuntimeMutationTicket()>;
    RuntimePolicyCommands(app::ClientOrchestrator&, app::SplitTunnelController*, TicketSource);
    [[nodiscard]] RuntimeCommandResult execute(const QString&, const QJsonObject&, QByteArray privateInput = {});
    [[nodiscard]] QJsonObject snapshot() const;
    [[nodiscard]] quint64 revision() const;
    [[nodiscard]] RuntimeCommandResult completion(const QString& policyOperationId = {}) const;
    // Stop retains the owner lease but invalidates pending policy work. A
    // nested backend admission rechecks this epoch before storing a candidate.
    void revokePending();
private:
    struct Draft {
        app::RuntimeSplitPolicyDraft candidate;
        QString siteMode;
    };
    struct PendingProtection {
        agent::ProtectionOperation operation;
        agent::ProtectionMutation mutation;
        QString key;
        quint64 context{};
        quint64 sequence{};
    };
    [[nodiscard]] RuntimeCommandResult executeAvailable(const QString&, const QJsonObject&);
    [[nodiscard]] RuntimeCommandResult protectionCommand(const QString&, const QJsonObject&);
    [[nodiscard]] RuntimeCommandResult splitCommand(const QString&, const QJsonObject&);
    [[nodiscard]] RuntimeCommandResult result(RuntimeCommandStatus, QString reason, QString source,
        QJsonObject payload = {}) const;
    [[nodiscard]] Draft currentDraft() const;
    [[nodiscard]] QJsonObject splitSnapshot() const;
    void trimProtectionHistory();
    app::ClientOrchestrator& runtime_;
    QPointer<app::ProtectionController> protection_;
    QPointer<app::SplitTunnelController> split_;
    TicketSource tickets_;
    std::optional<Draft> sitesDraft_;
    std::optional<Draft> appsDraft_;
    std::optional<PendingProtection> pendingProtection_;
    mutable std::map<QString, RuntimeCommandResult> protectionOutcomes_;
    std::map<QString, QString> protectionAliases_;
    std::deque<QString> protectionRetentionRoots_;
    bool armingProtection_{false};
    bool applying_{false};
    quint64 commandEpoch_{1U};
    mutable quint64 revision_{1U};
    mutable QByteArray observedState_;
};
} // namespace devour::client_runtime
