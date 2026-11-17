#pragma once
#include "client_runtime/RuntimeCommandTypes.h"
#include "client_runtime/OperationAdmission.h"
#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <functional>
#include <map>
#include <memory>
#include <atomic>
#include <QMetaObject>
#include <QObject>
namespace devour::app { class ClientOrchestrator; class SplitTunnelController; }
namespace devour::control { struct ClientSnapshot; }
namespace devour::client_runtime {
class RuntimeAccountCommands;
class RuntimePolicyCommands;
class RuntimePresentationCommands;
class RuntimeLanguagePreferences;
class RuntimeLogReader;
struct RuntimeCommandServices {
    app::SplitTunnelController* split{};
    RuntimeLanguagePreferences* language{};
};
struct RuntimeCommandRequest {
    QString command, operationId;
    quint64 expectedRevision{};
    QJsonObject parameters;
    QByteArray privateInput;
    QString confirmationToken;
    bool confirmationReview{};
    // Supplied by the authenticated broker, never from the wire parameters.
    QString peerBinding;
    qint64 deadlineUnixMs{};
    std::optional<RuntimeOperationToken> parentWorkflow;
    std::optional<RuntimeMutationTicket> admissionTicket;
};
// Owner-thread adapter for current services. No second orchestrator, native
// transport, manual Stop/Start, frontend store writer or presentation authority.
class RuntimeCommands final {
public:
    using TicketSource=std::function<RuntimeMutationTicket()>;
    using ReceiptSource=std::function<std::optional<RuntimeConnectionReceipt>(const std::string&,const QJsonObject&)>;
    RuntimeCommands(app::ClientOrchestrator&,TicketSource,ReceiptSource,RuntimeCommandServices={});
    ~RuntimeCommands();
    [[nodiscard]] static bool supports(const QString&);
    [[nodiscard]] RuntimeCommandResult execute(RuntimeCommandRequest);
    [[nodiscard]] RuntimeCommandResult query(const QString& operationId);
    [[nodiscard]] QJsonObject snapshot() const;
    void revokePending();
    [[nodiscard]] bool handlesOperation(const QString&) const;
    void projectSnapshot(control::ClientSnapshot&) const;
private:
    [[nodiscard]] RuntimeCommandResult backend(RuntimeCommandRequest&);
    [[nodiscard]] RuntimeCommandResult route(RuntimeCommandRequest&);
    void advancePending();
    [[nodiscard]] RuntimeMutationTicket currentTicket() const { return activeTicket_ ? *activeTicket_ : tickets_(); }
    [[nodiscard]] QByteArray effectBinding(const RuntimeCommandRequest&) const;
    struct Confirmation { QByteArray binding; qint64 expires{}; };
    struct Record { QString command; QByteArray binding; RuntimeCommandResult result; std::optional<RuntimeOperationToken> token; QJsonObject parameters; QString childOperation; QJsonObject completionPayload; RuntimeMutationTicket admissionTicket; };
    app::ClientOrchestrator& runtime_;
    TicketSource tickets_;
    ReceiptSource receipts_;
    RuntimeCommandServices services_;
    std::unique_ptr<RuntimeAccountCommands> accounts_;
    std::unique_ptr<RuntimePolicyCommands> policy_;
    std::unique_ptr<RuntimePresentationCommands> presentation_;
    std::unique_ptr<RuntimeLogReader> logs_;
    struct Preferences;
    std::unique_ptr<Preferences> preferences_;
    std::map<QString,Confirmation> confirmations_;
    std::map<QString,Record> records_;
    quint64 epoch_{};
    std::shared_ptr<std::atomic<quint64>> stageEpoch_{std::make_shared<std::atomic<quint64>>(0U)};
    QMetaObject::Connection poolPrepared_,lifecycleChanged_;
    bool advancing_{};
    std::unique_ptr<QObject> callbackContext_;
    std::optional<RuntimeMutationTicket> activeTicket_;
    QString dispatchingOperation_;
    void settleRecord(Record&,const RuntimeMutationTicket&);
};
} // namespace devour::client_runtime
