#pragma once
#include "client_runtime/RuntimeAdmission.h"
#include "client_runtime/RuntimeCommandTypes.h"
#include "client_runtime/RuntimeKeyPool.h"
#include <QByteArray>
#include <QPointer>
#include <functional>
namespace devour::app { class ClientOrchestrator; }
namespace devour::client_runtime {
// Runtime-owned adapters. The caller supplies the same owner ticket used for
// the protected stores; no frontend receives account/index/catalog writers.
class RuntimeAccountCommands final {
public:
    using TicketSource=std::function<RuntimeMutationTicket()>;
    RuntimeAccountCommands(app::ClientOrchestrator&,TicketSource,RuntimeKeyPool* = nullptr);
    [[nodiscard]] QJsonObject snapshot() const;
    [[nodiscard]] RuntimeCommandResult completion(const QJsonObject& scope) const;
    [[nodiscard]] RuntimeCommandResult execute(QString command,QJsonObject parameters={},QByteArray privateInput={});
private:
    [[nodiscard]] RuntimeKeyPool* pool() const;
    app::ClientOrchestrator& runtime_;
    TicketSource tickets_;
    QPointer<RuntimeKeyPool> pool_;
};
} // namespace devour::client_runtime
