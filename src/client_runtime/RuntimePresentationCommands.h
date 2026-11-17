#pragma once

#include "client_runtime/RuntimeCommandTypes.h"
#include "client_runtime/RuntimeAdmission.h"
#include "app/DiagnosticsUiSnapshot.h"
#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <functional>
#include <optional>
#include <memory>

namespace devour::app {
class ClientOrchestrator;
class LocalNetworkController;
class DiagnosticsController;
}
namespace devour::client_runtime {
class RuntimeLanguagePreferences;
struct RuntimePresentationServices {
    app::ClientOrchestrator* runtime{};
    app::LocalNetworkController* localNetworks{};
    app::DiagnosticsController* diagnostics{};
    RuntimeLanguagePreferences* language{};
    std::function<RuntimeMutationTicket()> ticket;
};

// Borrows the already owned services. Construction never probes, opens stores,
// starts a worker, installs a component, checks a network or submits diagnostics.
class RuntimePresentationCommands final {
public:
    explicit RuntimePresentationCommands(RuntimePresentationServices services);
    ~RuntimePresentationCommands();
    [[nodiscard]] RuntimeCommandResult execute(const QString& command,
        const QJsonObject& parameters, QByteArray privateInput = {});
    [[nodiscard]] QJsonObject snapshot() const;
    [[nodiscard]] RuntimeCommandResult completion(const QString& command, const QJsonObject& parameters,
        const RuntimeCommandResult& pendingResult) const;
private:
    [[nodiscard]] RuntimeCommandResult rooms(const QString&, const QJsonObject&, QByteArray&);
    [[nodiscard]] RuntimeCommandResult diagnostics(const QString&, const QJsonObject&);
    [[nodiscard]] bool jobCurrent() const;
    RuntimePresentationServices services_;
    QString diagnosticJob_;
    std::optional<app::DiagnosticUiFence> diagnosticFence_;
    bool diagnosticCancelled_{};
    bool diagnosticMayAdvance_{};
    quint64 diagnosticPreviewRevision_{};
    struct PendingRoom;
    std::unique_ptr<PendingRoom> pendingRoom_;
};
} // namespace devour::client_runtime
