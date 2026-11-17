#pragma once

#include "app/DiagnosticsPendingStore.h"
#include "app/DiagnosticsUiSnapshot.h"
#include "client/ClientApi.h"

#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <tuple>
#include <vector>

namespace devour::app {

struct DiagnosticsRuntimeIdentity {
    DiagnosticsPendingScope scope;
    bool enrolled{false};
    bool authenticatedSubmissionAvailable{false};
    bool checkAvailable{false};
};
struct DiagnosticsNativeUpdate {
    bool available{false};
    bool complete{false};
    std::vector<diagnostics::DiagnosticProbeObservation> observations;
    DiagnosticUiError error{DiagnosticUiError::None};
};
// Same-process informational receipt leases survive route/account runtime
// recomposition. Bounded tombstones are retained rather than evicted/reanchored.
class DiagnosticsReceiptLeaseRegistry final {
public:
    explicit DiagnosticsReceiptLeaseRegistry(std::size_t maximumEntries = 256U);
    [[nodiscard]] std::optional<std::chrono::steady_clock::time_point> retain(
        const DiagnosticsPendingScope&, std::string_view operationId,
        const client::PreparedDiagnosticsRequest&, std::chrono::steady_clock::time_point proposed) noexcept;
private:
    using Key = std::tuple<std::string, std::string, std::string, client::DiagnosticsRequestDigest>;
    std::mutex mutex_;
    std::map<Key, std::chrono::steady_clock::time_point> deadlines_;
    std::size_t maximumEntries_;
};
struct DiagnosticsSubmissionRuntimeOptions {
    // Called before I/O and again after it, before trust/floor. Production is
    // the existing serial credential/session owner; no second auth executor.
    std::function<DiagnosticsRuntimeIdentity()> identity;
    std::function<diagnostics::LocalDiagnosticProtocol()> currentProtocol;
    // Root's thread-safe attempt guard observes GUI scope/cancel immediately,
    // even while the serial worker is blocked in I/O. Empty denies all I/O.
    std::function<bool(const DiagnosticUiFence&)> currentAttempt;
    std::function<client::ClientApiResult<client::DiagnosticsSubmitResponse>(
        const client::PreparedDiagnosticsRequest&,const client::ClientApiRequestControl&)> submit;
    std::function<DiagnosticsNativeUpdate(diagnostics::DiagnosticGeneration,
        std::chrono::steady_clock::time_point,const client::ClientApiRequestControl&)> nativeStart;
    std::function<DiagnosticsNativeUpdate(diagnostics::DiagnosticGeneration,
        std::chrono::steady_clock::time_point,const client::ClientApiRequestControl&)> nativePoll;
    std::function<void(diagnostics::DiagnosticGeneration,const client::ClientApiRequestControl&)> nativeCancel;
    std::function<std::optional<client::DiagnosticCounters>()> counters;
    std::function<std::optional<client::DiagnosticsIdempotencyKey>()> newKey;
    std::function<std::optional<std::string>()> newOperationId;
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
    std::shared_ptr<DiagnosticsReceiptLeaseRegistry> receiptLeases;
};
struct DiagnosticsSubmissionConfiguration {
    client::DiagnosticPlatform platform{client::DiagnosticPlatform::Unknown};
    profile::SemanticVersion appVersion;
    profile::TrustedSigningKeys signingKeys;
    std::shared_ptr<const profile::IWallClock> wallClock;
    std::chrono::milliseconds retryDelay{5000};
};
// Synchronous commands for the existing serial worker. Native start/poll are
// short injected operations, POST is bounded by the caller's original control.
// Constructor/load/context do not probe or resend. Default options deny I/O.
class DiagnosticsSubmissionRuntime final {
public:
    DiagnosticsSubmissionRuntime(DiagnosticsSubmissionConfiguration,
        std::shared_ptr<IDiagnosticsPendingStore>,std::shared_ptr<profile::IManifestVersionStore>,
        DiagnosticsSubmissionRuntimeOptions={});
    ~DiagnosticsSubmissionRuntime();
    void setContext(DiagnosticUiFence,diagnostics::LocalDiagnosticProtocol);
    [[nodiscard]] DiagnosticUiSnapshot loadSaved();
    [[nodiscard]] DiagnosticUiSnapshot loadSaved(DiagnosticUiFence);
    [[nodiscard]] DiagnosticUiSnapshot execute(const DiagnosticUiCommand&,const client::ClientApiRequestControl& control={});
    [[nodiscard]] DiagnosticUiSnapshot snapshot() const;
private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace devour::app
