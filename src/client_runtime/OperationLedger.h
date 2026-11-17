#pragma once

#include "client_runtime/DesiredConnectionStore.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace devour::client_runtime {

enum class RuntimeOperationKind : std::uint8_t {
    Start=1, Stop, Cancel, AccountSwitch, ExternalOwnerStop, AdministratorStop, Uninstall, Workflow
};
enum class RuntimeOperationPhase : std::uint8_t {
    Queued=1, NativePending, Succeeded, Failed, Revoked, OutcomeUnknown
};
enum class RuntimeNativeOutcome : std::uint8_t { Succeeded, Failed, OutcomeUnknown };

struct RuntimeOperationToken {
    std::string operationId;
    RuntimeOperationKind kind{RuntimeOperationKind::Start};
    std::uint64_t desiredRevision{}, cancelEpoch{};
    RuntimeConnectionBinding binding;
    std::optional<RuntimeConnectionReceipt> expectedReceipt;
    bool operator==(const RuntimeOperationToken&) const = default;
};
// Immutable admission proof. Native renewal/promotion may replace the live
// token but must never replace the parameters of the original operation ID.
struct RuntimeOperationParameters {
    RuntimeConnectionBinding binding;
    std::optional<RuntimeConnectionReceipt> expectedReceipt;
    std::string targetOperationId;
    bool operator==(const RuntimeOperationParameters&) const = default;
};
struct RuntimeOperationRecord {
    RuntimeOperationToken token;
    std::string parameterDigest;
    RuntimeOperationPhase phase{RuntimeOperationPhase::Queued};
    std::optional<RuntimeConnectionReceipt> receipt;
    std::uint64_t completedRevision{};
    std::string lastNativeBoundary;
    RuntimeNativeOutcome lastNativeOutcome{RuntimeNativeOutcome::OutcomeUnknown};
    std::uint64_t nativeSequence{};
    std::string lastNativeSelectionId;
    // Absent for legacy A4 records; callers must not infer original parameters
    // from a token that may already have been renewed or promoted.
    std::optional<RuntimeOperationParameters> admittedParameters;
    bool operator==(const RuntimeOperationRecord&) const = default;
};
inline constexpr std::size_t RuntimeOperationRetention=64U;
struct RuntimeStateSnapshot {
    std::uint64_t revision{}, cancelEpoch{}, revokedThrough{};
    DesiredConnectionState desired;
    std::vector<RuntimeOperationRecord> operations;
    // Bounded no-false-negative retired-ID fence. A possible hit outside the
    // retained exact ledger fails closed; history is never cleared on eviction.
    std::array<std::uint8_t,8192U> usedOperationIds{};
    bool operator==(const RuntimeStateSnapshot&) const = default;
};

[[nodiscard]] bool terminalRuntimeOperation(RuntimeOperationPhase) noexcept;
[[nodiscard]] const RuntimeOperationRecord* findRuntimeOperation(
    const RuntimeStateSnapshot&,const std::string&) noexcept;
[[nodiscard]] bool validRuntimeState(const RuntimeStateSnapshot&) noexcept;
void retainRuntimeOperations(RuntimeStateSnapshot&);
[[nodiscard]] bool runtimeOperationWasUsed(const RuntimeStateSnapshot&,const std::string&);
[[nodiscard]] bool rememberRuntimeOperation(RuntimeStateSnapshot&,const std::string&);

} // namespace devour::client_runtime
