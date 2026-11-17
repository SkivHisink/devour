#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

inline constexpr std::uint32_t ConnectionDiagnosticTotalBudgetMilliseconds = 15000U;
inline constexpr std::uint32_t ConnectionDiagnosticStageBudgetMilliseconds = 3000U;
inline constexpr std::uint32_t ConnectionDiagnosticIpcBudgetMilliseconds = 1000U;
inline constexpr std::uint8_t ConnectionDiagnosticAllStagesMask = 0x0fU;
inline constexpr std::uint8_t ConnectionDiagnosticWireGuardMask = 0x01U;
inline constexpr std::uint8_t ConnectionDiagnosticAmneziaWireGuardMask = 0x02U;
using OpaqueOperationId = std::string;
using OpaqueJobId = std::string;

// One admission budget for the complete diagnostic IPC exchange. Encoding,
// connect, identity verification, handshake, payload and ACK share this fixed
// deadline. The explicit clock arguments also permit offline phase tests.
class ConnectionDiagnosticIpcBudget final {
public:
    using Clock = std::chrono::steady_clock;
    ConnectionDiagnosticIpcBudget(Clock::time_point admittedAt,
        std::chrono::milliseconds connectLimit, std::chrono::milliseconds requestLimit) noexcept;
    [[nodiscard]] Clock::time_point deadline() const noexcept { return deadline_; }
    [[nodiscard]] std::chrono::milliseconds remaining(Clock::time_point now) const noexcept;
private:
    Clock::time_point deadline_;
};

enum class ConnectionDiagnosticStage : std::uint8_t { Dns, Entry, Exit, Http204 };
enum class ConnectionDiagnosticOutcome : std::uint8_t { Pending, Running, Passed, Failed, TimedOut, Skipped, Cancelled };
enum class ConnectionDiagnosticReason : std::uint8_t {
    None, CapabilityUnavailable, NoActiveSession, Busy, OwnerMismatch,
    SessionChanged, AgentStopping, NativeUnavailable, PrerequisiteUnavailable,
    DnsUnanswered, EngineNotReady, HandshakeStale, PeerReceiveUnobserved,
    BindingUnproven, BindingEscaped, LocalProxy, TlsUnconfirmed,
    Non204, ExitIdentityUnconfirmed, Deadline, UserCancelled, DrainPending,
};
enum class DiagnosticJobState : std::uint8_t { Running = 1, Completed, Cancelled, Invalidated, TimedOut };
enum class DiagnosticProtocol : std::uint8_t { Unsupported, WireGuard, AmneziaWireGuard };
enum class ConnectionDiagnosticTimingProvenance : std::uint8_t {
    Unavailable, WindowsQpcSteadyNanoseconds,
};
enum class ConnectionDiagnosticError : std::uint8_t {
    None, CapabilityUnavailable, InvalidRequest, Busy, OwnerMismatch,
    NotFound, Unavailable, InvalidResponse, Stopping,
};

struct ConnectionDiagnosticStageResult {
    ConnectionDiagnosticStage stage{ConnectionDiagnosticStage::Dns};
    ConnectionDiagnosticOutcome outcome{ConnectionDiagnosticOutcome::Pending};
    ConnectionDiagnosticReason reason{ConnectionDiagnosticReason::None};
    std::uint32_t durationMilliseconds{0U};
    // Actual native QPC/steady timestamps, exact signed64 CBOR integers. A
    // copied snapshot never reanchors a stage. Unattempted stages omit both.
    std::optional<std::int64_t> startedSteadyNanoseconds;
    std::optional<std::int64_t> completedSteadyNanoseconds;
    [[nodiscard]] bool operator==(const ConnectionDiagnosticStageResult&) const noexcept = default;
};

struct ConnectionDiagnosticCapabilities {
    bool available{false};
    std::uint8_t version{1U};
    std::uint8_t supportedStageMask{0U};
    std::uint8_t supportedProtocolMask{0U};
    std::uint16_t maximumTotalMilliseconds{ConnectionDiagnosticTotalBudgetMilliseconds};
    std::uint16_t maximumStageMilliseconds{ConnectionDiagnosticStageBudgetMilliseconds};
    bool cancellable{false};
    std::uint8_t maximumConcurrentJobs{1U};
    [[nodiscard]] bool operator==(const ConnectionDiagnosticCapabilities&) const noexcept = default;
};

struct ConnectionDiagnosticJobStatus {
    OpaqueJobId job;
    std::uint32_t revision{0U};
    DiagnosticJobState state{DiagnosticJobState::Running};
    DiagnosticProtocol protocol{DiagnosticProtocol::Unsupported};
    std::uint32_t elapsedMilliseconds{0U};
    std::array<ConnectionDiagnosticStageResult, 4U> stages{{
        {.stage = ConnectionDiagnosticStage::Dns}, {.stage = ConnectionDiagnosticStage::Entry},
        {.stage = ConnectionDiagnosticStage::Exit}, {.stage = ConnectionDiagnosticStage::Http204},
    }};
    bool draining{false};
    ConnectionDiagnosticTimingProvenance timingProvenance{ConnectionDiagnosticTimingProvenance::Unavailable};
    std::optional<std::int64_t> startedSteadyNanoseconds;
    std::optional<std::int64_t> completedSteadyNanoseconds;
    [[nodiscard]] bool operator==(const ConnectionDiagnosticJobStatus&) const noexcept = default;
};

struct ConnectionDiagnosticJobResult {
    ConnectionDiagnosticError error{ConnectionDiagnosticError::CapabilityUnavailable};
    std::optional<ConnectionDiagnosticJobStatus> status;
    [[nodiscard]] bool succeeded() const noexcept { return error == ConnectionDiagnosticError::None && status.has_value(); }
    [[nodiscard]] bool operator==(const ConnectionDiagnosticJobResult&) const noexcept = default;
};
using DiagnosticStartResult = ConnectionDiagnosticJobResult;
using DiagnosticPollResult = ConnectionDiagnosticJobResult;
using DiagnosticCancelResult = ConnectionDiagnosticJobResult;

[[nodiscard]] bool isCanonicalDiagnosticId(std::string_view value) noexcept;
[[nodiscard]] bool isValidConnectionDiagnosticCapabilities(const ConnectionDiagnosticCapabilities&) noexcept;
[[nodiscard]] bool isValidConnectionDiagnosticJobStatus(const ConnectionDiagnosticJobStatus&) noexcept;
[[nodiscard]] bool isValidConnectionDiagnosticJobResult(const ConnectionDiagnosticJobResult&) noexcept;

} // namespace devour::agent
