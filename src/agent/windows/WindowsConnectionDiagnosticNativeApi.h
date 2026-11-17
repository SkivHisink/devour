#pragma once

#ifdef _WIN32

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace devour::agent {

// Private service/native ABI. None of these endpoints, addresses or epochs is
// a wire, QML, log or diagnostic-upload field. The service supplies trusted
// immutable policy; primitives never accept endpoint policy from the GUI.
using WindowsDiagnosticSteadyTime = std::chrono::steady_clock::time_point;

[[nodiscard]] std::int64_t windowsDiagnosticSteadyNanoseconds(
    WindowsDiagnosticSteadyTime value) noexcept;

class IWindowsDiagnosticSteadyClock {
public:
    [[nodiscard]] virtual WindowsDiagnosticSteadyTime now() const noexcept = 0;
    virtual ~IWindowsDiagnosticSteadyClock() = default;
};

class WindowsDiagnosticSystemSteadyClock final
    : public IWindowsDiagnosticSteadyClock {
public:
    [[nodiscard]] WindowsDiagnosticSteadyTime now() const noexcept override;
};

struct WindowsDiagnosticBudget {
    WindowsDiagnosticSteadyTime jobDeadline;
    WindowsDiagnosticSteadyTime stageDeadline;
    std::stop_token stop;
};

enum class WindowsDiagnosticNativeOutcome : std::uint8_t {
    Passed, Failed, TimedOut, Skipped, Cancelled,
};

enum class WindowsDiagnosticNativeReason : std::uint8_t {
    None, NativeUnavailable, BindingUnproven, BindingEscaped, LocalProxy,
    PrerequisiteUnavailable, DnsUnanswered, EngineNotReady, HandshakeStale,
    PeerReceiveUnobserved, TlsUnconfirmed, Non204, ExitIdentityUnconfirmed,
    Deadline, UserCancelled, SessionChanged, Busy, DrainPending,
};

enum class WindowsDiagnosticNativeEvidence : std::uint8_t {
    None, BoundDns, AuthenticatedEngineHandshakePeerRx,
    BoundEgress, BoundHttps204,
};

struct WindowsDiagnosticNativeVerdict {
    WindowsDiagnosticNativeOutcome outcome{WindowsDiagnosticNativeOutcome::Skipped};
    WindowsDiagnosticNativeReason reason{WindowsDiagnosticNativeReason::NativeUnavailable};
    WindowsDiagnosticNativeEvidence evidence{WindowsDiagnosticNativeEvidence::None};
    std::int64_t startedSteadyNanoseconds{0};
    std::int64_t completedSteadyNanoseconds{0};
    bool actuallyStarted{false};
};

struct WindowsDiagnosticApprovedEndpoint {
    std::string asciiHost;
    std::string originFormPath;
    std::optional<std::array<std::uint8_t, 32>> publicSpkiSha256;
    std::uint64_t policyEpoch{0};
    bool requireExitRegion{false};
    std::string expectedExitRegion;
};

struct WindowsDiagnosticBoundNetwork {
    std::uint64_t interfaceLuid{0};
    std::uint32_t interfaceIndex{0};
    std::vector<std::string> preferredLocalAddresses; // <=8
    std::vector<std::string> approvedTunnelDns; // <=4, no appended fallback
    std::vector<std::string> tunnelPrefixes; // <=8 numeric CIDR
    std::uint64_t bindingEpoch{0};
    WindowsDiagnosticSteadyTime observedAt{};
};

struct WindowsDiagnosticResolvedAddresses {
    WindowsDiagnosticNativeVerdict verdict;
    std::vector<std::string> addresses; // <=8, exact verified answer owner
    std::uint64_t endpointEpoch{0};
    std::uint64_t bindingEpoch{0};
    WindowsDiagnosticSteadyTime observedAt{};
};

struct WindowsDiagnosticNativeCapabilities {
    bool boundDns{false};
    bool boundUdpEgress{false};
    bool boundHttps204{false};
};

enum class WindowsDiagnosticNativeDrainState : std::uint8_t {
    Quiescent, Running, Quarantined,
};

class IWindowsDiagnosticNativeOperations;

class IWindowsConnectionDiagnosticNativeApi {
public:
    [[nodiscard]] virtual WindowsDiagnosticNativeCapabilities capabilities() const noexcept = 0;
    [[nodiscard]] virtual WindowsDiagnosticResolvedAddresses resolve(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept = 0;
    [[nodiscard]] virtual WindowsDiagnosticNativeVerdict proveEgress(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept = 0;
    [[nodiscard]] virtual WindowsDiagnosticNativeVerdict request204(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticResolvedAddresses&, const WindowsDiagnosticBudget&) noexcept = 0;
    // Signal only. Native handles are closed by their one operation owner.
    virtual void requestStop() noexcept = 0;
    [[nodiscard]] virtual WindowsDiagnosticNativeDrainState drainState() const noexcept = 0;
    virtual ~IWindowsConnectionDiagnosticNativeApi() = default;
};

class WindowsConnectionDiagnosticNativeApi final
    : public IWindowsConnectionDiagnosticNativeApi {
public:
    explicit WindowsConnectionDiagnosticNativeApi(
        std::shared_ptr<IWindowsDiagnosticNativeOperations> operations);
    [[nodiscard]] WindowsDiagnosticNativeCapabilities capabilities() const noexcept override;
    [[nodiscard]] WindowsDiagnosticResolvedAddresses resolve(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept override;
    [[nodiscard]] WindowsDiagnosticNativeVerdict proveEgress(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticBudget&) noexcept override;
    [[nodiscard]] WindowsDiagnosticNativeVerdict request204(
        const WindowsDiagnosticBoundNetwork&, const WindowsDiagnosticApprovedEndpoint&,
        const WindowsDiagnosticResolvedAddresses&, const WindowsDiagnosticBudget&) noexcept override;
    void requestStop() noexcept override;
    [[nodiscard]] WindowsDiagnosticNativeDrainState drainState() const noexcept override;
private:
    std::shared_ptr<IWindowsDiagnosticNativeOperations> operations_;
};

} // namespace devour::agent

#endif
