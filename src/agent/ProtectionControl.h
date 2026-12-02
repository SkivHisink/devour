#pragma once

#include "agent/DiagnosticActor.h"
#include "agent/ProtectionState.h"

#include <functional>
#include <optional>

namespace devour::agent {

// Public DTOs contain no principal, logon, process proof, journal path or clock anchor.
enum class ProtectionOperation : std::uint8_t { SetMode = 1, Pause = 2, Resume = 3, Release = 4, Reattach = 5, DisconnectProtected = 6 };
enum class ProtectionObservation : std::uint8_t { Unknown = 0, Absent = 1, Open = 2, Protected = 3 };
enum class OwnerStopCleanup : std::uint8_t { None = 0, Retrying = 1, EmergencySweepCompleted = 2, EmergencySweepFailed = 3 };

struct ProtectionMutation {
    protection::Generation expected;
    protection::ProtectionMode mode{protection::ProtectionMode::NoBlocking};
    std::uint32_t pauseSeconds{0U};
};

struct ProtectionSnapshot {
    bool available{false};
    protection::ProtectionMode mode{protection::ProtectionMode::NoBlocking};
    protection::ProtectionPhase phase{protection::ProtectionPhase::IdleOpen};
    protection::Generation generation;
    protection::ProtectionCapabilities capabilities;
    ProtectionObservation observed{ProtectionObservation::Unknown};
    std::uint32_t remainingPauseSeconds{0U};
    bool profileExpired{false};
    bool lanRestoreRequired{false};
    protection::ProtectionError error{protection::ProtectionError::Unavailable};
    // Exact status proof that a former Normal request ended. The current
    // preference may already be Strict/NoBlocking; IdleOpen alone is not proof.
    bool normalRequestReleased{false};
    // Command 39 authenticates its own idempotency receipt generation. The
    // current journal generation may include an automatic logon reattach or
    // later mutations and cannot identify that request on its own.
    std::optional<protection::Generation> reconnectEpoch;
    // Durable revocation watermark. It survives newer Starts and preferences;
    // it does not certify that native Stop cleanup has completed.
    // An enrolled caller may read this alone in an unavailable/busy snapshot;
    // that response's generation is the Stop epoch, never another owner's.
    std::optional<protection::Generation> lastOwnerStop;
    // Explicit Start only: an enrolled future owner may obtain this private
    // grant after fresh clean/debt handoff admission. It carries no former
    // owner's status and must never be requested by automatic recovery.
    std::optional<protection::Generation> explicitStartAuthority;
    // Both emergency outcomes retain cleanup debt. Neither grants a new Start.
    OwnerStopCleanup ownerStopCleanup{OwnerStopCleanup::None};
};

[[nodiscard]] bool validProtectionMutation(ProtectionOperation, const ProtectionMutation&) noexcept;
[[nodiscard]] bool validProtectionSnapshot(const ProtectionSnapshot&) noexcept;

struct LocalAgentWireRequest;
struct LocalAgentWireResponse;

// Only the authenticated pipe can supply actors. The generation is captured
// before the handshake so a delayed legacy request cannot cross a newer lease.
class IProtectionControl {
public:
    [[nodiscard]] virtual protection::Generation captureGeneration() const noexcept = 0;
    // Owner-release discovery cannot wait for native/session observations.
    // Implementations without a bounded snapshot fail without dispatching.
    [[nodiscard]] virtual ProtectionSnapshot ownerReleaseStatus(const AuthenticatedDiagnosticActor&)
        { return {}; }
    // A reconnect receipt is a separate authority from Stop discovery. The
    // service must prove its retained/released state for this exact epoch.
    [[nodiscard]] virtual ProtectionSnapshot reconnectStatus(const AuthenticatedDiagnosticActor&,
        const protection::Generation&) { return {}; }
    [[nodiscard]] virtual LocalAgentWireResponse handle(
        const AuthenticatedDiagnosticActor&, const LocalAgentWireRequest&,
        const protection::Generation& captured,
        const std::function<LocalAgentWireResponse()>& legacy) = 0;
    virtual ~IProtectionControl() = default;
};

} // namespace devour::agent
