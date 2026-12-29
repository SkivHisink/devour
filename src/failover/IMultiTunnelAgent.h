#pragma once

#include "failover/FailoverTypes.h"

#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace devour::failover {

// Identifies one tunnel instance owned by the agent. Zero is never a valid
// instance, so a default-constructed handle cannot be mistaken for one.
using TunnelHandle = std::uint64_t;

inline constexpr TunnelHandle InvalidTunnelHandle = 0U;

// What a given agent implementation can actually do. `IVpnAgent`-backed
// composition cannot hold a second tunnel open, and the pool must not assume
// otherwise: promising warm standby on a backend that lacks it silently
// degrades into break-before-make.
struct TunnelAgentCapabilities {
    // A prepared tunnel can sit ready without carrying traffic.
    bool supportsWarmStandby{false};
    // A replaced tunnel can keep serving existing flows while new flows move.
    bool supportsDrain{false};
    // The same inner identity survives moving between entry points. Only a
    // server-side continuity guarantee can set this.
    bool supportsStableInnerIdentity{false};
    std::size_t maximumConcurrentTunnels{1U};
    // Generic prepare/activate can replace a live active tunnel. A backend
    // with only the dedicated prepareStandby/promoteStandby path leaves this
    // false so ordinary failover still tears down the old active first.
    bool supportsMakeBeforeBreak{false};
    // The running service gave no answer. That is not a verdict that it
    // cannot hold a reserve, so it must never retire one.
    bool unanswered{false};
};

struct TunnelPrepareResult {
    TunnelHandle handle{InvalidTunnelHandle};
    std::string errorCode;
    // A lost prepare reply can still leave an owned operation and tunnel.
    // The caller must retain this handle and reconcile it through health;
    // uncertainty is not a failed candidate or proof that the slot is empty.
    bool awaitingConfirmation{false};
    // Reconciliation may return the original operation's candidate rather
    // than the new candidate requested by a later call.
    std::string candidateId;

    [[nodiscard]] bool prepared() const noexcept
    {
        return handle != InvalidTunnelHandle && errorCode.empty() &&
            !awaitingConfirmation;
    }

    [[nodiscard]] static TunnelPrepareResult success(
        const TunnelHandle handle, std::string candidateId = {})
    {
        return {.handle = handle, .errorCode = {},
            .candidateId = std::move(candidateId)};
    }

    [[nodiscard]] static TunnelPrepareResult pending(
        const TunnelHandle handle, std::string candidateId,
        std::string errorCode)
    {
        return {.handle = handle, .errorCode = std::move(errorCode),
            .awaitingConfirmation = true,
            .candidateId = std::move(candidateId)};
    }

    [[nodiscard]] static TunnelPrepareResult failure(std::string errorCode)
    {
        return {
            .handle = InvalidTunnelHandle,
            .errorCode = std::move(errorCode),
        };
    }
};

struct StandbySupportStatus {
    bool supported{false};
    StandbyUnavailableReason reason{
        StandbyUnavailableReason::AgentUnsupported};
    // The agent has not said yet whether it supports this reserve.
    bool unanswered{false};
};

enum class CandidatePreference {
    Incompatible,
    Normal,
    Preferred,
};

struct TunnelPromotionResult {
    bool promoted{false};
    std::string errorCode;
    bool oldActiveRetained{false};
    bool protectedTerminal{false};
};

// One tunnel instance as seen by the pool controller.
struct TunnelDescriptor {
    TunnelHandle handle{InvalidTunnelHandle};
    std::string candidateId;
    PathState state{PathState::Preparing};
};

struct ServiceStandbyDiscovery {
    std::optional<TunnelDescriptor> reserve;
    bool pending{false};
};

// Multi-tunnel replacement for `IVpnAgent`.
//
// The single-tunnel contract could not express make-before-break: its
// `disconnect()` takes no argument, so "tear down the old one" and "tear down
// everything" are the same call. Here every lifecycle operation names the
// instance it acts on.
//
// Intended ordering for a seamless handover:
//
//   prepare(next) -> health(next) until ready -> activate(next)
//     -> drain(previous) -> destroy(previous)
//
// The kill switch stays process-global on purpose: leak-blocking policy has a
// single owner, and per-tunnel firewall ownership would race during handover.
class IMultiTunnelAgent {
public:
    [[nodiscard]] virtual TunnelAgentCapabilities capabilities() const = 0;

    // Local policy and previously observed capabilities only. Selection may
    // call this for every candidate before a primary dial, so it must not
    // perform IPC or pump events. Prepare remains the admission authority.
    [[nodiscard]] virtual CandidatePreference candidatePreference(const Candidate&) const
    {
        return CandidatePreference::Normal;
    }

    // Bring up a tunnel WITHOUT moving user traffic onto it.
    [[nodiscard]] virtual TunnelPrepareResult prepare(
        const Candidate& candidate) = 0;

    // A bounded offline pass for an established request may settle the old
    // automatic disconnect's cleanup before preparing its replacement.
    [[nodiscard]] virtual TunnelPrepareResult prepareForRecovery(const Candidate& candidate)
    {
        return prepare(candidate);
    }

    // Whether this backend can maintain the supplied reserve candidate beside
    // its current active tunnel. This tests the actual active/reserve pair;
    // asking with the active candidate would test a different pair and must
    // not be used as a prerequisite for a mixed-protocol reserve.
    [[nodiscard]] virtual StandbySupportStatus standbySupport(
        const Candidate&) const
    {
        return {};
    }

    // A service can keep a reserve alive across a client restart. Observe
    // that slot before selecting a candidate or declaring standby unsupported.
    [[nodiscard]] virtual ServiceStandbyDiscovery discoverServiceStandby()
    {
        return {};
    }

    // Bring up a tunnel as reserve only: no user routes, no DNS ownership and
    // no traffic assignment. Legacy adapters refuse by default.
    [[nodiscard]] virtual TunnelPrepareResult prepareStandby(
        const Candidate&)
    {
        return TunnelPrepareResult::failure("standby_unsupported");
    }

    // Atomically move the active role from `expectedActiveHandle` to
    // `reserveHandle`. A failed result must say whether the old active path
    // was retained or the backend ended in a protected terminal state.
    [[nodiscard]] virtual TunnelPromotionResult promoteStandby(
        TunnelHandle expectedActiveHandle,
        TunnelHandle reserveHandle)
    {
        (void)expectedActiveHandle;
        (void)reserveHandle;
        return {
            .promoted = false,
            .errorCode = "standby_unsupported",
            .oldActiveRetained = false,
            .protectedTerminal = false,
        };
    }

    // Make the tunnel the destination for new flows. Returns false when the
    // handle is unknown or the instance is not ready.
    [[nodiscard]] virtual bool activate(TunnelHandle handle) = 0;

    // Optional local bookkeeping after an already completed prepare. This
    // method must never perform IPC/native work, wait, pump events or invoke
    // callbacks. nullopt declines without mutation; a value is activate's
    // final verdict. The caller must hold the same serialization as activate.
    [[nodiscard]] virtual std::optional<bool> tryActivateLocally(TunnelHandle)
    {
        return std::nullopt;
    }

    // Stop assigning new flows without tearing existing ones down. Backends
    // without drain support may treat this as a no-op; check capabilities.
    virtual void drain(TunnelHandle handle) = 0;

    // Release the instance and every resource it owns.
    virtual void destroy(TunnelHandle handle) = 0;

    // Bounded automatic teardown. A true result means the backend takes
    // responsibility for all roles, including verification of any remaining
    // cleanup debt before a subsequent prepareForRecovery().
    [[nodiscard]] virtual bool destroyForRecovery(TunnelHandle handle)
    {
        destroy(handle);
        return false;
    }

    // Release a reserve instance. Backends must opt in so a legacy
    // single-tunnel adapter cannot accidentally drop the active path through
    // this standby-only call.
    [[nodiscard]] virtual bool dropStandby(TunnelHandle)
    {
        return false;
    }

    [[nodiscard]] virtual HealthSnapshot health(TunnelHandle handle) = 0;

    // Schedule a fresh proof for this reserve identity. Network I/O runs on
    // the agent's probe worker and subsequent health reads observe the result.
    virtual void requestStandbyEgressProof(TunnelHandle) {}

    [[nodiscard]] virtual PathState pathState(
        TunnelHandle handle) const = 0;

    // Every instance the agent currently owns. After a crash this is how the
    // controller finds tunnels it did not create in this process lifetime.
    [[nodiscard]] virtual std::vector<TunnelDescriptor> tunnels() const = 0;

    [[nodiscard]] virtual std::optional<TunnelHandle>
    activeTunnel() const = 0;

    virtual void enableKillSwitch() = 0;
    virtual void disableKillSwitch() = 0;
    [[nodiscard]] virtual bool isKillSwitchEnabled() const = 0;
    [[nodiscard]] virtual bool adoptServiceOwnedCleanup(bool, bool) { return false; }

    virtual ~IMultiTunnelAgent() = default;
};

} // namespace devour::failover
