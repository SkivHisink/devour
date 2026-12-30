#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/ProtocolDescriptor.h"
#include "traffic/TrafficCounterIdentity.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

// Serialized by the version-1 Windows session journal. Existing values are
// append-only even though the contract is now shared by every VPN engine.
enum class VpnAdapterError : std::uint8_t {
    None = 0U,
    AlreadyActive = 1U,
    BackendUnavailable = 2U,
    InvalidConfiguration = 3U,
    NativePackingFailure = 4U,
    AdapterCreationFailure = 5U,
    ConfigurationFailure = 6U,
    NetworkGuardFailure = 7U,
    AdapterStateFailure = 8U,
    NetworkCommitFailure = 9U,
    ObservationFailure = 10U,
    CleanupFailure = 11U,
    EndpointResolutionFailure = 12U,
    EngineExited = 13U,
    EngineStartFailure = 14U,
    SharedDriverUpgradeRequired = 15U,
    ConnectDeadlineExceeded = 16U,
    Unauthorized = 17U,
    CertificatePinFailure = 18U,
    EgressProbeFailed = 19U,
    XrayProbeConnectFailure = 20U,
    XrayProbeSendFailure = 21U,
    XrayProbeReceiveFailure = 22U,
    XrayProbeTlsFailure = 23U,
    XrayProbeProxyFailure = 24U,
    XrayProbeInvalidResponse = 25U,
    AdapterOperationTimedOut = 26U,
    RetirementDebt = 27U,
    ForeignVpnFullTunnel = 28U,
    ForeignVpnInventoryUnavailable = 29U,
};

struct VpnAdapterResult {
    VpnAdapterError error{VpnAdapterError::None};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == VpnAdapterError::None;
    }
};

enum class EntryLiveness { Unknown, Alive, Dead };

struct VpnAdapterHealth {
    bool engineHealthy{false};
    bool nativeAuthenticated{false};
    bool rxObserved{false};
    bool hardFailure{false};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    // Whether readiness also needs received data (rxObserved). A
    // WireGuard-family engine proves its path with the handshake response it
    // received; Hysteria2 proves it with its own authenticated connection to
    // the server, and its TUN counters say nothing about that server.
    bool receiveRequired{true};
    traffic::TrafficCounterIdentity counterIdentity{};
    // Bounded native category only. Child stderr/configuration never crosses
    // this shared contract or the authenticated IPC response.
    VpnAdapterError error{VpnAdapterError::None};
    // A failed peer-statistics read is unknown telemetry. Cached counters
    // remain useful for display, but cannot establish fresh RX or a stall.
    bool peerStatisticsAvailable{true};
    // Numeric only: 0 unknown, 1 missing, 2 fresh, 3 stale, 4 future.
    // Freshness is the backend's configured handshake window; it is separate
    // from established-path liveness proved by native peer responses.
    std::uint8_t handshakeAgeBucket{0U};
    // Opaque native timestamp. Only equality within the same peer epoch
    // matters, so the session can detect a new response without a wall clock.
    std::uint64_t peerHandshakeTimestamp{0U};
    // Independent proof from this exact engine instance; never inferred from
    // handshake, traffic counters or another adapter's default route.
    bool dnsHealthy{false};
    bool egressProbeHealthy{false};
    bool probeFresh{false};
    std::optional<std::uint32_t> probeAgeMilliseconds;
    std::uint32_t lastProofError{0U};
    EgressProofKind proofKind{EgressProofKind::None};
    std::string actualExitRegion;
    // Separate diagnostic result after completed checks on this exact engine.
    // It never invalidates native authentication or entry liveness.
    bool confirmedEgressFailure{false};
    // Positive entry evidence: native signals, or successful exact-owned Xray
    // private-proxy traffic. Unknown cannot authenticate a new path.
    EntryLiveness entryLiveness{EntryLiveness::Unknown};
    // This process reported native authentication and tracks active VPN
    // streams independently of Direct traffic on the same interface.
    bool tracksVpnOutboundLiveness{false};
    // Repeated unanswered requests through the exact owned engine proxy.
    // Kept separate from lifecycle failure so the session can hand over
    // while the existing route and engine still belong to it.
    bool entryProbeUnanswered{false};
};

// Ready to carry traffic, as the engine itself judges it.
[[nodiscard]] constexpr bool vpnAdapterReady(
    const VpnAdapterHealth& health) noexcept
{
    return health.entryLiveness != EntryLiveness::Dead &&
        health.engineHealthy && health.nativeAuthenticated &&
        (health.rxObserved || !health.receiveRequired) &&
        !health.hardFailure && health.error == VpnAdapterError::None;
}

// An established, exactly owned path survives inconclusive native telemetry.
// This does not turn retained ownership into a fresh authentication result.
[[nodiscard]] constexpr bool vpnAdapterEntryReady(
    const VpnAdapterHealth& health, const bool established = false) noexcept
{
    return health.engineHealthy && !health.hardFailure &&
        health.error == VpnAdapterError::None && health.entryLiveness != EntryLiveness::Dead &&
        (vpnAdapterReady(health) || established);
}

// Zero is never valid, so a default-constructed handle cannot name a tunnel.
using VpnInstanceHandle = std::uint64_t;
inline constexpr VpnInstanceHandle InvalidVpnInstanceHandle = 0U;

struct VpnInstanceResult {
    VpnInstanceHandle handle{InvalidVpnInstanceHandle};
    VpnAdapterError error{VpnAdapterError::None};

    [[nodiscard]] bool created() const noexcept
    {
        return handle != InvalidVpnInstanceHandle &&
            error == VpnAdapterError::None;
    }
};

struct VpnInstanceDescriptor {
    VpnInstanceHandle handle{InvalidVpnInstanceHandle};
    std::string candidateId;
    std::uint64_t interfaceLuid{0U};

    [[nodiscard]] bool operator==(
        const VpnInstanceDescriptor&) const noexcept = default;
};

struct VpnStandbyProbeContext {
    LocalAgentSessionSelection selection;
    std::string expectedExitRegion;
    AgentHealthProbePolicy policy{AgentHealthProbePolicy::TunnelNativeHttps204};
    std::optional<OperatorEgressProbe> operatorEgressProbe;
    bool refreshStandbyProof{false};
    [[nodiscard]] bool operator==(const VpnStandbyProbeContext&) const noexcept = default;
};

struct VpnAdapterCapabilitySnapshot {
    std::size_t capacity{0U};
    bool credentialAdmissionAvailable{false};
    bool supportsStandby{false};
    bool supportsActiveHandover{false};
};
// Privileged, instance-addressed engine seam. IVpnAgent remains the external
// policy/IPC boundary; implementations of this interface never escape the
// privileged service.
class IVpnAdapter {
public:
    // Cancellation is signalled independently of the serialized create path.
    // Implementations must not acquire the mutex held while an engine starts.
    virtual void resetConnectCancellation() noexcept {}
    virtual void requestConnectCancellation() noexcept {}
    // Checked before opening a credential envelope, where a new pinned engine
    // contract is mandatory. Existing protocol implementations remain valid.
    [[nodiscard]] virtual bool credentialAdmissionAvailable() const noexcept { return true; }
    [[nodiscard]] virtual bool agentManagedProtectionAvailable() const noexcept { return false; }
    [[nodiscard]] virtual std::size_t capacity() const noexcept = 0;

    [[nodiscard]] virtual VpnInstanceResult create(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) = 0;

    [[nodiscard]] virtual bool supportsStandby() const noexcept
    {
        return false;
    }

    [[nodiscard]] virtual bool supportsActiveHandover() const noexcept
    {
        return supportsStandby();
    }

    // One observation per engine; callers expand protocol aliases afterwards.
    [[nodiscard]] virtual VpnAdapterCapabilitySnapshot capabilitySnapshot() const noexcept
    {
        return {
            .capacity = capacity(),
            .credentialAdmissionAvailable = credentialAdmissionAvailable(),
            .supportsStandby = supportsStandby(),
            .supportsActiveHandover = supportsActiveHandover(),
        };
    }

    [[nodiscard]] virtual VpnAdapterResult armStandbyReadiness(
        VpnInstanceHandle handle, const VpnStandbyProbeContext& context) noexcept
    {
        (void)handle;
        (void)context;
        return {};
    }
    [[nodiscard]] virtual VpnInstanceResult createStandby(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext)
    {
        (void)candidate;
        (void)plaintext;
        return {.error = VpnAdapterError::BackendUnavailable};
    }

    // Positive proof that a create which failed without returning a handle has
    // finished in the background and left nothing behind. False means unknown.
    [[nodiscard]] virtual bool abandonedCreationSettled() noexcept { return false; }

    [[nodiscard]] virtual VpnAdapterResult promoteStandby(
        VpnInstanceHandle handle) noexcept
    {
        (void)handle;
        return {.error = VpnAdapterError::BackendUnavailable};
    }

    [[nodiscard]] virtual VpnAdapterResult suspendActive(
        VpnInstanceHandle handle) noexcept
    {
        (void)handle;
        return {.error = VpnAdapterError::BackendUnavailable};
    }

    [[nodiscard]] virtual VpnAdapterResult resumeActive(
        VpnInstanceHandle handle) noexcept
    {
        (void)handle;
        return {.error = VpnAdapterError::BackendUnavailable};
    }

    // Destroying an unknown handle is idempotent success.
    [[nodiscard]] virtual VpnAdapterResult destroy(
        VpnInstanceHandle handle) noexcept = 0;

    [[nodiscard]] virtual VpnAdapterResult destroyAll() noexcept = 0;

    // Reclaims engine instances and network policy left by an earlier process.
    [[nodiscard]] virtual VpnAdapterResult recover() noexcept = 0;

    // Only explicit user disable may remove protection retained after teardown.
    // Unsupported implementations must not silently report release success.
    [[nodiscard]] virtual VpnAdapterResult releaseProtection() noexcept
    {
        return {.error = VpnAdapterError::BackendUnavailable};
    }

    [[nodiscard]] virtual std::vector<VpnInstanceDescriptor>
    instances() const = 0;

    [[nodiscard]] virtual std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept = 0;

    [[nodiscard]] virtual std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept = 0;

    [[nodiscard]] virtual VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept = 0;

    virtual ~IVpnAdapter() = default;
};

struct VpnAdapterRegistration {
    ProtocolEngineKind engine{ProtocolEngineKind::WireGuard};
    std::shared_ptr<IVpnAdapter> adapter;
};

// Exact-code registry. It derives executable protocol codes from the signed
// descriptor table and never guesses aliases from public catalog names.
class VpnAdapterRegistry final {
public:
    explicit VpnAdapterRegistry(
        std::vector<VpnAdapterRegistration> registrations);

    [[nodiscard]] std::shared_ptr<IVpnAdapter> adapterFor(
        std::string_view executableProtocolCode) const noexcept;

    [[nodiscard]] std::vector<std::string>
    supportedProtocolCodes() const;

    [[nodiscard]] VpnAdapterResult destroyAll() noexcept;

    [[nodiscard]] VpnAdapterResult recoverAll() noexcept;

    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept;

    [[nodiscard]] bool hasInstances() const noexcept;

    [[nodiscard]] std::span<const VpnAdapterRegistration>
    registrations() const noexcept;

private:
    std::vector<VpnAdapterRegistration> registrations_;
};

} // namespace devour::agent
