#pragma once

#include "agent/DiagnosticActor.h"
#include "agent/SplitTunnelPolicyStore.h"
#include "agent/WireGuardConfiguration.h"

#include <filesystem>
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

// Compact JSON can escape every byte of a regexp body or Windows path.
inline constexpr std::size_t MaximumWindowsInversePolicyBytes = 10U * 1024U * 1024U;
inline constexpr std::size_t MaximumWindowsInverseLearnedPrefixes = 128U;

// No profile, device, account, credential or traffic history is retained. The
// principal is a kernel-authenticated opaque digest, independent of GUI life.
struct WindowsInversePolicyRecord {
    AuthenticatedDiagnosticActor::OwnerKey principal{};
    SplitTunnelPolicy policy;
    std::vector<WireGuardIpPrefix> learned;
    [[nodiscard]] bool operator==(const WindowsInversePolicyRecord&) const noexcept = default;
};

[[nodiscard]] std::optional<std::string> encodeWindowsInversePolicyRecord(
    const WindowsInversePolicyRecord&) noexcept;
[[nodiscard]] std::optional<WindowsInversePolicyRecord> decodeWindowsInversePolicyRecord(
    std::string_view) noexcept;

enum class WindowsInversePolicyLoadStatus { Missing, Loaded, Refused };
struct WindowsInversePolicyLoad {
    WindowsInversePolicyLoadStatus status{WindowsInversePolicyLoadStatus::Refused};
    WindowsInversePolicyRecord record;
};

class IWindowsInversePolicyState {
public:
    virtual ~IWindowsInversePolicyState() = default;
    [[nodiscard]] virtual WindowsInversePolicyLoad load() = 0;
    [[nodiscard]] virtual bool save(const WindowsInversePolicyRecord&) = 0;
};

// Solely for the existing elevated stopped-service maintenance command after
// its trusted namespace, lifecycle and empty-engine/journal checks. Never
// exposed through ordinary IPC. Save explicit Off before DNS then guard undo.
[[nodiscard]] bool releaseWindowsInversePolicyForMaintenance(IWindowsInversePolicyState&,
    const std::function<bool()>& disarmOwnedDns,
    const std::function<bool()>& releaseOwnedGuard) noexcept;

struct WindowsInversePolicyOperations {
    // Exact executable identities are protected before admission or route
    // mutation. Optional only for legacy site-only fake compositions.
    std::function<bool(const SplitTunnelPolicy&)> configureApplications;
    // Both operate on the shared policy store. The native implementation arms
    // the persistent selected-address guard before changing payload routes.
    std::function<bool(const std::vector<WireGuardIpPrefix>&)> protect;
    // Site domains install owned DNS suffix steering in either direction;
    // Off or a range-only policy explicitly disarms it.
    // A false result retains protection and makes policy admission unavailable.
    // Apply exactly the supplied effective policy: availability is evaluated
    // once by this service. A second check must not report successful Off for
    // an active policy, which would invalidate the configured-policy receipt.
    std::function<bool(const SplitTunnelPolicy&)> configureDns;
    // DNS suffix steering is connection-scoped even when durable policy intent
    // remains staged. Missing only in legacy injected site-only compositions.
    std::function<bool()> dnsConnectionAvailable;
    // Missing durable owner state must never adopt or remove orphan NRPT rules.
    std::function<bool()> noOrphanDns;
    // Active edits require all tunnel legs to be retired. Dormant edits may
    // persist intent through the stopped fence, without publishing any change.
    std::function<bool()> modeChangeAllowed;
    // The production wrapper's stopped-connection fence is the sole proof for
    // durable dormant edits. It does not prove cleanup or permit publication.
    std::function<bool()> dormantStagingAllowed;
    // Stage only the stopped wrapper's selector cache, so the next admitted
    // Connect cannot briefly re-arm the previous mode before binding this one.
    // This callback must not mutate native policy, network routes or DNS.
    std::function<bool(const SplitTunnelPolicy&, const std::vector<WireGuardIpPrefix>&)> stageDormantPolicy;
    // Answer publication additionally requires a live route binding; initial
    // activation may only cache selectors before engine dispatch.
    std::function<bool(const std::vector<WireGuardIpPrefix>&)> publishLearned;
};

// Serialized durable authority for the local inverse feature. Construction is
// inert. Restore must run before engine/network recovery. Destruction never
// releases policy: only an authenticated explicit Off may do so.
class WindowsInversePolicyService final {
public:
    // nullopt means there is no owned active tunnel. Call commit only once,
    // after the active and reserve dataplanes have verified the replacement.
    // Return success immediately on true; false requires dataplane rollback.
    using LiveRoutingRulesApply = std::function<std::optional<LocalAgentError>(
        const SplitTunnelPolicy&, const SplitTunnelPolicy&, const std::function<bool()>& commit)>;
    // Application publication keeps the union guard while the new authority
    // is persisted. If final publication fails, invoke rollbackAuthority
    // before removing the union guard and returning the failure.
    using LiveApplicationPolicyApply = std::function<std::optional<LocalAgentError>(
        const SplitTunnelPolicy&, const SplitTunnelPolicy&, const std::function<bool()>& commit,
        const std::function<bool()>& rollbackAuthority)>;
    WindowsInversePolicyService(std::shared_ptr<SplitTunnelPolicyStore>,
        std::shared_ptr<IWindowsInversePolicyState>, WindowsInversePolicyOperations);
    [[nodiscard]] bool restore() noexcept;
    // Service-only continuation of authenticated durable Connected intent.
    // No synthetic IPC actor, preference edit, owner adoption or state save.
    [[nodiscard]] bool restoreConnectionPolicy(const AuthenticatedDiagnosticActor::OwnerKey& principal,
        std::uint64_t authorizationEpoch) noexcept;
    // Read-only admission under the coordinator's mutation lease, before
    // ConnectIntent or native effects. Only an authenticated exact-principal
    // Off mismatch requests one explicit preference recovery; it proves no
    // native cleanup/readiness and never changes the retained record.
    [[nodiscard]] LocalAgentError validateConnectionPolicy(const AuthenticatedDiagnosticActor&,
        const SplitTunnelPolicy&) noexcept;
    [[nodiscard]] LocalAgentError apply(const AuthenticatedDiagnosticActor&,
        const SplitTunnelPolicy&, bool explicitPolicyUpdate = true,
        const LiveRoutingRulesApply& = {}, const LiveApplicationPolicyApply& = {}) noexcept;
    // Called BEFORE a DNS response escapes. Persistence and native protection
    // both have to succeed. Busy mutations reject the response without waiting
    // on a worker which an explicit Off may currently be joining.
    [[nodiscard]] bool learn(const std::vector<WireGuardIpPrefix>&) noexcept;
    // Reconcile the current copied native binding without changing durable
    // intent or selector readiness. No connected leg means no owned DNS path.
    [[nodiscard]] bool synchronizeDns() noexcept;
    [[nodiscard]] bool suspendDns() noexcept;
    [[nodiscard]] bool dnsCleanupComplete() const noexcept { return dnsCleanupComplete_.load(std::memory_order_acquire); }
    [[nodiscard]] bool ready() const noexcept;
    [[nodiscard]] WindowsInversePolicyRecord snapshot() const;
private:
    [[nodiscard]] bool activateLocked();
    [[nodiscard]] bool restoreDormantLocked();
    [[nodiscard]] bool configureDnsLocked(const SplitTunnelPolicy&, bool force = false);
    std::shared_ptr<SplitTunnelPolicyStore> policy_;
    std::shared_ptr<IWindowsInversePolicyState> state_;
    WindowsInversePolicyOperations operations_;
    mutable std::mutex mutex_;
    WindowsInversePolicyRecord record_;
    bool restored_{false};
    bool healthy_{false};
    bool staged_{false};
    unsigned activationFailureReason_{0U};
    std::optional<SplitTunnelPolicy> configuredDnsPolicy_;
    std::atomic<bool> dnsCleanupComplete_{true};
};

#ifdef _WIN32
// Uses the existing protected atomic writer, an exact private no-reparse read,
// and a held cross-process lock. No filesystem operation occurs at construction.
[[nodiscard]] std::shared_ptr<IWindowsInversePolicyState>
makeWindowsInversePolicyState(const std::filesystem::path& identityDirectory);
// Helper-side readback only: never creates a directory/file or takes the
// service-held mutation lock. The atomic file's exact protected handle is
// validated before decoding its bounded, stable contents.
[[nodiscard]] WindowsInversePolicyLoad readWindowsInversePolicyStateSnapshot(
    const std::filesystem::path& identityDirectory) noexcept;
#endif

} // namespace devour::agent
