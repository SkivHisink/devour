#pragma once

#ifdef _WIN32
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/ResumableOpenVpnLanSession.h"
#include "agent/StageProfileJournal.h"
#include "agent/VpnAdapter.h"
#include "agent/WindowsClientUserScope.h"
#include <utility>

namespace devour::agent {
// Read-only proof builders used both by the pre-stop installer snapshot and
// service recovery. They do not start engines, open sockets or mutate journals.
[[nodiscard]] WindowsProtectionSelectionProofResult windowsProtectionStagedSelectionProof(
    const StageProfileJournalRecord&, const LocalAgentSessionSelection&,
    const std::shared_ptr<IProfileValidityClock>&, std::string* verifiedProtocol = nullptr);
[[nodiscard]] bool windowsProtectionStagedProofMatchesReference(
    const protection::SelectionReference&, const protection::SelectionReference&) noexcept;
[[nodiscard]] protection::Digest32 windowsProtectionSessionLocatorDigest(const LocalAgentSessionSelection&);
[[nodiscard]] std::optional<WindowsProtectionReplacementSelection> captureWindowsProtectionReplacementSelection(
    const protection::JournalRecord&, const WindowsWireGuardSessionJournalRecord&,
    const StageProfileJournalRecord&, const std::shared_ptr<IProfileValidityClock>&);

struct WindowsProtectionRuntimeConfig {
    std::shared_ptr<WindowsWireGuardSession> session;
    std::shared_ptr<IStageProfileJournal> stageJournal;
    std::shared_ptr<IWindowsWireGuardSessionJournal> sessionJournal;
    std::shared_ptr<VpnAdapterRegistry> adapters;
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard;
    std::shared_ptr<IProfileValidityClock> clock;
    std::shared_ptr<ResumableOpenVpnLanSession> lan;
    std::function<bool()> allNetworkDebtsClean;
    std::shared_ptr<std::atomic<protection::ProtectionReleaseReason>> releaseReason;
    std::shared_ptr<IWindowsClientUserScopes> userScopes;
    std::shared_ptr<std::atomic<std::shared_ptr<IStageProfileJournal>>> activeStageSlot;
    std::array<std::uint8_t,32U> boundPrincipal{};
    std::filesystem::path machineRoot;
    // Optional engines can retain a proven unowned legacy route receipt while
    // every shared mutation is clean. This exception applies only in NoBlocking.
    std::function<bool()> noBlockingNetworkDebtsClean;
    // Only positively owned, still-retryable background retirement may spend
    // the disconnect grace. This never substitutes for adapter/journal proof.
    std::function<bool()> ownedBackgroundRetirementPending;
    std::function<std::chrono::steady_clock::time_point()> retirementNow;
    std::function<void(std::chrono::milliseconds)> retirementWait;
    // Positive quarantine proof: only exact-owned userspace endpoint leases
    // remain, their payload routes/DNS are detached, and every independent
    // engine/journal is clean. This is not a cross-user ownership handoff.
    std::function<bool()> independentNetworkDebtsClean;
    // Rebuild engine-specific routing rules from the verified owner policy
    // before an internal Resume can dispatch the exact staged protocol.
    std::function<bool(std::string_view)> prepareResumeRoutingRules;
};
class WindowsProtectionRuntime final : public IWindowsProtectionCoordinatorNative {
public:
    explicit WindowsProtectionRuntime(WindowsProtectionRuntimeConfig config);
    [[nodiscard]] protection::ProtectionError admitUserCommand(const AuthenticatedDiagnosticActor&,
        const LocalAgentWireRequest&, const protection::JournalRecord&, const protection::Generation&) override;
    [[nodiscard]] protection::ProtectionError prepareCallerScope(const AuthenticatedDiagnosticActor&) override;
    [[nodiscard]] bool hasUserScopes() const noexcept override { return static_cast<bool>(config_.userScopes); }
    [[nodiscard]] bool cleanHandoffNativeProof() override;
    [[nodiscard]] bool resetAfterCompletedOwnerRelease() override;
    [[nodiscard]] bool userInternetReleased() override;
    [[nodiscard]] bool validateUserReattach(const protection::JournalRecord&) override;
    [[nodiscard]] bool userReattachAuthorityUncertain() const noexcept override
    { return userReattachAuthorityUncertain_.load(std::memory_order_acquire); }
    [[nodiscard]] bool userReattachRetryIntent() const noexcept override
    { return userReattachRetryIntent_.load(std::memory_order_acquire); }
    [[nodiscard]] bool beginUserReattach(const AuthenticatedDiagnosticActor&,const protection::JournalRecord&) override;
    [[nodiscard]] bool completeUserReattach(const protection::JournalRecord&) override;
    [[nodiscard]] protection::ClockSample trustedClock() override;
    [[nodiscard]] WindowsProtectionObservation observeProtection() override;
    [[nodiscard]] bool guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>&) override;
    [[nodiscard]] bool unmanagedEngineAvailable(const LocalAgentSessionSelection&) override;
    [[nodiscard]] WindowsProtectionSelectionProofResult originalSelectionProof(const std::optional<LocalAgentSessionSelection>&) override;
    [[nodiscard]] WindowsProtectionSelectionProofResult restoreOriginalSelectionProof(const protection::SelectionReference&) override;
    [[nodiscard]] WindowsProtectionSelectionProofResult restoreReplacementSelectionProof(
        const protection::SelectionReference&, const protection::Digest32&) override;
    [[nodiscard]] std::optional<protection::Digest32> startupSelectionContinuity(
        const protection::SelectionReference&) override;
    [[nodiscard]] WindowsProtectionSelectionProofResult restoreSuccessorSelectionProof(
        const protection::SelectionReference&, const std::optional<protection::Digest32>&) override;
    [[nodiscard]] protection::ConnectionReadinessEvidence readinessEvidence() override;
    [[nodiscard]] bool connectionPayloadRetired() override;
    [[nodiscard]] protection::ProtectionError armAndObserveBlock(const protection::Generation&) override;
    [[nodiscard]] protection::ProtectionError configureProtectionMode(protection::ProtectionMode) override;
    [[nodiscard]] protection::ProtectionError beginConnectionProtection() override;
    void stopConnectionProtection() noexcept override;
    [[nodiscard]] protection::ProtectionError stopAllAndProveClean(protection::ProtectionReleaseReason, const protection::Generation&) override;
    [[nodiscard]] protection::ProtectionError releaseOwnedGuard(protection::ProtectionReleaseReason, const protection::Generation&) override;
    [[nodiscard]] protection::ProtectionError stopAllAndReleaseOwnedGuard(protection::ProtectionReleaseReason, const protection::Generation&) override;
    [[nodiscard]] protection::ProtectionError releaseNormalFailureGuard(protection::ProtectionReleaseReason, const protection::Generation&) override;
    [[nodiscard]] protection::ProtectionError resumeOriginalSelection(const protection::SelectionReference&, const protection::Generation&) override;
private:
    [[nodiscard]] bool validateUserReattach(
        const protection::JournalRecord&, bool allowCompletionWrite);
    [[nodiscard]] std::optional<LocalAgentSessionSelection> selection(const std::optional<LocalAgentSessionSelection>&);
    [[nodiscard]] WindowsProtectionSelectionProofResult selectionProof(
        const std::optional<LocalAgentSessionSelection>&, bool rememberSelection,
        std::string* verifiedProtocol = nullptr);
    [[nodiscard]] bool networkDebtsClean() const;
    [[nodiscard]] bool strictNetworkDebtsClean() const;
    [[nodiscard]] bool waitForOwnedRetirementAndProveClean(const protection::Generation&);
    [[nodiscard]] protection::ProtectionError releaseOwnedGuard(
        protection::ProtectionReleaseReason, const protection::Generation&, bool freshAttempt);
    WindowsProtectionRuntimeConfig config_;
    std::optional<LocalAgentSessionSelection> originalSelection_;
    std::atomic<protection::ProtectionMode> protectionMode_{protection::ProtectionMode::NoBlocking};
    std::atomic<bool> userReattachAuthorityUncertain_{false};
    std::atomic<bool> userReattachRetryIntent_{false};
    std::optional<std::pair<protection::Generation, std::chrono::steady_clock::time_point>> retirementDeadline_;
    std::uint64_t lanCleanupAttempt_{0U};
    std::uint64_t ownerReleaseCleanupAttempt_{0U};
};
} // namespace devour::agent
#endif
