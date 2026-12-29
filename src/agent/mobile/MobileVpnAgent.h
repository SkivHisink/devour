#pragma once

#include "agent/LocalAgentVpnAgent.h"
#include "agent/mobile/MobileInProcessAgentClient.h"
#include "failover/IVpnAgent.h"
#include "profile/SecretBytes.h"

#include <cstdint>
#include <array>
#include <chrono>
#include <cstddef>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace devour::agent::mobile {

enum class MobileVpnPlatformState {
    Unavailable,
    ConsentRequired,
    ConsentPending,
    Ready,
    Starting,
    Active,
    Stopping,
    Revoked,
    Failed,
};

enum class MobileVpnPlatformError {
    None,
    ConsentRequired,
    ConsentPending,
    ConsentDenied,
    InvalidRequest,
    EngineUnavailable,
    PlatformUnavailable,
    SystemFailure,
    DeadlineEnforcementUnavailable,
    ProfileValidityRejected,
};

struct MobileVpnOwnedSession {
    std::string profileBinding;
    std::uint64_t manifestVersion{0U};
    std::array<std::uint8_t, 32U> candidateDigest{};
    std::uint64_t epoch{0U};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    bool statisticsAvailable{false};
    std::uint8_t counterProvenance{0U};
    std::uint8_t standbyState{0U};
    bool standbyHandshakeReady{false};
    bool standbyEgressVerified{false};
    std::uint8_t standbyReason{0U};
    std::array<std::uint8_t, 32U> standbyCandidateDigest{};
};

struct MobileVpnStandbyObservation {
    std::uint8_t state{0U};
    std::uint8_t reason{4U};
    std::optional<failover::Candidate> candidate;
};

struct MobileVpnPlatformSnapshot {
    MobileVpnPlatformState state{MobileVpnPlatformState::Unavailable};
    MobileVpnPlatformError error{MobileVpnPlatformError::PlatformUnavailable};
    bool trafficContained{false};
    bool engineRunning{false};
    std::uint64_t generation{0U};
    std::optional<MobileVpnOwnedSession> ownedSession;
    std::uint64_t userStopEpoch{0U};
};

// Platform implementations own the privileged tunnel lifecycle. A successful
// start consumes both secret values and means only that the platform accepted
// an asynchronous start; Active must still be observed before health can pass.
class IMobileVpnPlatformRuntime {
public:
    [[nodiscard]] virtual MobileVpnPlatformSnapshot snapshot() noexcept = 0;
    [[nodiscard]] virtual MobileVpnPlatformSnapshot
    requestConsent() noexcept = 0;
    [[nodiscard]] virtual MobileVpnPlatformSnapshot startPreparedOwned(
        profile::SecretBytes handoff,
        profile::SecretBytes routeToken) noexcept = 0;
    [[nodiscard]] virtual MobileVpnPlatformSnapshot stop() noexcept = 0;
    [[nodiscard]] virtual bool supportsServiceFailover() const noexcept { return false; }
    [[nodiscard]] virtual MobileVpnPlatformSnapshot startPreparedPlanOwned(
        profile::SecretBytes) noexcept { return {}; }
    [[nodiscard]] virtual MobileVpnPlatformSnapshot stopOwned(
        const MobileVpnOwnedSession&) noexcept { return stop(); }
    virtual void clearUserStop(std::uint64_t) noexcept {}
    virtual ~IMobileVpnPlatformRuntime() = default;
};

// Cache adoption is restricted to the current verified profile and exact
// signed candidate set. It never starts or stops a tunnel. The UI supplies its
// filtered eligible set before Connect so a background owner cannot escape a
// server/protocol choice when the Activity/process disappears.
class IMobileVpnSessionControl {
public:
    [[nodiscard]] virtual std::optional<failover::Candidate> serviceOwnedCandidate(
        const std::vector<failover::Candidate>& signedCandidates) = 0;
    [[nodiscard]] static bool serviceFailoverRestricted(
        bool explicitEntrySelection, std::size_t eligibleCount, std::size_t candidateCount) noexcept
    {
        return explicitEntrySelection || eligibleCount != candidateCount;
    }
    // A restricted plan must remain restricted when renewal adds candidates.
    virtual void setServiceFailoverCandidates(
        std::vector<failover::Candidate> candidates, bool restricted = false) = 0;
    [[nodiscard]] virtual MobileVpnStandbyObservation serviceStandby(
        const std::vector<failover::Candidate>&) const { return {}; }
    [[nodiscard]] virtual bool serviceSessionStarting() const noexcept { return false; }
    [[nodiscard]] virtual bool serviceUserStopped() const noexcept { return false; }
    virtual void clearServiceUserStop() {}
    virtual ~IMobileVpnSessionControl() = default;
};

// Bridges the signed/ciphertext-only mobile stage to Android VpnService or an
// Apple packet-tunnel extension. It deliberately remains single-tunnel: the
// platform owns one system VPN route and the failover controller performs a
// break-before-make transition around it.
class MobileVpnAgent final : public failover::IVpnAgent, public IMobileVpnSessionControl {
public:
    MobileVpnAgent(
        LocalAgentVpnProfileBinding profile,
        std::unique_ptr<MobileInProcessAgentClient> activationClient,
        std::unique_ptr<IMobileEndpointPreparer> endpointPreparer,
        std::unique_ptr<IMobileVpnPlatformRuntime> platform,
        std::function<std::chrono::steady_clock::time_point()> monotonicNow = {});

    void enableKillSwitch() override;
    void disableKillSwitch() override;
    [[nodiscard]] bool isKillSwitchEnabled() const override;
    [[nodiscard]] failover::AgentConnectResult connect(
        const failover::Candidate& candidate) override;
    void disconnect() override;
    [[nodiscard]] failover::HealthSnapshot health() override;
    [[nodiscard]] std::optional<failover::Candidate> serviceOwnedCandidate(
        const std::vector<failover::Candidate>& signedCandidates) override;
    void setServiceFailoverCandidates(
        std::vector<failover::Candidate> candidates, bool restricted = false) override;
    [[nodiscard]] MobileVpnStandbyObservation serviceStandby(
        const std::vector<failover::Candidate>& signedCandidates) const override;
    [[nodiscard]] bool serviceSessionStarting() const noexcept override;
    [[nodiscard]] bool serviceUserStopped() const noexcept override;
    void clearServiceUserStop() override;
    [[nodiscard]] bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState) override;

    [[nodiscard]] MobileVpnPlatformSnapshot
    platformSnapshotForTesting() const noexcept;
    [[nodiscard]] bool ownedServiceSessionPresent() const noexcept { return ownedSession_.has_value(); }

private:
    [[nodiscard]] failover::AgentConnectResult startCandidate(
        const failover::Candidate& candidate);
    [[nodiscard]] LocalAgentSessionSelection selectionFor(
        const failover::Candidate& candidate) const;
    [[nodiscard]] static std::string platformErrorCode(
        const MobileVpnPlatformSnapshot& snapshot);
    [[nodiscard]] bool matchesProfile(const MobileVpnOwnedSession& session) const;
    void reconcileStagedProfile();

    LocalAgentVpnProfileBinding profile_;
    std::unique_ptr<MobileInProcessAgentClient> activationClient_;
    std::unique_ptr<IMobileEndpointPreparer> endpointPreparer_;
    std::unique_ptr<IMobileVpnPlatformRuntime> platform_;
    std::function<std::chrono::steady_clock::time_point()> monotonicNow_;
    std::optional<std::chrono::steady_clock::time_point> startDeadline_;
    bool protectionRequested_{false};
    // A system consent prompt is an asynchronous part of the user's Connect.
    // Keep only signed selection metadata while it is open, never decrypted
    // configuration or a short-lived route capability.
    std::optional<failover::Candidate> pendingConsentCandidate_;
    std::optional<LocalAgentSessionSelection> activeSelection_;
    mutable std::optional<MobileVpnOwnedSession> ownedSession_;
    std::vector<failover::Candidate> serviceCandidates_;
    std::string lastHealthFailure_;
    bool activeReported_{false};
    std::uint64_t acceptedGeneration_{0U};
    mutable MobileVpnPlatformSnapshot lastSnapshot_;
};

} // namespace devour::agent::mobile
