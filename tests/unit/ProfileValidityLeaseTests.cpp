#include "agent/ProfileValidityLease.h"

#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class Clock final : public IProfileValidityClock {
public:
    ProfileValidityClockSample value{
        .wallUnixSeconds = 1000U,
        .elapsedMilliseconds = 100000U,
        .bootId = std::string(64U, 'a'),
    };
    bool available{true};
    [[nodiscard]] std::optional<ProfileValidityClockSample>
    sample() const noexcept override
    {
        return available ? std::optional(value) : std::nullopt;
    }
    [[nodiscard]] std::optional<std::string> issuanceProof(
        std::uint64_t elapsed) const noexcept override
    {
        return available && elapsed <= value.elapsedMilliseconds
            ? std::optional(value.bootId) : std::nullopt;
    }
    [[nodiscard]] std::optional<bool> verifyAcceptedIssuance(
        const std::string_view originalBootId, std::uint64_t,
        const std::string_view proof) const noexcept override
    {
        return available ? std::optional(originalBootId == proof) : std::nullopt;
    }
};

AgentProfileValidity validity()
{
    return {
        .issuedAtUnixSeconds = 900U,
        .refreshAfterUnixSeconds = 1050U,
        .notBeforeUnixSeconds = 950U,
        .offlineUsableUntilUnixSeconds = 1100U,
        .continueExistingUntilUnixSeconds = 1200U,
        .notAfterUnixSeconds = 1250U,
        .epoch = 7U,
        .bootSessionId = std::string(64U, 'a'),
        .bootElapsedMilliseconds = 100000U,
    };
}

void boundariesDistinguishNewAndExistingConnections()
{
    auto clock = std::make_shared<Clock>();
    ProfileValidityLease lease(clock);
    expect(lease.begin(validity()) == LocalAgentSessionError::None, "initial lease rejected");
    clock->value.wallUnixSeconds = 1100U;
    expect(lease.checkNewConnection() == LocalAgentSessionError::ProfileExpired,
        "new connection accepted at offline cutoff");
    expect(lease.checkContinuation() == LocalAgentSessionError::None,
        "existing connection lost signed continuation grace");
    clock->value.wallUnixSeconds = 1200U;
    expect(lease.checkContinuation() == LocalAgentSessionError::ProfileExpired,
        "existing traffic accepted at hard continuation cutoff");
}

void elapsedTimeIncludesSuspendAndCannotBeRenewedByReplay()
{
    auto clock = std::make_shared<Clock>();
    ProfileValidityLease lease(clock);
    expect(lease.begin(validity()) == LocalAgentSessionError::None, "initial lease rejected");
    const auto anchor = lease.anchor();
    clock->value.elapsedMilliseconds += 100000U;
    // Simulates an unchanged/backlogged wall clock across sleep. Elapsed boot
    // time still consumes the signed lifetime, even if the wall never moves.
    expect(lease.begin(validity()) == LocalAgentSessionError::ProfileExpired,
        "replay renewed the elapsed-time anchor");
    expect(lease.anchor() == anchor, "exact replay replaced the durable anchor");
    expect(lease.checkContinuation() == LocalAgentSessionError::None,
        "elapsed offline cutoff incorrectly denied continuation");
    clock->value.elapsedMilliseconds += 100000U;
    expect(lease.checkContinuation() == LocalAgentSessionError::ProfileExpired,
        "suspend duration did not consume hard lifetime");
}

void protectedAnchorSurvivesProcessRestartButNotReboot()
{
    auto clock = std::make_shared<Clock>();
    ProfileValidityLease original(clock);
    expect(original.begin(validity()) == LocalAgentSessionError::None, "initial lease rejected");
    const auto anchor = *original.anchor();
    clock->value.elapsedMilliseconds += 99000U;
    ProfileValidityLease restarted(clock);
    expect(restarted.restore(validity(), anchor) == LocalAgentSessionError::None,
        "same-boot restart failed before deadline");
    clock->value.elapsedMilliseconds += 1000U;
    expect(restarted.restore(validity(), anchor) == LocalAgentSessionError::ProfileExpired,
        "same-boot restore reset expiry");
    clock->value.bootId = std::string(64U, 'b');
    ProfileValidityLease rebooted(clock);
    expect(rebooted.restore(validity(), anchor) == LocalAgentSessionError::ClockUntrusted,
        "cross-boot cache accepted without fresh issuance");
}

void monotonicAndTransientClockEvidenceIsDistinguished()
{
    for (const int scenario : {0, 1, 2, 3}) {
        auto clock = std::make_shared<Clock>();
        ProfileValidityLease lease(clock);
        expect(lease.begin(validity()) == LocalAgentSessionError::None, "initial lease rejected");
        if (scenario == 0) { --clock->value.wallUnixSeconds; }
        if (scenario == 1) { --clock->value.elapsedMilliseconds; }
        if (scenario == 2) { clock->available = false; }
        if (scenario == 3) { clock->value.bootId = "invalid"; }
        const auto expected = scenario == 0 ? LocalAgentSessionError::None :
            scenario == 2 ? LocalAgentSessionError::JournalFailure : LocalAgentSessionError::ClockUntrusted;
        expect(lease.checkContinuation() == expected, "clock failure category was lost");
        clock->available = true;
        clock->value.wallUnixSeconds = 1001U;
        clock->value.elapsedMilliseconds = 101000U;
        clock->value.bootId = std::string(64U, 'a');
        expect(lease.begin(validity()) ==
                (scenario == 0 || scenario == 2 ? LocalAgentSessionError::None : LocalAgentSessionError::ClockUntrusted),
            "temporary clock failure stayed poisoned or replay erased genuine elapsed/boot failure");
    }
}

void invalidAndFutureValidityNeverAuthorizesConnect()
{
    auto clock = std::make_shared<Clock>();
    auto future = validity();
    future.notBeforeUnixSeconds = 1001U;
    ProfileValidityLease lease(clock);
    expect(lease.begin(future) == LocalAgentSessionError::ProfileNotYetValid,
        "future profile authorized connect");
    auto malformed = validity();
    malformed.epoch = 0U;
    ProfileValidityLease invalid(clock);
    expect(invalid.begin(malformed) != LocalAgentSessionError::None,
        "zero epoch authorized connect");
    auto anchor = clock->value;
    anchor.wallUnixSeconds = 1U;
    expect(invalid.restore(validity(), anchor) == LocalAgentSessionError::ClockUntrusted,
        "anchor preceding signed validity was accepted");
}

void freshClockRepairCannotEraseElapsedProofOrHighWater()
{
    auto clock = std::make_shared<Clock>();
    ProfileValidityLease lease(clock);
    expect(lease.begin(validity()) == LocalAgentSessionError::None, "initial repair lease rejected");
    const auto anchor = *lease.anchor();
    clock->value.elapsedMilliseconds += 50000U;
    clock->value.wallUnixSeconds = 1050U;
    expect(lease.checkContinuation() == LocalAgentSessionError::None, "high-water repair setup failed");
    --clock->value.elapsedMilliseconds;
    expect(lease.checkContinuation() == LocalAgentSessionError::ClockUntrusted &&
        lease.revalidateClockFailure(validity(), anchor) == LocalAgentSessionError::ClockUntrusted,
        "fresh proof repair erased an observed elapsed rollback");
    clock->value.elapsedMilliseconds += 1U;
    clock->value.wallUnixSeconds = 1001U;
    expect(lease.revalidateClockFailure(validity(), anchor) == LocalAgentSessionError::None &&
        lease.checkpoint()->wallUnixSeconds >= 1050U,
        "fresh repair lost protected or in-memory high water");
    clock->value.elapsedMilliseconds += 150000U;
    expect(lease.checkContinuation() == LocalAgentSessionError::ProfileExpired,
        "fresh repair extended the monotonic signed lifetime");
}

void renewalDoesNotResetClockHistoryOrPermitLegacyDowngrade()
{
    auto clock = std::make_shared<Clock>();
    ProfileValidityLease lease(clock);
    expect(lease.begin(validity()) == LocalAgentSessionError::None, "initial lease rejected");
    expect(lease.begin(std::nullopt) == LocalAgentSessionError::ClockUntrusted,
        "legacy request erased a signed lease");
    auto renewed = validity();
    ++renewed.epoch;
    renewed.offlineUsableUntilUnixSeconds += 100U;
    renewed.continueExistingUntilUnixSeconds += 100U;
    renewed.notAfterUnixSeconds += 100U;
    clock->value.wallUnixSeconds = 1101U;
    clock->value.elapsedMilliseconds += 101000U;
    expect(lease.begin(renewed) == LocalAgentSessionError::None,
        "authenticated replacement could not establish new bounded lease");
    --clock->value.wallUnixSeconds;
    ++renewed.epoch;
    expect(lease.begin(renewed) == LocalAgentSessionError::None &&
        lease.checkpoint()->wallUnixSeconds >= 1101U,
        "wall-clock correction discarded monotonic high water");
}

void schemaOneRemainsExplicitAndNativeClockReturnsRealEvidence()
{
    auto clock = std::make_shared<Clock>();
    clock->available = false;
    ProfileValidityLease legacy(clock);
    expect(legacy.begin(std::nullopt) == LocalAgentSessionError::None &&
        legacy.checkNewConnection() == LocalAgentSessionError::None &&
        legacy.checkContinuation() == LocalAgentSessionError::None,
        "legacy profile acquired schema2 clock semantics");
#if defined(_WIN32) || defined(__APPLE__) || (defined(__linux__) && !defined(__ANDROID__))
    const auto native = SystemProfileValidityClock{}.sample();
    expect(native && isValidProfileValidityClockSample(*native),
        "native boot/session clock did not return valid evidence");
    const auto next = SystemProfileValidityClock{}.sample();
    expect(next && native->bootId == next->bootId &&
        next->elapsedMilliseconds >= native->elapsedMilliseconds,
        "native samples are not from one monotonic session");
#endif
}

void checkpointPreservesObservedForwardTimeAcrossRestart()
{
    auto clock = std::make_shared<Clock>();
    ProfileValidityLease original(clock);
    expect(original.begin(validity()) == LocalAgentSessionError::None,
        "initial lease rejected");
    const auto originalDeadline = original.continuationDeadlineElapsedMilliseconds();
    clock->value.wallUnixSeconds = 1080U;
    clock->value.elapsedMilliseconds += 1000U;
    expect(original.checkNewConnection() == LocalAgentSessionError::None,
        "valid forward clock jump rejected");
    const auto checkpoint = original.checkpoint();
    expect(checkpoint && checkpoint->wallUnixSeconds == 1080U,
        "checkpoint lost observed wall high water");
    ProfileValidityLease restored(clock);
    expect(restored.restore(validity(), *checkpoint) == LocalAgentSessionError::None &&
        restored.continuationDeadlineElapsedMilliseconds() < originalDeadline,
        "forward checkpoint extended rather than constrained lifetime");
    clock->value.wallUnixSeconds = 1001U;
    ProfileValidityLease rolledBack(clock);
    expect(rolledBack.restore(validity(), *checkpoint) == LocalAgentSessionError::None &&
        rolledBack.continuationDeadlineElapsedMilliseconds() == restored.continuationDeadlineElapsedMilliseconds(),
        "wall-clock correction extended the durable signed deadline");
}

void previouslyUnseenProfileCannotAcquireAnotherBootAnchor()
{
    auto clock = std::make_shared<Clock>();
    auto cachedUnstaged = validity();
    ++cachedUnstaged.epoch;
    clock->value.bootId = std::string(64U, 'b');
    // Even without local acceptance history, a prior-boot signed document is
    // not an online freshness proof. A higher version/epoch is insufficient.
    ProfileValidityLease coldStart(clock);
    expect(coldStart.begin(cachedUnstaged) == LocalAgentSessionError::ClockUntrusted,
        "unseen cached profile acquired a fresh boot anchor");
    cachedUnstaged.bootSessionId = clock->value.bootId;
    ProfileValidityLease freshlyIssued(clock);
    expect(freshlyIssued.begin(cachedUnstaged) == LocalAgentSessionError::None,
        "newly signed current-boot lease was rejected");
}

void signedElapsedSampleProtectsUnstagedSameBootCache()
{
    auto clock = std::make_shared<Clock>();
    const auto cached = validity();
    // This manifest was never staged, hence no protected local anchor exists.
    // Its signed server timestamp and boot elapsed challenge still age it.
    clock->value.elapsedMilliseconds += 200000U;
    ProfileValidityLease unseen(clock);
    expect(unseen.begin(cached) == LocalAgentSessionError::ProfileExpired,
        "never-staged same-boot cache reset elapsed lifetime");
    clock->value.elapsedMilliseconds = 99999U;
    ProfileValidityLease future(clock);
    expect(future.begin(cached) == LocalAgentSessionError::ClockUntrusted,
        "future signed elapsed sample authorized a session");
}

void acceptedPolicyPreservesAbsoluteDeadlineAcrossBoots()
{
    auto clock = std::make_shared<Clock>();
    const auto document = validity();
    ProfileValidityLease original(clock);
    expect(original.begin(document) == LocalAgentSessionError::None, "initial accepted policy fixture failed");
    clock->value.wallUnixSeconds = 1050U;
    clock->value.elapsedMilliseconds += 50000U;
    expect(original.checkNewConnection() == LocalAgentSessionError::None, "accepted policy checkpoint failed");
    const auto checkpoint = *original.checkpoint();
    const ProfileValidityAcceptancePolicy policy{
        .originalOfflineUsableUntilUnixSeconds = document.offlineUsableUntilUnixSeconds,
        .originalBootId = checkpoint.bootId};
    clock->value = {.wallUnixSeconds = 1060U, .elapsedMilliseconds = 1000U, .bootId = std::string(64U, 'b')};
    ProfileValidityLease rebooted(clock);
    expect(rebooted.restore(document, checkpoint, policy) == LocalAgentSessionError::None &&
        rebooted.anchor()->bootId == clock->value.bootId && rebooted.anchor()->wallUnixSeconds == 1060U,
        "accepted profile could not restore on another boot before its original cutoff");
    const auto nextCheckpoint = *rebooted.checkpoint();
    ProfileValidityLease restarted(clock);
    expect(restarted.restore(document, nextCheckpoint, policy) == LocalAgentSessionError::None,
        "accepted cross-boot profile failed a subsequent same-boot service restart");
    clock->value.elapsedMilliseconds += 39000U;
    clock->value.wallUnixSeconds = 1099U;
    expect(restarted.checkNewConnection() == LocalAgentSessionError::None, "original cutoff was shortened unexpectedly");
    const auto lastCheckpoint = *restarted.checkpoint();
    clock->value = {.wallUnixSeconds = 1099U, .elapsedMilliseconds = 500U, .bootId = std::string(64U, 'c')};
    ProfileValidityLease rebootedAgain(clock);
    expect(rebootedAgain.restore(document, lastCheckpoint, policy) == LocalAgentSessionError::None,
        "second boot failed before the unchanged cutoff");
    clock->value.elapsedMilliseconds += 1000U;
    expect(rebootedAgain.checkNewConnection() == LocalAgentSessionError::ProfileExpired,
        "cross-boot restore renewed the original offline deadline");
    expect(rebootedAgain.checkContinuation() == LocalAgentSessionError::None,
        "original signed continuation bound was lost");
}

void acceptedPolicyAgesThroughBackwardWallSteps()
{
    for (const auto secondsBack : {1U, 3600U}) {
        auto clock = std::make_shared<Clock>();
        auto document = validity();
        document.issuedAtUnixSeconds += 10000U;
        document.refreshAfterUnixSeconds += 10000U;
        document.notBeforeUnixSeconds += 10000U;
        document.offlineUsableUntilUnixSeconds += 10000U;
        document.continueExistingUntilUnixSeconds += 10000U;
        document.notAfterUnixSeconds += 10000U;
        clock->value.wallUnixSeconds += 10000U;
        const auto anchor = clock->value;
        const ProfileValidityAcceptancePolicy policy{
            .originalOfflineUsableUntilUnixSeconds = document.offlineUsableUntilUnixSeconds,
            .originalBootId = anchor.bootId};
        ProfileValidityLease lease(clock);
        expect(lease.restore(document, anchor, policy) == LocalAgentSessionError::None,
            "accepted clock-step fixture failed");
        clock->value.wallUnixSeconds -= secondsBack;
        clock->value.elapsedMilliseconds += 1000U;
        expect(lease.checkContinuation() == LocalAgentSessionError::None &&
            lease.checkpoint()->wallUnixSeconds == anchor.wallUnixSeconds + 1U,
            "backward wall step interrupted an accepted tunnel or delayed its effective age");
        clock->value.elapsedMilliseconds += 199000U;
        expect(lease.checkContinuation() == LocalAgentSessionError::ProfileExpired,
            "backward wall step extended an accepted tunnel past signed expiry");
    }
}

void acceptedPolicyRestoresBeforeCutoffAfterRtcCorrection()
{
    struct Reboot {
        std::uint64_t initialLag;
        std::uint64_t newLag;
        std::uint64_t uptime;
    };
    for (const Reboot reboot : {Reboot{0U, 5U, 1U}, Reboot{600U, 540U, 60U}, Reboot{0U, 10800U, 30U}}) {
        auto clock = std::make_shared<Clock>();
        auto document = validity();
        document.issuedAtUnixSeconds = 12000U;
        document.notBeforeUnixSeconds = 12000U;
        document.refreshAfterUnixSeconds = 12070U;
        document.offlineUsableUntilUnixSeconds = 12100U;
        document.continueExistingUntilUnixSeconds = 12200U;
        document.notAfterUnixSeconds = 12250U;
        clock->value.wallUnixSeconds = document.issuedAtUnixSeconds - reboot.initialLag;
        ProfileValidityLease accepted(clock);
        expect(accepted.begin(document) == LocalAgentSessionError::None, "RTC fixture acceptance failed");
        const auto checkpoint = *accepted.checkpoint();
        const ProfileValidityAcceptancePolicy policy{
            .originalOfflineUsableUntilUnixSeconds = document.offlineUsableUntilUnixSeconds,
            .originalBootId = checkpoint.bootId};
        clock->value = {.wallUnixSeconds = checkpoint.wallUnixSeconds - reboot.newLag,
            .elapsedMilliseconds = reboot.uptime * 1000U, .bootId = std::string(64U, 'b')};
        ProfileValidityLease restored(clock);
        expect(restored.restore(document, checkpoint, policy) == LocalAgentSessionError::None &&
            restored.checkpoint()->wallUnixSeconds == checkpoint.wallUnixSeconds + reboot.uptime,
            "legitimate RTC regression prevented restore or discarded elapsed boot time");
    }
}

void observedOfflineExpiryCannotBeRolledBackByRtcChanges()
{
    auto clock = std::make_shared<Clock>();
    const auto document = validity();
    const auto anchor = clock->value;
    const ProfileValidityAcceptancePolicy policy{
        .originalOfflineUsableUntilUnixSeconds = document.offlineUsableUntilUnixSeconds,
        .originalBootId = anchor.bootId};
    ProfileValidityLease live(clock);
    expect(live.restore(document, anchor, policy) == LocalAgentSessionError::None,
        "observed expiry fixture failed");
    clock->value.wallUnixSeconds = document.offlineUsableUntilUnixSeconds;
    expect(live.checkNewConnection() == LocalAgentSessionError::ProfileExpired &&
        live.checkContinuation() == LocalAgentSessionError::None,
        "offline cutoff and signed continuation were conflated");
    const auto cutoff = *live.checkpoint();
    clock->value.wallUnixSeconds = anchor.wallUnixSeconds;
    expect(live.checkNewConnection() == LocalAgentSessionError::ProfileExpired,
        "wall rollback revived an expired profile within the current boot");
    clock->value.elapsedMilliseconds += 99000U;
    expect(live.checkContinuation() == LocalAgentSessionError::None,
        "clock correction exhausted the original continuation grace early");
    clock->value.elapsedMilliseconds += 1000U;
    expect(live.checkContinuation() == LocalAgentSessionError::ProfileExpired,
        "clock correction turned the original continuation grace into a longer lease");
    clock->value.wallUnixSeconds = document.offlineUsableUntilUnixSeconds - 1U;
    clock->value.bootId = std::string(64U, 'b');
    clock->value.elapsedMilliseconds = 1000U;
    ProfileValidityLease restored(clock);
    expect(restored.restore(document, cutoff, policy) == LocalAgentSessionError::ProfileExpired,
        "RTC rollback revived a durably expired acceptance after boot");
}

void acceptedPolicyRejectsMissingAndChangedAuthority()
{
    for (const unsigned scenario : {1U, 2U, 3U, 4U, 5U}) {
        auto clock = std::make_shared<Clock>();
        const auto document = validity();
        auto anchor = clock->value;
        std::optional<ProfileValidityAcceptancePolicy> policy = ProfileValidityAcceptancePolicy{
            .originalOfflineUsableUntilUnixSeconds = document.offlineUsableUntilUnixSeconds,
            .originalBootId = anchor.bootId};
        clock->value = {.wallUnixSeconds = 1010U, .elapsedMilliseconds = 1000U, .bootId = std::string(64U, 'b')};
        if (scenario == 1U) policy.reset();
        if (scenario == 2U) policy->version = 2U;
        if (scenario == 3U) ++policy->originalOfflineUsableUntilUnixSeconds;
        if (scenario == 4U) clock->value.bootId = "invalid";
        if (scenario == 5U) clock->available = false;
        ProfileValidityLease lease(clock);
        expect(lease.restore(document, anchor, policy) == (scenario == 5U ?
            LocalAgentSessionError::JournalFailure : LocalAgentSessionError::ClockUntrusted),
            "missing, malformed or extended acceptance authority admitted cross-boot cache");
    }
    auto clock = std::make_shared<Clock>();
    const auto document = validity();
    const ProfileValidityAcceptancePolicy policy{
        .originalOfflineUsableUntilUnixSeconds = document.offlineUsableUntilUnixSeconds,
        .originalBootId = clock->value.bootId};
    const auto anchor = clock->value;
    ProfileValidityLease lease(clock);
    expect(lease.restore(document, anchor, policy) == LocalAgentSessionError::None,
        "accepted rollback fixture failed");
    --clock->value.elapsedMilliseconds;
    expect(lease.checkNewConnection() == LocalAgentSessionError::ClockUntrusted,
        "accepted policy ignored a monotonic rollback");
    clock->value.elapsedMilliseconds += 2U;
    expect(lease.revalidateClockFailure(document, anchor) == LocalAgentSessionError::ClockUntrusted &&
        lease.checkNewConnection() == LocalAgentSessionError::ClockUntrusted,
        "local repair erased accepted-policy rollback evidence without new API authority");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"new versus existing boundaries", boundariesDistinguishNewAndExistingConnections},
        {"suspend and exact replay", elapsedTimeIncludesSuspendAndCannotBeRenewedByReplay},
        {"restart and reboot anchors", protectedAnchorSurvivesProcessRestartButNotReboot},
        {"monotonic and transient clock evidence", monotonicAndTransientClockEvidenceIsDistinguished},
        {"clock repair retains elapsed and high water", freshClockRepairCannotEraseElapsedProofOrHighWater},
        {"future and invalid validity", invalidAndFutureValidityNeverAuthorizesConnect},
        {"renewal clock history", renewalDoesNotResetClockHistoryOrPermitLegacyDowngrade},
        {"legacy and native clock", schemaOneRemainsExplicitAndNativeClockReturnsRealEvidence},
        {"durable forward high water", checkpointPreservesObservedForwardTimeAcrossRestart},
        {"unseen cache boot binding", previouslyUnseenProfileCannotAcquireAnotherBootAnchor},
        {"unseen cache signed elapsed", signedElapsedSampleProtectsUnstagedSameBootCache},
        {"accepted policy retains original cutoff across boots", acceptedPolicyPreservesAbsoluteDeadlineAcrossBoots},
        {"accepted policy ages through backward wall steps", acceptedPolicyAgesThroughBackwardWallSteps},
        {"accepted policy restores after RTC correction", acceptedPolicyRestoresBeforeCutoffAfterRtcCorrection},
        {"observed signed cutoff survives RTC rollback", observedOfflineExpiryCannotBeRolledBackByRtcChanges},
        {"accepted policy rejects missing authority", acceptedPolicyRejectsMissingAndChangedAuthority},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
