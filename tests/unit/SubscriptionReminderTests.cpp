#include "client/SubscriptionReminder.h"

#include <array>
#include <chrono>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::client;
using namespace std::chrono_literals;
using Time = std::chrono::system_clock::time_point;
constexpr std::string_view Device = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view OtherDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::int64_t PaidEpoch = 1791720000;
void expect(const bool value, const std::string& message)
{ if (!value) throw std::runtime_error(message); }
Time epoch(const std::int64_t value)
{ return Time(std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::seconds(value))); }
SignedSubscriptionSnapshot freshAt(const Time now,
    const SubscriptionEntitlementState state = SubscriptionEntitlementState::Active)
{
    SignedSubscriptionSnapshot value;
    value.version = 45U;
    value.audience = Device;
    value.issuedAt = now;
    value.asOf = now;
    value.metadataExpiresAt = now + 5min;
    value.paidExpiresAt = epoch(PaidEpoch);
    value.graceUntil = epoch(PaidEpoch) + 24h;
    value.entitlementState = state;
    value.autoRenew = true;
    return value;
}
SubscriptionReminderContext contextAt(const Time now, const std::string scope = "account-a")
{ return {scope, std::string(Device), now, true}; }
void stage(const Time now, const SubscriptionReminderStage expected,
    const SubscriptionEntitlementState state = SubscriptionEntitlementState::Active)
{
    const auto snapshot = freshAt(now, state);
    const auto result = evaluateSubscriptionReminder(snapshot, contextAt(now));
    expect(result.decision == SubscriptionReminderDecision::Candidate && result.candidate &&
        result.candidate->key.stage == expected && result.candidate->key.paidExpiryUnixSeconds == PaidEpoch,
        "wrong stage or exact paid epoch at threshold");
}
void exactThresholdsAndSingleLatestStage()
{
    const auto paid = epoch(PaidEpoch);
    auto result = evaluateSubscriptionReminder(freshAt(paid - 72h - 1s), contextAt(paid - 72h - 1s));
    expect(result.decision == SubscriptionReminderDecision::NotDue && !result.candidate, "early T3 reminder");
    stage(paid - 72h, SubscriptionReminderStage::T3);
    stage(paid - 72h + 1s, SubscriptionReminderStage::T3);
    stage(paid - 24h - 1s, SubscriptionReminderStage::T3);
    stage(paid - 24h, SubscriptionReminderStage::T1);
    stage(paid - 24h + 1s, SubscriptionReminderStage::T1);
    stage(paid - 1s, SubscriptionReminderStage::T1);
    stage(paid, SubscriptionReminderStage::T0, SubscriptionEntitlementState::Grace);
    stage(paid + 1s, SubscriptionReminderStage::T0, SubscriptionEntitlementState::Grace);
    const auto justBefore = paid - 72h - std::chrono::system_clock::duration(1);
    result = evaluateSubscriptionReminder(freshAt(justBefore), contextAt(justBefore));
    expect(!result.candidate && result.decision == SubscriptionReminderDecision::NotDue, "subsecond pre-threshold treated due");
}
void OfflineCatchupAndClaimOrder()
{
    const auto paid = epoch(PaidEpoch);
    const auto catchup = evaluateSubscriptionReminder(freshAt(paid + 1h, SubscriptionEntitlementState::Grace), contextAt(paid + 1h));
    expect(catchup.candidate && catchup.candidate->key.stage == SubscriptionReminderStage::T0, "offline catchup queued old stages");
    const std::array<SubscriptionReminderKey, 1> t3{SubscriptionReminderKey{"account-a", std::string(Device), PaidEpoch, SubscriptionReminderStage::T3}};
    const auto t1Now = paid - 12h;
    auto result = evaluateSubscriptionReminder(freshAt(t1Now), contextAt(t1Now), t3);
    expect(result.candidate && result.candidate->key.stage == SubscriptionReminderStage::T1, "earlier claim blocked newer stage");
    const std::array<SubscriptionReminderKey, 1> t1{result.candidate->key};
    result = evaluateSubscriptionReminder(freshAt(t1Now), contextAt(t1Now), t1);
    expect(result.decision == SubscriptionReminderDecision::AlreadyClaimed && !result.candidate, "same stage repeated");
    result = evaluateSubscriptionReminder(freshAt(paid - 48h), contextAt(paid - 48h), t1);
    expect(result.decision == SubscriptionReminderDecision::AlreadyClaimed && !result.candidate, "clock rollback repeated earlier stage");
    const std::array<SubscriptionReminderKey, 1> t0{catchup.candidate->key};
    result = evaluateSubscriptionReminder(freshAt(t1Now), contextAt(t1Now), t0);
    expect(result.decision == SubscriptionReminderDecision::AlreadyClaimed && !result.candidate, "T0 claim failed to suppress rolled-back T1");
}
void PaidCycleDedupAcrossPublicationAndRestart()
{
    const auto now = epoch(PaidEpoch) - 12h;
    const auto first = evaluateSubscriptionReminder(freshAt(now), contextAt(now));
    expect(first.candidate.has_value(), "first publication did not produce candidate");
    const std::array<SubscriptionReminderKey, 1> claims{first.candidate->key};
    auto snapshot = freshAt(now);
    snapshot.version += 1U;
    snapshot.plan.titleUtf8 = "New title";
    snapshot.plan.titlesUtf8 = {{"ru", "Plan"}, {"en", "Other"}};
    snapshot.autoRenew = false;
    auto result = evaluateSubscriptionReminder(snapshot, contextAt(now), claims);
    expect(result.decision == SubscriptionReminderDecision::AlreadyClaimed && !result.candidate, "title/locale/version change reopened paid cycle");
    // The same immutable key loaded after a restart is sufficient; no process
    // state or envelope publication version participates in deduplication.
    const std::vector<SubscriptionReminderKey> reloaded{claims.begin(), claims.end()};
    result = evaluateSubscriptionReminder(freshAt(now + 1min), contextAt(now + 1min), reloaded);
    expect(result.decision == SubscriptionReminderDecision::AlreadyClaimed, "restart-equivalent input repeated claimed stage");
    snapshot = freshAt(now);
    snapshot.paidExpiresAt += 1h;
    snapshot.graceUntil = snapshot.paidExpiresAt + 24h;
    result = evaluateSubscriptionReminder(snapshot, contextAt(now), claims);
    expect(result.candidate && result.candidate->key.paidExpiryUnixSeconds == PaidEpoch + 3600, "renewed paid expiry failed to open new cycle");
}
void OriginalEmptySlotAndExactScopeIsolation()
{
    const auto now = epoch(PaidEpoch) - 12h;
    const auto snapshot = freshAt(now);
    const auto original = evaluateSubscriptionReminder(snapshot, contextAt(now, ""));
    expect(original.candidate && original.candidate->key.accountScope.empty(), "legitimate original empty account slot denied or renamed");
    const std::array<SubscriptionReminderKey, 1> originalClaim{original.candidate->key};
    auto result = evaluateSubscriptionReminder(snapshot, contextAt(now, ""), originalClaim);
    expect(result.decision == SubscriptionReminderDecision::AlreadyClaimed, "original empty slot claim not exact");
    result = evaluateSubscriptionReminder(snapshot, contextAt(now, "account-b"), originalClaim);
    expect(result.candidate.has_value(), "other account consumed original slot claim");
    const std::array<SubscriptionReminderKey, 1> otherDeviceClaim{
        SubscriptionReminderKey{"account-a", std::string(OtherDevice), PaidEpoch, SubscriptionReminderStage::T0}};
    expect(evaluateSubscriptionReminder(snapshot, contextAt(now), otherDeviceClaim).candidate.has_value(), "other device claim consumed current device stage");
    auto context = contextAt(now); context.expectedAudience = OtherDevice;
    expect(evaluateSubscriptionReminder(snapshot, context).decision == SubscriptionReminderDecision::ScopeMismatch, "mismatched enrolled audience acquired reminder");
    for (const std::string invalid : std::array<std::string, 4>{"bad-device", "", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA", "../device"}) {
        context = contextAt(now); context.expectedAudience = invalid;
        auto untrusted = snapshot; untrusted.audience = invalid;
        expect(evaluateSubscriptionReminder(untrusted, context).decision == SubscriptionReminderDecision::ScopeMismatch, "noncanonical audience admitted by pure evaluator");
    }
    for (const std::string invalid : std::array<std::string, 4>{"bad scope", "slot/name", std::string(129U, 'a'), std::string("x\n")})
        expect(evaluateSubscriptionReminder(snapshot, contextAt(now, invalid)).decision == SubscriptionReminderDecision::ScopeMismatch, "unbounded/unsafe scope admitted");
}
void FreshnessConsistencyAndCapturedAuthority()
{
    const auto now = epoch(PaidEpoch) - 12h;
    auto snapshot = freshAt(now);
    auto context = contextAt(now); context.capturedMonotonicAuthorityFresh = false;
    expect(evaluateSubscriptionReminder(snapshot, context).decision == SubscriptionReminderDecision::NotFresh, "missing captured authority acquired candidate");
    context = contextAt(now); snapshot.version = 0U;
    expect(evaluateSubscriptionReminder(snapshot, context).decision == SubscriptionReminderDecision::NotFresh, "empty snapshot acquired candidate");
    snapshot = freshAt(now); snapshot.metadataExpiresAt = now;
    expect(evaluateSubscriptionReminder(snapshot, context).decision == SubscriptionReminderDecision::NotFresh, "expired outer metadata acquired candidate");
    snapshot = freshAt(now); snapshot.consistency = SubscriptionConsistency::AsOfAfterIssued;
    expect(evaluateSubscriptionReminder(snapshot, context).decision == SubscriptionReminderDecision::InconsistentSnapshot, "soft anomaly acquired reminder");
    snapshot = freshAt(now); snapshot.asOf += 1s;
    expect(evaluateSubscriptionReminder(snapshot, context).decision == SubscriptionReminderDecision::InconsistentSnapshot, "false consistent label bypassed field validation");
    snapshot = freshAt(now + 1s);
    expect(evaluateSubscriptionReminder(snapshot, context).decision == SubscriptionReminderDecision::NotFresh, "wall time before issued metadata acquired reminder");
}
void PaidAndGraceBoundariesRequireFreshPublication()
{
    const auto paid = epoch(PaidEpoch);
    auto active = freshAt(paid - 1min);
    active.metadataExpiresAt = paid + 1h;
    expect(subscriptionActionExpiresAt(active) == paid, "active action boundary not paid deadline");
    auto result = evaluateSubscriptionReminder(active, contextAt(paid));
    expect(!result.candidate && result.decision == SubscriptionReminderDecision::RefreshRequiredAtBoundary, "stale active phase issued T0 under long TTL");
    active.metadataExpiresAt = paid;
    result = evaluateSubscriptionReminder(active, contextAt(paid));
    expect(!result.candidate && result.decision == SubscriptionReminderDecision::NotFresh, "capped outer TTL issued T0 after expiration");
    auto grace = freshAt(paid, SubscriptionEntitlementState::Grace);
    result = evaluateSubscriptionReminder(grace, contextAt(paid));
    expect(result.candidate && result.candidate->key.stage == SubscriptionReminderStage::T0 &&
        result.candidate->entitlementState == SubscriptionEntitlementState::Grace && result.candidate->graceUntil == paid + 24h,
        "fresh signed grace publication failed to issue paid-expiry T0");
    const auto graceEnd = *grace.graceUntil;
    grace.metadataExpiresAt = graceEnd + 1h;
    expect(subscriptionActionExpiresAt(grace) == graceEnd, "grace action boundary not grace deadline");
    result = evaluateSubscriptionReminder(grace, contextAt(graceEnd));
    expect(!result.candidate && result.decision == SubscriptionReminderDecision::RefreshRequiredAtBoundary, "stale grace phase survived grace deadline");
    const auto suspended = freshAt(graceEnd, SubscriptionEntitlementState::Suspended);
    result = evaluateSubscriptionReminder(suspended, contextAt(graceEnd));
    expect(result.candidate && result.candidate->key.stage == SubscriptionReminderStage::T0 &&
        result.candidate->entitlementState == SubscriptionEntitlementState::Suspended, "fresh signed suspension failed paid-expiry reminder");
}
void WallRollbackCannotRearmCapturedDeadline()
{
    const auto paid = epoch(PaidEpoch);
    auto snapshot = freshAt(paid - 1min);
    snapshot.metadataExpiresAt = paid + 1h;
    auto rolled = contextAt(paid - 30s);
    rolled.capturedMonotonicAuthorityFresh = false;
    expect(snapshot.dataFreshAt(rolled.wallNow), "rollback regression setup not wall-fresh");
    const auto result = evaluateSubscriptionReminder(snapshot, rolled);
    expect(result.decision == SubscriptionReminderDecision::NotFresh && !result.candidate, "wall rollback revived elapsed immutable authority");
    auto grace = freshAt(paid, SubscriptionEntitlementState::Grace);
    grace.metadataExpiresAt = *grace.graceUntil + 1h;
    rolled.wallNow = *grace.graceUntil - 1min;
    expect(grace.dataFreshAt(rolled.wallNow) && !evaluateSubscriptionReminder(grace, rolled).candidate, "grace deadline revived after wall rollback");
}
void CheckedClockRangeAndNoPaymentSideEffects()
{
    SignedSubscriptionSnapshot extremes;
    extremes.version = 1U;
    extremes.audience = Device;
    extremes.issuedAt = Time::min() + 1s;
    extremes.asOf = extremes.issuedAt;
    extremes.metadataExpiresAt = extremes.issuedAt + 1h;
    extremes.paidExpiresAt = Time::max() - 1s;
    extremes.entitlementState = SubscriptionEntitlementState::Active;
    auto context = contextAt(extremes.issuedAt);
    expect(evaluateSubscriptionReminder(extremes, context).decision == SubscriptionReminderDecision::NotDue, "opposite native clock extremes overflowed threshold arithmetic");
    auto snapshot = freshAt(epoch(PaidEpoch) - 12h);
    context = contextAt(snapshot.issuedAt);
    snapshot.renewUrl.reset();
    snapshot.autoRenew = true;
    const auto automatic = evaluateSubscriptionReminder(snapshot, context);
    snapshot.autoRenew = false;
    const auto manual = evaluateSubscriptionReminder(snapshot, context);
    expect(automatic.candidate && manual.candidate && automatic.candidate->key == manual.candidate->key &&
        automatic.candidate->autoRenew && !manual.candidate->autoRenew, "autoRenew intention changed reminder/payment semantics");
    expect(subscriptionReminderStageCode(SubscriptionReminderStage::T3) == "T-3" &&
        subscriptionReminderStageCode(SubscriptionReminderStage::T1) == "T-1" &&
        subscriptionReminderStageCode(SubscriptionReminderStage::T0) == "T0", "stable stage code changed");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"exact thresholds latest stage", exactThresholdsAndSingleLatestStage},
        {"offline catchup claim order", OfflineCatchupAndClaimOrder},
        {"paid cycle publication restart dedup", PaidCycleDedupAcrossPublicationAndRestart},
        {"original empty slot scope isolation", OriginalEmptySlotAndExactScopeIsolation},
        {"freshness consistency captured authority", FreshnessConsistencyAndCapturedAuthority},
        {"paid grace boundaries fresh publication", PaidAndGraceBoundariesRequireFreshPublication},
        {"wall rollback cannot rearm deadline", WallRollbackCannotRearmCapturedDeadline},
        {"checked clock range no payment effects", CheckedClockRangeAndNoPaymentSideEffects},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
