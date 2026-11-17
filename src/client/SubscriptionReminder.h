#pragma once

#include "client/ClientSubscription.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace devour::client {

enum class SubscriptionReminderStage { T3, T1, T0 };
enum class SubscriptionReminderDecision {
    Candidate, NotDue, NotFresh, ScopeMismatch, InconsistentSnapshot,
    RefreshRequiredAtBoundary, AlreadyClaimed,
};
struct SubscriptionReminderKey {
    // Empty is the legitimate original account slot, not a missing scope.
    std::string accountScope;
    std::string audience;
    std::int64_t paidExpiryUnixSeconds{0};
    SubscriptionReminderStage stage{SubscriptionReminderStage::T3};
    [[nodiscard]] bool operator==(const SubscriptionReminderKey&) const = default;
};
struct SubscriptionReminderContext {
    std::string accountScope;
    std::string expectedAudience;
    std::chrono::system_clock::time_point wallNow;
    // Captured immutable actionable deadline, not a newly anchored wall TTL.
    bool capturedMonotonicAuthorityFresh{false};
};
struct SubscriptionReminderCandidate {
    SubscriptionReminderKey key;
    SubscriptionEntitlementState entitlementState{SubscriptionEntitlementState::Suspended};
    std::chrono::system_clock::time_point paidExpiresAt;
    std::optional<std::chrono::system_clock::time_point> graceUntil;
    bool autoRenew{false};
};
struct SubscriptionReminderEvaluation {
    std::optional<SubscriptionReminderCandidate> candidate;
    SubscriptionReminderDecision decision{SubscriptionReminderDecision::NotDue};
};

// Pure evaluation only; app layer atomically claims before OS delivery.
// A claimed equal/later stage in the same account/device/paid-expiry cycle
// suppresses older stages after clock rollback. Offline catchup returns only
// the latest reached stage, never a queue of missed reminders.
[[nodiscard]] SubscriptionReminderEvaluation evaluateSubscriptionReminder(
    const SignedSubscriptionSnapshot& snapshot, const SubscriptionReminderContext& context,
    std::span<const SubscriptionReminderKey> previouslyClaimed = {});
[[nodiscard]] std::string_view subscriptionReminderStageCode(SubscriptionReminderStage stage) noexcept;

} // namespace devour::client
