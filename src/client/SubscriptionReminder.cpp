#include "client/SubscriptionReminder.h"

#include <algorithm>
#include <chrono>
#include <ranges>
#include <utility>

namespace devour::client {
namespace {
std::optional<unsigned> rank(const SubscriptionReminderStage stage) noexcept
{
    switch (stage) {
    case SubscriptionReminderStage::T3: return 0U;
    case SubscriptionReminderStage::T1: return 1U;
    case SubscriptionReminderStage::T0: return 2U;
    }
    return std::nullopt;
}
bool canonicalAudience(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[14] < '1' || value[14] > '8' ||
        (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b')) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (value[i] != '-') return false;
        } else if (!(value[i] >= '0' && value[i] <= '9') && !(value[i] >= 'a' && value[i] <= 'f')) return false;
    }
    return true;
}
bool accountScope(const std::string_view value) noexcept
{
    // Empty denotes the original account slot. It is a valid exact scope,
    // never replaced by an invented default account identifier.
    return value.size() <= 128U && std::ranges::all_of(value, [](const char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
    });
}
} // namespace

SubscriptionReminderEvaluation evaluateSubscriptionReminder(const SignedSubscriptionSnapshot& snapshot,
    const SubscriptionReminderContext& context, const std::span<const SubscriptionReminderKey> previouslyClaimed)
{
    if (!accountScope(context.accountScope) || !canonicalAudience(context.expectedAudience) || snapshot.audience != context.expectedAudience)
        return {.decision = SubscriptionReminderDecision::ScopeMismatch};
    if (snapshot.consistency != SubscriptionConsistency::Consistent)
        return {.decision = SubscriptionReminderDecision::InconsistentSnapshot};
    if (!snapshot.metadataFreshAt(context.wallNow)) return {.decision = SubscriptionReminderDecision::NotFresh};
    if (!subscriptionActionExpiresAt(snapshot)) return {.decision = SubscriptionReminderDecision::InconsistentSnapshot};
    if (!snapshot.dataFreshAt(context.wallNow)) return {.decision = SubscriptionReminderDecision::RefreshRequiredAtBoundary};
    if (!context.capturedMonotonicAuthorityFresh) return {.decision = SubscriptionReminderDecision::NotFresh};
    // Whole-second conversion occurs BEFORE any subtraction. Unsigned
    // difference between ordered int64 seconds cannot overflow, even for
    // opposite extremes of the native clock; comparison comes first.
    const auto paid = static_cast<std::int64_t>(std::chrono::floor<std::chrono::seconds>(snapshot.paidExpiresAt).time_since_epoch().count());
    const auto now = static_cast<std::int64_t>(std::chrono::floor<std::chrono::seconds>(context.wallNow).time_since_epoch().count());
    SubscriptionReminderStage stage = SubscriptionReminderStage::T0;
    if (now < paid) {
        const auto remaining = static_cast<std::uint64_t>(paid) - static_cast<std::uint64_t>(now);
        if (remaining > 72U * 60U * 60U) return {.decision = SubscriptionReminderDecision::NotDue};
        stage = remaining <= 24U * 60U * 60U ? SubscriptionReminderStage::T1 : SubscriptionReminderStage::T3;
    }
    SubscriptionReminderKey key{context.accountScope, snapshot.audience, paid, stage};
    const auto selectedRank = *rank(stage);
    if (std::ranges::any_of(previouslyClaimed, [&key, selectedRank](const auto& claimed) {
        const auto claimedRank = rank(claimed.stage);
        return claimed.accountScope == key.accountScope && claimed.audience == key.audience &&
            claimed.paidExpiryUnixSeconds == key.paidExpiryUnixSeconds && claimedRank && *claimedRank >= selectedRank;
    })) return {.decision = SubscriptionReminderDecision::AlreadyClaimed};
    return {.candidate = SubscriptionReminderCandidate{std::move(key), snapshot.entitlementState,
        snapshot.paidExpiresAt, snapshot.graceUntil, snapshot.autoRenew}, .decision = SubscriptionReminderDecision::Candidate};
}
std::string_view subscriptionReminderStageCode(const SubscriptionReminderStage stage) noexcept
{
    switch (stage) {
    case SubscriptionReminderStage::T3: return "T-3";
    case SubscriptionReminderStage::T1: return "T-1";
    case SubscriptionReminderStage::T0: return "T0";
    }
    return "unknown";
}
} // namespace devour::client
