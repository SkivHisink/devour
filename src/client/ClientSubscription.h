#pragma once

#include "client/SignedPolicy.h"

#include <chrono>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

enum class SubscriptionEntitlementState { Active, Grace, Suspended };
enum class SubscriptionConsistency {
    Consistent, AsOfAfterIssued, AsOfBeforeIssued, GraceNotAfterPaid,
    SignedStateTimingConflict,
};
struct SubscriptionPlan {
    std::string titleUtf8;
    std::map<std::string, std::string> titlesUtf8;
};
struct SubscriptionTraffic {
    std::uint64_t usedBytes{0};
    std::optional<std::uint64_t> limitBytes;
    std::uint64_t deviceUsedBytes{0};
};
struct SignedSubscriptionSnapshot {
    std::uint64_t version{0};
    std::string audience;
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point metadataExpiresAt;
    std::chrono::system_clock::time_point asOf;
    SubscriptionPlan plan;
    std::chrono::system_clock::time_point paidExpiresAt;
    std::optional<std::chrono::system_clock::time_point> graceUntil;
    SubscriptionEntitlementState entitlementState{SubscriptionEntitlementState::Suspended};
    bool autoRenew{false};
    // Syntax-validated signed metadata, never browser/payment authority alone.
    std::optional<std::string> renewUrl;
    std::optional<std::uint32_t> deviceLimit;
    SubscriptionTraffic traffic;
    SubscriptionConsistency consistency{SubscriptionConsistency::Consistent};

    [[nodiscard]] bool metadataFreshAt(std::chrono::system_clock::time_point now) const noexcept;
    [[nodiscard]] bool dataFreshAt(std::chrono::system_clock::time_point now) const noexcept;
};
struct SubscriptionAcceptance {
    std::optional<SignedSubscriptionSnapshot> snapshot;
    SignedPolicyError error{SignedPolicyError::None};
    bool idempotent{false};
    [[nodiscard]] bool accepted() const noexcept;
    [[nodiscard]] bool authenticated() const noexcept;
};
struct ClientSubscriptionPolicy {
    std::string expectedDeviceId;
};
class ClientSubscriptionTrustService {
public:
    ClientSubscriptionTrustService(SignedPolicyTrustService& trust, ClientSubscriptionPolicy policy);
    [[nodiscard]] SubscriptionAcceptance acceptSubscription(std::string_view document);
    [[nodiscard]] SubscriptionAcceptance acceptCachedSubscription(std::string_view document);
private:
    [[nodiscard]] SubscriptionAcceptance acceptImpl(std::string_view document, SignedEnvelopeMode mode);
    SignedPolicyTrustService& trust_;
    ClientSubscriptionPolicy policy_;
};

// Null for invalid/non-consistent snapshots. Runtime must capture a separate,
// immutable steady-clock deadline from this boundary: min(metadata expiry,
// Active paid expiry / Grace grace expiry). Suspended uses metadata expiry.
// Re-evaluating wall time after rollback must never rearm that deadline.
[[nodiscard]] std::optional<std::chrono::system_clock::time_point> subscriptionActionExpiresAt(
    const SignedSubscriptionSnapshot& snapshot) noexcept;
[[nodiscard]] bool isSafeSubscriptionRenewUrl(std::string_view url) noexcept;
[[nodiscard]] bool subscriptionRenewAllowed(const SignedSubscriptionSnapshot& snapshot,
    std::string_view expectedAudience, std::chrono::system_clock::time_point wallNow,
    bool capturedMonotonicAuthorityFresh) noexcept;
[[nodiscard]] std::string_view subscriptionEntitlementStateCode(SubscriptionEntitlementState state) noexcept;

} // namespace devour::client
