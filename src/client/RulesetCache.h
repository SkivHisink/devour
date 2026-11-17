#pragma once

#include "client/RulesetTrust.h"

namespace devour::client {

// Phase 1 has no native backend and no production links. A future privileged
// backend must authenticate purpose/epoch, retain anti-rollback custody and hold
// the protected no-reparse directory chain. Missing state is never a reset.
enum class RulesetCacheSlot { Ledger, Bundle, Receipt };
enum class RulesetCacheReadStatus { Missing, Present, Error };
struct RulesetCacheRead {
    RulesetCacheReadStatus status{RulesetCacheReadStatus::Error};
    std::string bytes;
};
class IRulesetCacheBackend {
public:
    virtual ~IRulesetCacheBackend() = default;
    virtual bool lock() = 0;
    virtual void unlock() noexcept = 0;
    virtual RulesetCacheRead read(RulesetCacheSlot) = 0;
    virtual std::optional<std::string> seal(RulesetCacheSlot, std::string_view) = 0;
    virtual std::optional<std::string> unseal(RulesetCacheSlot, std::string_view) = 0;
    virtual bool writeTemporary(RulesetCacheSlot, std::string_view) = 0;
    virtual bool flushTemporary(RulesetCacheSlot) = 0;
    virtual bool replace(RulesetCacheSlot) = 0;
    virtual bool flushDirectory(RulesetCacheSlot) = 0;
};

struct RulesetCacheClock {
    std::int64_t wallUnixSeconds{0};
    std::string bootId;
    // Biased elapsed time MUST include sleep/hibernate. Unknown time is closed.
    std::uint64_t bootElapsedMilliseconds{0};
    bool trusted{false};
};
struct RulesetCacheGates {
    bool featureEnabled{false};
    bool dailyLearned{false};
    bool learnedIp{false};
    bool ports{false};
    bool healthyVpn{false};
    // Minimum remaining C1/profile/policy authorization, supplied by its owner.
    std::int64_t authorizationExpiresAt{0};
};
enum class RulesetCacheTransport { TransportOutage, ServerRefusal, Unverifiable };
enum class RulesetCacheState { FullTunnel, Fresh, LastKnownGood };
struct RulesetCacheDecision {
    RulesetCacheState state{RulesetCacheState::FullTunnel};
    std::string reason;
    std::int64_t usableUntilUnixSeconds{0};
    std::optional<VerifiedRulesetBundle> bundle;
};

class RulesetCacheStore {
public:
    RulesetCacheStore(IRulesetCacheBackend&, const RulesetTrustService&, std::string trustEpoch);
    // Only a future trusted provisioning boundary may initialize a NEW store.
    // Refuses any existing slot; ordinary restart/re-enrollment cannot call it.
    bool initializeFromTrustedProvisioning(const RulesetCacheClock&) noexcept;
    [[nodiscard]] RulesetCacheDecision acceptFreshBundle(
        const RulesetDailyInput&, std::string_view signedControl,
        const RulesetCacheClock&, const RulesetCacheGates&) noexcept;
    [[nodiscard]] RulesetCacheDecision observeControl(
        std::string_view signedControl, const RulesetCacheClock&,
        const RulesetCacheGates&) noexcept;
    [[nodiscard]] RulesetCacheDecision cached(
        const RulesetCacheClock&, const RulesetCacheGates&,
        RulesetCacheTransport = RulesetCacheTransport::TransportOutage) noexcept;

private:
    IRulesetCacheBackend& backend_;
    const RulesetTrustService& trust_;
    const std::string epoch_;
    bool poisoned_{false};
};
} // namespace devour::client
