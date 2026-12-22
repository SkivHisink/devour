#pragma once

#include "agent/LocalAgentContract.h"
#include "failover/FailoverStateStore.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

// Local protected metadata, never supplied by an IPC peer. The platform clock
// includes suspended time; bootId is a 64-character lowercase SHA-256 identity
// or a protected OS-volatile random 256-bit marker (Windows LocalSystem).
struct ProfileValidityClockSample {
    std::uint64_t wallUnixSeconds{0U};
    std::uint64_t elapsedMilliseconds{0U};
    std::string bootId;

    [[nodiscard]] bool operator==(
        const ProfileValidityClockSample&) const noexcept = default;
};

[[nodiscard]] bool isValidProfileValidityClockSample(
    const ProfileValidityClockSample& sample) noexcept;

// True when boot time alone explains how far `current` moved past `stored`, so
// a restart restores it without a new record. Wall seconds are whole: one more
// may be rounding. Anything beyond is a clock correction to store at once.
[[nodiscard]] bool isElapsedProfileValidityAdvance(
    const ProfileValidityClockSample& stored,
    const ProfileValidityClockSample& current) noexcept;

class IProfileValidityClock {
public:
    [[nodiscard]] virtual std::optional<ProfileValidityClockSample>
    sample() const noexcept = 0;
    // Production wrappers authenticate the sampled boot/elapsed challenge
    // with agent-owned key material. A raw clock never authorizes issuance.
    [[nodiscard]] virtual std::optional<std::string> issuanceProof(
        std::uint64_t elapsedMilliseconds) const noexcept
    {
        static_cast<void>(elapsedMilliseconds);
        return std::nullopt;
    }
    // Privileged verification of an already accepted old-boot challenge.
    // A raw clock cannot establish that the same agent key accepted it.
    [[nodiscard]] virtual std::optional<bool> verifyAcceptedIssuance(
        std::string_view originalBootId, std::uint64_t elapsedMilliseconds,
        std::string_view proof) const noexcept
    {
        static_cast<void>(originalBootId);
        static_cast<void>(elapsedMilliseconds);
        static_cast<void>(proof);
        return std::nullopt;
    }
    virtual ~IProfileValidityClock() = default;
};

class SystemProfileValidityClock final : public IProfileValidityClock {
public:
    [[nodiscard]] std::optional<ProfileValidityClockSample>
    sample() const noexcept override;
};

// Android uses its existing JNI-backed boot-count/elapsedRealtime source;
// keeping that dependency injected keeps Qt out of the shared trust core.
class SessionTimeProfileValidityClock final : public IProfileValidityClock {
public:
    explicit SessionTimeProfileValidityClock(
        std::shared_ptr<failover::IFailoverSessionTimeSource> source);
    [[nodiscard]] std::optional<ProfileValidityClockSample>
    sample() const noexcept override;

private:
    std::shared_ptr<failover::IFailoverSessionTimeSource> source_;
};

// Separate local authority issued only after the privileged agent accepted the
// profile. It is never part of the signed document or supplied over IPC.
struct ProfileValidityAcceptancePolicy {
    std::uint32_t version{1U};
    std::uint64_t originalOfflineUsableUntilUnixSeconds{0U};
    std::string originalBootId;

    [[nodiscard]] bool operator==(
        const ProfileValidityAcceptancePolicy&) const noexcept = default;
};

[[nodiscard]] bool isValidProfileValidityAcceptancePolicy(
    const ProfileValidityAcceptancePolicy& policy,
    const AgentProfileValidity& validity) noexcept;

// A bounded signed lease. Exact replays never restart its lifetime. Cross-boot
// restoration requires protected, versioned acceptance evidence and preserves
// the original absolute deadline; an unseen or legacy document is insufficient.
class ProfileValidityLease final {
public:
    explicit ProfileValidityLease(
        std::shared_ptr<IProfileValidityClock> clock = {});

    [[nodiscard]] LocalAgentSessionError begin(
        const std::optional<AgentProfileValidity>& validity) noexcept;
    [[nodiscard]] LocalAgentSessionError restore(
        const std::optional<AgentProfileValidity>& validity,
        const ProfileValidityClockSample& anchor,
        const std::optional<ProfileValidityAcceptancePolicy>& acceptancePolicy = std::nullopt) noexcept;
    // Revalidate an owned older ClockUntrusted receipt using its unchanged
    // signed bounds and protected anchor. Fresh OS boot/proof/elapsed evidence
    // is mandatory; observed high water is retained, never a renewed lease.
    [[nodiscard]] LocalAgentSessionError revalidateClockFailure(
        const std::optional<AgentProfileValidity>& validity,
        const ProfileValidityClockSample& anchor) noexcept;
    [[nodiscard]] LocalAgentSessionError checkNewConnection() noexcept;
    [[nodiscard]] LocalAgentSessionError checkContinuation() noexcept;

    [[nodiscard]] const std::optional<ProfileValidityClockSample>&
    anchor() const noexcept;
    // Durable high-water checkpoint after a successful check. Advancing a
    // protected anchor to this sample preserves or shortens signed lifetime;
    // it never renews it. Callers persist forward wall jumps before proceeding.
    [[nodiscard]] std::optional<ProfileValidityClockSample>
    checkpoint() const noexcept;
    [[nodiscard]] std::optional<std::uint64_t>
    continuationDeadlineElapsedMilliseconds() const noexcept;
    void clear() noexcept;

private:
    [[nodiscard]] LocalAgentSessionError observe(
        std::uint64_t& effectiveUnixSeconds) noexcept;
    [[nodiscard]] LocalAgentSessionError check(bool newConnection) noexcept;

    std::shared_ptr<IProfileValidityClock> clock_;
    std::optional<AgentProfileValidity> validity_;
    std::optional<ProfileValidityClockSample> anchor_;
    std::optional<ProfileValidityClockSample> lastSample_;
    std::optional<ProfileValidityAcceptancePolicy> acceptancePolicy_;
    bool acceptedProofVerified_{false};
    std::uint64_t lastEffectiveUnixSeconds_{0U};
    bool clockUntrusted_{false};
};

} // namespace devour::agent
