#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "agent/ProfileValidityLease.h"

#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

struct ProfileValidityCapabilities {
    std::string profileBootId;
    std::uint64_t profileBootElapsedMilliseconds{0U};
};

// The key remains inside the privileged agent. An issuance proof binds one
// observed elapsed sample to its raw OS boot identity. The issuer only echoes
// this opaque proof; the GUI cannot mint a proof for a future elapsed value.
class AuthenticatedProfileValidityClock final : public IProfileValidityClock {
public:
    AuthenticatedProfileValidityClock(
        std::shared_ptr<IProfileValidityClock> source,
        const AgentEncryptionIdentityMaterial& identity);

    [[nodiscard]] std::optional<ProfileValidityClockSample>
    sample() const noexcept override;

    // Call sample() first. Past samples remain verifiable, but arbitrary
    // future proof requests are rejected even inside the privileged process.
    [[nodiscard]] std::optional<std::string>
    issuanceProof(std::uint64_t elapsedMilliseconds) const noexcept override;
    [[nodiscard]] std::optional<bool> verifyAcceptedIssuance(
        std::string_view originalBootId, std::uint64_t elapsedMilliseconds,
        std::string_view proof) const noexcept override;

private:
    std::shared_ptr<IProfileValidityClock> source_;
    profile::SecretBytes key_;
    mutable std::mutex mutex_;
    mutable std::optional<ProfileValidityClockSample> lastSample_;
};

// Samples the native clock exactly once and obtains the proof for that same
// elapsed value. Neither raw OS boot identity nor private key leaves the agent.
[[nodiscard]] std::optional<ProfileValidityCapabilities>
sampleProfileValidityCapabilities(const IProfileValidityClock& clock) noexcept;

[[nodiscard]] std::optional<ProfileValidityCapabilities>
sampleProfileValidityCapabilities(
    const std::shared_ptr<IProfileValidityClock>& clock) noexcept;

[[nodiscard]] bool profileValidityProofEquals(
    std::string_view expected, std::string_view actual) noexcept;

} // namespace devour::agent
