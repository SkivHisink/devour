#pragma once

#include "agent/LocalAgentContract.h"
#include "profile/ProfileManifest.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string_view>
#include <string>
#include <vector>

namespace devour::client {

enum class ProfileActivationError {
    None,
    InvalidManifest,
    AgentUnavailable,
    AgentProtocolMismatch,
    UnsupportedProtocol,
    AgentRejected,
};

struct ProfileActivationResult {
    ProfileActivationError error{ProfileActivationError::None};
    agent::LocalAgentError agentError{agent::LocalAgentError::None};
    std::vector<std::string> effectiveStagedCandidateIds;

    [[nodiscard]] bool activated() const noexcept
    {
        return error == ProfileActivationError::None;
    }
};

// Keeps recovery scoped to new signed temporal authority. Transport failure,
// an unchanged response or a failed new stage must not erase the requirement.
class ProfileActivationRenewalState final {
public:
    void observe(
        const std::uint64_t manifestVersion,
        const ProfileActivationResult& result) noexcept
    {
        if (manifestVersion == 0U) {
            return;
        }
        if (result.agentError == agent::LocalAgentError::ClockUntrusted ||
            result.agentError == agent::LocalAgentError::ProfileExpired) {
            if (!requiredVersion_.has_value() || manifestVersion > *requiredVersion_) {
                requiredVersion_ = manifestVersion;
            }
        } else if (result.activated() && requiredVersion_.has_value() &&
                   manifestVersion > *requiredVersion_) {
            requiredVersion_.reset();
        }
    }

    [[nodiscard]] std::optional<std::uint64_t> requiredVersion() const noexcept
    {
        return requiredVersion_;
    }

private:
    std::optional<std::uint64_t> requiredVersion_;
};

class ProfileActivationBridge final {
public:
    explicit ProfileActivationBridge(agent::ILocalAgentClient& agent);

    // The enrollment runtime supplies only its already authorized API origin.
    void setOperatorEgressProbe(std::optional<agent::OperatorEgressProbe> probe);

    [[nodiscard]] ProfileActivationResult stage(
        profile::ProfileManifest manifest);

    // Reuse only a recent capability sample from this same agent client. The
    // service still validates the entire StageProfile command. Old capability
    // samples are refreshed; issuance elapsed time is interpreted by the agent.
    [[nodiscard]] ProfileActivationResult stage(
        profile::ProfileManifest manifest,
        const agent::LocalAgentCapabilities& capabilities,
        std::chrono::steady_clock::time_point capturedAt);

private:
    [[nodiscard]] ProfileActivationResult stageWithCapabilities(
        profile::ProfileManifest manifest,
        const agent::LocalAgentCapabilities& capabilities);
    agent::ILocalAgentClient& agent_;
    std::optional<agent::OperatorEgressProbe> operatorEgressProbe_;
};

[[nodiscard]] std::string_view profileActivationErrorCode(
    ProfileActivationError error) noexcept;

} // namespace devour::client
