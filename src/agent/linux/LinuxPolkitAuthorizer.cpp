#include "agent/linux/LinuxPolkitAuthorizer.h"

#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] bool isCanonicalPolkitActionId(
    const LinuxAgentAuthorizationAction action,
    const std::string_view actionId) noexcept
{
    if (action == LinuxAgentAuthorizationAction::None || actionId.empty()) {
        return false;
    }
    return actionId == "app.devour.client.agent.stage-profile" ||
        actionId == "app.devour.client.agent.connect" ||
        actionId == "app.devour.client.agent.disconnect";
}

} // namespace

LinuxPolkitAuthorizer::LinuxPolkitAuthorizer(
    std::shared_ptr<ILinuxPolkitAuthorityTransport> transport)
    : transport_(std::move(transport))
{
    if (transport_ == nullptr) {
        throw std::invalid_argument("polkit transport is required");
    }
}

LinuxAgentAuthorizationResult LinuxPolkitAuthorizer::authorize(
    const std::string& uniqueSender,
    const LinuxAgentAuthorizationAction action,
    const bool allowUserInteraction)
{
    const std::string_view actionId = linuxAgentPolkitActionId(action);
    if (!isCanonicalLinuxUniqueSender(uniqueSender) ||
        !isCanonicalPolkitActionId(action, actionId)) {
        return LinuxAgentAuthorizationResult::Denied;
    }

    LinuxPolkitAuthorityResult result{
        LinuxPolkitAuthorityResult::Unavailable};
    try {
        result = transport_->checkAuthorization(
            uniqueSender,
            std::string(actionId),
            allowUserInteraction);
    } catch (...) {
        return LinuxAgentAuthorizationResult::Unavailable;
    }

    switch (result) {
    case LinuxPolkitAuthorityResult::Authorized:
        return LinuxAgentAuthorizationResult::Authorized;
    case LinuxPolkitAuthorityResult::Challenge:
        return LinuxAgentAuthorizationResult::AuthenticationRequired;
    case LinuxPolkitAuthorityResult::Denied:
        return LinuxAgentAuthorizationResult::Denied;
    case LinuxPolkitAuthorityResult::Unavailable:
        return LinuxAgentAuthorizationResult::Unavailable;
    }
    return LinuxAgentAuthorizationResult::Unavailable;
}

} // namespace devour::agent
