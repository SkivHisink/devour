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
        actionId == "app.devour.client.agent.disconnect" ||
        actionId == "app.devour.client.agent.manage-other-owner" ||
        actionId == LinuxNetworkRestoreActionId || actionId == LinuxNetworkRestoreInteractiveActionId;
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

std::optional<std::uint32_t> LinuxPolkitAuthorizer::senderUid(const std::string& uniqueSender)
{
    if (!isCanonicalLinuxUniqueSender(uniqueSender)) return std::nullopt;
    try {
        return transport_->senderUid(uniqueSender);
    } catch (...) {
        return std::nullopt;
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

LinuxAgentAuthorizationResult LinuxPolkitAuthorizer::authorizeNetworkRestore(
    const std::string& sender, const bool allowUserInteraction)
{
    using Result = LinuxAgentAuthorizationResult;
    if (!isCanonicalLinuxUniqueSender(sender)) return Result::Denied;
    try {
        const auto session = transport_->restoreSession(sender);
        if (!session) return Result::Unavailable;
        if (session->sessionUid && *session->sessionUid != session->senderUid) return Result::Denied;

        const bool activeOwner = session->activeLocal && session->sessionUid.has_value();
        const auto action = activeOwner ? LinuxAgentAuthorizationAction::RestoreNetwork
                                        : LinuxAgentAuthorizationAction::RestoreNetworkInteractive;
        const auto preflight = authorize(sender, action, false);
        if (activeOwner) {
            if (preflight != Result::Authorized) return preflight;
        } else {
            // A blanket YES, a cached grant, or an absent challenge cannot
            // establish presence for an off-seat caller.
            if (preflight == Result::Authorized) return Result::Denied;
            if (preflight != Result::AuthenticationRequired || !allowUserInteraction) return preflight;
            const auto authenticated = authorize(sender, action, true);
            if (authenticated != Result::Authorized) return authenticated;
        }

        const auto current = transport_->restoreSession(sender);
        if (!current) return Result::Unavailable;
        if (current->senderUid != session->senderUid ||
            (current->sessionUid && *current->sessionUid != current->senderUid) ||
            (activeOwner && (!current->activeLocal || !current->sessionUid))) return Result::Denied;
        return Result::Authorized;
    } catch (...) {
        return Result::Unavailable;
    }
}

LinuxNetworkRestoreResult restoreLinuxNetworkWithPolkit(
    LinuxPolkitAuthorizer& authorizer, const std::string& sender, const bool allowUserInteraction,
    const std::function<std::vector<std::string>()>& restore)
{
    const auto authorization = authorizer.authorizeNetworkRestore(sender, allowUserInteraction);
    if (authorization == LinuxAgentAuthorizationResult::Unavailable) {
        return {};
    }
    if (authorization != LinuxAgentAuthorizationResult::Authorized) {
        return {LinuxNetworkRestoreStatus::Denied, {}};
    }
    auto remaining = restore();
    return {remaining.empty() ? LinuxNetworkRestoreStatus::Restored : LinuxNetworkRestoreStatus::Incomplete,
        std::move(remaining)};
}

} // namespace devour::agent
