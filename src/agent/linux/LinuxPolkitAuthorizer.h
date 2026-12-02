#pragma once

#include "agent/linux/LinuxPrivilegedAgentService.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace devour::agent {

enum class LinuxPolkitAuthorityResult {
    Authorized,
    Challenge,
    Denied,
    Unavailable,
};

struct LinuxRestoreSession {
    std::uint32_t senderUid{};
    std::optional<std::uint32_t> sessionUid;
    bool activeLocal{false};
};

class ILinuxPolkitAuthorityTransport {
public:
    [[nodiscard]] virtual std::optional<std::uint32_t> senderUid(const std::string& uniqueSender) = 0;

    [[nodiscard]] virtual LinuxPolkitAuthorityResult checkAuthorization(
        const std::string& uniqueSender,
        const std::string& actionId,
        bool allowUserInteraction) = 0;

    [[nodiscard]] virtual std::optional<LinuxRestoreSession> restoreSession(
        const std::string& uniqueSender) = 0;

    virtual ~ILinuxPolkitAuthorityTransport() = default;
};

class LinuxPolkitAuthorizer final : public ILinuxAgentAuthorizer {
public:
    explicit LinuxPolkitAuthorizer(
        std::shared_ptr<ILinuxPolkitAuthorityTransport> transport);

    [[nodiscard]] std::optional<std::uint32_t> senderUid(const std::string& uniqueSender) override;

    [[nodiscard]] LinuxAgentAuthorizationResult authorize(
        const std::string& uniqueSender,
        LinuxAgentAuthorizationAction action,
        bool allowUserInteraction) override;

    [[nodiscard]] LinuxAgentAuthorizationResult authorizeNetworkRestore(
        const std::string& uniqueSender, bool allowUserInteraction);

private:
    std::shared_ptr<ILinuxPolkitAuthorityTransport> transport_;
};

[[nodiscard]] std::shared_ptr<ILinuxPolkitAuthorityTransport>
makeQtLinuxPolkitAuthorityTransport();

[[nodiscard]] LinuxNetworkRestoreResult restoreLinuxNetworkWithPolkit(
    LinuxPolkitAuthorizer& authorizer, const std::string& sender, bool allowUserInteraction,
    const std::function<std::vector<std::string>()>& restore);

} // namespace devour::agent
