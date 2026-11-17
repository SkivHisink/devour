#pragma once

#include "agent/linux/LinuxPrivilegedAgentService.h"

#include <memory>
#include <string>

namespace devour::agent {

enum class LinuxPolkitAuthorityResult {
    Authorized,
    Challenge,
    Denied,
    Unavailable,
};

class ILinuxPolkitAuthorityTransport {
public:
    [[nodiscard]] virtual LinuxPolkitAuthorityResult checkAuthorization(
        const std::string& uniqueSender,
        const std::string& actionId,
        bool allowUserInteraction) = 0;

    virtual ~ILinuxPolkitAuthorityTransport() = default;
};

class LinuxPolkitAuthorizer final : public ILinuxAgentAuthorizer {
public:
    explicit LinuxPolkitAuthorizer(
        std::shared_ptr<ILinuxPolkitAuthorityTransport> transport);

    [[nodiscard]] LinuxAgentAuthorizationResult authorize(
        const std::string& uniqueSender,
        LinuxAgentAuthorizationAction action,
        bool allowUserInteraction) override;

private:
    std::shared_ptr<ILinuxPolkitAuthorityTransport> transport_;
};

[[nodiscard]] std::shared_ptr<ILinuxPolkitAuthorityTransport>
makeQtLinuxPolkitAuthorityTransport();

} // namespace devour::agent
