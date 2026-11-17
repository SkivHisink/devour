#pragma once

#ifdef _WIN32

#include "agent/AgentEncryptionIdentity.h"

#include <filesystem>

namespace devour::agent {

class WindowsDpapiAgentEncryptionIdentityStore final {
public:
    explicit WindowsDpapiAgentEncryptionIdentityStore(
        std::filesystem::path rootDirectory);

    [[nodiscard]] AgentEncryptionIdentityLoad load();

    [[nodiscard]] AgentEncryptionIdentityLoad loadOrCreate();

    // Read-only compatibility gates never create a directory or lock file.
    [[nodiscard]] AgentEncryptionIdentityLoad loadReadOnly();
    [[nodiscard]] AgentEncryptionIdentityError importLegacyFrom(
        const std::filesystem::path& originalRoot);

    [[nodiscard]] std::filesystem::path identityPath() const;

private:
    std::filesystem::path rootDirectory_;
};

} // namespace devour::agent

#endif
