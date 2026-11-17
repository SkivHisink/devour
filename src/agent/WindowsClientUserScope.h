#pragma once
#include "agent/AgentEncryptionIdentity.h"
#include "agent/StageProfileJournal.h"
#include "agent/WindowsClientUserContract.h"
#include <memory>
#include <optional>

namespace devour::agent {
// Public metadata only. Native service seals this in a SYSTEM/Admin private,
// machine-DPAPI receipt; elevated gates never open the SYSTEM recipient key.
struct WindowsUserScopeBinding {
    std::string sid;
    std::string scopeDigest;
    AgentEncryptionIdentity identity;
    std::array<std::uint8_t,32U> encryptedIdentityDigest{};
};
[[nodiscard]] std::vector<std::uint8_t> encodeWindowsUserScopeBinding(const WindowsUserScopeBinding&);
[[nodiscard]] std::optional<WindowsUserScopeBinding> decodeWindowsUserScopeBinding(std::span<const std::uint8_t>);
struct WindowsClientUserScope {
    std::string scopeDigest;
    std::array<std::uint8_t, 32U> principalDigest{};
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity;
    std::shared_ptr<IStageProfileJournal> stageJournal;
    std::shared_ptr<IProfileValidityClock> clock;
};
class IWindowsClientUserScopes {
public:
    virtual ~IWindowsClientUserScopes() = default;
    // Pipe ACL construction reads public policy before a client connects.
    // Admission starts a separate, thread-bound snapshot after connection.
    [[nodiscard]] virtual std::optional<WindowsClientUserPolicy> pipePolicy() { return policy(); }
    [[nodiscard]] virtual std::shared_ptr<void> beginRequest() { return {}; }
    virtual void revalidateRequest() { }
    [[nodiscard]] virtual std::uint64_t requestPolicyEvaluationCount() const { return 0U; }
    [[nodiscard]] virtual std::optional<WindowsClientUserPolicy> policy() = 0;
    [[nodiscard]] virtual bool current(const AuthenticatedDiagnosticActor&) = 0;
    [[nodiscard]] virtual std::shared_ptr<const WindowsClientUserScope> resolve(
        const AuthenticatedDiagnosticActor&) = 0;
    [[nodiscard]] virtual bool allScopesSane() = 0;
};
} // namespace devour::agent
