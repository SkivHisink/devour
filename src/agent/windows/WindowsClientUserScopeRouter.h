#pragma once
#ifdef _WIN32
#include "agent/WindowsClientUserScope.h"
#include <filesystem>
#include <map>
#include <mutex>
#include <functional>
#include <chrono>
namespace devour::agent {
[[nodiscard]] bool sealWindowsUserUpdatePolicy(const std::filesystem::path&,
    std::string_view operation,const AuthenticatedDiagnosticActor&);
[[nodiscard]] bool verifyWindowsUserUpdatePolicy(const std::filesystem::path&,
    std::string_view operation,const std::array<std::uint8_t,32U>& principal,
    const std::array<std::uint8_t,32U>& logon);
class WindowsClientUserScopeRouter final : public IWindowsClientUserScopes {
public:
    using PolicyReader = std::function<std::optional<WindowsClientUserPolicy>()>;
    using ScopeLoader = std::function<std::shared_ptr<const WindowsClientUserScope>(
        const WindowsClientUserPolicy&,const std::string&)>;
    struct QueryAccessDependencies {
        std::function<bool(const std::vector<std::string>&,const std::vector<std::string>&)> refresh;
        std::function<bool(std::uint64_t,std::string_view)> individualUser;
        std::function<std::optional<std::uint64_t>()> generation;
        std::function<std::chrono::steady_clock::time_point()> now;
    };
    explicit WindowsClientUserScopeRouter(std::filesystem::path machineRoot);
    // Explicit dependencies for isolated tests; the service uses native IO.
    WindowsClientUserScopeRouter(std::filesystem::path machineRoot,PolicyReader,ScopeLoader);
    WindowsClientUserScopeRouter(std::filesystem::path machineRoot,PolicyReader,ScopeLoader,
        QueryAccessDependencies);
    [[nodiscard]] bool initialize();
    [[nodiscard]] std::shared_ptr<const WindowsClientUserScope> startupScope(
        const std::array<std::uint8_t,32U>& ownerPrincipal);
    [[nodiscard]] std::optional<WindowsClientUserPolicy> policy() override;
    [[nodiscard]] std::optional<WindowsClientUserPolicy> pipePolicy() override;
    [[nodiscard]] std::shared_ptr<void> beginRequest() override;
    void revalidateRequest() override;
    [[nodiscard]] std::uint64_t requestPolicyEvaluationCount() const override;
    [[nodiscard]] bool current(const AuthenticatedDiagnosticActor&) override;
    [[nodiscard]] std::shared_ptr<const WindowsClientUserScope> resolve(const AuthenticatedDiagnosticActor&) override;
    [[nodiscard]] bool allScopesSane() override;
    [[nodiscard]] static bool allScopesSaneReadOnly(const std::filesystem::path&);
    // Public receipt/schema/ACL only. Does not decrypt/hash identity DPAPI,
    // grant token ACLs, instantiate live journals, create directories or lock.
    // Service startup may isolate unrelated users; machine/users roots remain
    // mandatory, and the selected owner is validated by startupScope itself.
    [[nodiscard]] static bool inspectBootstrapReceiptsReadOnly(
        const std::filesystem::path&,const WindowsClientUserPolicy&,
        bool isolateUserFailures = false);
    // Installer/service internal check. Loads identity privately and reports
    // only success: never used by the metadata-only live diagnostic executable.
    [[nodiscard]] static bool inspectBootstrapIdentitiesReadOnly(
        const std::filesystem::path&,const WindowsClientUserPolicy&);
    [[nodiscard]] static bool exportLegacyScope(
        const std::filesystem::path&, std::string_view selectedSid);
private:
    struct RequestState;
    static thread_local RequestState* activeRequest_;
    [[nodiscard]] RequestState* requestState() const;
    [[nodiscard]] std::optional<WindowsClientUserPolicy> evaluatePolicy();
    [[nodiscard]] bool individualUserCurrent(const WindowsClientUserPolicy&, std::string_view);
    [[nodiscard]] std::shared_ptr<const WindowsClientUserScope> loadScope(
        const WindowsClientUserPolicy&, const std::string& sid);
    std::filesystem::path machineRoot_;
    std::mutex mutex_;
    std::mutex queryMutex_;
    std::vector<std::string> querySids_;
    std::optional<WindowsClientUserPolicy> queryPolicy_;
    std::optional<std::uint64_t> queryGeneration_;
    std::chrono::steady_clock::time_point queryObservedAt_{};
    QueryAccessDependencies queryAccess_;
    std::map<std::string,std::shared_ptr<const WindowsClientUserScope>> scopes_;
    PolicyReader policyReader_;
    ScopeLoader scopeLoader_;
};
} // namespace devour::agent
#endif
