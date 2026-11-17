#pragma once
#include "agent/windows/WindowsIndividualUserAccount.h"
#ifdef _WIN32
#include "agent/WindowsClientUserContract.h"
#include "agent/DiagnosticActor.h"
#include <filesystem>
#include <functional>
#include <chrono>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace devour::agent {
enum class WindowsUserAdminError {
    None, Unauthorized, InvalidPolicy, InvalidSid, NotLocalUser,
    MachineBusy, Limit, NativeFailure, CommitMismatch
};
class IWindowsClientUsersAdminBackend {
public:
    virtual ~IWindowsClientUsersAdminBackend() = default;
    [[nodiscard]] virtual bool elevatedAdministrator() = 0;
    [[nodiscard]] virtual bool lock() = 0;
    [[nodiscard]] virtual std::optional<WindowsClientUserPolicy> policyForAdmin() = 0;
    [[nodiscard]] virtual bool localUser(std::string_view) = 0;
    [[nodiscard]] virtual bool removalSafe(std::string_view) = 0;
    [[nodiscard]] virtual bool imageReadAccess(const std::vector<std::string>&) = 0;
    [[nodiscard]] virtual bool writeAllowedSids(const std::vector<std::string>&) = 0;
    [[nodiscard]] virtual bool commitPolicy(const WindowsClientUserPolicy&) = 0;
    [[nodiscard]] virtual bool policyMatches(const WindowsClientUserPolicy&) = 0;
    [[nodiscard]] virtual bool commitLegacySid(std::string_view) { return false; }
};
[[nodiscard]] WindowsUserAdminError applyWindowsAllowedUserChange(
    IWindowsClientUsersAdminBackend&, std::string_view sid, bool allow) noexcept;
[[nodiscard]] WindowsUserAdminError selectWindowsLegacyUser(
    IWindowsClientUsersAdminBackend&, std::string_view sid,
    const std::function<bool()>& exportSelectedScope) noexcept;
[[nodiscard]] bool normalizeWindowsLegacyUser(std::string_view sid) noexcept;
struct WindowsLocalUserAccount {
    std::wstring sid;
    std::wstring displayName;
    bool allowed{false};
};
// These functions are native boundaries. Offline tests inject their outcomes;
// no caller-supplied SID or policy document constructs an authenticated actor.
[[nodiscard]] bool windowsSidIsLocalUser(std::string_view sid) noexcept;
// Native observations never grant policy membership. The epoch and notification
// generation only bound reuse of the same individual-account proof.
class WindowsIndividualUserObservationCache {
public:
    using Clock = std::chrono::steady_clock;
    using GenerationReader = std::function<std::optional<std::uint64_t>()>;
    using Observer = std::function<bool(std::string_view)>;
    using Now = std::function<Clock::time_point()>;
    WindowsIndividualUserObservationCache(GenerationReader, Observer, Now = Clock::now);
    [[nodiscard]] bool evaluate(std::uint64_t policyEpoch, std::string_view sid) noexcept;
private:
    struct Entry { Clock::time_point observed; bool admitted{}; };
    GenerationReader generationReader_;
    Observer observer_;
    Now now_;
    std::mutex mutex_;
    std::optional<std::uint64_t> generation_;
    std::map<std::pair<std::uint64_t, std::string>, Entry> entries_;
};
[[nodiscard]] bool windowsSidIsIndividualUserForPolicy(std::uint64_t policyEpoch, std::string_view sid) noexcept;
[[nodiscard]] std::optional<std::uint64_t> windowsIndividualUserObservationGeneration() noexcept;
// Optional projection is the exact audited account evaluation for this read;
// callers may reuse it throughout one request even when native caching is off.
[[nodiscard]] std::optional<WindowsClientUserPolicy> readWindowsClientUsersPolicy(
    WindowsActiveUserProjection* evaluatedProjection = nullptr) noexcept;
[[nodiscard]] std::optional<WindowsClientUserPolicy> readWindowsClientUsersPolicyReadOnly() noexcept;
[[nodiscard]] bool windowsClientUserActorCurrent(const AuthenticatedDiagnosticActor&) noexcept;
[[nodiscard]] std::optional<std::vector<WindowsLocalUserAccount>> windowsLocalUserAccounts() noexcept;
[[nodiscard]] bool windowsCurrentAccountIsAdministrator() noexcept;
[[nodiscard]] int changeWindowsAllowedUser(std::string_view sid, bool allow) noexcept;
[[nodiscard]] bool ensureWindowsSystemPrivateDirectory(const std::filesystem::path&) noexcept;
[[nodiscard]] bool windowsSystemPrivatePath(const std::filesystem::path&, bool directory) noexcept;
[[nodiscard]] bool refreshWindowsClientIdentityQueryAccess(
    const std::vector<std::string>& previous, const std::vector<std::string>& next) noexcept;
} // namespace devour::agent
#endif
