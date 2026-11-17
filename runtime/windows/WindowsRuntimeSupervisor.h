#pragma once

#include "control/windows/WindowsFrontendReceipt.h"
#include <chrono>
#include <optional>
#include <string>

namespace devour::runtime {

// Native capture reads the process PRIMARY token. Contract callers explicitly
// supply inert observations; those observations do not establish an OS logon.
struct RuntimeInteractiveUser {
    control::RuntimePrincipal principal;
    bool primaryToken{}, interactive{}, elevated{}, systemAccount{};
};
[[nodiscard]] std::optional<RuntimeInteractiveUser> captureCurrentRuntimeInteractiveUser() noexcept;

struct RuntimeLifetimeMetadata {
    // Expected host/launcher contract. A containing job or OS logoff outcome is
    // deliberately not inferred from this flag or from an inert child model.
    bool survivesFrontendExit{true};
    bool nativeFrontendLifetimeVerified{};
    bool logonTaskDesigned{true};
    bool logonTaskRegistered{};
    bool nativeLogonVerified{};
    bool supportsLastLogoffPersistence{};
    bool supportsBootBeforeLogon{};
    std::string effectiveLifetime;
};
struct WindowsRuntimeSupervisorPolicy {
    unsigned restartCount{3U};
    std::chrono::seconds restartInterval{60};
};
struct WindowsRuntimeSupervisorPlan {
    control::RuntimePrincipal principal;
    control::WindowsFrontendReceipt runtimeReceipt;
    WindowsRuntimeSupervisorPolicy policy;
    std::string taskName;
    std::string logonType{"InteractiveToken"};
    std::string runLevel{"LeastPrivilege"};
    std::string multipleInstancesPolicy{"IgnoreNew"};
    RuntimeLifetimeMetadata lifetime;
};

// Pure supervisor design and XML rendering only. No constructor/method registers
// a task, starts a process or changes startup. Actual registration/token/logon/
// native crash acceptance belong to A12/A14, not to this design or its tests.
class WindowsRuntimeSupervisor final {
public:
    [[nodiscard]] static std::optional<WindowsRuntimeSupervisorPlan> design(
        const RuntimeInteractiveUser&, const control::WindowsFrontendReceipt&,
        WindowsRuntimeSupervisorPolicy = {});
    [[nodiscard]] static std::string renderLogonTask(const WindowsRuntimeSupervisorPlan&);
    [[nodiscard]] static std::optional<std::chrono::seconds> crashRestartDelay(
        const WindowsRuntimeSupervisorPlan&, unsigned failureNumber);
    [[nodiscard]] static RuntimeLifetimeMetadata designedLifetime();
};

} // namespace devour::runtime
