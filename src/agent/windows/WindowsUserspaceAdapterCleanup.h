#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "agent/windows/WindowsInterfaceLookup.h"

#include <chrono>
#include <array>
#include <algorithm>
#include <cstdint>
#include <optional>
#include <memory>
#include <functional>
#include <mutex>
#include <string>
#include <utility>

namespace devour::agent {

inline constexpr std::chrono::milliseconds WindowsUserspaceAdapterRetirementBudget{7000};

enum class WindowsUserspaceAdapterCleanupState : std::uint8_t {
    Absent, Eligible, Refused, NativeFailure, PendingRemoval, RetiredMibTombstone,
};

enum class WindowsUserspaceDevnodePresence : std::uint8_t {
    Present, Phantom, PendingRemoval, Unavailable,
};
// Classifies CM_Get_DevNode_Status, not SetupDiOpenDeviceInfo: SetupAPI can
// reopen a non-present registry devnode while Windows is already removing it.
[[nodiscard]] WindowsUserspaceDevnodePresence windowsUserspaceDevnodePresence(
    std::uint32_t configurationReturn, std::uint32_t status, std::uint32_t problem) noexcept;

struct WindowsUserspaceAdapterCleanupResult {
    WindowsUserspaceAdapterCleanupState state{WindowsUserspaceAdapterCleanupState::Refused};
    std::uint32_t stage{0U};
    std::uint32_t win32Error{0U};
    std::uint64_t interfaceLuid{0U};
    // Fixed predicate/native enum diagnostics only, never caller data. These
    // do not grant authority or change cleanup/debt classification.
    std::uint32_t evidenceFlags{0U};
    std::uint32_t interfaceType{0U};
    std::uint32_t operStatus{0U};
    std::uint32_t mediaConnectState{0U};
    bool interfacePresent{false};
    bool processFree{false};
    [[nodiscard]] bool absent() const noexcept {
        return state == WindowsUserspaceAdapterCleanupState::Absent;
    }
    [[nodiscard]] bool retired() const noexcept {
        return absent() || state == WindowsUserspaceAdapterCleanupState::RetiredMibTombstone;
    }
};

// Values are native observations, never a removal capability. Production
// captures them again on the exact opened devnode immediately before remove.
struct WindowsUserspaceAdapterCleanupEvidence {
    std::wstring deviceInstanceId;
    std::wstring netCfgInstanceId;
    std::wstring componentId;
    std::wstring matchingDeviceId;
    bool netDeviceClass{false};
    bool childObservationReliable{false};
    bool noChildren{false};
    bool interfaceObservationReliable{false};
    bool interfacePresent{false};
    std::array<std::uint8_t, 16U> interfaceGuid{};
    std::uint64_t interfaceLuid{0U};
    std::uint32_t interfaceIndex{0U};
    std::uint32_t interfaceType{0U};
    std::uint32_t operStatus{0U};
    std::uint32_t mediaConnectState{0U};
    bool hardwareInterface{false};
    bool filterInterface{false};
    bool devnodeAbsenceReliable{false};
    bool devnodeAbsent{false};
    bool driverBindingAbsenceReliable{false};
    bool driverBindingAbsent{false};
    bool devnodeStatusReliable{false};
    std::uint32_t devnodeStatus{0U};
    std::uint32_t devnodeProblem{0U};
    // Exact registered phantom reopened through SetupAPI, with its own held
    // driver key and no child devnode. Only the native capture can prove this.
    bool registeredPhantomDevice{false};
};

// A phantom fixed Wintun binding may remain in the NET class registry after
// Windows has removed its devnode. It is debt, never proof of retirement or
// permission to remove/reuse it. Only an absent/inert interface is isolatable.
[[nodiscard]] bool windowsUserspaceAdapterPhantomBindingDebtEvidence(
    const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept;
[[nodiscard]] bool windowsUserspaceAdapterOwnedRetirementDebt(
    const WindowsUserspaceAdapterCleanupResult& result) noexcept;
[[nodiscard]] bool windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(
    const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept;

// Exactly 1 Hy2 primary, 2 Hy2 reserve, 3 Xray primary, 4 Xray reserve.
// No arbitrary GUID, alias, device ID, path or driver package can be supplied.
[[nodiscard]] const WindowsUserspaceSlotIdentity* windowsUserspaceAdapterCleanupSlot(
    unsigned ordinal) noexcept;
[[nodiscard]] bool windowsUserspaceAdapterCleanupEvidenceEligible(
    const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept;
[[nodiscard]] bool windowsUserspaceAdapterRetiredMibTombstoneEvidence(
    const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept;
[[nodiscard]] bool windowsUserspaceAdapterLiveEvidenceReady(
    const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence,
    std::uint64_t expectedLuid) noexcept;
[[nodiscard]] bool windowsUserspaceAdapterLiveReady(
    const WindowsUserspaceSlotIdentity& slot,
    std::uint64_t expectedLuid) noexcept;
[[nodiscard]] WindowsUserspaceAdapterCleanupResult inspectWindowsUserspaceAdapterCleanup(
    const WindowsUserspaceSlotIdentity& slot) noexcept;
// One fresh read-only inventory, in fixed ordinal order 1..4. The initial and
// post-registry IP observations are independent; no evidence survives a call.
[[nodiscard]] std::array<WindowsUserspaceAdapterCleanupResult, 4U>
    inspectFixedWindowsUserspaceAdapterCleanup() noexcept;

namespace detail {
enum class WindowsUserspaceCleanupProperty : std::uint8_t {
    NetCfgInstanceId, ComponentId, MatchingDeviceId, DeviceInstanceId,
};
struct WindowsUserspaceCleanupDeviceOpen {
    bool opened{false};
    bool netDeviceClass{false};
    std::uint32_t error{0U};
};
struct WindowsUserspaceCleanupDevnodeStatus {
    std::uint32_t returned{0U}, status{0U}, problem{0U};
};
struct WindowsUserspaceCleanupInterfaceRow {
    WindowsInterfaceIdentity identity;
    std::uint32_t type{0U}, operStatus{0U}, mediaConnectState{0U};
    bool hardwareInterface{false}, filterInterface{false};
};
// Read observations only: this seam cannot remove/open a caller-selected
// devnode. The production adapter maps every ordinal to the four fixed slots.
// The same orchestration and existing IP identity validator run with fakes.
class IWindowsUserspaceCleanupBatchNativeApi : public IWindowsInterfaceLookupNativeApi {
public:
    virtual std::optional<bool> retirementInProgress(unsigned ordinal) = 0;
    virtual std::uint32_t createDeviceSet() = 0;
    virtual std::optional<WindowsUserspaceCleanupInterfaceRow> interfaceRow(
        std::uint64_t luid, std::uint32_t& error) = 0;
    virtual WindowsUserspaceCleanupDeviceOpen openDevice(unsigned ordinal) = 0;
    virtual WindowsUserspaceCleanupDevnodeStatus devnodeStatus(unsigned ordinal, bool opened) = 0;
    virtual std::optional<std::wstring> deviceInstance(unsigned ordinal, std::uint32_t& error) = 0;
    virtual std::uint32_t openDeviceDriver(unsigned ordinal) = 0;
    virtual std::optional<std::wstring> deviceProperty(
        unsigned ordinal, WindowsUserspaceCleanupProperty, std::uint32_t& error) = 0;
    virtual void closeDeviceDriver(unsigned ordinal) = 0;
    virtual std::uint32_t children(unsigned ordinal) = 0;
    virtual std::uint32_t openDriverClass() = 0;
    virtual std::uint32_t driverClassEntry(std::uint32_t index, std::wstring& name) = 0;
    virtual std::uint32_t openDriverInstance(const std::wstring& name) = 0;
    virtual std::optional<std::wstring> driverProperty(
        WindowsUserspaceCleanupProperty, std::uint32_t& error) = 0;
    virtual void closeDriverScan() = 0;
    virtual bool processFree(unsigned ordinal) = 0;
};
[[nodiscard]] std::array<WindowsUserspaceAdapterCleanupResult, 4U>
    inspectFixedWindowsUserspaceAdapterCleanup(IWindowsUserspaceCleanupBatchNativeApi&) noexcept;
} // namespace detail
// nullopt: unavailable/untrusted synchronization state; true: another helper
// owns this slot. A missing adapter never overrides an in-flight retirement.
[[nodiscard]] std::optional<bool> windowsUserspaceAdapterRetirementInProgress(
    const WindowsUserspaceSlotIdentity& slot) noexcept;
// Called only by connect workers before creating an adapter/starting its
// helper, never by ServiceMain or a service control callback. It does not
// mutate PnP. It waits at most two seconds for transient private retirement,
// native PnP or a WireGuard tunnel service transition before postponing create.
[[nodiscard]] bool windowsNetworkAdapterCreationReady() noexcept;
// One connect-worker budget, shared with waiting for the owned release worker.
[[nodiscard]] bool windowsNetworkAdapterCreationReady(
    const WindowsUserspaceSlotIdentity& slot,
    std::chrono::steady_clock::time_point deadline) noexcept;

// Cross-process serialization for Devour native create/close/remove work.
// A timed-out worker retains this lease until the native operation returns.
// Never cancel/kill a worker that has entered Windows PnP.
class WindowsNetworkAdapterMutationGuard final {
public:
    explicit WindowsNetworkAdapterMutationGuard(std::chrono::milliseconds timeout) noexcept;
    ~WindowsNetworkAdapterMutationGuard();
    WindowsNetworkAdapterMutationGuard(const WindowsNetworkAdapterMutationGuard&) = delete;
    WindowsNetworkAdapterMutationGuard& operator=(const WindowsNetworkAdapterMutationGuard&) = delete;
    [[nodiscard]] bool acquired() const noexcept;
    [[nodiscard]] std::uint32_t error() const noexcept;
private:
    struct State;
    std::unique_ptr<State> state_;
};
// Full retirement authority, never MIB absence alone. The native wait probe
// must run in a service worker/helper, not an SCM callback such as ServiceMain.
[[nodiscard]] bool windowsUserspaceSlotRetirementProven(
    const WindowsUserspaceAdapterCleanupResult&, std::optional<bool> helperInProgress,
    std::uint32_t pendingInstallWaitResult) noexcept;
[[nodiscard]] bool waitForWindowsUserspaceSlotRetirement(
    const WindowsUserspaceSlotIdentity& slot,
    std::chrono::milliseconds timeout = std::chrono::milliseconds(250)) noexcept;

namespace detail {
inline constexpr std::chrono::milliseconds WindowsUserspaceProcessExitPollInterval{250};
// A bounded foreground window and one transition log for an owned retirement.
// Crossing the window quarantines only this slot; later proof can clear it.
// Native calls remain bounded and are never cancelled mid-PnP.
enum class WindowsUserspaceRetirementProgress : std::uint8_t {
    NativePending = 1U, EndpointPending = 2U, PayloadPending = 3U,
    Complete = 4U, TerminalDebt = 5U, AdapterPending = 6U,
};
enum class WindowsUserspaceRetirementResult : std::uint8_t { Complete, TerminalDebt, Cancelled };

template<class Attempt, class Now, class Pause, class Cancelled, class Report>
[[nodiscard]] WindowsUserspaceRetirementResult runWindowsUserspaceRetirement(
    Attempt&& attempt, Now&& now, Pause&& pause, Cancelled&& cancelled, Report&& report,
    const std::chrono::milliseconds budget = std::chrono::seconds(30))
{
    const auto deadline = now() + budget;
    auto delay = std::chrono::milliseconds(250);
    bool terminal = false;
    std::optional<WindowsUserspaceRetirementProgress> reported;
    const auto publish = [&](const WindowsUserspaceRetirementProgress progress) {
        if (reported != progress) {
            report(progress);
            reported = progress;
        }
    };
    while (!cancelled()) {
        if (!terminal && now() >= deadline) {
            publish(WindowsUserspaceRetirementProgress::TerminalDebt);
            terminal = true;
        }
        const auto progress = attempt();
        if (progress == WindowsUserspaceRetirementProgress::Complete) {
            if (reported) publish(progress);
            return WindowsUserspaceRetirementResult::Complete;
        }
        if (!terminal) publish(progress);
        const auto current = now();
        if (!terminal && current >= deadline) {
            publish(WindowsUserspaceRetirementProgress::TerminalDebt);
            terminal = true;
        }
        if (terminal) {
            // Quarantine changes reporting and retry policy, not how promptly
            // natural process exit is observed. Native handle checks are cheap;
            // adapter/endpoint/payload work keeps its five-second backoff.
            pause(progress == WindowsUserspaceRetirementProgress::NativePending
                ? WindowsUserspaceProcessExitPollInterval : std::chrono::milliseconds(5000));
        } else {
            // A child exiting just after the previous sample must not wait
            // another five seconds before adapter removal can begin.
            const auto interval = progress == WindowsUserspaceRetirementProgress::NativePending
                ? WindowsUserspaceProcessExitPollInterval : delay;
            pause((std::min)(interval,
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - current)));
            if (progress != WindowsUserspaceRetirementProgress::NativePending)
                delay = (std::min)(delay * 2, std::chrono::milliseconds(5000));
        }
    }
    return WindowsUserspaceRetirementResult::Cancelled;
}

// The native process owner keeps retiring=true until this publishes completion.
// stopAndCleanup may supply the first callback, but cannot replace a nonempty
// one. Retain its captures across native I/O without holding the state mutex:
// Connect must be able to enter its deadline-limited condition-variable wait.
template<class Publish>
[[nodiscard]] bool finishWindowsUserspaceRetirementCleanup(
    std::mutex& mutex, std::function<bool()>& cleanup, Publish&& publish) noexcept
{
    try {
        std::function<bool()> retained;
        {
            std::scoped_lock lock(mutex);
            if (!cleanup) {
                // Atomic with installing the first callback: none can be lost
                // between an empty observation and clearing the held process.
                publish();
                return true;
            }
            retained = cleanup;
        }
        if (!retained()) return false;
        std::scoped_lock lock(mutex);
        cleanup = {};
        publish();
        return true;
    } catch (...) { return false; }
}

// The production readiness loop is also exercised with a fake clock. Unknown
// observations fail closed; a busy peer is allowed to finish under one bound.
template<class Observe, class Now, class Pause>
[[nodiscard]] bool waitForWindowsNetworkAdapterReadiness(
    Observe&& ready, Now&& now, Pause&& pause, const std::chrono::milliseconds timeout)
{
    const auto deadline = now() + timeout;
    for (;;) {
        const std::optional<bool> observed = ready();
        if (!observed) return false;
        if (*observed) return true;
        const auto current = now();
        if (current >= deadline) return false;
        pause((std::min)(std::chrono::milliseconds(50),
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - current)));
    }
}

template<class ObserveSlot, class ObserveNative, class Now, class Pause>
[[nodiscard]] bool waitForWindowsUserspaceCreationReadiness(
    const WindowsUserspaceSlotIdentity& slot, ObserveSlot&& retiring,
    ObserveNative&& nativeReady, Now&& now, Pause&& pause, const std::chrono::milliseconds timeout)
{
    return waitForWindowsNetworkAdapterReadiness([&]() -> std::optional<bool> {
        const auto busy = retiring(slot);
        if (!busy) return std::nullopt;
        if (*busy) return false;
        return nativeReady();
    }, std::forward<Now>(now), std::forward<Pause>(pause), timeout);
}
// Call only after assigning the still-suspended owned helper to its one-child
// job. Once resumed, neither timeout nor closing the parent's job may kill it.
[[nodiscard]] bool allowWindowsUserspaceRetirementHelperToFinish(void* nativeJob) noexcept;
}

// This command body must run only in a short-lived SYSTEM helper. The caller
// first proves its held engine child dead and rolls back payload/network debt;
// boot recovery additionally proves no owned engine process is running.
// It removes one positively identified inactive devnode or exact registered
// phantom with no live interface (absent, Down or NotPresent MIB only), never a
// driver package or orphan class key.
[[nodiscard]] int runWindowsUserspaceAdapterCleanupHelper(
    const WindowsUserspaceSlotIdentity& slot) noexcept;

// Starts the exact current DevourVpnAgent.exe in an owned one-child job, with
// the fixed numeric slot command. The deadline bounds only the service's wait:
// after Resume, a timeout leaves the trusted helper running to finish PnP.
// Its private per-slot mutex prevents duplicate work and slot reuse, including
// after the parent dies. Success needs native
// proof of absence or an inactive MIB tombstone with no devnode/driver binding;
// merely Down is never success.
[[nodiscard]] bool retireWindowsUserspaceAdapterBounded(
    const WindowsUserspaceSlotIdentity& slot,
    std::chrono::milliseconds timeout = WindowsUserspaceAdapterRetirementBudget) noexcept;

} // namespace devour::agent

#endif
