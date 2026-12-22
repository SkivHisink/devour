#pragma once

#ifdef _WIN32

#include "agent/OpenVpnAdapter.h"
#include "agent/OpenVpnLanSession.h"
#include "agent/OpenVpnClientConfig.h"
#include "agent/windows/WindowsWireGuardSession.h"
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsWireGuardEndpointResolver.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

namespace detail {
struct WindowsOpenVpnProcessCreation {
    bool created{false};
    std::uint32_t systemError{0U};
};
[[nodiscard]] WindowsOpenVpnProcessCreation createWindowsOpenVpnProcess(
    const std::filesystem::path& executable, wchar_t* commandLine,
    std::uint32_t creationFlags, void* startupInformation, void* processInformation);
[[nodiscard]] bool allowWindowsOpenVpnManagedChildToFinish(void* job) noexcept;
[[nodiscard]] bool stopWindowsOpenVpnProcessGracefully(void* process, void* exitEvent,
    std::chrono::milliseconds timeout = std::chrono::milliseconds(1500)) noexcept;
[[nodiscard]] int waitForWindowsOpenVpnParentOrChild(void* parent, void* child, void* exitEvent) noexcept;
[[nodiscard]] bool writeWindowsOpenVpnConfigurationBounded(void* pipe,
    std::span<const std::uint8_t> bytes, std::chrono::steady_clock::time_point deadline,
    const std::atomic<bool>* cancellation = nullptr, std::uint32_t* nativeError = nullptr) noexcept;
}

// Fixed SYSTEM-only helper mode. Values are three restricted inherited kernel
// capabilities from the trusted launcher, never PIDs, event names or paths.
[[nodiscard]] int runWindowsOpenVpnParentWatcher(std::uintptr_t parent,
    std::uintptr_t child, std::uintptr_t exitEvent) noexcept;

inline constexpr std::uint64_t WindowsOpenVpnBootstrapLuid =
    (std::numeric_limits<std::uint64_t>::max)() - 2U;
inline constexpr std::wstring_view WindowsOpenVpnLanInterfaceAlias = L"DevourOpenVPNLAN";

enum class WindowsOpenVpnLanTransport : std::uint8_t { DirectUnderlay = 1U, ViaPrimary = 2U };
// `busy` is set when the primary could not be asked at this moment.
using WindowsOpenVpnPrimaryTransportReader = std::function<std::optional<WindowsPrimaryVpnTransport>(bool& busy)>;

struct WindowsOpenVpnRuntimeConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::string expectedLibCryptoSha256;
    std::string expectedLibSslSha256;
    std::string expectedPkcs11HelperSha256;
    std::string expectedVcRuntimeSha256;
    std::wstring interfaceAlias{L"DevourOpenVPN"};
    std::array<std::uint8_t, 16U> adapterGuid{};
    std::chrono::milliseconds startupTimeout{10000};
    std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids;
    bool lanOnly{false};
    std::vector<WireGuardIpPrefix> lanOnlyRoutes;
    WindowsOpenVpnDriver driver{WindowsOpenVpnDriver::Dco};
    WindowsOpenVpnLanTransport lanTransport{WindowsOpenVpnLanTransport::DirectUnderlay};
    // Per-remote remaining startup budget; fixed service configuration leaves it empty.
    std::optional<std::chrono::milliseconds> attemptTimeout;
    // Native launch receives this resolved endpoint as observation metadata.
    std::optional<WireGuardEndpoint> trafficJournalEndpoint;
};

[[nodiscard]] bool isValidWindowsOpenVpnRuntimeConfiguration(
    const WindowsOpenVpnRuntimeConfiguration& configuration) noexcept;

// Looks up the installer-owned persistent DCO adapter. Unlike userspace
// Wintun engines, tapctl assigns its GUID at provisioning time, so the service
// must positively resolve the configured alias before constructing NLM and
// endpoint-resolution exclusion sets.
[[nodiscard]] std::optional<std::array<std::uint8_t, 16U>>
windowsOpenVpnAdapterGuid(std::wstring_view interfaceAlias) noexcept;

struct WindowsOpenVpnProcessStart {
    std::uint64_t token{0U};
    std::uint64_t interfaceLuid{0U};
    std::vector<WireGuardIpPrefix> ipv4Addresses;
    std::optional<WireGuardIpAddress> lanGateway;
    std::uint16_t interfaceMtu{0U};

    [[nodiscard]] bool started() const noexcept
    {
        return token != 0U && interfaceLuid != 0U &&
            !ipv4Addresses.empty();
    }
};

struct WindowsOpenVpnProcessHealth {
    bool alive{false};
    bool ready{false};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    VpnAdapterError error{VpnAdapterError::None};
};

enum class WindowsOpenVpnFailureCategory : std::uint8_t {
    None, Fatal, TlsHandshake, Certificate, Authentication,
};

// Fixed numeric stages/categories only. Raw child output and config never
// leave the process boundary, including through lastStartFailure().
enum class WindowsOpenVpnStartStage : std::uint8_t {
    None, Validation, Adapter, ExitEvent, InputPipe, InputHandle, LogPipe,
    LogHandle, Job, ExitHandle, HandleList, CreateProcess, AssignJob,
    ParentWatcher, Resume, LogReader, ConfigurationWrite, Readiness, ProcessExit,
};

struct WindowsOpenVpnStartFailure {
    WindowsOpenVpnStartStage stage{WindowsOpenVpnStartStage::None};
    std::uint32_t systemError{0U};
    WindowsOpenVpnFailureCategory category{WindowsOpenVpnFailureCategory::None};
    std::optional<std::uint32_t> exitCode;
};

[[nodiscard]] VpnAdapterError windowsOpenVpnFailureAdapterError(
    const WindowsOpenVpnStartFailure& failure) noexcept;

// Bounded parser for the pinned engine's machine-readable-output stream.
// Each complete/EOF line is classified and immediately discarded; only a
// numeric cause survives. The caller serializes access.
class WindowsOpenVpnFailureLog final {
public:
    void consumeChunk(std::string_view chunk) noexcept;
    void finish() noexcept;
    void clearCause() noexcept { category_ = WindowsOpenVpnFailureCategory::None; }
    [[nodiscard]] WindowsOpenVpnFailureCategory category() const noexcept { return category_; }
private:
    void consumeLine() noexcept;
    std::array<char, 1024U> line_{};
    std::size_t size_{0U};
    bool overflow_{false};
    WindowsOpenVpnFailureCategory category_{WindowsOpenVpnFailureCategory::None};
};

class IWindowsOpenVpnProcessApi {
public:
    virtual void resetConnectCancellation() noexcept {}
    virtual void requestConnectCancellation() noexcept {}
    [[nodiscard]] virtual WindowsOpenVpnStartFailure lastStartFailure() const noexcept { return {}; }
    [[nodiscard]] virtual VpnAdapterError lastStartError() const noexcept
    { return windowsOpenVpnFailureAdapterError(lastStartFailure()); }
    [[nodiscard]] virtual std::optional<WindowsOpenVpnProcessStart> start(
        const WindowsOpenVpnRuntimeConfiguration& configuration,
        profile::SecretBytes openVpnConfiguration) = 0;
    [[nodiscard]] virtual bool stop(std::uint64_t token) noexcept = 0;
    [[nodiscard]] virtual bool stopAll() noexcept = 0;
    [[nodiscard]] virtual WindowsOpenVpnProcessHealth health(
        std::uint64_t token, std::uint64_t interfaceLuid) noexcept = 0;
    virtual ~IWindowsOpenVpnProcessApi() = default;
};

class WindowsSystemOpenVpnProcessApi final
    : public IWindowsOpenVpnProcessApi {
public:
    WindowsSystemOpenVpnProcessApi();
    ~WindowsSystemOpenVpnProcessApi() override;
    void resetConnectCancellation() noexcept override;
    void requestConnectCancellation() noexcept override;
    [[nodiscard]] WindowsOpenVpnStartFailure lastStartFailure() const noexcept override;

    [[nodiscard]] std::optional<WindowsOpenVpnProcessStart> start(
        const WindowsOpenVpnRuntimeConfiguration& configuration,
        profile::SecretBytes openVpnConfiguration) override;
    [[nodiscard]] bool stop(std::uint64_t token) noexcept override;
    [[nodiscard]] bool stopAll() noexcept override;
    [[nodiscard]] WindowsOpenVpnProcessHealth health(
        std::uint64_t token, std::uint64_t interfaceLuid) noexcept override;

private:
    struct State;
    std::unique_ptr<State> state_;
};

class WindowsOpenVpnRuntime final : public IOpenVpnLanRuntime {
public:
    WindowsOpenVpnRuntime(
        WindowsOpenVpnRuntimeConfiguration configuration,
        std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
        std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy,
        std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver,
        std::shared_ptr<IWindowsOpenVpnProcessApi> processApi = {},
        std::shared_ptr<IWindowsWireGuardEndpointResolutionApi> lanEndpointApi = {},
        WindowsOpenVpnPrimaryTransportReader primaryTransportReader = {});
    ~WindowsOpenVpnRuntime() override;
    void resetConnectCancellation() noexcept override {
        connectCancelled_.store(false); processApi_->resetConnectCancellation();
    }
    void requestConnectCancellation() noexcept override {
        connectCancelled_.store(true); processApi_->requestConnectCancellation();
    }

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] bool supportsActiveHandover() const noexcept override;
    [[nodiscard]] VpnAdapterResult suspendActive(
        VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult resumeActive(
        VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        OpenVpnConfiguration configuration) override;
    [[nodiscard]] bool lanOnly() const noexcept override;
    [[nodiscard]] VpnInstanceResult startLan(std::string_view candidateId,
        OpenVpnConfiguration configuration, std::span<const WireGuardIpPrefix> routes) override;
    [[nodiscard]] bool lanProtectionRetained() const noexcept override;
    [[nodiscard]] std::vector<WireGuardIpPrefix> lanRoutes() const override;
    [[nodiscard]] bool lanRoutesCommitted(VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept override;
    [[nodiscard]] VpnAdapterResult stop(
        VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept override;

private:
    [[nodiscard]] VpnAdapterResult stopLocked() noexcept;
    [[nodiscard]] VpnInstanceResult startInternal(std::string_view candidateId,
        OpenVpnConfiguration& configuration, std::vector<WireGuardIpPrefix> routes,
        std::optional<std::chrono::steady_clock::time_point> deadline = {});
    [[nodiscard]] bool releaseBootstrapLocked() noexcept;
    // `established`: an admitted LAN session keeps its last proof for a short
    // time while the primary is busy with its own poll or command.
    [[nodiscard]] bool primaryTransportHealthyLocked(bool established = false) noexcept;

    WindowsOpenVpnRuntimeConfiguration configuration_;
    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard_;
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy_;
    std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver_;
    std::shared_ptr<IWindowsOpenVpnProcessApi> processApi_;
    std::atomic<bool> connectCancelled_{false};
    std::shared_ptr<IWindowsWireGuardEndpointResolutionApi> lanEndpointApi_;
    WindowsOpenVpnPrimaryTransportReader primaryTransportReader_;
    std::optional<WindowsPrimaryVpnTransport> primaryTransport_;
    std::optional<WireGuardIpAddress> primarySource_;
    std::optional<std::chrono::steady_clock::time_point> primaryProvenAt_;
    mutable std::mutex mutex_;
    std::optional<VpnInstanceDescriptor> active_;
    // The exact normalized negotiated plan, never reconstructed on rollback.
    // Only the normal managed DCO primary may participate in handover.
    std::optional<WireGuardConfiguration> activeNetworkConfiguration_;
    bool payloadSuspended_{false};
    bool suspensionPending_{false};
    // Attempted termination is sticky: even an uncertain stop cannot later be
    // mistaken for a connected old process that is safe to resume.
    bool processRetirementRequired_{false};
    bool processStoppedForHandover_{false};
    bool nativeWasReady_{false};
    std::optional<std::chrono::steady_clock::time_point> nativeRestartDeadline_;
    std::uint64_t processToken_{0U};
    VpnInstanceHandle nextHandle_{1U};
};

} // namespace devour::agent

#endif
