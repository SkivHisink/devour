#pragma once

#ifdef _WIN32

#include "agent/AmneziaWireGuardAdapter.h"
#include "agent/DiagnosticActor.h"
#include "agent/windows/WindowsAmneziaWireGuardTunnelLibrary.h"

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {
struct AgentManagedAwgStartRequest;
struct WindowsInversePolicyRecord;
namespace protection { struct JournalRecord; }

[[nodiscard]] bool windowsManagedAwgHelperOpenModeAdmitted(
    const protection::JournalRecord& protectionState,
    const AgentManagedAwgStartRequest& request) noexcept;
[[nodiscard]] bool windowsManagedAwgHelperInverseModeAdmitted(
    const protection::JournalRecord& protectionState,
    const AgentManagedAwgStartRequest& request,
    const WindowsInversePolicyRecord& inverse, bool exactGuardProof) noexcept;
inline constexpr std::wstring_view
    WindowsAmneziaWireGuardServiceName =
        L"DevourAmneziaWireGuardTunnel";
inline constexpr std::wstring_view
    WindowsAmneziaWireGuardHelperArgument =
        L"--amneziawg-tunnel-helper";
inline constexpr std::wstring_view WindowsAmneziaWireGuardReserveServiceName =
    L"DevourAmneziaWireGuardReserveTunnel";
inline constexpr std::wstring_view WindowsAmneziaWireGuardReserveHelperArgument =
    L"--amneziawg-tunnel-reserve-helper";
[[nodiscard]] constexpr bool isFixedWindowsAmneziaWireGuardServiceName(std::wstring_view name) noexcept
{
    return name == WindowsAmneziaWireGuardServiceName || name == WindowsAmneziaWireGuardReserveServiceName;
}

namespace detail {
// SCM SERVICE_STOPPED (1) with no process needs no ownership/mutation grant.
// An upgrade helper may have a different image path from the installed old
// service. This no-op never starts, stops or reconfigures that service; every
// live/transitional observation must still authenticate its exact owner.
template<class Authenticate>
[[nodiscard]] std::optional<bool> windowsAmneziaWireGuardServiceIdleObservation(
    const std::uint32_t state, const std::uint32_t processId, Authenticate&& authenticate) noexcept
{
    try {
        if (state == 1U) return processId == 0U ? std::optional<bool>{true} : std::nullopt;
        if (state < 2U || state > 7U || !authenticate()) return std::nullopt;
        return false;
    } catch (...) { return std::nullopt; }
}
}

enum class WindowsAmneziaWireGuardRuntimeStoreError {
    None,
    NotFound,
    InvalidRecord,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct WindowsAmneziaWireGuardRuntimeStoreLoad {
    std::optional<profile::SecretBytes> quickConfiguration;
    WindowsAmneziaWireGuardRuntimeStoreError error{
        WindowsAmneziaWireGuardRuntimeStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return quickConfiguration.has_value() &&
            error == WindowsAmneziaWireGuardRuntimeStoreError::None;
    }
};

class IWindowsAmneziaWireGuardRuntimeStore {
public:
    [[nodiscard]] virtual WindowsAmneziaWireGuardRuntimeStoreError save(
        profile::SecretBytes quickConfiguration) = 0;

    [[nodiscard]] virtual
        WindowsAmneziaWireGuardRuntimeStoreLoad load() = 0;

    [[nodiscard]] virtual WindowsAmneziaWireGuardRuntimeStoreError
    clear() noexcept = 0;
    [[nodiscard]] virtual std::optional<std::string> protectedCipherDigest() noexcept { return std::nullopt; }
    [[nodiscard]] virtual std::optional<bool> protectedRecordExists() noexcept { return std::nullopt; }

    virtual ~IWindowsAmneziaWireGuardRuntimeStore() = default;
};

// Same-user DPAPI store shared only by the LocalSystem agent and the
// short-lived SCM helper process. The quick configuration is never written in
// plaintext and the record/directory DACLs are protected from inheritance.
class WindowsDpapiAmneziaWireGuardRuntimeStore final
    : public IWindowsAmneziaWireGuardRuntimeStore {
public:
    explicit WindowsDpapiAmneziaWireGuardRuntimeStore(
        std::filesystem::path rootDirectory);

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreError save(
        profile::SecretBytes quickConfiguration) override;

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreLoad
    load() override;

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreError
    clear() noexcept override;

    [[nodiscard]] std::filesystem::path recordPath() const;
    [[nodiscard]] std::optional<std::string> protectedCipherDigest() noexcept override;
    [[nodiscard]] std::optional<bool> protectedRecordExists() noexcept override;

private:
    std::filesystem::path rootDirectory_;
};

struct WindowsAmneziaWireGuardNativeObservation {
    bool engineHealthy{false};
    bool nativeAuthenticated{false};
    bool rxObserved{false};
    bool hardFailure{false};
    std::uint64_t interfaceLuid{0U};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    traffic::TrafficCounterIdentity counterIdentity{};
    std::uint32_t helperPid{0U};
    std::uint64_t helperCreationTime{0U};
    std::string helperImageSha256;
    std::array<std::uint8_t, 16U> adapterGuid{};
    bool helperIdentityVerified{false};
    std::shared_ptr<const AuthenticatedDiagnosticActor> heldHelper;
    std::uint8_t handshakeAgeBucket{0U};
    std::uint64_t peerHandshakeTimestamp{0U};
    bool observationUnavailable{false};
};

class IWindowsAmneziaWireGuardRuntimeApi {
public:
    [[nodiscard]] virtual bool sharedDriverCompatible() noexcept { return true; }
    [[nodiscard]] virtual std::optional<bool> serviceIdle(std::wstring_view) noexcept { return std::nullopt; }
    // Idempotently creates the exact LocalSystem, demand-start helper service.
    // An existing service is accepted only when every security-relevant field
    // matches helperExecutablePath and helperExecutableSha256.
    [[nodiscard]] virtual bool ensureService(
        std::wstring_view serviceName,
        const std::filesystem::path& helperExecutablePath,
        std::string_view helperExecutableSha256) noexcept = 0;

    [[nodiscard]] virtual bool startService(
        std::wstring_view serviceName,
        std::chrono::milliseconds timeout) noexcept = 0;
    [[nodiscard]] virtual bool startServiceCancelable(std::wstring_view serviceName,
        std::chrono::milliseconds timeout, const std::atomic_bool& cancelled) noexcept
    {
        return !cancelled.load() && startService(serviceName, timeout) && !cancelled.load();
    }

    // Missing/already-stopped is success. A running process must reach
    // SERVICE_STOPPED before this returns true.
    [[nodiscard]] virtual bool stopService(
        std::wstring_view serviceName,
        std::chrono::milliseconds timeout) noexcept = 0;

    [[nodiscard]] virtual WindowsAmneziaWireGuardNativeObservation observe(
        std::wstring_view serviceName,
        std::chrono::seconds maximumHandshakeAge) noexcept = 0;

    virtual ~IWindowsAmneziaWireGuardRuntimeApi() = default;
};

class WindowsSystemAmneziaWireGuardRuntimeApi final
    : public IWindowsAmneziaWireGuardRuntimeApi {
public:
    WindowsSystemAmneziaWireGuardRuntimeApi(std::filesystem::path helper, std::string sha256)
        : helperPath_(std::move(helper)), helperSha256_(std::move(sha256)) {}
    [[nodiscard]] bool sharedDriverCompatible() noexcept override;
    [[nodiscard]] std::optional<bool> serviceIdle(std::wstring_view) noexcept override;
    [[nodiscard]] bool ensureService(
        std::wstring_view serviceName,
        const std::filesystem::path& helperExecutablePath,
        std::string_view helperExecutableSha256) noexcept override;

    [[nodiscard]] bool startService(
        std::wstring_view serviceName,
        std::chrono::milliseconds timeout) noexcept override;
    [[nodiscard]] bool startServiceCancelable(std::wstring_view serviceName,
        std::chrono::milliseconds timeout, const std::atomic_bool& cancelled) noexcept override;

    [[nodiscard]] bool stopService(
        std::wstring_view serviceName,
        std::chrono::milliseconds timeout) noexcept override;

    [[nodiscard]] WindowsAmneziaWireGuardNativeObservation observe(
        std::wstring_view serviceName,
        std::chrono::seconds maximumHandshakeAge) noexcept override;
private:
    std::filesystem::path helperPath_;
    std::string helperSha256_;
};

struct WindowsAmneziaWireGuardRuntimeConfiguration {
    std::filesystem::path helperExecutablePath;
    std::string helperExecutableSha256;
    std::filesystem::path stateDirectory;
    std::wstring serviceName{
        WindowsAmneziaWireGuardServiceName};
    std::chrono::milliseconds startTimeout{8000};
    std::chrono::milliseconds stopTimeout{2500};
    std::chrono::seconds maximumHandshakeAge{180};
};

[[nodiscard]] bool isValidWindowsAmneziaWireGuardRuntimeConfiguration(
    const WindowsAmneziaWireGuardRuntimeConfiguration& configuration)
    noexcept;

// The official embeddable DLL uses a stable Wintun GUID derived only from the
// tunnel/service name. This mirrors its fixed-GUID algorithm so NetworkScope
// can exclude the VPN interface before the first connection is created.
[[nodiscard]] std::optional<std::array<std::uint8_t, 16>>
windowsAmneziaWireGuardAdapterGuid(
    std::wstring_view serviceName) noexcept;

class WindowsAmneziaWireGuardRuntime final
    : public IAmneziaWireGuardRuntime {
public:
    explicit WindowsAmneziaWireGuardRuntime(
        WindowsAmneziaWireGuardRuntimeConfiguration configuration);

    WindowsAmneziaWireGuardRuntime(
        WindowsAmneziaWireGuardRuntimeConfiguration configuration,
        std::shared_ptr<IWindowsAmneziaWireGuardRuntimeStore> store,
        std::shared_ptr<IWindowsAmneziaWireGuardRuntimeApi> api);

    [[nodiscard]] std::size_t capacity() const noexcept override;
    void resetConnectCancellation() noexcept override { connectCancelled_.store(false); }
    void requestConnectCancellation() noexcept override { connectCancelled_.store(true); }
    [[nodiscard]] bool connectCancelled() const noexcept { return connectCancelled_.load(); }

    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        profile::SecretBytes quickConfiguration) override;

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
    [[nodiscard]] std::optional<WindowsAmneziaWireGuardNativeObservation>
    startupObservation(VpnInstanceHandle handle) const noexcept;
    [[nodiscard]] std::optional<std::string> sealManagedConfiguration(profile::SecretBytes);
    [[nodiscard]] VpnInstanceResult startSealedManaged(std::string_view candidateId,
        std::string_view protectedCipherSha256);
    [[nodiscard]] bool cleanupDebtPresent() noexcept;
    [[nodiscard]] bool helperIdle() noexcept;
    [[nodiscard]] std::wstring_view serviceName() const noexcept { return configuration_.serviceName; }
    [[nodiscard]] const std::filesystem::path& stateDirectory() const noexcept { return configuration_.stateDirectory; }

private:
    struct ActiveInstance {
        VpnInstanceHandle handle{InvalidVpnInstanceHandle};
        std::string candidateId;
        std::uint64_t interfaceLuid{0U};
        WindowsAmneziaWireGuardNativeObservation startup;
    };

    [[nodiscard]] VpnAdapterResult stopAllLocked() noexcept;
    [[nodiscard]] VpnInstanceResult startStoredLocked(std::string_view candidateId);
    [[nodiscard]] bool cleanupFailedStartLocked() noexcept;

    WindowsAmneziaWireGuardRuntimeConfiguration configuration_;
    std::shared_ptr<IWindowsAmneziaWireGuardRuntimeStore> store_;
    std::shared_ptr<IWindowsAmneziaWireGuardRuntimeApi> api_;
    mutable std::mutex mutex_;
    std::optional<ActiveInstance> active_;
    VpnInstanceHandle nextHandle_{1U};
    std::atomic_bool connectCancelled_{false};
};

// Entry used only when SCM starts devour-vpn-agent.exe with the fixed helper
// argument. It blocks inside the official DLL until SCM stops the tunnel.
class IWindowsAwgHelperFailureStatus {
public:
    [[nodiscard]] virtual bool ownHelperContext(std::wstring_view service) noexcept = 0;
    [[nodiscard]] virtual bool stopped(std::wstring_view service,
        std::uint32_t win32Exit, std::uint32_t serviceSpecificExit) noexcept = 0;
    virtual ~IWindowsAwgHelperFailureStatus() = default;
};
// Injectable only at the native boundary: tests publish to memory, never SCM.
[[nodiscard]] bool reportWindowsAwgHelperFailure(std::wstring_view service,
    int helperExit, IWindowsAwgHelperFailureStatus& status) noexcept;
[[nodiscard]] int runWindowsAmneziaWireGuardTunnelHelper(
    const std::filesystem::path& stateDirectory,
    WindowsAmneziaWireGuardTunnelLibraryConfiguration libraryConfiguration,
    std::wstring_view serviceName = WindowsAmneziaWireGuardServiceName)
    noexcept;

} // namespace devour::agent

#endif
