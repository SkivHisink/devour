#pragma once

#ifdef _WIN32

#include "agent/VpnAdapter.h"
#include "agent/WireGuardConfiguration.h"
#include "profile/SecretBytes.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace devour::agent {

// Keep startup log readiness responsive and bound the read delay once the
// child goes quiet. The pumps still avoid an uncancellable blocking pipe read.
class WindowsUserspaceLogBackoff final {
public:
    [[nodiscard]] std::chrono::milliseconds idle() noexcept
    {
        const auto delay = next_;
        if (next_ < Maximum) next_ *= 2;
        return delay;
    }

    void received() noexcept { next_ = Initial; }

private:
    static constexpr std::chrono::milliseconds Initial{25};
    static constexpr std::chrono::milliseconds Maximum{200};
    std::chrono::milliseconds next_{Initial};
};

enum class WindowsEnginePrivileges { ExistingAdapter, WintunDeviceInstallation };

// Returns the native Win32 error, or zero. The child retains the service
// identity for device ACLs, starts suspended, and receives only the listed
// startup handles. There is no unrestricted launch fallback.
[[nodiscard]] std::uint32_t createRestrictedWindowsEngineProcess(
    WindowsEnginePrivileges privileges, const std::filesystem::path& executable,
    wchar_t* commandLine, std::uint32_t creationFlags,
    void* startupInformation, void* processInformation) noexcept;

[[nodiscard]] bool configureWindowsEngineJob(void* job, bool killOnClose = true) noexcept;

enum class WindowsUserspaceSlot : std::uint8_t { Primary = 0U, Reserve = 1U };

struct WindowsUserspaceSlotIdentity {
    ProtocolEngineKind engine;
    WindowsUserspaceSlot slot;
    std::string_view tunName;
    std::array<std::uint8_t, 16U> adapterGuid;
    WireGuardIpPrefix ipv4Address;
    WireGuardIpPrefix ipv6Address;
    std::uint64_t endpointLeaseKey;
};

// Rejects every engine/slot outside the fixed two-by-two managed namespace.
[[nodiscard]] const WindowsUserspaceSlotIdentity& windowsUserspaceSlotIdentity(
    ProtocolEngineKind engine, WindowsUserspaceSlot slot);
[[nodiscard]] bool isValidWindowsUserspaceSlotIdentity(
    const WindowsUserspaceSlotIdentity& identity) noexcept;

struct WindowsUserspaceProxyRenderView {
    std::uint16_t port{0U};
    std::string_view username;
    std::span<const std::uint8_t> password;
};

struct WindowsUserspaceProxyAccess {
    std::uint16_t port{0U};
    std::string username;
    profile::SecretBytes password;

    ~WindowsUserspaceProxyAccess() {
        profile::secureWipe(std::span<std::uint8_t>(
            reinterpret_cast<std::uint8_t*>(username.data()), username.size()));
    }

    [[nodiscard]] WindowsUserspaceProxyRenderView renderView() const noexcept {
        return {port, username, password.bytes()};
    }
};

// Fresh random username/password, plus an exclusive IPv4-loopback ephemeral
// port candidate. The child must still prove that it acquired that listener.
[[nodiscard]] std::shared_ptr<const WindowsUserspaceProxyAccess>
makeWindowsUserspaceProxyAccess() noexcept;
[[nodiscard]] bool isValidWindowsUserspaceProxyRenderView(
    WindowsUserspaceProxyRenderView view) noexcept;

struct WindowsUserspaceProcessIdentity {
    std::uint64_t processToken{0U};
    std::uint32_t processId{0U};
    std::uint64_t creationTime100ns{0U};
    [[nodiscard]] bool operator==(
        const WindowsUserspaceProcessIdentity&) const noexcept = default;
};

// An executable basename never proves ownership. Recovery compares the full
// OS-derived image against the two installed paths and requires a stable held
// PID/creation identity. This observation cannot authorize process mutation.
[[nodiscard]] bool windowsUserspaceEngineImageMatches(
    std::wstring_view actualImage, std::wstring_view managedHysteriaImage,
    std::wstring_view managedXrayImage) noexcept;

// The fixed named one-child job survives service death while its child lives.
// It is observation authority for this slot only; callers own the returned
// HANDLE and apply their existing job policy before assigning/resuming a child.
[[nodiscard]] void* makeWindowsUserspaceSlotProcessJob(
    const WindowsUserspaceSlotIdentity& slot) noexcept;
// nullopt means ownership/inventory could not be proved. A readable empty job
// (or its positive absence) is idle. No process is stopped by this query.
[[nodiscard]] std::optional<bool> windowsUserspaceSlotProcessRunning(
    const WindowsUserspaceSlotIdentity& slot) noexcept;
[[nodiscard]] std::optional<unsigned> windowsUserspaceProcessSlot(
    std::uint32_t processId) noexcept;
[[nodiscard]] bool windowsUserspaceProcessSlotIndependent(
    const WindowsUserspaceSlotIdentity& target, std::optional<unsigned> observedSlot) noexcept;

enum class WindowsUserspaceListenerState : std::uint8_t {
    Missing, Owned, ForeignOrAmbiguous, Unavailable,
};

class IWindowsUserspaceProcessWitness {
public:
    [[nodiscard]] virtual WindowsUserspaceProcessIdentity identity() const noexcept = 0;
    [[nodiscard]] virtual bool aliveInOwnedJob() const noexcept = 0;
    [[nodiscard]] virtual WindowsUserspaceListenerState listenerState(
        std::uint16_t port) const noexcept = 0;
    [[nodiscard]] bool ownsExactIpv4LoopbackListener(
        const std::uint16_t port) const noexcept {
        return listenerState(port) == WindowsUserspaceListenerState::Owned;
    }
    virtual ~IWindowsUserspaceProcessWitness() = default;
};

// Inputs are the actual process/job HANDLE values returned/held by the child
// launcher, represented opaquely here to keep Windows include ordering local.
// The witness duplicates query/synchronize handles and never trusts a bare PID.
[[nodiscard]] std::shared_ptr<const IWindowsUserspaceProcessWitness>
makeWindowsUserspaceProcessWitness(
    void* actualChildProcess, void* actualKillOnCloseJob,
    std::uint64_t processToken) noexcept;

} // namespace devour::agent

#endif
