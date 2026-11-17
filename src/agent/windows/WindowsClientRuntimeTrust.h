#pragma once
#include "agent/LocalAgentWire.h"
#include "agent/DiagnosticActor.h"
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {
inline constexpr std::size_t WindowsClientRuntimeTrustMaximumBytes = 4096U;
struct WindowsClientRuntimeTrust {
    std::uint64_t epoch{};
    std::string guiPath, guiSha256, daemonPath, daemonSha256, servicePath, serviceSha256;
    bool operator==(const WindowsClientRuntimeTrust&) const = default;
};
[[nodiscard]] std::string encodeWindowsClientRuntimeTrust(const WindowsClientRuntimeTrust&);
[[nodiscard]] std::optional<WindowsClientRuntimeTrust> decodeWindowsClientRuntimeTrust(
    std::string_view, std::string_view legacyGuiSha256) noexcept;
enum class WindowsAgentCallerRole { LegacyGui, Runtime, Frontend };
// Contract evidence only. Production creates this from held kernel/process and
// protected-image/service facts; no field comes from an IPC request.
struct WindowsAgentCallerFacts {
    std::string imagePath, imageSha256, servicePath, serviceSha256, userSid;
    std::uint32_t processId{};
    std::uint64_t processStart{}, logonId{};
    bool heldProcess{}, protectedImage{}, verifiedService{};
};
[[nodiscard]] std::optional<WindowsAgentCallerRole> windowsAgentCallerRole(
    const WindowsClientRuntimeTrust&, const WindowsAgentCallerFacts&) noexcept;
[[nodiscard]] bool windowsAgentCallerCommandAllowed(WindowsAgentCallerRole, LocalAgentCommand) noexcept;
[[nodiscard]] bool windowsAgentTrustCleanupCommand(LocalAgentCommand) noexcept;
#ifdef _WIN32
struct WindowsAgentCallerCapture {
    AuthenticatedDiagnosticActor actor;
    WindowsAgentCallerRole role{WindowsAgentCallerRole::Frontend};
    std::shared_ptr<const WindowsClientRuntimeTrust> trust;
    std::function<bool()> nativeCurrent;
    bool contractOnly{};
    [[nodiscard]] bool current() const noexcept;
};
#endif
class WindowsClientRuntimeTrustState final {
public:
    explicit WindowsClientRuntimeTrustState(WindowsClientRuntimeTrust);
    [[nodiscard]] std::shared_ptr<const WindowsClientRuntimeTrust> snapshot() const noexcept;
    // The callback atomically persists the one canonical REG_SZ; false/throw
    // must preserve the previous durable bytes. Readers and owner Stop never
    // wait for this writer lock or a persistence callback. Product provisioning
    // uses the separate stopped-service transaction/restart contract.
    [[nodiscard]] bool replace(WindowsClientRuntimeTrust,
        const std::function<bool(std::string_view)>& persist) noexcept;
    [[nodiscard]] bool permits(const std::shared_ptr<const WindowsClientRuntimeTrust>& captured,
        WindowsAgentCallerRole, LocalAgentCommand) const noexcept;
    [[nodiscard]] bool permits(const std::shared_ptr<const WindowsClientRuntimeTrust>& captured,
        WindowsAgentCallerRole, const LocalAgentWireRequest&) const noexcept;
#ifdef _WIN32
    [[nodiscard]] std::optional<WindowsAgentCallerCapture> captureCaller(
        std::uint32_t,std::wstring_view,std::uint64_t) noexcept;
    // Explicit contract injection cannot authorize native serveOne admission.
    using ContractCapture = std::function<std::optional<WindowsAgentCallerCapture>(
        std::shared_ptr<const WindowsClientRuntimeTrust>)>;
    [[nodiscard]] std::optional<WindowsAgentCallerCapture> captureCallerForContractTests(
        std::uint32_t,std::wstring_view,std::uint64_t,const ContractCapture&) noexcept;
#endif
private:
    using Issued = std::vector<std::weak_ptr<const WindowsClientRuntimeTrust>>;
    std::atomic<std::shared_ptr<const WindowsClientRuntimeTrust>> current_;
    std::atomic<std::shared_ptr<const Issued>> issued_;
    std::mutex writer_;
#ifdef _WIN32
    struct CallerEntry;
    using Callers = std::vector<std::shared_ptr<const CallerEntry>>;
    std::atomic<std::shared_ptr<const Callers>> callers_;
    [[nodiscard]] std::optional<WindowsAgentCallerCapture> captureUsing(
        std::uint32_t,std::wstring_view,std::uint64_t,const ContractCapture&,bool) noexcept;
#endif
};
#ifdef _WIN32
enum class WindowsAgentTrustReadStatus { Absent, Valid, Invalid };
struct WindowsAgentTrustRead {
    WindowsAgentTrustReadStatus status{WindowsAgentTrustReadStatus::Invalid};
    std::optional<WindowsClientRuntimeTrust> trust;
};
[[nodiscard]] WindowsAgentTrustRead readWindowsAgentCallerTrustRegistry(std::string_view legacyGuiSha256) noexcept;
[[nodiscard]] std::optional<WindowsAgentCallerCapture> captureWindowsAgentCaller(
    std::uint32_t processId, std::wstring_view expectedUserSid,
    std::uint64_t userAuthorizationEpoch,
    std::shared_ptr<const WindowsClientRuntimeTrust>) noexcept;
#endif
}
