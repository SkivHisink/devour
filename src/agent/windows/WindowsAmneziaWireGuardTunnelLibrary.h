#pragma once

#ifdef _WIN32

#include "profile/SecretBytes.h"

#include <filesystem>
#include <functional>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <string_view>

namespace devour::agent {

struct WindowsAmneziaWireGuardTunnelLibraryConfiguration {
    std::filesystem::path dllPath;
    std::string expectedSha256;
    std::filesystem::path wintunPath;
    std::string expectedWintunSha256;
    bool requireAgentManagedFirewall{false};
};

// Fixed x64 ABI; mode is selected only by the authenticated helper boundary.
// The reference identifies the protected journal operation, not a file path.
struct WindowsAgentManagedAwgStartV2 {
    std::uint32_t size{40U};
    std::uint32_t version{2U};
    std::uint32_t firewallMode{1U};
    std::uint32_t reserved{0U};
    const wchar_t* sealedOperationId{nullptr};
    std::uint64_t selectedUnderlayLuid{0U};
    std::uint32_t selectedUnderlayIfIndex{0U};
    std::uint32_t selectedUnderlayFamily{0U};
};
static_assert(sizeof(WindowsAgentManagedAwgStartV2) == 40U);
static_assert(offsetof(WindowsAgentManagedAwgStartV2, sealedOperationId) == 16U);
static_assert(offsetof(WindowsAgentManagedAwgStartV2, selectedUnderlayLuid) == 24U);
static_assert(offsetof(WindowsAgentManagedAwgStartV2, selectedUnderlayIfIndex) == 32U);
static_assert(offsetof(WindowsAgentManagedAwgStartV2, selectedUnderlayFamily) == 36U);
inline constexpr std::uint64_t WindowsAgentManagedAwgCapabilityV2 =
    (40ULL << 32U) | (2ULL << 16U) | 1ULL;

[[nodiscard]] bool
isValidWindowsAmneziaWireGuardTunnelLibraryConfiguration(
    const WindowsAmneziaWireGuardTunnelLibraryConfiguration&
        configuration) noexcept;

// Advisory discovery cache only. Activation always uses the fresh pinned
// validator above, including when this cache reports availability.
class WindowsAmneziaWireGuardAvailabilityCache final {
public:
    using Verifier = std::function<bool(
        const WindowsAmneziaWireGuardTunnelLibraryConfiguration&)>;
    explicit WindowsAmneziaWireGuardAvailabilityCache(Verifier verifier = {});
    ~WindowsAmneziaWireGuardAvailabilityCache();
    WindowsAmneziaWireGuardAvailabilityCache(const WindowsAmneziaWireGuardAvailabilityCache&) = delete;
    WindowsAmneziaWireGuardAvailabilityCache& operator=(const WindowsAmneziaWireGuardAvailabilityCache&) = delete;
    [[nodiscard]] bool available(
        const WindowsAmneziaWireGuardTunnelLibraryConfiguration&) const noexcept;
private:
    struct State;
    std::unique_ptr<State> state_;
};

[[nodiscard]] bool isCanonicalWindowsAmneziaWireGuardServiceName(
    std::wstring_view value) noexcept;

class WindowsAmneziaWireGuardTunnelLibrary final {
public:
    explicit WindowsAmneziaWireGuardTunnelLibrary(
        WindowsAmneziaWireGuardTunnelLibraryConfiguration configuration);

    WindowsAmneziaWireGuardTunnelLibrary(
        const WindowsAmneziaWireGuardTunnelLibrary&) = delete;
    WindowsAmneziaWireGuardTunnelLibrary& operator=(
        const WindowsAmneziaWireGuardTunnelLibrary&) = delete;

    ~WindowsAmneziaWireGuardTunnelLibrary();

    [[nodiscard]] bool available() const noexcept;
    [[nodiscard]] bool agentManagedAvailable() const noexcept;

    // Blocking SCM service entry. Call only from the dedicated helper process
    // after the Service Control Manager starts that process for serviceName.
    [[nodiscard]] bool runService(
        const profile::SecretBytes& quickConfiguration,
        std::wstring_view serviceName) noexcept;
    [[nodiscard]] bool runManagedService(
        const profile::SecretBytes& quickConfiguration,
        std::wstring_view serviceName, std::wstring_view operationId,
        std::uint64_t underlayLuid, std::uint32_t underlayIfIndex,
        std::uint32_t underlayFamily) noexcept;

private:
    [[nodiscard]] bool runServiceImpl(const profile::SecretBytes&,
        std::wstring_view serviceName, std::wstring_view operationId,
        std::uint64_t underlayLuid, std::uint32_t underlayIfIndex,
        std::uint32_t underlayFamily) noexcept;
    struct Functions;
    void* module_{nullptr};
    void* wintunModule_{nullptr};
    std::unique_ptr<Functions> functions_;
};

} // namespace devour::agent

#endif
