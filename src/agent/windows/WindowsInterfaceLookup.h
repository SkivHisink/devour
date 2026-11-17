#pragma once
#ifdef _WIN32
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace devour::agent {
inline constexpr std::size_t MaximumWindowsInterfaceLookupRows = 65536U;
struct WindowsInterfaceIdentity {
    std::array<std::uint8_t, 16U> guid{};
    std::uint64_t luid{0U};
    std::uint32_t ifIndex{0U};
};
struct WindowsInterfaceGuidConversion {
    std::uint32_t status{0U};
    std::uint64_t luid{0U};
};
struct WindowsInterfaceLookupResult {
    // A reliable result without a LUID means a successful complete snapshot
    // positively established absence, rather than treating an error as absence.
    bool reliable{false};
    std::optional<std::uint64_t> interfaceLuid;
};
class IWindowsInterfaceLookupNativeApi {
public:
    [[nodiscard]] virtual WindowsInterfaceGuidConversion guidToLuid(
        const std::array<std::uint8_t, 16U>&) noexcept = 0;
    [[nodiscard]] virtual std::optional<std::vector<WindowsInterfaceIdentity>>
        interfaces() noexcept = 0;
    [[nodiscard]] virtual std::optional<WindowsInterfaceIdentity> interfaceForLuid(
        std::uint64_t) noexcept = 0;
    virtual ~IWindowsInterfaceLookupNativeApi() = default;
};
[[nodiscard]] WindowsInterfaceLookupResult windowsLookupInterfaceGuid(
    const std::array<std::uint8_t, 16U>&,
    IWindowsInterfaceLookupNativeApi&) noexcept;
[[nodiscard]] WindowsInterfaceLookupResult windowsLookupInterfaceGuid(
    const std::array<std::uint8_t, 16U>&) noexcept;
} // namespace devour::agent
#endif
