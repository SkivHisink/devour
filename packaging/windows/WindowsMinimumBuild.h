#pragma once
#include <cstdint>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

namespace devour::installer {
inline constexpr std::uint32_t minimumWindowsBuild = 19041U;
struct WindowsBuild { std::uint32_t major{}, build{}, error{}, rawBuild{}; };
[[nodiscard]] constexpr std::uint32_t windowsKernelBuild(std::uint32_t raw) noexcept {
    // The high nibble is the NT checked/free build flavour, not the build number.
    return raw & 0x0fffffffU;
}
[[nodiscard]] constexpr bool windowsBuildSupported(std::uint32_t major, std::uint32_t build) noexcept {
    return major > 10U || (major == 10U && build >= minimumWindowsBuild);
}
[[nodiscard]] constexpr bool windowsBuildSupported(const WindowsBuild& value) noexcept {
    return value.error == 0U && windowsBuildSupported(value.major, value.build);
}
inline constexpr wchar_t minimumWindowsMessage[] =
    L"Для Devour требуется Windows 10 версии 2004 (сборка 19041) или новее. Работающая служба не остановлена.";
#ifdef _WIN32
[[nodiscard]] inline WindowsBuild currentWindowsBuild() noexcept {
    // MSI's custom-action host applies an application-compatibility version
    // lie even to RtlGetVersion. Query the kernel version numbers instead;
    // this is also the API used by WireGuard's native MSI version check.
    const auto module = GetModuleHandleW(L"ntdll.dll");
    if (!module) return {0U, 0U, GetLastError()};
    using Query = void (WINAPI*)(DWORD*, DWORD*, DWORD*);
    const auto query = reinterpret_cast<Query>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlGetNtVersionNumbers"));
    if (!query) return {0U, 0U, ERROR_PROC_NOT_FOUND};
    DWORD major{}, minor{}, rawBuild{};
    query(&major, &minor, &rawBuild);
    const auto build = windowsKernelBuild(rawBuild);
    if (major == 0U || build == 0U) return {major, build, ERROR_INVALID_DATA, rawBuild};
    return {major, build, ERROR_SUCCESS, rawBuild};
}
#endif
} // namespace devour::installer
