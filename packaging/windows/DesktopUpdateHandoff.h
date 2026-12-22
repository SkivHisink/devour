#pragma once

#include <array>
#include <string>
#include <string_view>
#include <windows.h>

namespace devour::installer {

inline constexpr wchar_t DesktopUpdateKey[] = L"Software\\Devour\\UpdateHandoff";
inline constexpr wchar_t DesktopExitValue[] = L"AcknowledgedDesktopExit";

[[nodiscard]] inline std::wstring desktopUpdateProcessIdentity()
{
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) return {};
    const auto birth = (static_cast<ULONGLONG>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    return std::to_wstring(GetCurrentProcessId()) + L":" + std::to_wstring(birth);
}

[[nodiscard]] inline bool acknowledgeDesktopUpdateExit()
{
    const auto identity = desktopUpdateProcessIdentity();
    if (identity.empty()) return false;
    return RegSetKeyValueW(HKEY_CURRENT_USER, DesktopUpdateKey, DesktopExitValue, REG_SZ,
        identity.c_str(), static_cast<DWORD>((identity.size() + 1U) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

[[nodiscard]] inline bool desktopUpdateExitAcknowledged(const std::wstring& sid,
    const std::wstring_view identity)
{
    const auto path = sid + L"\\" + DesktopUpdateKey;
    std::array<wchar_t, 32> value{};
    DWORD size = static_cast<DWORD>(sizeof(value));
    return RegGetValueW(HKEY_USERS, path.c_str(), DesktopExitValue, RRF_RT_REG_SZ,
        nullptr, value.data(), &size) == ERROR_SUCCESS &&
        size == (identity.size() + 1U) * sizeof(wchar_t) &&
        std::wstring_view(value.data(), identity.size()) == identity;
}

} // namespace devour::installer
