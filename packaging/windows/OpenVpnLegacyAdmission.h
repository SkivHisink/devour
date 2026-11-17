#pragma once
#include <windows.h>

namespace devour::setup {

struct LegacyOpenVpnMarker {
    bool present{false};
    bool registry64{false};
    LSTATUS error{ERROR_SUCCESS};
};

// Read-only registry inventory, shared with the standalone SYSTEM dry probe.
// A legacy NSIS install may be on any drive. Its marker is sufficient to
// retain it; no uninstaller command or credential/profile path is read.
inline LegacyOpenVpnMarker inspectLegacyOpenVpnMarker() noexcept
{
    constexpr wchar_t marker[] = L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\OpenVPN";
    const REGSAM views[] = {KEY_WOW64_64KEY, KEY_WOW64_32KEY};
    for (const REGSAM view : views) {
        HKEY key{};
        const LSTATUS status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, marker, 0, KEY_QUERY_VALUE | view, &key);
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) continue;
        if (status != ERROR_SUCCESS) return {false, view == KEY_WOW64_64KEY, status};
        RegCloseKey(key);
        return {true, view == KEY_WOW64_64KEY, ERROR_SUCCESS};
    }
    return {};
}

} // namespace devour::setup
