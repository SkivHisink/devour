#pragma once

#include <QString>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <array>
#endif

namespace devour::app {

// Public installer metadata, for display only. Neither this text nor its
// presence grants a capability: the local agent remains the authority.
[[nodiscard]] inline QString sanitizedOpenVpnUnavailableReason(QString text)
{
    for (QChar& character : text) {
        if (character.category() == QChar::Other_Control ||
            character.category() == QChar::Other_Format ||
            character == QChar::LineSeparator || character == QChar::ParagraphSeparator) {
            character = QLatin1Char(' ');
        }
    }
    return text.simplified().left(600);
}

[[nodiscard]] inline QString machineOpenVpnUnavailableReason()
{
#ifdef _WIN32
    HKEY key = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Devour\\VpnAgent",
            0, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
        return {};
    }
    struct CloseKey final {
        HKEY value;
        ~CloseKey() { RegCloseKey(value); }
    } close{key};
    DWORD enabled = 1;
    DWORD type = 0;
    DWORD bytes = sizeof(enabled);
    if (RegQueryValueExW(key, L"EnableOpenVpn", nullptr, &type,
            reinterpret_cast<BYTE*>(&enabled), &bytes) != ERROR_SUCCESS ||
        type != REG_DWORD || bytes != sizeof(enabled) || enabled != 0) {
        return {};
    }
    std::array<wchar_t, 601> reason{};
    bytes = static_cast<DWORD>(sizeof(reason));
    if (RegQueryValueExW(key, L"OpenVpnUnavailableReason", nullptr, &type,
            reinterpret_cast<BYTE*>(reason.data()), &bytes) != ERROR_SUCCESS ||
        type != REG_SZ || bytes < sizeof(wchar_t) ||
        bytes > sizeof(reason) || bytes % sizeof(wchar_t) != 0) {
        return {};
    }
    const auto characters = bytes / sizeof(wchar_t);
    if (reason[characters - 1] != L'\0') return {};
    for (std::size_t index = 0; index + 1 < characters; ++index) {
        if (reason[index] == L'\0') return {};
    }
    return sanitizedOpenVpnUnavailableReason(QString::fromWCharArray(
        reason.data(), static_cast<qsizetype>(characters - 1)));
#else
    return {};
#endif
}

} // namespace devour::app
