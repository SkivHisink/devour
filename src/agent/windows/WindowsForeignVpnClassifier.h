#pragma once
#ifdef _WIN32
#include "agent/ForeignVpnClassifier.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <ras.h>
#include <raserror.h>
#include <array>
#include <cstring>
#include <span>
#include <vector>

namespace devour::agent {
// A global route snapshot includes both generations of staged Devour
// bypass routes and unrelated system routes.
inline constexpr std::size_t MaximumWindowsRouteTableEntries = 65'536U;

using WindowsRasConnectionKind = foreignvpn::RasConnectionKind;
using WindowsRasProjection = DWORD (WINAPI*)(HRASCONN, RASPROJECTION, LPVOID, LPDWORD);

// Pure snapshot projection with an injectable native projection callback.
// Errors are deferred: another positively matched connection may still prove
// the adapter kind. A successful result never publishes a rejected candidate.
[[nodiscard]] inline WindowsRasConnectionKind windowsProjectRasConnectionKind(const MIB_IF_ROW2& row,
    const std::span<const RASCONNW> connections, const std::span<const MIB_UNICASTIPADDRESS_ROW> addresses,
    const WindowsRasProjection projection, WindowsManagedAwgDiagnosticDetail* const failure = nullptr) noexcept
{
    if (failure) *failure = {};
    if (!projection) return WindowsRasConnectionKind::Unknown;
    WindowsManagedAwgDiagnosticDetail rejected;
    auto result = WindowsRasConnectionKind::Unknown;
    bool matched = false;
    for (const auto& connection : connections) {
        RASPPPIPW projected{}; projected.dwSize = sizeof(projected);
        DWORD size = sizeof(projected);
        const auto status = projection(connection.hrasconn, RASP_PppIp, &projected, &size);
        if (status != ERROR_SUCCESS || projected.dwError) {
            if (rejected.step == WindowsManagedAwgDiagnosticStep::None)
                rejected = {static_cast<WindowsManagedAwgDiagnosticStep>(status != ERROR_SUCCESS ? 6505 : 6506),
                    status != ERROR_SUCCESS ? status : projected.dwError};
            continue;
        }
        IN_ADDR local{};
        const auto parsed = InetPtonW(AF_INET, projected.szIpAddress, &local);
        if (parsed != 1) {
            if (parsed == -1 && rejected.step == WindowsManagedAwgDiagnosticStep::None)
                rejected = {static_cast<WindowsManagedAwgDiagnosticStep>(6507), static_cast<std::uint32_t>(WSAGetLastError())};
            continue;
        }
        bool exact = false, other = false;
        for (const auto& address : addresses) {
            if (address.Address.si_family != AF_INET ||
                address.Address.Ipv4.sin_addr.S_un.S_addr != local.S_un.S_addr) continue;
            exact = exact || address.InterfaceLuid.Value == row.InterfaceLuid.Value;
            other = other || address.InterfaceLuid.Value != row.InterfaceLuid.Value;
        }
        if (!exact || other) continue;
        if (matched) return WindowsRasConnectionKind::Unknown;
        matched = true;
        if (_wcsicmp(connection.szDeviceType, L"PPPoE") == 0) result = WindowsRasConnectionKind::Broadband;
        else if (_wcsicmp(connection.szDeviceType, L"vpn") == 0) result = WindowsRasConnectionKind::Vpn;
    }
    if (!matched && failure) *failure = rejected;
    return result;
}
// RASCONN.luid is a logon-session identifier, not NET_LUID. Bind a RAS
// connection to the adapter by its projected local address, positively
// observed on that exact interface. No phonebook or credential is read.
[[nodiscard]] inline WindowsRasConnectionKind windowsReadRasConnectionKind(const MIB_IF_ROW2& row,
    WindowsManagedAwgDiagnosticDetail* const failure = nullptr) noexcept
{
    if (failure) *failure = {};
    const auto failed = [failure](const std::uint32_t step, const std::uint32_t status) {
        if (failure) *failure = {static_cast<WindowsManagedAwgDiagnosticStep>(step), status};
        return WindowsRasConnectionKind::Unknown;
    };
    if (row.Type != IF_TYPE_PPP || !row.InterfaceLuid.Value) return WindowsRasConnectionKind::Unknown;
    try {
        const auto module = LoadLibraryExW(L"rasapi32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!module) return failed(6500, GetLastError());
        struct Unload { HMODULE module; ~Unload() { FreeLibrary(module); } } unload{module};
        using Enumerate = DWORD (WINAPI*)(LPRASCONNW, LPDWORD, LPDWORD);
        const auto enumerate = reinterpret_cast<Enumerate>(GetProcAddress(module, "RasEnumConnectionsW"));
        if (!enumerate) return failed(6501, GetLastError());
        const auto projection = reinterpret_cast<WindowsRasProjection>(GetProcAddress(module, "RasGetProjectionInfoW"));
        if (!projection) return failed(6502, GetLastError());
        PMIB_UNICASTIPADDRESS_TABLE rawAddresses = nullptr;
        const auto addressStatus = GetUnicastIpAddressTable(AF_INET, &rawAddresses);
        if (addressStatus != NO_ERROR || !rawAddresses) return failed(6503, addressStatus);
        struct FreeAddresses { PMIB_UNICASTIPADDRESS_TABLE table; ~FreeAddresses() { FreeMibTable(table); } } addresses{rawAddresses};
        if (rawAddresses->NumEntries > 65536U) return WindowsRasConnectionKind::Unknown;
        std::vector<RASCONNW> connections(8U);
        DWORD count = 0U;
        for (unsigned pass = 0U; pass < 3U; ++pass) {
            connections.front().dwSize = sizeof(RASCONNW);
            DWORD bytes = static_cast<DWORD>(connections.size() * sizeof(RASCONNW));
            const auto status = enumerate(connections.data(), &bytes, &count);
            if (status == ERROR_BUFFER_TOO_SMALL) {
                if (bytes > 1024U * sizeof(RASCONNW) || pass == 2U) return failed(6504, status);
                connections.resize(bytes / sizeof(RASCONNW) + 1U); continue;
            }
            if (status != ERROR_SUCCESS) return failed(6504, status);
            if (count > connections.size()) return WindowsRasConnectionKind::Unknown;
            return windowsProjectRasConnectionKind(row, {connections.data(), count},
                {rawAddresses->Table, rawAddresses->NumEntries}, projection, failure);
        }
    } catch (...) {}
    return WindowsRasConnectionKind::Unknown;
}
[[nodiscard]] inline foreignvpn::RouteInterface windowsVpnInterfaceFacts(const MIB_IF_ROW2& row,
    const WindowsRasConnectionKind rasKind = WindowsRasConnectionKind::Unknown) noexcept
{
    const auto view = [](const auto& buffer) {
        const auto end = std::find(std::begin(buffer), std::end(buffer), L'\0');
        return std::wstring_view(buffer, static_cast<std::size_t>(end - std::begin(buffer)));
    };
    return {.type = row.Type, .tunnelType = static_cast<std::uint32_t>(row.TunnelType),
        .hardwareInterface = row.InterfaceAndOperStatusFlags.HardwareInterface != FALSE,
        .alias = view(row.Alias), .description = view(row.Description), .rasKind = rasKind};
}
[[nodiscard]] inline bool isWindowsForeignVpnInterface(const MIB_IF_ROW2& row,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids = {},
    const WindowsRasConnectionKind rasKind = WindowsRasConnectionKind::Unknown) noexcept
{
    if (!row.InterfaceLuid.Value || row.OperStatus != IfOperStatusUp || row.Type == IF_TYPE_SOFTWARE_LOOPBACK) return false;
    std::array<std::uint8_t, 16U> guid{};
    std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
    return std::ranges::find(excludedGuids, guid) == excludedGuids.end() &&
        foreignvpn::foreignVpnInterface(windowsVpnInterfaceFacts(row, rasKind));
}
} // namespace devour::agent
#endif
