#include "agent/windows/WindowsInterfaceLookup.h"
#include "agent/windows/WindowsInterfaceTable.h"
#ifdef _WIN32
#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <netioapi.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <set>

namespace devour::agent {
namespace {
bool nonzeroGuid(const std::array<std::uint8_t, 16U>& guid) noexcept
{
    return std::any_of(guid.begin(), guid.end(), [](const auto byte) { return byte != 0U; });
}
bool validIdentity(const WindowsInterfaceIdentity& row) noexcept
{
    return nonzeroGuid(row.guid) && row.luid != 0U && row.ifIndex != 0U;
}
WindowsInterfaceIdentity project(const MIB_IF_ROW2& row) noexcept
{
    WindowsInterfaceIdentity result{.luid = row.InterfaceLuid.Value,
        .ifIndex = row.InterfaceIndex};
    static_assert(sizeof(GUID) == 16U);
    std::memcpy(result.guid.data(), &row.InterfaceGuid, result.guid.size());
    return result;
}
struct MibFree {
    void operator()(MIB_IF_TABLE2* table) const noexcept { if (table) FreeMibTable(table); }
};
class WindowsSystemInterfaceLookupNativeApi final : public IWindowsInterfaceLookupNativeApi {
public:
    WindowsInterfaceGuidConversion guidToLuid(
        const std::array<std::uint8_t, 16U>& guid) noexcept override
    {
        GUID native{};
        std::memcpy(&native, guid.data(), sizeof(native));
        NET_LUID luid{};
        const auto status = ConvertInterfaceGuidToLuid(&native, &luid);
        return {.status = static_cast<std::uint32_t>(status), .luid = luid.Value};
    }
    std::optional<std::vector<WindowsInterfaceIdentity>> interfaces() noexcept override
    {
        try {
            MIB_IF_TABLE2* raw = nullptr;
            const auto status = readWindowsInterfaceTable(&raw);
            std::unique_ptr<MIB_IF_TABLE2, MibFree> table(raw);
            if (status != NO_ERROR || !table || table->NumEntries > MaximumWindowsInterfaceLookupRows)
                return std::nullopt;
            std::vector<WindowsInterfaceIdentity> result;
            result.reserve(table->NumEntries);
            for (ULONG i = 0U; i < table->NumEntries; ++i) result.push_back(project(table->Table[i]));
            return result;
        } catch (...) { return std::nullopt; }
    }
    std::optional<WindowsInterfaceIdentity> interfaceForLuid(const std::uint64_t luid) noexcept override
    {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid.Value = luid;
        if (readWindowsInterfaceRow(&row) != NO_ERROR) return std::nullopt;
        return project(row);
    }
};
} // namespace

WindowsInterfaceLookupResult windowsLookupInterfaceGuid(
    const std::array<std::uint8_t, 16U>& guid,
    IWindowsInterfaceLookupNativeApi& api) noexcept
{
    try {
        if (!nonzeroGuid(guid)) return {};
        const auto conversion = api.guidToLuid(guid);
        std::optional<WindowsInterfaceIdentity> expected;
        const auto readSnapshot = [&] {
            const auto rows = api.interfaces();
            if (!rows || rows->size() > MaximumWindowsInterfaceLookupRows) return false;
            std::set<std::array<std::uint8_t, 16U>> guids;
            std::set<std::uint64_t> luids;
            std::set<std::uint32_t> indices;
            for (const auto& row : *rows) {
                if (!validIdentity(row) || !guids.insert(row.guid).second ||
                    !luids.insert(row.luid).second || !indices.insert(row.ifIndex).second) return false;
                if (row.guid == guid) expected = row;
            }
            return true;
        };
        if (conversion.status == NO_ERROR) {
            if (conversion.luid == 0U) return {};
            const auto observed = api.interfaceForLuid(conversion.luid);
            if (observed) {
                if (!validIdentity(*observed) || observed->guid != guid || observed->luid != conversion.luid) return {};
                return {.reliable = true, .interfaceLuid = conversion.luid};
            }
            // The conversion and row read are separate native observations.
            // Retirement can remove the row after a successful conversion.
            // Never turn that failed read into absence: require the same full,
            // validated snapshot used for a conversion that found no interface.
            if (!readSnapshot()) return {};
        } else {
            // Windows may return ERROR_INVALID_PARAMETER for a syntactically
            // valid GUID with no current interface. It does not prove absence.
            if (conversion.status != ERROR_INVALID_PARAMETER && conversion.status != ERROR_NOT_FOUND &&
                conversion.status != ERROR_FILE_NOT_FOUND) return {};
            if (!readSnapshot()) return {};
        }
        if (!expected) return {.reliable = true};
        const auto luid = expected->luid;
        const auto observed = api.interfaceForLuid(luid);
        if (!observed || !validIdentity(*observed) || observed->guid != guid || observed->luid != luid ||
            (expected && observed->ifIndex != expected->ifIndex)) return {};
        return {.reliable = true, .interfaceLuid = luid};
    } catch (...) { return {}; }
}
WindowsInterfaceLookupResult windowsLookupInterfaceGuid(
    const std::array<std::uint8_t, 16U>& guid) noexcept
{
    WindowsSystemInterfaceLookupNativeApi api;
    return windowsLookupInterfaceGuid(guid, api);
}
} // namespace devour::agent
#endif
