#include "agent/windows/WindowsWintunCoexistence.h"
#ifdef _WIN32
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <setupapi.h>
#include <devguid.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <cwctype>
#include <optional>
#include <ranges>
#include <string>
#include <vector>
namespace devour::agent {
namespace {
bool equalInsensitive(const std::wstring_view left, const std::wstring_view right) noexcept
{
    return left.size() == right.size() && std::ranges::equal(left,right,[](const auto a,const auto b) {
        return std::towlower(a) == std::towlower(b);
    });
}
}

bool windowsWintunVersionAdmitted(const std::wstring_view version) noexcept
{
    std::array<std::uint32_t, 4U> parts{};
    std::size_t part = 0U;
    bool digit = false;
    for (const auto character : version) {
        if (character == L'.') {
            if (!digit || ++part >= parts.size()) return false;
            digit = false;
        } else if (character >= L'0' && character <= L'9') {
            const auto value = parts[part] * 10U + static_cast<std::uint32_t>(character - L'0');
            if (value > 65535U) return false;
            parts[part] = value;
            digit = true;
        } else return false;
    }
    // The pinned official wintun.dll 0.14.1 embeds the driver package
    // "DriverVer = 10/13/2021,0.14.0.0": compare with that driver version,
    // never with the DLL release. Requiring 0.14.1 refused the very driver
    // Devour ships and left Hysteria2/Xray/AWG unusable next to other VPNs.
    return digit && part >= 2U && parts >= std::array<std::uint32_t, 4U>{0U,14U,0U,0U};
}

bool windowsWintunDriverCompatible() noexcept
{
    try {
        const auto set = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, nullptr, nullptr, DIGCF_PRESENT);
        if (set == INVALID_HANDLE_VALUE) return false;
        struct FreeDevices { HDEVINFO set; ~FreeDevices() { SetupDiDestroyDeviceInfoList(set); } } devices{set};
        const auto readProperty = [set](SP_DEVINFO_DATA& device, const DWORD property) -> std::optional<std::wstring> {
            std::array<wchar_t,1024U> value{};
            DWORD type = 0U, bytes = 0U;
            if (!SetupDiGetDeviceRegistryPropertyW(set, &device, property, &type,
                reinterpret_cast<PBYTE>(value.data()), static_cast<DWORD>(sizeof(value)), &bytes) ||
                type != REG_SZ || bytes < sizeof(wchar_t) || bytes >= sizeof(value) ||
                bytes % sizeof(wchar_t) || value[bytes/sizeof(wchar_t)-1U] != L'\0') return std::nullopt;
            return std::wstring(value.data());
        };
        std::vector<std::array<std::uint8_t,16U>> owned;
        for (const auto name : {WindowsAmneziaWireGuardServiceName, WindowsAmneziaWireGuardReserveServiceName}) {
            const auto guid = windowsAmneziaWireGuardAdapterGuid(name);
            if (!guid) return false;
            owned.push_back(*guid);
        }
        for (const auto engine : {ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality})
            for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve})
                owned.push_back(windowsUserspaceSlotIdentity(engine,slot).adapterGuid);
        const auto registryString = [](const HKEY key, const wchar_t* name) -> std::optional<std::wstring> {
            std::array<wchar_t,1024U> value{};
            DWORD bytes = static_cast<DWORD>(sizeof(value));
            if (RegGetValueW(key, nullptr, name, RRF_RT_REG_SZ, nullptr, value.data(), &bytes) != ERROR_SUCCESS ||
                bytes < sizeof(wchar_t) || bytes >= sizeof(value) || bytes % sizeof(wchar_t) ||
                value[bytes/sizeof(wchar_t)-1U] != L'\0') return std::nullopt;
            return std::wstring(value.data());
        };
        for (DWORD index = 0U; index < 65536U; ++index) {
            SP_DEVINFO_DATA device{}; device.cbSize = sizeof(device);
            if (!SetupDiEnumDeviceInfo(set,index,&device)) return GetLastError() == ERROR_NO_MORE_ITEMS;
            SetLastError(ERROR_SUCCESS);
            const auto service = readProperty(device,SPDRP_SERVICE);
            if (!service) {
                const auto error = GetLastError();
                if (error == ERROR_INVALID_DATA || error == ERROR_FILE_NOT_FOUND) continue;
                return false;
            }
            if (!equalInsensitive(*service,L"Wintun")) continue;
            const auto driver = readProperty(device,SPDRP_DRIVER);
            if (!driver || driver->size() != 43U ||
                !equalInsensitive(std::wstring_view(*driver).substr(0U,38U),L"{4D36E972-E325-11CE-BFC1-08002BE10318}") ||
                (*driver)[38U] != L'\\' ||
                !std::ranges::all_of(std::wstring_view(*driver).substr(39U),[](const auto c) { return c >= L'0' && c <= L'9'; })) return false;
            const auto path = std::wstring(L"SYSTEM\\CurrentControlSet\\Control\\Class\\") + *driver;
            HKEY rawKey = nullptr;
            if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,path.c_str(),0U,KEY_QUERY_VALUE|KEY_WOW64_64KEY,&rawKey) != ERROR_SUCCESS) return false;
            struct CloseKey { HKEY key; ~CloseKey() { RegCloseKey(key); } } key{rawKey};
            const auto id = registryString(rawKey,L"NetCfgInstanceId");
            if (!id) return false;
            const bool ourAdapter = std::ranges::any_of(owned,[&](const auto& bytes) {
                GUID guid{}; std::memcpy(&guid,bytes.data(),sizeof(guid));
                std::array<wchar_t,40U> text{};
                return StringFromGUID2(guid,text.data(),static_cast<int>(text.size())) == 39 &&
                    (equalInsensitive(*id,std::wstring_view(text.data(),38U)) ||
                     equalInsensitive(*id,std::wstring_view(text.data()+1U,36U)));
            });
            if (ourAdapter) continue;
            const auto version = registryString(rawKey,L"DriverVersion");
            if (!version || !windowsWintunVersionAdmitted(*version)) return false;
        }
        return false;
    } catch (...) { return false; }
}

} // namespace devour::agent
#endif
