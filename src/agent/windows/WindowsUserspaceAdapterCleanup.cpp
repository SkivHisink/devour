#include "agent/windows/WindowsUserspaceAdapterCleanup.h"

#ifdef _WIN32

#include "agent/windows/WindowsInterfaceLookup.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <netioapi.h>
#include <ipifcons.h>
#include <setupapi.h>
#include <devguid.h>
#include <cfgmgr32.h>
#include <cfg.h>
#include <tlhelp32.h>
#include <aclapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <knownfolders.h>

#include <array>
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

class Handle final {
public:
    explicit Handle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~Handle() { if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
    void reset() noexcept {
        if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
        value_ = nullptr;
    }
private:
    HANDLE value_{nullptr};
};

class DeviceSet final {
public:
    DeviceSet() noexcept : value_(SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, nullptr)) {}
    ~DeviceSet() { if (valid()) SetupDiDestroyDeviceInfoList(value_); }
    [[nodiscard]] bool valid() const noexcept { return value_ != INVALID_HANDLE_VALUE; }
    [[nodiscard]] HDEVINFO get() const noexcept { return value_; }
private:
    HDEVINFO value_{INVALID_HANDLE_VALUE};
};

class RegistryKey final {
public:
    explicit RegistryKey(HKEY value) noexcept : value_(value) {}
    ~RegistryKey() { if (value_ && value_ != INVALID_HANDLE_VALUE) RegCloseKey(value_); }
    [[nodiscard]] bool valid() const noexcept { return value_ && value_ != INVALID_HANDLE_VALUE; }
    [[nodiscard]] HKEY get() const noexcept { return value_; }
private:
    HKEY value_{nullptr};
};

bool equalOrdinal(const std::wstring_view left, const std::wstring_view right) noexcept
{
    return left.size() == right.size() && left.size() < 1024U &&
        CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
            right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
}

std::wstring guidText(const WindowsUserspaceSlotIdentity& slot)
{
    GUID guid{};
    std::memcpy(&guid, slot.adapterGuid.data(), sizeof(guid));
    std::array<wchar_t, 39U> text{};
    if (StringFromGUID2(guid, text.data(), static_cast<int>(text.size())) != 39) return {};
    return text.data();
}

std::optional<std::wstring> registryString(const HKEY key, const wchar_t* name, DWORD& error)
{
    std::array<wchar_t, 256U> value{};
    DWORD type = 0U;
    DWORD bytes = static_cast<DWORD>(sizeof(value));
    error = static_cast<DWORD>(RegQueryValueExW(key, name, nullptr, &type,
            reinterpret_cast<BYTE*>(value.data()), &bytes));
    if (error != ERROR_SUCCESS) return std::nullopt;
    if (type != REG_SZ || bytes < sizeof(wchar_t) || bytes > sizeof(value) ||
        bytes % sizeof(wchar_t) != 0U) {
        error = ERROR_INVALID_DATA;
        return std::nullopt;
    }
    const auto characters = bytes / sizeof(wchar_t);
    if (value[characters - 1U] != L'\0') { error = ERROR_INVALID_DATA; return std::nullopt; }
    const std::wstring result(value.data(), characters - 1U);
    if (result.find(L'\0') != std::wstring::npos) { error = ERROR_INVALID_DATA; return std::nullopt; }
    return result;
}

unsigned slotOrdinal(const WindowsUserspaceSlotIdentity& slot) noexcept
{
    if (!isValidWindowsUserspaceSlotIdentity(slot)) return 0U;
    for (unsigned ordinal = 1U; ordinal <= 4U; ++ordinal) {
        const auto* fixed = windowsUserspaceAdapterCleanupSlot(ordinal);
        if (fixed && fixed->engine == slot.engine && fixed->slot == slot.slot &&
            fixed->adapterGuid == slot.adapterGuid) return ordinal;
    }
    return 0U;
}

constexpr DWORD RetirementMutexAccess = SYNCHRONIZE | MUTEX_MODIFY_STATE | READ_CONTROL;

std::wstring retirementMutexName(const WindowsUserspaceSlotIdentity& slot)
{
    const auto ordinal = slotOrdinal(slot);
    return ordinal ? L"Global\\DevourUserspaceRetirement-v1-" + std::to_wstring(ordinal) : std::wstring{};
}

bool privateRetirementMutex(const HANDLE mutex) noexcept
{
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(mutex, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &dacl, nullptr, &descriptor) != ERROR_SUCCESS || !descriptor) return false;
    struct DescriptorCleanup { PSECURITY_DESCRIPTOR value; ~DescriptorCleanup() { LocalFree(value); } } cleanup{descriptor};
    alignas(SID) std::array<std::byte, SECURITY_MAX_SID_SIZE> systemBytes{}, adminBytes{};
    DWORD systemSize = static_cast<DWORD>(systemBytes.size()), adminSize = static_cast<DWORD>(adminBytes.size());
    PSID system = systemBytes.data(), admin = adminBytes.data();
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &systemSize) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &adminSize) ||
        !owner || (!EqualSid(owner, system) && !EqualSid(owner, admin)) || !dacl || !IsValidAcl(dacl) ||
        dacl->AceCount != 2U) return false;
    SECURITY_DESCRIPTOR_CONTROL control = 0U;
    DWORD revision = 0U;
    if (!GetSecurityDescriptorControl(descriptor, &control, &revision) || (control & SE_DACL_PROTECTED) == 0U) return false;
    bool sawSystem = false, sawAdmin = false;
    for (DWORD i = 0U; i < dacl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(dacl, i, &raw)) return false;
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        constexpr auto sidOffset = static_cast<DWORD>(offsetof(ACCESS_ALLOWED_ACE, SidStart));
        const auto aceBytes = static_cast<DWORD>(ace->Header.AceSize);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags != 0U ||
            aceBytes < sidOffset + 8U ||
            ace->Mask != RetirementMutexAccess) return false;
        PSID sid = const_cast<DWORD*>(&ace->SidStart);
        const auto* nativeSid = static_cast<const SID*>(sid);
        if (nativeSid->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES ||
            aceBytes < sidOffset +
                GetSidLengthRequired(nativeSid->SubAuthorityCount) || !IsValidSid(sid)) return false;
        if (EqualSid(sid, system) && !sawSystem) sawSystem = true;
        else if (EqualSid(sid, admin) && !sawAdmin) sawAdmin = true;
        else return false;
    }
    return sawSystem && sawAdmin;
}

class RetirementMutex final {
public:
    explicit RetirementMutex(const WindowsUserspaceSlotIdentity& slot)
        : RetirementMutex(retirementMutexName(slot), 0U) {}
    explicit RetirementMutex(const std::wstring& name, const DWORD waitMilliseconds)
    {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (name.empty() || !ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:SYG:SYD:P(A;;0x00120001;;;SY)(A;;0x00120001;;;BA)",
                SDDL_REVISION_1, &descriptor, nullptr)) return;
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        SetLastError(ERROR_SUCCESS);
        value_ = CreateMutexExW(&security, name.c_str(), CREATE_MUTEX_INITIAL_OWNER, RetirementMutexAccess);
        const auto createdError = GetLastError();
        LocalFree(descriptor);
        if (!value_) { error_ = createdError; return; }
        owned_ = createdError != ERROR_ALREADY_EXISTS;
        if (!privateRetirementMutex(value_)) { error_ = ERROR_ACCESS_DENIED; return; }
        if (owned_) { error_ = ERROR_SUCCESS; return; }
        const auto wait = WaitForSingleObject(value_, waitMilliseconds);
        owned_ = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
        // An abandoned owner is not proof that its PnP operation completed.
        // This attempt only records debt; a later fresh capture may recover it.
        if (wait == WAIT_OBJECT_0) error_ = ERROR_SUCCESS;
        else if (wait == WAIT_TIMEOUT || wait == WAIT_ABANDONED) error_ = ERROR_BUSY;
        else error_ = GetLastError();
    }
    ~RetirementMutex() {
        if (owned_) ReleaseMutex(value_);
        if (value_) CloseHandle(value_);
    }
    RetirementMutex(const RetirementMutex&) = delete;
    RetirementMutex& operator=(const RetirementMutex&) = delete;
    [[nodiscard]] bool acquired() const noexcept { return owned_ && error_ == ERROR_SUCCESS; }
    [[nodiscard]] DWORD error() const noexcept { return error_; }
private:
    HANDLE value_{nullptr};
    bool owned_{false};
    DWORD error_{ERROR_INVALID_DATA};
};

constexpr auto MutationMutexName = L"Global\\DevourNetworkAdapterMutation-v1";

// Wintun's real shared device-installation mutex lives in its SYSTEM private
// namespace, not Global\\Wintun. Match upstream namespace.c's boundary and
// names so a child Create/Close and our exact DIF_REMOVE cannot overlap.
class WintunNamespace final {
public:
    WintunNamespace() {
        alignas(SID) std::array<std::byte, SECURITY_MAX_SID_SIZE> bytes{};
        DWORD size = static_cast<DWORD>(bytes.size());
        if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, bytes.data(), &size)) return;
        boundary_ = CreateBoundaryDescriptorW(L"Wintun", 0U);
        if (!boundary_ || !AddSIDToBoundaryDescriptor(&boundary_, bytes.data())) return;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)",
                SDDL_REVISION_1, &descriptor, nullptr)) return;
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        for (unsigned attempt = 0U; attempt < 3U && !namespace_; ++attempt) {
            namespace_ = CreatePrivateNamespaceW(&security, boundary_, L"Wintun");
            if (namespace_) break;
            if (GetLastError() != ERROR_ALREADY_EXISTS) break;
            namespace_ = OpenPrivateNamespaceW(boundary_, L"Wintun");
            if (!namespace_ && GetLastError() != ERROR_PATH_NOT_FOUND) break;
        }
        LocalFree(descriptor);
    }
    ~WintunNamespace() {
        if (namespace_) ClosePrivateNamespace(namespace_, 0U);
        if (boundary_) DeleteBoundaryDescriptor(boundary_);
    }
    [[nodiscard]] bool valid() const noexcept { return namespace_ != nullptr; }
private:
    HANDLE boundary_{nullptr}, namespace_{nullptr};
};

class WintunDeviceMutationGuard final {
public:
    WintunDeviceMutationGuard() {
        static WintunNamespace sharedNamespace;
        if (!sharedNamespace.valid()) return;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NWNRNX;;;HI)",
                SDDL_REVISION_1, &descriptor, nullptr)) return;
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        mutex_ = CreateMutexW(&security, FALSE, L"Wintun\\Wintun-Device-Installation-Mutex");
        LocalFree(descriptor);
        if (!mutex_) return;
        const auto wait = WaitForSingleObject(mutex_, 2000U);
        owned_ = wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED;
        // An abandoned PnP owner is debt, not proof of quiescence. A fresh
        // helper may retry later after re-observing the complete exact node.
        acquired_ = wait == WAIT_OBJECT_0;
    }
    ~WintunDeviceMutationGuard() {
        if (owned_) ReleaseMutex(mutex_);
        if (mutex_) CloseHandle(mutex_);
    }
    [[nodiscard]] bool acquired() const noexcept { return acquired_; }
private:
    HANDLE mutex_{nullptr};
    bool owned_{false}, acquired_{false};
};

// For an unreadable foreign image do not infer ownership from a basename.
// Opening our exact installed executable for writing is a read-only in-use
// check: a loaded image refuses the access; no bytes or metadata are written.
std::optional<bool> exactEngineImageInUse(const std::wstring& path)
{
    Handle file(CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() != INVALID_HANDLE_VALUE) return false;
    const auto error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return false;
    if (error == ERROR_SHARING_VIOLATION) return true;
    return std::nullopt;
}

bool noUserspaceEngineProcess(const WindowsUserspaceSlotIdentity& slot)
{
    const auto targetOrdinal = slotOrdinal(slot);
    const auto running = windowsUserspaceSlotProcessRunning(slot);
    if (!running || *running) return false;
    PWSTR rawProgramData = nullptr;
    const auto folder = SHGetKnownFolderPath(FOLDERID_ProgramData, KF_FLAG_DEFAULT, nullptr, &rawProgramData);
    struct FolderOwner { PWSTR value; ~FolderOwner() { CoTaskMemFree(value); } } owner{rawProgramData};
    if (FAILED(folder) || !rawProgramData) return false;
    const auto root = std::filesystem::path(rawProgramData) / L"DevourAgent\\engines";
    const auto hysteria = (root / L"hysteria2\\hysteria.exe").native();
    const auto xray = (root / L"xray\\xray.exe").native();
    const auto& expectedImage = slot.engine == ProtocolEngineKind::Hysteria2 ? hysteria : xray;
    const auto expectedName = slot.engine == ProtocolEngineKind::Hysteria2 ? L"hysteria.exe" : L"xray.exe";
    Handle snapshot(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0U));
    if (snapshot.get() == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot.get(), &entry)) return false;
    do {
        if (equalOrdinal(entry.szExeFile, expectedName)) {
            const auto processSlot = windowsUserspaceProcessSlot(entry.th32ProcessID);
            if (!processSlot || *processSlot == targetOrdinal) return false;
            if (windowsUserspaceProcessSlotIndependent(slot, processSlot)) continue;
            Handle process(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, entry.th32ProcessID));
            if (!process.get()) {
                // A vanished snapshot PID is harmless. Unknown identities
                // remain observation debt rather than removal permission.
                if (GetLastError() == ERROR_INVALID_PARAMETER) continue;
                const auto inUse = exactEngineImageInUse(expectedImage);
                if (inUse && !*inUse) continue;
                return false;
            }
            std::array<wchar_t, 32768U> image{};
            DWORD characters = static_cast<DWORD>(image.size());
            if (!QueryFullProcessImageNameW(process.get(), 0U, image.data(), &characters)) {
                const auto inUse = exactEngineImageInUse(expectedImage);
                if (inUse && !*inUse) continue;
                return false;
            }
            if (!windowsUserspaceEngineImageMatches(std::wstring_view(image.data(), characters), expectedImage, expectedImage)) continue;
            FILETIME created{}, exited{}, kernel{}, user{};
            if (GetProcessId(process.get()) != entry.th32ProcessID ||
                !GetProcessTimes(process.get(), &created, &exited, &kernel, &user) ||
                (created.dwHighDateTime == 0U && created.dwLowDateTime == 0U) ||
                WaitForSingleObject(process.get(), 0U) != WAIT_OBJECT_0) return false;
        }
    } while (Process32NextW(snapshot.get(), &entry));
    return GetLastError() == ERROR_NO_MORE_FILES;
}

// Read-only cooperation with the Windows WireGuard service transition. Never
// stop, configure or wait on a foreign service handle; the helper simply
// postpones its own PnP operation while the peer creates/closes an adapter.
std::optional<bool> wireGuardTunnelServicesIdle()
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::NativeScmInventory);
    const auto manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ENUMERATE_SERVICE);
    if (!manager) return false; // A transient SCM read is busy under the existing short retry budget.
    struct ManagerOwner { SC_HANDLE value; ~ManagerOwner() { CloseServiceHandle(value); } } owner{manager};
    DWORD needed = 0U, count = 0U, resume = 0U;
    if (EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32,
            SERVICE_STATE_ALL, nullptr, 0U, &needed, &count, &resume, nullptr)) return true;
    if (GetLastError() != ERROR_MORE_DATA || needed == 0U || needed > 1024U * 1024U) return false;
    std::vector<std::byte> bytes(needed);
    resume = 0U;
    if (!EnumServicesStatusExW(manager, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
            reinterpret_cast<BYTE*>(bytes.data()), static_cast<DWORD>(bytes.size()),
            &needed, &count, &resume, nullptr)) return false;
    const auto* services = reinterpret_cast<const ENUM_SERVICE_STATUS_PROCESSW*>(bytes.data());
    constexpr std::wstring_view prefix = L"WireGuardTunnel$";
    for (DWORD index = 0U; index < count; ++index) {
        const std::wstring_view name(services[index].lpServiceName);
        const auto state = services[index].ServiceStatusProcess.dwCurrentState;
        if (name.size() > prefix.size() && equalOrdinal(name.substr(0U, prefix.size()), prefix) &&
            (state == SERVICE_START_PENDING || state == SERVICE_STOP_PENDING)) return false;
    }
    return true;
}

// NET driver instance keys have four-digit names. Enumerate a bounded complete
// class snapshot; query only the public adapter GUID value, never arbitrary
// registry content. An inaccessible or malformed instance is not absence.
std::optional<bool> driverBindingAbsent(const WindowsUserspaceSlotIdentity& slot, DWORD& error,
    WindowsUserspaceAdapterCleanupEvidence& evidence)
{
    error = ERROR_SUCCESS;
    HKEY rawClass = nullptr;
    const auto opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}",
        0U, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_WOW64_64KEY, &rawClass);
    if (opened != ERROR_SUCCESS) { error = static_cast<DWORD>(opened); return std::nullopt; }
    RegistryKey netClass(rawClass);
    const auto text = guidText(slot);
    bool found = false;
    for (DWORD index = 0U; index < 4096U; ++index) {
        std::array<wchar_t, 256U> name{};
        DWORD characters = static_cast<DWORD>(name.size());
        const auto enumerated = RegEnumKeyExW(netClass.get(), index, name.data(), &characters,
            nullptr, nullptr, nullptr, nullptr);
        if (enumerated == ERROR_NO_MORE_ITEMS) return !found;
        if (enumerated != ERROR_SUCCESS) { error = static_cast<DWORD>(enumerated); return std::nullopt; }
        if (characters != 4U || !std::all_of(name.begin(), name.begin() + 4U,
                [](const wchar_t character) { return character >= L'0' && character <= L'9'; })) continue;
        HKEY rawInstance = nullptr;
        const auto instanceOpened = RegOpenKeyExW(netClass.get(), name.data(), 0U,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY, &rawInstance);
        if (instanceOpened != ERROR_SUCCESS) { error = static_cast<DWORD>(instanceOpened); return std::nullopt; }
        RegistryKey instance(rawInstance);
        DWORD queryError = 0U;
        const auto network = registryString(instance.get(), L"NetCfgInstanceId", queryError);
        if (!network) {
            if (queryError == ERROR_FILE_NOT_FOUND) continue;
            error = queryError;
            return std::nullopt;
        }
        if (equalOrdinal(*network, text) ||
            (network->size() == 36U && text.size() == 38U &&
                equalOrdinal(*network, std::wstring_view(text).substr(1U, 36U)))) {
            if (found) { error = ERROR_DUP_NAME; return std::nullopt; }
            const auto component = registryString(instance.get(), L"ComponentId", queryError);
            if (!component) { error = queryError; return std::nullopt; }
            const auto matching = registryString(instance.get(), L"MatchingDeviceId", queryError);
            if (!matching) { error = queryError; return std::nullopt; }
            const auto deviceInstance = registryString(instance.get(), L"DeviceInstanceID", queryError);
            if (!deviceInstance) { error = queryError; return std::nullopt; }
            evidence.deviceInstanceId = *deviceInstance;
            evidence.netCfgInstanceId = text;
            evidence.componentId = *component;
            evidence.matchingDeviceId = *matching;
            evidence.netDeviceClass = true;
            found = true;
        }
    }
    error = ERROR_BUFFER_OVERFLOW;
    return std::nullopt;
}

bool fixedInterfaceEvidence(const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept
{
    return evidence.interfaceObservationReliable && evidence.interfacePresent &&
        evidence.interfaceGuid == slot.adapterGuid && evidence.interfaceLuid != 0U &&
        evidence.interfaceIndex != 0U && evidence.interfaceType == IF_TYPE_PROP_VIRTUAL &&
        !evidence.hardwareInterface && !evidence.filterInterface;
}

bool fixedDeviceBindingEvidence(const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence)
{
    const auto text = guidText(slot);
    return !text.empty() && evidence.devnodeStatusReliable && !evidence.devnodeAbsent &&
        windowsUserspaceDevnodePresence(CR_SUCCESS, evidence.devnodeStatus, evidence.devnodeProblem) ==
            WindowsUserspaceDevnodePresence::Present &&
        evidence.netDeviceClass && evidence.childObservationReliable && evidence.noChildren &&
        equalOrdinal(evidence.deviceInstanceId, std::wstring(L"SWD\\WINTUN\\") + text) &&
        equalOrdinal(evidence.netCfgInstanceId, text) && equalOrdinal(evidence.componentId, L"Wintun") &&
        equalOrdinal(evidence.matchingDeviceId, L"Wintun");
}

struct NativeDevnodeStatus {
    CONFIGRET returned{CR_FAILURE};
    ULONG status{0U};
    ULONG problem{0U};
    [[nodiscard]] WindowsUserspaceDevnodePresence presence() const noexcept {
        return windowsUserspaceDevnodePresence(returned, status, problem);
    }
};

NativeDevnodeStatus readDevnodeStatus(const std::wstring& instance, const SP_DEVINFO_DATA* opened = nullptr)
{
    NativeDevnodeStatus result;
    DEVINST devnode = 0U;
    if (opened) devnode = opened->DevInst;
    else {
        auto mutableInstance = instance;
        result.returned = CM_Locate_DevNodeW(&devnode, mutableInstance.data(), CM_LOCATE_DEVNODE_NORMAL);
        if (result.returned != CR_SUCCESS) return result;
    }
    result.returned = CM_Get_DevNode_Status(&result.status, &result.problem, devnode, 0U);
    return result;
}

WindowsUserspaceAdapterCleanupResult pendingInstallEvents(const std::uint32_t stage)
{
    DWORD error = ERROR_BUSY;
    const auto ready = detail::waitForWindowsNetworkAdapterReadiness([&]() -> std::optional<bool> {
        const auto serviceIdle = wireGuardTunnelServicesIdle();
        if (!serviceIdle) { error = ERROR_INVALID_DATA; return std::nullopt; }
        if (!*serviceIdle) return false;
        const auto wait = CM_WaitNoPendingInstallEvents(0U);
        if (wait == WAIT_FAILED) { error = GetLastError(); return std::nullopt; }
        return wait == WAIT_OBJECT_0;
    }, [] { return std::chrono::steady_clock::now(); },
    [](const auto pause) { std::this_thread::sleep_for(pause); }, std::chrono::seconds(2));
    return {.state = ready ? WindowsUserspaceAdapterCleanupState::Eligible :
        error == ERROR_BUSY ? WindowsUserspaceAdapterCleanupState::PendingRemoval :
            WindowsUserspaceAdapterCleanupState::NativeFailure,
        .stage = ready ? 0U : stage, .win32Error = ready ? ERROR_SUCCESS : error};
}

WindowsUserspaceAdapterCleanupResult capture(
    const WindowsUserspaceSlotIdentity& slot, const HDEVINFO set,
    SP_DEVINFO_DATA& device, WindowsUserspaceAdapterCleanupEvidence& evidence)
{
    using State = WindowsUserspaceAdapterCleanupState;
    if (!slotOrdinal(slot)) return {.state = State::Refused, .stage = 1U};
    const auto text = guidText(slot);
    if (text.empty()) return {.state = State::Refused, .stage = 1U};
    const auto phantomBindingResult = [&]() {
        const bool processFree = noUserspaceEngineProcess(slot);
        std::uint32_t flags = 1U;
        const auto mark = [&](const unsigned bit, const bool value) { if (value) flags |= 1U << bit; };
        mark(1U, evidence.netDeviceClass);
        mark(2U, equalOrdinal(evidence.deviceInstanceId, std::wstring(L"SWD\\WINTUN\\") + text));
        mark(3U, equalOrdinal(evidence.netCfgInstanceId, text));
        mark(4U, equalOrdinal(evidence.componentId, L"Wintun"));
        mark(5U, equalOrdinal(evidence.matchingDeviceId, L"Wintun"));
        mark(6U, evidence.devnodeAbsenceReliable);
        mark(7U, evidence.devnodeAbsent);
        mark(8U, evidence.driverBindingAbsenceReliable);
        mark(9U, !evidence.driverBindingAbsent);
        mark(10U, evidence.interfaceObservationReliable);
        mark(11U, !evidence.interfacePresent);
        mark(12U, fixedInterfaceEvidence(slot, evidence));
        mark(13U, evidence.operStatus == IfOperStatusDown);
        mark(14U, evidence.mediaConnectState != MediaConnectStateConnected);
        mark(15U, evidence.registeredPhantomDevice);
        mark(16U, evidence.childObservationReliable);
        mark(17U, evidence.noChildren);
        mark(18U, processFree);
        return WindowsUserspaceAdapterCleanupResult{
            .state = windowsUserspaceAdapterPhantomBindingDebtEvidence(slot, evidence) && processFree
                ? State::PendingRemoval : State::Refused,
            .stage = 27U, .win32Error = ERROR_BUSY,
            .interfaceLuid = evidence.interfacePresent ? evidence.interfaceLuid : 0U,
            .evidenceFlags = flags, .interfaceType = evidence.interfaceType, .operStatus = evidence.operStatus,
            .mediaConnectState = evidence.mediaConnectState, .interfacePresent = evidence.interfacePresent,
            .processFree = processFree};
    };
    const auto lookup = windowsLookupInterfaceGuid(slot.adapterGuid);
    if (!lookup.reliable) return {.state = State::NativeFailure, .stage = 2U};
    evidence.interfaceObservationReliable = true;
    evidence.interfacePresent = lookup.interfaceLuid.has_value();
    if (lookup.interfaceLuid) {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid.Value = *lookup.interfaceLuid;
        const auto error = readWindowsInterfaceRow(&row);
        if (error != NO_ERROR) return {.state = State::NativeFailure, .stage = 3U,
            .win32Error = static_cast<std::uint32_t>(error)};
        std::memcpy(evidence.interfaceGuid.data(), &row.InterfaceGuid, sizeof(row.InterfaceGuid));
        evidence.interfaceLuid = row.InterfaceLuid.Value;
        evidence.interfaceIndex = row.InterfaceIndex;
        evidence.interfaceType = row.Type;
        evidence.operStatus = static_cast<std::uint32_t>(row.OperStatus);
        evidence.mediaConnectState = static_cast<std::uint32_t>(row.MediaConnectState);
        evidence.hardwareInterface = row.InterfaceAndOperStatusFlags.HardwareInterface != 0U;
        evidence.filterInterface = row.InterfaceAndOperStatusFlags.FilterInterface != 0U;
    }
    const auto expectedInstance = std::wstring(L"SWD\\WINTUN\\") + text;
    device = {};
    device.cbSize = sizeof(device);
    const bool opened = SetupDiOpenDeviceInfoW(set, expectedInstance.c_str(), nullptr, 0U, &device) != FALSE;
    if (!opened) {
        const auto error = GetLastError();
        const bool missing = error == ERROR_NO_SUCH_DEVINST || error == ERROR_NOT_FOUND ||
            error == ERROR_FILE_NOT_FOUND;
        if (!missing) return {.state = State::NativeFailure, .stage = 4U, .win32Error = error};
    }
    const auto node = readDevnodeStatus(expectedInstance, opened ? &device : nullptr);
    const auto presence = node.presence();
    evidence.devnodeStatusReliable = node.returned == CR_SUCCESS;
    evidence.devnodeStatus = node.status;
    evidence.devnodeProblem = node.problem;
    if (presence == WindowsUserspaceDevnodePresence::PendingRemoval) {
        return {.state = State::PendingRemoval, .stage = 25U,
            .win32Error = ERROR_SUCCESS_REBOOT_REQUIRED, .interfaceLuid = evidence.interfaceLuid};
    }
    if (presence == WindowsUserspaceDevnodePresence::Unavailable) {
        return {.state = State::NativeFailure, .stage = 26U,
            .win32Error = CM_MapCrToWin32Err(node.returned, ERROR_GEN_FAILURE)};
    }
    if (presence == WindowsUserspaceDevnodePresence::Phantom) {
        evidence.devnodeAbsenceReliable = true;
        evidence.devnodeAbsent = true;
        DWORD bindingError = 0U;
        const auto bindingAbsent = driverBindingAbsent(slot, bindingError, evidence);
        if (!bindingAbsent) return {.state = State::NativeFailure, .stage = 21U, .win32Error = bindingError};
        evidence.driverBindingAbsenceReliable = true;
        evidence.driverBindingAbsent = *bindingAbsent;
        if (!*bindingAbsent && opened && IsEqualGUID(device.ClassGuid, GUID_DEVCLASS_NET)) {
            // A phantom remains registered in SetupAPI even though it is not
            // in the live PnP tree. Prove its exact associated driver key,
            // never manufacture a devnode from an orphan class-registry key.
            std::array<wchar_t, MAX_DEVICE_ID_LEN> registeredInstance{};
            RegistryKey heldDriver(SetupDiOpenDevRegKey(set, &device, DICS_FLAG_GLOBAL, 0U, DIREG_DRV, KEY_QUERY_VALUE));
            DWORD queryError = ERROR_SUCCESS;
            const auto network = heldDriver.valid() ? registryString(heldDriver.get(), L"NetCfgInstanceId", queryError) : std::nullopt;
            const auto component = heldDriver.valid() ? registryString(heldDriver.get(), L"ComponentId", queryError) : std::nullopt;
            const auto matching = heldDriver.valid() ? registryString(heldDriver.get(), L"MatchingDeviceId", queryError) : std::nullopt;
            const auto registered = heldDriver.valid() ? registryString(heldDriver.get(), L"DeviceInstanceID", queryError) : std::nullopt;
            DEVINST child = 0U;
            const auto children = CM_Get_Child(&child, device.DevInst, 0U);
            evidence.childObservationReliable = children == CR_NO_SUCH_DEVNODE || children == CR_SUCCESS;
            evidence.noChildren = children == CR_NO_SUCH_DEVNODE;
            evidence.registeredPhantomDevice = network && component && matching && registered &&
                SetupDiGetDeviceInstanceIdW(set, &device, registeredInstance.data(),
                    static_cast<DWORD>(registeredInstance.size()), nullptr) &&
                equalOrdinal(registeredInstance.data(), expectedInstance) && equalOrdinal(*registered, expectedInstance) &&
                equalOrdinal(*network, text) && equalOrdinal(*component, L"Wintun") && equalOrdinal(*matching, L"Wintun");
        }
        // The registry scan is not a license to trust an earlier MIB row or
        // devnode snapshot. Recheck both after the complete absence proof.
        const auto second = readDevnodeStatus(expectedInstance);
        if (second.presence() != WindowsUserspaceDevnodePresence::Phantom) {
            return {.state = second.presence() == WindowsUserspaceDevnodePresence::Unavailable ?
                    State::NativeFailure : State::PendingRemoval,
                .stage = 22U, .win32Error = second.returned == CR_SUCCESS ? ERROR_BUSY :
                    CM_MapCrToWin32Err(second.returned, ERROR_GEN_FAILURE)};
        }
        const auto freshLookup = windowsLookupInterfaceGuid(slot.adapterGuid);
        if (!freshLookup.reliable) return {.state = State::NativeFailure, .stage = 23U};
        evidence.interfacePresent = freshLookup.interfaceLuid.has_value();
        if (!freshLookup.interfaceLuid) {
            if (*bindingAbsent) return {.state = State::Absent, .stage = 4U};
            // Busy only after positive fixed Wintun identity, phantom node,
            // absent interface AND no engine process. Unknown/foreign state
            // is still a refusal, not an optional-component exception.
            return phantomBindingResult();
        }
        MIB_IF_ROW2 fresh{};
        fresh.InterfaceLuid.Value = *freshLookup.interfaceLuid;
        const auto freshError = readWindowsInterfaceRow(&fresh);
        if (freshError != NO_ERROR) return {.state = State::NativeFailure, .stage = 23U,
            .win32Error = static_cast<std::uint32_t>(freshError)};
        std::memcpy(evidence.interfaceGuid.data(), &fresh.InterfaceGuid, sizeof(fresh.InterfaceGuid));
        evidence.interfaceLuid = fresh.InterfaceLuid.Value;
        evidence.interfaceIndex = fresh.InterfaceIndex;
        evidence.interfaceType = fresh.Type;
        evidence.operStatus = static_cast<std::uint32_t>(fresh.OperStatus);
        evidence.mediaConnectState = static_cast<std::uint32_t>(fresh.MediaConnectState);
        evidence.hardwareInterface = fresh.InterfaceAndOperStatusFlags.HardwareInterface != 0U;
        evidence.filterInterface = fresh.InterfaceAndOperStatusFlags.FilterInterface != 0U;
        // An inert MIB row remains observation debt. Only a separately proven
        // SetupAPI registration with absent/Down/NotPresent interface can
        // authorize scoped phantom removal; debt never grants fixed-GUID reuse.
        if (!*bindingAbsent) return phantomBindingResult();
        return {.state = windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, evidence)
                ? State::RetiredMibTombstone : State::Refused,
            .stage = 24U, .interfaceLuid = evidence.interfaceLuid};
    }
    if (!opened) return {.state = State::Refused, .stage = 28U};
    evidence.netDeviceClass = IsEqualGUID(device.ClassGuid, GUID_DEVCLASS_NET) != FALSE;
    std::array<wchar_t, MAX_DEVICE_ID_LEN> instance{};
    if (!SetupDiGetDeviceInstanceIdW(set, &device, instance.data(),
            static_cast<DWORD>(instance.size()), nullptr)) {
        return {.state = State::NativeFailure, .stage = 5U, .win32Error = GetLastError()};
    }
    evidence.deviceInstanceId = instance.data();
    RegistryKey key(SetupDiOpenDevRegKey(set, &device, DICS_FLAG_GLOBAL, 0U, DIREG_DRV, KEY_QUERY_VALUE));
    if (!key.valid()) return {.state = State::NativeFailure, .stage = 6U, .win32Error = GetLastError()};
    DWORD registryError = 0U;
    const auto network = registryString(key.get(), L"NetCfgInstanceId", registryError);
    if (!network) return {.state = State::Refused, .stage = 71U, .win32Error = registryError};
    const auto component = registryString(key.get(), L"ComponentId", registryError);
    if (!component) return {.state = State::Refused, .stage = 72U, .win32Error = registryError};
    const auto matching = registryString(key.get(), L"MatchingDeviceId", registryError);
    if (!matching) return {.state = State::Refused, .stage = 73U, .win32Error = registryError};
    evidence.netCfgInstanceId = *network;
    evidence.componentId = *component;
    evidence.matchingDeviceId = *matching;
    DEVINST child = 0U;
    const auto children = CM_Get_Child(&child, device.DevInst, 0U);
    evidence.childObservationReliable = children == CR_SUCCESS || children == CR_NO_SUCH_DEVNODE;
    evidence.noChildren = children == CR_NO_SUCH_DEVNODE;
    const auto finalNode = readDevnodeStatus(expectedInstance, &device);
    evidence.devnodeStatusReliable = finalNode.returned == CR_SUCCESS;
    evidence.devnodeStatus = finalNode.status;
    evidence.devnodeProblem = finalNode.problem;
    evidence.devnodeAbsent = finalNode.presence() == WindowsUserspaceDevnodePresence::Phantom;
    if (finalNode.presence() != WindowsUserspaceDevnodePresence::Present) {
        return {.state = finalNode.presence() == WindowsUserspaceDevnodePresence::Unavailable ?
                State::NativeFailure : State::PendingRemoval,
            .stage = 31U, .win32Error = finalNode.returned == CR_SUCCESS ? ERROR_BUSY :
                CM_MapCrToWin32Err(finalNode.returned, ERROR_GEN_FAILURE)};
    }
    return {.state = windowsUserspaceAdapterCleanupEvidenceEligible(slot, evidence) ? State::Eligible : State::Refused,
        .stage = 8U, .interfaceLuid = evidence.interfaceLuid};
}

// A fallback table is shared only within one ordered IP observation epoch.
// Both successful and failed captures are retained for that epoch, so a later
// slot cannot turn a partial/failed inventory into positive absence.
class CleanupInterfaceEpoch final : public IWindowsInterfaceLookupNativeApi {
public:
    explicit CleanupInterfaceEpoch(IWindowsInterfaceLookupNativeApi& native) : native_(native) {}
    WindowsInterfaceGuidConversion guidToLuid(const std::array<std::uint8_t, 16U>& guid) noexcept override {
        return native_.guidToLuid(guid);
    }
    std::optional<std::vector<WindowsInterfaceIdentity>> interfaces() noexcept override {
        try {
            if (!captured_) { captured_ = true; rows_ = native_.interfaces(); }
            return rows_;
        } catch (...) { return std::nullopt; }
    }
    std::optional<WindowsInterfaceIdentity> interfaceForLuid(const std::uint64_t luid) noexcept override {
        return native_.interfaceForLuid(luid);
    }
private:
    IWindowsInterfaceLookupNativeApi& native_;
    bool captured_{false};
    std::optional<std::vector<WindowsInterfaceIdentity>> rows_;
};

const wchar_t* cleanupPropertyName(const detail::WindowsUserspaceCleanupProperty property) noexcept
{
    using Property = detail::WindowsUserspaceCleanupProperty;
    switch (property) {
    case Property::NetCfgInstanceId: return L"NetCfgInstanceId";
    case Property::ComponentId: return L"ComponentId";
    case Property::MatchingDeviceId: return L"MatchingDeviceId";
    case Property::DeviceInstanceId: return L"DeviceInstanceID";
    }
    return L"";
}

WindowsInterfaceIdentity cleanupInterfaceIdentity(const MIB_IF_ROW2& row) noexcept
{
    WindowsInterfaceIdentity result{.luid = row.InterfaceLuid.Value, .ifIndex = row.InterfaceIndex};
    std::memcpy(result.guid.data(), &row.InterfaceGuid, sizeof(row.InterfaceGuid));
    return result;
}

class SystemCleanupBatchNativeApi final : public detail::IWindowsUserspaceCleanupBatchNativeApi {
public:
    WindowsInterfaceGuidConversion guidToLuid(const std::array<std::uint8_t, 16U>& value) noexcept override {
        GUID guid{};
        std::memcpy(&guid, value.data(), sizeof(guid));
        NET_LUID luid{};
        const auto error = ConvertInterfaceGuidToLuid(&guid, &luid);
        return {.status = static_cast<std::uint32_t>(error), .luid = luid.Value};
    }
    std::optional<std::vector<WindowsInterfaceIdentity>> interfaces() noexcept override {
        try {
            MIB_IF_TABLE2* table = nullptr;
            const auto error = readWindowsInterfaceTable(&table);
            struct Owner { MIB_IF_TABLE2* value; ~Owner() { if (value) FreeMibTable(value); } } owner{table};
            if (error != NO_ERROR || !table || table->NumEntries > MaximumWindowsInterfaceLookupRows) return std::nullopt;
            std::vector<WindowsInterfaceIdentity> result;
            result.reserve(table->NumEntries);
            for (ULONG i = 0U; i < table->NumEntries; ++i) result.push_back(cleanupInterfaceIdentity(table->Table[i]));
            return result;
        } catch (...) { return std::nullopt; }
    }
    std::optional<WindowsInterfaceIdentity> interfaceForLuid(const std::uint64_t luid) noexcept override {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid.Value = luid;
        if (readWindowsInterfaceRow(&row) != NO_ERROR) return std::nullopt;
        return cleanupInterfaceIdentity(row);
    }
    std::optional<bool> retirementInProgress(const unsigned ordinal) override {
        return windowsUserspaceAdapterRetirementInProgress(*windowsUserspaceAdapterCleanupSlot(ordinal));
    }
    std::uint32_t createDeviceSet() override {
        set_ = std::make_unique<DeviceSet>();
        return set_->valid() ? ERROR_SUCCESS : GetLastError();
    }
    std::optional<detail::WindowsUserspaceCleanupInterfaceRow> interfaceRow(
        const std::uint64_t luid, std::uint32_t& error) override {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid.Value = luid;
        error = readWindowsInterfaceRow(&row);
        if (error != NO_ERROR) return std::nullopt;
        return detail::WindowsUserspaceCleanupInterfaceRow{.identity = cleanupInterfaceIdentity(row),
            .type = row.Type, .operStatus = static_cast<std::uint32_t>(row.OperStatus),
            .mediaConnectState = static_cast<std::uint32_t>(row.MediaConnectState),
            .hardwareInterface = row.InterfaceAndOperStatusFlags.HardwareInterface != 0U,
            .filterInterface = row.InterfaceAndOperStatusFlags.FilterInterface != 0U};
    }
    detail::WindowsUserspaceCleanupDeviceOpen openDevice(const unsigned ordinal) override {
        auto& device = devices_[ordinal - 1U];
        device = {};
        device.cbSize = sizeof(device);
        const auto instance = expectedInstance(ordinal);
        const bool opened = SetupDiOpenDeviceInfoW(set_->get(), instance.c_str(), nullptr, 0U, &device) != FALSE;
        const auto error = opened ? ERROR_SUCCESS : GetLastError();
        return {.opened = opened, .netDeviceClass = opened && IsEqualGUID(device.ClassGuid, GUID_DEVCLASS_NET), .error = error};
    }
    detail::WindowsUserspaceCleanupDevnodeStatus devnodeStatus(const unsigned ordinal, const bool opened) override {
        const auto observed = readDevnodeStatus(expectedInstance(ordinal), opened ? &devices_[ordinal - 1U] : nullptr);
        return {.returned = observed.returned, .status = observed.status, .problem = observed.problem};
    }
    std::optional<std::wstring> deviceInstance(const unsigned ordinal, std::uint32_t& error) override {
        std::array<wchar_t, MAX_DEVICE_ID_LEN> instance{};
        if (!SetupDiGetDeviceInstanceIdW(set_->get(), &devices_[ordinal - 1U], instance.data(),
                static_cast<DWORD>(instance.size()), nullptr)) { error = GetLastError(); return std::nullopt; }
        error = ERROR_SUCCESS;
        return instance.data();
    }
    std::uint32_t openDeviceDriver(const unsigned ordinal) override {
        const auto raw = SetupDiOpenDevRegKey(set_->get(), &devices_[ordinal - 1U], DICS_FLAG_GLOBAL, 0U, DIREG_DRV, KEY_QUERY_VALUE);
        const auto error = raw && raw != INVALID_HANDLE_VALUE ? ERROR_SUCCESS : GetLastError();
        drivers_[ordinal - 1U] = std::make_unique<RegistryKey>(raw);
        return error;
    }
    std::optional<std::wstring> deviceProperty(const unsigned ordinal, const detail::WindowsUserspaceCleanupProperty property,
        std::uint32_t& error) override { return propertyValue(drivers_[ordinal - 1U].get(), property, error); }
    void closeDeviceDriver(const unsigned ordinal) override { drivers_[ordinal - 1U].reset(); }
    std::uint32_t children(const unsigned ordinal) override {
        DEVINST child = 0U;
        return CM_Get_Child(&child, devices_[ordinal - 1U].DevInst, 0U);
    }
    std::uint32_t openDriverClass() override {
        HKEY raw = nullptr;
        const auto error = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
            L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4D36E972-E325-11CE-BFC1-08002BE10318}",
            0U, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_WOW64_64KEY, &raw);
        driverClass_ = std::make_unique<RegistryKey>(raw);
        return static_cast<std::uint32_t>(error);
    }
    std::uint32_t driverClassEntry(const std::uint32_t index, std::wstring& name) override {
        std::array<wchar_t, 256U> buffer{};
        DWORD characters = static_cast<DWORD>(buffer.size());
        const auto error = RegEnumKeyExW(driverClass_->get(), index, buffer.data(), &characters, nullptr, nullptr, nullptr, nullptr);
        if (error == ERROR_SUCCESS) name.assign(buffer.data(), characters);
        return static_cast<std::uint32_t>(error);
    }
    std::uint32_t openDriverInstance(const std::wstring& name) override {
        HKEY raw = nullptr;
        const auto error = RegOpenKeyExW(driverClass_->get(), name.c_str(), 0U, KEY_QUERY_VALUE | KEY_WOW64_64KEY, &raw);
        driverInstance_ = std::make_unique<RegistryKey>(raw);
        return static_cast<std::uint32_t>(error);
    }
    std::optional<std::wstring> driverProperty(const detail::WindowsUserspaceCleanupProperty property,
        std::uint32_t& error) override { return propertyValue(driverInstance_.get(), property, error); }
    void closeDriverScan() override { driverInstance_.reset(); driverClass_.reset(); }
    bool processFree(const unsigned ordinal) override { return noUserspaceEngineProcess(*windowsUserspaceAdapterCleanupSlot(ordinal)); }
private:
    static std::wstring expectedInstance(const unsigned ordinal) {
        return std::wstring(L"SWD\\WINTUN\\") + guidText(*windowsUserspaceAdapterCleanupSlot(ordinal));
    }
    static std::optional<std::wstring> propertyValue(RegistryKey* key,
        const detail::WindowsUserspaceCleanupProperty property, std::uint32_t& error) {
        if (!key || !key->valid()) { error = ERROR_INVALID_HANDLE; return std::nullopt; }
        DWORD nativeError = ERROR_SUCCESS;
        auto value = registryString(key->get(), cleanupPropertyName(property), nativeError);
        error = nativeError;
        return value;
    }
    std::unique_ptr<DeviceSet> set_;
    std::array<SP_DEVINFO_DATA, 4U> devices_{};
    std::array<std::unique_ptr<RegistryKey>, 4U> drivers_;
    std::unique_ptr<RegistryKey> driverClass_, driverInstance_;
};

WindowsUserspaceAdapterCleanupResult removeExact(const WindowsUserspaceSlotIdentity& slot)
{
    using State = WindowsUserspaceAdapterCleanupState;
    DeviceSet set;
    if (!set.valid()) return {.state = State::NativeFailure, .stage = 9U, .win32Error = GetLastError()};
    SP_DEVINFO_DATA device{};
    WindowsUserspaceAdapterCleanupEvidence evidence;
    auto observed = capture(slot, set.get(), device, evidence);
    const auto removalEligible = [&](const WindowsUserspaceAdapterCleanupResult& result,
        const WindowsUserspaceAdapterCleanupEvidence& proof) {
        return result.state == State::Eligible ||
            (windowsUserspaceAdapterOwnedRetirementDebt(result) &&
             windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(slot, proof));
    };
    if (!removalEligible(observed, evidence)) return observed;
    const bool phantom = evidence.registeredPhantomDevice;
    SP_DEVINSTALL_PARAMS_W install{};
    install.cbSize = sizeof(install);
    if (!SetupDiGetDeviceInstallParamsW(set.get(), &device, &install)) {
        return {.state = State::NativeFailure, .stage = 10U, .win32Error = GetLastError()};
    }
    install.Flags |= DI_QUIETINSTALL;
    install.FlagsEx |= DI_FLAGSEX_NOUIONQUERYREMOVE;
    if (!SetupDiSetDeviceInstallParamsW(set.get(), &device, &install)) {
        return {.state = State::NativeFailure, .stage = 11U, .win32Error = GetLastError()};
    }
    SP_REMOVEDEVICE_PARAMS remove{};
    remove.ClassInstallHeader.cbSize = sizeof(SP_CLASSINSTALL_HEADER);
    remove.ClassInstallHeader.InstallFunction = DIF_REMOVE;
    remove.Scope = DI_REMOVEDEVICE_GLOBAL;
    if (!SetupDiSetClassInstallParamsW(set.get(), &device, &remove.ClassInstallHeader, sizeof(remove))) {
        return {.state = State::NativeFailure, .stage = 12U, .win32Error = GetLastError()};
    }
    // Reopen and recapture all identity/down/child proofs immediately before
    // DIF_REMOVE. An alias, friendly name or stale snapshot is never authority.
    WindowsUserspaceAdapterCleanupEvidence fresh;
    observed = capture(slot, set.get(), device, fresh);
    if (!removalEligible(observed, fresh) || fresh.registeredPhantomDevice != phantom) return observed;
    if (fresh.interfacePresent != evidence.interfacePresent ||
        (fresh.interfacePresent && (fresh.interfaceLuid != evidence.interfaceLuid ||
            fresh.interfaceIndex != evidence.interfaceIndex))) {
        return {.state = State::Refused, .stage = 13U};
    }
    if (!noUserspaceEngineProcess(slot)) return {.state = State::Refused, .stage = 20U, .win32Error = ERROR_BUSY};
    // Let an already active install/removal or peer tunnel transition finish
    // under one short helper-worker deadline before touching our exact node.
    const auto quiescent = pendingInstallEvents(29U);
    if (quiescent.state != State::Eligible) return quiescent;
    // The bounded idle wait may have allowed Windows/another owner to change
    // the node. Reacquire the complete fixed identity/down/child evidence,
    // then make the final zero-time peer/PnP observation before DIF_REMOVE.
    WindowsUserspaceAdapterCleanupEvidence afterWait;
    observed = capture(slot, set.get(), device, afterWait);
    if (!removalEligible(observed, afterWait) || afterWait.registeredPhantomDevice != phantom) return observed;
    if (afterWait.interfacePresent != fresh.interfacePresent ||
        (afterWait.interfacePresent && (afterWait.interfaceLuid != fresh.interfaceLuid ||
            afterWait.interfaceIndex != fresh.interfaceIndex)) || !noUserspaceEngineProcess(slot)) {
        return {.state = State::Refused, .stage = 13U, .win32Error = ERROR_BUSY};
    }
    const auto peerIdle = wireGuardTunnelServicesIdle();
    if (!peerIdle || !*peerIdle || CM_WaitNoPendingInstallEvents(0U) != WAIT_OBJECT_0)
        return {.state = State::PendingRemoval, .stage = 29U, .win32Error = ERROR_BUSY};
    if (!SetupDiCallClassInstaller(DIF_REMOVE, set.get(), &device)) {
        return {.state = State::NativeFailure, .stage = 14U, .win32Error = GetLastError()};
    }
    install = {};
    install.cbSize = sizeof(install);
    if (!SetupDiGetDeviceInstallParamsW(set.get(), &device, &install)) {
        const auto error = GetLastError();
        const auto after = inspectWindowsUserspaceAdapterCleanup(slot);
        if (after.retired()) {
            const auto idle = pendingInstallEvents(30U);
            return idle.state == State::Eligible ? after : idle;
        }
        return {.state = State::NativeFailure, .stage = 15U, .win32Error = error};
    }
    if ((install.Flags & (DI_NEEDREBOOT | DI_NEEDRESTART)) != 0U) {
        return {.state = State::PendingRemoval, .stage = 16U, .win32Error = ERROR_SUCCESS_REBOOT_REQUIRED};
    }
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    do {
        observed = inspectWindowsUserspaceAdapterCleanup(slot);
        if (observed.retired()) {
            const auto idle = pendingInstallEvents(30U);
            return idle.state == State::Eligible ? observed : idle;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    } while (std::chrono::steady_clock::now() < deadline);
    return {.state = State::PendingRemoval, .stage = 17U, .win32Error = WAIT_TIMEOUT};
}

} // namespace

struct WindowsNetworkAdapterMutationGuard::State {
    explicit State(const std::chrono::milliseconds timeout)
        : mutex(MutationMutexName, static_cast<DWORD>((std::clamp)(timeout.count(),
            std::chrono::milliseconds::rep{0}, std::chrono::milliseconds::rep{2000}))) {}
    RetirementMutex mutex;
};

WindowsNetworkAdapterMutationGuard::WindowsNetworkAdapterMutationGuard(
    const std::chrono::milliseconds timeout) noexcept
{
    try { state_ = std::make_unique<State>(timeout); } catch (...) {}
}
WindowsNetworkAdapterMutationGuard::~WindowsNetworkAdapterMutationGuard() = default;
bool WindowsNetworkAdapterMutationGuard::acquired() const noexcept
{ return state_ && state_->mutex.acquired(); }
std::uint32_t WindowsNetworkAdapterMutationGuard::error() const noexcept
{ return state_ ? state_->mutex.error() : ERROR_NOT_ENOUGH_MEMORY; }

WindowsUserspaceDevnodePresence windowsUserspaceDevnodePresence(
    const std::uint32_t configurationReturn, const std::uint32_t status, const std::uint32_t problem) noexcept
{
    if (configurationReturn == CR_NO_SUCH_DEVNODE) return WindowsUserspaceDevnodePresence::Phantom;
    if (configurationReturn != CR_SUCCESS) return WindowsUserspaceDevnodePresence::Unavailable;
    if ((status & DN_WILL_BE_REMOVED) != 0U || problem == CM_PROB_WILL_BE_REMOVED ||
        problem == CM_PROB_NEED_RESTART) return WindowsUserspaceDevnodePresence::PendingRemoval;
    return WindowsUserspaceDevnodePresence::Present;
}

std::optional<bool> windowsUserspaceAdapterRetirementInProgress(const WindowsUserspaceSlotIdentity& slot) noexcept
{
    try {
        const auto name = retirementMutexName(slot);
        if (name.empty()) return std::nullopt;
        Handle mutex(OpenMutexW(RetirementMutexAccess, FALSE, name.c_str()));
        if (!mutex.get()) return GetLastError() == ERROR_FILE_NOT_FOUND ? std::optional<bool>{false} : std::nullopt;
        if (!privateRetirementMutex(mutex.get())) return std::nullopt;
        const auto wait = WaitForSingleObject(mutex.get(), 0U);
        if (wait == WAIT_OBJECT_0 || wait == WAIT_ABANDONED) {
            if (!ReleaseMutex(mutex.get())) return std::nullopt;
            // Do not turn the death of an earlier helper into a positive idle
            // observation on the same attempt; fresh physical proof is needed.
            return wait == WAIT_OBJECT_0 ? std::optional<bool>{false} : std::nullopt;
        }
        return wait == WAIT_TIMEOUT ? std::optional<bool>{true} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

bool detail::allowWindowsUserspaceRetirementHelperToFinish(void* const nativeJob) noexcept
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1U;
    return nativeJob && SetInformationJobObject(nativeJob, JobObjectExtendedLimitInformation,
        &limits, sizeof(limits)) != FALSE;
}

const WindowsUserspaceSlotIdentity* windowsUserspaceAdapterCleanupSlot(const unsigned ordinal) noexcept
{
    try {
        if (ordinal < 1U || ordinal > 4U) return nullptr;
        return &windowsUserspaceSlotIdentity(ordinal <= 2U ? ProtocolEngineKind::Hysteria2 : ProtocolEngineKind::XrayReality,
            ordinal % 2U == 1U ? WindowsUserspaceSlot::Primary : WindowsUserspaceSlot::Reserve);
    } catch (...) { return nullptr; }
}

bool windowsUserspaceAdapterCleanupEvidenceEligible(const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept
{
    try {
        if (!slotOrdinal(slot)) return false;
        return fixedDeviceBindingEvidence(slot, evidence) && evidence.interfaceObservationReliable &&
            (!evidence.interfacePresent || (fixedInterfaceEvidence(slot, evidence) &&
                evidence.operStatus == IfOperStatusDown && evidence.mediaConnectState != MediaConnectStateConnected));
    } catch (...) { return false; }
}

bool windowsUserspaceAdapterRetiredMibTombstoneEvidence(const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept
{
    return slotOrdinal(slot) && fixedInterfaceEvidence(slot, evidence) &&
        (evidence.operStatus == IfOperStatusDown || evidence.operStatus == IfOperStatusNotPresent) &&
        evidence.mediaConnectState != MediaConnectStateConnected && evidence.devnodeAbsenceReliable &&
        evidence.devnodeAbsent && evidence.driverBindingAbsenceReliable && evidence.driverBindingAbsent;
}

bool windowsUserspaceAdapterPhantomBindingDebtEvidence(const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept
{
    try {
        if (!slotOrdinal(slot)) return false;
        const auto text = guidText(slot);
        return !text.empty() && evidence.netDeviceClass &&
            equalOrdinal(evidence.deviceInstanceId, std::wstring(L"SWD\\WINTUN\\") + text) &&
            equalOrdinal(evidence.netCfgInstanceId, text) && equalOrdinal(evidence.componentId, L"Wintun") &&
            equalOrdinal(evidence.matchingDeviceId, L"Wintun") && evidence.devnodeAbsenceReliable &&
            evidence.devnodeAbsent && evidence.driverBindingAbsenceReliable && !evidence.driverBindingAbsent &&
            evidence.interfaceObservationReliable && (!evidence.interfacePresent ||
                (fixedInterfaceEvidence(slot, evidence) &&
                 (evidence.operStatus == IfOperStatusDown || evidence.operStatus == IfOperStatusNotPresent) &&
                 evidence.mediaConnectState != MediaConnectStateConnected));
    } catch (...) { return false; }
}

bool windowsUserspaceAdapterOwnedRetirementDebt(const WindowsUserspaceAdapterCleanupResult& result) noexcept
{
    // Only capture's fully revalidated phantom-binding branch can issue this
    // native result. Other ERROR_BUSY/PnP/foreign/unknown errors stay refused.
    return result.state == WindowsUserspaceAdapterCleanupState::PendingRemoval &&
        result.stage == 27U && result.win32Error == ERROR_BUSY;
}

bool windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence) noexcept
{
    // Supported exact DIF_REMOVE only; no raw registry deletion, driver
    // package uninstall, live interface, or caller-created devnode is allowed.
    return evidence.registeredPhantomDevice && evidence.childObservationReliable && evidence.noChildren &&
        windowsUserspaceAdapterPhantomBindingDebtEvidence(slot, evidence);
}

bool windowsUserspaceAdapterLiveEvidenceReady(const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceAdapterCleanupEvidence& evidence, const std::uint64_t expectedLuid) noexcept
{
    try {
        return slotOrdinal(slot) && expectedLuid != 0U && fixedDeviceBindingEvidence(slot, evidence) &&
            fixedInterfaceEvidence(slot, evidence) && evidence.interfaceLuid == expectedLuid &&
            evidence.operStatus == IfOperStatusUp && !evidence.devnodeAbsent && !evidence.driverBindingAbsent;
    } catch (...) { return false; }
}

bool windowsUserspaceAdapterLiveReady(const WindowsUserspaceSlotIdentity& slot,
    const std::uint64_t expectedLuid) noexcept
{
    try {
        DeviceSet set;
        if (!set.valid()) return false;
        SP_DEVINFO_DATA device{};
        WindowsUserspaceAdapterCleanupEvidence evidence;
        static_cast<void>(capture(slot, set.get(), device, evidence));
        return windowsUserspaceAdapterLiveEvidenceReady(slot, evidence, expectedLuid);
    } catch (...) { return false; }
}

WindowsUserspaceAdapterCleanupResult inspectWindowsUserspaceAdapterCleanup(
    const WindowsUserspaceSlotIdentity& slot) noexcept
{
    try {
        const auto busy = windowsUserspaceAdapterRetirementInProgress(slot);
        if (!busy) return {.state = WindowsUserspaceAdapterCleanupState::NativeFailure,
            .stage = 32U, .win32Error = ERROR_INVALID_DATA};
        if (*busy) return {.state = WindowsUserspaceAdapterCleanupState::PendingRemoval,
            .stage = 33U, .win32Error = ERROR_BUSY};
        DeviceSet set;
        if (!set.valid()) return {.state = WindowsUserspaceAdapterCleanupState::NativeFailure,
            .stage = 9U, .win32Error = GetLastError()};
        SP_DEVINFO_DATA device{};
        WindowsUserspaceAdapterCleanupEvidence evidence;
        return capture(slot, set.get(), device, evidence);
    } catch (...) { return {.state = WindowsUserspaceAdapterCleanupState::NativeFailure, .stage = 18U}; }
}

std::array<WindowsUserspaceAdapterCleanupResult, 4U>
detail::inspectFixedWindowsUserspaceAdapterCleanup(IWindowsUserspaceCleanupBatchNativeApi& api) noexcept
{
    using State = WindowsUserspaceAdapterCleanupState;
    using Property = WindowsUserspaceCleanupProperty;
    struct Slot {
        const WindowsUserspaceSlotIdentity* identity{nullptr};
        std::wstring guid;
        WindowsUserspaceAdapterCleanupEvidence evidence;
        bool active{false}, opened{false}, netClass{false}, phantom{false}, bindingFound{false};
        std::uint32_t bindingError{ERROR_SUCCESS};
    };
    std::array<Slot, 4U> slots;
    std::array<WindowsUserspaceAdapterCleanupResult, 4U> results;
    for (auto& result : results) result = {.state = State::NativeFailure, .stage = 18U};
    const auto fail = [&](const unsigned i, const State state, const std::uint32_t stage, const std::uint32_t error = 0U) {
        results[i] = {.state = state, .stage = stage, .win32Error = error, .interfaceLuid = slots[i].evidence.interfaceLuid};
        slots[i].active = false;
    };
    const auto presence = [](const WindowsUserspaceCleanupDevnodeStatus& node) {
        return windowsUserspaceDevnodePresence(node.returned, node.status, node.problem);
    };
    const auto observeInterface = [&](const unsigned i, CleanupInterfaceEpoch& epoch, const std::uint32_t stage) {
        auto& evidence = slots[i].evidence;
        const auto lookup = windowsLookupInterfaceGuid(slots[i].identity->adapterGuid, epoch);
        if (!lookup.reliable) { fail(i, State::NativeFailure, stage); return false; }
        evidence.interfaceObservationReliable = true;
        evidence.interfacePresent = lookup.interfaceLuid.has_value();
        if (lookup.interfaceLuid) {
            std::uint32_t error = ERROR_SUCCESS;
            const auto row = api.interfaceRow(*lookup.interfaceLuid, error);
            if (!row) { fail(i, State::NativeFailure, stage == 2U ? 3U : stage, error); return false; }
            evidence.interfaceGuid = row->identity.guid;
            evidence.interfaceLuid = row->identity.luid;
            evidence.interfaceIndex = row->identity.ifIndex;
            evidence.interfaceType = row->type;
            evidence.operStatus = row->operStatus;
            evidence.mediaConnectState = row->mediaConnectState;
            evidence.hardwareInterface = row->hardwareInterface;
            evidence.filterInterface = row->filterInterface;
        }
        return true;
    };
    try {
        for (unsigned i = 0U; i < slots.size(); ++i) {
            auto& slot = slots[i];
            slot.identity = windowsUserspaceAdapterCleanupSlot(i + 1U);
            slot.guid = guidText(*slot.identity);
            const auto busy = api.retirementInProgress(i + 1U);
            if (!busy) fail(i, State::NativeFailure, 32U, ERROR_INVALID_DATA);
            else if (*busy) fail(i, State::PendingRemoval, 33U, ERROR_BUSY);
            else slot.active = true;
        }
        if (!std::any_of(slots.begin(), slots.end(), [](const auto& slot) { return slot.active; })) return results;
        if (const auto error = api.createDeviceSet(); error != ERROR_SUCCESS) {
            for (unsigned i = 0U; i < slots.size(); ++i) if (slots[i].active) fail(i, State::NativeFailure, 9U, error);
            return results;
        }
        CleanupInterfaceEpoch initial(api);
        for (unsigned i = 0U; i < slots.size(); ++i) {
            auto& slot = slots[i];
            auto& evidence = slot.evidence;
            if (!slot.active || !observeInterface(i, initial, 2U)) continue;
            const auto opened = api.openDevice(i + 1U);
            slot.opened = opened.opened;
            slot.netClass = opened.netDeviceClass;
            if (!opened.opened && opened.error != ERROR_NO_SUCH_DEVINST && opened.error != ERROR_NOT_FOUND && opened.error != ERROR_FILE_NOT_FOUND) {
                fail(i, State::NativeFailure, 4U, opened.error); continue;
            }
            const auto node = api.devnodeStatus(i + 1U, opened.opened);
            evidence.devnodeStatusReliable = node.returned == CR_SUCCESS;
            evidence.devnodeStatus = node.status;
            evidence.devnodeProblem = node.problem;
            if (presence(node) == WindowsUserspaceDevnodePresence::PendingRemoval) {
                fail(i, State::PendingRemoval, 25U, ERROR_SUCCESS_REBOOT_REQUIRED); continue;
            }
            if (presence(node) == WindowsUserspaceDevnodePresence::Unavailable) {
                fail(i, State::NativeFailure, 26U, CM_MapCrToWin32Err(node.returned, ERROR_GEN_FAILURE)); continue;
            }
            if (presence(node) == WindowsUserspaceDevnodePresence::Phantom) {
                slot.phantom = true;
                evidence.devnodeAbsenceReliable = evidence.devnodeAbsent = true;
                continue;
            }
            if (!opened.opened) { fail(i, State::Refused, 28U); continue; }
            evidence.netDeviceClass = opened.netDeviceClass;
            std::uint32_t error = ERROR_SUCCESS;
            const auto instance = api.deviceInstance(i + 1U, error);
            if (!instance) { fail(i, State::NativeFailure, 5U, error); continue; }
            evidence.deviceInstanceId = *instance;
            if ((error = api.openDeviceDriver(i + 1U)) != ERROR_SUCCESS) {
                fail(i, State::NativeFailure, 6U, error); continue;
            }
            const auto network = api.deviceProperty(i + 1U, Property::NetCfgInstanceId, error);
            if (!network) { api.closeDeviceDriver(i + 1U); fail(i, State::Refused, 71U, error); continue; }
            const auto component = api.deviceProperty(i + 1U, Property::ComponentId, error);
            if (!component) { api.closeDeviceDriver(i + 1U); fail(i, State::Refused, 72U, error); continue; }
            const auto matching = api.deviceProperty(i + 1U, Property::MatchingDeviceId, error);
            if (!matching) { api.closeDeviceDriver(i + 1U); fail(i, State::Refused, 73U, error); continue; }
            evidence.netCfgInstanceId = *network;
            evidence.componentId = *component;
            evidence.matchingDeviceId = *matching;
            const auto children = api.children(i + 1U);
            evidence.childObservationReliable = children == CR_SUCCESS || children == CR_NO_SUCH_DEVNODE;
            evidence.noChildren = children == CR_NO_SUCH_DEVNODE;
            const auto finalNode = api.devnodeStatus(i + 1U, true);
            api.closeDeviceDriver(i + 1U);
            evidence.devnodeStatusReliable = finalNode.returned == CR_SUCCESS;
            evidence.devnodeStatus = finalNode.status;
            evidence.devnodeProblem = finalNode.problem;
            evidence.devnodeAbsent = presence(finalNode) == WindowsUserspaceDevnodePresence::Phantom;
            if (presence(finalNode) != WindowsUserspaceDevnodePresence::Present) {
                fail(i, presence(finalNode) == WindowsUserspaceDevnodePresence::Unavailable ? State::NativeFailure : State::PendingRemoval,
                    31U, finalNode.returned == CR_SUCCESS ? ERROR_BUSY : CM_MapCrToWin32Err(finalNode.returned, ERROR_GEN_FAILURE));
            } else fail(i, windowsUserspaceAdapterCleanupEvidenceEligible(*slot.identity, evidence) ? State::Eligible : State::Refused, 8U);
        }
        const auto needsBinding = [](const auto& slot) { return slot.active && slot.phantom; };
        if (!std::any_of(slots.begin(), slots.end(), needsBinding)) return results;
        auto scanError = api.openDriverClass();
        bool complete = false;
        if (scanError == ERROR_SUCCESS) {
            for (std::uint32_t index = 0U; index < 4096U; ++index) {
                std::wstring name;
                scanError = api.driverClassEntry(index, name);
                if (scanError == ERROR_NO_MORE_ITEMS) { scanError = ERROR_SUCCESS; complete = true; break; }
                if (scanError != ERROR_SUCCESS) break;
                if (name.size() != 4U || !std::all_of(name.begin(), name.end(), [](const auto c) { return c >= L'0' && c <= L'9'; })) continue;
                scanError = api.openDriverInstance(name);
                if (scanError != ERROR_SUCCESS) break;
                const auto network = api.driverProperty(Property::NetCfgInstanceId, scanError);
                if (!network) {
                    if (scanError == ERROR_FILE_NOT_FOUND) { scanError = ERROR_SUCCESS; continue; }
                    break;
                }
                for (auto& slot : slots) {
                    if (!needsBinding(slot) || slot.bindingError != ERROR_SUCCESS ||
                        !(equalOrdinal(*network, slot.guid) || (network->size() == 36U &&
                            equalOrdinal(*network, std::wstring_view(slot.guid).substr(1U, 36U))))) continue;
                    if (slot.bindingFound) { slot.bindingError = ERROR_DUP_NAME; continue; }
                    slot.bindingFound = true;
                    const auto component = api.driverProperty(Property::ComponentId, slot.bindingError);
                    if (!component) continue;
                    const auto matching = api.driverProperty(Property::MatchingDeviceId, slot.bindingError);
                    if (!matching) continue;
                    const auto instance = api.driverProperty(Property::DeviceInstanceId, slot.bindingError);
                    if (!instance) continue;
                    slot.evidence.deviceInstanceId = *instance;
                    slot.evidence.netCfgInstanceId = slot.guid;
                    slot.evidence.componentId = *component;
                    slot.evidence.matchingDeviceId = *matching;
                    slot.evidence.netDeviceClass = true;
                }
            }
            if (!complete && scanError == ERROR_SUCCESS) scanError = ERROR_BUFFER_OVERFLOW;
        }
        api.closeDriverScan();
        for (unsigned i = 0U; i < slots.size(); ++i) {
            auto& slot = slots[i];
            auto& evidence = slot.evidence;
            if (!needsBinding(slot)) continue;
            const auto error = slot.bindingError != ERROR_SUCCESS ? slot.bindingError : scanError;
            if (!complete || error != ERROR_SUCCESS) { fail(i, State::NativeFailure, 21U, error); continue; }
            evidence.driverBindingAbsenceReliable = true;
            evidence.driverBindingAbsent = !slot.bindingFound;
            if (slot.bindingFound && slot.opened && slot.netClass) {
                std::uint32_t queryError = api.openDeviceDriver(i + 1U);
                const bool held = queryError == ERROR_SUCCESS;
                const auto network = held ? api.deviceProperty(i + 1U, Property::NetCfgInstanceId, queryError) : std::nullopt;
                const auto component = held ? api.deviceProperty(i + 1U, Property::ComponentId, queryError) : std::nullopt;
                const auto matching = held ? api.deviceProperty(i + 1U, Property::MatchingDeviceId, queryError) : std::nullopt;
                const auto registered = held ? api.deviceProperty(i + 1U, Property::DeviceInstanceId, queryError) : std::nullopt;
                const auto children = api.children(i + 1U);
                evidence.childObservationReliable = children == CR_SUCCESS || children == CR_NO_SUCH_DEVNODE;
                evidence.noChildren = children == CR_NO_SUCH_DEVNODE;
                const auto instance = network && component && matching && registered ? api.deviceInstance(i + 1U, queryError) : std::nullopt;
                const auto expected = std::wstring(L"SWD\\WINTUN\\") + slot.guid;
                evidence.registeredPhantomDevice = instance && equalOrdinal(*instance, expected) && equalOrdinal(*registered, expected) &&
                    equalOrdinal(*network, slot.guid) && equalOrdinal(*component, L"Wintun") && equalOrdinal(*matching, L"Wintun");
                api.closeDeviceDriver(i + 1U);
            }
        }
        // Every final devnode read precedes the final shared IP epoch. Never
        // reuse a table captured before the full registry/registration proof.
        for (unsigned i = 0U; i < slots.size(); ++i) {
            if (!needsBinding(slots[i])) continue;
            const auto second = api.devnodeStatus(i + 1U, false);
            if (presence(second) != WindowsUserspaceDevnodePresence::Phantom) {
                fail(i, presence(second) == WindowsUserspaceDevnodePresence::Unavailable ? State::NativeFailure : State::PendingRemoval,
                    22U, second.returned == CR_SUCCESS ? ERROR_BUSY : CM_MapCrToWin32Err(second.returned, ERROR_GEN_FAILURE));
            }
        }
        CleanupInterfaceEpoch final(api);
        for (unsigned i = 0U; i < slots.size(); ++i) {
            auto& slot = slots[i];
            auto& evidence = slot.evidence;
            if (!needsBinding(slot) || !observeInterface(i, final, 23U)) continue;
            if (evidence.driverBindingAbsent) {
                if (!evidence.interfacePresent) results[i] = {.state = State::Absent, .stage = 4U};
                else results[i] = {.state = windowsUserspaceAdapterRetiredMibTombstoneEvidence(*slot.identity, evidence)
                        ? State::RetiredMibTombstone : State::Refused,
                    .stage = 24U, .interfaceLuid = evidence.interfaceLuid};
                continue;
            }
            const bool processFree = api.processFree(i + 1U);
            std::uint32_t flags = 1U;
            const auto mark = [&](const unsigned bit, const bool value) { if (value) flags |= 1U << bit; };
            mark(1U, evidence.netDeviceClass);
            mark(2U, equalOrdinal(evidence.deviceInstanceId, std::wstring(L"SWD\\WINTUN\\") + slot.guid));
            mark(3U, equalOrdinal(evidence.netCfgInstanceId, slot.guid));
            mark(4U, equalOrdinal(evidence.componentId, L"Wintun"));
            mark(5U, equalOrdinal(evidence.matchingDeviceId, L"Wintun"));
            mark(6U, evidence.devnodeAbsenceReliable); mark(7U, evidence.devnodeAbsent);
            mark(8U, evidence.driverBindingAbsenceReliable); mark(9U, !evidence.driverBindingAbsent);
            mark(10U, evidence.interfaceObservationReliable); mark(11U, !evidence.interfacePresent);
            mark(12U, fixedInterfaceEvidence(*slot.identity, evidence)); mark(13U, evidence.operStatus == IfOperStatusDown);
            mark(14U, evidence.mediaConnectState != MediaConnectStateConnected); mark(15U, evidence.registeredPhantomDevice);
            mark(16U, evidence.childObservationReliable); mark(17U, evidence.noChildren); mark(18U, processFree);
            results[i] = {.state = windowsUserspaceAdapterPhantomBindingDebtEvidence(*slot.identity, evidence) && processFree
                    ? State::PendingRemoval : State::Refused,
                .stage = 27U, .win32Error = ERROR_BUSY, .interfaceLuid = evidence.interfacePresent ? evidence.interfaceLuid : 0U,
                .evidenceFlags = flags, .interfaceType = evidence.interfaceType, .operStatus = evidence.operStatus,
                .mediaConnectState = evidence.mediaConnectState, .interfacePresent = evidence.interfacePresent, .processFree = processFree};
        }
        // A later slot's initial lease observation can age while an earlier
        // slot is being inventoried. Physical absence never overrides a helper
        // that has since acquired the lease and is finishing its native work.
        for (unsigned i = 0U; i < slots.size(); ++i) {
            if (!results[i].retired() && !windowsUserspaceAdapterOwnedRetirementDebt(results[i])) continue;
            const auto busy = api.retirementInProgress(i + 1U);
            if (!busy) fail(i, State::NativeFailure, 32U, ERROR_INVALID_DATA);
            else if (*busy) fail(i, State::PendingRemoval, 33U, ERROR_BUSY);
        }
    } catch (...) {
        // Any incomplete request-local observation is failure, never absence.
        for (unsigned i = 0U; i < slots.size(); ++i) if (slots[i].active) fail(i, State::NativeFailure, 18U);
    }
    return results;
}

std::array<WindowsUserspaceAdapterCleanupResult, 4U> inspectFixedWindowsUserspaceAdapterCleanup() noexcept
{
    SystemCleanupBatchNativeApi api;
    return detail::inspectFixedWindowsUserspaceAdapterCleanup(api);
}

bool windowsNetworkAdapterCreationReady() noexcept
{
    const auto started = diagnostics::SpanClock::now();
    const auto trace = diagnostics::currentRequestTrace;
    std::uint64_t reasonMask = 0U, attempts = 0U, sleptMs = 0U;
    DWORD error = ERROR_BUSY;
    DWORD observed = WAIT_TIMEOUT;
    bool ready = false;
    try {
        ready = detail::waitForWindowsNetworkAdapterReadiness([&]() -> std::optional<bool> {
            ++attempts;
            RetirementMutex mutation(MutationMutexName, 0U);
            if (!mutation.acquired()) {
                error = mutation.error();
                reasonMask |= error == ERROR_BUSY ? 1U : 16U;
                return error == ERROR_BUSY ? std::optional<bool>{false} : std::nullopt;
            }
            for (unsigned ordinal = 1U; ordinal <= 4U; ++ordinal) {
                const auto* slot = windowsUserspaceAdapterCleanupSlot(ordinal);
                const auto busy = slot ? windowsUserspaceAdapterRetirementInProgress(*slot) : std::nullopt;
                if (!busy) { reasonMask |= 16U; error = ERROR_INVALID_DATA; return std::nullopt; }
                if (*busy) { reasonMask |= 2U; return false; }
            }
            const auto serviceIdle = wireGuardTunnelServicesIdle();
            if (!serviceIdle) { reasonMask |= 16U; error = ERROR_INVALID_DATA; return std::nullopt; }
            if (!*serviceIdle) { reasonMask |= 4U; return false; }
            observed = CM_WaitNoPendingInstallEvents(0U);
            if (observed == WAIT_FAILED) { reasonMask |= 16U; error = GetLastError(); return std::nullopt; }
            if (observed != WAIT_OBJECT_0) reasonMask |= 8U;
            return observed == WAIT_OBJECT_0;
        }, [] { return std::chrono::steady_clock::now(); },
        [&](const auto pause) {
            diagnostics::DiagnosticSpan waitSpan(diagnostics::SpanPhase::NativeReadinessWait);
            sleptMs += static_cast<std::uint64_t>(pause.count());
            std::this_thread::sleep_for(pause);
        }, std::chrono::seconds(2));
    } catch (...) { reasonMask |= 16U; error = ERROR_UNHANDLED_EXCEPTION; }
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 775U},
        {diagnostics::Field::RequestCorrelation, trace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, trace.correlationHigh},
        {diagnostics::Field::Command, trace.command},
        {diagnostics::Field::NativeSubstep, reasonMask},
        {diagnostics::Field::RetryAttempt, attempts},
        {diagnostics::Field::DelayMilliseconds, sleptMs},
        {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(diagnostics::SpanClock::now() - started)},
        {diagnostics::Field::Success, ready},
    });
    if (ready) return true;
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 123U},
        {diagnostics::Field::SystemError, error},
        {diagnostics::Field::Count, observed},
    });
    SetLastError(error);
    return false;
}

bool windowsNetworkAdapterCreationReady(const WindowsUserspaceSlotIdentity& slot,
    const std::chrono::steady_clock::time_point deadline) noexcept
{
    DWORD error = ERROR_BUSY;
    bool ready = false;
    try {
        if (!slotOrdinal(slot)) { SetLastError(ERROR_INVALID_PARAMETER); return false; }
        const auto remaining = (std::max)(std::chrono::milliseconds::zero(),
            std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now()));
        ready = detail::waitForWindowsUserspaceCreationReadiness(slot,
        [&](const auto& target) {
            const auto busy = windowsUserspaceAdapterRetirementInProgress(target);
            if (!busy) error = ERROR_INVALID_DATA;
            else if (*busy) error = ERROR_BUSY;
            return busy;
        },
        [&]() -> std::optional<bool> {
            // Private retirement is per slot. Global native mutation/PnP still
            // serializes actual Windows NET-class operations, never peer slots.
            RetirementMutex mutation(MutationMutexName, 0U);
            if (!mutation.acquired()) {
                error = mutation.error();
                return error == ERROR_BUSY ? std::optional<bool>{false} : std::nullopt;
            }
            const auto idle = CM_WaitNoPendingInstallEvents(0U);
            if (idle == WAIT_FAILED) error = GetLastError();
            else if (idle != WAIT_OBJECT_0) error = ERROR_BUSY;
            return idle == WAIT_FAILED ? std::nullopt : std::optional<bool>{idle == WAIT_OBJECT_0};
        }, [] { return std::chrono::steady_clock::now(); },
        [](const auto pause) { std::this_thread::sleep_for(pause); }, (std::min)(remaining, std::chrono::milliseconds(10000)));
    } catch (...) { error = ERROR_UNHANDLED_EXCEPTION; }
    SetLastError(ready ? ERROR_SUCCESS : error == ERROR_BUSY ? ERROR_TIMEOUT :
        error == ERROR_SUCCESS ? ERROR_GEN_FAILURE : error);
    return ready;
}

bool windowsUserspaceSlotRetirementProven(const WindowsUserspaceAdapterCleanupResult& observed,
    const std::optional<bool> helperInProgress, const std::uint32_t pendingInstallWaitResult) noexcept
{
    return observed.retired() && helperInProgress.has_value() && !*helperInProgress &&
        pendingInstallWaitResult == WAIT_OBJECT_0;
}

bool waitForWindowsUserspaceSlotRetirement(const WindowsUserspaceSlotIdentity& slot,
    const std::chrono::milliseconds timeout) noexcept
{
    try {
        if (!slotOrdinal(slot) || timeout < std::chrono::milliseconds::zero() || timeout > std::chrono::seconds(8)) return false;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        for (;;) {
            const auto observed = inspectWindowsUserspaceAdapterCleanup(slot);
            if (observed.retired()) {
                // Zero-time global probe, called only on a worker/helper. A
                // disappeared MIB row does not prove that Windows finished its
                // NET-class operation. Recheck the private lease after PnP.
                const auto idle = CM_WaitNoPendingInstallEvents(0U);
                const auto busy = windowsUserspaceAdapterRetirementInProgress(slot);
                if (windowsUserspaceSlotRetirementProven(observed, busy, idle) &&
                    inspectWindowsUserspaceAdapterCleanup(slot).retired()) return true;
            }
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return false;
            std::this_thread::sleep_for((std::min)(std::chrono::milliseconds(50),
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)));
        }
    } catch (...) { return false; }
}

int runWindowsUserspaceAdapterCleanupHelper(const WindowsUserspaceSlotIdentity& slot) noexcept
{
    WindowsUserspaceAdapterCleanupResult result;
    try {
        const auto sid = currentProcessUserSid();
        if (!sid || *sid != L"S-1-5-18" || !slotOrdinal(slot)) {
            result = {.state = WindowsUserspaceAdapterCleanupState::Refused, .stage = 19U,
                .win32Error = ERROR_ACCESS_DENIED};
        } else {
            // Keep ownership in this process throughout capture, DIF_REMOVE
            // and final retirement proof, even if its service parent times out.
            RetirementMutex mutex(slot);
            if (!mutex.acquired()) {
                result = {.state = mutex.error() == ERROR_BUSY ? WindowsUserspaceAdapterCleanupState::PendingRemoval :
                        WindowsUserspaceAdapterCleanupState::Refused,
                    .stage = 33U, .win32Error = mutex.error()};
            } else if (!noUserspaceEngineProcess(slot)) {
                result = {.state = WindowsUserspaceAdapterCleanupState::Refused, .stage = 20U,
                    .win32Error = ERROR_BUSY};
            } else {
                WindowsNetworkAdapterMutationGuard mutation(std::chrono::seconds(2));
                if (!mutation.acquired()) {
                    result = {.state = WindowsUserspaceAdapterCleanupState::PendingRemoval,
                        .stage = 35U, .win32Error = mutation.error()};
                } else {
                    WintunDeviceMutationGuard wintun;
                    if (!wintun.acquired()) {
                        result = {.state = WindowsUserspaceAdapterCleanupState::PendingRemoval,
                            .stage = 36U, .win32Error = ERROR_BUSY};
                    } else {
                        // removeExact already performs its one post-PnP proof.
                        // Repeating pendingInstallEvents here doubled the wait.
                        result = removeExact(slot);
                    }
                }
            }
        }
    } catch (...) { result = {.state = WindowsUserspaceAdapterCleanupState::NativeFailure, .stage = 18U}; }
    std::printf("RB_USERSPACE_RETIREMENT1 {\"slot\":%u,\"state\":%u,\"stage\":%u,\"win32_error\":%u}\n",
        slotOrdinal(slot), static_cast<unsigned>(result.state), result.stage, result.win32Error);
    return result.retired() ? 0 : 32 + static_cast<int>(result.state);
}

bool retireWindowsUserspaceAdapterBounded(const WindowsUserspaceSlotIdentity& slot,
    const std::chrono::milliseconds timeout) noexcept
{
    try {
        const auto ordinal = slotOrdinal(slot);
        if (!ordinal || timeout < std::chrono::seconds(1) || timeout > std::chrono::seconds(8)) return false;
        // No mutation or helper authority is needed for positively observed
        // absence. This also keeps disabled/optional engines out of the core
        // bootstrap path when their fixed namespace is already clear.
        const auto previous = inspectWindowsUserspaceAdapterCleanup(slot);
        if (previous.retired() || (previous.state == WindowsUserspaceAdapterCleanupState::PendingRemoval &&
                !windowsUserspaceAdapterOwnedRetirementDebt(previous)))
            return waitForWindowsUserspaceSlotRetirement(slot, timeout);
        // The helper revalidates either an exact present inactive devnode or
        // its exact registered phantom with no interface before DIF_REMOVE.
        // Generic pending/phantom/unknown state grants no mutation authority.
        if (previous.state != WindowsUserspaceAdapterCleanupState::Eligible && !windowsUserspaceAdapterOwnedRetirementDebt(previous)) {
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(slot.engine) + 1U},
                {diagnostics::Field::Operation, 112U},
                {diagnostics::Field::Error, static_cast<std::uint64_t>(previous.state)},
                {diagnostics::Field::ProbeStage, previous.stage},
                {diagnostics::Field::SystemError, previous.win32Error},
            });
            return false;
        }
        const auto sid = currentProcessUserSid();
        const auto image = currentProcessImagePath();
        if (!sid || *sid != L"S-1-5-18" || !image ||
            (!equalOrdinal(image->filename().native(), L"DevourVpnAgent.exe") &&
             !equalOrdinal(image->filename().native(), L"devour-vpn-agent.exe"))) return false;
        // The opened executable is the exact running service image. Keep its
        // bytes/name from being replaced while CreateProcess resolves it.
        Handle imageLock(CreateFileW(image->c_str(), GENERIC_READ, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        Handle job(CreateJobObjectW(nullptr, nullptr));
        if (imageLock.get() == INVALID_HANDLE_VALUE || !job.get()) return false;
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
            JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        limits.BasicLimitInformation.ActiveProcessLimit = 1U;
        if (!SetInformationJobObject(job.get(), JobObjectExtendedLimitInformation, &limits, sizeof(limits))) return false;
        SECURITY_ATTRIBUTES inherited{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        HANDLE rawRead = nullptr, rawWrite = nullptr;
        if (!CreatePipe(&rawRead, &rawWrite, &inherited, 4096U)) return false;
        Handle outputRead(rawRead), outputWrite(rawWrite);
        if (!SetHandleInformation(outputRead.get(), HANDLE_FLAG_INHERIT, 0U)) return false;
        Handle inputNull(CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &inherited, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (inputNull.get() == INVALID_HANDLE_VALUE) return false;
        SIZE_T attributeBytes = 0U;
        InitializeProcThreadAttributeList(nullptr, 1U, 0U, &attributeBytes);
        if (attributeBytes == 0U || attributeBytes > 4096U) return false;
        std::vector<std::byte> attributeStorage(attributeBytes);
        auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributeStorage.data());
        if (!InitializeProcThreadAttributeList(attributes, 1U, 0U, &attributeBytes)) return false;
        struct AttributeCleanup final {
            LPPROC_THREAD_ATTRIBUTE_LIST value;
            ~AttributeCleanup() { DeleteProcThreadAttributeList(value); }
        } attributeCleanup{attributes};
        std::array<HANDLE, 2U> inheritedHandles{outputWrite.get(), inputNull.get()};
        if (!UpdateProcThreadAttribute(attributes, 0U, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                inheritedHandles.data(), sizeof(inheritedHandles), nullptr, nullptr)) return false;
        std::wstring command = L"\"" + image->native() + L"\" --retire-owned-userspace-adapter " + std::to_wstring(ordinal);
        std::vector<wchar_t> mutableCommand(command.begin(), command.end());
        mutableCommand.push_back(L'\0');
        STARTUPINFOEXW startup{};
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = inputNull.get();
        startup.StartupInfo.hStdOutput = outputWrite.get();
        startup.StartupInfo.hStdError = outputWrite.get();
        startup.lpAttributeList = attributes;
        PROCESS_INFORMATION created{};
        if (!CreateProcessW(image->c_str(), mutableCommand.data(), nullptr, nullptr, TRUE,
                CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                nullptr, image->parent_path().c_str(), &startup.StartupInfo, &created)) return false;
        Handle process(created.hProcess);
        Handle thread(created.hThread);
        outputWrite.reset();
        if (!AssignProcessToJobObject(job.get(), process.get()) ||
            !detail::allowWindowsUserspaceRetirementHelperToFinish(job.get()) ||
            ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
            // The child is still suspended and has never entered SetupAPI.
            static_cast<void>(TerminateProcess(process.get(), ERROR_PROCESS_ABORTED));
            return false;
        }
        DWORD code = STILL_ACTIVE;
        const auto wait = WaitForSingleObject(process.get(), static_cast<DWORD>(timeout.count()));
        if (wait != WAIT_OBJECT_0) {
            const auto error = wait == WAIT_FAILED ? GetLastError() : WAIT_TIMEOUT;
            // This is pending cleanup, not cancellation. The helper owns its
            // per-slot mutex until PnP naturally finishes. The job no longer
            // has KILL_ON_JOB_CLOSE, so a timeout/parent death cannot tear down
            // the NET class installer halfway through an operation.
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(slot.engine) + 1U},
                {diagnostics::Field::Operation, 112U},
                {diagnostics::Field::Error, static_cast<std::uint64_t>(WindowsUserspaceAdapterCleanupState::PendingRemoval)},
                {diagnostics::Field::ProbeStage, 34U}, {diagnostics::Field::SystemError, error},
            });
            return false;
        }
        unsigned detailSlot = 0U, state = 0U, stage = 0U, nativeError = 0U;
        DWORD available = 0U, read = 0U;
        std::array<char, 1024U> numericOutput{};
        bool detailed = false;
        if (PeekNamedPipe(outputRead.get(), nullptr, 0U, nullptr, &available, nullptr) &&
            available > 0U && available < numericOutput.size() &&
            ReadFile(outputRead.get(), numericOutput.data(), available, &read, nullptr) && read == available) {
            constexpr const char* numericFormat =
                "RB_USERSPACE_RETIREMENT1 {\"slot\":%u,\"state\":%u,\"stage\":%u,\"win32_error\":%u}";
#ifdef _MSC_VER
            const auto fields = ::sscanf_s(numericOutput.data(), numericFormat,
#else
            const auto fields = std::sscanf(numericOutput.data(), numericFormat,
#endif
                &detailSlot, &state, &stage, &nativeError);
            detailed = fields == 4 && detailSlot == ordinal &&
                state <= static_cast<unsigned>(WindowsUserspaceAdapterCleanupState::RetiredMibTombstone) &&
                (stage <= 73U || (stage >= 100U && stage <= 115U));
        }
        if (!GetExitCodeProcess(process.get(), &code) || code != 0U || !detailed ||
            (state != static_cast<unsigned>(WindowsUserspaceAdapterCleanupState::Absent) &&
             state != static_cast<unsigned>(WindowsUserspaceAdapterCleanupState::RetiredMibTombstone))) {
            diagnostics::record(diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Protocol, static_cast<std::uint64_t>(slot.engine) + 1U},
                {diagnostics::Field::Operation, 112U},
                {diagnostics::Field::Error, detailed ? state : code},
                {diagnostics::Field::ProbeStage, detailed ? stage : 0U},
                {diagnostics::Field::SystemError, detailed ? nativeError : ERROR_INVALID_DATA},
            });
            return false;
        }
        return waitForWindowsUserspaceSlotRetirement(slot, std::chrono::milliseconds::zero());
    } catch (...) { return false; }
}

} // namespace devour::agent

#endif
