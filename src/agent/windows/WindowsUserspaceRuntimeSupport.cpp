#include "agent/windows/WindowsUserspaceRuntimeSupport.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>
#include <bcrypt.h>
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <cstddef>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

namespace devour::agent {

namespace {
unsigned processSlotOrdinal(const WindowsUserspaceSlotIdentity& slot) noexcept {
    if (!isValidWindowsUserspaceSlotIdentity(slot)) return 0U;
    return (slot.engine == ProtocolEngineKind::Hysteria2 ? 1U : 3U) +
        (slot.slot == WindowsUserspaceSlot::Reserve ? 1U : 0U);
}
std::wstring slotJobName(const unsigned ordinal) {
    return L"Global\\DevourUserspaceEngine-v1-" + std::to_wstring(ordinal);
}
bool privateSlotJob(const HANDLE job) noexcept {
    PSID owner = nullptr;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (GetSecurityInfo(job, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &owner, nullptr, &dacl, nullptr, &descriptor) != ERROR_SUCCESS || !descriptor) return false;
    struct Free { PSECURITY_DESCRIPTOR value; ~Free() { LocalFree(value); } } free{descriptor};
    alignas(SID) std::array<std::byte, SECURITY_MAX_SID_SIZE> systemBytes{}, adminBytes{};
    DWORD systemSize = static_cast<DWORD>(systemBytes.size()), adminSize = static_cast<DWORD>(adminBytes.size());
    const auto system = static_cast<PSID>(systemBytes.data()), admin = static_cast<PSID>(adminBytes.data());
    if (!CreateWellKnownSid(WinLocalSystemSid, nullptr, system, &systemSize) ||
        !CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, admin, &adminSize) ||
        !owner || (!EqualSid(owner, system) && !EqualSid(owner, admin)) || !dacl || !IsValidAcl(dacl) ||
        dacl->AceCount != 2U) return false;
    SECURITY_DESCRIPTOR_CONTROL control = 0U;
    DWORD revision = 0U;
    if (!GetSecurityDescriptorControl(descriptor, &control, &revision) || !(control & SE_DACL_PROTECTED)) return false;
    bool sawSystem = false, sawAdmin = false;
    for (DWORD index = 0U; index < dacl->AceCount; ++index) {
        void* raw = nullptr;
        if (!GetAce(dacl, index, &raw)) return false;
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(raw);
        constexpr auto offset = static_cast<DWORD>(offsetof(ACCESS_ALLOWED_ACE, SidStart));
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE || ace->Header.AceFlags ||
            ace->Header.AceSize < offset + 8U || ace->Mask != JOB_OBJECT_ALL_ACCESS) return false;
        const auto sid = static_cast<PSID>(const_cast<DWORD*>(&ace->SidStart));
        const auto* native = static_cast<const SID*>(sid);
        if (native->SubAuthorityCount > SID_MAX_SUB_AUTHORITIES ||
            ace->Header.AceSize < offset + GetSidLengthRequired(native->SubAuthorityCount) || !IsValidSid(sid)) return false;
        if (EqualSid(sid, system) && !sawSystem) sawSystem = true;
        else if (EqualSid(sid, admin) && !sawAdmin) sawAdmin = true;
        else return false;
    }
    return sawSystem && sawAdmin;
}
std::optional<std::vector<std::uint32_t>> slotJobProcesses(const unsigned ordinal) {
    const auto name = slotJobName(ordinal);
    const auto job = OpenJobObjectW(JOB_OBJECT_QUERY | READ_CONTROL, FALSE, name.c_str());
    if (!job) return GetLastError() == ERROR_FILE_NOT_FOUND ?
        std::optional{std::vector<std::uint32_t>{}} : std::nullopt;
    struct Close { HANDLE value; ~Close() { CloseHandle(value); } } close{job};
    if (!privateSlotJob(job)) return std::nullopt;
    struct ProcessIds { DWORD assigned, count; ULONG_PTR ids[4U]; } ids{};
    if (!QueryInformationJobObject(job, JobObjectBasicProcessIdList, &ids, sizeof(ids), nullptr) ||
        ids.count > 1U || ids.assigned != ids.count) return std::nullopt;
    std::vector<std::uint32_t> result;
    if (ids.count == 1U) {
        if (!ids.ids[0] || ids.ids[0] > (std::numeric_limits<std::uint32_t>::max)()) return std::nullopt;
        result.push_back(static_cast<std::uint32_t>(ids.ids[0]));
    }
    return result;
}
} // namespace

void* makeWindowsUserspaceSlotProcessJob(const WindowsUserspaceSlotIdentity& slot) noexcept {
    try {
        const auto ordinal = processSlotOrdinal(slot);
        if (!ordinal) return nullptr;
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:SYG:SYD:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr)) return nullptr;
        SECURITY_ATTRIBUTES security{sizeof(SECURITY_ATTRIBUTES), descriptor, FALSE};
        SetLastError(ERROR_SUCCESS);
        const auto job = CreateJobObjectW(&security, slotJobName(ordinal).c_str());
        const auto createdError = GetLastError();
        LocalFree(descriptor);
        if (!job) return nullptr;
        // Never adopt a live/ambiguous child from another attempt by name.
        if (createdError == ERROR_ALREADY_EXISTS || !privateSlotJob(job)) {
            CloseHandle(job);
            SetLastError(ERROR_BUSY);
            return nullptr;
        }
        return job;
    } catch (...) { SetLastError(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
}

std::optional<bool> windowsUserspaceSlotProcessRunning(const WindowsUserspaceSlotIdentity& slot) noexcept {
    try {
        const auto ordinal = processSlotOrdinal(slot);
        if (!ordinal) return std::nullopt;
        const auto processes = slotJobProcesses(ordinal);
        return processes ? std::optional{!processes->empty()} : std::nullopt;
    } catch (...) { return std::nullopt; }
}

std::optional<unsigned> windowsUserspaceProcessSlot(const std::uint32_t processId) noexcept {
    try {
        if (!processId) return std::nullopt;
        unsigned found = 0U;
        for (unsigned ordinal = 1U; ordinal <= 4U; ++ordinal) {
            const auto processes = slotJobProcesses(ordinal);
            if (!processes) return std::nullopt;
            if (std::ranges::find(*processes, processId) != processes->end()) {
                if (found) return std::nullopt;
                found = ordinal;
            }
        }
        return found;
    } catch (...) { return std::nullopt; }
}

bool windowsUserspaceProcessSlotIndependent(const WindowsUserspaceSlotIdentity& target,
    const std::optional<unsigned> observedSlot) noexcept
{
    const auto targetOrdinal = processSlotOrdinal(target);
    return targetOrdinal && observedSlot && *observedSlot >= 1U && *observedSlot <= 4U &&
        *observedSlot != targetOrdinal;
}

bool windowsUserspaceEngineImageMatches(const std::wstring_view actualImage,
    const std::wstring_view managedHysteriaImage, const std::wstring_view managedXrayImage) noexcept
{
    const auto same = [&](const std::wstring_view expected) {
        return !actualImage.empty() && !expected.empty() && actualImage.size() == expected.size() &&
            actualImage.size() <= 32767U && actualImage.find(L'\0') == std::wstring_view::npos &&
            expected.find(L'\0') == std::wstring_view::npos &&
            CompareStringOrdinal(actualImage.data(), static_cast<int>(actualImage.size()),
                expected.data(), static_cast<int>(expected.size()), TRUE) == CSTR_EQUAL;
    };
    return same(managedHysteriaImage) || same(managedXrayImage);
}

namespace {

WireGuardIpPrefix ipv4(const std::uint8_t tail) {
    WireGuardIpPrefix result;
    result.address.family = WireGuardAddressFamily::Ipv4;
    result.address.bytes[0] = 100U;
    result.address.bytes[1] = 100U;
    result.address.bytes[2] = 100U;
    result.address.bytes[3] = tail;
    result.prefixLength = 30U;
    return result;
}

WireGuardIpPrefix ipv6(const std::uint8_t tail) {
    WireGuardIpPrefix result;
    result.address.family = WireGuardAddressFamily::Ipv6;
    result.address.bytes = {0x20U, 0x01U, 0U, 0U, 0U, 0U, 0U, 0U,
        0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, tail};
    result.prefixLength = 126U;
    return result;
}

const std::array<WindowsUserspaceSlotIdentity, 4U>& identities() {
    static const std::array<WindowsUserspaceSlotIdentity, 4U> values{{
        {ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary, "DevourHy2",
            {0x8dU, 0xfeU, 0x71U, 0xd5U, 0x99U, 0xeaU, 0x07U, 0x48U,
             0xd7U, 0x9bU, 0xe7U, 0x04U, 0x3fU, 0xa6U, 0xc7U, 0xb9U},
            ipv4(101U), ipv6(0xf1U), (std::numeric_limits<std::uint64_t>::max)()},
        {ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Reserve, "DevourHy2S1",
            {0x85U, 0x28U, 0xc4U, 0xf1U, 0x12U, 0x0bU, 0x51U, 0x35U,
             0x9aU, 0x6dU, 0x20U, 0x1eU, 0x8bU, 0x0aU, 0x09U, 0xf8U},
            ipv4(109U), ipv6(0xf9U), (std::numeric_limits<std::uint64_t>::max)() - 5U},
        {ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary, "DevourXray",
            {0xe8U, 0x2fU, 0xebU, 0x60U, 0x19U, 0x6eU, 0xa4U, 0x60U,
             0x49U, 0xb3U, 0x0aU, 0xcdU, 0x79U, 0x3aU, 0xf8U, 0xadU},
            ipv4(105U), ipv6(0xf5U), (std::numeric_limits<std::uint64_t>::max)() - 1U},
        {ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve, "DevourXrayS1",
            {0x64U, 0xacU, 0x3dU, 0x09U, 0x39U, 0x8aU, 0x98U, 0xb9U,
             0x3dU, 0x66U, 0x98U, 0x77U, 0xbeU, 0x00U, 0x07U, 0xe4U},
            ipv4(113U), ipv6(0xfdU), (std::numeric_limits<std::uint64_t>::max)() - 6U},
    }};
    return values;
}

bool lowerHex(const std::span<const std::uint8_t> bytes) noexcept {
    return std::all_of(bytes.begin(), bytes.end(), [](const std::uint8_t value) {
        return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
    });
}

class Handle final {
public:
    Handle() = default;
    explicit Handle(HANDLE value) noexcept : value_(value) {}
    ~Handle() { if (value_ && value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            Handle previous(std::exchange(value_, std::exchange(other.value_, nullptr)));
        }
        return *this;
    }
    HANDLE get() const noexcept { return value_; }
private:
    HANDLE value_{nullptr};
};

[[nodiscard]] DWORD makeEngineToken(const WindowsEnginePrivileges privileges, HANDLE* token) {
    const bool retainDriverLoad = privileges == WindowsEnginePrivileges::WintunDeviceInstallation;
    if (!retainDriverLoad && privileges != WindowsEnginePrivileges::ExistingAdapter) return ERROR_INVALID_PARAMETER;
    HANDLE raw = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY, &raw))
        return GetLastError();
    const Handle parent(raw);
    LUID traverse{}, loadDriver{};
    if (!LookupPrivilegeValueW(nullptr, L"SeChangeNotifyPrivilege", &traverse) ||
        (retainDriverLoad && !LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &loadDriver))) return GetLastError();
    DWORD size = 0;
    if (GetTokenInformation(parent.get(), TokenPrivileges, nullptr, 0U, &size) ||
        GetLastError() != ERROR_INSUFFICIENT_BUFFER || size < sizeof(DWORD)) return ERROR_INVALID_DATA;
    std::vector<std::uint8_t> bytes(size);
    if (!GetTokenInformation(parent.get(), TokenPrivileges, bytes.data(), size, &size)) return GetLastError();
    const auto& available = *reinterpret_cast<const TOKEN_PRIVILEGES*>(bytes.data());
    const auto sameLuid = [](const LUID& left, const LUID& right) {
        return left.LowPart == right.LowPart && left.HighPart == right.HighPart;
    };
    std::vector<LUID_AND_ATTRIBUTES> removed;
    for (DWORD index = 0; index < available.PrivilegeCount; ++index) {
        const auto& candidate = available.Privileges[index];
        if (!sameLuid(candidate.Luid, traverse) && !(retainDriverLoad && sameLuid(candidate.Luid, loadDriver)))
            removed.push_back(candidate);
    }
    // Wintun creates the software device and may stage its driver on first use.
    // Keep driver loading available, with its source token's enabled state.
    return CreateRestrictedToken(parent.get(), 0U, 0U, nullptr,
        static_cast<DWORD>(removed.size()), removed.data(), 0U, nullptr, token) ? ERROR_SUCCESS : GetLastError();
}

std::uint64_t creationTime(HANDLE process) noexcept {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0U;
    return (static_cast<std::uint64_t>(created.dwHighDateTime) << 32U) |
        created.dwLowDateTime;
}

class ProcessWitness final : public IWindowsUserspaceProcessWitness {
public:
    ProcessWitness(Handle process, Handle job, WindowsUserspaceProcessIdentity identity)
        : process_(std::move(process)), job_(std::move(job)), identity_(identity) {}

    WindowsUserspaceProcessIdentity identity() const noexcept override { return identity_; }

    bool aliveInOwnedJob() const noexcept override {
        BOOL inJob = FALSE;
        return identity_.processId != 0U && identity_.processToken != 0U &&
            identity_.creationTime100ns != 0U &&
            WaitForSingleObject(process_.get(), 0U) == WAIT_TIMEOUT &&
            GetProcessId(process_.get()) == identity_.processId &&
            creationTime(process_.get()) == identity_.creationTime100ns &&
            IsProcessInJob(process_.get(), job_.get(), &inJob) && inJob;
    }

    WindowsUserspaceListenerState listenerState(const std::uint16_t port) const noexcept override {
        try {
            if (port == 0U || !aliveInOwnedJob()) return WindowsUserspaceListenerState::Unavailable;
            ULONG size = 0U;
            const auto first = GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET,
                TCP_TABLE_OWNER_PID_LISTENER, 0U);
            constexpr ULONG MaximumTableBytes = 4U * 1024U * 1024U;
            if (first != ERROR_INSUFFICIENT_BUFFER || size < sizeof(DWORD) ||
                size > MaximumTableBytes) return WindowsUserspaceListenerState::Unavailable;
            std::vector<std::uint8_t> bytes(size);
            if (GetExtendedTcpTable(bytes.data(), &size, FALSE, AF_INET,
                    TCP_TABLE_OWNER_PID_LISTENER, 0U) != NO_ERROR ||
                size > bytes.size() || size < offsetof(MIB_TCPTABLE_OWNER_PID, table))
                return WindowsUserspaceListenerState::Unavailable;
            const auto* table = reinterpret_cast<const MIB_TCPTABLE_OWNER_PID*>(bytes.data());
            const auto available = (size - offsetof(MIB_TCPTABLE_OWNER_PID, table)) /
                sizeof(MIB_TCPROW_OWNER_PID);
            if (table->dwNumEntries > available) return WindowsUserspaceListenerState::Unavailable;
            std::size_t owned = 0U;
            for (DWORD index = 0U; index < table->dwNumEntries; ++index) {
                const auto& row = table->table[index];
                if (ntohs(static_cast<u_short>(row.dwLocalPort)) != port) continue;
                if (row.dwLocalAddr == htonl(INADDR_ANY))
                    return WindowsUserspaceListenerState::ForeignOrAmbiguous;
                if (row.dwLocalAddr != htonl(INADDR_LOOPBACK)) continue;
                if (row.dwOwningPid != identity_.processId || ++owned > 1U)
                    return WindowsUserspaceListenerState::ForeignOrAmbiguous;
            }
            if (!aliveInOwnedJob()) return WindowsUserspaceListenerState::Unavailable;
            return owned == 1U ? WindowsUserspaceListenerState::Owned
                              : WindowsUserspaceListenerState::Missing;
        } catch (...) { return WindowsUserspaceListenerState::Unavailable; }
    }
private:
    Handle process_;
    Handle job_;
    WindowsUserspaceProcessIdentity identity_;
};

std::optional<std::uint16_t> portCandidate() noexcept {
    WSADATA data{};
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return std::nullopt;
    struct WinsockOwner { ~WinsockOwner() { WSACleanup(); } } winsock;
    const SOCKET listener = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, nullptr, 0U,
        WSA_FLAG_NO_HANDLE_INHERIT);
    if (listener == INVALID_SOCKET) return std::nullopt;
    struct SocketOwner { SOCKET socket; ~SocketOwner() { closesocket(socket); } } owned{listener};
    const BOOL exclusive = TRUE;
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
            reinterpret_cast<const char*>(&exclusive), static_cast<int>(sizeof(exclusive))) != 0 ||
        bind(listener, reinterpret_cast<const sockaddr*>(&address), static_cast<int>(sizeof(address))) != 0)
        return std::nullopt;
    int size = static_cast<int>(sizeof(address));
    if (getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size) != 0 ||
        size != static_cast<int>(sizeof(address)) || address.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        address.sin_port == 0U) return std::nullopt;
    return ntohs(address.sin_port);
}

} // namespace

std::uint32_t createRestrictedWindowsEngineProcess(const WindowsEnginePrivileges privileges,
    const std::filesystem::path& executable, wchar_t* commandLine, const std::uint32_t creationFlags,
    void* startupInformation, void* processInformation) noexcept
{
    try {
        if (!(creationFlags & CREATE_SUSPENDED) || (creationFlags & CREATE_BREAKAWAY_FROM_JOB))
            return ERROR_INVALID_PARAMETER;
        HANDLE rawToken = nullptr;
        const auto tokenError = makeEngineToken(privileges, &rawToken);
        if (tokenError != ERROR_SUCCESS) return tokenError;
        const Handle token(rawToken);
        const BOOL inheritHandles = (creationFlags & EXTENDED_STARTUPINFO_PRESENT) != 0;
        if (!CreateProcessAsUserW(token.get(), executable.c_str(), commandLine,
                nullptr, nullptr, inheritHandles, creationFlags, nullptr, executable.parent_path().c_str(),
                static_cast<LPSTARTUPINFOW>(startupInformation), static_cast<LPPROCESS_INFORMATION>(processInformation)))
            return GetLastError();
        return ERROR_SUCCESS;
    } catch (...) {
        return ERROR_NOT_ENOUGH_MEMORY;
    }
}

bool configureWindowsEngineJob(void* job, const bool killOnClose) noexcept
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (killOnClose) limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    limits.BasicLimitInformation.ActiveProcessLimit = 1U;
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{
        JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD | JOB_OBJECT_UILIMIT_WRITECLIPBOARD |
        JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS | JOB_OBJECT_UILIMIT_GLOBALATOMS |
        JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS};
    // Apply UI restrictions after assignment and before the first ResumeThread.
    // Windows refuses assignment into a job whose UI restrictions are already set
    // when the process inherited an outer job from the service host.
    return (killOnClose || SetInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui))) &&
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits));
}

const WindowsUserspaceSlotIdentity& windowsUserspaceSlotIdentity(
    const ProtocolEngineKind engine, const WindowsUserspaceSlot slot) {
    const auto& values = identities();
    const auto found = std::find_if(values.begin(), values.end(), [&](const auto& value) {
        return value.engine == engine && value.slot == slot;
    });
    if (found == values.end()) throw std::invalid_argument("invalid userspace slot");
    return *found;
}

bool isValidWindowsUserspaceSlotIdentity(const WindowsUserspaceSlotIdentity& identity) noexcept {
    try {
        const auto& expected = windowsUserspaceSlotIdentity(identity.engine, identity.slot);
        return identity.tunName == expected.tunName && identity.adapterGuid == expected.adapterGuid &&
            identity.ipv4Address == expected.ipv4Address && identity.ipv6Address == expected.ipv6Address &&
            identity.endpointLeaseKey == expected.endpointLeaseKey;
    } catch (...) { return false; }
}

bool isValidWindowsUserspaceProxyRenderView(const WindowsUserspaceProxyRenderView view) noexcept {
    return view.port != 0U && view.username.size() == 32U && view.password.size() == 64U &&
        lowerHex(std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(view.username.data()), view.username.size())) &&
        lowerHex(view.password);
}

std::shared_ptr<const WindowsUserspaceProxyAccess> makeWindowsUserspaceProxyAccess() noexcept {
    try {
        std::array<std::uint8_t, 48U> random{};
        struct RandomOwner { std::span<std::uint8_t> bytes; ~RandomOwner() { profile::secureWipe(bytes); } } wipe{random};
        if (BCryptGenRandom(nullptr, random.data(), static_cast<ULONG>(random.size()),
                BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) return {};
        const auto port = portCandidate();
        if (!port) return {};
        constexpr std::string_view Hex = "0123456789abcdef";
        auto access = std::make_shared<WindowsUserspaceProxyAccess>();
        access->port = *port;
        access->username.reserve(32U);
        for (std::size_t index = 0U; index < 16U; ++index) {
            access->username.push_back(Hex[random[index] >> 4U]);
            access->username.push_back(Hex[random[index] & 15U]);
        }
        std::vector<std::uint8_t> password;
        password.reserve(64U);
        for (std::size_t index = 16U; index < random.size(); ++index) {
            password.push_back(static_cast<std::uint8_t>(Hex[random[index] >> 4U]));
            password.push_back(static_cast<std::uint8_t>(Hex[random[index] & 15U]));
        }
        access->password = profile::SecretBytes(std::move(password));
        return access;
    } catch (...) { return {}; }
}

std::shared_ptr<const IWindowsUserspaceProcessWitness> makeWindowsUserspaceProcessWitness(
    void* actualChildProcess, void* actualKillOnCloseJob, const std::uint64_t processToken) noexcept {
    try {
        if (!actualChildProcess || actualChildProcess == INVALID_HANDLE_VALUE ||
            !actualKillOnCloseJob || actualKillOnCloseJob == INVALID_HANDLE_VALUE || processToken == 0U) return {};
        HANDLE rawProcess = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), actualChildProcess, GetCurrentProcess(), &rawProcess,
                PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0U)) return {};
        Handle process(rawProcess);
        HANDLE rawJob = nullptr;
        if (!DuplicateHandle(GetCurrentProcess(), actualKillOnCloseJob, GetCurrentProcess(), &rawJob,
                JOB_OBJECT_QUERY, FALSE, 0U)) return {};
        Handle job(rawJob);
        const WindowsUserspaceProcessIdentity identity{
            processToken, GetProcessId(process.get()), creationTime(process.get())};
        auto witness = std::make_shared<ProcessWitness>(std::move(process), std::move(job), identity);
        return witness->aliveInOwnedJob() ? std::move(witness)
            : std::shared_ptr<const IWindowsUserspaceProcessWitness>{};
    } catch (...) { return {}; }
}

} // namespace devour::agent

#endif
