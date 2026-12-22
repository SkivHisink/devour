#include "agent/windows/WindowsOpenVpnRuntime.h"

#ifdef _WIN32

#include "agent/OpenVpnClientConfig.h"
#include "agent/OpenVpnLanProfile.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsOpenVpnLogReadiness.h"
#include "agent/windows/WindowsPipeIoRetention.h"
#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "diagnostics/DiagnosticLog.h"

#define NOMINMAX
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <sddl.h>
#include <ws2tcpip.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <charconv>
#include <cstring>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumOpenVpnConfigurationBytes = 128U * 1024U;

void recordOpenVpnFailure(const WindowsOpenVpnStartFailure& failure,
    const std::uint64_t operation = 113U) noexcept
{
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::OpenVpn) + 1U},
        {diagnostics::Field::Operation, operation},
        {diagnostics::Field::ProbeStage, static_cast<std::uint64_t>(failure.stage)},
        {diagnostics::Field::SystemError, failure.systemError},
        {diagnostics::Field::Error, static_cast<std::uint64_t>(failure.category)},
        {diagnostics::Field::Count, failure.exitCode.has_value() ? 1U : 0U},
        {diagnostics::Field::AdapterError, static_cast<std::uint64_t>(windowsOpenVpnFailureAdapterError(failure))},
    });
    if (failure.exitCode) diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::OpenVpn) + 1U},
        {diagnostics::Field::Operation, 114U},
        {diagnostics::Field::SystemError, *failure.exitCode},
    });
}

[[nodiscard]] WindowsOpenVpnFailureCategory classifyOpenVpnFailureLine(std::string_view line) noexcept
{
    using Category = WindowsOpenVpnFailureCategory;
    if (line.empty() || line.size() > 1024U || !std::ranges::all_of(line,
        [](const char value) { return value >= ' ' && value <= '~'; })) return Category::None;
    const auto dot = line.find('.');
    if (dot == std::string_view::npos || dot == 0U || dot > 19U || line.size() <= dot + 8U ||
        line[dot + 7U] != ' ') return Category::None;
    const auto decimal = [](const std::string_view text) {
        return !text.empty() && std::ranges::all_of(text,
            [](const char value) { return value >= '0' && value <= '9'; });
    };
    const auto secondsText = line.substr(0U, dot);
    std::uint64_t seconds = 0U;
    if (!decimal(secondsText) || (dot > 1U && line.front() == '0') ||
        !decimal(line.substr(dot + 1U, 6U)) ||
        std::from_chars(secondsText.data(), secondsText.data() + secondsText.size(), seconds).ec != std::errc{} ||
        seconds > static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)())) return Category::None;
    line.remove_prefix(dot + 8U);
    const auto separator = line.find(' ');
    if (separator == std::string_view::npos || separator == 0U || separator > 8U ||
        (separator > 1U && line.front() == '0')) return Category::None;
    std::uint32_t flags = 0U;
    const auto parsed = std::from_chars(line.data(), line.data() + separator, flags, 16);
    if (parsed.ec != std::errc{} || parsed.ptr != line.data() + separator) return Category::None;
    const auto body = line.substr(separator + 1U);
    if (body.empty()) return Category::None;
    // Pinned OpenVPN 2.7.5 push.c receive_auth_failed(), ssl.c, ssl_verify*.c
    // and error.h M_FATAL/M_USAGE_SMALL. Server text is only ever discarded.
    constexpr std::string_view Auth = "AUTH: Received control message: AUTH_FAILED";
    if (body == Auth || (body.starts_with(Auth) && body.size() > Auth.size() && body[Auth.size()] == ','))
        return Category::Authentication;
    if (body.starts_with("VERIFY ERROR:") || body.starts_with("VERIFY X509NAME ERROR:") ||
        body.starts_with("VERIFY KU ERROR") || body.starts_with("VERIFY EKU ERROR") ||
        body.starts_with("TLS Error: Certificate verification failed")) return Category::Certificate;
    if (body.starts_with("TLS Error:") || body.starts_with("TLS ERROR:")) return Category::TlsHandshake;
    return (flags & (0x10U | 0x2000U)) != 0U ? Category::Fatal : Category::None;
}

class UniqueHandle final {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(handle) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }
    ~UniqueHandle() { reset(); }
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept
    {
        return handle_ != nullptr && handle_ != INVALID_HANDLE_VALUE;
    }
    void reset(HANDLE handle = nullptr) noexcept
    {
        if (valid()) {
            CloseHandle(handle_);
        }
        handle_ = handle;
    }

private:
    HANDLE handle_{nullptr};
};

class LocalMemory final {
public:
    explicit LocalMemory(void* value = nullptr) noexcept : value_(value) {}
    LocalMemory(const LocalMemory&) = delete;
    LocalMemory& operator=(const LocalMemory&) = delete;
    ~LocalMemory()
    {
        if (value_ != nullptr) {
            LocalFree(value_);
        }
    }
    [[nodiscard]] void* get() const noexcept { return value_; }

private:
    void* value_{nullptr};
};

struct AttributeList final {
    AttributeList() = default;
    AttributeList(const AttributeList&) = delete;
    AttributeList& operator=(const AttributeList&) = delete;
    ~AttributeList()
    {
        if (value != nullptr) {
            DeleteProcThreadAttributeList(value);
        }
    }
    std::vector<std::byte> storage;
    LPPROC_THREAD_ATTRIBUTE_LIST value{nullptr};
};

template<std::size_t Count>
[[nodiscard]] bool initializeHandleList(
    AttributeList& attributes,
    const std::array<HANDLE, Count>& inheritedHandles)
{
    SIZE_T bytes = 0U;
    InitializeProcThreadAttributeList(nullptr, 1U, 0U, &bytes);
    if (bytes == 0U) {
        return false;
    }
    attributes.storage.resize(bytes);
    attributes.value = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(
        attributes.storage.data());
    if (!InitializeProcThreadAttributeList(
            attributes.value, 1U, 0U, &bytes)) {
        attributes.value = nullptr;
        return false;
    }
    return UpdateProcThreadAttribute(
               attributes.value, 0U,
               PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
               const_cast<HANDLE*>(inheritedHandles.data()),
               sizeof(inheritedHandles), nullptr, nullptr) != FALSE;
}

[[nodiscard]] bool configureKillJob(const HANDLE job, const bool killOnClose = true) noexcept
{
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION information{};
    information.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if (killOnClose) information.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    information.BasicLimitInformation.ActiveProcessLimit = 1U;
    return SetInformationJobObject(
               job, JobObjectExtendedLimitInformation,
               &information, sizeof(information)) != FALSE;
}

[[nodiscard]] bool processAlive(const HANDLE process) noexcept
{
    DWORD exitCode = 0U;
    return GetExitCodeProcess(process, &exitCode) != FALSE &&
        exitCode == STILL_ACTIVE;
}

[[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
    const std::wstring& alias) noexcept
{
    NET_LUID luid{};
    return ConvertInterfaceAliasToLuid(alias.c_str(), &luid) == NO_ERROR &&
            luid.Value != 0U
        ? std::optional<std::uint64_t>{luid.Value}
        : std::nullopt;
}

[[nodiscard]] std::optional<std::pair<std::uint64_t, std::uint64_t>>
interfaceCounters(const std::uint64_t luidValue) noexcept
{
    MIB_IF_ROW2 row{};
    row.InterfaceLuid.Value = luidValue;
    if (GetIfEntry2(&row) != NO_ERROR) {
        return std::nullopt;
    }
    return std::pair<std::uint64_t, std::uint64_t>{
        row.InOctets, row.OutOctets};
}

[[nodiscard]] bool writeAll(
    const HANDLE pipe, const std::span<const std::uint8_t> bytes, DWORD& nativeError) noexcept
{
    if (bytes.empty() || bytes.size() > MaximumOpenVpnConfigurationBytes) {
        return false;
    }
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        DWORD written = 0U;
        const DWORD remaining = static_cast<DWORD>(bytes.size() - offset);
        if (!WriteFile(pipe, bytes.data() + offset, remaining, &written, nullptr)) {
            nativeError = GetLastError();
            return false;
        }
        if (written == 0U) {
            nativeError = ERROR_WRITE_FAULT;
            return false;
        }
        offset += written;
    }
    return true;
}

struct OpenVpnConfigurationWrite final {
    HANDLE pipe{nullptr};
    HANDLE thread{nullptr};
    std::vector<std::uint8_t> bytes;
    std::atomic<bool> cancelled{false};
    std::atomic<bool> completed{false};
    std::atomic<DWORD> nativeError{ERROR_SUCCESS};
    ~OpenVpnConfigurationWrite() {
        profile::secureWipe(bytes);
        if (thread) CloseHandle(thread);
        if (pipe) CloseHandle(pipe);
    }
    static DWORD WINAPI run(void* context) noexcept {
        auto& state = *static_cast<OpenVpnConfigurationWrite*>(context);
        DWORD error = ERROR_CANCELLED;
        bool completed = false;
        if (!state.cancelled.load()) {
            error = ERROR_SUCCESS;
            completed = writeAll(state.pipe, state.bytes, error);
        }
        state.nativeError.store(error);
        state.completed.store(completed);
        return 0U;
    }
};

// The primary and dedicated LAN child are the complete OpenVPN namespace.
// A kernel-stalled synchronous write retains its exact buffer/handle until
// terminal completion, with no detached unbounded queue or dangling memory.
detail::WindowsPipeIoRetention<OpenVpnConfigurationWrite, 2U> RetainedOpenVpnConfigWrites;

struct OpenVpnParentWatcher {
    UniqueHandle process;
    UniqueHandle job;
};

std::optional<OpenVpnParentWatcher> startOpenVpnParentWatcher(
    const HANDLE child, const HANDLE exitEvent, DWORD& nativeError)
{
    nativeError = ERROR_SUCCESS;
    const auto failedNative = [&]() -> std::optional<OpenVpnParentWatcher> {
        nativeError = GetLastError();
        return std::nullopt;
    };
    const auto sid = currentProcessUserSid();
    const auto image = currentProcessImagePath();
    if (!sid || *sid != L"S-1-5-18" || !image ||
        (image->filename() != L"DevourVpnAgent.exe" && image->filename() != L"devour-vpn-agent.exe")) return std::nullopt;
    UniqueHandle imageLock(CreateFileW(image->c_str(), GENERIC_READ, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!imageLock.valid()) return failedNative();
    HANDLE rawParent = nullptr, rawChild = nullptr, rawExit = nullptr;
    UniqueHandle parent, heldChild, event;
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(),
        &rawParent, SYNCHRONIZE, TRUE, 0U)) return failedNative();
    parent.reset(rawParent);
    if (!DuplicateHandle(GetCurrentProcess(), child, GetCurrentProcess(),
        &rawChild, SYNCHRONIZE, TRUE, 0U)) return failedNative();
    heldChild.reset(rawChild);
    if (!DuplicateHandle(GetCurrentProcess(), exitEvent, GetCurrentProcess(),
        &rawExit, EVENT_MODIFY_STATE, TRUE, 0U)) return failedNative();
    event.reset(rawExit);
    AttributeList attributes;
    const std::array inheritedHandles{parent.get(), heldChild.get(), event.get()};
    if (!initializeHandleList(attributes, inheritedHandles)) return failedNative();
    std::wstring command = L"\"" + image->native() + L"\" --watch-openvpn-parent " +
        std::to_wstring(reinterpret_cast<std::uintptr_t>(parent.get())) + L" " +
        std::to_wstring(reinterpret_cast<std::uintptr_t>(heldChild.get())) + L" " +
        std::to_wstring(reinterpret_cast<std::uintptr_t>(event.get()));
    command.push_back(L'\0');
    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.lpAttributeList = attributes.value;
    OpenVpnParentWatcher watcher;
    watcher.job.reset(CreateJobObjectW(nullptr, nullptr));
    if (!watcher.job.valid() || !configureKillJob(watcher.job.get(), false)) return failedNative();
    PROCESS_INFORMATION created{};
    if (!CreateProcessW(image->c_str(), command.data(), nullptr, nullptr, TRUE,
            CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            nullptr, image->parent_path().c_str(), &startup.StartupInfo, &created)) return failedNative();
    watcher.process.reset(created.hProcess);
    UniqueHandle thread(created.hThread);
    if (!AssignProcessToJobObject(watcher.job.get(), watcher.process.get()) ||
        ResumeThread(thread.get()) == static_cast<DWORD>(-1)) {
        nativeError = GetLastError();
        // This trusted watcher has never resumed and has no PnP authority.
        static_cast<void>(TerminateProcess(watcher.process.get(), ERROR_PROCESS_ABORTED));
        static_cast<void>(WaitForSingleObject(watcher.process.get(), 500U));
        return std::nullopt;
    }
    if (WaitForSingleObject(watcher.process.get(), 0U) != WAIT_TIMEOUT) return std::nullopt;
    return std::optional<OpenVpnParentWatcher>{std::move(watcher)};
}

[[nodiscard]] std::optional<std::wstring> createExitEventName()
{
    GUID guid{};
    if (CoCreateGuid(&guid) != S_OK) {
        return std::nullopt;
    }
    std::array<wchar_t, 40U> encoded{};
    if (StringFromGUID2(
            guid, encoded.data(), static_cast<int>(encoded.size())) <= 0) {
        return std::nullopt;
    }
    return L"Global\\DevourOpenVpnExit-" + std::wstring(encoded.data());
}

[[nodiscard]] std::optional<UniqueHandle> createExitEvent(
    const std::wstring& name, DWORD& nativeError)
{
    PSECURITY_DESCRIPTOR rawDescriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;;GA;;;SY)(A;;GA;;;BA)", SDDL_REVISION_1,
            &rawDescriptor, nullptr)) {
        nativeError = GetLastError();
        return std::nullopt;
    }
    const LocalMemory descriptor(rawDescriptor);
    SECURITY_ATTRIBUTES security{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = descriptor.get(),
        .bInheritHandle = FALSE,
    };
    SetLastError(ERROR_SUCCESS);
    UniqueHandle event(CreateEventW(
        &security, TRUE, FALSE, name.c_str()));
    nativeError = GetLastError();
    if (!event.valid() || nativeError == ERROR_ALREADY_EXISTS) {
        return std::nullopt;
    }
    return event;
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4U> bytes) noexcept
{
    WireGuardIpAddress result;
    result.family = WireGuardAddressFamily::Ipv4;
    std::ranges::copy(bytes, result.bytes.begin());
    return result;
}

[[nodiscard]] std::vector<WireGuardIpPrefix> interfaceIpv4Addresses(
    const std::uint64_t luidValue) noexcept
{
    std::vector<WireGuardIpPrefix> result;
    PMIB_UNICASTIPADDRESS_TABLE rawTable = nullptr;
    if (GetUnicastIpAddressTable(AF_INET, &rawTable) != NO_ERROR ||
        rawTable == nullptr) {
        return result;
    }
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE,
                          decltype(&FreeMibTable)>
        table(rawTable, &FreeMibTable);
    for (ULONG index = 0U; index < table->NumEntries; ++index) {
        const auto& row = table->Table[index];
        if (row.InterfaceLuid.Value != luidValue ||
            row.Address.si_family != AF_INET ||
            row.DadState != IpDadStatePreferred ||
            row.OnLinkPrefixLength > 32U ||
            result.size() >= 4U) {
            continue;
        }
        WireGuardIpPrefix prefix;
        prefix.address.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(prefix.address.bytes.data(),
                    &row.Address.Ipv4.sin_addr, sizeof(IN_ADDR));
        prefix.prefixLength = row.OnLinkPrefixLength;
        if (!isValidWireGuardEndpointAddress(prefix.address) ||
            std::ranges::find(result, prefix) != result.end()) {
            continue;
        }
        result.push_back(prefix);
    }
    return result;
}

[[nodiscard]] std::optional<WireGuardIpAddress> tapDhcpGateway(
    const std::uint64_t luidValue, const std::span<const WireGuardIpPrefix> addresses,
    bool* const dhcpEnabled = nullptr) noexcept
{
    if (dhcpEnabled) *dhcpEnabled = false;
    try {
        ULONG size = 15000U;
        std::vector<std::uint8_t> buffer(size);
        auto* first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
        auto result = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, first, &size);
        if (result == ERROR_BUFFER_OVERFLOW && size <= 1024U * 1024U) {
            buffer.resize(size);
            first = reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data());
            result = GetAdaptersAddresses(AF_INET, GAA_FLAG_INCLUDE_PREFIX, nullptr, first, &size);
        }
        if (result != NO_ERROR) return std::nullopt;
        for (auto* entry = first; entry; entry = entry->Next) {
            if (entry->Luid.Value != luidValue) continue;
            if (entry->IfType != IF_TYPE_ETHERNET_CSMACD || !(entry->Flags & IP_ADAPTER_DHCP_ENABLED)) return std::nullopt;
            if (dhcpEnabled) *dhcpEnabled = true;
            if (entry->OperStatus != IfOperStatusUp ||
                !entry->Dhcpv4Server.lpSockaddr || entry->Dhcpv4Server.iSockaddrLength < sizeof(SOCKADDR_IN) ||
                entry->Dhcpv4Server.lpSockaddr->sa_family != AF_INET) return std::nullopt;
            WireGuardIpAddress peer;
            peer.family = WireGuardAddressFamily::Ipv4;
            const auto* native = reinterpret_cast<const SOCKADDR_IN*>(entry->Dhcpv4Server.lpSockaddr);
            std::memcpy(peer.bytes.data(), &native->sin_addr, sizeof(native->sin_addr));
            return isValidWindowsLanGateway(addresses, peer) ? std::optional{peer} : std::nullopt;
        }
    } catch (...) {}
    return std::nullopt;
}

[[nodiscard]] std::optional<std::uint16_t> interfaceIpv4Mtu(const std::uint64_t luid) noexcept
{
    MIB_IPINTERFACE_ROW row{};
    InitializeIpInterfaceEntry(&row);
    row.Family = AF_INET;
    row.InterfaceLuid.Value = luid;
    if (GetIpInterfaceEntry(&row) != NO_ERROR || row.NlMtu < 1280U || row.NlMtu > 9000U) return std::nullopt;
    return static_cast<std::uint16_t>(row.NlMtu);
}

[[nodiscard]] std::optional<WireGuardIpAddress> primaryIpv4Source(
    const WindowsPrimaryVpnTransport& binding) noexcept
{
    if (!isValidLocalAgentTunnelRoute(binding.route) || binding.instanceHandle == 0U || binding.generation == 0U)
        return std::nullopt;
    for (const auto& text : binding.route.sourceAddresses) {
        IN_ADDR parsed{};
        if (InetPtonA(AF_INET, text.c_str(), &parsed) != 1) continue;
        WireGuardIpAddress address;
        address.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(address.bytes.data(), &parsed, sizeof(parsed));
        if (isValidWireGuardEndpointAddress(address)) return address;
    }
    return std::nullopt;
}

[[nodiscard]] WireGuardConfiguration openVpnNetworkConfiguration(
    const WireGuardEndpoint& endpoint,
    const std::uint16_t mtu,
    std::vector<WireGuardIpPrefix> addresses,
    const std::vector<WireGuardIpPrefix>& lanRoutes = {})
{
    if (addresses.empty()) {
        throw std::invalid_argument("OpenVPN did not negotiate IPv4");
    }
    WireGuardConfiguration result;
    result.interfaceConfiguration.addresses = std::move(addresses);
    if (lanRoutes.empty()) result.interfaceConfiguration.dnsServers = {ipv4({1U, 1U, 1U, 1U})};
    result.interfaceConfiguration.mtu = mtu;
    result.peer.endpoint = endpoint;
    result.peer.allowedNetworks = lanRoutes.empty()
        ? std::vector<WireGuardIpPrefix>{{.address = ipv4({0U, 0U, 0U, 0U}), .prefixLength = 0U}}
        : lanRoutes;
    return result;
}

[[nodiscard]] std::filesystem::path sibling(
    const WindowsOpenVpnRuntimeConfiguration& configuration,
    const wchar_t* const filename)
{
    return configuration.executablePath.parent_path() / filename;
}

[[nodiscard]] bool fileMatches(
    const std::filesystem::path& path,
    const std::string_view expected) noexcept
{
    const auto actual = fileSha256(path);
    return actual.has_value() && sha256Equals(*actual, expected);
}

} // namespace

VpnAdapterError windowsOpenVpnFailureAdapterError(const WindowsOpenVpnStartFailure& failure) noexcept
{
    switch (failure.category) {
    case WindowsOpenVpnFailureCategory::Authentication: return VpnAdapterError::Unauthorized;
    case WindowsOpenVpnFailureCategory::Certificate: return VpnAdapterError::CertificatePinFailure;
    case WindowsOpenVpnFailureCategory::TlsHandshake: return VpnAdapterError::ConnectDeadlineExceeded;
    default: break;
    }
    if (failure.exitCode) return VpnAdapterError::EngineExited;
    return failure.stage == WindowsOpenVpnStartStage::Readiness && failure.category == WindowsOpenVpnFailureCategory::None &&
        failure.systemError == WAIT_TIMEOUT ? VpnAdapterError::ConnectDeadlineExceeded : VpnAdapterError::EngineStartFailure;
}

void WindowsOpenVpnFailureLog::consumeLine() noexcept
{
    if (!overflow_) {
        const auto length = size_ > 0U && line_[size_ - 1U] == '\r' ? size_ - 1U : size_;
        const auto observed = classifyOpenVpnFailureLine(std::string_view(line_.data(), length));
        if (observed > category_) category_ = observed;
    }
    std::ranges::fill(line_, '\0');
    size_ = 0U;
    overflow_ = false;
}

void WindowsOpenVpnFailureLog::consumeChunk(const std::string_view chunk) noexcept
{
    for (const char value : chunk) {
        if (value == '\n') consumeLine();
        else if (size_ < line_.size() && !overflow_) line_[size_++] = value;
        else overflow_ = true;
    }
}

void WindowsOpenVpnFailureLog::finish() noexcept { consumeLine(); }

detail::WindowsOpenVpnProcessCreation detail::createWindowsOpenVpnProcess(
    const std::filesystem::path& executable, wchar_t* const commandLine,
    const std::uint32_t creationFlags, void* const startupInformation, void* const processInformation)
{
    const auto error = createRestrictedWindowsEngineProcess(WindowsEnginePrivileges::ExistingAdapter, executable,
        commandLine, creationFlags, startupInformation, processInformation);
    return {.created = error == ERROR_SUCCESS, .systemError = error};
}

bool detail::allowWindowsOpenVpnManagedChildToFinish(void* const job) noexcept
{ return job && configureWindowsEngineJob(job, false); }

bool detail::stopWindowsOpenVpnProcessGracefully(void* const process, void* const exitEvent,
    const std::chrono::milliseconds timeout) noexcept
{
    if (!process) return false;
    const auto observed = WaitForSingleObject(static_cast<HANDLE>(process), 0U);
    if (observed == WAIT_OBJECT_0) return true;
    if (observed != WAIT_TIMEOUT || !exitEvent || !SetEvent(static_cast<HANDLE>(exitEvent))) return false;
    const auto bounded = (std::clamp)(timeout, std::chrono::milliseconds::zero(), std::chrono::milliseconds(1500));
    return WaitForSingleObject(static_cast<HANDLE>(process), static_cast<DWORD>(bounded.count())) == WAIT_OBJECT_0;
}

int detail::waitForWindowsOpenVpnParentOrChild(void* const parent, void* const child, void* const exitEvent) noexcept
{
    const std::array handles{static_cast<HANDLE>(parent), static_cast<HANDLE>(child)};
    const auto wait = WaitForMultipleObjects(static_cast<DWORD>(handles.size()), handles.data(), FALSE, INFINITE);
    if (wait == WAIT_OBJECT_0) return SetEvent(static_cast<HANDLE>(exitEvent)) ? 0 : 66;
    return wait == WAIT_OBJECT_0 + 1U ? 0 : 65;
}

int runWindowsOpenVpnParentWatcher(const std::uintptr_t parent, const std::uintptr_t child,
    const std::uintptr_t exitEvent) noexcept
{
    try {
        const auto sid = currentProcessUserSid();
        if (!sid || *sid != L"S-1-5-18") return 67;
        if (parent == 0U || child == 0U || exitEvent == 0U || parent == child ||
            parent == exitEvent || child == exitEvent || parent == UINTPTR_MAX ||
            child == UINTPTR_MAX || exitEvent == UINTPTR_MAX) return 64;
        for (const auto value : {parent, child, exitEvent}) {
            DWORD flags = 0U;
            if (!GetHandleInformation(reinterpret_cast<HANDLE>(value), &flags) ||
                (flags & HANDLE_FLAG_INHERIT) == 0U) return 64;
        }
        UniqueHandle parentHandle(reinterpret_cast<HANDLE>(parent));
        UniqueHandle childHandle(reinterpret_cast<HANDLE>(child));
        UniqueHandle eventHandle(reinterpret_cast<HANDLE>(exitEvent));
        return detail::waitForWindowsOpenVpnParentOrChild(parentHandle.get(), childHandle.get(), eventHandle.get());
    } catch (...) { return 64; }
}

bool detail::writeWindowsOpenVpnConfigurationBounded(void* const pipe,
    const std::span<const std::uint8_t> bytes, const std::chrono::steady_clock::time_point deadline,
    const std::atomic<bool>* const cancellation, std::uint32_t* const nativeError) noexcept
{
    const auto fail = [&](const DWORD error) { if (nativeError) *nativeError = error; return false; };
    if (nativeError) *nativeError = ERROR_SUCCESS;
    try {
        if (!pipe || pipe == INVALID_HANDLE_VALUE || bytes.empty() || bytes.size() > MaximumOpenVpnConfigurationBytes)
            return fail(ERROR_INVALID_PARAMETER);
        if (cancellation && cancellation->load()) return fail(ERROR_CANCELLED);
        if (std::chrono::steady_clock::now() >= deadline) return fail(WAIT_TIMEOUT);
        auto lease = RetainedOpenVpnConfigWrites.acquire([](auto& pending) {
            return WaitForSingleObject(pending.thread, 0U) == WAIT_OBJECT_0;
        });
        if (!lease) return fail(ERROR_BUSY);
        auto pending = std::make_unique<OpenVpnConfigurationWrite>();
        if (!DuplicateHandle(GetCurrentProcess(), static_cast<HANDLE>(pipe), GetCurrentProcess(),
            &pending->pipe, 0U, FALSE, DUPLICATE_SAME_ACCESS)) return fail(GetLastError());
        pending->bytes.assign(bytes.begin(), bytes.end());
        pending->thread = CreateThread(nullptr, 0U, &OpenVpnConfigurationWrite::run, pending.get(), 0U, nullptr);
        if (!pending->thread) return fail(GetLastError());
        DWORD failure = WAIT_TIMEOUT;
        while (!(cancellation && cancellation->load())) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= deadline) break;
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now).count();
            const auto wait = WaitForSingleObject(pending->thread,
                static_cast<DWORD>((std::min)(remaining, std::int64_t{50})));
            if (wait == WAIT_OBJECT_0) {
                if (pending->completed.load()) return true;
                return fail(pending->nativeError.load());
            }
            if (wait != WAIT_TIMEOUT) { failure = GetLastError(); break; }
        }
        if (cancellation && cancellation->load()) failure = ERROR_CANCELLED;
        pending->cancelled.store(true);
        static_cast<void>(CancelSynchronousIo(pending->thread));
        if (WaitForSingleObject(pending->thread, 100U) != WAIT_OBJECT_0) lease.retain(pending);
        return fail(failure);
    } catch (...) { return fail(ERROR_NOT_ENOUGH_MEMORY); }
}

struct WindowsSystemOpenVpnProcessApi::State {
    struct ProcessRecord {
        std::uint64_t token{0U};
        std::uint64_t interfaceLuid{0U};
        UniqueHandle process;
        WindowsTrafficJournalOwnedProcess journalProcess;
        UniqueHandle job;
        UniqueHandle logRead;
        UniqueHandle exitEvent;
        UniqueHandle watcherProcess;
        UniqueHandle watcherJob;
        std::shared_ptr<void> enginePath;
        std::array<std::shared_ptr<void>, 4U> dependencyImages;
        bool resumed{false};
        std::atomic<bool> dco{false};
        std::atomic<bool> ready{false};
        std::mutex readinessMutex;
        std::unique_ptr<WindowsOpenVpnLogReadiness> readiness;
        WindowsOpenVpnFailureLog failureLog;
        bool exitReported{false};
        bool fatalReported{false};
        std::optional<WindowsOpenVpnTapNegotiation> tapNegotiation;
        std::jthread logReader;
        ~ProcessRecord() {
            if (resumed && exitEvent.valid()) static_cast<void>(SetEvent(exitEvent.get()));
            if (logReader.joinable()) {
                logReader.request_stop();
                logReader.join();
            }
        }
    };

    static void readLogs(ProcessRecord* const record,
                         const std::stop_token token) noexcept
    {
        try {
          std::array<char, 1024U> buffer{};
          while (true) {
            // A live native close may outlive its record. Only terminal-child
            // output is drained past a stop request, so destruction is bounded.
            if (token.stop_requested() && processAlive(record->process.get())) break;
            DWORD available = 0U;
            if (!PeekNamedPipe(record->logRead.get(), nullptr, 0U,
                               nullptr, &available, nullptr)) break;
            if (available == 0U) {
                if (token.stop_requested() || !processAlive(record->process.get())) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(25));
                continue;
            }
            DWORD read = 0U;
            if (!ReadFile(record->logRead.get(), buffer.data(),
                          (std::min)(available, static_cast<DWORD>(buffer.size())), &read,
                          nullptr) || read == 0U) {
                break;
            }
            {
                std::scoped_lock lock(record->readinessMutex);
                record->readiness->consumeChunk(std::string_view(buffer.data(), read));
                record->failureLog.consumeChunk(std::string_view(buffer.data(), read));
                if (record->readiness->ready()) record->failureLog.clearCause();
                record->dco.store(record->readiness->opened());
                record->ready.store(record->readiness->ready());
            }
          }
        } catch (...) {}
        {
            std::scoped_lock lock(record->readinessMutex);
            record->failureLog.finish();
            record->readiness->reset();
        }
        record->dco.store(false);
        record->ready.store(false);
    }

    static bool terminate(ProcessRecord& record) noexcept
    {
        if (record.resumed) {
            // DCO/TAP close can be inside native driver work. Pending natural
            // shutdown retains the exact process/job/event and live log reader.
            if (!detail::stopWindowsOpenVpnProcessGracefully(record.process.get(), record.exitEvent.get())) return false;
        } else if (record.process.valid()) {
            // Only this never-resumed child can be forcibly retired.
            if (record.job.valid()) static_cast<void>(TerminateJobObject(record.job.get(), ERROR_PROCESS_ABORTED));
            if (WaitForSingleObject(record.process.get(), 0U) != WAIT_OBJECT_0 &&
                !TerminateProcess(record.process.get(), ERROR_PROCESS_ABORTED)) return false;
            if (WaitForSingleObject(record.process.get(), 1500U) != WAIT_OBJECT_0) return false;
        }
        record.journalProcess.reset();
        record.logReader.request_stop();
        if (record.logReader.joinable()) {
            record.logReader.join();
        }
        record.logRead.reset();
        record.exitEvent.reset();
        record.job.reset();
        record.process.reset();
        if (record.watcherProcess.valid())
            static_cast<void>(WaitForSingleObject(record.watcherProcess.get(), 100U));
        record.watcherProcess.reset();
        record.watcherJob.reset();
        return true;
    }

    std::mutex mutex;
    std::unique_ptr<ProcessRecord> active;
    std::uint64_t nextToken{1U};
    std::atomic<bool> connectCancelled{false};
    WindowsOpenVpnStartFailure startFailure;
};

std::optional<std::array<std::uint8_t, 16U>>
windowsOpenVpnAdapterGuid(const std::wstring_view interfaceAlias) noexcept
{
    try {
        if (interfaceAlias != L"DevourOpenVPN" && interfaceAlias != WindowsOpenVpnLanInterfaceAlias) {
            return std::nullopt;
        }
        const std::wstring terminated(interfaceAlias);
        NET_LUID luid{};
        GUID guid{};
        if (ConvertInterfaceAliasToLuid(terminated.c_str(), &luid) !=
                NO_ERROR ||
            luid.Value == 0U ||
            ConvertInterfaceLuidToGuid(&luid, &guid) != NO_ERROR) {
            return std::nullopt;
        }
        std::array<std::uint8_t, 16U> result{};
        static_assert(sizeof(guid) == result.size());
        std::memcpy(result.data(), &guid, result.size());
        return result;
    } catch (...) {
        return std::nullopt;
    }
}

bool isValidWindowsOpenVpnRuntimeConfiguration(
    const WindowsOpenVpnRuntimeConfiguration& configuration) noexcept
{
    try {
        if (configuration.executablePath.filename() != L"openvpn.exe" ||
            configuration.interfaceAlias != (configuration.lanOnly ? WindowsOpenVpnLanInterfaceAlias : L"DevourOpenVPN") ||
            (!configuration.lanOnly && !configuration.lanOnlyRoutes.empty()) ||
            (configuration.lanOnly && !configuration.lanOnlyRoutes.empty() &&
                !isValidOpenVpnLanRoutes(configuration.lanOnlyRoutes)) ||
            configuration.startupTimeout < std::chrono::seconds(1) ||
            configuration.startupTimeout > std::chrono::seconds(10) ||
            (configuration.driver != WindowsOpenVpnDriver::Dco && configuration.driver != WindowsOpenVpnDriver::TapWindows6) ||
            (configuration.lanTransport != WindowsOpenVpnLanTransport::DirectUnderlay &&
                configuration.lanTransport != WindowsOpenVpnLanTransport::ViaPrimary) ||
            (!configuration.lanOnly && (configuration.driver != WindowsOpenVpnDriver::Dco ||
                configuration.lanTransport != WindowsOpenVpnLanTransport::DirectUnderlay)) ||
            (configuration.attemptTimeout && (*configuration.attemptTimeout <= std::chrono::milliseconds::zero() ||
                *configuration.attemptTimeout > configuration.startupTimeout)) ||
            !isCanonicalSha256(configuration.expectedSha256) ||
            !isCanonicalSha256(configuration.expectedLibCryptoSha256) ||
            !isCanonicalSha256(configuration.expectedLibSslSha256) ||
            !isCanonicalSha256(configuration.expectedPkcs11HelperSha256) ||
            !isCanonicalSha256(configuration.expectedVcRuntimeSha256) ||
            std::ranges::all_of(configuration.adapterGuid,
                                [](const std::uint8_t byte) {
                                    return byte == 0U;
                                }) ||
            configuration.excludedAdapterGuids.empty() ||
            configuration.excludedAdapterGuids.size() >
                MaximumWireGuardTunnelLegs ||
            std::ranges::find(configuration.excludedAdapterGuids,
                              configuration.adapterGuid) ==
                configuration.excludedAdapterGuids.end()) {
            return false;
        }
        for (std::size_t index = 0U;
             index < configuration.excludedAdapterGuids.size(); ++index) {
            if (std::find(
                    configuration.excludedAdapterGuids.begin() +
                        static_cast<std::ptrdiff_t>(index + 1U),
                    configuration.excludedAdapterGuids.end(),
                    configuration.excludedAdapterGuids[index]) !=
                configuration.excludedAdapterGuids.end()) {
                return false;
            }
        }
        return fileMatches(configuration.executablePath,
                           configuration.expectedSha256) &&
            fileMatches(sibling(configuration, L"libcrypto-3-x64.dll"),
                        configuration.expectedLibCryptoSha256) &&
            fileMatches(sibling(configuration, L"libssl-3-x64.dll"),
                        configuration.expectedLibSslSha256) &&
            fileMatches(sibling(configuration, L"libpkcs11-helper-1.dll"),
                        configuration.expectedPkcs11HelperSha256) &&
            fileMatches(sibling(configuration, L"vcruntime140.dll"),
                        configuration.expectedVcRuntimeSha256);
    } catch (...) {
        return false;
    }
}

WindowsSystemOpenVpnProcessApi::WindowsSystemOpenVpnProcessApi()
    : state_(std::make_unique<State>())
{
}

WindowsSystemOpenVpnProcessApi::~WindowsSystemOpenVpnProcessApi()
{
    static_cast<void>(stopAll());
}

void WindowsSystemOpenVpnProcessApi::resetConnectCancellation() noexcept
{ state_->connectCancelled.store(false); }

void WindowsSystemOpenVpnProcessApi::requestConnectCancellation() noexcept
{ state_->connectCancelled.store(true); }

WindowsOpenVpnStartFailure WindowsSystemOpenVpnProcessApi::lastStartFailure() const noexcept
{
    try { std::scoped_lock lock(state_->mutex); return state_->startFailure; }
    catch (...) { return {}; }
}

std::optional<WindowsOpenVpnProcessStart>
WindowsSystemOpenVpnProcessApi::start(
    const WindowsOpenVpnRuntimeConfiguration& configuration,
    profile::SecretBytes openVpnConfiguration)
{
    std::scoped_lock lock(state_->mutex);
    state_->startFailure = {};
    const auto failBeforeChild = [&](const WindowsOpenVpnStartStage stage,
        const DWORD nativeError = ERROR_SUCCESS) -> std::optional<WindowsOpenVpnProcessStart> {
        state_->startFailure = {.stage = stage, .systemError = nativeError};
        recordOpenVpnFailure(state_->startFailure);
        return std::nullopt;
    };
    if (state_->connectCancelled.load() || state_->active ||
        !isValidWindowsOpenVpnRuntimeConfiguration(configuration) ||
        openVpnConfiguration.size() == 0U ||
        openVpnConfiguration.size() > MaximumOpenVpnConfigurationBytes) {
        return failBeforeChild(WindowsOpenVpnStartStage::Validation);
    }
    const auto deadline = std::chrono::steady_clock::now() +
        configuration.attemptTimeout.value_or(configuration.startupTimeout);
    if (configuration.driver == WindowsOpenVpnDriver::TapWindows6) {
        const auto luid = interfaceLuid(configuration.interfaceAlias);
        NET_LUID nativeLuid{};
        GUID guid{};
        if (!luid) return failBeforeChild(WindowsOpenVpnStartStage::Adapter);
        nativeLuid.Value = *luid;
        bool dhcpEnabled = false;
        static_cast<void>(tapDhcpGateway(*luid, {}, &dhcpEnabled));
        if (!dhcpEnabled || ConvertInterfaceLuidToGuid(&nativeLuid, &guid) != NO_ERROR ||
            std::memcmp(&guid, configuration.adapterGuid.data(), sizeof(guid)) != 0)
            return failBeforeChild(WindowsOpenVpnStartStage::Adapter);
    }

    const auto eventName = createExitEventName();
    DWORD eventError = ERROR_SUCCESS;
    auto exitEvent = eventName ? createExitEvent(*eventName, eventError) : std::nullopt;
    if (!eventName || !exitEvent) {
        return failBeforeChild(WindowsOpenVpnStartStage::ExitEvent, eventError);
    }

    SECURITY_ATTRIBUTES inherited{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = nullptr,
        .bInheritHandle = TRUE,
    };
    HANDLE rawInputRead = nullptr;
    HANDLE rawInputWrite = nullptr;
    if (!CreatePipe(&rawInputRead, &rawInputWrite, &inherited, 64U * 1024U)) {
        return failBeforeChild(WindowsOpenVpnStartStage::InputPipe, GetLastError());
    }
    UniqueHandle inputRead(rawInputRead);
    UniqueHandle inputWrite(rawInputWrite);
    if (!SetHandleInformation(inputWrite.get(), HANDLE_FLAG_INHERIT, 0U)) {
        return failBeforeChild(WindowsOpenVpnStartStage::InputHandle, GetLastError());
    }
    HANDLE rawLogRead = nullptr;
    HANDLE rawLogWrite = nullptr;
    if (!CreatePipe(&rawLogRead, &rawLogWrite, &inherited, 64U * 1024U)) {
        return failBeforeChild(WindowsOpenVpnStartStage::LogPipe, GetLastError());
    }
    UniqueHandle logRead(rawLogRead);
    UniqueHandle logWrite(rawLogWrite);
    if (!SetHandleInformation(logRead.get(), HANDLE_FLAG_INHERIT, 0U)) {
        return failBeforeChild(WindowsOpenVpnStartStage::LogHandle, GetLastError());
    }

    UniqueHandle job(CreateJobObjectW(nullptr, nullptr));
    if (!job.valid() || !configureWindowsEngineJob(job.get())) {
        return failBeforeChild(WindowsOpenVpnStartStage::Job, GetLastError());
    }
    // The child holds a synchronize-only event reference so the named event
    // remains valid even if parent death precedes OpenVPN opening --service.
    HANDLE rawInheritedExit = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), exitEvent->get(), GetCurrentProcess(),
        &rawInheritedExit, SYNCHRONIZE, TRUE, 0U))
        return failBeforeChild(WindowsOpenVpnStartStage::ExitHandle, GetLastError());
    UniqueHandle inheritedExit(rawInheritedExit);
    const std::array inheritedHandles{inputRead.get(), logWrite.get(), inheritedExit.get()};
    AttributeList attributes;
    if (!initializeHandleList(attributes, inheritedHandles)) {
        return failBeforeChild(WindowsOpenVpnStartStage::HandleList, GetLastError());
    }

    STARTUPINFOEXW startup{};
    startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = inputRead.get();
    startup.StartupInfo.hStdOutput = logWrite.get();
    startup.StartupInfo.hStdError = logWrite.get();
    startup.lpAttributeList = attributes.value;

    std::wstring commandLine = L"\"" + configuration.executablePath.native() +
        L"\" --config stdin --service \"" + *eventName + L"\" 0";
    std::vector<wchar_t> mutableCommand(commandLine.begin(), commandLine.end());
    mutableCommand.push_back(L'\0');
    // Allocate all record/string storage before a suspended child exists.
    auto record = std::make_unique<State::ProcessRecord>();
    record->readiness = std::make_unique<WindowsOpenVpnLogReadiness>(configuration.driver,
        configuration.lanOnly ? "DevourOpenVPNLAN" : "DevourOpenVPN", configuration.adapterGuid);
    record->enginePath = holdWindowsProtectedPath(configuration.executablePath, false);
    const auto image = record->enginePath ? holdWindowsVerifiedImage(configuration.executablePath,
        configuration.expectedSha256) : nullptr;
    if (!image) return failBeforeChild(WindowsOpenVpnStartStage::Validation, ERROR_INVALID_DATA);
    record->dependencyImages = {
        holdWindowsVerifiedImage(sibling(configuration, L"libcrypto-3-x64.dll"), configuration.expectedLibCryptoSha256),
        holdWindowsVerifiedImage(sibling(configuration, L"libssl-3-x64.dll"), configuration.expectedLibSslSha256),
        holdWindowsVerifiedImage(sibling(configuration, L"libpkcs11-helper-1.dll"), configuration.expectedPkcs11HelperSha256),
        holdWindowsVerifiedImage(sibling(configuration, L"vcruntime140.dll"), configuration.expectedVcRuntimeSha256),
    };
    if (!std::ranges::all_of(record->dependencyImages, [](const auto& handle) { return bool(handle); }))
        return failBeforeChild(WindowsOpenVpnStartStage::Validation, ERROR_INVALID_DATA);
    PROCESS_INFORMATION processInformation{};
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline)
        return failBeforeChild(WindowsOpenVpnStartStage::CreateProcess,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
    const DWORD creationFlags = CREATE_NO_WINDOW | CREATE_SUSPENDED |
        CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
    const auto creation = detail::createWindowsOpenVpnProcess(configuration.executablePath,
        mutableCommand.data(), creationFlags, &startup.StartupInfo, &processInformation);
    if (!creation.created) {
        const auto nativeError = creation.systemError;
        return failBeforeChild(WindowsOpenVpnStartStage::CreateProcess, nativeError);
    }
    UniqueHandle process(processInformation.hProcess);
    UniqueHandle primaryThread(processInformation.hThread);
    record->token = state_->nextToken++;
    if (record->token == 0U) record->token = state_->nextToken++;
    record->process = std::move(process);
    record->job = std::move(job);
    record->logRead = std::move(logRead);
    record->exitEvent = std::move(*exitEvent);
    const auto failedStart = [&](const WindowsOpenVpnStartStage stage,
        const DWORD nativeError = ERROR_SUCCESS) -> std::optional<WindowsOpenVpnProcessStart> {
        // Snapshot spontaneous exit before cooperative cleanup changes it.
        WindowsOpenVpnStartFailure failure{.stage = stage, .systemError = nativeError};
        DWORD exitCode = STILL_ACTIVE;
        if (record->resumed && GetExitCodeProcess(record->process.get(), &exitCode) && exitCode != STILL_ACTIVE)
            failure.exitCode = exitCode;
        const bool stopped = State::terminate(*record);
        {
            std::scoped_lock readinessLock(record->readinessMutex);
            failure.category = record->failureLog.category();
        }
        state_->startFailure = failure;
        recordOpenVpnFailure(failure);
        if (!stopped) state_->active = std::move(record);
        return std::nullopt;
    };
    if (!AssignProcessToJobObject(record->job.get(), record->process.get())) {
        return failedStart(WindowsOpenVpnStartStage::AssignJob, GetLastError());
    }
    DWORD watcherError = ERROR_SUCCESS;
    auto watcher = startOpenVpnParentWatcher(record->process.get(), record->exitEvent.get(), watcherError);
    if (!watcher) return failedStart(WindowsOpenVpnStartStage::ParentWatcher, watcherError);
    record->watcherProcess = std::move(watcher->process);
    record->watcherJob = std::move(watcher->job);
    if (state_->connectCancelled.load() || std::chrono::steady_clock::now() >= deadline)
        return failedStart(WindowsOpenVpnStartStage::Resume,
            state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
    record->journalProcess.attach(processInformation.dwProcessId);
    if (configuration.trafficJournalEndpoint)
        record->journalProcess.bindEndpoint(*configuration.trafficJournalEndpoint);
    if (!detail::allowWindowsOpenVpnManagedChildToFinish(record->job.get()) ||
        ResumeThread(primaryThread.get()) == static_cast<DWORD>(-1))
        return failedStart(WindowsOpenVpnStartStage::Resume, GetLastError());
    record->resumed = true;
    primaryThread.reset();
    inputRead.reset();
    logWrite.reset();
    inheritedExit.reset();

    try {
        record->logReader = std::jthread(
            [pointer = record.get()](const std::stop_token token) {
                State::readLogs(pointer, token);
            });
    } catch (...) { return failedStart(WindowsOpenVpnStartStage::LogReader); }

    std::uint32_t configurationError = ERROR_SUCCESS;
    const bool configured = detail::writeWindowsOpenVpnConfigurationBounded(
        inputWrite.get(), openVpnConfiguration.bytes(), deadline, &state_->connectCancelled, &configurationError);
    inputWrite.reset();
    if (!configured) {
        return failedStart(WindowsOpenVpnStartStage::ConfigurationWrite, configurationError);
    }

    while (!state_->connectCancelled.load() && std::chrono::steady_clock::now() < deadline) {
        if (!processAlive(record->process.get()) || !processAlive(record->watcherProcess.get())) {
            return failedStart(WindowsOpenVpnStartStage::ProcessExit);
        }
        const auto luid = interfaceLuid(configuration.interfaceAlias);
        if (luid.has_value() && record->dco.load() &&
            record->ready.load()) {
            NET_LUID nativeLuid{};
            nativeLuid.Value = *luid;
            GUID actualGuid{};
            if (ConvertInterfaceLuidToGuid(&nativeLuid, &actualGuid) != NO_ERROR ||
                std::memcmp(&actualGuid, configuration.adapterGuid.data(), sizeof(actualGuid)) != 0) {
                return failedStart(WindowsOpenVpnStartStage::Adapter);
            }
            auto addresses = interfaceIpv4Addresses(*luid);
            if (!addresses.empty() && interfaceCounters(*luid).has_value()) {
                std::optional<WireGuardIpAddress> gateway;
                std::optional<std::uint16_t> mtu;
                if (configuration.driver == WindowsOpenVpnDriver::TapWindows6) {
                    std::optional<WindowsOpenVpnTapNegotiation> negotiated;
                    {
                        std::scoped_lock readinessLock(record->readinessMutex);
                        if (record->readiness->ready()) negotiated = record->readiness->tapNegotiation();
                    }
                    gateway = tapDhcpGateway(*luid, addresses);
                    mtu = interfaceIpv4Mtu(*luid);
                    bool matches = negotiated && gateway && mtu &&
                        addresses == std::vector<WireGuardIpPrefix>{negotiated->address} &&
                        *gateway == negotiated->gateway;
                    {
                        std::scoped_lock readinessLock(record->readinessMutex);
                        matches = matches && record->readiness->ready() &&
                            record->readiness->tapNegotiation() == negotiated;
                    }
                    if (!matches) {
                        // DHCP/native address convergence is asynchronous. Do
                        // not spin or hold the log reader lock while waiting.
                        std::this_thread::sleep_for(std::chrono::milliseconds(50));
                        continue;
                    }
                    record->tapNegotiation = negotiated;
                }
                record->interfaceLuid = *luid;
                record->journalProcess.bindInterface(*luid);
                WindowsOpenVpnProcessStart result{
                    .token = record->token,
                    .interfaceLuid = *luid,
                    .ipv4Addresses = std::move(addresses),
                    .lanGateway = gateway,
                    .interfaceMtu = mtu.value_or(0U),
                };
                state_->active = std::move(record);
                return result;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    return failedStart(WindowsOpenVpnStartStage::Readiness,
        state_->connectCancelled.load() ? ERROR_CANCELLED : WAIT_TIMEOUT);
}

bool WindowsSystemOpenVpnProcessApi::stop(
    const std::uint64_t token) noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (!state_->active || state_->active->token != token) {
            return true;
        }
        const bool stopped = State::terminate(*state_->active);
        if (stopped) {
            state_->active.reset();
        }
        return stopped;
    } catch (...) {
        return false;
    }
}

bool WindowsSystemOpenVpnProcessApi::stopAll() noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (!state_->active) {
            return true;
        }
        const bool stopped = State::terminate(*state_->active);
        if (stopped) {
            state_->active.reset();
        }
        return stopped;
    } catch (...) {
        return false;
    }
}

WindowsOpenVpnProcessHealth WindowsSystemOpenVpnProcessApi::health(
    const std::uint64_t token,
    const std::uint64_t interfaceLuidValue) noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        if (!state_->active || state_->active->token != token ||
            state_->active->interfaceLuid != interfaceLuidValue) {
            return {};
        }
        auto& record = *state_->active;
        DWORD code = STILL_ACTIVE;
        if (GetExitCodeProcess(record.process.get(), &code) && code != STILL_ACTIVE) {
            // Drain final buffered/unterminated output before classifying exit.
            record.logReader.request_stop();
            if (record.logReader.joinable()) record.logReader.join();
            WindowsOpenVpnStartFailure failure{.stage = WindowsOpenVpnStartStage::ProcessExit,
                .category = record.failureLog.category(), .exitCode = code};
            if (!record.exitReported) { record.exitReported = true; recordOpenVpnFailure(failure); }
            return {.error = windowsOpenVpnFailureAdapterError(failure)};
        }
        if (!processAlive(record.process.get()) || !processAlive(record.watcherProcess.get())) return {};
        WindowsOpenVpnFailureCategory category;
        {
            std::scoped_lock readinessLock(record.readinessMutex);
            category = record.failureLog.category();
        }
        if (category != WindowsOpenVpnFailureCategory::None && category != WindowsOpenVpnFailureCategory::TlsHandshake) {
            const WindowsOpenVpnStartFailure failure{.stage = WindowsOpenVpnStartStage::Readiness, .category = category};
            if (!record.fatalReported) { record.fatalReported = true; recordOpenVpnFailure(failure, 110U); }
            return {.alive = true, .error = windowsOpenVpnFailureAdapterError(failure)};
        }
        const auto counters = interfaceCounters(interfaceLuidValue);
        if (!counters.has_value()) {
            return {.alive = true};
        }
        if (state_->active->tapNegotiation) {
            std::scoped_lock readinessLock(state_->active->readinessMutex);
            if (!state_->active->readiness->ready()) return {.alive = true};
            const auto addresses = interfaceIpv4Addresses(interfaceLuidValue);
            const auto gateway = tapDhcpGateway(interfaceLuidValue, addresses);
            if (state_->active->readiness->tapNegotiation() != state_->active->tapNegotiation ||
                addresses != std::vector<WireGuardIpPrefix>{state_->active->tapNegotiation->address} ||
                !gateway || *gateway != state_->active->tapNegotiation->gateway) {
                return {.alive = true, .error = VpnAdapterError::ObservationFailure};
            }
        }
        return {
            .alive = true,
            .ready = state_->active->dco.load() &&
                state_->active->ready.load(),
            .rxBytes = counters->first,
            .txBytes = counters->second,
        };
    } catch (...) {
        return {};
    }
}

WindowsOpenVpnRuntime::WindowsOpenVpnRuntime(
    WindowsOpenVpnRuntimeConfiguration configuration,
    std::shared_ptr<IWindowsWireGuardLeakGuard> leakGuard,
    std::shared_ptr<IWindowsWireGuardNetworkPolicy> networkPolicy,
    std::shared_ptr<IWindowsWireGuardEndpointResolver> endpointResolver,
    std::shared_ptr<IWindowsOpenVpnProcessApi> processApi,
    std::shared_ptr<IWindowsWireGuardEndpointResolutionApi> lanEndpointApi,
    WindowsOpenVpnPrimaryTransportReader primaryTransportReader)
    : configuration_(std::move(configuration)),
      leakGuard_(std::move(leakGuard)),
      networkPolicy_(std::move(networkPolicy)),
      endpointResolver_(std::move(endpointResolver)),
      processApi_(processApi
              ? std::move(processApi)
              : std::make_shared<WindowsSystemOpenVpnProcessApi>()),
      lanEndpointApi_(lanEndpointApi ? std::move(lanEndpointApi)
                                   : std::make_shared<WindowsSystemWireGuardEndpointResolutionApi>()),
      primaryTransportReader_(std::move(primaryTransportReader))
{
    if (!isValidWindowsOpenVpnRuntimeConfiguration(configuration_) ||
        !leakGuard_ || !networkPolicy_ || !endpointResolver_ ||
        !processApi_ || !networkPolicy_->journalHealthy() ||
        (configuration_.lanOnly && configuration_.lanTransport == WindowsOpenVpnLanTransport::ViaPrimary &&
            !primaryTransportReader_)) {
        throw std::invalid_argument("invalid Windows OpenVPN runtime");
    }
}

WindowsOpenVpnRuntime::~WindowsOpenVpnRuntime()
{
    static_cast<void>(stopAll());
}

std::size_t WindowsOpenVpnRuntime::capacity() const noexcept
{
    return 1U;
}

bool WindowsOpenVpnRuntime::supportsActiveHandover() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return !configuration_.lanOnly &&
            configuration_.driver == WindowsOpenVpnDriver::Dco &&
            networkPolicy_->journalHealthy() && !networkPolicy_->recoveryRequired() &&
            (!active_ || activeNetworkConfiguration_.has_value());
    } catch (...) { return false; }
}

VpnAdapterResult WindowsOpenVpnRuntime::suspendActive(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (configuration_.lanOnly || configuration_.driver != WindowsOpenVpnDriver::Dco ||
            !active_ || active_->handle != handle || !activeNetworkConfiguration_) {
            return {.error = VpnAdapterError::BackendUnavailable};
        }
        if (!processStoppedForHandover_) {
            const auto process = processApi_->health(processToken_, active_->interfaceLuid);
            if (processRetirementRequired_ || !process.alive || !process.ready) {
                processRetirementRequired_ = true;
                if (!processApi_->stop(processToken_)) {
                    return {.error = VpnAdapterError::CleanupFailure};
                }
                processStoppedForHandover_ = true;
            }
        }
        if (suspensionPending_) {
            return {.error = VpnAdapterError::NetworkCommitFailure};
        }
        // A failed policy call can have removed some native rows. Preserve
        // the exact instance and plan so resume can reconcile that partial step.
        if (!payloadSuspended_) {
            suspensionPending_ = true;
            if (!networkPolicy_->suspendActive(active_->interfaceLuid)) {
                return {.error = VpnAdapterError::NetworkCommitFailure};
            }
            payloadSuspended_ = true;
            suspensionPending_ = false;
        }
        // Readiness can disappear during withdrawal. Retire that exact owned
        // process before proving the saved payload ownership is suspended;
        // a dead old path must not prevent promotion of the already-ready one.
        if (!processStoppedForHandover_) {
            const auto retained = processApi_->health(processToken_, active_->interfaceLuid);
            if (!retained.alive || !retained.ready) {
                processRetirementRequired_ = true;
                if (!processApi_->stop(processToken_)) {
                    return {.error = VpnAdapterError::CleanupFailure};
                }
                processStoppedForHandover_ = true;
            }
        }
        return networkPolicy_->observeCurrent(active_->interfaceLuid)
            ? VpnAdapterResult{} : VpnAdapterResult{VpnAdapterError::ObservationFailure};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnAdapterResult WindowsOpenVpnRuntime::resumeActive(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (configuration_.lanOnly || configuration_.driver != WindowsOpenVpnDriver::Dco ||
            !active_ || active_->handle != handle || !activeNetworkConfiguration_) {
            return {.error = VpnAdapterError::BackendUnavailable};
        }
        if (processRetirementRequired_) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        const auto process = processApi_->health(processToken_, active_->interfaceLuid);
        if (!process.alive || !process.ready) {
            return {.error = VpnAdapterError::ObservationFailure};
        }
        if (payloadSuspended_ || suspensionPending_) {
            suspensionPending_ = true;
            if (!networkPolicy_->resumeActive(
                    active_->interfaceLuid, *activeNetworkConfiguration_)) {
                return {.error = VpnAdapterError::NetworkCommitFailure};
            }
            payloadSuspended_ = false;
            suspensionPending_ = false;
        }
        const auto retained = processApi_->health(processToken_, active_->interfaceLuid);
        return retained.alive && retained.ready &&
                networkPolicy_->observeCurrent(active_->interfaceLuid)
            ? VpnAdapterResult{} : VpnAdapterResult{VpnAdapterError::ObservationFailure};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

VpnInstanceResult WindowsOpenVpnRuntime::start(
    const std::string_view candidateIdValue,
    OpenVpnConfiguration configuration)
{
    if (configuration_.lanOnly) return {.error = VpnAdapterError::InvalidConfiguration};
    return startInternal(candidateIdValue, configuration, {});
}

bool WindowsOpenVpnRuntime::lanOnly() const noexcept { return configuration_.lanOnly; }

VpnInstanceResult WindowsOpenVpnRuntime::startLan(const std::string_view candidateIdValue,
    OpenVpnConfiguration configuration, const std::span<const WireGuardIpPrefix> routes)
{
    if (!configuration_.lanOnly || !isValidOpenVpnLanRoutes(routes))
        return {.error = VpnAdapterError::InvalidConfiguration};
    const auto endpoints = configuration.localImportPolicy && !configuration.localImportPolicy->remoteEndpoints.empty()
        ? configuration.localImportPolicy->remoteEndpoints : std::vector<ProtocolEndpoint>{configuration.endpoint};
    if (endpoints.empty() || endpoints.size() > 4U) return {.error = VpnAdapterError::InvalidConfiguration};
    const auto deadline = std::chrono::steady_clock::now() + configuration_.startupTimeout;
    VpnInstanceResult result{.error = VpnAdapterError::EndpointResolutionFailure};
    for (std::size_t index = 0U; index < endpoints.size(); ++index) {
        const auto now = std::chrono::steady_clock::now();
        if (connectCancelled_.load() || now >= deadline) break;
        configuration.endpoint = endpoints[index];
        const auto attemptDeadline = now + (deadline - now) / static_cast<std::int64_t>(endpoints.size() - index);
        result = startInternal(candidateIdValue, configuration, {routes.begin(), routes.end()}, attemptDeadline);
        if (result.created() || result.error == VpnAdapterError::CleanupFailure ||
            result.error == VpnAdapterError::AlreadyActive || result.error == VpnAdapterError::InvalidConfiguration) return result;
    }
    return result;
}

VpnInstanceResult WindowsOpenVpnRuntime::startInternal(const std::string_view candidateIdValue,
    OpenVpnConfiguration& configuration, std::vector<WireGuardIpPrefix> lanRoutes,
    std::optional<std::chrono::steady_clock::time_point> deadline)
{
    std::scoped_lock lock(mutex_);
    if (connectCancelled_.load()) return {.error = VpnAdapterError::EngineStartFailure};
    if (active_.has_value()) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    if (candidateIdValue.empty() || networkPolicy_->recoveryRequired() ||
        !networkPolicy_->pendingInterfaceLuids().empty()) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    const bool viaPrimary = configuration_.lanOnly &&
        configuration_.lanTransport == WindowsOpenVpnLanTransport::ViaPrimary;
    primaryTransport_.reset();
    primarySource_.reset();
    primaryProvenAt_.reset();
    if (viaPrimary) {
        bool busy = false;
        try { primaryTransport_ = primaryTransportReader_(busy); } catch (...) {}
        if (primaryTransport_) primarySource_ = primaryIpv4Source(*primaryTransport_);
        if (!primarySource_) return {.error = VpnAdapterError::NetworkGuardFailure};
    }

    if (configuration.endpoint.hostname.has_value()) {
        // Nested mode currently accepts literal IPv4 remotes only. A global
        // resolver is not evidence that DNS used this exact primary binding.
        if (viaPrimary) return {.error = VpnAdapterError::EndpointResolutionFailure};
        std::optional<WireGuardIpAddress> resolved;
        if (configuration_.lanOnly) {
            // DNS can use the protected primary tunnel; the encrypted socket
            // is subsequently bound to a physical source and owned host route.
            const auto addresses = lanEndpointApi_->resolveFresh(*configuration.endpoint.hostname,
                std::chrono::seconds(2));
            if (addresses) {
                const auto found = std::ranges::find_if(*addresses, [](const auto& value) {
                    return value.family == WireGuardAddressFamily::Ipv4 && isValidWireGuardEndpointAddress(value);
                });
                if (found != addresses->end()) resolved = *found;
            }
        } else resolved = endpointResolver_->resolve(*configuration.endpoint.hostname);
        if (!resolved.has_value()) {
            return {.error = VpnAdapterError::EndpointResolutionFailure};
        }
        configuration.endpoint.address.address = *resolved;
        configuration.endpoint.hostname.reset();
    }
    if (!isValidWireGuardEndpointAddress(
            configuration.endpoint.address.address) ||
        configuration.endpoint.address.port == 0U) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }

    profile::SecretBytes rendered;
    std::optional<WindowsLanUnderlayRoute> underlay;
    if (configuration_.lanOnly) {
        if (configuration.endpoint.address.address.family != WireGuardAddressFamily::Ipv4)
            return {.error = VpnAdapterError::InvalidConfiguration};
        const bool protectedEndpoint = viaPrimary
            ? primaryTransportHealthyLocked() && networkPolicy_->prepareLanPrimaryEndpoint(
                WindowsOpenVpnLanBootstrapLuid, configuration.endpoint.address, lanRoutes,
                configuration.transport == OpenVpnTransport::TcpTls)
            : (underlay = networkPolicy_->prepareLanEndpoint(WindowsOpenVpnLanBootstrapLuid,
                configuration.endpoint.address, lanRoutes, configuration.transport == OpenVpnTransport::TcpTls,
                configuration_.excludedAdapterGuids)).has_value();
        if (!protectedEndpoint) {
            const bool cleaned = releaseBootstrapLocked();
            return {.error = cleaned ? VpnAdapterError::NetworkGuardFailure : VpnAdapterError::CleanupFailure};
        }
    }
    try {
        rendered = renderOpenVpnClientConfiguration(configuration,
            configuration_.lanOnly ? "DevourOpenVPNLAN" : "DevourOpenVPN", !configuration_.lanOnly,
            viaPrimary ? primarySource_ : underlay ? std::optional<WireGuardIpAddress>{underlay->source} : std::nullopt,
            configuration_.driver);
    } catch (...) {
        return {.error = releaseBootstrapLocked() ? VpnAdapterError::InvalidConfiguration : VpnAdapterError::CleanupFailure};
    }

    const bool ipv6TcpTransport = configuration.transport == OpenVpnTransport::TcpTls &&
        configuration.endpoint.address.address.family == WireGuardAddressFamily::Ipv6;
    if (!configuration_.lanOnly && !leakGuard_->install(
            WindowsOpenVpnBootstrapLuid, configuration.endpoint.address, ipv6TcpTransport)) {
        return {.error = VpnAdapterError::NetworkGuardFailure};
    }
    auto processConfiguration = configuration_;
    processConfiguration.trafficJournalEndpoint = configuration.endpoint.address;
    if (connectCancelled_.load())
        return {.error = releaseBootstrapLocked() ? VpnAdapterError::EngineStartFailure : VpnAdapterError::CleanupFailure};
    if (deadline) {
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(*deadline - std::chrono::steady_clock::now());
        if (remaining <= std::chrono::milliseconds::zero()) {
            return {.error = releaseBootstrapLocked() ? VpnAdapterError::AdapterCreationFailure : VpnAdapterError::CleanupFailure};
        }
        processConfiguration.attemptTimeout = remaining;
    }
    const auto started = processApi_->start(processConfiguration, std::move(rendered));
    if (!started.has_value() || !started->started()) {
        const auto primaryError = processApi_->lastStartError();
        const bool processClean = processApi_->stopAll();
        const bool bootstrapClean = processClean && releaseBootstrapLocked();
        return {
            .error = processClean && bootstrapClean
                ? (primaryError == VpnAdapterError::None ? VpnAdapterError::EngineStartFailure : primaryError)
                : VpnAdapterError::CleanupFailure,
        };
    }

    if (connectCancelled_.load()) {
        const bool processClean = processApi_->stop(started->token);
        const bool bootstrapClean = processClean && releaseBootstrapLocked();
        return {.error = processClean && bootstrapClean
            ? VpnAdapterError::EngineStartFailure : VpnAdapterError::CleanupFailure};
    }

    WireGuardConfiguration networkConfiguration;
    try {
        if (viaPrimary && !primaryTransportHealthyLocked()) throw std::runtime_error("primary transport changed");
        if (configuration_.driver == WindowsOpenVpnDriver::TapWindows6 &&
            (!started->lanGateway || !isValidWindowsLanGateway(started->ipv4Addresses, *started->lanGateway) ||
                started->interfaceMtu < 1280U || started->interfaceMtu > 9000U))
            throw std::runtime_error("missing TAP negotiation");
        networkConfiguration = openVpnNetworkConfiguration(
            configuration.endpoint.address,
            configuration_.driver == WindowsOpenVpnDriver::TapWindows6 ? started->interfaceMtu : configuration.mtu,
            started->ipv4Addresses, lanRoutes);
    } catch (...) {
        const bool processClean = processApi_->stop(started->token);
        const bool bootstrapClean = processClean && releaseBootstrapLocked();
        return {
            .error = processClean && bootstrapClean
                ? VpnAdapterError::InvalidConfiguration
                : VpnAdapterError::CleanupFailure,
        };
    }

    if (!(configuration_.lanOnly ? networkPolicy_->prepareLanAdoptingAddresses(
                started->interfaceLuid, networkConfiguration, configuration.transport == OpenVpnTransport::TcpTls,
                started->lanGateway, viaPrimary)
            : networkPolicy_->prepareAdoptingAddresses(started->interfaceLuid, networkConfiguration, ipv6TcpTransport))) {
        const bool policyClean =
            networkPolicy_->rollback(started->interfaceLuid) &&
            networkPolicy_->release(started->interfaceLuid);
        const bool processClean = processApi_->stop(started->token);
        const bool bootstrapClean = processClean && releaseBootstrapLocked();
        return {
            .error = policyClean && processClean && bootstrapClean
                ? VpnAdapterError::NetworkGuardFailure
                : VpnAdapterError::CleanupFailure,
        };
    }
    if (!(configuration_.lanOnly ? networkPolicy_->commitLan(started->interfaceLuid, networkConfiguration,
                configuration.transport == OpenVpnTransport::TcpTls, started->lanGateway, viaPrimary)
            : networkPolicy_->commit(started->interfaceLuid, networkConfiguration, ipv6TcpTransport))) {
        const bool policyClean =
            networkPolicy_->rollback(started->interfaceLuid) &&
            networkPolicy_->release(started->interfaceLuid);
        const bool processClean = processApi_->stop(started->token);
        const bool bootstrapClean = processClean && releaseBootstrapLocked();
        return {
            .error = policyClean && processClean && bootstrapClean
                ? VpnAdapterError::NetworkGuardFailure
                : VpnAdapterError::CleanupFailure,
        };
    }
    if (!configuration_.lanOnly && !leakGuard_->remove(WindowsOpenVpnBootstrapLuid)) {
        const bool policyClean =
            networkPolicy_->rollback(started->interfaceLuid) &&
            networkPolicy_->release(started->interfaceLuid);
        const bool processClean = processApi_->stop(started->token);
        const bool bootstrapClean =
            leakGuard_->remove(WindowsOpenVpnBootstrapLuid);
        return {
            .error = policyClean && processClean && bootstrapClean
                ? VpnAdapterError::NetworkGuardFailure
                : VpnAdapterError::CleanupFailure,
        };
    }

    VpnInstanceHandle handle = nextHandle_++;
    if (handle == InvalidVpnInstanceHandle) {
        handle = nextHandle_++;
    }
    if (viaPrimary && !primaryTransportHealthyLocked()) {
        const bool processClean = processApi_->stop(started->token);
        const bool policyClean = networkPolicy_->rollback(started->interfaceLuid) && networkPolicy_->release(started->interfaceLuid);
        const bool bootstrapClean = processClean && releaseBootstrapLocked();
        return {.error = processClean && policyClean && bootstrapClean ? VpnAdapterError::NetworkGuardFailure : VpnAdapterError::CleanupFailure};
    }
    nativeWasReady_ = false;
    nativeRestartDeadline_.reset();
    active_ = VpnInstanceDescriptor{
        .handle = handle,
        .candidateId = std::string(candidateIdValue),
        .interfaceLuid = started->interfaceLuid,
    };
    processToken_ = started->token;
    if (!configuration_.lanOnly && configuration_.driver == WindowsOpenVpnDriver::Dco &&
        !configuration.localImportPolicy) {
        activeNetworkConfiguration_.emplace(std::move(networkConfiguration));
    }
    payloadSuspended_ = false;
    suspensionPending_ = false;
    processRetirementRequired_ = false;
    processStoppedForHandover_ = false;
    return {.handle = handle};
}

bool WindowsOpenVpnRuntime::releaseBootstrapLocked() noexcept
{
    return configuration_.lanOnly
        ? networkPolicy_->rollback(WindowsOpenVpnLanBootstrapLuid) &&
            networkPolicy_->release(WindowsOpenVpnLanBootstrapLuid)
        : leakGuard_->remove(WindowsOpenVpnBootstrapLuid);
}

bool WindowsOpenVpnRuntime::primaryTransportHealthyLocked(const bool established) noexcept
{
    if (!configuration_.lanOnly || configuration_.lanTransport != WindowsOpenVpnLanTransport::ViaPrimary) return true;
    try {
        if (!primaryTransport_ || !primarySource_ || !primaryTransportReader_) return false;
        bool busy = false;
        const auto current = primaryTransportReader_(busy);
        const auto now = std::chrono::steady_clock::now();
        if (!current && busy) return established && primaryProvenAt_ && now - *primaryProvenAt_ < std::chrono::seconds(5);
        const bool proven = current && current->generation == primaryTransport_->generation &&
            current->instanceHandle == primaryTransport_->instanceHandle &&
            current->route.selection == primaryTransport_->route.selection &&
            current->route.interfaceId == primaryTransport_->route.interfaceId &&
            primaryIpv4Source(*current) == primarySource_;
        primaryProvenAt_ = proven ? std::optional{now} : std::nullopt;
        return proven;
    } catch (...) { return false; }
}

VpnAdapterResult WindowsOpenVpnRuntime::stopLocked() noexcept
{
    if (configuration_.lanOnly) {
        // Stop the owned encrypted process before removing its endpoint host
        // route. LAN destination blocks outlive every path below.
        if (active_) {
            const auto luid = active_->interfaceLuid;
            const bool routesClean = networkPolicy_->rollback(luid);
            const bool processClean = processApi_->stop(processToken_);
            const bool policyClean = processClean && networkPolicy_->release(luid);
            const bool bootstrapClean = processClean && releaseBootstrapLocked();
            if (!routesClean || !processClean || !policyClean || !bootstrapClean)
                return {.error = VpnAdapterError::CleanupFailure};
            active_.reset();
            processToken_ = 0U;
            primaryTransport_.reset();
            primarySource_.reset();
        } else {
            if (!processApi_->stopAll()) return {.error = VpnAdapterError::CleanupFailure};
            for (const auto luid : networkPolicy_->pendingInterfaceLuids()) {
                if (!networkPolicy_->releaseMissingInterface(luid) &&
                    (!networkPolicy_->rollback(luid) || !networkPolicy_->release(luid)))
                    return {.error = VpnAdapterError::CleanupFailure};
            }
        }
        return networkPolicy_->journalHealthy() && networkPolicy_->pendingInterfaceLuids().empty()
            ? VpnAdapterResult{} : VpnAdapterResult{.error = VpnAdapterError::CleanupFailure};
    }
    if (!active_.has_value()) {
        const bool processClean = processApi_->stopAll();
        const bool bootstrapClean =
            processClean && leakGuard_->remove(WindowsOpenVpnBootstrapLuid);
        return {
            .error = processClean && bootstrapClean
                ? VpnAdapterError::None
                : VpnAdapterError::CleanupFailure,
        };
    }

    const std::uint64_t luid = active_->interfaceLuid;
    if (!networkPolicy_->rollback(luid) || !networkPolicy_->release(luid)) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    const bool processClean = processApi_->stop(processToken_);
    const bool bootstrapClean =
        leakGuard_->remove(WindowsOpenVpnBootstrapLuid);
    if (!processClean || !bootstrapClean) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
    active_.reset();
    processToken_ = 0U;
    activeNetworkConfiguration_.reset();
    payloadSuspended_ = false;
    suspensionPending_ = false;
    processRetirementRequired_ = false;
    processStoppedForHandover_ = false;
    return {};
}

VpnAdapterResult WindowsOpenVpnRuntime::stop(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return !active_.has_value() || active_->handle == handle
            ? stopLocked()
            : VpnAdapterResult{};
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

VpnAdapterResult WindowsOpenVpnRuntime::stopAll() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return stopLocked();
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

VpnAdapterResult WindowsOpenVpnRuntime::recover() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (configuration_.lanOnly) {
            const auto retained = leakGuard_->retainedLanRoutes();
            if (!retained || !networkPolicy_->journalHealthy()) return {.error = VpnAdapterError::CleanupFailure};
            return stopLocked();
        }
        if (active_.has_value()) {
            const auto stopped = stopLocked();
            if (!stopped.succeeded()) {
                return stopped;
            }
        } else if (!processApi_->stopAll()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        if (!networkPolicy_->journalHealthy()) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        for (const std::uint64_t luid :
             networkPolicy_->pendingInterfaceLuids()) {
            if (networkPolicy_->releaseMissingInterface(luid)) {
                continue;
            }
            if (!networkPolicy_->rollback(luid) ||
                !networkPolicy_->release(luid)) {
                return {.error = VpnAdapterError::CleanupFailure};
            }
        }
        const bool bootstrapClean =
            leakGuard_->remove(WindowsOpenVpnBootstrapLuid);
        return bootstrapClean
            ? VpnAdapterResult{}
            : VpnAdapterResult{VpnAdapterError::CleanupFailure};
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

bool WindowsOpenVpnRuntime::lanProtectionRetained() const noexcept
{
    if (!configuration_.lanOnly) return false;
    const auto retained = leakGuard_->retainedLanRoutes();
    // Unknown protection must never be reported as released.
    return !retained || !retained->empty();
}

std::vector<WireGuardIpPrefix> WindowsOpenVpnRuntime::lanRoutes() const
{
    if (!configuration_.lanOnly) return {};
    const auto retained = leakGuard_->retainedLanRoutes();
    if (!retained) throw std::runtime_error("LAN protection observation unavailable");
    return *retained;
}

bool WindowsOpenVpnRuntime::lanRoutesCommitted(const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return configuration_.lanOnly && active_ && active_->handle == handle &&
            primaryTransportHealthyLocked(true) &&
            networkPolicy_->observeCurrent(active_->interfaceLuid) &&
            networkPolicy_->observeCurrent(WindowsOpenVpnLanBootstrapLuid) && primaryTransportHealthyLocked(true);
    } catch (...) { return false; }
}

VpnAdapterResult WindowsOpenVpnRuntime::releaseProtection() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!configuration_.lanOnly) return {.error = VpnAdapterError::BackendUnavailable};
        if (active_) return {.error = VpnAdapterError::AlreadyActive};
        if (!networkPolicy_->journalHealthy() || !networkPolicy_->pendingInterfaceLuids().empty() ||
            !leakGuard_->releaseLanPolicy()) return {.error = VpnAdapterError::CleanupFailure};
        const auto retained = leakGuard_->retainedLanRoutes();
        return retained && retained->empty() ? VpnAdapterResult{}
            : VpnAdapterResult{.error = VpnAdapterError::CleanupFailure};
    } catch (...) { return {.error = VpnAdapterError::CleanupFailure}; }
}

std::vector<VpnInstanceDescriptor> WindowsOpenVpnRuntime::instances() const
{
    std::scoped_lock lock(mutex_);
    return active_.has_value()
        ? std::vector<VpnInstanceDescriptor>{*active_}
        : std::vector<VpnInstanceDescriptor>{};
}

std::optional<std::string> WindowsOpenVpnRuntime::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_.has_value() && active_->handle == handle
            ? std::optional<std::string>{active_->candidateId}
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::uint64_t> WindowsOpenVpnRuntime::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return active_.has_value() && active_->handle == handle
            ? std::optional<std::uint64_t>{active_->interfaceLuid}
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

VpnAdapterHealth WindowsOpenVpnRuntime::health(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_.has_value() || active_->handle != handle) {
            return {.hardFailure = true};
        }
        const auto process = processApi_->health(
            processToken_, active_->interfaceLuid);
        const bool networkHealthy =
            !suspensionPending_ && !processRetirementRequired_ && primaryTransportHealthyLocked(true) &&
            networkPolicy_->observeCurrent(active_->interfaceLuid) &&
            (!configuration_.lanOnly || networkPolicy_->observeCurrent(WindowsOpenVpnLanBootstrapLuid)) &&
            primaryTransportHealthyLocked(true);
        const bool engineOwned = process.alive && networkHealthy && process.error == VpnAdapterError::None;
        bool restarting = false;
        if (engineOwned && process.ready) {
            nativeWasReady_ = true;
            nativeRestartDeadline_.reset();
        } else if (engineOwned && nativeWasReady_) {
            const auto now = std::chrono::steady_clock::now();
            if (!nativeRestartDeadline_) nativeRestartDeadline_ = now + std::chrono::seconds(15);
            restarting = now < *nativeRestartDeadline_;
        }
        return {
            .engineHealthy = engineOwned && (process.ready || restarting),
            .nativeAuthenticated = process.ready,
            .rxObserved = process.rxBytes > 0U,
            .hardFailure = !engineOwned || (!process.ready && !restarting),
            .rxBytes = process.rxBytes,
            .txBytes = process.txBytes,
            .receiveRequired = !payloadSuspended_,
            .error = process.error,
            .peerStatisticsAvailable = !restarting,
        };
    } catch (...) {
        return {.hardFailure = true};
    }
}

} // namespace devour::agent

#endif
