#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsInversePolicyService.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsManagedAwgPhaseStore.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsAmneziaWireGuardUapi.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsPipeIoRetention.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsWintunCoexistence.h"
#include "profile/OpenSslCrypto.h"
#include "diagnostics/DiagnosticLog.h"

#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <winsvc.h>
#include <netioapi.h>
#include <objbase.h>

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <initializer_list>
#include <limits>
#include <memory>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <system_error>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::wstring_view LocalSystemSid = L"S-1-5-18";
constexpr std::wstring_view LocalSystemAccount = L"LocalSystem";
constexpr std::size_t MaximumServiceConfigurationBytes = 64U * 1024U;
constexpr std::size_t MaximumUapiResponseBytes = 64U * 1024U;
constexpr std::string_view FixedGuidLabel =
    "Fixed WireGuard Windows GUID v1 jason@zx2c4.com";

[[nodiscard]] std::optional<WindowsAgentManagedAwgStartV2> selectManagedAwgUnderlay(
    const WireGuardEndpoint& endpoint,
    const std::vector<std::array<std::uint8_t, 16U>>& excluded) noexcept
{
    if (!isValidWireGuardEndpointAddress(endpoint.address) || excluded.empty()) return std::nullopt;
    MIB_IF_TABLE2* raw = nullptr;
    if (readWindowsInterfaceTable(&raw) != NO_ERROR || !raw) return std::nullopt;
    const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
    if (table->NumEntries > 65536U) return std::nullopt;
    SOCKADDR_INET destination{};
    const auto family = endpoint.address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
    destination.si_family = static_cast<ADDRESS_FAMILY>(family);
    if (family == AF_INET) std::memcpy(&destination.Ipv4.sin_addr, endpoint.address.bytes.data(), 4U);
    else std::memcpy(&destination.Ipv6.sin6_addr, endpoint.address.bytes.data(), 16U);
    std::optional<WindowsAgentManagedAwgStartV2> selected;
    std::uint64_t selectedMetric = (std::numeric_limits<std::uint64_t>::max)();
    for (ULONG index = 0U; index < table->NumEntries; ++index) {
        const auto& row = table->Table[index];
        if (!isWindowsRoutedUnderlayInterface(row) || !row.InterfaceIndex ||
            std::ranges::any_of(excluded, [&row](const auto& guid) {
                return std::memcmp(guid.data(), &row.InterfaceGuid, guid.size()) == 0;
            })) continue;
        MIB_IPFORWARD_ROW2 route{};
        SOCKADDR_INET source{};
        auto routedLuid = row.InterfaceLuid;
        if (GetBestRoute2(&routedLuid, 0U, nullptr, &destination, 0U, &route, &source) != NO_ERROR ||
            route.InterfaceLuid.Value != row.InterfaceLuid.Value || route.Loopback ||
            route.NextHop.si_family != family || source.si_family != family) continue;
        MIB_IPINTERFACE_ROW ip{};
        InitializeIpInterfaceEntry(&ip);
        ip.Family = static_cast<ADDRESS_FAMILY>(family);
        ip.InterfaceLuid = row.InterfaceLuid;
        if (GetIpInterfaceEntry(&ip) != NO_ERROR) continue;
        const auto metric = static_cast<std::uint64_t>(route.Metric) + ip.Metric;
        if (!selected || metric < selectedMetric ||
            (metric == selectedMetric && row.InterfaceLuid.Value < selected->selectedUnderlayLuid)) {
            selected = WindowsAgentManagedAwgStartV2{.selectedUnderlayLuid = row.InterfaceLuid.Value,
                .selectedUnderlayIfIndex = row.InterfaceIndex,
                .selectedUnderlayFamily = static_cast<std::uint32_t>(endpoint.address.family)};
            selectedMetric = metric;
        }
    }
    return selected;
}

void recordAwgNativeObservationFailure(const std::uint64_t stage,
    const DWORD nativeError = ERROR_SUCCESS, const std::uint64_t detail = 0U) noexcept
{
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::AmneziaWireGuard) + 1U},
        {diagnostics::Field::Operation, 114U},
        {diagnostics::Field::ProbeStage, stage},
        {diagnostics::Field::SystemError, nativeError},
        {diagnostics::Field::Error, detail},
    });
}

void recordAwgRecoveryRefusal(const std::wstring_view service, const std::uint32_t stage,
    const DWORD nativeError, const std::uint32_t detail = 0U) noexcept
{
    const unsigned slot = service == WindowsAmneziaWireGuardServiceName ? 1U :
        service == WindowsAmneziaWireGuardReserveServiceName ? 2U : 0U;
    recordAwgNativeObservationFailure(stage, nativeError, detail);
    // Command helpers need the precise refusal in their captured stdout too;
    // no paths, credentials or arbitrary service/configuration text is emitted.
    std::printf("RB_AWG_RECOVERY_DETAIL1 {\"slot\":%u,\"stage\":%u,\"win32_error\":%lu,\"detail\":%u}\n",
        slot, stage, nativeError, detail);
}

class UniqueServiceHandle final {
public:
    explicit UniqueServiceHandle(SC_HANDLE handle = nullptr) noexcept
        : handle_(handle)
    {
    }

    UniqueServiceHandle(const UniqueServiceHandle&) = delete;
    UniqueServiceHandle& operator=(const UniqueServiceHandle&) = delete;

    ~UniqueServiceHandle()
    {
        if (handle_ != nullptr) {
            CloseServiceHandle(handle_);
        }
    }

    [[nodiscard]] SC_HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return handle_ != nullptr;
    }

private:
    SC_HANDLE handle_;
};

class UniqueHandle final {
public:
    explicit UniqueHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(other.handle_)
    {
        other.handle_ = INVALID_HANDLE_VALUE;
    }

    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            if (handle_ != INVALID_HANDLE_VALUE) {
                CloseHandle(handle_);
            }
            handle_ = other.handle_;
            other.handle_ = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    ~UniqueHandle()
    {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_;
};

[[nodiscard]] bool equalInsensitive(
    const std::wstring_view left,
    const std::wstring_view right) noexcept
{
    return left.size() == right.size() &&
        std::ranges::equal(
            left, right, [](const wchar_t first, const wchar_t second) {
                return std::towlower(first) == std::towlower(second);
            });
}

[[nodiscard]] bool noReparsePoint(
    const std::filesystem::path& path) noexcept
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    return attributes != INVALID_FILE_ATTRIBUTES &&
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U;
}

[[nodiscard]] bool validHelperPath(
    const std::filesystem::path& path,
    const std::string_view expectedSha256) noexcept
{
    try {
        if (!path.is_absolute() || path != path.lexically_normal() ||
            path.filename().empty() || path.native().size() >= 32768U ||
            !noReparsePoint(path) || !noReparsePoint(path.parent_path()) ||
            !isCanonicalSha256(expectedSha256)) {
            return false;
        }
        const auto digest = fileSha256(path);
        return digest.has_value() &&
            sha256Equals(*digest, expectedSha256);
    } catch (...) {
        return false;
    }
}

[[nodiscard]] std::wstring helperCommand(
    const std::filesystem::path& helperExecutablePath, const std::wstring_view serviceName)
{
    std::wstring command = L"\"";
    command.append(helperExecutablePath.wstring());
    command.append(L"\" ");
    command.append(serviceName == WindowsAmneziaWireGuardReserveServiceName ? WindowsAmneziaWireGuardReserveHelperArgument : WindowsAmneziaWireGuardHelperArgument);
    return command;
}

[[nodiscard]] bool queryServiceStatus(
    const SC_HANDLE service,
    SERVICE_STATUS_PROCESS& status) noexcept
{
    DWORD bytes = 0U;
    const bool queried = QueryServiceStatusEx(
               service,
               SC_STATUS_PROCESS_INFO,
               reinterpret_cast<std::uint8_t*>(&status),
               sizeof(status),
               &bytes) != FALSE;
    if (queried && bytes != sizeof(status)) { SetLastError(ERROR_INVALID_DATA); return false; }
    return queried;
}

[[nodiscard]] bool waitForServiceState(
    const SC_HANDLE service,
    const DWORD targetState,
    const std::chrono::milliseconds timeout,
    const std::atomic_bool* cancelled = nullptr) noexcept
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    for (;;) {
        if (cancelled && cancelled->load()) { SetLastError(ERROR_CANCELLED); return false; }
        SERVICE_STATUS_PROCESS status{};
        if (!queryServiceStatus(service, status)) {
            return false;
        }
        if (status.dwCurrentState == targetState) {
            SetLastError(ERROR_SUCCESS);
            return true;
        }
        if (targetState == SERVICE_RUNNING &&
            status.dwCurrentState != SERVICE_START_PENDING) {
            SetLastError(status.dwWin32ExitCode ? status.dwWin32ExitCode : ERROR_SERVICE_NOT_ACTIVE);
            return false;
        }
        if (targetState == SERVICE_STOPPED &&
            status.dwCurrentState != SERVICE_STOP_PENDING &&
            status.dwCurrentState != SERVICE_RUNNING) {
            SetLastError(status.dwWin32ExitCode ? status.dwWin32ExitCode : ERROR_SERVICE_CANNOT_ACCEPT_CTRL);
            return false;
        }
        if (std::chrono::steady_clock::now() >= deadline) {
            SetLastError(ERROR_TIMEOUT);
            return false;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
}

[[nodiscard]] bool validateExistingService(
    const SC_HANDLE service,
    const std::wstring_view expectedCommand) noexcept
{
    DWORD bytes = 0U;
    QueryServiceConfigW(service, nullptr, 0U, &bytes);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || bytes == 0U ||
        bytes > MaximumServiceConfigurationBytes) {
        return false;
    }
    std::vector<std::uint8_t> buffer(bytes);
    auto* configuration =
        reinterpret_cast<QUERY_SERVICE_CONFIGW*>(buffer.data());
    if (!QueryServiceConfigW(service, configuration, bytes, &bytes) ||
        configuration->lpBinaryPathName == nullptr ||
        configuration->lpServiceStartName == nullptr ||
        configuration->dwServiceType != SERVICE_WIN32_OWN_PROCESS ||
        configuration->dwStartType != SERVICE_DEMAND_START ||
        configuration->dwErrorControl != SERVICE_ERROR_NORMAL ||
        !equalInsensitive(
            configuration->lpBinaryPathName, expectedCommand) ||
        !equalInsensitive(
            configuration->lpServiceStartName, LocalSystemAccount)) {
        return false;
    }

    SERVICE_SID_INFO sidInfo{};
    bytes = 0U;
    return QueryServiceConfig2W(
               service,
               SERVICE_CONFIG_SERVICE_SID_INFO,
               reinterpret_cast<std::uint8_t*>(&sidInfo),
               sizeof(sidInfo),
               &bytes) != FALSE &&
        bytes == sizeof(sidInfo) &&
        sidInfo.dwServiceSidType == SERVICE_SID_TYPE_UNRESTRICTED;
}

struct AwgFailureDispatch {
    std::wstring name;
    DWORD win32Exit{ERROR_SERVICE_SPECIFIC_ERROR};
    DWORD specificExit{0U};
    std::atomic_bool reported{false};
    std::atomic<DWORD> error{ERROR_SUCCESS};
};
std::atomic<AwgFailureDispatch*> AwgFailureDispatcher{nullptr};
void WINAPI failedAwgHelperControl(DWORD) { }
void WINAPI failedAwgHelperMain(const DWORD argc, wchar_t** argv)
{
    auto* const failure = AwgFailureDispatcher.load();
    if (!failure || argc != 1U || !argv || !argv[0] ||
        !equalInsensitive(argv[0], failure->name)) return;
    const auto handle = RegisterServiceCtrlHandlerW(failure->name.c_str(), failedAwgHelperControl);
    if (!handle) { failure->error.store(GetLastError()); return; }
    SERVICE_STATUS status{};
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = SERVICE_STOPPED;
    status.dwWin32ExitCode = failure->win32Exit;
    status.dwServiceSpecificExitCode = failure->specificExit;
    const bool reported = SetServiceStatus(handle, &status) != FALSE;
    failure->error.store(reported ? ERROR_SUCCESS : GetLastError());
    failure->reported.store(reported);
}
class NativeAwgHelperFailureStatus final : public IWindowsAwgHelperFailureStatus {
public:
    bool ownHelperContext(const std::wstring_view serviceName) noexcept override
    {
        try {
            if (!isFixedWindowsAmneziaWireGuardServiceName(serviceName)) return false;
            const auto sid = currentProcessUserSid();
            const auto image = currentProcessImagePath();
            if (!sid || *sid != LocalSystemSid || !image) return false;
            const auto command = helperCommand(*image, serviceName);
            if (!equalInsensitive(GetCommandLineW(), command)) return false;
            UniqueServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
            if (!manager) return false;
            const std::wstring name(serviceName);
            UniqueServiceHandle service(OpenServiceW(manager.get(), name.c_str(), SERVICE_QUERY_CONFIG));
            return service && validateExistingService(service.get(), command);
        } catch (...) { return false; }
    }
    bool stopped(const std::wstring_view serviceName, const std::uint32_t win32Exit,
        const std::uint32_t specificExit) noexcept override
    {
        bool claimed = false;
        try {
            AwgFailureDispatch failure;
            failure.name = serviceName; failure.win32Exit = win32Exit; failure.specificExit = specificExit;
            AwgFailureDispatch* expected = nullptr;
            if (!AwgFailureDispatcher.compare_exchange_strong(expected, &failure)) {
                SetLastError(ERROR_BUSY); return false;
            }
            claimed = true;
            SERVICE_TABLE_ENTRYW table[]{{failure.name.data(), failedAwgHelperMain}, {nullptr, nullptr}};
            const bool dispatched = StartServiceCtrlDispatcherW(table) != FALSE;
            const DWORD error = dispatched ? failure.error.load() : GetLastError();
            AwgFailureDispatcher.store(nullptr);
            SetLastError(error);
            return dispatched && failure.reported.load();
        } catch (...) { if (claimed) AwgFailureDispatcher.store(nullptr); SetLastError(ERROR_UNHANDLED_EXCEPTION); return false; }
    }
};

struct UapiStatistics {
    std::uint64_t latestHandshakeSeconds{0U};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
};

struct HeldServiceProcessIdentity {
    UniqueHandle process;
    UniqueHandle token;
    DWORD processId{0U};
    std::uint64_t creationTime{0U};
    std::uint32_t logonLow{0U};
    std::uint32_t logonHigh{0U};
};

[[nodiscard]] std::uint64_t fileTimeValue(const FILETIME& value) noexcept
{
    ULARGE_INTEGER integer{};
    integer.LowPart = value.dwLowDateTime;
    integer.HighPart = value.dwHighDateTime;
    return integer.QuadPart;
}

[[nodiscard]] std::optional<TOKEN_STATISTICS> tokenStatistics(
    const HANDLE token) noexcept
{
    TOKEN_STATISTICS statistics{};
    DWORD size = 0U;
    if (!GetTokenInformation(
            token, TokenStatistics, &statistics,
            sizeof(statistics), &size)) {
        return std::nullopt;
    }
    return statistics;
}

[[nodiscard]] std::optional<HeldServiceProcessIdentity>
captureServiceProcessIdentity(const DWORD processId) noexcept
{
    if (processId == 0U) return std::nullopt;
    UniqueHandle process(OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, processId));
    if (!process) return std::nullopt;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(
            process.get(), &created, &exited, &kernel, &user)) {
        return std::nullopt;
    }
    HANDLE rawToken = INVALID_HANDLE_VALUE;
    if (!OpenProcessToken(process.get(), TOKEN_QUERY, &rawToken)) {
        return std::nullopt;
    }
    UniqueHandle token(rawToken);
    const auto statistics = tokenStatistics(token.get());
    if (!statistics.has_value()) return std::nullopt;
    return HeldServiceProcessIdentity{
        .process = std::move(process),
        .token = std::move(token),
        .processId = processId,
        .creationTime = fileTimeValue(created),
        .logonLow = statistics->AuthenticationId.LowPart,
        .logonHigh = static_cast<std::uint32_t>(
            statistics->AuthenticationId.HighPart),
    };
}

[[nodiscard]] bool serviceProcessIdentityStillHeld(
    const HeldServiceProcessIdentity& identity) noexcept
{
    if (!identity.process || !identity.token ||
        WaitForSingleObject(identity.process.get(), 0U) !=
            WAIT_TIMEOUT) {
        return false;
    }
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(
            identity.process.get(), &created, &exited,
            &kernel, &user) ||
        fileTimeValue(created) != identity.creationTime) {
        return false;
    }
    const auto statistics = tokenStatistics(identity.token.get());
    return statistics.has_value() &&
        statistics->AuthenticationId.LowPart == identity.logonLow &&
        static_cast<std::uint32_t>(
            statistics->AuthenticationId.HighPart) == identity.logonHigh;
}

[[nodiscard]] traffic::TrafficCounterEpoch trafficEpochDigest(
    const std::string_view domain,
    const std::initializer_list<std::uint64_t> values) noexcept
{
    traffic::TrafficCounterEpoch epoch{};
    EVP_MD_CTX* context = EVP_MD_CTX_new();
    if (context == nullptr) return epoch;
    const auto cleanup = [&]() noexcept { EVP_MD_CTX_free(context); };
    if (EVP_DigestInit_ex(context, EVP_sha256(), nullptr) != 1 ||
        EVP_DigestUpdate(context, domain.data(), domain.size()) != 1) {
        cleanup();
        return {};
    }
    for (const std::uint64_t value : values) {
        std::array<unsigned char, sizeof(value)> encoded{};
        for (std::size_t index = 0U; index < encoded.size(); ++index) {
            encoded[index] = static_cast<unsigned char>(
                value >> (index * 8U));
        }
        if (EVP_DigestUpdate(
                context, encoded.data(), encoded.size()) != 1) {
            cleanup();
            return {};
        }
    }
    unsigned int size = 0U;
    if (EVP_DigestFinal_ex(context, epoch.data(), &size) != 1 ||
        size != epoch.size()) {
        cleanup();
        return {};
    }
    cleanup();
    return epoch;
}

[[nodiscard]] std::optional<std::uint64_t> parseUnsigned(
    const std::string_view value) noexcept
{
    if (value.empty()) {
        return std::nullopt;
    }
    std::uint64_t result = 0U;
    const auto parsed = std::from_chars(
        value.data(), value.data() + value.size(), result);
    if (parsed.ec != std::errc{} ||
        parsed.ptr != value.data() + value.size()) {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] std::optional<UapiStatistics> parseUapiResponse(
    const std::string_view response) noexcept
{
    if (response.empty() || response.size() > MaximumUapiResponseBytes ||
        !response.ends_with("\n\n")) {
        return std::nullopt;
    }
    UapiStatistics statistics;
    bool peerSeen = false;
    bool successful = false;
    std::size_t offset = 0U;
    while (offset < response.size()) {
        const std::size_t end = response.find('\n', offset);
        if (end == std::string_view::npos) {
            return std::nullopt;
        }
        const std::string_view line = response.substr(offset, end - offset);
        offset = end + 1U;
        if (line.empty()) {
            break;
        }
        const std::size_t equals = line.find('=');
        if (equals == std::string_view::npos || equals == 0U) {
            return std::nullopt;
        }
        const auto key = line.substr(0U, equals);
        const auto value = line.substr(equals + 1U);
        if (key == "public_key") {
            peerSeen = value.size() == 64U;
            if (!peerSeen) {
                return std::nullopt;
            }
        } else if (key == "last_handshake_time_sec") {
            const auto parsed = parseUnsigned(value);
            if (!parsed.has_value()) {
                return std::nullopt;
            }
            statistics.latestHandshakeSeconds = (std::max)(
                statistics.latestHandshakeSeconds, *parsed);
        } else if (key == "rx_bytes" || key == "tx_bytes") {
            const auto parsed = parseUnsigned(value);
            if (!parsed.has_value()) {
                return std::nullopt;
            }
            std::uint64_t& total =
                key == "rx_bytes" ? statistics.rxBytes : statistics.txBytes;
            if (*parsed >
                (std::numeric_limits<std::uint64_t>::max)() - total) {
                return std::nullopt;
            }
            total += *parsed;
        } else if (key == "errno") {
            successful = value == "0";
            if (!successful) {
                return std::nullopt;
            }
        }
    }
    return peerSeen && successful
        ? std::optional<UapiStatistics>{statistics}
        : std::nullopt;
}

[[nodiscard]] std::optional<UapiStatistics> queryUapi(
    const std::wstring_view serviceName) noexcept
{
    try {
        std::wstring pipe =
            L"\\\\.\\pipe\\ProtectedPrefix\\Administrators\\AmneziaWG\\";
        pipe.append(serviceName);
        const auto response = detail::exchangeWindowsAmneziaWireGuardUapi(
            pipe, std::chrono::milliseconds(1000));
        if (!response) {
            recordAwgNativeObservationFailure(60U);
            return std::nullopt;
        }
        const auto parsed = parseUapiResponse(*response);
        if (!parsed) recordAwgNativeObservationFailure(61U);
        return parsed;
    } catch (...) {
    }
    return std::nullopt;
}

[[nodiscard]] bool validCandidateId(
    const std::string_view candidateId) noexcept
{
    return candidateId.size() == 36U &&
        std::ranges::all_of(candidateId, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f') || character == '-';
        });
}

} // namespace

namespace detail {
namespace {

struct UapiOperation final {
    UniqueHandle pipe;
    UniqueHandle event{CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    OVERLAPPED overlapped{};
    std::array<char, 4096U> buffer{};
    UapiOperation() { overlapped.hEvent = event.get(); }
};

// The two managed helper slots cannot create an unbounded number of retained
// operations even if the kernel never acknowledges cancellation. A retained
// pipe/event/buffer is reaped only once completion is signalled.
WindowsPipeIoRetention<UapiOperation, 2U> RetainedUapi;

DWORD uapiRemaining(const std::chrono::steady_clock::time_point deadline) noexcept
{
    const auto remaining = deadline - std::chrono::steady_clock::now();
    return remaining <= std::chrono::steady_clock::duration::zero() ? 0U
        : static_cast<DWORD>((std::max<std::int64_t>)(1,
            std::chrono::duration_cast<std::chrono::milliseconds>(remaining).count()));
}

} // namespace

std::optional<std::string> exchangeWindowsAmneziaWireGuardUapi(
    const std::wstring_view pipeName,
    const std::chrono::milliseconds timeout) noexcept
{
    try {
        if (pipeName.empty() || timeout <= std::chrono::milliseconds::zero() ||
            timeout > std::chrono::seconds(1)) return std::nullopt;
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        auto retention = RetainedUapi.acquire([](UapiOperation& pending) {
            return WaitForSingleObject(pending.event.get(), 0U) == WAIT_OBJECT_0;
        });
        if (!retention) return std::nullopt;
        const std::wstring name(pipeName);
        const auto availableFor = uapiRemaining(deadline);
        if (availableFor == 0U || !WaitNamedPipeW(name.c_str(), availableFor)) {
            return std::nullopt;
        }
        auto operation = std::make_unique<UapiOperation>();
        if (operation->event.get() == nullptr) return std::nullopt;
        operation->pipe = UniqueHandle(CreateFileW(name.c_str(),
            GENERIC_READ | GENERIC_WRITE, 0U, nullptr, OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            nullptr));
        if (!operation->pipe) return std::nullopt;
        DWORD mode = PIPE_READMODE_BYTE;
        if (!SetNamedPipeHandleState(operation->pipe.get(), &mode, nullptr, nullptr)) {
            return std::nullopt;
        }
        const auto transfer = [&](const bool write, const DWORD bytes,
                                  DWORD& transferred) {
            if (uapiRemaining(deadline) == 0U) return false;
            operation->overlapped = {};
            operation->overlapped.hEvent = operation->event.get();
            ResetEvent(operation->event.get());
            const BOOL immediate = write
                ? WriteFile(operation->pipe.get(), operation->buffer.data(), bytes,
                    &transferred, &operation->overlapped)
                : ReadFile(operation->pipe.get(), operation->buffer.data(), bytes,
                    &transferred, &operation->overlapped);
            if (immediate) return true;
            if (GetLastError() != ERROR_IO_PENDING) return false;
            const auto waited = WaitForSingleObject(operation->event.get(),
                uapiRemaining(deadline));
            if (waited == WAIT_OBJECT_0) return GetOverlappedResult(
                operation->pipe.get(), &operation->overlapped, &transferred, FALSE) != FALSE;
            CancelIoEx(operation->pipe.get(), &operation->overlapped);
            // Cancellation has a separate small drain budget, never an
            // unbounded GetOverlappedResult(TRUE) under the session lock.
            if (WaitForSingleObject(operation->event.get(), 100U) != WAIT_OBJECT_0) {
                retention.retain(operation);
            }
            return false;
        };
        constexpr std::string_view Request = "get=1\n\n";
        std::ranges::copy(Request, operation->buffer.begin());
        DWORD written = 0U;
        if (!transfer(true, static_cast<DWORD>(Request.size()), written) ||
            written != Request.size()) return std::nullopt;
        std::string response;
        response.reserve(4096U);
        while (response.size() < MaximumUapiResponseBytes) {
            DWORD read = 0U;
            if (!transfer(false, static_cast<DWORD>(operation->buffer.size()), read) ||
                read == 0U || read > MaximumUapiResponseBytes - response.size()) {
                return std::nullopt;
            }
            response.append(operation->buffer.data(), read);
            if (response.ends_with("\n\n")) return response;
        }
    } catch (...) {
    }
    return std::nullopt;
}

} // namespace detail

bool WindowsSystemAmneziaWireGuardRuntimeApi::ensureService(
    const std::wstring_view serviceName,
    const std::filesystem::path& helperExecutablePath,
    const std::string_view helperExecutableSha256) noexcept
{
    try {
        if (!isFixedWindowsAmneziaWireGuardServiceName(serviceName) || helperExecutablePath != helperPath_ ||
            !sha256Equals(helperExecutableSha256, helperSha256_)) return false;
        const auto sid = currentProcessUserSid();
        if (!sid.has_value() || *sid != LocalSystemSid ||
            !isFixedWindowsAmneziaWireGuardServiceName(serviceName) ||
            !validHelperPath(
                helperExecutablePath, helperExecutableSha256)) {
            return false;
        }
        const std::wstring terminatedName(serviceName);
        const std::wstring command = helperCommand(helperExecutablePath, serviceName);
        UniqueServiceHandle manager(OpenSCManagerW(
            nullptr,
            nullptr,
            SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE));
        if (!manager) {
            return false;
        }
        UniqueServiceHandle existing(OpenServiceW(
            manager.get(),
            terminatedName.c_str(),
            SERVICE_QUERY_CONFIG));
        if (existing) {
            return validateExistingService(existing.get(), command);
        }
        if (GetLastError() != ERROR_SERVICE_DOES_NOT_EXIST) {
            return false;
        }
        UniqueServiceHandle created(CreateServiceW(
            manager.get(),
            terminatedName.c_str(),
            L"Devour AmneziaWireGuard Tunnel",
            SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG | DELETE,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            command.c_str(),
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            nullptr));
        if (!created) {
            return false;
        }
        SERVICE_SID_INFO sidInfo{
            .dwServiceSidType = SERVICE_SID_TYPE_UNRESTRICTED,
        };
        SERVICE_DESCRIPTIONW description{
            .lpDescription = const_cast<wchar_t*>(
                L"Devour isolated AmneziaWireGuard tunnel runtime"),
        };
        if (!ChangeServiceConfig2W(
                created.get(),
                SERVICE_CONFIG_SERVICE_SID_INFO,
                &sidInfo) ||
            !ChangeServiceConfig2W(
                created.get(),
                SERVICE_CONFIG_DESCRIPTION,
                &description) ||
            !validateExistingService(created.get(), command)) {
            DeleteService(created.get());
            return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

bool WindowsSystemAmneziaWireGuardRuntimeApi::startService(
    const std::wstring_view serviceName,
    const std::chrono::milliseconds timeout) noexcept
{
    const std::atomic_bool cancelled{false};
    return startServiceCancelable(serviceName, timeout, cancelled);
}
bool WindowsSystemAmneziaWireGuardRuntimeApi::startServiceCancelable(
    const std::wstring_view serviceName, const std::chrono::milliseconds timeout,
    const std::atomic_bool& cancelled) noexcept
{
    try {
        if (cancelled.load()) return false;
        if (!isFixedWindowsAmneziaWireGuardServiceName(serviceName)) return false;
        if (!windowsNetworkAdapterCreationReady()) return false;
        const std::wstring terminatedName(serviceName);
        UniqueServiceHandle manager(OpenSCManagerW(
            nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!manager) {
            return false;
        }
        UniqueServiceHandle service(OpenServiceW(
            manager.get(),
            terminatedName.c_str(),
            SERVICE_START | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
        if (!service) {
            return false;
        }
        const auto trustedPath = holdWindowsProtectedPath(helperPath_, false);
        const auto image = trustedPath ? holdWindowsVerifiedImage(helperPath_, helperSha256_) : nullptr;
        if (!image || !validateExistingService(service.get(), helperCommand(helperPath_, serviceName))) return false;
        SERVICE_STATUS_PROCESS status{};
        if (!queryServiceStatus(service.get(), status)) {
            return false;
        }
        if (status.dwCurrentState == SERVICE_RUNNING) {
            return true;
        }
        if (status.dwCurrentState != SERVICE_START_PENDING &&
            status.dwCurrentState != SERVICE_STOPPED) {
            return false;
        }
        if (cancelled.load()) return false;
        if (status.dwCurrentState == SERVICE_STOPPED &&
            !StartServiceW(service.get(), 0U, nullptr) &&
            GetLastError() != ERROR_SERVICE_ALREADY_RUNNING) {
            const DWORD error = GetLastError();
            SERVICE_STATUS_PROCESS failed{};
            if (queryServiceStatus(service.get(), failed))
                recordAwgNativeObservationFailure(70U, failed.dwWin32ExitCode ? failed.dwWin32ExitCode : error,
                    failed.dwServiceSpecificExitCode);
            else recordAwgNativeObservationFailure(71U, GetLastError(), error);
            return false;
        }
        const bool running = waitForServiceState(service.get(), SERVICE_RUNNING, timeout, &cancelled);
        if (!running) {
            const DWORD error = GetLastError();
            SERVICE_STATUS_PROCESS failed{};
            if (queryServiceStatus(service.get(), failed))
                recordAwgNativeObservationFailure(70U, failed.dwWin32ExitCode ? failed.dwWin32ExitCode : error,
                    failed.dwServiceSpecificExitCode);
            else recordAwgNativeObservationFailure(71U, GetLastError(), error);
        }
        return running;
    } catch (...) {
        return false;
    }
}

std::optional<bool> WindowsSystemAmneziaWireGuardRuntimeApi::serviceIdle(const std::wstring_view name) noexcept
{
    try {
        if (!isFixedWindowsAmneziaWireGuardServiceName(name)) {
            recordAwgRecoveryRefusal(name, 101U, ERROR_INVALID_NAME); return std::nullopt;
        }
        UniqueServiceHandle manager(OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!manager) { recordAwgRecoveryRefusal(name, 102U, GetLastError()); return std::nullopt; }
        const std::wstring terminated(name);
        UniqueServiceHandle service(OpenServiceW(manager.get(), terminated.c_str(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
        if (!service) {
            const auto error = GetLastError();
            if (error == ERROR_SERVICE_DOES_NOT_EXIST) return true;
            recordAwgRecoveryRefusal(name, 103U, error); return std::nullopt;
        }
        SERVICE_STATUS_PROCESS status{};
        if (!queryServiceStatus(service.get(), status)) {
            recordAwgRecoveryRefusal(name, 104U, GetLastError()); return std::nullopt;
        }
        bool checkedOwner = false;
        const auto idle = detail::windowsAmneziaWireGuardServiceIdleObservation(status.dwCurrentState, status.dwProcessId, [&] {
            checkedOwner = true;
            return validateExistingService(service.get(), helperCommand(helperPath_, name));
        });
        if (!idle) recordAwgRecoveryRefusal(name, checkedOwner ? 105U : 104U, ERROR_INVALID_DATA, status.dwCurrentState);
        return idle;
    } catch (...) { recordAwgRecoveryRefusal(name, 111U, ERROR_GEN_FAILURE); return std::nullopt; }
}
bool WindowsSystemAmneziaWireGuardRuntimeApi::stopService(
    const std::wstring_view serviceName,
    const std::chrono::milliseconds timeout) noexcept
{
    try {
        if (!isFixedWindowsAmneziaWireGuardServiceName(serviceName)) {
            recordAwgRecoveryRefusal(serviceName, 101U, ERROR_INVALID_NAME); return false;
        }
        const std::wstring terminatedName(serviceName);
        UniqueServiceHandle manager(OpenSCManagerW(
            nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!manager) {
            recordAwgRecoveryRefusal(serviceName, 102U, GetLastError());
            return false;
        }
        UniqueServiceHandle service(OpenServiceW(
            manager.get(),
            terminatedName.c_str(),
            SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
        if (!service) {
            const auto error = GetLastError();
            if (error == ERROR_SERVICE_DOES_NOT_EXIST) return true;
            recordAwgRecoveryRefusal(serviceName, 103U, error); return false;
        }
        SERVICE_STATUS_PROCESS status{};
        if (!queryServiceStatus(service.get(), status)) {
            recordAwgRecoveryRefusal(serviceName, 104U, GetLastError());
            return false;
        }
        bool checkedOwner = false;
        const auto idle = detail::windowsAmneziaWireGuardServiceIdleObservation(status.dwCurrentState, status.dwProcessId, [&] {
            checkedOwner = true;
            return validateExistingService(service.get(), helperCommand(helperPath_, serviceName));
        });
        if (!idle) {
            recordAwgRecoveryRefusal(serviceName, checkedOwner ? 105U : 104U, ERROR_INVALID_DATA, status.dwCurrentState);
            return false;
        }
        if (*idle) return true; // No ControlService, image adoption or reconfiguration.
        auto owner = captureAuthenticatedDiagnosticActor(status.dwProcessId, LocalSystemSid, helperSha256_, 1U);
        if (!owner || !owner->alive()) {
            recordAwgRecoveryRefusal(serviceName, 106U, ERROR_ACCESS_DENIED); return false;
        }
        const auto deadline = std::chrono::steady_clock::now() + timeout;
        UniqueHandle process(status.dwProcessId ? OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            FALSE, status.dwProcessId) : nullptr);
        if (status.dwProcessId && !process) {
            recordAwgRecoveryRefusal(serviceName, 107U, GetLastError()); return false;
        }
        if (status.dwCurrentState != SERVICE_STOP_PENDING) {
            SERVICE_STATUS ignored{};
            if (!ControlService(service.get(), SERVICE_CONTROL_STOP, &ignored) &&
                GetLastError() != ERROR_SERVICE_NOT_ACTIVE) {
                recordAwgRecoveryRefusal(serviceName, 108U, GetLastError());
                return false;
            }
        }
        if (!waitForServiceState(service.get(), SERVICE_STOPPED, timeout)) {
            recordAwgRecoveryRefusal(serviceName, 109U, WAIT_TIMEOUT); return false;
        }
        if (!process) return status.dwProcessId == 0U;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        const auto wait = WaitForSingleObject(process.get(), static_cast<DWORD>(std::max<std::int64_t>(0, remaining.count())));
        if (wait != WAIT_OBJECT_0) recordAwgRecoveryRefusal(serviceName, 110U, wait == WAIT_FAILED ? GetLastError() : WAIT_TIMEOUT);
        return wait == WAIT_OBJECT_0;
    } catch (...) {
        recordAwgRecoveryRefusal(serviceName, 111U, ERROR_GEN_FAILURE);
        return false;
    }
}

WindowsAmneziaWireGuardNativeObservation
WindowsSystemAmneziaWireGuardRuntimeApi::observe(
    const std::wstring_view serviceName,
    const std::chrono::seconds maximumHandshakeAge) noexcept
{
    try {
        if (!isFixedWindowsAmneziaWireGuardServiceName(serviceName)) {
            recordAwgNativeObservationFailure(49U, ERROR_INVALID_NAME);
            return {.hardFailure = true};
        }
        const std::wstring terminatedName(serviceName);
        UniqueServiceHandle manager(OpenSCManagerW(
            nullptr, nullptr, SC_MANAGER_CONNECT));
        if (!manager) {
            recordAwgNativeObservationFailure(50U, GetLastError());
            return {.hardFailure = true};
        }
        UniqueServiceHandle service(OpenServiceW(
            manager.get(),
            terminatedName.c_str(),
            SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG));
        if (!service) {
            recordAwgNativeObservationFailure(51U, GetLastError());
            return {.hardFailure = true};
        }
        if (!validateExistingService(service.get(), helperCommand(helperPath_, serviceName))) {
            recordAwgNativeObservationFailure(52U);
            return {.hardFailure = true};
        }
        SERVICE_STATUS_PROCESS status{};
        if (!queryServiceStatus(service.get(), status)) {
            recordAwgNativeObservationFailure(53U, GetLastError(), 1U);
            return {.hardFailure = true};
        }
        if (status.dwCurrentState != SERVICE_RUNNING || status.dwProcessId == 0U) {
            recordAwgNativeObservationFailure(53U, status.dwWin32ExitCode, status.dwServiceSpecificExitCode);
            return {.hardFailure = true};
        }
        NET_LUID luid{};
        const auto converted = ConvertInterfaceAliasToLuid(terminatedName.c_str(), &luid);
        if (converted != NO_ERROR || luid.Value == 0U) {
            recordAwgNativeObservationFailure(54U, converted);
            return {.hardFailure = true};
        }
        auto beforeIdentity =
            captureServiceProcessIdentity(status.dwProcessId);
        GUID interfaceGuid{};
        std::array<std::uint8_t, 16U> observedGuid{};
        std::string imageHash;
        std::shared_ptr<const AuthenticatedDiagnosticActor> heldHelper;
        if (beforeIdentity && ConvertInterfaceLuidToGuid(&luid, &interfaceGuid) == NO_ERROR) {
            std::memcpy(observedGuid.data(), &interfaceGuid, observedGuid.size());
            // Same proof as for a stop: the verifier hashes the image once and
            // holds it unchanged while the helper lives.
            auto actor = captureAuthenticatedDiagnosticActor(status.dwProcessId, LocalSystemSid, helperSha256_, 1U);
            if (actor) {
                imageHash = helperSha256_;
                heldHelper = std::make_shared<AuthenticatedDiagnosticActor>(std::move(*actor));
            }
        }
        const auto statistics = queryUapi(serviceName);
        if (!statistics.has_value()) {
            recordAwgNativeObservationFailure(56U);
        }
        SERVICE_STATUS_PROCESS statusAfter{};
        NET_LUID luidAfter{};
        GUID interfaceGuidAfter{};
        if (!queryServiceStatus(service.get(), statusAfter) ||
            statusAfter.dwCurrentState != SERVICE_RUNNING ||
            statusAfter.dwProcessId != status.dwProcessId ||
            ConvertInterfaceAliasToLuid(terminatedName.c_str(), &luidAfter) != NO_ERROR ||
            luidAfter.Value != luid.Value ||
            (beforeIdentity && !serviceProcessIdentityStillHeld(*beforeIdentity)) ||
            (heldHelper && (!heldHelper->alive() ||
                ConvertInterfaceLuidToGuid(&luidAfter, &interfaceGuidAfter) != NO_ERROR ||
                std::memcmp(&interfaceGuid, &interfaceGuidAfter, sizeof(GUID)) != 0))) {
            recordAwgNativeObservationFailure(57U);
            return {.hardFailure = true};
        }
        // Epoch capture is optional. Stable legacy SCM/UAPI readiness remains
        // usable if process/token lookup is unavailable, without peer evidence.
        traffic::TrafficCounterIdentity counterIdentity;
        if (beforeIdentity) {
            counterIdentity.provenance = traffic::TrafficCounterProvenance::AmneziaWireGuardPeer;
            counterIdentity.epoch = trafficEpochDigest("devour.awg.counter.v1",
                {beforeIdentity->processId, beforeIdentity->creationTime,
                 beforeIdentity->logonLow, beforeIdentity->logonHigh, luid.Value});
        }
        const auto now = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch())
                .count());
        const auto handshake = statistics ? statistics->latestHandshakeSeconds : 0U;
        const bool authenticated = handshake != 0U && handshake <= now &&
            now - handshake <=
                static_cast<std::uint64_t>(maximumHandshakeAge.count());
        return {
            .engineHealthy = true,
            .nativeAuthenticated = authenticated,
            .rxObserved = statistics && statistics->rxBytes != 0U,
            .interfaceLuid = luid.Value,
            .rxBytes = statistics ? statistics->rxBytes : 0U,
            .txBytes = statistics ? statistics->txBytes : 0U,
            .counterIdentity = counterIdentity,
            .helperPid = beforeIdentity ? beforeIdentity->processId : 0U,
            .helperCreationTime = beforeIdentity ? beforeIdentity->creationTime : 0U,
            .helperImageSha256 = imageHash,
            .adapterGuid = observedGuid,
            .helperIdentityVerified = heldHelper && heldHelper->alive(),
            .heldHelper = std::move(heldHelper),
            .handshakeAgeBucket = static_cast<std::uint8_t>(!statistics ? 0U : handshake == 0U ? 1U
                : handshake > now ? 4U : authenticated ? 2U : 3U),
            .peerHandshakeTimestamp = handshake,
            .observationUnavailable = !statistics,
        };
    } catch (...) {
        recordAwgNativeObservationFailure(58U);
        return {.hardFailure = true};
    }
}

bool isValidWindowsAmneziaWireGuardRuntimeConfiguration(
    const WindowsAmneziaWireGuardRuntimeConfiguration& configuration)
    noexcept
{
    try {
        return validHelperPath(
                   configuration.helperExecutablePath,
                   configuration.helperExecutableSha256) &&
            configuration.stateDirectory.is_absolute() &&
            configuration.stateDirectory ==
                configuration.stateDirectory.lexically_normal() &&
            !configuration.stateDirectory.filename().empty() &&
            configuration.stateDirectory.native().size() <= 240U &&
            isFixedWindowsAmneziaWireGuardServiceName(configuration.serviceName) &&
            configuration.startTimeout >=
                std::chrono::milliseconds(1000) &&
            configuration.startTimeout <= std::chrono::minutes(2) &&
            configuration.stopTimeout >=
                std::chrono::milliseconds(1000) &&
            configuration.stopTimeout <= std::chrono::minutes(2) &&
            configuration.maximumHandshakeAge >=
                std::chrono::seconds(30) &&
            configuration.maximumHandshakeAge <=
                std::chrono::hours(1);
    } catch (...) {
        return false;
    }
}

std::optional<std::array<std::uint8_t, 16>>
windowsAmneziaWireGuardAdapterGuid(
    const std::wstring_view serviceName) noexcept
{
    try {
        if (!isCanonicalWindowsAmneziaWireGuardServiceName(serviceName)) {
            return std::nullopt;
        }
        std::string asciiName;
        asciiName.reserve(serviceName.size());
        for (const wchar_t character : serviceName) {
            if (character < 0 || character > 0x7f) {
                return std::nullopt;
            }
            asciiName.push_back(static_cast<char>(character));
        }
        using Context =
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
        Context context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        const EVP_MD* digest = EVP_blake2s256();
        if (!context || digest == nullptr ||
            EVP_DigestInit_ex(context.get(), digest, nullptr) != 1 ||
            EVP_DigestUpdate(context.get(),
                             FixedGuidLabel.data(),
                             FixedGuidLabel.size()) != 1) {
            return std::nullopt;
        }
        const auto size = static_cast<std::uint32_t>(asciiName.size());
        const std::array<std::uint8_t, 4> littleEndianSize{
            static_cast<std::uint8_t>(size),
            static_cast<std::uint8_t>(size >> 8U),
            static_cast<std::uint8_t>(size >> 16U),
            static_cast<std::uint8_t>(size >> 24U),
        };
        if (EVP_DigestUpdate(context.get(),
                             littleEndianSize.data(),
                             littleEndianSize.size()) != 1 ||
            EVP_DigestUpdate(context.get(),
                             asciiName.data(),
                             asciiName.size()) != 1) {
            return std::nullopt;
        }
        std::array<std::uint8_t, 32> full{};
        unsigned int fullSize = 0U;
        if (EVP_DigestFinal_ex(
                context.get(), full.data(), &fullSize) != 1 ||
            fullSize != full.size()) {
            return std::nullopt;
        }
        std::array<std::uint8_t, 16> result{};
        std::ranges::copy_n(full.begin(), result.size(), result.begin());
        return result;
    } catch (...) {
        return std::nullopt;
    }
}

WindowsAmneziaWireGuardRuntime::WindowsAmneziaWireGuardRuntime(
    WindowsAmneziaWireGuardRuntimeConfiguration configuration)
    : WindowsAmneziaWireGuardRuntime(
          configuration,
          std::make_shared<
              WindowsDpapiAmneziaWireGuardRuntimeStore>(
              configuration.stateDirectory),
          std::make_shared<WindowsSystemAmneziaWireGuardRuntimeApi>(configuration.helperExecutablePath, configuration.helperExecutableSha256))
{
}

WindowsAmneziaWireGuardRuntime::WindowsAmneziaWireGuardRuntime(
    WindowsAmneziaWireGuardRuntimeConfiguration configuration,
    std::shared_ptr<IWindowsAmneziaWireGuardRuntimeStore> store,
    std::shared_ptr<IWindowsAmneziaWireGuardRuntimeApi> api)
    : configuration_(std::move(configuration)),
      store_(std::move(store)),
      api_(std::move(api))
{
    if (!isValidWindowsAmneziaWireGuardRuntimeConfiguration(
            configuration_) ||
        !store_ || !api_) {
        throw std::invalid_argument(
            "invalid Windows AmneziaWireGuard runtime configuration");
    }
}

std::size_t WindowsAmneziaWireGuardRuntime::capacity() const noexcept
{
    return 1U;
}

VpnInstanceResult WindowsAmneziaWireGuardRuntime::start(
    const std::string_view candidateId,
    profile::SecretBytes quickConfiguration)
{
    std::scoped_lock lock(mutex_);
    if (connectCancelled()) return {.error = VpnAdapterError::AdapterCreationFailure};
    if (!validCandidateId(candidateId) ||
        quickConfiguration.size() == 0U ||
        quickConfiguration.size() > 64U * 1024U) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    if (active_.has_value()) {
        return {.error = VpnAdapterError::AlreadyActive};
    }
    if (store_->save(std::move(quickConfiguration)) !=
        WindowsAmneziaWireGuardRuntimeStoreError::None) {
        return {.error = VpnAdapterError::ConfigurationFailure};
    }
    return startStoredLocked(candidateId);
}

std::optional<std::string> WindowsAmneziaWireGuardRuntime::sealManagedConfiguration(profile::SecretBytes quick)
{
    std::scoped_lock lock(mutex_);
    if (connectCancelled() || active_ || quick.size() == 0U || quick.size() > 64U * 1024U ||
        store_->save(std::move(quick)) != WindowsAmneziaWireGuardRuntimeStoreError::None) return std::nullopt;
    return store_->protectedCipherDigest();
}
VpnInstanceResult WindowsAmneziaWireGuardRuntime::startSealedManaged(
    const std::string_view candidateId, const std::string_view digest)
{
    std::scoped_lock lock(mutex_);
    const auto actual = store_->protectedCipherDigest();
    if (active_) return {.error = VpnAdapterError::AlreadyActive};
    if (!validCandidateId(candidateId) || !actual || !isCanonicalSha256(digest) || !sha256Equals(*actual, digest))
        return {.error = VpnAdapterError::InvalidConfiguration};
    return startStoredLocked(candidateId);
}
VpnInstanceResult WindowsAmneziaWireGuardRuntime::startStoredLocked(const std::string_view candidateId)
{
    if (connectCancelled()) return {.error = cleanupFailedStartLocked() ?
        VpnAdapterError::AdapterCreationFailure : VpnAdapterError::CleanupFailure};
    if (!api_->sharedDriverCompatible()) return {.error = cleanupFailedStartLocked() ?
        VpnAdapterError::SharedDriverUpgradeRequired : VpnAdapterError::CleanupFailure};
    if (!api_->ensureService(
            configuration_.serviceName,
            configuration_.helperExecutablePath,
            configuration_.helperExecutableSha256)) {
        return {
            .error = cleanupFailedStartLocked()
                ? VpnAdapterError::BackendUnavailable
                : VpnAdapterError::CleanupFailure,
        };
    }
    if (connectCancelled() || !api_->startServiceCancelable(
            configuration_.serviceName,
            configuration_.startTimeout, connectCancelled_)) {
        return {
            .error = cleanupFailedStartLocked()
                ? VpnAdapterError::EngineStartFailure
                : VpnAdapterError::CleanupFailure,
        };
    }
    const auto observation = api_->observe(
        configuration_.serviceName,
        configuration_.maximumHandshakeAge);
    if (connectCancelled() || !observation.engineHealthy || observation.hardFailure ||
        observation.interfaceLuid == 0U) {
        return {
            .error = cleanupFailedStartLocked()
                ? VpnAdapterError::ObservationFailure
                : VpnAdapterError::CleanupFailure,
        };
    }
    const VpnInstanceHandle handle = nextHandle_++;
    if (nextHandle_ == InvalidVpnInstanceHandle) {
        nextHandle_ = 1U;
    }
    active_ = ActiveInstance{
        .handle = handle,
        .candidateId = std::string(candidateId),
        .interfaceLuid = observation.interfaceLuid,
        .startup = observation,
    };
    return {.handle = handle};
}

VpnAdapterResult WindowsAmneziaWireGuardRuntime::stop(
    const VpnInstanceHandle handle) noexcept
{
    std::scoped_lock lock(mutex_);
    if (!active_.has_value() || active_->handle != handle) {
        return {};
    }
    return stopAllLocked();
}

VpnAdapterResult WindowsAmneziaWireGuardRuntime::stopAll() noexcept
{
    std::scoped_lock lock(mutex_);
    return stopAllLocked();
}

VpnAdapterResult WindowsAmneziaWireGuardRuntime::recover() noexcept
{
    std::scoped_lock lock(mutex_);
    return stopAllLocked();
}

std::vector<VpnInstanceDescriptor>
WindowsAmneziaWireGuardRuntime::instances() const
{
    std::scoped_lock lock(mutex_);
    return active_.has_value()
        ? std::vector<VpnInstanceDescriptor>{
              {active_->handle,
               active_->candidateId,
               active_->interfaceLuid}}
        : std::vector<VpnInstanceDescriptor>{};
}

std::optional<std::string> WindowsAmneziaWireGuardRuntime::candidateId(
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

std::optional<std::uint64_t>
WindowsAmneziaWireGuardRuntime::interfaceLuid(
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

VpnAdapterHealth WindowsAmneziaWireGuardRuntime::health(
    const VpnInstanceHandle handle) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_.has_value() || active_->handle != handle) {
            return {.hardFailure = true};
        }
        const auto observation = api_->observe(
            configuration_.serviceName,
            configuration_.maximumHandshakeAge);
        if (observation.interfaceLuid != active_->interfaceLuid ||
            (active_->startup.helperIdentityVerified &&
                (!observation.helperIdentityVerified ||
                 observation.helperPid != active_->startup.helperPid ||
                 observation.helperCreationTime != active_->startup.helperCreationTime ||
                 observation.adapterGuid != active_->startup.adapterGuid ||
                 !sha256Equals(observation.helperImageSha256, active_->startup.helperImageSha256)))) {
            return {.hardFailure = true};
        }
        // A missing UAPI reply says nothing about data plane progress once the
        // same LocalSystem helper and exact interface have been reverified.
        if (observation.observationUnavailable && !active_->startup.helperIdentityVerified) {
            return {.hardFailure = true, .error = VpnAdapterError::ObservationFailure, .peerStatisticsAvailable = false};
        }
        return {
            .engineHealthy = observation.engineHealthy,
            .nativeAuthenticated = !observation.observationUnavailable && observation.nativeAuthenticated,
            .rxObserved = !observation.observationUnavailable && observation.rxObserved,
            .hardFailure = observation.hardFailure,
            .rxBytes = observation.rxBytes,
            .txBytes = observation.txBytes,
            .counterIdentity = observation.counterIdentity,
            .peerStatisticsAvailable = !observation.observationUnavailable,
            .handshakeAgeBucket = observation.handshakeAgeBucket,
            .peerHandshakeTimestamp = observation.peerHandshakeTimestamp,
        };
    } catch (...) {
        return {.hardFailure = true};
    }
}

VpnAdapterResult WindowsAmneziaWireGuardRuntime::stopAllLocked() noexcept
{
    try {
        const bool stopped = api_->stopService(
            configuration_.serviceName,
            configuration_.stopTimeout);
        SetLastError(ERROR_SUCCESS);
        const auto clearResult = store_->clear();
        const bool cleared = clearResult == WindowsAmneziaWireGuardRuntimeStoreError::None;
        if (!cleared) recordAwgRecoveryRefusal(configuration_.serviceName, 120U,
            GetLastError(), static_cast<std::uint32_t>(clearResult));
        if (!stopped || !cleared) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        active_.reset();
        return {};
    } catch (...) {
        return {.error = VpnAdapterError::CleanupFailure};
    }
}

bool WindowsAmneziaWireGuardRuntime::cleanupFailedStartLocked() noexcept
{
    const bool stopped = api_->stopService(
        configuration_.serviceName,
        configuration_.stopTimeout);
    const bool cleared =
        store_->clear() ==
        WindowsAmneziaWireGuardRuntimeStoreError::None;
    return stopped && cleared;
}

std::optional<WindowsAmneziaWireGuardNativeObservation>
WindowsAmneziaWireGuardRuntime::startupObservation(const VpnInstanceHandle handle) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!active_ || active_->handle != handle) return std::nullopt;
        return active_->startup;
    } catch (...) { return std::nullopt; }
}
bool WindowsAmneziaWireGuardRuntime::cleanupDebtPresent() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto record = store_->protectedRecordExists();
        const auto idle = api_->serviceIdle(configuration_.serviceName);
        return active_.has_value() || !record || *record || !idle || !*idle;
    } catch (...) { return true; }
}
bool WindowsAmneziaWireGuardRuntime::helperIdle() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return api_->serviceIdle(configuration_.serviceName) == std::optional<bool>{true};
    } catch (...) { return false; }
}

static bool windowsManagedAwgHelperOwnerContextMatches(
    const protection::JournalRecord& state, const AgentManagedAwgStartRequest& request) noexcept
{
    // windowsManagedAwgOwnerContext publishes lowercase hex digests and the
    // same raw machine-session bytes grouped 8-4-4-4-12 (not native GUID byte
    // swapping). Compare that exact existing wire representation without an
    // allocating parser or accepting aliases/case changes at this boundary.
    const auto matches = [](const auto& bytes, const std::string_view wire, const bool uuid) noexcept {
        if (wire.size() != bytes.size() * 2U + (uuid ? 4U : 0U)) return false;
        constexpr char hex[] = "0123456789abcdef";
        std::size_t cursor = 0U;
        for (std::size_t i = 0U; i < bytes.size(); ++i) {
            if (uuid && (i == 4U || i == 6U || i == 8U || i == 10U)) {
                if (wire[cursor++] != '-') return false;
            }
            if (wire[cursor++] != hex[bytes[i] >> 4U] || wire[cursor++] != hex[bytes[i] & 15U]) return false;
        }
        return true;
    };
    return protection::validProtectionJournalRecord(state) &&
        !protection::isZeroDigest(state.owner.principalDigest) &&
        matches(state.owner.principalDigest, request.principalDigest, false) &&
        matches(state.owner.logonDigest, request.logonDigest, false) &&
        state.owner.authorizationEpoch == request.authorizationEpoch &&
        matches(state.generation.machineSessionId, request.machineSessionId, true);
}

bool windowsManagedAwgHelperOpenModeAdmitted(
    const protection::JournalRecord& state, const AgentManagedAwgStartRequest& request) noexcept
{
    return windowsManagedAwgHelperOwnerContextMatches(state, request) &&
        protection::effectiveProtectionMode(state) == protection::ProtectionMode::NoBlocking;
}

bool windowsManagedAwgHelperInverseModeAdmitted(
    const protection::JournalRecord& state, const AgentManagedAwgStartRequest& request,
    const WindowsInversePolicyRecord& inverse, const bool exactGuardProof) noexcept
{
    if (!windowsManagedAwgHelperOwnerContextMatches(state, request) ||
        inverse.principal != state.owner.principalDigest ||
        inverse.policy.mode != SplitTunnelMode::Include || !encodeWindowsInversePolicyRecord(inverse)) return false;
    // An empty effective address set has no native block to install yet.
    // Domains remain fail-closed in the local DNS proxy until a bound tunnel
    // answer is protected; the durable accepted owner still must match.
    const bool noResolvedTargets = inverse.policy.prefixes.empty() &&
        inverse.policy.ipv6Prefixes.empty() && inverse.learned.empty();
    return noResolvedTargets || exactGuardProof;
}

bool WindowsSystemAmneziaWireGuardRuntimeApi::sharedDriverCompatible() noexcept
{
    return windowsWintunDriverCompatible();
}

bool reportWindowsAwgHelperFailure(const std::wstring_view serviceName,
    const int helperExit, IWindowsAwgHelperFailureStatus& status) noexcept
{
    if (!isFixedWindowsAmneziaWireGuardServiceName(serviceName) || helperExit < 20 || helperExit > 28) {
        SetLastError(ERROR_INVALID_PARAMETER); return false;
    }
    if (!status.ownHelperContext(serviceName)) { SetLastError(ERROR_ACCESS_DENIED); return false; }
    const bool reported = status.stopped(serviceName, ERROR_SERVICE_SPECIFIC_ERROR, static_cast<std::uint32_t>(helperExit));
    const DWORD error = reported ? ERROR_SUCCESS : GetLastError();
    SetLastError(!reported && error == ERROR_SUCCESS ? ERROR_GEN_FAILURE : error);
    return reported;
}

static int runWindowsAmneziaWireGuardTunnelHelperCore(
    const std::filesystem::path& stateDirectory,
    WindowsAmneziaWireGuardTunnelLibraryConfiguration libraryConfiguration,
    const std::wstring_view serviceName, bool& dispatcherEntered)
    noexcept
{
    try {
        const auto sid = currentProcessUserSid();
        if (!isFixedWindowsAmneziaWireGuardServiceName(serviceName) || !sid.has_value() || *sid != LocalSystemSid) {
            return 20;
        }
        // The library constructor loads wintun.dll, whose process attach can
        // touch legacy adapters. Refuse incompatible foreign driver state
        // before either pinned runtime library is loaded in this helper.
        if (!windowsWintunDriverCompatible()) return 28;
        // Verify the ABI before any protected configuration is decrypted.
        libraryConfiguration.requireAgentManagedFirewall = true;
        WindowsAmneziaWireGuardTunnelLibrary library(
            std::move(libraryConfiguration));
        if (!library.agentManagedAvailable()) {
            return 22;
        }
        const auto phase = WindowsManagedAwgPhaseStore::readOnlySnapshot(stateDirectory);
        const auto imageHash = currentProcessImageSha256();
        WindowsSystemWfpNativeApi globalGuard;
        if (!phase.loaded() || phase.interruptedWrite ||
            phase.record->phase != AgentManagedAwgJournalPhase::HelperStartRequested ||
            phase.record->request.helperServiceName != std::string(serviceName.begin(), serviceName.end()) ||
            windowsAmneziaWireGuardAdapterGuid(serviceName) != phase.record->request.expectedAdapterGuidNative ||
            !imageHash || !sha256Equals(*imageHash, phase.record->request.helperSha256)) return 25;
        const auto guard = globalGuard.observeProtectionPolicy();
        if (guard != WindowsWfpProtectionObservation::Protected) {
            const auto machineRoot = serviceName == WindowsAmneziaWireGuardReserveServiceName
                ? stateDirectory.parent_path() : stateDirectory;
            WindowsProtectionStateFileIo protectionIo(machineRoot);
            WindowsProtectionStateSnapshotIo protectionSnapshot(protectionIo);
            WindowsProtectionStateStore protectionStore(protectionSnapshot);
            const auto state = protectionStore.loadReadOnly();
            if ((guard != WindowsWfpProtectionObservation::Absent && guard != WindowsWfpProtectionObservation::OwnedOpen) ||
                !state.loaded()) return 25;
            const auto inverse = readWindowsInversePolicyStateSnapshot(machineRoot);
            if (inverse.status == WindowsInversePolicyLoadStatus::Refused) return 25;
            if (inverse.status == WindowsInversePolicyLoadStatus::Loaded &&
                inverse.record.policy.mode == SplitTunnelMode::Include) {
                std::vector<WireGuardIpPrefix> required = inverse.record.learned;
                for (const auto& prefix : inverse.record.policy.prefixes) {
                    WireGuardIpPrefix native{.prefixLength = prefix.length};
                    for (std::size_t i = 0U; i < 4U; ++i)
                        native.address.bytes[i] = static_cast<std::uint8_t>(prefix.address >> (24U - i * 8U));
                    if (std::ranges::find(required, native) == required.end()) required.push_back(native);
                }
                for (const auto& prefix : inverse.record.policy.ipv6Prefixes) {
                    const WireGuardIpPrefix native{{WireGuardAddressFamily::Ipv6, prefix.address}, prefix.length};
                    if (std::ranges::find(required, native) == required.end()) required.push_back(native);
                }
                if (!windowsManagedAwgHelperInverseModeAdmitted(*state.record, phase.record->request,
                        inverse.record, globalGuard.observeInverseProtection(required))) return 25;
            } else if (!windowsManagedAwgHelperOpenModeAdmitted(*state.record, phase.record->request)) return 25;
        }
        // The authenticated agent helper owns underlay selection. The DLL
        // receives only an exact live interface identity, never a text flag
        // that authorizes it to choose a different VPN by default-route metric.
        std::vector<std::array<std::uint8_t, 16U>> excluded;
        for (const auto name : {WindowsAmneziaWireGuardServiceName, WindowsAmneziaWireGuardReserveServiceName}) {
            const auto guid = windowsAmneziaWireGuardAdapterGuid(name);
            if (!guid) return 27;
            excluded.push_back(*guid);
        }
        const auto underlay = selectManagedAwgUnderlay(
            phase.record->request.candidateEndpoint.endpoint, excluded);
        if (!underlay) return 27;
        MIB_IF_ROW2 underlayRow{};
        underlayRow.InterfaceLuid.Value = underlay->selectedUnderlayLuid;
        if (readWindowsInterfaceRow(&underlayRow) != NO_ERROR || !underlayRow.InterfaceIndex ||
            underlayRow.InterfaceIndex != underlay->selectedUnderlayIfIndex ||
            !isWindowsRoutedUnderlayInterface(underlayRow)) return 27;
        WindowsDpapiAmneziaWireGuardRuntimeStore store(stateDirectory);
        const auto sealedHash = store.protectedCipherDigest();
        if (!sealedHash || !sha256Equals(*sealedHash, phase.record->request.sealedConfigRecordDigest)) return 26;
        auto loaded = store.load();
        if (!loaded.loaded()) return 21;
        const auto bytes = loaded.quickConfiguration->bytes();
        const auto quickHash = profile::sha256(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
        constexpr char hex[] = "0123456789abcdef";
        std::string digest;
        if (!quickHash) return 26;
        for (const auto byte : *quickHash) { digest += hex[byte >> 4U]; digest += hex[byte & 15U]; }
        if (!sha256Equals(digest, phase.record->request.quickConfigurationSha256)) return 26;
        const std::wstring operation(phase.record->request.operationId.begin(), phase.record->request.operationId.end());
        dispatcherEntered = true;
        const bool ran = library.runManagedService(
            *loaded.quickConfiguration,
            serviceName, operation, underlay->selectedUnderlayLuid, underlayRow.InterfaceIndex,
            static_cast<std::uint32_t>(phase.record->request.candidateEndpoint.endpoint.address.family));
        const bool cleared =
            store.clear() ==
            WindowsAmneziaWireGuardRuntimeStoreError::None;
        return ran && cleared ? 0 : 23;
    } catch (const std::system_error& error) {
        recordAwgNativeObservationFailure(130U, static_cast<DWORD>(error.code().value()));
        return 24;
    } catch (...) {
        recordAwgNativeObservationFailure(130U, ERROR_UNHANDLED_EXCEPTION);
        return 24;
    }
}

int runWindowsAmneziaWireGuardTunnelHelper(const std::filesystem::path& stateDirectory,
    WindowsAmneziaWireGuardTunnelLibraryConfiguration libraryConfiguration,
    const std::wstring_view serviceName) noexcept
{
    bool dispatcherEntered = false;
    const int result = runWindowsAmneziaWireGuardTunnelHelperCore(stateDirectory,
        std::move(libraryConfiguration), serviceName, dispatcherEntered);
    if (result != 0) recordAwgNativeObservationFailure(131U, ERROR_SERVICE_SPECIFIC_ERROR,
        static_cast<std::uint32_t>(result));
    if (!dispatcherEntered && result >= 20 && result <= 28) {
        NativeAwgHelperFailureStatus status;
        if (!reportWindowsAwgHelperFailure(serviceName, result, status))
            recordAwgNativeObservationFailure(132U, GetLastError(), static_cast<std::uint32_t>(result));
    }
    return result;
}

} // namespace devour::agent

#endif
