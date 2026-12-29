#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsInverseDns.h"
#include "agent/windows/WindowsLanDns.h"
#include "diagnostics/DiagnosticLog.h"

#ifdef _WIN32
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <iphlpapi.h>
#include <ktmw32.h>
#include <mswsock.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <set>
#include <system_error>
#include <thread>

namespace devour::agent {
namespace {
using Clock = std::chrono::steady_clock;
constexpr wchar_t LocalNrpt[] = L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
constexpr wchar_t GroupNrpt[] = L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";
constexpr wchar_t OwnerValue[] = L"DevourInverseDnsOwner";
constexpr wchar_t Owner[] = L"DevourInverseDnsV1";
constexpr std::string_view RootNamespace = ".";
constexpr std::uint64_t RoutingProbeDenied = std::uint64_t{1U} << 33U;
std::uint64_t routingProbeKey(const std::uint16_t port, std::span<const std::uint8_t> query, const bool tcp)
{
    return (std::uint64_t{tcp} << 32U) | (std::uint64_t{port} << 16U) |
        (std::uint64_t{query[0]} << 8U) | query[1];
}
using StartStage = WindowsInverseDnsStartStage;
WindowsInverseDnsReloadFence nrptReload;
struct Key { HKEY value{nullptr}; ~Key() { if (value) RegCloseKey(value); } };
struct Socket {
    SOCKET value{INVALID_SOCKET};
    Socket() = default;
    explicit Socket(SOCKET s) : value(s) { }
    ~Socket() { if (value != INVALID_SOCKET) closesocket(value); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    void close() { if (value != INVALID_SOCKET) closesocket(value); value = INVALID_SOCKET; }
};
std::optional<std::vector<wchar_t>> readValue(HKEY key, const wchar_t* name, DWORD wanted)
{
    DWORD type = 0U, size = 0U;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS || type != wanted ||
        !size || size > 65536U || size % sizeof(wchar_t)) return {};
    std::vector<wchar_t> value(size / sizeof(wchar_t));
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(value.data()), &size) != ERROR_SUCCESS ||
        type != wanted || value.empty() || value.back() != 0) return {};
    return value;
}
std::optional<std::vector<std::wstring>> multi(HKEY key, const wchar_t* name)
{
    const auto value = readValue(key, name, REG_MULTI_SZ);
    if (!value || value->size() < 2U || (*value)[value->size() - 2U] != 0) return {};
    std::vector<std::wstring> result;
    for (std::size_t p = 0U; p + 1U < value->size();) {
        const std::wstring item(value->data() + p);
        if (item.empty()) break;
        result.push_back(item); p += item.size() + 1U;
    }
    return result;
}
std::optional<std::vector<std::wstring>> children(const wchar_t* path)
{
    Key key;
    const auto opened = RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0U, KEY_READ | KEY_WOW64_64KEY, &key.value);
    if (opened == ERROR_FILE_NOT_FOUND) return std::vector<std::wstring>{};
    if (opened != ERROR_SUCCESS) return {};
    std::vector<std::wstring> result;
    for (DWORD i = 0U; i < 2048U; ++i) {
        std::array<wchar_t, 256U> name{}; DWORD size = static_cast<DWORD>(name.size());
        const auto error = RegEnumKeyExW(key.value, i, name.data(), &size, nullptr, nullptr, nullptr, nullptr);
        if (error == ERROR_NO_MORE_ITEMS) return result;
        if (error != ERROR_SUCCESS) return {};
        result.emplace_back(name.data(), size);
    }
    return {};
}
bool owned(HKEY key)
{
    const auto owner = readValue(key, OwnerValue, REG_SZ);
    return owner && windowsInverseDnsOwnsRule(std::wstring_view(owner->data()));
}
std::wstring ruleName(const std::wstring& name)
{
    // Deterministic product namespace. A pre-existing foreign key is refused.
    std::uint64_t hash = 1469598103934665603ULL;
    for (const auto c : name) { hash ^= static_cast<std::uint16_t>(c); hash *= 1099511628211ULL; }
    std::array<wchar_t, 64U> result{};
    swprintf_s(result.data(), result.size(), L"{6f62726f-742d-496e-%04x-%012llx}",
        static_cast<unsigned>((hash >> 48U) & 0x3fffU) | 0x8000U, static_cast<unsigned long long>(hash & 0xffffffffffffULL));
    return result.data();
}
bool reloadDns()
{
    const auto manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!manager) return false;
    const auto service = OpenServiceW(manager, L"Dnscache", SERVICE_PAUSE_CONTINUE | SERVICE_QUERY_STATUS);
    SERVICE_STATUS status{};
    const bool result = service && ControlService(service, SERVICE_CONTROL_PARAMCHANGE, &status);
    if (service) CloseServiceHandle(service);
    CloseServiceHandle(manager);
    if (!result) return false;
    const auto library = LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!library) return false;
    using Flush = BOOL(WINAPI*)();
    const auto flush = reinterpret_cast<Flush>(GetProcAddress(library, "DnsFlushResolverCache"));
    const bool flushed = flush && flush();
    FreeLibrary(library);
    return flushed;
}
struct Transaction {
    HMODULE module{LoadLibraryExW(L"KtmW32.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32)};
    using Create = HANDLE(WINAPI*)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
    using Commit = BOOL(WINAPI*)(HANDLE);
    HANDLE value{INVALID_HANDLE_VALUE};
    Commit commit{nullptr};
    Transaction()
    {
        if (!module) return;
        const auto create = reinterpret_cast<Create>(GetProcAddress(module, "CreateTransaction"));
        commit = reinterpret_cast<Commit>(GetProcAddress(module, "CommitTransaction"));
        if (create && commit) value = create(nullptr, nullptr, 0U, 0U, 0U, 0U, nullptr);
    }
    ~Transaction() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); if (module) FreeLibrary(module); }
};
bool setString(HKEY key, const wchar_t* name, const std::wstring& value)
{
    return RegSetValueExW(key, name, 0U, REG_SZ, reinterpret_cast<const BYTE*>(value.c_str()),
        static_cast<DWORD>((value.size() + 1U) * sizeof(wchar_t))) == ERROR_SUCCESS;
}
bool setNumber(HKEY key, const wchar_t* name, DWORD value)
{ return RegSetValueExW(key, name, 0U, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value)) == ERROR_SUCCESS; }
bool updateNrpt(const std::vector<std::string>& domains, const bool forceReload = false)
{
    const auto group = children(GroupNrpt), local = children(LocalNrpt);
    // Any managed policy can supersede the local table. Do not claim admission.
    if (!group || !local || (!domains.empty() && !group->empty())) return false;
    const bool catchAll = domains.size() == 1U && domains.front() == RootNamespace;
    std::set<std::wstring> namespaces;
    if (catchAll) namespaces.insert(L".");
    else for (const auto& domain : domains) {
        const std::wstring name(domain.begin(), domain.end()); namespaces.insert(name); namespaces.insert(L"." + name);
    }
    std::vector<std::wstring> ourKeys;
    for (const auto& child : *local) {
        Key key; const auto path = std::wstring(LocalNrpt) + L"\\" + child;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0U, KEY_READ | KEY_WOW64_64KEY, &key.value) != ERROR_SUCCESS) return false;
        if (owned(key.value)) { ourKeys.push_back(child); continue; }
        // A more-specific foreign rule would evade root steering. Keep the
        // foreign rule and refuse activation of the catch-all policy.
        if (catchAll) return false;
        if (namespaces.empty()) continue;
        const auto names = multi(key.value, L"Name");
        if (!names) return false;
        for (auto existing : *names) {
            std::transform(existing.begin(), existing.end(), existing.begin(), [](wchar_t c) { return c >= L'A' && c <= L'Z' ? c + (L'a' - L'A') : c; });
            // Prefix/subnet/unknown namespace forms are not safe to compare
            // as suffixes. Refuse admission instead of overriding a rule.
            if (!namespaces.empty() && (existing.empty() ||
                existing.find_first_not_of(L".abcdefghijklmnopqrstuvwxyz0123456789-") != std::wstring::npos)) return false;
            if (existing.size() > 1U && existing.back() == L'.') existing.pop_back();
            for (const auto& name : namespaces) {
                auto a = existing, b = name;
                if (a.starts_with(L".")) a.erase(0U, 1U);
                if (b.starts_with(L".")) b.erase(0U, 1U);
                if (existing == L"." || a == b || (a.size() > b.size() && a.ends_with(L"." + b)) ||
                    (b.size() > a.size() && b.ends_with(L"." + a))) return false;
            }
        }
    }
    if (namespaces.empty() && ourKeys.empty()) {
        // A prior transaction may have committed before Dnscache accepted the
        // reload. Service startup also forces reload after an intervening crash.
        return nrptReload.afterRulesUpdate(false, forceReload, reloadDns);
    }
    Transaction transaction;
    if (transaction.value == INVALID_HANDLE_VALUE) return false;
    for (const auto& key : ourKeys) {
        const auto path = std::wstring(LocalNrpt) + L"\\" + key;
        if (RegDeleteKeyTransactedW(HKEY_LOCAL_MACHINE, path.c_str(), KEY_WOW64_64KEY, 0U, transaction.value, nullptr) != ERROR_SUCCESS) return false;
    }
    // Keep the shared NRPT parent nonvolatile even when we create it on first
    // use. Only the exact owned rules must disappear on a full shutdown.
    Key nrptRoot;
    if (!namespaces.empty() && RegCreateKeyTransactedW(HKEY_LOCAL_MACHINE, LocalNrpt, 0U, nullptr, REG_OPTION_NON_VOLATILE,
            KEY_CREATE_SUB_KEY | KEY_WOW64_64KEY, nullptr, &nrptRoot.value, nullptr, transaction.value, nullptr) != ERROR_SUCCESS) return false;
    for (const auto& name : namespaces) {
        Key key; DWORD disposition = 0U;
        const auto keyName = ruleName(name);
        if (RegCreateKeyTransactedW(nrptRoot.value, keyName.c_str(), 0U, nullptr, REG_OPTION_VOLATILE,
            KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, nullptr, &key.value, &disposition, transaction.value, nullptr) != ERROR_SUCCESS ||
            disposition != REG_CREATED_NEW_KEY) return false;
        auto bytes = name; bytes.push_back(0); bytes.push_back(0);
        if (!setString(key.value, OwnerValue, Owner) || !setString(key.value, L"GenericDNSServers", L"127.0.0.1") ||
            !setNumber(key.value, L"Version", 2U) || !setNumber(key.value, L"ConfigOptions", 8U) ||
            RegSetValueExW(key.value, L"Name", 0U, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(bytes.data()),
                static_cast<DWORD>(bytes.size() * sizeof(wchar_t))) != ERROR_SUCCESS) return false;
    }
    if (!transaction.commit(transaction.value)) return false;
    // PARAMCHANGE reloads configuration; it neither restarts nor stops Dnscache.
    return nrptReload.afterRulesUpdate(true, forceReload, reloadDns);
}
bool nonblocking(SOCKET socket)
{ u_long enabled = 1U; return ioctlsocket(socket, FIONBIO, &enabled) == 0; }
bool ready(SOCKET socket, bool write, Clock::time_point deadline, const std::atomic<bool>& stop)
{
    while (!stop.load() && Clock::now() < deadline) {
        fd_set set; FD_ZERO(&set); FD_SET(socket, &set); timeval timeout{0L, 50000L};
        const auto result = select(0, write ? nullptr : &set, write ? &set : nullptr, nullptr, &timeout);
        if (result > 0) return true;
        if (result == SOCKET_ERROR) return false;
    }
    WSASetLastError(stop.load() ? WSA_OPERATION_ABORTED : WSAETIMEDOUT);
    return false;
}
bool transfer(SOCKET socket, std::span<std::uint8_t> bytes, bool write, Clock::time_point deadline, const std::atomic<bool>& stop)
{
    std::size_t p = 0U;
    while (p < bytes.size() && ready(socket, write, deadline, stop)) {
        const auto count = write ? send(socket, reinterpret_cast<const char*>(bytes.data() + p), static_cast<int>(bytes.size() - p), 0) :
            recv(socket, reinterpret_cast<char*>(bytes.data() + p), static_cast<int>(bytes.size() - p), 0);
        if (count <= 0) { if (!count) WSASetLastError(WSAECONNRESET); return false; }
        p += static_cast<std::size_t>(count);
    }
    return p == bytes.size();
}
SOCKADDR_INET nativeAddress(const WireGuardIpAddress& address)
{
    SOCKADDR_INET result{};
    if (address.family == WireGuardAddressFamily::Ipv4) {
        result.Ipv4.sin_family = AF_INET; std::memcpy(&result.Ipv4.sin_addr, address.bytes.data(), 4U);
    } else {
        result.Ipv6.sin6_family = AF_INET6; std::memcpy(&result.Ipv6.sin6_addr, address.bytes.data(), 16U);
    }
    return result;
}
bool bindingValid(const WindowsInverseDnsNetwork& network, const WireGuardIpAddress& source)
{
    NET_LUID current{};
    if (!network.interfaceLuid || !network.interfaceIndex ||
        ConvertInterfaceIndexToLuid(network.interfaceIndex, &current) != NO_ERROR || current.Value != network.interfaceLuid) return false;
    MIB_IF_ROW2 interfaceRow{}; interfaceRow.InterfaceLuid = current;
    if (readWindowsInterfaceRow(&interfaceRow) != NO_ERROR || interfaceRow.OperStatus != IfOperStatusUp ||
        interfaceRow.InterfaceIndex != network.interfaceIndex) return false;
    MIB_UNICASTIPADDRESS_ROW address{}; InitializeUnicastIpAddressEntry(&address);
    address.InterfaceLuid = current; address.Address = nativeAddress(source);
    if (windowsLanDnsLinkLocal(source)) address.Address.Ipv6.sin6_scope_id = network.interfaceIndex;
    if (GetUnicastIpAddressEntry(&address) != NO_ERROR || !address.ValidLifetime || address.DadState != IpDadStatePreferred || address.SkipAsSource) return false;
    WireGuardIpAddress observed{.family = address.Address.si_family == AF_INET ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6};
    if (address.Address.si_family == AF_INET) std::memcpy(observed.bytes.data(), &address.Address.Ipv4.sin_addr, 4U);
    else if (address.Address.si_family == AF_INET6) std::memcpy(observed.bytes.data(), &address.Address.Ipv6.sin6_addr, 16U);
    else return false;
    return windowsInverseDnsBindingMatches(network, address.InterfaceLuid.Value, address.InterfaceIndex, observed);
}
class NativeBackend final : public IWindowsInverseDnsBackend {
public:
    std::atomic<bool> stop{false};
    WindowsInverseDnsExchangeStatus status;
    Clock::time_point queryDeadline;
    void beginQuery() noexcept override { queryDeadline = Clock::now() + std::chrono::milliseconds(1500); }
    WindowsInverseDnsExchangeStatus lastExchangeStatus() const noexcept override { return status; }
    std::vector<std::uint8_t> exchange(const WindowsInverseDnsNetwork& network, std::span<const std::uint8_t> query, bool tcp) override
    {
        status = {.tcp = tcp};
        for (const auto& dns : network.dnsServers) {
            ++status.resolver;
            if (stop.load() || Clock::now() >= queryDeadline) break;
            const auto deadline = std::min(queryDeadline, Clock::now() + std::chrono::milliseconds(350));
            const bool v6 = dns.family == WireGuardAddressFamily::Ipv6;
            const auto source = std::find_if(network.sourceAddresses.begin(), network.sourceAddresses.end(), [&](const auto& address) {
                return address.family == dns.family && bindingValid(network, address);
            });
            if (source == network.sourceAddresses.end()) { status.stage = 1U; status.error = ERROR_NOT_FOUND; continue; }
            Socket socket(::socket(v6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, tcp ? IPPROTO_TCP : IPPROTO_UDP));
            if (socket.value == INVALID_SOCKET || !nonblocking(socket.value)) { status.stage = 2U; status.error = WSAGetLastError(); continue; }
            const DWORD index = v6 ? network.interfaceIndex : htonl(network.interfaceIndex);
            if (setsockopt(socket.value, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_UNICAST_IF : IP_UNICAST_IF,
                reinterpret_cast<const char*>(&index), sizeof(index)) != 0) { status.stage = 3U; status.error = WSAGetLastError(); continue; }
            auto local = nativeAddress(*source);
            if (windowsLanDnsLinkLocal(*source)) local.Ipv6.sin6_scope_id = network.interfaceIndex;
            if (bind(socket.value, reinterpret_cast<const sockaddr*>(&local), static_cast<int>(v6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in))) != 0) {
                status.stage = 4U; status.error = WSAGetLastError(); continue;
            }
            if (!bindingValid(network, *source)) { status.stage = 1U; status.error = ERROR_NOT_FOUND; continue; }
            SOCKADDR_STORAGE address{}; int length = 0;
            if (v6) {
                auto& value = reinterpret_cast<sockaddr_in6&>(address); value.sin6_family = AF_INET6; value.sin6_port = htons(53U);
                std::memcpy(&value.sin6_addr, dns.bytes.data(), 16U); length = sizeof(value);
                if (windowsLanDnsLinkLocal(dns)) value.sin6_scope_id = network.interfaceIndex;
            } else {
                auto& value = reinterpret_cast<sockaddr_in&>(address); value.sin_family = AF_INET; value.sin_port = htons(53U);
                std::memcpy(&value.sin_addr, dns.bytes.data(), 4U); length = sizeof(value);
            }
            const auto connected = connect(socket.value, reinterpret_cast<const sockaddr*>(&address), length);
            if (connected != 0) {
                const auto connectError = WSAGetLastError();
                if (connectError != WSAEWOULDBLOCK || !ready(socket.value, true, deadline, stop)) {
                    status.stage = 5U; status.error = connectError == WSAEWOULDBLOCK ? WSAGetLastError() : connectError; continue;
                }
                int error = 0, size = sizeof(error);
                if (getsockopt(socket.value, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &size) != 0 || error) {
                    status.stage = 5U; status.error = error ? error : WSAGetLastError(); continue;
                }
            }
            if (tcp) {
                std::vector<std::uint8_t> request{static_cast<std::uint8_t>(query.size() >> 8U), static_cast<std::uint8_t>(query.size())};
                request.insert(request.end(), query.begin(), query.end());
                std::array<std::uint8_t, 2U> size{};
                if (!bindingValid(network, *source)) { status.stage = 1U; status.error = ERROR_NOT_FOUND; continue; }
                if (!transfer(socket.value, request, true, deadline, stop) || !transfer(socket.value, size, false, deadline, stop)) {
                    status.stage = 6U; status.error = WSAGetLastError(); continue;
                }
                std::vector<std::uint8_t> response((static_cast<unsigned>(size[0]) << 8U) | size[1]);
                if (response.size() < 12U || !transfer(socket.value, response, false, deadline, stop)) {
                    status.stage = 7U; status.error = response.size() < 12U ? WSAEMSGSIZE : WSAGetLastError(); continue;
                }
                if (!bindingValid(network, *source)) { status.stage = 8U; status.error = ERROR_NOT_FOUND; return {}; }
                status.stage = 0U; status.error = 0U;
                return response;
            }
            if (!bindingValid(network, *source)) { status.stage = 1U; status.error = ERROR_NOT_FOUND; continue; }
            if (send(socket.value, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()), 0) != static_cast<int>(query.size()) ||
                !ready(socket.value, false, deadline, stop)) {
                status.stage = 6U; status.error = WSAGetLastError(); continue;
            }
            std::vector<std::uint8_t> response(65535U);
            const auto count = recv(socket.value, reinterpret_cast<char*>(response.data()), static_cast<int>(response.size()), 0);
            if (count < 12) { status.stage = 7U; status.error = count == SOCKET_ERROR ? WSAGetLastError() : WSAEMSGSIZE; continue; }
            response.resize(static_cast<std::size_t>(count));
            if (!bindingValid(network, *source)) { status.stage = 8U; status.error = ERROR_NOT_FOUND; return {}; }
            status.stage = 0U; status.error = 0U;
            return response;
        }
        if (stop.load()) { status.stage = 9U; status.error = WSA_OPERATION_ABORTED; }
        else if (!status.error) { status.stage = 9U; status.error = WSAETIMEDOUT; }
        return {};
    }
};
WindowsInverseDnsStartResult bindLoopback(Socket& socket, int type)
{
    const bool tcp = type == SOCK_STREAM;
    const auto protocol = static_cast<std::uint32_t>(tcp ? IPPROTO_TCP : IPPROTO_UDP);
    const auto failure = [protocol](StartStage stage) {
        return WindowsInverseDnsStartResult{stage, static_cast<std::uint32_t>(WSAGetLastError()), protocol};
    };
    socket.value = ::socket(AF_INET, type, static_cast<int>(protocol));
    if (socket.value == INVALID_SOCKET) return failure(StartStage::Socket);
    const BOOL exclusive = TRUE;
    if (setsockopt(socket.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive)))
        return failure(StartStage::Exclusive);
    sockaddr_in address{}; address.sin_family = AF_INET; address.sin_addr.s_addr = htonl(INADDR_LOOPBACK); address.sin_port = htons(53U);
    if (bind(socket.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address))) return failure(StartStage::Bind);
    if (!nonblocking(socket.value)) return failure(StartStage::Nonblocking);
    if (tcp && listen(socket.value, 16)) return failure(StartStage::Listen);
    if (!tcp) {
        // One former client can close its UDP port before our answer. ICMP
        // resets belong to that datagram and must never stop future receives.
        BOOL reportReset = FALSE;
        DWORD returned{};
        if (WSAIoctl(socket.value, SIO_UDP_CONNRESET, &reportReset, sizeof(reportReset), nullptr, 0,
                &returned, nullptr, nullptr) == SOCKET_ERROR) return failure(StartStage::UdpReset);
    }
    return {};
}

void finishLoopbackClient(const SOCKET client, const std::atomic<bool>& stop)
{
    // An accepted TCP socket can keep the exclusive listener address busy
    // after close. Send FIN and drain the peer's FIN before returning it.
    if (shutdown(client, SD_SEND) == 0) {
        const auto deadline = Clock::now() + std::chrono::milliseconds(150);
        std::array<char, 512U> discarded{};
        while (ready(client, false, deadline, stop)) {
            const auto count = recv(client, discarded.data(), static_cast<int>(discarded.size()), 0);
            if (count == 0) return;
            if (count == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) break;
        }
    }
    // A peer that never completes shutdown cannot retain our port. A
    // cancelled or non-cooperating loopback connection is retired promptly.
    constexpr linger reset{1U, 0U};
    (void)setsockopt(client, SOL_SOCKET, SO_LINGER, reinterpret_cast<const char*>(&reset), sizeof(reset));
}

std::vector<std::uint8_t> truncatedReply(std::span<const std::uint8_t> query)
{
    if (query.size() < 12U) return {};
    std::size_t p = 12U;
    while (p < query.size() && query[p]) {
        const auto size = query[p++];
        if (size > 63U || p + size > query.size()) return {};
        p += size;
    }
    if (p >= query.size() || p + 5U > query.size()) return {};
    std::vector<std::uint8_t> reply(query.begin(), query.begin() + static_cast<std::ptrdiff_t>(p + 5U));
    reply[2] = static_cast<std::uint8_t>((query[2] & 1U) | 0x82U); reply[3] = 0x80U;
    std::fill(reply.begin() + 6, reply.begin() + 12, 0U);
    return reply;
}
} // namespace

bool WindowsRoutingDnsWatchdog::restore(const Operations& operations)
{
    restorePending_ = !operations.restoreProfile();
    if (restorePending_) return false;
    active_ = false;
    operations.retire();
    nextProbe_ = WindowsInverseDnsTime::min();
    return true;
}

void WindowsRoutingDnsWatchdog::poll(const WindowsInverseDnsTime now, const Operations& operations)
{
    if (now < nextProbe_) return;
    if (restorePending_ && !restore(operations)) return;
    if (active_ ? operations.probe() : operations.start() && operations.probe() && operations.publishLoopback()) {
        active_ = true;
    } else {
        (void)restore(operations);
        active_ = false;
    }
    nextProbe_ = now + std::chrono::seconds(3);
}

struct WindowsInverseDnsService::State {
    std::shared_ptr<NativeBackend> backend{std::make_shared<NativeBackend>()};
    WindowsInverseDnsController controller;
    std::mutex mutex;
    std::mutex lifecycle;
    Socket udp, tcp;
    std::thread worker;
    std::atomic<bool> workerAlive{false};
    std::atomic<std::uint32_t> routingPublicationError{0U};
    std::atomic<std::uint64_t> routingProbe{0U};
    bool winsock{false};
    bool ipv4Only{false};
    bool routingRules{false};
    bool injected{false};
    bool listenerOnly{false};
    // Even: this admitted generation may start; odd: explicitly interrupted.
    std::atomic<std::uint64_t> answerEpoch{0U};
    WindowsInverseDnsService::Operations operations{.updateRules = [](const auto& domains) { return updateNrpt(domains); }};
    explicit State(WindowsInverseDnsController::Protect protect, WindowsInverseDnsController::PublishRoutingAnswers publishRoutingAnswers)
        : controller(backend, std::move(protect), {}, std::move(publishRoutingAnswers)) { }
    State(WindowsInverseDnsController::PublishRoutingAnswers publishRoutingAnswers,
        WindowsInverseDnsController::BlockRoutingName blockRoutingName)
        : controller(backend, {}, {}, std::move(publishRoutingAnswers), std::move(blockRoutingName)),
          listenerOnly(true) { }
    State(std::shared_ptr<IWindowsInverseDnsBackend> transport, WindowsInverseDnsController::Protect protect,
        WindowsInverseDnsService::Operations hooks, WindowsInverseDnsController::PublishRoutingAnswers publishRoutingAnswers)
        : controller(std::move(transport), std::move(protect), {}, std::move(publishRoutingAnswers)),
        injected(true), operations(std::move(hooks)) { }
    ~State() { stopWorker(); udp.close(); tcp.close(); if (winsock) WSACleanup(); }
    void stopWorker() { backend->stop.store(true); if (worker.joinable()) worker.join(); }
    void workerFailed(const unsigned stage, const unsigned error) noexcept
    {
        backend->stop.store(true);
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 121U}, {diagnostics::Field::NativeSubstep, stage},
            {diagnostics::Field::SystemError, error}});
    }
    std::vector<std::uint8_t> answer(std::span<const std::uint8_t> query, bool tcpClient, std::uint16_t peerPort)
    {
        const std::scoped_lock lock(mutex);
        const bool ownProbe = routingRules && query.size() >= 2U &&
            routingProbe.load() == routingProbeKey(peerPort, query, tcpClient);
        auto response = controller.answer(query, Clock::now(), tcpClient, ownProbe);
        const auto& diagnostic = controller.lastDiagnostic();
        if (routingRules && diagnostic.reason == WindowsInverseDnsReason::PolicyDenied) {
            // Associate the in-process diagnostic with the loopback client
            // socket and transaction before sending its ordinary DNS reply.
            auto key = routingProbeKey(peerPort, query, tcpClient);
            (void)routingProbe.compare_exchange_strong(key, key | RoutingProbeDenied);
        }
        if (routingRules && diagnostic.reason == WindowsInverseDnsReason::PublicationFailure) {
            // A lost route/guard publication is a resolver health fault. A
            // transient SERVFAIL would outlive the switch back to profile DNS.
            routingPublicationError.store(diagnostic.publicationError ? diagnostic.publicationError : ERROR_NOT_READY);
            return {};
        }
        return response;
    }
    void run()
    {
        while (!backend->stop.load()) {
            fd_set set; FD_ZERO(&set); FD_SET(udp.value, &set); FD_SET(tcp.value, &set); timeval timeout{0L, 100000L};
            if (select(0, &set, nullptr, nullptr, &timeout) == SOCKET_ERROR) {
                const auto error = WSAGetLastError();
                if (error == WSAEINTR) continue;
                workerFailed(1U, error);
                return;
            }
            if (FD_ISSET(udp.value, &set)) {
                std::vector<std::uint8_t> query(4096U); sockaddr_in peer{}; int size = sizeof(peer);
                const auto count = recvfrom(udp.value, reinterpret_cast<char*>(query.data()), static_cast<int>(query.size()), 0,
                    reinterpret_cast<sockaddr*>(&peer), &size);
                if (count > 0 && ntohl(peer.sin_addr.s_addr) == INADDR_LOOPBACK) {
                    query.resize(static_cast<std::size_t>(count));
                    auto response = answer(query, false, peer.sin_port);
                    if (response.size() > 512U) response = truncatedReply(query);
                    if (!backend->stop.load() && !response.empty()) (void)sendto(udp.value, reinterpret_cast<const char*>(response.data()), static_cast<int>(response.size()), 0,
                        reinterpret_cast<const sockaddr*>(&peer), size);
                }
            }
            if (FD_ISSET(tcp.value, &set)) {
                sockaddr_in peer{}; int size = sizeof(peer); Socket client(accept(tcp.value, reinterpret_cast<sockaddr*>(&peer), &size));
                if (client.value != INVALID_SOCKET && ntohl(peer.sin_addr.s_addr) == INADDR_LOOPBACK && nonblocking(client.value)) {
                    const auto deadline = Clock::now() + std::chrono::milliseconds(500);
                    std::array<std::uint8_t, 2U> length{};
                    if (transfer(client.value, length, false, deadline, backend->stop)) {
                        std::vector<std::uint8_t> query((static_cast<unsigned>(length[0]) << 8U) | length[1]);
                        if (query.size() >= 12U && query.size() <= 4096U && transfer(client.value, query, false, deadline, backend->stop)) {
                            const auto response = answer(query, true, peer.sin_port);
                            if (!backend->stop.load() && !response.empty()) {
                                std::vector<std::uint8_t> framed{static_cast<std::uint8_t>(response.size() >> 8U), static_cast<std::uint8_t>(response.size())};
                                framed.insert(framed.end(), response.begin(), response.end());
                                (void)transfer(client.value, framed, true, Clock::now() + std::chrono::seconds(1), backend->stop);
                            }
                        }
                    }
                    finishLoopbackClient(client.value, backend->stop);
                }
            }
            { std::scoped_lock lock(mutex); controller.refresh(Clock::now()); }
        }
        backend->stop.store(true);
    }
};
WindowsInverseDnsService::WindowsInverseDnsService(WindowsInverseDnsController::Protect protect,
    WindowsInverseDnsController::PublishRoutingAnswers publishRoutingAnswers)
    : state_(std::make_unique<State>(std::move(protect), std::move(publishRoutingAnswers))) { }
WindowsInverseDnsService::WindowsInverseDnsService(WindowsInverseDnsController::PublishRoutingAnswers publishRoutingAnswers,
    WindowsInverseDnsController::BlockRoutingName blockRoutingName)
    : state_(std::make_unique<State>(std::move(publishRoutingAnswers), std::move(blockRoutingName))) { }
WindowsInverseDnsService::WindowsInverseDnsService(std::shared_ptr<IWindowsInverseDnsBackend> backend,
    WindowsInverseDnsController::Protect protect, Operations operations,
    WindowsInverseDnsController::PublishRoutingAnswers publishRoutingAnswers)
    : state_(std::make_unique<State>(std::move(backend), std::move(protect), std::move(operations),
          std::move(publishRoutingAnswers))) { }
WindowsInverseDnsService::~WindowsInverseDnsService()
{ try { (void)stopImpl(!state_->listenerOnly); } catch (...) { state_->stopWorker(); } }
bool WindowsInverseDnsService::start(const std::vector<std::string>& domains, const bool ipv4Only)
{
    return domains.empty() ? stopAndDisarm() : static_cast<bool>(startImpl(domains, ipv4Only, false));
}
WindowsInverseDnsStartResult WindowsInverseDnsService::startRoutingRules()
{
    try { return startImpl({}, false, true); }
    catch (const std::bad_alloc&) { return {StartStage::Configure, ERROR_NOT_ENOUGH_MEMORY}; }
    catch (...) { return {StartStage::Configure, ERROR_UNHANDLED_EXCEPTION}; }
}
WindowsInverseDnsProbeResult WindowsInverseDnsService::probeRoutingRules(const std::string_view name) const
{
    const auto& stop = state_->backend->stop;
    if (stop.load()) return {1U, ERROR_NOT_READY, 0U};
    if (const auto error = state_->routingPublicationError.exchange(0U); error) return {8U, error, 0U};
    static std::atomic<std::uint16_t> nextId{1U};
    for (const bool tcp : {false, true}) {
        const auto protocol = static_cast<std::uint32_t>(tcp ? IPPROTO_TCP : IPPROTO_UDP);
        const auto failure = [protocol](unsigned stage) {
            return WindowsInverseDnsProbeResult{stage, static_cast<std::uint32_t>(WSAGetLastError()), protocol};
        };
        Socket socket(::socket(AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, static_cast<int>(protocol)));
        if (socket.value == INVALID_SOCKET || !nonblocking(socket.value)) return failure(2U);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(53U);
        const auto deadline = Clock::now() + std::chrono::milliseconds(1400);
        if (connect(socket.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address))) {
            if (WSAGetLastError() != WSAEWOULDBLOCK || !ready(socket.value, true, deadline, stop)) return failure(3U);
            int error = 0, length = sizeof(error);
            if (getsockopt(socket.value, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&error), &length)) return failure(3U);
            if (error) return {3U, static_cast<std::uint32_t>(error), protocol};
        }
        const auto query = windowsInverseDnsHealthQuery(nextId.fetch_add(1U), name);
        sockaddr_in local{};
        int localSize = sizeof(local);
        if (getsockname(socket.value, reinterpret_cast<sockaddr*>(&local), &localSize)) return failure(3U);
        const auto key = routingProbeKey(local.sin_port, query, tcp);
        state_->routingProbe.store(key);
        std::vector<std::uint8_t> response(512U);
        if (tcp) {
            std::vector<std::uint8_t> request{0U, static_cast<std::uint8_t>(query.size())};
            request.insert(request.end(), query.begin(), query.end());
            std::array<std::uint8_t, 2U> length{};
            if (!transfer(socket.value, request, true, deadline, stop) ||
                !transfer(socket.value, length, false, deadline, stop)) return failure(4U);
            response.resize((static_cast<unsigned>(length[0]) << 8U) | length[1]);
            if (!transfer(socket.value, response, false, deadline, stop)) return failure(5U);
        } else {
            if (send(socket.value, reinterpret_cast<const char*>(query.data()), static_cast<int>(query.size()), 0) !=
                static_cast<int>(query.size()) || !ready(socket.value, false, deadline, stop)) return failure(4U);
            const auto count = recv(socket.value, reinterpret_cast<char*>(response.data()), static_cast<int>(response.size()), 0);
            if (count == SOCKET_ERROR) return failure(5U);
            response.resize(static_cast<std::size_t>(count));
        }
        const auto reason = state_->routingProbe.load() == (key | RoutingProbeDenied) ?
            WindowsInverseDnsReason::PolicyDenied : WindowsInverseDnsReason::Answered;
        if (!windowsInverseDnsHealthAnswer(query, response, reason)) return {6U, ERROR_INVALID_DATA, protocol};
    }
    return {};
}
WindowsInverseDnsStartResult WindowsInverseDnsService::startImpl(const std::vector<std::string>& domains,
    const bool ipv4Only, const bool routingRules)
{
    std::scoped_lock lifecycle(state_->lifecycle);
    const auto epoch = state_->answerEpoch.load();
    const WindowsInverseDnsStartResult interrupted{StartStage::Interrupted, ERROR_OPERATION_ABORTED};
    if ((epoch & 1U) != 0U) return interrupted;
    if (state_->backend->stop.load() && state_->worker.joinable()) state_->worker.join();
    std::scoped_lock lock(state_->mutex);
    const auto cancelled = [&] { return state_->answerEpoch.load() != epoch; };
    const auto abortCancelledStart = [&] {
        state_->backend->stop.store(true);
        if (!routingRules && state_->operations.updateRules) (void)state_->operations.updateRules({});
        state_->controller.resetAfterDisarm(); state_->ipv4Only = false; state_->routingRules = false;
        // A live edit may have an existing worker outside this mutex in
        // select/recv. Its sockets close only after serialized stop joins it.
        if (!state_->worker.joinable()) { state_->udp.close(); state_->tcp.close(); }
        return interrupted;
    };
    if (cancelled()) return interrupted;
    const auto old = state_->controller.domains();
    const WindowsInverseDnsStartResult configFailure{StartStage::Configure, ERROR_INVALID_DATA};
    if (routingRules && !state_->controller.networkAvailable()) return {StartStage::Configure, ERROR_NOT_READY};
    if (!(routingRules ? state_->controller.setRoutingRules() : state_->controller.setDomains(domains, ipv4Only))) return configFailure;
    const auto updateRules = [&] {
        if (routingRules) return true;
        if (state_->operations.updateRules && state_->operations.updateRules(domains)) return true;
        if (state_->routingRules) (void)state_->controller.setRoutingRules();
        else (void)state_->controller.setDomains(old, state_->ipv4Only);
        return false;
    };
    if (state_->injected) {
        if (!updateRules()) return configFailure;
        state_->ipv4Only = ipv4Only;
        state_->routingRules = routingRules;
        state_->backend->stop.store(false);
        if (cancelled()) return abortCancelledStart();
        return {};
    }
    const auto cleanupNewSockets = [&](WindowsInverseDnsStartResult failure) {
        if (!state_->worker.joinable()) {
            state_->udp.close(); state_->tcp.close();
            state_->controller.resetAfterDisarm();
            state_->ipv4Only = false; state_->routingRules = false;
        }
        return failure;
    };
    if (!state_->winsock) {
        WSADATA data{};
        if (const auto error = WSAStartup(MAKEWORD(2, 2), &data); error != 0)
            return cleanupNewSockets({StartStage::Winsock, static_cast<std::uint32_t>(error)});
        state_->winsock = true;
    }
    if (state_->udp.value == INVALID_SOCKET) {
        if (const auto bound = bindLoopback(state_->udp, SOCK_DGRAM); !bound) return cleanupNewSockets(bound);
    }
    if (state_->tcp.value == INVALID_SOCKET) {
        if (const auto bound = bindLoopback(state_->tcp, SOCK_STREAM); !bound) return cleanupNewSockets(bound);
    }
    if (!updateRules()) return cleanupNewSockets(configFailure);
    if (cancelled()) return abortCancelledStart();
    state_->ipv4Only = ipv4Only;
    state_->routingRules = routingRules;
    state_->controller.primeDomains(Clock::now());
    if (!state_->worker.joinable()) {
        state_->backend->stop.store(false);
        if (cancelled()) return abortCancelledStart();
        state_->workerAlive.store(true);
        try {
            state_->worker = std::thread([state = state_.get()] {
                try { state->run(); } catch (...) { state->workerFailed(2U, ERROR_UNHANDLED_EXCEPTION); }
                state->workerAlive.store(false);
            });
        } catch (const std::system_error& error) {
            state_->workerAlive.store(false);
            state_->backend->stop.store(true);
            if (!routingRules && state_->operations.updateRules) (void)state_->operations.updateRules({});
            const auto code = error.code().category() == std::system_category() ? error.code().value() : ERROR_NOT_ENOUGH_MEMORY;
            return cleanupNewSockets({StartStage::Worker, static_cast<std::uint32_t>(code)});
        }
    }
    return {};
}
void WindowsInverseDnsService::setNetwork(std::optional<WindowsInverseDnsNetwork> network)
{ std::scoped_lock lock(state_->mutex); state_->controller.setNetwork(std::move(network)); state_->controller.primeDomains(Clock::now()); }
void WindowsInverseDnsService::setLanNamespace(std::optional<WindowsInverseDnsLanNamespace> lan)
{ std::scoped_lock lock(state_->mutex); state_->controller.setLanNamespace(std::move(lan)); }
std::uint64_t WindowsInverseDnsService::authorizationEpoch() const noexcept
{ return state_->answerEpoch.load(); }
bool WindowsInverseDnsService::authorizeAnswers(std::uint64_t expectedEpoch) noexcept
{ return state_->answerEpoch.compare_exchange_strong(expectedEpoch, (expectedEpoch + 2U) & ~std::uint64_t{1U}); }
void WindowsInverseDnsService::interruptAnswers() noexcept
{
    auto epoch = state_->answerEpoch.load();
    while (!state_->answerEpoch.compare_exchange_weak(epoch, (epoch + 2U) | 1U)) { }
    state_->backend->stop.store(true);
}
bool WindowsInverseDnsService::stopAndDisarm()
{ return stopImpl(true); }
void WindowsInverseDnsService::interruptRoutingProbe() noexcept
{ state_->backend->stop.store(true); }
bool WindowsInverseDnsService::stopRoutingRules(const bool waitForWorker)
{
    interruptRoutingProbe();
    if (!waitForWorker && state_->workerAlive.load()) return false;
    return stopImpl(false);
}
bool WindowsInverseDnsService::stopImpl(const bool withdrawLegacy)
{
    // Stop cancellation and close the answer path even when registry reload
    // fails. The failure still blocks a successful lifecycle acknowledgement.
    std::scoped_lock lifecycle(state_->lifecycle);
    state_->stopWorker();
    std::scoped_lock lock(state_->mutex);
    const bool removed = !withdrawLegacy || (state_->operations.updateRules && state_->operations.updateRules({}));
    state_->controller.resetAfterDisarm(); state_->udp.close(); state_->tcp.close(); state_->ipv4Only = false; state_->routingRules = false;
    state_->routingPublicationError.store(0U);
    return removed;
}
bool WindowsInverseDnsService::cleanupOwnedRules()
{ return cleanupOwnedRules(Operations{.updateRules = [](const auto& domains) { return updateNrpt(domains, true); }}); }
bool WindowsInverseDnsService::cleanupOwnedRules(const Operations& operations)
{ return operations.updateRules && operations.updateRules({}); }
std::optional<std::vector<std::string>> WindowsInverseDnsService::recoverDomains()
{
    const auto local = children(LocalNrpt);
    if (!local) return {};
    std::set<std::string> domains;
    for (const auto& child : *local) {
        Key key; const auto path = std::wstring(LocalNrpt) + L"\\" + child;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0U, KEY_READ | KEY_WOW64_64KEY, &key.value) != ERROR_SUCCESS) return {};
        if (!owned(key.value)) continue;
        const auto names = multi(key.value, L"Name"); const auto servers = readValue(key.value, L"GenericDNSServers", REG_SZ);
        if (!names || names->size() != 1U || !servers || std::wstring(servers->data()) != L"127.0.0.1") return {};
        auto name = names->front(); if (name != L"." && name.starts_with(L".")) name.erase(0U, 1U);
        if (name.empty() || std::any_of(name.begin(), name.end(), [](wchar_t c) { return c > 127; })) return {};
        std::string ascii; ascii.reserve(name.size());
        for (const auto c : name) ascii.push_back(static_cast<char>(c));
        domains.insert(std::move(ascii));
    }
    return std::vector<std::string>(domains.begin(), domains.end());
}
} // namespace devour::agent
#endif
