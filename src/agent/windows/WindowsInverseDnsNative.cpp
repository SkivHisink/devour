#include "agent/windows/WindowsInverseDns.h"

#ifdef _WIN32
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <iphlpapi.h>
#include <ktmw32.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <cwchar>
#include <mutex>
#include <set>
#include <thread>

namespace devour::agent {
namespace {
using Clock = std::chrono::steady_clock;
constexpr wchar_t LocalNrpt[] = L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters\\DnsPolicyConfig";
constexpr wchar_t GroupNrpt[] = L"SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient\\DnsPolicyConfig";
constexpr wchar_t OwnerValue[] = L"DevourInverseDnsOwner";
constexpr wchar_t Owner[] = L"DevourInverseDnsV1";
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
    std::set<std::wstring> namespaces;
    for (const auto& domain : domains) {
        const std::wstring name(domain.begin(), domain.end()); namespaces.insert(name); namespaces.insert(L"." + name);
    }
    std::vector<std::wstring> ourKeys;
    for (const auto& child : *local) {
        Key key; const auto path = std::wstring(LocalNrpt) + L"\\" + child;
        if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.c_str(), 0U, KEY_READ | KEY_WOW64_64KEY, &key.value) != ERROR_SUCCESS) return false;
        if (owned(key.value)) { ourKeys.push_back(child); continue; }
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
    for (const auto& name : namespaces) {
        Key key; DWORD disposition = 0U;
        const auto path = std::wstring(LocalNrpt) + L"\\" + ruleName(name);
        if (RegCreateKeyTransactedW(HKEY_LOCAL_MACHINE, path.c_str(), 0U, nullptr, REG_OPTION_NON_VOLATILE,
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
    if (GetIfEntry2(&interfaceRow) != NO_ERROR || interfaceRow.OperStatus != IfOperStatusUp ||
        interfaceRow.InterfaceIndex != network.interfaceIndex) return false;
    MIB_UNICASTIPADDRESS_ROW address{}; InitializeUnicastIpAddressEntry(&address);
    address.InterfaceLuid = current; address.Address = nativeAddress(source);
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
    WindowsInverseDnsExchangeStatus lastExchangeStatus() const noexcept override { return status; }
    std::vector<std::uint8_t> exchange(const WindowsInverseDnsNetwork& network, std::span<const std::uint8_t> query, bool tcp) override
    {
        status = {.tcp = tcp};
        const auto totalDeadline = Clock::now() + std::chrono::milliseconds(1500);
        for (const auto& dns : network.dnsServers) {
            ++status.resolver;
            if (stop.load() || Clock::now() >= totalDeadline) break;
            const auto deadline = std::min(totalDeadline, Clock::now() + std::chrono::milliseconds(350));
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
            const auto local = nativeAddress(*source);
            if (bind(socket.value, reinterpret_cast<const sockaddr*>(&local), static_cast<int>(v6 ? sizeof(sockaddr_in6) : sizeof(sockaddr_in))) != 0) {
                status.stage = 4U; status.error = WSAGetLastError(); continue;
            }
            if (!bindingValid(network, *source)) { status.stage = 1U; status.error = ERROR_NOT_FOUND; continue; }
            SOCKADDR_STORAGE address{}; int length = 0;
            if (v6) {
                auto& value = reinterpret_cast<sockaddr_in6&>(address); value.sin6_family = AF_INET6; value.sin6_port = htons(53U);
                std::memcpy(&value.sin6_addr, dns.bytes.data(), 16U); length = sizeof(value);
            } else {
                auto& value = reinterpret_cast<sockaddr_in&>(address); value.sin_family = AF_INET; value.sin_port = htons(53U);
                std::memcpy(&value.sin_addr, dns.bytes.data(), 4U); length = sizeof(value);
            }
            const auto connected = connect(socket.value, reinterpret_cast<const sockaddr*>(&address), length);
            if (connected != 0) {
                const auto connectError = WSAGetLastError();
                if (connectError != WSAEWOULDBLOCK || !ready(socket.value, true, deadline, stop)) {
                    status.stage = 5U; status.error = connectError == WSAEWOULDBLOCK ? WSAETIMEDOUT : connectError; continue;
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
        return {};
    }
};
bool bindLoopback(Socket& socket, int type)
{
    socket.value = ::socket(AF_INET, type, type == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP);
    if (socket.value == INVALID_SOCKET) return false;
    const BOOL exclusive = TRUE;
    if (setsockopt(socket.value, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&exclusive), sizeof(exclusive))) return false;
    sockaddr_in address{}; address.sin_family = AF_INET; address.sin_addr.s_addr = htonl(INADDR_LOOPBACK); address.sin_port = htons(53U);
    return bind(socket.value, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0 && nonblocking(socket.value) &&
        (type != SOCK_STREAM || listen(socket.value, 16) == 0);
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

struct WindowsInverseDnsService::State {
    std::shared_ptr<NativeBackend> backend{std::make_shared<NativeBackend>()};
    WindowsInverseDnsController controller;
    std::mutex mutex;
    Socket udp, tcp;
    std::thread worker;
    bool winsock{false};
    bool ipv4Only{false};
    bool injected{false};
    // Even: this admitted generation may start; odd: explicitly interrupted.
    std::atomic<std::uint64_t> answerEpoch{0U};
    WindowsInverseDnsService::Operations operations{.updateRules = [](const auto& domains) { return updateNrpt(domains); }};
    explicit State(WindowsInverseDnsController::Protect protect) : controller(backend, std::move(protect)) { }
    State(std::shared_ptr<IWindowsInverseDnsBackend> transport, WindowsInverseDnsController::Protect protect,
        WindowsInverseDnsService::Operations hooks) : controller(std::move(transport), std::move(protect)),
        injected(true), operations(std::move(hooks)) { }
    ~State() { stopWorker(); udp.close(); tcp.close(); if (winsock) WSACleanup(); }
    void stopWorker() { backend->stop.store(true); if (worker.joinable()) worker.join(); }
    void run()
    {
        while (!backend->stop.load()) {
            fd_set set; FD_ZERO(&set); FD_SET(udp.value, &set); FD_SET(tcp.value, &set); timeval timeout{0L, 100000L};
            if (select(0, &set, nullptr, nullptr, &timeout) == SOCKET_ERROR) break;
            if (FD_ISSET(udp.value, &set)) {
                std::vector<std::uint8_t> query(4096U); sockaddr_in peer{}; int size = sizeof(peer);
                const auto count = recvfrom(udp.value, reinterpret_cast<char*>(query.data()), static_cast<int>(query.size()), 0,
                    reinterpret_cast<sockaddr*>(&peer), &size);
                if (count > 0 && ntohl(peer.sin_addr.s_addr) == INADDR_LOOPBACK) {
                    query.resize(static_cast<std::size_t>(count)); std::vector<std::uint8_t> response;
                    { std::scoped_lock lock(mutex); response = controller.answer(query, Clock::now()); }
                    if (response.size() > 512U) response = truncatedReply(query);
                    if (!backend->stop.load() && !response.empty()) (void)sendto(udp.value, reinterpret_cast<const char*>(response.data()), static_cast<int>(response.size()), 0,
                        reinterpret_cast<const sockaddr*>(&peer), size);
                }
            }
            if (FD_ISSET(tcp.value, &set)) {
                sockaddr_in peer{}; int size = sizeof(peer); Socket client(accept(tcp.value, reinterpret_cast<sockaddr*>(&peer), &size));
                if (client.value != INVALID_SOCKET && ntohl(peer.sin_addr.s_addr) == INADDR_LOOPBACK && nonblocking(client.value)) {
                    const auto deadline = Clock::now() + std::chrono::seconds(2);
                    std::array<std::uint8_t, 2U> length{};
                    if (transfer(client.value, length, false, deadline, backend->stop)) {
                        std::vector<std::uint8_t> query((static_cast<unsigned>(length[0]) << 8U) | length[1]);
                        if (query.size() >= 12U && query.size() <= 4096U && transfer(client.value, query, false, deadline, backend->stop)) {
                            std::vector<std::uint8_t> response;
                            { std::scoped_lock lock(mutex); response = controller.answer(query, Clock::now()); }
                            if (!backend->stop.load() && !response.empty()) {
                                std::vector<std::uint8_t> framed{static_cast<std::uint8_t>(response.size() >> 8U), static_cast<std::uint8_t>(response.size())};
                                framed.insert(framed.end(), response.begin(), response.end());
                                (void)transfer(client.value, framed, true, Clock::now() + std::chrono::seconds(1), backend->stop);
                            }
                        }
                    }
                }
            }
            { std::scoped_lock lock(mutex); controller.refresh(Clock::now()); }
        }
        backend->stop.store(true);
    }
};
WindowsInverseDnsService::WindowsInverseDnsService(WindowsInverseDnsController::Protect protect) : state_(std::make_unique<State>(std::move(protect))) { }
WindowsInverseDnsService::WindowsInverseDnsService(std::shared_ptr<IWindowsInverseDnsBackend> backend,
    WindowsInverseDnsController::Protect protect, Operations operations)
    : state_(std::make_unique<State>(std::move(backend), std::move(protect), std::move(operations))) { }
WindowsInverseDnsService::~WindowsInverseDnsService()
{ try { (void)stopAndDisarm(); } catch (...) { state_->stopWorker(); } }
bool WindowsInverseDnsService::start(const std::vector<std::string>& domains, const bool ipv4Only)
{
    if (domains.empty()) return stopAndDisarm();
    const auto epoch = state_->answerEpoch.load();
    if ((epoch & 1U) != 0U) return false;
    if (state_->backend->stop.load() && state_->worker.joinable()) state_->worker.join();
    std::scoped_lock lock(state_->mutex);
    const auto cancelled = [&] { return state_->answerEpoch.load() != epoch; };
    const auto abortCancelledStart = [&] {
        state_->backend->stop.store(true);
        (void)state_->operations.updateRules(std::vector<std::string>{});
        state_->controller.resetAfterDisarm(); state_->ipv4Only = false;
        // A live edit may have an existing worker outside this mutex in
        // select/recv. Its sockets close only after serialized stop joins it.
        if (!state_->worker.joinable()) { state_->udp.close(); state_->tcp.close(); }
        return false;
    };
    if (cancelled()) return false;
    const auto old = state_->controller.domains();
    if (!state_->controller.setDomains(domains, ipv4Only)) return false;
    if (state_->injected) {
        if (!state_->operations.updateRules || !state_->operations.updateRules(domains)) {
            (void)state_->controller.setDomains(old, state_->ipv4Only); return false;
        }
        state_->ipv4Only = ipv4Only;
        state_->backend->stop.store(false);
        if (cancelled()) return abortCancelledStart();
        return true;
    }
    if (!state_->winsock) {
        WSADATA data{};
        if (WSAStartup(MAKEWORD(2, 2), &data) != 0) return false;
        state_->winsock = true;
    }
    if (state_->udp.value == INVALID_SOCKET && !bindLoopback(state_->udp, SOCK_DGRAM)) {
        if (state_->udp.value != INVALID_SOCKET) closesocket(state_->udp.value);
        state_->udp.value = INVALID_SOCKET; return false;
    }
    if (state_->tcp.value == INVALID_SOCKET && !bindLoopback(state_->tcp, SOCK_STREAM)) {
        if (state_->tcp.value != INVALID_SOCKET) closesocket(state_->tcp.value);
        state_->tcp.value = INVALID_SOCKET; return false;
    }
    if (!state_->operations.updateRules(domains)) { (void)state_->controller.setDomains(old, state_->ipv4Only); return false; }
    if (cancelled()) return abortCancelledStart();
    state_->ipv4Only = ipv4Only;
    state_->controller.primeDomains(Clock::now());
    if (!state_->worker.joinable()) {
        state_->backend->stop.store(false);
        if (cancelled()) return abortCancelledStart();
        state_->worker = std::thread([state = state_.get()] {
        try { state->run(); } catch (...) { state->backend->stop.store(true); }
        });
    }
    return true;
}
void WindowsInverseDnsService::setNetwork(std::optional<WindowsInverseDnsNetwork> network)
{ std::scoped_lock lock(state_->mutex); state_->controller.setNetwork(std::move(network)); state_->controller.primeDomains(Clock::now()); }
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
{
    // Stop cancellation and close the answer path even when registry reload
    // fails. The failure still blocks a successful lifecycle acknowledgement.
    state_->stopWorker();
    std::scoped_lock lock(state_->mutex);
    const bool removed = state_->operations.updateRules && state_->operations.updateRules({});
    state_->controller.resetAfterDisarm(); state_->udp.close(); state_->tcp.close(); state_->ipv4Only = false;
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
        auto name = names->front(); if (name.starts_with(L".")) name.erase(0U, 1U);
        if (name.empty() || std::any_of(name.begin(), name.end(), [](wchar_t c) { return c > 127; })) return {};
        std::string ascii; ascii.reserve(name.size());
        for (const auto c : name) ascii.push_back(static_cast<char>(c));
        domains.insert(std::move(ascii));
    }
    return std::vector<std::string>(domains.begin(), domains.end());
}
} // namespace devour::agent
#endif
