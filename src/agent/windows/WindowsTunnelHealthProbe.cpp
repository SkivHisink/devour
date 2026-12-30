#include "agent/windows/WindowsTunnelHealthProbe.h"

#ifdef _WIN32

#include "agent/WireGuardConfiguration.h"
#include "agent/windows/WindowsBoundedWinHttp.h"
#include "agent/windows/WindowsDiagnosticNativeOperations.h"
#include "agent/windows/WindowsForeignVpnClassifier.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "diagnostics/DiagnosticLog.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <winhttp.h>

#ifndef WINHTTP_OPTION_RESOLUTION_HOSTNAME
#define WINHTTP_OPTION_RESOLUTION_HOSTNAME 165
#endif


#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <cwchar>
#include <limits>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <span>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

using SteadyClock = std::chrono::steady_clock;
constexpr auto MaximumProbeEndpointBudget = std::chrono::seconds(2);

[[nodiscard]] std::chrono::milliseconds remainingProbeBudget(
    const SteadyClock::time_point deadline) noexcept
{
    return (std::max)(std::chrono::milliseconds::zero(),
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - SteadyClock::now()));
}

[[nodiscard]] bool lowerToken(
    const std::string_view value,
    const std::size_t minimum,
    const std::size_t maximum,
    const std::string_view punctuation) noexcept
{
    if (value.size() < minimum || value.size() > maximum ||
        !((value.front() >= 'a' && value.front() <= 'z') ||
          (value.front() >= '0' && value.front() <= '9'))) {
        return false;
    }
    return std::ranges::all_of(
        value,
        [punctuation](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                punctuation.find(character) !=
                    std::string_view::npos;
        });
}

[[nodiscard]] bool canonicalHostname(
    const std::string_view value) noexcept
{
    if (value.size() < 3U ||
        value.size() > MaximumTunnelProbeHostBytes ||
        value.front() == '.' || value.back() == '.' ||
        value.find('.') == std::string_view::npos) {
        return false;
    }
    std::size_t labelBytes = 0U;
    bool labelStarted = false;
    bool alphabeticObserved = false;
    char previous = '\0';
    for (const char character : value) {
        if (character == '.') {
            if (!labelStarted || previous == '-' ||
                labelBytes > 63U) {
                return false;
            }
            labelBytes = 0U;
            labelStarted = false;
            previous = character;
            continue;
        }
        if (!((character >= 'a' && character <= 'z') ||
              (character >= '0' && character <= '9') ||
              (character == '-' && labelStarted))) {
            return false;
        }
        alphabeticObserved =
            alphabeticObserved ||
            (character >= 'a' && character <= 'z');
        ++labelBytes;
        if (labelBytes > 63U) {
            return false;
        }
        labelStarted = true;
        previous = character;
    }
    return labelStarted && previous != '-' &&
        alphabeticObserved;
}

[[nodiscard]] bool canonicalPath(
    const std::string_view value) noexcept
{
    if (value.empty() ||
        value.size() > MaximumTunnelProbePathBytes ||
        value.front() != '/') {
        return false;
    }
    return std::ranges::all_of(
        value,
        [](const unsigned char character) {
            return character >= 0x21U && character <= 0x7eU &&
                character != static_cast<unsigned char>('\\') &&
                character != static_cast<unsigned char>('#') &&
                character != static_cast<unsigned char>('?');
        });
}

[[nodiscard]] bool validSelection(
    const LocalAgentSessionSelection& selection) noexcept
{
    const auto canonicalUuid = [](const std::string_view value) {
        if (value.size() != 36U || value[8] != '-' ||
            value[13] != '-' || value[18] != '-' ||
            value[23] != '-') {
            return false;
        }
        for (std::size_t index = 0U;
             index < value.size();
             ++index) {
            if (index == 8U || index == 13U ||
                index == 18U || index == 23U) {
                continue;
            }
            const char character = value[index];
            if (!((character >= '0' && character <= '9') ||
                  (character >= 'a' && character <= 'f'))) {
                return false;
            }
        }
        return value[14] >= '1' && value[14] <= '8' &&
            (value[19] == '8' || value[19] == '9' ||
             value[19] == 'a' || value[19] == 'b');
    };
    return canonicalUuid(selection.profileId) &&
        canonicalUuid(selection.deviceId) &&
        selection.manifestVersion != 0U &&
        canonicalUuid(selection.candidateId);
}

[[nodiscard]] std::wstring widenAscii(
    const std::string_view value)
{
    std::wstring result;
    result.reserve(value.size());
    for (const unsigned char character : value) {
        if (character > 0x7fU) {
            return {};
        }
        result.push_back(static_cast<wchar_t>(character));
    }
    return result;
}

struct InternetHandleDeleter {
    void operator()(void* value) const noexcept
    {
        if (value != nullptr) {
            WinHttpCloseHandle(value);
        }
    }
};

using InternetHandle =
    std::unique_ptr<void, InternetHandleDeleter>;

struct DnsQueryState {
    explicit DnsQueryState(
        std::wstring queryName,
        const WORD type,
        const ULONG interfaceIndex)
        : name(std::move(queryName)),
          event(CreateEventW(nullptr, TRUE, FALSE, nullptr))
    {
        request.Version = DNS_QUERY_REQUEST_VERSION1;
        request.QueryName = name.c_str();
        request.QueryType = type;
        request.QueryOptions =
            DNS_QUERY_BYPASS_CACHE |
            DNS_QUERY_NO_HOSTS_FILE |
            DNS_QUERY_WIRE_ONLY |
            DNS_QUERY_NO_MULTICAST |
            DNS_QUERY_TREAT_AS_FQDN;
        request.InterfaceIndex = interfaceIndex;
        result.Version = DNS_QUERY_RESULTS_VERSION1;
    }

    ~DnsQueryState()
    {
        if (result.pQueryRecords != nullptr) {
            DnsRecordListFree(
                result.pQueryRecords, DnsFreeRecordList);
        }
        if (event != nullptr) {
            CloseHandle(event);
        }
    }

    std::wstring name;
    DNS_QUERY_REQUEST request{};
    DNS_QUERY_RESULT result{};
    DNS_QUERY_CANCEL cancel{};
    HANDLE event{nullptr};
    std::atomic<bool> completed{false};
};

using DnsQueryStatePointer =
    std::shared_ptr<DnsQueryState>;

void WINAPI dnsQueryCompleted(
    void* context,
    DNS_QUERY_RESULT*) noexcept
{
    std::unique_ptr<DnsQueryStatePointer> holder(
        static_cast<DnsQueryStatePointer*>(context));
    if (!holder || !*holder) {
        return;
    }
    (*holder)->completed.store(
        true, std::memory_order_release);
    SetEvent((*holder)->event);
}

[[nodiscard]] bool submitDnsQuery(
    const DnsQueryStatePointer& state) noexcept
{
    if (!state || state->event == nullptr) {
        return false;
    }
    auto holder =
        std::make_unique<DnsQueryStatePointer>(state);
    state->request.pQueryCompletionCallback =
        dnsQueryCompleted;
    state->request.pQueryContext = holder.get();
    const DNS_STATUS status = DnsQueryEx(
        &state->request, &state->result, &state->cancel);
    if (status == DNS_REQUEST_PENDING) {
        static_cast<void>(holder.release());
        return true;
    }
    state->result.QueryStatus = status;
    state->completed.store(true, std::memory_order_release);
    SetEvent(state->event);
    return status == ERROR_SUCCESS ||
        status == DNS_INFO_NO_RECORDS;
}

[[nodiscard]] std::optional<WireGuardIpAddress>
recordAddress(const DNS_RECORDW& record) noexcept
{
    WireGuardIpAddress result;
    if (record.wType == DNS_TYPE_A) {
        result.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(
            result.bytes.data(),
            &record.Data.A.IpAddress,
            sizeof(record.Data.A.IpAddress));
    } else if (record.wType == DNS_TYPE_AAAA) {
        result.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(
            result.bytes.data(),
            record.Data.AAAA.Ip6Address.IP6Byte,
            16U);
    } else {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] bool usableAddress(
    const WireGuardIpAddress& address) noexcept
{
    if (address.family == WireGuardAddressFamily::Ipv4) {
        const auto first = address.bytes[0];
        return first != 0U && first != 127U &&
            first < 224U &&
            !(first == 169U && address.bytes[1] == 254U);
    }
    const bool allZero = std::ranges::all_of(
        address.bytes,
        [](const std::uint8_t value) {
            return value == 0U;
        });
    const bool loopback =
        std::ranges::all_of(
            std::span<const std::uint8_t>(
                address.bytes.data(), 15U),
            [](const std::uint8_t value) {
                return value == 0U;
            }) &&
        address.bytes[15] == 1U;
    const bool linkLocal =
        address.bytes[0] == 0xfeU &&
        (address.bytes[1] & 0xc0U) == 0x80U;
    return !allZero && !loopback && !linkLocal &&
        address.bytes[0] != 0xffU;
}

[[nodiscard]] std::uint32_t dnsQueryStatus(
    const DnsQueryState& state) noexcept
{
    return state.completed.load(std::memory_order_acquire)
        ? static_cast<std::uint32_t>(state.result.QueryStatus)
        : static_cast<std::uint32_t>(ERROR_TIMEOUT);
}

[[nodiscard]] std::vector<WireGuardIpAddress>
resolveOnInterface(
    const std::wstring& host,
    const ULONG interfaceIndex,
    const WindowsTunnelProbeFamilies families,
    const std::chrono::milliseconds timeout,
    WindowsTunnelProbeEndpointDetail& detail,
    const std::stop_token stop = {},
    const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress = {}) noexcept
{
    class Query final : public IWindowsTunnelProbeDnsQuery {
    public:
        explicit Query(DnsQueryStatePointer value) : state(std::move(value)) {
            if (!submitDnsQuery(state) && state->event == nullptr) {
                state->result.QueryStatus = ERROR_NOT_ENOUGH_MEMORY;
                state->completed.store(true, std::memory_order_release);
            }
        }
        WindowsTunnelProbeDnsResult snapshot() const override {
            WindowsTunnelProbeDnsResult result{
                .completed = state->completed.load(std::memory_order_acquire),
                .status = dnsQueryStatus(*state)};
            if (!result.completed || result.status != ERROR_SUCCESS) return result;
            for (const DNS_RECORDW* record = reinterpret_cast<const DNS_RECORDW*>(state->result.pQueryRecords);
                 record && result.addresses.size() < 16U;
                 record = reinterpret_cast<const DNS_RECORDW*>(record->pNext)) {
                if (const auto address = recordAddress(*record); address && usableAddress(*address) &&
                    std::ranges::find(result.addresses, *address) == result.addresses.end())
                    result.addresses.push_back(*address);
            }
            return result;
        }
        void wait(const std::chrono::milliseconds budget) noexcept override {
            WaitForSingleObject(state->event, static_cast<DWORD>((std::max)(budget.count(), std::int64_t{1})));
        }
        void cancel() noexcept override {
            if (!state->completed.load(std::memory_order_acquire)) DnsCancelQuery(&state->cancel);
        }
        DnsQueryStatePointer state;
    };
    std::array<std::shared_ptr<IWindowsTunnelProbeDnsQuery>, 2U> queries{};
    if (families.ipv4) queries[0] = std::make_shared<Query>(std::make_shared<DnsQueryState>(host, DNS_TYPE_A, interfaceIndex));
    if (families.ipv6) queries[1] = std::make_shared<Query>(std::make_shared<DnsQueryState>(host, DNS_TYPE_AAAA, interfaceIndex));
    return resolveWindowsTunnelProbeDnsQueries(queries, timeout, detail, stop, acceptsAddress);
}

[[nodiscard]] std::optional<WireGuardIpAddress>
socketAddress(
    const SOCKADDR_STORAGE& value) noexcept
{
    WireGuardIpAddress result;
    if (value.ss_family == AF_INET) {
        const auto& ipv4 =
            reinterpret_cast<const SOCKADDR_IN&>(value);
        result.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(
            result.bytes.data(),
            &ipv4.sin_addr,
            sizeof(ipv4.sin_addr));
        return result;
    }
    if (value.ss_family == AF_INET6) {
        const auto& ipv6 =
            reinterpret_cast<const SOCKADDR_IN6&>(value);
        result.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(
            result.bytes.data(),
            &ipv6.sin6_addr,
            sizeof(ipv6.sin6_addr));
        return result;
    }
    return std::nullopt;
}

[[nodiscard]] std::uint16_t socketPort(
    const SOCKADDR_STORAGE& value) noexcept
{
    if (value.ss_family == AF_INET) {
        return ntohs(
            reinterpret_cast<const SOCKADDR_IN&>(value)
                .sin_port);
    }
    if (value.ss_family == AF_INET6) {
        return ntohs(
            reinterpret_cast<const SOCKADDR_IN6&>(value)
                .sin6_port);
    }
    return 0U;
}

[[nodiscard]] SOCKADDR_INET asSockaddrInet(
    const SOCKADDR_STORAGE& value) noexcept
{
    SOCKADDR_INET result{};
    if (value.ss_family == AF_INET) {
        result.Ipv4 =
            reinterpret_cast<const SOCKADDR_IN&>(value);
        result.Ipv4.sin_port = 0U;
    } else if (value.ss_family == AF_INET6) {
        result.Ipv6 =
            reinterpret_cast<const SOCKADDR_IN6&>(value);
        result.Ipv6.sin6_port = 0U;
    }
    return result;
}

// What the connection proves about the interface it travelled over.
//
// The distinction matters because the three verdicts are acted on very
// differently: `Escaped` is a hard failure, which tears the tunnel down at
// once -- during the connect grace by the privileged watchdog, afterwards by
// the failover controller, which jumps straight to its failure threshold. A
// verdict that cannot tell the two apart must never be `Escaped`.
using TunnelBinding = WindowsTunnelProbeBinding;

[[nodiscard]] bool assignedToThisMachine(
    const WireGuardIpAddress& address) noexcept
{
    PMIB_UNICASTIPADDRESS_TABLE table = nullptr;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &table) != NO_ERROR ||
        table == nullptr) {
        return false;
    }
    bool found = false;
    for (ULONG index = 0U; index < table->NumEntries && !found; ++index) {
        const SOCKADDR_INET& candidate = table->Table[index].Address;
        if (address.family == WireGuardAddressFamily::Ipv4 &&
            candidate.si_family == AF_INET) {
            found = std::memcmp(&candidate.Ipv4.sin_addr,
                        address.bytes.data(), 4U) == 0;
        } else if (address.family == WireGuardAddressFamily::Ipv6 &&
            candidate.si_family == AF_INET6) {
            found = std::memcmp(&candidate.Ipv6.sin6_addr,
                        address.bytes.data(), 16U) == 0;
        }
    }
    FreeMibTable(table);
    return found;
}

[[nodiscard]] SOCKADDR_INET ipSockaddr(const WireGuardIpAddress& address) noexcept
{
    SOCKADDR_INET result{};
    if (address.family == WireGuardAddressFamily::Ipv4) {
        result.Ipv4.sin_family = AF_INET;
        std::memcpy(&result.Ipv4.sin_addr, address.bytes.data(), 4U);
    } else {
        result.Ipv6.sin6_family = AF_INET6;
        std::memcpy(&result.Ipv6.sin6_addr, address.bytes.data(), 16U);
    }
    return result;
}

[[nodiscard]] WindowsTunnelProbeOriginRoute originRoute(
    const WireGuardIpAddress& destination, const std::uint64_t constrainedLuid = 0U) noexcept
{
    WindowsTunnelProbeOriginRoute result;
    const auto remote = ipSockaddr(destination);
    MIB_IPFORWARD_ROW2 best{};
    SOCKADDR_INET source{};
    NET_LUID constrained{};
    constrained.Value = constrainedLuid;
    SOCKADDR_INET explicitSource{};
    if (constrainedLuid != 0U) {
        PMIB_UNICASTIPADDRESS_TABLE sources = nullptr;
        if (GetUnicastIpAddressTable(remote.si_family, &sources) != NO_ERROR || !sources) return result;
        for (ULONG i = 0U; i < sources->NumEntries; ++i) {
            const auto& item = sources->Table[i];
            if (item.InterfaceLuid.Value == constrainedLuid && item.DadState == IpDadStatePreferred) {
                SOCKADDR_STORAGE candidateStorage{};
                std::memcpy(&candidateStorage, &item.Address, sizeof(item.Address));
                const auto candidate = socketAddress(candidateStorage);
                if (!candidate || !usableAddress(*candidate)) continue;
                explicitSource = item.Address;
                break;
            }
        }
        FreeMibTable(sources);
        if (explicitSource.si_family != remote.si_family) return result;
    }
    // Active checks observe the actual default route. Standby checks ask only
    // about the route selected for their explicit source + IP_UNICAST_IF socket.
    if (GetBestRoute2(constrainedLuid ? &constrained : nullptr, 0U,
            constrainedLuid ? &explicitSource : nullptr, &remote, 0U, &best, &source) != NO_ERROR)
        return result;
    result.interfaceLuid = best.InterfaceLuid.Value;
    GUID guid{};
    if (ConvertInterfaceLuidToGuid(&best.InterfaceLuid, &guid) != NO_ERROR) return {};
    static_assert(sizeof(guid) == 16U);
    std::memcpy(result.interfaceGuid.data(), &guid, sizeof(guid));
    MIB_IF_ROW2 interfaceRow{};
    interfaceRow.InterfaceLuid = best.InterfaceLuid;
    if (readWindowsInterfaceRow(&interfaceRow) == NO_ERROR) {
        result.foreignVpn = isWindowsForeignVpnInterface(interfaceRow, {},
            windowsReadRasConnectionKind(interfaceRow));
    }
    MIB_UNICASTIPADDRESS_ROW row{};
    InitializeUnicastIpAddressEntry(&row);
    row.InterfaceLuid = best.InterfaceLuid;
    row.Address = source;
    result.sourceOwned = GetUnicastIpAddressEntry(&row) == NO_ERROR &&
        row.InterfaceLuid.Value == result.interfaceLuid;
    if (source.si_family == AF_INET) {
        result.sourceAddress.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(result.sourceAddress.bytes.data(), &source.Ipv4.sin_addr, 4U);
    } else if (source.si_family == AF_INET6) {
        result.sourceAddress.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(result.sourceAddress.bytes.data(), &source.Ipv6.sin6_addr, 16U);
    }
    return result;
}

[[nodiscard]] WindowsTunnelProbeFamilies carriedFamilies(const std::uint64_t luid,
    const bool sourceBoundInverse = false)
{
    PMIB_UNICASTIPADDRESS_TABLE addresses = nullptr;
    PMIB_IPFORWARD_TABLE2 routes = nullptr;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &addresses) != NO_ERROR || !addresses) return {};
    if (GetIpForwardTable2(AF_UNSPEC, &routes) != NO_ERROR || !routes) {
        FreeMibTable(addresses); return {};
    }
    std::vector<WireGuardIpAddress> local;
    std::vector<WindowsTunnelProbeLocalPrefix> internet;
    const auto convert = [](const SOCKADDR_INET& value) -> std::optional<WireGuardIpAddress> {
        WireGuardIpAddress result;
        if (value.si_family == AF_INET) {
            result.family = WireGuardAddressFamily::Ipv4;
            std::memcpy(result.bytes.data(), &value.Ipv4.sin_addr, 4U);
        } else if (value.si_family == AF_INET6) {
            result.family = WireGuardAddressFamily::Ipv6;
            std::memcpy(result.bytes.data(), &value.Ipv6.sin6_addr, 16U);
        } else return std::nullopt;
        return result;
    };
    for (ULONG i = 0U; i < addresses->NumEntries; ++i) {
        const auto& row = addresses->Table[i];
        if (row.InterfaceLuid.Value == luid && row.DadState == IpDadStatePreferred) {
            if (auto address = convert(row.Address)) local.push_back(*address);
        }
    }
    for (ULONG i = 0U; i < routes->NumEntries; ++i) {
        const auto& row = routes->Table[i];
        if (row.InterfaceLuid.Value == luid && row.ValidLifetime != 0U) {
            if (auto address = convert(row.DestinationPrefix.Prefix))
                internet.push_back({*address, row.DestinationPrefix.PrefixLength});
        }
    }
    FreeMibTable(routes);
    FreeMibTable(addresses);
    if (sourceBoundInverse) {
        // A selective tunnel deliberately has no Internet default route.
        // Every DNS/HTTPS socket below binds one of these fresh owned sources;
        // its exact proof-origin route is verified separately after admission.
        return windowsTunnelProbeBoundSourceFamilies(local);
    }
    return windowsTunnelProbeCarriedFamilies(local, internet);
}

[[nodiscard]] TunnelBinding connectionBinding(
    const std::uint64_t interfaceLuid,
    const WINHTTP_CONNECTION_INFO& connection,
    const std::span<const WireGuardIpAddress>
        resolvedAddresses,
    const WindowsTunnelProbeOriginRoute& before,
    const WindowsTunnelProbeOriginRoute& after,
    const WindowsTunnelProbeFamilies families) noexcept
{
    const auto remote = socketAddress(
        connection.RemoteAddress);
    const auto local = socketAddress(
        connection.LocalAddress);
    if (!remote.has_value() || !local.has_value()) {
        return TunnelBinding::Escaped;
    }
    // A local proxy (an antivirus web filter redirecting HTTPS to itself)
    // answered on this machine and made its own connection onwards: the
    // connection ends at a loopback address or at an address assigned to one
    // of this machine's own interfaces, and says nothing about where that
    // onward connection went. Not a leak, and not proof either. Only the
    // remote counts: every connection's source is a local address.
    if (isWindowsLoopbackAddress(*remote) || assignedToThisMachine(*remote)) {
        return windowsTunnelProbeOriginRouteStable(before, after, interfaceLuid)
            ? TunnelBinding::BoundViaLocalProxy : TunnelBinding::ViaLocalProxy;
    }
    if ((remote->family == WireGuardAddressFamily::Ipv4 && !families.ipv4) ||
        (remote->family == WireGuardAddressFamily::Ipv6 && !families.ipv6))
        return TunnelBinding::Unproven;
    if (socketPort(connection.RemoteAddress) != 443U) {
        return TunnelBinding::Escaped;
    }

    // Both proofs that an answer travelled somewhere other than this tunnel
    // run first and are unchanged: the source address the stack chose must be
    // owned by this exact adapter LUID, and the route to the remote must
    // select that same LUID. A leak fails one of these.
    NET_LUID luid{};
    luid.Value = interfaceLuid;
    MIB_UNICASTIPADDRESS_ROW localRow{};
    InitializeUnicastIpAddressEntry(&localRow);
    localRow.InterfaceLuid = luid;
    localRow.Address = asSockaddrInet(
        connection.LocalAddress);
    if (GetUnicastIpAddressEntry(&localRow) != NO_ERROR ||
        localRow.InterfaceLuid.Value != interfaceLuid) {
        return TunnelBinding::Escaped;
    }

    const SOCKADDR_INET destination =
        asSockaddrInet(connection.RemoteAddress);
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET bestSource{};
    if (GetBestRoute2(
            nullptr,
            0U,
            nullptr,
            &destination,
            0U,
            &route,
            &bestSource) != NO_ERROR ||
        route.InterfaceLuid.Value != interfaceLuid) {
        return TunnelBinding::Escaped;
    }

    // Corroboration, not proof: the address WinHTTP dialled should be one of
    // the addresses this probe resolved over the tunnel a moment earlier.
    //
    // WinHTTP resolves the host itself, and the two resolutions are
    // independent. For a round-robin or anycast name they routinely disagree
    // -- www.gstatic.com, the installer's default primary endpoint, answers
    // successive queries with different addresses from a large pool, so this
    // comparison fails perhaps every other cycle on a tunnel that is provably
    // carrying the traffic. Treating that as a leak destroyed healthy tunnels:
    // during the connect grace the watchdog tore the session down outright,
    // and afterwards it drove the whole health response out of the wire
    // contract. The connection is already proven to have left over this
    // adapter, so a mismatch withholds the healthy verdict and nothing more.
    if (std::ranges::find(resolvedAddresses, *remote) ==
        resolvedAddresses.end()) {
        return TunnelBinding::Unproven;
    }
    return TunnelBinding::Bound;
}

[[nodiscard]] bool securityFailure(
    const DWORD error) noexcept
{
    return windowsTunnelProbeErrorIsHard(error);
}

using HttpsObservation = WindowsTunnelProbeHttpsVerdict;

// Numeric transport for Windows versions without WinHTTP's optional address
// pin. Schannel itself is reused from the existing strict native platform.
class CompatibilitySocket final : public IWindowsTunnelProbeCompatibilitySocket {
public:
    explicit CompatibilitySocket(const WireGuardAddressFamily family) : family_(family) {
        WSADATA data{};
        error_ = WSAStartup(MAKEWORD(2, 2), &data);
        startup_ = error_ == 0U;
        if (!startup_) return;
        socket_ = socket(family_ == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6,
            SOCK_STREAM, IPPROTO_TCP);
        if (socket_ == INVALID_SOCKET) { error_ = WSAGetLastError(); return; }
        u_long nonblocking = 1U;
        DWORD ipv6Only = 1U;
        if (ioctlsocket(socket_, FIONBIO, &nonblocking) != 0 ||
            (family_ == WireGuardAddressFamily::Ipv6 && setsockopt(socket_, IPPROTO_IPV6, IPV6_V6ONLY,
                reinterpret_cast<const char*>(&ipv6Only), sizeof(ipv6Only)) != 0)) {
            error_ = WSAGetLastError();
            closesocket(socket_); socket_ = INVALID_SOCKET;
        }
    }
    ~CompatibilitySocket() override {
        if (socket_ != INVALID_SOCKET) closesocket(socket_);
        if (startup_) WSACleanup();
    }
    bool bind(const std::uint32_t index, const WireGuardIpAddress& source) noexcept override {
        if (socket_ == INVALID_SOCKET || index == 0U || source.family != family_) return false;
        const bool ipv4 = family_ == WireGuardAddressFamily::Ipv4;
        DWORD value = ipv4 ? htonl(index) : index;
        const auto address = ipSockaddr(source);
        const bool bound = setsockopt(socket_, ipv4 ? IPPROTO_IP : IPPROTO_IPV6,
            ipv4 ? IP_UNICAST_IF : IPV6_UNICAST_IF, reinterpret_cast<const char*>(&value), sizeof(value)) == 0 &&
            ::bind(socket_, reinterpret_cast<const sockaddr*>(&address),
                ipv4 ? sizeof(sockaddr_in) : sizeof(sockaddr_in6)) == 0;
        if (!bound) error_ = WSAGetLastError();
        return bound;
    }
    bool connect(const WireGuardIpAddress& target, const SteadyClock::time_point deadline,
        const std::stop_token stop) noexcept override {
        if (target.family != family_ || !active(deadline, stop)) return false;
        auto address = ipSockaddr(target);
        if (family_ == WireGuardAddressFamily::Ipv4) address.Ipv4.sin_port = htons(443U);
        else address.Ipv6.sin6_port = htons(443U);
        if (::connect(socket_, reinterpret_cast<const sockaddr*>(&address),
                family_ == WireGuardAddressFamily::Ipv4 ? sizeof(sockaddr_in) : sizeof(sockaddr_in6)) == 0) return true;
        const auto error = WSAGetLastError();
        if (error != WSAEWOULDBLOCK && error != WSAEINPROGRESS) {
            error_ = error;
            return false;
        }
        if (!wait(true, deadline, stop)) return false;
        int completedError = 0;
        int size = sizeof(completedError);
        if (getsockopt(socket_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&completedError), &size) != 0) {
            error_ = WSAGetLastError();
            return false;
        }
        error_ = completedError;
        return error_ == 0U && active(deadline, stop);
    }
    bool bound(const std::uint32_t index, const WireGuardIpAddress& source) noexcept override {
        const bool ipv4 = family_ == WireGuardAddressFamily::Ipv4;
        DWORD actual = 0U;
        int size = sizeof(actual);
        sockaddr_storage local{};
        int localSize = sizeof(local);
        return getsockopt(socket_, ipv4 ? IPPROTO_IP : IPPROTO_IPV6,
            ipv4 ? IP_UNICAST_IF : IPV6_UNICAST_IF, reinterpret_cast<char*>(&actual), &size) == 0 &&
            size == sizeof(actual) && actual == index &&
            getsockname(socket_, reinterpret_cast<sockaddr*>(&local), &localSize) == 0 &&
            socketAddress(local) == source;
    }
    WindowsTunnelProbeBinding peerBinding(const WireGuardIpAddress& target) noexcept override {
        sockaddr_storage peer{};
        int size = sizeof(peer);
        if (getpeername(socket_, reinterpret_cast<sockaddr*>(&peer), &size) != 0) return TunnelBinding::Escaped;
        const auto address = socketAddress(peer);
        if (!address) return TunnelBinding::Escaped;
        if (isWindowsLoopbackAddress(*address) || assignedToThisMachine(*address)) return TunnelBinding::ViaLocalProxy;
        return *address == target && socketPort(peer) == 443U ? TunnelBinding::Bound : TunnelBinding::Escaped;
    }
    bool send(const std::span<const std::uint8_t> bytes, const SteadyClock::time_point deadline,
        const std::stop_token stop) noexcept override {
        std::size_t sent = 0U;
        while (sent < bytes.size() && active(deadline, stop)) {
            const auto count = ::send(socket_, reinterpret_cast<const char*>(bytes.data() + sent),
                static_cast<int>(bytes.size() - sent), 0);
            if (count > 0) { sent += static_cast<std::size_t>(count); continue; }
            const auto error = count == 0 ? WSAECONNRESET : WSAGetLastError();
            if (error != WSAEWOULDBLOCK) { error_ = error; return false; }
            if (!wait(true, deadline, stop)) return false;
        }
        return sent == bytes.size() && active(deadline, stop);
    }
    std::size_t receive(const std::span<std::uint8_t> bytes, const SteadyClock::time_point deadline,
        const std::stop_token stop) noexcept override {
        while (!bytes.empty() && active(deadline, stop)) {
            const auto count = recv(socket_, reinterpret_cast<char*>(bytes.data()), static_cast<int>(bytes.size()), 0);
            if (count > 0) return static_cast<std::size_t>(count);
            const auto error = count == 0 ? WSAECONNRESET : WSAGetLastError();
            if (error != WSAEWOULDBLOCK) { error_ = error; return 0U; }
            if (!wait(false, deadline, stop)) return 0U;
        }
        return 0U;
    }
    std::uint32_t lastError() const noexcept override { return error_; }
private:
    static bool active(const SteadyClock::time_point deadline, const std::stop_token stop) noexcept {
        return !stop.stop_requested() && SteadyClock::now() < deadline;
    }
    bool wait(const bool writing, const SteadyClock::time_point deadline, const std::stop_token stop) noexcept {
        while (active(deadline, stop)) {
            fd_set ready;
            FD_ZERO(&ready); FD_SET(socket_, &ready);
            fd_set errors;
            FD_ZERO(&errors); FD_SET(socket_, &errors);
            const auto millis = (std::min)(remainingProbeBudget(deadline), std::chrono::milliseconds(25));
            timeval timeout{0L, static_cast<long>(millis.count() * 1000)};
            const auto result = select(0, writing ? nullptr : &ready, writing ? &ready : nullptr, &errors, &timeout);
            if (result == SOCKET_ERROR) { error_ = WSAGetLastError(); return false; }
            if (result > 0 && FD_ISSET(socket_, &errors)) {
                int status = 0;
                int size = sizeof(status);
                error_ = getsockopt(socket_, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&status), &size) == 0
                    ? status : WSAGetLastError();
                return false;
            }
            if (result > 0 && FD_ISSET(socket_, &ready)) return active(deadline, stop);
        }
        return false;
    }
    WireGuardAddressFamily family_;
    bool startup_{false};
    SOCKET socket_{INVALID_SOCKET};
    std::uint32_t error_{0U};
};

class CompatibilityPlatform final : public IWindowsTunnelProbeCompatibilityPlatform {
public:
    explicit CompatibilityPlatform(const std::uint64_t constrainedLuid = 0U, const bool standby = false)
        : constrainedLuid_(constrainedLuid), standby_(standby) {}
    WindowsTunnelProbeOriginRoute route(const WireGuardIpAddress& target) noexcept override { return originRoute(target, constrainedLuid_); }
    std::unique_ptr<IWindowsTunnelProbeCompatibilitySocket> openSocket(const WireGuardAddressFamily family) override {
        return std::make_unique<CompatibilitySocket>(family);
    }
    std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(const std::string& host) override {
        return makeWindowsTunnelProbeSystemTls(host, standby_);
    }
private:
    std::uint64_t constrainedLuid_{0U};
    bool standby_{false};
};

[[nodiscard]] HttpsObservation probeHttps(
    const std::wstring& host,
    const std::wstring& path,
    const std::string& expectedExitRegion,
    const AgentHealthProbePolicy policy,
    const std::uint64_t interfaceLuid,
    const std::span<const WireGuardIpAddress>
        resolvedAddresses,
    const SteadyClock::time_point deadline,
    const std::stop_token stop)
{
    const auto timeout = remainingProbeBudget(deadline);
    if (stop.stop_requested() || timeout <= std::chrono::milliseconds::zero())
        return {.error = ERROR_WINHTTP_TIMEOUT};
    if (resolvedAddresses.empty()) return {.error = ERROR_NO_DATA};
    const auto& selectedOrigin = resolvedAddresses.front();
    const auto families = carriedFamilies(interfaceLuid);
    const auto routeBefore = originRoute(selectedOrigin);
    if (!windowsTunnelProbeOriginRouteStable(routeBefore, routeBefore, interfaceLuid))
        return {.error = ERROR_NETWORK_UNREACHABLE};
    std::array<wchar_t, INET6_ADDRSTRLEN> numericOrigin{};
    if (!InetNtopW(selectedOrigin.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6,
            const_cast<std::uint8_t*>(selectedOrigin.bytes.data()), numericOrigin.data(), numericOrigin.size()))
        return {.error = static_cast<std::uint32_t>(WSAGetLastError())};
    const auto timeoutCount = std::clamp<std::int64_t>(
        timeout.count(), 1, (std::numeric_limits<int>::max)());
    InternetHandle session(WinHttpOpen(
        L"DevourVpnAgent/0.2.0",
        WINHTTP_ACCESS_TYPE_NO_PROXY,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        WINHTTP_FLAG_ASYNC));
    if (!session) {
        return {.hardFailure = true};
    }

    BOOL enabled = TRUE;
    DWORD protocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
    DWORD autologon =
        WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH;
    if (!WinHttpSetTimeouts(
            session.get(),
            static_cast<int>(timeoutCount),
            static_cast<int>(timeoutCount),
            static_cast<int>(timeoutCount),
            static_cast<int>(timeoutCount)) ||
        !WinHttpSetOption(
            session.get(),
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            &protocols,
            sizeof(protocols)) ||
        !WinHttpSetOption(
            session.get(),
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            &autologon,
            sizeof(autologon))) {
        return {.hardFailure = true};
    }

    // Global connection pooling is disabled where the OS knows how to.
    //
    // `WINHTTP_OPTION_DISABLE_GLOBAL_POOLING` is a late addition to WinHTTP —
    // option 195, far beyond what the builds this agent supports implement —
    // and an OS that does not know it rejects it with
    // ERROR_WINHTTP_INVALID_OPTION. That is a missing optimisation, not a
    // failed probe, and it must not be reported as one: because every option
    // failure here is a hard failure, and a hard failure tears the tunnel down
    // immediately regardless of the connect grace, treating this as fatal
    // killed every tunnel about a second after it came up on any Windows build
    // without the option — tunnels that were demonstrably carrying traffic,
    // with the handshake complete and DNS resolving through them.
    //
    // Nothing depends on the option succeeding. Its purpose is to stop a
    // pooled connection established before the tunnel existed from answering
    // this probe, and the request below rules that out on its own with
    // WINHTTP_DISABLE_KEEP_ALIVE and WINHTTP_FLAG_REFRESH. Any other error is
    // still fatal: only "this build has never heard of the option" is excused.
    if (!WinHttpSetOption(
            session.get(),
            WINHTTP_OPTION_DISABLE_GLOBAL_POOLING,
            &enabled,
            sizeof(enabled)) &&
        GetLastError() != ERROR_WINHTTP_INVALID_OPTION) {
        return {.hardFailure = true};
    }

    InternetHandle connection(WinHttpConnect(
        session.get(), host.c_str(), 443U, 0U));
    if (!connection) {
        const DWORD error = GetLastError();
        return {.hardFailure = securityFailure(error), .error = error};
    }
    InternetHandle request(WinHttpOpenRequest(
        connection.get(),
        L"GET",
        path.c_str(),
        nullptr,
        WINHTTP_NO_REFERER,
        WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE | WINHTTP_FLAG_REFRESH));
    if (!request) {
        return {.hardFailure = true};
    }
    detail::WindowsBoundedWinHttp asynchronous;
    if (!asynchronous.attach(request.get())) return {.hardFailure = true, .error = GetLastError()};

    DWORD redirectPolicy =
        WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    DWORD disabled =
        WINHTTP_DISABLE_COOKIES |
        WINHTTP_DISABLE_REDIRECTS |
        WINHTTP_DISABLE_AUTHENTICATION |
        WINHTTP_DISABLE_KEEP_ALIVE;
    DWORD securityFlags = 0U;
    // No revocation checking: the probe asks only whether the internet answers
    // through the tunnel. A revocation server out of reach, or a TLS
    // intercepting antivirus whose certificates have none, failed the probe
    // as a security error and tore down a working tunnel.
    if (!WinHttpSetOption(
            request.get(),
            WINHTTP_OPTION_REDIRECT_POLICY,
            &redirectPolicy,
            sizeof(redirectPolicy)) ||
        !WinHttpSetOption(
            request.get(),
            WINHTTP_OPTION_DISABLE_FEATURE,
            &disabled,
            sizeof(disabled)) ||
        !WinHttpSetOption(request.get(), WINHTTP_OPTION_SECURITY_FLAGS, &securityFlags, sizeof(securityFlags))) {
        return {.hardFailure = true, .error = GetLastError()};
    }
    // Pin only DNS resolution. Host, TLS SNI and certificate hostname
    // validation remain the configured origin. Older supported OS builds
    // use numeric source-bound Schannel with the same origin TLS checks.
    const bool originPinned = WinHttpSetOption(request.get(), WINHTTP_OPTION_RESOLUTION_HOSTNAME,
        numericOrigin.data(), static_cast<DWORD>((std::wcslen(numericOrigin.data()) + 1U) * sizeof(wchar_t))) != FALSE;
    if (!originPinned) {
        const auto error = GetLastError();
        if (!windowsTunnelProbeResolutionOptionAccepted(false, error)) return {.error = error};
        NET_LUID luid{}; luid.Value = interfaceLuid;
        NET_IFINDEX index = 0U;
        if (ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR || index == 0U) return {.error = ERROR_NOT_FOUND};
        CompatibilityPlatform platform;
        const WindowsTunnelProbeEndpoint endpoint{std::string(host.begin(), host.end()),
            std::string(path.begin(), path.end()), "native/compatibility"};
        return requestWindowsTunnelProbeCompatibilityHttps(error, platform, interfaceLuid, index,
            endpoint, expectedExitRegion, selectedOrigin, deadline, stop);
    }
    asynchronous.beginPhase();
    const bool sent = WinHttpSendRequest(
            request.get(),
            L"Cache-Control: no-store\r\nPragma: no-cache\r\n",
            static_cast<DWORD>(-1L),
            WINHTTP_NO_REQUEST_DATA,
            0U,
            0U,
            asynchronous.context()) != FALSE;
    const DWORD sendError = sent ? ERROR_SUCCESS : GetLastError();
    if (!windowsTunnelProbeAsyncSubmissionAccepted(sent, sendError) ||
        !asynchronous.wait(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE, deadline, stop)) {
        const DWORD error = !windowsTunnelProbeAsyncSubmissionAccepted(sent, sendError) ? sendError : GetLastError();
        return {.hardFailure = securityFailure(error), .error = error,
            .secureFailureFlags = error == ERROR_WINHTTP_SECURE_FAILURE ? asynchronous.secureFailureFlags() : 0U};
    }
    asynchronous.beginPhase();
    const bool receiving = WinHttpReceiveResponse(request.get(), nullptr) != FALSE;
    const DWORD receiveError = receiving ? ERROR_SUCCESS : GetLastError();
    if (!windowsTunnelProbeAsyncSubmissionAccepted(receiving, receiveError) ||
        !asynchronous.wait(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, deadline, stop)) {
        const DWORD error = !windowsTunnelProbeAsyncSubmissionAccepted(receiving, receiveError) ? receiveError : GetLastError();
        return {.hardFailure = securityFailure(error), .error = error,
            .secureFailureFlags = error == ERROR_WINHTTP_SECURE_FAILURE ? asynchronous.secureFailureFlags() : 0U};
    }

    DWORD statusCode = 0U;
    DWORD statusBytes = sizeof(statusCode);
    if (!WinHttpQueryHeaders(
            request.get(),
            WINHTTP_QUERY_STATUS_CODE |
                WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &statusCode,
            &statusBytes,
            WINHTTP_NO_HEADER_INDEX) ||
        statusCode != 204U) {
        return {.httpStatus = statusCode};
    }

    // A public 204 proves connectivity, even without our optional header.
    // A valid different region is a temporary exit, not a connectivity failure.
    static_cast<void>(policy);
    WindowsTunnelProbeExitRegion exitRegion = WindowsTunnelProbeExitRegion::Unknown;
    std::array<wchar_t, MaximumExitRegionBytes + 2U> announced{};
    DWORD announcedBytes = static_cast<DWORD>(announced.size() * sizeof(wchar_t));
    DWORD headerIndex = 0U;
    wchar_t exitHeader[] = L"X-Devour-Exit-Region";
    if (WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_CUSTOM, exitHeader,
            announced.data(), &announcedBytes, &headerIndex)) {
        exitRegion = WindowsTunnelProbeExitRegion::Invalid;
        if (announcedBytes >= sizeof(wchar_t) && announcedBytes <= announced.size() * sizeof(wchar_t) &&
            announcedBytes % sizeof(wchar_t) == 0U) {
            auto length = announcedBytes / sizeof(wchar_t);
            if (length && announced[length - 1U] == L'\0') --length;
            if (length == 2U && announced[0] >= L'a' && announced[0] <= L'z' &&
                announced[1] >= L'a' && announced[1] <= L'z') {
                const std::string region{static_cast<char>(announced[0]), static_cast<char>(announced[1])};
                exitRegion = classifyWindowsTunnelProbeExitRegion(expectedExitRegion, region);
            }
        }
        std::array<wchar_t, MaximumExitRegionBytes + 2U> duplicate{};
        DWORD duplicateBytes = static_cast<DWORD>(duplicate.size() * sizeof(wchar_t));
        if (WinHttpQueryHeaders(request.get(), WINHTTP_QUERY_CUSTOM, exitHeader,
                duplicate.data(), &duplicateBytes, &headerIndex) ||
            GetLastError() != ERROR_WINHTTP_HEADER_NOT_FOUND)
            exitRegion = WindowsTunnelProbeExitRegion::Invalid;
    } else if (GetLastError() != ERROR_WINHTTP_HEADER_NOT_FOUND) {
        return {.error = GetLastError(), .httpStatus = statusCode};
    }

    WINHTTP_CONNECTION_INFO connectionInfo{
        .cbSize = sizeof(WINHTTP_CONNECTION_INFO),
    };
    DWORD connectionInfoBytes = sizeof(connectionInfo);
    if (!WinHttpQueryOption(
            request.get(),
            WINHTTP_OPTION_CONNECTION_INFO,
            &connectionInfo,
            &connectionInfoBytes) ||
        connectionInfoBytes != sizeof(connectionInfo)) {
        return {.hardFailure = true, .error = GetLastError(), .httpStatus = statusCode};
    }
    const auto binding =
        connectionBinding(interfaceLuid, connectionInfo, resolvedAddresses,
            routeBefore, originRoute(selectedOrigin), families);
    auto verdict = classifyWindowsTunnelProbeHttpResponse(statusCode, binding, exitRegion);
    verdict.binding = static_cast<std::uint8_t>(static_cast<std::uint8_t>(binding) + 1U);
    return verdict;
}

[[nodiscard]] bool sameWindowsTunnelProbeOutcome(
    const WindowsTunnelProbeEndpointObservation& left,
    const WindowsTunnelProbeEndpointObservation& right) noexcept
{
    return left.dnsHealthy == right.dnsHealthy &&
        left.httpsHealthy == right.httpsHealthy &&
        left.hardFailure == right.hardFailure &&
        left.inconclusive == right.inconclusive &&
        left.proofKind == right.proofKind &&
        left.detail == right.detail;
}

// One tunnel_probe event per check stage, numeric codes only: stage 1 DNS
// over the tunnel (system_error = A status, count = usable addresses, with
// the AAAA status as a second stage-2 event), 3 HTTPS (system_error =
// WinHTTP error, http_status, probe_binding), 4 the bound UDP DNS proof,
// 5 origins skipped because another VPN owns their specific destination.
void recordWindowsTunnelProbeObservation(
    const std::size_t endpointIndex,
    const WindowsTunnelProbeEndpointObservation& observation,
    const WindowsTunnelHealthProbeRequest& request) noexcept
{
    using diagnostics::Event;
    using diagnostics::Field;
    const auto target = static_cast<std::uint64_t>(endpointIndex);
    const auto& detail = observation.detail;
    const auto phase = request.interfaceBoundStandby ?
        static_cast<std::uint64_t>(diagnostics::StandbyPhase::Proof) : 0U;
    if (detail.skippedForeignRoutes != 0U) {
        diagnostics::record(Event::TunnelProbe, {
            {Field::ProbeTarget, target}, {Field::ProbeStage, 5U},
            {Field::StandbyPhase, phase}, {Field::InterfaceLuid, request.interfaceLuid},
            {Field::Count, detail.skippedForeignRoutes},
            {Field::Ready, observation.inconclusive ? 0U : 1U},
        });
    }
    diagnostics::record(Event::TunnelProbe, {
        {Field::ProbeTarget, target},
        {Field::ProbeStage, 1U},
        {Field::StandbyPhase, phase}, {Field::InterfaceLuid, request.interfaceLuid},
        {Field::Success, observation.dnsHealthy ? 1U : 0U},
        {Field::SystemError, detail.dnsIpv4Status},
        {Field::Count, detail.dnsAddresses},
    });
    diagnostics::record(Event::TunnelProbe, {
        {Field::ProbeTarget, target},
        {Field::ProbeStage, 2U},
        {Field::StandbyPhase, phase}, {Field::InterfaceLuid, request.interfaceLuid},
        {Field::SystemError, detail.dnsIpv6Status},
    });
    if (detail.httpsAttempted) {
        diagnostics::record(Event::TunnelProbe, {
            {Field::ProbeTarget, target},
            {Field::ProbeStage, 3U},
            {Field::StandbyPhase, phase}, {Field::InterfaceLuid, request.interfaceLuid},
            {Field::Success, observation.httpsHealthy ? 1U : 0U},
            {Field::SystemError, detail.httpsError},
            {Field::HttpStatus, detail.httpStatus},
            {Field::ProbeBinding, detail.binding},
            {Field::Error, observation.hardFailure ? 1U : 0U},
            // 0 = unknown (the normal public-endpoint response).
            {Field::Count, static_cast<std::uint64_t>(detail.exitRegion)},
            {Field::TlsFailureFlags, detail.httpsSecureFailureFlags},
            {Field::TlsIntercepted, detail.tlsIntercepted ? 1U : 0U},
            {Field::LastProofError, detail.httpsNativeTlsError ? detail.httpsNativeTlsError : detail.httpsError},
        });
    }
    if (detail.udpProofResult) {
        diagnostics::record(Event::TunnelProbe, {
            {Field::ProbeTarget, target},
            {Field::ProbeStage, 4U},
            {Field::StandbyPhase, phase}, {Field::InterfaceLuid, request.interfaceLuid},
            {Field::ProofKind, static_cast<std::uint64_t>(EgressProofKind::BoundUdpDns)},
            {Field::Success, observation.proofKind == EgressProofKind::BoundUdpDns ? 1U : 0U},
            {Field::Error, static_cast<std::uint64_t>(*detail.udpProofResult)},
        });
    }
}

// Stage 6: a failed check during which this process was woken up late.
void recordWindowsTunnelProbeStarvation(
    const WindowsTunnelHealthProbeRequest& request, const SteadyClock::duration late) noexcept
{
    using diagnostics::Field;
    diagnostics::record(diagnostics::Event::TunnelProbe, {
        {Field::ProbeStage, 6U},
        {Field::StandbyPhase, request.interfaceBoundStandby
            ? static_cast<std::uint64_t>(diagnostics::StandbyPhase::Proof) : 0U},
        {Field::InterfaceLuid, request.interfaceLuid},
        {Field::DurationMilliseconds, static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::milliseconds>(late).count())},
    });
}

} // namespace

void matchWindowsTunnelProbeThreadToEngines() noexcept
{
    // Lowest inside the above normal class is the base level of a normal one.
    if (GetPriorityClass(GetCurrentProcess()) == ABOVE_NORMAL_PRIORITY_CLASS)
        (void)SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
}

WindowsTunnelProbeExitRegion classifyWindowsTunnelProbeExitRegion(
    const std::string_view expected, const std::optional<std::string_view> observed) noexcept
{
    if (!observed) return WindowsTunnelProbeExitRegion::Unknown;
    if (observed->size() != 2U || !std::ranges::all_of(*observed,
            [](const char c) { return c >= 'a' && c <= 'z'; })) return WindowsTunnelProbeExitRegion::Invalid;
    return *observed == expected ? WindowsTunnelProbeExitRegion::Matched :
        WindowsTunnelProbeExitRegion::Mismatched;
}

WindowsTunnelProbeHttpsVerdict requestWindowsTunnelProbeCompatibilityHttps(
    const std::uint32_t resolutionOptionError, IWindowsTunnelProbeCompatibilityPlatform& platform,
    const std::uint64_t interfaceLuid, const std::uint32_t interfaceIndex,
    const WindowsTunnelProbeEndpoint& endpoint, const std::string& expectedExitRegion,
    const WireGuardIpAddress& target, const SteadyClock::time_point deadline,
    const std::stop_token stop)
{
    using Tls = WindowsDiagnosticTlsStatus;
    constexpr std::size_t BufferLimit = 65536U;
    constexpr std::size_t HeaderLimit = 16384U;
    const auto active = [&] { return !stop.stop_requested() && SteadyClock::now() < deadline; };
    const auto failed = [&](const DWORD error = ERROR_GEN_FAILURE) {
        return WindowsTunnelProbeHttpsVerdict{.error = active() ? error : ERROR_WINHTTP_TIMEOUT};
    };
    // Which TLS step refused, for the diagnostic log only.
    const auto tlsFailed = [&](const WindowsTunnelProbeCompatibilityTlsStage stage, const Tls status = Tls::Failed,
                               const std::uint32_t nativeError = 0U) {
        auto verdict = failed(ERROR_WINHTTP_SECURE_FAILURE);
        if (verdict.error == ERROR_WINHTTP_SECURE_FAILURE) {
            verdict.secureFailureFlags = (static_cast<std::uint64_t>(stage) << 32U) | static_cast<std::uint8_t>(status);
            verdict.nativeTlsError = nativeError;
        }
        return verdict;
    };
    if (!windowsTunnelProbeResolutionOptionAccepted(false, resolutionOptionError) || !active() ||
        !isValidWindowsTunnelProbeEndpoint(endpoint) || interfaceLuid == 0U || interfaceIndex == 0U ||
        !lowerToken(expectedExitRegion, 2U, MaximumExitRegionBytes, "-"))
        return failed(resolutionOptionError);
    const auto before = platform.route(target);
    if (!windowsTunnelProbeOriginRouteStable(before, before, interfaceLuid) ||
        before.sourceAddress.family != target.family || !usableAddress(before.sourceAddress) || !usableAddress(target))
        return failed(ERROR_NETWORK_UNREACHABLE);
    auto socket = platform.openSocket(target.family);
    const auto socketFailed = [&] {
        const auto error = socket ? socket->lastError() : 0U;
        return failed(error ? error : ERROR_GEN_FAILURE);
    };
    if (!socket || !active() || !socket->bind(interfaceIndex, before.sourceAddress) ||
        !socket->bound(interfaceIndex, before.sourceAddress) || !active() ||
        !socket->connect(target, deadline, stop) || !active()) return socketFailed();
    const auto peerBefore = socket->peerBinding(target);
    if (peerBefore == WindowsTunnelProbeBinding::Escaped) return {.hardFailure = true};
    if (peerBefore != WindowsTunnelProbeBinding::Bound && peerBefore != WindowsTunnelProbeBinding::ViaLocalProxy)
        return failed();
    if (!socket->bound(interfaceIndex, before.sourceAddress)) return {.hardFailure = true};
    auto tls = platform.openTls(endpoint.host);
    if (!tls || !active()) return tlsFailed(WindowsTunnelProbeCompatibilityTlsStage::Open);
    WindowsDiagnosticApprovedEndpoint approved{.asciiHost = endpoint.host,
        .originFormPath = endpoint.path, .policyEpoch = 1U, .expectedExitRegion = expectedExitRegion};
    std::vector<std::uint8_t> pending;
    std::vector<std::uint8_t> token;
    pending.reserve(BufferLimit);
    bool established = false;
    auto lastHandshake = Tls::Continue;
    std::uint32_t nativeError = 0U;
    for (unsigned leg = 0U; leg < 64U && active(); ++leg) {
        const auto step = tls->handshake(pending, token);
        lastHandshake = step.status;
        nativeError = step.systemError;
        if (!active() || step.consumed > pending.size() || token.size() > BufferLimit) break;
        if (!token.empty() && !socket->send(token, deadline, stop)) return socketFailed();
        pending.erase(pending.begin(), pending.begin() + step.consumed);
        if (step.status == Tls::Complete) { established = true; break; }
        if (step.status != Tls::Continue && step.status != Tls::NeedInput) break;
        if (step.status == Tls::Continue && !pending.empty()) continue;
        std::array<std::uint8_t, BufferLimit> input{};
        const auto count = socket->receive(std::span(input).first(BufferLimit - pending.size()), deadline, stop);
        if (!count) return socketFailed();
        if (count > BufferLimit - pending.size()) break;
        pending.insert(pending.end(), input.begin(), input.begin() + count);
    }
    if (!established || !active()) {
        auto verdict = tlsFailed(WindowsTunnelProbeCompatibilityTlsStage::Handshake, lastHandshake, nativeError);
        verdict.intercepted = tls->peerIntercepted();
        return verdict;
    }
    if (!tls->validatePeer(approved) || !active()) {
        auto verdict = tlsFailed(WindowsTunnelProbeCompatibilityTlsStage::PeerValidation);
        verdict.intercepted = tls->peerIntercepted();
        return verdict;
    }
    if (!socket->bound(interfaceIndex, before.sourceAddress)) return {.hardFailure = true};
    const auto request = "GET " + endpoint.path + " HTTP/1.1\r\nHost: " + endpoint.host +
        "\r\nUser-Agent: DevourVpnAgent/0.3.92\r\nConnection: close\r\nCache-Control: no-store\r\nPragma: no-cache\r\n\r\n";
    if (!tls->encrypt(std::span(reinterpret_cast<const std::uint8_t*>(request.data()), request.size()), token) ||
        token.empty() || token.size() > BufferLimit || !active()) return failed();
    if (!socket->send(token, deadline, stop)) return socketFailed();
    std::string headers;
    headers.reserve(HeaderLimit);
    bool complete = false;
    for (unsigned record = 0U; record < 128U && active(); ++record) {
        if (!pending.empty()) {
            std::vector<std::uint8_t> plaintext;
            const auto step = tls->decrypt(pending, plaintext);
            if (!active() || step.consumed > pending.size() || plaintext.size() > HeaderLimit - headers.size()) break;
            if (step.status == Tls::Complete) {
                if (!step.consumed) break;
                headers.append(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
                pending.erase(pending.begin(), pending.begin() + step.consumed);
                if (headers.find("\r\n\r\n") != std::string::npos) { complete = true; break; }
                // A single TCP receive can contain several TLS records.
                // Drain retained ciphertext before waiting for more bytes.
                if (!pending.empty()) continue;
            } else if (step.status != Tls::NeedInput) break;
        }
        if (pending.size() == BufferLimit || headers.size() == HeaderLimit) break;
        std::array<std::uint8_t, BufferLimit> input{};
        const auto count = socket->receive(std::span(input).first(BufferLimit - pending.size()), deadline, stop);
        if (!count) return socketFailed();
        if (count > BufferLimit - pending.size()) break;
        pending.insert(pending.end(), input.begin(), input.begin() + count);
    }
    if (!complete || !active()) return failed();
    const auto firstLine = headers.find("\r\n");
    if (firstLine == std::string::npos || firstLine < 12U ||
        (!headers.starts_with("HTTP/1.1 ") && !headers.starts_with("HTTP/1.0 ")) ||
        headers[9] < '0' || headers[9] > '9' || headers[10] < '0' || headers[10] > '9' ||
        headers[11] < '0' || headers[11] > '9' || (firstLine > 12U && headers[12] != ' ')) return failed(ERROR_INVALID_DATA);
    const auto status = static_cast<std::uint32_t>((headers[9] - '0') * 100 + (headers[10] - '0') * 10 + headers[11] - '0');
    auto region = WindowsTunnelProbeExitRegion::Unknown;
    bool sawRegion = false;
    for (std::size_t offset = firstLine + 2U; offset < headers.size();) {
        const auto end = headers.find("\r\n", offset);
        if (end == std::string::npos) return failed(ERROR_INVALID_DATA);
        if (end == offset) break;
        const auto line = std::string_view(headers).substr(offset, end - offset);
        const auto colon = line.find(':');
        if (colon == std::string_view::npos || colon == 0U) return failed(ERROR_INVALID_DATA);
        std::string name(line.substr(0U, colon));
        for (auto& character : name) {
            if (character >= 'A' && character <= 'Z') character = static_cast<char>(character - 'A' + 'a');
            if (!((character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '-'))
                return failed(ERROR_INVALID_DATA);
        }
        auto value = line.substr(colon + 1U);
        while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1U);
        while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1U);
        if (name == "x-devour-exit-region") {
            const bool valid = value.size() == 2U && std::ranges::all_of(value,
                [](const char c) { return c >= 'a' && c <= 'z'; });
            region = sawRegion || !valid ? WindowsTunnelProbeExitRegion::Invalid
                : classifyWindowsTunnelProbeExitRegion(expectedExitRegion, value);
            sawRegion = true;
        }
        offset = end + 2U;
    }
    if (!active()) return failed();
    const auto peerAfter = socket->peerBinding(target);
    if (peerAfter == WindowsTunnelProbeBinding::Escaped || !socket->bound(interfaceIndex, before.sourceAddress))
        return {.hardFailure = true};
    const auto after = platform.route(target);
    if (!windowsTunnelProbeOriginRouteStable(before, after, interfaceLuid)) return failed(ERROR_NETWORK_UNREACHABLE);
    if (peerAfter != WindowsTunnelProbeBinding::Bound && peerAfter != WindowsTunnelProbeBinding::ViaLocalProxy) return failed();
    const auto binding = peerBefore == WindowsTunnelProbeBinding::ViaLocalProxy || peerAfter == WindowsTunnelProbeBinding::ViaLocalProxy
        ? WindowsTunnelProbeBinding::BoundViaLocalProxy : WindowsTunnelProbeBinding::Bound;
    auto verdict = classifyWindowsTunnelProbeHttpResponse(status, binding, region);
    verdict.binding = static_cast<std::uint8_t>(static_cast<std::uint8_t>(binding) + 1U);
    return verdict;
}

WindowsTunnelProbeOriginSelection selectWindowsTunnelProbeOrigins(
    const std::span<const WireGuardIpAddress> addresses, const std::uint64_t expectedLuid,
    const std::function<WindowsTunnelProbeOriginRoute(const WireGuardIpAddress&)>& route)
{
    WindowsTunnelProbeOriginSelection selected;
    for (const auto& address : addresses) {
        const auto current = route(address);
        if (windowsTunnelProbeOriginRouteStable(current, current, expectedLuid)) {
            selected.addresses.push_back(address);
        } else if (current.interfaceLuid != 0U && current.interfaceLuid != expectedLuid &&
            current.foreignVpn && selected.skippedForeignRoutes != 255U) {
            ++selected.skippedForeignRoutes;
        }
    }
    return selected;
}

bool windowsTunnelProbeOriginRouteStable(
    const WindowsTunnelProbeOriginRoute& before,
    const WindowsTunnelProbeOriginRoute& after, const std::uint64_t expectedLuid) noexcept
{
    return expectedLuid != 0U && before.interfaceLuid == expectedLuid &&
        after.interfaceLuid == expectedLuid && before.sourceOwned && after.sourceOwned &&
        before.interfaceGuid == after.interfaceGuid && before.sourceAddress == after.sourceAddress &&
        std::ranges::any_of(before.interfaceGuid, [](const auto byte) { return byte != 0U; });
}

WindowsTunnelProbeFamilies windowsTunnelProbeCarriedFamilies(
    const std::span<const WireGuardIpAddress> addresses,
    const std::span<const WindowsTunnelProbeLocalPrefix> routes) noexcept
{
    const auto carried = [&](const WireGuardAddressFamily family) {
        if (!std::ranges::any_of(addresses, [&](const auto& address) {
                return address.family == family && usableAddress(address);
            })) return false;
        bool low = false;
        bool high = false;
        for (const auto& route : routes) {
            if (route.address.family != family || route.prefixLength > 1U) continue;
            const auto& bytes = route.address.bytes;
            if (!std::ranges::all_of(std::span(bytes).subspan(1U), [](const auto byte) { return byte == 0U; })) continue;
            if (route.prefixLength == 0U && bytes[0] == 0U) return true;
            low = low || (route.prefixLength == 1U && bytes[0] == 0U);
            high = high || (route.prefixLength == 1U && bytes[0] == 128U);
        }
        if (low && high) return true;
        // A managed LAN profile still carries every Internet destination.
        // Require the complete canonical family complement; a private DNS
        // host exception may add coverage, never stand in for a missing row.
        return std::ranges::all_of(wireGuardLanAllowedNetworks(), [&](const auto& expected) {
            return expected.address.family != family || std::ranges::any_of(routes, [&](const auto& route) {
                return route.address == expected.address && route.prefixLength == expected.prefixLength;
            });
        });
    };
    return {.ipv4 = carried(WireGuardAddressFamily::Ipv4), .ipv6 = carried(WireGuardAddressFamily::Ipv6)};
}

WindowsTunnelProbeFamilies windowsTunnelProbeBoundSourceFamilies(
    const std::span<const WireGuardIpAddress> addresses) noexcept
{
    return {
        .ipv4 = std::ranges::any_of(addresses, [](const auto& address) {
            return address.family == WireGuardAddressFamily::Ipv4 && usableAddress(address);
        }),
        .ipv6 = std::ranges::any_of(addresses, [](const auto& address) {
            return address.family == WireGuardAddressFamily::Ipv6 && usableAddress(address);
        }),
    };
}

std::vector<WireGuardIpAddress> resolveWindowsTunnelProbeDnsQueries(
    const std::array<std::shared_ptr<IWindowsTunnelProbeDnsQuery>, 2U>& queries,
    const std::chrono::milliseconds timeout, WindowsTunnelProbeEndpointDetail& detail,
    const std::stop_token stop,
    const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress)
{
    struct Cancel final {
        const std::array<std::shared_ptr<IWindowsTunnelProbeDnsQuery>, 2U>& queries;
        ~Cancel() { for (const auto& query : queries) if (query) query->cancel(); }
    } cancel{queries};
    const auto deadline = SteadyClock::now() + (std::min)(timeout, WindowsTunnelProbeDnsTimeout);
    std::vector<WireGuardIpAddress> addresses;
    std::vector<WireGuardIpAddress> inspected;
    while (!stop.stop_requested() && SteadyClock::now() < deadline) {
        bool pending = false;
        std::shared_ptr<IWindowsTunnelProbeDnsQuery> waiter;
        for (std::size_t index = 0U; index < queries.size(); ++index) {
            const auto result = queries[index] ? queries[index]->snapshot()
                : WindowsTunnelProbeDnsResult{.completed = true, .status = ERROR_NOT_SUPPORTED};
            (index == 0U ? detail.dnsIpv4Status : detail.dnsIpv6Status) = result.status;
            if (!result.completed) { pending = true; if (!waiter) waiter = queries[index]; continue; }
            if (result.status != ERROR_SUCCESS) continue;
            for (const auto& address : result.addresses) {
                const auto expected = index == 0U ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6;
                if (address.family != expected || !usableAddress(address) || inspected.size() >= 32U ||
                    std::ranges::find(inspected, address) != inspected.end()) continue;
                inspected.push_back(address);
                if (addresses.size() < 16U && (!acceptsAddress || acceptsAddress(address)))
                    addresses.push_back(address);
            }
        }
        // A successful applicable family is sufficient. A foreign split
        // route must leave the sibling query running for an own-path origin.
        if (!addresses.empty() || !pending) break;
        if (waiter) waiter->wait((std::min)(remainingProbeBudget(deadline), std::chrono::milliseconds(25)));
    }
    detail.dnsAddresses = static_cast<std::uint8_t>(addresses.size());
    return addresses;
}

WindowsTunnelProbeHttpsVerdict classifyWindowsTunnelProbeHttpResponse(
    const std::uint32_t httpStatus, const WindowsTunnelProbeBinding binding,
    const WindowsTunnelProbeExitRegion exitRegion) noexcept
{
    auto verdict = classifyWindowsTunnelProbeBinding(binding);
    verdict.httpStatus = httpStatus;
    verdict.exitRegion = exitRegion;
    if (httpStatus != 204U || exitRegion == WindowsTunnelProbeExitRegion::Invalid) {
        verdict.healthy = false;
        verdict.viaLocalProxy = false;
    }
    return verdict;
}

WindowsTunnelProbeHttpsVerdict classifyWindowsTunnelProbeBinding(
    const WindowsTunnelProbeBinding binding) noexcept
{
    switch (binding) {
    case WindowsTunnelProbeBinding::Bound:
    case WindowsTunnelProbeBinding::BoundViaLocalProxy:
        return {.healthy = true};
    case WindowsTunnelProbeBinding::Unproven:
        return {};
    case WindowsTunnelProbeBinding::ViaLocalProxy:
        return {.viaLocalProxy = true};
    case WindowsTunnelProbeBinding::Escaped:
        return {.hardFailure = true};
    }
    return {.hardFailure = true};
}

bool windowsTunnelProbeEgressHealthy(
    const WindowsTunnelProbeHttpsVerdict& https,
    const bool dnsEgressProven) noexcept
{
    static_cast<void>(dnsEgressProven);
    return !https.hardFailure && https.healthy;
}

std::vector<std::uint8_t> makeWindowsTunnelProbeDnsQuery(
    const std::uint16_t id, const std::string_view name)
{
    if (name.empty() || name.size() > 253U || name.front() == '.' ||
        name.back() == '.') {
        return {};
    }
    std::vector<std::uint8_t> query{
        static_cast<std::uint8_t>(id >> 8U), static_cast<std::uint8_t>(id & 0xffU),
        0x01U, 0x00U, // standard query, recursion desired
        0x00U, 0x01U, // one question
        0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
    };
    std::size_t start = 0U;
    while (start <= name.size()) {
        const std::size_t dot = name.find('.', start);
        const std::size_t end = dot == std::string_view::npos ? name.size() : dot;
        const std::size_t length = end - start;
        if (length == 0U || length > 63U) {
            return {};
        }
        query.push_back(static_cast<std::uint8_t>(length));
        for (std::size_t index = start; index < end; ++index) {
            const char value = name[index];
            if (!((value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                  (value >= '0' && value <= '9') || value == '-')) {
                return {};
            }
            query.push_back(static_cast<std::uint8_t>(value));
        }
        if (dot == std::string_view::npos) {
            break;
        }
        start = dot + 1U;
    }
    query.insert(query.end(), {0x00U, 0x00U, 0x01U, 0x00U, 0x01U}); // root, A, IN
    return query;
}

bool isWindowsTunnelProbeDnsAnswer(
    const std::span<const std::uint8_t> response,
    const std::span<const std::uint8_t> query) noexcept
{
    constexpr std::size_t HeaderBytes = 12U;
    if (query.size() <= HeaderBytes || response.size() < query.size()) {
        return false;
    }
    const bool sameId = response[0] == query[0] && response[1] == query[1];
    const bool isResponse = (response[2] & 0x80U) != 0U;
    const bool standardQuery = (response[2] & 0x78U) == 0U;
    const bool noError = (response[3] & 0x0fU) == 0U;
    const bool oneQuestion = response[4] == 0U && response[5] == 1U;
    const std::size_t answers =
        (static_cast<std::size_t>(response[6]) << 8U) | response[7];
    const bool sameQuestion = std::equal(
        query.begin() + HeaderBytes, query.end(), response.begin() + HeaderBytes);
    if (!sameId || !isResponse || !standardQuery || !noError || !oneQuestion ||
        answers == 0U || !sameQuestion) {
        return false;
    }

    // Skips one owner name at `offset`: labels, ending in the root label or
    // in a compression pointer (two bytes, pointing back into the message).
    // Pointers are not followed, so no loop is possible.
    const auto skipName = [&response](std::size_t offset) -> std::optional<std::size_t> {
        std::size_t total = 0U;
        for (std::size_t labels = 0U; labels < 128U; ++labels) {
            if (offset >= response.size()) {
                return std::nullopt;
            }
            const std::uint8_t length = response[offset];
            if ((length & 0xc0U) == 0xc0U) {
                if (offset + 1U >= response.size()) {
                    return std::nullopt;
                }
                const std::size_t target =
                    (static_cast<std::size_t>(length & 0x3fU) << 8U) | response[offset + 1U];
                if (target >= offset) {
                    return std::nullopt; // pointers only point backwards
                }
                return offset + 2U;
            }
            if ((length & 0xc0U) != 0U) {
                return std::nullopt; // reserved label types
            }
            if (length == 0U) {
                return offset + 1U;
            }
            total += length + 1U;
            if (total > 255U) {
                return std::nullopt;
            }
            offset += 1U + length;
        }
        return std::nullopt;
    };

    std::size_t offset = query.size();
    bool addressRecord = false;
    for (std::size_t index = 0U; index < answers; ++index) {
        const auto afterName = skipName(offset);
        if (!afterName || *afterName + 10U > response.size()) {
            return false;
        }
        const std::size_t fixed = *afterName;
        const std::uint16_t type = static_cast<std::uint16_t>(
            (response[fixed] << 8U) | response[fixed + 1U]);
        const std::uint16_t recordClass = static_cast<std::uint16_t>(
            (response[fixed + 2U] << 8U) | response[fixed + 3U]);
        const std::size_t dataLength =
            (static_cast<std::size_t>(response[fixed + 8U]) << 8U) | response[fixed + 9U];
        if (fixed + 10U + dataLength > response.size()) {
            return false;
        }
        addressRecord = addressRecord ||
            (type == 1U && recordClass == 1U && dataLength == 4U);
        offset = fixed + 10U + dataLength;
    }
    return addressRecord;
}

std::vector<WireGuardIpAddress> windowsTunnelProbeDnsProofResolvers(
    const std::span<const WireGuardIpAddress> configuredServers,
    const std::span<const WindowsTunnelProbeLocalPrefix> tunnelPrefixes)
{
    const auto value = [](const WireGuardIpAddress& address) {
        return (static_cast<std::uint32_t>(address.bytes[0]) << 24U) |
            (static_cast<std::uint32_t>(address.bytes[1]) << 16U) |
            (static_cast<std::uint32_t>(address.bytes[2]) << 8U) | address.bytes[3];
    };
    const auto within = [](const std::uint32_t address, const std::uint32_t network,
                            const std::uint8_t length) {
        const std::uint32_t mask = length == 0U ? 0U : ~std::uint32_t{0U} << (32U - length);
        return (address & mask) == (network & mask);
    };
    const auto publicServer = [&](const WireGuardIpAddress& server) {
        if (server.family != WireGuardAddressFamily::Ipv4) {
            return false;
        }
        const std::uint32_t address = value(server);
        struct Range {
            std::uint32_t network;
            std::uint8_t length;
        };
        static constexpr Range NotPublic[] = {
            {0x00000000U, 8U},  // this network
            {0x0a000000U, 8U},  // private
            {0x64400000U, 10U}, // CGNAT
            {0x7f000000U, 8U},  // loopback
            {0xa9fe0000U, 16U}, // link-local
            {0xac100000U, 12U}, // private
            {0xc0000000U, 24U}, // IETF protocol assignments
            {0xc0a80000U, 16U}, // private
            {0xc6120000U, 15U}, // benchmarking
            {0xe0000000U, 3U},  // multicast and reserved
        };
        for (const Range& range : NotPublic) {
            if (within(address, range.network, range.length)) {
                return false;
            }
        }
        for (const auto& prefix : tunnelPrefixes) {
            if (prefix.address.family == WireGuardAddressFamily::Ipv4 &&
                prefix.prefixLength <= 32U &&
                within(address, value(prefix.address), prefix.prefixLength)) {
                return false;
            }
        }
        return true;
    };
    std::vector<WireGuardIpAddress> resolvers;
    const auto add = [&resolvers](const WireGuardIpAddress& server) {
        if (std::ranges::find(resolvers, server) == resolvers.end()) {
            resolvers.push_back(server);
        }
    };
    for (const auto& server : configuredServers) {
        if (publicServer(server)) {
            add(server);
        }
    }
    for (const std::uint8_t first : {std::uint8_t{1U}, std::uint8_t{8U}}) {
        WireGuardIpAddress fallback{.family = WireGuardAddressFamily::Ipv4};
        fallback.bytes[0] = first;
        fallback.bytes[1] = first;
        fallback.bytes[2] = first;
        fallback.bytes[3] = first;
        // Same predicate: a fallback inside the tunnel's own subnet proves nothing.
        if (publicServer(fallback)) {
            add(fallback);
        }
    }
    return resolvers;
}

std::chrono::seconds windowsTunnelProbeNextDelay(
    const bool healthySinceArmed,
    const std::chrono::seconds refreshInterval) noexcept
{
    return healthySinceArmed ? WindowsTunnelProbeOnlineInterval
        : (std::min)(WindowsTunnelProbeEstablishmentRetry, refreshInterval);
}

std::optional<std::uint32_t> windowsProbeAgeMilliseconds(
    const SteadyClock::time_point observedAt, const SteadyClock::time_point now) noexcept
{
    if (observedAt == SteadyClock::time_point{} || observedAt > now) return std::nullopt;
    const auto age = std::chrono::duration_cast<std::chrono::milliseconds>(now - observedAt);
    return static_cast<std::uint32_t>((std::min)(age.count(), static_cast<decltype(age.count())>(UINT32_MAX - 1U)));
}

SteadyClock::time_point windowsTunnelProbeNextStart(
    const SteadyClock::time_point cycleStarted, const bool healthySinceArmed,
    const std::chrono::seconds refreshInterval) noexcept
{
    return cycleStarted + windowsTunnelProbeNextDelay(healthySinceArmed, refreshInterval);
}

bool windowsTunnelProbeErrorIsHard(const std::uint32_t winHttpError) noexcept
{
    // Configuration errors only. ERROR_WINHTTP_SECURE_FAILURE (TLS,
    // certificate or revocation trouble) is deliberately soft.
    return winHttpError == ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED ||
        winHttpError == ERROR_WINHTTP_INVALID_URL ||
        winHttpError == ERROR_INVALID_PARAMETER;
}

bool isWindowsLoopbackAddress(const WireGuardIpAddress& address) noexcept
{
    const auto& bytes = address.bytes;
    if (address.family == WireGuardAddressFamily::Ipv4) {
        return bytes[0] == 127U;
    }
    if (address.family != WireGuardAddressFamily::Ipv6) {
        return false;
    }
    // ::1, and IPv4-mapped 127.0.0.0/8 (::ffff:127.x.y.z).
    const bool zeroPrefix = std::all_of(
        bytes.begin(), bytes.begin() + 10, [](const std::uint8_t value) {
            return value == 0U;
        });
    if (zeroPrefix && bytes[10] == 0xffU && bytes[11] == 0xffU) {
        return bytes[12] == 127U;
    }
    return zeroPrefix && bytes[10] == 0U && bytes[11] == 0U &&
        bytes[12] == 0U && bytes[13] == 0U && bytes[14] == 0U && bytes[15] == 1U;
}

bool isValidWindowsTunnelProbeEndpoint(
    const WindowsTunnelProbeEndpoint& endpoint) noexcept
{
    return canonicalHostname(endpoint.host) &&
        canonicalPath(endpoint.path) &&
        lowerToken(
            endpoint.faultDomain,
            1U,
            MaximumTunnelProbeFaultDomainBytes,
            "._/-");
}

bool isValidWindowsTunnelHealthProbeConfiguration(
    const WindowsTunnelHealthProbeConfiguration&
        configuration) noexcept
{
    return std::ranges::all_of(
               configuration.endpoints,
               isValidWindowsTunnelProbeEndpoint) &&
        configuration.endpoints[0].host !=
            configuration.endpoints[1].host &&
        configuration.endpoints[0].faultDomain !=
            configuration.endpoints[1].faultDomain &&
        configuration.endpointTimeout >=
            std::chrono::milliseconds(250) &&
        configuration.endpointTimeout <=
            std::chrono::seconds(5) &&
        configuration.refreshInterval >=
            std::chrono::seconds(1) &&
        configuration.refreshInterval <=
            std::chrono::minutes(5) &&
        configuration.staleAfter >=
            configuration.refreshInterval * 2 &&
        configuration.staleAfter <=
            std::chrono::minutes(15);
}

bool isValidWindowsTunnelHealthProbeRequest(
    const WindowsTunnelHealthProbeRequest& request) noexcept
{
    return validSelection(request.selection) &&
        request.interfaceLuid != 0U &&
        lowerToken(
            request.expectedExitRegion,
            2U,
            MaximumExitRegionBytes,
            "-") &&
        isKnownAgentHealthProbePolicy(
            static_cast<std::uint8_t>(request.policy));
}

WindowsSystemTunnelProbeNativeApi::WindowsSystemTunnelProbeNativeApi(WindowsTunnelProbeInversePolicy inverse)
    : inverse_(std::move(inverse))
{
}

WindowsTunnelProbeEndpointObservation
WindowsSystemTunnelProbeNativeApi::probeEndpoint(
    const std::uint64_t interfaceLuid,
    const WindowsTunnelProbeEndpoint& endpoint,
    const std::string& expectedExitRegion,
    const AgentHealthProbePolicy policy,
    const std::chrono::milliseconds timeout) noexcept
{
    return probeEndpointBounded(interfaceLuid, endpoint, expectedExitRegion, policy, timeout, {});
}

WindowsTunnelProbeEndpointObservation
WindowsSystemTunnelProbeNativeApi::probeEndpointBounded(
    const std::uint64_t interfaceLuid, const WindowsTunnelProbeEndpoint& endpoint,
    const std::string& expectedExitRegion, const AgentHealthProbePolicy policy,
    const std::chrono::milliseconds timeout, const std::stop_token stop) noexcept
{
    try {
        const auto deadline = SteadyClock::now() + timeout;
        if (stop.stop_requested()) return {};
        if (inverse_.active && inverse_.active()) {
            const auto dns = inverse_.dnsServers ? inverse_.dnsServers(interfaceLuid) : std::nullopt;
            // An incomplete inverse binding must never fall back to interface
            // DNS, process DNS or an unrestricted WinHTTP connection.
            if (!dns || dns->empty() || !inverse_.ensureRoutes) return {};
            const auto remaining = remainingProbeBudget(deadline);
            if (remaining < std::chrono::milliseconds(250)) return {};
            return probeInterfaceEndpointBounded(interfaceLuid, endpoint, expectedExitRegion,
                policy, *dns, remaining, stop, true);
        }
        if (inverse_.routingRulesUpstreams) {
            if (const auto dns = inverse_.routingRulesUpstreams(interfaceLuid)) {
                const auto remaining = remainingProbeBudget(deadline);
                if (remaining < std::chrono::milliseconds(250)) return {};
                return probeInterfaceEndpointBounded(interfaceLuid, endpoint, expectedExitRegion,
                    policy, *dns, remaining, stop, false);
            }
        }
        // The region is still carried and still validated as a token even
        // when the policy does not assert it, so a malformed profile stays
        // a hard failure rather than silently degrading to a weaker probe.
        if (interfaceLuid == 0U ||
            !isValidWindowsTunnelProbeEndpoint(endpoint) ||
            !isKnownAgentHealthProbePolicy(
                static_cast<std::uint8_t>(policy)) ||
            !lowerToken(
                expectedExitRegion,
                2U,
                MaximumExitRegionBytes,
                "-") ||
            timeout < std::chrono::milliseconds(250) ||
            timeout > std::chrono::seconds(5)) {
            return {.hardFailure = true};
        }
        NET_LUID luid{};
        luid.Value = interfaceLuid;
        NET_IFINDEX interfaceIndex =
            NET_IFINDEX_UNSPECIFIED;
        if (ConvertInterfaceLuidToIndex(
                &luid, &interfaceIndex) != NO_ERROR ||
            interfaceIndex == NET_IFINDEX_UNSPECIFIED) {
            return {.hardFailure = true};
        }
        const std::wstring host = widenAscii(endpoint.host);
        const std::wstring path = widenAscii(endpoint.path);
        if (host.empty() || path.empty()) {
            return {.hardFailure = true};
        }
        WindowsTunnelProbeEndpointDetail detail;
        const auto families = carriedFamilies(interfaceLuid);
        auto addresses = resolveOnInterface(
            host, interfaceIndex, families, windowsTunnelProbeDnsBudget(remainingProbeBudget(deadline)), detail, stop,
            [&](const auto& address) {
                const auto route = originRoute(address);
                if (windowsTunnelProbeOriginRouteStable(route, route, interfaceLuid)) return true;
                if (route.interfaceLuid != 0U && route.interfaceLuid != interfaceLuid && route.foreignVpn &&
                    detail.skippedForeignRoutes != 255U) ++detail.skippedForeignRoutes;
                return false;
            });
        if (addresses.empty()) {
            return {.dnsHealthy = detail.skippedForeignRoutes != 0U, .detail = detail,
                .inconclusive = detail.skippedForeignRoutes != 0U};
        }
        // Do not let a family/address with no current route through this
        // tunnel cause WinHTTP to choose an underlay IPv6 path.
        auto selected = selectWindowsTunnelProbeOrigins(addresses, interfaceLuid, [](const auto& address) { return originRoute(address); });
        detail.skippedForeignRoutes = static_cast<std::uint8_t>((std::min)(255U,
            static_cast<unsigned>(detail.skippedForeignRoutes) + selected.skippedForeignRoutes));
        addresses = std::move(selected.addresses);
        if (addresses.empty()) return {.dnsHealthy = true, .detail = detail,
            .inconclusive = detail.skippedForeignRoutes != 0U};
        const auto https = probeHttps(
            host,
            path,
            expectedExitRegion,
            policy,
            interfaceLuid,
            addresses,
            deadline, stop);
        // A local proxy made HTTPS inconclusive: prove egress another way.
        detail.httpsAttempted = true;
        detail.httpsError = https.error;
        detail.httpsSecureFailureFlags = https.secureFailureFlags;
        detail.httpsNativeTlsError = https.nativeTlsError;
        detail.httpStatus = https.httpStatus;
        detail.binding = https.binding;
        detail.exitRegion = https.exitRegion;
        return {
            .dnsHealthy = true,
            .httpsHealthy = !stop.stop_requested() && SteadyClock::now() < deadline &&
                windowsTunnelProbeEgressHealthy(https, false),
            .hardFailure = https.hardFailure,
            .detail = detail,
        };
    } catch (...) {
        return {.hardFailure = true};
    }
}

WindowsTunnelProbeEndpointObservation
WindowsSystemTunnelProbeNativeApi::probeStandbyEndpointBounded(
    const std::uint64_t interfaceLuid, const WindowsTunnelProbeEndpoint& endpoint,
    const std::string& expectedExitRegion, const AgentHealthProbePolicy policy,
    const std::span<const WireGuardIpAddress> dnsServers,
    const std::chrono::milliseconds timeout, const std::stop_token stop) noexcept
{
    try {
        if (stop.stop_requested()) return {};
        if (inverse_.active && inverse_.active()) {
            const auto approved = inverse_.dnsServers ? inverse_.dnsServers(interfaceLuid) : std::nullopt;
            // The prepared inverse slot must still own this exact LUID and
            // the DNS attested by its admitted typed configuration. A missing
            // binding cannot query through a reused interface or active slot.
            if (!approved || approved->empty() || !std::ranges::equal(*approved, dnsServers) ||
                !inverse_.ensureRoutes) return {};
            return probeInterfaceEndpointBounded(interfaceLuid, endpoint, expectedExitRegion,
                policy, *approved, timeout, stop, true, true);
        }
        return probeInterfaceEndpointBounded(interfaceLuid, endpoint, expectedExitRegion,
            policy, dnsServers, timeout, stop, false, true);
    } catch (...) { return {.hardFailure = true}; }
}

WindowsTunnelProbeEndpointObservation
WindowsSystemTunnelProbeNativeApi::probeInterfaceEndpointBounded(
    const std::uint64_t interfaceLuid, const WindowsTunnelProbeEndpoint& endpoint,
    const std::string& expectedExitRegion, const AgentHealthProbePolicy policy,
    const std::span<const WireGuardIpAddress> dnsServers,
    const std::chrono::milliseconds timeout, const std::stop_token stop, const bool inverse,
    const bool standby) noexcept
{
    try {
        if (interfaceLuid == 0U || !isValidWindowsTunnelProbeEndpoint(endpoint) ||
            dnsServers.empty() || dnsServers.size() > MaximumWireGuardDnsServers ||
            !isKnownAgentHealthProbePolicy(static_cast<std::uint8_t>(policy)) ||
            !lowerToken(expectedExitRegion, 2U, MaximumExitRegionBytes, "-") ||
            timeout < std::chrono::milliseconds(250) || timeout > std::chrono::seconds(5))
            return {.hardFailure = true};
        if (stop.stop_requested()) return {};
        const auto deadline = SteadyClock::now() + timeout;
        NET_LUID luid{}; luid.Value = interfaceLuid;
        NET_IFINDEX index = 0U;
        if (ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR || index == 0U) return {.hardFailure = true};
        WindowsTunnelProbeEndpointDetail detail;
        auto families = carriedFamilies(interfaceLuid, inverse);
        // Managed userspace slots assign IPv6 even when the entry has only
        // attested IPv4 egress. Prefer the present IPv4 path for connectivity
        // proof; an IPv6-only tunnel still proves its IPv6 path explicitly.
        if (inverse && families.ipv4) families.ipv6 = false;
        const auto dnsApi = makeWindowsOperatorEgressProbeNativeApi();
        auto network = dnsApi ? dnsApi->boundNetwork(interfaceLuid, dnsServers) : std::nullopt;
        if (!network || network->interfaceLuid != interfaceLuid || network->interfaceIndex != index) {
            detail.dnsIpv4Status = detail.dnsIpv6Status = ERROR_NOT_READY;
            return {.detail = detail};
        }
        // The raw resolver must keep waiting if an unsupported AAAA answer
        // arrives before the IPv4 family this dormant interface can carry.
        std::erase_if(network->preferredLocalAddresses, [&](const auto& source) {
            const bool ipv6 = source.find(':') != std::string::npos;
            return ipv6 ? !families.ipv6 : !families.ipv4;
        });
        if (network->preferredLocalAddresses.empty()) {
            detail.dnsIpv4Status = detail.dnsIpv6Status = ERROR_NETWORK_UNREACHABLE;
            return {.detail = detail};
        }
        const bool allowUdpProof = standby && !agentHealthProbePolicyAssertsExitRegion(policy);
        const auto httpsDeadline = allowUdpProof
            ? deadline - (std::min)(std::chrono::milliseconds(700), timeout / 3)
            : deadline;
        const WindowsDiagnosticBudget dnsBudget{deadline,
            SteadyClock::now() + windowsTunnelProbeDnsBudget(remainingProbeBudget(httpsDeadline)), stop};
        const auto resolved = dnsApi->resolveBound(*network, endpoint.host, dnsBudget);
        detail.dnsIpv4Status = families.ipv4 ? ERROR_HOST_UNREACHABLE : ERROR_NOT_SUPPORTED;
        detail.dnsIpv6Status = families.ipv6 ? ERROR_HOST_UNREACHABLE : ERROR_NOT_SUPPORTED;
        std::vector<WireGuardIpAddress> addresses;
        for (const auto& text : resolved) {
            WireGuardIpAddress address;
            if (families.ipv4 && InetPtonA(AF_INET, text.c_str(), address.bytes.data()) == 1)
                address.family = WireGuardAddressFamily::Ipv4;
            else if (families.ipv6 && InetPtonA(AF_INET6, text.c_str(), address.bytes.data()) == 1)
                address.family = WireGuardAddressFamily::Ipv6;
            else continue;
            if (usableAddress(address) && std::ranges::find(addresses, address) == addresses.end())
                addresses.push_back(address);
        }
        if (inverse && (!inverse_.ensureRoutes || addresses.empty() ||
                !inverse_.ensureRoutes(interfaceLuid, endpoint.host, addresses))) return {.detail = detail};
        const bool ordinaryActive = !standby && !inverse;
        if (ordinaryActive && inverse_.routingRulesTunnelTarget && !addresses.empty()) {
            std::erase_if(addresses, [&](const auto& address) {
                return !inverse_.routingRulesTunnelTarget(endpoint.host, address);
            });
            if (addresses.empty()) return {.dnsHealthy = true, .detail = detail, .inconclusive = true};
        }
        // The inverse owner installs only approved probe-origin host routes.
        // A standby verifies its explicit source/interface route because the
        // same address's lower-metric active route intentionally wins normally.
        std::erase_if(addresses, [&](const auto& address) {
            const auto route = originRoute(address, standby ? interfaceLuid : 0U);
            return !windowsTunnelProbeOriginRouteStable(route, route, interfaceLuid);
        });
        detail.dnsAddresses = static_cast<std::uint8_t>(addresses.size());
        if (addresses.empty() && !allowUdpProof) return {.detail = detail};
        for (const auto& address : addresses) {
            if (address.family == WireGuardAddressFamily::Ipv4) detail.dnsIpv4Status = ERROR_SUCCESS;
            else detail.dnsIpv6Status = ERROR_SUCCESS;
        }
        const auto before = standby ? WindowsTunnelProbeOriginRoute{} : originRoute(addresses.front());
        CompatibilityPlatform platform(interfaceLuid, standby);
        WindowsTunnelProbeHttpsVerdict https;
        if (!addresses.empty()) {
            detail.httpsAttempted = true;
            https = ordinaryActive
                ? probeHttps(widenAscii(endpoint.host), widenAscii(endpoint.path), expectedExitRegion, policy,
                    interfaceLuid, addresses, httpsDeadline, stop)
                : requestWindowsTunnelProbeCompatibilityHttps(ERROR_WINHTTP_INVALID_OPTION,
                    platform, interfaceLuid, index, endpoint, expectedExitRegion, addresses.front(), httpsDeadline, stop);
        }
        detail.httpsError = https.error;
        detail.httpsSecureFailureFlags = https.secureFailureFlags;
        detail.httpsNativeTlsError = https.nativeTlsError;
        detail.tlsIntercepted = https.intercepted;
        detail.httpStatus = https.httpStatus; detail.binding = https.binding; detail.exitRegion = https.exitRegion;
        // A dormant interface's constrained route cannot attest a local TLS
        // scanner's onward path. Active inverse additionally requires its
        // unrestricted owned host route to remain identical around HTTPS.
        const bool exact = ordinaryActive ? windowsTunnelProbeEgressHealthy(https, false) :
            https.binding == static_cast<std::uint8_t>(
            static_cast<std::uint8_t>(WindowsTunnelProbeBinding::Bound) + 1U) ||
            (inverse && !standby && https.binding == static_cast<std::uint8_t>(
                static_cast<std::uint8_t>(WindowsTunnelProbeBinding::BoundViaLocalProxy) + 1U) &&
                windowsTunnelProbeOriginRouteStable(before, originRoute(addresses.front()), interfaceLuid));
        const bool httpsHealthy = exact && https.healthy && !stop.stop_requested() && SteadyClock::now() < httpsDeadline;
        auto proofKind = httpsHealthy ? EgressProofKind::Https : EgressProofKind::None;
        if (allowUdpProof && !httpsHealthy && !https.hardFailure && (https.httpStatus == 0U || https.httpStatus == 204U) &&
            !stop.stop_requested() && SteadyClock::now() < deadline) {
            // A proxy can abort before Schannel exposes its certificate. In
            // that case the TLS outcome stays unknown, but a separate bound
            // UDP transaction can still establish internet reachability.
            WindowsDiagnosticNativeOperations operations(makeWindowsDiagnosticSystemNativePlatform(),
                std::make_shared<WindowsDiagnosticSystemSteadyClock>());
            const auto proof = operations.proveStandbyUdpEgress(*network, {deadline, deadline, stop});
            detail.udpProofResult = proof.reason;
            if (proof.outcome == WindowsDiagnosticNativeOutcome::Passed &&
                proof.evidence == WindowsDiagnosticNativeEvidence::BoundEgress)
                proofKind = EgressProofKind::BoundUdpDns;
        }
        return {.dnsHealthy = !addresses.empty() || proofKind == EgressProofKind::BoundUdpDns,
            .httpsHealthy = httpsHealthy, .hardFailure = https.hardFailure, .detail = detail,
            .actualExitRegion = httpsHealthy ? https.actualExitRegion : std::string{}, .proofKind = proofKind};
    } catch (...) { return {.hardFailure = true}; }
}

WindowsOperatorEgressObservation WindowsSystemTunnelProbeNativeApi::probeOperatorEgress(
    const WindowsTunnelHealthProbeRequest& request, const SteadyClock::time_point deadline,
    const std::stop_token stop) noexcept
{
    try {
        if (!request.operatorEgressProbe) return {};
        if (inverse_.active && inverse_.active()) {
            const auto dns = inverse_.dnsServers ? inverse_.dnsServers(request.interfaceLuid) : std::nullopt;
            if (!dns || dns->empty() || !inverse_.ensureOperatorRoutes) return {};
            return probeWindowsOperatorEgressBound(*request.operatorEgressProbe, request.interfaceLuid,
                *dns, deadline, stop, [this, approvedOrigin = *request.operatorEgressProbe](
                    const std::uint64_t luid, const std::string_view,
                    const std::span<const std::string> targets) {
                    std::vector<WireGuardIpAddress> addresses;
                    for (const auto& text : targets) {
                        WireGuardIpAddress address;
                        if (InetPtonA(AF_INET, text.c_str(), address.bytes.data()) == 1)
                            address.family = WireGuardAddressFamily::Ipv4;
                        else if (InetPtonA(AF_INET6, text.c_str(), address.bytes.data()) == 1)
                            address.family = WireGuardAddressFamily::Ipv6;
                        else return false;
                        if (!usableAddress(address)) return false;
                        addresses.push_back(address);
                    }
                    return !addresses.empty() && inverse_.ensureOperatorRoutes(luid, approvedOrigin, addresses);
                });
        }
        if (inverse_.routingRulesUpstreams) {
            if (const auto dns = inverse_.routingRulesUpstreams(request.interfaceLuid))
                return probeWindowsOperatorEgressBound(*request.operatorEgressProbe, request.interfaceLuid,
                    *dns, deadline, stop);
        }
        return probeWindowsOperatorEgressBound(*request.operatorEgressProbe, request.interfaceLuid,
            request.dnsServers, deadline, stop);
    } catch (...) { return {}; }
}

struct WindowsTunnelHealthProbe::State {
    struct CountryState {
        std::mutex mutex;
        WindowsOperatorEgressObservation observation;
        std::chrono::steady_clock::time_point started{};
        bool completed{false};
    };
    State(
        WindowsTunnelHealthProbeConfiguration value,
        std::shared_ptr<IWindowsTunnelProbeNativeApi> api)
        : configuration(std::move(value)),
          nativeApi(std::move(api)),
          worker([this](const std::stop_token token) {
              run(token);
          })
    {
    }

    ~State()
    {
        {
            // Keep stop publication ordered with the idle wait predicate;
            // otherwise its only notification can precede waiter admission.
            std::scoped_lock lock(mutex);
            worker.request_stop();
        }
        cancellation.request_stop();
        condition.notify_all();
    }

    void run(const std::stop_token token)
    {
        matchWindowsTunnelProbeThreadToEngines();
        std::unique_lock lock(mutex);
        while (!token.stop_requested()) {
            condition.wait(lock, [this, token] {
                return token.stop_requested() ||
                    request.has_value();
            });
            if (token.stop_requested()) {
                return;
            }
            const WindowsTunnelHealthProbeRequest
                currentRequest = *request;
            refreshRequested = false;
            cycleRunning = true;
            const std::uint64_t currentGeneration =
                generation;
            const auto operationStop = cancellation.get_token();
            if (currentGeneration != healthyGeneration) {
                healthySinceArmed = false;
                healthyGeneration = currentGeneration;
                failureStreak.reset();
            }
            try {
                if (currentRequest.operatorEgressProbe && !currentRequest.interfaceBoundStandby &&
                    (!countryState || SteadyClock::now() - countryState->started >= WindowsOperatorProbeRefreshInterval)) {
                    auto next = std::make_shared<CountryState>();
                    next->started = SteadyClock::now();
                    previousCountryState = countryState;
                    countryState = next;
                    std::thread([next, api = nativeApi, currentRequest, operationStop] {
                        auto observed = api->probeOperatorEgress(currentRequest,
                            next->started + WindowsTunnelProbeCycleTimeout, operationStop);
                        std::scoped_lock countryLock(next->mutex);
                        next->observation = std::move(observed);
                        next->completed = true;
                    }).detach();
                }
            } catch (...) {
                // Optional telemetry cannot terminate the VPN worker or delay
                // an independent connectivity proof under resource pressure.
                countryState.reset();
                previousCountryState.reset();
            }
            lock.unlock();

            WindowsTunnelHealthProbeSnapshot observed{
                .ready = true,
            };
            if (currentGeneration != loggedGeneration) {
                loggedGeneration = currentGeneration;
                logged = {};
            }
            const auto cycleStarted = SteadyClock::now();
            const auto cycleBudget = currentRequest.interfaceBoundStandby ? WindowsStandbyProbeBudget :
                currentRequest.fastOutageDetection ? WindowsTunnelProbeActiveBudget : WindowsTunnelProbeCycleTimeout;
            const auto cycleDeadline = cycleStarted + cycleBudget;
            auto lateWakes = SteadyClock::duration::zero();
            struct Cycle {
                std::mutex mutex;
                std::condition_variable condition;
                std::stop_source cancellation;
                std::array<std::optional<WindowsTunnelProbeEndpointObservation>, WindowsTunnelProbeEndpointCount> results;
                std::size_t completed{0U};
                EgressProofKind proofKind{EgressProofKind::None};
            };
            const auto cycle = std::make_shared<Cycle>();
            std::stop_callback cancelled(operationStop, [cycle] {
                cycle->cancellation.request_stop();
                cycle->condition.notify_all();
            });
            try {
                for (std::size_t index = 0U; index < configuration.endpoints.size(); ++index) {
                    const auto endpoint = configuration.endpoints[index];
                    const auto budget = currentRequest.interfaceBoundStandby || currentRequest.requireTcpEgress || currentRequest.fastOutageDetection
                        ? cycleBudget : (std::min)(configuration.endpointTimeout,
                            (std::min)(cycleBudget, std::chrono::duration_cast<std::chrono::milliseconds>(MaximumProbeEndpointBudget)));
                    // Every I/O owner retains its API, request, buffers and
                    // cancellation state. Publishing a winner never joins a
                    // slow losing origin or touches a later generation.
                    std::thread([cycle, api = nativeApi, currentRequest, endpoint, index, budget, cycleDeadline] {
                        auto result = currentRequest.interfaceBoundStandby
                            ? api->probeStandbyEndpointBounded(currentRequest.interfaceLuid, endpoint,
                                currentRequest.expectedExitRegion, currentRequest.policy, currentRequest.dnsServers,
                                budget, cycle->cancellation.get_token())
                            : api->probeEndpointBounded(currentRequest.interfaceLuid, endpoint,
                                currentRequest.expectedExitRegion, currentRequest.policy, budget,
                                cycle->cancellation.get_token());
                        if (result.detail.binding == static_cast<std::uint8_t>(
                                static_cast<std::uint8_t>(WindowsTunnelProbeBinding::ViaLocalProxy) + 1U))
                            result.httpsHealthy = false;
                        std::scoped_lock cycleLock(cycle->mutex);
                        const bool usable = SteadyClock::now() < cycleDeadline && result.dnsHealthy &&
                            !result.hardFailure && !result.inconclusive;
                        if (!usable) result.httpsHealthy = false;
                        const bool udp = usable && currentRequest.interfaceBoundStandby &&
                            !agentHealthProbePolicyAssertsExitRegion(currentRequest.policy) &&
                            result.proofKind == EgressProofKind::BoundUdpDns;
                        result.proofKind = result.httpsHealthy ? EgressProofKind::Https
                            : udp ? EgressProofKind::BoundUdpDns : EgressProofKind::None;
                        if (cycle->proofKind == EgressProofKind::None || result.proofKind == EgressProofKind::Https)
                            cycle->proofKind = result.proofKind;
                        cycle->results[index] = result;
                        ++cycle->completed;
                        cycle->condition.notify_all();
                    }).detach();
                }
                std::unique_lock cycleLock(cycle->mutex);
                const auto finished = [&] {
                    return operationStop.stop_requested() || cycle->proofKind != EgressProofKind::None ||
                        cycle->completed == configuration.endpoints.size();
                };
                while (!finished()) {
                    const auto now = SteadyClock::now();
                    if (now >= cycleDeadline) break;
                    const auto due = (std::min)(cycleDeadline, now + WindowsTunnelProbeWakeSample);
                    if (cycle->condition.wait_until(cycleLock, due) == std::cv_status::timeout)
                        lateWakes += windowsTunnelProbeLateWake(due, SteadyClock::now());
                }
                cycle->cancellation.request_stop();
                bool skipped = false;
                bool applicable = false;
                for (std::size_t index = 0U; index < cycle->results.size(); ++index) {
                    if (!cycle->results[index]) continue;
                    const auto& result = *cycle->results[index];
                    if (!logged[index] || !sameWindowsTunnelProbeOutcome(*logged[index], result)) {
                        logged[index] = result;
                        recordWindowsTunnelProbeObservation(index, result, currentRequest);
                    }
                    if (!result.httpsHealthy && !observed.lastProofError) {
                        const auto& detail = result.detail;
                        observed.lastProofError = detail.httpsNativeTlsError ? detail.httpsNativeTlsError :
                            detail.httpsError ? detail.httpsError :
                            detail.dnsIpv4Status && detail.dnsIpv4Status != ERROR_NOT_SUPPORTED ? detail.dnsIpv4Status :
                            detail.dnsIpv6Status != ERROR_NOT_SUPPORTED ? detail.dnsIpv6Status : 0U;
                    }
                    observed.dnsHealthy = observed.dnsHealthy || result.dnsHealthy;
                    observed.hardFailure = observed.hardFailure || result.hardFailure;
                    skipped = skipped || result.inconclusive;
                    applicable = applicable || !result.inconclusive;
                }
                observed.proofKind = cycle->proofKind;
                // UDP cannot override an explicit route escape or exit
                // mismatch already reported by another origin.
                if (observed.hardFailure && observed.proofKind == EgressProofKind::BoundUdpDns)
                    observed.proofKind = EgressProofKind::None;
                observed.egressHealthy = observed.proofKind != EgressProofKind::None;
                if (observed.egressHealthy) observed.lastProofError = 0U;
                else if (!observed.lastProofError) observed.lastProofError = cycle->completed == configuration.endpoints.size()
                    ? ERROR_GEN_FAILURE : ERROR_TIMEOUT;
                // An unrelated bad origin cannot invalidate another origin's
                // complete, strictly bound HTTPS proof.
                if (observed.egressHealthy) observed.hardFailure = false;
                observed.inconclusive = skipped && (currentRequest.fastOutageDetection || !applicable) &&
                    !observed.egressHealthy && !observed.hardFailure;
            } catch (...) {
                cycle->cancellation.request_stop();
                observed.hardFailure = true;
                observed.lastProofError = ERROR_UNHANDLED_EXCEPTION;
            }

            lock.lock();
            cycleRunning = false;
            if (request.has_value() &&
                generation == currentGeneration &&
                *request == currentRequest) {
                observed.sequence = snapshot.sequence + 1U;
                observed.consecutiveFailures = observed.inconclusive ||
                    (observed.dnsHealthy && observed.egressHealthy && !observed.hardFailure)
                    ? 0U : (std::min)(snapshot.consecutiveFailures + 1U, std::size_t{2U});
                observedAt = SteadyClock::now();
                if (observed.consecutiveFailures == 0U) failureStreak.reset();
                else {
                    const bool starved = windowsTunnelProbeStarved(lateWakes, observedAt - cycleStarted);
                    if (starved) recordWindowsTunnelProbeStarvation(currentRequest, lateWakes);
                    failureStreak.failed(observedAt, starved);
                }
                observed.sustainedFailure = failureStreak.sustained();
                snapshot = observed;
                if (observed.dnsHealthy && observed.egressHealthy && !observed.hardFailure) {
                    lastProofAt = observedAt;
                    lastProofKind = observed.proofKind;
                }
                condition.notify_all();
            }
            const bool healthy = observed.dnsHealthy && observed.egressHealthy && !observed.hardFailure;
            healthySinceArmed = healthySinceArmed || healthy;
            const auto activeInterval = healthy ? windowsTunnelProbeHealthyInterval(configuration.staleAfter)
                                                : WindowsTunnelProbeActiveInterval;
            condition.wait_until(
                lock,
                currentRequest.interfaceBoundStandby ? cycleStarted + WindowsStandbyProbeInterval :
                    currentRequest.fastOutageDetection ? cycleStarted + activeInterval :
                    windowsTunnelProbeNextStart(cycleStarted, healthySinceArmed, configuration.refreshInterval),
                [this, token, currentGeneration] {
                    return token.stop_requested() ||
                        generation != currentGeneration ||
                        !request.has_value() || refreshRequested;
                });
        }
    }

    std::shared_ptr<CountryState> countryState;
    std::shared_ptr<CountryState> previousCountryState;
    WindowsTunnelHealthProbeConfiguration configuration;
    std::shared_ptr<IWindowsTunnelProbeNativeApi> nativeApi;
    std::mutex mutex;
    std::condition_variable condition;
    std::optional<WindowsTunnelHealthProbeRequest> request;
    WindowsTunnelHealthProbeSnapshot snapshot;
    SteadyClock::time_point lastProofAt{};
    WindowsTunnelProbeFailureStreak failureStreak;
    EgressProofKind lastProofKind{EgressProofKind::None};
    bool refreshRequested{false};
    bool cycleRunning{false};
    SteadyClock::time_point observedAt{};
    std::uint64_t generation{0U};
    std::stop_source cancellation;
    // Whether the current generation has produced a healthy cycle yet
    // (worker thread only).
    std::uint64_t healthyGeneration{0U};
    bool healthySinceArmed{false};
    // The last outcome logged per endpoint in this generation (worker
    // thread only).
    std::uint64_t loggedGeneration{0U};
    std::array<std::optional<WindowsTunnelProbeEndpointObservation>,
        WindowsTunnelProbeEndpointCount> logged{};
    std::jthread worker;
};

WindowsTunnelHealthProbe::WindowsTunnelHealthProbe(
    WindowsTunnelHealthProbeConfiguration configuration,
    std::shared_ptr<IWindowsTunnelProbeNativeApi>
        nativeApi)
{
    if (!isValidWindowsTunnelHealthProbeConfiguration(
            configuration) ||
        !nativeApi) {
        throw std::invalid_argument(
            "invalid tunnel health probe dependencies");
    }
    state_ = std::make_unique<State>(
        std::move(configuration),
        std::move(nativeApi));
}

WindowsTunnelHealthProbe::~WindowsTunnelHealthProbe() =
    default;

bool WindowsTunnelHealthProbe::arm(
    const WindowsTunnelHealthProbeRequest& request)
{
    if (!isValidWindowsTunnelHealthProbeRequest(request)) {
        return false;
    }
    try {
        std::scoped_lock lock(state_->mutex);
        if (state_->request.has_value() &&
            *state_->request == request) {
            return true;
        }
        state_->request = request;
        state_->cancellation.request_stop();
        state_->cancellation = std::stop_source{};
        state_->snapshot = {};
        state_->observedAt = {};
        state_->lastProofAt = {};
        state_->lastProofKind = EgressProofKind::None;
        state_->countryState.reset();
        state_->previousCountryState.reset();
        ++state_->generation;
        state_->condition.notify_all();
        return true;
    } catch (...) {
        return false;
    }
}

void WindowsTunnelHealthProbe::refresh(const WindowsTunnelHealthProbeRequest& request) noexcept
{
    const std::scoped_lock lock(state_->mutex);
    if (state_->request == request && !state_->cycleRunning) {
        state_->refreshRequested = true;
        state_->condition.notify_all();
    }
}

bool WindowsTunnelHealthProbe::validatePolicyChange(const WindowsTunnelHealthProbeRequest& request)
{
    // Discard the in-flight pre-change cycle and reuse the same bounded
    // two-origin worker as normal health, while session decisions are locked.
    stop();
    if (!arm(request)) return false;
    std::unique_lock lock(state_->mutex);
    const auto generation = state_->generation;
    if (!state_->condition.wait_for(lock, WindowsTunnelProbeActiveBudget + std::chrono::milliseconds(500), [&] {
            return state_->generation != generation || state_->snapshot.sequence != 0U;
        }) || state_->generation != generation) return false;
    const auto& proof = state_->snapshot;
    return proof.dnsHealthy && proof.egressHealthy && !proof.hardFailure && !proof.inconclusive;
}

void WindowsTunnelHealthProbe::stop() noexcept
{
    try {
        std::scoped_lock lock(state_->mutex);
        state_->request.reset();
        state_->cancellation.request_stop();
        state_->snapshot = {};
        state_->observedAt = {};
        state_->lastProofAt = {};
        state_->lastProofKind = EgressProofKind::None;
        state_->countryState.reset();
        state_->previousCountryState.reset();
        ++state_->generation;
        state_->condition.notify_all();
    } catch (...) {
    }
}

WindowsTunnelHealthProbeSnapshot
WindowsTunnelHealthProbe::sample(
    const WindowsTunnelHealthProbeRequest& request) noexcept
{
    try {
        if (!isValidWindowsTunnelHealthProbeRequest(request)) {
            return {.hardFailure = true};
        }
        std::scoped_lock lock(state_->mutex);
        if (!state_->request.has_value() ||
            *state_->request != request) {
            return {.hardFailure = true};
        }
        if (!state_->snapshot.ready) {
            return {};
        }
        const auto now = SteadyClock::now();
        const auto age = windowsProbeAgeMilliseconds(state_->lastProofAt, now);
        if (now - state_->observedAt > state_->configuration.staleAfter)
            return {.probeAgeMilliseconds = age, .lastProofError = state_->snapshot.lastProofError,
                .proofKind = state_->lastProofKind};
        auto result = state_->snapshot;
        result.probeAgeMilliseconds = age;
        result.proofKind = state_->lastProofKind;
        // Metadata never delays independent connectivity readiness. Only a
        // completed, same-request operator response can annotate a fresh proof.
        if (result.dnsHealthy && result.egressHealthy && !result.hardFailure) {
            for (const auto& country : {state_->countryState, state_->previousCountryState}) {
                if (!country) continue;
                std::scoped_lock countryLock(country->mutex);
                if (!country->completed) continue;
                const auto& value = country->observation;
                if (value.observedAt >= country->started && value.observedAt <= now &&
                    now - value.observedAt <= WindowsOperatorProbeFreshness &&
                    value.actualExitRegion.size() == 2U && std::ranges::all_of(value.actualExitRegion,
                        [](const char c) { return c >= 'a' && c <= 'z'; }))
                    result.actualExitRegion = value.actualExitRegion;
                break; // A completed unknown response clears older country evidence.
            }
        }
        return result;
    } catch (...) {
        return {.hardFailure = true};
    }
}

} // namespace devour::agent

#endif
