#include "agent/windows/WindowsWireGuardEndpointResolver.h"
#include "agent/windows/WindowsInterfaceLookup.h"
#include "agent/windows/WindowsInterfaceTable.h"

#ifdef _WIN32

#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <windns.h>
#include <netioapi.h>
#include <ws2ipdef.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <memory>
#include <ranges>
#include <stdexcept>
#include <string>
#include <utility>

namespace devour::agent {
namespace {

inline constexpr std::size_t MaximumDnsRecordsInspected = 64U;

[[nodiscard]] bool nonzeroGuid(
    const std::array<std::uint8_t, 16>& value) noexcept
{
    return std::ranges::any_of(
        value, [](const std::uint8_t byte) { return byte != 0U; });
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

[[nodiscard]] bool usableEndpointAddress(
    const WireGuardIpAddress& address) noexcept
{
    return isValidWireGuardEndpointAddress(address);
}

struct DnsQueryState {
    DnsQueryState(
        std::wstring queryName, const WORD type)
        : name(std::move(queryName)),
          event(CreateEventW(nullptr, TRUE, FALSE, nullptr))
    {
        request.Version = DNS_QUERY_REQUEST_VERSION1;
        request.QueryName = name.c_str();
        request.QueryType = type;
        request.QueryOptions = DNS_QUERY_BYPASS_CACHE |
                               DNS_QUERY_NO_HOSTS_FILE | DNS_QUERY_WIRE_ONLY |
                               DNS_QUERY_NO_MULTICAST | DNS_QUERY_TREAT_AS_FQDN;
        request.InterfaceIndex = 0U;
        result.Version = DNS_QUERY_RESULTS_VERSION1;
    }

    ~DnsQueryState()
    {
        if (result.pQueryRecords != nullptr) {
            DnsRecordListFree(result.pQueryRecords, DnsFreeRecordList);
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

using DnsQueryStatePointer = std::shared_ptr<DnsQueryState>;

void WINAPI dnsQueryCompleted(
    void* context, DNS_QUERY_RESULT*) noexcept
{
    std::unique_ptr<DnsQueryStatePointer> holder(
        static_cast<DnsQueryStatePointer*>(context));
    if (!holder || !*holder) {
        return;
    }
    (*holder)->completed.store(true, std::memory_order_release);
    SetEvent((*holder)->event);
}

[[nodiscard]] bool submitDnsQuery(
    const DnsQueryStatePointer& state) noexcept
{
    if (!state || state->event == nullptr) {
        return false;
    }
    auto holder = std::make_unique<DnsQueryStatePointer>(state);
    state->request.pQueryCompletionCallback = dnsQueryCompleted;
    state->request.pQueryContext = holder.get();
    const DNS_STATUS status =
        DnsQueryEx(&state->request, &state->result, &state->cancel);
    if (status == DNS_REQUEST_PENDING) {
        static_cast<void>(holder.release());
        return true;
    }
    state->result.QueryStatus = status;
    state->completed.store(true, std::memory_order_release);
    SetEvent(state->event);
    return true;
}

[[nodiscard]] std::optional<WireGuardIpAddress> recordAddress(
    const DNS_RECORDW& record) noexcept
{
    WireGuardIpAddress result;
    if (record.wType == DNS_TYPE_A) {
        result.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(result.bytes.data(),
                    &record.Data.A.IpAddress,
                    sizeof(record.Data.A.IpAddress));
    } else if (record.wType == DNS_TYPE_AAAA) {
        result.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(
            result.bytes.data(), record.Data.AAAA.Ip6Address.IP6Byte, 16U);
    } else {
        return std::nullopt;
    }
    return result;
}

[[nodiscard]] bool acceptedDnsStatus(
    const DNS_STATUS status) noexcept
{
    return status == ERROR_SUCCESS || status == DNS_INFO_NO_RECORDS;
}

class WindowsNativeEndpointDnsQueryApi final : public IWindowsEndpointDnsQueryApi {
public:
    ~WindowsNativeEndpointDnsQueryApi() override { cancelPending(); }

    bool start(const std::string_view hostname, const WireGuardAddressFamily family) noexcept override
    {
        try {
            const auto host = widenAscii(hostname);
            if (host.empty()) return false;
            auto& query = states_[index(family)];
            query = std::make_shared<DnsQueryState>(host,
                family == WireGuardAddressFamily::Ipv4 ? DNS_TYPE_A : DNS_TYPE_AAAA);
            submitted_[index(family)] = submitDnsQuery(query);
            return submitted_[index(family)];
        } catch (...) { return false; }
    }

    WindowsEndpointDnsQueryResult result(const WireGuardAddressFamily family) noexcept override
    {
        try {
            const auto& state = states_[index(family)];
            if (!submitted_[index(family)] || !state)
                return {.status = WindowsEndpointDnsQueryStatus::Failure};
            if (!state->completed.load(std::memory_order_acquire)) return {};
            if (!acceptedDnsStatus(state->result.QueryStatus))
                return {.status = WindowsEndpointDnsQueryStatus::Failure};
            WindowsEndpointDnsQueryResult answer{.status = WindowsEndpointDnsQueryStatus::Success};
            std::size_t inspected = 0U;
            for (const DNS_RECORDW* record = reinterpret_cast<const DNS_RECORDW*>(state->result.pQueryRecords);
                 record; record = reinterpret_cast<const DNS_RECORDW*>(record->pNext)) {
                if (++inspected > MaximumDnsRecordsInspected)
                    return {.status = WindowsEndpointDnsQueryStatus::Failure};
                const auto address = recordAddress(*record);
                if (!address || address->family != family || !usableEndpointAddress(*address)) continue;
                if (answer.addresses.size() == MaximumWindowsWireGuardEndpointAddresses ||
                    std::ranges::find(answer.addresses, *address) != answer.addresses.end())
                    return {.status = WindowsEndpointDnsQueryStatus::Failure};
                answer.addresses.push_back(*address);
            }
            return answer;
        } catch (...) { return {.status = WindowsEndpointDnsQueryStatus::Failure}; }
    }

    bool waitForAny(const std::span<const WireGuardAddressFamily> pending,
        const std::chrono::milliseconds timeout) noexcept override
    {
        std::array<HANDLE, 2U> events{};
        if (pending.empty() || pending.size() > events.size()) return false;
        for (std::size_t i = 0U; i < pending.size(); ++i) {
            const auto& state = states_[index(pending[i])];
            if (!state || !submitted_[index(pending[i])]) return false;
            events[i] = state->event;
        }
        const auto duration = std::clamp<std::int64_t>(timeout.count(), 1,
            (std::numeric_limits<DWORD>::max)());
        const DWORD wait = WaitForMultipleObjects(static_cast<DWORD>(pending.size()),
            events.data(), FALSE, static_cast<DWORD>(duration));
        return wait < WAIT_OBJECT_0 + static_cast<DWORD>(pending.size());
    }

    std::chrono::steady_clock::time_point now() const noexcept override
    { return std::chrono::steady_clock::now(); }

    void cancelPending() noexcept override
    {
        for (std::size_t i = 0U; i < states_.size(); ++i) {
            if (submitted_[i] && states_[i] && !states_[i]->completed.load(std::memory_order_acquire)) {
                (void)DnsCancelQuery(&states_[i]->cancel);
                submitted_[i] = false;
            }
        }
    }

private:
    static std::size_t index(const WireGuardAddressFamily family) noexcept
    { return family == WireGuardAddressFamily::Ipv4 ? 0U : 1U; }
    std::array<DnsQueryStatePointer, 2U> states_{};
    std::array<bool, 2U> submitted_{};
};

[[nodiscard]] SOCKADDR_INET socketAddress(
    const WireGuardIpAddress& address) noexcept
{
    SOCKADDR_INET result{};
    if (address.family == WireGuardAddressFamily::Ipv4) {
        result.Ipv4.sin_family = AF_INET;
        std::memcpy(&result.Ipv4.sin_addr,
                    address.bytes.data(),
                    sizeof(result.Ipv4.sin_addr));
    } else {
        result.Ipv6.sin6_family = AF_INET6;
        std::memcpy(&result.Ipv6.sin6_addr,
                    address.bytes.data(),
                    sizeof(result.Ipv6.sin6_addr));
    }
    return result;
}

[[nodiscard]] bool hasInterfaceLuid(
    const std::span<const std::uint64_t> values,
    const std::uint64_t value) noexcept
{
    return std::ranges::find(values, value) != values.end();
}

[[nodiscard]] bool nonzeroSocketAddress(
    const SOCKADDR_INET& address,
    const WireGuardAddressFamily family) noexcept
{
    if (family == WireGuardAddressFamily::Ipv4) {
        return address.si_family == AF_INET &&
               address.Ipv4.sin_addr.S_un.S_addr != 0U;
    }
    if (address.si_family != AF_INET6) {
        return false;
    }
    return std::ranges::any_of(
        address.Ipv6.sin6_addr.u.Byte,
        [](const std::uint8_t value) { return value != 0U; });
}

} // namespace

std::optional<std::vector<WireGuardIpAddress>> resolveWindowsEndpointDns(
    IWindowsEndpointDnsQueryApi& api, const std::string_view hostname,
    const std::chrono::milliseconds timeout,
    const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress) noexcept
{
    struct CancelOnExit {
        IWindowsEndpointDnsQueryApi& api;
        ~CancelOnExit() { api.cancelPending(); }
    } cancel{api};
    try {
        if (!isCanonicalWireGuardEndpointHostname(hostname) ||
            timeout < std::chrono::milliseconds(250) || timeout > std::chrono::seconds(5))
            return std::nullopt;
        const auto deadline = api.now() + timeout;
        constexpr std::array families{WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6};
        std::array<bool, 2U> started{};
        for (std::size_t i = 0U; i < families.size(); ++i) started[i] = api.start(hostname, families[i]);
        bool waitFailed = false;
        for (;;) {
            std::vector<WireGuardIpAddress> addresses;
            std::vector<WireGuardAddressFamily> pending;
            bool successful = false;
            for (std::size_t i = 0U; i < families.size(); ++i) {
                if (!started[i]) continue;
                auto answer = api.result(families[i]);
                if (answer.status == WindowsEndpointDnsQueryStatus::Pending) {
                    pending.push_back(families[i]);
                    continue;
                }
                if (answer.status != WindowsEndpointDnsQueryStatus::Success ||
                    answer.addresses.size() > MaximumWindowsWireGuardEndpointAddresses ||
                    !std::ranges::all_of(answer.addresses, [&](const auto& address) {
                        return address.family == families[i] && usableEndpointAddress(address) &&
                            std::ranges::count(answer.addresses, address) == 1;
                    })) continue;
                successful = true;
                if (acceptsAddress) {
                    std::erase_if(answer.addresses,
                        [&](const auto& address) { return !acceptsAddress(address); });
                }
                const auto capacity = MaximumWindowsWireGuardEndpointAddresses - addresses.size();
                const auto count = (std::min)(capacity, answer.addresses.size());
                addresses.insert(addresses.end(), answer.addresses.begin(),
                    answer.addresses.begin() + static_cast<std::ptrdiff_t>(count));
            }
            // Read both completions before returning, but never wait for a
            // second family once a usable, accepted first answer has arrived.
            // In particular an unroutable AAAA answer must not cancel A.
            if (!addresses.empty()) return addresses;
            if (pending.empty()) return successful
                ? std::optional<std::vector<WireGuardIpAddress>>{std::move(addresses)} : std::nullopt;
            const auto now = api.now();
            if (waitFailed || now >= deadline) return std::nullopt;
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - now);
            // A failed/timed-out wait still receives one final completion
            // observation above, closing the completion-at-deadline race.
            waitFailed = !api.waitForAny(pending, remaining);
        }
    } catch (...) { return std::nullopt; }
}

bool isAvailableWindowsWireGuardEndpointInterface(
    const WindowsWireGuardEndpointInterface& candidate,
    const std::span<const std::uint64_t> excludedInterfaceLuids) noexcept
{
    return candidate.operational && candidate.interfaceLuid != 0U &&
           candidate.interfaceType != IF_TYPE_SOFTWARE_LOOPBACK &&
           !hasInterfaceLuid(excludedInterfaceLuids, candidate.interfaceLuid);
}

std::optional<WindowsWireGuardEndpointRoute>
IWindowsWireGuardEndpointResolutionApi::bestRouteExcluding(
    const WireGuardIpAddress& address,
    const std::span<const std::uint64_t> excludedInterfaceLuids) noexcept
{
    const auto route = bestRoute(address);
    if (!route.has_value() ||
        hasInterfaceLuid(excludedInterfaceLuids, route->interfaceLuid)) {
        return std::nullopt;
    }
    return route;
}

bool isValidWindowsWireGuardEndpointResolverConfiguration(
    const WindowsWireGuardEndpointResolverConfiguration& configuration) noexcept
{
    return !configuration.excludedAdapterGuids.empty() &&
           configuration.excludedAdapterGuids.size() <=
               MaximumWireGuardTunnelLegs &&
           std::ranges::all_of(configuration.excludedAdapterGuids, nonzeroGuid) &&
           std::ranges::all_of(
               configuration.excludedAdapterGuids,
               [&configuration](const std::array<std::uint8_t, 16>& guid) {
                   return std::ranges::count(
                              configuration.excludedAdapterGuids, guid) == 1;
               }) &&
           configuration.timeout >= std::chrono::milliseconds(250) &&
           configuration.timeout <= std::chrono::seconds(5);
}

WindowsWireGuardEndpointResolver::WindowsWireGuardEndpointResolver(
    WindowsWireGuardEndpointResolverConfiguration configuration,
    std::shared_ptr<IWindowsWireGuardEndpointResolutionApi> api)
    : configuration_(std::move(configuration)), api_(std::move(api))
{
    if (!isValidWindowsWireGuardEndpointResolverConfiguration(configuration_) ||
        !api_) {
        throw std::invalid_argument(
            "invalid Windows WireGuard endpoint resolver configuration");
    }
}

std::optional<WireGuardIpAddress> WindowsWireGuardEndpointResolver::resolve(
    const std::string_view hostname) noexcept
{
    try {
        if (!isCanonicalWireGuardEndpointHostname(hostname)) {
            return std::nullopt;
        }
        // Every slot has to answer. An unreliable lookup for any one of them
        // means we cannot prove a route avoids our own adapters, and the only
        // safe answer to that is no endpoint at all.
        std::vector<std::uint64_t> excludedInterfaces;
        excludedInterfaces.reserve(
            configuration_.excludedAdapterGuids.size());
        for (const auto& guid : configuration_.excludedAdapterGuids) {
            const auto excluded = api_->interfaceForGuid(guid);
            if (!excluded.reliable) {
                return std::nullopt;
            }
            if (excluded.interfaceLuid.has_value()) {
                excludedInterfaces.push_back(*excluded.interfaceLuid);
            }
        }
        auto addresses = api_->resolveFreshRoutable(hostname, configuration_.timeout,
            [&](const auto& address) {
                const auto route = api_->bestRouteExcluding(address, excludedInterfaces);
                return route && route->address == address && route->interfaceLuid != 0U &&
                    !hasInterfaceLuid(excludedInterfaces, route->interfaceLuid);
            });
        if (!addresses.has_value() || addresses->empty() ||
            addresses->size() > MaximumWindowsWireGuardEndpointAddresses) {
            return std::nullopt;
        }

        std::vector<WindowsWireGuardEndpointRoute> routes;
        routes.reserve(addresses->size());
        for (const auto& address : *addresses) {
            if (!usableEndpointAddress(address) ||
                std::ranges::count(*addresses, address) != 1) {
                return std::nullopt;
            }
            auto route =
                api_->bestRouteExcluding(address, excludedInterfaces);
            if (!route.has_value() || route->address != address ||
                route->interfaceLuid == 0U) {
                continue;
            }
            routes.push_back(*route);
        }
        if (routes.empty()) {
            return std::nullopt;
        }
        std::ranges::sort(
            routes,
            [](const WindowsWireGuardEndpointRoute& left,
               const WindowsWireGuardEndpointRoute& right) {
                if (left.effectiveMetric != right.effectiveMetric) {
                    return left.effectiveMetric < right.effectiveMetric;
                }
                if (left.address.family != right.address.family) {
                    return left.address.family < right.address.family;
                }
                return left.address.bytes < right.address.bytes;
            });
        return routes.front().address;
    } catch (...) {
        return std::nullopt;
    }
}

WindowsWireGuardInterfaceLookup WindowsSystemWireGuardEndpointResolutionApi::
    interfaceForGuid(
        const std::array<std::uint8_t, 16>& guid) noexcept
{
    const auto lookup = windowsLookupInterfaceGuid(guid);
    return {.reliable = lookup.reliable, .interfaceLuid = lookup.interfaceLuid};
}

std::optional<std::vector<WireGuardIpAddress>>
WindowsSystemWireGuardEndpointResolutionApi::resolveFresh(
    const std::string_view hostname,
    const std::chrono::milliseconds timeout) noexcept
{
    return resolveFreshRoutable(hostname, timeout, {});
}

std::optional<std::vector<WireGuardIpAddress>>
WindowsSystemWireGuardEndpointResolutionApi::resolveFreshRoutable(
    const std::string_view hostname, const std::chrono::milliseconds timeout,
    const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress) noexcept
{
    if (!isCanonicalWireGuardEndpointHostname(hostname) ||
        timeout < std::chrono::milliseconds(250) ||
        timeout > std::chrono::seconds(5)) {
        return std::nullopt;
    }
    WindowsNativeEndpointDnsQueryApi api;
    return resolveWindowsEndpointDns(api, hostname, timeout, acceptsAddress);
}

std::optional<WindowsWireGuardEndpointRoute>
WindowsSystemWireGuardEndpointResolutionApi::bestRoute(
    const WireGuardIpAddress& address) noexcept
{
    if (!usableEndpointAddress(address)) {
        return std::nullopt;
    }
    const SOCKADDR_INET destination = socketAddress(address);
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET source{};
    if (GetBestRoute2(
            nullptr, 0U, nullptr, &destination, 0U, &route, &source) !=
            NO_ERROR ||
        route.InterfaceLuid.Value == 0U || route.Loopback != FALSE) {
        return std::nullopt;
    }

    MIB_IPINTERFACE_ROW interfaceRow{};
    InitializeIpInterfaceEntry(&interfaceRow);
    interfaceRow.Family =
        address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
    interfaceRow.InterfaceLuid = route.InterfaceLuid;
    if (GetIpInterfaceEntry(&interfaceRow) != NO_ERROR) {
        return std::nullopt;
    }
    return WindowsWireGuardEndpointRoute{
        .address = address,
        .interfaceLuid = route.InterfaceLuid.Value,
        .effectiveMetric = static_cast<std::uint64_t>(route.Metric) +
                           static_cast<std::uint64_t>(interfaceRow.Metric),
    };
}

std::optional<WindowsWireGuardEndpointRoute>
WindowsSystemWireGuardEndpointResolutionApi::bestRouteExcluding(
    const WireGuardIpAddress& address,
    const std::span<const std::uint64_t> excludedInterfaceLuids) noexcept
{
    try {
        if (!usableEndpointAddress(address)) {
            return std::nullopt;
        }
        const SOCKADDR_INET destination = socketAddress(address);
        PMIB_IF_TABLE2 raw = nullptr;
        if (readWindowsInterfaceTable(&raw) != NO_ERROR || raw == nullptr) {
            return std::nullopt;
        }
        const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> table(
            raw, &FreeMibTable);

        std::optional<WindowsWireGuardEndpointRoute> selected;
        for (ULONG index = 0U; index < table->NumEntries; ++index) {
            const MIB_IF_ROW2& row = table->Table[index];
            if (!isAvailableWindowsWireGuardEndpointInterface(
                    {.interfaceLuid = row.InterfaceLuid.Value,
                     .interfaceType = row.Type,
                     .operational = row.OperStatus == IfOperStatusUp},
                    excludedInterfaceLuids)) {
                continue;
            }

            NET_LUID interfaceLuid = row.InterfaceLuid;
            MIB_IPFORWARD_ROW2 route{};
            SOCKADDR_INET source{};
            if (GetBestRoute2(&interfaceLuid,
                              0U,
                              nullptr,
                              &destination,
                              0U,
                              &route,
                              &source) != NO_ERROR ||
                route.InterfaceLuid.Value != row.InterfaceLuid.Value ||
                route.Loopback != FALSE ||
                !nonzeroSocketAddress(source, address.family)) {
                continue;
            }

            MIB_IPINTERFACE_ROW interfaceRow{};
            InitializeIpInterfaceEntry(&interfaceRow);
            interfaceRow.Family =
                address.family == WireGuardAddressFamily::Ipv4 ? AF_INET
                                                               : AF_INET6;
            interfaceRow.InterfaceLuid = row.InterfaceLuid;
            if (GetIpInterfaceEntry(&interfaceRow) != NO_ERROR) {
                continue;
            }

            WindowsWireGuardEndpointRoute candidate{
                .address = address,
                .interfaceLuid = row.InterfaceLuid.Value,
                .effectiveMetric = static_cast<std::uint64_t>(route.Metric) +
                                   static_cast<std::uint64_t>(
                                       interfaceRow.Metric),
            };
            if (!selected.has_value() ||
                candidate.effectiveMetric < selected->effectiveMetric ||
                (candidate.effectiveMetric == selected->effectiveMetric &&
                 candidate.interfaceLuid < selected->interfaceLuid)) {
                selected = candidate;
            }
        }
        return selected;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace devour::agent

#endif
