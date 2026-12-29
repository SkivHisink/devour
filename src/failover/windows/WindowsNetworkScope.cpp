#include "failover/windows/WindowsNetworkScope.h"
#include "profile/OpenSslCrypto.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "diagnostics/DiagnosticLog.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <netlistmgr.h>
#include <objbase.h>
#include <ocidl.h>
#include <powrprof.h>
#include <wrl/client.h>

#include <atomic>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <memory>
#include <map>
#include <mutex>
#include <limits>
#include <new>
#include <utility>

namespace devour::failover {
namespace {

using Microsoft::WRL::ComPtr;

constexpr std::uint32_t NetworkChangedBit = 1U << 0U;
constexpr std::uint32_t SuspendedBit = 1U << 1U;
constexpr std::uint32_t ResumedBit = 1U << 2U;

void recordSubscriptionResult(WindowsNetworkSubscriptionResult& previous,
    const WindowsNetworkSubscriptionResult current) noexcept
{
    const bool changed = previous.available != current.available ||
        previous.failureStage != current.failureStage || previous.errorCode != current.errorCode;
    previous = current;
    if (!changed || current.available || current.failureStage == WindowsNetworkRegistrationStage::None) return;
    // Operation 130 identifies network-monitor subscription registration;
    // ProbeStage is WindowsNetworkRegistrationStage and SystemError retains
    // Win32/HRESULT bits. No network names or adapter identity enter the log.
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 130U},
        {diagnostics::Field::ProbeStage, static_cast<std::uint64_t>(current.failureStage)},
        {diagnostics::Field::SystemError, current.errorCode},
    });
    const char* stage = "unknown";
    switch (current.failureStage) {
    case WindowsNetworkRegistrationStage::IpInterface: stage = "NotifyIpInterfaceChange"; break;
    case WindowsNetworkRegistrationStage::UnicastAddress: stage = "NotifyUnicastIpAddressChange"; break;
    case WindowsNetworkRegistrationStage::Route: stage = "NotifyRouteChange2"; break;
    case WindowsNetworkRegistrationStage::ComApartment: stage = "NLM CoInitializeEx"; break;
    case WindowsNetworkRegistrationStage::NlmCreate: stage = "NLM CoCreateInstance"; break;
    case WindowsNetworkRegistrationStage::NlmConnectionPoint: stage = "NLM FindConnectionPoint"; break;
    case WindowsNetworkRegistrationStage::NlmSink: stage = "NLM sink allocation"; break;
    case WindowsNetworkRegistrationStage::NlmAdvise: stage = "NLM Advise"; break;
    case WindowsNetworkRegistrationStage::Power: stage = "PowerRegisterSuspendResumeNotification"; break;
    case WindowsNetworkRegistrationStage::None: break;
    }
    char message[192]{};
    (void)std::snprintf(message, sizeof(message), "Devour network monitor: %s failed, code=0x%08lx; registration retry scheduled.\n",
        stage, static_cast<unsigned long>(current.errorCode));
    OutputDebugStringA(message);
}

[[nodiscard]] constexpr std::uint32_t eventBit(
    const WindowsNetworkChangeSource source) noexcept
{
    switch (source) {
    case WindowsNetworkChangeSource::IpInterface:
    case WindowsNetworkChangeSource::UnicastAddress:
    case WindowsNetworkChangeSource::Route:
    case WindowsNetworkChangeSource::NlmConnectivity:
        return NetworkChangedBit;
    case WindowsNetworkChangeSource::Suspend:
        return SuspendedBit;
    case WindowsNetworkChangeSource::Resume:
        return ResumedBit;
    }
    return 0U;
}

class ScopedComApartment final {
public:
    ScopedComApartment() noexcept
        : result_(CoInitializeEx(
              nullptr,
              COINIT_APARTMENTTHREADED |
                  COINIT_DISABLE_OLE1DDE))
        , uninitialize_(SUCCEEDED(result_))
    {
    }

    ScopedComApartment(const ScopedComApartment&) = delete;
    ScopedComApartment& operator=(
        const ScopedComApartment&) = delete;

    ~ScopedComApartment()
    {
        if (uninitialize_) {
            CoUninitialize();
        }
    }

    [[nodiscard]] bool usable() const noexcept
    {
        return SUCCEEDED(result_) ||
            result_ == RPC_E_CHANGED_MODE;
    }

    [[nodiscard]] HRESULT result() const noexcept { return result_; }

    void retry() noexcept
    {
        if (usable()) return;
        result_ = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        uninitialize_ = SUCCEEDED(result_);
    }

private:
    HRESULT result_{E_FAIL};
    bool uninitialize_{false};
};

class NlmConnectivitySink final
    : public INetworkListManagerEvents {
public:
    NlmConnectivitySink(
        WindowsNetworkChangeCallback callback,
        void* context) noexcept
        : callback_(callback)
        , context_(context)
    {
    }

    HRESULT STDMETHODCALLTYPE QueryInterface(
        REFIID interfaceId,
        void** result) noexcept override
    {
        if (result == nullptr) {
            return E_POINTER;
        }
        *result = nullptr;
        if (interfaceId == IID_IUnknown ||
            interfaceId ==
                __uuidof(INetworkListManagerEvents)) {
            *result =
                static_cast<INetworkListManagerEvents*>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() noexcept override
    {
        return references_.fetch_add(
                   1U, std::memory_order_relaxed) +
            1U;
    }

    ULONG STDMETHODCALLTYPE Release() noexcept override
    {
        const ULONG remaining = references_.fetch_sub(
                                    1U,
                                    std::memory_order_acq_rel) -
            1U;
        if (remaining == 0U) {
            delete this;
        }
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE ConnectivityChanged(
        NLM_CONNECTIVITY) noexcept override
    {
        if (callback_ != nullptr) {
            callback_(
                context_,
                WindowsNetworkChangeSource::NlmConnectivity);
        }
        return S_OK;
    }

private:
    std::atomic<ULONG> references_{1U};
    WindowsNetworkChangeCallback callback_{nullptr};
    void* context_{nullptr};
};

[[nodiscard]] NetworkGuid canonicalGuid(
    const GUID& guid) noexcept
{
    return {
        static_cast<std::uint8_t>(
            (guid.Data1 >> 24U) & 0xffU),
        static_cast<std::uint8_t>(
            (guid.Data1 >> 16U) & 0xffU),
        static_cast<std::uint8_t>(
            (guid.Data1 >> 8U) & 0xffU),
        static_cast<std::uint8_t>(guid.Data1 & 0xffU),
        static_cast<std::uint8_t>(
            (guid.Data2 >> 8U) & 0xffU),
        static_cast<std::uint8_t>(guid.Data2 & 0xffU),
        static_cast<std::uint8_t>(
            (guid.Data3 >> 8U) & 0xffU),
        static_cast<std::uint8_t>(guid.Data3 & 0xffU),
        guid.Data4[0],
        guid.Data4[1],
        guid.Data4[2],
        guid.Data4[3],
        guid.Data4[4],
        guid.Data4[5],
        guid.Data4[6],
        guid.Data4[7],
    };
}

} // namespace

NetworkGuid canonicalNetworkGuidFromWindowsNativeBytes(
    const std::array<std::uint8_t, 16>& nativeBytes) noexcept
{
    GUID guid{};
    static_assert(sizeof(GUID) == 16U);
    std::memcpy(&guid, nativeBytes.data(), nativeBytes.size());
    return canonicalGuid(guid);
}

NetworkSnapshot WindowsNlmNetworkSnapshotSource::snapshot()
{
    try {
        ScopedComApartment apartment;
        if (!apartment.usable()) {
            return {};
        }

        ComPtr<INetworkListManager> manager;
        if (FAILED(CoCreateInstance(
                CLSID_NetworkListManager,
                nullptr,
                CLSCTX_ALL,
                IID_PPV_ARGS(
                    manager.ReleaseAndGetAddressOf())))) {
            return {};
        }

        ComPtr<IEnumNetworks> networkEnumerator;
        if (FAILED(manager->GetNetworks(
                NLM_ENUM_NETWORK_CONNECTED,
                networkEnumerator.ReleaseAndGetAddressOf()))) {
            return {};
        }

        NetworkSnapshot result{
            .status = NetworkSnapshotStatus::Available,
        };
        while (true) {
            ComPtr<INetwork> network;
            ULONG fetched = 0U;
            const HRESULT next = networkEnumerator->Next(
                1U, network.ReleaseAndGetAddressOf(), &fetched);
            if (next == S_FALSE) {
                break;
            }
            if (FAILED(next) || fetched != 1U ||
                result.networks.size() >=
                    MaximumObservedNetworks) {
                return {};
            }

            GUID networkId{};
            NLM_CONNECTIVITY connectivity =
                NLM_CONNECTIVITY_DISCONNECTED;
            ComPtr<IEnumNetworkConnections>
                connectionEnumerator;
            if (FAILED(network->GetNetworkId(&networkId)) ||
                FAILED(network->GetConnectivity(&connectivity)) ||
                FAILED(network->GetNetworkConnections(
                    connectionEnumerator
                        .ReleaseAndGetAddressOf()))) {
                return {};
            }

            ObservedNetwork observed{
                .networkId = canonicalGuid(networkId),
                .connected = true,
                .ipv4Internet =
                    (static_cast<unsigned long>(connectivity) &
                     static_cast<unsigned long>(
                         NLM_CONNECTIVITY_IPV4_INTERNET)) != 0U,
                .ipv6Internet =
                    (static_cast<unsigned long>(connectivity) &
                     static_cast<unsigned long>(
                         NLM_CONNECTIVITY_IPV6_INTERNET)) != 0U,
            };
            while (true) {
                ComPtr<INetworkConnection> connection;
                ULONG connectionFetched = 0U;
                const HRESULT connectionNext =
                    connectionEnumerator->Next(
                        1U,
                        connection.ReleaseAndGetAddressOf(),
                        &connectionFetched);
                if (connectionNext == S_FALSE) {
                    break;
                }
                if (FAILED(connectionNext) ||
                    connectionFetched != 1U ||
                    observed.adapterIds.size() >=
                        MaximumObservedConnectionsPerNetwork) {
                    return {};
                }
                GUID adapterId{};
                if (FAILED(
                        connection->GetAdapterId(&adapterId))) {
                    return {};
                }
                observed.adapterIds.push_back(
                    canonicalGuid(adapterId));
            }
            if (observed.adapterIds.empty()) {
                return {};
            }
            result.networks.push_back(std::move(observed));
        }

        if (result.networks.empty()) {
            result.status = NetworkSnapshotStatus::Unavailable;
        }
        return result;
    } catch (...) {
        return {};
    }
}

namespace {

[[nodiscard]] NetworkSnapshot routeSnapshot(const MIB_IPFORWARD_ROW2& route,
    const std::span<const NetworkGuid> excluded, const SOCKADDR_INET* source = nullptr)
{
    MIB_IF_ROW2 adapter{};
    adapter.InterfaceLuid = route.InterfaceLuid;
    if (agent::readWindowsInterfaceRow(&adapter) != NO_ERROR ||
        !agent::isWindowsRoutedUnderlayInterface(adapter)) return {};
    const auto guid = canonicalGuid(adapter.InterfaceGuid);
    if (!isValidNetworkGuid(guid) || std::ranges::find(excluded, guid) != excluded.end())
        return {.status = NetworkSnapshotStatus::Unavailable};
    // Only opaque route evidence leaves this native layer. Adding Hyper-V,
    // changing an unrelated network or NCSI status does not change this key.
    std::string bytes{"Devour.UnderlayRoute.v1"};
    bytes.append(reinterpret_cast<const char*>(guid.data()), guid.size());
    const auto appendAddress = [&bytes](const SOCKADDR_INET& address) {
        bytes.push_back(static_cast<char>(address.si_family));
        if (address.si_family == AF_INET)
            bytes.append(reinterpret_cast<const char*>(&address.Ipv4.sin_addr), sizeof(IN_ADDR));
        else if (address.si_family == AF_INET6)
            bytes.append(reinterpret_cast<const char*>(&address.Ipv6.sin6_addr), sizeof(IN6_ADDR));
    };
    appendAddress(route.NextHop);
    if (source) appendAddress(*source);
    const auto digest = profile::sha256(bytes);
    if (!digest) return {};
    NetworkGuid routeId{};
    std::copy_n(digest->begin(), routeId.size(), routeId.begin());
    return {.status = NetworkSnapshotStatus::Available, .networks = {{
        .networkId = routeId, .adapterIds = {guid}, .connected = true,
        .ipv4Internet = route.DestinationPrefix.Prefix.si_family == AF_INET,
        .ipv6Internet = route.DestinationPrefix.Prefix.si_family == AF_INET6}}};
}

} // namespace

std::optional<std::size_t> selectWindowsUnderlayRoute(
    const std::span<const WindowsUnderlayRouteCandidate> candidates,
    const SOCKADDR_INET* destination, const std::span<const NetworkGuid> excluded) noexcept
{
    if (destination && destination->si_family != AF_INET && destination->si_family != AF_INET6)
        return std::nullopt;
    std::optional<std::size_t> selected;
    std::uint64_t bestMetric = (std::numeric_limits<std::uint64_t>::max)();
    unsigned bestPrefix = 0U;
    for (std::size_t index = 0U; index < candidates.size(); ++index) {
        const auto& candidate = candidates[index];
        const auto& route = candidate.route;
        const auto family = route.DestinationPrefix.Prefix.si_family;
        const auto bits = family == AF_INET ? 32U : 128U;
        const auto prefix = route.DestinationPrefix.PrefixLength;
        if ((family != AF_INET && family != AF_INET6) || prefix > bits || route.Loopback ||
            route.NextHop.si_family != family || route.InterfaceLuid.Value != candidate.adapter.InterfaceLuid.Value ||
            !agent::isWindowsRoutedUnderlayInterface(candidate.adapter)) continue;
        // 0x5242 is the dedicated journaled outer endpoint host route. Its
        // interface deliberately remains pinned until a reconnect completes.
        if (prefix == bits && route.Metric == 0x5242U && route.Protocol == MIB_IPPROTO_NETMGMT) continue;
        const auto guid = canonicalGuid(candidate.adapter.InterfaceGuid);
        if (!isValidNetworkGuid(guid) || std::ranges::find(excluded, guid) != excluded.end()) continue;
        if (!destination) {
            if (prefix != 0U) continue;
        } else {
            if (family != destination->si_family) continue;
            const auto* actual = reinterpret_cast<const std::uint8_t*>(family == AF_INET
                ? static_cast<const void*>(&destination->Ipv4.sin_addr)
                : static_cast<const void*>(&destination->Ipv6.sin6_addr));
            const auto* network = reinterpret_cast<const std::uint8_t*>(family == AF_INET
                ? static_cast<const void*>(&route.DestinationPrefix.Prefix.Ipv4.sin_addr)
                : static_cast<const void*>(&route.DestinationPrefix.Prefix.Ipv6.sin6_addr));
            bool matches = true;
            for (unsigned bit = 0U; bit < prefix; ++bit) {
                const auto mask = static_cast<std::uint8_t>(0x80U >> (bit % 8U));
                if ((actual[bit / 8U] & mask) != (network[bit / 8U] & mask)) { matches = false; break; }
            }
            if (!matches) continue;
        }
        const auto metric = static_cast<std::uint64_t>(route.Metric) + candidate.interfaceMetric;
        const bool sameFamily = selected && family == candidates[*selected].route.DestinationPrefix.Prefix.si_family;
        if (!selected || (!destination && family == AF_INET && !sameFamily) ||
            (sameFamily && (prefix > bestPrefix || (prefix == bestPrefix &&
                (metric < bestMetric || (metric == bestMetric && route.InterfaceLuid.Value <
                    candidates[*selected].route.InterfaceLuid.Value)))))) {
            selected = index; bestMetric = metric; bestPrefix = prefix;
        }
    }
    return selected;
}

std::optional<std::vector<WindowsUnderlayRouteCandidate>> collectWindowsUnderlayRouteCandidates(
    const std::span<const MIB_IPFORWARD_ROW2> routes,
    const WindowsUnderlayAdapterReader& readAdapter,
    const WindowsUnderlayIpInterfaceReader& readIpInterface)
{
    if (routes.size() > 65536U || !readAdapter || !readIpInterface) return std::nullopt;
    std::map<std::uint64_t, std::optional<MIB_IF_ROW2>> adapters;
    std::map<std::pair<std::uint64_t, ADDRESS_FAMILY>, std::optional<MIB_IPINTERFACE_ROW>> interfaces;
    std::vector<WindowsUnderlayRouteCandidate> result;
    for (const auto& route : routes) {
        const auto luid = route.InterfaceLuid.Value;
        const auto family = route.DestinationPrefix.Prefix.si_family;
        if (luid == 0U || (family != AF_INET && family != AF_INET6)) continue;
        auto [adapter, freshAdapter] = adapters.try_emplace(luid);
        if (freshAdapter) {
            adapter->second = readAdapter(route.InterfaceLuid);
            if (adapter->second && (adapter->second->InterfaceLuid.Value != luid ||
                    !agent::isWindowsRoutedUnderlayInterface(*adapter->second))) adapter->second.reset();
        }
        if (!adapter->second) continue;
        auto [ip, freshIp] = interfaces.try_emplace(std::pair{luid, family});
        if (freshIp) ip->second = readIpInterface(route.InterfaceLuid, family);
        if (!ip->second || ip->second->InterfaceLuid.Value != luid ||
            ip->second->Family != family || !ip->second->Connected) continue;
        result.push_back({.route = route, .adapter = *adapter->second,
            .interfaceMetric = ip->second->Metric});
    }
    return result;
}

namespace {

[[nodiscard]] std::optional<std::vector<WindowsUnderlayRouteCandidate>> underlayCandidates(
    const ADDRESS_FAMILY family)
{
    PMIB_IPFORWARD_TABLE2 raw = nullptr;
    if (GetIpForwardTable2(family, &raw) != NO_ERROR || !raw) return std::nullopt;
    const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> table(raw, &FreeMibTable);
    if (table->NumEntries > 65536U) return std::nullopt;
    return collectWindowsUnderlayRouteCandidates({table->Table, table->NumEntries},
        [](const NET_LUID luid) -> std::optional<MIB_IF_ROW2> {
            MIB_IF_ROW2 row{};
            row.InterfaceLuid = luid;
            return agent::readWindowsInterfaceRow(&row) == NO_ERROR ? std::optional{row} : std::nullopt;
        }, [](const NET_LUID luid, const ADDRESS_FAMILY ipFamily) -> std::optional<MIB_IPINTERFACE_ROW> {
            MIB_IPINTERFACE_ROW row{};
            InitializeIpInterfaceEntry(&row);
            row.Family = ipFamily;
            row.InterfaceLuid = luid;
            return GetIpInterfaceEntry(&row) == NO_ERROR ? std::optional{row} : std::nullopt;
        });
}

} // namespace

NetworkSnapshot WindowsNlmNetworkSnapshotSource::underlaySnapshot(
    const std::span<const NetworkGuid> excluded)
{
    const auto candidates = underlayCandidates(AF_UNSPEC);
    if (!candidates) return {};
    const auto selected = selectWindowsUnderlayRoute(*candidates, nullptr, excluded);
    return selected ? routeSnapshot((*candidates)[*selected].route, excluded)
        : NetworkSnapshot{.status = NetworkSnapshotStatus::Unavailable};
}

NetworkSnapshot WindowsNlmNetworkSnapshotSource::snapshotForEndpoint(
    const std::string_view numericAddress, const std::span<const NetworkGuid> excluded)
{
    if (numericAddress.empty() || numericAddress.size() > 45U) return {};
    const std::string literal(numericAddress);
    SOCKADDR_INET destination{};
    if (InetPtonA(AF_INET, literal.c_str(), &destination.Ipv4.sin_addr) == 1) {
        destination.Ipv4.sin_family = AF_INET;
    } else if (InetPtonA(AF_INET6, literal.c_str(), &destination.Ipv6.sin6_addr) == 1) {
        destination.Ipv6.sin6_family = AF_INET6;
    } else return {};
    const auto candidates = underlayCandidates(destination.si_family);
    if (!candidates) return {};
    const auto selected = selectWindowsUnderlayRoute(*candidates, &destination, excluded);
    if (!selected) return {.status = NetworkSnapshotStatus::Unavailable};
    const auto& route = (*candidates)[*selected].route;
    MIB_IPFORWARD_ROW2 sourceRoute{};
    SOCKADDR_INET source{};
    NET_LUID luid = route.InterfaceLuid;
    if (GetBestRoute2(&luid, 0U, nullptr, &destination, 0U, &sourceRoute, &source) != NO_ERROR ||
        sourceRoute.InterfaceLuid.Value != route.InterfaceLuid.Value ||
        source.si_family != destination.si_family) return {};
    return routeSnapshot(route, excluded, &source);
}

class WindowsNativeNetworkChangeSubscriptions final
    : public IWindowsNetworkChangeSubscriptions {
public:
    WindowsNativeNetworkChangeSubscriptions() noexcept = default;

    ~WindowsNativeNetworkChangeSubscriptions() override
    {
        stop();
    }

    [[nodiscard]] WindowsNetworkSubscriptionResult startIpHelper(
        const WindowsNetworkChangeCallback callback,
        void* context) noexcept override
    {
        if (callback == nullptr || callback_ != nullptr) {
            return {.failureStage = WindowsNetworkRegistrationStage::IpInterface,
                .errorCode = ERROR_INVALID_PARAMETER};
        }
        callback_ = callback;
        context_ = context;

        const DWORD interfaceResult = NotifyIpInterfaceChange(
            AF_UNSPEC,
            &WindowsNativeNetworkChangeSubscriptions::
                interfaceChanged,
            this,
            FALSE,
            &interfaceHandle_);
        if (interfaceResult != NO_ERROR) {
            stop();
            return {.failureStage = WindowsNetworkRegistrationStage::IpInterface,
                .errorCode = interfaceResult};
        }

        const DWORD addressResult =
            NotifyUnicastIpAddressChange(
                AF_UNSPEC,
                &WindowsNativeNetworkChangeSubscriptions::
                    addressChanged,
                this,
                FALSE,
                &addressHandle_);
        if (addressResult != NO_ERROR) {
            stop();
            return {.failureStage = WindowsNetworkRegistrationStage::UnicastAddress,
                .errorCode = addressResult};
        }

        const DWORD routeResult = NotifyRouteChange2(
            AF_UNSPEC,
            &WindowsNativeNetworkChangeSubscriptions::
                routeChanged,
            this,
            FALSE,
            &routeHandle_);
        if (routeResult != NO_ERROR) {
            stop();
            return {.failureStage = WindowsNetworkRegistrationStage::Route,
                .errorCode = routeResult};
        }

        started_.store(true, std::memory_order_release);
        return {.available = true};
    }

    [[nodiscard]] WindowsNetworkSubscriptionResult startNlm() noexcept override
    {
        if (nlmCookie_ != 0U) return {.available = true};
        // A failed optional attempt owns no retained COM connection point.
        nlmSink_.Reset();
        nlmConnectionPoint_.Reset();
        networkListManager_.Reset();
        apartment_.retry();
        if (!apartment_.usable())
            return {.failureStage = WindowsNetworkRegistrationStage::ComApartment,
                .errorCode = static_cast<std::uint32_t>(apartment_.result())};
        HRESULT result = CoCreateInstance(
                CLSID_NetworkListManager,
                nullptr,
                CLSCTX_ALL,
                IID_PPV_ARGS(
                    networkListManager_
                        .ReleaseAndGetAddressOf()));
        if (FAILED(result)) {
            return {.failureStage = WindowsNetworkRegistrationStage::NlmCreate,
                .errorCode = static_cast<std::uint32_t>(result)};
        }

        ComPtr<IConnectionPointContainer> container;
        result = networkListManager_.As(&container);
        if (SUCCEEDED(result)) result = container->FindConnectionPoint(
                __uuidof(INetworkListManagerEvents),
                nlmConnectionPoint_
                    .ReleaseAndGetAddressOf());
        if (FAILED(result)) {
            return {.failureStage = WindowsNetworkRegistrationStage::NlmConnectionPoint,
                .errorCode = static_cast<std::uint32_t>(result)};
        }

        auto* rawSink = new (std::nothrow)
            NlmConnectivitySink(
                &WindowsNativeNetworkChangeSubscriptions::
                    nlmChanged,
                this);
        if (rawSink == nullptr) {
            return {.failureStage = WindowsNetworkRegistrationStage::NlmSink,
                .errorCode = ERROR_NOT_ENOUGH_MEMORY};
        }
        nlmSink_.Attach(rawSink);
        result = nlmConnectionPoint_->Advise(nlmSink_.Get(), &nlmCookie_);
        if (FAILED(result) || nlmCookie_ == 0U) {
            if (nlmCookie_ != 0U) (void)nlmConnectionPoint_->Unadvise(nlmCookie_);
            nlmCookie_ = 0U;
            return {.failureStage = WindowsNetworkRegistrationStage::NlmAdvise,
                .errorCode = static_cast<std::uint32_t>(FAILED(result) ? result : E_FAIL)};
        }
        return {.available = true};
    }

    [[nodiscard]] WindowsNetworkSubscriptionResult startPower() noexcept override
    {
        if (powerHandle_ != nullptr) return {.available = true};
        DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS subscription{
            .Callback =
                &WindowsNativeNetworkChangeSubscriptions::
                    powerChanged,
            .Context = this,
        };
        const DWORD result = PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                &subscription,
                &powerHandle_);
        if (result != ERROR_SUCCESS) {
            return {.failureStage = WindowsNetworkRegistrationStage::Power,
                .errorCode = result};
        }
        return {.available = true};
    }

    void stop() noexcept override
    {
        started_.store(false, std::memory_order_release);
        if (powerHandle_ != nullptr) {
            (void)PowerUnregisterSuspendResumeNotification(
                powerHandle_);
            powerHandle_ = nullptr;
        }
        if (nlmCookie_ != 0U &&
            nlmConnectionPoint_ != nullptr) {
            (void)nlmConnectionPoint_->Unadvise(nlmCookie_);
            nlmCookie_ = 0U;
        }
        nlmSink_.Reset();
        nlmConnectionPoint_.Reset();
        networkListManager_.Reset();
        if (routeHandle_ != nullptr) {
            (void)CancelMibChangeNotify2(routeHandle_);
            routeHandle_ = nullptr;
        }
        if (addressHandle_ != nullptr) {
            (void)CancelMibChangeNotify2(addressHandle_);
            addressHandle_ = nullptr;
        }
        if (interfaceHandle_ != nullptr) {
            (void)CancelMibChangeNotify2(interfaceHandle_);
            interfaceHandle_ = nullptr;
        }
        callback_ = nullptr;
        context_ = nullptr;
    }

private:
    static void CALLBACK interfaceChanged(
        void* context,
        MIB_IPINTERFACE_ROW*,
        MIB_NOTIFICATION_TYPE) noexcept
    {
        static_cast<WindowsNativeNetworkChangeSubscriptions*>(
            context)
            ->notify(WindowsNetworkChangeSource::IpInterface);
    }

    static void CALLBACK addressChanged(
        void* context,
        MIB_UNICASTIPADDRESS_ROW*,
        MIB_NOTIFICATION_TYPE) noexcept
    {
        static_cast<WindowsNativeNetworkChangeSubscriptions*>(
            context)
            ->notify(WindowsNetworkChangeSource::UnicastAddress);
    }

    static void CALLBACK routeChanged(
        void* context,
        MIB_IPFORWARD_ROW2*,
        MIB_NOTIFICATION_TYPE) noexcept
    {
        static_cast<WindowsNativeNetworkChangeSubscriptions*>(
            context)
            ->notify(WindowsNetworkChangeSource::Route);
    }

    static void nlmChanged(
        void* context,
        WindowsNetworkChangeSource) noexcept
    {
        static_cast<WindowsNativeNetworkChangeSubscriptions*>(
            context)
            ->notify(
                WindowsNetworkChangeSource::NlmConnectivity);
    }

    static ULONG CALLBACK powerChanged(
        void* context,
        const ULONG eventType,
        void*) noexcept
    {
        auto* self =
            static_cast<WindowsNativeNetworkChangeSubscriptions*>(
                context);
        switch (eventType) {
        case PBT_APMSUSPEND:
            self->notify(WindowsNetworkChangeSource::Suspend);
            break;
        case PBT_APMRESUMEAUTOMATIC:
        case PBT_APMRESUMESUSPEND:
        case PBT_APMRESUMECRITICAL:
            self->notify(WindowsNetworkChangeSource::Resume);
            break;
        default:
            break;
        }
        return ERROR_SUCCESS;
    }

    void notify(
        const WindowsNetworkChangeSource source) noexcept
    {
        if (started_.load(std::memory_order_acquire) &&
            callback_ != nullptr) {
            callback_(context_, source);
        }
    }

    ScopedComApartment apartment_;
    HANDLE interfaceHandle_{nullptr};
    HANDLE addressHandle_{nullptr};
    HANDLE routeHandle_{nullptr};
    ComPtr<INetworkListManager> networkListManager_;
    ComPtr<IConnectionPoint> nlmConnectionPoint_;
    ComPtr<INetworkListManagerEvents> nlmSink_;
    DWORD nlmCookie_{0U};
    HPOWERNOTIFY powerHandle_{nullptr};
    WindowsNetworkChangeCallback callback_{nullptr};
    void* context_{nullptr};
    std::atomic<bool> started_{false};
};

class WindowsNetworkChangeRegistration final : public IWindowsNetworkChangeRegistration {
public:
    explicit WindowsNetworkChangeRegistration(std::unique_ptr<IWindowsNetworkChangeSubscriptions> subscriptions)
        : subscriptions_(std::move(subscriptions)) {}

    bool start(const WindowsNetworkChangeCallback callback, void* context) noexcept override
    {
        diagnostics_ = {};
        if (!subscriptions_) return false;
        recordSubscriptionResult(diagnostics_.ipHelper, subscriptions_->startIpHelper(callback, context));
        if (!diagnostics_.ipHelper.available) return false;
        retryOptional();
        return true;
    }

    void retryOptional() noexcept override
    {
        if (!subscriptions_ || !diagnostics_.ipHelper.available) return;
        if (!diagnostics_.nlm.available) recordSubscriptionResult(diagnostics_.nlm, subscriptions_->startNlm());
        if (!diagnostics_.power.available) recordSubscriptionResult(diagnostics_.power, subscriptions_->startPower());
    }

    void stop() noexcept override { if (subscriptions_) subscriptions_->stop(); }
    WindowsNetworkMonitorDiagnostics diagnostics() const noexcept override { return diagnostics_; }

private:
    std::unique_ptr<IWindowsNetworkChangeSubscriptions> subscriptions_;
    WindowsNetworkMonitorDiagnostics diagnostics_;
};

std::unique_ptr<IWindowsNetworkChangeRegistration> makeWindowsNetworkChangeRegistration(
    std::unique_ptr<IWindowsNetworkChangeSubscriptions> subscriptions)
{
    return std::make_unique<WindowsNetworkChangeRegistration>(std::move(subscriptions));
}

class WindowsNetworkChangeMonitor::Impl final {
public:
    explicit Impl(
        std::unique_ptr<IWindowsNetworkChangeRegistration>
            registration,
        std::function<std::chrono::steady_clock::time_point()> clock)
        : registration_(std::move(registration)), clock_(std::move(clock))
    {
        if (!clock_) clock_ = [] { return std::chrono::steady_clock::now(); };
        healthy_ = registration_ != nullptr &&
            registration_->start(&Impl::markChanged, this);
        const auto now = clock_();
        nextRetry_ = now + retryDelay_;
        nextFallback_ = now + std::chrono::seconds(5);
    }

    ~Impl()
    {
        setEventCallback({});
        healthy_ = false;
        if (registration_ != nullptr) {
            registration_->stop();
        }
    }

    [[nodiscard]] bool healthy() noexcept
    {
        refreshSubscriptions();
        return healthy_;
    }
    [[nodiscard]] bool registeredHealthy() const noexcept { return healthy_; }

    [[nodiscard]] WindowsNetworkMonitorDiagnostics diagnostics() const noexcept
    { return registration_ ? registration_->diagnostics() : WindowsNetworkMonitorDiagnostics{}; }

    void setEventCallback(std::function<void()> callback)
    {
        const std::lock_guard lock(callbackMutex_);
        eventCallback_ = std::move(callback);
        if (eventCallback_ && pendingEvents_.load(std::memory_order_acquire) != 0U) {
            try { eventCallback_(); } catch (...) { }
        }
    }

    [[nodiscard]] NetworkChangeEvents
    consumeEvents() noexcept
    {
        refreshSubscriptions();
        return consumePendingEvents();
    }

    [[nodiscard]] NetworkChangeEvents consumePendingEvents() noexcept
    {
        // Missing optional notifications still require the due scope recheck
        // before a native proof. Scheduling that check is local and cheap;
        // COM/power subscription retries remain ordinary maintenance.
        refreshFallbackEvents();
        const std::uint32_t events = pendingEvents_.exchange(
            0U, std::memory_order_acq_rel);
        return {
            .networkChanged =
                (events & NetworkChangedBit) != 0U,
            .suspended = (events & SuspendedBit) != 0U,
            .resumed = (events & ResumedBit) != 0U,
        };
    }

private:
    void refreshFallbackEvents() noexcept
    {
        try {
            if (!registration_ || !healthy_) return;
            const auto state = registration_->diagnostics();
            const auto now = clock_();
            if ((!state.nlm.available || !state.power.available) && now >= nextFallback_) {
                pendingEvents_.fetch_or(NetworkChangedBit, std::memory_order_release);
                nextFallback_ = now + std::chrono::seconds(5);
            }
        } catch (...) { }
    }

    void refreshSubscriptions() noexcept
    {
        try {
            if (!registration_) return;
            const auto now = clock_();
            auto state = registration_->diagnostics();
            if ((!healthy_ || !state.nlm.available || !state.power.available) && now >= nextRetry_) {
                if (!healthy_) {
                    // Each retry starts after fully canceling the previous
                    // partial mandatory subscription set.
                    registration_->stop();
                    healthy_ = registration_->start(&Impl::markChanged, this);
                    if (healthy_) pendingEvents_.fetch_or(NetworkChangedBit, std::memory_order_release);
                } else {
                    registration_->retryOptional();
                }
                state = registration_->diagnostics();
                retryDelay_ = healthy_ && state.nlm.available && state.power.available
                    ? std::chrono::seconds(1) : (std::min)(retryDelay_ * 2, std::chrono::seconds(30));
                nextRetry_ = now + retryDelay_;
            }
            // IP Helper remains authoritative. Missing optional notifications
            // add a bounded route/scope recheck, including after sleep where
            // a power callback may not have been available to report resume.
            refreshFallbackEvents();
        } catch (...) { /* Preserve the last registration health and retry on the next poll. */ }
    }

    static void markChanged(
        void* context,
        const WindowsNetworkChangeSource source) noexcept
    {
        auto& self = *static_cast<Impl*>(context);
        const auto previous = self.pendingEvents_.fetch_or(
            eventBit(source), std::memory_order_acq_rel);
        // One queued wakeup is enough for a burst of route/address events.
        if (previous == 0U) {
            const std::lock_guard lock(self.callbackMutex_);
            if (self.eventCallback_) {
                try { self.eventCallback_(); } catch (...) { }
            }
        }
    }

    std::unique_ptr<IWindowsNetworkChangeRegistration>
        registration_;
    std::atomic<std::uint32_t> pendingEvents_{0U};
    std::mutex callbackMutex_;
    std::function<void()> eventCallback_;
    bool healthy_{false};
    std::function<std::chrono::steady_clock::time_point()> clock_;
    std::chrono::steady_clock::time_point nextRetry_{};
    std::chrono::steady_clock::time_point nextFallback_{};
    std::chrono::seconds retryDelay_{1};
};

WindowsNetworkChangeMonitor::
    WindowsNetworkChangeMonitor()
    : WindowsNetworkChangeMonitor(
          makeWindowsNetworkChangeRegistration(std::make_unique<
              WindowsNativeNetworkChangeSubscriptions>()))
{
}

WindowsNetworkChangeMonitor::
    WindowsNetworkChangeMonitor(
        std::unique_ptr<IWindowsNetworkChangeRegistration>
            registration,
        std::function<std::chrono::steady_clock::time_point()> clock)
    : impl_(std::make_unique<Impl>(
          std::move(registration), std::move(clock)))
{
}

WindowsNetworkChangeMonitor::
    ~WindowsNetworkChangeMonitor() = default;

bool WindowsNetworkChangeMonitor::healthy() const noexcept
{
    return impl_ && impl_->healthy();
}

bool WindowsNetworkChangeMonitor::registeredHealthy() const noexcept
{ return impl_ && impl_->registeredHealthy(); }

void WindowsNetworkChangeMonitor::setEventCallback(std::function<void()> callback)
{
    if (impl_) impl_->setEventCallback(std::move(callback));
}

WindowsNetworkMonitorDiagnostics WindowsNetworkChangeMonitor::diagnostics() const noexcept
{
    return impl_ ? impl_->diagnostics() : WindowsNetworkMonitorDiagnostics{};
}

NetworkChangeEvents WindowsNetworkChangeMonitor::
    consumeEvents() noexcept
{
    return impl_ ? impl_->consumeEvents()
                 : NetworkChangeEvents{};
}

NetworkChangeEvents WindowsNetworkChangeMonitor::consumePendingEvents() noexcept
{ return impl_ ? impl_->consumePendingEvents() : NetworkChangeEvents{}; }

} // namespace devour::failover

#endif
