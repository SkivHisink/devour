#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "diagnostics/DiagnosticLog.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::IWindowsIpHelperNativeApi;
using devour::agent::IWindowsWireGuardLeakGuard;
using devour::agent::IWindowsWireGuardNetworkJournal;
using devour::agent::WindowsLanUnderlayCreateResult;
using devour::agent::WindowsLanUnderlayRoute;
using devour::agent::WindowsWireGuardIpHelperApi;
using devour::agent::WindowsWireGuardNetworkJournalError;
using devour::agent::WindowsWireGuardNetworkJournalLoad;
using devour::agent::WindowsWireGuardNetworkJournalRecord;
using devour::agent::WindowsWireGuardNetworkPlan;
using devour::agent::WindowsWireGuardNetworkPolicy;
using devour::agent::WindowsWireGuardNetworkSnapshot;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardConfiguration;
using devour::agent::WireGuardEndpoint;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardIpPrefix;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

ULONG routeLookupStatus = NO_ERROR;

ULONG WINAPI routeLookupForDiagnostics(MIB_IPFORWARD_ROW2*)
{
    return routeLookupStatus;
}

void nativeRouteLookupAbsenceIsNotFailureDiagnostic()
{
    using devour::agent::WindowsSystemIpHelperNativeApi;
    namespace diagnostics = devour::diagnostics;
    diagnostics::stop();
    const auto parent = std::filesystem::temp_directory_path() /
        (L"DevourRouteLookupDiagnostics-" + std::to_wstring(GetCurrentProcessId()) +
            L"-" + std::to_wstring(GetTickCount64()));
    expect(std::filesystem::create_directory(parent), "route diagnostic test directory failed");
    struct Cleanup {
        std::filesystem::path parent;
        ~Cleanup()
        {
            diagnostics::stop();
            std::error_code ignored;
            std::filesystem::remove_all(parent, ignored);
        }
    } cleanup{parent};
    const auto directory = parent / "diagnostics";
    expect(diagnostics::start({.directory = directory, .role = diagnostics::Role::Agent}),
        "route diagnostic sink failed");
    WindowsSystemIpHelperNativeApi native(&routeLookupForDiagnostics);
    MIB_IPFORWARD_ROW2 row{};
    for (const ULONG status : std::array<ULONG, 4U>{
             ERROR_NOT_FOUND, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, ERROR_ACCESS_DENIED}) {
        routeLookupStatus = status;
        expect(native.getRoute(&row) == status, "native route lookup status was changed");
    }
    diagnostics::stop();
    std::ifstream stream(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(stream.is_open(), "route diagnostic output is missing");
    std::string line;
    std::size_t failures = 0U;
    while (std::getline(stream, line)) {
        expect(line.find("\"event\":\"runtime_failure\"") != std::string::npos &&
            line.find("\"operation\":109") != std::string::npos &&
            line.find("\"error\":5") != std::string::npos,
            "ordinary route absence was logged or an unexpected error lost its operation");
        ++failures;
    }
    expect(failures == 1U, "route lookup diagnostics did not retain only the unexpected native failure");
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t a,
    const std::uint8_t b,
    const std::uint8_t c,
    const std::uint8_t d)
{
    WireGuardIpAddress value;
    value.family = WireGuardAddressFamily::Ipv4;
    value.bytes[0] = a;
    value.bytes[1] = b;
    value.bytes[2] = c;
    value.bytes[3] = d;
    return value;
}

[[nodiscard]] WireGuardIpAddress ipv6(
    const std::array<std::uint8_t, 16>& bytes)
{
    WireGuardIpAddress value;
    value.family = WireGuardAddressFamily::Ipv6;
    value.bytes = bytes;
    return value;
}

[[nodiscard]] WireGuardIpPrefix prefix(
    WireGuardIpAddress address,
    const std::uint8_t length)
{
    return {
        .address = std::move(address),
        .prefixLength = length,
    };
}

[[nodiscard]] std::string familyName(
    const ADDRESS_FAMILY family)
{
    return family == AF_INET ? "4" : "6";
}

[[nodiscard]] bool sameAddress(
    const SOCKADDR_INET& first,
    const SOCKADDR_INET& second) noexcept
{
    if (first.si_family != second.si_family) {
        return false;
    }
    if (first.si_family == AF_INET) {
        return std::memcmp(
                   &first.Ipv4.sin_addr,
                   &second.Ipv4.sin_addr,
                   sizeof(IN_ADDR)) == 0;
    }
    if (first.si_family == AF_INET6) {
        return std::memcmp(
                   &first.Ipv6.sin6_addr,
                   &second.Ipv6.sin6_addr,
                   sizeof(IN6_ADDR)) == 0;
    }
    return false;
}

[[nodiscard]] bool sameAddressKey(
    const MIB_UNICASTIPADDRESS_ROW& first,
    const MIB_UNICASTIPADDRESS_ROW& second) noexcept
{
    return first.InterfaceLuid.Value ==
            second.InterfaceLuid.Value &&
        sameAddress(first.Address, second.Address);
}

[[nodiscard]] bool sameRouteKey(
    const MIB_IPFORWARD_ROW2& first,
    const MIB_IPFORWARD_ROW2& second) noexcept
{
    return first.InterfaceLuid.Value ==
            second.InterfaceLuid.Value &&
        first.DestinationPrefix.PrefixLength ==
            second.DestinationPrefix.PrefixLength &&
        sameAddress(
            first.DestinationPrefix.Prefix,
            second.DestinationPrefix.Prefix) &&
        sameAddress(first.NextHop, second.NextHop);
}

class FakeLeakGuard final : public IWindowsWireGuardLeakGuard {
public:
    explicit FakeLeakGuard(std::vector<std::string>& events)
        : events_(events)
    {
    }
    [[nodiscard]] bool blockingProtectionRequested() const noexcept override { return blockingRequested; }
    bool blockingRequested{true};
    bool setSessionIpv6Protection(const std::uint64_t luid, const bool limited) noexcept override
    {
        lastIpv6Protection = std::pair{luid, limited};
        return true;
    }
    std::optional<std::pair<std::uint64_t, bool>> lastIpv6Protection;

    [[nodiscard]] bool install(
        const std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override
    {
        events_.emplace_back("guard+");
        if (!succeeds || interfaceLuid == 0U ||
            endpoint.port == 0U) {
            return false;
        }
        activeLuid = interfaceLuid;
        activeEndpoint = endpoint;
        managed = false;
        endpointOnly = false;
        if (multipleOrdinaryTunnels) ordinaryTunnels[interfaceLuid] = {endpoint, false};
        return true;
    }

    [[nodiscard]] bool installAgentManagedTunnel(
        const std::uint64_t luid, const WireGuardEndpoint& endpoint) override
    { return installManaged(luid, endpoint, false); }

    [[nodiscard]] bool installAgentManagedEndpointOnly(
        const std::uint64_t luid, const WireGuardEndpoint& endpoint) override
    { return installManaged(luid, endpoint, true); }

    [[nodiscard]] bool observeAgentManagedTunnel(
        const std::uint64_t luid, const WireGuardEndpoint& endpoint) override
    { return observeManaged(luid, endpoint, false); }

    [[nodiscard]] bool observeAgentManagedEndpointOnly(
        const std::uint64_t luid, const WireGuardEndpoint& endpoint) override
    { return observeManaged(luid, endpoint, true); }

    [[nodiscard]] bool remove(
        const std::uint64_t interfaceLuid) noexcept override
    {
        events_.emplace_back("guard-");
        if (multipleManagedTunnels && managedTunnels.contains(interfaceLuid)) {
            if (!succeeds) return false;
            managedTunnels.erase(interfaceLuid);
            bypassPermits.erase(interfaceLuid);
            return true;
        }
        if (multipleOrdinaryTunnels) {
            if (!succeeds) return false;
            ordinaryTunnels.erase(interfaceLuid);
            if (activeLuid == interfaceLuid) { activeLuid.reset(); activeEndpoint.reset(); }
            return true;
        }
        if (!succeeds ||
            (activeLuid.has_value() &&
             *activeLuid != interfaceLuid)) {
            return false;
        }
        activeLuid.reset();
        activeEndpoint.reset();
        managed = false;
        endpointOnly = false;
        return true;
    }

    [[nodiscard]] bool observe(
        const std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint) override
    {
        events_.emplace_back("guard-observe");
        if (multipleOrdinaryTunnels) {
            const auto found = ordinaryTunnels.find(interfaceLuid);
            return succeeds && found != ordinaryTunnels.end() && found->second.first == endpoint &&
                !found->second.second;
        }
        return succeeds && !managed && !endpointOnly && activeLuid == interfaceLuid &&
            activeEndpoint == endpoint;
    }

    [[nodiscard]] bool installEndpointOnly(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint, const bool tcp) override
    {
        if (!multipleOrdinaryTunnels || !succeeds || tcp) return false;
        events_.emplace_back("endpoint-guard+");
        ordinaryTunnels[luid] = {endpoint, true};
        return true;
    }
    [[nodiscard]] bool installWireGuardStandbyTransport(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint, const std::uint64_t underlay) override
    { return underlay != 0U && installEndpointOnly(luid, endpoint, false); }
    [[nodiscard]] bool installStandbyProbeGuard(const std::uint64_t luid,
        const std::span<const WireGuardIpAddress> servers) noexcept override
    {
        if (servers.empty() || !ordinaryTunnels.contains(luid) || !ordinaryTunnels.at(luid).second) return false;
        probeLuid = luid;
        return true;
    }
    [[nodiscard]] bool observeStandbyProbeGuard(const std::uint64_t luid) noexcept override
    { return probeLuid == luid && probeGuardObservable; }
    [[nodiscard]] bool removeStandbyProbeGuard(const std::uint64_t luid) noexcept override
    {
        if (probeLuid == luid) probeLuid.reset();
        return true;
    }
    std::optional<std::uint64_t> probeLuid;
    bool probeGuardObservable{true};
    [[nodiscard]] bool observeEndpointOnly(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint, const bool tcp) override
    {
        const auto found = ordinaryTunnels.find(luid);
        return multipleOrdinaryTunnels && succeeds && !tcp && found != ordinaryTunnels.end() &&
            found->second == std::pair{endpoint, true};
    }

    [[nodiscard]] std::size_t
    tunnelCount() const noexcept override
    {
        return activeLuid.has_value() ? 1U : 0U;
    }

    [[nodiscard]] bool disableGlobalGuard() noexcept override
    {
        events_.emplace_back("guard-off");
        if (!succeeds) {
            return false;
        }
        guardDisabled = true;
        return true;
    }

    [[nodiscard]] bool setBypass(const std::uint64_t luid,
        const std::vector<WireGuardIpPrefix>& prefixes) override
    {
        if (trackBypass) events_.emplace_back(prefixes.empty() ? "bypass-permits-" : "bypass-permits+");
        if (!succeeds || (onBypass && !onBypass(luid, prefixes))) return false;
        if (prefixes.empty()) bypassPermits.erase(luid);
        else bypassPermits[luid] = prefixes;
        return true;
    }

    [[nodiscard]] bool setInversePolicy(const bool enabled,
        const std::vector<WireGuardIpPrefix>& prefixes) override
    { return succeeds && !enabled && prefixes.empty(); }

    [[nodiscard]] bool installLan(
        const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        const std::vector<WireGuardIpPrefix>& routes, const bool tcp,
        const bool endpointOnly, const bool viaPrimary) override
    {
        events_.emplace_back("lan-guard+");
        if (!succeeds) return false;
        lanLuid = interfaceLuid;
        lanEndpoint = endpoint;
        lanRoutes = routes;
        lanTcp = tcp;
        lanEndpointOnly = endpointOnly;
        lanViaPrimary = viaPrimary;
        return true;
    }

    [[nodiscard]] bool observeLan(
        const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint,
        const std::vector<WireGuardIpPrefix>& routes, const bool tcp,
        const bool endpointOnly, const bool viaPrimary) override
    {
        events_.emplace_back("lan-guard-observe");
        return succeeds && lanLuid == interfaceLuid && lanEndpoint == endpoint &&
            lanRoutes == routes && lanTcp == tcp && lanEndpointOnly == endpointOnly &&
            lanViaPrimary == viaPrimary;
    }

    bool succeeds{true};
    bool multipleOrdinaryTunnels{false};
    bool multipleManagedTunnels{false};
    bool trackBypass{false};
    std::map<std::uint64_t, std::pair<WireGuardEndpoint, bool>> managedTunnels;
    std::map<std::uint64_t, std::vector<WireGuardIpPrefix>> bypassPermits;
    std::function<bool(std::uint64_t, const std::vector<WireGuardIpPrefix>&)> onBypass;
    std::map<std::uint64_t, std::pair<WireGuardEndpoint, bool>> ordinaryTunnels;
    bool managedSupported{true};
    bool managed{false};
    bool endpointOnly{false};
    bool guardDisabled{false};
    std::optional<std::uint64_t> activeLuid;
    std::optional<WireGuardEndpoint> activeEndpoint;
    std::optional<std::uint64_t> lanLuid;
    std::optional<WireGuardEndpoint> lanEndpoint;
    std::vector<WireGuardIpPrefix> lanRoutes;
    bool lanTcp{false};
    bool lanEndpointOnly{false};
    bool lanViaPrimary{false};

private:
    [[nodiscard]] bool installManaged(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint, const bool onlyEndpoint)
    {
        events_.emplace_back(onlyEndpoint ? "managed-endpoint+" : "managed-tunnel+");
        if (!succeeds || !managedSupported || luid == 0U || endpoint.port == 0U) return false;
        activeLuid = luid;
        activeEndpoint = endpoint;
        managed = true;
        endpointOnly = onlyEndpoint;
        if (multipleManagedTunnels) managedTunnels[luid] = {endpoint, onlyEndpoint};
        return true;
    }

    [[nodiscard]] bool observeManaged(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint, const bool onlyEndpoint)
    {
        events_.emplace_back(onlyEndpoint ? "managed-endpoint-observe" : "managed-tunnel-observe");
        if (multipleManagedTunnels) {
            const auto found = managedTunnels.find(luid);
            return succeeds && managedSupported && found != managedTunnels.end() &&
                found->second == std::pair{endpoint, onlyEndpoint};
        }
        return succeeds && managedSupported && managed && endpointOnly == onlyEndpoint &&
            activeLuid == luid && activeEndpoint == endpoint;
    }

    std::vector<std::string>& events_;
};

class FakeJournal final
    : public IWindowsWireGuardNetworkJournal {
public:
    [[nodiscard]] WindowsWireGuardNetworkJournalLoad
    load() override
    {
        return {};
    }

    [[nodiscard]] WindowsWireGuardNetworkJournalError
    save(
        const WindowsWireGuardNetworkJournalRecord&) override
    {
        return WindowsWireGuardNetworkJournalError::None;
    }

    [[nodiscard]] WindowsWireGuardNetworkJournalError
    clear(const WindowsWireGuardNetworkJournalRecord&) override
    {
        return WindowsWireGuardNetworkJournalError::None;
    }
};

class FakeNativeApi final : public IWindowsIpHelperNativeApi {
public:
    [[nodiscard]] std::optional<std::vector<MIB_IPFORWARD_ROW2>> routeSnapshot() noexcept override
    {
        if (onRouteSnapshot) onRouteSnapshot();
        return routeSnapshotAvailable ? std::optional{routes} : std::nullopt;
    }
    bool routeSnapshotAvailable{true};
    std::function<void()> onRouteSnapshot;
    [[nodiscard]] std::optional<std::vector<MIB_UNICASTIPADDRESS_ROW>>
    unicastSnapshot(const std::uint64_t luid) noexcept override
    {
        if (!unicastSnapshotAvailable) return std::nullopt;
        std::vector<MIB_UNICASTIPADDRESS_ROW> matched;
        std::ranges::copy_if(addresses, std::back_inserter(matched), [luid](const auto& row) {
            return row.InterfaceLuid.Value == luid;
        });
        return matched;
    }
    bool unicastSnapshotAvailable{true};
    std::vector<MIB_IPINTERFACE_ROW> additionalInterfaces;
    explicit FakeNativeApi(std::vector<std::string>& events)
        : events_(events)
    {
        dns.dnsServers = {ipv4(9U, 9U, 9U, 9U)};
        dns.profileDnsServers = {ipv4(149U, 112U, 112U, 112U)};
    }

    [[nodiscard]] bool lanRoutesConflictFree(
        const std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& requestedRoutes) noexcept override
    {
        events_.emplace_back("lan-conflicts");
        conflictLuid = interfaceLuid;
        conflictRoutes = requestedRoutes;
        return conflictFree;
    }

    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectLanUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& exclusions) noexcept override
    {
        events_.emplace_back("lan-select");
        selectedEndpoint = endpoint;
        excludedGuids = exclusions;
        return underlay;
    }

    [[nodiscard]] bool observeLanUnderlay(const WindowsLanUnderlayRoute& route) noexcept override
    {
        events_.emplace_back("lan-underlay-observe");
        observedUnderlay = route;
        return underlayHealthy && underlay == route;
    }

    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectPhysicalEndpointUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& exclusions) noexcept override
    {
        events_.emplace_back("physical-select");
        selectedPhysicalEndpoint = endpoint;
        excludedPhysicalGuids = exclusions;
        return physicalUnderlayForEndpoint ? physicalUnderlayForEndpoint(endpoint) : physicalUnderlay;
    }

    [[nodiscard]] bool observePhysicalEndpointUnderlay(
        const WindowsLanUnderlayRoute& route) noexcept override
    {
        events_.emplace_back("physical-underlay-observe");
        observedPhysicalUnderlay = route;
        return physicalUnderlayHealthy && (physicalUnderlayForEndpoint
            ? physicalUnderlayForEndpoint({.address = route.destination, .port = 443U}) == route
            : physicalUnderlay == route);
    }

    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectBypassUnderlay() noexcept override
    { return bypassUnderlay; }

    [[nodiscard]] ULONG getIfEntry(
        MIB_IF_ROW2* row) noexcept override
    {
        const ULONG failure = operation("if-exists");
        if (failure != NO_ERROR) {
            return failure;
        }
        std::memcpy(&row->InterfaceGuid, interfaceGuid.data(), interfaceGuid.size());
        row->InterfaceIndex = 7U;
        row->Type = interfaceType;
        if (onInterfaceRead) onInterfaceRead(*row);
        return interfacePresent ? NO_ERROR : ERROR_FILE_NOT_FOUND;
    }

    [[nodiscard]] ULONG getIpInterface(
        MIB_IPINTERFACE_ROW* row) noexcept override
    {
        const std::string name =
            "get-if" + familyName(row->Family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        snapshotLuid = row->InterfaceLuid.Value;
        if (row->Family == AF_INET6 && !ipv6Present) return ERROR_NOT_FOUND;
        row->NlMtu =
            row->Family == AF_INET ? ipv4Mtu : ipv6Mtu;
        row->Connected = TRUE;
        if (onIpInterfaceRead) onIpInterfaceRead(*row);
        return NO_ERROR;
    }

    [[nodiscard]] std::optional<std::vector<MIB_IPINTERFACE_ROW>> ipInterfaceSnapshot() noexcept override
    {
        ++familySnapshotCalls;
        if (!familySnapshotAvailable) return std::nullopt;
        MIB_IPINTERFACE_ROW v4{};
        v4.Family = AF_INET; v4.InterfaceLuid.Value = snapshotLuid;
        std::vector<MIB_IPINTERFACE_ROW> rows{v4};
        if (ipv6Present || contradictIpv6Absence) {
            auto v6 = v4; v6.Family = AF_INET6; rows.push_back(v6);
        }
        rows.insert(rows.end(), additionalInterfaces.begin(), additionalInterfaces.end());
        return rows;
    }

    [[nodiscard]] ULONG setIpInterface(
        MIB_IPINTERFACE_ROW* row) noexcept override
    {
        const std::string name =
            "set-if" + familyName(row->Family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        if (row->Family == AF_INET) {
            ipv4Mtu = row->NlMtu;
        } else {
            ipv6Mtu = row->NlMtu;
        }
        lastInterface = *row;
        if (onIpInterfaceWrite) onIpInterfaceWrite(*row);
        return NO_ERROR;
    }

    [[nodiscard]] ULONG createAddress(
        const MIB_UNICASTIPADDRESS_ROW* row) noexcept override
    {
        const std::string name =
            "create-address" +
            familyName(row->Address.si_family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        if (row->Address.si_family == AF_INET6 && !ipv6Present) return ERROR_NOT_FOUND;
        if (std::ranges::any_of(
                addresses,
                [row](const auto& value) {
                    return sameAddressKey(value, *row);
                })) {
            return ERROR_OBJECT_ALREADY_EXISTS;
        }
        addresses.push_back(*row);
        addresses.back().DadState = IpDadStatePreferred;
        return NO_ERROR;
    }

    [[nodiscard]] ULONG deleteAddress(
        const MIB_UNICASTIPADDRESS_ROW* row) noexcept override
    {
        const std::string name =
            "delete-address" +
            familyName(row->Address.si_family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        const auto found = std::ranges::find_if(
            addresses,
            [row](const auto& value) {
                return sameAddressKey(value, *row);
            });
        if (found == addresses.end()) {
            return ERROR_NOT_FOUND;
        }
        addresses.erase(found);
        return NO_ERROR;
    }

    [[nodiscard]] ULONG getAddress(
        MIB_UNICASTIPADDRESS_ROW* row) noexcept override
    {
        const std::string name =
            "get-address" +
            familyName(row->Address.si_family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        const auto found = std::ranges::find_if(
            addresses,
            [row](const auto& value) {
                return sameAddressKey(value, *row);
            });
        if (found == addresses.end()) {
            return ERROR_NOT_FOUND;
        }
        *row = *found;
        if (onAddressRead) onAddressRead(*row);
        return NO_ERROR;
    }

    [[nodiscard]] ULONG createRoute(
        const MIB_IPFORWARD_ROW2* row) noexcept override
    {
        const std::string name =
            "create-route" +
            familyName(
                row->DestinationPrefix.Prefix.si_family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        if (createRouteResult.has_value()) {
            return *createRouteResult;
        }
        if (row->DestinationPrefix.Prefix.si_family == AF_INET6 && !ipv6Present) return ERROR_NOT_FOUND;
        if (std::ranges::any_of(
                routes,
                [row](const auto& value) {
                    return sameRouteKey(value, *row);
                })) {
            return ERROR_OBJECT_ALREADY_EXISTS;
        }
        routes.push_back(*row);
        if (onRouteCreate) onRouteCreate(routes.back());
        createdRoutes.push_back(*row);
        return NO_ERROR;
    }

    [[nodiscard]] ULONG setRoute(const MIB_IPFORWARD_ROW2* row) noexcept override
    {
        ++setRouteCalls;
        const auto error = operation("set-route" + familyName(row->DestinationPrefix.Prefix.si_family));
        if (error != NO_ERROR) return error;
        if (silentlyIgnoreRouteSet) return NO_ERROR;
        const auto found = std::ranges::find_if(routes, [&](const auto& value) { return sameRouteKey(value, *row); });
        if (found == routes.end()) return ERROR_NOT_FOUND;
        *found = *row;
        if (onRouteCreate) onRouteCreate(*found);
        if (reportImmortalFalseAfterSet) found->Immortal = FALSE;
        return NO_ERROR;
    }

    [[nodiscard]] ULONG deleteRoute(
        const MIB_IPFORWARD_ROW2* row) noexcept override
    {
        const std::string name =
            "delete-route" +
            familyName(
                row->DestinationPrefix.Prefix.si_family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        const auto found = std::ranges::find_if(
            routes,
            [row](const auto& value) {
                return sameRouteKey(value, *row);
            });
        if (found == routes.end()) {
            return ERROR_NOT_FOUND;
        }
        routes.erase(found);
        return NO_ERROR;
    }

    [[nodiscard]] ULONG getRoute(
        MIB_IPFORWARD_ROW2* row) noexcept override
    {
        const std::string name =
            "get-route" +
            familyName(
                row->DestinationPrefix.Prefix.si_family);
        const ULONG failure = operation(name);
        if (failure != NO_ERROR) {
            return failure;
        }
        if (routeReadOverride.has_value()) {
            *row = *routeReadOverride;
            if (onRouteRead) onRouteRead(*row);
            return NO_ERROR;
        }
        const auto found = std::ranges::find_if(
            routes,
            [row](const auto& value) {
                return sameRouteKey(value, *row);
            });
        if (found == routes.end()) {
            return ERROR_NOT_FOUND;
        }
        *row = *found;
        if (onRouteRead) onRouteRead(*row);
        return NO_ERROR;
    }

    [[nodiscard]] std::optional<
        WindowsWireGuardNetworkSnapshot>
    readDns(const std::uint64_t luid) noexcept override
    {
        if (operation("dns-read") != NO_ERROR) {
            return std::nullopt;
        }
        auto& current = dnsByLuid ? (*dnsByLuid)[luid] : dns;
        if (pendingDns) {
            if (pendingDnsReads > 0U) --pendingDnsReads;
            else if (!dnsNeverPublishes) { current = *pendingDns; pendingDns.reset(); }
        }
        if (changeGuidOnDnsRead) { ++interfaceGuid[0]; changeGuidOnDnsRead = false; }
        // Model the actual native API, which returns one family per call.
        return devour::agent::readWindowsDnsSnapshotByFamily([this, &current](const std::uint64_t flags)
            -> std::optional<WindowsWireGuardNetworkSnapshot> {
            dnsFamilyReadFlags.push_back(flags);
            const auto family = flags == DNS_SETTING_IPV6 ? WireGuardAddressFamily::Ipv6 : WireGuardAddressFamily::Ipv4;
            WindowsWireGuardNetworkSnapshot result;
            std::copy_if(current.dnsServers.begin(), current.dnsServers.end(), std::back_inserter(result.dnsServers),
                [family](const auto& address) { return address.family == family; });
            std::copy_if(current.profileDnsServers.begin(), current.profileDnsServers.end(), std::back_inserter(result.profileDnsServers),
                [family](const auto& address) { return address.family == family; });
            if (dnsReadbackReorders) {
                std::reverse(result.dnsServers.begin(), result.dnsServers.end());
                std::reverse(result.profileDnsServers.begin(), result.profileDnsServers.end());
                if (!result.dnsServers.empty()) result.dnsServers.push_back(result.dnsServers.front());
            }
            return result;
        }, !ipv6Present);
    }

    [[nodiscard]] bool writeDns(
        const std::uint64_t luid,
        const WindowsWireGuardNetworkSnapshot&
            snapshot) noexcept override
    {
        if (operation("dns-write") != NO_ERROR) {
            return false;
        }
        if (dnsPublicationDelayReads != 0U || dnsNeverPublishes) {
            pendingDns = snapshot;
            pendingDnsReads = dnsPublicationDelayReads;
        } else if (dnsByLuid) (*dnsByLuid)[luid] = snapshot;
        else dns = snapshot;
        return true;
    }

    std::optional<std::string> failOnce;
    std::function<void(MIB_IF_ROW2&)> onInterfaceRead;
    std::function<void(MIB_IPINTERFACE_ROW&)> onIpInterfaceRead;
    std::function<void(const MIB_IPINTERFACE_ROW&)> onIpInterfaceWrite;
    std::function<void(MIB_UNICASTIPADDRESS_ROW&)> onAddressRead;
    std::function<void(MIB_IPFORWARD_ROW2&)> onRouteRead;
    std::function<void(MIB_IPFORWARD_ROW2&)> onRouteCreate;
    bool interfacePresent{true};
    ULONG interfaceType{IF_TYPE_ETHERNET_CSMACD};
    std::size_t familySnapshotCalls{0U};
    bool ipv6Present{true};
    bool familySnapshotAvailable{true};
    bool contradictIpv6Absence{false};
    std::array<std::uint8_t, 16U> interfaceGuid{1U};
    std::uint64_t snapshotLuid{7U};
    std::uint32_t ipv4Mtu{1500U};
    std::uint32_t ipv6Mtu{1500U};
    WindowsWireGuardNetworkSnapshot dns;
    std::optional<std::map<std::uint64_t, WindowsWireGuardNetworkSnapshot>> dnsByLuid;
    std::optional<WindowsWireGuardNetworkSnapshot> pendingDns;
    std::size_t dnsPublicationDelayReads{0U};
    std::size_t pendingDnsReads{0U};
    bool dnsNeverPublishes{false};
    bool changeGuidOnDnsRead{false};
    bool dnsReadbackReorders{false};
    std::vector<std::uint64_t> dnsFamilyReadFlags;
    std::vector<MIB_UNICASTIPADDRESS_ROW> addresses;
    std::vector<MIB_IPFORWARD_ROW2> routes;
    std::vector<MIB_IPFORWARD_ROW2> createdRoutes;
    unsigned setRouteCalls{0U};
    bool silentlyIgnoreRouteSet{false};
    bool reportImmortalFalseAfterSet{false};
    std::optional<MIB_IPINTERFACE_ROW> lastInterface;
    std::optional<ULONG> createRouteResult;
    std::optional<MIB_IPFORWARD_ROW2> routeReadOverride;
    std::optional<WindowsLanUnderlayRoute> underlay;
    std::optional<WindowsLanUnderlayRoute> observedUnderlay;
    std::optional<WindowsLanUnderlayRoute> physicalUnderlay;
    std::optional<WindowsLanUnderlayRoute> bypassUnderlay;
    std::function<std::optional<WindowsLanUnderlayRoute>(const WireGuardEndpoint&)> physicalUnderlayForEndpoint;
    std::optional<WindowsLanUnderlayRoute> observedPhysicalUnderlay;
    std::optional<WireGuardEndpoint> selectedEndpoint;
    std::optional<WireGuardEndpoint> selectedPhysicalEndpoint;
    std::vector<std::array<std::uint8_t, 16U>> excludedGuids;
    std::vector<std::array<std::uint8_t, 16U>> excludedPhysicalGuids;
    bool underlayHealthy{true};
    bool physicalUnderlayHealthy{true};
    bool conflictFree{false};
    std::uint64_t conflictLuid{0U};
    std::vector<WireGuardIpPrefix> conflictRoutes;

private:
    [[nodiscard]] ULONG operation(const std::string& name)
    {
        events_.push_back(name);
        if (failOnce == name) {
            failOnce.reset();
            return ERROR_ACCESS_DENIED;
        }
        return NO_ERROR;
    }

    std::vector<std::string>& events_;
};

class FakeBypassJournal final : public devour::agent::IWindowsBypassRouteJournal {
public:
    std::optional<std::vector<devour::agent::WindowsBypassRouteReceipt>> load() override
    { return failLoad ? std::nullopt : std::optional{receipts}; }
    bool replace(const std::vector<devour::agent::WindowsBypassRouteReceipt>& expected,
        const std::vector<devour::agent::WindowsBypassRouteReceipt>& desired) override
    {
        ++writes;
        if (failWrite || receipts != expected) return false;
        receipts = desired;
        if (onCommitted) onCommitted();
        return true;
    }
    std::vector<devour::agent::WindowsBypassRouteReceipt> receipts;
    bool failLoad{false}, failWrite{false};
    unsigned writes{0U};
    std::function<void()> onCommitted;
};

[[nodiscard]] WindowsWireGuardNetworkPlan plan()
{
    return {
        .interfaceAddresses = {
            prefix(ipv4(10U, 66U, 0U, 2U), 32U),
        },
        .dnsServers = {ipv4(1U, 1U, 1U, 1U)},
        .mtu = 1280U,
        .endpoint = {
            .address = ipv4(198U, 51U, 100U, 9U),
            .port = 51820U,
        },
        .routes = {
            prefix(ipv4(0U, 0U, 0U, 0U), 0U),
            prefix(ipv6({}), 0U),
        },
    };
}

[[nodiscard]] WireGuardConfiguration configuration()
{
    WireGuardConfiguration value;
    value.interfaceConfiguration.privateKey =
        devour::profile::SecretBytes(
            std::vector<std::uint8_t>(32U, 0x11U));
    const auto network = plan();
    value.interfaceConfiguration.addresses =
        network.interfaceAddresses;
    value.interfaceConfiguration.dnsServers =
        network.dnsServers;
    value.interfaceConfiguration.mtu = network.mtu;
    value.peer.endpoint = network.endpoint;
    value.peer.allowedNetworks = network.routes;
    value.peer.publicKey.fill(0x22U);
    return value;
}

void dnsTextConversionIsStrictAndBounded()
{
    const auto parsed =
        devour::agent::parseWindowsDnsServerList(
            L"1.1.1.1, 2606:4700:4700::1111 8.8.8.8");
    expect(
        parsed.has_value() && parsed->size() == 3U,
        "valid DNS list was rejected");
    const auto formatted4 =
        devour::agent::formatWindowsDnsServerList(
            *parsed, WireGuardAddressFamily::Ipv4);
    const auto formatted6 =
        devour::agent::formatWindowsDnsServerList(
            *parsed, WireGuardAddressFamily::Ipv6);
    expect(
        formatted4 == std::optional<std::wstring>{
            L"1.1.1.1,8.8.8.8"} &&
            formatted6 == std::optional<std::wstring>{
                L"2606:4700:4700::1111"},
        "DNS list canonicalization changed");
    expect(
        !devour::agent::parseWindowsDnsServerList(
             L"1.1.1.1,not-an-address")
             .has_value(),
        "malformed DNS token was accepted");
    std::wstring oversized;
    for (std::size_t index = 0U;
         index <=
             devour::agent::MaximumWindowsDnsSnapshotServers;
         ++index) {
        if (!oversized.empty()) {
            oversized.push_back(L',');
        }
        oversized.append(L"1.1.1.1");
    }
    expect(
        !devour::agent::parseWindowsDnsServerList(oversized)
             .has_value(),
        "oversized DNS snapshot was accepted");
}

void nativeDnsReadRequiresBothIndependentFamilySnapshots()
{
    using devour::agent::readWindowsDnsSnapshotByFamily;
    const auto a = ipv4(1U, 1U, 1U, 1U);
    const auto b = ipv4(8U, 8U, 8U, 8U);
    const auto c = ipv6({0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U});
    const WindowsWireGuardNetworkSnapshot v4{.dnsServers = {a, b}, .profileDnsServers = {b, a}};
    const WindowsWireGuardNetworkSnapshot v6{.dnsServers = {c}, .profileDnsServers = {c}};
    std::vector<std::uint64_t> calls;
    const auto reader = [&](const std::uint64_t flags) -> std::optional<WindowsWireGuardNetworkSnapshot> {
        calls.push_back(flags);
        if (flags == 0U) return v4;
        if (flags == DNS_SETTING_IPV6) return v6;
        return std::nullopt;
    };
    const auto combined = readWindowsDnsSnapshotByFamily(reader, false);
    expect(combined && combined->dnsServers == std::vector<WireGuardIpAddress>{a, b, c} &&
        combined->profileDnsServers == std::vector<WireGuardIpAddress>{b, a, c} &&
        calls == std::vector<std::uint64_t>{0U, DNS_SETTING_IPV6},
        "native read omitted IPv6, used the wrong family flag or changed per-stack priority");

    calls.clear();
    const auto disabled = readWindowsDnsSnapshotByFamily(reader, true);
    expect(disabled && disabled->dnsServers == v4.dnsServers && calls == std::vector<std::uint64_t>{0U},
        "positively absent IPv6 was read or invented");
    expect(!readWindowsDnsSnapshotByFamily([&](const std::uint64_t flags)
        -> std::optional<WindowsWireGuardNetworkSnapshot> {
            if (flags == 0U) return v4;
            return std::nullopt;
        }, false),
        "unreadable IPv6 was silently treated as absent after a successful IPv4 read");
    expect(!readWindowsDnsSnapshotByFamily([&](const std::uint64_t)
        -> std::optional<WindowsWireGuardNetworkSnapshot> { return v4; }, false),
        "a combined or wrong-family fake was accepted as IPv6 evidence");
    const WindowsWireGuardNetworkSnapshot full4{.dnsServers = std::vector<WireGuardIpAddress>(32U, a)};
    expect(!readWindowsDnsSnapshotByFamily([&](const std::uint64_t flags)
        -> std::optional<WindowsWireGuardNetworkSnapshot> { return flags == 0U ? full4 : v6; }, false),
        "per-family reads bypassed the combined DNS snapshot bound");
}

void captureReadsBothFamiliesAndDns()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto captured = api.capture(7U);
    expect(
        captured.has_value() &&
            captured->ipv4Mtu == 1500U &&
            captured->ipv6Mtu == 1500U &&
            captured->dnsServers == native->dns.dnsServers &&
            captured->profileDnsServers ==
                native->dns.profileDnsServers,
        "network snapshot changed");
    expect(
        events == std::vector<std::string>{
            "get-if4", "get-if6", "dns-read"},
        "snapshot operation order changed");
}

void addressRowsAreOwnedAndIdempotentlyRemoved()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto address =
        prefix(ipv4(10U, 66U, 0U, 2U), 32U);
    expect(api.addAddress(7U, address), "address add failed");
    expect(
        native->addresses.size() == 1U &&
            native->addresses[0].InterfaceLuid.Value == 7U &&
            native->addresses[0].OnLinkPrefixLength == 32U &&
            native->addresses[0].PrefixOrigin ==
                IpPrefixOriginManual &&
            native->addresses[0].SuffixOrigin ==
                IpSuffixOriginManual &&
            native->addresses[0].SkipAsSource == FALSE,
        "address row mapping changed");
    expect(
        !api.addAddress(7U, address),
        "pre-existing address was claimed");
    expect(
        api.claimAddress(7U, address),
        "an exact preferred userspace address could not be adopted");
    expect(api.claimUserspaceAddress(7U, address),
        "strict userspace promotion did not observe its exact preferred address");
    auto wrongPrefix = address;
    wrongPrefix.prefixLength = 24U;
    expect(
        !api.claimAddress(7U, wrongPrefix),
        "an address with a different prefix was adopted");
    expect(!api.claimUserspaceAddress(7U, wrongPrefix),
        "strict userspace promotion adopted another prefix");
    native->addresses[0].DadState = IpDadStateTentative;
    expect(
        !api.claimAddress(7U, address),
        "a tentative userspace address was adopted");
    expect(!api.claimUserspaceAddress(7U, address),
        "strict userspace promotion adopted a tentative row");
    native->addresses[0].DadState = IpDadStatePreferred;
    native->addresses[0].SkipAsSource = TRUE;
    expect(!api.claimUserspaceAddress(7U, address), "strict promotion accepted a source-disabled address");
    native->addresses[0].SkipAsSource = FALSE;
    native->addresses[0].DadState = IpDadStateDeprecated;
    expect(!api.claimAddress(7U, address) && !api.claimUserspaceAddress(7U, address),
        "Deprecated became an ordinary or userspace active address");
    native->addresses[0].DadState = IpDadStatePreferred;
    events.clear();
    expect(!api.claimUserspaceAddress(7U, prefix(ipv6({0xfdU, 1U}), 64U)) &&
            std::ranges::count(events, "get-if6") == 1,
        "strict userspace adoption failed to refuse a missing address on an existing IPv6 family");
    expect(
        api.removeAddress(7U, address) &&
            api.removeAddress(7U, address),
        "address cleanup is not idempotent");
}

void mtuUsesReadModifyWriteAndIpv6Minimum()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    expect(
        !api.setMtu(
            7U, WireGuardAddressFamily::Ipv6, 1279U),
        "invalid IPv6 MTU reached native API");
    expect(
        api.setMtu(
            7U, WireGuardAddressFamily::Ipv4, 1280U) &&
            native->ipv4Mtu == 1280U,
        "IPv4 MTU update failed");
    expect(
        api.restoreMtu(
            7U,
            WireGuardAddressFamily::Ipv4,
            1500U) &&
            native->ipv4Mtu == 1500U,
        "MTU restore failed");
    expect(
        native->lastInterface.has_value() &&
            native->lastInterface->Family == AF_INET &&
            native->lastInterface->InterfaceLuid.Value == 7U,
        "MTU row identity changed");
}

void diagnosticStandbyUsesLosingDefaultsAndExplicitSourcesOnly()
{
    using devour::agent::WindowsOwnedRouteCreateResult;
    using devour::agent::WindowsStandbyProbeRouteMetric;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    guard->multipleOrdinaryTunnels = true;
    auto native = std::make_shared<FakeNativeApi>(events);
    native->dnsByLuid.emplace();
    WindowsWireGuardIpHelperApi api(guard, native);
    auto config = configuration();
    config.interfaceConfiguration.addresses.front().prefixLength = 24U;
    config.interfaceConfiguration.addresses.push_back(prefix(ipv6({0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}), 64U));
    const auto standby = devour::agent::makeWindowsWireGuardProbeStandbyPlan(config);
    expect(api.installStandbyProbeGuard(7U, standby.endpoint, 42U, standby.dnsServers),
        "probe isolation could not be staged before the diagnostic routes");
    const auto guid = api.routeInterfaceGuid(7U);
    expect(guid.has_value(), "standby test identity missing");
    expect(!api.standbyProbeRouteSafe(7U, WireGuardAddressFamily::Ipv4), "standby accepted the only default");
    expect(api.addRoute(42U, prefix(ipv4(0U, 0U, 0U, 0U), 1U)), "split-default fixture failed");
    MIB_IPINTERFACE_ROW splitInterface{}; splitInterface.Family = AF_INET;
    splitInterface.InterfaceLuid.Value = 42U; splitInterface.Connected = TRUE;
    native->additionalInterfaces.push_back(splitInterface);
    expect(!api.standbyProbeRouteSafe(7U, WireGuardAddressFamily::Ipv4), "half an active default supplied complete egress isolation");
    expect(api.addRoute(42U, prefix(ipv4(128U, 0U, 0U, 0U), 1U)) &&
        api.standbyProbeRouteSafe(7U, WireGuardAddressFamily::Ipv4), "complete split default was ignored");
    native->routes.clear(); native->additionalInterfaces.clear();
    for (const auto& route : standby.routes) {
        expect(api.addRoute(42U, route), "alternative route fixture failed");
        MIB_IPINTERFACE_ROW alternative{};
        alternative.InterfaceLuid.Value = 42U;
        alternative.Family = route.address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        alternative.Connected = TRUE;
        native->additionalInterfaces.push_back(alternative);
        native->routes.back().Metric = WindowsStandbyProbeRouteMetric;
        expect(!api.standbyProbeRouteSafe(7U, route.address.family), "another dormant standby supplied active/default proof");
        native->routes.back().Metric = 0U;
        expect(api.standbyProbeRouteSafe(7U, route.address.family), "better alternate default was ignored");
        expect(api.createOwnedStandbyProbeRoute(7U, route, *guid) == WindowsOwnedRouteCreateResult::Created &&
            api.finalizeOwnedStandbyProbeRoute(7U, route, *guid), "dormant route could not be receipted");
    }
    for (const auto& address : standby.interfaceAddresses) {
        expect(api.addStandbyProbeAddress(7U, address), "explicit source address was not staged");
        expect(native->addresses.back().SkipAsSource == TRUE &&
            native->addresses.back().OnLinkPrefixLength == (address.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U),
            "standby source affected unbound address/subnet selection");
    }
    // The active default's zero offset is insufficient if the physical
    // interface wins on combined cost. The losing reserve cannot win either.
    const auto activeDefault = standby.routes.front();
    MIB_IPINTERFACE_ROW underlay{};
    underlay.InterfaceLuid.Value = 900U;
    underlay.Family = AF_INET;
    underlay.Connected = TRUE;
    underlay.Metric = 10U;
    native->additionalInterfaces.push_back(underlay);
    auto reserve = underlay;
    reserve.InterfaceLuid.Value = 7U;
    native->additionalInterfaces.push_back(reserve);
    const auto snapshotLuid = std::exchange(native->snapshotLuid, 0U);
    expect(api.addRoute(900U, activeDefault), "physical default fixture failed");
    const auto active = std::ranges::find_if(native->additionalInterfaces, [](const auto& ip) {
        return ip.InterfaceLuid.Value == 42U && ip.Family == AF_INET;
    });
    active->Metric = 20U;
    expect(!api.observeRoutingRoutePreference(42U, {&activeDefault, 1U}),
        "rules accepted an active default that lost to the underlay");
    active->Metric = 5U;
    expect(api.observeRoutingRoutePreference(42U, {&activeDefault, 1U}),
        "rules refused the preferred active default alongside the reserve");
    expect(api.addRoute(900U, prefix(ipv4(0U, 0U, 0U, 0U), 1U)) &&
        !api.observeRoutingRoutePreference(42U, {&activeDefault, 1U}),
        "a more-specific underlay half was accepted as a preferred tunnel default");
    native->routes.pop_back();
    native->routes.pop_back();
    native->additionalInterfaces.pop_back();
    native->additionalInterfaces.pop_back();
    native->snapshotLuid = snapshotLuid;
    expect(api.setMtu(7U, WireGuardAddressFamily::Ipv4, standby.mtu) &&
        api.setMtu(7U, WireGuardAddressFamily::Ipv6, standby.mtu) && api.observe(7U, standby),
        "complete independent standby payload was not observable");
    const auto originalDns = native->dns;
    auto& standbyDns = native->dnsByLuid->at(7U);
    standbyDns.dnsServers = standby.dnsServers;
    expect(!api.observe(7U, standby), "standby accepted a published DNS resolver");
    standbyDns.dnsServers.clear();
    standbyDns.profileDnsServers = standby.dnsServers;
    expect(!api.observe(7U, standby), "standby accepted a published profile DNS resolver");
    standbyDns.profileDnsServers.clear();
    native->onIpInterfaceRead = [](auto& row) { row.Connected = FALSE; };
    expect(!api.observe(7U, standby), "disconnected standby media was accepted as ready");
    native->onIpInterfaceRead = {};
    expect(std::count(events.begin(), events.end(), "write-dns") == 0,
        "standby published its DNS into the global resolver");
    for (const auto& row : native->routes) if (row.InterfaceLuid.Value == 7U)
        expect(row.Metric == WindowsStandbyProbeRouteMetric, "standby default competed with active traffic");
    native->additionalInterfaces.front().Connected = FALSE;
    expect(!api.observe(7U, standby), "disappearing alternate default kept readiness proof alive");
    expect(api.observePromotingStandbyProbe(7U, standby, *guid),
        "exact promotion readback incorrectly required the already-suspended active default");
    native->addresses.front().DadState = IpDadStateDeprecated;
    expect(!api.observePromotingStandbyProbe(7U, standby, *guid),
        "Deprecated source became promotion readiness proof");
    native->addresses.front().DadState = IpDadStateDuplicate;
    expect(!api.observePromotingStandbyProbe(7U, standby, *guid), "duplicate source was accepted for promotion");
    native->addresses.front().DadState = IpDadStatePreferred;
    native->addresses.front().SkipAsSource = FALSE;
    expect(!api.observePromotingStandbyProbe(7U, standby, *guid), "automatic source selection became standby proof");
    native->addresses.front().SkipAsSource = TRUE;
    // Cleanup must refuse a foreign metric instead of treating it as ours.
    auto own = std::find_if(native->routes.begin(), native->routes.end(), [](const auto& row) { return row.InterfaceLuid.Value == 7U; });
    own->Metric = 0U;
    expect(!api.removeOwnedStandbyProbeRoute(7U, standby.routes.front(), *guid), "foreign default metric was deleted");
    own->Metric = WindowsStandbyProbeRouteMetric;
    for (const auto& route : standby.routes) expect(api.removeOwnedStandbyProbeRoute(7U, route, *guid), "owned dormant route cleanup failed");
    expect(native->dns == originalDns, "standby cleanup altered system DNS");
    auto selective = standby;
    selective.inverseMode = true;
    selective.routes = {prefix(ipv4(8U, 8U, 8U, 8U), 32U),
        prefix(ipv6({0x20U, 0x01U, 0x48U, 0x60U, 0U, 0U, 0U, 0U,
            0U, 0U, 0U, 0U, 0U, 0U, 0U, 8U}), 128U)};
    native->additionalInterfaces.front().Connected = TRUE;
    for (const auto& route : selective.routes)
        expect(api.createOwnedStandbyProbeRoute(7U, route, *guid) == WindowsOwnedRouteCreateResult::Created &&
            api.finalizeOwnedStandbyProbeRoute(7U, route, *guid),
            "inverse standby exact route did not retain the losing probe metric and receipt");
    expect(api.observe(7U, selective), "inverse standby exact routes were not observable");
    for (const auto& row : native->routes) if (row.InterfaceLuid.Value == 7U)
        expect(row.DestinationPrefix.PrefixLength != 0U && row.Metric == WindowsStandbyProbeRouteMetric,
            "inverse standby installed a winning/default payload route");
    for (const auto& route : selective.routes)
        expect(api.removeOwnedStandbyProbeRoute(7U, route, *guid), "inverse standby exact cleanup failed");
}

void downProbeStandbyWaitsForPreferredReadinessAndPromotesNormally()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    guard->multipleOrdinaryTunnels = true;
    auto native = std::make_shared<FakeNativeApi>(events);
    native->dnsByLuid.emplace();
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(guard, native);
    WindowsWireGuardNetworkPolicy policy(api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    native->physicalUnderlay = WindowsLanUnderlayRoute{.interfaceLuid = 42U,
        .destination = config.peer.endpoint.address, .source = ipv4(192U, 0U, 2U, 2U),
        .nextHop = ipv4(192U, 0U, 2U, 1U), .metric = 17U};
    bool standbyUp = false;
    std::map<std::pair<std::uint64_t, ADDRESS_FAMILY>, ULONG> mtu;
    native->onIpInterfaceRead = [&](auto& row) {
        const auto found = mtu.find({row.InterfaceLuid.Value, row.Family});
        row.NlMtu = found == mtu.end() ? 1500U : found->second;
        row.Connected = row.InterfaceLuid.Value != 7U || standbyUp;
    };
    native->onIpInterfaceWrite = [&](const auto& row) {
        mtu[{row.InterfaceLuid.Value, row.Family}] = row.NlMtu;
    };
    bool forceDeprecated = false;
    unsigned downAddressReads = 0U;
    native->onAddressRead = [&](auto& row) {
        if (row.InterfaceLuid.Value == 7U && (!standbyUp || forceDeprecated)) {
            row.DadState = IpDadStateDeprecated;
            if (!standbyUp) ++downAddressReads;
        }
    };
    expect(policy.prepare(6U, config) && policy.commit(6U, config), "active fixture failed");
    for (const auto family : {AF_INET, AF_INET6}) {
        MIB_IPINTERFACE_ROW active{}; active.InterfaceLuid.Value = 6U;
        active.Family = static_cast<ADDRESS_FAMILY>(family); active.Connected = TRUE;
        native->additionalInterfaces.push_back(active);
    }
    events.clear();
    expect(policy.prepareProbeStandby(7U, config, {}),
        "down standby's Deprecated source prevented guarded preparation");
    expect(downAddressReads == 0U && std::ranges::any_of(native->addresses, [](const auto& row) {
            return row.InterfaceLuid.Value == 7U && row.SkipAsSource == TRUE;
        }), "pre-Up preparation performed address readiness or omitted SkipAsSource");
    expect(!policy.observeStandby(7U, config) && downAddressReads == 1U,
        "a Down Deprecated probe was published as ready");
    standbyUp = true;
    expect(policy.observeStandby(7U, config), "Preferred post-Up reserve did not reach readiness");
    guard->probeGuardObservable = false;
    expect(!policy.observeStandby(7U, config), "reserve accepted a missing exact probe guard");
    guard->probeGuardObservable = true;
    forceDeprecated = true;
    expect(!policy.observeStandby(7U, config), "post-Up standby accepted a persistent Deprecated source");
    forceDeprecated = false;
    expect(policy.suspendActive(6U) && policy.promoteStandby(7U, config) && policy.observe(7U, config),
        "ready reserve could not become the owned active payload");
    expect(!guard->probeLuid, "committed active payload retained the standby-only restriction");
    expect(std::ranges::all_of(native->addresses, [](const auto& row) {
            return row.InterfaceLuid.Value != 7U ||
                (row.DadState == IpDadStatePreferred && row.SkipAsSource == FALSE);
        }), "promotion retained a source-disabled or non-Preferred active address");
    forceDeprecated = true;
    expect(!policy.observe(7U, config), "active role accepted Deprecated after promotion");
    forceDeprecated = false;
    expect(policy.release(6U) && policy.rollback(7U) && policy.release(7U), "promotion fixture cleanup failed");
}

struct ActiveCapturePreferenceFixture {
    std::vector<std::string> events;
    std::shared_ptr<FakeLeakGuard> guard = std::make_shared<FakeLeakGuard>(events);
    std::shared_ptr<FakeNativeApi> native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api{guard, native};
    std::vector<WireGuardIpPrefix> routes{
        prefix(ipv4(0U, 0U, 0U, 0U), 1U), prefix(ipv4(128U, 0U, 0U, 0U), 1U),
        prefix(ipv6({}), 1U), prefix(ipv6({0x80U}), 1U)};
    std::array<ULONG, 2U> activeMetrics{10U, 20U}, probeMetrics{10U, 20U};

    ActiveCapturePreferenceFixture()
    {
        native->onInterfaceRead = [](auto& row) {
            row.InterfaceIndex = static_cast<NET_IFINDEX>(row.InterfaceLuid.Value);
            row.InterfaceGuid = {};
            row.InterfaceGuid.Data1 = static_cast<ULONG>(row.InterfaceLuid.Value);
        };
        native->onIpInterfaceRead = [this](auto& row) {
            row.InterfaceIndex = static_cast<NET_IFINDEX>(row.InterfaceLuid.Value);
            row.Connected = TRUE; row.DisableDefaultRoutes = FALSE;
            const auto index = row.Family == AF_INET ? 0U : 1U;
            row.Metric = row.InterfaceLuid.Value == 6U ? activeMetrics[index] : probeMetrics[index];
        };
        for (const auto& route : routes) {
            expect(api.addRoute(6U, route), "active capture preference fixture failed");
            native->routes.back().InterfaceIndex = 6U;
            native->routes.back().ValidLifetime = native->routes.back().PreferredLifetime = 0xffffffffU;
        }
        events.clear();
    }
    bool preferred() { return api.standbyProbeActiveRoutesPreferred(6U, 7U, routes); }
    void expectReadOnly() const
    {
        expect(std::ranges::all_of(events, [](const auto& name) {
            return name == "if-exists" || name == "get-if4" || name == "get-if6" ||
                name == "get-route4" || name == "get-route6";
        }), "capture preference proof changed native route/interface/DNS/guard state");
    }
};

void applicationCaptureProbeRequiresStrictCombinedMetricPreference()
{
    ActiveCapturePreferenceFixture f;
    expect(f.preferred(), "healthy exact active capture routes were not preferred");
    expect(std::ranges::count(f.events, "get-route4") == 2U &&
        std::ranges::count(f.events, "get-route6") == 2U,
        "preference proof sampled destinations instead of checking every exact capture half");
    f.expectReadOnly();
    f.activeMetrics = {59999U, 59999U}; f.probeMetrics = {0U, 0U};
    expect(f.preferred(), "strictly cheaper active total metric was refused");
    f.activeMetrics[0] = 60000U;
    expect(!f.preferred(), "equal IPv4 total metrics could make standby capture win");
    f.activeMetrics[0] = 59999U; f.activeMetrics[1] = 60000U;
    expect(!f.preferred(), "equal IPv6 total metrics could make standby capture win");
    f.activeMetrics = {70000U, 70000U}; f.probeMetrics = {0U, 0U};
    expect(!f.preferred(), "small route offset hid an expensive active interface metric");
    f.activeMetrics = {0xffffffffU, 0xffffffffU}; f.probeMetrics = {0xffffffffU, 0xffffffffU};
    expect(f.preferred(), "combined metric arithmetic overflowed 32 bits");
    f.probeMetrics = {0U, 0U};
    expect(!f.preferred(), "maximum active interface metric overflowed into a preferred route");
    f.expectReadOnly();
    ActiveCapturePreferenceFixture downProbe;
    const auto connectedFamilies = downProbe.native->onIpInterfaceRead;
    downProbe.native->onIpInterfaceRead = [connectedFamilies](auto& row) {
        connectedFamilies(row);
        if (row.InterfaceLuid.Value == 7U) row.Connected = FALSE;
    };
    expect(downProbe.preferred(), "still-Down probe prevented pre-Up exact active route-cost proof");
    downProbe.expectReadOnly();
}

void applicationCaptureProbeRejectsMissingAndForeignActiveRows()
{
    ActiveCapturePreferenceFixture missing;
    missing.native->routes.erase(missing.native->routes.begin() + 1);
    expect(!missing.preferred(), "missing active half was certified by unrelated/default rows");
    missing.expectReadOnly();
    const std::vector<std::function<void(MIB_IPFORWARD_ROW2&)>> corruptions{
        [](auto& row) { row.InterfaceLuid.Value = 8U; },
        [](auto& row) { row.InterfaceIndex = 8U; },
        [](auto& row) { row.DestinationPrefix.Prefix.si_family = AF_UNSPEC; },
        [](auto& row) { row.DestinationPrefix.PrefixLength = 0U; },
        [](auto& row) { row.NextHop.Ipv4.sin_addr.S_un.S_addr = 1U; },
        [](auto& row) { row.Metric = 1U; },
        [](auto& row) { row.Protocol = MIB_IPPROTO_OTHER; },
        [](auto& row) { row.ValidLifetime = 0U; },
        [](auto& row) { row.PreferredLifetime = 30U; },
        [](auto& row) { row.Loopback = TRUE; },
        [](auto& row) { row.AutoconfigureAddress = TRUE; },
        [](auto& row) { row.Publish = TRUE; },
    };
    for (const auto& corrupt : corruptions) {
        ActiveCapturePreferenceFixture f;
        f.native->onRouteRead = corrupt;
        expect(!f.preferred(), "foreign, changed or unpublished active route certified capture preference");
        f.expectReadOnly();
    }
    ActiveCapturePreferenceFixture failed;
    failed.native->failOnce = "get-route6";
    expect(!failed.preferred(), "route query failure became active capture proof");
    failed.expectReadOnly();
}

void applicationCaptureProbeRejectsUncertainInterfaceIdentityAndMetrics()
{
    for (const auto& corrupt : std::vector<std::function<void(MIB_IF_ROW2&)>>{
            [](auto& row) { row.InterfaceLuid.Value = 8U; },
            [](auto& row) { row.InterfaceIndex = 0U; },
            [](auto& row) { row.InterfaceGuid = {}; },
            [](auto& row) { row.InterfaceIndex = 9U; },
            [](auto& row) { row.InterfaceGuid.Data1 = 9U; }}) {
        ActiveCapturePreferenceFixture f;
        const auto healthy = f.native->onInterfaceRead;
        f.native->onInterfaceRead = [healthy, corrupt](auto& row) { healthy(row); corrupt(row); };
        expect(!f.preferred(), "wrong/ambiguous active and probe identities certified capture preference");
        f.expectReadOnly();
    }
    for (const auto& corrupt : std::vector<std::function<void(MIB_IPINTERFACE_ROW&)>>{
            [](auto& row) { row.InterfaceLuid.Value = 8U; },
            [](auto& row) { row.InterfaceIndex = 8U; },
            [](auto& row) { row.Family = AF_UNSPEC; },
            [](auto& row) { row.Connected = FALSE; },
            [](auto& row) { row.DisableDefaultRoutes = TRUE; }}) {
        ActiveCapturePreferenceFixture f;
        const auto healthy = f.native->onIpInterfaceRead;
        f.native->onIpInterfaceRead = [healthy, corrupt](auto& row) { healthy(row); corrupt(row); };
        expect(!f.preferred(), "uncertain IP interface metric/identity certified capture preference");
        f.expectReadOnly();
    }
    ActiveCapturePreferenceFixture replaced;
    unsigned identities = 0U;
    const auto healthyIdentity = replaced.native->onInterfaceRead;
    replaced.native->onInterfaceRead = [&](auto& row) {
        healthyIdentity(row); if (++identities > 2U) ++row.InterfaceGuid.Data1;
    };
    expect(!replaced.preferred(), "replaced interface GUID passed the final identity readback");
    replaced.expectReadOnly();
    ActiveCapturePreferenceFixture changedMetric;
    unsigned families = 0U;
    const auto healthyFamily = changedMetric.native->onIpInterfaceRead;
    changedMetric.native->onIpInterfaceRead = [&](auto& row) {
        healthyFamily(row); if (++families > 4U) ++row.Metric;
    };
    expect(!changedMetric.preferred(), "changing interface metrics passed the final readback");
    changedMetric.expectReadOnly();
    ActiveCapturePreferenceFixture absent;
    absent.native->ipv6Present = false;
    expect(!absent.preferred(), "absent IPv6 family was guessed safe for a dual-stack capture");
    absent.expectReadOnly();
    expect(!absent.api.standbyProbeActiveRoutesPreferred(0U, 7U, absent.routes) &&
        !absent.api.standbyProbeActiveRoutesPreferred(6U, 6U, absent.routes) &&
        !absent.api.standbyProbeActiveRoutesPreferred(6U, 7U, {}),
        "empty or identical active/probe identities were admitted");
}

void routeRowsAreStaticOnLinkAndOwned()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto route =
        prefix(ipv6({}), 0U);
    expect(api.addRoute(7U, route), "route add failed");
    expect(
        native->routes.size() == 1U &&
            native->routes[0].InterfaceLuid.Value == 7U &&
            native->routes[0].DestinationPrefix.PrefixLength ==
                0U &&
            native->routes[0].NextHop.si_family == AF_INET6 &&
            native->routes[0].Metric == 0U &&
            native->routes[0].Protocol ==
                MIB_IPPROTO_NETMGMT &&
            native->routes[0].Immortal == TRUE,
        "route row mapping changed");
    expect(!api.addRoute(7U, route), "existing route claimed");
    expect(
        api.removeRoute(7U, route) &&
            api.removeRoute(7U, route),
        "route cleanup is not idempotent");
}

[[nodiscard]] WindowsLanUnderlayRoute lanUnderlay()
{
    return {.interfaceLuid = 41U,
        .destination = ipv4(198U, 51U, 100U, 9U),
        .source = ipv4(192U, 168U, 20U, 7U),
        .nextHop = ipv4(192U, 168U, 20U, 1U),
        .metric = 0x5242U};
}

[[nodiscard]] bool nativeIpv4Equals(
    const SOCKADDR_INET& native, const WireGuardIpAddress& expected)
{
    return native.si_family == AF_INET && expected.family == WireGuardAddressFamily::Ipv4 &&
        std::memcmp(&native.Ipv4.sin_addr, expected.bytes.data(), 4U) == 0;
}

[[nodiscard]] bool nativeAddressEquals(
    const SOCKADDR_INET& native, const WireGuardIpAddress& expected)
{
    if (expected.family == WireGuardAddressFamily::Ipv4) {
        return nativeIpv4Equals(native, expected);
    }
    return native.si_family == AF_INET6 && expected.family == WireGuardAddressFamily::Ipv6 &&
        std::memcmp(&native.Ipv6.sin6_addr, expected.bytes.data(), 16U) == 0;
}

void lanUnderlayMapsExactPhysicalHostRouteAndSource()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = lanUnderlay();
    native->underlay = expected;
    const WireGuardEndpoint endpoint{.address = expected.destination, .port = 443U};
    const std::vector<std::array<std::uint8_t, 16U>> exclusions{
        {1U, 2U, 3U}, {4U, 5U, 6U}};
    expect(api.selectLanUnderlay(endpoint, exclusions) == expected &&
        native->selectedEndpoint == endpoint && native->excludedGuids == exclusions,
        "LAN selection lost endpoint or excluded tunnel identities");
    expect(api.addLanUnderlayRoute(expected) == WindowsLanUnderlayCreateResult::Created &&
        native->routes.size() == 1U, "LAN endpoint route was not created");
    const auto& row = native->routes.front();
    expect(row.InterfaceLuid.Value == expected.interfaceLuid &&
        row.DestinationPrefix.PrefixLength == 32U && row.SitePrefixLength == 32U &&
        nativeIpv4Equals(row.DestinationPrefix.Prefix, expected.destination) &&
        nativeIpv4Equals(row.NextHop, expected.nextHop) && row.Metric == expected.metric &&
        row.Protocol == MIB_IPPROTO_NETMGMT && row.Immortal == TRUE &&
        row.Loopback == FALSE && row.Publish == FALSE && row.AutoconfigureAddress == FALSE,
        "LAN physical endpoint row changed LUID, /32, gateway, metric or ownership");
    expect(api.observeLanUnderlayRoute(expected) && native->observedUnderlay == expected,
        "LAN native observation did not verify exact source and physical binding");
    auto wrongSource = expected;
    wrongSource.source = ipv4(192U, 168U, 20U, 8U);
    expect(!api.observeLanUnderlayRoute(wrongSource),
        "a matching host route concealed a different physical source address");
    expect(api.removeLanUnderlayRoute(expected) && native->routes.empty(),
        "owned LAN physical endpoint route was not removed");
    expect(events == std::vector<std::string>{"lan-select", "create-route4",
        "get-route4", "lan-underlay-observe", "get-route4", "lan-underlay-observe",
        "get-route4", "delete-route4"}, "LAN host route escaped the injected boundary");
}

[[nodiscard]] WindowsLanUnderlayRoute ipv6PhysicalEndpointRoute()
{
    return {
        .interfaceLuid = 41U,
        .destination = ipv6({0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U,
                             0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x09U}),
        .source = ipv6({0x20U, 0x01U, 0x0dU, 0xb8U, 0x12U, 0x34U, 0U, 0U,
                        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x02U}),
        .nextHop = ipv6({0xfeU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U,
                         0x02U, 0U, 0U, 0xffU, 0xfeU, 0U, 0U, 0x01U}),
        .metric = 0x5242U,
    };
}

void physicalEndpointRouteSupportsIpv6HostRows()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = ipv6PhysicalEndpointRoute();
    native->physicalUnderlay = expected;
    const WireGuardEndpoint endpoint{.address = expected.destination, .port = 51820U};
    const std::vector<std::array<std::uint8_t, 16U>> exclusions{{0x11U}, {0x22U}};

    expect(api.selectPhysicalEndpointUnderlay(endpoint, exclusions) == expected &&
            native->selectedPhysicalEndpoint == endpoint &&
            native->excludedPhysicalGuids == exclusions,
        "IPv6 physical endpoint selection lost endpoint or exclusions");
    expect(api.addPhysicalEndpointRoute(expected) == WindowsLanUnderlayCreateResult::Created &&
            native->routes.size() == 1U,
        "IPv6 physical endpoint host route was not created");
    const auto& row = native->routes.front();
    expect(row.InterfaceLuid.Value == expected.interfaceLuid &&
            row.DestinationPrefix.PrefixLength == 128U &&
            row.SitePrefixLength == 128U &&
            nativeAddressEquals(row.DestinationPrefix.Prefix, expected.destination) &&
            nativeAddressEquals(row.NextHop, expected.nextHop) &&
            row.Metric == expected.metric &&
            row.Protocol == MIB_IPPROTO_NETMGMT && row.Immortal == TRUE &&
            row.Loopback == FALSE && row.Publish == FALSE &&
            row.AutoconfigureAddress == FALSE,
        "IPv6 physical endpoint row changed LUID, /128, gateway, metric or ownership");
    expect(api.observePhysicalEndpointRoute(expected) &&
            native->observedPhysicalUnderlay == expected,
        "IPv6 physical endpoint readback did not verify exact source and binding");
    auto wrongSource = expected;
    wrongSource.source.bytes[15] ^= 0x7fU;
    expect(!api.observePhysicalEndpointRoute(wrongSource),
        "a matching IPv6 route concealed a different physical source address");
    expect(api.removePhysicalEndpointRoute(expected) && native->routes.empty(),
        "owned IPv6 physical endpoint route was not removed");
    expect(events == std::vector<std::string>{"physical-select", "get-route6", "create-route6",
            "get-route6", "physical-underlay-observe", "get-route6",
            "physical-underlay-observe", "get-route6", "delete-route6"},
        "IPv6 physical endpoint host route escaped the injected boundary");
}

void managedOwnedRoutesStayTemporaryUntilCreatedReceiptAndRejectChangedRows()
{
    using Result = devour::agent::WindowsOwnedRouteCreateResult;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto route = prefix(ipv4(0U, 0U, 0U, 0U), 0U);
    const auto guid = *api.routeInterfaceGuid(7U);
    expect(api.createOwnedRoute(7U, route, guid) == Result::Created && native->routes.front().Immortal == FALSE &&
        native->routes.front().ValidLifetime == devour::agent::WindowsOwnedRouteUnpublishedLifetimeSeconds,
        "unreceipted managed route was permanent");
    expect(api.createOwnedRoute(7U, route, guid) == Result::AlreadyExists && native->setRouteCalls == 0U,
        "AlreadyExists altered/adopted the existing row");
    expect(api.finalizeOwnedRoute(7U, route, guid) && native->routes.front().Immortal == TRUE,
        "receipted managed route could not become permanent");
    native->routes.front().Metric = 12U;
    const auto before = events.size();
    expect(!api.removeOwnedRoute(7U, route, guid) && events.size() == before + 2U && native->routes.size() == 1U,
        "changed foreign row was deleted by key alone");
    native->routes.front().Metric = 0U;
    expect(api.removeOwnedRoute(7U, route, guid) && api.removeOwnedRoute(7U, route, guid), "exact Created cleanup was not idempotent");
    native->ipv6Present = false;
    expect(api.createOwnedRoute(7U, prefix(ipv6({}), 0U), guid) == Result::NotApplicable,
        "positively absent IPv6 stack acquired a Created receipt or blocked IPv4");
}

void ownedRoutePromotionRequiresSuccessfulSetAndPermanentReadback()
{
    for (const bool physical : {false, true}) for (const bool silent : {false, true}) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        auto native = std::make_shared<FakeNativeApi>(events);
        WindowsWireGuardIpHelperApi api(guard, native);
        const auto guid = *api.routeInterfaceGuid(7U);
        const auto payload = prefix(ipv4(0U, 0U, 0U, 0U), 0U);
        const WindowsLanUnderlayRoute host{.interfaceLuid = 7U, .destination = ipv4(198, 51, 100, 9),
            .source = ipv4(192, 168, 1, 20), .nextHop = ipv4(192, 168, 1, 1), .metric = 17U};
        if (physical) expect(api.createOwnedPhysicalEndpointRoute(host, guid) == WindowsLanUnderlayCreateResult::Created, "host create failed");
        else expect(api.createOwnedRoute(7U, payload, guid) == devour::agent::WindowsOwnedRouteCreateResult::Created, "payload create failed");
        native->silentlyIgnoreRouteSet = silent;
        if (!silent) native->failOnce = "set-route4";
        expect(!(physical ? api.finalizeOwnedPhysicalEndpointRoute(host, guid) : api.finalizeOwnedRoute(7U, payload, guid)) &&
            native->routes.front().ValidLifetime == 30U && native->routes.front().Immortal == FALSE,
            "temporary route was accepted after promotion failed or failed readback");
    }
}

void existingPhysicalRouteCanOnlyBeBorrowedWithExactPermanentProof()
{
    for (unsigned variant = 0U; variant < 9U; ++variant) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        auto native = std::make_shared<FakeNativeApi>(events);
        WindowsWireGuardIpHelperApi api(guard, native);
        const auto route = ipv6PhysicalEndpointRoute();
        native->physicalUnderlay = route;
        const auto guid = *api.routeInterfaceGuid(route.interfaceLuid);
        expect(api.addPhysicalEndpointRoute(route) == WindowsLanUnderlayCreateResult::Created,
            "existing route fixture failed");
        auto& row = native->routes.front();
        if (variant == 1U) row.Immortal = FALSE;
        if (variant == 2U) row.ValidLifetime = 30U;
        if (variant == 3U) row.PreferredLifetime = 30U;
        if (variant == 4U) row.Metric ^= 1U;
        if (variant == 5U) row.Protocol = MIB_IPPROTO_LOCAL;
        if (variant == 6U) native->interfaceGuid[0] ^= 0x7fU;
        if (variant == 7U) native->physicalUnderlay->source.bytes[15] ^= 1U;
        if (variant == 8U) row.NextHop.Ipv6.sin6_addr.u.Byte[15] ^= 1U;
        const auto before = row;
        expect(api.canBorrowPermanentPhysicalEndpointRoute(route, guid) == (variant <= 1U) &&
            native->routes.size() == 1U && native->setRouteCalls == 0U &&
            std::memcmp(&before, &native->routes.front(), sizeof(before)) == 0,
            "borrow accepted temporary/mismatched route or modified the foreign row");
    }
}

void infiniteRouteLifetimesDoNotRequireTheImmortalFlag()
{
    for (const bool physical : {false, true}) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        auto native = std::make_shared<FakeNativeApi>(events);
        WindowsWireGuardIpHelperApi api(guard, native);
        const auto host = ipv6PhysicalEndpointRoute();
        const auto luid = physical ? host.interfaceLuid : 7U;
        const auto guid = *api.routeInterfaceGuid(luid);
        const auto payload = prefix(ipv4(0U, 0U, 0U, 0U), 0U);
        if (physical) {
            native->physicalUnderlay = host;
            expect(api.createOwnedPhysicalEndpointRoute(host, guid) == WindowsLanUnderlayCreateResult::Created,
                "permanent host fixture failed");
        } else expect(api.createOwnedRoute(luid, payload, guid) == devour::agent::WindowsOwnedRouteCreateResult::Created,
            "permanent payload fixture failed");
        native->reportImmortalFalseAfterSet = true;
        expect((physical ? api.finalizeOwnedPhysicalEndpointRoute(host, guid) : api.finalizeOwnedRoute(luid, payload, guid)) &&
            native->routes.front().Immortal == FALSE && native->routes.front().ValidLifetime == 0xffffffffU &&
            native->routes.front().PreferredLifetime == 0xffffffffU,
            "infinite route was refused only because Windows reported Immortal=false");
        if (physical) expect(api.canBorrowPermanentPhysicalEndpointRoute(host, guid), "infinite host route cannot be borrowed");
        expect(physical ? api.removeOwnedPhysicalEndpointRoute(host, guid) : api.removeOwnedRoute(luid, payload, guid),
            "Created cleanup refused a permanent lifetime with Immortal=false");
        expect(native->routes.empty(), "Created permanent route was not removed");
    }
}

void legacyHostRouteMetricsAreAdoptedReadOnly()
{
    for (const bool ipv6Family : {false, true}) {
        for (const auto oldMetric : {0x5242U, devour::agent::WindowsBypassRouteMetric}) {
            std::vector<std::string> events;
            auto guard = std::make_shared<FakeLeakGuard>(events);
            auto native = std::make_shared<FakeNativeApi>(events);
            WindowsWireGuardIpHelperApi api(guard, native);
            auto candidate = ipv6PhysicalEndpointRoute();
            if (!ipv6Family) candidate = {.interfaceLuid = 7U, .destination = ipv4(198,51,100,9),
                .source = ipv4(192,168,1,20), .nextHop = ipv4(192,168,1,1), .metric = 0x5242U};
            native->physicalUnderlay = candidate;
            auto existing = candidate; existing.metric = oldMetric;
            expect(api.addPhysicalEndpointRoute(existing) == WindowsLanUnderlayCreateResult::Created,
                "legacy host fixture failed");
            native->routes.front().Immortal = FALSE;
            const auto before = native->routes.front();
            const WireGuardEndpoint endpoint{.address = candidate.destination, .port = 51820U};
            const std::vector<std::array<std::uint8_t,16U>> exclusions{{0x11U}};
            const auto selected = api.selectPhysicalEndpointUnderlay(endpoint, exclusions);
            expect(selected == existing, "legacy marker/Immortal flag prevented read-only host-route adoption");
            native->physicalUnderlay = existing; // Native best-route observation returns the actual row's metric.
            const auto guid = *api.routeInterfaceGuid(existing.interfaceLuid);
            expect(api.existingPermanentPhysicalEndpointRoute(candidate, guid) == existing &&
                api.observePhysicalEndpointRoute(candidate),
                "compatible physical-route observation lost the actual old marker or source binding");
            expect(api.createOwnedPhysicalEndpointRoute(*selected, guid) == WindowsLanUnderlayCreateResult::AlreadyExists &&
                api.canBorrowPermanentPhysicalEndpointRoute(*selected, guid) && native->setRouteCalls == 0U &&
                native->routes.size() == 1U && std::memcmp(&before, &native->routes.front(), sizeof(before)) == 0,
                "adopting a compatible old row mutated it or transferred ownership");
            native->physicalUnderlay = candidate;
            native->routes.front().Metric = 17U;
            expect(!api.selectPhysicalEndpointUnderlay(endpoint, exclusions), "a foreign metric was silently changed/adopted");
            native->routes.front() = before; native->routes.front().ValidLifetime = 10U;
            expect(!api.selectPhysicalEndpointUnderlay(endpoint, exclusions), "a finite unowned row was treated as lasting");
            expect(native->setRouteCalls == 0U && native->routes.size() == 1U, "negative adoption mutated a foreign row");
        }
    }
}

void managedPhysicalCreateCrashLeavesOnlyBoundedTemporaryRoute()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto route = ipv6PhysicalEndpointRoute();
    const auto guid = *api.routeInterfaceGuid(route.interfaceLuid);
    expect(api.createOwnedPhysicalEndpointRoute(route, guid) == WindowsLanUnderlayCreateResult::Created &&
        native->routes.front().Immortal == FALSE && native->routes.front().ValidLifetime == 30U &&
        native->routes.front().PreferredLifetime == 30U && native->setRouteCalls == 0U,
        "physical create crash could leave a permanent unreceipted row");
    expect(!api.physicalEndpointRouteAbsent(route), "live provisional route was treated as expired");
    expect(api.createOwnedPhysicalEndpointRoute(route, guid) == WindowsLanUnderlayCreateResult::AlreadyExists && native->setRouteCalls == 0U,
        "physical AlreadyExists row was finalized without a Created receipt");
    expect(api.finalizeOwnedPhysicalEndpointRoute(route, guid) && native->routes.front().Immortal == TRUE &&
        native->routes.front().ValidLifetime == 0xffffffffU, "Created physical receipt could not finalize exact row");
    native->routes.front().Metric ^= 1U;
    expect(!api.removePhysicalEndpointRoute(route) && native->routes.size() == 1U,
        "physical replacement row was deleted");
    native->routes.clear(); // Isolated fake models OS expiry of the provisional row.
    expect(api.physicalEndpointRouteAbsent(route), "positive expiry/absence was not observed");
}

void managedCreatedReceiptDoesNotAuthorizeRecycledInterfaceLuid()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto guid = *api.routeInterfaceGuid(7U);
    const auto payload = prefix(ipv4(0U, 0U, 0U, 0U), 0U);
    const auto physical = ipv6PhysicalEndpointRoute();
    expect(api.createOwnedRoute(7U, payload, guid) == devour::agent::WindowsOwnedRouteCreateResult::Created &&
        api.createOwnedPhysicalEndpointRoute(physical, guid) == WindowsLanUnderlayCreateResult::Created,
        "GUID recycle fixture create failed");
    native->interfaceGuid[0] ^= 0x7fU;
    events.clear();
    expect(!api.finalizeOwnedRoute(7U, payload, guid) && !api.removeOwnedRoute(7U, payload, guid) &&
        !api.finalizeOwnedPhysicalEndpointRoute(physical, guid) && !api.removeOwnedPhysicalEndpointRoute(physical, guid) &&
        native->routes.size() == 2U && native->setRouteCalls == 0U &&
        std::ranges::all_of(events, [](const auto& event) { return event == "if-exists"; }),
        "Created receipt finalized/deleted a public matching row on a recycled foreign interface");
}

void routedVirtualAndPointToPointUnderlaysAreEligible()
{
    using devour::agent::isWindowsRoutedUnderlayInterface;
    for (const auto type : {IF_TYPE_PPP, IF_TYPE_WWANPP, IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211}) {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid.Value = 41U; row.OperStatus = IfOperStatusUp; row.Type = type;
        row.InterfaceAndOperStatusFlags.HardwareInterface =
            type == IF_TYPE_ETHERNET_CSMACD || type == IF_TYPE_IEEE80211;
        if (type == IF_TYPE_PPP) {
            const std::wstring pppoe = L"WAN Miniport (PPPOE)";
            std::copy(pppoe.begin(), pppoe.end(), row.Description);
        }
        row.MediaConnectState = MediaConnectStateUnknown;
        expect(isWindowsRoutedUnderlayInterface(row, type == IF_TYPE_PPP ?
                devour::agent::WindowsRasConnectionKind::Broadband : devour::agent::WindowsRasConnectionKind::Unknown),
            "routed PPP/LTE/virtual adapter was rejected as nonhardware");
        row.InterfaceAndOperStatusFlags.FilterInterface = TRUE;
        expect(!isWindowsRoutedUnderlayInterface(row), "filter adapter became an internet underlay");
        row.InterfaceAndOperStatusFlags.FilterInterface = FALSE;
        row.OperStatus = IfOperStatusDown;
        expect(!isWindowsRoutedUnderlayInterface(row), "down adapter became an internet underlay");
    }
    MIB_IF_ROW2 loop{};
    loop.InterfaceLuid.Value = 1U; loop.OperStatus = IfOperStatusUp; loop.Type = IF_TYPE_SOFTWARE_LOOPBACK;
    expect(!isWindowsRoutedUnderlayInterface(loop), "loopback became an internet underlay");
    MIB_IF_ROW2 vpn{};
    vpn.InterfaceLuid.Value = 42U; vpn.OperStatus = IfOperStatusUp;
    vpn.Type = IF_TYPE_ETHERNET_CSMACD;
    expect(!isWindowsRoutedUnderlayInterface(vpn), "unidentified software Ethernet became an outer underlay");
    for (const auto identity : {L"WireGuard Tunnel", L"Wintun Userspace Tunnel", L"TAP-Windows Adapter V9",
            L"Devour AWG", L"Devour Hy2", L"Devour Xray", L"OpenVPN TAP"}) {
        std::fill(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
        std::copy_n(identity, std::wcslen(identity), vpn.Description);
        expect(!isWindowsRoutedUnderlayInterface(vpn), "foreign VPN or Devour adapter became an outer underlay");
    }
    std::fill(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
    const std::wstring vswitch = L"Hyper-V Virtual Ethernet Adapter";
    std::copy(vswitch.begin(), vswitch.end(), vpn.Description);
    expect(isWindowsRoutedUnderlayInterface(vpn), "routed vSwitch underlay was rejected");
    for (const auto identity : {L"WAN Miniport (L2TP)", L"WAN Miniport (SSTP)",
            L"WAN Miniport (PPTP)", L"WAN Miniport (IKEv2)", L"RAS Async Adapter", L""}) {
        vpn.Type = IF_TYPE_PPP;
        std::fill(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
        std::copy_n(identity, std::wcslen(identity), vpn.Description);
        expect(!isWindowsRoutedUnderlayInterface(vpn), "RAS WAN Miniport became an outer internet underlay");
    }
    std::fill(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
    const std::wstring ppp = L"WAN Miniport (PPPOE)";
    std::copy(ppp.begin(), ppp.end(), vpn.Description);
    expect(isWindowsRoutedUnderlayInterface(vpn, devour::agent::WindowsRasConnectionKind::Broadband),
        "actual PPPoE underlay was rejected with RAS miniports");
    const std::wstring alias = L"Wi-Fi VPN WireGuard";
    std::copy(alias.begin(), alias.end(), vpn.Alias);
    expect(isWindowsRoutedUnderlayInterface(vpn, devour::agent::WindowsRasConnectionKind::Broadband),
        "user PPPoE alias became foreign VPN evidence");
    std::fill(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
    std::fill(std::begin(vpn.Alias), std::end(vpn.Alias), L'\0');
    const std::wstring localizedPpp = L"Высокоскоростное подключение";
    std::copy(localizedPpp.begin(), localizedPpp.end(), vpn.Description);
    std::copy(localizedPpp.begin(), localizedPpp.end(), vpn.Alias);
    expect(isWindowsRoutedUnderlayInterface(vpn, devour::agent::WindowsRasConnectionKind::Broadband) &&
        !isWindowsRoutedUnderlayInterface(vpn, devour::agent::WindowsRasConnectionKind::Vpn) &&
        !isWindowsRoutedUnderlayInterface(vpn, devour::agent::WindowsRasConnectionKind::Unknown),
        "localized PPP did not follow independently bound RAS broadband evidence");
    vpn.Type = IF_TYPE_ETHERNET_CSMACD;
    expect(!isWindowsRoutedUnderlayInterface(vpn), "PPPoE description without PPP type authorized software Ethernet");
    std::fill(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
    const std::wstring physical = L"Intel(R) Ethernet Connection";
    std::copy(physical.begin(), physical.end(), vpn.Description);
    vpn.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    expect(isWindowsRoutedUnderlayInterface(vpn), "physical adapter with VPN in user alias was rejected");
    vpn.InterfaceAndOperStatusFlags.HardwareInterface = FALSE;
    std::fill(std::begin(vpn.Description), std::end(vpn.Description), L'\0');
    std::fill(std::begin(vpn.Alias), std::end(vpn.Alias), L'\0');
    const std::wstring forgedAlias = L"vEthernet trusted LAN";
    std::copy(forgedAlias.begin(), forgedAlias.end(), vpn.Alias);
    expect(!isWindowsRoutedUnderlayInterface(vpn), "user alias alone authorized unidentified virtual Ethernet");
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    auto onLink = lanUnderlay(); onLink.nextHop = {};
    expect(devour::agent::isValidWindowsPhysicalEndpointRoute(onLink) &&
        api.addPhysicalEndpointRoute(onLink) == WindowsLanUnderlayCreateResult::Created &&
        native->routes.back().NextHop.Ipv4.sin_addr.S_un.S_addr == 0U &&
        api.removePhysicalEndpointRoute(onLink) && native->routes.empty(),
        "point-to-point on-link endpoint route was rejected or did not retain exact ownership");
}

void disabledIpv6RequiresPositiveFamilyAndIdentityProof()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto missing = prefix(ipv6({0xfdU, 0x42U}), 126U);
    expect(!api.claimUserspaceAddress(7U, missing), "a missing IPv6 address was treated as disabled IPv6");
    native->ipv6Present = false;
    expect(devour::agent::windowsIpv6FamilyAbsent(7U, native->interfaceGuid, *native) &&
        api.claimUserspaceAddress(7U, missing), "verified disabled IPv6 prevented userspace address adoption");
    native->familySnapshotAvailable = false;
    expect(!api.claimUserspaceAddress(7U, missing), "failed family snapshot authorized missing IPv6");
    native->familySnapshotAvailable = true;
    native->contradictIpv6Absence = true;
    expect(!api.claimUserspaceAddress(7U, missing), "contradictory IPv6 row authorized missing IPv6");
    native->contradictIpv6Absence = false;
    auto wrongGuid = native->interfaceGuid; wrongGuid[0] ^= 1U;
    expect(!devour::agent::windowsIpv6FamilyAbsent(7U, wrongGuid, *native), "foreign GUID authorized disabled family");
    native->failOnce = "get-if6";
    expect(!devour::agent::windowsIpv6FamilyAbsent(7U, native->interfaceGuid, *native), "access denied meant disabled IPv6");
    native->interfacePresent = false;
    expect(!api.claimUserspaceAddress(7U, missing), "vanished adapter meant disabled IPv6");
}

void dualStackPlanRetainsIpv4WhenIpv6FamilyIsAbsent()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    native->ipv6Present = false;
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(guard, native);
    WindowsWireGuardNetworkPolicy policy(api, std::make_shared<FakeJournal>());
    auto config = configuration();
    config.interfaceConfiguration.addresses.push_back(prefix(ipv6({0xfdU, 0x42U}), 126U));
    config.interfaceConfiguration.dnsServers.push_back(ipv6({0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U}));
    expect(policy.prepare(7U, config) && native->familySnapshotCalls == 1U,
        "one prepare plan repeated the disabled-family decision for capture/address/MTU");
    expect(policy.commit(7U, config) && native->familySnapshotCalls == 2U,
        "one commit plan repeated the disabled-family decision for routes/DNS");
    expect(policy.observe(7U, config),
        "disabled IPv6 prevented an IPv4 address/routes/MTU/DNS commit");
    expect(native->addresses.size() == 1U && native->addresses.front().Address.si_family == AF_INET &&
        native->dns.dnsServers == std::vector<WireGuardIpAddress>{ipv4(1U, 1U, 1U, 1U)},
        "disabled-family payload published unusable IPv6 addresses or DNS");
    const auto familyChecks = native->familySnapshotCalls;
    expect(policy.observe(7U, config) && native->familySnapshotCalls == familyChecks + 1U,
        "one observation re-read the disabled IPv6 family independently for MTU/routes/DNS");
}

void activeRouteCoverageSelectsSessionIpv6Protection()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    auto expected = plan();
    const auto expectsLimited = [&](const bool limited) {
        expect(api.configureSessionIpv6Protection(7U, expected) &&
            guard->lastIpv6Protection == std::pair<std::uint64_t, bool>{7U, limited},
            "payload default or effective IPv6 stack selected the wrong session guard");
    };
    expectsLimited(false);
    expected.routes.back() = prefix(ipv6({}), 1U);
    expected.routes.push_back(prefix(ipv6({0x80U}), 1U));
    expectsLimited(false);
    native->ipv6Present = false;
    expectsLimited(true);
    native->ipv6Present = true;
    expected.routes = {prefix(ipv4(0U, 0U, 0U, 0U), 0U), prefix(ipv6({0xfdU}), 8U)};
    expectsLimited(true);
    expected.endpointOnly = true;
    guard->lastIpv6Protection.reset();
    expect(api.configureSessionIpv6Protection(7U, expected) && !guard->lastIpv6Protection,
        "an endpoint-only reserve acquired a payload IPv6 policy");
}

void bypassReceiptsSurviveRestartAndNeverAdoptForeignRows()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    native->onInterfaceRead = [](auto& row) { row.OperStatus = IfOperStatusUp; };
    auto journal = std::make_shared<FakeBypassJournal>();
    const devour::agent::WindowsBypassRoute route{.interfaceLuid = 7U,
        .prefix = prefix(ipv4(8U, 8U, 8U, 0U), 24U), .nextHop = ipv4(192U, 0U, 2U, 1U)};
    WindowsWireGuardIpHelperApi first(guard, native, journal);
    journal->onCommitted = [&] { events.push_back("bypass-journal-commit"); };
    expect(first.recoverJournaledBypassRoutes() && first.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created &&
        journal->receipts.size() == 1U && journal->receipts.front().interfaceGuid == native->interfaceGuid,
        "Created bypass route did not publish its exact durable GUID receipt");
    expect(native->createdRoutes.front().Immortal == FALSE && native->createdRoutes.front().ValidLifetime == 30U &&
        native->createdRoutes.front().PreferredLifetime == 30U && native->routes.front().Immortal == TRUE &&
        std::ranges::find(events, "bypass-journal-commit") < std::ranges::find(events, "set-route4"),
        "unpublished bypass was lasting or became lasting before its durable Created receipt");
    const auto ownRow = native->routes.front();
    expect(first.observeBypassRoute(route), "Created bypass receipt could not prove its current exact row");
    native->routes.front().Metric += 1U;
    expect(!first.observeBypassRoute(route), "changed bypass metric passed answer publication proof");
    native->routes.front() = ownRow;
    native->routes.front().ValidLifetime = 7U;
    native->routes.front().PreferredLifetime = 7U;
    expect(!first.observeBypassRoute(route), "finite unpublished bypass lifetime authorized a DNS answer");
    native->routes.front().ValidLifetime = 0U;
    native->routes.front().PreferredLifetime = 0U;
    expect(!first.observeBypassRoute(route), "expired bypass lifetime authorized a DNS answer");
    native->routes.front() = ownRow;
    native->onInterfaceRead = [](auto& row) { row.OperStatus = IfOperStatusDown; };
    expect(!first.observeBypassRoute(route), "down underlay authorized a DNS answer");
    native->onInterfaceRead = [](auto& row) { row.OperStatus = IfOperStatusUp; };
    native->interfaceGuid[0] ^= 1U;
    expect(!first.observeBypassRoute(route), "recycled bypass LUID passed its prior GUID receipt");
    native->interfaceGuid[0] ^= 1U;
    native->routes.clear();
    expect(!first.observeBypassRoute(route), "missing bypass route passed cached receipt proof");
    native->routes = {ownRow};
    auto foreignRow = ownRow;
    foreignRow.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b1 = 9U;
    native->routes.push_back(foreignRow);
    WindowsWireGuardIpHelperApi restart(guard, native, journal);
    expect(restart.recoverJournaledBypassRoutes() && journal->receipts.empty() &&
        native->routes.size() == 1U && sameRouteKey(native->routes.front(), foreignRow),
        "startup deleted a metric-only foreign route or retained its journaled Created route");
    native->routes = {ownRow};
    expect(restart.addBypassRoute(route) == WindowsLanUnderlayCreateResult::AlreadyExists && journal->receipts.empty() &&
        !restart.removeBypassRoute(route) && !restart.observeBypassRoute(route) && native->routes.size() == 1U,
        "AlreadyExists granted durable ownership or authorized deletion");
    native->routes.clear();
    journal->failWrite = true;
    expect(restart.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Failure && native->routes.empty() && journal->receipts.empty(),
        "failed receipt publication left a bypass route without durable ownership");
    journal->failWrite = false;
    native->failOnce = "set-route4";
    expect(restart.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Failure && native->routes.empty() && journal->receipts.empty(),
        "failed promotion left a lasting row or lost its exact cleanup obligation");
    expect(restart.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created, "second receipt creation failed");
    // Crash after durable publication but before promotion: startup must also
    // reconcile its exact short-lived row, without needing its old process.
    native->routes.front().Immortal = FALSE;
    native->routes.front().ValidLifetime = 7U;
    native->routes.front().PreferredLifetime = 7U;
    WindowsWireGuardIpHelperApi interruptedPromotion(guard, native, journal);
    expect(interruptedPromotion.recoverJournaledBypassRoutes() && native->routes.empty() && journal->receipts.empty(),
        "durable short-lived Created row survived interrupted promotion recovery");
    expect(restart.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created, "recycled-GUID fixture creation failed");
    native->interfaceGuid[0] ^= 1U;
    WindowsWireGuardIpHelperApi recycled(guard, native, journal);
    expect(recycled.recoverJournaledBypassRoutes() && journal->receipts.empty() && native->routes.size() == 1U,
        "a recycled LUID authorized removal on a different interface GUID");
}

void staleBypassRoutesBlockFullTunnelAdmissionUntilRecovered()
{
    using devour::agent::protection::ProtectionError;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto journal = std::make_shared<FakeBypassJournal>();
    const devour::agent::WindowsBypassRoute route{.interfaceLuid = 7U,
        .prefix = prefix(ipv4(8U, 8U, 8U, 9U), 32U), .nextHop = ipv4(192U, 0U, 2U, 1U)};
    {
        WindowsWireGuardIpHelperApi first(guard, native, journal);
        expect(first.recoverJournaledBypassRoutes() && first.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created &&
            native->routes.size() == 1U && native->routes.front().Immortal == TRUE,
            "pre-crash session did not leave a durable physical bypass host route");
    }
    auto foreignRow = native->routes.front();
    foreignRow.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b1 = 9U;
    native->routes.push_back(foreignRow);

    WindowsWireGuardIpHelperApi restarted(guard, native, journal);
    std::atomic<bool> authorizationBlocked{false};
    const auto admission = [&] {
        return devour::agent::revalidateWindowsBootstrapConnectionAdmission(authorizationBlocked,
            !restarted.startupBypassRouteRecoveryComplete(), [] { return true; });
    };
    journal->failLoad = true;
    expect(!restarted.recoverJournaledBypassRoutes() && admission() == ProtectionError::CleanupRequired,
        "unreadable bypass journal admitted a new tunnel");
    journal->failLoad = false;
    for (unsigned attempt = 0U; attempt < 2U; ++attempt) {
        native->failOnce = "delete-route4";
        expect(!restarted.recoverJournaledBypassRoutes() && admission() == ProtectionError::CleanupRequired &&
            journal->receipts.size() == 1U && native->routes.size() == 2U &&
            restarted.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Failure,
            "incomplete bypass recovery allowed a tunnel or lost the exact physical route receipt");
    }
    expect(restarted.recoverJournaledBypassRoutes() && journal->receipts.empty() &&
        native->routes.size() == 1U && sameRouteKey(native->routes.front(), foreignRow) &&
        admission() == ProtectionError::None,
        "successful retry did not admit a new tunnel or deleted a foreign route");
    expect(restarted.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created &&
        restarted.recoverJournaledBypassRoutes() && journal->receipts.size() == 1U && native->routes.size() == 2U,
        "a later startup retry retired a newly created live bypass route");
}

void finalizedBypassWithChangedMetricBlocksStartupAdmission()
{
    using namespace devour::agent;
    using protection::ProtectionError;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto journal = std::make_shared<FakeBypassJournal>();
    const WindowsBypassRoute route{.interfaceLuid = 7U,
        .prefix = prefix(ipv4(8U, 8U, 8U, 9U), 32U), .nextHop = ipv4(192U, 0U, 2U, 1U)};
    {
        WindowsWireGuardIpHelperApi first(guard, native, journal);
        expect(first.recoverJournaledBypassRoutes() && first.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created &&
            native->routes.size() == 1U && native->routes.front().Immortal == TRUE && journal->receipts.size() == 1U,
            "pre-crash session did not finalize a receipted physical bypass host route");
    }
    const auto receipt = journal->receipts;
    const auto metric = ++native->routes.front().Metric;
    events.clear();
    WindowsWireGuardIpHelperApi restarted(guard, native, journal);
    std::atomic<bool> authorizationBlocked{false};
    expect(!restarted.recoverJournaledBypassRoutes() &&
        revalidateWindowsBootstrapConnectionAdmission(authorizationBlocked,
            !restarted.startupBypassRouteRecoveryComplete(), [] { return true; }) == ProtectionError::CleanupRequired &&
        journal->receipts == receipt && native->routes.size() == 1U && native->routes.front().Metric == metric &&
        std::ranges::find(events, "delete-route4") == events.end(),
        "startup forgot or deleted its finalized bypass route after an in-place metric change");
}

void crashBoundariesKeepBypassRowsReceipted()
{
    using namespace devour::agent;
    using protection::ProtectionError;
    for (const bool batch : {false, true}) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        auto native = std::make_shared<FakeNativeApi>(events);
        auto journal = std::make_shared<FakeBypassJournal>();
        const WindowsBypassRoute route{.interfaceLuid = 7U,
            .prefix = prefix(ipv4(8U, 8U, 8U, 9U), 32U), .nextHop = ipv4(192U, 0U, 2U, 1U)};
        native->onInterfaceRead = [](auto& row) { row.OperStatus = IfOperStatusUp; };
        WindowsWireGuardIpHelperApi api(guard, native, journal);
        expect(api.recoverJournaledBypassRoutes(), "empty route journal blocked fixture startup");

        const auto recoverCrashSnapshot = [&](const bool rowCreated) {
            if (journal->receipts.size() != 1U || journal->receipts.front().route != route ||
                native->routes.size() != (rowCreated ? 1U : 0U)) return false;
            std::vector<std::string> restartEvents;
            auto restartedNative = std::make_shared<FakeNativeApi>(restartEvents);
            auto restartedJournal = std::make_shared<FakeBypassJournal>();
            restartedNative->routes = native->routes;
            restartedJournal->receipts = journal->receipts;
            WindowsWireGuardIpHelperApi restarted(guard, restartedNative, restartedJournal);
            return !restarted.startupBypassRouteRecoveryComplete() && restarted.recoverJournaledBypassRoutes() &&
                restarted.startupBypassRouteRecoveryComplete() && restartedNative->routes.empty() &&
                restartedJournal->receipts.empty();
        };
        bool beforeCreate = false, afterCreate = false;
        std::vector<WindowsBypassRouteReceipt> intents;
        journal->onCommitted = [&] {
            beforeCreate = recoverCrashSnapshot(false);
            intents = journal->receipts;
        };
        native->onRouteCreate = [&](const auto& row) {
            if (!row.Immortal) afterCreate = recoverCrashSnapshot(true);
        };
        expect((batch ? api.addRoutingRulesBypassRoutes({route}) :
            api.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created) && beforeCreate && afterCreate,
            "bypass route publication did not exercise both crash boundaries");

        std::vector<std::string> restartEvents;
        auto restartedNative = std::make_shared<FakeNativeApi>(restartEvents);
        auto restartedJournal = std::make_shared<FakeBypassJournal>();
        auto foreign = native->routes.front();
        ++foreign.Metric;
        restartedNative->routes = {foreign};
        restartedJournal->receipts = intents;
        WindowsWireGuardIpHelperApi restarted(guard, restartedNative, restartedJournal);
        std::atomic<bool> authorizationBlocked{false};
        const auto admission = [&] {
            return revalidateWindowsBootstrapConnectionAdmission(authorizationBlocked,
                !restarted.startupBypassRouteRecoveryComplete(), [] { return true; });
        };
        expect(!restarted.recoverJournaledBypassRoutes() && admission() == ProtectionError::CleanupRequired &&
            restartedJournal->receipts == intents &&
            restartedNative->routes.size() == 1U && sameRouteKey(restartedNative->routes.front(), foreign) &&
            restartedNative->routes.front().Metric == foreign.Metric &&
            std::ranges::find(restartEvents, "delete-route4") == restartEvents.end(),
            "startup touched a foreign row or admitted a tunnel while its exact-key intent was pending");
        restartedNative->routes.clear();
        expect(restarted.recoverJournaledBypassRoutes() && restartedJournal->receipts.empty() &&
            admission() == ProtectionError::None && std::ranges::find(restartEvents, "delete-route4") == restartEvents.end(),
            "retry did not retire the intent and reopen admission after the foreign row disappeared");
    }
}

void routingRulesBatchPublishesAndRecoversOnlyCreatedRoutes()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto journal = std::make_shared<FakeBypassJournal>();
    native->onInterfaceRead = [](auto& row) { row.OperStatus = IfOperStatusUp; };
    journal->onCommitted = [&] { events.push_back("bypass-journal-commit"); };
    WindowsWireGuardIpHelperApi api(guard, native, journal);
    expect(api.recoverJournaledBypassRoutes(), "empty routing rules journal failed recovery");

    std::vector<devour::agent::WindowsBypassRoute> routes;
    for (unsigned index = 0U; index < 513U; ++index) {
        routes.push_back({.interfaceLuid = 7U,
            .prefix = prefix(ipv4(198U, 18U, static_cast<std::uint8_t>(index / 256U),
                static_cast<std::uint8_t>(index % 256U)), 32U),
            .nextHop = ipv4(192U, 0U, 2U, 1U)});
    }
    expect(api.addRoutingRulesBypassRoutes(routes) && journal->receipts.size() == routes.size() &&
        journal->writes == 2U, "routing rules could not publish two provisional journal chunks");
    expect(std::ranges::all_of(native->createdRoutes, [](const auto& row) {
            return !row.Immortal && row.ValidLifetime == 30U && row.PreferredLifetime == 30U;
        }) && std::ranges::find(events, "bypass-journal-commit") < std::ranges::find(events, "set-route4"),
        "a batch row became permanent before publication of its Created receipt");
    unsigned snapshots = 0U;
    native->onRouteSnapshot = [&] { ++snapshots; };
    events.clear();
    expect(api.observeRoutingRulesBypassRoutes(routes) && snapshots == 1U &&
        std::ranges::find(events, "get-route4") == events.end(),
        "large batch route verification did not use one exact snapshot");

    const auto owned = native->routes.back();
    native->routes.back().Metric += 1U;
    expect(!api.observeRoutingRulesBypassRoutes(routes) && !api.removeRoutingRulesBypassRoutes(routes) &&
        journal->receipts.size() == 1U && native->routes.size() == 1U,
        "batch cleanup accepted a changed row or lost its unresolved receipt");
    native->routes.back() = owned;
    expect(api.removeRoutingRulesBypassRoutes(routes) && api.removeRoutingRulesBypassRoutes(routes) &&
        journal->receipts.empty() && native->routes.empty(), "batch cleanup was not idempotent after retry");

    native->routes.push_back(owned);
    expect(!api.addRoutingRulesBypassRoutes(routes) && journal->receipts.empty() && native->routes.size() == 1U &&
        api.removeRoutingRulesBypassRoutes(routes) && native->routes.size() == 1U,
        "AlreadyExists granted a receipt or successful rollback deleted a foreign row");
    native->routes.clear();
    journal->failWrite = true;
    expect(!api.addRoutingRulesBypassRoutes(routes) && journal->receipts.empty() && native->routes.empty(),
        "failed batch CAS left provisional rows unnecessarily");
    journal->failWrite = false;
    native->failOnce = "set-route4";
    expect(!api.addRoutingRulesBypassRoutes(routes) && journal->receipts.empty() && native->routes.empty(),
        "failed batch promotion left an active route or cleanup debt");
}

void pppOnLinkBypassRoutesRetainExactCleanupAuthority()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto journal = std::make_shared<FakeBypassJournal>();
    WindowsWireGuardIpHelperApi api(guard, native, journal);
    const devour::agent::WindowsBypassRoute route{.interfaceLuid = 7U,
        .prefix = prefix(ipv4(8U,8U,8U,0U),24U), .nextHop = ipv4(0U,0U,0U,0U)};
    expect(api.recoverJournaledBypassRoutes() &&
        api.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Failure && native->routes.empty(),
        "an on-link gateway authorized an ordinary Ethernet bypass");
    native->interfaceType = IF_TYPE_PPP;
    expect(api.addBypassRoute(route) == WindowsLanUnderlayCreateResult::Created && journal->receipts.size() == 1U &&
        journal->receipts.front().route.nextHop == route.nextHop,
        "a verified PPP underlay's 0.0.0.0 next hop was treated as missing gateway");
    WindowsWireGuardIpHelperApi restarted(guard, native, journal);
    expect(restarted.recoverJournaledBypassRoutes() && native->routes.empty() && journal->receipts.empty(),
        "on-link PPP bypass lost its exact GUID/prefix cleanup receipt after restart");
}

void dnsObservationUsesCanonicalSetsAndPreservesWriterPriority()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    native->dnsReadbackReorders = true;
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(guard, native);
    WindowsWireGuardNetworkPolicy policy(api, std::make_shared<FakeJournal>());
    auto config = configuration();
    const auto a = ipv4(9U, 9U, 9U, 9U);
    const auto b = ipv4(1U, 1U, 1U, 1U);
    const auto c = ipv6({0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U});
    const auto d = ipv6({0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0x10U, 0x01U});
    config.interfaceConfiguration.dnsServers = {c, a, d, b};
    expect(policy.prepare(7U, config) && policy.commit(7U, config) && policy.observe(7U, config),
        "canonical-equivalent Windows DNS publication was rejected");
    expect(native->dns.dnsServers == std::vector<WireGuardIpAddress>{a, b, c, d},
        "canonical observation changed the writer's per-family DNS priority");
    native->dns.profileDnsServers.erase(native->dns.profileDnsServers.begin());
    expect(!policy.observe(7U, config), "missing member of the configured DNS set was accepted");
}
void lanUnderlayExistingRouteIsReportedWithoutAdoption()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = lanUnderlay();
    expect(api.addLanUnderlayRoute(expected) == WindowsLanUnderlayCreateResult::Created,
        "LAN existing-route fixture failed");
    native->routes.front().Metric += 1U;
    events.clear();
    expect(api.addLanUnderlayRoute(expected) == WindowsLanUnderlayCreateResult::AlreadyExists &&
        native->routes.size() == 1U && native->routes.front().Metric == expected.metric + 1U &&
        events == std::vector<std::string>{"create-route4"},
        "pre-existing LAN route was adopted, changed, observed or deleted");
    native->createRouteResult = ERROR_ALREADY_EXISTS;
    expect(api.addLanUnderlayRoute(expected) == WindowsLanUnderlayCreateResult::AlreadyExists,
        "alternate native already-exists status was not preserved");
    native->createRouteResult = ERROR_ACCESS_DENIED;
    expect(api.addLanUnderlayRoute(expected) == WindowsLanUnderlayCreateResult::Failure,
        "native LAN create failure was concealed");
}

void lanUnderlayForeignRowsAreNeverObservedOrDeleted()
{
    const std::vector<std::function<void(MIB_IPFORWARD_ROW2&)>> mutations{
        [](auto& row) { ++row.Metric; },
        [](auto& row) { row.Protocol = MIB_IPPROTO_LOCAL; },
        [](auto& row) { row.NextHop.Ipv4.sin_addr.S_un.S_un_b.s_b4 = 254U; },
        [](auto& row) { ++row.InterfaceLuid.Value; },
        [](auto& row) { row.DestinationPrefix.PrefixLength = 24U; },
        [](auto& row) { row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_un_b.s_b4 = 10U; },
    };
    for (const auto& mutate : mutations) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        auto native = std::make_shared<FakeNativeApi>(events);
        WindowsWireGuardIpHelperApi api(guard, native);
        const auto expected = lanUnderlay();
        native->underlay = expected;
        expect(api.addLanUnderlayRoute(expected) == WindowsLanUnderlayCreateResult::Created,
            "LAN foreign-route fixture failed");
        // Simulate a changed native readback even when its returned key differs.
        // The wrapper must validate the returned row, not trust lookup success.
        native->routeReadOverride = native->routes.front();
        mutate(*native->routeReadOverride);
        events.clear();
        expect(!api.observeLanUnderlayRoute(expected) && !api.removeLanUnderlayRoute(expected),
            "foreign LAN metric, gateway, protocol or route identity was accepted");
        expect(native->routes.size() == 1U &&
            events == std::vector<std::string>{"get-route4", "get-route4"},
            "foreign LAN readback reached native observation or deletion");
    }
}

void lanUnderlayMissingCleanupIsIdempotentAndReadFailureIsClosed()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = lanUnderlay();
    expect(api.removeLanUnderlayRoute(expected) && api.removeLanUnderlayRoute(expected) &&
        !api.observeLanUnderlayRoute(expected), "missing LAN route cleanup was not idempotent");
    native->failOnce = "get-route4";
    expect(!api.removeLanUnderlayRoute(expected), "LAN lookup failure was treated as absence");
    expect(std::ranges::none_of(events, [](const auto& event) { return event == "delete-route4"; }),
        "absent or unreadable LAN route reached deletion");
    events.clear();
    auto invalid = expected;
    invalid.source = {};
    expect(api.addLanUnderlayRoute(invalid) == WindowsLanUnderlayCreateResult::Failure &&
        !api.observeLanUnderlayRoute(invalid) && !api.removeLanUnderlayRoute(invalid) && events.empty(),
        "invalid physical LAN source reached a native call");
}

void lanEndpointObservationRequiresGuardAndUnderlayWithoutDnsFallback()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto underlay = lanUnderlay();
    native->underlay = underlay;
    WindowsWireGuardNetworkPlan expected;
    expected.endpoint = {.address = underlay.destination, .port = 443U};
    expected.routes = {prefix(ipv4(172U, 20U, 0U, 0U), 16U)};
    expected.lanOnly = true;
    expected.endpointTcp = true;
    expected.endpointOnly = true;
    expected.underlayRoute = underlay;
    expect(api.installLanLeakGuard(71U, expected) && guard->lanTcp && guard->lanEndpointOnly &&
        guard->lanRoutes == expected.routes, "LAN endpoint guard lost its exact policy flags");
    expect(api.addLanUnderlayRoute(underlay) == WindowsLanUnderlayCreateResult::Created,
        "LAN endpoint observation fixture failed");
    events.clear();
    native->failOnce = "dns-read";
    expect(api.observe(71U, expected) && events == std::vector<std::string>{
        "lan-guard-observe", "get-route4", "lan-underlay-observe"} && native->failOnce == "dns-read",
        "LAN bootstrap required DNS, MTU or interface-address fallback");
    guard->succeeds = false;
    events.clear();
    expect(!api.observe(71U, expected) && events == std::vector<std::string>{"lan-guard-observe"},
        "LAN bootstrap accepted absent protection");
    guard->succeeds = true;
    native->underlayHealthy = false;
    expect(!api.observe(71U, expected), "LAN bootstrap accepted an unhealthy physical underlay");
    native->underlayHealthy = true;
    expected.underlayRoute.reset();
    expect(!api.observe(71U, expected), "LAN bootstrap accepted a missing underlay binding");
    expected.dnsServers = {ipv4(1U, 1U, 1U, 1U)};
    events.clear();
    expect(!api.installLanLeakGuard(71U, expected) && events.empty(),
        "LAN guard installed a policy with DNS fallback");
}

void lanRouteConflictDecisionUsesExactInjectedRequest()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const std::vector<WireGuardIpPrefix> routes{
        prefix(ipv4(172U, 20U, 0U, 0U), 16U), prefix(ipv4(10U, 42U, 8U, 0U), 24U)};
    expect(!api.lanRoutesConflictFree(71U, routes) && native->conflictLuid == 71U &&
        native->conflictRoutes == routes, "LAN conflict rejection or exact request was lost");
    native->conflictFree = true;
    expect(api.lanRoutesConflictFree(71U, routes) &&
        events == std::vector<std::string>{"lan-conflicts", "lan-conflicts"},
        "LAN conflict decision escaped the native boundary or mutated routes");
}

[[nodiscard]] MIB_UNICASTIPADDRESS_ROW lanAddressRow(
    const std::uint64_t luid, const WireGuardIpAddress& address, const std::uint8_t length)
{
    MIB_UNICASTIPADDRESS_ROW row{};
    row.InterfaceLuid.Value = luid;
    row.Address.si_family = AF_INET;
    std::memcpy(&row.Address.Ipv4.sin_addr, address.bytes.data(), 4U);
    row.OnLinkPrefixLength = length;
    return row;
}

void lanConflictsRejectPhysicalAndOtherVpnButExcludeOwnedInterface()
{
    using devour::agent::windowsLanRoutesConflictFreeAgainstAddresses;
    const std::vector<WireGuardIpPrefix> requested{prefix(ipv4(172U, 20U, 0U, 0U), 16U)};
    const std::vector<MIB_UNICASTIPADDRESS_ROW> disjoint{
        lanAddressRow(41U, ipv4(192U, 168U, 20U, 7U), 24U),
        lanAddressRow(7U, ipv4(10U, 66U, 0U, 2U), 32U)};
    expect(windowsLanRoutesConflictFreeAgainstAddresses(71U, requested, disjoint),
        "disjoint physical and VPN on-link networks blocked LAN routes");
    for (const auto luid : {41U, 7U}) {
        const std::vector<MIB_UNICASTIPADDRESS_ROW> overlapping{
            lanAddressRow(luid, ipv4(172U, 20U, 8U, 9U), 24U)};
        expect(!windowsLanRoutesConflictFreeAgainstAddresses(71U, requested, overlapping),
            "physical or other-VPN on-link overlap was ignored");
    }
    auto own = disjoint;
    own.push_back(lanAddressRow(71U, ipv4(172U, 20U, 8U, 9U), 16U));
    expect(windowsLanRoutesConflictFreeAgainstAddresses(71U, requested, own),
        "the owned LAN interface was treated as a foreign route conflict");
}

void lanConflictsCoverBothNestedDirectionsAndExactBoundaries()
{
    using devour::agent::windowsLanRoutesConflictFreeAgainstAddresses;
    const auto check = [](const WireGuardIpPrefix& route,
                          const WireGuardIpAddress& address, const std::uint8_t prefixLength) {
        const std::array<WireGuardIpPrefix, 1U> requested{route};
        const std::array<MIB_UNICASTIPADDRESS_ROW, 1U> observed{
            lanAddressRow(41U, address, prefixLength)};
        return windowsLanRoutesConflictFreeAgainstAddresses(71U, requested, observed);
    };
    expect(!check(prefix(ipv4(10U, 42U, 8U, 0U), 24U), ipv4(10U, 42U, 1U, 7U), 16U),
        "a broader existing subnet did not conflict with a nested LAN route");
    expect(!check(prefix(ipv4(10U, 42U, 0U, 0U), 16U), ipv4(10U, 42U, 8U, 7U), 24U),
        "a nested existing subnet did not conflict with a broader LAN route");
    expect(!check(prefix(ipv4(10U, 42U, 8U, 0U), 24U), ipv4(10U, 42U, 8U, 7U), 24U),
        "equal on-link networks did not conflict");
    expect(!check(prefix(ipv4(10U, 42U, 8U, 7U), 32U), ipv4(10U, 42U, 8U, 7U), 32U),
        "an exact host-route overlap did not conflict");
    expect(check(prefix(ipv4(10U, 42U, 8U, 7U), 32U), ipv4(10U, 42U, 8U, 8U), 32U) &&
        check(prefix(ipv4(10U, 42U, 8U, 0U), 24U), ipv4(10U, 42U, 9U, 7U), 24U),
        "adjacent disjoint hosts or subnets were rejected");
}

void lanConflictValidationRejectsMalformedRoutesAndReadback()
{
    using devour::agent::windowsLanRoutesConflictFreeAgainstAddresses;
    const std::vector<MIB_UNICASTIPADDRESS_ROW> emptyAddresses;
    const std::vector<WireGuardIpPrefix> valid{prefix(ipv4(172U, 20U, 0U, 0U), 16U)};
    expect(!windowsLanRoutesConflictFreeAgainstAddresses(0U, valid, emptyAddresses),
        "a missing owned interface identity passed conflict validation");
    const std::vector<std::vector<WireGuardIpPrefix>> invalid{
        {}, {prefix(ipv4(0U, 0U, 0U, 0U), 0U)},
        {prefix(ipv4(172U, 20U, 0U, 0U), 33U)},
        {prefix(ipv4(172U, 20U, 0U, 1U), 16U)},
        {prefix(ipv6({}), 64U)},
        {prefix(ipv4(172U, 20U, 0U, 0U), 16U), prefix(ipv4(172U, 20U, 8U, 0U), 24U)}};
    for (const auto& requested : invalid) {
        expect(!windowsLanRoutesConflictFreeAgainstAddresses(71U, requested, emptyAddresses),
            "malformed LAN routes passed validation against an empty native table");
    }
    const std::vector<std::function<void(MIB_UNICASTIPADDRESS_ROW&)>> mutations{
        [](auto& row) { row.OnLinkPrefixLength = 33U; },
        [](auto& row) { row.InterfaceLuid.Value = 0U; },
        [](auto& row) { row.Address.si_family = AF_UNSPEC; },
        [](auto& row) { row.Address.si_family = AF_INET6; },
        [](auto& row) { row.InterfaceLuid.Value = 71U; row.OnLinkPrefixLength = 33U; },
    };
    for (const auto& mutate : mutations) {
        std::array<MIB_UNICASTIPADDRESS_ROW, 1U> malformed{
            lanAddressRow(41U, ipv4(192U, 168U, 20U, 7U), 24U)};
        mutate(malformed.front());
        expect(!windowsLanRoutesConflictFreeAgainstAddresses(71U, valid, malformed),
            "invalid native LUID, address family or prefix was treated as conflict-free");
    }
}

[[nodiscard]] WindowsWireGuardNetworkPlan tapLanPlan()
{
    WindowsWireGuardNetworkPlan expected;
    expected.interfaceAddresses = {prefix(ipv4(10U, 8U, 0U, 13U), 30U)};
    expected.mtu = 1280U;
    expected.endpoint = {.address = ipv4(198U, 51U, 100U, 9U), .port = 443U};
    expected.routes = {prefix(ipv4(172U, 20U, 0U, 0U), 16U)};
    expected.lanOnly = true;
    expected.endpointTcp = true;
    expected.lanGateway = ipv4(10U, 8U, 0U, 14U);
    return expected;
}

void tapLanRoutesUseExactNet30GatewayAndPreserveOtherRoutes()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = tapLanPlan();
    const auto destination = expected.routes.front();
    const auto originalDns = native->dns;
    expect(api.installLeakGuard(7U, expected.endpoint) && api.installLanLeakGuard(71U, expected),
        "primary and TAP LAN protection fixture failed");
    expect(api.addRoute(7U, destination) && api.addRoute(71U, destination),
        "primary and on-link foreign route fixture failed");
    const auto primary = native->routes[0];
    const auto onLink = native->routes[1];
    expect(api.addLanRoute(71U, destination, expected.lanGateway) && native->routes.size() == 3U,
        "TAP LAN gateway route was not created independently of on-link routes");
    const auto& row = native->routes.back();
    expect(row.InterfaceLuid.Value == 71U && row.DestinationPrefix.PrefixLength == 16U &&
        nativeIpv4Equals(row.DestinationPrefix.Prefix, destination.address) &&
        nativeIpv4Equals(row.NextHop, ipv4(10U, 8U, 0U, 14U)) &&
        row.Metric == 0U && row.Protocol == MIB_IPPROTO_NETMGMT && row.Immortal == TRUE,
        "TAP .13/30 route did not use exact .14 gateway with owned native flags");
    events.clear();
    expect(api.removeLanRoute(71U, destination, expected.lanGateway) &&
        api.removeLanRoute(71U, destination, expected.lanGateway),
        "TAP gateway route cleanup was not successful and idempotent");
    expect(native->routes.size() == 2U && sameRouteKey(native->routes[0], primary) &&
        sameRouteKey(native->routes[1], onLink) && native->routes[0].Metric == primary.Metric &&
        native->routes[1].Metric == onLink.Metric && native->dns == originalDns &&
        guard->activeLuid == 7U && !guard->guardDisabled &&
        events == std::vector<std::string>{"get-route4", "delete-route4", "get-route4"},
        "TAP cleanup touched the primary route, on-link route, DNS or primary protection");
}

void tapLanRouteCollisionNeverAdoptsOrFallsBackOnLink()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = tapLanPlan();
    const auto destination = expected.routes.front();
    expect(api.addLanRoute(71U, destination, expected.lanGateway), "TAP collision fixture failed");
    native->routes.front().Metric = 42U;
    events.clear();
    expect(!api.addLanRoute(71U, destination, expected.lanGateway) &&
        native->routes.size() == 1U && native->routes.front().Metric == 42U &&
        nativeIpv4Equals(native->routes.front().NextHop, *expected.lanGateway) &&
        events == std::vector<std::string>{"create-route4"},
        "TAP gateway collision adopted, changed or replaced a foreign route");
    for (const auto result : {ERROR_ALREADY_EXISTS, ERROR_ACCESS_DENIED}) {
        native->createRouteResult = result;
        events.clear();
        expect(!api.addLanRoute(71U, destination, expected.lanGateway) &&
            native->routes.size() == 1U && events == std::vector<std::string>{"create-route4"},
            "TAP native create failure fell back to an on-link route");
    }
}

void tapLanObservationAndCleanupRefuseChangedGatewayOrOwnership()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = tapLanPlan();
    const auto destination = expected.routes.front();
    expect(api.installLanLeakGuard(71U, expected) &&
        api.addAddress(71U, expected.interfaceAddresses.front()) &&
        api.setMtu(71U, WireGuardAddressFamily::Ipv4, expected.mtu) &&
        api.setMtu(71U, WireGuardAddressFamily::Ipv6, expected.mtu) &&
        api.addLanRoute(71U, destination, expected.lanGateway), "TAP observation fixture failed");
    events.clear();
    native->failOnce = "dns-read";
    expect(api.observe(71U, expected) && events == std::vector<std::string>{
        "lan-guard-observe", "get-address4", "get-if4", "get-if6", "get-route4"} &&
        native->failOnce == "dns-read", "TAP observation ignored its gateway or consulted DNS fallback");
    native->routes.front().Immortal = FALSE;
    expect(api.observe(71U, expected), "Online route observation rejected infinite lifetimes with Immortal=false");
    const auto owned = native->routes.front();
    const std::vector<std::function<void(MIB_IPFORWARD_ROW2&)>> mutations{
        [](auto& row) { row.NextHop.Ipv4.sin_addr.S_un.S_un_b.s_b4 = 13U; },
        [](auto& row) { row.NextHop.Ipv4.sin_addr.S_un.S_addr = 0U; },
        [](auto& row) { ++row.Metric; },
        [](auto& row) { row.Protocol = MIB_IPPROTO_LOCAL; },
        [](auto& row) { row.ValidLifetime = 30U; row.PreferredLifetime = 30U; },
    };
    for (const auto& mutate : mutations) {
        native->routeReadOverride = owned;
        mutate(*native->routeReadOverride);
        events.clear();
        expect(!api.observe(71U, expected) &&
            !api.removeLanRoute(71U, destination, expected.lanGateway) && native->routes.size() == 1U &&
            std::ranges::none_of(events, [](const auto& event) { return event == "delete-route4"; }),
            "TAP observation or cleanup accepted foreign gateway, metric or ownership");
    }
    native->routeReadOverride.reset();
    native->routes.front().NextHop.Ipv4.sin_addr.S_un.S_addr = 0U;
    events.clear();
    expect(!api.observe(71U, expected) && api.removeLanRoute(71U, destination, expected.lanGateway) &&
        native->routes.size() == 1U &&
        std::ranges::none_of(events, [](const auto& event) { return event == "delete-route4"; }),
        "a missing exact TAP gateway route fell back to observing or deleting an on-link route");
}

void tapLanGatewayValidationRequiresSoleUsableNet30Peer()
{
    using devour::agent::isValidWindowsLanGateway;
    const auto expected = tapLanPlan();
    expect(isValidWindowsLanGateway(expected.interfaceAddresses, *expected.lanGateway),
        "TAP local .13/30 and peer .14 were rejected");
    const std::vector<WireGuardIpPrefix> reversed{prefix(ipv4(10U, 8U, 0U, 14U), 30U)};
    expect(isValidWindowsLanGateway(reversed, ipv4(10U, 8U, 0U, 13U)),
        "reversed usable net30 host pair was rejected");
    const std::vector<WireGuardIpAddress> invalidGateways{
        ipv4(10U, 8U, 0U, 13U), ipv4(10U, 8U, 0U, 12U), ipv4(10U, 8U, 0U, 15U),
        ipv4(10U, 8U, 0U, 17U), ipv4(10U, 8U, 1U, 14U), ipv4(0U, 0U, 0U, 0U), ipv6({})};
    for (const auto& gateway : invalidGateways) {
        expect(!isValidWindowsLanGateway(expected.interfaceAddresses, gateway),
            "TAP gateway accepted self, network, broadcast, foreign subnet or non-IPv4 peer");
    }
    const std::vector<std::vector<WireGuardIpPrefix>> invalidAddresses{
        {}, {expected.interfaceAddresses.front(), expected.interfaceAddresses.front()},
        {prefix(ipv4(10U, 8U, 0U, 13U), 24U)}, {prefix(ipv4(10U, 8U, 0U, 13U), 32U)},
        {prefix(ipv4(10U, 8U, 0U, 12U), 30U)}, {prefix(ipv4(10U, 8U, 0U, 15U), 30U)},
        {prefix(ipv6({}), 30U)}};
    for (const auto& addresses : invalidAddresses) {
        expect(!isValidWindowsLanGateway(addresses, *expected.lanGateway),
            "TAP gateway accepted multiple, missing or invalid local /30 addresses");
    }
    auto dirtyGateway = *expected.lanGateway;
    dirtyGateway.bytes[4] = 1U;
    auto dirtyAddresses = expected.interfaceAddresses;
    dirtyAddresses.front().address.bytes[15] = 1U;
    expect(!isValidWindowsLanGateway(expected.interfaceAddresses, dirtyGateway) &&
        !isValidWindowsLanGateway(dirtyAddresses, *expected.lanGateway),
        "TAP gateway accepted noncanonical IPv4 address storage");
}

void nestedLanPropagatesPrimaryBindingWithoutPhysicalUnderlayFallback()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    auto bootstrap = tapLanPlan();
    bootstrap.interfaceAddresses.clear();
    bootstrap.mtu = 0U;
    bootstrap.lanGateway.reset();
    bootstrap.endpointOnly = true;
    bootstrap.viaPrimary = true;
    expect(!bootstrap.underlayRoute && api.installLanLeakGuard(71U, bootstrap) &&
        guard->lanViaPrimary && guard->lanEndpointOnly,
        "nested block-only LAN installation did not propagate primary binding");
    events.clear();
    native->failOnce = "dns-read";
    expect(api.observe(71U, bootstrap) &&
        events == std::vector<std::string>{"lan-guard-observe"} &&
        native->failOnce == "dns-read" && native->routes.empty() && native->addresses.empty(),
        "nested block-only LAN required a physical underlay, native route or DNS fallback");
    auto wrongBinding = bootstrap;
    wrongBinding.viaPrimary = false;
    events.clear();
    expect(!api.observe(71U, wrongBinding) &&
        events == std::vector<std::string>{"lan-guard-observe"},
        "nested LAN observation ignored the primary binding flag");
    guard->succeeds = false;
    events.clear();
    expect(!api.observe(71U, bootstrap) &&
        events == std::vector<std::string>{"lan-guard-observe"},
        "nested block-only LAN accepted unavailable protection");
    guard->succeeds = true;

    auto connected = tapLanPlan();
    connected.viaPrimary = true;
    expect(api.installLanLeakGuard(71U, connected) && guard->lanViaPrimary && !guard->lanEndpointOnly &&
        api.addAddress(71U, connected.interfaceAddresses.front()) &&
        api.setMtu(71U, WireGuardAddressFamily::Ipv4, connected.mtu) &&
        api.setMtu(71U, WireGuardAddressFamily::Ipv6, connected.mtu) &&
        api.addLanRoute(71U, connected.routes.front(), connected.lanGateway),
        "nested native LAN fixture failed");
    events.clear();
    expect(api.observe(71U, connected) && events == std::vector<std::string>{
        "lan-guard-observe", "get-address4", "get-if4", "get-if6", "get-route4"} &&
        native->failOnce == "dns-read" && !native->observedUnderlay,
        "nested native LAN lost primary binding or fell back to physical underlay/DNS");
    native->routes.clear();
    expect(!api.observe(71U, connected),
        "nested native LAN incorrectly used block-only observation after its TAP route disappeared");
}

void dnsWritesOrdinaryAndProfileState()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto original = native->dns;
    const std::vector<WireGuardIpAddress> desired{
        ipv4(1U, 1U, 1U, 1U),
        ipv6({0x26U, 0x06U, 0x47U, 0x00U,
              0x47U, 0x00U, 0x00U, 0x00U,
              0x00U, 0x00U, 0x00U, 0x00U,
              0x00U, 0x00U, 0x11U, 0x11U}),
    };
    expect(api.setDns(7U, desired), "DNS set failed");
    expect(
        native->dns.dnsServers == desired &&
            native->dns.profileDnsServers == desired,
        "ordinary/profile DNS diverged");
    const auto secondV4 = ipv4(8U, 8U, 8U, 8U);
    const std::vector<WireGuardIpAddress> mixedOrder{desired[1], desired[0], secondV4};
    const std::vector<WireGuardIpAddress> perStackOrder{desired[0], secondV4, desired[1]};
    expect(api.setDns(7U, mixedOrder) && native->dns.dnsServers == perStackOrder &&
        native->dns.profileDnsServers == perStackOrder,
        "independent family readback lost a DNS address or changed priority within a stack");
    const std::vector loopback{ipv4(127U, 0U, 0U, 1U)};
    expect(api.setDns(7U, loopback) && native->dns.dnsServers == loopback &&
        native->dns.profileDnsServers == loopback,
        "routing resolver did not replace both DNS settings or left an IPv6 upstream on the adapter");
    expect(
        api.restoreDns(7U, original) &&
            native->dns.dnsServers ==
                original.dnsServers &&
            native->dns.profileDnsServers ==
                original.profileDnsServers,
        "DNS restore failed");
}

void dnsWriteWaitsForExactPublicationAndRefusesPermanentMismatch()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto original = native->dns;
    const std::vector<WireGuardIpAddress> desired{
        ipv4(1U, 1U, 1U, 1U),
        ipv6({0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
            0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U}),
    };
    native->dnsPublicationDelayReads = 2U;
    expect(api.setDns(7U, desired) && native->dns.dnsServers == desired &&
        native->dns.profileDnsServers == desired && !native->pendingDns &&
        std::count(events.begin(), events.end(), "dns-write") == 1 &&
        std::count(events.begin(), events.end(), "dns-read") == 3,
        "successful but unpublished DNS was not awaited exactly, or was repeatedly rewritten");
    expect(native->dnsFamilyReadFlags == std::vector<std::uint64_t>{0U, DNS_SETTING_IPV6,
        0U, DNS_SETTING_IPV6, 0U, DNS_SETTING_IPV6},
        "DNS write readback did not independently verify both families");
    events.clear();
    expect(api.restoreDns(7U, original) && native->dns == original &&
        std::count(events.begin(), events.end(), "dns-write") == 1 &&
        std::count(events.begin(), events.end(), "dns-read") == 3,
        "rollback returned before the original ordinary and profile DNS was published");

    // A partial/permanent readback is never accepted merely because the write
    // returned success. This also bounds the worst-case wait in the real path.
    native->dnsNeverPublishes = true;
    expect(!api.setDns(7U, desired) && native->dns == original,
        "permanent DNS mismatch was accepted after a successful native write");
    native->dnsNeverPublishes = false;
    native->pendingDns.reset();
    native->dnsPublicationDelayReads = 0U;
    native->changeGuidOnDnsRead = true;
    expect(!api.setDns(7U, desired),
        "DNS readback from a replaced GUID on the same LUID was accepted");
    native->interfacePresent = false;
    events.clear();
    expect(!api.setDns(7U, desired) &&
        std::count(events.begin(), events.end(), "dns-write") == 0,
        "DNS write was attempted without proving the living interface identity");
}

void guardDependencyIsFailClosed()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = plan();
    guard->succeeds = false;
    expect(
        !api.installLeakGuard(
            7U, expected.endpoint),
        "guard failure was accepted");
    guard->succeeds = true;
    expect(
        api.installLeakGuard(7U, expected.endpoint) &&
            api.observe(7U, expected) == false,
        "incomplete state was observed as ready");
    expect(api.removeLeakGuard(7U), "guard removal failed");
}

void managedEndpointRegistrationNeverFallsBackToOrdinaryPermits()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    auto expected = plan();
    auto changed = expected.endpoint;
    ++changed.port;
    expect(!api.registerAgentManagedEndpoint(0U, expected.endpoint) &&
            api.registerAgentManagedEndpoint(7U, expected.endpoint) &&
            api.registerAgentManagedEndpoint(7U, expected.endpoint) &&
            !api.registerAgentManagedEndpoint(7U, changed),
        "managed registration was not exact and idempotent");
    expect(events.empty(), "managed registration changed native policy");
    expect(!api.installLeakGuard(7U, changed) &&
            !api.installEndpointOnlyLeakGuard(7U, expected.endpoint, true) &&
            !api.observeEndpointOnlyLeakGuard(7U, changed) && events.empty(),
        "endpoint mismatch or TCP widened the registered UDP endpoint");

    expect(api.installEndpointOnlyLeakGuard(7U, expected.endpoint) &&
            api.observeEndpointOnlyLeakGuard(7U, expected.endpoint),
        "managed standby did not use endpoint-only hooks");
    expect(events == std::vector<std::string>{
            "managed-endpoint+", "managed-endpoint-observe"} &&
            guard->managed && guard->endpointOnly,
        "managed standby used the ordinary endpoint exemption");

    auto standby = expected;
    standby.endpointOnly = true;
    standby.role = devour::agent::WindowsWireGuardNetworkPlanRole::Standby;
    standby.physicalHostRoute = lanUnderlay();
    native->physicalUnderlay = standby.physicalHostRoute;
    native->dns = {};
    expect(api.addPhysicalEndpointRoute(*standby.physicalHostRoute) ==
            WindowsLanUnderlayCreateResult::Created, "managed physical endpoint route add failed");
    events.clear();
    expect(api.observe(7U, standby) && !events.empty() &&
            events.front() == "managed-endpoint-observe",
        "managed standby observation used ordinary endpoint proof or touched payload state");
    native->dns.dnsServers = expected.dnsServers;
    expect(!api.observe(7U, standby), "standby accepted registered DNS");
    native->dns = {};
    expect(api.addRoute(7U, expected.routes.front()), "could not seed unexpected reserve route");
    expect(!api.observe(7U, standby), "standby accepted a payload route");
    expect(api.removeRoute(7U, expected.routes.front()), "could not undo unexpected reserve route");

    expect(api.installLeakGuard(7U, expected.endpoint) && !guard->endpointOnly,
        "managed promotion did not use the tunnel hook");
    for (const auto& address : expected.interfaceAddresses) {
        expect(api.addAddress(7U, address), "managed address add failed");
    }
    expect(api.setMtu(7U, WireGuardAddressFamily::Ipv4, expected.mtu) &&
            api.setMtu(7U, WireGuardAddressFamily::Ipv6, expected.mtu), "managed MTU set failed");
    for (const auto& route : expected.routes) {
        expect(api.addRoute(7U, route), "managed route add failed");
    }
    expect(api.setDns(7U, expected.dnsServers), "managed DNS set failed");
    events.clear();
    expect(api.observe(7U, expected) && !events.empty() &&
            events.front() == "managed-tunnel-observe",
        "managed active observation used ordinary guard proof");
    auto wrong = expected;
    wrong.endpoint = changed;
    events.clear();
    expect(!api.observe(7U, wrong) && events.empty(),
        "managed observation accepted a different endpoint");

    guard->managedSupported = false;
    expect(!api.installLeakGuard(7U, expected.endpoint) &&
            !api.installEndpointOnlyLeakGuard(7U, expected.endpoint) &&
            std::ranges::find(events, "guard+") == events.end(),
        "unsupported managed hooks fell back to broad ordinary permits");
    guard->succeeds = false;
    expect(!api.removeLeakGuard(7U) && !api.registerAgentManagedEndpoint(7U, changed),
        "failed cleanup forgot the immutable managed endpoint");
    guard->succeeds = true;
    expect(api.removeLeakGuard(7U) && api.registerAgentManagedEndpoint(7U, changed),
        "completed cleanup retained an obsolete managed registration");
}

void routeFreeStandbyAcceptsOnlyAddressDerivedAutomaticRows()
{
    using namespace devour::agent;
    constexpr std::uint64_t luid = 7U;
    constexpr std::uint32_t index = 7U;
    for (const bool managed : {false, true}) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        guard->multipleOrdinaryTunnels = !managed;
        auto native = std::make_shared<FakeNativeApi>(events);
        WindowsWireGuardIpHelperApi api(guard, native);
        auto standby = plan();
        standby.endpointOnly = true;
        standby.role = WindowsWireGuardNetworkPlanRole::Standby;
        standby.physicalHostRoute = lanUnderlay();
        native->physicalUnderlay = standby.physicalHostRoute;
        native->dns = {};
        expect((!managed || api.registerAgentManagedEndpoint(luid, standby.endpoint)) &&
            api.installEndpointOnlyLeakGuard(luid, standby.endpoint) &&
            api.addPhysicalEndpointRoute(*standby.physicalHostRoute) == WindowsLanUnderlayCreateResult::Created &&
            api.observe(luid, standby), "new native standby did not prove an empty payload plane");

        const auto addLocalRoute = [&](const WireGuardIpPrefix& destination, const NL_ROUTE_ORIGIN origin) {
            expect(api.addRoute(luid, destination), "could not seed a local standby route");
            auto& row = native->routes.back();
            row.InterfaceIndex = index;
            row.Origin = origin;
            row.Protocol = MIB_IPPROTO_LOCAL;
            row.Metric = 256U;
        };
        const auto apipa = ipv4(169U, 254U, 19U, 31U);
        const auto linkLocal = ipv6({0xfeU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 7U});
        expect(api.addAddress(luid, prefix(apipa, 16U)) &&
            api.addAddress(luid, prefix(linkLocal, 64U)), "could not seed standby automatic addresses");
        for (auto& address : native->addresses) {
            address.InterfaceIndex = index;
            address.PrefixOrigin = IpPrefixOriginWellKnown;
        }
        addLocalRoute(prefix(ipv4(169U, 254U, 0U, 0U), 16U), NlroManual);
        addLocalRoute(prefix(apipa, 32U), NlroWellKnown);
        addLocalRoute(prefix(ipv4(169U, 254U, 255U, 255U), 32U), NlroManual);
        addLocalRoute(prefix(ipv6({0xfeU, 0x80U}), 64U), NlroWellKnown);
        addLocalRoute(prefix(linkLocal, 128U), NlroWellKnown);
        native->routes.back().NextHop = {};
        expect(api.observe(luid, standby), "automatic routes published after initial standby observation retired the reserve");

        native->unicastSnapshotAvailable = false;
        expect(!api.observe(luid, standby), "a missing unicast snapshot authorized an automatic route");
        native->unicastSnapshotAvailable = true;
        const auto exactAddresses = native->addresses;
        native->addresses.pop_back();
        expect(!api.observe(luid, standby), "an IPv6 host row without its exact address was admitted");
        native->addresses = exactAddresses;
        native->addresses.front().InterfaceLuid.Value = luid + 1U;
        expect(!api.observe(luid, standby), "another interface's APIPA address authorized a standby route");
        native->addresses = exactAddresses;
        native->addresses.front().PrefixOrigin = IpPrefixOriginManual;
        expect(!api.observe(luid, standby), "a manual APIPA address authorized a standby route");
        native->addresses = exactAddresses;
        ++native->routes.back().InterfaceIndex;
        expect(!api.observe(luid, standby), "the reserve reused a unicast observation across interface indexes");
        --native->routes.back().InterfaceIndex;

        addLocalRoute(prefix(ipv4(169U, 254U, 19U, 32U), 32U), NlroWellKnown);
        expect(!api.observe(luid, standby), "an arbitrary APIPA host route was admitted");
        native->routes.pop_back();
        const auto unicast = prefix(ipv4(10U, 8U, 7U, 0U), 24U);
        expect(api.addRoute(luid, unicast) && !api.observe(luid, standby) && api.removeRoute(luid, unicast),
            "manual unicast payload route was admitted");
        const auto defaultRoute = prefix(ipv4(0U, 0U, 0U, 0U), 0U);
        expect(api.addRoute(luid, defaultRoute) && !api.observe(luid, standby) && api.removeRoute(luid, defaultRoute),
            "manual default route was admitted");
        native->dns.dnsServers = standby.dnsServers;
        expect(!api.observe(luid, standby), "standby accepted published DNS with automatic rows present");
        native->dns = {};
        expect(api.observe(luid, standby), "negative controls changed the reserve's legitimate native state");
    }
}

void xrayUdpReserveRejectsPayloadRoutesAndDns()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    auto standby = plan();
    standby.endpointOnly = true;
    standby.role = WindowsWireGuardNetworkPlanRole::Standby;
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve);
    standby.userspaceEndpointLease = slot.endpointLeaseKey;
    native->dns = {};
    expect(api.installUserspaceLeakGuard(7U, standby.endpoint, true) && api.observe(7U, standby),
        "unconfigured Xray reserve did not pass its endpoint-only observation");
    guard->multipleManagedTunnels = true;
    guard->multipleOrdinaryTunnels = true;
    expect(api.installUserspaceLeakGuard(slot.endpointLeaseKey, standby.endpoint, true) &&
        api.installUserspaceLeakGuard(7U, standby.endpoint, true), "Xray reserve endpoint lease was not registered");
    native->interfaceGuid = slot.adapterGuid;
    for (const auto& address : {slot.ipv4Address, slot.ipv6Address}) {
        expect(api.addAddress(7U, address), "could not seed Xray reserve address");
        native->addresses.back().InterfaceIndex = 7U;
        auto subnet = address;
        const auto width = address.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
        for (auto bit = subnet.prefixLength; bit < width; ++bit)
            subnet.address.bytes[bit / 8U] &= static_cast<std::uint8_t>(~(0x80U >> (bit % 8U)));
        for (const auto& derived : {subnet, prefix(address.address, static_cast<std::uint8_t>(width))}) {
            expect(api.addRoute(7U, derived), "could not seed Xray reserve connected route");
            auto& row = native->routes.back();
            row.InterfaceIndex = 7U;
            row.Origin = NlroManual;
            row.Protocol = MIB_IPPROTO_LOCAL;
            row.Metric = 256U;
        }
    }
    expect(api.observe(7U, standby), "Xray reserve rejected exact routes of its pinned TUN slot");
    native->interfaceGuid[0] ^= 1U;
    expect(!api.observe(7U, standby), "a foreign GUID authorized the pinned Xray slot's routes");
    native->interfaceGuid = slot.adapterGuid;
    expect(api.removeLeakGuard(slot.endpointLeaseKey) && !api.observe(7U, standby) &&
        api.installUserspaceLeakGuard(slot.endpointLeaseKey, standby.endpoint, true),
        "a retired Xray lease still authorized its connected routes");
    native->dns.profileDnsServers = standby.dnsServers;
    expect(!api.observe(7U, standby), "Xray reserve accepted profile DNS");
    native->dns = {};
    const auto route = standby.routes.front();
    expect(api.addRoute(7U, route) && !api.observe(7U, standby) && api.removeRoute(7U, route),
        "Xray reserve accepted a native payload route");
}

void restartedManagedCleanupDoesNotRequireEphemeralRegistration()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    {
        WindowsWireGuardIpHelperApi original(guard, native);
        const auto endpoint = configuration().peer.endpoint;
        expect(original.registerAgentManagedEndpoint(7U, endpoint) &&
                original.installEndpointOnlyLeakGuard(7U, endpoint), "initial managed standby failed");
    }
    WindowsWireGuardIpHelperApi restarted(guard, native);
    events.clear();
    expect(restarted.removeLeakGuard(7U) && events == std::vector<std::string>{"guard-"} &&
            !guard->activeLuid && !guard->guardDisabled,
        "restart cleanup required lost registration or disabled global protection");
}

void userspacePayloadGuardUsesOnlySeparatelyOwnedEndpointHooks()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    auto expected = plan();
    expected.userspaceEndpointLease = ~std::uint64_t{0} - 1U;
    expected.endpointTcp = true;
    expected.endpointOnly = true;
    expect(api.installUserspaceLeakGuard(7U, expected.endpoint, true) &&
            api.observeUserspaceLeakGuard(7U, expected.endpoint, true) && api.observe(7U, expected) &&
            std::ranges::find(events, "guard+") == events.end() &&
            guard->managed && guard->endpointOnly,
        "TCP userspace standby synthesized an ordinary UDP endpoint hole");
    events.clear();
    expect(api.installUserspaceLeakGuard(7U, expected.endpoint, false) &&
            api.observeUserspaceLeakGuard(7U, expected.endpoint, false) &&
            !api.observeUserspaceLeakGuard(7U, expected.endpoint, true) &&
            std::ranges::find(events, "guard+") == events.end(),
        "userspace promotion did not remain tunnel-only");
}


void activeObservationRequiresOwnedPhysicalEndpointRoute()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    auto expected = plan();
    const auto physical = lanUnderlay();
    expected.physicalHostRoute = physical;
    native->physicalUnderlay = physical;

    expect(api.installLeakGuard(7U, expected.endpoint),
        "guard install failed");
    for (const auto& address : expected.interfaceAddresses) {
        expect(api.addAddress(7U, address), "address add failed");
    }
    expect(api.setMtu(7U, WireGuardAddressFamily::Ipv4, expected.mtu) &&
            api.setMtu(7U, WireGuardAddressFamily::Ipv6, expected.mtu),
        "MTU set failed");
    for (const auto& route : expected.routes) {
        expect(api.addRoute(7U, route), "route add failed");
    }
    expect(api.setDns(7U, expected.dnsServers), "DNS set failed");
    expect(api.addPhysicalEndpointRoute(physical) == WindowsLanUnderlayCreateResult::Created,
        "physical endpoint route add failed");

    events.clear();
    expect(api.observe(7U, expected) && native->observedPhysicalUnderlay == physical,
        "active plan did not observe its promoted physical host route");
    expect(std::ranges::find(events, "physical-underlay-observe") != events.end(),
        "active observe skipped the physical host-route ownership readback");
    expect(api.removePhysicalEndpointRoute(physical),
        "physical endpoint route removal failed");
    events.clear();
    expect(!api.observe(7U, expected),
        "active observe accepted a missing physical endpoint host route");
    expect(std::ranges::find(events, "physical-underlay-observe") == events.end(),
        "missing route still reached the physical ownership observer");
}

void observationRequiresEveryExpectedArtifact()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = plan();
    expect(
        api.installLeakGuard(7U, expected.endpoint),
        "guard install failed");
    for (const auto& address : expected.interfaceAddresses) {
        expect(api.addAddress(7U, address), "address add failed");
    }
    expect(
        api.setMtu(7U, WireGuardAddressFamily::Ipv4, expected.mtu) &&
            api.setMtu(
                7U, WireGuardAddressFamily::Ipv6, expected.mtu),
        "MTU set failed");
    for (const auto& route : expected.routes) {
        expect(api.addRoute(7U, route), "route add failed");
    }
    expect(api.setDns(7U, expected.dnsServers), "DNS set failed");
    expect(api.observe(7U, expected), "complete state not observed");
    native->addresses[0].DadState = IpDadStateTentative;
    expect(
        !api.observe(7U, expected),
        "tentative address was observed as ready");
}

struct UserspaceRoutePreferenceFixture {
    std::vector<std::string> events;
    std::shared_ptr<FakeLeakGuard> guard{std::make_shared<FakeLeakGuard>(events)};
    std::shared_ptr<FakeNativeApi> native{std::make_shared<FakeNativeApi>(events)};
    WindowsWireGuardIpHelperApi api{guard, native};
    WindowsWireGuardNetworkPlan expected{plan()};
    std::uint32_t activeMetric{50U};

    explicit UserspaceRoutePreferenceFixture(std::vector<WireGuardIpPrefix> routes = {
        prefix(ipv4(0U, 0U, 0U, 0U), 1U), prefix(ipv4(128U, 0U, 0U, 0U), 1U),
        prefix(ipv6({}), 1U), prefix(ipv6({0x80U}), 1U)})
    {
        expected.routes = std::move(routes);
        expected.userspaceEndpointLease = ~std::uint64_t{0} - 1U;
        native->onIpInterfaceRead = [this](auto& row) {
            // InitializeIpInterfaceEntry uses 0xff sentinels for readback
            // flags. A live fake must supply the actual observed policy.
            row.InterfaceIndex = 7U; row.Metric = activeMetric;
            row.DisableDefaultRoutes = FALSE;
        };
        expect(api.installUserspaceLeakGuard(7U, expected.endpoint, false), "userspace guard fixture failed");
        for (const auto& address : expected.interfaceAddresses)
            expect(api.addAddress(7U, address), "userspace address fixture failed");
        expect(api.setMtu(7U, WireGuardAddressFamily::Ipv4, expected.mtu) &&
            api.setMtu(7U, WireGuardAddressFamily::Ipv6, expected.mtu) &&
            api.setDns(7U, expected.dnsServers), "userspace MTU/DNS fixture failed");
        for (const auto& route : expected.routes) {
            expect(api.addRoute(7U, route), "userspace route fixture failed");
            native->routes.back().InterfaceIndex = 7U;
        }
        events.clear();
    }

    void foreign(const WireGuardIpPrefix& route, const std::uint32_t routeMetric = 0U,
        const std::uint32_t interfaceMetric = 0U)
    {
        expect(api.addRoute(9U, route), "foreign fake route fixture failed");
        auto& row = native->routes.back(); row.Metric = routeMetric; row.InterfaceIndex = 9U;
        const auto family = route.address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        const auto found = std::ranges::find_if(native->additionalInterfaces,
            [family](const auto& ip) { return ip.Family == family; });
        if (found != native->additionalInterfaces.end()) found->Metric = interfaceMetric;
        else {
            MIB_IPINTERFACE_ROW ip{}; ip.InterfaceLuid.Value = 9U; ip.InterfaceIndex = 9U;
            ip.Family = family; ip.Connected = TRUE; ip.Metric = interfaceMetric;
            native->additionalInterfaces.push_back(ip);
        }
        events.clear();
    }
    bool ready() { return api.observe(7U, expected); }
    void disableTunnelIpv6()
    {
        native->ipv6Present = false;
        std::erase_if(native->routes, [](const auto& row) {
            return row.InterfaceLuid.Value == 7U && row.DestinationPrefix.Prefix.si_family == AF_INET6;
        });
        events.clear();
    }
    void expectReadOnly() const
    {
        expect(std::ranges::all_of(events, [](const auto& name) {
            return name == "managed-tunnel-observe" || name == "get-address4" || name == "get-address6" ||
                name == "get-if4" || name == "get-if6" || name == "get-route4" ||
                name == "get-route6" || name == "if-exists" || name == "dns-read";
        }), "userspace route preference observation mutated native state");
    }
};

void userspaceSplitDefaultsBeatEveryForeignDefault()
{
    UserspaceRoutePreferenceFixture f;
    f.foreign(prefix(ipv4(0U, 0U, 0U, 0U), 0U));
    f.foreign(prefix(ipv6({}), 0U));
    f.activeMetric = 0xffffffffU;
    expect(f.ready(), "lower-metric foreign /0 beat complete managed /1 defaults");
    f.expectReadOnly();
    UserspaceRoutePreferenceFixture oldDefaults(plan().routes);
    oldDefaults.foreign(prefix(ipv4(0U, 0U, 0U, 0U), 1U), 60005U);
    expect(!oldDefaults.ready(), "high metric hid a more-specific foreign split default");
}

void userspacePublicCaptureRoutesAndEqualMetricsAreRejected()
{
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        const auto half = family == WireGuardAddressFamily::Ipv4
            ? prefix(ipv4(0U, 0U, 0U, 0U), 1U) : prefix(ipv6({}), 1U);
        UserspaceRoutePreferenceFixture f;
        f.foreign(half, 20U, 29U);
        expect(!f.ready(), "cheaper equal-prefix route kept userspace readiness");
        f.native->additionalInterfaces.back().Metric = 30U;
        expect(!f.ready(), "tied route and interface cost kept userspace readiness");
        f.native->additionalInterfaces.back().Metric = 31U;
        expect(f.ready(), "strictly more expensive equal-prefix route was rejected");
        f.expectReadOnly();
        const auto host = family == WireGuardAddressFamily::Ipv4
            ? prefix(ipv4(104U, 18U, 32U, 7U), 32U)
            : prefix(ipv6({0x26U, 0x06U, 0x47U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U}), 128U);
        f.foreign(host, 60005U, 60005U);
        expect(!f.ready(), "more-specific public route bypassed a protected userspace payload");
        f.expectReadOnly();
    }
}

void userspacePayloadAllowsOnlyLeasedEndpointAndExplicitBypassHosts()
{
    UserspaceRoutePreferenceFixture f;
    f.foreign(prefix(f.expected.endpoint.address, 32U));
    expect(f.ready(), "exact current transport endpoint host row was rejected");
    WireGuardEndpoint reserve{.address = ipv4(203U, 0U, 113U, 19U), .port = 443U};
    expect(f.api.installUserspaceLeakGuard(~std::uint64_t{0} - 2U, reserve, true) &&
        f.api.installUserspaceLeakGuard(7U, f.expected.endpoint, false), "reserve endpoint lease fixture failed");
    f.foreign(prefix(reserve.address, 32U));
    expect(f.ready(), "exact live reserve transport endpoint host row was rejected");
    const auto bypass = prefix(ipv4(104U, 18U, 32U, 7U), 32U);
    f.foreign(bypass);
    expect(!f.ready(), "arbitrary public host row became an implicit transport exception");
    expect(f.api.setBypassPermits(7U, {bypass}) && f.ready(), "explicit split bypass was rejected");
    expect(f.api.setBypassPermits(7U, {}) && !f.ready(), "withdrawn split bypass retained route authority");
    f.expectReadOnly();
}

WireGuardIpPrefix addManagedSlotLocalRoute(UserspaceRoutePreferenceFixture& fixture,
    const devour::agent::WindowsUserspaceSlotIdentity& identity, const WireGuardAddressFamily family)
{
    const auto& address = family == WireGuardAddressFamily::Ipv4 ? identity.ipv4Address : identity.ipv6Address;
    fixture.guard->multipleManagedTunnels = true;
    fixture.guard->multipleOrdinaryTunnels = true;
    expect(fixture.api.installUserspaceLeakGuard(7U, fixture.expected.endpoint, false) &&
        (identity.engine == devour::agent::ProtocolEngineKind::Hysteria2
            ? fixture.api.installEndpointOnlyLeakGuard(identity.endpointLeaseKey,
                {.address = ipv4(203U, 0U, 113U, 19U), .port = 443U}, false)
            : fixture.api.installUserspaceLeakGuard(identity.endpointLeaseKey,
                {.address = ipv4(203U, 0U, 113U, 19U), .port = 443U}, true)),
        "managed local route lifetime lease fixture failed");
    fixture.native->onInterfaceRead = [guid = identity.adapterGuid](auto& row) {
        if (row.InterfaceLuid.Value != 9U) return;
        row.InterfaceIndex = 9U;
        std::memcpy(&row.InterfaceGuid, guid.data(), guid.size());
    };
    expect(fixture.api.addAddress(9U, address), "managed local address fixture failed");
    fixture.native->addresses.back().InterfaceIndex = 9U;
    auto local = address;
    for (std::size_t bit = local.prefixLength; bit < (family == WireGuardAddressFamily::Ipv4 ? 32U : 128U); ++bit)
        local.address.bytes[bit / 8U] &= static_cast<std::uint8_t>(~(0x80U >> (bit % 8U)));
    fixture.foreign(local);
    fixture.native->routes.back().Protocol = MIB_IPPROTO_LOCAL;
    return local;
}

void userspaceActiveSurvivesManagedStandbyConnectedRoutes()
{
    using namespace devour::agent;
    for (const auto engine : {ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality}) {
        for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
            const auto& identity = windowsUserspaceSlotIdentity(engine, slot);
            for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
                UserspaceRoutePreferenceFixture f;
                expect(f.ready(), "active userspace fixture lacked initial readiness");
                addManagedSlotLocalRoute(f, identity, family);
                // This is the real ordering: the endpoint lease and child's
                // connected address rows exist before prepareUserspaceStandby
                // publishes a payload guard for that child. Repeated active
                // health observations must survive that PrepareStandby window.
                for (unsigned sample = 0U; sample != 30U; ++sample)
                    expect(f.ready(), "managed standby connected route killed an Online userspace entry");
                f.expectReadOnly();
                expect(f.api.removeLeakGuard(identity.endpointLeaseKey), "managed local lease withdrawal failed");
                expect(!f.ready(), "withdrawn lifetime lease kept connected-route authority");
            }
        }
    }
}

void userspaceStandbyLocalRouteExceptionRequiresExactLiveOwnership()
{
    using namespace devour::agent;
    const auto& identity = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Reserve);
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        for (unsigned mutation = 0U; mutation != 15U; ++mutation) {
            UserspaceRoutePreferenceFixture f;
            const auto local = addManagedSlotLocalRoute(f, identity, family);
            switch (mutation) {
            case 0U:
                expect(f.api.removeLeakGuard(identity.endpointLeaseKey), "negative local lease removal failed");
                break;
            case 1U:
                f.native->onInterfaceRead = [](auto& row) { if (row.InterfaceLuid.Value == 9U) row.InterfaceIndex = 9U; };
                break;
            case 2U: std::erase_if(f.native->addresses, [](const auto& row) { return row.InterfaceLuid.Value == 9U; }); break;
            case 3U: f.native->addresses.back().DadState = IpDadStateTentative; break;
            case 4U: --f.native->addresses.back().OnLinkPrefixLength; break;
            case 5U: f.native->routes.back().InterfaceIndex = 10U; break;
            case 6U:
                f.native->onInterfaceRead = [guid = identity.adapterGuid, reads = 0U](auto& row) mutable {
                    if (row.InterfaceLuid.Value != 9U) return;
                    row.InterfaceIndex = 9U;
                    std::memcpy(&row.InterfaceGuid, guid.data(), guid.size());
                    if (++reads > 1U) ++row.InterfaceGuid.Data1;
                };
                break;
            case 7U: f.native->routes.back().DestinationPrefix.PrefixLength = local.prefixLength - 1U; break;
            case 8U:
                f.foreign(family == WireGuardAddressFamily::Ipv4
                    ? prefix(ipv4(104U, 18U, 32U, 7U), 32U)
                    : prefix(ipv6({0x26U, 0x06U, 0x47U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U}), 128U));
                f.native->routes.back().Protocol = MIB_IPPROTO_LOCAL;
                break;
            case 9U:
                if (family == WireGuardAddressFamily::Ipv4) f.native->routes.back().NextHop.Ipv4.sin_addr.S_un.S_addr = 1U;
                else f.native->routes.back().NextHop.Ipv6.sin6_addr.u.Byte[15] = 1U;
                break;
            case 10U: f.native->routes.back().Protocol = MIB_IPPROTO_NETMGMT; break;
            case 11U: f.native->addresses.back().InterfaceIndex = 10U; break;
            case 12U:
                f.native->onAddressRead = [reads = 0U](auto& row) mutable {
                    if (row.InterfaceLuid.Value == 9U && ++reads > 1U) --row.OnLinkPrefixLength;
                };
                break;
            case 13U:
                f.native->onInterfaceRead = [&f, guid = identity.adapterGuid, reads = 0U](auto& row) mutable {
                    if (row.InterfaceLuid.Value != 9U) return;
                    row.InterfaceIndex = 9U;
                    std::memcpy(&row.InterfaceGuid, guid.data(), guid.size());
                    if (++reads > 1U)
                        std::erase_if(f.native->addresses, [](const auto& value) { return value.InterfaceLuid.Value == 9U; });
                };
                break;
            case 14U: f.native->addresses.back().SkipAsSource = TRUE; break;
            }
            expect(!f.ready(), "standby local route accepted missing, changed or broader ownership, mutation=" +
                std::to_string(mutation));
        }
    }
}

void userspacePayloadRespectsLanComplementAndSelectedRoutes()
{
    const auto complement = devour::agent::wireGuardLanAllowedNetworks();
    UserspaceRoutePreferenceFixture lan({complement.begin(), complement.end()});
    lan.foreign(prefix(ipv4(192U, 168U, 11U, 0U), 24U));
    lan.foreign(prefix(ipv6({0xfdU}), 64U));
    expect(lan.ready(), "local LAN routes invalidated the authenticated excludeLan complement");
    lan.foreign(prefix(ipv4(104U, 18U, 32U, 7U), 32U));
    expect(!lan.ready(), "excludeLan complement exempted a public internet route");
    const auto selected = prefix(ipv4(104U, 18U, 32U, 7U), 32U);
    UserspaceRoutePreferenceFixture include({selected}); include.expected.inverseMode = true;
    include.foreign(prefix(ipv4(0U, 0U, 0U, 0U), 0U));
    include.foreign(prefix(ipv4(8U, 8U, 8U, 8U), 32U));
    expect(include.ready(), "include mode claimed unrelated destinations as protected payload");
    include.foreign(selected);
    expect(!include.ready(), "include mode skipped preference for its actual selected destination");
    include.expectReadOnly();
}

void xrayLanAccessRequiresExactPublicPhysicalOnLinkProof()
{
    using namespace devour::agent;
    const auto& xray = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    const auto complement = wireGuardLanAllowedNetworks();
    UserspaceRoutePreferenceFixture guarded({complement.begin(), complement.end()});
    UserspaceRoutePreferenceFixture open;
    open.guard->blockingRequested = false;
    for (auto* f : {&guarded, &open}) {
        f->expected.userspaceEndpointLease = xray.endpointLeaseKey;
        const auto local = prefix(ipv4(198U, 18U, 0U, 0U), 24U);
        f->foreign(local);
        const auto address = ipv4(198U, 18U, 0U, 10U);
        f->native->physicalUnderlay = WindowsLanUnderlayRoute{.interfaceLuid = 9U,
            .destination = f->expected.endpoint.address, .source = address, .nextHop = ipv4(198U, 18U, 0U, 1U)};
        f->native->onInterfaceRead = [](auto& row) {
            if (row.InterfaceLuid.Value != 9U) return;
            row.InterfaceIndex = 9U;
            ++row.InterfaceGuid.Data1;
            row.Type = IF_TYPE_ETHERNET_CSMACD;
            row.OperStatus = IfOperStatusUp;
            row.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
        };
        expect(!f->ready(), "a public route without an assigned subnet became a LAN exception");
        expect(f->api.addAddress(9U, prefix(address, 24U)), "could not stage the fake physical address");
        f->native->addresses.back().DadState = IpDadStatePreferred;
        expect(f->ready(), "exact physical on-link proof did not authorize public LAN");
        f->native->routes.back().NextHop.Ipv4.sin_addr.S_un.S_addr = 1U;
        expect(!f->ready(), "an ordinary gateway route was mistaken for on-link LAN");
        f->native->routes.back().NextHop.Ipv4.sin_addr.S_un.S_addr = 0U;
        auto other = f->native->routes.back();
        other.InterfaceLuid.Value = 10U;
        other.InterfaceIndex = 10U;
        f->native->routes.push_back(other);
        expect(!f->ready(), "a matching route on another interface borrowed the LAN proof");
    }
}

void userspacePayloadSnapshotAndIdentityFailuresAreClosed()
{
    UserspaceRoutePreferenceFixture f;
    f.native->routeSnapshotAvailable = false;
    expect(!f.ready(), "missing route snapshot kept payload readiness");
    f.native->routeSnapshotAvailable = true; f.native->familySnapshotAvailable = false;
    expect(!f.ready(), "missing interface snapshot kept payload readiness");
    f.native->familySnapshotAvailable = true;
    f.foreign(prefix(ipv4(104U, 18U, 32U, 7U), 32U));
    f.native->additionalInterfaces.clear();
    expect(!f.ready(), "unknown foreign route cost kept payload readiness");
    UserspaceRoutePreferenceFixture identity;
    identity.native->onRouteSnapshot = [&] { ++identity.native->interfaceGuid[0]; };
    expect(!identity.ready(), "replaced payload interface survived preference readback");
    UserspaceRoutePreferenceFixture metric;
    metric.native->onRouteSnapshot = [&] { ++metric.activeMetric; };
    expect(!metric.ready(), "changing interface metric survived preference readback");
    UserspaceRoutePreferenceFixture oversized;
    auto row = oversized.native->routes.front(); row.InterfaceLuid.Value = 9U;
    oversized.native->routes.resize(8193U, row);
    expect(!oversized.ready(), "unbounded route snapshot was accepted");
    UserspaceRoutePreferenceFixture deleted;
    deleted.foreign(prefix(ipv4(0U, 0U, 0U, 0U), 0U));
    deleted.native->onRouteSnapshot = [&] { deleted.native->routes.erase(deleted.native->routes.begin()); };
    expect(!deleted.ready(), "earlier route read falsely witnessed a payload route missing from the snapshot");
    for (const auto mutation : std::array<std::function<void(MIB_IPFORWARD_ROW2&)>, 7U>{
             [](auto& value) { ++value.Metric; },
             [](auto& value) { value.Protocol = MIB_IPPROTO_OTHER; },
             [](auto& value) { value.ValidLifetime = 30U; },
             [](auto& value) { value.NextHop.Ipv4.sin_addr.S_un.S_addr = 1U; },
             [](auto& value) { ++value.InterfaceIndex; },
             [](auto& value) { value.Loopback = TRUE; },
             [](auto& value) { value.Publish = TRUE; }}) {
        UserspaceRoutePreferenceFixture changed;
        changed.foreign(prefix(ipv4(0U, 0U, 0U, 0U), 0U));
        changed.native->onRouteSnapshot = [&] { mutation(changed.native->routes.front()); };
        expect(!changed.ready(), "changed snapshot payload route remained a winning coverage witness");
        changed.expectReadOnly();
    }
    UserspaceRoutePreferenceFixture duplicate;
    duplicate.native->onRouteSnapshot = [&] { duplicate.native->routes.push_back(duplicate.native->routes.front()); };
    expect(!duplicate.ready(), "duplicate snapshot payload route supplied ambiguous coverage proof");
    f.expectReadOnly(); identity.expectReadOnly(); metric.expectReadOnly();
}

void userspaceMissingTunnelIpv6CannotBypassThroughAnotherInterface()
{
    UserspaceRoutePreferenceFixture absent;
    absent.disableTunnelIpv6();
    expect(absent.ready(), "unavailable IPv6 on every payload interface prevented IPv4 readiness");
    UserspaceRoutePreferenceFixture physical;
    physical.foreign(prefix(ipv6({}), 0U));
    physical.disableTunnelIpv6();
    expect(!physical.ready(), "target-only IPv6 absence allowed public IPv6 over the physical default");
    physical.native->additionalInterfaces.back().Connected = FALSE;
    expect(physical.ready(), "disconnected foreign IPv6 route invalidated IPv4 readiness");
    physical.native->additionalInterfaces.clear();
    expect(!physical.ready(), "unknown foreign IPv6 family availability was accepted as absent");
    UserspaceRoutePreferenceFixture local;
    local.foreign(prefix(ipv6({0xfeU, 0x80U}), 64U));
    local.disableTunnelIpv6();
    expect(local.ready(), "link-local-only physical IPv6 invalidated IPv4 readiness");
    UserspaceRoutePreferenceFixture selected({prefix(ipv4(104U, 18U, 32U, 7U), 32U)});
    selected.expected.inverseMode = true;
    selected.foreign(prefix(ipv6({}), 0U));
    selected.disableTunnelIpv6();
    expect(selected.ready(), "IPv4-only include mode claimed unrelated IPv6 destinations");
    absent.expectReadOnly(); physical.expectReadOnly(); local.expectReadOnly(); selected.expectReadOnly();
}

// Exercise production policy ordering and the actual userspace preference
// proof together; only the Windows native calls and WFP boundary are fakes.
class LinkedNetworkJournal final : public IWindowsWireGuardNetworkJournal {
public:
    WindowsWireGuardNetworkJournalLoad load() override { return {.records = records}; }
    WindowsWireGuardNetworkJournalError save(const WindowsWireGuardNetworkJournalRecord& record) override
    {
        const auto found = std::ranges::find(records, record.interfaceLuid,
            &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        if (found == records.end()) records.push_back(record);
        else *found = record;
        return WindowsWireGuardNetworkJournalError::None;
    }
    WindowsWireGuardNetworkJournalError clear(const WindowsWireGuardNetworkJournalRecord& record) override
    {
        const auto found = std::ranges::find(records, record);
        if (found == records.end()) return WindowsWireGuardNetworkJournalError::Conflict;
        records.erase(found);
        return WindowsWireGuardNetworkJournalError::None;
    }
    std::vector<WindowsWireGuardNetworkJournalRecord> records;
};

struct LinkedUserspaceBypassFixture {
    static constexpr auto primaryLease = ~std::uint64_t{0} - 1U;
    static constexpr auto reserveLease = ~std::uint64_t{0} - 6U;
    std::vector<std::string> events;
    std::shared_ptr<FakeLeakGuard> guard{std::make_shared<FakeLeakGuard>(events)};
    std::shared_ptr<FakeNativeApi> native{std::make_shared<FakeNativeApi>(events)};
    std::shared_ptr<LinkedNetworkJournal> journal{std::make_shared<LinkedNetworkJournal>()};
    std::shared_ptr<FakeBypassJournal> bypassJournal{std::make_shared<FakeBypassJournal>()};
    std::shared_ptr<devour::agent::SplitTunnelPolicyStore> split{
        std::make_shared<devour::agent::SplitTunnelPolicyStore>()};
    std::shared_ptr<WindowsWireGuardIpHelperApi> api{
        std::make_shared<WindowsWireGuardIpHelperApi>(guard, native, bypassJournal)};
    WindowsWireGuardNetworkPolicy policy{api, journal, split};
    WireGuardConfiguration primary{configuration()}, reserve{configuration()};
    std::map<std::pair<std::uint64_t, ADDRESS_FAMILY>, ULONG> mtu;
    std::vector<MIB_IPFORWARD_ROW2> foreignRows;

    LinkedUserspaceBypassFixture()
    {
        // New capture adapters have independent DNS state. A reserve must
        // not read either the physical interface's DNS or the primary's DNS.
        native->dnsByLuid.emplace();
        split->set({.mode = devour::agent::SplitTunnelMode::Exclude,
            .prefixes = {{.address = 0x68120000U, .length = 16U}}});
        primary.peer.allowedNetworks = {
            prefix(ipv4(0U, 0U, 0U, 0U), 1U), prefix(ipv4(128U, 0U, 0U, 0U), 1U),
            prefix(ipv6({}), 1U), prefix(ipv6({0x80U}), 1U)};
        reserve.peer.allowedNetworks = primary.peer.allowedNetworks;
        reserve.peer.endpoint.address = ipv4(203U, 0U, 113U, 19U);
        guard->multipleManagedTunnels = true;
        guard->trackBypass = true;
        native->onInterfaceRead = [](auto& row) {
            row.InterfaceIndex = static_cast<NET_IFINDEX>(row.InterfaceLuid.Value);
        };
        native->onIpInterfaceRead = [this](auto& row) {
            row.InterfaceIndex = static_cast<NET_IFINDEX>(row.InterfaceLuid.Value);
            row.Metric = row.InterfaceLuid.Value == 9U ? 5U : 25U;
            row.DisableDefaultRoutes = FALSE;
            const auto found = mtu.find({row.InterfaceLuid.Value, row.Family});
            row.NlMtu = found == mtu.end() ? 1500U : found->second;
        };
        native->onIpInterfaceWrite = [this](const auto& row) {
            mtu[{row.InterfaceLuid.Value, row.Family}] = row.NlMtu;
        };
        native->onRouteCreate = [](auto& row) {
            row.InterfaceIndex = static_cast<NET_IFINDEX>(row.InterfaceLuid.Value);
        };
        native->onRouteSnapshot = [this] { events.emplace_back("route-snapshot"); };
        native->physicalUnderlayForEndpoint = [](const auto& endpoint)
            -> std::optional<WindowsLanUnderlayRoute> {
            return WindowsLanUnderlayRoute{.interfaceLuid = 9U,
                .destination = endpoint.address, .source = ipv4(192U, 0U, 2U, 2U),
                .nextHop = ipv4(192U, 0U, 2U, 1U), .metric = 17U};
        };
        native->bypassUnderlay = *native->physicalUnderlayForEndpoint(primary.peer.endpoint);
        for (const auto family : {AF_INET, AF_INET6}) {
            MIB_IPINTERFACE_ROW row{}; row.InterfaceLuid.Value = 9U; row.InterfaceIndex = 9U;
            row.Family = static_cast<ADDRESS_FAMILY>(family); row.Connected = TRUE; row.Metric = 5U;
            native->additionalInterfaces.push_back(row);
        }
        expect(api->recoverJournaledBypassRoutes(), "linked bypass journal admission failed");
        // The physical /32 is permitted by the selected /16 but is a distinct
        // pre-existing row. It must remain byte-for-byte intact after Stop.
        for (const auto& route : {prefix(ipv4(104U, 18U, 32U, 7U), 32U),
                 prefix(ipv4(0U, 0U, 0U, 0U), 0U), prefix(ipv6({}), 0U)}) {
            expect(api->addRoute(9U, route), "linked physical route fixture failed");
            native->routes.back().Metric = 0U;
        }
        foreignRows = native->routes;
        events.clear();
    }

    void prepare(const std::uint64_t luid, const WireGuardConfiguration& config,
        const std::uint64_t lease)
    {
        expect(policy.prepareUserspaceEndpointLease(lease, config.peer.endpoint, false, {}) &&
            policy.prepareUserspaceStandby(luid, config, lease), "linked userspace standby failed");
        events.clear();
    }

    void expectAcquiredBeforeProof(const std::uint64_t luid)
    {
        const auto permit = std::ranges::find(events, "bypass-permits+");
        const auto proof = std::ranges::find(events, "route-snapshot");
        expect(permit != events.end() && proof != events.end() && permit < proof &&
            bypassJournal->receipts.size() == 1U && guard->bypassPermits.contains(luid),
            "linked route proof ran without acquired /16 route and permits");
    }

    void expectStopped()
    {
        expect(journal->records.empty() && bypassJournal->receipts.empty() &&
            guard->bypassPermits.empty() && native->routes.size() == foreignRows.size(),
            "linked Stop retained an owned route, permit or journal receipt");
        for (std::size_t index = 0U; index < foreignRows.size(); ++index)
            expect(std::memcmp(&native->routes[index], &foreignRows[index], sizeof(MIB_IPFORWARD_ROW2)) == 0,
                "linked cleanup altered a pre-existing physical /32/default row");
    }
};

void productionHy2EndpointLeaseKeepsActiveHealthyDuringStandbyAddressPublication()
{
    using namespace devour::agent;
    LinkedUserspaceBypassFixture f;
    f.prepare(7U, f.primary, f.primaryLease);
    expect(f.policy.promoteStandby(7U, f.primary) && f.policy.observeCurrent(7U),
        "production HY2 standby fixture lacked an active route proof");
    f.guard->multipleOrdinaryTunnels = true;
    const auto& identity = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Reserve);
    expect(f.policy.prepareUserspaceEndpointLease(identity.endpointLeaseKey, f.reserve.peer.endpoint, false, {}),
        "production HY2 UDP endpoint-only lifetime lease was refused");
    expect(f.guard->ordinaryTunnels.contains(identity.endpointLeaseKey) &&
        !f.guard->managedTunnels.contains(identity.endpointLeaseKey),
        "HY2 regression accidentally substituted the Xray application-bound permit backend");
    f.native->onInterfaceRead = [guid = identity.adapterGuid](auto& row) {
        row.InterfaceIndex = static_cast<NET_IFINDEX>(row.InterfaceLuid.Value);
        if (row.InterfaceLuid.Value == 8U) std::memcpy(&row.InterfaceGuid, guid.data(), guid.size());
    };
    auto standby = std::move(f.reserve);
    standby.interfaceConfiguration.addresses = {identity.ipv4Address, identity.ipv6Address};
    for (const auto& address : standby.interfaceConfiguration.addresses) {
        // Model the child/Windows connected route before the agent adopts the
        // TUN addresses. No fabricated application-bound HY2 lease is installed.
        expect(f.api->addAddress(8U, address), "production HY2 child address publication failed");
        f.native->addresses.back().InterfaceIndex = 8U;
        auto local = address;
        for (std::size_t bit = local.prefixLength;
             bit < (address.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U); ++bit)
            local.address.bytes[bit / 8U] &= static_cast<std::uint8_t>(~(0x80U >> (bit % 8U)));
        expect(f.api->addRoute(8U, local), "production HY2 local route publication failed");
        f.native->routes.back().Protocol = MIB_IPPROTO_LOCAL;
        MIB_IPINTERFACE_ROW family{};
        family.InterfaceLuid.Value = 8U; family.InterfaceIndex = 8U; family.Connected = TRUE;
        family.Family = address.address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        f.native->additionalInterfaces.push_back(family);
    }
    for (unsigned sample = 0U; sample != 30U; ++sample)
        expect(f.policy.observeCurrent(7U), "production HY2 child address publication invalidated active readiness");
    expect(f.policy.prepareUserspaceStandby(8U, standby, identity.endpointLeaseKey) && f.policy.observeCurrent(7U),
        "production HY2 PrepareStandby changed the active route verdict");
}

void userspaceExcludeAcquiresBeforeInitialReserveAndResumeProof()
{
    LinkedUserspaceBypassFixture f;
    f.prepare(7U, f.primary, f.primaryLease);
    expect(f.policy.promoteStandby(7U, f.primary) && f.policy.observe(7U, f.primary),
        "initial userspace promotion rejected physical /32 inside Exclude /16");
    f.expectAcquiredBeforeProof(7U);
    f.prepare(8U, f.reserve, f.reserveLease);
    expect(f.policy.suspendActive(7U) && f.bypassJournal->receipts.empty() &&
        f.guard->bypassPermits.empty(), "primary suspension retained bypass authority");
    f.events.clear();
    expect(f.policy.promoteStandby(8U, f.reserve) && f.policy.observe(8U, f.reserve),
        "reserve promotion rejected Exclude after the primary withdrew its receipts");
    f.expectAcquiredBeforeProof(8U);
    expect(f.policy.suspendActive(8U) && f.bypassJournal->receipts.empty(),
        "reserve suspension retained its Exclude receipt");
    f.events.clear();
    expect(f.policy.resumeActive(8U, f.reserve) && f.policy.observe(8U, f.reserve),
        "resume proved routes before reacquiring Exclude /16");
    f.expectAcquiredBeforeProof(8U);
    expect(f.policy.rollback(8U) && f.policy.release(8U) && f.policy.release(7U) &&
        f.policy.release(f.reserveLease) && f.policy.release(f.primaryLease), "linked Stop failed");
    f.expectStopped();
}

void userspaceExcludeFailureRollsBackOnlyCreatedReceipts()
{
    for (const bool resume : {false, true}) {
        for (const bool failPermits : {false, true}) {
            LinkedUserspaceBypassFixture f;
            f.prepare(7U, f.primary, f.primaryLease);
            if (resume) {
                expect(f.policy.promoteStandby(7U, f.primary) && f.policy.suspendActive(7U),
                    "linked failed-resume fixture failed");
            }
            if (failPermits) {
                f.guard->onBypass = [](const auto, const auto& prefixes) { return prefixes.empty(); };
            } else {
                f.native->routeSnapshotAvailable = false;
            }
            f.events.clear();
            expect(!(resume ? f.policy.resumeActive(7U, f.primary) : f.policy.promoteStandby(7U, f.primary)),
                "userspace readiness survived failed permit acquisition or route observation");
            expect(f.bypassJournal->receipts.empty() && f.guard->bypassPermits.empty(),
                "failed userspace readiness retained its own Exclude receipt or permit");
            if (failPermits) expect(std::ranges::find(f.events, "route-snapshot") == f.events.end(),
                "route proof ran after bypass acquisition failure");
            f.guard->onBypass = {};
            f.native->routeSnapshotAvailable = true;
            expect(f.policy.rollback(7U) && f.policy.release(7U) && f.policy.release(f.primaryLease),
                "failed linked promotion/resume cleanup failed");
            f.expectStopped();
        }
    }
}

void userspaceExcludeRetainsFailedExactUndoForStopRetry()
{
    for (const bool failPermitWithdrawal : {false, true}) {
        LinkedUserspaceBypassFixture f;
        f.prepare(7U, f.primary, f.primaryLease);
        expect(f.policy.promoteStandby(7U, f.primary), "linked cleanup retry fixture failed");
        if (failPermitWithdrawal) {
            f.guard->onBypass = [](const auto, const auto& prefixes) { return !prefixes.empty(); };
        } else f.native->failOnce = "delete-route4";
        expect(!f.policy.rollback(7U) && !f.journal->records.empty() &&
            f.bypassJournal->receipts.size() == 1U && !f.policy.canReleaseGlobalGuard(),
            "failed exact bypass cleanup lost its Created receipt or guarded leg");
        if (failPermitWithdrawal) expect(f.guard->bypassPermits.contains(7U),
            "failed permit withdrawal lost its retry obligation");
        f.guard->onBypass = {};
        expect(f.policy.rollback(7U) && f.policy.release(7U) && f.policy.release(f.primaryLease),
            "Stop retry could not discharge the exact bypass cleanup debt");
        f.expectStopped();
    }
}

void userspaceExcludePartialAcquisitionPreservesForeignCollision()
{
    LinkedUserspaceBypassFixture f;
    f.split->set({.mode = devour::agent::SplitTunnelMode::Exclude,
        .prefixes = {{.address = 0x68120000U, .length = 16U}, {.address = 0x08080800U, .length = 24U}}});
    expect(f.api->addRoute(9U, prefix(ipv4(8U, 8U, 8U, 0U), 24U)), "foreign collision fixture failed");
    auto& foreign = f.native->routes.back();
    std::memcpy(&foreign.NextHop.Ipv4.sin_addr, f.native->bypassUnderlay->nextHop.bytes.data(), 4U);
    foreign.Metric = devour::agent::WindowsBypassRouteMetric;
    f.foreignRows = f.native->routes;
    f.prepare(7U, f.primary, f.primaryLease);
    expect(!f.policy.promoteStandby(7U, f.primary) && f.bypassJournal->receipts.empty() &&
        f.guard->bypassPermits.empty() && std::ranges::find(f.events, "route-snapshot") == f.events.end(),
        "partial acquisition adopted a foreign AlreadyExists row or ran unacquired route proof");
    expect(f.policy.rollback(7U) && f.policy.release(7U) && f.policy.release(f.primaryLease),
        "partial Exclude acquisition could not Stop");
    f.expectStopped();
}

void coordinatorUsesConcreteIpHelperBoundaryInGuardedOrder()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(
        guard, native);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");
    expect(policy.observe(7U, config), "observe failed");
    expect(policy.rollback(7U), "rollback failed");
    expect(policy.release(7U), "release failed");
    expect(
        events == std::vector<std::string>{
            "get-if4", "get-if6", "dns-read",
            // Capture the exact adapter GUID for the DNS supervisor before
            // applying the guarded network plan.
            "if-exists",
            // Confirm the payload's IPv6 family before admitting it with a
            // public default route and then publish the interface address.
            "guard+", "if-exists", "if-exists", "get-if6", "create-address4",
            "get-if4", "set-if4",
            "get-if6", "set-if6",
            "create-route4", "create-route6",
            // Commit takes one identity-bound family decision and passes it
            // through the DNS writer/readback, instead of letting each native
            // DNS call take another independent IPv6 snapshot.
            "if-exists", "if-exists", "get-if6",
            "if-exists", "dns-write", "dns-read", "if-exists",
            "guard-observe", "get-address4",
            "get-if4", "get-if6",
            "get-route4", "get-route6",
            // One fresh family decision belongs to the entire observation.
            "if-exists", "if-exists", "get-if6", "dns-read",
            // Each cleanup phase first asks whether the adapter still exists,
            // and only interface-scoped undo may be skipped on a positive
            // "gone". The probe must reach this fake, not the host machine:
            // when it escaped to `GetIfEntry2` the test LUID looked vanished,
            // every call between here and `guard-` was skipped, and the suite
            // read that as a mere reordering.
            "if-exists",
            // Rollback obtains its own living-interface/family proof before
            // restoring both DNS families, while retaining guarded ordering.
            "if-exists", "if-exists", "get-if6",
            "if-exists", "dns-write", "dns-read", "if-exists", "delete-route6", "delete-route4",
            // Two probes: `release` retries rollback (nothing left to undo)
            // and then probes again for its own phase, under one lock hold.
            "if-exists", "if-exists",
            "get-if6", "set-if6",
            "get-if4", "set-if4",
            // A completed tunnel cleanup leaves persistent protection active.
            "delete-address4", "guard-"},
        "coordinator/IP Helper order changed");
    expect(
        !guard->guardDisabled,
        "tunnel cleanup silently disabled persistent protection");
    expect(policy.releaseGlobalGuard() && guard->guardDisabled,
           "explicit protection release failed after complete cleanup");
}

void activeDefaultRouteLossFailsExactPolicyObservation()
{
    namespace diagnostics = devour::diagnostics;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(guard, native);
    auto split = std::make_shared<devour::agent::SplitTunnelPolicyStore>();
    WindowsWireGuardNetworkPolicy policy(api, std::make_shared<FakeJournal>(), split);
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config) && policy.observeCurrent(7U),
        "route-loss fixture failed to publish active defaults");
    expect(std::ranges::all_of(native->routes, [](const auto& row) {
        return row.ValidLifetime == 0xffffffffU && row.PreferredLifetime == 0xffffffffU;
    }), "ordinary active WG defaults retained an unpublished route lifetime");
    const auto routesBefore = native->routes;
    expect(policy.synchronizeInversePolicy() && native->routes.size() == routesBefore.size() &&
        policy.observeCurrent(7U), "post-Online Off withdrew active routes");
    // Remove the actual native rows while preserving the current plan,
    // interface identity, guard, address, counters and DNS. No generic health
    // flag substitutes for the route-readback boundary in this regression.
    std::erase_if(native->routes, [](const auto& row) {
        return row.InterfaceLuid.Value == 7U && row.DestinationPrefix.PrefixLength <= 1U;
    });
    expect(native->routes.empty() && !policy.observeCurrent(7U) && !guard->guardDisabled,
        "missing active defaults stayed healthy or disabled persistent protection");
    expect(policy.currentPayloadPlan(7U) && !policy.currentPayloadPlan(7U)->routes.empty(),
        "failed readback erased the expected route plan");
}

void defaultWithdrawalDiagnosticsRetainReasonAdapterAndGeneration()
{
    using namespace devour::agent;
    namespace diagnostics = devour::diagnostics;
    diagnostics::stop();
    const auto parent = std::filesystem::temp_directory_path() /
        (L"DevourDefaultWithdrawal-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(GetTickCount64()));
    expect(std::filesystem::create_directory(parent), "route diagnostic directory failed");
    struct Cleanup {
        std::filesystem::path parent;
        ~Cleanup() { diagnostics::stop(); std::error_code ignored; std::filesystem::remove_all(parent, ignored); }
    } cleanup{parent};
    expect(diagnostics::start({.directory = parent / "diagnostics", .role = diagnostics::Role::Agent}),
        "route diagnostic sink failed");
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto default4 = prefix(ipv4(0U, 0U, 0U, 0U), 0U);
    const auto split6 = prefix(ipv6({}), 1U);
    {
        const WindowsRouteDiagnosticScope scope(WindowsRouteReason::SuspendActive, 419U, 73U);
        expect(api.addRoute(7U, default4) && api.addRoute(7U, split6), "default diagnostic route setup failed");
        native->failOnce = "delete-route4";
        expect(!api.removeRoute(7U, default4), "default native deletion failure was hidden");
        expect(api.removeRoute(7U, default4) && api.removeRoute(7U, split6), "default cleanup retry failed");
        // The actual route check emits the same numeric identity and family
        // when an external actor withdraws a required row.
        auto expected = plan();
        expect(api.installLeakGuard(7U, expected.endpoint), "route presence guard setup failed");
        for (const auto& address : expected.interfaceAddresses)
            expect(api.addAddress(7U, address), "route presence address setup failed");
        expect(api.setMtu(7U, WireGuardAddressFamily::Ipv4, expected.mtu) &&
            api.setMtu(7U, WireGuardAddressFamily::Ipv6, expected.mtu), "route presence MTU failed");
        expect(!api.observe(7U, expected), "missing route was accepted by native readback");
        // An unchanged route is confirmed once; its loss and return are not merged.
        const auto restore = [&] {
            for (const auto& route : expected.routes) expect(api.addRoute(7U, route), "route presence restore failed");
        };
        restore();
        for (unsigned poll = 0U; poll < 3U; ++poll) {
            (void)api.observe(7U, expected);
            // Another poller sees the same route under its own generation.
            const WindowsRouteDiagnosticScope other(WindowsRouteReason::Unbound, 420U, 73U);
            (void)api.observe(7U, expected);
        }
        expect(api.removeRoute(7U, expected.routes.front()) && !api.observe(7U, expected) &&
            api.addRoute(7U, expected.routes.front()), "route presence loss fixture failed");
        for (unsigned poll = 0U; poll < 3U; ++poll) (void)api.observe(7U, expected);
    }
    expect(windowsRouteDiagnosticContext.generation == 0U, "route diagnostic context leaked to the next caller");
    diagnostics::stop();
    std::ifstream stream(parent / "diagnostics" / "diagnostic-current.jsonl");
    expect(stream.is_open(), "route diagnostics missing");
    std::string line;
    unsigned withdrawals = 0U, failedDeletes = 0U, missingRoutes = 0U, presentRoutes = 0U;
    while (std::getline(stream, line)) {
        if (line.find("\"event\":\"route_withdrawal\"") != std::string::npos) {
            ++withdrawals;
            expect(line.find("\"interface_luid\":7") != std::string::npos &&
                line.find("\"epoch\":419") != std::string::npos &&
                line.find("\"role_generation\":73") != std::string::npos &&
                line.find("\"route_reason\":3") != std::string::npos,
                "default withdrawal lost caller reason or exact generation");
            if (line.find("\"busy\":0") != std::string::npos &&
                line.find("\"success\":0") != std::string::npos) ++failedDeletes;
        }
        if (line.find("\"event\":\"route_presence\"") != std::string::npos &&
            line.find("\"route_reason\":1") != std::string::npos &&
            line.find("\"success\":0") != std::string::npos) ++missingRoutes;
        if (line.find("\"event\":\"route_presence\"") != std::string::npos &&
            line.find("\"success\":1") != std::string::npos) ++presentRoutes;
    }
    expect(withdrawals == 8U && failedDeletes == 1U && missingRoutes == 2U,
        "default deletion intent/result, failed retry or lost-route diagnostics missing");
    expect(presentRoutes == 5U, "an unchanged default route was logged on every poll, or its return was not");
}

void suspendedLegIsNotAnActivePayloadRouteProof()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    guard->multipleOrdinaryTunnels = true;
    auto native = std::make_shared<FakeNativeApi>(events);
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(guard, native);
    WindowsWireGuardNetworkPolicy policy(api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config) && policy.observe(7U, config),
        "suspended route proof fixture failed");
    expect(policy.suspendActive(7U) && native->routes.empty() && policy.observeCurrent(7U),
        "suspended endpoint-only leg did not reproduce generic health projection");
    expect(!policy.observe(7U, config), "suspended leg satisfied an active configuration proof");
    expect(policy.resumeActive(7U, config) && policy.observe(7U, config) &&
        native->routes.size() == config.peer.allowedNetworks.size(),
        "same-generation active route restoration failed exact proof");
}

// The other half of the probe: when the adapter really is gone -- the ordinary
// case, because the WireGuardNT adapter dies with its last handle and cleanup
// closes that handle before withdrawing permits -- no interface-scoped call is
// made at all, while global protection remains active.
//
// This is also the shape a boundary escape produces. If a future change makes
// the existence probe answer from the host instead of this fake, the guarded
// coordinator test above collapses into exactly this sequence.
void coordinatorSkipsInterfaceUndoOnlyWhenTheAdapterIsGone()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(
        guard, native);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");
    events.clear();
    native->interfacePresent = false;
    expect(
        policy.rollback(7U) && policy.release(7U),
        "cleanup could not complete over a destroyed adapter");
    expect(
        events == std::vector<std::string>{
            "if-exists", "if-exists", "if-exists",
            "guard-"},
        "destroyed-adapter cleanup touched interface state");
    expect(
        !guard->guardDisabled,
        "destroyed-adapter cleanup silently disabled protection");
}

void explicitGuardReleaseRequiresNoTunnelAndIsRetriable()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    expect(api.installLeakGuard(7U, configuration().peer.endpoint),
           "guard install failed");
    expect(!api.releaseGlobalGuard() && !guard->guardDisabled,
           "explicit release disabled an active tunnel's guard");
    expect(api.removeLeakGuard(7U) && !guard->guardDisabled,
           "final tunnel release disabled global guard");
    guard->succeeds = false;
    expect(!api.releaseGlobalGuard() && !guard->guardDisabled,
           "native release failure was hidden");
    guard->succeeds = true;
    expect(api.releaseGlobalGuard() && guard->guardDisabled,
           "explicit release could not be retried");
}

void coordinatorRejectsIpv6UnsafeMtuBeforeNativeCalls()
{
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    auto api = std::make_shared<WindowsWireGuardIpHelperApi>(
        guard, native);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    auto config = configuration();
    config.interfaceConfiguration.mtu = 1279U;
    expect(
        !policy.prepare(7U, config),
        "IPv6-unsafe MTU was accepted by the coordinator");
    expect(
        events.empty(),
        "IPv6-unsafe MTU reached a native or guard boundary");
}

void managedAwgNativeFailuresKeepExactStatusAndFirstError()
{
    using namespace devour::agent;
    struct FailureCase { const char* operation; std::uint32_t step; unsigned action; };
    const std::array cases{
        FailureCase{"get-if4", 3201U, 0U}, FailureCase{"get-if6", 3202U, 0U},
        FailureCase{"create-address4", 3210U, 1U}, FailureCase{"create-address4", 3211U, 2U},
        FailureCase{"get-if4", 3220U, 3U}, FailureCase{"set-if4", 3221U, 3U},
        FailureCase{"create-route4", 3230U, 4U}, FailureCase{"get-route4", 3231U, 5U},
        FailureCase{"set-route4", 3232U, 5U}, FailureCase{"if-exists", 3250U, 6U},
    };
    for (const auto& failure : cases) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        auto native = std::make_shared<FakeNativeApi>(events);
        WindowsWireGuardIpHelperApi api(guard, native);
        const auto expected = plan();
        const auto& address = expected.interfaceAddresses.front();
        const auto& route = expected.routes.front();
        if (failure.action == 5U)
            expect(api.createOwnedRoute(7U, route, native->interfaceGuid) == WindowsOwnedRouteCreateResult::Created,
                "diagnostic route setup failed");
        WindowsManagedAwgDiagnosticScope scope;
        native->failOnce = failure.operation;
        SetLastError(ERROR_INVALID_DATA);
        bool failed = false;
        switch (failure.action) {
        case 0U: failed = !api.capture(7U); break;
        case 1U: failed = !api.addAddress(7U, address); break;
        case 2U: failed = !api.addStandbyProbeAddress(7U, address); break;
        case 3U: failed = !api.setMtu(7U, WireGuardAddressFamily::Ipv4, 1280U); break;
        case 4U: failed = api.createOwnedRoute(7U, route, native->interfaceGuid) == WindowsOwnedRouteCreateResult::Failure; break;
        case 5U: failed = !api.finalizeOwnedRoute(7U, route, native->interfaceGuid); break;
        case 6U: failed = !api.routeInterfaceGuid(7U); break;
        }
        expect(failed && !native->failOnce, std::string("injected native failure was not reached: ") + failure.operation);
        const auto first = windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(first.step) == failure.step && first.status == ERROR_ACCESS_DENIED,
            std::string("native return was replaced by stale GetLastError or wrapper stage: ") + failure.operation);
        native->failOnce = "set-if4";
        expect(!api.setMtu(7U, WireGuardAddressFamily::Ipv4, 1300U), "secondary failure was not reached");
        (void)windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3999U), ERROR_INVALID_DATA);
        const auto afterCleanup = windowsManagedAwgDiagnosticDetail();
        expect(afterCleanup.step == first.step && afterCleanup.status == first.status,
            "later cleanup failure replaced the original native failure");
    }
}

void managedAwgReadbackMismatchHasNoInventedNativeError()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    WindowsWireGuardIpHelperApi api(guard, native);
    const auto expected = plan();
    const auto& route = expected.routes.front();
    expect(api.createOwnedRoute(7U, route, native->interfaceGuid) == WindowsOwnedRouteCreateResult::Created,
        "readback diagnostic route setup failed");
    native->silentlyIgnoreRouteSet = true;
    WindowsManagedAwgDiagnosticScope scope;
    SetLastError(ERROR_ACCESS_DENIED);
    expect(!api.finalizeOwnedRoute(7U, route, native->interfaceGuid), "ignored publication passed readback");
    const auto detail = windowsManagedAwgDiagnosticDetail();
    expect(static_cast<std::uint32_t>(detail.step) == 3233U && detail.status == NO_ERROR,
        "successful native call with mismatched readback invented a Win32 failure");
}

void managedAwgAcceptedIpv6AbsenceDoesNotPolluteFailureContext()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    native->ipv6Present = false;
    WindowsWireGuardIpHelperApi api(guard, native);
    WindowsManagedAwgDiagnosticScope scope;
    expect(api.capture(7U).has_value() && api.setMtu(7U, WireGuardAddressFamily::Ipv6, 1280U) &&
        api.addAddress(7U, prefix(ipv6({0xfdU, 1U}), 128U)), "positive IPv6 absence was not tolerated");
    expect(windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "accepted native IPv6 absence became the first startup failure");
    native->failOnce = "get-if6";
    expect(!api.setMtu(7U, WireGuardAddressFamily::Ipv6, 1280U) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 3220U &&
        windowsManagedAwgDiagnosticDetail().status == ERROR_ACCESS_DENIED,
        "known absent IPv6 masked an unexpected native denial");
    windowsManagedAwgDiagnosticReset();
    native->failOnce = "create-address4";
    expect(!api.addAddress(7U, plan().interfaceAddresses.front()), "terminal failure was not injected");
    expect(static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 3210U &&
        windowsManagedAwgDiagnosticDetail().status == ERROR_ACCESS_DENIED,
        "accepted absence hid the later decisive native failure");
}

void managedAwgRequiredAbsenceProofKeepsTheDecisiveNestedNativeError()
{
    using namespace devour::agent;
    for (const bool nestedIdentity : {false, true}) {
        std::vector<std::string> events;
        auto guard = std::make_shared<FakeLeakGuard>(events);
        auto native = std::make_shared<FakeNativeApi>(events);
        native->ipv6Present = false;
        WindowsWireGuardIpHelperApi api(guard, native);
        unsigned identityReads = 0U;
        if (nestedIdentity) {
            native->onInterfaceRead = [&](MIB_IF_ROW2&) {
                if (++identityReads == 1U) native->failOnce = "if-exists";
            };
        } else native->failOnce = "if-exists";
        WindowsManagedAwgDiagnosticScope scope;
        expect(!api.addAddress(7U, prefix(ipv6({0xfdU, 1U}), 128U)),
            "failed IPv6 absence identity proof was accepted");
        const auto detail = windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(detail.step) == (nestedIdentity ? 3451U : 3450U) &&
            detail.status == ERROR_ACCESS_DENIED,
            "initial address NOT_FOUND hid the decisive nested identity denial");
    }
    std::vector<std::string> events;
    auto guard = std::make_shared<FakeLeakGuard>(events);
    auto native = std::make_shared<FakeNativeApi>(events);
    native->ipv6Present = false;
    WindowsWireGuardIpHelperApi api(guard, native);
    WindowsManagedAwgDiagnosticScope scope;
    native->failOnce = "if-exists";
    expect(!windowsIpv6FamilyAbsent(7U, native->interfaceGuid, *native),
        "optional absence identity proof unexpectedly succeeded");
    expect(windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "optional failed absence proof polluted the outer operation");
    expect(api.addAddress(7U, prefix(ipv6({0xfdU, 1U}), 128U)) &&
        windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "accepted positive absence proof polluted the outer operation");
}

} // namespace

int main()
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>> tests{
        {"managed AWG exact native errors survive secondary failures", managedAwgNativeFailuresKeepExactStatusAndFirstError},
        {"managed AWG readback mismatch has zero native error", managedAwgReadbackMismatchHasNoInventedNativeError},
        {"managed AWG accepted IPv6 absence preserves clean failure context", managedAwgAcceptedIpv6AbsenceDoesNotPolluteFailureContext},
        {"managed AWG nested absence proof keeps decisive native failure", managedAwgRequiredAbsenceProofKeepsTheDecisiveNestedNativeError},
        {"native route absence preserves result without failure spam", nativeRouteLookupAbsenceIsNotFailureDiagnostic},
        {"DNS text", dnsTextConversionIsStrictAndBounded},
        {"DNS native family split", nativeDnsReadRequiresBothIndependentFamilySnapshots},
        {"snapshot", captureReadsBothFamiliesAndDns},
        {"addresses", addressRowsAreOwnedAndIdempotentlyRemoved},
        {"MTU", mtuUsesReadModifyWriteAndIpv6Minimum},
        {"routes", routeRowsAreStaticOnLinkAndOwned},
        {"diagnostic standby losing defaults and explicit sources", diagnosticStandbyUsesLosingDefaultsAndExplicitSourcesOnly},
        {"down probe standby waits for Preferred and promotes normally", downProbeStandbyWaitsForPreferredReadinessAndPromotesNormally},
        {"application capture strict combined metric preference", applicationCaptureProbeRequiresStrictCombinedMetricPreference},
        {"application capture exact active route proof", applicationCaptureProbeRejectsMissingAndForeignActiveRows},
        {"application capture stable interface identity and metrics", applicationCaptureProbeRejectsUncertainInterfaceIdentityAndMetrics},
        {"LAN physical endpoint row", lanUnderlayMapsExactPhysicalHostRouteAndSource},
        {"IPv6 physical endpoint row", physicalEndpointRouteSupportsIpv6HostRows},
        {"payload public IPv6 route coverage selects a session guard", activeRouteCoverageSelectsSessionIpv6Protection},
        {"managed Created route lifetime and exact cleanup", managedOwnedRoutesStayTemporaryUntilCreatedReceiptAndRejectChangedRows},
        {"owned route promotion requires permanent readback", ownedRoutePromotionRequiresSuccessfulSetAndPermanentReadback},
        {"borrowed physical route requires exact permanent proof", existingPhysicalRouteCanOnlyBeBorrowedWithExactPermanentProof},
        {"infinite lifetimes do not require Immortal", infiniteRouteLifetimesDoNotRequireTheImmortalFlag},
        {"legacy host route metrics are adopted read-only", legacyHostRouteMetricsAreAdoptedReadOnly},
        {"managed physical pending crash lifetime", managedPhysicalCreateCrashLeavesOnlyBoundedTemporaryRoute},
        {"managed Created receipt recycled LUID identity", managedCreatedReceiptDoesNotAuthorizeRecycledInterfaceLuid},
        {"routed PPP LTE virtual underlay", routedVirtualAndPointToPointUnderlaysAreEligible},
        {"PPP on-link bypass route durable cleanup", pppOnLinkBypassRoutesRetainExactCleanupAuthority},
        {"durable Created bypass receipts", bypassReceiptsSurviveRestartAndNeverAdoptForeignRows},
        {"routing rule batch publication and retryable cleanup", routingRulesBatchPublishesAndRecoversOnlyCreatedRoutes},
        {"stale bypass route gates tunnel admission", staleBypassRoutesBlockFullTunnelAdmissionUntilRecovered},
        {"changed finalized bypass route gates tunnel admission", finalizedBypassWithChangedMetricBlocksStartupAdmission},
        {"write-ahead bypass receipts survive both creation crash boundaries", crashBoundariesKeepBypassRowsReceipted},
        {"canonical DNS observation preserves write order", dnsObservationUsesCanonicalSetsAndPreservesWriterPriority},
        {"positive disabled IPv6 family proof", disabledIpv6RequiresPositiveFamilyAndIdentityProof},
        {"dual stack plan with disabled IPv6", dualStackPlanRetainsIpv4WhenIpv6FamilyIsAbsent},
        {"LAN existing route", lanUnderlayExistingRouteIsReportedWithoutAdoption},
        {"LAN foreign route", lanUnderlayForeignRowsAreNeverObservedOrDeleted},
        {"LAN missing route", lanUnderlayMissingCleanupIsIdempotentAndReadFailureIsClosed},
        {"LAN endpoint observation", lanEndpointObservationRequiresGuardAndUnderlayWithoutDnsFallback},
        {"LAN route conflicts", lanRouteConflictDecisionUsesExactInjectedRequest},
        {"LAN physical and VPN conflicts", lanConflictsRejectPhysicalAndOtherVpnButExcludeOwnedInterface},
        {"LAN nested conflicts", lanConflictsCoverBothNestedDirectionsAndExactBoundaries},
        {"LAN malformed conflict inputs", lanConflictValidationRejectsMalformedRoutesAndReadback},
        {"TAP LAN net30 gateway", tapLanRoutesUseExactNet30GatewayAndPreserveOtherRoutes},
        {"TAP LAN gateway collision", tapLanRouteCollisionNeverAdoptsOrFallsBackOnLink},
        {"TAP LAN gateway ownership", tapLanObservationAndCleanupRefuseChangedGatewayOrOwnership},
        {"TAP LAN gateway validation", tapLanGatewayValidationRequiresSoleUsableNet30Peer},
        {"nested LAN primary binding", nestedLanPropagatesPrimaryBindingWithoutPhysicalUnderlayFallback},
        {"DNS state", dnsWritesOrdinaryAndProfileState},
        {"DNS publication settles exactly", dnsWriteWaitsForExactPublicationAndRefusesPermanentMismatch},
        {"guard", guardDependencyIsFailClosed},
        {"managed endpoint exact shared guard dispatch", managedEndpointRegistrationNeverFallsBackToOrdinaryPermits},
        {"Xray UDP reserve is endpoint only", xrayUdpReserveRejectsPayloadRoutesAndDns},
        {"route-free native reserves accept exact automatic rows", routeFreeStandbyAcceptsOnlyAddressDerivedAutomaticRows},
        {"managed restart cleanup", restartedManagedCleanupDoesNotRequireEphemeralRegistration},
        {"userspace tunnel-only guard dispatch", userspacePayloadGuardUsesOnlySeparatelyOwnedEndpointHooks},
        {"explicit guard release", explicitGuardReleaseRequiresNoTunnelAndIsRetriable},
        {"active physical host route observation",
         activeObservationRequiresOwnedPhysicalEndpointRoute},
        {"observation", observationRequiresEveryExpectedArtifact},
        {"userspace split defaults beat foreign defaults", userspaceSplitDefaultsBeatEveryForeignDefault},
        {"userspace public capture and equal total metrics fail closed", userspacePublicCaptureRoutesAndEqualMetricsAreRejected},
        {"userspace endpoint lease and explicit bypass route authority", userspacePayloadAllowsOnlyLeasedEndpointAndExplicitBypassHosts},
        {"Online userspace survives managed standby connected routes", userspaceActiveSurvivesManagedStandbyConnectedRoutes},
        {"managed standby local route requires exact live ownership", userspaceStandbyLocalRouteExceptionRequiresExactLiveOwnership},
        {"userspace LAN complement and selected route preference", userspacePayloadRespectsLanComplementAndSelectedRoutes},
        {"Xray public on-link LAN requires assigned and physical route proof", xrayLanAccessRequiresExactPublicPhysicalOnLinkProof},
        {"userspace route snapshot and identity failures fail closed", userspacePayloadSnapshotAndIdentityFailuresAreClosed},
        {"userspace absent target IPv6 cannot use physical public IPv6", userspaceMissingTunnelIpv6CannotBypassThroughAnotherInterface},
        {"production HY2 UDP standby lease preserves active route readiness", productionHy2EndpointLeaseKeepsActiveHealthyDuringStandbyAddressPublication},
        {"userspace Exclude linked initial reserve and resume proof", userspaceExcludeAcquiresBeforeInitialReserveAndResumeProof},
        {"userspace Exclude failed promotion and resume exact rollback", userspaceExcludeFailureRollsBackOnlyCreatedReceipts},
        {"userspace Exclude exact undo retry", userspaceExcludeRetainsFailedExactUndoForStopRetry},
        {"userspace Exclude partial acquisition foreign collision", userspaceExcludePartialAcquisitionPreservesForeignCollision},
        {"coordinator", coordinatorUsesConcreteIpHelperBoundaryInGuardedOrder},
        {"actual active default loss fails policy without erasing plan", activeDefaultRouteLossFailsExactPolicyObservation},
        {"default withdrawal diagnostics retain reason adapter and generation", defaultWithdrawalDiagnosticsRetainReasonAdapterAndGeneration},
        {"suspended endpoint leg cannot prove active defaults", suspendedLegIsNotAnActivePayloadRouteProof},
        {"coordinator vanished adapter",
         coordinatorSkipsInterfaceUndoOnlyWhenTheAdapterIsGone},
        {"coordinator MTU", coordinatorRejectsIpv6UnsafeMtuBeforeNativeCalls},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
