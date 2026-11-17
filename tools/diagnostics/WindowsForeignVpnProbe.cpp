#include "agent/windows/WindowsForeignVpnInventory.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "WindowsForeignVpnConnectEvaluationPlan.h"
#include <fwpmu.h>
#include <iomanip>
#include <iostream>
#include <set>
#include <fcntl.h>
#include <io.h>

using namespace devour::agent;
namespace {
std::wstring address(const WireGuardIpAddress& value) {
    wchar_t buffer[INET6_ADDRSTRLEN]{};
    if (!InetNtopW(value.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6,
        const_cast<std::uint8_t*>(value.bytes.data()), buffer, INET6_ADDRSTRLEN)) return L"<invalid>";
    return buffer;
}
std::wstring nativeAddress(const SOCKADDR_INET& value) {
    WireGuardIpAddress result{.family = value.si_family == AF_INET ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6};
    if (value.si_family == AF_INET) std::memcpy(result.bytes.data(), &value.Ipv4.sin_addr, 4U);
    else if (value.si_family == AF_INET6) std::memcpy(result.bytes.data(), &value.Ipv6.sin6_addr, 16U);
    else return L"<unknown-family>";
    return address(result);
}
void observe(const WindowsForeignVpnProofObservation& value) {
    std::wcout << L"PROOF step=" << value.step << L" native=" << value.status << L" native_hex=0x" << std::hex << value.status
        << std::dec << L" accepted=" << value.accepted << L" pid=" << value.processId << L" parent_pid=" << value.parentProcessId
        << L" luid=" << value.interfaceLuid << L" description=\"" << value.description << L"\"";
    if (!value.path.empty()) std::wcout << L" path=\"" << value.path.wstring() << L"\"";
    if (!value.signer.empty()) std::wcout << L" signer=\"" << value.signer << L"\"";
    if (value.localAddress) std::wcout << L" local=" << address(*value.localAddress) << L":" << value.localPort;
    if (value.remote.port) std::wcout << L" remote=" << address(value.remote.address) << L":" << value.remote.port;
    if (value.ipProtocol) std::wcout << L" protocol=" << static_cast<unsigned>(value.ipProtocol);
    std::wcout << L"\n";
}
void printFilter(const WindowsWfpGuardFilter& filter, std::size_t ordinal) {
    std::wcout << L"PERMIT ordinal=" << ordinal << L" role=" << static_cast<unsigned>(filter.role)
        << L" family=" << static_cast<unsigned>(filter.family) << L" action=" << static_cast<unsigned>(filter.action)
        << L" weight=" << static_cast<unsigned>(filter.weight) << L" scope_luid=" << filter.scopeLuid << L" conditions=" << filter.conditions.size() << L"\n";
    (void)detail::visitWindowsWfpGuardFilterProjection(filter, [&](const FWPM_FILTER0& native) {
        std::wcout << L"  NATIVE_PROJECTION layer=ALE_AUTH_CONNECT_" << (filter.family == WireGuardAddressFamily::Ipv4 ? L"V4" : L"V6")
            << L" weight_type=" << native.weight.type << L" weight="
            << (native.weight.type == FWP_UINT64 ? *native.weight.uint64 : native.weight.uint8) << L"\n";
        for (UINT32 i = 0U; i < native.numFilterConditions; ++i)
            std::wcout << L"  NATIVE_CONDITION ordinal=" << i << L" type=" << native.filterCondition[i].conditionValue.type
                << L" match=" << native.filterCondition[i].matchType << L"\n";
        return true;
    });
    for (const auto& condition : filter.conditions) {
        std::wcout << L"  CONDITION kind=" << static_cast<unsigned>(condition.kind) << L" integer=" << condition.integerValue
            << L" app_id_bytes=" << condition.applicationId.size();
        if (condition.addressPrefix)
            std::wcout << L" prefix=" << address(condition.addressPrefix->address) << L"/" << static_cast<unsigned>(condition.addressPrefix->prefixLength);
        std::wcout << L"\n";
    }
}
void printServicePresence() {
    struct Service { SC_HANDLE value{}; ~Service() { if (value) CloseServiceHandle(value); } };
    Service manager{OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT)};
    if (!manager.value) { const auto error = GetLastError(); std::wcout << L"SERVICE_SNAPSHOT native=" << error << L"\n"; return; }
    for (const auto* name : {L"OpenVPNServiceInteractive", L"OpenVPNService", L"OpenVPNServiceLegacy", L"AmneziaVPN-service"}) {
        Service service{OpenServiceW(manager.value, name, SERVICE_QUERY_STATUS)};
        if (!service.value) { const auto error = GetLastError(); std::wcout << L"SERVICE name=\"" << name << L"\" native=" << error << L" present=0\n"; continue; }
        SERVICE_STATUS_PROCESS state{}; DWORD returned{};
        if (!QueryServiceStatusEx(service.value, SC_STATUS_PROCESS_INFO, reinterpret_cast<BYTE*>(&state), sizeof(state), &returned)) {
            const auto error = GetLastError();
            std::wcout << L"SERVICE name=\"" << name << L"\" native=" << error << L" status_unavailable=1\n"; continue;
        }
        std::wcout << L"SERVICE name=\"" << name << L"\" native=0 present=1 state=" << state.dwCurrentState << L" pid=" << state.dwProcessId;
        if (state.dwProcessId) {
            const auto process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, state.dwProcessId);
            wchar_t image[32768]{}; DWORD chars = 32768U;
            const bool queried = process && QueryFullProcessImageNameW(process, 0U, image, &chars);
            const auto error = queried ? ERROR_SUCCESS : GetLastError();
            if (queried) std::wcout << L" image=\"" << std::wstring_view(image, chars) << L"\"";
            else std::wcout << L" image_native=" << error;
            if (process) CloseHandle(process);
        }
        std::wcout << L" note=\"service presence grants no tunnel or transport authority; only active interface/route proof does\"\n";
    }
}
std::optional<std::vector<std::uint8_t>> applicationId(const std::filesystem::path& path) {
    FWP_BYTE_BLOB* blob{}; const auto status = FwpmGetAppIdFromFileName0(path.c_str(), &blob);
    struct Blob { FWP_BYTE_BLOB* value; ~Blob() { if (value) FwpmFreeMemory0(reinterpret_cast<void**>(&value)); } } holder{blob};
    std::wcout << L"ALE_APP path=\"" << path.wstring() << L"\" native=" << status << L" bytes=" << (blob ? blob->size : 0U) << L"\n";
    if (status || !blob || !blob->size || !blob->data || blob->size > 4096U) return std::nullopt;
    return std::vector<std::uint8_t>(blob->data, blob->data + blob->size);
}
bool evaluate(const WindowsWfpGuardDesiredState& desired,
    const std::vector<std::array<std::uint8_t, 16U>>& excluded,
    std::vector<WindowsForeignVpnRememberedEndpoint>& remembered,
    const std::wstring_view mode, const std::wstring_view phase, const std::size_t ordinal,
    std::size_t& permitCount, std::size_t& foreignCount, const bool bfeDryRun,
    std::optional<std::vector<WindowsWfpGuardFilter>>& dryRunProjection) {
    auto configuration = windowsWfpForeignVpnTransportConfiguration(desired, &remembered, observe);
    // Fail at the same first rejected candidate as production. The previous
    // probe-only continuation could hide the Connect evaluation boundary.
    const auto policy = windowsWfpForeignVpnInventoryPolicy(desired);
    std::wcout << L"EVALUATION begin ordinal=" << ordinal << L" mode=" << mode << L" phase=" << phase
        << L" policy=" << static_cast<unsigned>(policy) << L" allow_lan_only_openvpn=" << configuration.allowLanOnlyOpenVpnSockets
        << L" owned_payload_luids=" << configuration.ownedTunnelLuids.size() << L" remembered_before=" << remembered.size() << L"\n";
    WindowsForeignVpnInventoryError error; WindowsForeignVpnInventoryDetail detail;
    WindowsManagedAwgDiagnosticScope diagnostics;
    // Fresh complete native snapshots, the same policy/configuration helper,
    // and the same transport reader used by State::refreshCoexistence.
    const auto inventory = readWindowsForeignVpnInventory(excluded, configuration.ownedTunnelLuids, &error, configuration, &detail, policy);
    if (!inventory) {
        std::wcout << L"EVALUATION REFUSED ordinal=" << ordinal << L" mode=" << mode << L" phase=" << phase
            << L" error=" << static_cast<unsigned>(error) << L" substep=" << detail.substep
            << L" interface_luid=" << detail.interfaceLuid << L" interface_index=" << detail.interfaceIndex
            << L" proof_step=" << detail.proofStep << L" native=" << detail.proofStatus << L"\n"; return false;
    }
    for (const auto luid : inventory->underlayLuids) std::wcout << L"UNDERLAY accepted_luid=" << luid << L"\n";
    std::vector<WindowsWfpForeignApplication> applications; std::vector<std::shared_ptr<void>> held;
    for (const auto& vpn : inventory->splitVpns) {
        std::wcout << L"VPN luid=" << vpn.interfaceLuid << L" lan_only=" << vpn.lanOnly << L" payload_prefixes=" << vpn.routes.size()
            << L" outer_transports=" << vpn.outerTransports.size() << L"\n";
        for (const auto& outer : vpn.outerTransports) {
            if (outer.executablePath.empty() || std::ranges::any_of(applications, [&](const auto& app) { return app.executablePath == outer.executablePath; })) continue;
            const auto proof = pinWindowsOpenVpnImage(outer.executablePath, held);
            const auto identity = applicationId(outer.executablePath);
            std::wcout << L"IMAGE_PROOF path=\"" << outer.executablePath.wstring() << L"\" image_proof=" << static_cast<unsigned>(proof) << L"\n";
            if (proof == WindowsOpenVpnImageProof::Untrusted || !identity) return false;
            applications.push_back({outer.executablePath, *identity, proof});
        }
    }
    if (desired.applicationsMode == SplitTunnelMode::Include && std::ranges::any_of(applications, [&](const auto& app) {
            return std::ranges::find(desired.applications, app.applicationId) != desired.applications.end(); })) {
        std::wcout << L"EVALUATION REFUSED ordinal=" << ordinal << L" mode=" << mode << L" phase=" << phase
            << L" substep=20 reason=selected_OpenVPN_application_conflicts_with_foreign_LAN_transport\n"; return false;
    }
    constexpr wchar_t system[] = L"System";
    const auto* bytes = reinterpret_cast<const std::uint8_t*>(system);
    const auto permits = makeWindowsWfpForeignSplitPermits(*inventory, {bytes, sizeof(system)}, applications);
    if (!permits) {
        std::wcout << L"EVALUATION REFUSED ordinal=" << ordinal << L" mode=" << mode << L" phase=" << phase
            << L" substep=11 reason=production_permit_projection\n"; return false;
    }
    for (std::size_t i = 0; i < permits->size(); ++i) printFilter((*permits)[i], i);
    if (bfeDryRun && (!dryRunProjection || *dryRunProjection != *permits)) {
        std::wcout << L"BFE_DRY_RUN begin dynamic_session=1 transaction=read_write isolated_keys=1 commit_allowed=0 projected_permits="
            << permits->size() << L"\n";
        const bool accepted = dryRunWindowsWfpCoexistencePermits(*permits, [](const auto& result) {
            std::wcout << L"BFE_DRY_RUN_RESULT operation=" << result.operation << L" native=" << result.status
                << L" native_hex=0x" << std::hex << result.status << std::dec
                << L" ordinal=" << result.filterOrdinal << L" role=" << result.role
                << L" condition_mask=" << result.conditionKinds << L" conditions=" << result.conditionCount
                << L" condition_digest_0=" << result.conditionDigest[0] << L" condition_digest_1=" << result.conditionDigest[1]
                << L" condition_digest_2=" << result.conditionDigest[2] << L" condition_digest_3=" << result.conditionDigest[3]
                << L" application_id_bytes=" << result.applicationIdBytes
                << L" success=" << (result.status == ERROR_SUCCESS) << L"\n";
        });
        std::wcout << L"BFE_DRY_RUN end success=" << accepted << L" committed=0 installed_permits=0\n";
        if (!accepted) return false;
        dryRunProjection = *permits;
    } else if (bfeDryRun) {
        std::wcout << L"BFE_DRY_RUN same_projection_already_tested=1 committed=0 installed_permits=0\n";
    }
    permitCount = permits->size(); foreignCount = inventory->splitVpns.size();
    std::wcout << L"EVALUATION ACCEPTED ordinal=" << ordinal << L" mode=" << mode << L" phase=" << phase
        << L" foreign_vpns=" << foreignCount << L" projected_permits=" << permitCount
        << L" remembered_after=" << remembered.size() << L" installed_permits=0\n";
    return true;
}
}

int wmain(int argc, wchar_t** argv) {
    (void)_setmode(_fileno(stdout), _O_U8TEXT);
    (void)_setmode(_fileno(stderr), _O_U8TEXT);
    std::vector<std::array<std::uint8_t, 16U>> excluded;
    std::vector<std::filesystem::path> selectedApplications;
    std::wstring mode = L"both";
    std::wstring protection = L"all";
    bool bfeDryRun = false;
    for (int i = 1; i < argc; ++i) {
        if (std::wstring_view(argv[i]) == L"--bfe-dry-run") { bfeDryRun = true; continue; }
        if (std::wstring_view(argv[i]) == L"--protection" && i + 1 < argc) {
            protection = argv[++i];
            if (protection != L"all" && protection != L"no-blocking" && protection != L"normal" && protection != L"strict") return 64;
            continue;
        }
        if (std::wstring_view(argv[i]) == L"--mode" && i + 1 < argc) {
            mode = argv[++i];
            if (mode != L"both" && mode != L"exclude" && mode != L"include" && mode != L"protected") return 64;
            continue;
        }
        if (std::wstring_view(argv[i]) == L"--application" && i + 1 < argc) {
            const std::filesystem::path path(argv[++i]);
            if (!path.is_absolute() || path != path.lexically_normal() || _wcsicmp(path.extension().c_str(), L".exe")) return 64;
            selectedApplications.push_back(path); continue;
        }
        if (std::wstring_view(argv[i]) != L"--exclude-guid" || i + 1 >= argc) {
            std::wcerr << L"Usage: devour_foreign_vpn_probe.exe [--mode both|exclude|include|protected] [--protection all|no-blocking|normal|strict] [--bfe-dry-run] [--exclude-guid {OWNED-ADAPTER-GUID}]... [--application ABSOLUTE-EXE-PATH]...\n"; return 64;
        }
        GUID guid{};
        if (CLSIDFromString(argv[++i], &guid) != S_OK) { std::wcerr << L"Invalid exclusion GUID\n"; return 64; }
        std::array<std::uint8_t, 16U> bytes{}; std::memcpy(bytes.data(), &guid, bytes.size()); excluded.push_back(bytes);
    }
    if (selectedApplications.size() > 100U || excluded.size() > 1024U) return 64;
    std::wcout << L"Devour foreign VPN probe: complete Connect/session production inventory/transport/permit evaluations.\n"
        << L"No configuration/credentials read; no adapter, route, NRPT or foreign service/process changes.\n"
        << (bfeDryRun ? L"BFE DRY RUN OPTED IN: dynamic session, isolated provider/sublayer, identical production filters, transaction ABORT only; no installed policy. Run elevated.\n"
            : L"READ ONLY: no BFE publication.\n")
        << L"A proved foreign WireGuard may run its fixed read-only wg.exe telemetry query.\n"
        << L"Run disconnected; use actual --application paths for the selection. Missing future payload LUIDs are never fabricated.\n";
    if (excluded.empty()) {
        excluded.push_back({});
        std::wcout << L"OWNERSHIP no owned GUID supplied: every active VPN is foreign. Run with Devour disconnected, or pass its exact owned GUID(s).\n";
    }
    WSADATA sockets{};
    const auto startup = WSAStartup(MAKEWORD(2, 2), &sockets);
    if (startup) { std::wcerr << L"WSAStartup native=" << startup << L"\n"; return 2; }
    struct Winsock { ~Winsock() { WSACleanup(); } } winsock;
    printServicePresence();
    PMIB_IF_TABLE2 rawInterfaces{}; PMIB_IPFORWARD_TABLE2 rawRoutes{}; PMIB_IPINTERFACE_TABLE rawIp{};
    const auto interfaceStatus = GetIfTable2(&rawInterfaces);
    const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> interfaces(rawInterfaces, &FreeMibTable);
    const auto routeStatus = GetIpForwardTable2(AF_UNSPEC, &rawRoutes);
    const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> routes(rawRoutes, &FreeMibTable);
    const auto ipStatus = GetIpInterfaceTable(AF_UNSPEC, &rawIp);
    const std::unique_ptr<MIB_IPINTERFACE_TABLE, decltype(&FreeMibTable)> ip(rawIp, &FreeMibTable);
    std::wcout << L"SNAPSHOT interface_native=" << interfaceStatus << L" route_native=" << routeStatus << L" ipinterface_native=" << ipStatus << L"\n";
    if (interfaceStatus || routeStatus || ipStatus || !interfaces || !routes || !ip) return 2;
    std::vector<std::pair<std::uint64_t, WindowsRasConnectionKind>> ras;
    std::vector<std::pair<std::uint64_t, WindowsManagedAwgDiagnosticDetail>> rasFailures;
    for (ULONG i = 0; i < interfaces->NumEntries; ++i) {
        const auto& row = interfaces->Table[i]; WindowsManagedAwgDiagnosticDetail failure;
        const auto kind = windowsReadRasConnectionKind(row, &failure);
        if (row.Type == IF_TYPE_PPP) { ras.emplace_back(row.InterfaceLuid.Value, kind); rasFailures.emplace_back(row.InterfaceLuid.Value, failure); }
        const auto facts = windowsVpnInterfaceFacts(row, kind);
        wchar_t guid[40]{}; StringFromGUID2(row.InterfaceGuid, guid, 40);
        std::wcout << L"INTERFACE luid=" << row.InterfaceLuid.Value << L" index=" << row.InterfaceIndex << L" guid=" << guid
            << L" oper=" << static_cast<unsigned>(row.OperStatus) << L" type=" << row.Type
            << L" classification=" << static_cast<unsigned>(foreignvpn::classifyVpnInterface(facts))
            << L" alias=\"" << facts.alias << L"\" description=\"" << facts.description << L"\""
            << L" ras_kind=" << static_cast<unsigned>(kind) << L" ras_step=" << static_cast<unsigned>(failure.step) << L" ras_native=" << failure.status << L"\n";
    }
    for (ULONG i = 0; i < routes->NumEntries; ++i) {
        const auto& route = routes->Table[i]; WireGuardIpPrefix prefix;
        prefix.address.family = route.DestinationPrefix.Prefix.si_family == AF_INET ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6;
        if (route.DestinationPrefix.Prefix.si_family == AF_INET) std::memcpy(prefix.address.bytes.data(), &route.DestinationPrefix.Prefix.Ipv4.sin_addr, 4U);
        else std::memcpy(prefix.address.bytes.data(), &route.DestinationPrefix.Prefix.Ipv6.sin6_addr, 16U);
        prefix.prefixLength = route.DestinationPrefix.PrefixLength;
        std::wcout << L"ROUTE luid=" << route.InterfaceLuid.Value << L" index=" << route.InterfaceIndex << L" destination="
            << nativeAddress(route.DestinationPrefix.Prefix) << L"/" << static_cast<unsigned>(prefix.prefixLength)
            << L" next_hop=" << nativeAddress(route.NextHop) << L" metric=" << route.Metric << L" valid_lifetime=" << route.ValidLifetime
            << L" loopback=" << static_cast<unsigned>(route.Loopback) << L" lan_contained=" << windowsForeignPrefixIsLanOnly(prefix) << L"\n";
    }
    for (ULONG i = 0; i < ip->NumEntries; ++i) {
        const auto& row = ip->Table[i];
        std::wcout << L"IPINTERFACE luid=" << row.InterfaceLuid.Value << L" family=" << row.Family
            << L" connected=" << static_cast<unsigned>(row.Connected) << L" metric=" << row.Metric << L"\n";
    }
    WindowsWfpGuardDesiredState desired;
    for (ULONG i = 0; i < interfaces->NumEntries; ++i) {
        const auto& row = interfaces->Table[i];
        std::array<std::uint8_t, 16U> guid{}; std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
        if (row.InterfaceLuid.Value && row.OperStatus == IfOperStatusUp && std::ranges::find(excluded, guid) != excluded.end()) {
            desired.tunnels.push_back({.interfaceLuid = row.InterfaceLuid.Value});
            std::wcout << L"OWNED_PAYLOAD explicit_guid_luid=" << row.InterfaceLuid.Value << L"\n";
        }
    }
    for (const auto& path : selectedApplications) {
        const auto identity = applicationId(path);
        if (!identity) { std::wcout << L"RESULT REFUSED selected_application_identity\n"; return 3; }
        desired.applications.push_back(*identity);
    }
    const auto actualOwnedPayloads = desired.tunnels;
    std::size_t evaluations{}, quietEvaluations{}, sessionRechecks{}, permitCount{}, foreignCount{};
    std::optional<std::vector<WindowsWfpGuardFilter>> dryRunProjection;
    const std::array<std::pair<std::wstring_view, SplitTunnelMode>, 3U> modes{{
        {L"exclude", SplitTunnelMode::Exclude}, {L"include", SplitTunnelMode::Include}, {L"protected", SplitTunnelMode::Off}}};
    const std::array<std::pair<std::wstring_view, bool>, 3U> protections{{
        {L"no-blocking", false}, {L"normal", true}, {L"strict", true}}};
    for (const auto& [name, appMode] : modes) {
        if (mode != name && !(mode == L"both" && appMode != SplitTunnelMode::Off)) continue;
        desired.applicationsMode = appMode; desired.inverseMode = appMode != SplitTunnelMode::Off;
        desired.globalGuardEnabled = appMode == SplitTunnelMode::Off;
        if (appMode == SplitTunnelMode::Off) {
            desired.tunnels = actualOwnedPayloads; desired.applications.clear();
            std::vector<WindowsForeignVpnRememberedEndpoint> remembered;
            if (!evaluate(desired, excluded, remembered, name, L"protected-tunnel-control", ++evaluations, permitCount, foreignCount, bfeDryRun, dryRunProjection)) {
                std::wcout << L"RESULT REFUSED mode=protected installed_permits=0\n"; return 3;
            }
            continue;
        }
        for (const auto& [protectionName, blocking] : protections) {
            if (protection != L"all" && protection != protectionName) continue;
            std::vector<WindowsForeignVpnRememberedEndpoint> remembered;
            for (const auto& step : windowsForeignVpnConnectEvaluationPlan(blocking)) {
                // A disconnected diagnostic cannot create a future payload.
                // Only current explicit owned GUID rows can supply a LUID.
                desired.tunnels = step.payloadPresent ? actualOwnedPayloads : std::vector<WindowsWfpGuardTunnel>{};
                const std::wstring label = std::wstring(protectionName) + L"/" + std::wstring(step.label);
                std::wcout << L"EVALUATION_MAP ordinal=" << evaluations + 1U << L" protection=" << protectionName
                    << L" production_payload_present=" << step.payloadPresent << L" actual_owned_payloads=" << desired.tunnels.size()
                    << L" future_payload_not_observed=" << (step.payloadPresent && actualOwnedPayloads.empty()) << L"\n";
                if (!evaluate(desired, excluded, remembered, name, label, ++evaluations, permitCount, foreignCount, bfeDryRun, dryRunProjection)) {
                    std::wcout << L"RESULT REFUSED mode=" << name << L" phase=" << label << L" completed_evaluations=" << evaluations - 1U
                        << L" installed_permits=0\n"; return 3;
                }
                ++quietEvaluations;
            }
            desired.tunnels = actualOwnedPayloads;
            for (const auto phase : {L"supplementary-online-health", L"supplementary-network-recheck"}) {
                const std::wstring label = std::wstring(protectionName) + L"/" + phase;
                if (!evaluate(desired, excluded, remembered, name, label, ++evaluations, permitCount, foreignCount, bfeDryRun, dryRunProjection)) {
                    std::wcout << L"RESULT REFUSED mode=" << name << L" phase=" << label << L" installed_permits=0\n"; return 3;
                }
                ++sessionRechecks;
            }
        }
    }
    const bool selectionComplete = mode == L"protected" || !selectedApplications.empty();
    std::wcout << (selectionComplete ? L"RESULT ACCEPTED mode=" : L"RESULT INCOMPLETE mode=") << mode
        << L" connect_prediction=" << selectionComplete << L" prediction_scope=inventory_transport_permit_policy"
        << L" selection_supplied=" << !selectedApplications.empty() << L" protection=" << protection
        << L" quiet_connect_and_first_health_evaluations=" << quietEvaluations << L" supplementary_session_rechecks=" << sessionRechecks
        << L" total_evaluations=" << evaluations << L" native_publication_executed=0 bfe_dry_run=" << bfeDryRun
        << L" bfe_abort_only=1 future_state_prediction=0"
        << L" foreign_vpns=" << foreignCount << L" projected_permits=" << permitCount
        << L" selected_applications=" << desired.applications.size() << L" installed_permits=0\n";
    return selectionComplete ? 0 : 4;
}
