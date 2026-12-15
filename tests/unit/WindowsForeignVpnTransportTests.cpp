#include "agent/windows/WindowsForeignVpnTransport.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsForeignVpnClassifier.h"
#include "agent/windows/WindowsForeignVpnInventory.h"
#include "agent/windows/WindowsDirectLanPolicy.h"
#include <array>
#include <cstring>
#include <iostream>
#include <fstream>
#include <stdexcept>
using namespace devour::agent;
namespace {
void check(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
struct ChildProof {
    HANDLE child{};
    DWORD processId{};
    LONG ready{};
};
void ownedQueryChildIsTerminated(const std::filesystem::path& stub, const std::wstring_view mode) {
    const auto adapter = std::wstring(mode) + L"-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    const auto name = L"Local\\DevourForeignVpnTelemetry-" + adapter;
    const auto mapping = CreateFileMappingW(INVALID_HANDLE_VALUE, nullptr, PAGE_READWRITE,
        0U, sizeof(ChildProof), name.c_str());
    check(mapping != nullptr, "create owned-child proof mapping");
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(mapping);
        check(false, "owned-child proof mapping was not exclusive");
    }
    auto* proof = static_cast<ChildProof*>(MapViewOfFile(mapping, FILE_MAP_ALL_ACCESS, 0U, 0U, sizeof(ChildProof)));
    if (!proof) { CloseHandle(mapping); check(false, "map owned-child proof"); }
    struct Cleanup {
        HANDLE mapping;
        ChildProof* proof;
        ~Cleanup() {
            if (proof->child) {
                // Regression failure cleanup still addresses only the exact
                // handle duplicated by this synthetic child into its parent.
                if (WaitForSingleObject(proof->child, 0U) == WAIT_TIMEOUT) {
                    (void)TerminateProcess(proof->child, ERROR_PROCESS_ABORTED);
                    (void)WaitForSingleObject(proof->child, 1000U);
                }
                CloseHandle(proof->child);
            }
            UnmapViewOfFile(proof);
            CloseHandle(mapping);
        }
    } cleanup{mapping, proof};
    WindowsManagedAwgDiagnosticScope diagnostics;
    const auto begin = GetTickCount64();
    check(!queryWindowsWireGuardEndpointTelemetry(stub, adapter, 1000U, 2000U, 180U),
        "hung or oversized synthetic telemetry must fail");
    check(GetTickCount64() - begin < 1500U, "owned-child termination cleanup exceeded its bounded grace");
    const auto failure = windowsManagedAwgDiagnosticDetail();
    check(static_cast<std::uint32_t>(failure.step) == (mode == L"timeout" ? 6238U : 6249U) &&
        failure.status == (mode == L"timeout" ? ERROR_TIMEOUT : ERROR_BUFFER_OVERFLOW),
        "owned telemetry timeout/overflow must preserve its exact failure step and native classification");
    check(InterlockedCompareExchange(&proof->ready, 0L, 0L) == 1L && proof->child &&
        proof->processId != 0U && GetProcessId(proof->child) == proof->processId,
        "fixture never proved that the infinite-wait child actually started");
    DWORD code = STILL_ACTIVE;
    check(WaitForSingleObject(proof->child, 0U) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(proof->child, &code) && code != STILL_ACTIVE,
        "query returned while its exact owned infinite-wait/output child was still alive");
}
const std::string key1(43, 'A');
const auto pub1 = key1 + "=", pub2 = "B" + std::string(42, 'A') + "=";
WireGuardIpAddress address(const char* value, bool ipv6 = false) {
    WireGuardIpAddress result; result.family = ipv6 ? WireGuardAddressFamily::Ipv6 : WireGuardAddressFamily::Ipv4;
    check(InetPtonA(ipv6 ? AF_INET6 : AF_INET, value, result.bytes.data()) == 1, "synthetic address"); return result;
}
void telemetry() {
    const auto endpoints = pub1 + "\t203.0.113.17:51820\n" + pub2 + "\t[2001:db8::17]:55555\n";
    const auto handshakes = pub1 + "\t1999\n" + pub2 + "\t1998\n";
    const auto result = parseWindowsWireGuardEndpointTelemetry(endpoints, handshakes, 2000, 180);
    check(result && result->size() == 2 && result->front().port == 51820 && result->back().address.family == WireGuardAddressFamily::Ipv6,
        "official public-only wg output projects exact v4/v6 peers and ports");
    check(!parseWindowsWireGuardEndpointTelemetry(endpoints, pub1 + "\t1999\n" + pub1 + "\t1999\n", 2000, 180), "duplicate public key refuses ambiguous snapshots");
    check(!parseWindowsWireGuardEndpointTelemetry(endpoints, pub1 + "\t2001\n" + pub2 + "\t1998\n", 2000, 180), "future handshake refuses clock rollback");
    check(!parseWindowsWireGuardEndpointTelemetry(pub1 + "\t203.0.113.17:51820\n", pub1 + "\t1000\n", 2000, 180), "stale handshake is not live transport proof");
    check(!parseWindowsWireGuardEndpointTelemetry(pub1 + "\t(none)\n", pub1 + "\t0\n", 2000, 180), "no endpoint/handshake is unsupported rather than a broad UDP permit");
    for (const auto* invalid : {"0.0.0.0:51820", "127.0.0.1:51820", "224.0.0.1:51820", "169.254.2.3:51820", "[::]:51820", "[::1]:51820", "[::ffff:127.0.0.1]:51820", "[fe80::1]:51820", "[ff02::1]:51820", "203.0.113.17:0", "203.0.113.17:65536", "example.invalid:51820"})
        check(!parseWindowsWireGuardEndpointTelemetry(pub1 + "\t" + invalid + "\n", pub1 + "\t1999\n", 2000, 180), "invalid/wildcard/local/DNS endpoint cannot widen an outer permit");
    check(!parseWindowsWireGuardEndpointTelemetry(pub1 + "\t203.0.113.17:51820", pub1 + "\t1999\n", 2000, 180), "truncated stdout is not authoritative");
    check(!parseWindowsWireGuardEndpointTelemetry("private-key\tforbidden\n", handshakes, 2000, 180), "unexpected CLI output schema refuses");
}
void tcp() {
    MIB_TCPROW_OWNER_PID good{}; good.dwState = MIB_TCP_STATE_ESTAB; good.dwOwningPid = 123;
    good.dwRemotePort = htons(443); auto remote = address("198.51.100.29"), local = address("192.168.5.10");
    std::memcpy(&good.dwRemoteAddr, remote.bytes.data(), 4); std::memcpy(&good.dwLocalAddr, local.bytes.data(), 4);
    std::vector<MIB_TCPROW_OWNER_PID> rows{good, good};
    auto foreign = good; foreign.dwOwningPid = 456; rows.push_back(foreign);
    auto pending = good; pending.dwState = MIB_TCP_STATE_SYN_SENT; rows.push_back(pending);
    MIB_TCP6ROW_OWNER_PID v6{}; v6.dwState = MIB_TCP_STATE_ESTAB; v6.dwOwningPid = 123; v6.dwRemotePort = htons(8443);
    auto r6 = address("2001:db8::29", true), l6 = address("2001:db8::10", true);
    std::memcpy(v6.ucRemoteAddr, r6.bytes.data(), 16); std::memcpy(v6.ucLocalAddr, l6.bytes.data(), 16);
    const std::array<MIB_TCP6ROW_OWNER_PID, 1> rows6{v6}; const std::array<std::uint64_t, 1> underlays{9}; unsigned calls{};
    const auto exe = std::filesystem::path(L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe");
    auto resolver = [&](const WireGuardEndpoint& endpoint, const std::optional<WireGuardIpAddress>& observed) -> std::optional<std::uint64_t> {
        ++calls; check(observed.has_value(), "TCP native local address must be independently bound to the chosen underlay");
        check(endpoint.address == remote || endpoint.address == r6, "exact owning process remote endpoint survives projection"); return 9;
    };
    const auto result = projectWindowsOpenVpnEstablishedTcp(rows, rows6, 123, exe, underlays, resolver);
    check(result && result->size() == 2 && calls == 3, "only actual ESTABLISHED owner PID rows; deduplicate repeated exact TCP peers");
    for (const auto& value : *result) check(value.ipProtocol == IPPROTO_TCP && value.underlayLuid == 9 && value.executablePath == exe && value.proof == WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp,
        "each endpoint carries its own exact application identity; no cross product");
    const auto none = [](const auto&, const auto&) -> std::optional<std::uint64_t> { return std::nullopt; };
    check(!projectWindowsOpenVpnEstablishedTcp(rows, {}, 123, exe, underlays, none), "route source or next hop alone cannot prove a transport underlay");
    check(!projectWindowsOpenVpnEstablishedTcp(rows, {}, 123, exe, underlays, [](const auto&, const auto&) -> std::optional<std::uint64_t> { return 88; }), "foreign tunnel LUID cannot become underlay proof");
    check(!projectWindowsOpenVpnEstablishedTcp(rows, {}, 0, exe, underlays, resolver), "missing live owner refuses");
    rows = {good}; rows[0].dwState = MIB_TCP_STATE_CLOSE_WAIT;
    check(!projectWindowsOpenVpnEstablishedTcp(rows, {}, 123, exe, underlays, resolver), "closing TCP connection is not a maintained outer transport");
}

void signedWritableOpenVpnTrustAndProjection() {
    WindowsManagedAwgDiagnosticScope scope;
    const std::filesystem::path outsideProgramFiles = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    bool validSignature = true, protectedImage = false, pinned = true;
    std::wstring signer = L"OpenVPN Inc.";
    std::string order;
    WindowsOpenVpnImageProofSource source;
    source.pinPath = [&](const auto& path, auto& held) {
        check(path == outsideProgramFiles, "proof orchestration rewrote arbitrary installed path");
        order += 'P'; if (pinned) held.push_back(std::make_shared<int>(1)); return pinned;
    };
    source.verifiedSigner = [&](const auto&) -> std::optional<std::wstring> {
        order += 'S'; return validSignature ? std::optional{signer} : std::nullopt;
    };
    source.protectedImageChain = [&](const auto&) {
        order += 'A';
        if (!protectedImage) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6202U), ERROR_ACCESS_DENIED);
        return protectedImage;
    };
    const auto prove = [&] {
        order.clear(); std::vector<std::shared_ptr<void>> held;
        const auto result = proveWindowsOpenVpnImage(outsideProgramFiles, source, held);
        check(held.empty() == (result == WindowsOpenVpnImageProof::Untrusted), "untrusted proof retained file pins or trusted proof lost them");
        return result;
    };
    const auto writable = prove();
    check(writable == WindowsOpenVpnImageProof::SignedEndpointPinned && order == "PSA" &&
        windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "real image proof orchestration must accept signed D: path and discard optional ACL refusal");
    protectedImage = true;
    check(prove() == WindowsOpenVpnImageProof::Protected && order == "PSA",
        "protected signed image did not retain the protected proof path");
    for (const auto other : {L"", L"Other Vendor", L"OpenVPN Inc. attacker", L"openvpn inc."}) {
        signer = other;
        for (const bool chain : {false, true}) {
            protectedImage = chain;
            check(prove() == WindowsOpenVpnImageProof::Untrusted && order == "PS",
                "other/lookalike signer reached ACL authorization or obtained a permit");
        }
    }
    signer = L"OpenVPN Inc."; validSignature = false;
    check(prove() == WindowsOpenVpnImageProof::Untrusted && order == "PS",
        "failed native Authenticode validation reached trusted-image classification");
    validSignature = true; pinned = false;
    check(prove() == WindowsOpenVpnImageProof::Untrusted && order == "P",
        "unheld/reparse native image path reached signature authorization");
    pinned = true; order.clear(); std::vector<std::shared_ptr<void>> held;
    check(proveWindowsOpenVpnImage(L"relative\\openvpn.exe", source, held) == WindowsOpenVpnImageProof::Untrusted && order.empty(),
        "relative executable reached native trust probes");
    MIB_TCPROW_OWNER_PID row{}; row.dwState = MIB_TCP_STATE_ESTAB; row.dwOwningPid = 6772U;
    row.dwLocalPort = htons(52244U); row.dwRemotePort = htons(4000U);
    const auto remote = address("203.0.113.42"), local = address("192.168.0.10");
    std::memcpy(&row.dwRemoteAddr, remote.bytes.data(), 4U); std::memcpy(&row.dwLocalAddr, local.bytes.data(), 4U);
    const std::array<std::uint64_t, 1U> underlays{9U};
    const auto resolver = [&](const auto& peer, const auto& source) -> std::optional<std::uint64_t> {
        check(peer.address == remote && peer.port == 4000U && source && *source == local,
            "outside-Program-Files proof lost exact established remote and physical source");
        return 9U;
    };
    const auto projected = projectWindowsOpenVpnEstablishedTcp(std::span{&row, 1U}, {}, row.dwOwningPid,
        outsideProgramFiles, underlays, resolver, writable);
    check(projected && projected->size() == 1U && projected->front().proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint &&
        projected->front().localPort == 0U && projected->front().ipProtocol == IPPROTO_TCP &&
        projected->front().endpoint == WireGuardEndpoint{remote, 4000U} && projected->front().executablePath == outsideProgramFiles,
        "signed writable OpenVPN must produce exact endpoint proof without a local-port pin");
    row.dwLocalPort = htons(54123U);
    const auto reconnected = projectWindowsOpenVpnEstablishedTcp(std::span{&row, 1U}, {}, row.dwOwningPid,
        outsideProgramFiles, underlays, resolver, writable);
    check(reconnected == projected, "same server reconnect's changed local port must not alter permission");
    check(!projectWindowsOpenVpnEstablishedTcp(std::span{&row, 1U}, {}, row.dwOwningPid,
        outsideProgramFiles, underlays, resolver, WindowsOpenVpnImageProof::Untrusted),
        "untrusted image cannot project an observed TCP tuple");
    row.dwState = MIB_TCP_STATE_SYN_SENT;
    check(!projectWindowsOpenVpnEstablishedTcp(std::span{&row, 1U}, {}, row.dwOwningPid,
        outsideProgramFiles, underlays, resolver, writable), "new unestablished peer must not become a learned endpoint");
}

void ownedUnsignedImageFailsNativeAuthenticode() {
    const auto directory = std::filesystem::current_path() /
        (L"DevourOpenVpnProof-" + std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64()));
    check(std::filesystem::create_directory(directory), "own unsigned-image fixture must be exclusive");
    const auto executable = directory / L"openvpn.exe";
    struct Cleanup {
        std::filesystem::path executable, directory;
        ~Cleanup() {
            std::error_code ignored;
            std::filesystem::remove(executable, ignored);
            std::filesystem::remove(directory, ignored);
        }
    } cleanup{executable, directory};
    {
        std::ofstream output(executable, std::ios::binary | std::ios::trunc);
        output << "Devour owned inert unsigned Authenticode negative fixture\n";
        check(output.good(), "own unsigned-image fixture write");
    }
    WindowsManagedAwgDiagnosticScope scope;
    std::vector<std::shared_ptr<void>> held;
    check(pinWindowsOpenVpnImage(executable, held) == WindowsOpenVpnImageProof::Untrusted && held.empty(),
        "native image pin accepted an unsigned owned fixture or retained failed authority");
    const auto failure = windowsManagedAwgDiagnosticDetail();
    check(static_cast<std::uint32_t>(failure.step) == 6220U && failure.status != ERROR_SUCCESS,
        "native unsigned regression did not actually reach and fail WinVerifyTrust");
}

void signedOpenVpnSessionEndpointSurvivesReconnectButRechecksNetwork() {
    MIB_IF_ROW2 vpn{}; vpn.InterfaceLuid.Value = 8U; vpn.InterfaceGuid.Data1 = 1234U;
    WindowsForeignVpnRememberedEndpoint entry{.interfaceLuid = vpn.InterfaceLuid.Value,
        .transport = {9U, {address("203.0.113.42"), 4000U}, IPPROTO_TCP,
            WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint, L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe"}};
    std::memcpy(entry.interfaceGuid.data(), &vpn.InterfaceGuid, entry.interfaceGuid.size());
    std::vector<WindowsForeignVpnRememberedEndpoint> cache{entry, entry};
    const std::array<std::uint64_t, 1U> underlays{9U}; unsigned checks = 0U;
    const auto learned = projectWindowsRememberedOpenVpnEndpoints(cache, vpn, underlays, [&](const auto& peer) {
        ++checks; check(peer == entry.transport && peer.localPort == 0U,
            "reconnect must reuse only the exact learned remote tuple and physical interface"); return true;
    });
    check(learned.size() == 1U && checks == 2U,
        "absent established socket during reconnect must keep bounded deduplicated session endpoint");
    checks = 0U;
    check(projectWindowsRememberedOpenVpnEndpoints(cache, vpn, underlays, [&](const auto&) { ++checks; return false; }).empty() && checks == 2U,
        "network change must recheck and refuse a no-longer-proved physical path");
    const std::array<std::uint64_t, 1U> otherUnderlay{10U}; checks = 0U;
    check(projectWindowsRememberedOpenVpnEndpoints(cache, vpn, otherUnderlay, [&](const auto&) { ++checks; return true; }).empty() && checks == 0U,
        "remembered peer must not migrate onto a different physical interface");
    vpn.InterfaceGuid.Data1++;
    check(projectWindowsRememberedOpenVpnEndpoints(cache, vpn, underlays, [](const auto&) { return true; }).empty(),
        "recycled foreign LUID must not inherit a different adapter's endpoint authority");
    vpn.InterfaceGuid.Data1--;
    cache.front().transport.localPort = 52244U; cache.pop_back();
    check(projectWindowsRememberedOpenVpnEndpoints(cache, vpn, underlays, [](const auto&) { return true; }).empty(),
        "a remembered local-port-only or local-port-pinned grant must never be replayed");
    cache.clear();
    check(projectWindowsRememberedOpenVpnEndpoints(cache, vpn, underlays, [](const auto&) { return true; }).empty(),
        "session retirement leaves no learned endpoint to replay");
}

void rejectedCandidateDiagnostics() {
    WindowsManagedAwgDiagnosticScope scope;
    MIB_TCPROW_OWNER_PID row{}; row.dwState = MIB_TCP_STATE_ESTAB; row.dwOwningPid = 123;
    row.dwRemotePort = htons(443);
    const auto remote = address("198.51.100.29"), local = address("192.168.5.10");
    std::memcpy(&row.dwRemoteAddr, remote.bytes.data(), 4);
    std::memcpy(&row.dwLocalAddr, local.bytes.data(), 4);
    const std::array<MIB_TCPROW_OWNER_PID, 2> rows{row, row};
    const std::array<std::uint64_t, 1> underlays{9};
    const auto exe = std::filesystem::path(L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe");
    unsigned calls = 0;
    const auto accepted = projectWindowsOpenVpnEstablishedTcp(rows, {}, 123, exe, underlays,
        [&](const auto&, const auto&) -> std::optional<std::uint64_t> {
            if (++calls != 1U) return 9;
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6250), ERROR_NETWORK_UNREACHABLE);
            return std::nullopt;
        });
    check(accepted && windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "failed route candidate is discarded once another exact TCP tuple is proved");
    const auto rejected = projectWindowsOpenVpnEstablishedTcp(rows, {}, 123, exe, underlays,
        [](const auto&, const auto&) -> std::optional<std::uint64_t> {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6250), ERROR_NETWORK_UNREACHABLE);
            return std::nullopt;
        });
    const auto detail = windowsManagedAwgDiagnosticDetail();
    check(!rejected && static_cast<std::uint32_t>(detail.step) == 6250U && detail.status == ERROR_NETWORK_UNREACHABLE,
        "total TCP proof failure retains exact native status rather than typed unsupported alone");
    windowsManagedAwgDiagnosticReset();
    check(!projectWindowsOpenVpnEstablishedTcp({}, {}, 123, exe, underlays,
        [](const auto&, const auto&) -> std::optional<std::uint64_t> { return 9; }) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6324U && windowsManagedAwgDiagnosticDetail().status == 0U,
        "absent established sockets have an exact proof refusal without a fabricated native error");
}

void signedOpenVpnNestedAndVanishedBindingsKeepOnlyLearnedPhysicalAuthority() {
    WindowsManagedAwgDiagnosticScope scope;
    const std::filesystem::path executable = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    const std::array<std::uint64_t, 1U> physical{9U}, owned{88U};
    MIB_IF_ROW2 vpn{}; vpn.InterfaceLuid.Value = 8U; vpn.InterfaceGuid.Data1 = 1234U;
    const WireGuardEndpoint endpoint{address("203.0.113.42"), 4000U};
    MIB_TCPROW_OWNER_PID row{}; row.dwOwningPid = 6772U; row.dwState = MIB_TCP_STATE_ESTAB;
    row.dwLocalPort = htons(52244U); row.dwRemotePort = htons(endpoint.port);
    std::memcpy(&row.dwRemoteAddr, endpoint.address.bytes.data(), 4U);
    auto local = address("192.168.0.10"); std::memcpy(&row.dwLocalAddr, local.bytes.data(), 4U);
    std::optional<std::vector<MIB_TCPROW_OWNER_PID>> sockets{std::vector{row}};
    unsigned physicalResolutions{};
    const auto resolve = [&](const auto& remote, const auto& source) -> std::optional<std::uint64_t> {
        ++physicalResolutions; check(remote == endpoint && source == local, "physical tuple changed during nested projection"); return 9U;
    };
    const auto project = [&](const WindowsForeignVpnSocketBindingKind kind, const std::uint64_t luid) {
        return projectWindowsLanOnlyOpenVpnTcp(sockets, std::nullopt, row.dwOwningPid, executable, physical, owned, resolve,
            [&](const auto& source) -> std::optional<WindowsForeignVpnSocketBinding> {
                check(source == local, "nested socket source not observed"); return WindowsForeignVpnSocketBinding{kind, luid};
            }, WindowsOpenVpnImageProof::SignedEndpointPinned);
    };
    const auto initial = project(WindowsForeignVpnSocketBindingKind::Physical, 9U);
    check(initial && initial->size() == 1U && initial->front().proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint &&
        physicalResolutions == 1U, "initial established physical OpenVPN endpoint was not learned exactly");
    WindowsForeignVpnRememberedEndpoint learned{.interfaceLuid = vpn.InterfaceLuid.Value, .transport = initial->front()};
    std::memcpy(learned.interfaceGuid.data(), &vpn.InterfaceGuid, learned.interfaceGuid.size());
    const std::array cache{learned};
    local = address("10.88.0.2"); std::memcpy(&sockets->front().dwLocalAddr, local.bytes.data(), 4U);
    sockets->front().dwLocalPort = htons(54123U);
    const auto nested = project(WindowsForeignVpnSocketBindingKind::OwnedTunnel, 88U);
    check(nested && nested->size() == 1U && nested->front().underlayLuid == 88U && nested->front().localPort == 0U &&
        nested->front().proof == WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint && physicalResolutions == 1U,
        "actual Devour nested transport must be accepted without manufacturing a physical permit");
    const auto retained = projectWindowsRememberedOpenVpnEndpoints(cache, vpn, physical, [](const auto&) { return true; });
    check(retained == *initial, "nested reconnect discarded the learned exact physical endpoint permit");
    const auto vanished = project(WindowsForeignVpnSocketBindingKind::Transient, 0U);
    check(vanished && vanished->empty() && physicalResolutions == 1U &&
        projectWindowsRememberedOpenVpnEndpoints(cache, vpn, physical, [](const auto&) { return true; }) == retained,
        "vanished old Devour source must preserve the learned endpoint without learning a new exception");
    check(projectWindowsRememberedOpenVpnEndpoints({}, vpn, physical, [](const auto&) { return true; }).empty(),
        "a vanished binding without earlier session endpoint proof must not authorize inventory");
    windowsManagedAwgDiagnosticReset();
    check(!project(WindowsForeignVpnSocketBindingKind::Foreign, 99U) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6381U,
        "another foreign VPN binding must hard-refuse even with a learned physical endpoint");
    windowsManagedAwgDiagnosticReset();
    check(!project(WindowsForeignVpnSocketBindingKind::OwnedTunnel, 99U),
        "a caller cannot declare another foreign interface as Devour without exact owned LUID membership");
    windowsManagedAwgDiagnosticReset();
    check(!projectWindowsLanOnlyOpenVpnTcp(sockets, std::nullopt, row.dwOwningPid, executable, physical, owned, resolve,
        [](const auto&) -> std::optional<WindowsForeignVpnSocketBinding> { return std::nullopt; },
        WindowsOpenVpnImageProof::SignedEndpointPinned) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6383U,
        "unavailable address ownership snapshot must refuse rather than treating foreign traffic as transient");
    sockets->clear();
    check(project(WindowsForeignVpnSocketBindingKind::Transient, 0U)->empty(),
        "temporarily absent outer socket must retain only independently learned session authority");
    MIB_TCP6ROW_OWNER_PID six{}; six.dwOwningPid = row.dwOwningPid; six.dwState = MIB_TCP_STATE_ESTAB;
    six.dwLocalPort = htons(54124U); six.dwRemotePort = htons(443U);
    const auto local6 = address("fd88::2", true), remote6 = address("2001:db8::29", true);
    std::memcpy(six.ucLocalAddr, local6.bytes.data(), 16U); std::memcpy(six.ucRemoteAddr, remote6.bytes.data(), 16U);
    const std::optional<std::vector<MIB_TCP6ROW_OWNER_PID>> sockets6{std::vector{six}};
    const auto nested6 = projectWindowsLanOnlyOpenVpnTcp(std::nullopt, sockets6, row.dwOwningPid, executable, {}, owned,
        [&](const auto&, const auto&) -> std::optional<std::uint64_t> { ++physicalResolutions; return std::nullopt; },
        [&](const auto& source) -> std::optional<WindowsForeignVpnSocketBinding> {
            check(source == local6, "IPv6 owned source lost address family");
            return WindowsForeignVpnSocketBinding{WindowsForeignVpnSocketBindingKind::OwnedTunnel, 88U};
        }, WindowsOpenVpnImageProof::SignedEndpointPinned);
    check(nested6 && nested6->size() == 1U && nested6->front().endpoint == WireGuardEndpoint{remote6, 443U} &&
        nested6->front().proof == WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint && physicalResolutions == 1U,
        "IPv6 nested transport requires no physical interface or physical exception");
}

void nativeShapedSocketAddressOwnershipDistinguishesOwnForeignAndVanished() {
    const std::array<std::uint64_t, 1U> physical{9U}, owned{88U};
    const auto local = address("10.88.0.2");
    MIB_UNICASTIPADDRESS_ROW row{}; row.InterfaceLuid.Value = 88U; row.Address.si_family = AF_INET;
    row.ValidLifetime = 0xffffffffU; row.DadState = IpDadStatePreferred;
    std::memcpy(&row.Address.Ipv4.sin_addr, local.bytes.data(), 4U);
    auto binding = projectWindowsForeignVpnSocketBinding(local, std::span{&row, 1U}, physical, owned);
    check(binding && binding->kind == WindowsForeignVpnSocketBindingKind::OwnedTunnel && binding->interfaceLuid == 88U,
        "actual current Devour unicast source must be nested transport authority");
    row.InterfaceLuid.Value = 9U;
    binding = projectWindowsForeignVpnSocketBinding(local, std::span{&row, 1U}, physical, owned);
    check(binding && binding->kind == WindowsForeignVpnSocketBindingKind::Physical && binding->interfaceLuid == 9U,
        "actual admitted physical source must retain physical route proof requirement");
    row.InterfaceLuid.Value = 99U;
    binding = projectWindowsForeignVpnSocketBinding(local, std::span{&row, 1U}, physical, owned);
    check(binding && binding->kind == WindowsForeignVpnSocketBindingKind::Foreign && binding->interfaceLuid == 99U,
        "source assigned to a different foreign tunnel must never become a vanished reconnect transient");
    binding = projectWindowsForeignVpnSocketBinding(local, {}, physical, owned);
    check(binding && binding->kind == WindowsForeignVpnSocketBindingKind::Transient,
        "source no longer assigned anywhere must add no fresh transport authority");
    row.InterfaceLuid.Value = 88U; auto other = row; other.InterfaceLuid.Value = 99U;
    const std::array ambiguous{row, other};
    binding = projectWindowsForeignVpnSocketBinding(local, ambiguous, physical, owned);
    check(binding && binding->kind == WindowsForeignVpnSocketBindingKind::Foreign,
        "duplicate source on owned and unowned interfaces must conservatively refuse");
    row.ValidLifetime = 0U;
    binding = projectWindowsForeignVpnSocketBinding(local, std::span{&row, 1U}, physical, owned);
    check(binding && binding->kind == WindowsForeignVpnSocketBindingKind::Transient,
        "expired old Devour address cannot remain current owned-tunnel authority");
    row.ValidLifetime = 0xffffffffU; row.Address.si_family = AF_INET6;
    binding = projectWindowsForeignVpnSocketBinding(local, std::span{&row, 1U}, physical, owned);
    check(binding && binding->kind == WindowsForeignVpnSocketBindingKind::Transient,
        "different address family must never accidentally match IPv4 socket source bytes");
}

void rememberedEndpointRotationCannotLatchConnectAtCapacity() {
    MIB_IF_ROW2 vpn{}; vpn.InterfaceLuid.Value = 8U; vpn.InterfaceGuid.Data1 = 1234U;
    WindowsForeignVpnOuterTransport peer{9U, {address("203.0.113.42"), 4000U}, IPPROTO_TCP,
        WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint, L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe"};
    std::vector<WindowsForeignVpnRememberedEndpoint> cache;
    for (unsigned i = 0; i < MaximumWindowsRememberedOpenVpnEndpointsPerAdapter; ++i) {
        peer.endpoint.port = static_cast<std::uint16_t>(4000U + i);
        check(rememberWindowsOpenVpnEndpoint(cache, vpn, peer), "valid observed endpoint could not populate bounded cache");
    }
    const auto oldest = cache.front();
    peer.endpoint.port = 5000U;
    check(rememberWindowsOpenVpnEndpoint(cache, vpn, peer) && cache.size() == MaximumWindowsRememberedOpenVpnEndpointsPerAdapter &&
        cache.back().transport == peer && std::ranges::find(cache, oldest) == cache.end(),
        "new positively observed endpoint at adapter capacity must retire oldest proof and remain Connect-ready");
    const auto refreshed = cache.front().transport;
    check(rememberWindowsOpenVpnEndpoint(cache, vpn, refreshed) && cache.size() == MaximumWindowsRememberedOpenVpnEndpointsPerAdapter &&
        cache.back().transport == refreshed, "existing exact endpoint must refresh recency without duplication");
    MIB_IF_ROW2 other = vpn; other.InterfaceLuid.Value = 10U; other.InterfaceGuid.Data1 = 4321U;
    peer.endpoint.port = 6000U;
    check(rememberWindowsOpenVpnEndpoint(cache, other, peer) &&
        std::ranges::count(cache, vpn.InterfaceLuid.Value, &WindowsForeignVpnRememberedEndpoint::interfaceLuid) ==
            static_cast<std::ptrdiff_t>(MaximumWindowsRememberedOpenVpnEndpointsPerAdapter),
        "learning another adapter must preserve all bounded observations for the first adapter");
    auto forbidden = peer; forbidden.proof = WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint;
    const auto before = cache;
    check(!rememberWindowsOpenVpnEndpoint(cache, other, forbidden) && cache == before,
        "nested current socket cannot become learned physical endpoint authority");
    other.InterfaceGuid.Data1++;
    check(rememberWindowsOpenVpnEndpoint(cache, other, peer) &&
        std::ranges::count(cache, other.InterfaceLuid.Value, &WindowsForeignVpnRememberedEndpoint::interfaceLuid) == 1,
        "recycled adapter LUID must retire the old GUID observations");
    cache.clear();
    for (unsigned adapter = 0U; adapter < 9U; ++adapter) {
        vpn.InterfaceLuid.Value = adapter + 1U; vpn.InterfaceGuid.Data1 = adapter + 100U;
        for (unsigned i = 0U; i < MaximumWindowsRememberedOpenVpnEndpointsPerAdapter; ++i) {
            peer.endpoint.port = static_cast<std::uint16_t>(4000U + i);
            check(rememberWindowsOpenVpnEndpoint(cache, vpn, peer), "global learned cache capacity became a permanent refusal");
        }
    }
    check(cache.size() == 256U && cache.back().interfaceLuid == 9U && cache.back().transport == peer &&
        std::ranges::count(cache, 9U, &WindowsForeignVpnRememberedEndpoint::interfaceLuid) ==
            static_cast<std::ptrdiff_t>(MaximumWindowsRememberedOpenVpnEndpointsPerAdapter),
        "global bound must retain newest adapter proofs while retiring only oldest observations");
}

void socketSourceUnderlaySurvivesAnActiveDevourDefaultRoute() {
    WindowsManagedAwgDiagnosticScope scope;
    const WireGuardEndpoint remote{address("203.0.113.42"), 4000U};
    const auto local = address("192.168.0.10");
    const std::array<std::uint64_t, 2U> physical{1U, 2U};
    unsigned globalCalls{}, routeCalls{};
    const auto owns = [&](const auto luid, const auto& observed) { return luid == 2U && observed == local; };
    const auto route = [&](const auto luid, const auto& peer, const auto& source) {
        ++routeCalls; check(luid == 2U && peer == remote && source && *source == local,
            "bound physical route proof lost owner socket local/remote tuple"); return true;
    };
    const auto global = [&]() -> std::optional<std::uint64_t> { ++globalCalls; return 88U; };
    check(resolveWindowsForeignVpnSocketUnderlay(remote, local, physical, owns, route, global) == 2U &&
        globalCalls == 0U && routeCalls == 1U,
        "active Devour global route must not reject an established OpenVPN physical socket");
    check(!resolveWindowsForeignVpnSocketUnderlay(remote, std::nullopt, physical, owns, route, global) && globalCalls == 1U &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6254U,
        "without independently observed local source a foreign global route cannot become physical authority");
    windowsManagedAwgDiagnosticReset();
    check(!resolveWindowsForeignVpnSocketUnderlay(remote, local, physical, [](const auto, const auto&) { return false; }, route, global) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6251U,
        "missing assigned physical socket source must refuse with exact proof step");
    windowsManagedAwgDiagnosticReset();
    check(!resolveWindowsForeignVpnSocketUnderlay(remote, local, physical, [](const auto, const auto&) { return true; }, route, global) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6253U,
        "ambiguous physical source assignment must refuse instead of choosing an interface");
    windowsManagedAwgDiagnosticReset();
    check(!resolveWindowsForeignVpnSocketUnderlay(remote, local, physical, owns,
        [](const auto, const auto&, const auto&) { return false; }, global) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6250U,
        "source assignment without a positive constrained route must refuse");
}

void applicationInventoryRetainsExactNativeProofAndIgnoresInactiveTap() {
    std::array<MIB_IF_ROW2, 4U> interfaces{};
    for (std::size_t i = 0; i < interfaces.size(); ++i) {
        interfaces[i].InterfaceLuid.Value = i + 1U; interfaces[i].InterfaceIndex = static_cast<ULONG>(i + 1U);
        interfaces[i].InterfaceGuid.Data1 = static_cast<ULONG>(i + 1U); interfaces[i].OperStatus = IfOperStatusUp;
    }
    interfaces[0].Type = IF_TYPE_ETHERNET_CSMACD; interfaces[0].InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    interfaces[1].Type = IF_TYPE_PROP_VIRTUAL; wcscpy_s(interfaces[1].Description, L"TAP-Windows Adapter V9");
    interfaces[2].Type = IF_TYPE_PROP_VIRTUAL; wcscpy_s(interfaces[2].Description, L"WireGuard Tunnel");
    interfaces[3] = interfaces[1]; interfaces[3].InterfaceLuid.Value = 4U; interfaces[3].InterfaceGuid.Data1 = 4U;
    interfaces[3].OperStatus = IfOperStatusDown; wcscpy_s(interfaces[3].Alias, L"Local Area Connection");
    const auto route = [](const auto luid, const auto& destination, const std::uint8_t length) {
        MIB_IPFORWARD_ROW2 result{}; result.InterfaceLuid.Value = luid; result.ValidLifetime = 0xffffffffU;
        result.DestinationPrefix.Prefix.si_family = AF_INET; result.DestinationPrefix.PrefixLength = length;
        std::memcpy(&result.DestinationPrefix.Prefix.Ipv4.sin_addr, destination.bytes.data(), 4U); return result;
    };
    const std::array routes{route(1U, address("0.0.0.0"), 0U), route(2U, address("192.168.55.0"), 24U),
        route(3U, address("0.0.0.0"), 0U), route(4U, address("10.0.0.0"), 8U)};
    std::array<std::uint8_t, 16U> own{}; std::memcpy(own.data(), &interfaces[2].InterfaceGuid, own.size());
    const std::array<std::array<std::uint8_t, 16U>, 1U> owned{own};
    WindowsForeignVpnInventoryError error; WindowsForeignVpnInventoryDetail detail;
    unsigned observations{};
    const auto assess = [&](const WindowsForeignVpnTransportSource& source) {
        return makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, &error, source, {}, {}, {}, {},
            &detail, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly);
    };
    auto result = assess([&](const auto& vpn, const auto underlays) -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        ++observations; check(vpn.InterfaceLuid.Value == 2U && underlays.size() == 1U && underlays.front() == 1U,
            "disconnected TAP or own active tunnel became a foreign transport/physical underlay");
        windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6250U), ERROR_NETWORK_UNREACHABLE);
        return std::nullopt;
    });
    check(!result && observations == 1U && detail.substep == 8U && detail.proofStep == 6250U &&
        detail.proofStatus == ERROR_NETWORK_UNREACHABLE && detail.interfaceLuid == 2U,
        "op107 native8 must retain exact transport failure without an outer managed-start diagnostic scope");
    result = assess([](const auto&, const auto) -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> { return std::nullopt; });
    check(!result && detail.proofStep == 6317U && detail.proofStatus == 0U,
        "silent/injected transport refusal must have an explicit generic proof-failure marker");
    MIB_TCPROW_OWNER_PID socket{}; socket.dwOwningPid = 6772U; socket.dwState = MIB_TCP_STATE_ESTAB;
    socket.dwLocalPort = htons(52244U); socket.dwRemotePort = htons(4000U);
    const auto local = address("192.168.0.10"), remote = address("203.0.113.42");
    std::memcpy(&socket.dwLocalAddr, local.bytes.data(), 4U); std::memcpy(&socket.dwRemoteAddr, remote.bytes.data(), 4U);
    auto management = socket; management.dwLocalAddr = management.dwRemoteAddr = htonl(0x7f000001U);
    management.dwRemotePort = htons(25343U);
    const std::array sockets{management, socket, management};
    result = assess([&](const auto&, const auto underlays) {
        return projectWindowsOpenVpnEstablishedTcp(sockets, {}, socket.dwOwningPid, L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe", underlays,
            [&](const auto& peer, const auto& source) {
                return resolveWindowsForeignVpnSocketUnderlay(peer, source, underlays,
                    [&](const auto luid, const auto& ownAddress) { return luid == 1U && ownAddress == local; },
                    [&](const auto luid, const auto& candidate, const auto&) { return luid == 1U && candidate.address == remote; },
                    []() -> std::optional<std::uint64_t> { return 3U; });
            }, WindowsOpenVpnImageProof::SignedEndpointPinned);
    });
    check(result && result->splitVpns.size() == 1U && result->splitVpns.front().outerTransports.size() == 1U &&
        result->splitVpns.front().outerTransports.front().endpoint == WireGuardEndpoint{remote, 4000U} &&
        detail.proofStep == 0U && detail.proofStatus == 0U,
        "signed writable D: OpenVPN with management loopback and own global default must retain exact physical endpoint");
    std::vector<MIB_IPFORWARD_ROW2> unsafeRoutes(routes.begin(), routes.end());
    unsafeRoutes.push_back(route(2U, address("0.0.0.0"), 1U));
    unsafeRoutes.push_back(route(2U, address("128.0.0.0"), 1U));
    const auto takeover = makeWindowsForeignVpnInventory(interfaces, unsafeRoutes, owned, {}, &error, {}, {}, {}, {}, {},
        &detail, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly);
    check(!takeover && error == WindowsForeignVpnInventoryError::ForeignFullTunnel && detail.substep == 3U &&
        detail.interfaceLuid == 2U && detail.interfaceIndex == 2U && detail.interfaceType == IF_TYPE_PROP_VIRTUAL,
        "public-cover foreign route refusal must retain the exact responsible native interface");
}

void routingScalePreservesForeignVpnAndDirectLanObservations() {
    MIB_IF_ROW2 physical{};
    physical.InterfaceLuid.Value = 1U;
    physical.InterfaceIndex = 1U;
    physical.InterfaceGuid.Data1 = 1U;
    physical.Type = IF_TYPE_ETHERNET_CSMACD;
    physical.OperStatus = IfOperStatusUp;
    physical.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    const auto route = [](ULONG network, UINT8 length) {
        MIB_IPFORWARD_ROW2 row{};
        row.InterfaceLuid.Value = 1U;
        row.InterfaceIndex = 1U;
        row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = htonl(network);
        row.DestinationPrefix.PrefixLength = length;
        row.NextHop.Ipv4.sin_family = AF_INET;
        row.ValidLifetime = 0xffffffffU;
        return row;
    };
    std::vector<MIB_IPFORWARD_ROW2> table{route(0U, 0U), route(0xc0a84d00U, 24U)};
    for (std::size_t i = 0; i < 2U * MaximumRoutingMatchersTotal; ++i) {
        auto bypass = route(0xc6120000U + static_cast<ULONG>(i), 32U);
        bypass.Metric = WindowsBypassRouteMetric;
        bypass.NextHop.Ipv4.sin_addr.S_un.S_addr = htonl(0xc0a84d01U);
        table.push_back(bypass);
    }
    const std::array<std::array<std::uint8_t, 16U>, 1U> owned{{{2U}}};
    const std::array interfaces{physical};
    const auto inventory = makeWindowsForeignVpnInventory(interfaces, table, owned, {});
    check(inventory && inventory->splitVpns.empty() && inventory->underlayLuids == std::vector<std::uint64_t>{1U} &&
          assessWindowsForeignVpnRoutes(interfaces, table, {}, owned, {}).status == WindowsForeignVpnRouteStatus::Clear,
        "two staged routing generations obscured a positively observed physical underlay");

    MIB_UNICASTIPADDRESS_ROW assigned{};
    assigned.InterfaceLuid.Value = physical.InterfaceLuid.Value;
    assigned.Address = route(0xc0a84d64U, 32U).DestinationPrefix.Prefix;
    assigned.OnLinkPrefixLength = 24U;
    assigned.DadState = IpDadStatePreferred;
    assigned.ValidLifetime = 0xffffffffU;
    const auto lan = makeWindowsDirectLanPolicy(interfaces, std::span(&assigned, 1U), table, 1U, owned);
    check(lan && lan->prefixes == std::vector<WireGuardIpPrefix>{{address("192.168.77.0"), 24U}},
        "staged bypass rows displaced the exact on-link LAN witness");

    table.resize(MaximumWindowsRouteTableEntries + 1U);
    check(!makeWindowsForeignVpnInventory(interfaces, table, owned, {}) &&
          !makeWindowsDirectLanPolicy(interfaces, std::span(&assigned, 1U), table, 1U, owned),
        "overflowing global route snapshots lost their refusal boundary");
}

void reconnectEvidenceRequiresCompleteLiveProofAndIgnoresLoopback() {
    const std::filesystem::path image = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    MIB_TCPROW_OWNER_PID management{}; management.dwOwningPid = 42U; management.dwState = MIB_TCP_STATE_ESTAB;
    management.dwLocalAddr = management.dwRemoteAddr = htonl(0x7f000001U); management.dwRemotePort = htons(25343U);
    bool observed = true; unsigned resolutions{}, bindings{};
    const auto peers = projectWindowsLanOnlyOpenVpnTcp(std::vector{management}, std::vector<MIB_TCP6ROW_OWNER_PID>{},
        42U, image, {}, {}, [&](const auto&, const auto&) -> std::optional<std::uint64_t> { ++resolutions; return 1U; },
        [&](const auto&) -> std::optional<WindowsForeignVpnSocketBinding> { ++bindings; return std::nullopt; },
        WindowsOpenVpnImageProof::SignedEndpointPinned, &observed);
    check(peers && peers->empty() && !observed && resolutions == 0U && bindings == 0U,
        "management loopback became server endpoint or a foreign-source refusal");
    const auto gap = makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned, true, true, true, observed, false);
    check(gap && gap->proof == WindowsForeignVpnTransportProof::ReconnectingOpenVpn && !gap->underlayLuid &&
        !gap->endpoint.port && !gap->ipProtocol && !gap->localPort, "reconnect evidence invented endpoint/interface authority");
    check(!makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::Untrusted, true, true, true, false, false) &&
        !makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned, false, true, true, false, false) &&
        !makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned, true, false, true, false, false) &&
        !makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned, true, true, false, false, false) &&
        !makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned, true, true, true, true, false) &&
        !makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned, true, true, true, false, true),
        "untrusted/dead/incomplete/active socket evidence became a reconnect gap");
    std::cout << "[PASS] reconnect evidence requires live pinned image and complete tables; management loopback never endpoint\n";
}

WindowsForeignVpnInventory reconnectInventoryFixture() {
    const auto gap = makeWindowsOpenVpnReconnectEvidence(L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe",
        WindowsOpenVpnImageProof::SignedEndpointPinned, true, true, true, false, false);
    return {.splitVpns = {{.interfaceLuid = 8U, .routes = {{address("192.168.13.0"), 24U}}, .openVpn = true,
        .outerTransports = {*gap}, .lanOnly = true}}, .underlayLuids = {1U}};
}

void reconnectInventoryWaitIsBoundedAndNormalPathHasNoWait() {
    const auto gap = reconnectInventoryFixture(); auto online = gap;
    online.splitVpns.front().outerTransports = {{1U, {address("198.51.100.176"), 4000U}, 6U,
        WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint, gap.splitVpns.front().outerTransports.front().executablePath}};
    std::uint64_t tick{}; unsigned reads{}, waits{}, expirations{};
    const auto clock = [&] { return tick; };
    const auto wait = [&](const auto ms) { check(ms == 200U, "reconnect poll exceeded 200 ms"); tick += ms; ++waits; };
    auto result = waitWindowsForeignVpnReconnectInventory([&]() -> std::optional<WindowsForeignVpnInventory> {
        ++reads; return tick < 6000U ? gap : online;
    }, 8000U, clock, wait);
    check(result && !windowsForeignVpnInventoryHasReconnect(*result) && tick == 6000U && reads == 31U && waits == 30U,
        "OpenVPN default five-second pause was not covered by complete fresh inventory polls");
    tick = 0U; reads = waits = 0U;
    result = waitWindowsForeignVpnReconnectInventory([&] { ++reads; return std::optional{online}; }, 8000U, clock, wait);
    check(result && reads == 1U && waits == 0U && tick == 0U, "socket-present Connect gained a delay or extra inventory");
    reads = waits = 0U;
    result = waitWindowsForeignVpnReconnectInventory([&] { ++reads; return std::optional{gap}; }, 8000U, clock, wait,
        [&](const auto& event) { if (event.step == 6388U) { ++expirations; check(event.accepted && event.status == 8000U, "bad expiry marker"); } });
    check(result && windowsForeignVpnInventoryHasReconnect(*result) && tick == 8000U && reads == 41U && waits == 40U && expirations == 1U,
        "long reconnect gap exceeded bounded eight seconds or lost no-endpoint outcome");
    std::cout << "[PASS] reconnect inventory short gap 6000ms/31 reads; long gap 8000ms/41 reads; normal 1 read/0 waits\n";
}

void reconnectInventoryRefusesUnsafePollAndHonoursStop() {
    const auto gap = reconnectInventoryFixture(); std::uint64_t tick{}; unsigned reads{}, waits{}; bool stopped{};
    const auto clock = [&] { return tick; };
    const auto wait = [&](const auto ms) { tick += ms; ++waits; };
    auto result = waitWindowsForeignVpnReconnectInventory([&]() -> std::optional<WindowsForeignVpnInventory> {
        if (++reads == 1U) return gap;
        return std::nullopt; // Foreign/ambiguous source, route or image refusal.
    }, 8000U, clock, wait);
    check(!result && reads == 2U && waits == 1U && tick == 200U, "unsafe refreshed inventory was hidden by gap retry");
    reads = waits = 0U; tick = 0U;
    result = waitWindowsForeignVpnReconnectInventory([&] { ++reads; return std::optional{gap}; }, 8000U, clock,
        [&](const auto ms) { wait(ms); stopped = true; }, {}, [&] { return stopped; });
    check(!result && reads == 1U && waits == 1U && tick == 200U, "explicit Stop waited for reconnect budget or readmitted inventory");
    std::cout << "[PASS] reconnect refreshed unsafe source refuses immediately; Stop cancels within one 200ms poll\n";
}

void earlyLearnedPhysicalEndpointsCoverGapWithoutWait() {
    auto inventory = reconnectInventoryFixture(); MIB_IF_ROW2 vpn{}; vpn.InterfaceLuid.Value = 8U; vpn.InterfaceGuid.Data1 = 88U;
    const auto image = inventory.splitVpns.front().outerTransports.front().executablePath;
    std::vector<WindowsForeignVpnRememberedEndpoint> cache;
    for (const auto& host : {"203.0.113.42", "198.51.100.176"}) {
        const WindowsForeignVpnOuterTransport peer{1U, {address(host), 4000U}, 6U,
            WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp, image};
        check(rememberWindowsOpenVpnEndpoint(cache, vpn, peer), "Full-mode protected physical observation was not remembered");
    }
    const std::array<std::uint64_t, 1U> physical{1U}; unsigned validations{}, waits{}, reads{};
    auto learned = projectWindowsRememberedOpenVpnEndpoints(cache, vpn, physical, [&](const auto& peer) {
        ++validations; return peer.underlayLuid == 1U && peer.executablePath == image && peer.endpoint.port == 4000U;
    });
    check(learned.size() == 2U && validations == 2U && learned[0].endpoint.address != learned[1].endpoint.address,
        "multi-remote endpoint history collapsed or skipped current physical/image revalidation");
    inventory.splitVpns.front().outerTransports = learned;
    const auto result = waitWindowsForeignVpnReconnectInventory([&] { ++reads; return std::optional{inventory}; }, 8000U,
        [] { return 0U; }, [&](const auto) { ++waits; });
    check(result && reads == 1U && waits == 0U, "revalidated remembered endpoints delayed reconnect-gap admission");
    check(projectWindowsRememberedOpenVpnEndpoints(cache, vpn, physical, [](const auto&) { return false; }).empty(),
        "remembered gap bypassed current physical/image revalidation");
    std::cout << "[PASS] early Full/Off exact physical history keeps both remotes; remembered gap 1 read/0 waits; revalidation mandatory\n";
}

void availableAddressFamilyTablesDoNotVetoPositiveProof() {
    WindowsManagedAwgDiagnosticScope scope;
    const std::filesystem::path executable = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    const std::array<std::uint64_t, 1U> underlays{9U};
    MIB_TCPROW_OWNER_PID row{}; row.dwState = MIB_TCP_STATE_ESTAB; row.dwOwningPid = 123U; row.dwRemotePort = htons(4000U);
    const auto peer = address("203.0.113.42"), local = address("192.168.0.10");
    std::memcpy(&row.dwRemoteAddr, peer.bytes.data(), 4U); std::memcpy(&row.dwLocalAddr, local.bytes.data(), 4U);
    std::optional<std::vector<MIB_TCPROW_OWNER_PID>> tcp4{std::vector{row}};
    const auto resolve = [](const auto&, const auto&) -> std::optional<std::uint64_t> { return 9U; };
    const auto projected4 = projectWindowsOpenVpnAvailableTcpTables(tcp4, std::nullopt, 123U, executable,
        underlays, resolve, WindowsOpenVpnImageProof::SignedEndpointPinned);
    check(projected4 && projected4->size() == 1U && projected4->front().endpoint == WireGuardEndpoint{peer, 4000U} &&
        projected4->front().proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint,
        "unavailable IPv6 table must not veto actual exact IPv4 established evidence for writable signed image");
    MIB_TCP6ROW_OWNER_PID six{}; six.dwState = MIB_TCP_STATE_ESTAB; six.dwOwningPid = 123U; six.dwRemotePort = htons(443U);
    const auto peer6 = address("2001:db8::29", true), local6 = address("2001:db8::10", true);
    std::memcpy(six.ucRemoteAddr, peer6.bytes.data(), 16U); std::memcpy(six.ucLocalAddr, local6.bytes.data(), 16U);
    const std::optional<std::vector<MIB_TCP6ROW_OWNER_PID>> tcp6{std::vector{six}};
    const auto projected6 = projectWindowsOpenVpnAvailableTcpTables(std::nullopt, tcp6, 123U, executable, underlays, resolve);
    check(projected6 && projected6->size() == 1U && projected6->front().endpoint == WireGuardEndpoint{peer6, 443U},
        "unavailable IPv4 table must not veto positive IPv6 evidence or invent IPv4 rows");
    windowsManagedAwgDiagnosticReset();
    windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6260U), ERROR_NOT_SUPPORTED);
    check(!projectWindowsOpenVpnAvailableTcpTables(std::nullopt, std::nullopt, 123U, executable, underlays, resolve) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6260U &&
        windowsManagedAwgDiagnosticDetail().status == ERROR_NOT_SUPPORTED,
        "no positive peer must preserve the first native socket-table failure verbatim");
    windowsManagedAwgDiagnosticReset(); tcp4->clear();
    check(!projectWindowsOpenVpnAvailableTcpTables(tcp4, std::nullopt, 123U, executable, underlays, resolve) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6324U,
        "empty available table cannot fabricate an established transport from missing other-family evidence");
    windowsManagedAwgDiagnosticReset();
    MIB_UDPROW_OWNER_PID udp{}; udp.dwOwningPid = 123U; udp.dwLocalPort = htons(1194U);
    const std::optional<std::vector<MIB_UDPROW_OWNER_PID>> udp4{std::vector{udp}};
    const auto projectedUdp4 = projectWindowsLanOnlyOpenVpnAvailableUdpTables(udp4, std::nullopt, 123U, executable, underlays);
    check(projectedUdp4 && projectedUdp4->size() == 1U && projectedUdp4->front().localPort == 1194U &&
        projectedUdp4->front().proof == WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp,
        "protected local-port UDP proof may use its actually observed family when the other family is unavailable");
    MIB_UDP6ROW_OWNER_PID udpSix{}; udpSix.dwOwningPid = 123U; udpSix.dwLocalPort = htons(1195U);
    const std::optional<std::vector<MIB_UDP6ROW_OWNER_PID>> udp6{std::vector{udpSix}};
    const auto projectedUdp6 = projectWindowsLanOnlyOpenVpnAvailableUdpTables(std::nullopt, udp6, 123U, executable, underlays);
    check(projectedUdp6 && projectedUdp6->size() == 1U && projectedUdp6->front().endpoint.address.family == WireGuardAddressFamily::Ipv6,
        "IPv6-only UDP table projection must keep its actual family");
    check(!projectWindowsLanOnlyOpenVpnAvailableUdpTables(std::nullopt, std::nullopt, 123U, executable, underlays),
        "no UDP table must never synthesize a port or executable-wide permit");
}

void telemetryMalformedAndInputProofDiagnostics() {
    WindowsManagedAwgDiagnosticScope scope;
    check(!parseWindowsWireGuardEndpointTelemetry("malformed\n", "malformed\n", 2000U, 180U) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6285U &&
        windowsManagedAwgDiagnosticDetail().status == ERROR_INVALID_DATA,
        "malformed telemetry must identify its parser proof and invalid-data status");
    windowsManagedAwgDiagnosticReset();
    check(!queryWindowsWireGuardEndpointTelemetry(L"relative.exe", L"fixture", 1000U, 2000U, 180U) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6286U &&
        windowsManagedAwgDiagnosticDetail().status == ERROR_INVALID_PARAMETER,
        "invalid telemetry command input must fail before child creation with exact input proof");
    windowsManagedAwgDiagnosticReset();
    check(!parseWindowsWireGuardEndpointTelemetry(pub1 + "\t(none)\n", pub1 + "\t0\n", 2000U, 180U) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6374U &&
        windowsManagedAwgDiagnosticDetail().status == ERROR_NO_DATA,
        "no fresh peer must remain distinguishable from malformed native output");
    windowsManagedAwgDiagnosticReset();
    windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6239U), ERROR_ACCESS_DENIED);
    check(!parseWindowsWireGuardEndpointTelemetry("malformed\n", "malformed\n", 2000U, 180U) &&
        static_cast<std::uint32_t>(windowsManagedAwgDiagnosticDetail().step) == 6239U &&
        windowsManagedAwgDiagnosticDetail().status == ERROR_ACCESS_DENIED,
        "later parser refusal must not replace an earlier exact native failure");
}

DWORD WINAPI rasProjectionFixture(HRASCONN connection, RASPROJECTION, LPVOID output, LPDWORD) {
    const auto id = reinterpret_cast<std::uintptr_t>(connection);
    if (id == 1U) return ERROR_ACCESS_DENIED;
    auto& projected = *static_cast<RASPPPIPW*>(output);
    if (id == 3U) { projected.dwError = ERROR_ACCESS_DENIED; return ERROR_SUCCESS; }
    constexpr std::wstring_view local = L"192.0.2.10";
    std::copy(local.begin(), local.end(), projected.szIpAddress);
    return ERROR_SUCCESS;
}

void lanOnlyUdpSocketProjection() {
    const std::filesystem::path executable = L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    const std::array<std::uint64_t, 2U> underlays{1U, 2U};
    MIB_UDPROW_OWNER_PID row{}; row.dwOwningPid = 42U; row.dwLocalPort = htons(11940U);
    std::vector<MIB_UDPROW_OWNER_PID> sockets{row, row};
    auto unrelated = row; unrelated.dwOwningPid = 43U; unrelated.dwLocalPort = htons(11941U); sockets.push_back(unrelated);
    const auto projected = projectWindowsLanOnlyOpenVpnUdp(sockets, {}, 42U, executable, underlays);
    check(projected && projected->size() == 2U && projected->front().localPort == 11940U &&
        projected->front().proof == WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp &&
        projected->front().ipProtocol == 17U && projected->front().endpoint.port == 0U,
        "LAN-only UDP projection scopes observed process local port and deduplicates");
    check(projectWindowsLanOnlyOpenVpnUdp({}, {}, 42U, executable, underlays)->empty(),
        "absent UDP sockets do not invent process transport");
    check(!projectWindowsLanOnlyOpenVpnUdp(sockets, {}, 42U, L"relative.exe", underlays),
        "relative UDP executable identity refused");
    row.dwLocalAddr = htonl(0xc0000201U); sockets = {row};
    check(!projectWindowsLanOnlyOpenVpnUdp(sockets, {}, 42U, executable, underlays),
        "bound UDP address requires physical source proof");
    const auto bound = projectWindowsLanOnlyOpenVpnUdp(sockets, {}, 42U, executable, underlays,
        [](const auto luid, const auto&) { return luid == 2U; });
    check(bound && bound->size() == 1U && bound->front().underlayLuid == 2U,
        "bound UDP socket does not widen onto another underlay");
    MIB_UDP6ROW_OWNER_PID six{}; six.dwOwningPid = 42U; six.dwLocalPort = htons(11942U);
    const auto v6 = projectWindowsLanOnlyOpenVpnUdp({}, std::span{&six, 1U}, 42U, executable, underlays);
    check(v6 && v6->size() == 2U && v6->front().endpoint.address.family == WireGuardAddressFamily::Ipv6,
        "IPv6 UDP sockets retain address family");
}

void rasProjectionDiagnosticsAreDeferred() {
    WindowsManagedAwgDiagnosticScope scope;
    MIB_IF_ROW2 row{}; row.Type = IF_TYPE_PPP; row.InterfaceLuid.Value = 7U;
    MIB_UNICASTIPADDRESS_ROW assigned{}; assigned.InterfaceLuid = row.InterfaceLuid;
    assigned.Address.si_family = AF_INET;
    check(InetPtonW(AF_INET, L"192.0.2.10", &assigned.Address.Ipv4.sin_addr) == 1, "synthetic RAS assigned address");
    const std::array<MIB_UNICASTIPADDRESS_ROW, 1> addresses{assigned};
    RASCONNW rejected{}; rejected.hrasconn = reinterpret_cast<HRASCONN>(std::uintptr_t{1});
    RASCONNW accepted{}; accepted.hrasconn = reinterpret_cast<HRASCONN>(std::uintptr_t{2});
    constexpr std::wstring_view device = L"PPPoE";
    std::copy(device.begin(), device.end(), accepted.szDeviceType);
    WindowsManagedAwgDiagnosticDetail native;
    check(windowsProjectRasConnectionKind(row, std::span{&rejected, 1U}, addresses, rasProjectionFixture, &native) ==
        WindowsRasConnectionKind::Unknown && static_cast<std::uint32_t>(native.step) == 6505U &&
        native.status == ERROR_ACCESS_DENIED, "unproved RAS classification preserves returned projection status");
    check(windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "RAS classification itself never publishes an optional probe error");
    const std::array<RASCONNW, 2> alternatives{rejected, accepted};
    check(windowsProjectRasConnectionKind(row, alternatives, addresses, rasProjectionFixture, &native) ==
        WindowsRasConnectionKind::Broadband && native.step == WindowsManagedAwgDiagnosticStep::None,
        "accepted RAS projection discards another connection's failed candidate");
    const std::array<RASCONNW, 2> ambiguous{accepted, accepted};
    check(windowsProjectRasConnectionKind(row, ambiguous, addresses, rasProjectionFixture, &native) ==
        WindowsRasConnectionKind::Unknown && native.step == WindowsManagedAwgDiagnosticStep::None,
        "ambiguous matching RAS projections are a proof failure without invented native status");
    rejected.hrasconn = reinterpret_cast<HRASCONN>(std::uintptr_t{3});
    check(windowsProjectRasConnectionKind(row, std::span{&rejected, 1U}, addresses, rasProjectionFixture, &native) ==
        WindowsRasConnectionKind::Unknown && static_cast<std::uint32_t>(native.step) == 6506U &&
        native.status == ERROR_ACCESS_DENIED, "native RAS projection dwError remains distinct from API return status");
}
}
int main(int argc, char** argv) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    try {
        telemetry(); tcp(); rejectedCandidateDiagnostics(); rasProjectionDiagnosticsAreDeferred(); lanOnlyUdpSocketProjection();
        signedWritableOpenVpnTrustAndProjection(); signedOpenVpnSessionEndpointSurvivesReconnectButRechecksNetwork();
        signedOpenVpnNestedAndVanishedBindingsKeepOnlyLearnedPhysicalAuthority();
        nativeShapedSocketAddressOwnershipDistinguishesOwnForeignAndVanished();
        rememberedEndpointRotationCannotLatchConnectAtCapacity();
        ownedUnsignedImageFailsNativeAuthenticode();
        socketSourceUnderlaySurvivesAnActiveDevourDefaultRoute();
        applicationInventoryRetainsExactNativeProofAndIgnoresInactiveTap();
        routingScalePreservesForeignVpnAndDirectLanObservations();
        reconnectEvidenceRequiresCompleteLiveProofAndIgnoresLoopback();
        reconnectInventoryWaitIsBoundedAndNormalPathHasNoWait();
        reconnectInventoryRefusesUnsafePollAndHonoursStop();
        earlyLearnedPhysicalEndpointsCoverGapWithoutWait();
        availableAddressFamilyTablesDoNotVetoPositiveProof();
        telemetryMalformedAndInputProofDiagnostics();
        if (argc == 2) {
            const std::filesystem::path stub(argv[1]);
            const auto result = queryWindowsWireGuardEndpointTelemetry(stub, L"fixture", 2000, 2000, 180);
            check(result && result->size() == 1 && result->front().port == 51820, "actual valid hidden CLI stub uses only endpoints/latest-handshakes and captured bounded stdout");
            const auto begin = GetTickCount64();
            check(!queryWindowsWireGuardEndpointTelemetry(stub, L"timeout", 20, 2000, 180), "shared total CLI budget refuses pending output");
            check(GetTickCount64() - begin < 250, "CLI timeout cannot hold a protection boundary indefinitely");
            ownedQueryChildIsTerminated(stub, L"timeout");
            ownedQueryChildIsTerminated(stub, L"overflow");
        }
        std::cout << "[PASS] secret-free WG endpoint output and native TCP owner/underlay/exact-app projections; no live foreign CLI/SCM/WFP\n"; return 0;
    } catch (const std::exception& error) { std::cerr << "[FAIL] " << error.what() << '\n'; return 1; }
}
