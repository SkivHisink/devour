#include "agent/AgentManagedAwgContract.h"

#include "profile/OpenSslCrypto.h"

#include <array>
#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;

void expect(bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

std::string h(char c)
{
    return std::string(64, c);
}

std::string shaText(std::string_view text)
{
    const auto digest = devour::profile::sha256(text);
    expect(digest.has_value(), "sha256 failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(64);
    for (const auto byte : *digest) {
        out.push_back(hex[(byte >> 4U) & 0xfU]);
        out.push_back(hex[byte & 0xfU]);
    }
    return out;
}

WireGuardIpAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d)
{
    WireGuardIpAddress ip;
    ip.family = WireGuardAddressFamily::Ipv4;
    ip.bytes[0] = a;
    ip.bytes[1] = b;
    ip.bytes[2] = c;
    ip.bytes[3] = d;
    return ip;
}

WireGuardIpPrefix p4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d, std::uint8_t bits)
{
    return {.address = v4(a, b, c, d), .prefixLength = bits};
}

std::array<std::uint8_t, 16> nativeGuid()
{
    return {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x80, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
}

AgentManagedAwgStartRequest request()
{
    AgentManagedAwgStartRequest r;
    r.operationId = "11111111-2222-3333-4444-555555555555";
    r.machineSessionId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    r.sessionId = "99999999-8888-7777-6666-555555555555";
    r.generation = 7;
    r.leaseId = "12345678-1234-1234-1234-123456789abc";
    r.principalDigest = h('8');
    r.logonDigest = h('9');
    r.authorizationEpoch = 3;
    r.candidateId = "candidate-a";
    r.candidateDigest = h('a');
    r.profileDigest = h('b');
    r.candidateEndpoint.endpoint.address = v4(93, 184, 216, 34);
    r.candidateEndpoint.endpoint.port = 51820;
    r.candidateEndpoint.resolutionDigest = h('c');
    r.expectedAdapterGuidNative = nativeGuid();
    r.expectedInterfaceAddresses = {p4(10, 8, 0, 2, 32)};
    r.expectedAllowedRoutes = {p4(0, 0, 0, 0, 0)};
    r.expectedDnsServers = {v4(10, 8, 0, 1)};
    r.expectedMtu = 1420;
    r.quickConfigurationSha256 = h('d');
    r.sealedConfigRecordDigest = h('e');
    r.helperSha256 = h('f');
    r.helperAppIdDigest = h('1');
    r.createdMonotonicMs = 1000;
    r.createdUnixSeconds = 2000;
    return r;
}

AgentManagedAwgNativeObservation observation(const AgentManagedAwgStartRequest& r, bool ready)
{
    AgentManagedAwgNativeObservation o;
    o.operationId = r.operationId;
    o.sessionId = r.sessionId;
    o.generation = r.generation;
    o.candidateDigest = r.candidateDigest;
    o.helperPid = 4242;
    o.helperProcessCreationTime = 999;
    o.helperSha256 = r.helperSha256;
    o.network.adapterGuidNativeHex = agentManagedAwgNativeGuidHex(r.expectedAdapterGuidNative);
    o.network.interfaceLuid = 55;
    o.network.ifIndex = 12;
    o.network.mtu = r.expectedMtu;
    o.network.metric = 25;
    o.network.interfaceAddresses = r.expectedInterfaceAddresses;
    o.network.ownedRoutes = r.expectedAllowedRoutes;
    o.network.dnsServers = r.expectedDnsServers;
    o.network.networkStateDocument = "{\"adapter\":\"managed-awg\",\"state\":\"observed\"}";
    o.network.networkStateSha256 = shaText(o.network.networkStateDocument);
    o.engineHealthy = true;
    o.nativeAuthenticated = ready;
    o.rxObserved = ready;
    o.rxBytes = ready ? 128 : 0;
    o.txBytes = 64;
    o.counterIdentity = "counter-a";
    o.observedUnixSeconds = 3000;
    o.observationDigest = digestAgentManagedAwgNativeObservation(o);
    return o;
}

AgentManagedAwgPermitReceipt endpointReceipt(const AgentManagedAwgStartRequest& r, std::string id)
{
    AgentManagedAwgEndpointPermitSpec spec;
    spec.operationId = r.operationId;
    spec.generation = r.generation;
    spec.candidateDigest = r.candidateDigest;
    spec.helperAppIdDigest = r.helperAppIdDigest;
    spec.endpoint = r.candidateEndpoint;
    spec.dynamicOnly = true;
    return {.receiptId = std::move(id), .receiptDigest = h('3'), .spec = spec, .observed = true};
}

AgentManagedAwgNetworkReceipt receipt(const AgentManagedAwgStartRequest& r, const AgentManagedAwgNativeObservation& o)
{
    AgentManagedAwgNetworkReceipt nr;
    nr.operationId = r.operationId;
    nr.generation = r.generation;
    nr.candidateDigest = r.candidateDigest;
    nr.globalBlockGeneration = r.generation;
    nr.endpointPermitReceipt = endpointReceipt(r, "endpoint");
    nr.tunnelPermitReceipts = {endpointReceipt(r, "tunnel")};
    nr.dnsPermitReceipts = {endpointReceipt(r, "dns")};
    nr.observedNetworkStateSha256 = o.network.networkStateSha256;
    nr.cleanupReceiptDigest.clear();
    nr.publishedUnixSeconds = 4000;
    return nr;
}

AgentManagedAwgJournalRecord record(AgentManagedAwgJournalPhase phase, const AgentManagedAwgStartRequest& r)
{
    AgentManagedAwgJournalRecord out;
    out.phase = phase;
    out.request = r;
    out.revision = 1;
    out.recordDigest = digestAgentManagedAwgJournalRecord(out);
    return out;
}

void manifestValidation()
{
    AgentManagedAwgEngineManifest m;
    m.dllSha256 = h('a');
    m.wintunSha256 = h('b');
    m.sourceTreeDigest = h('c');
    m.patchDigest = h('d');
    m.manifestDigest = h('e');
    expect(validateAgentManagedAwgEngineManifest(m, m.dllSha256, m.wintunSha256) == AgentManagedAwgValidationError::None,
           "valid RAWG0005 manifest rejected");
    m.contractId = "RAWG0004";
    expect(validateAgentManagedAwgEngineManifest(m, h('a'), h('b')) == AgentManagedAwgValidationError::LegacyContract,
           "RAWG0004 accepted as managed capability");
    m.contractId = std::string(AgentManagedAwgContractId);
    m.abiStructSize = 32;
    expect(validateAgentManagedAwgEngineManifest(m, h('a'), h('b')) == AgentManagedAwgValidationError::InvalidAbi,
           "wrong ABI size accepted");
    m.abiStructSize = 24U;
    m.abiVersion = 1U;
    m.capabilityWord = (24ULL << 32U) | (1ULL << 16U) | 1ULL;
    expect(validateAgentManagedAwgEngineManifest(m, h('a'), h('b')) == AgentManagedAwgValidationError::InvalidAbi,
        "legacy ABI without agent-selected underlay was accepted");
    m.abiStructSize = AgentManagedAwgAbiStructSize;
    m.abiVersion = AgentManagedAwgAbiVersion;
    m.capabilityWord = AgentManagedAwgExpectedCapabilityWord;
    m.managedExport = "DevourAgentManagedAwgTunnelServiceV1";
    expect(validateAgentManagedAwgEngineManifest(m, h('a'), h('b')) != AgentManagedAwgValidationError::None,
        "legacy managed export was accepted as V2");
}

void lanComplementAndPrivateDnsSurviveManagedAwgCodec()
{
    auto r = request();
    const auto routes = wireGuardLanAllowedNetworks();
    r.expectedAllowedRoutes.assign(routes.begin(),routes.end());
    WireGuardIpAddress local6{.family = WireGuardAddressFamily::Ipv6,.bytes = {0xfdU,0x12U}};
    local6.bytes.back() = 0x53U;
    WireGuardIpAddress link6{.family = WireGuardAddressFamily::Ipv6,.bytes = {0xfeU,0x80U}};
    link6.bytes.back() = 0x53U;
    r.expectedDnsServers = {v4(10,8,0,1),v4(172,16,0,53),local6,link6};
    for (const auto& server : r.expectedDnsServers)
        r.expectedAllowedRoutes.push_back({server,static_cast<std::uint8_t>(
            server.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U)});
    expect(validateAgentManagedAwgStartRequest(r) == AgentManagedAwgValidationError::None,
        "managed AWG refused the complete signed LAN policy or private DNS host route");
    auto observed = observation(r,true);
    // Use the real observer's LF fact format and full 44-route shape, rather
    // than its small generic fixture document, to prove the journal envelope.
    const auto identity = [](const WireGuardIpAddress& address) {
        constexpr char digits[] = "0123456789abcdef";
        std::string value = address.family == WireGuardAddressFamily::Ipv4 ? "4:" : "6:";
        const auto count = address.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
        for (std::size_t index = 0U; index < count; ++index) {
            value += digits[address.bytes[index] >> 4U]; value += digits[address.bytes[index] & 15U];
        }
        return value;
    };
    std::vector<std::string> facts{"guid:16,50,84,118,152,186,220,254,128,0,17,34,51,68,85,102,",
        "mtu:2:1420","mtu:23:1420","address:4:0a080002:32"};
    for (const auto& route : r.expectedAllowedRoutes)
        facts.push_back("route:" + identity(route.address) + ":" + std::to_string(route.prefixLength) + ":" +
            identity(WireGuardIpAddress{.family = route.address.family}) + ":0:3");
    for (const auto& server : r.expectedDnsServers) {
        std::string fact = "dns:" + std::to_string(static_cast<unsigned>(server.family)) + ":";
        for (const auto byte : server.bytes) fact += std::to_string(byte) + ",";
        facts.push_back(std::move(fact));
    }
    std::sort(facts.begin(),facts.end());
    observed.network.networkStateDocument = "devour.managed-awg.network.v1\n";
    for (const auto& fact : facts) observed.network.networkStateDocument += fact + "\n";
    observed.network.networkStateSha256 = shaText(observed.network.networkStateDocument);
    observed.observationDigest = digestAgentManagedAwgNativeObservation(observed);
    expect(validateAgentManagedAwgNativeObservation(observed,r) == AgentManagedAwgValidationError::None,
        "managed AWG LAN observation lost the expected route/DNS binding");
    auto journal = record(AgentManagedAwgJournalPhase::PublishedOnline,r);
    journal.observation = observed;
    journal.networkReceipt = receipt(r,observed);
    journal.recordDigest = digestAgentManagedAwgJournalRecord(journal);
    const auto encoded = encodeAgentManagedAwgJournal(journal);
    expect(encoded.encoded(),"managed AWG LAN journal exceeded its bounds or rejected canonical zero networks");
    const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
    expect(decoded.loaded() && decoded.record->request.expectedAllowedRoutes == r.expectedAllowedRoutes &&
        decoded.record->observation->network.ownedRoutes == r.expectedAllowedRoutes,
        "managed AWG LAN routes changed across durable reload");
}

void interfaceHostAddressesKeepTheirSubnetPrefixAndRoutesStayCanonical()
{
    auto r = request();
    r.expectedInterfaceAddresses = {p4(10, 7, 0, 7, 24)};
    WireGuardIpPrefix ipv6;
    ipv6.address.family = WireGuardAddressFamily::Ipv6;
    ipv6.address.bytes[0] = 0xfdU;
    ipv6.address.bytes[15] = 7U;
    ipv6.prefixLength = 64U;
    r.expectedInterfaceAddresses.push_back(ipv6);
    expect(validateAgentManagedAwgStartRequest(r) == AgentManagedAwgValidationError::None,
        "interface host bits were treated as noncanonical route bits");
    const auto observed = observation(r, true);
    expect(validateAgentManagedAwgNativeObservation(observed, r) == AgentManagedAwgValidationError::None,
        "observed interface host bits were treated as noncanonical route bits");
    auto journal = record(AgentManagedAwgJournalPhase::PublishedOnline, r);
    journal.observation = observed;
    journal.networkReceipt = receipt(r, observed);
    journal.recordDigest = digestAgentManagedAwgJournalRecord(journal);
    const auto encoded = encodeAgentManagedAwgJournal(journal);
    expect(encoded.encoded(), "interface CIDR journal did not encode");
    const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
    expect(decoded.loaded() && decoded.record->request.expectedInterfaceAddresses == r.expectedInterfaceAddresses &&
        decoded.record->observation->network.interfaceAddresses == r.expectedInterfaceAddresses,
        "interface CIDRs did not survive request and observation journal decoding");

    auto invalid = r;
    invalid.expectedAllowedRoutes = {p4(10, 7, 0, 7, 24)};
    expect(validateAgentManagedAwgStartRequest(invalid) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "a route with host bits became valid with the interface-address fix");
    invalid.expectedAllowedRoutes = {p4(10, 7, 0, 0, 24)};
    expect(validateAgentManagedAwgStartRequest(invalid) == AgentManagedAwgValidationError::None,
        "a canonical subnet route was refused");
    invalid = r;
    invalid.expectedInterfaceAddresses.push_back(invalid.expectedInterfaceAddresses.front());
    expect(validateAgentManagedAwgStartRequest(invalid) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "duplicate interface CIDRs were accepted");
    invalid = r;
    invalid.expectedInterfaceAddresses.front().prefixLength = 33U;
    expect(validateAgentManagedAwgStartRequest(invalid) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "an IPv4 interface prefix wider than 32 bits was accepted");
    invalid = r;
    invalid.expectedInterfaceAddresses = {p4(0, 0, 0, 0, 24)};
    expect(validateAgentManagedAwgStartRequest(invalid) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "an unspecified interface address was accepted");
}

void nativeLfNetworkDocumentSurvivesValidationAndJournalRoundTrip()
{
    auto r = request();
    r.agentOwnsPayload = true;
    auto observed = observation(r, true);
    observed.payloadActive = false;
    observed.network.interfaceAddresses.clear();
    observed.network.ownedRoutes.clear();
    observed.network.dnsServers.clear();
    // Real WindowsSystemManagedAwgNetworkObserver output uses a fixed header,
    // sorted facts and LF after every fact, including the last one.
    const std::string document = "devour.managed-awg.network.v1\n"
        "guid:16,50,84,118,152,186,220,254,128,0,17,34,51,68,85,102,\n"
        "index:12\nluid:55\nmtu:2:1420:metric:25\n";
    const auto setDocument = [&](AgentManagedAwgNativeObservation& value, const std::string& text) {
        value.network.networkStateDocument = text;
        value.network.networkStateSha256 = shaText(text);
        value.observationDigest = digestAgentManagedAwgNativeObservation(value);
    };
    setDocument(observed, document);
    expect(validateAgentManagedAwgNativeObservation(observed, r) == AgentManagedAwgValidationError::None,
        "real LF-delimited native AWG network proof was refused as non-printable text");
    auto journal = record(AgentManagedAwgJournalPhase::NativeObservationAccepted, r);
    journal.observation = observed;
    journal.recordDigest = digestAgentManagedAwgJournalRecord(journal);
    const auto encoded = encodeAgentManagedAwgJournal(journal);
    expect(encoded.encoded(), "native LF network proof journal did not encode");
    const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
    expect(decoded.loaded() && decoded.record->observation &&
        decoded.record->observation->network.networkStateDocument == document,
        "native LF network proof did not survive journal reload");
    for (const char control : {'\r', '\t', '\0'}) {
        auto invalid = observed;
        auto text = document;
        text.insert(text.find("index:"), 1U, control);
        setDocument(invalid, text);
        expect(validateAgentManagedAwgNativeObservation(invalid, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
            "native network proof admitted a control character other than its canonical LF framing");
    }
    auto invalid = observed;
    setDocument(invalid, "unrecognized\nindex:12\n");
    expect(validateAgentManagedAwgNativeObservation(invalid, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "arbitrary multiline text was accepted as a native network document");
    setDocument(invalid, "devour.managed-awg.network.v1\nluid:55\nindex:12\n");
    expect(validateAgentManagedAwgNativeObservation(invalid, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "unsorted native network facts were accepted as canonical");
}

void requestAuthorityAndServiceBinding()
{
    auto r = request();
    expect(validateAgentManagedAwgStartRequest(r) == AgentManagedAwgValidationError::None, "valid request rejected");
    auto bad = r;
    bad.authorizationEpoch = 0;
    expect(validateAgentManagedAwgStartRequest(bad) == AgentManagedAwgValidationError::InvalidGeneration,
           "missing authorization epoch accepted");
    bad = r;
    bad.principalDigest = h('g');
    expect(validateAgentManagedAwgStartRequest(bad) == AgentManagedAwgValidationError::InvalidDigest,
           "invalid principal digest accepted");
    bad = r;
    bad.helperServiceName = "DevourAwgHelper";
    expect(validateAgentManagedAwgStartRequest(bad) == AgentManagedAwgValidationError::InvalidHelperIdentity,
           "non-fixed helper service accepted");
}

void preOnlineObservationAndReceiptAreSeparateFromReady()
{
    const auto r = request();
    auto preOnline = observation(r, false);
    expect(validateAgentManagedAwgNativeObservation(preOnline, r) == AgentManagedAwgValidationError::None,
           "pre-online identity/network observation rejected");
    const auto nr = receipt(r, preOnline);
    expect(validateAgentManagedAwgNetworkReceipt(nr, r, preOnline) == AgentManagedAwgValidationError::None,
           "pre-online network receipt rejected before auth/RX");

    AgentManagedAwgJournalRecord committed = record(AgentManagedAwgJournalPhase::TunnelPermitsCommitted, r);
    committed.observation = preOnline;
    committed.networkReceipt = nr;
    committed.recordDigest = digestAgentManagedAwgJournalRecord(committed);
    expect(validateAgentManagedAwgJournalRecord(committed) == AgentManagedAwgValidationError::None,
           "pre-online committed permits journal rejected");
    expect(!agentManagedAwgOnlineReady(committed), "pre-online receipt reported Online ready");

    committed.phase = AgentManagedAwgJournalPhase::PublishedOnline;
    committed.recordDigest = digestAgentManagedAwgJournalRecord(committed);
    expect(validateAgentManagedAwgJournalRecord(committed) == AgentManagedAwgValidationError::NotReady,
           "PublishedOnline accepted without auth/RX");
}

void durableObservationAndSpecificStartupErrorsSurviveUpgrade()
{
    const auto r = request();
    auto legacy = observation(r,false);
    legacy.abiVersion = 1U;
    legacy.observationDigest = digestAgentManagedAwgNativeObservation(legacy);
    auto journal = record(AgentManagedAwgJournalPhase::NativeObservationAccepted,r);
    journal.observation = legacy;
    journal.recordDigest = digestAgentManagedAwgJournalRecord(journal);
    auto encoded = encodeAgentManagedAwgJournal(journal);
    expect(encoded.encoded() && decodeAgentManagedAwgJournal(encoded.bytes).loaded(),
        "DLL ABI upgrade made existing observation-v1 cleanup debt unreadable");
    for (const auto reason : {VpnAdapterError::EngineStartFailure,VpnAdapterError::SharedDriverUpgradeRequired,VpnAdapterError::ConnectDeadlineExceeded,VpnAdapterError::Unauthorized,VpnAdapterError::CertificatePinFailure,VpnAdapterError::EgressProbeFailed,VpnAdapterError::XrayProbeConnectFailure,VpnAdapterError::XrayProbeSendFailure,VpnAdapterError::XrayProbeReceiveFailure,VpnAdapterError::XrayProbeTlsFailure,VpnAdapterError::XrayProbeProxyFailure,VpnAdapterError::XrayProbeInvalidResponse,VpnAdapterError::AdapterOperationTimedOut,VpnAdapterError::RetirementDebt}) {
        auto terminal = record(AgentManagedAwgJournalPhase::ProtectedTerminal,r);
        terminal.terminalReason = reason;
        terminal.recordDigest = digestAgentManagedAwgJournalRecord(terminal);
        encoded = encodeAgentManagedAwgJournal(terminal);
        const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
        expect(encoded.encoded() && decoded.loaded() && decoded.record->terminalReason == reason,
            "specific startup refusal was lost or could not be journaled");
    }
}

void observationBindsGuidNetworkDocumentAndExactExpectedNetwork()
{
    const auto r = request();
    auto o = observation(r, true);
    o.network.adapterGuidNativeHex = h('a').substr(0, 32);
    o.observationDigest = digestAgentManagedAwgNativeObservation(o);
    expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
           "wrong raw native GUID hex accepted");

    o = observation(r, true);
    o.network.networkStateSha256 = h('b');
    o.observationDigest = digestAgentManagedAwgNativeObservation(o);
    expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
           "network document SHA mismatch accepted");

    o = observation(r, true);
    o.network.interfaceAddresses.push_back(r.expectedInterfaceAddresses.front());
    o.observationDigest = digestAgentManagedAwgNativeObservation(o);
    expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
           "duplicate observed interface address accepted");
}

void committedInversePayloadKeepsPeerAuthorityAndTruthfulDnsReceipts()
{
    auto r = request();
    r.agentOwnsPayload = true;
    auto o = observation(r, true);
    o.network.ownedRoutes = {p4(8, 8, 8, 0, 24), p4(10, 8, 0, 1, 32)};
    o.network.dnsServers.clear();
    o.observationDigest = digestAgentManagedAwgNativeObservation(o);
    expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::None,
        "committed inverse routes and absent adapter DNS were compared to original full-tunnel intent");
    auto permits = receipt(r, o);
    permits.dnsPermitReceipts.clear();
    expect(validateAgentManagedAwgNetworkReceipt(permits, r, o) == AgentManagedAwgValidationError::None,
        "inverse receipt required unpublished adapter DNS");
    auto journal = record(AgentManagedAwgJournalPhase::PublishedOnline, r);
    journal.observation = o; journal.networkReceipt = permits;
    journal.recordDigest = digestAgentManagedAwgJournalRecord(journal);
    const auto encoded = encodeAgentManagedAwgJournal(journal);
    const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
    expect(encoded.encoded() && decoded.loaded() && decoded.record->observation->network.ownedRoutes == o.network.ownedRoutes &&
        decoded.record->request.expectedAllowedRoutes == r.expectedAllowedRoutes && agentManagedAwgOnlineReady(*decoded.record),
        "inverse journal lost actual route proof or immutable peer authority");
    auto limited = r;
    limited.expectedAllowedRoutes = {p4(8, 8, 8, 0, 24)};
    expect(validateAgentManagedAwgNativeObservation(o, limited) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "committed payload escaped the original peer's route authority");
    auto foreignDns = o;
    foreignDns.network.dnsServers = {v4(1, 1, 1, 1)};
    foreignDns.observationDigest = digestAgentManagedAwgNativeObservation(foreignDns);
    expect(validateAgentManagedAwgNativeObservation(foreignDns, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "committed payload gained a resolver outside signed authority");
    r.agentOwnsPayload = false;
    expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "legacy helper gained selective payload authority");
}

void inversePayloadRouteEvidenceHasItsOwnBoundAndRoundTrips()
{
    auto r = request();
    r.agentOwnsPayload = true;
    for (const auto count : {MaximumAgentManagedAwgNetworkItems + 1U, MaximumAgentManagedAwgPayloadRoutes}) {
        auto o = observation(r, true);
        o.network.ownedRoutes.clear();
        o.network.dnsServers.clear();
        std::vector<std::string> facts;
        for (std::size_t index = 0U; index < count; ++index) {
            o.network.ownedRoutes.push_back(p4(8, 8, static_cast<std::uint8_t>(index >> 8U),
                static_cast<std::uint8_t>(index & 255U), 32));
            facts.push_back("route:" + std::to_string(100000U + index) + ":" + std::string(96U, 'a'));
        }
        std::sort(facts.begin(), facts.end());
        o.network.networkStateDocument = "devour.managed-awg.network.v1\n";
        for (const auto& fact : facts) o.network.networkStateDocument += fact + "\n";
        o.network.networkStateSha256 = shaText(o.network.networkStateDocument);
        o.observationDigest = digestAgentManagedAwgNativeObservation(o);
        expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::None,
            "valid inverse route evidence retained the original peer's 64-route or 512-fact limit");
        auto permits = receipt(r, o);
        permits.dnsPermitReceipts.clear();
        auto journal = record(AgentManagedAwgJournalPhase::PublishedOnline, r);
        journal.observation = o; journal.networkReceipt = permits;
        journal.recordDigest = digestAgentManagedAwgJournalRecord(journal);
        const auto encoded = encodeAgentManagedAwgJournal(journal);
        const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
        expect(encoded.encoded() && decoded.loaded() &&
            decoded.record->observation->network.ownedRoutes == o.network.ownedRoutes &&
            decoded.record->observation->network.networkStateDocument == o.network.networkStateDocument &&
            agentManagedAwgOnlineReady(*decoded.record),
            "bounded inverse route receipt did not survive durable journal roundtrip");
        auto overPeerLimit = r;
        overPeerLimit.expectedAllowedRoutes = o.network.ownedRoutes;
        expect(validateAgentManagedAwgStartRequest(overPeerLimit) == AgentManagedAwgValidationError::InvalidNetworkObservation,
            "observed payload bound widened the immutable peer AllowedIPs limit");
        if (count == MaximumAgentManagedAwgPayloadRoutes) {
            expect(encoded.bytes.size() > 16U * 1024U && o.network.networkStateDocument.size() > 8U * 1024U,
                "inverse roundtrip did not exercise the old journal/document byte limits");
            o.network.ownedRoutes.push_back(p4(8, 9, 0, 0, 32));
            o.observationDigest = digestAgentManagedAwgNativeObservation(o);
            expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
                "inverse observation accepted more than 1024 payload routes");
        }
    }
}

void endpointPermitRequiresDynamicAppBinding()
{
    const auto r = request();
    AgentManagedAwgEndpointPermitSpec spec;
    spec.operationId = r.operationId;
    spec.generation = r.generation;
    spec.candidateDigest = r.candidateDigest;
    spec.helperAppIdDigest = r.helperAppIdDigest;
    spec.endpoint = r.candidateEndpoint;
    spec.dynamicOnly = true;
    expect(validateAgentManagedAwgEndpointPermitSpec(spec, r) == AgentManagedAwgValidationError::None,
           "valid endpoint permit rejected");
    spec.dynamicOnly = false;
    expect(validateAgentManagedAwgEndpointPermitSpec(spec, r) == AgentManagedAwgValidationError::InvalidPermit,
           "persistent endpoint permit accepted");
    spec.dynamicOnly = true;
    spec.helperAppIdDigest = h('9');
    expect(validateAgentManagedAwgEndpointPermitSpec(spec, r) == AgentManagedAwgValidationError::ImmutableMismatch,
           "wrong helper app id accepted");
}
void neutralReserveProofIsRoleBoundAndHasNoPayloadReceipts()
{
    auto r = request();
    r.agentOwnsPayload = true;
    r.helperServiceName = std::string(AgentManagedAwgReserveHelperServiceName);
    auto o = observation(r, true);
    o.helperServiceName = r.helperServiceName;
    o.payloadActive = false;
    o.network.interfaceAddresses.clear(); o.network.ownedRoutes.clear(); o.network.dnsServers.clear();
    o.observationDigest = digestAgentManagedAwgNativeObservation(o);
    expect(validateAgentManagedAwgNativeObservation(o, r) == AgentManagedAwgValidationError::None, "neutral reserve rejected");
    auto permits = receipt(r, o);
    expect(validateAgentManagedAwgNetworkReceipt(permits, r, o) == AgentManagedAwgValidationError::InvalidPermit,
        "neutral helper accepted fabricated tunnel/DNS permit receipts");
    permits.tunnelPermitReceipts.clear(); permits.dnsPermitReceipts.clear();
    expect(validateAgentManagedAwgNetworkReceipt(permits, r, o) == AgentManagedAwgValidationError::None,
        "truthful endpoint-only reserve receipt rejected");
    auto journal = record(AgentManagedAwgJournalPhase::PublishedOnline, r);
    journal.observation = o; journal.networkReceipt = permits;
    journal.recordDigest = digestAgentManagedAwgJournalRecord(journal);
    const auto encoded = encodeAgentManagedAwgJournal(journal);
    expect(encoded.encoded(), "neutral role journal did not encode");
    const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
    expect(decoded.loaded() && decoded.record->request.agentOwnsPayload && !decoded.record->observation->payloadActive &&
        !agentManagedAwgOnlineReady(*decoded.record), "neutral authenticated helper claimed payload Online or lost role on reload");
    auto degraded=journal;
    degraded.observation->nativeAuthenticated=false; degraded.observation->rxObserved=false;
    degraded.observation->observationDigest=digestAgentManagedAwgNativeObservation(*degraded.observation);
    degraded.recordDigest=digestAgentManagedAwgJournalRecord(degraded);
    expect(validateAgentManagedAwgJournalRecord(degraded)==AgentManagedAwgValidationError::None && !agentManagedAwgOnlineReady(degraded),
        "degraded old peer prevented durable suspension or claimed Online");
    auto bad = o;
    bad.network.ownedRoutes = r.expectedAllowedRoutes;
    bad.observationDigest = digestAgentManagedAwgNativeObservation(bad);
    expect(validateAgentManagedAwgNativeObservation(bad, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "neutral helper accepted a default route");
    bad = o; bad.payloadActive = true; bad.observationDigest = digestAgentManagedAwgNativeObservation(bad);
    expect(validateAgentManagedAwgNativeObservation(bad, r) == AgentManagedAwgValidationError::InvalidNetworkObservation,
        "active payload accepted empty routes/DNS");
    r.agentOwnsPayload = false;
    expect(validateAgentManagedAwgStartRequest(r) == AgentManagedAwgValidationError::InvalidHelperIdentity,
        "reserve fixed service accepted legacy helper mode");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"manifest", manifestValidation},
        {"LAN complement managed codec", lanComplementAndPrivateDnsSurviveManagedAwgCodec},
        {"interface CIDR and canonical routes", interfaceHostAddressesKeepTheirSubnetPrefixAndRoutesStayCanonical},
        {"native LF network proof", nativeLfNetworkDocumentSurvivesValidationAndJournalRoundTrip},
        {"request authority", requestAuthorityAndServiceBinding},
        {"pre-online receipt", preOnlineObservationAndReceiptAreSeparateFromReady},
        {"durable ABI migration and startup error", durableObservationAndSpecificStartupErrorsSurviveUpgrade},
        {"observation binding", observationBindsGuidNetworkDocumentAndExactExpectedNetwork},
        {"committed inverse payload authority and DNS receipt", committedInversePayloadKeepsPeerAuthorityAndTruthfulDnsReceipts},
        {"inverse payload route evidence bounded journal roundtrip", inversePayloadRouteEvidenceHasItsOwnBoundAndRoundTrips},
        {"endpoint permit", endpointPermitRequiresDynamicAppBinding},
        {"neutral reserve role", neutralReserveProofIsRoleBoundAndHasNoPayloadReceipts},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        }
    }
    return passed == tests.size() ? 0 : 1;
}
