#pragma once
#include "agent/AgentManagedAwgContract.h"
#include "profile/OpenSslCrypto.h"
#include <stdexcept>
#include <string>
namespace managed_awg_fixture {
using namespace devour::agent;
inline void expect(bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

inline std::string h(char c) { return std::string(64, c); }

inline std::string shaText(std::string_view text)
{
    const auto digest = devour::profile::sha256(text);
    expect(digest.has_value(), "sha256 failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string out;
    for (const auto byte : *digest) {
        out.push_back(hex[(byte >> 4U) & 0xfU]);
        out.push_back(hex[byte & 0xfU]);
    }
    return out;
}

inline WireGuardIpAddress v4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d)
{
    WireGuardIpAddress ip;
    ip.family = WireGuardAddressFamily::Ipv4;
    ip.bytes[0] = a;
    ip.bytes[1] = b;
    ip.bytes[2] = c;
    ip.bytes[3] = d;
    return ip;
}

inline WireGuardIpPrefix p4(std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d, std::uint8_t bits)
{
    return {.address = v4(a, b, c, d), .prefixLength = bits};
}

inline AgentManagedAwgStartRequest request()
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
    r.expectedAdapterGuidNative = {0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe, 0x80, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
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

inline AgentManagedAwgNativeObservation observation(const AgentManagedAwgStartRequest& r, bool ready = true)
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
    o.network.networkStateDocument = "{\"adapter\":\"managed-awg\",\"journal\":true}";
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

inline AgentManagedAwgPermitReceipt permit(const AgentManagedAwgStartRequest& r, std::string id)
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

inline AgentManagedAwgNetworkReceipt receipt(const AgentManagedAwgStartRequest& r, const AgentManagedAwgNativeObservation& o)
{
    AgentManagedAwgNetworkReceipt nr;
    nr.operationId = r.operationId;
    nr.generation = r.generation;
    nr.candidateDigest = r.candidateDigest;
    nr.globalBlockGeneration = 22;
    nr.endpointPermitReceipt = permit(r, "endpoint");
    nr.tunnelPermitReceipts = {permit(r, "tunnel")};
    nr.dnsPermitReceipts = {permit(r, "dns")};
    nr.observedNetworkStateSha256 = o.network.networkStateSha256;
    nr.cleanupReceiptDigest.clear();
    nr.publishedUnixSeconds = 4000;
    return nr;
}

}
