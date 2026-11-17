#include "agent/AgentManagedAwgContract.h"

#include "profile/OpenSslCrypto.h"

#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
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

std::string h(char c) { return std::string(64, c); }

std::string shaText(std::string_view text)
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
    o.network.networkStateDocument = "{\"adapter\":\"managed-awg\",\"lifecycle\":true}";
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

AgentManagedAwgPermitReceipt permit(const AgentManagedAwgStartRequest& r, std::string id)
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
    nr.globalBlockGeneration = 22;
    nr.endpointPermitReceipt = permit(r, "endpoint");
    nr.tunnelPermitReceipts = {permit(r, "tunnel")};
    nr.dnsPermitReceipts = {permit(r, "dns")};
    nr.observedNetworkStateSha256 = o.network.networkStateSha256;
    nr.cleanupReceiptDigest.clear();
    nr.publishedUnixSeconds = 4000;
    return nr;
}

struct Harness {
    AgentManagedAwgStartRequest r{request()};
    bool arm{true};
    bool endpointInstall{true};
    bool endpointObserve{true};
    bool helperStart{true};
    bool nativePresent{true};
    bool nativeValid{true};
    bool receiptPresent{true};
    bool receiptValid{true};
    bool ready{true};
    bool publish{true};
    bool stop{true};
    bool cleanup{true};
    bool remove{true};

    AgentManagedAwgLifecycleCallbacks callbacks()
    {
        return {
            .armGlobalBlock = [this](const AgentManagedAwgStartRequest&) { return arm; },
            .installEndpointPermit = [this](const AgentManagedAwgEndpointPermitSpec&) -> std::optional<AgentManagedAwgPermitReceipt> {
                if (!endpointInstall) return std::nullopt;
                return permit(r, "endpoint");
            },
            .observeEndpointPermit = [this](const AgentManagedAwgEndpointPermitSpec&, const AgentManagedAwgPermitReceipt&) { return endpointObserve; },
            .startHelper = [this](const AgentManagedAwgStartRequest&) { return helperStart; },
            .observeNative = [this](const AgentManagedAwgStartRequest&) -> std::optional<AgentManagedAwgNativeObservation> {
                if (!nativePresent) return std::nullopt;
                auto o = observation(r, ready);
                if (!nativeValid) {
                    o.network.networkStateSha256 = h('b');
                    o.observationDigest = digestAgentManagedAwgNativeObservation(o);
                }
                return o;
            },
            .installTunnelPermits = [this](const AgentManagedAwgNativeObservation& o) -> std::optional<AgentManagedAwgNetworkReceipt> {
                if (!receiptPresent) return std::nullopt;
                auto nr = receipt(r, o);
                if (!receiptValid) nr.endpointPermitReceipt.spec.dynamicOnly = false;
                return nr;
            },
            .publishOnline = [this](const AgentManagedAwgJournalRecord&) { return publish; },
            .stopHelper = [this](const AgentManagedAwgJournalRecord&) { return stop; },
            .proveNetworkCleanup = [this](const AgentManagedAwgJournalRecord&) { return cleanup; },
            .removePermits = [this](const AgentManagedAwgJournalRecord&) { return remove; },
        };
    }
};

void successfulLifecyclePublishesOnlyAfterAuthRx()
{
    Harness h;
    const auto result = runAgentManagedAwgStartLifecycle(h.r, h.callbacks());
    expect(result.succeeded(), "ready lifecycle failed");
    expect(result.record.phase == AgentManagedAwgJournalPhase::PublishedOnline, "ready lifecycle did not publish Online");
    expect(agentManagedAwgOnlineReady(result.record), "Online record not ready");
}

void preOnlineObservationCanCommitPermitsButCannotPublishOnline()
{
    Harness h;
    h.ready = false;
    const auto result = runAgentManagedAwgStartLifecycle(h.r, h.callbacks());
    expect(!result.succeeded(), "pre-online lifecycle succeeded");
    expect(result.error == AgentManagedAwgValidationError::NotReady, "pre-online lifecycle did not fail at readiness");
    expect(result.failedAt == AgentManagedAwgJournalPhase::PublishedOnline, "pre-online failure happened before publish boundary");
    expect(result.record.observation.has_value(), "pre-online observation not retained");
    expect(result.record.networkReceipt.has_value(), "pre-online receipt not retained");
}

void everyStartBoundaryFailureIsProtectedTerminal()
{
    struct Case { const char* name; void (*mutate)(Harness&); AgentManagedAwgJournalPhase failedAt; };
    const std::vector<Case> cases{
        {"arm", [](Harness& h) { h.arm = false; }, AgentManagedAwgJournalPhase::GlobalBlockArmed},
        {"endpoint install", [](Harness& h) { h.endpointInstall = false; }, AgentManagedAwgJournalPhase::EndpointPermitArmed},
        {"endpoint observe", [](Harness& h) { h.endpointObserve = false; }, AgentManagedAwgJournalPhase::EndpointPermitArmed},
        {"helper", [](Harness& h) { h.helperStart = false; }, AgentManagedAwgJournalPhase::HelperStarted},
        {"native missing", [](Harness& h) { h.nativePresent = false; }, AgentManagedAwgJournalPhase::NativeObservationAccepted},
        {"native invalid", [](Harness& h) { h.nativeValid = false; }, AgentManagedAwgJournalPhase::NativeObservationAccepted},
        {"receipt missing", [](Harness& h) { h.receiptPresent = false; }, AgentManagedAwgJournalPhase::TunnelPermitsCommitted},
        {"receipt invalid", [](Harness& h) { h.receiptValid = false; }, AgentManagedAwgJournalPhase::TunnelPermitsCommitted},
        {"publish", [](Harness& h) { h.publish = false; }, AgentManagedAwgJournalPhase::PublishedOnline},
    };
    for (const auto& c : cases) {
        Harness h;
        c.mutate(h);
        const auto result = runAgentManagedAwgStartLifecycle(h.r, h.callbacks());
        expect(!result.succeeded(), std::string(c.name) + " unexpectedly succeeded");
        expect(result.record.phase == AgentManagedAwgJournalPhase::ProtectedTerminal, std::string(c.name) + " did not retain protected terminal debt");
        expect(result.failedAt == c.failedAt, std::string(c.name) + " failed at wrong phase");
        expect(agentManagedAwgReleaseBlocked(result.record), std::string(c.name) + " did not block release");
    }
}

AgentManagedAwgJournalRecord protectedTerminalWithoutObservation()
{
    const auto r = request();
    AgentManagedAwgJournalRecord record;
    record.phase = AgentManagedAwgJournalPhase::ProtectedTerminal;
    record.request = r;
    record.terminalReason = VpnAdapterError::NetworkGuardFailure;
    record.revision = 2;
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    return record;
}

void cleanupCanRecoverFailedStartWithoutObservation()
{
    Harness h;
    const auto result = runAgentManagedAwgStopLifecycle(protectedTerminalWithoutObservation(), h.callbacks());
    expect(result.succeeded(), "cleanup recovery failed");
    expect(result.record.phase == AgentManagedAwgJournalPhase::Completed, "cleanup recovery did not complete");
    expect(!result.record.observation.has_value(), "cleanup fabricated observation");
    expect(!agentManagedAwgReleaseBlocked(result.record), "completed cleanup still blocks release");
}

void cleanupFailuresRetainDebt()
{
    struct Case { const char* name; void (*mutate)(Harness&); AgentManagedAwgJournalPhase failedAt; };
    const std::vector<Case> cases{
        {"stop", [](Harness& h) { h.stop = false; }, AgentManagedAwgJournalPhase::HelperStopped},
        {"prove cleanup", [](Harness& h) { h.cleanup = false; }, AgentManagedAwgJournalPhase::NetworkCleanupProved},
        {"remove permits", [](Harness& h) { h.remove = false; }, AgentManagedAwgJournalPhase::PermitsRemoved},
    };
    for (const auto& c : cases) {
        Harness h;
        c.mutate(h);
        const auto result = runAgentManagedAwgStopLifecycle(protectedTerminalWithoutObservation(), h.callbacks());
        expect(!result.succeeded(), std::string(c.name) + " cleanup unexpectedly succeeded");
        expect(result.record.phase == AgentManagedAwgJournalPhase::ProtectedTerminal, std::string(c.name) + " cleanup lost terminal debt");
        expect(result.failedAt == c.failedAt, std::string(c.name) + " cleanup failed at wrong phase");
        expect(agentManagedAwgReleaseBlocked(result.record), std::string(c.name) + " cleanup did not block release");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"success", successfulLifecyclePublishesOnlyAfterAuthRx},
        {"pre-online", preOnlineObservationCanCommitPermitsButCannotPublishOnline},
        {"start failures", everyStartBoundaryFailureIsProtectedTerminal},
        {"cleanup recovery", cleanupCanRecoverFailedStartWithoutObservation},
        {"cleanup failures", cleanupFailuresRetainDebt},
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