#include "agent/AgentManagedAwgContract.h"

#include "profile/OpenSslCrypto.h"

#include <array>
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

AgentManagedAwgNativeObservation observation(const AgentManagedAwgStartRequest& r, bool ready = true)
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

AgentManagedAwgJournalRecord finalized(AgentManagedAwgJournalRecord r)
{
    r.recordDigest = digestAgentManagedAwgJournalRecord(r);
    return r;
}

AgentManagedAwgJournalRecord committedRecord()
{
    const auto r = request();
    const auto o = observation(r, false);
    AgentManagedAwgJournalRecord record;
    record.phase = AgentManagedAwgJournalPhase::TunnelPermitsCommitted;
    record.request = r;
    record.observation = o;
    record.networkReceipt = receipt(r, o);
    record.revision = 3;
    return finalized(record);
}

void roundtripIncludesObservationAndNetworkReceipt()
{
    const auto encoded = encodeAgentManagedAwgJournal(committedRecord());
    expect(encoded.encoded(), "committed record failed to encode");
    const auto decoded = decodeAgentManagedAwgJournal(encoded.bytes);
    expect(decoded.loaded(), "committed record failed to decode");
    expect(decoded.record->observation.has_value(), "observation missing after decode");
    expect(decoded.record->networkReceipt.has_value(), "network receipt missing after decode");
    expect(decoded.record->networkReceipt->observedNetworkStateSha256 == decoded.record->observation->network.networkStateSha256,
           "receipt lost observed network digest binding");
}

void malformedCodecInputsFailClosed()
{
    auto encoded = encodeAgentManagedAwgJournal(committedRecord());
    expect(encoded.encoded(), "setup encode failed");
    auto bytes = encoded.bytes;
    bytes.push_back(0);
    expect(decodeAgentManagedAwgJournal(bytes).error == AgentManagedAwgValidationError::CodecInvalid,
           "trailing byte accepted");
    bytes = encoded.bytes;
    bytes[0] = 'X';
    expect(decodeAgentManagedAwgJournal(bytes).error == AgentManagedAwgValidationError::CodecInvalid,
           "bad magic accepted");
    bytes = encoded.bytes;
    bytes.back() ^= 0x10;
    expect(decodeAgentManagedAwgJournal(bytes).error == AgentManagedAwgValidationError::CodecInvalid,
           "checksum mismatch accepted");
}

void invalidPhaseAndFlagsFailBeforeEncoding()
{
    auto record = committedRecord();
    record.phase = static_cast<AgentManagedAwgJournalPhase>(99);
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(encodeAgentManagedAwgJournal(record).error == AgentManagedAwgValidationError::InvalidPhase,
           "unknown phase encoded");

    record = committedRecord();
    record.phase = AgentManagedAwgJournalPhase::ProtectedTerminal;
    record.terminalReason = static_cast<VpnAdapterError>(255);
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(encodeAgentManagedAwgJournal(record).error == AgentManagedAwgValidationError::InvalidPhase,
           "unknown terminal enum encoded");

    record = committedRecord();
    record.networkReceipt->endpointPermitReceipt.spec.dynamicOnly = false;
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(encodeAgentManagedAwgJournal(record).error == AgentManagedAwgValidationError::InvalidPermit,
           "persistent permit flag encoded");
}

void duplicateAndNoncanonicalNetworkStateFail()
{
    auto record = committedRecord();
    record.request.expectedDnsServers.push_back(record.request.expectedDnsServers.front());
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(encodeAgentManagedAwgJournal(record).error == AgentManagedAwgValidationError::InvalidNetworkObservation,
           "duplicate expected DNS accepted");

    record = committedRecord();
    record.request.expectedInterfaceAddresses = {p4(10, 8, 0, 3, 24)};
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(encodeAgentManagedAwgJournal(record).error == AgentManagedAwgValidationError::InvalidNetworkObservation,
           "noncanonical expected prefix accepted");
}


void cleanupDigestRequiredOnlyForCleanupReceiptPhases()
{
    auto record = committedRecord();
    record.phase = AgentManagedAwgJournalPhase::TunnelPermitsCommitted;
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(validateAgentManagedAwgJournalRecord(record) == AgentManagedAwgValidationError::None,
           "empty cleanup digest rejected before cleanup");

    record.phase = AgentManagedAwgJournalPhase::PermitsRemoved;
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(validateAgentManagedAwgJournalRecord(record) == AgentManagedAwgValidationError::InvalidPermit,
           "cleanup phase accepted receipt without cleanup digest");

    record.networkReceipt->cleanupReceiptDigest = h('6');
    record.recordDigest = digestAgentManagedAwgJournalRecord(record);
    expect(validateAgentManagedAwgJournalRecord(record) == AgentManagedAwgValidationError::None,
           "cleanup phase rejected receipt with cleanup digest");
}
void failedStartCleanupRecordNeedsNoObservation()
{
    const auto r = request();
    AgentManagedAwgJournalRecord cleanup;
    cleanup.phase = AgentManagedAwgJournalPhase::Completed;
    cleanup.request = r;
    cleanup.revision = 5;
    cleanup.recordDigest = digestAgentManagedAwgJournalRecord(cleanup);
    expect(validateAgentManagedAwgJournalRecord(cleanup) == AgentManagedAwgValidationError::None,
           "completed cleanup after failed start required observation");
    expect(!agentManagedAwgReleaseBlocked(cleanup), "completed cleanup still blocks release");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"roundtrip observation receipt", roundtripIncludesObservationAndNetworkReceipt},
        {"malformed codec", malformedCodecInputsFailClosed},
        {"invalid phase flags", invalidPhaseAndFlagsFailBeforeEncoding},
        {"duplicates noncanonical", duplicateAndNoncanonicalNetworkStateFail},
        {"cleanup receipt boundary", cleanupDigestRequiredOnlyForCleanupReceiptPhases},
        {"failed cleanup no observation", failedStartCleanupRecordNeedsNoObservation},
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