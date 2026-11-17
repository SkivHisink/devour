#include "client/UpdateAuthorizationRecordCodec.h"

#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void expect(bool condition, const std::string& message) { if (!condition) throw std::runtime_error(message); }
std::array<std::uint8_t, 32> digest(std::uint8_t seed) { std::array<std::uint8_t, 32> out{}; for (std::size_t i = 0; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i); return out; }
devour::client::UpdateAuthorizationRecord record()
{
    devour::client::UpdateAuthorizationRecord r; r.authorizedFloor = 2; r.machineRolloutId = "11111111-2222-3333-4444-555555555555"; r.lastTrustedUnixSeconds = 1800000000ULL; r.pendingSeq = 2; r.pendingDigest = digest(1); r.artifactDigest = digest(2); r.callerPrincipalDigest = digest(3); r.callerLogonDigest = digest(4); r.pendingPhase = devour::client::UpdateAuthorizationPhase::FloorReserved; r.operationId = "op_12345678"; r.previousVersion = "0.3.46"; r.channel = "stable"; r.pendingManifestBytes = {'{','}'}; r.artifactSourcePath = "C:/Users/test/AppData/Local/Devour/update.msi"; return r;
}
void recordRoundTripsWithPendingAuthority()
{
    const auto encoded = devour::client::encodeUpdateAuthorizationRecord(record());
    expect(!encoded.empty(), "record did not encode");
    const auto decoded = devour::client::decodeUpdateAuthorizationRecord(encoded);
    expect(decoded.decoded(), "record did not decode");
    expect(decoded.record->operationId == "op_12345678" && decoded.record->pendingManifestBytes.size() == 2U, "pending authority fields lost");
}
void legacyAndProcessReceipt() {
    auto r=record();r.pendingPhase=devour::client::UpdateAuthorizationPhase::Installing;r.installerProcessId=123;r.installerCreationFileTime=456;
    auto encoded=devour::client::encodeUpdateAuthorizationRecord(r);
    auto decoded=devour::client::decodeUpdateAuthorizationRecord(encoded);
    expect(decoded.decoded() && decoded.record->installerProcessId==123 && decoded.record->installerCreationFileTime==456,"exact PID creation receipt lost");
    // v1 migration preserves opaque pending/floor authority; missing process
    // identity is unknown and can never authorize a blind retry.
    encoded[8]=1;encoded.resize(encoded.size()-16);
    decoded=devour::client::decodeUpdateAuthorizationRecord(encoded);
    expect(decoded.decoded() && decoded.record->authorizedFloor==2 && !decoded.record->installerProcessId,"v1 authority lost on reader upgrade");
}
void rejectsOversizeManifestAndBadOperation()
{
    auto r = record(); r.pendingManifestBytes.assign(devour::client::MaxUpdatePendingManifestBytes + 1U, 'x');
    expect(devour::client::encodeUpdateAuthorizationRecord(r).empty(), "oversize manifest encoded");
    r = record(); r.operationId = "../../bad";
    expect(devour::client::encodeUpdateAuthorizationRecord(r).empty(), "bad operation id encoded");
}
void malformedByteLengthsFailClosedWithoutThrowing()
{
    const auto encoded = devour::client::encodeUpdateAuthorizationRecord(record());
    expect(!encoded.empty(), "record did not encode");
    for (std::size_t size = 0; size < encoded.size(); ++size) {
        const auto decoded = devour::client::decodeUpdateAuthorizationRecord(std::span<const std::uint8_t>(encoded.data(), size));
        expect(!decoded.decoded(), "truncated record decoded");
    }
    auto malformed = encoded;
    bool changed = false;
    for (std::size_t i = 4U; i + 1U < malformed.size(); ++i) {
        if (malformed[i] == '{' && malformed[i + 1U] == '}') {
            malformed[i - 4U] = 0xffU; malformed[i - 3U] = 0xffU; malformed[i - 2U] = 0xffU; malformed[i - 1U] = 0x7fU;
            changed = true;
            break;
        }
    }
    expect(changed, "pending manifest bytes not found in encoded fixture");
    const auto decoded = devour::client::decodeUpdateAuthorizationRecord(malformed);
    expect(!decoded.decoded(), "huge embedded byte length decoded");
}
}
int main(){ const std::vector<std::pair<std::string,std::function<void()>>> tests{{"legacy and process receipt",legacyAndProcessReceipt},{"round trip",recordRoundTripsWithPendingAuthority},{"reject invalid",rejectsOversizeManifestAndBadOperation},{"malformed lengths",malformedByteLengthsFailClosedWithoutThrowing}}; std::size_t passed=0; for(const auto&[n,t]:tests){try{t();++passed;std::cout<<"[PASS] "<<n<<'\n';}catch(const std::exception&e){std::cerr<<"[FAIL] "<<n<<": "<<e.what()<<'\n';}} return passed==tests.size()?0:1; }