#include "agent/android/AndroidVpnServiceProtocol.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace protocol = devour::agent::android_vpn::protocol;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void readyRoundTripPreservesExactSnapshot()
{
    for (const auto status : {protocol::Status::DeadlineEnforcementUnavailable,
                             protocol::Status::ProfileValidityRejected}) {
        const protocol::Snapshot rejected{.status = status, .state = protocol::State::Failed};
        expect(protocol::decodeResponse(protocol::encodeResponse(rejected)) == rejected,
            "native deadline failure did not cross service boundary");
    }
    const protocol::Snapshot expected{
        .status = protocol::Status::EngineUnavailable,
        .state = protocol::State::Ready,
        .consentPrepared = true,
        .generation = 42U,
    };
    const auto encoded = protocol::encodeResponse(expected);
    const auto decoded = protocol::decodeResponse(encoded);
    expect(
        encoded.size() == protocol::ResponseEnvelopeSize &&
            decoded == std::optional<protocol::Snapshot>{expected},
        "ready service snapshot did not round-trip exactly");
}

void activeRequiresCompleteInstalledInvariant()
{
    const protocol::Snapshot active{
        .status = protocol::Status::None,
        .state = protocol::State::Active,
        .consentPrepared = true,
        .foregroundService = true,
        .tunOwned = true,
        .packetEngineRunning = true,
        .generation =
            (std::numeric_limits<std::uint64_t>::max)(),
    };
    const auto decoded = protocol::decodeResponse(
        protocol::encodeResponse(active));
    expect(
        decoded == std::optional<protocol::Snapshot>{active},
        "complete active service invariant was not accepted");

    auto commandFailedWhileActive = active;
    commandFailedWhileActive.status = protocol::Status::SystemFailure;
    expect(
        protocol::decodeResponse(
            protocol::encodeResponse(commandFailedWhileActive)) ==
            std::optional<protocol::Snapshot>{commandFailedWhileActive},
        "operation failure erased an observed active service invariant");

    auto incomplete = active;
    incomplete.packetEngineRunning = false;
    expect(
        protocol::encodeResponse(incomplete).empty(),
        "active state accepted a missing packet engine");
    incomplete = active;
    incomplete.tunOwned = false;
    expect(
        protocol::encodeResponse(incomplete).empty(),
        "active state accepted missing TUN ownership");
    incomplete = active;
    incomplete.foregroundService = false;
    expect(
        protocol::encodeResponse(incomplete).empty(),
        "active state accepted a background service");
}

void invalidStateFlagCombinationsCannotBeEncoded()
{
    const std::vector<protocol::Snapshot> invalid{
        {
            .status = protocol::Status::ConsentRequired,
            .state = protocol::State::ConsentRequired,
            .consentPrepared = true,
        },
        {
            .status = protocol::Status::None,
            .state = protocol::State::Ready,
            .consentPrepared = true,
            .foregroundService = true,
        },
        {
            .status = protocol::Status::SystemFailure,
            .state = protocol::State::Failed,
            .consentPrepared = true,
            .foregroundService = true,
            .tunOwned = true,
        },
        {
            .status = static_cast<protocol::Status>(0xffU),
            .state = protocol::State::Unavailable,
        },
        {
            .status = protocol::Status::None,
            .state = static_cast<protocol::State>(0xffU),
        },
    };
    for (const auto& snapshot : invalid) {
        expect(
            protocol::encodeResponse(snapshot).empty(),
            "invalid service snapshot was encoded");
    }
}

void malformedResponsesFailClosed()
{
    const protocol::Snapshot ready{
        .status = protocol::Status::None,
        .state = protocol::State::Ready,
        .consentPrepared = true,
        .generation = 7U,
    };
    const auto valid = protocol::encodeResponse(ready);
    auto badMagic = valid;
    badMagic.front() ^= 0xffU;
    auto badStatus = valid;
    badStatus[8U] = 0xffU;
    auto badState = valid;
    badState[9U] = 0xffU;
    auto unknownFlag = valid;
    unknownFlag[10U] |= 0x80U;
    auto reserved = valid;
    reserved[11U] = 1U;
    auto inconsistent = valid;
    inconsistent[9U] = static_cast<std::uint8_t>(
        protocol::State::Active);
    auto trailing = valid;
    trailing.push_back(0U);
    auto truncated = valid;
    truncated.pop_back();

    expect(
        !protocol::decodeResponse({}) &&
            !protocol::decodeResponse(badMagic) &&
            !protocol::decodeResponse(badStatus) &&
            !protocol::decodeResponse(badState) &&
            !protocol::decodeResponse(unknownFlag) &&
            !protocol::decodeResponse(reserved) &&
            !protocol::decodeResponse(inconsistent) &&
            !protocol::decodeResponse(trailing) &&
            !protocol::decodeResponse(truncated),
        "malformed RBVS0001 response was accepted");
}

void ownedSessionRoundTripAndMalformedIdentity()
{
    protocol::OwnedSnapshot original{
        .snapshot = {.status = protocol::Status::None, .state = protocol::State::Active,
            .consentPrepared = true, .foregroundService = true, .tunOwned = true,
            .packetEngineRunning = true, .generation = 91U},
        .profileBinding = std::string(64U, 'a'), .manifestVersion = 17U,
        .epoch = 1001U, .rxBytes = 123456U, .txBytes = 654321U,
        .statisticsAvailable = true, .counterProvenance = 1U,
    };
    original.candidateDigest.fill(0x5aU);
    const auto bytes = protocol::encodeOwnedResponse(original);
    const auto roundTrip = protocol::decodeOwnedResponse(bytes);
    expect(bytes.size() == protocol::OwnedResponseEnvelopeSize && roundTrip &&
        roundTrip->snapshot == original.snapshot &&
        roundTrip->profileBinding == original.profileBinding &&
        roundTrip->manifestVersion == original.manifestVersion &&
        roundTrip->candidateDigest == original.candidateDigest &&
        roundTrip->epoch == original.epoch && roundTrip->rxBytes == original.rxBytes &&
        roundTrip->txBytes == original.txBytes && roundTrip->statisticsAvailable,
        "exact owned session or actual counter fields were lost");
    for (const auto offset : {0U, 28U, 156U, 157U, 158U}) {
        auto malformed = bytes;
        malformed[offset] = 0xffU;
        expect(!protocol::decodeOwnedResponse(malformed), "malformed owned session accepted");
    }
    auto noEpoch = bytes;
    std::fill(noEpoch.begin() + 132, noEpoch.begin() + 140, std::uint8_t{0U});
    expect(!protocol::decodeOwnedResponse(noEpoch), "zero session epoch accepted");
    auto noCandidate = bytes;
    std::fill(noCandidate.begin() + 100, noCandidate.begin() + 132, std::uint8_t{0U});
    expect(!protocol::decodeOwnedResponse(noCandidate), "missing exact candidate binding accepted");
    original.statisticsAvailable = false;
    expect(protocol::encodeOwnedResponse(original).empty(), "unknown traffic fabricated measured totals");
    original.rxBytes = 0U; original.txBytes = 0U; original.counterProvenance = 0U;
    expect(protocol::decodeOwnedResponse(protocol::encodeOwnedResponse(original)).has_value(),
        "explicit counter unavailability could not cross Binder");
}

void userStopBindsOnlyTheStoppedEpoch()
{
    auto state = protocol::encodeResponse({.status = protocol::Status::None,
        .state = protocol::State::Ready, .consentPrepared = true, .generation = 3U});
    std::vector<std::uint8_t> bytes{'R', 'B', 'U', 'S', '0', '0', '0', '1'};
    bytes.insert(bytes.end(), state.begin(), state.end());
    bytes.resize(protocol::OwnedResponseEnvelopeSize);
    bytes[28U] = 123U;
    const auto decoded = protocol::decodeOwnedResponse(bytes);
    expect(decoded && decoded->userStopEpoch == 123U && decoded->epoch == 0U,
        "notification Stop did not decode as a separate epoch receipt");
    bytes[28U] = 0U;
    expect(!protocol::decodeOwnedResponse(bytes), "zero user Stop epoch accepted");
    bytes[28U] = 123U;
    bytes[36U] = 1U;
    expect(!protocol::decodeOwnedResponse(bytes), "unexpected user Stop payload accepted");
    bytes[36U] = 0U;
    bytes[17U] = static_cast<std::uint8_t>(protocol::State::Starting);
    expect(!protocol::decodeOwnedResponse(bytes), "Starting service accepted as stopped");
}

void standbyReadinessIsExactAndVersioned()
{
    protocol::OwnedSnapshot snapshot{
        .snapshot = {.status = protocol::Status::None, .state = protocol::State::Active,
            .consentPrepared = true, .foregroundService = true, .tunOwned = true,
            .packetEngineRunning = true, .generation = 9U},
        .profileBinding = std::string(64U, 'b'), .manifestVersion = 3U, .epoch = 7U,
        .standbyState = 2U, .standbyHandshakeReady = true, .standbyEgressVerified = true,
    };
    snapshot.candidateDigest.fill(1U);
    snapshot.standbyCandidateDigest.fill(2U);
    const auto bytes = protocol::encodeOwnedResponse(snapshot);
    const auto decoded = protocol::decodeOwnedResponse(bytes);
    expect(bytes.size() == 208U && decoded && decoded->standbyState == 2U &&
        decoded->standbyHandshakeReady && decoded->standbyEgressVerified &&
        decoded->standbyCandidateDigest == snapshot.standbyCandidateDigest,
        "ready reserve lost its authenticated candidate/probe evidence");
    for (const auto offset : {158U, 159U, 160U, 161U, 196U, 207U}) {
        auto malformed = bytes;
        malformed[offset] = 0xffU;
        expect(!protocol::decodeOwnedResponse(malformed), "invalid reserve envelope accepted");
    }
    snapshot.standbyEgressVerified = false;
    expect(protocol::encodeOwnedResponse(snapshot).empty(), "handshake alone claimed warm readiness");
    snapshot.standbyState = 1U;
    expect(protocol::decodeOwnedResponse(protocol::encodeOwnedResponse(snapshot)).has_value(),
        "honest preparing reserve rejected");
    snapshot.snapshot.state = protocol::State::Starting;
    snapshot.snapshot.packetEngineRunning = false;
    expect(protocol::decodeOwnedResponse(protocol::encodeOwnedResponse(snapshot)).has_value(),
        "recovering service lost its blocked foreground TUN or preparing reserve");
    snapshot.standbyState = 2U;
    snapshot.standbyEgressVerified = true;
    expect(protocol::encodeOwnedResponse(snapshot).empty(), "blocked recovering TUN fabricated Active reserve");
    snapshot.standbyState = 1U;
    snapshot.standbyEgressVerified = false;
    snapshot.snapshot.state = protocol::State::Active;
    snapshot.snapshot.packetEngineRunning = true;
    snapshot.standbyCandidateDigest = snapshot.candidateDigest;
    expect(protocol::encodeOwnedResponse(snapshot).empty(), "active candidate was its own reserve");
    snapshot.standbyState = 0U;
    snapshot.standbyHandshakeReady = false;
    snapshot.standbyCandidateDigest.fill(0U);
    auto legacy = protocol::encodeOwnedResponse(snapshot);
    legacy.resize(protocol::LegacyOwnedResponseEnvelopeSize);
    legacy[7U] = '1';
    const auto old = protocol::decodeOwnedResponse(legacy);
    expect(old && old->standbyState == 0U && !old->standbyHandshakeReady && !old->standbyEgressVerified,
        "legacy counters were upgraded into invented hot readiness");
    legacy[7U] = '2';
    expect(!protocol::decodeOwnedResponse(legacy), "v2 accepted legacy-sized envelope");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"ready round trip", readyRoundTripPreservesExactSnapshot},
            {"active invariant", activeRequiresCompleteInstalledInvariant},
            {"invalid state flags", invalidStateFlagCombinationsCannotBeEncoded},
            {"malformed responses", malformedResponsesFailClosed},
            {"owned identity and actual counters", ownedSessionRoundTripAndMalformedIdentity},
            {"standby evidence and version bounds", standbyReadinessIsExactAndVersioned},
            {"notification Stop epoch receipt", userStopBindsOnlyTheStoppedEpoch},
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
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
