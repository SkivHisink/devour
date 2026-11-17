#include "agent/LocalAgentWire.h"

#include <nlohmann/json.hpp>
#include <iostream>
#include <stdexcept>

using namespace devour::agent;
namespace {
void expect(bool value, const char* reason) { if (!value) throw std::runtime_error(reason); }
LocalAgentRequestContext context(bool mutation = false)
{
    return {"dbd6a906-d043-45ab-8b31-7b40a816ba74", 2'000'000'000'000LL,
        mutation ? "protection:fake:1" : ""};
}
protection::Generation generation()
{
    protection::Generation value; value.machineSessionId.fill(23U); value.value = 7U; return value;
}
void requestsAreStrictAndCarryNoAuthority()
{
    const auto status = decodeLocalAgentRequest(encodeProtectionStatusRequest(context()));
    expect(status.decoded() && status.value->command == LocalAgentCommand::ProtectionStatus &&
        !status.value->protectionMutation, "status changed legacy payload shape");
    for (const auto operation : {ProtectionOperation::SetMode, ProtectionOperation::Pause,
        ProtectionOperation::Resume, ProtectionOperation::Release, ProtectionOperation::Reattach}) {
        ProtectionMutation request{.expected = generation()};
        request.pauseSeconds = operation == ProtectionOperation::Pause ? 300U : 0U;
        const auto bytes = encodeProtectionMutationRequest(context(true), operation, request);
        const auto decoded = decodeLocalAgentRequest(bytes);
        expect(decoded.decoded() && decoded.value->protectionMutation &&
            decoded.value->protectionMutation->expected == request.expected, "mutation lease lost in wire roundtrip");
        auto json = nlohmann::json::from_cbor(bytes);
        json[4].push_back("S-1-5-21-untrusted-owner");
        expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(json)).decoded(), "peer-supplied owner accepted");
        json = nlohmann::json::from_cbor(bytes); json[4][0][1] = 0U;
        expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(json)).decoded(), "zero generation accepted");
        json = nlohmann::json::from_cbor(bytes); json[4][2] = 301U;
        expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(json)).decoded(), "arbitrary pause interval accepted");
    }
}
void statusRejectsContradictoryProtectionAndExtraFields()
{
    ProtectionSnapshot snapshot;
    snapshot.mode = protection::ProtectionMode::Normal;
    snapshot.available = true; snapshot.generation = generation(); snapshot.error = protection::ProtectionError::None;
    snapshot.capabilities.status = true;
    const auto bytes = encodeLocalAgentResponse({.requestId = context().requestId, .protection = snapshot});
    const auto decoded = decodeLocalAgentResponse(bytes);
    expect(decoded.decoded() && decoded.value->protection && decoded.value->protection->generation == generation(),
        "status did not preserve machine lease");
    auto json = nlohmann::json::from_cbor(bytes); json[4][5][3] = true;
    expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(json)).decoded(), "unsupported strict pause advertised");
    json = nlohmann::json::from_cbor(bytes); json[4].push_back("private clock anchor");
    expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(json)).decoded(), "extra service-private status field accepted");
    snapshot.phase = protection::ProtectionPhase::OnlineProtected;
    expect(!validProtectionSnapshot(snapshot), "unobserved guard was promoted to protected online");
    snapshot.observed = ProtectionObservation::Protected;
    expect(validProtectionSnapshot(snapshot), "observed protected status rejected");
    bool rejected = false;
    try { (void)encodeLocalAgentResponse({.requestId = context().requestId,
        .capabilities = LocalAgentCapabilities{}, .protection = snapshot}); }
    catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "conflicting legacy and protection payloads encoded");
}

void reconnectStatusRequiresExactPublicEpoch()
{
    const auto bytes = encodeProtectionReconnectStatusRequest(context(), generation());
    const auto decoded = decodeLocalAgentRequest(bytes);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::ReconnectProtectionStatus &&
        decoded.value->reconnectEpoch == generation() && !decoded.value->protectionMutation,
        "reconnect epoch lost or decoded as mutation");
    auto json = nlohmann::json::from_cbor(bytes);
    json[4][1] = 0U;
    expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(json)).decoded(), "zero reconnect epoch accepted");
    json = nlohmann::json::from_cbor(bytes);
    json[4].push_back("untrusted owner");
    expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(json)).decoded(), "extra reconnect authority accepted");
    bool rejected = false;
    try { (void)encodeProtectionReconnectStatusRequest(context(true), generation()); }
    catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "read-only reconnect status accepted idempotency mutation key");
}

void threeModesRoundTripWithoutGrantingUnobservedProtection()
{
    for (const auto mode : {protection::ProtectionMode::NoBlocking, protection::ProtectionMode::Normal, protection::ProtectionMode::Strict}) {
        const ProtectionMutation mutation{.expected = generation(), .mode = mode};
        const auto decoded = decodeLocalAgentRequest(encodeProtectionMutationRequest(context(true), ProtectionOperation::SetMode, mutation));
        expect(decoded.decoded() && decoded.value->protectionMutation && decoded.value->protectionMutation->mode == mode,
            "one of the three explicit protection choices was rejected by IPC");
    }
    ProtectionSnapshot snapshot;
    snapshot.available = true; snapshot.generation = generation(); snapshot.error = protection::ProtectionError::None;
    snapshot.mode = protection::ProtectionMode::NoBlocking; snapshot.phase = protection::ProtectionPhase::OnlineProtected;
    snapshot.observed = ProtectionObservation::Open;
    const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse({.requestId = context().requestId, .protection = snapshot}));
    expect(decoded.decoded() && decoded.value->protection && decoded.value->protection->mode == protection::ProtectionMode::NoBlocking,
        "online no-blocking status was rejected or changed by IPC");
    snapshot.observed = ProtectionObservation::Unknown;
    expect(!validProtectionSnapshot(snapshot), "unknown observation was published as verified online no-blocking");
}

void terminalNormalRequestProofIsOptionalTypedAndIndependentOfPreference()
{
    for (const auto mode : {protection::ProtectionMode::Normal, protection::ProtectionMode::Strict,
             protection::ProtectionMode::NoBlocking}) {
        ProtectionSnapshot snapshot{.available = true, .mode = mode, .phase = protection::ProtectionPhase::IdleOpen,
            .generation = generation(), .observed = ProtectionObservation::Open,
            .error = protection::ProtectionError::None};
        const auto legacyBytes = encodeLocalAgentResponse({.requestId = context().requestId, .protection = snapshot});
        auto legacy = nlohmann::json::from_cbor(legacyBytes);
        expect(legacy[4].size() == 11U, "ordinary status emitted the optional terminal certificate field");
        const auto old = decodeLocalAgentResponse(legacyBytes);
        expect(old.decoded() && old.value->protection && !old.value->protection->normalRequestReleased,
            "old service status omission invented a terminal request proof");
        snapshot.normalRequestReleased = true;
        const auto bytes = encodeLocalAgentResponse({.requestId = context().requestId, .protection = snapshot});
        auto json = nlohmann::json::from_cbor(bytes);
        expect(json[4].size() == 12U && json[4][11] == true, "exact terminal proof bit was omitted");
        const auto decoded = decodeLocalAgentResponse(bytes);
        expect(decoded.decoded() && decoded.value->protection && decoded.value->protection->normalRequestReleased &&
                decoded.value->protection->mode == mode,
            "terminal request proof was lost or changed the current mode preference");
        auto explicitFalse = json; explicitFalse[4][11] = false;
        const auto noProof = decodeLocalAgentResponse(nlohmann::json::to_cbor(explicitFalse));
        expect(noProof.decoded() && noProof.value->protection && !noProof.value->protection->normalRequestReleased,
            "typed false terminal field was rejected or invented a release proof");
        for (const auto malformed : {nlohmann::json(1U), nlohmann::json("true"), nlohmann::json(nullptr)}) {
            auto bad = json; bad[4][11] = malformed;
            expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(bad)).decoded(), "untyped terminal proof bit accepted");
        }
        json[4].push_back(true);
        expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(json)).decoded(), "extra authority after terminal bit accepted");
        for (const auto observed : {ProtectionObservation::Unknown, ProtectionObservation::Protected}) {
            snapshot.observed = observed;
            expect(!validProtectionSnapshot(snapshot), "terminal proof accepted without positive native Open");
        }
        snapshot.observed = ProtectionObservation::Open;
        snapshot.phase = protection::ProtectionPhase::ConnectingProtected;
        expect(!validProtectionSnapshot(snapshot), "terminal proof accepted for an active connection phase");
    }
}

void reconnectReceiptEpochIsTypedBoundedAndIndependentOfCurrentGeneration()
{
    auto epoch = generation();
    auto current = epoch;
    current.value += 5U;
    ProtectionSnapshot snapshot{.available = true, .mode = protection::ProtectionMode::Normal,
        .phase = protection::ProtectionPhase::DisconnectedProtected, .generation = current,
        .observed = ProtectionObservation::Protected, .error = protection::ProtectionError::None,
        .reconnectEpoch = epoch};
    const auto bytes = encodeLocalAgentResponse({.requestId = context().requestId, .protection = snapshot});
    const auto decoded = decodeLocalAgentResponse(bytes);
    if (!decoded.decoded() || !decoded.value->protection || decoded.value->protection->reconnectEpoch != epoch ||
        decoded.value->protection->generation != current)
        std::cerr << "command39 receipt wire payload=" << nlohmann::json::from_cbor(bytes).dump()
            << " decoded=" << decoded.decoded() << '\n';
    expect(decoded.decoded(), "command39 receipt epoch extension was rejected by wire decoder");
    expect(decoded.value->protection.has_value(), "command39 receipt decoded as a different payload");
    expect(decoded.value->protection->reconnectEpoch == epoch, "command39 receipt epoch omitted or changed by wire codec");
    expect(decoded.value->protection->generation == current, "current generation changed while decoding command39 receipt epoch");
    const auto json = nlohmann::json::from_cbor(bytes);
    expect(json[4].size() == 13U && json[4][11] == false, "receipt epoch omitted its typed optional extension");
    for (const auto malformed : {nlohmann::json(true), nlohmann::json(17U), nlohmann::json("epoch")}) {
        auto bad = json; bad[4][12] = malformed;
        expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(bad)).decoded(), "untyped reconnect epoch accepted");
    }
    auto bad = json; bad[4][12][1] = 0U;
    expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(bad)).decoded(), "zero command39 epoch accepted");
    bad = json; bad[4][12][1] = current.value + 1U;
    expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(bad)).decoded(), "future command39 epoch accepted");
    bad = json; bad[4][12][0] = nlohmann::json::binary(std::vector<std::uint8_t>(16U, 99U));
    expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(bad)).decoded(), "foreign-session command39 epoch accepted");
    bad = json; bad[4].push_back(true);
    expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(bad)).decoded(), "extra authority after reconnect epoch accepted");
    snapshot.available = false;
    expect(!validProtectionSnapshot(snapshot), "unavailable status authenticated reconnect epoch");
}
}
int main()
{
    try { requestsAreStrictAndCarryNoAuthority(); statusRejectsContradictoryProtectionAndExtraFields(); threeModesRoundTripWithoutGrantingUnobservedProtection(); reconnectStatusRequiresExactPublicEpoch(); terminalNormalRequestProofIsOptionalTypedAndIndependentOfPreference(); reconnectReceiptEpochIsTypedBoundedAndIndependentOfCurrentGeneration();
        std::cout << "Protection wire tests passed\n"; return 0; }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
