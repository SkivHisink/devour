#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/ProfileValidityProof.h"
#include "agent/TrafficJournal.h"
#include "agent/linux/LinuxDeviceRoutingRules.h"
#include "agent/linux/LinuxVpnAgentBackend.h"
#include "agent/linux/LinuxProfileIdentifier.h"
#include "agent/linux/LinuxWireGuardVpnAdapter.h"
#include "diagnostics/DiagnosticLog.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <atomic>
#include <cstdint>
#include <functional>
#include <future>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

constexpr char Sender[] = ":1.90";
constexpr char ProfileId[] = "22222222-2222-4222-8222-222222222222";
constexpr char DeviceId[] = "33333333-3333-4333-8333-333333333333";
constexpr char CandidateId[] = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes wireGuardPlaintext()
{
    using Json = nlohmann::json;
    const auto binary = [](std::vector<std::uint8_t> bytes) {
        return Json::binary(std::move(bytes));
    };
    Json value = Json::array({
        1U,
        Json::array({
            binary(std::vector<std::uint8_t>(32U, 0x11U)),
            51821U,
            Json::array({Json::array({
                4U,
                binary(std::vector<std::uint8_t>{10U, 66U, 0U, 2U}),
                32U,
            })}),
            Json::array({Json::array({
                4U,
                binary(std::vector<std::uint8_t>{1U, 1U, 1U, 1U}),
            })}),
            1280U,
        }),
        Json::array({
            binary(std::vector<std::uint8_t>(32U, 0x22U)),
            nullptr,
            Json::array({
                4U,
                binary(std::vector<std::uint8_t>{198U, 51U, 100U, 9U}),
                51820U,
            }),
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>(4U, 0U)),
                    0U,
                }),
                Json::array({
                    6U,
                    binary(std::vector<std::uint8_t>(16U, 0U)),
                    0U,
                }),
            }),
            25U,
        }),
    });
    return SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] AgentProfileCandidate candidate()
{
    return {
        .id = CandidateId,
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = "wg_adaptive",
        .priority = 100U,
        .transport = CandidateTransport::Udp,
        .envelopeVersion = 1U,
    };
}

[[nodiscard]] StageProfileRequest stageRequest(
    const AgentEncryptionIdentity& identity,
    const std::optional<AgentProfileValidity> validity = std::nullopt,
    const std::uint64_t version = 42U)
{
    StageProfileRequest request{
        .profileId = ProfileId,
        .deviceId = DeviceId,
        .manifestVersion = version,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
    };
    request.validity = validity;
    request.candidates.push_back(candidate());
    request.candidates.front().recipientKeyId = identity.keyId;
    auto plaintext = wireGuardPlaintext();
    auto sealed = sealCredentialEnvelope(
        identity,
        credentialEnvelopeContext(request, request.candidates.front()),
        plaintext);
    if (!sealed.sealed()) {
        throw std::runtime_error("unable to seal Linux test profile");
    }
    request.candidates.front().encryptedConfiguration =
        std::move(*sealed.ciphertext);
    auto backup = candidate();
    backup.id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    backup.recipientKeyId = identity.keyId;
    auto sealedBackup = sealCredentialEnvelope(identity,
        credentialEnvelopeContext(request, backup), plaintext);
    if (!sealedBackup.sealed()) {
        throw std::runtime_error("unable to seal Linux backup profile");
    }
    backup.encryptedConfiguration = std::move(*sealedBackup.ciphertext);
    request.candidates.push_back(std::move(backup));
    return request;
}

[[nodiscard]] LocalAgentSessionSelection selection()
{
    return {
        .profileId = ProfileId,
        .deviceId = DeviceId,
        .manifestVersion = 42U,
        .candidateId = CandidateId,
    };
}

[[nodiscard]] LocalAgentWireRequest stageWireRequest(
    const AgentEncryptionIdentity& identity,
    const std::optional<AgentProfileValidity> validity = std::nullopt,
    const std::uint64_t version = 42U)
{
    auto stage = stageRequest(identity, validity, version);
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::StageProfile;
    request.context.requestId = "11111111-1111-4111-8111-111111111111";
    request.context.deadlineUnixMilliseconds = 2000;
    request.context.idempotencyKey = stageProfileIdempotencyKey(stage);
    request.stageProfile = std::move(stage);
    return request;
}

[[nodiscard]] LocalAgentWireRequest connectWireRequest()
{
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context.requestId = "44444444-4444-4444-8444-444444444444";
    request.context.deadlineUnixMilliseconds = 2000;
    request.context.idempotencyKey =
        "connect-session:55555555-5555-4555-8555-555555555555";
    request.sessionSelection = selection();
    return request;
}

[[nodiscard]] LocalAgentWireRequest commandRequest(
    const LocalAgentCommand command)
{
    LocalAgentWireRequest request;
    request.command = command;
    request.context.requestId = "88888888-8888-4888-8888-888888888888";
    request.context.deadlineUnixMilliseconds = 2000;
    return request;
}

[[nodiscard]] LocalAgentWireRequest disconnectWireRequest()
{
    auto request = commandRequest(LocalAgentCommand::DisconnectSession);
    request.context.requestId = "66666666-6666-4666-8666-666666666666";
    request.context.idempotencyKey =
        "disconnect-session:77777777-7777-4777-8777-777777777777";
    return request;
}

class FakeAdapter final : public IVpnAdapter {
public:
    VpnAdapterError recoverError{VpnAdapterError::None};
    std::size_t createCount{0U};
    std::atomic<std::size_t> destroyCount{0U};
    std::size_t recoverCount{0U};
    bool plaintextObserved{false};
    std::optional<VpnInstanceDescriptor> active;
    std::function<void()> afterCreate;
    bool destroyFails{false};
    bool healthy{true};
    std::size_t releaseCount{0U};

    VpnAdapterResult releaseProtection() noexcept override
    {
        if (active) {
            return {.error = VpnAdapterError::AlreadyActive};
        }
        ++releaseCount;
        return {};
    }

    std::size_t capacity() const noexcept override { return 1U; }

    VpnInstanceResult create(
        const AgentProfileCandidate& value,
        SecretBytes plaintext) override
    {
        ++createCount;
        plaintextObserved = validateProtocolConfiguration(value, plaintext)
            .validated();
        if (active.has_value()) {
            return {.error = VpnAdapterError::AlreadyActive};
        }
        active = VpnInstanceDescriptor{1U, value.id, 42U};
        if (afterCreate) {
            afterCreate();
        }
        return {.handle = 1U};
    }

    VpnAdapterResult destroy(const VpnInstanceHandle handle) noexcept override
    {
        if (destroyFails) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        if (active.has_value() && active->handle == handle) {
            active.reset();
            ++destroyCount;
        }
        return {};
    }

    VpnAdapterResult destroyAll() noexcept override
    {
        if (active.has_value()) {
            active.reset();
            ++destroyCount;
        }
        return {};
    }

    VpnAdapterResult recover() noexcept override
    {
        ++recoverCount;
        active.reset();
        return {.error = recoverError};
    }

    std::vector<VpnInstanceDescriptor> instances() const override
    {
        return active.has_value()
            ? std::vector<VpnInstanceDescriptor>{*active}
            : std::vector<VpnInstanceDescriptor>{};
    }

    std::optional<std::string> candidateId(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active.has_value() && active->handle == handle
            ? std::optional<std::string>{active->candidateId}
            : std::nullopt;
    }

    std::optional<std::uint64_t> interfaceLuid(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active.has_value() && active->handle == handle
            ? std::optional<std::uint64_t>{active->interfaceLuid}
            : std::nullopt;
    }

    VpnAdapterHealth health(const VpnInstanceHandle handle) noexcept override
    {
        const auto result = active.has_value() && active->handle == handle && healthy
            ? VpnAdapterHealth{true, true, true, false, 17U, 23U}
            : VpnAdapterHealth{.hardFailure = true};
        if (afterHealth) {
            afterHealth();
        }
        return result;
    }
    std::function<void()> afterHealth;
};

class FakeValidityClock final : public IProfileValidityClock {
public:
    std::optional<std::string> issuanceProof(std::uint64_t elapsed) const noexcept override
    {
        std::scoped_lock lock(mutex_);
        return elapsed <= value_.elapsedMilliseconds
            ? std::optional<std::string>(value_.bootId) : std::nullopt;
    }

    std::optional<ProfileValidityClockSample> sample() const noexcept override
    {
        std::scoped_lock lock(mutex_);
        if (failOnce_) {
            failOnce_ = false;
            return std::nullopt;
        }
        return value_;
    }

    void failNextSample()
    {
        std::scoped_lock lock(mutex_);
        failOnce_ = true;
    }

    void set(const std::uint64_t wall, const std::uint64_t elapsed)
    {
        std::scoped_lock lock(mutex_);
        value_ = ProfileValidityClockSample{wall, elapsed, std::string(64U, 'a')};
    }

    void reboot()
    {
        std::scoped_lock lock(mutex_);
        value_.bootId = std::string(64U, 'b');
        value_.elapsedMilliseconds = 0U;
    }

private:
    mutable std::mutex mutex_;
    mutable bool failOnce_{false};
    ProfileValidityClockSample value_{1000U, 0U, std::string(64U, 'a')};
};

class MemoryValidityStore final : public ILinuxProfileValidityStore {
public:
    std::optional<std::vector<LinuxProfileValidityRecord>> load() override
    {
        return records;
    }
    bool save(const std::vector<LinuxProfileValidityRecord>& value) override
    {
        if (failSave) {
            return false;
        }
        records = value;
        return true;
    }
    std::vector<LinuxProfileValidityRecord> records;
    bool failSave{false};
};

[[nodiscard]] AgentProfileValidity validity()
{
    return {900U, 950U, 900U, 1100U, 1200U, 1300U, 4U, std::string(64U, 'a')};
}

void awaitCleanup(const std::atomic<std::size_t>& count)
{
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (count.load() == 0U && std::chrono::steady_clock::now() < until) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    expect(count.load() > 0U, "watchdog did not clean adapter without IPC");
}

class FakeTunnelRouteApi final : public ILinuxTunnelRouteApi {
public:
    std::optional<std::uint64_t> interfaceIndex(std::string_view name) const noexcept override
    {
        return name == "rbwg0" ? std::optional<std::uint64_t>(42U) : std::nullopt;
    }
    std::optional<LinuxTunnelRouteSnapshot> observe(std::uint64_t index) noexcept override
    {
        ++calls;
        if (afterObserve) {
            afterObserve();
        }
        return index == 42U ? snapshot : std::nullopt;
    }
    std::optional<LinuxTunnelRouteSnapshot> snapshot{
        LinuxTunnelRouteSnapshot{42U, {"10.66.0.2"}, {"1.1.1.1"}}};
    std::function<void()> afterObserve;
    std::size_t calls{0U};
};

struct BackendFixture {
    AgentEncryptionIdentityLoad generated{generateAgentEncryptionIdentity()};
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity;
    std::shared_ptr<FakeAdapter> adapter{std::make_shared<FakeAdapter>()};
    std::shared_ptr<FakeValidityClock> clock{std::make_shared<FakeValidityClock>()};
    std::shared_ptr<MemoryValidityStore> validityStore{std::make_shared<MemoryValidityStore>()};
    std::shared_ptr<FakeTunnelRouteApi> tunnelRouteApi{std::make_shared<FakeTunnelRouteApi>()};

    BackendFixture()
    {
        if (!generated.loaded()) {
            throw std::runtime_error("identity generation failed");
        }
        identity = std::make_shared<const AgentEncryptionIdentityMaterial>(
            std::move(*generated.material));
    }

    // Releases made by the backend constructor itself; releaseCount then
    // counts only the commands each test sends.
    std::size_t startupReleaseCount{0U};

    std::unique_ptr<LinuxVpnAgentBackend> backend()
    {
        auto registry = std::make_shared<VpnAdapterRegistry>(
            std::vector<VpnAdapterRegistration>{
                {ProtocolEngineKind::WireGuard, adapter},
            });
        auto result = std::make_unique<LinuxVpnAgentBackend>(identity, registry, clock, validityStore, tunnelRouteApi);
        startupReleaseCount = adapter->releaseCount;
        adapter->releaseCount = 0U;
        return result;
    }
};

void startupReleasesPredecessorProtection()
{
    // A restarted agent restores no session; a guard its predecessor left
    // must not keep the machine offline. Failed recovery releases nothing.
    BackendFixture fixture;
    auto backend = fixture.backend();
    expect(fixture.startupReleaseCount == 1U && fixture.adapter->recoverCount == 1U,
           "startup did not release a predecessor's retained protection");
    BackendFixture failed;
    failed.adapter->recoverError = VpnAdapterError::CleanupFailure;
    auto refused = failed.backend();
    expect(failed.startupReleaseCount == 0U,
           "startup released protection after a failed recovery");
}

void semanticProfileIdentifiersKeepUuidContract()
{
    const std::string base = "aaaaaaaa-aaaa-5aaa-8aaa-aaaaaaaaaaaa";
    for (char version = '1'; version <= '8'; ++version) {
        for (const char variant : {'8', '9', 'a', 'b'}) {
            auto identifier = base;
            identifier[14] = version;
            identifier[19] = variant;
            expect(isCanonicalLinuxProfileIdentifier(identifier),
                "defined semantic UUID version/RFC variant rejected");
            expect(isCanonicalRequestId(identifier) == (version == '4'),
                "semantic identifier acceptance changed UUIDv4 request policy");
        }
    }
    std::vector<std::string> invalid{"", base.substr(1), base + "0"};
    for (const auto& [position, character] :
         std::vector<std::pair<std::size_t, char>>{{14U, '0'}, {14U, '9'},
             {19U, '7'}, {19U, 'c'}, {0U, 'A'}, {0U, 'g'}, {8U, '_'}}) {
        auto identifier = base;
        identifier[position] = character;
        invalid.push_back(std::move(identifier));
    }
    for (const auto& identifier : invalid)
        expect(!isCanonicalLinuxProfileIdentifier(identifier),
            "malformed semantic identifier accepted");
}

LocalAgentWireRequest semanticIdentifierWireRoundTrip(LocalAgentWireRequest request)
{
    LocalAgentWireBytes frame;
    if (request.command == LocalAgentCommand::StageProfile)
        frame = encodeStageProfileRequest(request.context, *request.stageProfile);
    else if (request.command == LocalAgentCommand::ConnectSession)
        frame = encodeConnectSessionRequest(request.context, *request.sessionSelection);
    else if (request.command == LocalAgentCommand::DisconnectSession)
        frame = encodeDisconnectSessionRequest(request.context);
    else throw std::runtime_error("unexpected semantic identifier fixture command");
    auto decoded = decodeLocalAgentRequest(frame);
    expect(decoded.decoded(), "semantic identifier fixture failed actual wire decoder");
    return std::move(*decoded.value);
}

void semanticUuidV5ProfileConnectsWithoutWeakeningAuthority()
{
    // Independently change each semantic slot, then all three together. Actual
    // request and operation IDs remain random-request-shaped UUIDv4 values.
    for (const unsigned mask : {1U, 2U, 4U, 7U}) {
        BackendFixture fixture;
        auto backend = fixture.backend();
        auto stage = stageWireRequest(fixture.identity->identity);
        auto& profile = *stage.stageProfile;
        if (mask & 1U) profile.profileId[14] = '5';
        if (mask & 2U) profile.deviceId[14] = '5';
        if (mask & 4U) profile.candidates.front().id[14] = '5';
        for (auto& value : profile.candidates) {
            auto plaintext = wireGuardPlaintext();
            auto sealed = sealCredentialEnvelope(fixture.identity->identity,
                credentialEnvelopeContext(profile, value), plaintext);
            expect(sealed.sealed(), "semantic fixture context reseal failed");
            value.encryptedConfiguration = std::move(*sealed.ciphertext);
        }
        const LocalAgentSessionSelection selected{profile.profileId, profile.deviceId,
            profile.manifestVersion, profile.candidates.front().id};
        stage.context.idempotencyKey = stageProfileIdempotencyKey(profile);
        const auto stageId = stage.context.requestId;
        expect(backend->handle(Sender, semanticIdentifierWireRoundTrip(std::move(stage))).error ==
                LocalAgentError::None && backend->acknowledge(Sender, stageId),
            "encrypted semantic UUID profile failed stage/acknowledge");
        const auto requestFor = [&] {
            auto request = connectWireRequest();
            request.sessionSelection = selected;
            return request;
        };
        auto wrongKey = requestFor();
        wrongKey.context.idempotencyKey = "connect-session:55555555-5555-5555-8555-555555555555";
        expect(backend->handle(Sender, semanticIdentifierWireRoundTrip(std::move(wrongKey))).error ==
                LocalAgentError::InvalidRequest && fixture.adapter->createCount == 0U,
            "semantic UUID support weakened UUIDv4 operation-key check");
        auto wrongRequest = requestFor();
        wrongRequest.context.requestId[14] = '5';
        expect(!decodeLocalAgentRequest(encodeConnectSessionRequest(
                wrongRequest.context, *wrongRequest.sessionSelection)).decoded(),
            "wire admitted UUIDv5 request identifier");
        for (const unsigned mismatch : {0U, 1U, 2U, 3U}) {
            auto request = requestFor();
            if (mismatch == 0U) request.sessionSelection->candidateId = "cccccccc-cccc-5ccc-8ccc-cccccccccccc";
            if (mismatch == 1U) ++request.sessionSelection->manifestVersion;
            if (mismatch == 2U) request.sessionSelection->profileId = "cccccccc-cccc-5ccc-8ccc-cccccccccccc";
            if (mismatch == 3U) request.sessionSelection->deviceId = "cccccccc-cccc-5ccc-8ccc-cccccccccccc";
            const auto refused = backend->handle(Sender, semanticIdentifierWireRoundTrip(std::move(request)));
            expect(refused.error == LocalAgentError::None && refused.session &&
                    refused.session->sessionError == LocalAgentSessionError::CandidateUnavailable &&
                    fixture.adapter->createCount == 0U,
                "semantic UUID support bypassed exact staged authority");
        }
        auto request = requestFor();
        const auto connectId = request.context.requestId;
        const auto connected = backend->handle(Sender, semanticIdentifierWireRoundTrip(std::move(request)));
        expect(connected.error == LocalAgentError::None && connected.session && connected.session->succeeded() &&
                connected.session->selection == selected && fixture.adapter->plaintextObserved &&
                fixture.adapter->createCount == 1U && backend->acknowledge(Sender, connectId),
            "actual encrypted UUIDv5 selection did not connect and acknowledge");
        const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
        expect(status.session && status.session->state == LocalAgentConnectionState::Connected &&
                status.session->selection == selected, "UUIDv5 active authority changed after acknowledgement");
        auto stop = disconnectWireRequest();
        const auto stopId = stop.context.requestId;
        const auto stopped = backend->handle(Sender, semanticIdentifierWireRoundTrip(std::move(stop)));
        expect(stopped.session && stopped.session->succeeded() &&
                stopped.session->state == LocalAgentConnectionState::Disconnected &&
                fixture.adapter->destroyCount == 1U && !fixture.adapter->active &&
                backend->acknowledge(Sender, stopId),
            "UUIDv5 session Stop did not clean actual adapter");
        const auto afterStop = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
        expect(afterStop.session && afterStop.session->state == LocalAgentConnectionState::Disconnected,
            "UUIDv5 Stop acknowledgement republished an active session");
    }
}

void stageValidProfile(BackendFixture& fixture, LinuxVpnAgentBackend& backend)
{
    auto request = stageWireRequest(fixture.identity->identity, validity());
    const auto id = request.context.requestId;
    expect(backend.handle(Sender, std::move(request)).error == LocalAgentError::None &&
               backend.acknowledge(Sender, id), "deadline fixture stage failed");
}

struct ActiveReplayFixture {
    BackendFixture fixture;
    std::unique_ptr<LinuxVpnAgentBackend> backend{fixture.backend()};
    LocalAgentWireBytes payload;
    VpnInstanceDescriptor held;

    ActiveReplayFixture()
    {
        auto stage = stageWireRequest(fixture.identity->identity, validity());
        payload = encodeStageProfilePayload(*stage.stageProfile);
        const auto stageId = stage.context.requestId;
        expect(backend->handle(Sender, std::move(stage)).error == LocalAgentError::None &&
                   backend->acknowledge(Sender, stageId), "active replay fixture stage failed");
        auto connect = connectWireRequest();
        const auto connectId = connect.context.requestId;
        const auto connected = backend->handle(Sender, std::move(connect));
        expect(connected.session && connected.session->succeeded() &&
                   backend->acknowledge(Sender, connectId), "active replay fixture connect failed");
        held = *fixture.adapter->active;
    }

    LocalAgentWireRequest replay() const
    {
        auto decoded = decodeStageProfilePayload(payload);
        expect(decoded.decoded(), "active replay canonical payload decode failed");
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::StageProfile;
        request.context.requestId = "99999999-9999-4999-8999-999999999999";
        request.context.deadlineUnixMilliseconds = 2000;
        request.context.idempotencyKey = stageProfileIdempotencyKey(*decoded.value);
        request.stageProfile = std::move(decoded.value);
        return request;
    }

    void expectHeld(const bool routeAvailable = true)
    {
        const auto status = backend->handle(":1.92", commandRequest(LocalAgentCommand::SessionStatus));
        const auto health = backend->handle(":1.92", commandRequest(LocalAgentCommand::SessionHealth));
        const auto route = backend->handle(":1.92", commandRequest(LocalAgentCommand::GetTunnelRoute));
        expect(fixture.adapter->active == held && fixture.adapter->createCount == 1U &&
                   fixture.adapter->destroyCount == 0U && fixture.adapter->releaseCount == 0U &&
                   status.session && status.session->succeeded() && status.session->selection == selection() &&
                   health.health && health.health->snapshot && health.health->snapshot->engineHealthy &&
                   health.health->snapshot->nativeAuthenticated &&
                   (routeAvailable ? route.tunnelRoute && route.tunnelRoute->selection == selection() &&
                       route.tunnelRoute->interfaceId == held.interfaceLuid : !route.tunnelRoute),
               "active replay changed the held instance, health, route or cleanup authority");
    }
};

void exactActiveReplayPreservesAcknowledgementAndInstance()
{
    ActiveReplayFixture f;
    f.expectHeld();
    auto request = f.replay();
    const auto id = request.context.requestId;
    expect(f.backend->handle(":1.91", std::move(request)).error == LocalAgentError::None,
           "new GUI sender could not stage the exact active profile");
    f.expectHeld(false); // Pending authority still blocks publishing a route.
    expect(f.backend->handle(":1.91", f.replay()).error == LocalAgentError::Rejected &&
               f.backend->handle(":1.93", f.replay()).error == LocalAgentError::Rejected &&
               f.backend->handle(Sender, disconnectWireRequest()).error == LocalAgentError::Rejected &&
               !f.backend->acknowledge(":1.91", "88888888-8888-4888-8888-888888888888"),
           "active replay bypassed pending-operation or request-specific ACK guards");
    f.backend->abandon(":1.91", "88888888-8888-4888-8888-888888888888");
    f.expectHeld(false);
    expect(f.backend->acknowledge(":1.91", id), "exact active replay ACK failed");
    f.expectHeld();

    // A route read holds an active-generation snapshot across native I/O.
    // Exact replay/ACK must not turn that same instance into a new generation.
    bool replayedDuringRead = false;
    f.fixture.tunnelRouteApi->afterObserve = [&] {
        auto replay = f.replay();
        const auto replayId = replay.context.requestId;
        replayedDuringRead = f.backend->handle(":1.91", std::move(replay)).error == LocalAgentError::None &&
            f.backend->acknowledge(":1.91", replayId);
    };
    const auto retainedRoute = f.backend->handle(":1.92", commandRequest(LocalAgentCommand::GetTunnelRoute));
    f.fixture.tunnelRouteApi->afterObserve = {};
    expect(replayedDuringRead && retainedRoute.tunnelRoute && retainedRoute.tunnelRoute->selection == selection(),
           "exact replay replaced the active generation during a route observation");
    f.expectHeld();

    expect(f.backend->handle(":1.91", f.replay()).error == LocalAgentError::None,
           "abandon replay setup failed");
    expect(f.backend->handle(Sender, disconnectWireRequest()).error == LocalAgentError::Rejected,
           "pending active replay bypassed the existing Stop barrier");
    f.backend->abandon(":1.91", id);
    f.expectHeld();
    const auto stopped = f.backend->handle(Sender, disconnectWireRequest());
    expect(stopped.session && stopped.session->succeeded() && !f.fixture.adapter->active &&
               f.fixture.adapter->destroyCount == 1U,
           "abandoned active replay lost the original Stop authority");
}

void activeReplayRejectsEveryChangedAuthority()
{
    ActiveReplayFixture f;
    const std::vector<std::pair<std::string, std::function<void(StageProfileRequest&)>>> mutations{
        {"protocol version", [](auto& s) { ++s.protocolVersion; }},
        {"profile identity", [](auto& s) { s.profileId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"; }},
        {"device identity", [](auto& s) { s.deviceId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"; }},
        {"manifest version", [](auto& s) { ++s.manifestVersion; }},
        {"exit policy", [](auto& s) { s.expectedExitRegion = "fr"; }},
        {"connect deadline", [](auto& s) { ++s.connectGraceSeconds; }},
        {"validity epoch", [](auto& s) { ++s.validity->epoch; }},
        {"validity deadline", [](auto& s) { ++s.validity->continueExistingUntilUnixSeconds; }},
        {"candidate priority", [](auto& s) { ++s.candidates.front().priority; }},
        {"candidate order", [](auto& s) { std::swap(s.candidates.front(), s.candidates.back()); }},
        {"candidate omission", [](auto& s) { s.candidates.pop_back(); }},
        {"candidate probe policy", [](auto& s) { s.candidates.front().probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly; }},
        {"valid operator hint", [](auto& s) { s.operatorEgressProbe = OperatorEgressProbe{.origin = "https://probe.example.com"}; }},
        {"missing incoming digest", [](auto& s) {
            s.operatorEgressProbe = OperatorEgressProbe{.origin = "http://invalid.example.com"};
            expect(!stageProfilePayloadDigest(s), "invalid hint fixture unexpectedly had a canonical digest");
        }},
        {"different valid encrypted bytes", [&](auto& s) {
            auto plaintext = wireGuardPlaintext();
            auto sealed = sealCredentialEnvelope(f.fixture.identity->identity,
                credentialEnvelopeContext(s, s.candidates.front()), plaintext);
            expect(sealed.sealed(), "active replay envelope mutation could not be sealed");
            s.candidates.front().encryptedConfiguration = std::move(*sealed.ciphertext);
        }},
    };
    for (const auto& [name, mutate] : mutations) {
        auto request = f.replay();
        mutate(*request.stageProfile);
        request.context.idempotencyKey = stageProfileIdempotencyKey(*request.stageProfile);
        expect(f.backend->handle(":1.91", std::move(request)).error == LocalAgentError::Rejected,
               "active replay accepted changed " + name);
        f.expectHeld();
    }
    auto missing = f.replay();
    missing.stageProfile.reset();
    expect(f.backend->handle(":1.91", std::move(missing)).error == LocalAgentError::Rejected,
           "active replay accepted a missing profile");
    auto wrongKey = f.replay();
    wrongKey.context.idempotencyKey = "stage-profile:wrong";
    expect(f.backend->handle(":1.91", std::move(wrongKey)).error == LocalAgentError::Rejected,
           "active replay accepted a wrong idempotency key");
    f.expectHeld();
    f.fixture.adapter->destroyFails = true;
    static_cast<void>(f.backend->handle(Sender, disconnectWireRequest()));
    expect(f.backend->handle(":1.91", f.replay()).error == LocalAgentError::Rejected &&
               f.fixture.adapter->active == f.held,
           "active replay bypassed failed-cleanup recovery refusal");
    f.fixture.adapter->destroyFails = false;
}

void activeReplayRetainsOriginalLeaseAndFailedAckBarrier()
{
    ActiveReplayFixture f;
    f.fixture.clock->set(1000U, 50000U);
    auto request = f.replay();
    const auto id = request.context.requestId;
    expect(f.backend->handle(":1.91", std::move(request)).error == LocalAgentError::None &&
               f.backend->acknowledge(":1.91", id), "valid elapsed active replay failed");
    f.expectHeld();
    expect(f.backend->handle(":1.91", f.replay()).error == LocalAgentError::None,
           "expiring replay setup failed");
    f.fixture.clock->set(1000U, 100000U);
    expect(!f.backend->acknowledge(":1.91", id),
           "active replay ACK ignored the original new-connection deadline");
    f.backend->abandon(":1.91", id);
    f.expectHeld(); // Continuation is still valid, independently of new admission.
    expect(f.backend->handle(":1.91", f.replay()).error == LocalAgentError::ProfileExpired,
           "active replay renewed the original elapsed admission deadline");
    f.expectHeld();
    f.fixture.clock->set(1000U, 200000U);
    awaitCleanup(f.fixture.adapter->destroyCount);
    expect(!f.fixture.adapter->active && f.fixture.adapter->destroyCount == 1U,
           "active replay renewed the original continuation deadline");

    ActiveReplayFixture rollback;
    expect(rollback.backend->handle(":1.91", rollback.replay()).error == LocalAgentError::None,
           "clock rollback replay setup failed");
    rollback.fixture.clock->set(990U, 10000U);
    expect(!rollback.backend->acknowledge(":1.91", id),
           "active replay ACK bypassed clock rollback refusal");
    awaitCleanup(rollback.fixture.adapter->destroyCount);
    rollback.backend->abandon(":1.91", id);
    expect(rollback.backend->handle(":1.91", rollback.replay()).error == LocalAgentError::ClockUntrusted,
           "active replay erased a durable clock refusal");
}

void validityRejectsEarlyExpiredAndTamperedStage()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    auto future = validity();
    future.notBeforeUnixSeconds = 1001U;
    future.refreshAfterUnixSeconds = 1002U;
    expect(backend->handle(Sender, stageWireRequest(fixture.identity->identity, future))
               .error == LocalAgentError::ProfileNotYetValid,
           "not-before stage reached adapter");
    fixture.clock->set(1100U, 201000U);
    expect(backend->handle(Sender, stageWireRequest(fixture.identity->identity, validity()))
               .error == LocalAgentError::ProfileExpired,
           "expired stage was accepted");
    fixture.clock->set(1000U, 0U);
    auto tampered = stageWireRequest(fixture.identity->identity, validity());
    ++tampered.stageProfile->validity->offlineUsableUntilUnixSeconds;
    expect(backend->handle(Sender, std::move(tampered)).error == LocalAgentError::Rejected &&
               fixture.adapter->createCount == 0U,
           "unauthenticated deadline reached adapter");
}

void validityGuardsStageAndConnectAcknowledgements()
{
    BackendFixture stageFixture;
    auto stageBackend = stageFixture.backend();
    auto stage = stageWireRequest(stageFixture.identity->identity, validity());
    const auto stageId = stage.context.requestId;
    expect(stageBackend->handle(Sender, std::move(stage)).error == LocalAgentError::None,
           "pending stage setup failed");
    stageFixture.clock->set(1100U, 100000U);
    expect(!stageBackend->acknowledge(Sender, stageId),
           "expired pending stage acknowledged");

    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    const auto request = connectWireRequest();
    const auto connected = backend->handle(Sender, connectWireRequest());
    expect(connected.session && connected.session->succeeded(), "pending connect setup failed");
    fixture.clock->set(1100U, 100000U);
    expect(!backend->acknowledge(Sender, request.context.requestId) &&
               fixture.adapter->destroyCount == 1U,
           "expired pending connect acknowledged or leaked");
}

void validityRejectsNewAndSlowConnections()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    fixture.clock->set(1100U, 100000U);
    const auto denied = backend->handle(Sender, connectWireRequest());
    expect(denied.session && denied.session->sessionError == LocalAgentSessionError::ProfileExpired &&
               fixture.adapter->createCount == 0U, "expired connect created adapter");

    BackendFixture slow;
    auto slowBackend = slow.backend();
    stageValidProfile(slow, *slowBackend);
    slow.adapter->afterCreate = [&] { slow.clock->set(1100U, 100000U); };
    const auto result = slowBackend->handle(Sender, connectWireRequest());
    expect(result.session && result.session->sessionError == LocalAgentSessionError::ProfileExpired &&
               slow.adapter->destroyCount == 1U && !slow.adapter->active,
           "slow adapter crossed deadline without cleanup");
}

void watchdogExpiresActiveAndPendingWithoutIpc()
{
    BackendFixture active;
    auto backend = active.backend();
    stageValidProfile(active, *backend);
    auto request = connectWireRequest();
    const auto id = request.context.requestId;
    expect(backend->handle(Sender, std::move(request)).session->succeeded() &&
               backend->acknowledge(Sender, id), "watchdog active setup failed");
    active.clock->set(1100U, 100000U);
    const auto replay = backend->handle(Sender, connectWireRequest());
    expect(replay.session->sessionError == LocalAgentSessionError::ProfileExpired &&
               active.adapter->destroyCount == 0U,
           "replay bypassed offline deadline or destroyed permitted continuation");
    active.clock->set(1200U, 200000U);
    awaitCleanup(active.adapter->destroyCount);
    const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
    expect(status.session->sessionError == LocalAgentSessionError::ProfileExpired,
           "expiry reason missing after watchdog cleanup");

    BackendFixture pending;
    auto pendingBackend = pending.backend();
    stageValidProfile(pending, *pendingBackend);
    expect(pendingBackend->handle(Sender, connectWireRequest()).session->succeeded(),
           "pending watchdog setup failed");
    pending.clock->set(1100U, 100000U);
    awaitCleanup(pending.adapter->destroyCount);
    expect(!pendingBackend->acknowledge(Sender, id),
           "watchdog-expired pending connect acknowledged");
}

void clockRollbackAndEpochDowngradeFailClosed()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    auto lower = validity();
    lower.epoch = 3U;
    expect(backend->handle(Sender, stageWireRequest(fixture.identity->identity, lower, 43U))
               .error == LocalAgentError::Rejected,
           "higher-version epoch rollback accepted");
    expect(backend->handle(Sender, stageWireRequest(fixture.identity->identity, std::nullopt, 43U))
               .error == LocalAgentError::Rejected,
           "legacy downgrade accepted");
    auto request = connectWireRequest();
    const auto id = request.context.requestId;
    expect(backend->handle(Sender, std::move(request)).session->succeeded() &&
               backend->acknowledge(Sender, id), "rollback setup failed");
    fixture.clock->set(990U, 10000U);
    awaitCleanup(fixture.adapter->destroyCount);
    const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
    expect(status.session->sessionError == LocalAgentSessionError::ClockUntrusted,
           "rollback did not report untrusted clock");
}

void exactStageReplayDoesNotRestartElapsedLease()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    auto first = stageWireRequest(fixture.identity->identity, validity());
    const auto payload = encodeStageProfilePayload(*first.stageProfile);
    const auto context = first.context;
    const auto replay = [&] {
        auto decoded = decodeStageProfilePayload(payload);
        expect(decoded.decoded(), "replay fixture failed to decode");
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::StageProfile;
        request.context = context;
        request.stageProfile = std::move(decoded.value);
        return request;
    };
    expect(backend->handle(Sender, std::move(first)).error == LocalAgentError::None &&
               backend->acknowledge(Sender, context.requestId), "initial replay stage failed");
    fixture.clock->set(1000U, 50000U);
    expect(backend->handle(Sender, replay()).error == LocalAgentError::None &&
               backend->acknowledge(Sender, context.requestId), "valid replay rejected");
    fixture.clock->set(1000U, 100000U);
    expect(backend->handle(Sender, replay()).error == LocalAgentError::ProfileExpired,
           "stage replay restarted elapsed lease with a frozen wall clock");
}

void protectionReleaseRequiresExplicitIdleCommand()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    const auto release = [] {
        auto request = commandRequest(LocalAgentCommand::ReleaseProtection);
        request.context.idempotencyKey =
            "release-protection:99999999-9999-4999-8999-999999999999";
        return request;
    };
    auto connect = connectWireRequest();
    const auto id = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded(),
           "release fixture connect failed");
    expect(backend->handle(":1.91", release()).error == LocalAgentError::Rejected &&
               fixture.adapter->releaseCount == 0U,
           "pending adapter released protection");
    expect(backend->acknowledge(Sender, id), "release connect acknowledgement failed");
    const auto activeRelease = backend->handle(Sender, release());
    const auto decodedRelease = decodeLocalAgentResponse(encodeLocalAgentResponse(activeRelease));
    expect(decodedRelease.decoded() && decodedRelease.value->error == LocalAgentError::Rejected &&
               !decodedRelease.value->session &&
               backend->acknowledge(Sender, activeRelease.requestId) &&
               backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus))
                       .session->selection == selection(),
           "active release rejection corrupted wire receipt or active selection binding");
    expect(backend->handle(Sender, disconnectWireRequest()).session->succeeded() &&
               fixture.adapter->releaseCount == 0U,
           "ordinary disconnect released protection");
    expect(backend->handle(Sender, release()).session->succeeded() &&
               fixture.adapter->releaseCount == 1U,
           "explicit idle release did not reach adapter");
    const auto shutdownStarted = std::chrono::steady_clock::now();
    expect(backend->shutdown() && backend->shutdown() &&
               backend->handle(Sender, connectWireRequest()).error == LocalAgentError::Unavailable,
           "stopped watchdog backend accepted a new connection");
    expect(std::chrono::steady_clock::now() - shutdownStarted < std::chrono::seconds(2),
           "portable watchdog shutdown did not wake and join promptly");
}

void unsupportedLanCommandsPreservePrimarySession()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    const auto rejectLanCommands = [&] {
        for (const auto command : {
                 LocalAgentCommand::ConnectOpenVpnLan,
                 LocalAgentCommand::DisconnectOpenVpnLan,
                 LocalAgentCommand::OpenVpnLanStatus,
                 LocalAgentCommand::ReleaseOpenVpnLanProtection}) {
            const auto response = backend->handle(Sender, commandRequest(command));
            const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
            expect(decoded.decoded() &&
                       decoded.value->error == LocalAgentError::CapabilityUnavailable &&
                       !decoded.value->session && !decoded.value->health &&
                       !decoded.value->tunnelRoute && !decoded.value->openVpnLanStatus &&
                       backend->acknowledge(Sender, response.requestId),
                   "unsupported LAN command did not return an acknowledgeable capability refusal");
        }
    };
    rejectLanCommands();
    expect(fixture.adapter->createCount == 0U && fixture.adapter->destroyCount == 0U &&
               fixture.adapter->releaseCount == 0U,
           "unsupported idle LAN command mutated the primary runtime");
    stageValidProfile(fixture, *backend);
    auto connect = connectWireRequest();
    const auto requestId = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
               backend->acknowledge(Sender, requestId),
           "primary connection failed after unsupported LAN commands");
    rejectLanCommands();
    const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
    expect(status.session && status.session->succeeded() &&
               status.session->state == LocalAgentConnectionState::Connected &&
               status.session->selection == selection() &&
               fixture.adapter->createCount == 1U && fixture.adapter->destroyCount == 0U &&
               fixture.adapter->releaseCount == 0U,
           "unsupported LAN command changed the active primary binding or protection");
}

void durableReplayAndClockTombstonesSurviveDaemonRestart()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    auto first = stageWireRequest(fixture.identity->identity, validity());
    const auto payload = encodeStageProfilePayload(*first.stageProfile);
    const auto context = first.context;
    const auto replay = [&] {
        auto decoded = decodeStageProfilePayload(payload);
        expect(decoded.decoded(), "restart payload decode failed");
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::StageProfile;
        request.context = context;
        request.stageProfile = std::move(decoded.value);
        return request;
    };
    expect(backend->handle(Sender, std::move(first)).error == LocalAgentError::None &&
               backend->acknowledge(Sender, context.requestId), "restart fixture stage failed");
    fixture.clock->set(1000U, 50000U);
    backend.reset();
    backend = fixture.backend();
    expect(backend->handle(Sender, replay()).error == LocalAgentError::None &&
               backend->acknowledge(Sender, context.requestId),
           "same-boot valid durable replay failed");
    fixture.clock->set(1000U, 100000U);
    backend.reset();
    backend = fixture.backend();
    expect(backend->handle(Sender, replay()).error == LocalAgentError::ProfileExpired,
           "daemon restart restarted elapsed validity");
    backend.reset();
    fixture.clock->set(1000U, 1000U);
    backend = fixture.backend();
    expect(backend->handle(Sender, replay()).error == LocalAgentError::ClockUntrusted,
           "elapsed rollback erased durable expiry tombstone");

    BackendFixture forward;
    auto forwardBackend = forward.backend();
    stageValidProfile(forward, *forwardBackend);
    forward.clock->set(1090U, 1000U);
    static_cast<void>(forwardBackend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus)));
    forwardBackend.reset();
    forward.clock->set(1001U, 2000U);
    forwardBackend = forward.backend();
    auto sameVersion = stageWireRequest(forward.identity->identity, validity());
    // The producer cannot alter the same version to evade the stored clock floor.
    expect(forwardBackend->handle(Sender, std::move(sameVersion)).error == LocalAgentError::Rejected &&
               forward.validityStore->records.front().failure == LocalAgentSessionError::ClockUntrusted,
           "nonterminal wall-forward checkpoint was forgotten across restart");
}

void durableCrossBootAndSaveFailuresRequireFreshIssuance()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    backend.reset();
    fixture.clock->reboot();
    backend = fixture.backend();
    expect(fixture.validityStore->records.front().failure == LocalAgentSessionError::ClockUntrusted,
           "cross-boot cached lease was resurrected");
    auto higher = validity();
    higher.epoch = 5U;
    higher.bootSessionId = std::string(64U, 'b');
    auto fresh = stageWireRequest(fixture.identity->identity, higher, 43U);
    const auto id = fresh.context.requestId;
    expect(backend->handle(Sender, std::move(fresh)).error == LocalAgentError::None &&
               backend->acknowledge(Sender, id),
           "fresh authenticated higher version did not recover cross-boot gate");
    backend.reset();

    BackendFixture failing;
    auto failingBackend = failing.backend();
    failing.validityStore->failSave = true;
    expect(failingBackend->handle(Sender, stageWireRequest(failing.identity->identity, validity()))
               .error == LocalAgentError::Unavailable && failing.adapter->createCount == 0U,
           "schema2 published without durable version/clock acceptance");
}

void abandonedHigherEpochCannotReconnectPreviousStage()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    auto higher = validity();
    ++higher.epoch;
    auto request = stageWireRequest(fixture.identity->identity, higher, 43U);
    const auto id = request.context.requestId;
    expect(backend->handle(Sender, std::move(request)).error == LocalAgentError::None,
           "higher epoch handoff failed");
    backend->abandon(Sender, id);
    const auto oldConnect = backend->handle(Sender, connectWireRequest());
    expect(oldConnect.session &&
               oldConnect.session->sessionError == LocalAgentSessionError::CandidateUnavailable &&
               fixture.adapter->createCount == 0U,
           "abandoned higher epoch resurrected previous staged connection");
}

void transientClockFailurePropagatesAndCannotBeResetByCachedRenewal()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    auto connect = connectWireRequest();
    const auto requestId = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
               backend->acknowledge(Sender, requestId), "transient clock setup failed");
    fixture.clock->failNextSample();
    const auto status = backend->handle(Sender,
        commandRequest(LocalAgentCommand::SessionStatus));
    expect(status.session && status.session->sessionError == LocalAgentSessionError::ClockUntrusted &&
               !fixture.adapter->active && fixture.adapter->destroyCount == 1U &&
               fixture.validityStore->records.front().failure == LocalAgentSessionError::ClockUntrusted,
           "manager-only transient clock failure did not revoke copied active lease");
    backend.reset();
    backend = fixture.backend();
    auto cachedRenewal = validity();
    ++cachedRenewal.epoch;
    expect(backend->handle(Sender,
               stageWireRequest(fixture.identity->identity, cachedRenewal, 43U)).error ==
               LocalAgentError::ClockUntrusted,
           "cached higher version erased durable same-boot clock failure");
}

void authenticatedCapabilitiesBindCurrentElapsedIssuance()
{
    BackendFixture fixture;
    auto authenticatedClock = std::make_shared<AuthenticatedProfileValidityClock>(
        fixture.clock, *fixture.identity);
    auto registry = std::make_shared<VpnAdapterRegistry>(
        std::vector<VpnAdapterRegistration>{{ProtocolEngineKind::WireGuard, fixture.adapter}});
    LinuxVpnAgentBackend backend(fixture.identity, registry, authenticatedClock,
        fixture.validityStore);
    const auto first = backend.handle(Sender, commandRequest(LocalAgentCommand::Capabilities));
    expect(first.capabilities && first.capabilities->profileBootId &&
               *first.capabilities->profileBootId != std::string(64U, 'a') &&
               first.capabilities->profileBootElapsedMilliseconds == 0U,
           "capabilities exposed raw boot identity instead of privileged issuance proof");
    fixture.clock->set(1001U, 1000U);
    const auto second = backend.handle(Sender, commandRequest(LocalAgentCommand::Capabilities));
    expect(second.capabilities && second.capabilities->profileBootElapsedMilliseconds == 1000U &&
               second.capabilities->profileBootId != first.capabilities->profileBootId,
           "capabilities reused a stale elapsed sample or proof");
    expect(backend.handle(Sender, stageWireRequest(fixture.identity->identity, validity())).error ==
               LocalAgentError::ClockUntrusted,
           "raw boot identifier authorized signed profile issuance");
    auto valid = validity();
    valid.bootSessionId = *second.capabilities->profileBootId;
    valid.bootElapsedMilliseconds = *second.capabilities->profileBootElapsedMilliseconds;
    auto stage = stageWireRequest(fixture.identity->identity, valid);
    const auto requestId = stage.context.requestId;
    expect(backend.handle(Sender, std::move(stage)).error == LocalAgentError::None &&
               backend.acknowledge(Sender, requestId),
           "agent-minted current elapsed issuance proof was rejected");
}

void tunnelRouteRequiresExactActiveBindingAndContinuation()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    const auto routeRequest = [] { return commandRequest(LocalAgentCommand::GetTunnelRoute); };
    expect(backend->handle(Sender, routeRequest()).error == LocalAgentError::Unavailable &&
               fixture.tunnelRouteApi->calls == 0U, "disconnected route lookup reached native inspection");
    stageValidProfile(fixture, *backend);
    auto connect = connectWireRequest();
    const auto connectId = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded(), "route connect failed");
    expect(backend->handle(":1.91", routeRequest()).error == LocalAgentError::Unavailable &&
               fixture.tunnelRouteApi->calls == 0U, "pending instance published tunnel route");
    expect(backend->acknowledge(Sender, connectId), "route connect acknowledgement failed");
    bool rebound = false;
    fixture.tunnelRouteApi->afterObserve = [&] {
        const auto disconnected = backend->handle(Sender, disconnectWireRequest());
        auto reconnect = connectWireRequest();
        const auto reconnectId = reconnect.context.requestId;
        const auto connected = backend->handle(Sender, std::move(reconnect));
        rebound = disconnected.session && disconnected.session->succeeded() && connected.session &&
            connected.session->succeeded() && backend->acknowledge(Sender, reconnectId);
    };
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute && rebound,
           "same selection and reused handle hid a reconnect during route inspection");
    fixture.tunnelRouteApi->afterObserve = {};
    fixture.clock->set(1100U, 100000U); // Refresh must work after offline-connect expiry.
    const auto response = backend->handle(Sender, routeRequest());
    const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(decoded.decoded() && decoded.value->tunnelRoute &&
               decoded.value->tunnelRoute->selection == selection() &&
               decoded.value->tunnelRoute->interfaceId == 42U &&
               decoded.value->tunnelRoute->dnsServers == std::vector<std::string>{"1.1.1.1"},
           "healthy continuation did not publish exact numeric tunnel route");
    fixture.tunnelRouteApi->snapshot->dnsServers.clear();
    expect(backend->handle(Sender, routeRequest()).error == LocalAgentError::Unavailable,
           "missing per-link DNS produced a route");
    fixture.tunnelRouteApi->snapshot->dnsServers = {"1.1.1.1"};
    fixture.tunnelRouteApi->snapshot->interfaceId = 43U;
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute,
           "different native link was substituted for active ifindex");
    fixture.tunnelRouteApi->snapshot->interfaceId = 42U;
    fixture.tunnelRouteApi->snapshot->sourceAddresses = {"resolver.example"};
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute, "hostname escaped numeric route contract");
    fixture.tunnelRouteApi->snapshot->sourceAddresses = {"10.66.0.2"};
    const auto before = fixture.tunnelRouteApi->calls;
    fixture.adapter->active->candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute && fixture.tunnelRouteApi->calls == before,
           "changed adapter candidate binding reached native route lookup");
    fixture.adapter->active->candidateId = CandidateId;
    fixture.adapter->healthy = false;
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute && fixture.tunnelRouteApi->calls == before,
           "unhealthy adapter published a route");
    fixture.adapter->healthy = true;
    bool watchdogRevokedDuringRead = false;
    const auto destroyedBefore = fixture.adapter->destroyCount.load();
    fixture.tunnelRouteApi->afterObserve = [&] {
        fixture.clock->set(1200U, 200000U);
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (fixture.adapter->destroyCount.load() == destroyedBefore &&
               std::chrono::steady_clock::now() < until) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        watchdogRevokedDuringRead = fixture.adapter->destroyCount.load() > destroyedBefore;
    };
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute && !fixture.adapter->active &&
               watchdogRevokedDuringRead,
           "slow native route lookup blocked independent continuation expiry watchdog");
}

void blockedHealthDoesNotDelayDeadlineRevocation()
{
    for (const auto command : {LocalAgentCommand::GetTunnelRoute, LocalAgentCommand::SessionHealth}) {
        BackendFixture fixture;
        auto backend = fixture.backend();
        stageValidProfile(fixture, *backend);
        auto connect = connectWireRequest();
        const auto id = connect.context.requestId;
        expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
                   backend->acknowledge(Sender, id), "blocked health backend setup failed");
        bool revokedDuringHealth = false;
        fixture.adapter->afterHealth = [&] {
            fixture.clock->set(1200U, 200000U);
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (fixture.adapter->destroyCount.load() == 0U && std::chrono::steady_clock::now() < until) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            revokedDuringHealth = fixture.adapter->destroyCount.load() > 0U;
        };
        const auto response = backend->handle(Sender, commandRequest(command));
        expect(revokedDuringHealth && !response.tunnelRoute &&
                   (!response.health || !response.health->snapshot) && !fixture.adapter->active,
               "blocked health inspection delayed expiry or published a stale binding");
    }
}

void diagnosticsCaptureIndependentExpiryWithoutProfileData()
{
    namespace diagnostics = devour::diagnostics;
    const auto root = std::filesystem::temp_directory_path() /
        ("devour-linux-deadline-diagnostics-" + std::to_string(
            std::chrono::steady_clock::now().time_since_epoch().count()));
    expect(std::filesystem::create_directory(root), "diagnostic temporary root already exists");
    struct Cleanup {
        std::filesystem::path root;
        ~Cleanup()
        {
            diagnostics::stop();
            std::error_code ignored;
            std::filesystem::remove_all(root, ignored);
        }
    } cleanup{root};
#ifndef _WIN32
    std::filesystem::permissions(root, std::filesystem::perms::owner_all,
        std::filesystem::perm_options::replace);
#endif
    expect(diagnostics::start({.directory = root / "diagnostics", .role = diagnostics::Role::Agent}),
           "private diagnostic sink did not start");
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    auto connect = connectWireRequest();
    const auto id = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
               backend->acknowledge(Sender, id), "diagnostic expiry setup failed");
    for (int poll = 0; poll < 16; ++poll) {
        expect(backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus)).session->succeeded(),
               "healthy diagnostic poll failed");
        expect(backend->handle(Sender, commandRequest(LocalAgentCommand::SessionHealth)).health->snapshot.has_value(),
               "healthy diagnostic health poll failed");
    }
    fixture.clock->set(1200U, 200000U);
    awaitCleanup(fixture.adapter->destroyCount);
    // No GUI or IPC request has been issued since the clock advance. Stop only
    // after the independent watchdog has revoked the adapter, then drain logs.
    expect(backend->shutdown(), "diagnostic expiry shutdown failed");
    backend.reset();
    diagnostics::stop();
    std::ifstream stream(root / "diagnostics" / "diagnostic-current.jsonl");
    expect(stream.good(), "agent diagnostic file missing");
    std::size_t deadlines = 0U;
    std::size_t staged = 0U;
    std::size_t cleanups = 0U;
    std::size_t successfulPolls = 0U;
    for (std::string line; std::getline(stream, line);) {
        expect(line.find(ProfileId) == std::string::npos && line.find(DeviceId) == std::string::npos &&
                   line.find(CandidateId) == std::string::npos && line.find(Sender) == std::string::npos &&
                   line.find("198.51.100.9") == std::string::npos && line.find("10.66.0.2") == std::string::npos &&
                   line.find("x25519-") == std::string::npos,
               "profile or endpoint data leaked into diagnostics");
        const auto value = nlohmann::json::parse(line);
        expect(value.at("role") == "agent" && value.at("fields").is_object(), "agent log shape changed");
        for (const auto& field : value.at("fields")) {
            expect(field.is_number_unsigned(), "free text entered diagnostic fields");
        }
        const auto event = value.at("event").get<std::string>();
        deadlines += event == "deadline_expired" ? 1U : 0U;
        staged += event == "profile_staged" ? 1U : 0U;
        cleanups += event == "cleanup_result" && value.at("fields").value("success", 0U) == 1U ? 1U : 0U;
        if (event == "agent_command_result" && value.at("fields").value("success", 0U) == 1U) {
            const auto command = value.at("fields").value("command", 0U);
            successfulPolls += command == static_cast<std::uint64_t>(LocalAgentCommand::SessionStatus) ||
                command == static_cast<std::uint64_t>(LocalAgentCommand::SessionHealth) ? 1U : 0U;
        }
    }
    expect(deadlines == 1U && staged == 1U && cleanups == 1U && successfulPolls == 0U,
           "independent expiry event missing, duplicated or mixed with routine successful polls");
}

void genericBackendDerivesCapabilitiesAndAcknowledgesLifecycle()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    const auto capabilities = backend->handle(
        Sender, commandRequest(LocalAgentCommand::Capabilities));
    expect(
        capabilities.capabilities.has_value() &&
            capabilities.capabilities->available &&
            capabilities.capabilities->supportedProtocols ==
                std::vector<std::string>{"wg_adaptive"} &&
            fixture.adapter->recoverCount == 1U,
        "generic Linux capabilities were not registry-derived");

    auto stage = stageWireRequest(fixture.identity->identity);
    const std::string stageId = stage.context.requestId;
    expect(
        backend->handle(Sender, std::move(stage)).error ==
                LocalAgentError::None &&
            backend->acknowledge(Sender, stageId),
        "generic Linux stage acknowledgement failed");

    auto connect = connectWireRequest();
    const std::string connectId = connect.context.requestId;
    const auto connected = backend->handle(Sender, std::move(connect));
    expect(
        connected.session.has_value() && connected.session->succeeded() &&
            fixture.adapter->createCount == 1U &&
            fixture.adapter->plaintextObserved,
        "generic backend did not create the selected adapter");
    const auto beforeAck = backend->handle(
        ":1.91", commandRequest(LocalAgentCommand::SessionStatus));
    expect(
        beforeAck.session.has_value() &&
            beforeAck.session->state ==
                LocalAgentConnectionState::Disconnected,
        "unacknowledged generic adapter became active");
    expect(backend->acknowledge(Sender, connectId),
           "generic connect acknowledgement failed");

    const auto health = backend->handle(
        ":1.92", commandRequest(LocalAgentCommand::SessionHealth));
    expect(
        health.health.has_value() && health.health->snapshot.has_value() &&
            health.health->snapshot->engineHealthy &&
            health.health->snapshot->nativeAuthenticated &&
            health.health->snapshot->rxBytes == 17U,
        "generic adapter health was not mapped");
    expect(
        backend->handle(Sender, disconnectWireRequest()).session->state ==
                LocalAgentConnectionState::Disconnected &&
            fixture.adapter->destroyCount == 1U,
        "generic adapter disconnect failed");
}

void shadowsocksIsNeitherAdvertisedNorStagedOnLinux()
{
    BackendFixture fixture;
    auto registry = std::make_shared<VpnAdapterRegistry>(
        std::vector<VpnAdapterRegistration>{
            {ProtocolEngineKind::XrayReality, fixture.adapter},
        });
    expect(registry->adapterFor("shadowsocks") != nullptr,
           "Shadowsocks regression requires a registered Xray engine");
    LinuxVpnAgentBackend backend(
        fixture.identity, registry, fixture.clock, fixture.validityStore);
    const auto capabilities = backend.handle(
        Sender, commandRequest(LocalAgentCommand::Capabilities));
    expect(capabilities.capabilities && capabilities.capabilities->available &&
               capabilities.capabilities->supportedProtocols ==
                   std::vector<std::string>{"xray_client", "vmess", "trojan", "vless_tls"},
           "Linux advertised Shadowsocks through the shared Xray registry");

    for (const auto transport : {CandidateTransport::Tcp, CandidateTransport::Udp}) {
        XrayRealityConfiguration configuration{
            .endpoint = {
                .address = {.port = 443U},
                .hostname = "vpn.example.com",
            },
            .mtu = 1500U,
            .entryProtocol = XrayEntryProtocol::Shadowsocks,
            .tls = false,
            .password = SecretBytes(std::vector<std::uint8_t>{'t', 'e', 's', 't'}),
        };
        auto plaintext = encodeXrayEntryConfiguration(configuration);
        auto request = stageWireRequest(fixture.identity->identity);
        auto& stage = *request.stageProfile;
        stage.candidates.resize(1U);
        auto& value = stage.candidates.front();
        value.protocol = "shadowsocks";
        value.transport = transport;
        expect(validateProtocolConfiguration(value, plaintext).validated(),
               "Shadowsocks rejection fixture is not a valid shared configuration");
        auto sealed = sealCredentialEnvelope(
            fixture.identity->identity, credentialEnvelopeContext(stage, value), plaintext);
        expect(sealed.sealed(), "Shadowsocks rejection fixture could not be encrypted");
        value.encryptedConfiguration = std::move(*sealed.ciphertext);
        request.context.idempotencyKey = stageProfileIdempotencyKey(stage);
        const auto stageId = request.context.requestId;
        expect(backend.handle(Sender, std::move(request)).error == LocalAgentError::Rejected,
               "Linux accepted an encrypted Shadowsocks stage");
        // Acknowledging a sender with no pending operation is an idempotent
        // success. It must never turn a rejected stage into a staged profile.
        static_cast<void>(backend.acknowledge(Sender, stageId));
        const auto connected = backend.handle(Sender, connectWireRequest());
        const auto status = backend.handle(
            Sender, commandRequest(LocalAgentCommand::SessionStatus));
        expect(connected.session && connected.session->sessionError ==
                   LocalAgentSessionError::CandidateUnavailable &&
                   status.session && status.session->state == LocalAgentConnectionState::Disconnected &&
                   fixture.adapter->createCount == 0U && !fixture.adapter->active,
               "acknowledgement resurrected a rejected Shadowsocks stage");
    }
}

void abandonedGenericConnectDestroysPreparedAdapter()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    auto stage = stageWireRequest(fixture.identity->identity);
    const std::string stageId = stage.context.requestId;
    expect(
        backend->handle(Sender, std::move(stage)).error ==
                LocalAgentError::None &&
            backend->acknowledge(Sender, stageId),
        "abandon fixture stage failed");
    auto connect = connectWireRequest();
    const std::string connectId = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session.has_value(),
           "abandon fixture connect failed");
    backend->abandon(Sender, connectId);
    expect(
        fixture.adapter->destroyCount == 1U &&
            !fixture.adapter->active.has_value(),
        "abandoned generic connect leaked an adapter");
}

class FakeWireGuardRuntime final : public ILinuxWireGuardRuntime {
public:
    bool prepared{false};
    bool committed{false};
    bool journal{true};
    bool recovery{false};
    std::function<void()> afterHealth;

    bool prepare(
        const std::string sessionId,
        const WireGuardConfiguration&,
        const std::string interfaceName,
        const std::uint32_t firewallMark,
        const std::uint32_t routingTable) override
    {
        prepared = isCanonicalRequestId(sessionId) &&
            interfaceName == "rbwg0" && firewallMark == 51820U &&
            routingTable == 51820U;
        return prepared;
    }

    bool commit(const std::string& interfaceName) override
    {
        committed = prepared && interfaceName == "rbwg0";
        return committed;
    }

    bool abandon(const std::string& interfaceName) override
    {
        prepared = false;
        committed = false;
        return interfaceName == "rbwg0";
    }

    bool disconnect(const std::string& interfaceName) override
    {
        prepared = false;
        committed = false;
        recovery = false;
        return interfaceName == "rbwg0";
    }

    LinuxWireGuardNativeHealth health(
        const std::string& interfaceName,
        std::int64_t,
        std::chrono::seconds) noexcept override
    {
        const auto result = interfaceName == "rbwg0" && committed
            ? LinuxWireGuardNativeHealth{
                  .ready = true,
                  .deviceExact = true,
                  .networkExact = true,
                  .leakGuardExact = true,
                  .handshakeFresh = true,
                  .receiveBytes = 41U,
                  .transmitBytes = 43U,
              }
            : LinuxWireGuardNativeHealth{.hardFailure = true};
        if (afterHealth) {
            afterHealth();
        }
        return result;
    }

    bool journalHealthy() const noexcept override { return journal; }
    bool recoveryRequired() const noexcept override { return recovery; }
    std::vector<std::string> pendingInterfaces() const override
    {
        return recovery ? std::vector<std::string>{"rbwg0"}
                        : std::vector<std::string>{};
    }
};

void wireGuardWrapperOwnsRuntimeLifecycleAndHealth()
{
    auto runtime = std::make_shared<FakeWireGuardRuntime>();
    std::uint64_t nativeIndex = 42U;
    LinuxWireGuardVpnAdapter adapter(
        LinuxWireGuardVpnAdapterConfiguration{
            .nowUnixSeconds = [] { return 1000; },
            .interfaceIndex = [&](const std::string&) { return std::optional(nativeIndex); },
        },
        runtime);
    auto created = adapter.create(candidate(), wireGuardPlaintext());
    expect(
        created.created() && runtime->prepared && runtime->committed &&
            adapter.instances().size() == 1U && adapter.interfaceLuid(created.handle) == 42U,
        "Linux WireGuard wrapper did not commit runtime");
    const auto health = adapter.health(created.handle);
    expect(
        health.engineHealthy && health.nativeAuthenticated &&
            health.rxObserved && health.rxBytes == 41U,
        "Linux WireGuard wrapper health mapping changed");
    nativeIndex = 43U;
    expect(!adapter.interfaceLuid(created.handle), "recreated WireGuard interface reused cached native identity");
    nativeIndex = 42U;
    std::promise<void> healthEntered;
    std::promise<void> releaseHealth;
    auto enteredFuture = healthEntered.get_future();
    auto releaseFuture = releaseHealth.get_future().share();
    runtime->afterHealth = [&] { healthEntered.set_value(); releaseFuture.wait(); };
    VpnAdapterHealth staleHealth;
    std::thread reader([&] { staleHealth = adapter.health(created.handle); });
    const bool entered = enteredFuture.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    auto destroyed = std::async(std::launch::async, [&] { return adapter.destroy(created.handle); });
    const bool completedWhileBlocked = destroyed.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    releaseHealth.set_value();
    reader.join();
    const auto destroyResult = destroyed.get();
    runtime->afterHealth = {};
    expect(
        entered && completedWhileBlocked && destroyResult.succeeded() && staleHealth.hardFailure &&
            !runtime->prepared && adapter.instances().empty(),
        "Linux WireGuard adapter health blocked cleanup or published stale health");

    runtime->recovery = true;
    expect(adapter.recover().succeeded() && !runtime->recovery,
           "Linux WireGuard wrapper did not reconcile pending runtime");
    nativeIndex = 0U;
    const auto invalidIndex = adapter.create(candidate(), wireGuardPlaintext());
    expect(invalidIndex.error == VpnAdapterError::ObservationFailure &&
               !runtime->prepared && adapter.instances().empty(),
           "missing native ifindex retained committed WireGuard runtime");
}

void deviceRoutingRulesRefuseOtherEnginesAndJournalStaysSessionScoped()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    auto stage = stageWireRequest(fixture.identity->identity);
    const auto stageId = stage.context.requestId;
    expect(backend->handle(Sender, std::move(stage)).error == LocalAgentError::None &&
               backend->acknowledge(Sender, stageId), "rules fixture stage failed");
    SplitTunnelPolicy rules;
    rules.routingRulesEnabled = true;
    rules.routingRules.push_back(RoutingRule{
        .action = RoutingRuleAction::Direct, .domains = {"domain:example.ru"}, .ips = {}});
    expect(isValidSplitTunnelPolicy(rules), "fixture rules policy invalid");
    const auto connectWith = [](const SplitTunnelPolicy& policy) {
        auto request = connectWireRequest();
        auto decoded = decodeLocalAgentRequest(
            encodeConnectSessionRequest(request.context, *request.sessionSelection, policy));
        expect(decoded.decoded() && decoded.value->splitTunnelPolicy == policy,
            "connect policy did not survive the wire");
        return std::move(*decoded.value);
    };
    const auto refused = backend->handle(Sender, connectWith(rules));
    expect(refused.session && refused.session->sessionError == LocalAgentSessionError::CandidateUnavailable &&
               refused.session->adapterErrorCode == "routing_rules_protocol_unavailable" &&
               fixture.adapter->createCount == 0U && !LinuxDeviceRoutingRules::current() &&
               backend->acknowledge(Sender, refused.requestId),
           "WireGuard candidate accepted device routing rules");
    SplitTunnelPolicy legacy;
    legacy.mode = SplitTunnelMode::Exclude;
    legacy.prefixes.push_back(SplitTunnelPrefix{.address = 0x08080800U, .length = 24U});
    expect(isValidSplitTunnelPolicy(legacy), "fixture legacy policy invalid");
    const auto legacyRefused = backend->handle(Sender, connectWith(legacy));
    expect(legacyRefused.error == LocalAgentError::CapabilityUnavailable && fixture.adapter->createCount == 0U &&
               backend->acknowledge(Sender, legacyRefused.requestId),
           "Linux accepted a split mode it cannot enforce");

    const auto journalRequest = [](std::optional<bool> enabled) {
        auto request = commandRequest(LocalAgentCommand::TrafficJournal);
        auto decoded = decodeLocalAgentRequest(encodeTrafficJournalRequest(request.context,
            TrafficJournalQuery{.since = 0U, .setEnabled = enabled}));
        expect(decoded.decoded() && decoded.value->trafficJournalQuery, "journal request did not decode");
        return std::move(*decoded.value);
    };
    expect(backend->handle(Sender, commandRequest(LocalAgentCommand::TrafficJournal)).error ==
               LocalAgentError::InvalidRequest, "journal without a query was answered");
    const auto enabled = backend->handle(Sender, journalRequest(true));
    expect(enabled.trafficJournal && enabled.trafficJournal->enabled && enabled.trafficJournal->entries.empty() &&
               backend->acknowledge(Sender, enabled.requestId), "journal switch was not applied");

    const auto connected = backend->handle(Sender, connectWith(SplitTunnelPolicy{}));
    expect(connected.session && connected.session->succeeded() && fixture.adapter->createCount == 1U &&
               backend->acknowledge(Sender, connected.requestId) && !LinuxDeviceRoutingRules::current(),
           "full-tunnel connect with an explicit Off policy failed");
    const auto now = trafficJournalNowMilliseconds();
    TrafficJournal::instance().observeXrayLine("x [Info] [7] app/dispatcher: sniffed domain: example.ru", now);
    TrafficJournal::instance().observeXrayLine(
        "x [Info] [7] app/dispatcher: Hit route rule: [u1] so taking detour [devour-direct] for [tcp:5.255.255.5:443]",
        now);
    const auto read = backend->handle(Sender, journalRequest(std::nullopt));
    const auto readDecoded = decodeLocalAgentResponse(encodeLocalAgentResponse(read));
    expect(readDecoded.decoded() && readDecoded.value->trafficJournal &&
               readDecoded.value->trafficJournal->entries.size() == 1U &&
               readDecoded.value->trafficJournal->entries.front().domain == "example.ru" &&
               readDecoded.value->trafficJournal->entries.front().outbound == "direct" &&
               backend->acknowledge(Sender, read.requestId),
           "journal entry did not reach the GUI wire");
    const auto stopped = backend->handle(Sender, disconnectWireRequest());
    expect(stopped.session && stopped.session->state == LocalAgentConnectionState::Disconnected &&
               backend->acknowledge(Sender, stopped.requestId), "disconnect failed");
    const auto afterStop = backend->handle(Sender, journalRequest(std::nullopt));
    expect(afterStop.trafficJournal && afterStop.trafficJournal->entries.empty(),
           "ended session destinations outlived the session");
    TrafficJournal::instance().setEnabled(false);
    const auto protection = backend->handle(Sender, commandRequest(LocalAgentCommand::ProtectionStatus));
    const auto protectionDecoded = decodeLocalAgentResponse(encodeLocalAgentResponse(protection));
    expect(protectionDecoded.decoded() && protectionDecoded.value->error == LocalAgentError::CapabilityUnavailable &&
               !protectionDecoded.value->health && !protectionDecoded.value->protection,
           "ProtectionStatus was not an explicit Linux capability refusal");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"semantic profile UUID versions and malformed refusals", semanticProfileIdentifiersKeepUuidContract},
        {"encrypted UUIDv5 wire lifecycle preserves authority", semanticUuidV5ProfileConnectsWithoutWeakeningAuthority},
        {"generic registry lifecycle",
         genericBackendDerivesCapabilitiesAndAcknowledgesLifecycle},
        {"Shadowsocks unavailable on Linux",
         shadowsocksIsNeitherAdvertisedNorStagedOnLinux},
        {"generic abandoned connect cleanup",
         abandonedGenericConnectDestroysPreparedAdapter},
        {"WireGuard wrapper lifecycle",
         wireGuardWrapperOwnsRuntimeLifecycleAndHealth},
        {"deadline stage authentication", validityRejectsEarlyExpiredAndTamperedStage},
        {"deadline acknowledgements", validityGuardsStageAndConnectAcknowledgements},
        {"deadline new and slow connects", validityRejectsNewAndSlowConnections},
        {"independent expiry watchdog", watchdogExpiresActiveAndPendingWithoutIpc},
        {"clock rollback and epoch downgrade", clockRollbackAndEpochDowngradeFailClosed},
        {"exact replay preserves lease anchor", exactStageReplayDoesNotRestartElapsedLease},
        {"active replay preserves instance and ACK", exactActiveReplayPreservesAcknowledgementAndInstance},
        {"active replay rejects changed authority", activeReplayRejectsEveryChangedAuthority},
        {"active replay retains lease and failed ACK", activeReplayRetainsOriginalLeaseAndFailedAckBarrier},
        {"startup releases predecessor protection", startupReleasesPredecessorProtection},
        {"explicit idle protection release", protectionReleaseRequiresExplicitIdleCommand},
        {"unsupported LAN commands preserve primary", unsupportedLanCommandsPreservePrimarySession},
        {"durable replay and clock tombstones", durableReplayAndClockTombstonesSurviveDaemonRestart},
        {"durable cross boot and storage failures", durableCrossBootAndSaveFailuresRequireFreshIssuance},
        {"abandoned higher epoch cannot reconnect old stage", abandonedHigherEpochCannotReconnectPreviousStage},
        {"transient clock failure and cached renewal", transientClockFailurePropagatesAndCannotBeResetByCachedRenewal},
        {"authenticated current elapsed capabilities", authenticatedCapabilitiesBindCurrentElapsedIssuance},
        {"exact active tunnel route and continuation", tunnelRouteRequiresExactActiveBindingAndContinuation},
        {"blocked health deadline revocation", blockedHealthDoesNotDelayDeadlineRevocation},
        {"private diagnostics independent expiry", diagnosticsCaptureIndependentExpiryWithoutProfileData},
        {"device routing rules and session-scoped journal", deviceRoutingRulesRefuseOtherEnginesAndJournalStaysSessionScoped},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
