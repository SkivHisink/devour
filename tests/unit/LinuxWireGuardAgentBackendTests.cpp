#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/linux/LinuxWireGuardAgentBackend.h"
#include "agent/linux/LinuxProfileIdentifier.h"
#include "profile/SecretBytes.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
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

constexpr char Sender[] = ":1.70";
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
    const std::vector<std::uint8_t> zeroV4(4U, 0U);
    const std::vector<std::uint8_t> zeroV6(16U, 0U);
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
                Json::array({4U, binary(zeroV4), 0U}),
                Json::array({6U, binary(zeroV6), 0U}),
            }),
            25U,
        }),
    });
    return SecretBytes(Json::to_cbor(value));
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
    request.candidates.push_back(AgentProfileCandidate{
        .id = CandidateId,
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = "wg_adaptive",
        .priority = 100U,
        .transport = CandidateTransport::Udp,
        .envelopeVersion = 1U,
        .recipientKeyId = identity.keyId,
    });
    auto plaintext = wireGuardPlaintext();
    const auto validated = validateProtocolConfiguration(
        request.candidates.front(), plaintext);
    if (!validated.validated()) {
        throw std::runtime_error(
            "invalid Linux test profile: " +
            std::string(protocolConfigurationErrorCode(validated.error)));
    }
    auto sealed = sealCredentialEnvelope(
        identity,
        credentialEnvelopeContext(request, request.candidates.front()),
        plaintext);
    if (!sealed.sealed()) {
        throw std::runtime_error("unable to seal Linux test profile");
    }
    request.candidates.front().encryptedConfiguration =
        std::move(*sealed.ciphertext);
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
    std::string requestId = "11111111-1111-4111-8111-111111111111",
    const std::optional<AgentProfileValidity> validity = std::nullopt,
    const std::uint64_t version = 42U)
{
    auto stage = stageRequest(identity, validity, version);
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::StageProfile;
    request.context.requestId = std::move(requestId);
    request.context.deadlineUnixMilliseconds = 2000;
    request.context.idempotencyKey = stageProfileIdempotencyKey(stage);
    request.stageProfile = std::move(stage);
    return request;
}

[[nodiscard]] LocalAgentWireRequest connectWireRequest(
    std::string requestId = "44444444-4444-4444-8444-444444444444")
{
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::ConnectSession;
    request.context.requestId = std::move(requestId);
    request.context.deadlineUnixMilliseconds = 2000;
    request.context.idempotencyKey =
        "connect-session:55555555-5555-4555-8555-555555555555";
    request.sessionSelection = selection();
    return request;
}

[[nodiscard]] LocalAgentWireRequest disconnectWireRequest()
{
    LocalAgentWireRequest request;
    request.command = LocalAgentCommand::DisconnectSession;
    request.context.requestId =
        "66666666-6666-4666-8666-666666666666";
    request.context.deadlineUnixMilliseconds = 2000;
    request.context.idempotencyKey =
        "disconnect-session:77777777-7777-4777-8777-777777777777";
    return request;
}

[[nodiscard]] LocalAgentWireRequest commandRequest(
    const LocalAgentCommand command,
    std::string requestId = "88888888-8888-4888-8888-888888888888")
{
    LocalAgentWireRequest request;
    request.command = command;
    request.context.requestId = std::move(requestId);
    request.context.deadlineUnixMilliseconds = 2000;
    return request;
}

class FakeRuntime final : public ILinuxWireGuardRuntime {
public:
    bool healthyJournal{true};
    bool recovery{false};
    bool prepareResult{true};
    bool commitResult{true};
    bool abandonResult{true};
    bool disconnectResult{true};
    std::vector<std::string> pending;
    std::size_t prepareCount{0U};
    std::size_t commitCount{0U};
    std::atomic<std::size_t> abandonCount{0U};
    std::atomic<std::size_t> disconnectCount{0U};
    std::function<void()> afterPrepare;
    std::function<void()> afterCommit;
    std::size_t releaseCount{0U};
    bool secretObserved{false};
    LinuxWireGuardNativeHealth nativeHealth{
        .ready = true,
        .deviceExact = true,
        .networkExact = true,
        .leakGuardExact = true,
        .handshakeFresh = true,
        .hardFailure = false,
        .receiveBytes = 17U,
        .transmitBytes = 23U,
    };

    [[nodiscard]] bool prepare(
        const std::string sessionId,
        const WireGuardConfiguration& configuration,
        const std::string interfaceName,
        const std::uint32_t firewallMark,
        const std::uint32_t routingTable) override
    {
        ++prepareCount;
        secretObserved = configuration.interfaceConfiguration.privateKey.size() ==
            WireGuardKeyBytes;
        if (!isCanonicalRequestId(sessionId) || interfaceName != "rbwg0" ||
            firewallMark != 51820U || routingTable != 51820U) {
            return false;
        }
        if (prepareResult) {
            pending = {interfaceName};
        }
        if (afterPrepare) {
            afterPrepare();
        }
        return prepareResult;
    }

    [[nodiscard]] bool commit(const std::string& interfaceName) override
    {
        ++commitCount;
        if (afterCommit) {
            afterCommit();
        }
        return commitResult && interfaceName == "rbwg0";
    }

    [[nodiscard]] bool abandon(const std::string& interfaceName) override
    {
        if (abandonResult && interfaceName == "rbwg0") {
            pending.clear();
            ++abandonCount;
            return true;
        }
        ++abandonCount;
        return false;
    }

    [[nodiscard]] bool disconnect(const std::string& interfaceName) override
    {
        if (disconnectResult && interfaceName == "rbwg0") {
            pending.clear();
            recovery = false;
            ++disconnectCount;
            return true;
        }
        ++disconnectCount;
        return false;
    }

    bool releaseProtection() noexcept override
    {
        if (!pending.empty() || recovery || !healthyJournal) {
            return false;
        }
        ++releaseCount;
        return true;
    }

    [[nodiscard]] LinuxWireGuardNativeHealth health(
        const std::string& interfaceName,
        std::int64_t,
        std::chrono::seconds) noexcept override
    {
        const auto result = interfaceName == "rbwg0"
            ? nativeHealth
            : LinuxWireGuardNativeHealth{.hardFailure = true};
        if (afterHealth) {
            afterHealth();
        }
        return result;
    }
    std::function<void()> afterHealth;

    [[nodiscard]] bool journalHealthy() const noexcept override
    {
        return healthyJournal;
    }

    [[nodiscard]] bool recoveryRequired() const noexcept override
    {
        return recovery;
    }

    [[nodiscard]] std::vector<std::string>
    pendingInterfaces() const override
    {
        return pending;
    }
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
        return value_;
    }

    void set(const std::uint64_t wall, const std::uint64_t elapsed)
    {
        std::scoped_lock lock(mutex_);
        value_ = ProfileValidityClockSample{wall, elapsed, std::string(64U, 'a')};
    }

private:
    mutable std::mutex mutex_;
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
        records = value;
        ++saves;
        return true;
    }
    std::vector<LinuxProfileValidityRecord> records;
    std::size_t saves{0U};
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
    expect(count.load() > 0U, "watchdog did not clean runtime without IPC");
}

class FakeTunnelRouteApi final : public ILinuxTunnelRouteApi {
public:
    std::optional<std::uint64_t> interfaceIndex(std::string_view name) const noexcept override
    {
        return name == "rbwg0" ? index : std::nullopt;
    }
    std::optional<LinuxTunnelRouteSnapshot> observe(std::uint64_t requested) noexcept override
    {
        ++calls;
        if (afterObserve) {
            afterObserve();
        }
        return requested == 42U ? snapshot : std::nullopt;
    }
    std::optional<std::uint64_t> index{42U};
    std::optional<LinuxTunnelRouteSnapshot> snapshot{
        LinuxTunnelRouteSnapshot{42U, {"10.66.0.2"}, {"1.1.1.1"}}};
    std::function<void()> afterObserve;
    std::size_t calls{0U};
};

struct Fixture {
    AgentEncryptionIdentityLoad generated{generateAgentEncryptionIdentity()};
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity;
    std::shared_ptr<FakeRuntime> runtime{std::make_shared<FakeRuntime>()};
    std::shared_ptr<FakeValidityClock> clock{std::make_shared<FakeValidityClock>()};
    std::shared_ptr<MemoryValidityStore> validityStore{std::make_shared<MemoryValidityStore>()};
    std::shared_ptr<FakeTunnelRouteApi> tunnelRouteApi{std::make_shared<FakeTunnelRouteApi>()};

    Fixture()
    {
        if (!generated.loaded()) {
            throw std::runtime_error("identity generation failed");
        }
        identity = std::make_shared<const AgentEncryptionIdentityMaterial>(
            std::move(*generated.material));
    }

    [[nodiscard]] std::unique_ptr<LinuxWireGuardAgentBackend> backend()
    {
        return std::make_unique<LinuxWireGuardAgentBackend>(
            LinuxWireGuardAgentBackendConfiguration{
                .nowUnixSeconds = [] { return 1000; },
                .validityClock = clock,
                .validityStore = validityStore,
                .tunnelRouteApi = tunnelRouteApi,
            },
            identity,
            runtime);
    }

    void stageAndAcknowledge(LinuxWireGuardAgentBackend& backendValue,
                            const bool deadlines = false)
    {
        auto request = stageWireRequest(identity->identity,
            "11111111-1111-4111-8111-111111111111",
            deadlines ? std::optional(validity()) : std::nullopt);
        const std::string requestId = request.context.requestId;
        expect(
            backendValue.handle(Sender, std::move(request)).error ==
                    LocalAgentError::None &&
                backendValue.acknowledge(Sender, requestId),
            "stage and acknowledgement failed");
    }
};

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
    for (const unsigned mask : {1U, 2U, 4U, 7U}) {
        Fixture fixture;
        auto backend = fixture.backend();
        auto stage = stageWireRequest(fixture.identity->identity);
        auto& profile = *stage.stageProfile;
        if (mask & 1U) profile.profileId[14] = '5';
        if (mask & 2U) profile.deviceId[14] = '5';
        if (mask & 4U) profile.candidates.front().id[14] = '5';
        // The real signed-profile wire contract requires at least two
        // candidates. The older direct-backend fixtures intentionally use one;
        // supply a valid independent backup here instead of relaxing decoding.
        profile.candidates.push_back(AgentProfileCandidate{
            .id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            .entryCode = "enx_01",
            .faultDomain = "enx/rack-a",
            .protocol = "wg_adaptive",
            .priority = 101U,
            .transport = CandidateTransport::Udp,
            .envelopeVersion = 1U,
            .recipientKeyId = fixture.identity->identity.keyId,
        });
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
                LocalAgentError::InvalidRequest && fixture.runtime->prepareCount == 0U,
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
                    fixture.runtime->prepareCount == 0U,
                "semantic UUID support bypassed exact staged authority");
        }
        auto request = requestFor();
        const auto connectId = request.context.requestId;
        const auto connected = backend->handle(Sender, semanticIdentifierWireRoundTrip(std::move(request)));
        expect(connected.error == LocalAgentError::None && connected.session && connected.session->succeeded() &&
                connected.session->selection == selected && fixture.runtime->secretObserved &&
                fixture.runtime->prepareCount == 1U && backend->acknowledge(Sender, connectId) &&
                fixture.runtime->commitCount == 1U,
            "actual encrypted UUIDv5 selection did not connect and acknowledge");
        const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
        expect(status.session && status.session->state == LocalAgentConnectionState::Connected &&
                status.session->selection == selected, "UUIDv5 active authority changed after acknowledgement");
        auto stop = disconnectWireRequest();
        const auto stopId = stop.context.requestId;
        const auto stopped = backend->handle(Sender, semanticIdentifierWireRoundTrip(std::move(stop)));
        expect(stopped.session && stopped.session->succeeded() &&
                stopped.session->state == LocalAgentConnectionState::Disconnected &&
                fixture.runtime->disconnectCount == 1U && fixture.runtime->pending.empty() &&
                backend->acknowledge(Sender, stopId),
            "UUIDv5 session Stop did not clean actual native runtime");
        const auto afterStop = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
        expect(afterStop.session && afterStop.session->state == LocalAgentConnectionState::Disconnected,
            "UUIDv5 Stop acknowledgement republished an active session");
    }
}

void deadlineStageAuthenticationAndMonotonicEpoch()
{
    Fixture fixture;
    auto backend = fixture.backend();
    auto stage = [&] (const AgentProfileValidity& value, const std::uint64_t version = 42U) {
        return stageWireRequest(fixture.identity->identity,
            "11111111-1111-4111-8111-111111111111", value, version);
    };
    auto future = validity();
    future.notBeforeUnixSeconds = 1001U;
    future.refreshAfterUnixSeconds = 1002U;
    expect(backend->handle(Sender, stage(future)).error == LocalAgentError::ProfileNotYetValid,
           "not-before stage accepted");
    fixture.clock->set(1100U, 201000U);
    expect(backend->handle(Sender, stage(validity())).error == LocalAgentError::ProfileExpired,
           "expired stage accepted");
    fixture.clock->set(1000U, 0U);
    auto tampered = stage(validity());
    ++tampered.stageProfile->validity->offlineUsableUntilUnixSeconds;
    expect(backend->handle(Sender, std::move(tampered)).error == LocalAgentError::Rejected,
           "unauthenticated deadline accepted");
    fixture.stageAndAcknowledge(*backend, true);
    auto lower = validity();
    --lower.epoch;
    expect(backend->handle(Sender, stage(lower, 43U)).error == LocalAgentError::Rejected,
           "epoch downgrade accepted");
    auto legacy = stageWireRequest(fixture.identity->identity,
        "11111111-1111-4111-8111-111111111111", std::nullopt, 43U);
    expect(backend->handle(Sender, std::move(legacy)).error == LocalAgentError::Rejected,
           "schema downgrade accepted");
}

void deadlineChecksPendingStageAndSlowPrepareCommit()
{
    Fixture pending;
    auto pendingBackend = pending.backend();
    auto stage = stageWireRequest(pending.identity->identity,
        "11111111-1111-4111-8111-111111111111", validity());
    const auto id = stage.context.requestId;
    expect(pendingBackend->handle(Sender, std::move(stage)).error == LocalAgentError::None,
           "pending stage failed");
    pending.clock->set(1100U, 100000U);
    expect(!pendingBackend->acknowledge(Sender, id), "expired stage acknowledged");

    Fixture prepare;
    auto prepareBackend = prepare.backend();
    prepare.stageAndAcknowledge(*prepareBackend, true);
    prepare.runtime->afterPrepare = [&] { prepare.clock->set(1100U, 100000U); };
    const auto expired = prepareBackend->handle(Sender, connectWireRequest());
    expect(expired.session->sessionError == LocalAgentSessionError::ProfileExpired &&
               prepare.runtime->abandonCount == 1U,
           "slow prepare published expired interface");

    Fixture commit;
    auto commitBackend = commit.backend();
    commit.stageAndAcknowledge(*commitBackend, true);
    auto connect = connectWireRequest();
    const auto connectId = connect.context.requestId;
    expect(commitBackend->handle(Sender, std::move(connect)).session->succeeded(),
           "slow commit setup failed");
    commit.runtime->afterCommit = [&] { commit.clock->set(1100U, 100000U); };
    expect(!commitBackend->acknowledge(Sender, connectId) &&
               commit.runtime->disconnectCount == 1U,
           "slow commit published expired interface");
}

void independentWatchdogAndReconnectDeadline()
{
    Fixture fixture;
    auto backend = fixture.backend();
    fixture.stageAndAcknowledge(*backend, true);
    auto connect = connectWireRequest();
    const auto id = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
               backend->acknowledge(Sender, id), "active deadline setup failed");
    fixture.clock->set(1100U, 100000U);
    const auto replay = backend->handle(Sender, connectWireRequest());
    expect(replay.session->sessionError == LocalAgentSessionError::ProfileExpired &&
               fixture.runtime->disconnectCount == 0U,
           "reconnect deadline bypassed or valid continuation destroyed");
    fixture.clock->set(1200U, 200000U);
    awaitCleanup(fixture.runtime->disconnectCount);
    const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
    expect(status.session->sessionError == LocalAgentSessionError::ProfileExpired,
           "hard deadline status missing");

    Fixture pending;
    auto pendingBackend = pending.backend();
    pending.stageAndAcknowledge(*pendingBackend, true);
    expect(pendingBackend->handle(Sender, connectWireRequest()).session->succeeded(),
           "pending deadline setup failed");
    pending.clock->set(1100U, 100000U);
    awaitCleanup(pending.runtime->abandonCount);
    expect(!pendingBackend->acknowledge(Sender, id) && pending.runtime->commitCount == 0U,
           "expired pending interface committed");
}

void steadyClockDoesNotRewriteTheValidityTable()
{
    Fixture fixture;
    // The wall second ticks 250 ms after the anchor: the raw clock is one
    // second ahead of boot time for three quarters of every second.
    std::uint64_t elapsed = 750U;
    std::uint64_t correction = 0U;
    const auto tick = [&] { fixture.clock->set(1000U + correction + elapsed / 1000U, elapsed); };
    tick();
    auto state = std::make_unique<LinuxProfileValidityState>(fixture.clock, fixture.validityStore);
    expect(state->prepare(stageRequest(fixture.identity->identity, validity())).error == LocalAgentError::None,
        "steady clock fixture was not accepted");
    const auto steady = [&](const std::uint64_t seconds) {
        for (const auto until = elapsed + seconds * 1000U; elapsed < until;) {
            elapsed += 250U;
            tick();
            expect(state->observe(), "steady clock was refused");
        }
    };
    auto saves = fixture.validityStore->saves;
    steady(50U);
    expect(fixture.validityStore->saves == saves, "steady time rewrote the validity table");
    correction = 25U;
    tick();
    expect(state->observe() && fixture.validityStore->saves == saves + 1U, "forward clock correction was not stored");
    const auto corrected = fixture.validityStore->records.front().effectiveUnixSeconds;
    steady(5U);
    expect(fixture.validityStore->saves == saves + 1U, "one correction kept rewriting the validity table");
    // Boot time goes on from the stored correction even if the wall clock stalls.
    fixture.clock->set(corrected, elapsed + 30000U);
    state = std::make_unique<LinuxProfileValidityState>(fixture.clock, fixture.validityStore);
    expect(state->healthy() && state->failure(ProfileId, 42U) == LocalAgentSessionError::ProfileExpired,
        "a restart forgot time proved after a clock correction");
}

void clockRollbackDestroysActiveInterface()
{
    Fixture fixture;
    auto backend = fixture.backend();
    fixture.stageAndAcknowledge(*backend, true);
    auto connect = connectWireRequest();
    const auto id = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
               backend->acknowledge(Sender, id), "rollback setup failed");
    fixture.clock->set(990U, 10000U);
    awaitCleanup(fixture.runtime->disconnectCount);
    const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
    expect(status.session->sessionError == LocalAgentSessionError::ClockUntrusted,
           "rollback retained active interface");
}

void explicitProtectionReleaseRequiresCleanDisconnectedRuntime()
{
    Fixture fixture;
    auto backend = fixture.backend();
    fixture.stageAndAcknowledge(*backend, true);
    const auto release = [] {
        auto request = commandRequest(LocalAgentCommand::ReleaseProtection);
        request.context.idempotencyKey =
            "release-protection:99999999-9999-4999-8999-999999999999";
        return request;
    };
    auto connect = connectWireRequest();
    const auto id = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
               backend->handle(":1.71", release()).error == LocalAgentError::Rejected &&
               backend->acknowledge(Sender, id), "release fixture failed");
    const auto activeRelease = backend->handle(Sender, release());
    const auto decodedRelease = decodeLocalAgentResponse(encodeLocalAgentResponse(activeRelease));
    expect(decodedRelease.decoded() && decodedRelease.value->error == LocalAgentError::Rejected &&
               !decodedRelease.value->session &&
               backend->acknowledge(Sender, activeRelease.requestId) &&
               backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus))
                       .session->selection == selection() &&
               fixture.runtime->releaseCount == 0U,
           "active release rejection corrupted wire receipt or active selection binding");
    expect(backend->handle(Sender, disconnectWireRequest()).session->succeeded() &&
               fixture.runtime->releaseCount == 0U,
           "ordinary disconnect released protection");
    expect(backend->handle(Sender, release()).session->succeeded() &&
               fixture.runtime->releaseCount == 1U,
           "explicit idle protection release failed");
}

void unsupportedLanCommandsPreservePrimarySession()
{
    Fixture fixture;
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
    expect(fixture.runtime->prepareCount == 0U && fixture.runtime->commitCount == 0U &&
               fixture.runtime->disconnectCount == 0U && fixture.runtime->releaseCount == 0U,
           "unsupported idle LAN command mutated the primary runtime");
    fixture.stageAndAcknowledge(*backend);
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
               fixture.runtime->prepareCount == 1U && fixture.runtime->commitCount == 1U &&
               fixture.runtime->disconnectCount == 0U && fixture.runtime->releaseCount == 0U,
           "unsupported LAN command changed the active primary binding or protection");
}

void tunnelRouteRequiresCommittedHealthyNativeInterface()
{
    Fixture fixture;
    auto backend = fixture.backend();
    const auto routeRequest = [] { return commandRequest(LocalAgentCommand::GetTunnelRoute); };
    expect(backend->handle(Sender, routeRequest()).error == LocalAgentError::Unavailable &&
               fixture.tunnelRouteApi->calls == 0U, "disconnected native route published");
    fixture.stageAndAcknowledge(*backend, true);
    auto connect = connectWireRequest();
    const auto id = connect.context.requestId;
    expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
               !backend->handle(":1.91", routeRequest()).tunnelRoute && backend->acknowledge(Sender, id),
           "pending native route escaped acknowledgement barrier");
    fixture.clock->set(1100U, 100000U);
    const auto response = backend->handle(Sender, routeRequest());
    const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(decoded.decoded() && decoded.value->tunnelRoute &&
               decoded.value->tunnelRoute->selection == selection() &&
               decoded.value->tunnelRoute->interfaceId == 42U,
           "native continuation route was unavailable or unbound");
    fixture.runtime->nativeHealth.handshakeFresh = false;
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute,
           "unauthenticated native tunnel published refresh route");
    fixture.runtime->nativeHealth.handshakeFresh = true;
    fixture.tunnelRouteApi->snapshot->dnsServers.clear();
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute,
           "missing per-link DNS accepted an underlay fallback");
    fixture.tunnelRouteApi->snapshot->dnsServers = {"1.1.1.1"};
    fixture.tunnelRouteApi->afterObserve = [&] { fixture.tunnelRouteApi->index = 43U; };
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute,
           "native interface rebind during DNS inspection was accepted");
    fixture.tunnelRouteApi->index = 42U;
    fixture.tunnelRouteApi->afterObserve = [&] { fixture.clock->set(1200U, 200000U); };
    expect(!backend->handle(Sender, routeRequest()).tunnelRoute && fixture.runtime->disconnectCount == 1U,
           "native route lookup crossed continuation deadline without cleanup");
}

void stageConnectCommitHealthDisconnectLifecycle()
{
    Fixture fixture;
    auto backend = fixture.backend();
    fixture.stageAndAcknowledge(*backend);
    auto connected = backend->handle(Sender, connectWireRequest());
    expect(
        connected.session.has_value() && connected.session->succeeded() &&
            connected.session->state == LocalAgentConnectionState::Connected &&
            fixture.runtime->prepareCount == 1U &&
            fixture.runtime->secretObserved,
        "connect did not reach typed runtime boundary");
    const auto beforeCommit = backend->handle(
        ":1.71", commandRequest(LocalAgentCommand::SessionStatus));
    expect(
        beforeCommit.session.has_value() &&
            beforeCommit.session->state ==
                LocalAgentConnectionState::Disconnected,
        "unacknowledged connection was published");
    expect(
        backend->acknowledge(
            Sender, "44444444-4444-4444-8444-444444444444") &&
            fixture.runtime->commitCount == 1U,
        "connect commit failed");
    const auto health = backend->handle(
        ":1.72", commandRequest(LocalAgentCommand::SessionHealth));
    expect(
        health.health.has_value() && health.health->succeeded() &&
            health.health->snapshot->engineHealthy &&
            health.health->snapshot->nativeAuthenticated &&
            health.health->snapshot->rxObserved &&
            !health.health->snapshot->egressProbeHealthy &&
            health.health->snapshot->rxBytes == 17U,
        "native health mapping changed");
    const auto disconnected = backend->handle(
        Sender, disconnectWireRequest());
    expect(
        disconnected.session.has_value() &&
            disconnected.session->state ==
                LocalAgentConnectionState::Disconnected &&
            fixture.runtime->disconnectCount == 1U,
        "disconnect did not clean runtime");
}

void abandonedConnectRollsBackBeforePublish()
{
    Fixture fixture;
    auto backend = fixture.backend();
    fixture.stageAndAcknowledge(*backend);
    auto request = connectWireRequest();
    const std::string requestId = request.context.requestId;
    expect(
        backend->handle(Sender, std::move(request)).session.has_value(),
        "connect prepare failed");
    backend->abandon(Sender, requestId);
    expect(
        fixture.runtime->abandonCount == 1U &&
            fixture.runtime->pending.empty(),
        "abandoned connect did not roll back runtime");
}

void invalidStageStopsBeforeRuntime()
{
    Fixture fixture;
    auto backend = fixture.backend();
    auto request = stageWireRequest(fixture.identity->identity);
    request.context.idempotencyKey = "stage-profile:wrong";
    expect(
        backend->handle(Sender, std::move(request)).error ==
                LocalAgentError::Rejected &&
            fixture.runtime->prepareCount == 0U,
        "invalid stage reached runtime");
    auto connect = connectWireRequest();
    expect(
        backend->handle(Sender, std::move(connect)).session->sessionError ==
            LocalAgentSessionError::CandidateUnavailable,
        "unstaged candidate was accepted");
}

void startupRecoveryCleansOrGatesCapabilities()
{
    Fixture successful;
    successful.runtime->pending = {"rbwg0"};
    successful.runtime->recovery = true;
    auto recovered = successful.backend();
    const auto capabilities = recovered->handle(
        Sender, commandRequest(LocalAgentCommand::Capabilities));
    expect(
        successful.runtime->disconnectCount == 1U &&
            capabilities.capabilities.has_value() &&
            capabilities.capabilities->available,
        "startup recovery did not clean journaled interface");

    Fixture failed;
    failed.runtime->pending = {"rbwg0"};
    failed.runtime->recovery = true;
    failed.runtime->disconnectResult = false;
    auto gated = failed.backend();
    const auto unavailable = gated->handle(
        Sender, commandRequest(LocalAgentCommand::Capabilities));
    expect(
        unavailable.capabilities.has_value() &&
            !unavailable.capabilities->available,
        "failed startup recovery advertised availability");
}

void acknowledgementMismatchKeepsOperationRecoverable()
{
    Fixture fixture;
    auto backend = fixture.backend();
    auto request = stageWireRequest(fixture.identity->identity);
    const std::string requestId = request.context.requestId;
    expect(
        backend->handle(Sender, std::move(request)).error ==
            LocalAgentError::None,
        "stage prepare failed");
    expect(
        !backend->acknowledge(
            Sender, "99999999-9999-4999-8999-999999999999"),
        "mismatched acknowledgement was accepted");
    expect(
        backend->handle(
            Sender, commandRequest(LocalAgentCommand::Capabilities)).error ==
            LocalAgentError::Rejected,
        "pending mutation accepted conflicting request");
    backend->abandon(Sender, requestId);
    expect(
        backend->handle(
            Sender, commandRequest(LocalAgentCommand::Capabilities)).error ==
            LocalAgentError::None,
        "abandon did not release pending operation");
}

void shutdownCleansUncommittedAndActiveRuntime()
{
    Fixture pendingFixture;
    auto pendingBackend = pendingFixture.backend();
    auto stage = stageWireRequest(pendingFixture.identity->identity);
    const std::string stageId = stage.context.requestId;
    expect(
        pendingBackend->handle(Sender, std::move(stage)).error ==
                LocalAgentError::None &&
            pendingBackend->acknowledge(Sender, stageId),
        "shutdown fixture stage failed");
    auto connect = connectWireRequest();
    expect(
        pendingBackend->handle(Sender, std::move(connect)).error ==
            LocalAgentError::None,
        "shutdown fixture connect failed");
    expect(
        pendingBackend->shutdown() &&
            pendingFixture.runtime->abandonCount == 1U,
        "shutdown did not abandon uncommitted runtime");

    Fixture activeFixture;
    auto activeBackend = activeFixture.backend();
    auto activeStage = stageWireRequest(activeFixture.identity->identity);
    const std::string activeStageId = activeStage.context.requestId;
    expect(
        activeBackend->handle(Sender, std::move(activeStage)).error ==
                LocalAgentError::None &&
            activeBackend->acknowledge(Sender, activeStageId),
        "active shutdown fixture stage failed");
    auto activeConnect = connectWireRequest();
    const std::string activeConnectId = activeConnect.context.requestId;
    expect(
        activeBackend->handle(Sender, std::move(activeConnect)).error ==
                LocalAgentError::None &&
            activeBackend->acknowledge(Sender, activeConnectId),
        "active shutdown fixture connect failed");
    const auto shutdownStarted = std::chrono::steady_clock::now();
    expect(
        activeBackend->shutdown() && activeBackend->shutdown() &&
            activeFixture.runtime->disconnectCount == 1U,
        "shutdown did not disconnect active runtime");
    expect(std::chrono::steady_clock::now() - shutdownStarted < std::chrono::seconds(2),
           "portable watchdog shutdown did not wake and join promptly");
}

void blockedHealthDoesNotDelayDeadlineRevocation()
{
    for (const auto command : {LocalAgentCommand::GetTunnelRoute, LocalAgentCommand::SessionHealth}) {
        Fixture fixture;
        auto backend = fixture.backend();
        fixture.stageAndAcknowledge(*backend, true);
        auto connect = connectWireRequest();
        const auto id = connect.context.requestId;
        expect(backend->handle(Sender, std::move(connect)).session->succeeded() &&
                   backend->acknowledge(Sender, id), "blocked native health setup failed");
        bool revokedDuringHealth = false;
        fixture.runtime->afterHealth = [&] {
            fixture.clock->set(1200U, 200000U);
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (fixture.runtime->disconnectCount.load() == 0U && std::chrono::steady_clock::now() < until) {
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            }
            revokedDuringHealth = fixture.runtime->disconnectCount.load() > 0U;
        };
        const auto response = backend->handle(Sender, commandRequest(command));
        expect(revokedDuringHealth && !response.tunnelRoute &&
                   (!response.health || !response.health->snapshot),
               "blocked native health delayed expiry or published stale binding");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"encrypted UUIDv5 wire lifecycle preserves authority", semanticUuidV5ProfileConnectsWithoutWeakeningAuthority},
        {"stage connect commit health disconnect", stageConnectCommitHealthDisconnectLifecycle},
        {"abandoned connect rollback", abandonedConnectRollsBackBeforePublish},
        {"invalid stage stops before runtime", invalidStageStopsBeforeRuntime},
        {"startup recovery cleanup gate", startupRecoveryCleansOrGatesCapabilities},
        {"ack mismatch remains recoverable", acknowledgementMismatchKeepsOperationRecoverable},
        {"shutdown cleans runtime", shutdownCleansUncommittedAndActiveRuntime},
        {"deadline authentication and epoch", deadlineStageAuthenticationAndMonotonicEpoch},
        {"deadline pending stage and slow runtime", deadlineChecksPendingStageAndSlowPrepareCommit},
        {"independent watchdog and reconnect deadline", independentWatchdogAndReconnectDeadline},
        {"clock rollback cleanup", clockRollbackDestroysActiveInterface},
        {"steady clock validity table", steadyClockDoesNotRewriteTheValidityTable},
        {"explicit clean protection release", explicitProtectionReleaseRequiresCleanDisconnectedRuntime},
        {"unsupported LAN commands preserve primary", unsupportedLanCommandsPreservePrimarySession},
        {"exact native tunnel route and continuation", tunnelRouteRequiresCommittedHealthyNativeInterface},
        {"blocked health deadline revocation", blockedHealthDoesNotDelayDeadlineRevocation},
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
