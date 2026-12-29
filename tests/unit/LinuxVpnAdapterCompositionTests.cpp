#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/ProfileValidityProof.h"
#include "agent/TrafficJournal.h"
#include "agent/linux/LinuxDeviceRoutingRules.h"
#include "agent/linux/LinuxOwnerRelease.h"
#include "agent/linux/LinuxVpnAgentBackend.h"
#include "agent/linux/LinuxProfileIdentifier.h"
#include "agent/linux/LinuxSealedRuntimeJournal.h"
#include "agent/linux/LinuxStartupRecoveryRestart.h"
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
#include <iterator>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifdef DEVOUR_TEST_AGENT_PROCESS_RECOVERY
#include <QCoreApplication>
#include <QProcess>
#include <QTemporaryDir>
#include <cstdlib>
#endif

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

void repeatedStartupRestartMarkerFailuresPreventAutomaticRetirement()
{
    using Reservation = LinuxStartupRestartReservation;
    int noticeWrites = 0;
    const auto persistFailure = [&](const bool writeSucceeds) {
        return [&, writeSucceeds] {
            ++noticeWrites;
            return writeSucceeds;
        };
    };
    for (int generation = 0; generation < 12; ++generation) {
        expect(!confirmLinuxStartupRecoveryRestart(Reservation::Unavailable, persistFailure(true)),
            "an unconfirmed restart reservation permitted a retirement");
        expect(!confirmLinuxStartupRecoveryRestart(Reservation::Reserved, persistFailure(false)),
            "an unconfirmed failure notice permitted a retirement");
    }
    expect(noticeWrites == 12, "a generation without a confirmed reservation wrote a failure notice");
    expect(!confirmLinuxStartupRecoveryRestart(Reservation::AlreadyUsed, persistFailure(true)) && noticeWrites == 12,
        "the replacement spent its predecessor's reservation again");
    expect(confirmLinuxStartupRecoveryRestart(Reservation::Reserved, persistFailure(true)) && noticeWrites == 13,
        "the initial generation lost its automatic restart after persisting the marker");
}

[[nodiscard]] SecretBytes wireGuardPlaintext(const std::uint32_t listenPort = 51821U)
{
    using Json = nlohmann::json;
    const auto binary = [](std::vector<std::uint8_t> bytes) {
        return Json::binary(std::move(bytes));
    };
    Json value = Json::array({
        1U,
        Json::array({
            binary(std::vector<std::uint8_t>(32U, 0x11U)),
            listenPort,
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

[[nodiscard]] LocalAgentWireRequest disconnectWireRequest(const std::string_view prefix = LinuxDisconnectKeyPrefix)
{
    auto request = commandRequest(LocalAgentCommand::DisconnectSession);
    request.context.requestId = "66666666-6666-4666-8666-666666666666";
    request.context.idempotencyKey = std::string(prefix) + "77777777-7777-4777-8777-777777777777";
    return request;
}

class FakeAdapter : public IVpnAdapter {
public:
    VpnAdapterError recoverError{VpnAdapterError::None};
    std::size_t createCount{0U};
    std::atomic<std::size_t> destroyCount{0U};
    std::size_t recoverCount{0U};
    bool plaintextObserved{false};
    std::optional<VpnInstanceDescriptor> active;
    std::shared_ptr<LinuxReadinessAdmission> readiness;
    std::function<void()> afterCreate;
    bool destroyFails{false};
    bool healthy{true};
    std::atomic_bool authenticated{true};
    std::atomic_size_t releaseCount{0U};
    unsigned recoveryFailuresRemaining{0U};
    unsigned guardFailuresRemaining{0U};

    VpnAdapterResult releaseProtection() noexcept override
    {
        if (active) {
            return {.error = VpnAdapterError::AlreadyActive};
        }
        if (guardFailuresRemaining > 0U) {
            --guardFailuresRemaining;
            return {.error = VpnAdapterError::CleanupFailure};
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
        readiness = LinuxReadinessAdmission::current();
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
        if (recoveryFailuresRemaining > 0U) {
            --recoveryFailuresRemaining;
            return {.error = VpnAdapterError::CleanupFailure};
        }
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
        auto result = active.has_value() && active->handle == handle && healthy
            ? VpnAdapterHealth{true, authenticated.load(), true, false, 17U, 23U}
            : VpnAdapterHealth{.hardFailure = true};
        if (result.nativeAuthenticated && !LinuxReadinessAdmission::publish(readiness, [] { return true; })) {
            result = {.hardFailure = true};
        }
        if (afterHealth) {
            afterHealth();
        }
        result.confirmedEgressFailure = confirmedEgressFailure.load();
        result.egressProbeHealthy = result.probeFresh = recentEgressSuccess.load();
        return result;
    }
    std::function<void()> afterHealth;
    std::atomic<bool> confirmedEgressFailure{false};
    std::atomic<bool> recentEgressSuccess{false};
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
        ++observations_;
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
        observations_ = 0U;
    }

    std::size_t observations() const
    {
        std::scoped_lock lock(mutex_);
        return observations_;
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
    mutable std::size_t observations_{0U};
    ProfileValidityClockSample value_{1000U, 0U, std::string(64U, 'a')};
};

class MemoryValidityStore final : public ILinuxProfileValidityStore {
public:
    std::optional<std::vector<LinuxProfileValidityRecord>> load() override
    {
        if (failLoad) return std::nullopt;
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
    bool failLoad{false};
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

    std::unique_ptr<LinuxVpnAgentBackend> backend(
        std::unique_ptr<LinuxJournalObserver> journal = {},
        LinuxVpnAgentBackend::ObserveJournalSession journalBinding = {},
        const std::chrono::milliseconds journalConsumerGrace = TrafficJournalConsumerGrace)
    {
        auto registry = std::make_shared<VpnAdapterRegistry>(
            std::vector<VpnAdapterRegistration>{
                {ProtocolEngineKind::WireGuard, adapter},
            });
        auto result = std::make_unique<LinuxVpnAgentBackend>(identity, registry, clock, validityStore,
            tunnelRouteApi, std::move(journal), std::move(journalBinding),
            LinuxVpnAgentBackend::StartupRecovery::Immediate, LinuxStartupRecoveryBudget, journalConsumerGrace);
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

class BlockingRecoveryAdapter final : public FakeAdapter {
public:
    VpnAdapterResult recover() noexcept override
    {
        if (first_) {
            first_ = false;
            entered.set_value();
            resume.wait();
            return {.error = VpnAdapterError::CleanupFailure};
        }
        return FakeAdapter::recover();
    }

    std::promise<void> entered;
    std::shared_future<void> resume;

private:
    bool first_{true};
};

void deferredStartupRemainsRecoveringAndReleasesGuardsPerEngine()
{
    using namespace std::chrono_literals;
    BackendFixture fixture;
    auto blocked = std::make_shared<BlockingRecoveryAdapter>();
    std::promise<void> resume;
    blocked->resume = resume.get_future().share();
    auto entered = blocked->entered.get_future();
    auto registry = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, fixture.adapter},
        {ProtocolEngineKind::AmneziaWireGuard, blocked},
    });
    LinuxVpnAgentBackend backend(fixture.identity, registry, fixture.clock, fixture.validityStore,
        {}, {}, {}, LinuxVpnAgentBackend::StartupRecovery::Deferred);
    expect(backend.startupRecoveryPending() && fixture.adapter->recoverCount == 0U &&
        !backend.recoveryResult().complete(), "native cleanup ran before deferred startup acquired its bus name");

    backend.startRecovery();
    const bool enteredRecovery = entered.wait_for(2s) == std::future_status::ready;
    const bool busWouldReplyBusy = backend.startupRecoveryPending();
    const bool firstGuardReleased = fixture.adapter->releaseCount.load() == 1U;
    const bool blockedGuardRetained = blocked->releaseCount.load() == 0U;
    resume.set_value();
    expect(enteredRecovery && busWouldReplyBusy && firstGuardReleased && blockedGuardRetained,
        "a stalled second engine hid the startup state or blocked a proven first-engine guard release");
    const auto deadline = LinuxAgentClock::now() + 5s;
    while (backend.startupRecoveryPending() && LinuxAgentClock::now() < deadline)
        std::this_thread::sleep_for(10ms);
    expect(!backend.startupRecoveryPending() && backend.recoveryResult().complete() &&
        fixture.adapter->releaseCount.load() == 1U && blocked->releaseCount.load() == 1U,
        "deferred startup did not retry the outstanding engine and publish complete recovery");
}

void deferredStartupDisposalDoesNotEnterNativeCleanup()
{
    BackendFixture fixture;
    fixture.adapter->active = VpnInstanceDescriptor{1U, CandidateId, 42U};
    auto registry = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, fixture.adapter},
    });
    {
        LinuxVpnAgentBackend backend(fixture.identity, registry, fixture.clock, fixture.validityStore,
            {}, {}, {}, LinuxVpnAgentBackend::StartupRecovery::Deferred);
        expect(backend.startupRecoveryPending() && backend.shutdown(), "unstarted backend could not close");
    }
    expect(fixture.adapter->active && fixture.adapter->recoverCount == 0U &&
        fixture.adapter->destroyCount == 0U && fixture.adapter->releaseCount == 0U,
        "rejected startup entered native recovery before acquiring the bus name");
}

void incompleteMigrationKeepsSealedPlansInactive()
{
    using namespace std::chrono_literals;
    BackendFixture fixture;
    auto registry = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, fixture.adapter},
    });
    LinuxVpnAgentBackend backend(fixture.identity, registry, fixture.clock, fixture.validityStore,
        {}, {}, {}, LinuxVpnAgentBackend::StartupRecovery::Deferred, 100ms);
    backend.startRecovery({}, false);
    const auto deadline = LinuxAgentClock::now() + 2s;
    while (backend.startupRecoveryPending() && LinuxAgentClock::now() < deadline)
        std::this_thread::sleep_for(10ms);
    expect(backend.startupRecoveryPhase() == LinuxStartupRecoveryPhase::Failed && backend.shutdown() &&
        fixture.adapter->recoverCount == 0U && fixture.adapter->releaseCount.load() == 0U,
        "an incomplete migration reached an adapter with a potentially stale sealed plan");
}

void replacementRetriesNativeAndGuardFailuresDespiteValidityDebt()
{
    using namespace std::chrono_literals;
    class FaultGatedAdapter final : public FakeAdapter {
    public:
        VpnAdapterResult recover() noexcept override
        {
            return adapterFault.load() ? VpnAdapterResult{.error = VpnAdapterError::CleanupFailure} : FakeAdapter::recover();
        }
        VpnAdapterResult releaseProtection() noexcept override
        {
            return guardFault.load() ? VpnAdapterResult{.error = VpnAdapterError::CleanupFailure}
                                     : FakeAdapter::releaseProtection();
        }
        std::atomic_bool adapterFault{true};
        std::atomic_bool guardFault{true};
    };
    BackendFixture fixture;
    fixture.validityStore->failLoad = true;
    const auto adapter = std::make_shared<FaultGatedAdapter>();
    fixture.adapter = adapter;
    auto backend = fixture.backend();
    const auto initial = backend->recoveryResult();
    expect(initial.adapters[0].adapter == LinuxRecoveryState::Failed &&
        initial.adapters[0].guard == LinuxRecoveryState::Pending && !initial.complete() &&
        !backend->releaseOwnerResources(false).succeeded(), "adapter failure was reported as a clean release");
    const auto start = LinuxAgentClock::now();
    adapter->adapterFault.store(false);
    while (backend->recoveryResult().adapters[0].guard != LinuxRecoveryState::Failed &&
        LinuxAgentClock::now() - start < 5s) std::this_thread::sleep_for(10ms);
    const auto guardDebt = backend->recoveryResult();
    expect(guardDebt.adapters[0].adapter == LinuxRecoveryState::Absent &&
        guardDebt.adapters[0].guard == LinuxRecoveryState::Failed &&
        !backend->releaseOwnerResources(false).succeeded(), "guard-only debt was accepted as clean");
    adapter->guardFault.store(false);
    while (!backend->recoveryResult().complete() && LinuxAgentClock::now() - start < 5s)
        std::this_thread::sleep_for(10ms);
    expect(backend->recoveryResult().complete() &&
        LinuxAgentClock::now() - start >= 500ms && backend->releaseOwnerResources(false).succeeded(),
        "native and guard cleanup did not retry with observable backoff after validity storage failure");
    const auto capabilities = backend->handle(Sender, commandRequest(LocalAgentCommand::Capabilities));
    expect(capabilities.capabilities && !capabilities.capabilities->available,
        "native cleanup reopened Connect with unavailable validity storage");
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

class RecoveryAuthorizer final : public ILinuxAgentAuthorizer {
public:
    [[nodiscard]] std::optional<std::uint32_t> senderUid(const std::string&) override { return 1001U; }
    LinuxAgentAuthorizationResult authorize(const std::string& sender,
        LinuxAgentAuthorizationAction, bool allowInteraction) override
    {
        return isCanonicalLinuxUniqueSender(sender) && !allowInteraction ? LinuxAgentAuthorizationResult::Authorized
                                                     : LinuxAgentAuthorizationResult::Denied;
    }
};

std::int64_t recoveryTestNow()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

constexpr char RecoveryCommandId[] = "98765432-4321-4321-8321-987654321abc";
constexpr char ReleaseNonce[] = "98765432-4321-4321-8321-987654321abd";

LocalAgentRequestContext recoveryTestContext(std::string key = {})
{
    return {RecoveryCommandId, recoveryTestNow() + LinuxOwnerReleaseRequestLifetime.count(), std::move(key)};
}

LocalAgentRequestContext ownerReleaseTestContext(const std::string& admission)
{
    return {ReleaseNonce, recoveryTestNow() + LinuxOwnerReleaseRequestLifetime.count(),
        std::string(LinuxOwnerDisconnectKeyPrefix) + ReleaseNonce + ':' + admission};
}

#ifdef DEVOUR_TEST_AGENT_PROCESS_RECOVERY
class FixtureFenceStore final : public ILinuxSealedRecordStore {
public:
    explicit FixtureFenceStore(std::filesystem::path directory) : directory_(std::move(directory)) {}

    LinuxSealedRecordLoad load(const std::string& name) override
    {
        const auto path = directory_ / name;
        if (!std::filesystem::exists(path)) return {.error = LinuxSealedRecordStoreError::NotFound};
        std::ifstream input(path, std::ios::binary);
        if (!input) return {.error = LinuxSealedRecordStoreError::StorageFailure};
        return {std::vector<std::uint8_t>(std::istreambuf_iterator<char>(input), {})};
    }

    LinuxSealedRecordStoreError save(const std::string& name, const std::span<const std::uint8_t> record) override
    {
        std::ofstream output(directory_ / name, std::ios::binary);
        output.write(reinterpret_cast<const char*>(record.data()), static_cast<std::streamsize>(record.size()));
        return output.flush() ? LinuxSealedRecordStoreError::None : LinuxSealedRecordStoreError::StorageFailure;
    }

    LinuxSealedRecordStoreError remove(const std::string& name) override
    {
        std::error_code error;
        std::filesystem::remove(directory_ / name, error);
        return error ? LinuxSealedRecordStoreError::StorageFailure : LinuxSealedRecordStoreError::None;
    }

private:
    std::filesystem::path directory_;
};

bool configureFixtureFence(LinuxPrivilegedAgentServiceConfiguration& configuration,
    const std::filesystem::path& directory, const char busIdCharacter = 'a')
{
    return configureLinuxOwnerReleaseFenceStore(configuration, std::make_shared<FixtureFenceStore>(directory),
        std::make_shared<const SecretBytes>(std::vector<std::uint8_t>(LinuxJournalKeyBytes, 12U)),
        std::string(32U, busIdCharacter));
}

// Represent durable native resources as separate files so abrupt process exit
// cannot clean them up with destructors. Only the replacement backend removes them.
class PersistentTunnelAdapter final : public FakeAdapter {
public:
    explicit PersistentTunnelAdapter(std::filesystem::path directory) : directory_(std::move(directory)) {}

    bool exists(const char* name) const { return std::filesystem::exists(directory_ / name); }

    void install()
    {
        for (const auto name : {"guard", "nft", "tunnel"}) {
            std::ofstream marker(directory_ / name);
            expect(static_cast<bool>(marker << name << std::flush), "native resource fixture failed");
        }
    }

    VpnAdapterResult recover() noexcept override
    {
        if (exists("hung")) {
            std::this_thread::sleep_for(std::chrono::seconds(120));
        }
        if (exists("failed")) return {.error = VpnAdapterError::CleanupFailure};
        const auto tunnelRemoved = remove("tunnel");
        const auto nftRemoved = remove("nft");
        if (!tunnelRemoved || !nftRemoved) return {.error = VpnAdapterError::CleanupFailure};
        return FakeAdapter::recover();
    }

    VpnAdapterResult releaseProtection() noexcept override
    {
        if (exists("tunnel") || exists("nft") || !remove("guard")) {
            return {.error = VpnAdapterError::CleanupFailure};
        }
        return FakeAdapter::releaseProtection();
    }

private:
    bool remove(const char* name) const noexcept
    {
        std::error_code error;
        std::filesystem::remove(directory_ / name, error);
        return !error;
    }

    std::filesystem::path directory_;
};

constexpr auto FixtureStartupBudget = std::chrono::milliseconds(450);

int startupRecoveryProcess(const std::filesystem::path& directory, const bool automaticRestart)
{
    using namespace std::chrono_literals;
    BackendFixture fixture;
    auto adapter = std::make_shared<PersistentTunnelAdapter>(directory);
    auto registry = std::make_shared<VpnAdapterRegistry>(std::vector<VpnAdapterRegistration>{
        {ProtocolEngineKind::WireGuard, adapter},
    });
    auto backend = std::make_shared<LinuxVpnAgentBackend>(fixture.identity, registry, fixture.clock,
        fixture.validityStore, nullptr, nullptr, nullptr, LinuxVpnAgentBackend::StartupRecovery::Deferred,
        FixtureStartupBudget);
    LinuxPrivilegedAgentService service({}, std::make_shared<RecoveryAuthorizer>(), backend);
    backend->startRecovery();
    while (backend->startupRecoveryPhase() == LinuxStartupRecoveryPhase::Pending)
        std::this_thread::sleep_for(5ms);
    if (backend->startupRecoveryPhase() == LinuxStartupRecoveryPhase::Ready) {
        const auto frame = encodeDisconnectSessionRequest(recoveryTestContext(
            std::string(LinuxExplicitRecoveryDisconnectKeyPrefix) + RecoveryCommandId));
        const auto reply = service.exchange(Sender, frame);
        if (!reply.succeeded()) return 2;
        const auto session = decodeLocalAgentResponse(*reply.frame);
        return session.decoded() && session.value->session && session.value->session->succeeded() &&
            service.acknowledge(Sender, encodeResponseAcknowledgement(RecoveryCommandId)).succeeded() &&
            !adapter->exists("tunnel") && !adapter->exists("nft") && !adapter->exists("guard") ? 0 : 3;
    }
    const auto read = service.startupRecoveryStatus(Sender, encodeSessionStatusRequest(recoveryTestContext()),
        backend->startupRecoveryPhase());
    if (!read.succeeded()) std::_Exit(4);
    const auto failure = decodeLocalAgentResponse(*read.frame);
    if (!failure.decoded() || !failure.value->health || failure.value->health->snapshot ||
        failure.value->health->sessionError != LocalAgentSessionError::RecoveryFailure ||
        failure.value->health->adapterErrorCode != LinuxStartupRecoveryFailedCode ||
        !adapter->exists("guard")) std::_Exit(5);
    std::cout << "startup_failed guard_retained" << std::endl;
    while (!backend->startupRecoveryRetirementDue()) std::this_thread::sleep_for(5ms);
    const auto reservation = automaticRestart
        ? LinuxStartupRestartReservation::Reserved : LinuxStartupRestartReservation::AlreadyUsed;
    if (confirmLinuxStartupRecoveryRestart(reservation, [] { return true; })) std::_Exit(LinuxAgentRecoveryExitCode);
    // The exhausted generation can still accept a user command without
    // waiting for its native worker. No command means no further exits.
    std::string command;
    std::getline(std::cin, command);
    if (command != "disconnect") std::_Exit(6);
    const auto retry = encodeDisconnectSessionRequest(recoveryTestContext(
        std::string(LinuxExplicitRecoveryDisconnectKeyPrefix) + RecoveryCommandId));
    std::_Exit(service.authorizeStartupRecoveryRetry(Sender, retry) ? LinuxAgentRecoveryExitCode : 7);
}

void boundedStartupRecoveryAndExplicitStop(const bool hung)
{
    using namespace std::chrono_literals;
    const QTemporaryDir directory;
    expect(directory.isValid(), "cannot create startup recovery fixture directory");
    const std::filesystem::path path = directory.path().toStdWString();
    const auto fault = path / (hung ? "hung" : "failed");
    { std::ofstream marker(fault); marker << "fault"; }
    PersistentTunnelAdapter(path).install();
    const auto launch = [&](QProcess& process, const bool permit) {
        process.start(QCoreApplication::applicationFilePath(), {QStringLiteral("--startup-recovery"),
            directory.path(), permit ? QStringLiteral("first") : QStringLiteral("replacement")});
        expect(process.waitForStarted(5000), "startup recovery child did not start");
    };
    const auto observedFailureNotice = [](QProcess& process) {
        const auto deadline = LinuxAgentClock::now() + 4s;
        QByteArray output;
        do {
            output += process.readAllStandardOutput();
            if (output.contains("startup_failed guard_retained")) return true;
            if (process.state() == QProcess::NotRunning) break;
            process.waitForReadyRead(100);
        } while (LinuxAgentClock::now() < deadline);
        std::cerr << "startup fixture did not report typed failure, child exit=" << process.exitCode() << " stderr="
                  << process.readAllStandardError().toStdString() << '\n';
        return false;
    };
    QProcess first;
    const auto started = LinuxAgentClock::now();
    launch(first, true);
    expect(observedFailureNotice(first) &&
        first.waitForFinished(4500) && first.exitCode() == LinuxAgentRecoveryExitCode && first.exitStatus() == QProcess::NormalExit,
        "fault did not produce observable terminal status followed by exit 75");
    const auto escalated = LinuxAgentClock::now() - started;
    expect(escalated >= FixtureStartupBudget + LinuxStartupRecoveryFailureNotice &&
        escalated < 5s && std::filesystem::exists(path / "guard"), "startup escalation missed its bound or removed protection");
    QProcess replacement;
    launch(replacement, false);
    expect(observedFailureNotice(replacement) &&
        !replacement.waitForFinished(2300) && std::filesystem::exists(path / "guard"),
        "persistent fault caused another automatic retirement or silently dropped its guard");
    expect(std::filesystem::remove(fault) && replacement.write("disconnect\n") == 11 &&
        replacement.waitForFinished(4500) && replacement.exitCode() == LinuxAgentRecoveryExitCode,
        "authorized Stop could not retire the exhausted generation");
    QProcess recovered;
    launch(recovered, false);
    expect(recovered.waitForFinished(5000) && recovered.exitStatus() == QProcess::NormalExit &&
        recovered.exitCode() == 0 && !std::filesystem::exists(path / "guard") &&
        !std::filesystem::exists(path / "tunnel") && !std::filesystem::exists(path / "nft"),
        "authorized replacement did not confirm a clean network");
    std::cout << "[OBSERVE] startup " << (hung ? "hang" : "returned failure") << " escalated in "
        << std::chrono::duration_cast<std::chrono::milliseconds>(escalated).count()
        << " ms; authorized retry confirmed native stand-ins and guard absent\n";
}

int stallCallForRecoveryTest(const std::filesystem::path& directory, const bool foreignHealth)
{
    using namespace std::chrono_literals;
    BackendFixture fixture;
    const auto adapter = std::make_shared<PersistentTunnelAdapter>(directory);
    fixture.adapter = adapter;
    const std::shared_ptr<LinuxVpnAgentBackend> backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    LinuxPrivilegedAgentServiceConfiguration configuration;
    if (!configureFixtureFence(configuration, directory)) std::_Exit(2);
    LinuxPrivilegedAgentService service(std::move(configuration), std::make_shared<RecoveryAuthorizer>(), backend);
    constexpr auto foreignSender = ":1.99";
    LinuxPrivilegedAgentCall call;
    std::promise<void> entered;
    auto ready = entered.get_future();
    thread_local bool foreignHealthCall = false;
    const auto stall = [&] {
        entered.set_value();
        std::this_thread::sleep_for(120s);
    };
    const auto connect = encodeConnectSessionRequest(
        recoveryTestContext(std::string("connect-session:") + RecoveryCommandId), selection());
    if (foreignHealth) {
        adapter->afterHealth = [&] {
            if (foreignHealthCall) stall();
        };
        const auto response = service.exchange(Sender, connect);
        if (!response.succeeded() ||
            !service.acknowledge(Sender, encodeResponseAcknowledgement(RecoveryCommandId)).succeeded()) std::_Exit(2);
        adapter->install();
    } else {
        adapter->afterCreate = [&] {
            adapter->install();
            stall();
        };
    }
    std::thread worker([&] {
        if (foreignHealth) {
            foreignHealthCall = true;
            static_cast<void>(service.exchange(foreignSender, encodeSessionHealthRequest(recoveryTestContext())));
        } else {
            static_cast<void>(service.exchange(Sender, connect));
        }
        static_cast<void>(call.finish());
    });
    if (ready.wait_for(4s) != std::future_status::ready) std::_Exit(2);
    const auto admission = service.connectAdmission(Sender, RecoveryCommandId);
    if (admission.empty() || !service.connectAdmission(foreignSender, RecoveryCommandId).empty()) std::_Exit(3);
    const auto stopFrame = [&] {
        return encodeDisconnectSessionRequest(ownerReleaseTestContext(admission));
    };
    // Both senders pass PolicyKit. Neither a forged owner key nor an
    // unrelated captured call grants the other sender retirement authority.
    if (service.retireForOwnerRelease(foreignSender, stopFrame(), call) || !call.busy()) std::_Exit(3);
    auto expired = ownerReleaseTestContext(admission);
    expired.deadlineUnixMilliseconds = recoveryTestNow() - 1;
    if (service.retireForOwnerRelease(Sender, encodeDisconnectSessionRequest(expired), call) ||
        service.retireForOwnerRelease(Sender, encodeDisconnectSessionRequest(
            recoveryTestContext(std::string("disconnect-session:") + RecoveryCommandId)), call)) std::_Exit(3);
    if (service.retireForOwnerRelease(Sender, stopFrame(), call)) {
        std::_Exit(LinuxAgentRecoveryExitCode);
    }
    std::_Exit(4);
}

void stalledCallIsRetiredBeforeReplacementConfirmsTeardown(const bool foreignHealth)
{
    using namespace std::chrono_literals;
    QTemporaryDir directory;
    expect(directory.isValid(), "cannot create recovery fixture directory");
    const auto started = LinuxAgentClock::now();
    QProcess predecessor;
    predecessor.start(QCoreApplication::applicationFilePath(),
        {foreignHealth ? QStringLiteral("--stall-foreign-health") : QStringLiteral("--stall-connect"), directory.path()});
    expect(predecessor.waitForStarted(5000) && predecessor.waitForFinished(20000), "stalled privileged process did not exit");
    expect(predecessor.exitStatus() == QProcess::NormalExit && predecessor.exitCode() == LinuxAgentRecoveryExitCode,
        "only the authorized retirement path may exit the predecessor, observed " +
            std::to_string(predecessor.exitCode()) + " " + predecessor.readAllStandardError().toStdString());

    BackendFixture fixture;
    auto adapter = std::make_shared<PersistentTunnelAdapter>(directory.path().toStdWString());
    expect(adapter->exists("tunnel") && adapter->exists("nft") && adapter->exists("guard"),
        "the fixture did not leave all three resources behind on retirement");
    fixture.adapter = adapter;
    const std::shared_ptr<LinuxVpnAgentBackend> backend = fixture.backend();
    const std::filesystem::path path = directory.path().toStdWString();
    LinuxPrivilegedAgentServiceConfiguration configuration;
    LinuxPrivilegedAgentServiceConfiguration foreignBus;
    expect(configureFixtureFence(foreignBus, path, 'b') && !foreignBus.restoredFence,
        "fence crossed D-Bus daemon identity");
    expect(configureFixtureFence(configuration, path) && configuration.restoredFence &&
        configuration.restoredFence->owner.sender == Sender &&
        std::ranges::any_of(configuration.restoredFence->owner.nonce, [](auto byte) { return byte != 0; }),
        "owner fence did not survive retirement");
    const auto admission = linuxAdmissionNonce(configuration.restoredFence->owner);
    LinuxPrivilegedAgentService replacement(std::move(configuration), std::make_shared<RecoveryAuthorizer>(), backend);
    expect(replacement.acknowledge(Sender, encodeResponseAcknowledgement(RecoveryCommandId)).error ==
        LinuxPrivilegedAgentServiceError::AcknowledgementRejected, "replacement accepted the retired Connect acknowledgement");
    constexpr auto manualRequestId = "98765432-4321-4321-8321-987654321abe";
    const auto manualStop = encodeDisconnectSessionRequest({.requestId = manualRequestId,
        .deadlineUnixMilliseconds = recoveryTestNow() + LinuxOwnerReleaseRequestLifetime.count(),
        .idempotencyKey = std::string(LinuxExplicitRecoveryDisconnectKeyPrefix) + manualRequestId});
    const auto manual = replacement.exchange(":1.98", manualStop);
    const auto manualStatus = manual.succeeded() ? decodeLocalAgentResponse(*manual.frame)
                                                : LocalAgentDecodeResult<LocalAgentWireResponse>{};
    expect(manualStatus.decoded() && manualStatus.value->session && manualStatus.value->session->succeeded() &&
        replacement.acknowledge(":1.98", encodeResponseAcknowledgement(manualRequestId)).succeeded(),
        "authorized recovery Stop did not get clean proof while the restored owner fence awaited its ACK");
    const auto frame = encodeDisconnectSessionRequest(ownerReleaseTestContext(admission));
    expect(!replacement.exchange(":1.99", frame).succeeded(), "replacement accepted a non-owner's release");
    expect(replacement.exchange(Sender, frame).succeeded(), "replacement did not answer release command");
    const auto proof = replacement.acknowledge(Sender, encodeResponseAcknowledgement(ReleaseNonce));
    expect(proof.succeeded(), "replacement did not acknowledge release proof");
    const auto decoded = decodeLocalAgentResponse(*proof.frame);
    expect(decoded.decoded() && decoded.value->session && decoded.value->session->succeeded() &&
        decoded.value->session->state == LocalAgentConnectionState::Disconnected &&
        !decoded.value->session->selection, "replacement did not prove a clean session in its ACK");
    expect(!adapter->exists("tunnel") && !adapter->exists("nft") && !adapter->exists("guard"),
        "replacement proof left a native resource behind");
    expect(!replacement.acknowledge(Sender, encodeResponseAcknowledgement(RecoveryCommandId)).succeeded(),
        "the completed release receipt accepted an obsolete Connect ACK");
    LinuxPrivilegedAgentServiceConfiguration afterAck;
    expect(configureFixtureFence(afterAck, path) && !afterAck.restoredFence &&
        afterAck.restoredReceipts.contains({Sender, ReleaseNonce}), "final ACK did not replace the durable fence with its receipt");
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(LinuxAgentClock::now() - started);
    expect(elapsed < LinuxOwnerReleaseBudget, "retirement and teardown exceeded 65 seconds");

    // Simulate the next retirement with a new admission nonce. The next
    // daemon can serve the old immutable receipt while the new owner is fenced.
    LinuxAgentReleaseFence nextFence{{.sender = ":1.99", .nonce = {1U}}, LinuxAgentClock::now() + LinuxOwnerReleaseBudget};
    expect(afterAck.saveReleaseState(nextFence, afterAck.restoredReceipts), "could not persist a later owner's fence");
    LinuxPrivilegedAgentServiceConfiguration restarted;
    expect(configureFixtureFence(restarted, path) && restarted.restoredFence &&
        restarted.restoredFence->owner == nextFence.owner, "later owner's fence did not survive");
    LinuxPrivilegedAgentService secondReplacement(std::move(restarted), std::make_shared<RecoveryAuthorizer>(), backend);
    const auto historical = secondReplacement.replayOwnerRelease(
        Sender, encodeResponseAcknowledgement(ReleaseNonce), true);
    expect(historical && historical->frame == proof.frame, "replacement lost the prior owner's completed ACK");
    expect(configureFixtureFence(foreignBus, path, 'b') && !foreignBus.restoredFence && foreignBus.restoredReceipts.empty(),
        "completed proof crossed D-Bus daemon identity");
    auto expiredReceipts = afterAck.restoredReceipts;
    expiredReceipts.begin()->second = LinuxAgentClock::now() - 1s;
    expect(afterAck.saveReleaseState(std::nullopt, expiredReceipts), "could not store expired proof fixture");
    LinuxPrivilegedAgentServiceConfiguration expired;
    expect(configureFixtureFence(expired, path) && expired.restoredReceipts.empty(),
        "expired receipt survived state restoration");

    std::cout << "[OBSERVE] 120-second " << (foreignHealth ? "foreign SessionHealth" : "owner Connect")
        << " handler, predecessor exit=" << predecessor.exitCode()
        << ", replacement teardown and acknowledged proof in " << elapsed.count() << " ms\n";
}

void ownerProcessDeadlineCoversShutdownJoin()
{
    using namespace std::chrono_literals;
    QProcess owner;
    owner.start(QCoreApplication::applicationFilePath(), {QStringLiteral("--stall-owner-join")});
    expect(owner.waitForStarted(5000) && owner.waitForFinished(5000) &&
        owner.exitStatus() == QProcess::NormalExit && owner.exitCode() == 0,
        "shutdown join outlived the owner deadline or changed its confirmed result");
}
#endif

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
        // A test that moves the clock must not outrun the readiness deadline of the new tunnel.
        const auto ready = backend->handle(":1.92", commandRequest(LocalAgentCommand::SessionHealth));
        expect(ready.health && ready.health->succeeded(), "active replay fixture is not ready");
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
    const auto foreignConnect = f.backend->handle(":1.91", connectWireRequest());
    const auto ownerConnect = f.backend->handle(Sender, connectWireRequest());
    expect(foreignConnect.session && !foreignConnect.session->succeeded() &&
               foreignConnect.session->sessionError == LocalAgentSessionError::SelectionMismatch &&
               ownerConnect.session && ownerConnect.session->succeeded() &&
               ownerConnect.session->selection == selection(),
           "a matching Connect replay must distinguish the owner from a second sender");
    expect(f.backend->handle(":1.91", disconnectWireRequest(LinuxHeldDisconnectKeyPrefix)).error ==
               LocalAgentError::Rejected,
           "a non-owner's failed held Connect could disconnect the original tunnel during cleanup");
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
    const auto stopped = f.backend->handle(Sender, disconnectWireRequest(LinuxHeldDisconnectKeyPrefix));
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

void confirmedEgressFailureRetainsNativeHealth()
{
    ActiveReplayFixture f;
    f.fixture.adapter->confirmedEgressFailure = true;
    const auto read = [&](const LocalAgentCommand command) {
        const auto response = f.backend->handle(":1.92", commandRequest(command));
        auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
        expect(decoded.decoded(), "Linux health reply could not be decoded");
        return std::move(*decoded.value);
    };
    const auto outage = read(LocalAgentCommand::EgressHealth);
    expect(outage.counterHealth && outage.counterHealth->succeeded() &&
        outage.counterHealth->adapterErrorCode == "egress_probe_failed" &&
        outage.counterHealth->snapshot->selection == selection() && outage.counterHealth->snapshot->engineHealthy &&
        outage.counterHealth->snapshot->nativeAuthenticated && !outage.counterHealth->snapshot->hardFailure &&
        f.fixture.adapter->destroyCount == 0U, "confirmed egress outage lost its bound diagnostic or native lifetime");
    const auto legacy = read(LocalAgentCommand::SessionHealth);
    expect(legacy.health && legacy.health->adapterErrorCode.empty(), "egress outage changed legacy session health");
    f.fixture.adapter->confirmedEgressFailure = false;
    f.fixture.adapter->recentEgressSuccess = true;
    const auto recovery = read(LocalAgentCommand::EgressHealth);
    expect(recovery.counterHealth && recovery.counterHealth->succeeded() &&
        recovery.counterHealth->adapterErrorCode.empty() && recovery.counterHealth->snapshot->probeFresh &&
        recovery.counterHealth->snapshot->egressProbeHealthy, "fresh egress recovery did not survive the wire");
}

void activeLeaseRenewalKeepsTheInstance()
{
    ActiveReplayFixture f;
    auto renewed = validity();
    renewed.offlineUsableUntilUnixSeconds += 100U;
    renewed.continueExistingUntilUnixSeconds += 100U;
    ++renewed.epoch;
    const auto request = [&] {
        return stageWireRequest(f.fixture.identity->identity, renewed, 43U);
    };
    auto removed = request();
    removed.stageProfile->candidates.erase(removed.stageProfile->candidates.begin());
    expect(f.backend->handle(":1.91", std::move(removed)).error == LocalAgentError::Rejected,
           "renewal accepted a removed live entry");
    auto changed = request();
    auto& candidate = changed.stageProfile->candidates.front();
    auto sealed = sealCredentialEnvelope(f.fixture.identity->identity,
        credentialEnvelopeContext(*changed.stageProfile, candidate), wireGuardPlaintext(51822U));
    expect(sealed.sealed(), "could not seal changed test configuration");
    candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
    expect(f.backend->handle(":1.91", std::move(changed)).error == LocalAgentError::Rejected,
           "renewal accepted changed live credentials");
    f.expectHeld();

    auto incoming = request();
    auto replay = decodeStageProfilePayload(encodeStageProfilePayload(*incoming.stageProfile));
    expect(replay.decoded(), "renewal replay fixture could not be decoded");
    const auto id = incoming.context.requestId;
    expect(f.backend->handle(":1.91", std::move(incoming)).error == LocalAgentError::None,
           "higher-version live renewal was rejected");
    f.expectHeld(false);
    f.backend->abandon(":1.91", id);
    f.expectHeld();
    auto exact = request();
    exact.stageProfile = std::move(replay.value);
    expect(f.backend->handle(":1.91", std::move(exact)).error == LocalAgentError::None &&
               f.backend->acknowledge(":1.91", id), "live renewal could not be acknowledged");

    f.fixture.clock->set(1000U, 200000U);
    auto expected = selection();
    expected.manifestVersion = 43U;
    const auto status = f.backend->handle(":1.92", commandRequest(LocalAgentCommand::SessionStatus));
    const auto route = f.backend->handle(":1.92", commandRequest(LocalAgentCommand::GetTunnelRoute));
    expect(status.session && status.session->selection == expected && route.tunnelRoute &&
               route.tunnelRoute->selection == expected && f.fixture.adapter->active == f.held &&
               f.fixture.adapter->createCount == 1U && f.fixture.adapter->destroyCount == 0U &&
               f.fixture.adapter->releaseCount == 0U, "renewal replaced or lost the live tunnel");
    f.fixture.clock->set(1000U, 300000U);
    awaitCleanup(f.fixture.adapter->destroyCount);

    ActiveReplayFixture abandoned;
    auto newer = stageWireRequest(abandoned.fixture.identity->identity, renewed, 43U);
    expect(abandoned.backend->handle(":1.91", std::move(newer)).error == LocalAgentError::None,
           "ignored renewal fixture failed to stage");
    abandoned.backend->abandon(":1.91", id);
    const auto stopped = abandoned.backend->handle(Sender, disconnectWireRequest());
    const auto reconnect = abandoned.backend->handle(Sender, connectWireRequest());
    expect(stopped.session && stopped.session->succeeded() && reconnect.session &&
               reconnect.session->sessionError == LocalAgentSessionError::ProfileNotApplied &&
               abandoned.fixture.adapter->createCount == 1U,
           "Stop allowed the old durable version to reconnect after an abandoned renewal");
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

    BackendFixture storageFailure;
    auto storageBackend = storageFailure.backend();
    stageValidProfile(storageFailure, *storageBackend);
    storageFailure.adapter->afterCreate = [&] {
        storageFailure.validityStore->failSave = true;
        storageFailure.clock->set(1100U, 100000U);
    };
    const auto expired = storageBackend->handle(Sender, connectWireRequest());
    expect(expired.session && !expired.session->succeeded(), "storage-failed Connect succeeded");
    awaitCleanup(storageFailure.adapter->releaseCount);
    expect(storageBackend->releaseOwnerResources(false).succeeded(),
        "storage failure detected during Connect stranded the predecessor guard");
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

void watchdogRetiresHeadlessUnreadyConnection()
{
    for (const bool guarded : {false, true}) {
        BackendFixture fixture;
        fixture.adapter->authenticated = false;
        auto backend = fixture.backend();
        auto stage = stageWireRequest(fixture.identity->identity);
        const auto stageId = stage.context.requestId;
        expect(backend->handle(Sender, std::move(stage)).error == LocalAgentError::None &&
            backend->acknowledge(Sender, stageId), "readiness fixture stage failed");
        auto request = connectWireRequest();
        const auto requestId = request.context.requestId;
        request.linuxKillSwitchRequested = guarded;
        expect(backend->handle(Sender, std::move(request)).session->succeeded() &&
            backend->acknowledge(Sender, requestId), "readiness fixture Connect failed");
        backend->abandon(Sender, requestId);
        fixture.clock->set(1000U + DefaultConnectGraceSeconds, DefaultConnectGraceSeconds * 1000U);
        awaitCleanup(fixture.adapter->destroyCount);
        const auto status = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionStatus));
        expect(status.session && status.session->state == LocalAgentConnectionState::Disconnected &&
            fixture.adapter->releaseCount.load() == 0U,
            "readiness timeout did not retire the engine with its protection choice intact");
    }
}

void nativeReadinessSurvivesDeadlineBeforeHealthReturns()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    auto stage = stageWireRequest(fixture.identity->identity);
    const auto stageId = stage.context.requestId;
    expect(backend->handle(Sender, std::move(stage)).error == LocalAgentError::None &&
        backend->acknowledge(Sender, stageId), "readiness fixture stage failed");
    auto request = connectWireRequest();
    const auto requestId = request.context.requestId;
    expect(backend->handle(Sender, std::move(request)).session->succeeded() &&
        backend->acknowledge(Sender, requestId), "readiness fixture Connect failed");
    fixture.adapter->afterHealth = [&] {
        fixture.clock->set(1000U + DefaultConnectGraceSeconds, DefaultConnectGraceSeconds * 1000U);
        const auto limit = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (fixture.clock->observations() < 2U && std::chrono::steady_clock::now() < limit) {
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
    };
    const auto response = backend->handle(Sender, commandRequest(LocalAgentCommand::SessionHealth));
    expect(fixture.clock->observations() >= 2U && fixture.adapter->destroyCount.load() == 0U &&
        response.health && response.health->snapshot && response.health->snapshot->nativeAuthenticated,
        "readiness expiry tore down a proven active binding before health could return");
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

void orderlyShutdownReleasesGuardWithoutGui()
{
    BackendFixture fixture;
    auto backend = fixture.backend();
    stageValidProfile(fixture, *backend);
    auto request = connectWireRequest();
    const auto id = request.context.requestId;
    auto protectedRequest = encodeLinuxProtectedConnectSessionRequest(request.context, *request.sessionSelection, {});
    expect(!decodeLocalAgentRequest(protectedRequest).decoded(),
        "Windows-compatible wire decoder admitted Linux protection override");
    auto decoded = decodeLocalAgentRequest(protectedRequest, true);
    expect(decoded.decoded() && decoded.value->linuxKillSwitchRequested,
        "Linux Connect did not carry its explicit kill switch");
    expect(backend->handle(Sender, std::move(*decoded.value)).session->succeeded() &&
        backend->acknowledge(Sender, id), "protected session could not be established");
    expect(backend->shutdown() && fixture.adapter->destroyCount.load() == 1U &&
        fixture.adapter->releaseCount.load() == 1U,
        "orderly unattended shutdown stranded idle protection");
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
               oldConnect.session->sessionError == LocalAgentSessionError::ProfileNotApplied &&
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
                   LocalAgentSessionError::ProfileNotApplied &&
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
    const auto prepared = backend->handle(":1.92", commandRequest(LocalAgentCommand::SessionStatus));
    expect(prepared.session && !prepared.session->succeeded(),
        "a second caller received clean status while the native Connect was prepared");
    backend->abandon(Sender, connectId);
    expect(
        fixture.adapter->destroyCount == 1U &&
            !fixture.adapter->active.has_value(),
        "abandoned generic connect leaked an adapter");
    const auto released = backend->releaseOwnerResources(true);
    expect(released.succeeded() && fixture.adapter->releaseCount == 1U,
        "owner disconnect did not release protection before acknowledgement");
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

class EmptySource final : public ILinuxJournalSource {
public:
    int open() noexcept override { return 0; }
    LinuxJournalRead read(std::span<std::uint8_t>) noexcept override { return {}; }
    void close() noexcept override {}
};

void deviceRoutingRulesRefuseOtherEnginesAndJournalStaysSessionScoped()
{
    std::atomic_bool tableInstalled{true};
    auto& journal = TrafficJournal::instance();
    auto observer = std::make_unique<LinuxJournalObserver>(journal, [&](const std::optional<LinuxJournalCapture> tunnelIndex) {
        tableInstalled.store(tunnelIndex.has_value());
        return std::string{};
    }, std::make_unique<EmptySource>());
    BackendFixture fixture;
    auto backend = fixture.backend(std::move(observer),
        [](const ProtocolEngineKind engine, const std::uint64_t generation,
            const std::uint32_t index, VpnInstanceHandle) {
            return LinuxJournalSession{engine, generation, index, 1U, 120U, 0U,
                LinuxJournalUnderlay{.endpoint = {WireGuardIpAddress{.bytes = {198U, 51U, 100U, 1U}}, 51820U}}};
        });
    expect(!tableInstalled.load(), "stale journal table survived backend fixture startup");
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
    expect(enabled.trafficJournal && enabled.trafficJournal->state == TrafficJournalState::NotConnected &&
               enabled.trafficJournal->entries.empty() && !tableInstalled.load() &&
               backend->acknowledge(Sender, enabled.requestId), "journal switch was not applied");

    const auto connected = backend->connect(Sender, connectWith(SplitTunnelPolicy{}), [] { return std::optional{1001U}; });
    expect(connected.session && connected.session->succeeded() && fixture.adapter->createCount == 1U &&
               !tableInstalled.load() && backend->acknowledge(Sender, connected.requestId) &&
               tableInstalled.load() && !LinuxDeviceRoutingRules::current(),
           "full-tunnel connect with an explicit Off policy failed");
    const auto now = trafficJournalNowMilliseconds();
    journal.record({.unixMilliseconds = now, .network = "tcp", .destination = "203.0.113.5:443",
        .domain = "example.ru", .rule = "split", .outbound = "direct", .app = "browser", .engine = "wireguard"});
    const auto read = backend->handle(Sender, journalRequest(std::nullopt));
    const auto readDecoded = decodeLocalAgentResponse(encodeLocalAgentResponse(read));
    expect(readDecoded.decoded() && readDecoded.value->trafficJournal &&
               readDecoded.value->trafficJournal->state == TrafficJournalState::Recording &&
               readDecoded.value->trafficJournal->entries.size() == 1U &&
               readDecoded.value->trafficJournal->entries.front().domain == "example.ru" &&
               readDecoded.value->trafficJournal->entries.front().outbound == "direct" &&
               readDecoded.value->trafficJournal->entries.front().engine == "wireguard" &&
               backend->acknowledge(Sender, read.requestId),
           "journal entry did not reach the GUI wire");
    const auto stopped = backend->handle(Sender, disconnectWireRequest());
    expect(stopped.session && stopped.session->state == LocalAgentConnectionState::Disconnected &&
               backend->acknowledge(Sender, stopped.requestId), "disconnect failed");
    const auto afterStop = backend->handle(Sender, journalRequest(std::nullopt));
    expect(afterStop.trafficJournal && afterStop.trafficJournal->entries.empty() && !tableInstalled.load() &&
               afterStop.trafficJournal->state == TrafficJournalState::NotConnected,
           "ended session destinations outlived the session");
    journal.setEnabled(false);
    const auto protection = backend->handle(Sender, commandRequest(LocalAgentCommand::ProtectionStatus));
    const auto protectionDecoded = decodeLocalAgentResponse(encodeLocalAgentResponse(protection));
    expect(protectionDecoded.decoded() && protectionDecoded.value->error == LocalAgentError::CapabilityUnavailable &&
               !protectionDecoded.value->health && !protectionDecoded.value->protection,
           "ProtectionStatus was not an explicit Linux capability refusal");
}

void journalRecordingEndsWithoutRequests()
{
    using namespace std::chrono_literals;
    std::atomic_bool tableInstalled{false};
    auto& journal = TrafficJournal::instance();
    auto observer = std::make_unique<LinuxJournalObserver>(journal, [&](const std::optional<LinuxJournalCapture> capture) {
        tableInstalled.store(capture.has_value());
        return std::string{};
    }, std::make_unique<EmptySource>());
    BackendFixture fixture;
    auto backend = fixture.backend(std::move(observer),
        [](const ProtocolEngineKind engine, const std::uint64_t generation, const std::uint32_t index, VpnInstanceHandle) {
            return LinuxJournalSession{engine, generation, index, 1U, 120U, 0U,
                LinuxJournalUnderlay{.endpoint = {WireGuardIpAddress{.bytes = {198U, 51U, 100U, 1U}}, 51820U}}};
        }, 1500ms);
    const auto ask = [&](const std::optional<bool> enabled) {
        auto request = commandRequest(LocalAgentCommand::TrafficJournal);
        auto decoded = decodeLocalAgentRequest(encodeTrafficJournalRequest(request.context,
            TrafficJournalQuery{.since = 0U, .setEnabled = enabled}));
        const auto answer = backend->handle(Sender, std::move(*decoded.value));
        expect(answer.trafficJournal && backend->acknowledge(Sender, answer.requestId), "journal request failed");
        return answer.trafficJournal->state;
    };
    auto stage = stageWireRequest(fixture.identity->identity);
    const auto stageId = stage.context.requestId;
    expect(backend->handle(Sender, std::move(stage)).error == LocalAgentError::None &&
               backend->acknowledge(Sender, stageId), "journal lease fixture stage failed");
    const auto connected = backend->connect(Sender, connectWireRequest(), [] { return std::optional{1001U}; });
    expect(connected.session && connected.session->succeeded() && backend->acknowledge(Sender, connected.requestId),
        "journal lease fixture connect failed");
    expect(ask(true) == TrafficJournalState::Recording && tableInstalled.load(), "the journal did not start");
    // The window went away without turning the journal off.
    const auto started = std::chrono::steady_clock::now();
    while (tableInstalled.load() && std::chrono::steady_clock::now() - started < 10s) std::this_thread::sleep_for(20ms);
    expect(!tableInstalled.load() && std::chrono::steady_clock::now() - started >= 1s && journal.enabled(),
        "recording did not end with its last reader");
    expect(ask(std::nullopt) == TrafficJournalState::Recording && tableInstalled.load(),
        "the next request did not start the journal again");
    journal.setEnabled(false);
}

void ownerFenceRetiresForeignStageAndRequiresJournalAbsenceAtAck()
{
    using namespace std::chrono_literals;
    constexpr auto other = ":1.92";
    constexpr auto third = ":1.93";
    std::atomic_bool tableInstalled{false};
    std::atomic_bool failDelete{false};
    auto& journal = TrafficJournal::instance();
    auto observer = std::make_unique<LinuxJournalObserver>(journal, [&](const std::optional<LinuxJournalCapture> tunnelIndex) {
        if (!tunnelIndex && failDelete.load()) return std::string("fixture deletion failed");
        tableInstalled.store(tunnelIndex.has_value());
        return std::string{};
    }, std::make_unique<EmptySource>());
    BackendFixture fixture;
    const std::shared_ptr<LinuxVpnAgentBackend> backend = fixture.backend(std::move(observer),
        [](const ProtocolEngineKind engine, const std::uint64_t generation, const std::uint32_t index, VpnInstanceHandle) {
            return LinuxJournalSession{engine, generation, index, 1U, 120U, 0U,
                LinuxJournalUnderlay{.endpoint = {WireGuardIpAddress{.bytes = {198U, 51U, 100U, 1U}}, 51820U}}};
        });
    journal.setEnabled(true);
    auto authorizer = std::make_shared<RecoveryAuthorizer>();
    LinuxPrivilegedAgentService service({}, authorizer, backend);
    auto stage = stageWireRequest(fixture.identity->identity);
    stage.context.deadlineUnixMilliseconds = recoveryTestNow() + LinuxAgentRequestTimeout.count();
    const auto stageFrame = encodeStageProfileRequest(stage.context, *stage.stageProfile);
    const auto stageAck = encodeResponseAcknowledgement(stage.context.requestId);
    expect(service.exchange(Sender, stageFrame).succeeded() && service.acknowledge(Sender, stageAck).succeeded(),
        "owner could not stage its profile");
    const auto connect = connectWireRequest();
    const auto connectFrame = encodeConnectSessionRequest(
        recoveryTestContext(connect.context.idempotencyKey), *connect.sessionSelection);
    const auto connected = service.exchange(Sender, connectFrame);
    expect(connected.succeeded() && service.acknowledge(Sender, encodeResponseAcknowledgement(RecoveryCommandId)).succeeded() &&
        tableInstalled.load(), "owner did not connect with journal enabled");
    const auto stagedByOther = service.exchange(other, stageFrame);
    expect(stagedByOther.succeeded() && decodeLocalAgentResponse(*stagedByOther.frame).value->error == LocalAgentError::None,
        "foreign client did not prepare the exact held profile");
    expect(authorizer->authorize(other, LinuxAgentAuthorizationAction::Disconnect, false) == LinuxAgentAuthorizationResult::Authorized,
        "the non-owner must pass PolicyKit in this fixture");
    const auto admission = service.connectAdmission(Sender, RecoveryCommandId);
    expect(!admission.empty(), "admitted owner nonce is unavailable");
    const auto stop = [&] { return encodeDisconnectSessionRequest(ownerReleaseTestContext(admission)); };
    expect(service.exchange(other, stop()).error == LinuxPrivilegedAgentServiceError::AuthorizationFailure,
        "authorized non-owner fenced another sender's session");
    auto stale = ownerReleaseTestContext(admission);
    stale.deadlineUnixMilliseconds = recoveryTestNow() - 1;
    expect(service.exchange(Sender, encodeDisconnectSessionRequest(stale)).error == LinuxPrivilegedAgentServiceError::DeadlineRejected,
        "stale owner release was accepted");
    failDelete.store(true);
    const auto started = LinuxAgentClock::now();
    expect(service.exchange(Sender, stop()).succeeded(), "owner release exchange was refused");
    const auto ack = encodeResponseAcknowledgement(ReleaseNonce);
    expect(!service.acknowledge(other, stageAck).succeeded() && !service.acknowledge(other, ack).succeeded() &&
        service.exchange(third, stageFrame).error == LinuxPrivilegedAgentServiceError::Conflict,
        "foreign prepared ACK or a new Stage crossed the release fence");
    const auto blocked = service.acknowledge(Sender, ack);
    const auto debt = blocked.succeeded() ? decodeLocalAgentResponse(*blocked.frame) : LocalAgentDecodeResult<LocalAgentWireResponse>{};
    expect(debt.decoded() && debt.value->health && debt.value->health->sessionError == LocalAgentSessionError::RecoveryRequired &&
        backend->recoveryResult().journalTable == LinuxRecoveryState::Failed && tableInstalled.load(),
        "owner ACK treated the retained inet devour_journal table as absent");

    // Exchange still reports cleanup debt. Allow native retry while the final
    // ACK is outstanding and verify that the ACK carries the updated state.
    expect(service.exchange(Sender, stop()).succeeded(), "owner could not retry release");
    failDelete.store(false);
    while (!backend->recoveryResult().complete() && LinuxAgentClock::now() - started < 5s)
        std::this_thread::sleep_for(10ms);
    expect(service.exchange(third, connectFrame).error == LinuxPrivilegedAgentServiceError::Conflict,
        "clean native state lifted the fence before the final ACK");
    const auto completed = service.acknowledge(Sender, ack);
    expect(completed.succeeded() && decodeLocalAgentResponse(*completed.frame).value->session->succeeded() &&
        !tableInstalled.load() && backend->recoveryResult().journalTable == LinuxRecoveryState::Absent &&
        LinuxAgentClock::now() - started < LinuxOwnerReleaseBudget, "final ACK did not prove prompt, complete release");
    expect(!service.acknowledge(other, stageAck).succeeded() && service.exchange(third, stageFrame).succeeded(),
        "lost ACK revived a retired operation or the final owner ACK did not reopen admission");
}

} // namespace

int main([[maybe_unused]] int argc, [[maybe_unused]] char* argv[])
{
#ifdef DEVOUR_TEST_AGENT_PROCESS_RECOVERY
    const QCoreApplication application(argc, argv);
    const auto arguments = application.arguments();
    if (arguments.size() == 4 && arguments[1] == QStringLiteral("--startup-recovery"))
        return startupRecoveryProcess(arguments[2].toStdWString(), arguments[3] == QStringLiteral("first"));
    if (arguments.size() == 3 && (arguments[1] == QStringLiteral("--stall-connect") ||
        arguments[1] == QStringLiteral("--stall-foreign-health"))) {
        return stallCallForRecoveryTest(arguments[2].toStdWString(), arguments[1] == QStringLiteral("--stall-foreign-health"));
    }
    if (arguments.size() == 2 && arguments[1] == QStringLiteral("--stall-owner-join")) {
        using namespace std::chrono_literals;
        static std::atomic<int> result{EXIT_FAILURE};
        armLinuxOwnerProcessExit(LinuxAgentClock::now() + 500ms, result);
        result.store(0, std::memory_order_release);
        std::thread blocked([] { std::this_thread::sleep_for(120s); });
        blocked.join();
        return 2;
    }
#endif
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
        {"active lease renewal keeps the instance", activeLeaseRenewalKeepsTheInstance},
        {"egress outage preserves bound native health", confirmedEgressFailureRetainsNativeHealth},
        {"startup releases predecessor protection", startupReleasesPredecessorProtection},
        {"orderly unattended shutdown releases the admitted guard", orderlyShutdownReleasesGuardWithoutGui},
        {"deferred startup exposes recovery and releases guards per engine", deferredStartupRemainsRecoveringAndReleasesGuardsPerEngine},
        {"unstarted backend disposal avoids native cleanup", deferredStartupDisposalDoesNotEnterNativeCleanup},
        {"incomplete migration never rearms a sealed plan", incompleteMigrationKeepsSealedPlansInactive},
        {"replacement retries native and guard cleanup despite validity debt", replacementRetriesNativeAndGuardFailuresDespiteValidityDebt},
        {"persistent startup restart marker failure disallows retirement", repeatedStartupRestartMarkerFailuresPreventAutomaticRetirement},
#ifdef DEVOUR_TEST_AGENT_PROCESS_RECOVERY
        {"permanent startup failure escalates once and authorized retry proves cleanup", [] { boundedStartupRecoveryAndExplicitStop(false); }},
        {"hung startup recovery escalates once and authorized retry proves cleanup", [] { boundedStartupRecoveryAndExplicitStop(true); }},
        {"stalled Connect retirement and replacement teardown", [] { stalledCallIsRetiredBeforeReplacementConfirmsTeardown(false); }},
        {"stalled foreign SessionHealth retirement and replacement teardown", [] { stalledCallIsRetiredBeforeReplacementConfirmsTeardown(true); }},
        {"owner process deadline covers shutdown join", ownerProcessDeadlineCoversShutdownJoin},
#endif
        {"explicit idle protection release", protectionReleaseRequiresExplicitIdleCommand},
        {"unsupported LAN commands preserve primary", unsupportedLanCommandsPreservePrimarySession},
        {"durable replay and clock tombstones", durableReplayAndClockTombstonesSurviveDaemonRestart},
        {"durable cross boot and storage failures", durableCrossBootAndSaveFailuresRequireFreshIssuance},
        {"abandoned higher epoch cannot reconnect old stage", abandonedHigherEpochCannotReconnectPreviousStage},
        {"transient clock failure and cached renewal", transientClockFailurePropagatesAndCannotBeResetByCachedRenewal},
        {"authenticated current elapsed capabilities", authenticatedCapabilitiesBindCurrentElapsedIssuance},
        {"exact active tunnel route and continuation", tunnelRouteRequiresExactActiveBindingAndContinuation},
        {"blocked health deadline revocation", blockedHealthDoesNotDelayDeadlineRevocation},
        {"headless readiness deadline", watchdogRetiresHeadlessUnreadyConnection},
        {"native readiness survives deadline before health returns", nativeReadinessSurvivesDeadlineBeforeHealthReturns},
        {"private diagnostics independent expiry", diagnosticsCaptureIndependentExpiryWithoutProfileData},
        {"device routing rules and session-scoped journal", deviceRoutingRulesRefuseOtherEnginesAndJournalStaysSessionScoped},
        {"journal recording ends without requests", journalRecordingEndsWithoutRequests},
        {"owner fence retires foreign Stage and proves journal absence at ACK", ownerFenceRetiresForeignStageAndRequiresJournalAbsenceAtAck},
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
