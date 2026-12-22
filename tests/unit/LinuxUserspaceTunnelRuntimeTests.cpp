#include "agent/linux/LinuxUserspaceTunnelRuntime.h"
#include "agent/linux/LinuxConnectProtection.h"

#include <cstdint>
#include <chrono>
#include <condition_variable>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

constexpr char CandidateId[] =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] WireGuardEndpoint endpoint()
{
    WireGuardEndpoint result;
    result.address.family = WireGuardAddressFamily::Ipv4;
    result.address.bytes[0] = 198U;
    result.address.bytes[1] = 51U;
    result.address.bytes[2] = 100U;
    result.address.bytes[3] = 27U;
    result.port = 443U;
    return result;
}

[[nodiscard]] LinuxUserspaceTunnelPlan planTemplate()
{
    return {
        .guardId = "hy2",
        .interfaceName = "DevourHy2",
        .mtu = 1500U,
    };
}

[[nodiscard]] LinuxUserspaceProcessConfiguration processConfiguration()
{
    return {
        .executablePath = "/usr/libexec/devour/hysteria",
        .expectedSha256 = std::string(64U, 'a'),
        .arguments = {
            "client", "--config", "/proc/self/fd/3",
            "--log-format", "json", "--disable-update-check",
        },
        .configurationFileExtension = {},
        .readyLogMarkers = {
            "connected to server", "TUN listening",
        },
    };
}

class FakeProcess final : public ILinuxUserspaceProcessApi {
public:
    std::optional<LinuxUserspaceProcessStart> start(
        const LinuxUserspaceProcessConfiguration& configuration,
        SecretBytes secretConfiguration) override
    {
        ++startCalls;
        sawSecret = secretConfiguration.size() == 6U;
        sawConfiguration =
            isValidLinuxUserspaceProcessConfiguration(configuration);
        if (!startSucceeds) {
            return std::nullopt;
        }
        active = true;
        return LinuxUserspaceProcessStart{.token = 77U};
    }

    bool stop(const std::uint64_t token) noexcept override
    {
        ++stopCalls;
        if (!stopSucceeds || token != 77U) {
            return false;
        }
        active = false;
        return true;
    }

    bool stopAll() noexcept override
    {
        ++stopAllCalls;
        if (!stopAllSucceeds) {
            return false;
        }
        active = false;
        return true;
    }

    bool quiesce(const std::uint64_t token) noexcept override
    {
        ++quiesceCalls;
        quiesced = active && token == 77U;
        return quiesced;
    }

    bool quiesceAll() noexcept override
    {
        ++quiesceAllCalls;
        quiesced = true;
        return true;
    }

    LinuxUserspaceProcessHealth health(
        const std::uint64_t token) noexcept override
    {
        return {
            .alive = active && token == 77U && healthy,
            .ready = active && token == 77U && healthy && !quiesced,
            .authenticated = active && token == 77U && healthy && !quiesced && authenticated,
        };
    }

    bool startSucceeds{true};
    bool stopSucceeds{true};
    bool stopAllSucceeds{true};
    bool healthy{true};
    bool authenticated{true};
    bool active{false};
    bool quiesced{false};
    bool sawSecret{false};
    bool sawConfiguration{false};
    int startCalls{0};
    int stopCalls{0};
    int stopAllCalls{0};
    int quiesceCalls{0};
    int quiesceAllCalls{0};
};

class FakeGuard final : public ILinuxUserspaceLeakGuardApi {
public:
    bool install(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++installCalls;
        lastPlan = plan;
        active = installSucceeds;
        return installSucceeds;
    }

    bool observe(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++observeCalls;
        return observeSucceeds && active && lastPlan == plan;
    }

    bool remove(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++removeCalls;
        if (!removeSucceeds || !lastPlan || *lastPlan != plan) {
            return false;
        }
        active = false;
        return true;
    }

    bool installSucceeds{true};
    bool observeSucceeds{true};
    bool removeSucceeds{true};
    bool active{false};
    int installCalls{0};
    int observeCalls{0};
    int removeCalls{0};
    std::optional<LinuxUserspaceTunnelPlan> lastPlan;
};

class FakeInterface final : public ILinuxTunnelInterfaceApi {
public:
    std::optional<LinuxTunnelInterfaceSnapshot> observe(
        const std::string& interfaceName) noexcept override
    {
        ++observeCalls;
        if (!present || interfaceName != "DevourHy2") {
            return std::nullopt;
        }
        return LinuxTunnelInterfaceSnapshot{
            .interfaceName = interfaceName,
            .interfaceIndex = 42U,
            .mtu = mtu,
            .up = up,
            .receiveBytes = rxBytes,
            .transmitBytes = txBytes,
        };
    }

    bool remove(const std::string& interfaceName) noexcept override
    {
        ++removeCalls;
        if (!removeSucceeds || interfaceName != "DevourHy2") {
            return false;
        }
        present = false;
        return true;
    }

    bool present{true};
    bool up{true};
    bool removeSucceeds{true};
    std::uint16_t mtu{1500U};
    std::uint64_t rxBytes{12U};
    std::uint64_t txBytes{34U};
    int observeCalls{0};
    int removeCalls{0};
};

class FakeJournal final : public ILinuxUserspaceRuntimeJournal {
public:
    LinuxUserspaceRuntimeJournalLoad load() override
    {
        ++loadCalls;
        return loadResult;
    }

    LinuxUserspaceRuntimeJournalError save(
        const LinuxUserspaceRuntimeJournalRecord& record) override
    {
        ++saveCalls;
        if (saveError == LinuxUserspaceRuntimeJournalError::None) {
            saved = record;
        }
        return saveError;
    }

    LinuxUserspaceRuntimeJournalError clear(
        const std::string& guardId) override
    {
        ++clearCalls;
        if (guardId != "hy2") {
            return LinuxUserspaceRuntimeJournalError::InvalidRecord;
        }
        if (clearError == LinuxUserspaceRuntimeJournalError::None) {
            saved.reset();
        }
        return clearError;
    }

    LinuxUserspaceRuntimeJournalLoad loadResult{
        .error = LinuxUserspaceRuntimeJournalError::NotFound,
    };
    LinuxUserspaceRuntimeJournalError saveError{
        LinuxUserspaceRuntimeJournalError::None};
    LinuxUserspaceRuntimeJournalError clearError{
        LinuxUserspaceRuntimeJournalError::None};
    std::optional<LinuxUserspaceRuntimeJournalRecord> saved;
    int loadCalls{0};
    int saveCalls{0};
    int clearCalls{0};
};

class BlockingNetwork final : public ILinuxUserspaceNetworkApi {
public:
    bool apply(const LinuxUserspaceTunnelPlan&) override { ++applyCalls; return true; }
    unsigned applyCalls{0U};

    bool observe(const LinuxUserspaceTunnelPlan&) override
    {
        std::unique_lock lock(mutex_);
        if (!blockNext_) {
            return true;
        }
        blockNext_ = false;
        entered_ = true;
        condition_.notify_all();
        condition_.wait(lock, [&] { return released_; });
        return true;
    }

    bool remove(const LinuxUserspaceTunnelPlan&) override
    {
        std::unique_lock lock(mutex_);
        if (!blockRemoval_) {
            return true;
        }
        blockRemoval_ = false;
        entered_ = true;
        condition_.notify_all();
        condition_.wait(lock, [&] { return released_; });
        return true;
    }

    void blockNextObservation()
    {
        std::scoped_lock lock(mutex_);
        blockNext_ = true;
        entered_ = false;
        released_ = false;
    }

    void blockNextRemoval()
    {
        std::scoped_lock lock(mutex_);
        blockRemoval_ = true;
        entered_ = false;
        released_ = false;
    }

    bool waitUntilBlocked()
    {
        std::unique_lock lock(mutex_);
        return condition_.wait_for(lock, std::chrono::seconds(2), [&] { return entered_; });
    }

    void release()
    {
        std::scoped_lock lock(mutex_);
        released_ = true;
        condition_.notify_all();
    }

private:
    std::mutex mutex_;
    std::condition_variable condition_;
    bool blockNext_{false};
    bool blockRemoval_{false};
    bool entered_{false};
    bool released_{false};
};

struct Fixture {
    explicit Fixture(std::shared_ptr<ILinuxUserspaceNetworkApi> network = {})
        : process(std::make_shared<FakeProcess>())
        , guard(std::make_shared<FakeGuard>())
        , interfaceApi(std::make_shared<FakeInterface>())
        , journal(std::make_shared<FakeJournal>())
        , runtime(
              planTemplate(), processConfiguration(), process, guard,
              interfaceApi, journal, std::move(network))
    {
    }

    std::shared_ptr<FakeProcess> process;
    std::shared_ptr<FakeGuard> guard;
    std::shared_ptr<FakeInterface> interfaceApi;
    std::shared_ptr<FakeJournal> journal;
    LinuxUserspaceTunnelRuntime runtime;
};

void testAuthenticationLogLine()
{
    constexpr std::string_view Message =
        "[Info] app/observatory: the outbound devour-reality is alive:";
    const auto line = [&](const std::string_view value) {
        return isLinuxUserspaceAuthenticationLogLine(value, Message);
    };
    expect(line("2026/11/16 10:00:00.123456 [Info] app/observatory: "
                "the outbound devour-reality is alive:0.217693251"),
        "exact Xray probe response line rejected");
    expect(line("2026/11/16 10:00:00 [Info] app/observatory: "
                "the outbound devour-reality is alive:1.5e-05\r"),
        "second-resolution timestamp or CRLF rejected");
    expect(line("[Info] app/observatory: the outbound devour-reality is alive:2"),
        "untimestamped exact line rejected");
    // A forged copy inside an access/sniff record must never match.
    expect(!line("2026/11/16 10:00:00.123456 [Info] [42] app/dispatcher: "
                 "sniffed domain: [Info] app/observatory: the outbound "
                 "devour-reality is alive:1"),
        "embedded probe text accepted");
    expect(!line("2026/11/16 10:00:00.123456 from 10.0.0.2:5 accepted "
                 "[Info] app/observatory: the outbound devour-reality is alive:1"),
        "access record text accepted");
    expect(!line("2026/11/16 10:00:00.123456 [Info] app/observatory: "
                 "the outbound devour-reality is dead: GET request failed"),
        "dead probe accepted");
    expect(!line("2026/11/16 10:00:00.123456 [Info] app/observatory: "
                 "the outbound devour-reality is alive:"),
        "probe without a duration accepted");
    expect(!line("2026/11/16 10:00:00.123456 [Info] app/observatory: "
                 "the outbound devour-reality is alive:0.2 extra"),
        "trailing text accepted");
    expect(!line("2026/11/16 10:00:00.123456 [Info] app/observatory: "
                 "the outbound devour-reality-x is alive:0.2"),
        "other outbound tag accepted");
    expect(!line("2026/11/16 10:00:00.123456x[Info] app/observatory: "
                 "the outbound devour-reality is alive:0.2"),
        "malformed timestamp accepted");
    expect(!isLinuxUserspaceAuthenticationLogLine(
               "[Info] app/observatory: the outbound devour-reality is alive:2", {}),
        "empty authentication message matched");
    auto process = processConfiguration();
    process.authenticatedLogMessage = std::string(Message);
    expect(isValidLinuxUserspaceProcessConfiguration(process),
        "printable authentication message rejected");
    process.authenticatedLogMessage = std::string(129U, 'a');
    expect(!isValidLinuxUserspaceProcessConfiguration(process),
        "overlong authentication message accepted");
    process.authenticatedLogMessage = "bad\nmessage";
    expect(!isValidLinuxUserspaceProcessConfiguration(process),
        "control byte in authentication message accepted");
}

void testValidation()
{
    auto plan = planTemplate();
    plan.endpoint = endpoint();
    plan.transport = LinuxUserspaceEndpointTransport::Udp;
    expect(isValidLinuxUserspaceTunnelPlan(plan), "valid userspace plan rejected");
    plan.transport = static_cast<LinuxUserspaceEndpointTransport>(99U);
    expect(!isValidLinuxUserspaceTunnelPlan(plan), "unknown transport accepted");
    expect(
        isValidLinuxUserspaceProcessConfiguration(processConfiguration()),
        "valid process configuration rejected");
    auto yamlProcess = processConfiguration();
    yamlProcess.configurationFileExtension = ".yaml";
    expect(
        isValidLinuxUserspaceProcessConfiguration(yamlProcess),
        "bounded YAML configuration alias rejected");
    yamlProcess.configurationFileExtension = ".json";
    expect(
        !isValidLinuxUserspaceProcessConfiguration(yamlProcess),
        "unsupported configuration alias extension accepted");
    auto process = processConfiguration();
    process.expectedSha256[0] = 'A';
    expect(
        !isValidLinuxUserspaceProcessConfiguration(process),
        "non-canonical digest accepted");
}

void testFailClosedLifecycle()
{
    Fixture fixture;
    auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U, 2U, 3U, 4U, 5U, 6U}));
    expect(started.created(), "userspace runtime did not start");
    expect(fixture.guard->installCalls == 1, "guard was not installed");
    expect(fixture.process->startCalls == 1, "process was not started");
    expect(
        fixture.process->sawSecret && fixture.process->sawConfiguration,
        "process launch contract was not preserved");
    expect(fixture.journal->saveCalls == 5, "runtime phases not persisted");
    expect(
        fixture.journal->saved &&
            fixture.journal->saved->phase ==
                LinuxUserspaceRuntimePhase::Verified,
        "verified phase not persisted");

    const auto health = fixture.runtime.health(started.handle);
    expect(
        health.engineHealthy && health.nativeAuthenticated &&
            health.rxObserved && !health.hardFailure &&
            health.rxBytes == 12U && health.txBytes == 34U,
        "healthy userspace tunnel rejected");
    expect(
        fixture.runtime.candidateId(started.handle) == CandidateId &&
            fixture.runtime.interfaceIndex(started.handle) == 42U,
        "runtime instance identity mismatch");

    expect(
        fixture.runtime.stop(started.handle).succeeded(),
        "userspace tunnel cleanup failed");
    expect(
        fixture.process->stopCalls == 1 &&
            fixture.interfaceApi->removeCalls == 1 &&
            fixture.guard->removeCalls == 0 && fixture.guard->active &&
            fixture.journal->clearCalls == 0 && fixture.journal->saved &&
            fixture.journal->saved->phase == LinuxUserspaceRuntimePhase::ProtectedIdle,
        "cleanup did not retain durable protection");
    expect(fixture.runtime.instances().empty(), "stopped instance survived");
    expect(fixture.runtime.releaseProtection().succeeded() && !fixture.guard->active &&
               !fixture.journal->saved, "explicit userspace release failed");
}

void testUuidV5IdentitySurvivesJournalReconstructionAndRelease()
{
    constexpr char SemanticId[] = "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3";
    auto process = std::make_shared<FakeProcess>();
    auto guard = std::make_shared<FakeGuard>();
    auto interfaceApi = std::make_shared<FakeInterface>();
    auto journal = std::make_shared<FakeJournal>();
    {
        LinuxUserspaceTunnelRuntime runtime(planTemplate(), processConfiguration(), process,
            guard, interfaceApi, journal);
        const auto started = runtime.start(SemanticId, endpoint(), LinuxUserspaceEndpointTransport::Udp,
            1500U, SecretBytes(std::vector<std::uint8_t>{1U, 2U, 3U, 4U, 5U, 6U}));
        expect(started.created() && runtime.candidateId(started.handle) == SemanticId &&
                   journal->saved && journal->saved->candidateId == SemanticId &&
                   journal->saved->phase == LinuxUserspaceRuntimePhase::Verified &&
                   isValidLinuxUserspaceRuntimeJournalRecord(*journal->saved) &&
                   process->sawSecret && process->sawConfiguration,
               "UUIDv5 userspace start did not preserve exact verified candidate identity");
        expect(!runtime.releaseProtection().succeeded() &&
                   runtime.stop(started.handle).succeeded() && journal->saved &&
                   journal->saved->candidateId == SemanticId &&
                   journal->saved->phase == LinuxUserspaceRuntimePhase::ProtectedIdle &&
                   guard->active && !process->active,
               "UUIDv5 userspace stop lost exact identity or retained protection");
    }
    expect(journal->saved.has_value(), "UUIDv5 retained recovery journal was lost");
    journal->loadResult = {.records = {*journal->saved}};
    guard->active = false; // Reboot loses kernel state, not the exact persisted identifier.
    LinuxUserspaceTunnelRuntime recovered(planTemplate(), processConfiguration(), process,
        guard, interfaceApi, journal);
    const int startsBeforeRecovery = process->startCalls;
    expect(recovered.journalHealthy() && recovered.recoveryRequired() &&
               !recovered.releaseProtection().succeeded() &&
               recovered.start("f2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3", endpoint(),
                   LinuxUserspaceEndpointTransport::Udp, 1500U,
                   SecretBytes(std::vector<std::uint8_t>{1U})).error == VpnAdapterError::BackendUnavailable &&
               process->startCalls == startsBeforeRecovery,
           "UUIDv5 userspace reconstruction bypassed the recovery gate");
    expect(recovered.recover().succeeded() && !recovered.recoveryRequired() && guard->active &&
               journal->saved && journal->saved->candidateId == SemanticId &&
               journal->saved->phase == LinuxUserspaceRuntimePhase::ProtectedIdle &&
               !process->active && journal->clearCalls == 0,
           "UUIDv5 userspace recovery lost retained identity or fail-closed cleanup");
    expect(recovered.releaseProtection().succeeded() && !guard->active &&
               !journal->saved && journal->clearCalls == 1,
           "UUIDv5 userspace recovered protection release failed");
}

void testMalformedSemanticIdentitiesStillRefuseBeforeMutation()
{
    auto plan = planTemplate();
    plan.endpoint = endpoint();
    for (const std::string invalid : {
             "e2fd2a23-5409-0b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-9b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-cb1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbB3",
             "e2fd2a23-5409_5b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb"}) {
        Fixture fixture;
        const auto started = fixture.runtime.start(invalid, endpoint(), LinuxUserspaceEndpointTransport::Udp,
            1500U, SecretBytes(std::vector<std::uint8_t>{1U}));
        expect(started.error == VpnAdapterError::InvalidConfiguration &&
                   fixture.journal->saveCalls == 0 && fixture.guard->installCalls == 0 &&
                   fixture.process->startCalls == 0,
               "malformed semantic candidate reached userspace mutation");
        expect(!isValidLinuxUserspaceRuntimeJournalRecord({.candidateId = invalid,
                   .phase = LinuxUserspaceRuntimePhase::Verified, .plan = plan}),
               "malformed semantic candidate accepted in userspace journal");
    }
    LinuxUserspaceRuntimeJournalRecord record{.candidateId = "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3",
        .phase = static_cast<LinuxUserspaceRuntimePhase>(99U), .plan = plan};
    expect(!isValidLinuxUserspaceRuntimeJournalRecord(record), "UUIDv5 bypassed userspace phase guard");
    record.phase = LinuxUserspaceRuntimePhase::Verified;
    record.plan.guardId = "foreign!";
    expect(!isValidLinuxUserspaceRuntimeJournalRecord(record), "UUIDv5 bypassed userspace guard label validation");
}

void testGuardPrecedesProcessAndFailureCleansJournal()
{
    Fixture fixture;
    fixture.guard->installSucceeds = false;
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(
        !started.created() &&
            started.error == VpnAdapterError::CleanupFailure,
        "guard failure was not fail-closed");
    expect(fixture.process->startCalls == 0, "process escaped failed guard");
    expect(fixture.journal->clearCalls == 0 && fixture.journal->saved &&
               fixture.runtime.recoveryRequired(),
           "uncertain guard handover lost its recovery record");
}

void testNoBlockingStartAndFailedHealthCleanup()
{
    Fixture fixture;
    fixture.guard->installSucceeds = false;
    const auto started = [&] {
        const LinuxConnectProtection protection(false);
        return fixture.runtime.start(CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
            SecretBytes(std::vector<std::uint8_t>{1U}));
    }();
    expect(started.created() && fixture.guard->installCalls == 0,
        "open userspace start installed a guard");
    fixture.interfaceApi->up = false;
    expect(fixture.runtime.health(started.handle).hardFailure &&
        fixture.runtime.stop(started.handle).succeeded() && fixture.journal->clearCalls == 1 &&
        !fixture.guard->active && fixture.guard->observeCalls == 0 && !fixture.journal->saved,
        "open userspace recovery installed, required, or retained a blocking table");
}

void testStartupDoesNotRearmPreviouslyGuardedUserspacePlan()
{
    Fixture fixture;
    const auto started = fixture.runtime.start(CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created() && fixture.journal->saved.has_value(),
        "guarded userspace predecessor did not save its connected runtime");
    fixture.journal->loadResult = {.records = {*fixture.journal->saved}};
    fixture.guard->active = false;
    LinuxUserspaceTunnelRuntime replacement(planTemplate(), processConfiguration(), fixture.process, fixture.guard,
        fixture.interfaceApi, fixture.journal);
    const LinuxConnectProtection startupGuardPolicy(false);
    expect(replacement.recoveryRequired(), "startup did not load the guarded predecessor runtime");
    expect(replacement.recover().succeeded() && !replacement.recoveryRequired() &&
        !fixture.process->active && !fixture.interfaceApi->present && !fixture.guard->active &&
        fixture.guard->installCalls == 1, "startup reinstalled the predecessor's userspace guard");
}

void openRoutesRequireUserspaceAuthentication()
{
    auto network = std::make_shared<BlockingNetwork>();
    Fixture fixture(network);
    fixture.process->authenticated = false;
    const LinuxConnectProtection protection(false);
    const auto started = fixture.runtime.start(CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created() && network->applyCalls == 0U,
        "userspace started but captured host routes before authentication");
    const auto pending = fixture.runtime.health(started.handle);
    expect(pending.engineHealthy && !pending.nativeAuthenticated && !pending.hardFailure && network->applyCalls == 0U,
        "unproven userspace transport changed the open physical path");
    fixture.process->authenticated = true;
    expect(fixture.runtime.health(started.handle).nativeAuthenticated && network->applyCalls == 1U,
        "authenticated userspace transport did not admit routing");
}

void testGuardFailureAndJournalFailureLocksRuntimeClosed()
{
    Fixture fixture;
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created(), "retention failure fixture did not start");
    fixture.journal->saveError = LinuxUserspaceRuntimeJournalError::StorageFailure;
    expect(fixture.runtime.stop(started.handle).error == VpnAdapterError::CleanupFailure &&
               fixture.guard->active,
           "failed guard retention journal was not surfaced");
    expect(
        !fixture.runtime.journalHealthy(),
        "runtime remained writable after ambiguous journal cleanup");
    const auto retried = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(
        retried.error == VpnAdapterError::BackendUnavailable,
        "runtime retried after ambiguous journal cleanup");
    fixture.journal->saveError = LinuxUserspaceRuntimeJournalError::None;
    expect(fixture.runtime.stopAll().succeeded() && fixture.runtime.journalHealthy() &&
        fixture.runtime.releaseProtection().succeeded() && !fixture.guard->active,
        "a transient cleanup journal failure blocked later recovery");
}

void testObservationFailureReclaimsEverything()
{
    Fixture fixture;
    fixture.interfaceApi->mtu = 1400U;
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Tcp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(
        !started.created() &&
            started.error == VpnAdapterError::ObservationFailure,
        "topology mismatch was not rejected");
    expect(
        fixture.process->stopCalls == 1 &&
            fixture.interfaceApi->removeCalls == 1 &&
            fixture.guard->removeCalls == 0 && fixture.guard->active &&
            fixture.journal->clearCalls == 0 && fixture.journal->saved,
        "failed topology did not retain protection");
}

void testRecoveryFromSealedRecord()
{
    auto process = std::make_shared<FakeProcess>();
    auto guard = std::make_shared<FakeGuard>();
    auto interfaceApi = std::make_shared<FakeInterface>();
    auto journal = std::make_shared<FakeJournal>();
    auto plan = planTemplate();
    plan.endpoint = endpoint();
    plan.transport = LinuxUserspaceEndpointTransport::Udp;
    guard->lastPlan = plan;
    guard->active = true;
    journal->loadResult = {
        .records = {{
            .candidateId = CandidateId,
            .phase = LinuxUserspaceRuntimePhase::ProcessStarted,
            .plan = plan,
        }},
    };

    LinuxUserspaceTunnelRuntime runtime(
        planTemplate(), processConfiguration(), process, guard,
        interfaceApi, journal);
    expect(runtime.recoveryRequired(), "journal recovery was not detected");
    const auto blocked = runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(
        blocked.error == VpnAdapterError::BackendUnavailable,
        "new process started before recovery");
    expect(runtime.recover().succeeded(), "journal recovery failed");
    expect(!runtime.recoveryRequired(), "recovered record survived cleanup");
    expect(
        process->stopAllCalls == 1 && interfaceApi->removeCalls == 1 &&
            guard->removeCalls == 0 && guard->active && journal->clearCalls == 0,
        "recovery did not retain protection");
    expect(runtime.releaseProtection().succeeded() && !guard->active &&
               journal->clearCalls == 1, "recovered protection release failed");
}

void testGuardRepairFailureQuiescesWithoutWithdrawingTun()
{
    Fixture fixture;
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created(), "emergency quiesce setup failed");
    fixture.guard->active = false;
    fixture.guard->installSucceeds = false;
    expect(fixture.runtime.stop(started.handle).error == VpnAdapterError::CleanupFailure &&
               fixture.process->quiesced && fixture.process->quiesceCalls == 1 &&
               fixture.process->stopCalls == 0 && fixture.interfaceApi->removeCalls == 0 &&
               fixture.journal->clearCalls == 0 && fixture.guard->removeCalls == 0 &&
               !fixture.runtime.releaseProtection().succeeded(),
           "failed native guard repair left flowing engine or withdrew protection state");
    fixture.guard->installSucceeds = true;
    expect(fixture.runtime.stop(started.handle).succeeded() &&
               !fixture.process->active && fixture.guard->active,
           "guard repair did not allow protected quiesced-engine cleanup");
}

void testBlockedHealthDoesNotDelayStop()
{
    auto network = std::make_shared<BlockingNetwork>();
    Fixture fixture(network);
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created(), "concurrent health fixture did not start");
    network->blockNextObservation();
    auto health = std::async(std::launch::async, [&] { return fixture.runtime.health(started.handle); });
    if (!network->waitUntilBlocked()) {
        network->release();
        static_cast<void>(health.get());
        expect(false, "health did not enter native network observation");
    }
    auto stop = std::async(std::launch::async, [&] { return fixture.runtime.stop(started.handle); });
    const bool stoppedWhileBlocked = stop.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    // Always unblock before asserting, so this test fails rather than hangs
    // when run against a version that holds the lifecycle lock across DNS.
    network->release();
    const auto stopped = stop.get();
    const auto stale = health.get();
    expect(stoppedWhileBlocked && stopped.succeeded() && !fixture.process->active &&
               fixture.process->stopCalls == 1,
           "native DNS observation delayed deadline process cleanup");
    expect(stale.hardFailure && !stale.engineHealthy && !stale.nativeAuthenticated &&
               !stale.rxObserved && stale.rxBytes == 0U && stale.txBytes == 0U,
           "stopped binding returned stale healthy/authenticated observation");
}

void testFailedCleanupInvalidatesBlockedAndFutureHealth()
{
    auto network = std::make_shared<BlockingNetwork>();
    Fixture fixture(network);
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created(), "failed cleanup health fixture did not start");
    network->blockNextObservation();
    auto health = std::async(std::launch::async, [&] { return fixture.runtime.health(started.handle); });
    if (!network->waitUntilBlocked()) {
        network->release();
        static_cast<void>(health.get());
        expect(false, "health did not reach the failed-cleanup interleaving");
    }
    // These writes happen after the health thread has copied all three
    // native probe results and entered the condition-variable barrier.
    fixture.guard->active = false;
    fixture.guard->installSucceeds = false;
    auto stop = std::async(std::launch::async, [&] { return fixture.runtime.stop(started.handle); });
    const bool stoppedWhileBlocked = stop.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    network->release();
    const auto stopped = stop.get();
    const auto stale = health.get();
    expect(stoppedWhileBlocked && stopped.error == VpnAdapterError::CleanupFailure &&
               fixture.runtime.journalHealthy() && fixture.runtime.instances().size() == 1U,
           "failed-cleanup fixture did not retain the same binding and healthy journal");
    expect(stale.hardFailure && !stale.engineHealthy && !stale.nativeAuthenticated,
           "failed cleanup allowed a pre-revocation observation to escape");
    // Even if native state appears healthy again, this exact binding remains
    // revoked until successful cleanup removes it.
    fixture.guard->active = true;
    fixture.guard->installSucceeds = true;
    fixture.process->quiesced = false;
    const auto retryHealth = fixture.runtime.health(started.handle);
    expect(retryHealth.hardFailure && !retryHealth.engineHealthy && !retryHealth.nativeAuthenticated,
           "same-binding native recovery erased its cleanup obligation");
    expect(fixture.runtime.stop(started.handle).succeeded(), "retained cleanup retry failed");
}

void testSamePlanRecreationCannotReviveOldObservation()
{
    auto network = std::make_shared<BlockingNetwork>();
    Fixture fixture(network);
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created(), "recreated health fixture did not start");
    network->blockNextObservation();
    auto health = std::async(std::launch::async, [&] { return fixture.runtime.health(started.handle); });
    if (!network->waitUntilBlocked()) {
        network->release();
        static_cast<void>(health.get());
        expect(false, "health did not reach the recreation interleaving");
    }
    auto replace = std::async(std::launch::async, [&] {
        if (!fixture.runtime.stop(started.handle).succeeded()) {
            return VpnInstanceResult{.error = VpnAdapterError::CleanupFailure};
        }
        fixture.interfaceApi->present = true;
        // FakeProcess deliberately reuses token 77, and the plan, candidate
        // and interface index are identical; only the binding is new.
        return fixture.runtime.start(
            CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
            SecretBytes(std::vector<std::uint8_t>{1U}));
    });
    const bool replacedWhileBlocked = replace.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    network->release();
    const auto replacement = replace.get();
    const auto stale = health.get();
    expect(replacedWhileBlocked && replacement.created() && replacement.handle != started.handle,
           "same-plan replacement waited for stale network observation or reused its handle");
    expect(stale.hardFailure && !stale.engineHealthy && !stale.nativeAuthenticated,
           "old health observation was attributed to a new same-plan process");
    const auto current = fixture.runtime.health(replacement.handle);
    expect(current.engineHealthy && current.nativeAuthenticated && !current.hardFailure,
           "the replacement binding did not retain independent health");
}

void testEngineStopsBehindGuardBeforeBlockedDnsCleanup()
{
    auto network = std::make_shared<BlockingNetwork>();
    Fixture fixture(network);
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created(), "blocking cleanup fixture did not start");
    network->blockNextRemoval();
    auto stop = std::async(std::launch::async, [&] { return fixture.runtime.stop(started.handle); });
    if (!network->waitUntilBlocked()) {
        network->release();
        static_cast<void>(stop.get());
        expect(false, "cleanup did not enter native DNS removal");
    }
    // The condition-variable barrier orders these reads after all writes
    // before network removal, without depending on timing or polling.
    const bool processStopped = !fixture.process->active && fixture.process->stopCalls == 1;
    const bool barrierRetained = fixture.guard->active && fixture.guard->removeCalls == 0;
    network->release();
    const auto stopped = stop.get();
    expect(processStopped && barrierRetained && stopped.succeeded(),
           "blocking DNS cleanup delayed engine stop or withdrew the verified output barrier");
}

void testUnconfirmedChildStopPreservesTunnel()
{
    Fixture fixture;
    const auto started = fixture.runtime.start(
        CandidateId, endpoint(), LinuxUserspaceEndpointTransport::Udp, 1500U,
        SecretBytes(std::vector<std::uint8_t>{1U}));
    expect(started.created(), "owned tunnel fixture did not start");
    fixture.process->stopSucceeds = false;
    expect(!fixture.runtime.stop(started.handle).succeeded() && fixture.process->active &&
               fixture.guard->active && fixture.interfaceApi->present && fixture.interfaceApi->removeCalls == 0,
           "unconfirmed child retirement removed the persistent tunnel or its protection");
    fixture.process->stopSucceeds = true;
    expect(fixture.runtime.stop(started.handle).succeeded() && !fixture.process->active &&
               fixture.interfaceApi->removeCalls == 1 && !fixture.interfaceApi->present,
           "confirmed child retirement failed to remove the persistent tunnel");
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc == 2 && std::string_view(argv[1]) == "--startup-guard") {
            testStartupDoesNotRearmPreviouslyGuardedUserspacePlan();
            return 0;
        }
        testValidation();
        testAuthenticationLogLine();
        testFailClosedLifecycle();
        testUuidV5IdentitySurvivesJournalReconstructionAndRelease();
        testMalformedSemanticIdentitiesStillRefuseBeforeMutation();
        testGuardPrecedesProcessAndFailureCleansJournal();
        testNoBlockingStartAndFailedHealthCleanup();
        openRoutesRequireUserspaceAuthentication();
        testStartupDoesNotRearmPreviouslyGuardedUserspacePlan();
        testGuardFailureAndJournalFailureLocksRuntimeClosed();
        testObservationFailureReclaimsEverything();
        testRecoveryFromSealedRecord();
        testGuardRepairFailureQuiescesWithoutWithdrawingTun();
        testBlockedHealthDoesNotDelayStop();
        testFailedCleanupInvalidatesBlockedAndFutureHealth();
        testSamePlanRecreationCannotReviveOldObservation();
        testEngineStopsBehindGuardBeforeBlockedDnsCleanup();
        testUnconfirmedChildStopPreservesTunnel();
    } catch (const std::exception& error) {
        std::cerr << "Linux userspace tunnel runtime test failed: "
                  << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux userspace tunnel runtime tests passed\n";
    return 0;
}
