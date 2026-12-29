#include "agent/common/FakeMultiTunnelAgent.h"
#include "agent/common/FakeVpnAgent.h"
#include "diagnostics/DiagnosticLog.h"
#include "failover/Clock.h"
#include "failover/FailoverController.h"
#include "failover/FailoverStateRecordCodec.h"
#include "failover/FailoverStateStore.h"
#include "failover/FailoverTypes.h"
#include "failover/IVpnAgent.h"
#include "failover/SingleTunnelAgentAdapter.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <mutex>
#include <memory>
#include <optional>
#include <random>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using devour::agent::FakeMultiTunnelAgent;
using devour::agent::FakeVpnAgent;
using devour::failover::AgentConnectResult;
using devour::failover::Candidate;
using devour::failover::CandidatePreference;
using devour::failover::ConnectionState;
using devour::failover::FailoverController;
using devour::failover::FailoverPolicy;
using devour::failover::FailoverStateContext;
using devour::failover::FailoverStateLoadResult;
using devour::failover::FailoverStateLoadStatus;
using devour::failover::FailoverStateSaveResult;
using devour::failover::FailoverStateSaveStatus;
using devour::failover::FailoverSessionTimePoint;
using devour::failover::HealthSnapshot;
using devour::failover::IClock;
using devour::failover::IFailoverSessionTimeSource;
using devour::failover::IFailoverStateStore;
using devour::failover::MonotonicTimePoint;
using devour::failover::PathState;
using devour::failover::PersistedFailoverState;
using devour::failover::ProtectionState;
using devour::failover::SingleTunnelAgentAdapter;
using devour::failover::StandbyState;
using devour::failover::StandbyUnavailableReason;
using devour::failover::protectionStateName;

class FakeClock final : public IClock {
public:
    [[nodiscard]] MonotonicTimePoint now() const override
    {
        return now_;
    }

    void advance(const std::chrono::seconds duration)
    {
        now_ += duration;
    }

private:
    MonotonicTimePoint now_{};
};

// Models the production bridge: dedicated standby promotion is supported,
// while generic prepare/activate requires the active role to be torn down.
class DedicatedStandbyAgent final
    : public devour::failover::IMultiTunnelAgent {
public:
    FakeMultiTunnelAgent inner;
    bool genericPrepareWithActive{false};
    bool supportsGenericMakeBeforeBreak{false};
    bool supportsServiceCleanup{false};
    std::size_t healthReads{0U};
    std::optional<PathState> reservePathState;
    std::function<void()> afterPrepare;
    std::function<void()> afterStandbyPrepare;
    std::function<void()> afterActivate;
    std::function<void()> afterPromotion;
    std::function<void(devour::failover::TunnelHandle)> onStandbyProofRequest;
    std::function<void(devour::failover::TunnelHandle)> afterPathState;
    std::function<devour::failover::TunnelPrepareResult(const Candidate&)>
        standbyPrepareResult;
    std::function<devour::failover::StandbySupportStatus(const Candidate&)>
        candidateStandbySupport;
    std::function<CandidatePreference(const Candidate&)> preference;
    std::function<devour::failover::TunnelAgentCapabilities()> capabilityResult;
    // Empty result: ask the inner agent.
    std::function<std::optional<HealthSnapshot>()> standbyHealthResult;

    [[nodiscard]] devour::failover::TunnelAgentCapabilities
    capabilities() const override
    {
        if (capabilityResult) return capabilityResult();
        auto result = inner.capabilities();
        result.supportsMakeBeforeBreak = supportsGenericMakeBeforeBreak;
        return result;
    }

    [[nodiscard]] CandidatePreference candidatePreference(
        const Candidate& candidate) const override
    {
        return preference ? preference(candidate) : CandidatePreference::Normal;
    }

    [[nodiscard]] devour::failover::TunnelPrepareResult prepare(
        const Candidate& candidate) override
    {
        if (!supportsGenericMakeBeforeBreak && inner.activeTunnel().has_value()) {
            genericPrepareWithActive = true;
            return devour::failover::TunnelPrepareResult::failure(
                "generic_prepare_requires_teardown");
        }
        const auto result = inner.prepare(candidate);
        if (afterPrepare) {
            afterPrepare();
        }
        return result;
    }

    [[nodiscard]] devour::failover::StandbySupportStatus standbySupport(
        const Candidate& candidate) const override
    {
        return candidateStandbySupport
            ? candidateStandbySupport(candidate) : inner.standbySupport(candidate);
    }

    [[nodiscard]] devour::failover::TunnelPrepareResult prepareStandby(
        const Candidate& candidate) override
    {
        const auto result = standbyPrepareResult
            ? standbyPrepareResult(candidate) : inner.prepareStandby(candidate);
        if (afterStandbyPrepare) {
            afterStandbyPrepare();
        }
        return result;
    }

    [[nodiscard]] devour::failover::TunnelPromotionResult promoteStandby(
        const devour::failover::TunnelHandle active,
        const devour::failover::TunnelHandle reserve) override
    {
        const auto result = inner.promoteStandby(active, reserve);
        if (afterPromotion) afterPromotion();
        return result;
    }

    [[nodiscard]] bool activate(
        const devour::failover::TunnelHandle handle) override
    {
        const bool activated = inner.activate(handle);
        if (afterActivate) {
            afterActivate();
        }
        return activated;
    }

    void drain(const devour::failover::TunnelHandle handle) override
    {
        inner.drain(handle);
    }

    void destroy(const devour::failover::TunnelHandle handle) override
    {
        inner.destroy(handle);
    }

    [[nodiscard]] bool dropStandby(
        const devour::failover::TunnelHandle handle) override
    {
        return inner.dropStandby(handle);
    }

    [[nodiscard]] HealthSnapshot health(
        const devour::failover::TunnelHandle handle) override
    {
        ++healthReads;
        if (standbyHealthResult && inner.activeTunnel() != handle) {
            if (auto scripted = standbyHealthResult()) return *scripted;
        }
        return inner.health(handle);
    }

    void requestStandbyEgressProof(const devour::failover::TunnelHandle handle) override
    {
        if (onStandbyProofRequest) onStandbyProofRequest(handle);
    }

    [[nodiscard]] PathState pathState(
        const devour::failover::TunnelHandle handle) const override
    {
        const auto result = reservePathState && inner.activeTunnel() != handle
            ? *reservePathState : inner.pathState(handle);
        if (afterPathState) afterPathState(handle);
        return result;
    }

    [[nodiscard]] std::vector<devour::failover::TunnelDescriptor>
    tunnels() const override
    {
        return inner.tunnels();
    }

    [[nodiscard]] std::optional<devour::failover::TunnelHandle>
    activeTunnel() const override
    {
        return inner.activeTunnel();
    }

    [[nodiscard]] bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState) override
    {
        if (!supportsServiceCleanup) return false;
        if (!retainPrimary) {
            for (const auto& path : inner.tunnels()) inner.destroy(path.handle);
        }
        if (protectedState) inner.enableKillSwitch();
        else inner.disableKillSwitch();
        return true;
    }

    void enableKillSwitch() override { inner.enableKillSwitch(); }
    void disableKillSwitch() override { inner.disableKillSwitch(); }
    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return inner.isKillSwitchEnabled();
    }
};

class FakeSessionTimeSource final
    : public IFailoverSessionTimeSource {
public:
    explicit FakeSessionTimeSource(
        std::string sessionAnchorId = std::string(64U, 'a'),
        const std::uint64_t monotonicMilliseconds =
            1'000'000U)
        : timePoint_{
              .sessionAnchorId = std::move(sessionAnchorId),
              .monotonicMilliseconds =
                  monotonicMilliseconds,
          }
    {
    }

    [[nodiscard]] std::optional<FailoverSessionTimePoint>
    sample() const noexcept override
    {
        if (failSample_) {
            return std::nullopt;
        }
        return timePoint_;
    }

    void advance(const std::chrono::seconds duration)
    {
        timePoint_.monotonicMilliseconds +=
            static_cast<std::uint64_t>(
                std::chrono::duration_cast<
                    std::chrono::milliseconds>(duration)
                    .count());
    }

    void setAnchor(std::string sessionAnchorId)
    {
        timePoint_.sessionAnchorId =
            std::move(sessionAnchorId);
    }

    void setMonotonicMilliseconds(
        const std::uint64_t value) noexcept
    {
        timePoint_.monotonicMilliseconds = value;
    }

    void failSamples(const bool fail) noexcept
    {
        failSample_ = fail;
    }

private:
    FailoverSessionTimePoint timePoint_;
    bool failSample_{false};
};

class FakeFailoverStateStore final
    : public IFailoverStateStore {
public:
    [[nodiscard]] FailoverStateLoadResult load(
        const FailoverStateContext& context) override
    {
        if (throwLoad) throw std::runtime_error("advisory cache unavailable");
        if (failLoad) {
            return {};
        }
        const auto found = records_.find(key(context));
        if (found == records_.end()) {
            return {
                .status = FailoverStateLoadStatus::NotFound,
                .revision = 0U,
                .state = std::nullopt,
            };
        }
        return {
            .status = FailoverStateLoadStatus::Loaded,
            .revision = found->second.revision,
            .state = found->second.state,
        };
    }

    [[nodiscard]] FailoverStateSaveResult save(
        const FailoverStateContext& context,
        const std::uint64_t expectedRevision,
        const PersistedFailoverState& state) override
    {
        if (failSave) {
            return {};
        }
        const std::string storageKey = key(context);
        const auto found = records_.find(storageKey);
        const std::uint64_t currentRevision =
            found == records_.end()
            ? 0U
            : found->second.revision;
        if (currentRevision != expectedRevision) {
            return {
                .status = FailoverStateSaveStatus::Conflict,
                .revision = currentRevision,
            };
        }
        auto& entry = records_[storageKey];
        ++entry.revision;
        entry.state = state;
        return {
            .status = FailoverStateSaveStatus::Saved,
            .revision = entry.revision,
        };
    }

    [[nodiscard]] std::uint64_t revision(
        const FailoverStateContext& context) const
    {
        const auto found = records_.find(key(context));
        return found == records_.end()
            ? 0U
            : found->second.revision;
    }

    bool failLoad{false};
    bool failSave{false};
    bool throwLoad{false};

private:
    struct Entry {
        std::uint64_t revision{0U};
        PersistedFailoverState state;
    };

    [[nodiscard]] static std::string key(
        const FailoverStateContext& context)
    {
        return context.profileId + ":" + context.deviceId + ":" +
            std::to_string(context.manifestVersion) + ":" +
            context.networkScopeId;
    }

    std::unordered_map<std::string, Entry> records_;
};

class RetainedReleaseAgent final
    : public devour::failover::IMultiTunnelAgent {
public:
    void retainNextRelease()
    {
        releaseScript_.push_back(false);
    }

    [[nodiscard]] devour::failover::TunnelAgentCapabilities
    capabilities() const override
    {
        return {
            .supportsWarmStandby = false,
            .supportsDrain = false,
            .supportsStableInnerIdentity = false,
            .maximumConcurrentTunnels = 1U,
        };
    }

    [[nodiscard]] devour::failover::TunnelPrepareResult prepare(
        const Candidate& candidate) override
    {
        ++prepareCalls;
        if (active_.has_value()) {
            return devour::failover::TunnelPrepareResult::failure(
                "tunnel_limit_reached");
        }
        active_ = Tunnel{
            .handle = nextHandle_++,
            .candidateId = candidate.id,
            .state = PathState::Ready,
        };
        return devour::failover::TunnelPrepareResult::success(
            active_->handle);
    }

    [[nodiscard]] bool activate(
        const devour::failover::TunnelHandle handle) override
    {
        if (!active_.has_value() || active_->handle != handle ||
            active_->state != PathState::Ready) {
            return false;
        }
        active_->state = PathState::Active;
        return true;
    }

    void drain(devour::failover::TunnelHandle) override {}

    void destroy(
        const devour::failover::TunnelHandle handle) override
    {
        ++destroyCalls;
        if (!destroySucceeds) return;
        if (active_.has_value() && active_->handle == handle) {
            active_.reset();
        }
    }

    [[nodiscard]] HealthSnapshot health(
        const devour::failover::TunnelHandle handle) override
    {
        return active_.has_value() && active_->handle == handle
            ? HealthSnapshot::online()
            : HealthSnapshot::hardFailureSample();
    }

    [[nodiscard]] PathState pathState(
        const devour::failover::TunnelHandle handle) const override
    {
        return active_.has_value() && active_->handle == handle
            ? active_->state
            : PathState::Stopped;
    }

    [[nodiscard]] std::vector<devour::failover::TunnelDescriptor>
    tunnels() const override
    {
        if (!active_.has_value()) {
            return {};
        }
        return {
            {
                .handle = active_->handle,
                .candidateId = active_->candidateId,
                .state = active_->state,
            },
        };
    }

    [[nodiscard]] std::optional<devour::failover::TunnelHandle>
    activeTunnel() const override
    {
        return active_.has_value() &&
                active_->state == PathState::Active
            ? std::optional<devour::failover::TunnelHandle>{
                  active_->handle}
            : std::nullopt;
    }

    void enableKillSwitch() override
    {
        killSwitchEnabled_ = true;
    }

    void disableKillSwitch() override
    {
        ++disableCalls;
        bool release = true;
        if (!releaseScript_.empty()) {
            release = releaseScript_.front();
            releaseScript_.pop_front();
        }
        if (release) {
            killSwitchEnabled_ = false;
        }
    }

    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return killSwitchEnabled_;
    }

    [[nodiscard]] bool adoptServiceOwnedCleanup(
        const bool retainPrimary,
        const bool protectedState) override
    {
        ++adoptCalls;
        adoptRetainPrimary = retainPrimary;
        adoptProtectedState = protectedState;
        if (!adoptResult) {
            return false;
        }
        if (!retainPrimary) {
            active_.reset();
        }
        killSwitchEnabled_ = protectedState;
        return true;
    }

    std::size_t prepareCalls{0U};
    std::size_t disableCalls{0U};
    std::size_t destroyCalls{0U};
    std::size_t adoptCalls{0U};
    bool adoptResult{true};
    bool destroySucceeds{true};
    bool adoptRetainPrimary{false};
    bool adoptProtectedState{false};

private:
    struct Tunnel {
        devour::failover::TunnelHandle handle{
            devour::failover::InvalidTunnelHandle};
        std::string candidateId;
        PathState state{PathState::Preparing};
    };

    bool killSwitchEnabled_{false};
    devour::failover::TunnelHandle nextHandle_{1U};
    std::optional<Tunnel> active_;
    std::deque<bool> releaseScript_;
};

[[nodiscard]] FailoverStateContext persistentContext(
    const char networkScopeCharacter = 'a')
{
    return {
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
        .networkScopeId =
            std::string(64U, networkScopeCharacter),
    };
}

[[nodiscard]] std::vector<Candidate> candidates()
{
    return {
        {
            .id = "candidate-primary",
            .entryCode = "enx",
            .protocol = "wg_adaptive",
            .priority = 900,
        },
        {
            .id = "candidate-backup",
            .entryCode = "enx2",
            .protocol = "wg_adaptive",
            .priority = 910,
        },
        {
            .id = "candidate-last-resort",
            .entryCode = "emx",
            .protocol = "xray_client",
            .priority = 950,
        },
    };
}

[[nodiscard]] std::vector<Candidate> standbyCandidates()
{
    return {
        {
            .id = "candidate-primary",
            .entryCode = "enx",
            .protocol = "wg_adaptive",
            .priority = 700,
            .faultDomain = "enx/rack-a",
        },
        {
            .id = "candidate-non-wg",
            .entryCode = "enx3",
            .protocol = "xray_client",
            .priority = 750,
            .faultDomain = "enx/rack-c",
        },
        {
            .id = "candidate-standby",
            .entryCode = "enx2",
            .protocol = "wg_adaptive",
            .priority = 900,
            .faultDomain = "enx/rack-b",
        },
    };
}

[[nodiscard]] FailoverPolicy fastPolicy()
{
    return {
        .failureThreshold = 2,
        .connectGrace = 0s,
        .candidateCooldown = 300s,
        .minimumDwell = 0s,
        .maxAutomaticSwitches = 6,
        .switchWindow = 15min,
    };
}

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void expectState(
    const FailoverController& controller,
    const ConnectionState expected)
{
    if (controller.state() != expected) {
        throw std::runtime_error(
            "expected state "
            + std::string{devour::failover::connectionStateName(expected)}
            + ", got "
            + devour::failover::connectionStateName(controller.state()));
    }
}

void expectProtection(
    const FailoverController& controller,
    const ProtectionState expected)
{
    if (controller.protectionState() != expected) {
        throw std::runtime_error(
            "expected protection "
            + std::string{protectionStateName(expected)}
            + ", got "
            + protectionStateName(controller.protectionState()));
    }
}

void connectAndObserveOnline(
    FailoverController& controller)
{
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
}

[[nodiscard]] HealthSnapshot onlineTraffic(
    const std::uint64_t rxBytes,
    const std::uint64_t txBytes)
{
    HealthSnapshot snapshot = HealthSnapshot::online();
    snapshot.rxBytes = rxBytes;
    snapshot.txBytes = txBytes;
    snapshot.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::WireGuardPeer;
    snapshot.counterIdentity.epoch.fill(1U);
    return snapshot;
}

[[nodiscard]] HealthSnapshot legacyEgressFailure()
{
    HealthSnapshot snapshot;
    snapshot.telemetryAvailable = false;
    snapshot.peerStatisticsAvailable = false;
    snapshot.errorCode = "egress_probe_failed";
    snapshot.egressCheckFailed = true;
    return snapshot;
}
[[nodiscard]] HealthSnapshot authenticatedWithoutRx()
{
    return {
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .rxObserved = false,
        .dnsHealthy = true,
        .egressProbeHealthy = true,
        .hardFailure = false,
        .receiveRequired = true,
    };
}

void connectingGraceIgnoresInitialSoftFailures()
{
    FakeClock clock;
    FakeVpnAgent agent;
        SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.connectGrace = 30s;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    controller.connect();
    expectState(controller, ConnectionState::Connecting);

    controller.onHealthSample(HealthSnapshot::softFailure());
    clock.advance(29s);
    controller.onHealthSample(HealthSnapshot::softFailure());

    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.consecutiveFailures() == 0U,
        "initial soft failures consumed threshold inside connect grace");
    expect(
        controller.automaticSwitchesInWindow() == 0U,
        "connect grace consumed automatic switch budget");
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "connect grace switched away from the initial candidate");
}

void connectingGraceDeadlineStartsFailureThreshold()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.connectGrace = 30s;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    controller.connect();
    clock.advance(30s);

    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.consecutiveFailures() == 1U,
        "deadline sample did not start the failure threshold");

    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate()->id == "candidate-last-resort",
        "post-deadline threshold did not select the independent VLESS entry");
    expect(
        controller.automaticSwitchesInWindow() == 0U,
        "an unsuccessful initial attempt spent the successful-switch budget");
}

void healthySampleBypassesConnectingGrace()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.connectGrace = 30s;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "healthy sample did not retain the initial candidate");
}

void hardFailureBypassesConnectingGrace()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.connectGrace = 30s;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate()->id == "candidate-last-resort",
        "hard failure did not bypass connect grace for the independent VLESS entry");
    expect(
        controller.automaticSwitchesInWindow() == 0U,
        "an initial hard failure spent the successful-switch budget");
}

void eachCandidateGetsAnIndependentConnectingGrace()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    policy.connectGrace = 30s;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    controller.connect();
    clock.advance(30s);
    controller.onHealthSample(HealthSnapshot::softFailure());

    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate()->id == "candidate-last-resort",
        "deadline did not select the independent VLESS candidate");

    controller.onHealthSample(HealthSnapshot::softFailure());
    clock.advance(29s);
    controller.onHealthSample(HealthSnapshot::softFailure());

    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate()->id == "candidate-last-resort",
        "replacement candidate did not receive its own grace window");
    expect(
        controller.consecutiveFailures() == 0U,
        "replacement grace inherited the previous failure count");
}

void reconnectStartsANewConnectingGrace()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    policy.connectGrace = 30s;

    FailoverController first(candidates(), policy, agentAdapter, clock);
    first.connect();
    clock.advance(30s);
    first.disconnect();

    FailoverController restarted(candidates(), policy, agentAdapter, clock);
    restarted.connect();
    restarted.onHealthSample(HealthSnapshot::softFailure());

    expectState(restarted, ConnectionState::Connecting);
    expect(
        restarted.consecutiveFailures() == 0U,
        "restarted controller inherited an elapsed grace deadline");
    expect(
        restarted.activeCandidate()->id == "candidate-primary",
        "restarted controller switched during its fresh grace window");
}

void negativeConnectingGraceIsRejected()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.connectGrace = -1s;

    bool rejected = false;
    try {
        FailoverController controller(candidates(), policy, agentAdapter, clock);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(rejected, "negative connect grace was accepted");
}

void initialConnectSelectsHighestPriorityCandidate()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);

    connectAndObserveOnline(controller);

    expect(controller.activeCandidate() != nullptr, "active candidate is missing");
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "highest-priority candidate was not selected");
    expect(agent.isKillSwitchEnabled(), "kill switch must be enabled before connect");
}

void thresholdTriggersProtectedFailover()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);
    connectAndObserveOnline(controller);

    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Degraded);
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "first soft failure must not switch immediately");

    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Connecting);
    controller.pollHealth();

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-backup",
        "second soft failure must switch to the backup");
    expect(
        controller.automaticSwitchesInWindow() == 1,
        "automatic switch must consume one budget unit");
    expect(agent.isKillSwitchEnabled(), "kill switch was disabled during failover");
    expect(
        std::find(
            agent.events().begin(),
            agent.events().end(),
            "kill-switch:off")
            == agent.events().end(),
        "failover must not disable the kill switch");
}

void softFailureDwellCannotDelayNativeRecoveryBeyondThirtySeconds()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    policy.minimumDwell = 60s;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    connectAndObserveOnline(controller);
    controller.onHealthSample(HealthSnapshot::softFailure());

    expectState(controller, ConnectionState::Degraded);
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "soft failure switched before minimum dwell elapsed");
    expect(
        std::find(
            agent.events().begin(),
            agent.events().end(),
            "disconnect:candidate-primary")
            == agent.events().end(),
        "soft failure disconnected before minimum dwell elapsed");

    clock.advance(14s);
    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Degraded);
    clock.advance(1s);
    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Connecting);
    controller.pollHealth();

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-backup",
        "the signed dwell suppressed recovery after its active-outage cap");
}

void hardFailureBypassesMinimumDwell()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.minimumDwell = 60s;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    connectAndObserveOnline(controller);
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Connecting);
    controller.pollHealth();

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-backup",
        "hard failure did not bypass minimum dwell");
}

void contradictoryHardSampleCannotBecomeOnline()
{
    auto contradictory = HealthSnapshot::online();
    contradictory.hardFailure = true;
    expect(
        !contradictory.isOnline(),
        "hard failure was accepted as online");
}

void probeFailuresNeverGateOrSwitch()
{
    // Online as the official WireGuard client counts it: engine, handshake
    // and received data. Failing DNS/egress checks are diagnostics only.
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    policy.minimumDwell = 0s;

    auto unverified = HealthSnapshot::online();
    unverified.dnsHealthy = false;
    unverified.egressProbeHealthy = false;
    expect(unverified.isOnline() && !unverified.egressVerified(),
        "failing DNS/egress checks gated native liveness");

    // Received data is the WireGuard family's proof; an engine whose
    // authenticated connection is the proof (Hysteria2) does not need it.
    auto connectedQuiet = HealthSnapshot::online();
    connectedQuiet.rxObserved = false;
    expect(!connectedQuiet.isOnline(),
        "a WireGuard-family path without received data was online");
    connectedQuiet.receiveRequired = false;
    expect(connectedQuiet.isOnline(),
        "an authenticated path that needs no receive proof was not online");
    connectedQuiet.nativeAuthenticated = false;
    expect(!connectedQuiet.isOnline(),
        "an unauthenticated path was online");

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    controller.connect();
    controller.onHealthSample(unverified);
    expectState(controller, ConnectionState::Online);
    for (int sample = 0; sample < 5; ++sample) {
        clock.advance(60s);
        controller.onHealthSample(unverified);
    }
    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-primary" &&
            controller.automaticSwitchesInWindow() == 0U &&
            std::find(
                agent.events().begin(),
                agent.events().end(),
                "disconnect:candidate-primary") == agent.events().end(),
        "failing DNS/egress checks switched or tore down an online tunnel");

    controller.pollHealth();
    expect(controller.lastHealthSample().isOnline() &&
            controller.lastHealthSample().egressVerified(),
        "the last polled health sample was not kept for diagnostics");
}

void exhaustedCandidatesReleaseProtectionAfterFailedStart()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    agent.scriptConnectResults(
        "candidate-primary",
        {AgentConnectResult::failure("primary-unavailable")});
    agent.scriptConnectResults(
        "candidate-backup",
        {AgentConnectResult::failure("backup-unavailable")});
    agent.scriptConnectResults(
        "candidate-last-resort",
        {AgentConnectResult::failure("last-resort-unavailable")});

    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);
    controller.connect();

    expectState(controller, ConnectionState::Disconnected);
    expect(controller.activeCandidate() == nullptr, "failed candidate remained active");
    expect(
        !agent.isKillSwitchEnabled(),
        "candidate exhaustion retained leak protection");
    const auto connectsBefore = std::count_if(agent.events().begin(), agent.events().end(),
        [](const auto& event) { return event.starts_with("connect:"); });
    controller.onNetworkChanged();
    expect(
        std::count_if(agent.events().begin(), agent.events().end(),
            [](const auto& event) { return event.starts_with("connect:"); }) == connectsBefore &&
            !agent.isKillSwitchEnabled(),
        "network event bypassed exhausted pass or left internet blocked");
}

void protectedReconnectNeverReleasesOnFailureAndExplicitStopWins()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    FailoverController controller(candidates(), fastPolicy(), adapter, clock);
    controller.setRetainProtectionOnRefusal([] { return false; });
    connectAndObserveOnline(controller);
    controller.disconnectProtected();
    expectState(controller, ConnectionState::Disconnected);
    expect(agent.isKillSwitchEnabled() && controller.activeCandidate() == nullptr,
        "protected disconnect released the guard or retained the old route");
    for (const auto& selected : candidates())
        agent.scriptConnectResults(selected.id, {AgentConnectResult::failure("replacement_failed")});
    controller.connect();
    expect(agent.isKillSwitchEnabled() && controller.state() == ConnectionState::OfflineProtected,
        "failed protected replacement released leak blocking");
    expect(controller.automaticRecoveryPending(),
        "own-source predicate suppressed ordinary protected reconnect recovery");
    controller.onNetworkUnavailable();
    expect(agent.isKillSwitchEnabled(), "network failure released protected replacement");
    expect(std::none_of(agent.events().begin(), agent.events().end(), [](const auto& event) { return event == "kill-switch:off"; }),
        "protected replacement sent a guard release");
    controller.disconnect();
    expect(!agent.isKillSwitchEnabled() && controller.state() == ConnectionState::Disconnected,
        "explicit Stop did not release after protected reconnect failure");

    RetainedReleaseAgent adoptedAgent;
    FailoverController adopted(candidates(), fastPolicy(), adoptedAgent, clock);
    expect(adopted.adoptProtectedDisconnect(true), "confirmed service cleanup could not be adopted");
    adopted.setAttemptGate([] { return false; });
    adopted.connect();
    expect(adoptedAgent.disableCalls == 0U && adoptedAgent.isKillSwitchEnabled(), "attempt veto released adopted reconnect protection");
    adopted.disconnect();
    expect(adoptedAgent.disableCalls == 1U && !adoptedAgent.isKillSwitchEnabled(), "Stop did not win over retained service reconnect");

    RetainedReleaseAgent ambiguousAgent;
    FailoverController ambiguous(candidates(), fastPolicy(), ambiguousAgent, clock);
    connectAndObserveOnline(ambiguous);
    ambiguous.retainProtectionForReconnect();
    // A delayed sample of the old live generation can arrive after the typed
    // cleanup reply was lost. It is not readiness of the replacement.
    ambiguous.pollHealth();
    ambiguous.onNetworkUnavailable();
    expect(ambiguousAgent.disableCalls == 0U && ambiguousAgent.isKillSwitchEnabled(),
        "old Online observation revoked retention after a lost reconnect reply");
    ambiguous.disconnect();
    expect(ambiguousAgent.disableCalls == 1U, "explicit Stop lost to an ambiguous protected reconnect");

    RetainedReleaseAgent dirtyAgent;
    FailoverController dirty(candidates(), fastPolicy(), dirtyAgent, clock);
    connectAndObserveOnline(dirty);
    dirtyAgent.destroySucceeds = false;
    dirty.disconnectProtected();
    expect(dirty.state() == ConnectionState::OfflineProtected && dirtyAgent.disableCalls == 0U &&
        dirtyAgent.isKillSwitchEnabled() && dirty.canDisconnect(),
        "failed replacement teardown became a clean Disconnected state or released protection");
}

void emptyCandidateSetReleasesProtectionAfterFailedStart()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller({}, fastPolicy(), agentAdapter, clock);

    controller.connect();

    expectState(controller, ConnectionState::Disconnected);
    expect(controller.activeCandidate() == nullptr, "empty profile has an active candidate");
    expect(
        !agent.isKillSwitchEnabled(),
        "empty profile retained leak protection");
}

void switchBudgetStopsFlapping()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    policy.maxAutomaticSwitches = 1;

    FailoverController controller(candidates(), policy, agentAdapter, clock);
    connectAndObserveOnline(controller);
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Connecting);
    controller.pollHealth();

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-backup",
        "first automatic switch did not reach backup");

    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::OfflineProtected);
    expect(controller.automaticRecoveryPending() && agent.isKillSwitchEnabled(),
        "switch budget exhaustion lost Connected intent or released protection");
    expect(
        std::find(
            agent.events().begin(),
            agent.events().end(),
            "connect:candidate-last-resort")
            == agent.events().end(),
        "budget exhaustion immediately attempted another candidate");
    clock.advance(2s);
    controller.pollHealth();
    expectState(controller, ConnectionState::OfflineProtected);
    clock.advance(1s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == "candidate-last-resort" &&
            agent.isKillSwitchEnabled() && !controller.automaticRecoveryPending(),
        "exhausted budget did not allow protected recovery to an eligible entry after backoff");
    controller.disconnect();
    expect(!agent.isKillSwitchEnabled() && !controller.automaticRecoveryPending(),
        "explicit Disconnect did not release protection and end recovery");
}

[[nodiscard]] bool attempted(
    const FakeVpnAgent& agent, const std::string& candidateId)
{
    return std::find(
               agent.events().begin(),
               agent.events().end(),
               "connect:" + candidateId) != agent.events().end();
}

void attemptGateKeepsEstablishedRecoveryProtected()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    FailoverController controller(candidates(), policy, agentAdapter, clock);
    bool allowed = false;
    controller.setAttemptGate([&allowed] { return allowed; });

    controller.connect();
    expectState(controller, ConnectionState::Disconnected);
    expect(!agent.isKillSwitchEnabled(), "vetoed request engaged protection");
    expect(!attempted(agent, "candidate-primary"), "vetoed request attempted a tunnel");

    allowed = true;
    connectAndObserveOnline(controller);
    // Another VPN appeared, or the user cancelled, while the tunnel ran: the
    // automatic replacement must not start.
    allowed = false;
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::OfflineProtected);
    expect(agent.isKillSwitchEnabled() && controller.automaticRecoveryPending(),
        "vetoed switch released protection or lost retry intent");
    expect(!attempted(agent, "candidate-backup"), "vetoed switch attempted a replacement");
    clock.advance(3s);
    controller.pollHealth();
    expect(agent.isKillSwitchEnabled() && controller.automaticRecoveryPending() &&
            !attempted(agent, "candidate-backup"),
        "retry bypassed the attempt gate or retired the user's intent");
    allowed = true;
    clock.advance(6s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(agent.isKillSwitchEnabled() && attempted(agent, "candidate-backup"),
        "retry failed to recover once the attempt gate reopened");
}

std::size_t engineOperationCount(const std::vector<std::string>& events)
{
    return static_cast<std::size_t>(std::count_if(
        events.begin(), events.end(), [](const std::string& event) {
            return event.starts_with("prepare") ||
                event.starts_with("activate:") || event.starts_with("promote");
        }));
}

void expectGuardNeverReleased(const FakeMultiTunnelAgent& agent)
{
    expect(
        agent.isKillSwitchEnabled() &&
            std::find(agent.events().begin(), agent.events().end(),
                "kill-switch:off") == agent.events().end(),
        "automatic work released the owned guard");
}
void ownSourceRefusalDuringPrepareRetainsNormalGuardUntilExplicitStop()
{
    FakeClock clock;DedicatedStandbyAgent agent;
    FailoverController controller(candidates(),fastPolicy(),agent,clock);
    bool transition=false;
    controller.setProtectedAttemptVeto([&] {return transition;});
    controller.setRetainProtectionOnRefusal([&] {return transition;});
    // Models a Qt nested-loop own roster completion while Prepare is running.
    agent.afterPrepare=[&] {transition=true;};
    controller.connect();
    expectState(controller,ConnectionState::OfflineProtected);
    expectGuardNeverReleased(agent.inner);
    expect(agent.inner.liveTunnelCount()==0U && controller.automaticRecoveryPending(),
        "source-authority veto retained a tunnel or lost the owner's retry");
    const auto operations=engineOperationCount(agent.inner.events());
    clock.advance(10s);controller.pollHealth();controller.onNetworkChanged();
    expectGuardNeverReleased(agent.inner);
    expect(engineOperationCount(agent.inner.events())==operations && controller.automaticRecoveryPending(),
        "source-authority veto retried after health/network event");
    transition=false;
    agent.afterPrepare={};
    clock.advance(20s);
    controller.pollHealth();
    expectState(controller,ConnectionState::Online);
    controller.disconnect();
    expectState(controller,ConnectionState::Disconnected);
    expect(!agent.inner.isKillSwitchEnabled(),"explicit Stop did not release retained source guard");
}
void ownSourceAttemptGateRefusalRetainsGuardAndRetriesWhenAdmitted()
{
    FakeClock clock;DedicatedStandbyAgent agent;
    FailoverController controller(candidates(),fastPolicy(),agent,clock);
    bool allowed=true,transition=false;
    controller.setAttemptGate([&] {return allowed;});
    controller.setRetainProtectionOnRefusal([&] {return transition;});
    // AttemptGate is consulted before attempts, not between Prepare and
    // Activate. Fail this blocked prepare so its nested refusal is observed
    // at the next attempt boundary, exercising finishTerminalFailure.
    agent.inner.scriptPrepareFailures("candidate-primary",{"synthetic-prepare-failure"});
    agent.afterPrepare=[&] {allowed=false;transition=true;};
    controller.connect();
    expectState(controller,ConnectionState::OfflineProtected);expectGuardNeverReleased(agent.inner);
    expect(agent.inner.liveTunnelCount()==0U && controller.automaticRecoveryPending(),
        "attempt refusal retained a tunnel or lost the owner's retry");
    clock.advance(10s);controller.pollHealth();controller.onNetworkChanged();expectGuardNeverReleased(agent.inner);
    expect(controller.automaticRecoveryPending() && agent.inner.liveTunnelCount()==0U,
        "automatic recovery bypassed the attempt gate or lost intent");
    allowed=true;
    transition=false;
    agent.afterPrepare={};
    clock.advance(20s);controller.pollHealth();expectState(controller,ConnectionState::Online);
    controller.disconnect();expect(!agent.inner.isKillSwitchEnabled(),"explicit Stop ignored source guard release");

    FakeMultiTunnelAgent disconnectedAgent;
    FailoverController disconnected(candidates(),fastPolicy(),disconnectedAgent,clock);
    disconnected.setAttemptGate([] {return false;});
    disconnected.setRetainProtectionOnRefusal([] {return true;});
    disconnected.connect();
    expectState(disconnected,ConnectionState::Disconnected);
    expect(disconnectedAgent.events().empty(),"retention predicate installed a new guard or tunnel");
}

void protectedVetoDoesNotInstallNewGuard()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    controller.setProtectedAttemptVeto([] { return true; });
    controller.connect();
    expectState(controller, ConnectionState::Disconnected);
    expect(agent.events().empty(), "vetoed disconnected start mutated the agent");

    bool restricted = false;
    controller.setProtectedAttemptVeto([&] { return restricted; });
    controller.setStateObserver([&] {
        if (controller.state() == ConnectionState::Selecting) {
            restricted = true;
        }
    });
    controller.connect();
    expectState(controller, ConnectionState::Disconnected);
    expect(agent.events().empty(), "selection-time veto installed a new guard");
}

void protectedVetoKeepsHealthyObservationWithoutStartingReserve()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    bool restricted = false;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.setProtectedAttemptVeto([&] { return restricted; });
    controller.connect();
    const auto starts = engineOperationCount(agent.events());
    restricted = true;
    clock.advance(5s);
    controller.pollHealth();
    clock.advance(5s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(
        controller.lastHealthSample().isOnline() &&
            controller.activeCandidate()->id == "candidate-primary" &&
            agent.liveTunnelCount() == 1U &&
            engineOperationCount(agent.events()) == starts,
        "restricted healthy path stopped observation or prepared a new reserve");
    expectGuardNeverReleased(agent);

    agent.scriptHealth("candidate-primary", HealthSnapshot::hardFailureSample());
    controller.pollHealth();
    expectState(controller, ConnectionState::OfflineProtected);
    expectProtection(controller, ProtectionState::DegradedProtected);
    expect(
        controller.activeCandidate() == nullptr && agent.liveTunnelCount() == 0U &&
            engineOperationCount(agent.events()) == starts,
        "restricted failed active remained online or started a replacement");
    expect(controller.automaticRecoveryPending(), "policy veto retired Connected intent");
    expectGuardNeverReleased(agent);
}

void protectedVetoBlocksReadyPreparingUnavailableAndCoolingReserves()
{
    for (const int scenario : {0, 1, 2, 3}) {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        bool restricted = false;
        if (scenario == 1) {
            agent.scriptHealth("candidate-standby", HealthSnapshot::softFailure());
        } else if (scenario == 2) {
            agent.scriptStandbyPrepareFailures("candidate-standby", {"timeout"});
        }
        auto policy = fastPolicy();
        policy.minimumDwell = 60s;
        FailoverController controller(standbyCandidates(), policy, agent, clock);
        controller.setProtectedAttemptVeto([&] { return restricted; });
        if (scenario == 3) {
            expect(controller.setStandbyEligibleCandidateIds({}),
                "unable to make reserve unavailable");
        }
        connectAndObserveOnline(controller);
        const auto starts = engineOperationCount(agent.events());
        restricted = true;
        clock.advance(1s);
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expectState(controller, ConnectionState::OfflineProtected);
        expect(
            controller.activeCandidate() == nullptr && agent.liveTunnelCount() == 0U &&
                engineOperationCount(agent.events()) == starts,
            "restricted failed path promoted/prepared a reserve or stayed active");
        expectGuardNeverReleased(agent);
        clock.advance(3s);
        controller.pollHealth();
        expectState(controller, ConnectionState::OfflineProtected);
        expect(engineOperationCount(agent.events()) == starts,
            "restricted automatic retry started an engine");
        expect(controller.automaticRecoveryPending(), "restricted retry lost Connected intent");
        expectGuardNeverReleased(agent);

        restricted = false;
        clock.advance(6s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
        restricted = true;
        controller.disconnect();
        expectState(controller, ConnectionState::Disconnected);
        expect(!agent.isKillSwitchEnabled() && agent.liveTunnelCount() == 0U,
            "explicit stop under restriction failed to release owned protection");
    }
}

void protectedVetoRetainsAfterScopedNetworkFailure()
{
    for (const bool failRestore : {false, true}) {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        FakeFailoverStateStore store;
        FakeSessionTimeSource sessionTime;
        bool restricted = false;
        FailoverController controller(candidates(), fastPolicy(), agent, clock,
            persistentContext('a'), store, sessionTime);
        controller.setProtectedAttemptVeto([&] { return restricted; });
        connectAndObserveOnline(controller);
        const auto starts = engineOperationCount(agent.events());
        restricted = true;
        store.failLoad = failRestore;
        controller.onNetworkChanged(std::string(64U, 'b'));
        expectState(controller, ConnectionState::OfflineProtected);
        expect(agent.liveTunnelCount() == 0U &&
                engineOperationCount(agent.events()) == starts,
            "restricted network restore started an engine or retained a dead path");
        expect(controller.automaticRecoveryPending(), "restricted network change lost Connected intent");
        expectGuardNeverReleased(agent);
        controller.disconnect();
        expectState(controller, ConnectionState::Disconnected);
        expect(!agent.isKillSwitchEnabled(), "explicit network failure stop retained guard");
    }
}

void protectedVetoExceptionsFailClosedAndUserStopStillReleases()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    bool throwVeto = true;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    controller.setProtectedAttemptVeto([&] {
        if (throwVeto) {
            throw std::runtime_error("policy unavailable");
        }
        return false;
    });
    controller.connect();
    expectState(controller, ConnectionState::Disconnected);
    expect(agent.events().empty(), "throwing veto mutated a disconnected agent");
    throwVeto = false;
    connectAndObserveOnline(controller);
    const auto starts = engineOperationCount(agent.events());
    throwVeto = true;
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    clock.advance(3s);
    controller.pollHealth();
    expectState(controller, ConnectionState::OfflineProtected);
    expect(engineOperationCount(agent.events()) == starts,
        "throwing protected veto allowed a replacement or retry");
    expect(controller.automaticRecoveryPending(), "throwing veto retired Connected intent");
    expectGuardNeverReleased(agent);
    controller.disconnect();
    expectState(controller, ConnectionState::Disconnected);
    expect(!agent.isKillSwitchEnabled(), "throwing policy prevented explicit stop");
}

void protectedVetoDuringPreparePreventsActivationAndTerminalRelease()
{
    for (const bool failPrepare : {false, true}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        bool restricted = false;
        if (failPrepare) {
            agent.inner.scriptPrepareFailures("candidate-primary", {"unreachable"});
        }
        agent.afterPrepare = [&] { restricted = true; };
        FailoverController controller(candidates(), fastPolicy(), agent, clock);
        controller.setProtectedAttemptVeto([&] { return restricted; });
        controller.connect();
        expectState(controller, ConnectionState::Disconnected);
        expect(agent.inner.liveTunnelCount() == 0U &&
                engineOperationCount(agent.inner.events()) == 1U,
            "prepare-time policy change activated/started another engine");
        expect(!agent.inner.isKillSwitchEnabled(), "failed restricted prepare blocked internet");
    }
}

void protectedVetoDuringStandbyPreparePreservesHealthyActive()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    bool restricted = false;
    agent.afterStandbyPrepare = [&] { restricted = true; };
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.setProtectedAttemptVeto([&] { return restricted; });
    connectAndObserveOnline(controller);
    expect(controller.activeCandidate()->id == "candidate-primary" &&
            agent.inner.liveTunnelCount() == 1U &&
            !controller.standbyTunnelHandle().has_value(),
        "standby prepare-time restriction lost active or leaked the new reserve");
    expectGuardNeverReleased(agent.inner);
}

void protectedVetoImmediatelyBeforePromotionPreventsHandover()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    bool restricted = false;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.setProtectedAttemptVeto([&] { return restricted; });
    connectAndObserveOnline(controller);
    const auto starts = engineOperationCount(agent.events());
    controller.setStateObserver([&] {
        if (controller.state() == ConnectionState::Switching) {
            restricted = true;
        }
    });
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::OfflineProtected);
    expect(agent.liveTunnelCount() == 0U &&
            engineOperationCount(agent.events()) == starts,
        "promotion-time veto handed over or retained a failed path");
    expect(controller.automaticRecoveryPending(), "promotion-time policy veto retired Connected intent");
    expectGuardNeverReleased(agent);
}

void protectedReplacementVetoUsesFreshOldPathHealth()
{
    for (const bool oldHealthy : {false, true}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        agent.supportsGenericMakeBeforeBreak = true;
        bool restricted = false;
        auto plan = standbyCandidates();
        plan.erase(plan.begin() + 1);
        FailoverController controller(plan, fastPolicy(), agent, clock);
        controller.setProtectedAttemptVeto([&] { return restricted; });
        expect(controller.setStandbyEligibleCandidateIds({}),
            "unable to suppress reserve for replacement veto fixture");
        connectAndObserveOnline(controller);
        agent.inner.scriptHealth("candidate-primary", oldHealthy
            ? HealthSnapshot::online() : HealthSnapshot::hardFailureSample());
        agent.afterPrepare = [&] { restricted = true; };
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expectState(controller, oldHealthy ? ConnectionState::Online
            : ConnectionState::OfflineProtected);
        expect(agent.inner.liveTunnelCount() == (oldHealthy ? 1U : 0U),
            "replacement veto lost a healthy old path or retained an unhealthy one");
        expect(std::find(agent.inner.events().begin(), agent.inner.events().end(),
                "activate:candidate-standby") == agent.inner.events().end(),
            "replacement veto activated the prepared replacement");
        if (oldHealthy) {
            expect(controller.activeCandidate()->id == "candidate-primary" &&
                    controller.lastHealthSample().isOnline(),
                "retained old path was not freshly verified online");
        } else {
            expect(controller.activeCandidate() == nullptr,
                "unhealthy old path remained the active candidate");
        }
        expectGuardNeverReleased(agent.inner);
        expect(controller.automaticRecoveryPending() != oldHealthy,
            "replacement veto lost retry intent for the failed path or retried a working path");
        controller.disconnect();
        expectState(controller, ConnectionState::Disconnected);
    }
}

void networkChangeDoesNotRefillAttemptBudget()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    policy.maxAutomaticSwitches = 1;
    FailoverController controller(candidates(), policy, agentAdapter, clock);

    // Two attempts (the first and one replacement), neither ever healthy.
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Connecting);
    expect(attempted(agent, "candidate-last-resort"),
        "independent entry/protocol replacement was not attempted");

    // Our own adapter coming and going looks like a new network. It clears
    // the switch window, but the request has used up its attempts.
    controller.onNetworkChanged();
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Disconnected);
    expect(!agent.isKillSwitchEnabled(), "exhausted request retained protection");
    expect(
        std::count_if(
            agent.events().begin(),
            agent.events().end(),
            [](const std::string& event) { return event.starts_with("connect:"); }) == 2,
        "a network change refilled the request's attempt budget");

    // A new user action starts again at once (it clears the cooldowns).
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
}

[[nodiscard]] std::vector<std::string> connectsSince(
    const FakeVpnAgent& agent, const std::size_t first)
{
    std::vector<std::string> connects;
    for (std::size_t index = first; index < agent.events().size(); ++index) {
        if (agent.events()[index].starts_with("connect:")) {
            connects.push_back(agent.events()[index].substr(8U));
        }
    }
    return connects;
}

void failedLastGoodIsForgottenForTheNextStart()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);

    // Only the lowest-priority candidate works: it becomes last-good.
    agent.scriptConnectResults(
        "candidate-primary", {AgentConnectResult::failure("dead")});
    agent.scriptConnectResults(
        "candidate-backup", {AgentConnectResult::failure("dead")});
    connectAndObserveOnline(controller);
    expect(controller.lastGoodCandidate() != nullptr &&
               controller.lastGoodCandidate()->id == "candidate-last-resort",
           "the online candidate did not become last-good");
    controller.disconnect();

    // Next Start tries last-good first; it fails now (refused connect).
    agent.scriptConnectResults(
        "candidate-last-resort", {AgentConnectResult::failure("dead")});
    std::size_t mark = agent.events().size();
    controller.connect();
    expect(connectsSince(agent, mark) == std::vector<std::string>{
               "candidate-last-resort", "candidate-primary"},
           "last-good was not tried first, or no fallback followed");
    expect(controller.lastGoodCandidate() == nullptr,
           "a last-good candidate that failed kept its preference");
    controller.disconnect();

    // The Start after that begins at the manifest's priority.
    mark = agent.events().size();
    controller.connect();
    expect(!connectsSince(agent, mark).empty() &&
               connectsSince(agent, mark).front() == "candidate-primary",
           "the next Start did not begin at manifest priority");
    controller.disconnect();
}

void lastGoodFailingBeforeOnlineIsForgotten()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1;
    FailoverController controller(candidates(), policy, agentAdapter, clock);
    agent.scriptConnectResults(
        "candidate-primary", {AgentConnectResult::failure("dead")});
    connectAndObserveOnline(controller);
    expect(controller.lastGoodCandidate() != nullptr &&
               controller.lastGoodCandidate()->id == "candidate-last-resort",
           "fixture: independent VLESS candidate did not become last-good");
    controller.disconnect();

    // Last-good comes up but never gets healthy (connect deadline): the
    // hard failure moves on and takes away its preference.
    controller.connect();
    expect(controller.activeCandidate() != nullptr &&
               controller.activeCandidate()->id == "candidate-last-resort",
           "last-good was not tried first");
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expect(controller.lastGoodCandidate() == nullptr ||
               controller.lastGoodCandidate()->id != "candidate-last-resort",
           "a last-good that failed before Online kept its preference");
    expect(controller.failedCandidate() != nullptr &&
               controller.failedCandidate()->id == "candidate-last-resort",
           "the failed candidate was not reported for the progress text");
}

void cancelDuringAttemptStopsAtOnce()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);
    std::vector<ConnectionState> published;
    bool cancelled = false;
    controller.setStateObserver([&] {
        published.push_back(controller.state());
        // The user presses CANCEL while the attempt's blocking call runs.
        if (controller.state() == ConnectionState::Connecting) {
            cancelled = true;
        }
    });
    controller.setCancelProbe([&cancelled] { return cancelled; });

    controller.connect();

    expect(
        published.size() == 2U &&
            published[0] == ConnectionState::Selecting &&
            published[1] == ConnectionState::Connecting,
        "busy states were not published before the blocking work");
    expectState(controller, ConnectionState::Disconnected);
    expect(!agent.isKillSwitchEnabled(), "cancel retained protection");
    expect(
        attempted(agent, "candidate-primary") &&
            !attempted(agent, "candidate-backup"),
        "cancel did not stop before the next candidate");
    expect(
        std::find(
            agent.events().begin(),
            agent.events().end(),
            "disconnect:candidate-primary") != agent.events().end(),
        "the cancelled attempt's tunnel was left up");
}

[[nodiscard]] Candidate candidateOn(
    std::string id, std::string entryCode, const int priority)
{
    return {
        .id = std::move(id),
        .entryCode = std::move(entryCode),
        .protocol = "wg_adaptive",
        .priority = 1000 - priority,
    };
}

void initialConnectTriesThreeEntriesThenGivesUp()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    const std::vector<Candidate> plan{
        candidateOn("a-first", "entry-a", 100),
        candidateOn("a-second", "entry-a", 95),
        candidateOn("b", "entry-b", 90),
        candidateOn("c", "entry-c", 80),
        candidateOn("d", "entry-d", 70),
    };
    for (const auto& candidate : plan) {
        agent.scriptConnectResults(
            candidate.id, {AgentConnectResult::failure("no_handshake")});
    }
    // The policy alone would allow seven attempts.
    FailoverController controller(plan, fastPolicy(), agentAdapter, clock);

    controller.connect();

    expectState(controller, ConnectionState::Disconnected);
    expect(!agent.isKillSwitchEnabled(), "gave up but retained protection");
    const auto connects = std::count_if(
        agent.events().begin(),
        agent.events().end(),
        [](const std::string& event) { return event.starts_with("connect:"); });
    expect(
        connects == static_cast<std::ptrdiff_t>(
            FailoverController::InitialConnectAttemptLimit),
        "initial connection exceeded its attempt limit");
    expect(
        attempted(agent, "a-first") && attempted(agent, "b") &&
            attempted(agent, "c") && !attempted(agent, "a-second"),
        "initial attempts did not spread across entries first");
}

void userConnectClearsCandidateCooldown()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    std::vector<Candidate> singleCandidate{candidates().front()};
    agent.scriptConnectResults(
        "candidate-primary",
        {
            AgentConnectResult::failure("temporary"),
            AgentConnectResult::success(),
        });

    FailoverController controller(singleCandidate, fastPolicy(), agentAdapter, clock);
    controller.connect();
    expectState(controller, ConnectionState::Disconnected);
    expect(!agent.isKillSwitchEnabled(), "failed start retained the kill switch");

    // The user fixed the cause (say, turned the other VPN off) and presses
    // Start well inside the cooldown: it is tried again, not refused.
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    controller.pollHealth();

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "user connect did not retry the cooling-down candidate");
}

void networkChangeClearsCandidateCooldown()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    std::vector<Candidate> singleCandidate{candidates().front()};
    agent.scriptConnectResults(
        "candidate-primary",
        {
            AgentConnectResult::failure("network-scoped-failure"),
            AgentConnectResult::success(),
        });

    FailoverController controller(singleCandidate, fastPolicy(), agentAdapter, clock);
    controller.connect();
    expectState(controller, ConnectionState::Disconnected);

    controller.onNetworkChanged();
    expectState(controller, ConnectionState::Connecting);

    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    controller.pollHealth();

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "network change did not clear the network-scoped cooldown");
}

void persistedCooldownSurvivesControllerRestart()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    const auto context = persistentContext();
    const std::vector<Candidate> singleCandidate{
        candidates().front()};

    {
        FakeClock clock;
        FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
        agent.scriptConnectResults(
            "candidate-primary",
            {AgentConnectResult::failure("temporary")});
        FailoverController controller(
            singleCandidate,
            fastPolicy(),
            agentAdapter,
            clock,
            context,
            store,
            sessionTime);
        controller.connect();
        expectState(
            controller, ConnectionState::Disconnected);
        expect(
            controller.persistenceHealthy(),
            "initial cooldown persistence failed");
        expect(
            store.revision(context) == 1U,
            "cooldown did not publish one durable revision");
    }

    sessionTime.advance(60s);
    FakeClock restartedClock;
    FakeVpnAgent restartedAgent;
    SingleTunnelAgentAdapter restartedAdapter{restartedAgent};
    FailoverController restarted(
        singleCandidate,
        fastPolicy(),
        restartedAdapter,
        restartedClock,
        context,
        store,
        sessionTime);

    const auto persisted = store.load(context);
    expect(persisted.state && persisted.state->candidateCooldowns.size() == 1U &&
        persisted.state->candidateCooldowns.front().remainingSeconds == 300U,
        "restart failed to preserve the signed candidate cooldown as an advisory record");
    restartedAdapter.enableKillSwitch();
    restarted.waitForNetwork();
    expectState(restarted, ConnectionState::OfflineProtected);
    restarted.onNetworkChanged(context.networkScopeId);
    expectState(restarted, ConnectionState::Connecting);
    restarted.pollHealth();
    expectState(restarted, ConnectionState::Online);
    expect(attempted(restartedAgent, "candidate-primary"),
        "the only recovery route was suppressed by its persisted cooldown");
}

void switchBudgetAndLastGoodSurviveRestart()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock firstClock;
    FakeVpnAgent firstAgent;
    SingleTunnelAgentAdapter firstAdapter{firstAgent};
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1U;
    policy.candidateCooldown = 300s;
    policy.maxAutomaticSwitches = 1U;
    const auto context = persistentContext();

    FailoverController first(
        candidates(),
        policy,
        firstAdapter,
        firstClock,
        context,
        store,
        sessionTime);
    connectAndObserveOnline(first);
    first.onHealthSample(
        HealthSnapshot::hardFailureSample());
    expectState(first, ConnectionState::Connecting);
    first.pollHealth();
    expectState(first, ConnectionState::Online);
    expect(
        first.lastGoodCandidate() != nullptr &&
            first.lastGoodCandidate()->id ==
                "candidate-backup",
        "replacement candidate was not persisted as last-good");
    first.disconnect();

    sessionTime.advance(1s);
    FakeClock restartedClock;
    FakeVpnAgent restartedAgent;
    SingleTunnelAgentAdapter restartedAdapter{restartedAgent};
    FailoverController restarted(
        candidates(),
        policy,
        restartedAdapter,
        restartedClock,
        context,
        store,
        sessionTime);
    restarted.connect();
    expectState(restarted, ConnectionState::Connecting);
    expect(
        restarted.activeCandidate() != nullptr &&
            restarted.activeCandidate()->id ==
                "candidate-backup",
        "same-network restart did not prefer last-good");
    restarted.pollHealth();
    expectState(restarted, ConnectionState::Online);

    restarted.onHealthSample(
        HealthSnapshot::hardFailureSample());
    expectState(
        restarted, ConnectionState::Connecting);
    expect(restarted.automaticSwitchesInWindow() == 0U,
        "explicit Start did not reset the prior switch window");
    restarted.pollHealth();
    expectState(restarted, ConnectionState::Online);
    expect(restarted.automaticSwitchesInWindow() == 1U,
        "new successful traffic switch was not counted");
}

void networkScopesRestoreIndependentState()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    agent.scriptConnectResults(
        "candidate-primary",
        {AgentConnectResult::failure("scope-a")});
    const auto scopeA = persistentContext('a');
    const auto scopeB = persistentContext('b');

    FailoverController controller(
        candidates(),
        fastPolicy(),
        agentAdapter,
        clock,
        scopeA,
        store,
        sessionTime);
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id ==
                "candidate-last-resort",
        "scope-a failure did not select the independent VLESS entry");
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);

    const std::size_t eventCount = agent.events().size();
    controller.onNetworkChanged(scopeA.networkScopeId);
    expect(
        agent.events().size() == eventCount,
        "duplicate network scope reset active state");

    controller.onNetworkChanged(scopeB.networkScopeId);
    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id ==
                "candidate-primary",
        "new network inherited old cooldown or last-good");
    controller.pollHealth();

    controller.onNetworkChanged(scopeA.networkScopeId);
    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id ==
                "candidate-last-resort",
        "returning network did not restore its last-good");
}

void logonSessionChangeDiscardsOnlyHints()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock firstClock;
    FakeVpnAgent firstAgent;
    SingleTunnelAgentAdapter firstAdapter{firstAgent};
    const auto context = persistentContext();

    {
        FailoverController first(
            candidates(),
            fastPolicy(),
            firstAdapter,
            firstClock,
            context,
            store,
            sessionTime);
        connectAndObserveOnline(first);
    }

    sessionTime.setAnchor(std::string(64U, 'b'));
    FakeClock restartedClock;
    FakeVpnAgent restartedAgent;
    SingleTunnelAgentAdapter restartedAdapter{restartedAgent};
    FailoverController restarted(
        candidates(),
        fastPolicy(),
        restartedAdapter,
        restartedClock,
        context,
        store,
        sessionTime);
    expect(
        restarted.persistenceHealthy(),
        "changed logon-session hints were not reset");
    connectAndObserveOnline(restarted);
    expectState(
        restarted, ConnectionState::Online);
    expect(
        std::find(
            restartedAgent.events().begin(),
            restartedAgent.events().end(),
            "connect:candidate-primary")
            != restartedAgent.events().end(),
        "changed logon-session hints blocked the VPN agent");
    expect(
        restartedAgent.isKillSwitchEnabled(),
        "new active tunnel has no protection");
    const auto adopted = store.load(context);
    expect(adopted.state && adopted.state->writtenAt.sessionAnchorId == std::string(64U, 'b'),
        "own old-logon hints were not replaced under their authenticated revision");
}

void sessionMonotonicRollbackDiscardsOnlyHints()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock firstClock;
    FakeVpnAgent firstAgent;
    SingleTunnelAgentAdapter firstAdapter{firstAgent};
    const auto context = persistentContext();

    {
        FailoverController first(
            candidates(),
            fastPolicy(),
            firstAdapter,
            firstClock,
            context,
            store,
            sessionTime);
        connectAndObserveOnline(first);
    }

    sessionTime.setMonotonicMilliseconds(999'999U);
    FakeClock restartedClock;
    FakeVpnAgent restartedAgent;
    SingleTunnelAgentAdapter restartedAdapter{restartedAgent};
    FailoverController restarted(
        candidates(),
        fastPolicy(),
        restartedAdapter,
        restartedClock,
        context,
        store,
        sessionTime);
    expect(
        restarted.persistenceHealthy(),
        "session monotonic rollback did not discard old hints");
    connectAndObserveOnline(restarted);
    expectState(
        restarted, ConnectionState::Online);
    expect(
        std::find(
            restartedAgent.events().begin(),
            restartedAgent.events().end(),
            "connect:candidate-primary")
            != restartedAgent.events().end(),
        "session monotonic rollback blocked the VPN agent");
    expect(
        restartedAgent.isKillSwitchEnabled(),
        "new tunnel has no protection after reset");
}

void sessionTimeSourceFailureDoesNotBlockTunnel()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    sessionTime.failSamples(true);
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};

    FailoverController controller(
        candidates(),
        fastPolicy(),
        agentAdapter,
        clock,
        persistentContext(),
        store,
        sessionTime);
    expect(
        !controller.persistenceHealthy(),
        "missing session-time sample was accepted");
    connectAndObserveOnline(controller);
    expectState(
        controller, ConnectionState::Online);
    expect(
        std::find(
            agent.events().begin(),
            agent.events().end(),
            "connect:candidate-primary")
            != agent.events().end(),
        "missing advisory session-time sample blocked the VPN agent");
    expect(
        agent.isKillSwitchEnabled(),
        "active tunnel has no protection without advisory persistence");
}

void unknownPersistedCandidateDoesNotBlockTunnel()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    const auto context = persistentContext();
    const PersistedFailoverState stale{
        .writtenAt = {
            .sessionAnchorId = std::string(64U, 'a'),
            .monotonicMilliseconds = 1'000'000U,
        },
        .candidateCooldowns = {{
            .candidateId = "candidate-removed",
            .remainingSeconds = 300U,
        }},
        .automaticSwitchAgesSeconds = {},
        .lastGoodCandidateId = std::nullopt,
    };
    expect(
        store.save(context, 0U, stale).status ==
            FailoverStateSaveStatus::Saved,
        "unable to create stale-candidate fixture");

    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(
        candidates(),
        fastPolicy(),
        agentAdapter,
        clock,
        context,
        store,
        sessionTime);
    expect(
        !controller.persistenceHealthy(),
        "unknown persisted candidate was restored");
    connectAndObserveOnline(controller);
    expectState(
        controller, ConnectionState::Online);
    expect(
        std::find(
            agent.events().begin(),
            agent.events().end(),
            "connect:candidate-primary")
            != agent.events().end(),
        "stale optional candidate hints blocked the VPN agent");
}

void persistenceSaveFailureKeepsHealthyTunnel()
{
    FakeFailoverStateStore store;
    store.failSave = true;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};

    FailoverController controller(
        candidates(),
        fastPolicy(),
        agentAdapter,
        clock,
        persistentContext(),
        store,
        sessionTime);
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    controller.onHealthSample(HealthSnapshot::online());

    expectState(
        controller, ConnectionState::Online);
    expect(
        !controller.persistenceHealthy(),
        "save failure left persistence healthy");
    expect(
        controller.activeCandidate() != nullptr,
        "save failure destroyed an active candidate");
    expect(
        agent.isKillSwitchEnabled(),
        "save failure removed active tunnel protection");
}

void persistenceFailureDoesNotRequestGuardRelease()
{
    FakeFailoverStateStore store;
    store.failSave = true;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    RetainedReleaseAgent agent;
    agent.retainNextRelease();

    FailoverController controller(
        candidates(),
        fastPolicy(),
        agent,
        clock,
        persistentContext(),
        store,
        sessionTime);
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    controller.onHealthSample(HealthSnapshot::online());

    expectState(controller, ConnectionState::Online);
    expect(
        !controller.persistenceHealthy(),
        "save failure left persistence healthy");
    expect(
        controller.activeCandidate() != nullptr,
        "save failure destroyed an active candidate");
    expect(
        agent.isKillSwitchEnabled(),
        "failed release hid retained protection");
    expect(
        agent.disableCalls == 0U,
        "advisory save failure attempted guard release");
}

void invalidPersistentContextIsRejected()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    auto context = persistentContext();
    context.networkScopeId = "raw-ssid";

    bool rejected = false;
    try {
        FailoverController controller(
            candidates(),
            fastPolicy(),
            agentAdapter,
            clock,
            context,
            store,
            sessionTime);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(
        rejected,
        "raw or malformed network scope was accepted");
}

void unavailableNetworkStartReleasesProtection()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    const auto context = persistentContext();
    FailoverController controller(
        candidates(),
        fastPolicy(),
        agentAdapter,
        clock,
        context,
        store,
        sessionTime);

    controller.onNetworkUnavailable();
    expectState(controller, ConnectionState::Disconnected);
    controller.connect();

    expectState(controller, ConnectionState::Disconnected);
    expect(
        !agent.isKillSwitchEnabled(),
        "unavailable initial network retained protection");
    expect(
        std::find(
            agent.events().begin(),
            agent.events().end(),
            "connect:candidate-primary")
            == agent.events().end(),
        "unavailable initial network reached the VPN agent");

    const std::size_t eventCount = agent.events().size();
    controller.onNetworkChanged(context.networkScopeId);
    expectState(controller, ConnectionState::Connecting);
    expect(
        agent.events().size() > eventCount,
        "network recovery did not retry the outstanding user request");
}

void stagedNetworkWaitPreservesExistingProtection()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);

    agent.enableKillSwitch();
    const std::size_t eventCount = agent.events().size();
    controller.waitForNetwork();

    expectState(controller, ConnectionState::OfflineProtected);
    expect(
        agent.isKillSwitchEnabled(),
        "staged network wait released protection");
    expect(
        agent.events().size() == eventCount,
        "staged network wait touched backend guard");

    controller.connect();
    expectState(controller, ConnectionState::Disconnected);
    expect(
        !agent.isKillSwitchEnabled(),
        "real start without a network did not release protection");
}

void unavailableNetworkRetainsOnlyProtectedIntent()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    const auto context = persistentContext();
    FailoverController controller(
        candidates(),
        fastPolicy(),
        agentAdapter,
        clock,
        context,
        store,
        sessionTime);
    connectAndObserveOnline(controller);

    controller.onNetworkUnavailable();
    expectState(controller, ConnectionState::OfflineProtected);
    expect(
        controller.activeCandidate() == nullptr,
        "unavailable network retained an active candidate");
    expect(
        agent.isKillSwitchEnabled() && controller.automaticRecoveryPending(),
        "unavailable network released protection or lost Connected intent");

    controller.onNetworkChanged(context.networkScopeId);
    expectState(controller, ConnectionState::Connecting);
    controller.disconnect();
    expectState(controller, ConnectionState::Disconnected);
    expect(
        !agent.isKillSwitchEnabled(),
        "explicit disconnect retained leak protection");

    const std::size_t eventCount = agent.events().size();
    controller.onNetworkUnavailable();
    controller.onNetworkChanged(context.networkScopeId);
    expectState(controller, ConnectionState::Disconnected);
    expect(
        agent.events().size() == eventCount,
        "underlay recovery ignored explicit disconnect intent");
}

void userDisconnectDisablesProtection()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);
    connectAndObserveOnline(controller);

    controller.disconnect();

    expectState(controller, ConnectionState::Disconnected);
    expect(controller.activeCandidate() == nullptr, "disconnect retained active candidate");
    expect(!agent.isKillSwitchEnabled(), "user disconnect retained the kill switch");
    expect(
        !agent.events().empty() && agent.events().back() == "kill-switch:off",
        "kill switch was not disabled after agent disconnect");
}

[[nodiscard]] std::size_t eventIndex(
    const std::vector<std::string>& events,
    const std::string& event)
{
    const auto match = std::find(events.begin(), events.end(), event);
    if (match == events.end()) {
        throw std::runtime_error("missing agent event " + event);
    }

    return static_cast<std::size_t>(std::distance(events.begin(), match));
}

// The point of the multi-tunnel contract: on a backend that can hold two
// tunnels, the replacement is up and carrying traffic BEFORE the old path is
// released, so the user is never left without a tunnel mid-switch.
void warmStandbySwitchActivatesReplacementBeforeReleasingPrevious()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-primary",
        "initial candidate was not the highest priority one");

    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    controller.onHealthSample(HealthSnapshot::online());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate()->id == "candidate-backup",
        "hard failure did not move to the backup candidate");

    const std::vector<std::string>& events = agent.events();
    expect(
        eventIndex(events, "prepare:candidate-backup")
            < eventIndex(events, "destroy:candidate-primary"),
        "replacement was prepared only after the old tunnel was destroyed");
    expect(
        eventIndex(events, "activate:candidate-backup")
            < eventIndex(events, "drain:candidate-primary"),
        "traffic moved only after the old tunnel stopped taking flows");
    expect(
        eventIndex(events, "drain:candidate-primary")
            < eventIndex(events, "destroy:candidate-primary"),
        "old tunnel was destroyed without draining first");
    expect(
        agent.liveTunnelCount() == 1U,
        "switch left more than one tunnel alive");
}

// Contrast case: a single-tunnel backend must keep the old ordering, because
// it cannot hold two tunnels at once. Losing this would silently turn a
// refused second prepare into a dropped connection.
void singleTunnelBackendStillBreaksBeforeMaking()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter agentAdapter{agent};
    FailoverController controller(candidates(), fastPolicy(), agentAdapter, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    controller.onHealthSample(HealthSnapshot::online());

    expect(
        controller.activeCandidate()->id == "candidate-backup",
        "hard failure did not move to the backup candidate");

    const std::vector<std::string>& events = agent.events();
    expect(
        eventIndex(events, "disconnect:candidate-primary")
            < eventIndex(events, "connect:candidate-backup"),
        "single-tunnel backend connected before releasing the old tunnel");
}

void failedWarmStandbyReplacementKeepsHealthyTunnel()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.setMaximumConcurrentTunnels(4U);
    agent.scriptPrepareFailures("candidate-backup", {"handshake_timeout"});
    agent.scriptPrepareFailures("candidate-last-resort", {"handshake_timeout"});

    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Online);
    expect(
        agent.liveTunnelCount() == 1U,
        "failed warm-standby replacement dropped the old tunnel");
    expect(
        agent.activeTunnel().has_value(),
        "failed warm-standby replacement left no active tunnel");
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "failed warm-standby replacement changed the active candidate");
}

void failedWarmStandbyReplacementDoesNotPersistOldCooldown()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.setMaximumConcurrentTunnels(4U);
    agent.scriptPrepareFailures("candidate-backup", {"handshake_timeout"});
    agent.scriptPrepareFailures("candidate-last-resort", {"handshake_timeout"});
    const auto context = persistentContext();
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1U;
    policy.candidateCooldown = 300s;

    {
        FailoverController controller(
            candidates(),
            policy,
            agent,
            clock,
            context,
            store,
            sessionTime);
        controller.connect();
        controller.onHealthSample(HealthSnapshot::online());
        controller.onHealthSample(HealthSnapshot::hardFailureSample());

        expectState(controller, ConnectionState::Online);
        expect(
            controller.activeCandidate() != nullptr &&
                controller.activeCandidate()->id == "candidate-primary",
            "failed replacement did not retain primary");
        expect(
            controller.lastGoodCandidate() != nullptr &&
                controller.lastGoodCandidate()->id == "candidate-primary",
            "retained primary was not restored as last-good");
        expect(
            controller.automaticSwitchesInWindow() == 0U,
            "failed replacement spent successful-switch budget");
    }

    sessionTime.advance(1s);
    FakeClock restartedClock;
    FakeMultiTunnelAgent restartedAgent;
    FailoverController restarted(
        candidates(),
        policy,
        restartedAgent,
        restartedClock,
        context,
        store,
        sessionTime);
    restarted.connect();

    expectState(restarted, ConnectionState::Connecting);
    expect(
        restarted.activeCandidate() != nullptr &&
            restarted.activeCandidate()->id == "candidate-primary",
        "restart treated retained primary as cooled down");
    expect(
        restarted.automaticSwitchesInWindow() == 0U,
        "failed replacement incorrectly persisted switch budget");
}

void exhaustedUnhealthySwitchReleasesProtection()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.setMaximumConcurrentTunnels(4U);
    agent.scriptHealth(
        "candidate-primary", HealthSnapshot::hardFailureSample());
    agent.scriptPrepareFailures("candidate-backup", {"handshake_timeout"});
    agent.scriptPrepareFailures("candidate-last-resort", {"handshake_timeout"});

    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Disconnected);
    expect(
        agent.liveTunnelCount() == 0U,
        "terminal switch failure left a tunnel alive");
    expect(
        !agent.isKillSwitchEnabled(),
        "terminal switch failure retained protection");
}

// `ConnectionState` alone cannot answer "is my traffic contained": Online with
// no blocking policy and OfflineProtected with one look the same to a flat
// enum. Protection is therefore derived from the agent, and the UI must never
// be able to read a protected status out of an unprotected system.
void protectionStateTracksBlockingPolicyRatherThanConnectionState()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);

    expectProtection(controller, ProtectionState::Unprotected);

    controller.connect();
    // Connecting: the block is installed but nothing is verified online yet.
    expectProtection(controller, ProtectionState::DegradedProtected);

    controller.onHealthSample(HealthSnapshot::online());
    expectState(controller, ConnectionState::Online);
    expectProtection(controller, ProtectionState::Protected);

    controller.disconnect();
    // The user asked for no VPN at all, so the block comes down with it. Any
    // protected claim here would be a lie.
    expectProtection(controller, ProtectionState::Unprotected);
}

void explicitDisconnectRetainsVisibleProtectionUntilReleaseSucceeds()
{
    FakeClock clock;
    RetainedReleaseAgent agent;
    agent.retainNextRelease();
    FailoverController controller(candidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expectState(controller, ConnectionState::Online);
    const std::size_t prepareCallsAfterConnect = agent.prepareCalls;

    controller.disconnect();
    expectState(controller, ConnectionState::OfflineProtected);
    expectProtection(controller, ProtectionState::DegradedProtected);
    expect(agent.isKillSwitchEnabled(), "failed release dropped guard state");
    expect(
        agent.disableCalls == 1U,
        "first user stop did not attempt release exactly once");

    controller.onNetworkChanged();
    expectState(controller, ConnectionState::OfflineProtected);
    expect(
        agent.prepareCalls == prepareCallsAfterConnect,
        "network change auto-reconnected after explicit user stop");

    controller.disconnect();
    expectState(controller, ConnectionState::Disconnected);
    expectProtection(controller, ProtectionState::Unprotected);
    expect(
        agent.disableCalls == 2U,
        "second user stop did not retry retained guard release");
}

void persistentScopedNetworkChangeKeepsExplicitStopProtected()
{
    FakeFailoverStateStore store;
    FakeSessionTimeSource sessionTime;
    FakeClock clock;
    RetainedReleaseAgent agent;
    agent.retainNextRelease();
    FailoverController controller(
        candidates(),
        fastPolicy(),
        agent,
        clock,
        persistentContext('a'),
        store,
        sessionTime);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expectState(controller, ConnectionState::Online);
    const std::size_t prepareCallsAfterConnect = agent.prepareCalls;

    controller.disconnect();
    expectState(controller, ConnectionState::OfflineProtected);
    expectProtection(controller, ProtectionState::DegradedProtected);

    controller.onNetworkChanged(std::string(64U, 'b'));
    expectState(controller, ConnectionState::OfflineProtected);
    expectProtection(controller, ProtectionState::DegradedProtected);
    expect(
        agent.prepareCalls == prepareCallsAfterConnect,
        "scoped network change auto-reconnected after explicit stop");

    controller.disconnect();
    expectState(controller, ConnectionState::Disconnected);
    expectProtection(controller, ProtectionState::Unprotected);
    expect(
        agent.disableCalls == 2U,
        "scoped retained guard did not release on repeated stop");

    agent.retainNextRelease();
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    const std::size_t prepareCallsBeforeRetry = agent.prepareCalls;
    controller.disconnect();
    controller.onNetworkChanged(std::string(64U, 'c'));
    expectState(controller, ConnectionState::OfflineProtected);
    expect(
        agent.prepareCalls == prepareCallsBeforeRetry,
        "second scoped network change ignored explicit stop intent");

    controller.retry();
    expectState(controller, ConnectionState::Connecting);
    expect(
        agent.prepareCalls == prepareCallsBeforeRetry + 1U,
        "explicit retry did not reconnect after retained scoped stop");
}

// OfflineProtected carries no traffic. It must not read as Protected, which
// promises a working tunnel, nor as Unprotected, which would invite the UI to
// suggest the user is leaking when the block is in fact holding.
void offlineProtectedReportsDegradedRatherThanProtected()
{
    FakeClock clock;
    RetainedReleaseAgent agent;
    agent.retainNextRelease();

    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.disconnect();

    expectState(controller, ConnectionState::OfflineProtected);
    expectProtection(controller, ProtectionState::DegradedProtected);
}

// A path that fails health while the block stays up is contained but not
// working. Reporting Protected through a degraded path would hide exactly the
// window the pool exists to close.
void degradedPathIsProtectedButNotFullyProtected()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expectProtection(controller, ProtectionState::Protected);

    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Degraded);
    expectProtection(controller, ProtectionState::DegradedProtected);
}

// If something outside the controller moves traffic to another instance, the
// routing invariant is no longer verified. Fail closed: an unverified pool is
// never reported as protected.
void splitViewOfTheActiveTunnelFailsClosed()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expectProtection(controller, ProtectionState::Protected);

    const auto intruder = agent.prepare(Candidate{
        .id = "candidate-out-of-band",
        .entryCode = "enx-9",
        .protocol = "wireguard",
        .priority = 1000,
    });
    expect(intruder.prepared(), "out-of-band prepare did not succeed");
    expect(agent.activate(intruder.handle), "out-of-band activate failed");

    expectProtection(controller, ProtectionState::InvariantUnknown);
}

// The pool view is read from the agent, not rebuilt from controller
// bookkeeping: a tunnel the controller does not know about is exactly the one
// that must stay visible.
void pathsReportEveryInstanceTheAgentOwns()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);

    expect(controller.paths().empty(), "idle controller reported a path");

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    auto paths = controller.paths();
    expect(paths.size() == 1U, "online controller did not report one path");
    expect(
        paths.front().candidateId == "candidate-primary",
        "reported path names the wrong candidate");
    expect(
        paths.front().state == PathState::Active,
        "carrying path was not reported as Active");

    const auto standby = agent.prepare(Candidate{
        .id = "candidate-standby",
        .entryCode = "enx-2",
        .protocol = "wireguard",
        .priority = 1000,
    });
    expect(standby.prepared(), "standby prepare did not succeed");

    paths = controller.paths();
    expect(paths.size() == 2U, "standby instance is invisible in the pool");
}

void hardCandidateConstraintRestrictsInitialSelectionAndFailover()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    FailoverController controller(
        candidates(), fastPolicy(), adapter, clock);

    expect(
        controller.setEligibleCandidateIds(
            {"candidate-last-resort"}),
        "valid disconnected hard constraint was rejected");
    expect(
        controller.eligibleCandidateCount() == 1U,
        "hard constraint reported the wrong eligible count");
    controller.connect();
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id ==
                "candidate-last-resort",
        "hard constraint escaped to a higher-priority candidate");

    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Disconnected);
    expect(
        controller.activeCandidate() == nullptr,
        "exhausted hard pin fell back outside its scope");
}

void candidateConstraintChangesOnlyWhileDisconnected()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    FailoverController controller(
        candidates(), fastPolicy(), adapter, clock);

    expect(
        !controller.setEligibleCandidateIds({"unknown"}) &&
            !controller.setEligibleCandidateIds({}),
        "invalid hard constraint was accepted");
    controller.connect();
    expect(
        !controller.setEligibleCandidateIds({"candidate-backup"}) &&
            !controller.clearEligibleCandidateIds(),
        "active connection accepted a route-constraint mutation");
    controller.disconnect();
    expect(
        controller.setEligibleCandidateIds({"candidate-backup"}) &&
            controller.clearEligibleCandidateIds() &&
            controller.eligibleCandidateCount() == candidates().size(),
        "disconnected constraint could not be cleared");
}

void liveConstraintKeepsActiveTunnelAndScopesFailover()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    FailoverController controller(
        candidates(), fastPolicy(), adapter, clock);

    expect(
        !controller.setEligibleCandidateIdsKeepingActive(
            std::unordered_set<std::string>{"candidate-backup"}),
        "disconnected core accepted a live constraint");
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "live constraint seed did not start on the primary");
    expect(
        !controller.setEligibleCandidateIdsKeepingActive(
            std::unordered_set<std::string>{"candidate-last-resort"}) &&
            !controller.setEligibleCandidateIdsKeepingActive(
                std::unordered_set<std::string>{}) &&
            !controller.setEligibleCandidateIdsKeepingActive(
                std::unordered_set<std::string>{"candidate-primary", "unknown"}),
        "live constraint excluded the tunnel in use or named no plan candidate");
    expect(
        controller.setEligibleCandidateIdsKeepingActive(
            std::unordered_set<std::string>{
                "candidate-primary", "candidate-last-resort"}) &&
            controller.eligibleCandidateCount() == 2U &&
            controller.activeCandidate()->id == "candidate-primary",
        "live constraint replaced the active tunnel or lost its scope");

    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expect(
        controller.activeCandidate() == nullptr ||
            controller.activeCandidate()->id == "candidate-last-resort",
        "failover after a live constraint escaped its new scope");
}

void firstPrimaryConnectDoesNotWaitForBlockedCapabilityDiscovery()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    std::size_t capabilityCalls = 0U;
    std::mutex mutex;
    std::condition_variable changed;
    agent.capabilityResult = [&] {
        ++capabilityCalls;
        std::unique_lock lock(mutex);
        // A regression is bounded rather than hanging the test executable.
        (void)changed.wait_for(lock, 250ms, [] { return false; });
        return agent.inner.capabilities();
    };
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    expect(capabilityCalls == 0U && agent.activeTunnel().has_value() &&
            controller.state() == ConnectionState::Connecting,
        "first-primary prepare waited for blocked optional capability discovery");
}

void firstPrimaryConnectIgnoresFailedCapabilityDiscovery()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    std::size_t capabilityCalls = 0U;
    agent.capabilityResult = [&]() -> devour::failover::TunnelAgentCapabilities {
        ++capabilityCalls;
        throw std::runtime_error("capability discovery unavailable");
    };
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    const auto active = agent.activeTunnel();
    expect(active && capabilityCalls == 0U,
        "failed capability discovery gated the first primary connect");
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(capabilityCalls == 1U && agent.activeTunnel() == active &&
            controller.protectionState() == ProtectionState::Protected,
        "optional capability failure revoked a healthy active entry");
}

void protectedIsPublishedBeforeBlockedStandby()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    bool primaryPublished = false;
    std::size_t queued = 0U;
    std::function<void()> reserveWork;
    controller.setStateObserver([&] {
        if (controller.state() == ConnectionState::Online &&
            controller.standbyState() != StandbyState::Preparing) {
            expect(controller.protectionState() == ProtectionState::Protected,
                "primary-ready notification preceded verified protected ownership");
            primaryPublished = true;
        }
    });
    controller.setStandbyWorkObserver([&](const auto generation, const auto handle,
        const bool requireEgressProof) {
        expect(primaryPublished, "reserve was queued before primary-ready notification");
        ++queued;
        reserveWork = [&, generation, handle, requireEgressProof] {
            controller.runDeferredStandbyWork(generation, handle, requireEgressProof);
        };
    });
    std::mutex mutex;
    std::condition_variable changed;
    bool standbyEntered = false;
    agent.standbyPrepareResult = [&](const Candidate&) {
        standbyEntered = true;
        expect(primaryPublished && controller.state() == ConnectionState::Online &&
                controller.protectionState() == ProtectionState::Protected,
            "blocked standby held back Online/Protected publication");
        std::unique_lock lock(mutex);
        (void)changed.wait_for(lock, 1ms, [] { return false; });
        return devour::failover::TunnelPrepareResult::failure("handshake_timeout");
    };
    controller.connect();
    controller.pollHealth();
    expect(primaryPublished && queued == 1U && !standbyEntered && reserveWork,
        "primary health synchronously entered optional standby work");
    const auto active = agent.activeTunnel();
    reserveWork();
    expect(standbyEntered && agent.activeTunnel() == active &&
            controller.protectionState() == ProtectionState::Protected &&
            controller.state() == ConnectionState::Online,
        "failed queued reserve changed the published healthy primary");
}

void stopOrGenerationChangeSuppressesQueuedReserveWork()
{
    for (const bool replaceGeneration : {false, true}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
        std::vector<std::function<void()>> reserveWork;
        controller.setStandbyWorkObserver([&](const auto generation, const auto handle,
            const bool requireEgressProof) {
            reserveWork.push_back([&, generation, handle, requireEgressProof] {
                controller.runDeferredStandbyWork(generation, handle, requireEgressProof);
            });
        });
        controller.connect();
        controller.pollHealth();
        const auto firstGeneration = controller.activeGeneration();
        controller.disconnect();
        if (replaceGeneration) {
            controller.connect();
            controller.pollHealth();
            expect(controller.activeGeneration() != firstGeneration,
                "generation replacement fixture did not replace the primary");
        }
        const auto active = agent.activeTunnel();
        const auto events = agent.inner.events();
        reserveWork.front()();
        expect(agent.inner.events() == events && agent.activeTunnel() == active &&
                !controller.standbyTunnelHandle(),
            "Stop or a new primary generation did not suppress stale queued reserve work");
    }
}

void generationChangeDuringDiscoverySuppressesStaleReserve()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    std::vector<std::function<void()>> reserveWork;
    controller.setStandbyWorkObserver([&](const auto generation, const auto handle,
        const bool requireEgressProof) {
        reserveWork.push_back([&, generation, handle, requireEgressProof] {
            controller.runDeferredStandbyWork(generation, handle, requireEgressProof);
        });
    });
    controller.connect();
    controller.pollHealth();
    const auto firstGeneration = controller.activeGeneration();
    agent.capabilityResult = [&] {
        controller.disconnect();
        controller.connect();
        controller.pollHealth();
        return agent.inner.capabilities();
    };
    const auto oldWork = reserveWork.front();
    oldWork();
    expect(controller.activeGeneration() != firstGeneration &&
            controller.state() == ConnectionState::Online &&
            controller.protectionState() == ProtectionState::Protected &&
            !controller.standbyTunnelHandle() && agent.inner.liveTunnelCount() == 1U,
        "a late capability result started reserve work for a superseded primary generation");
}

void deferredReserveRequiresExactOwnedActiveHandle()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.setStandbyWorkObserver([](const auto, const auto, const bool) {});
    controller.connect();
    controller.pollHealth();
    const auto active = agent.activeTunnel();
    expect(active.has_value(), "deferred reserve ownership fixture lacks a primary");
    const auto beforeWrongHandle = agent.inner.events();
    controller.runDeferredStandbyWork(controller.activeGeneration(), *active + 1U);
    expect(agent.inner.events() == beforeWrongHandle,
        "deferred reserve accepted a different active handle");
    agent.inner.destroy(*active);
    const auto afterOwnershipLoss = agent.inner.events();
    controller.runDeferredStandbyWork(controller.activeGeneration(), *active);
    expect(agent.inner.events() == afterOwnershipLoss && !controller.standbyTunnelHandle(),
        "deferred reserve ran after native active ownership was lost");
}

void generationChangeDuringReservePreparePreservesNewActive()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    std::vector<std::function<void()>> reserveWork;
    controller.setStandbyWorkObserver([&](const auto generation, const auto handle,
        const bool requireEgressProof) {
        reserveWork.push_back([&, generation, handle, requireEgressProof] {
            controller.runDeferredStandbyWork(generation, handle, requireEgressProof);
        });
    });
    controller.connect();
    controller.pollHealth();
    const auto firstGeneration = controller.activeGeneration();
    agent.afterStandbyPrepare = [&] {
        controller.disconnect();
        controller.connect();
        controller.pollHealth();
    };
    const auto oldWork = reserveWork.front();
    oldWork();
    expect(controller.activeGeneration() != firstGeneration &&
            controller.state() == ConnectionState::Online &&
            controller.protectionState() == ProtectionState::Protected &&
            !controller.standbyTunnelHandle() && agent.inner.liveTunnelCount() == 1U,
        "late reserve preparation revoked or attached itself to the newer healthy active path");
}

void stopDuringReservePathStateSuppressesNextHealthRead()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    bool stop = false;
    controller.setCancelProbe([&] { return stop; });
    controller.connect();
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Ready,
        "reserve path-state Stop fixture did not prepare the reserve");
    bool stopDelivered = false;
    std::size_t readsAtStop = 0U;
    agent.afterPathState = [&](const auto handle) {
        if (agent.activeTunnel() == handle) return;
        stopDelivered = true;
        readsAtStop = agent.healthReads;
        stop = true;
    };
    controller.onHealthSample(HealthSnapshot::online());
    expect(stopDelivered && agent.healthReads == readsAtStop,
        "Stop delivered during reserve pathState allowed the next health IPC");
    // The controller call unwound. The app can now dispatch the user's Stop.
    controller.disconnect();
    expect(controller.state() == ConnectionState::Disconnected &&
            !controller.standbyTunnelHandle() && !agent.activeTunnel() &&
            agent.inner.liveTunnelCount() == 0U && !agent.isKillSwitchEnabled() &&
            !controller.automaticRecoveryPending(),
        "Stop during reserve pathState did not clean both paths and release protection");
    const auto stoppedEvents = agent.inner.events();
    clock.advance(10min);
    controller.pollHealth();
    expect(agent.inner.events() == stoppedEvents,
        "Stop during reserve pathState allowed later automatic reserve work");
}

void generationChangeDuringReconciledSupportPreservesNewActiveAndReserve()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    bool replaced = false;
    std::uint64_t replacementGeneration = 0U;
    std::optional<devour::failover::TunnelHandle> replacementActive;
    std::optional<devour::failover::TunnelHandle> replacementReserve;
    std::vector<std::string> replacementEvents;
    agent.candidateStandbySupport = [&](const Candidate& candidate) {
        const auto support = agent.inner.standbySupport(candidate);
        if (replaced || !controller.standbyTunnelHandle()) return support;
        // The reserve handle is assigned before the post-prepare support
        // recheck. Replace this generation while that old call is in flight.
        replaced = true;
        controller.disconnect();
        controller.connect();
        controller.pollHealth();
        replacementGeneration = controller.activeGeneration();
        replacementActive = agent.activeTunnel();
        replacementReserve = controller.standbyTunnelHandle();
        replacementEvents = agent.inner.events();
        // This obsolete negative reply must never clean the new reserve.
        return devour::failover::StandbySupportStatus{
            .supported = false,
            .reason = StandbyUnavailableReason::AgentUnsupported,
        };
    };
    controller.connect();
    const auto originalGeneration = controller.activeGeneration();
    controller.pollHealth();
    expect(replaced && replacementGeneration != originalGeneration &&
            replacementActive && replacementReserve,
        "post-prepare support fixture did not replace both owned paths");
    expect(controller.activeGeneration() == replacementGeneration &&
            agent.activeTunnel() == replacementActive &&
            controller.standbyTunnelHandle() == replacementReserve &&
            controller.state() == ConnectionState::Online &&
            controller.protectionState() == ProtectionState::Protected &&
            controller.standbyState() == StandbyState::Ready &&
            agent.inner.liveTunnelCount() == 2U && agent.inner.events() == replacementEvents,
        "late reconciled support reply mutated the newer healthy active path or reserve");
}

void standbyPoolPreparesWireGuardReserveAfterOnline()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.standbyState() == StandbyState::Ready,
        "standby reserve did not become ready");
    expect(
        controller.standbyCandidate() != nullptr &&
            controller.standbyCandidate()->id == "candidate-standby",
        "standby selector did not prefer the eligible WireGuard reserve");
    expect(
        agent.liveTunnelCount() == 2U,
        "ready standby was not kept alive beside active");
}

void standbyPoolPrefersActualActiveProtocolAcrossAllEngines()
{
    for (const std::string protocol :
         {"wg_adaptive", "amneziawg", "xray_client", "hysteria2", "openvpn"}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        agent.candidateStandbySupport = [](const Candidate&) {
            return devour::failover::StandbySupportStatus{
                .supported = true,
                .reason = StandbyUnavailableReason::None,
            };
        };
        const std::string mixed = protocol == "wg_adaptive" ? "amneziawg" : "wg_adaptive";
        const std::string same = protocol == "wg_adaptive" ? "WireGuard"
            : protocol == "hysteria2" ? "hy2_adaptive" : protocol;
        FailoverController controller({
            {.id = "primary", .entryCode = "entry-a", .protocol = protocol,
             .priority = 700, .faultDomain = "domain-a"},
            {.id = "mixed", .entryCode = "entry-b", .protocol = mixed,
             .priority = 800, .faultDomain = "domain-b"},
            {.id = "same", .entryCode = "entry-c", .protocol = same,
             .priority = 900, .faultDomain = "domain-c"},
        }, fastPolicy(), agent, clock);
        controller.connect();
        controller.onHealthSample(HealthSnapshot::online());
        expect(controller.standbyState() == StandbyState::Ready &&
                controller.standbyCandidate() != nullptr &&
                controller.standbyCandidate()->id == "same",
            "same-protocol reserve did not precede higher-priority mixed reserve: " + protocol);
    }
}

void mixedOnlyStandbyCapabilityDoesNotRequireActiveSelfPair()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    agent.candidateStandbySupport = [](const Candidate& candidate) {
        return devour::failover::StandbySupportStatus{
            .supported = candidate.protocol == "amneziawg",
            .reason = candidate.protocol == "amneziawg"
                ? StandbyUnavailableReason::None : StandbyUnavailableReason::AgentUnsupported,
        };
    };
    FailoverController controller({
        {.id = "primary", .entryCode = "entry-a", .protocol = "wg_adaptive",
         .priority = 700, .faultDomain = "domain-a"},
        {.id = "unsupported-same", .entryCode = "entry-b", .protocol = "wg_adaptive",
         .priority = 800, .faultDomain = "domain-b"},
        {.id = "mixed", .entryCode = "entry-c", .protocol = "amneziawg",
         .priority = 900, .faultDomain = "domain-c"},
    }, fastPolicy(), agent, clock);
    expect(controller.setEligibleCandidateIds({"primary"}),
        "primary protocol pin fixture failed");
    expect(controller.setStandbyEligibleCandidateIds({"unsupported-same", "mixed"}),
        "standby route scope fixture failed");
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyState() == StandbyState::Ready &&
            controller.standbyCandidate() != nullptr &&
            controller.standbyCandidate()->id == "mixed",
        "mixed-only capability was blocked by active self-pair or primary protocol pin");
    const auto generation = controller.activeGeneration();
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expect(controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "mixed" &&
            controller.activeGeneration() == generation + 1U,
        "mixed reserve promotion failed or did not advance active generation");
}

void standbyPoolSkipsUnsupportedAndCoolingCandidates()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    agent.candidateStandbySupport = [](const Candidate& candidate) {
        return devour::failover::StandbySupportStatus{
            .supported = candidate.protocol != "openvpn",
            .reason = candidate.protocol != "openvpn"
                ? StandbyUnavailableReason::None : StandbyUnavailableReason::AgentUnsupported,
        };
    };
    agent.inner.scriptStandbyPrepareFailures("same", {"unavailable"});
    FailoverController controller({
        {.id = "primary", .entryCode = "entry-a", .protocol = "amneziawg",
         .priority = 600, .faultDomain = "domain-a"},
        {.id = "unsupported", .entryCode = "entry-b", .protocol = "openvpn",
         .priority = 700, .faultDomain = "domain-b"},
        {.id = "mixed", .entryCode = "entry-c", .protocol = "hysteria2",
         .priority = 800, .faultDomain = "domain-c"},
        {.id = "same", .entryCode = "entry-d", .protocol = "amneziawg",
         .priority = 900, .faultDomain = "domain-d"},
    }, fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyUnavailableReason() == StandbyUnavailableReason::PrepareFailed,
        "failed same-protocol reserve fixture did not enter cooldown");
    clock.advance(31s);
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyState() == StandbyState::Ready &&
            controller.standbyCandidate() != nullptr &&
            controller.standbyCandidate()->id == "mixed",
        "mixed fallback did not skip unsupported and cooling-down candidates");
}

void silentServiceNeverRetiresHealthyReserve()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    const auto reserve = controller.standbyTunnelHandle();
    expect(reserve && controller.standbyState() == StandbyState::Ready,
        "silent service fixture did not hold a ready reserve");
    const auto events = agent.inner.events();
    // The busy service answers no capability question for five minutes.
    agent.capabilityResult = [] {
        return devour::failover::TunnelAgentCapabilities{.unanswered = true};
    };
    agent.candidateStandbySupport = [](const Candidate&) {
        return devour::failover::StandbySupportStatus{
            .supported = false, .reason = StandbyUnavailableReason::AgentUnanswered, .unanswered = true};
    };
    for (int poll = 0; poll < 10; ++poll) {
        clock.advance(31s);
        controller.onHealthSample(HealthSnapshot::online());
    }
    expect(controller.standbyTunnelHandle() == reserve &&
            controller.standbyState() == StandbyState::Ready &&
            controller.standbyUnavailableReason() == StandbyUnavailableReason::None &&
            agent.inner.events() == events && agent.inner.liveTunnelCount() == 2U,
        "an unanswered capability question retired or replaced a healthy reserve");
    // A real answer still decides.
    agent.capabilityResult = [] {
        return devour::failover::TunnelAgentCapabilities{.supportsWarmStandby = false};
    };
    controller.onHealthSample(HealthSnapshot::online());
    expect(!controller.standbyTunnelHandle() && controller.standbyState() == StandbyState::Unsupported &&
            agent.inner.liveTunnelCount() == 1U,
        "a confirmed unsupported answer kept the reserve");
}

void reservePreparedWhileServiceGoesSilentIsKept()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    // Support was confirmed for the choice; the recheck after the prepare gets
    // no answer. This dropped the reserve 0.7 s after it had been created.
    bool silent = false;
    agent.capabilityResult = [&] {
        return silent ? devour::failover::TunnelAgentCapabilities{.unanswered = true}
                      : agent.inner.capabilities();
    };
    agent.candidateStandbySupport = [&](const Candidate&) {
        return devour::failover::StandbySupportStatus{.supported = !silent,
            .reason = silent ? StandbyUnavailableReason::AgentUnanswered : StandbyUnavailableReason::None,
            .unanswered = silent};
    };
    agent.afterStandbyPrepare = [&] { silent = true; };
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(silent && controller.standbyTunnelHandle() && controller.standbyState() == StandbyState::Ready &&
            agent.inner.liveTunnelCount() == 2U,
        "a reserve prepared by a service that then went silent was dropped");
}

void silenceNeverOverridesARefusedReserveCandidate()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    bool silent = false;
    agent.capabilityResult = [&] {
        auto known = agent.inner.capabilities();
        known.unanswered = silent;
        return known;
    };
    // The application or routing rules refuse this reserve for certain.
    agent.candidateStandbySupport = [&](const Candidate&) {
        return devour::failover::StandbySupportStatus{.supported = !silent,
            .reason = silent ? StandbyUnavailableReason::AgentUnsupported : StandbyUnavailableReason::None};
    };
    agent.afterStandbyPrepare = [&] { silent = true; };
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(silent && controller.standbyState() != StandbyState::Ready && agent.inner.liveTunnelCount() == 1U,
        "a silent service kept a reserve that the rules refuse");
}

void missingReserveIsAskedForAgainAfterSilence()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    bool silent = true;
    agent.capabilityResult = [&] {
        return silent ? devour::failover::TunnelAgentCapabilities{.unanswered = true}
                      : agent.inner.capabilities();
    };
    HealthSnapshot unknown;
    unknown.telemetryAvailable = false;
    unknown.peerStatisticsAvailable = false;
    unknown.errorCode = "service_unavailable";
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(!controller.standbyTunnelHandle() && controller.standbyState() == StandbyState::Unavailable &&
            controller.standbyUnavailableReason() == StandbyUnavailableReason::AgentUnanswered,
        "a silent service was reported as unable to hold a reserve");
    // The primary's own health stays unknown while the service recovers.
    silent = false;
    clock.advance(5s);
    controller.onHealthSample(unknown);
    controller.onHealthSample(unknown);
    expect(controller.standbyTunnelHandle().has_value(),
        "the reserve waited for a health answer after the service had answered");
}

void prepareTimerNeedsAnAnswerBeforeDroppingReserve()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    HealthSnapshot unknown;
    unknown.telemetryAvailable = false;
    unknown.peerStatisticsAvailable = false;
    unknown.errorCode = "service_unavailable";
    std::optional<HealthSnapshot> reserveHealth = HealthSnapshot::softFailure();
    agent.standbyHealthResult = [&] { return reserveHealth; };
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    const auto reserve = controller.standbyTunnelHandle();
    expect(reserve && controller.standbyState() == StandbyState::Preparing,
        "prepare timer fixture did not hold a preparing reserve");
    reserveHealth = unknown;
    clock.advance(31s);
    controller.onHealthSample(HealthSnapshot::online());
    clock.advance(31s);
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyTunnelHandle() == reserve && controller.standbyState() == StandbyState::Preparing,
        "the prepare timer dropped a reserve nobody had reported on");
    reserveHealth.reset();
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyTunnelHandle() == reserve && controller.standbyState() == StandbyState::Ready,
        "the first answer after the silence did not make the reserve ready");
}

void prepareTimerStillDropsReserveReportedNotReady()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    agent.standbyHealthResult = [] { return std::optional{HealthSnapshot::softFailure()}; };
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyTunnelHandle() && controller.standbyState() == StandbyState::Preparing,
        "not-ready reserve fixture did not start preparing");
    clock.advance(31s);
    controller.onHealthSample(HealthSnapshot::online());
    expect(!controller.standbyTunnelHandle() && controller.standbyState() == StandbyState::Unavailable &&
            controller.standbyUnavailableReason() == StandbyUnavailableReason::PrepareFailed &&
            controller.standbyErrorCode() == "standby_prepare_timeout" &&
            agent.inner.liveTunnelCount() == 1U,
        "a reserve reported not ready for 31 seconds survived the prepare timer");
}

void standbyPoolRequiresDifferentEntryAndFaultDomain()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    auto plan = standbyCandidates();
    plan[1].protocol = "wg_adaptive";
    plan[1].faultDomain = plan.front().faultDomain;
    plan[2].entryCode = plan.front().entryCode;

    FailoverController controller(plan, fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.standbyState() == StandbyState::Unavailable,
        "standby became available inside the same fault domain or entry");
    expect(
        controller.standbyUnavailableReason() ==
            StandbyUnavailableReason::NoDifferentFaultDomain ||
            controller.standbyUnavailableReason() ==
                StandbyUnavailableReason::NoDifferentEntry,
        "standby reported the wrong diversity failure");
    expect(
        agent.liveTunnelCount() == 1U,
        "diversity failure still prepared a standby tunnel");
}

void emptyStandbyEligibilityIsAcceptedAsUnavailable()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    expect(
        controller.setStandbyEligibleCandidateIds({}),
        "empty standby eligibility was rejected");
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.standbyEligibleCandidateCount() == 0U,
        "empty standby eligibility reported candidates");
    expect(
        controller.standbyState() == StandbyState::Unavailable &&
            controller.standbyUnavailableReason() ==
                StandbyUnavailableReason::NoEligibleCandidate,
        "empty standby eligibility did not surface unavailable reserve");
}

void liveStandbyEligibilityUpdateDropsReserve()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyTunnelHandle().has_value(),
           "initial standby was not prepared");

    expect(
        controller.setStandbyEligibleCandidateIds(
            {"candidate-primary"}),
        "live standby eligibility update was rejected");

    expect(
        controller.standbyState() == StandbyState::Unavailable &&
            controller.standbyUnavailableReason() ==
                StandbyUnavailableReason::NoDifferentEntry,
        "live standby eligibility did not rebuild to unavailable");
    expect(
        agent.liveTunnelCount() == 1U,
        "ineligible standby was not dropped");
}

void standbyReadinessIgnoresPayloadRx()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.scriptHealth(
        "candidate-standby",
        authenticatedWithoutRx());
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    expect(
        controller.standbyState() == StandbyState::Ready,
        "reserve required payload rx instead of engine/auth readiness");
}

void standbyPrepareFailurePreservesActive()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.scriptStandbyPrepareFailures(
        "candidate-standby",
        {"handshake_timeout"});
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "standby prepare failure changed the active candidate");
    expect(
        controller.standbyState() == StandbyState::Unavailable &&
            controller.standbyUnavailableReason() ==
                StandbyUnavailableReason::PrepareFailed,
        "standby prepare failure was not reported");
    expect(
        agent.liveTunnelCount() == 1U,
        "standby prepare failure leaked a reserve tunnel");
}

void standbyPrepareFailureRetriesAnotherEntryAfterBackoff()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan.push_back({
        .id = "candidate-other-reserve", .entryCode = "omsk",
        .protocol = "wg_adaptive", .priority = 950,
        .faultDomain = "omsk/rack-a",
    });
    agent.inner.scriptStandbyPrepareFailures("candidate-standby", {"network_guard_failure"});
    agent.inner.scriptHealth("candidate-other-reserve", HealthSnapshot::softFailure());
    FailoverController controller(plan, fastPolicy(), agent, clock);
    std::size_t preparingNotifications = 0U;
    controller.setStateObserver([&] {
        if (controller.standbyState() == StandbyState::Preparing) {
            ++preparingNotifications;
            expect(controller.state() == ConnectionState::Online &&
                    controller.standbyCandidate() != nullptr,
                "reserve Preparing notification lost the live active path or candidate");
        }
    });
    agent.afterStandbyPrepare = [&] {
        expect(controller.standbyState() == StandbyState::Preparing,
            "blocking reserve preparation was still presented as Unavailable");
    };
    connectAndObserveOnline(controller);
    expect(controller.standbyState() == StandbyState::Unavailable &&
            controller.standbyUnavailableReason() == StandbyUnavailableReason::PrepareFailed,
        "reserve prepare failure did not show Unavailable");
    const auto operations = engineOperationCount(agent.inner.events());
    clock.advance(29s);
    controller.pollHealth();
    expect(engineOperationCount(agent.inner.events()) == operations,
        "reserve prepare retry bypassed thirty-second backoff");
    clock.advance(1s);
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Preparing &&
            controller.standbyCandidate() &&
            controller.standbyCandidate()->id == "candidate-other-reserve" &&
            preparingNotifications == 2U,
        "reserve prepare retry did not select another entry or publish Preparing");
    agent.inner.scriptHealth("candidate-other-reserve", HealthSnapshot::online());
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Ready &&
            agent.inner.liveTunnelCount() == 2U &&
            controller.activeCandidate()->id == "candidate-primary",
        "retried reserve did not reach Ready beside its unchanged active path");
    expectGuardNeverReleased(agent.inner);
}

void supersededStandbyRebuildsWithoutFailureBackoff()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    expect(controller.standbyState() == StandbyState::Ready, "reserve fixture is not Ready");
    const auto primary = agent.activeTunnel();
    const auto retiredReserve = controller.standbyTunnelHandle();

    // The agent has staged a new manifest before the GUI applies its refresh.
    auto superseded = HealthSnapshot::hardFailureSample();
    superseded.errorCode = "standby_profile_superseded";
    agent.scriptHealth("candidate-standby", superseded);
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Preparing &&
        controller.standbyUnavailableReason() == StandbyUnavailableReason::None &&
        agent.liveTunnelCount() == 1U,
        "planned reserve retirement surfaced as a failed reserve");

    // The replacement owns a healthy instance of the same candidate.
    agent.scriptHealth("candidate-standby", HealthSnapshot::online());
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Ready && agent.liveTunnelCount() == 2U &&
        agent.activeTunnel() == primary && controller.standbyTunnelHandle() != retiredReserve,
        "planned reserve retirement spent failure backoff or disturbed the primary");
}

void standbyPrepareFailureRetriesOnlyEntryAfterCooldown()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.scriptStandbyPrepareFailures("candidate-standby", {"network_guard_failure"});
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto operations = engineOperationCount(agent.events());
    clock.advance(30s);
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Unavailable &&
            engineOperationCount(agent.events()) == operations,
        "reserve retry bypassed the sole candidate's cooldown");
    clock.advance(269s);
    controller.pollHealth();
    expect(engineOperationCount(agent.events()) == operations,
        "sole reserve candidate retried before its cooldown expired");
    clock.advance(1s);
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Ready &&
            controller.standbyCandidate() &&
            controller.standbyCandidate()->id == "candidate-standby",
        "sole reserve candidate stayed Unavailable after cooldown expired");
    expectGuardNeverReleased(agent);
}

void standbyCooldownExpiresDuringUnknownPrimaryTelemetry()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.scriptStandbyPrepareFailures("candidate-standby", {"network_guard_failure"});
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto operations = engineOperationCount(agent.events());
    const HealthSnapshot unknown{.telemetryAvailable = false};
    clock.advance(299s);
    agent.scriptHealth("candidate-primary", unknown);
    controller.pollHealth();
    expect(engineOperationCount(agent.events()) == operations,
        "unknown primary telemetry bypassed standby cooldown");
    clock.advance(1s);
    agent.scriptHealth("candidate-primary", unknown);
    controller.pollHealth();
    expect(controller.state() == ConnectionState::Online &&
            controller.standbyState() == StandbyState::Ready &&
            agent.liveTunnelCount() == 2U,
        "expired reserve cooldown was stranded by unknown primary telemetry");
    expectGuardNeverReleased(agent);
}

void standbyPrepareRetryPrefersAnotherEntryBeforeSameEntryProtocol()
{
    for (const bool hasOtherEntry : {true, false}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        agent.candidateStandbySupport = [](const Candidate&) {
            return devour::failover::StandbySupportStatus{
                .supported = true, .reason = StandbyUnavailableReason::None,
            };
        };
        std::vector<Candidate> plan{
            {.id = "primary", .entryCode = "entry-a", .protocol = "wg_adaptive",
             .priority = 700, .faultDomain = "domain-a"},
            {.id = "failed-reserve", .entryCode = "entry-b", .protocol = "wg_adaptive",
             .priority = 800, .faultDomain = "domain-b"},
            {.id = "same-entry-protocol", .entryCode = "entry-b", .protocol = "wg_adaptive",
             .priority = 900, .faultDomain = "domain-b"},
        };
        if (hasOtherEntry) {
            plan.push_back({
                .id = "other-entry-protocol", .entryCode = "entry-c", .protocol = "amneziawg",
                .priority = 950, .faultDomain = "domain-c",
            });
        }
        agent.inner.scriptStandbyPrepareFailures("failed-reserve", {"network_guard_failure"});
        FailoverController controller(plan, fastPolicy(), agent, clock);
        connectAndObserveOnline(controller);
        clock.advance(30s);
        controller.pollHealth();
        expect(controller.standbyState() == StandbyState::Ready &&
                controller.standbyCandidate() &&
                controller.standbyCandidate()->id == (hasOtherEntry
                    ? "other-entry-protocol" : "same-entry-protocol"),
            "reserve retry ignored another eligible entry or refused its sole-entry fallback");
        expectGuardNeverReleased(agent.inner);
    }
}

void failedReserveCleanupRetriesBeforePreparingAnotherEntry()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    auto plan = standbyCandidates();
    plan.push_back({
        .id = "candidate-other-reserve", .entryCode = "omsk",
        .protocol = "wg_adaptive", .priority = 950,
        .faultDomain = "omsk/rack-a",
    });
    agent.scriptHealth("candidate-standby", HealthSnapshot::hardFailureSample());
    agent.scriptDropStandbyFailures({"busy", "busy"});
    FailoverController controller(plan, fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto active = agent.activeTunnel();
    const auto reserve = controller.standbyTunnelHandle();
    expect(controller.standbyState() == StandbyState::Unavailable && reserve &&
            agent.liveTunnelCount() == 2U,
        "failed asynchronous prepare cleanup lost its owned handle");
    const auto firstFailureEvents = agent.events().size();
    clock.advance(29s);
    controller.pollHealth();
    expect(agent.events().size() == firstFailureEvents,
        "reserve cleanup retried before backoff elapsed");
    clock.advance(1s);
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Unavailable &&
            controller.standbyTunnelHandle() == reserve &&
            agent.events().size() == firstFailureEvents + 1U &&
            agent.events().back() == "drop-standby-failed:candidate-standby:busy",
        "reserve cleanup debt was permanent, forgotten or permitted a new prepare");
    clock.advance(29s);
    controller.pollHealth();
    expect(agent.events().size() == firstFailureEvents + 1U,
        "repeated failed reserve cleanup did not renew bounded backoff");
    clock.advance(1s);
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Ready &&
            controller.standbyCandidate() &&
            controller.standbyCandidate()->id == "candidate-other-reserve" &&
            agent.activeTunnel() == active && agent.liveTunnelCount() == 2U,
        "confirmed cleanup did not replenish reserve on another eligible entry");
    expect(eventIndex(agent.events(), "drop-standby:candidate-standby") <
            eventIndex(agent.events(), "prepare-standby:candidate-other-reserve"),
        "replacement reserve was prepared before confirmed old-reserve cleanup");
    expectGuardNeverReleased(agent);
}

void diagnosticOutageReserveCleanupHonorsRetryBackoff()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan.push_back({
        .id = "candidate-other-reserve", .entryCode = "omsk",
        .protocol = "wg_adaptive", .priority = 950,
        .faultDomain = "omsk/rack-a",
    });
    FailoverController controller(plan, fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto active = agent.activeTunnel();
    const auto reserve = controller.standbyTunnelHandle();
    const auto generation = controller.activeGeneration();
    const auto outage = legacyEgressFailure();
    auto dead = HealthSnapshot::hardFailureSample();
    dead.errorCode = "engine_exited";
    agent.inner.scriptHealth("candidate-standby", dead);
    agent.inner.scriptDropStandbyFailures({"busy", "busy"});
    controller.onHealthSample(outage);
    expect(controller.standbyState() == StandbyState::Unavailable && reserve &&
            controller.standbyTunnelHandle() == reserve && agent.inner.liveTunnelCount() == 2U,
        "diagnostic cleanup failure lost ownership of its reserve");
    auto eventCount = agent.inner.events().size();
    expect(agent.inner.events().back() == "drop-standby-failed:candidate-standby:busy",
        "diagnostic cleanup fixture did not attempt its first drop");
    const auto healthReads = agent.healthReads;
    // Later native health cannot revive a reserve whose drop is unconfirmed.
    auto recovered = HealthSnapshot::online();
    recovered.probeFresh = true;
    agent.inner.scriptHealth("candidate-standby", recovered);
    // Egress-mode replenishment requires fresh independent reserve proof
    // before it can become Ready, even after cleanup is confirmed.
    agent.inner.scriptHealth("candidate-other-reserve", recovered);
    for (int attempt = 0; attempt < 2; ++attempt) {
        for (int second = 1; second < 30; ++second) {
            clock.advance(1s);
            controller.onHealthSample(outage);
            expect(controller.state() == ConnectionState::Online &&
                    !controller.lastHealthSample().telemetryAvailable &&
                    controller.standbyTunnelHandle() == reserve &&
                    agent.activeTunnel() == active && agent.inner.events().size() == eventCount &&
                    agent.healthReads == healthReads && controller.switchSequence() == 0U,
                "one-second Unknown egress samples bypassed cleanup backoff or revived the reserve");
        }
        clock.advance(1s);
        controller.onHealthSample(outage);
        if (attempt == 0) {
            expect(agent.inner.events().size() == eventCount + 1U &&
                    agent.inner.events().back() == "drop-standby-failed:candidate-standby:busy" &&
                    controller.standbyTunnelHandle() == reserve &&
                    agent.healthReads == healthReads,
                "diagnostic cleanup did not retry exactly at the deadline and renew its backoff");
            eventCount = agent.inner.events().size();
        }
    }
    expect(controller.standbyState() == StandbyState::Ready &&
            controller.standbyCandidate() &&
            controller.standbyCandidate()->id == "candidate-other-reserve" &&
            controller.standbyTunnelHandle() != reserve && agent.inner.liveTunnelCount() == 2U &&
            agent.activeTunnel() == active && controller.activeGeneration() == generation &&
            controller.switchSequence() == 0U && !agent.genericPrepareWithActive,
        "confirmed diagnostic cleanup did not replenish the reserve without changing the active path");
    expect(eventIndex(agent.inner.events(), "drop-standby:candidate-standby") <
            eventIndex(agent.inner.events(), "prepare-standby:candidate-other-reserve"),
        "diagnostic reserve replacement started before old-reserve cleanup was confirmed");
    agent.inner.scriptHealth("candidate-other-reserve", outage);
    const auto events = agent.inner.events();
    clock.advance(1s);
    controller.onHealthSample(outage);
    expect(agent.inner.events() == events && controller.standbyState() == StandbyState::Ready &&
            agent.activeTunnel() == active,
        "Unknown reserve proof churned the replenished reserve");
    agent.inner.scriptHealth("candidate-other-reserve", recovered);
    controller.onHealthSample(outage);
    expect(controller.state() == ConnectionState::Online && controller.activeCandidate() &&
            controller.activeCandidate()->id == "candidate-other-reserve" &&
            controller.switchSequence() == 1U,
        "reserve pool could not continue with fresh independent proof after confirmed cleanup");
    expectGuardNeverReleased(agent.inner);
}

void lostReserveReplyRetainsOriginalCandidateAndReconcilesBeforeCooldown()
{
    // Cover an unknown original reply, reconciliation while another candidate
    // was requested, and an already confirmed reconciliation of that reserve.
    for (const int resultKind : {0, 1, 2}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        auto plan = standbyCandidates();
        plan.push_back({
            .id = "candidate-other-reserve", .entryCode = "omsk",
            .protocol = "wg_adaptive", .priority = 950,
            .faultDomain = "omsk/rack-a",
        });
        const auto original = resultKind == 0 ? plan[2] : plan.back();
        std::size_t prepareRequests = 0U;
        agent.standbyPrepareResult = [&](const Candidate& requested) {
            ++prepareRequests;
            expect(requested.id == "candidate-standby",
                "lost-reply fixture did not request its preferred reserve");
            const auto owned = agent.inner.prepareStandby(original);
            expect(owned.prepared(), "lost-reply fixture did not create the service-owned reserve");
            return resultKind == 2
                ? devour::failover::TunnelPrepareResult::success(owned.handle, original.id)
                : devour::failover::TunnelPrepareResult::pending(
                    owned.handle, original.id, "unavailable");
        };
        auto unknown = HealthSnapshot::softFailure();
        unknown.telemetryAvailable = false;
        unknown.peerStatisticsAvailable = false;
        agent.inner.scriptHealth(original.id, unknown);
        FailoverController controller(plan, fastPolicy(), agent, clock);
        connectAndObserveOnline(controller);
        const auto active = agent.activeTunnel();
        const auto reserve = controller.standbyTunnelHandle();
        expect(controller.standbyState() == StandbyState::Preparing && reserve &&
                controller.standbyCandidate() && controller.standbyCandidate()->id == original.id &&
                prepareRequests == 1U && agent.inner.liveTunnelCount() == 2U,
            "ambiguous reserve reply forgot its owned handle or bound it to the requested candidate");
        const auto events = agent.inner.events();
        clock.advance(resultKind == 2 ? 1s : 31s);
        controller.pollHealth();
        expect(controller.standbyState() == StandbyState::Preparing &&
                controller.standbyTunnelHandle() == reserve &&
                controller.standbyUnavailableReason() == StandbyUnavailableReason::None &&
                prepareRequests == 1U && agent.inner.events() == events && agent.activeTunnel() == active,
            "Unknown reserve confirmation timed out, cooled candidates, or started another prepare");
        agent.inner.scriptHealth(original.id, HealthSnapshot::online());
        clock.advance(1s);
        controller.pollHealth();
        expect(controller.standbyState() == StandbyState::Ready &&
                controller.standbyTunnelHandle() == reserve && prepareRequests == 1U &&
                controller.standbyCandidate() && controller.standbyCandidate()->id == original.id,
            "reconciled reserve remained stranded behind cooldown or standby_already_active");
        // Follow-up reserve preparation after promotion uses the usual fake.
        agent.standbyPrepareResult = {};
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expect(controller.state() == ConnectionState::Online && controller.activeCandidate() &&
                controller.activeCandidate()->id == original.id && agent.activeTunnel() == reserve &&
                !agent.genericPrepareWithActive,
            "reconciled reserve could not provide hot promotion before candidate cooldown");
        expectGuardNeverReleased(agent.inner);
    }
}

void reconciledReserveCannotEscapeCurrentStandbyEligibility()
{
    for (const bool pending : {true, false}) {
        // Removed allowlist entry, same entry, same/empty fault domain,
        // active candidate identity and unsupported pair are all ineligible.
        for (const int exclusion : {0, 1, 2, 3, 4, 5}) {
            FakeClock clock;
            DedicatedStandbyAgent agent;
            auto plan = standbyCandidates();
            plan.push_back({
                .id = "candidate-other-reserve", .entryCode = "omsk",
                .protocol = "wg_adaptive", .priority = 950,
                .faultDomain = "omsk/rack-a",
            });
            if (exclusion == 1) plan[2].entryCode = plan.front().entryCode;
            if (exclusion == 2) plan[2].faultDomain = plan.front().faultDomain;
            if (exclusion == 3) plan[2].faultDomain.clear();
            const auto original = exclusion == 4 ? plan.front() : plan[2];
            if (exclusion == 5) {
                agent.candidateStandbySupport = [&](const Candidate& candidate) {
                    return devour::failover::StandbySupportStatus{
                        .supported = candidate.id != original.id,
                        .reason = candidate.id != original.id
                            ? StandbyUnavailableReason::None
                            : StandbyUnavailableReason::AgentUnsupported,
                    };
                };
            }
            std::size_t prepareRequests = 0U;
            agent.standbyPrepareResult = [&](const Candidate& requested) {
                ++prepareRequests;
                expect(requested.id == "candidate-other-reserve",
                    "reconciled eligibility fixture requested an excluded reserve");
                const auto owned = agent.inner.prepareStandby(original);
                expect(owned.prepared(), "reconciled eligibility fixture did not own its reserve");
                return pending
                    ? devour::failover::TunnelPrepareResult::pending(
                        owned.handle, original.id, "unavailable")
                    : devour::failover::TunnelPrepareResult::success(owned.handle, original.id);
            };
            agent.inner.scriptDropStandbyFailures({"busy", "busy"});
            auto proof = HealthSnapshot::online();
            proof.probeFresh = true;
            agent.inner.scriptHealth(original.id, proof);
            agent.inner.scriptHealth("candidate-other-reserve", proof);
            FailoverController controller(plan, fastPolicy(), agent, clock);
            std::unordered_set<std::string> allowed{"candidate-other-reserve"};
            if (exclusion != 0) allowed.insert(original.id);
            expect(controller.setStandbyEligibleCandidateIds(std::move(allowed)),
                "reconciled eligibility fixture did not install its current route scope");
            connectAndObserveOnline(controller);
            const auto active = agent.activeTunnel();
            const auto reserve = controller.standbyTunnelHandle();
            const auto generation = controller.activeGeneration();
            expect(controller.state() == ConnectionState::Online && reserve &&
                    controller.standbyState() == StandbyState::Unavailable &&
                    controller.standbyUnavailableReason() == StandbyUnavailableReason::NoEligibleCandidate &&
                    controller.standbyErrorCode() == "standby_selection_mismatch" &&
                    prepareRequests == 1U && agent.inner.liveTunnelCount() == 2U,
                "reconciliation adopted an excluded reserve instead of retaining cleanup ownership");
            const auto firstEvents = agent.inner.events().size();
            expect(agent.inner.events().back() == "drop-standby-failed:" + original.id + ":busy",
                "excluded reconciled reserve did not receive an exact owned drop");
            // All later preparation is normal, after cleanup is confirmed.
            agent.standbyPrepareResult = {};
            for (int retry = 0; retry < 2; ++retry) {
                const auto eventsBeforeDeadline = agent.inner.events().size();
                for (int second = 1; second < 30; ++second) {
                    clock.advance(1s);
                    controller.onHealthSample(legacyEgressFailure());
                    expect(controller.standbyState() != StandbyState::Ready &&
                            controller.standbyTunnelHandle() == reserve &&
                            agent.inner.events().size() == eventsBeforeDeadline &&
                            agent.activeTunnel() == active && controller.activeGeneration() == generation &&
                            controller.switchSequence() == 0U,
                        "excluded reconciled reserve regained Ready, promoted, or bypassed cleanup backoff");
                }
                clock.advance(1s);
                controller.onHealthSample(legacyEgressFailure());
                if (retry == 0) {
                    expect(agent.inner.events().size() == firstEvents + 1U &&
                            agent.inner.events().back() == "drop-standby-failed:" + original.id + ":busy" &&
                            controller.standbyTunnelHandle() == reserve,
                        "excluded reconciled reserve did not retry exact cleanup at its deadline");
                }
            }
            expect(controller.standbyState() == StandbyState::Ready &&
                    controller.standbyCandidate() &&
                    controller.standbyCandidate()->id == "candidate-other-reserve" &&
                    controller.standbyTunnelHandle() != reserve && agent.activeTunnel() == active &&
                    controller.switchSequence() == 0U && prepareRequests == 1U,
                "confirmed cleanup of excluded reconciliation did not permit the eligible replacement");
            expect(eventIndex(agent.inner.events(), "drop-standby:" + original.id) <
                    eventIndex(agent.inner.events(), "prepare-standby:candidate-other-reserve"),
                "eligible replacement preceded exact cleanup of the excluded reserve");
            expectGuardNeverReleased(agent.inner);
        }
    }
}

void stopBeforeReservePreparePreventsBackgroundRetry()
{
    for (const int stopStage : {0, 1, 2}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        if (stopStage == 1) {
            agent.inner.scriptStandbyPrepareFailures("candidate-standby", {"network_guard_failure"});
        }
        FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
        bool stop = false;
        controller.setCancelProbe([&] { return stop; });
        controller.setStateObserver([&] {
            if (stopStage == 0 && controller.standbyState() == StandbyState::Preparing) stop = true;
        });
        agent.afterStandbyPrepare = [&] {
            if (stopStage != 0) stop = true;
        };
        controller.connect();
        controller.pollHealth();
        // The app dispatches the queued explicit Stop after the native call unwinds.
        controller.disconnect();
        expectState(controller, ConnectionState::Disconnected);
        expect(controller.standbyState() == StandbyState::Unavailable &&
                agent.inner.liveTunnelCount() == 0U && !agent.isKillSwitchEnabled() &&
                !controller.automaticRecoveryPending(),
            "Stop during reserve Preparing retained a path or automatic recovery");
        const auto events = agent.inner.events();
        clock.advance(10min);
        controller.pollHealth();
        expect(agent.inner.events() == events,
            "Stop during reserve Preparing allowed background reserve retry");
    }
}

void reservePreparingObserverDisconnectCannotRestartReserve()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.setStateObserver([&] {
        if (controller.standbyState() == StandbyState::Preparing) controller.disconnect();
    });
    controller.connect();
    controller.pollHealth();
    expectState(controller, ConnectionState::Disconnected);
    expect(controller.standbyState() == StandbyState::Unavailable &&
            !controller.standbyCandidate() && agent.liveTunnelCount() == 0U &&
            !agent.isKillSwitchEnabled() && !controller.automaticRecoveryPending(),
        "direct disconnect in reserve observer resumed stale preparation");
    expect(std::ranges::none_of(agent.events(), [](const std::string& event) {
            return event.starts_with("prepare-standby");
        }),
        "stale reserve prepare started after observer disconnected the active path");
    const auto events = agent.events();
    clock.advance(10min);
    controller.pollHealth();
    expect(agent.events() == events,
        "observer disconnect permitted a later automatic reserve retry");
}

void hardFailurePromotesReadyStandbyWithoutDwell()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverPolicy policy = fastPolicy();
    policy.minimumDwell = 60s;
    FailoverController controller(
        standbyCandidates(), policy, agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    const std::uint64_t generation = controller.activeGeneration();

    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-standby",
        "hard failure did not promote ready standby");
    expect(
        controller.activeGeneration() == generation + 1U,
        "standby promotion did not start a new active generation");
    expect(
        controller.lastHealthSample().rxBytes == 0U &&
            controller.lastHealthSample().txBytes == 0U,
        "promotion kept stale active health counters");
}

void ownerStopDuringReadyReserveCheckFencesFailover()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    bool ownerStop = false;
    controller.setServiceOwnerStopProbe([&] { return ownerStop; });
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    const auto reserve = controller.standbyTunnelHandle();
    expect(reserve && controller.standbyState() == StandbyState::Ready, "reserve was not ready");
    const auto events = agent.inner.events();
    agent.afterPathState = [&](auto handle) {
        if (handle == *reserve) ownerStop = true;
    };
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    clock.advance(30s);
    controller.pollHealth();
    controller.onNetworkUnavailable();
    expect(ownerStop && agent.inner.events() == events &&
        controller.state() != ConnectionState::OfflineProtected && !controller.automaticRecoveryPending(),
        "a reserve read returning after owner Stop promoted, disconnected or restarted a tunnel");
}

void refreshedPlanReplenishesAndPromotesWithoutRestartingPrimary()
{
    for (const bool removePrimary : {false, true}) {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        const auto policy = fastPolicy();
        auto plan = standbyCandidates();
        FailoverController controller(plan, policy, agent, clock);
        controller.connect();
        controller.onHealthSample(HealthSnapshot::online());
        const auto active = agent.activeTunnel();
        const auto reserve = controller.standbyTunnelHandle();
        const auto generation = controller.activeGeneration();
        expect(active && reserve && controller.standbyState() == StandbyState::Ready,
            "generation 24 did not establish both roles");

        const auto primary = *controller.activeCandidate();
        auto freshReserve = *controller.standbyCandidate();
        freshReserve.id = "candidate-new-reserve";
        plan.clear();
        if (!removePrimary) plan.push_back(primary);
        plan.push_back(freshReserve);
        controller.refreshConnectedPlan(plan, policy, 25U, std::nullopt, std::nullopt);
        expect(controller.activeCandidate() && controller.activeCandidate()->id == primary.id &&
            agent.activeTunnel() == active && controller.activeGeneration() == generation &&
            controller.standbyCandidate() && controller.standbyCandidate()->id == freshReserve.id &&
            controller.standbyState() == StandbyState::Ready && controller.standbyTunnelHandle() != reserve,
            "refresh did not preserve the primary and replenish the old reserve with the new roster");
        expect(controller.eligibleCandidateCount() == plan.size(),
            "removed primary remained eligible for a new connection");
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expectState(controller, ConnectionState::Online);
        expect(controller.activeCandidate() && controller.activeCandidate()->id == freshReserve.id &&
            controller.activeGeneration() == generation + 1U,
            "generation 25 reserve did not promote after primary failure");
    }
}

void refreshedPlanKeepsTheReserveItStillContains()
{
    enum class Refresh { Unchanged, Excluded, Superseded };
    for (const auto change : {Refresh::Unchanged, Refresh::Excluded, Refresh::Superseded}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        const auto policy = fastPolicy();
        const auto plan = standbyCandidates();
        FailoverController controller(plan, policy, agent, clock);
        controller.connect();
        controller.onHealthSample(HealthSnapshot::online());
        const auto active = agent.activeTunnel();
        const auto reserve = controller.standbyTunnelHandle();
        const auto generation = controller.activeGeneration();
        expect(active && reserve && controller.standbyState() == StandbyState::Ready,
            "refresh fixture did not establish both roles");

        const auto operations = engineOperationCount(agent.inner.events());
        std::optional<std::unordered_set<std::string>> standbyScope;
        if (change == Refresh::Excluded) standbyScope.emplace({plan.front().id});
        if (change == Refresh::Superseded) {
            // The service found another key or server behind the same candidate.
            agent.standbyHealthResult = [&]() -> std::optional<HealthSnapshot> {
                if (controller.standbyTunnelHandle() != reserve) return std::nullopt;
                auto superseded = HealthSnapshot::hardFailureSample();
                superseded.errorCode = "standby_profile_superseded";
                return superseded;
            };
        }
        controller.refreshConnectedPlan(plan, policy, 25U, std::nullopt, std::move(standbyScope));
        if (change == Refresh::Unchanged) {
            expect(controller.standbyState() == StandbyState::Ready && controller.standbyTunnelHandle() == reserve,
                "refresh reported a retained reserve as missing");
        }
        controller.pollHealth();
        controller.pollHealth();
        expect(agent.activeTunnel() == active && controller.activeGeneration() == generation,
            "refresh disturbed the primary");
        if (change == Refresh::Unchanged) {
            expect(controller.standbyTunnelHandle() == reserve && controller.standbyState() == StandbyState::Ready &&
                engineOperationCount(agent.inner.events()) == operations,
                "refresh rebuilt a reserve that the new plan repeats");
            controller.onHealthSample(HealthSnapshot::hardFailureSample());
            expectState(controller, ConnectionState::Online);
            expect(agent.activeTunnel() == reserve && controller.activeGeneration() == generation + 1U,
                "a reserve kept across refresh did not promote");
        } else if (change == Refresh::Excluded) {
            expect(!controller.standbyTunnelHandle() && agent.inner.liveTunnelCount() == 1U,
                "refresh kept a reserve outside the new reserve scope");
        } else {
            expect(controller.standbyState() == StandbyState::Ready && controller.standbyTunnelHandle() &&
                controller.standbyTunnelHandle() != reserve && agent.inner.liveTunnelCount() == 2U,
                "a superseded reserve was not replaced after refresh");
        }
    }
}

void refreshedPlanKeepsThePreferredEntryWaitingForItsReturn()
{
    for (const bool returns : {true, false}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        auto plan = standbyCandidates();
        // The preferred entry differs in protocol from both WireGuard servers, so
        // an ordinary reserve choice would name the third one.
        plan.front().protocol = "amneziawg";
        plan[1].protocol = "wg_adaptive";
        plan[1].priority = 950;
        auto policy = fastPolicy();
        policy.candidateCooldown = 60s;
        policy.preemptToPrimary = true;
        agent.candidateStandbySupport = [](const Candidate&) {
            return devour::failover::StandbySupportStatus{
                .supported = true, .reason = StandbyUnavailableReason::None};
        };
        FailoverController controller(plan, policy, agent, clock);
        connectAndObserveOnline(controller);
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expectState(controller, ConnectionState::Online);
        const auto active = agent.activeTunnel();
        expect(controller.activeCandidate() && controller.activeCandidate()->id != plan.front().id,
            "preferred entry fixture did not hand over");

        // It answers again, but has not proved Internet access yet.
        auto unproven = HealthSnapshot::online();
        unproven.probeFresh = false;
        unproven.egressProbeHealthy = false;
        agent.inner.scriptHealth(plan.front().id, unproven);
        clock.advance(31min);
        controller.pollHealth();
        controller.pollHealth();
        const auto waiting = controller.standbyTunnelHandle();
        expect(waiting && controller.standbyCandidate()->id == plan.front().id && agent.activeTunnel() == active,
            "preferred entry was not staged for its return");

        const auto operations = engineOperationCount(agent.inner.events());
        policy.preemptToPrimary = returns;
        controller.refreshConnectedPlan(plan, policy, 25U, std::nullopt, std::nullopt);
        if (returns) {
            expect(controller.standbyState() == StandbyState::Ready && controller.standbyTunnelHandle() == waiting &&
                    engineOperationCount(agent.inner.events()) == operations,
                "refresh dropped the preferred entry that waited for its proof");
        } else {
            controller.pollHealth();
            controller.pollHealth();
            expect(controller.standbyCandidate() && controller.standbyCandidate()->id == plan[1].id,
                "refresh kept a preferred entry that may no longer return");
        }
    }
}

void restartedServiceDoesNotLeaveTheOldReserveBehind()
{
    for (const bool renewedPrimary : {false, true}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        const auto plan = standbyCandidates();
        FailoverController controller(plan, fastPolicy(), agent, clock);
        connectAndObserveOnline(controller);
        const auto reserve = controller.standbyTunnelHandle();
        const auto generation = controller.activeGeneration();
        expect(reserve && controller.refreshServiceOwnedSession(plan.front().id) &&
                controller.standbyTunnelHandle() == reserve,
            "a reserve that still exists was forgotten");

        // The new service process no longer has it.
        expect(agent.inner.dropStandby(*reserve), "fixture could not lose the reserve");
        if (renewedPrimary) {
            // Its protection generation gives the same primary a new handle.
            agent.inner.destroy(*agent.activeTunnel());
            const auto restored = agent.inner.prepare(plan.front());
            expect(agent.inner.activate(restored.handle), "fixture could not restore the primary");
        }
        expect(controller.refreshServiceOwnedSession(plan.front().id) && !controller.standbyTunnelHandle() &&
                controller.standbyState() == StandbyState::Preparing &&
                (controller.activeGeneration() == generation) != renewedPrimary,
            "the reserve of the previous service was kept");
        controller.pollHealth();
        controller.pollHealth();
        expect(controller.standbyState() == StandbyState::Ready &&
                controller.standbyCandidate()->id == plan.back().id,
            "the lost reserve cost its server a pause");
    }
}

void busyServiceDoesNotFailAPromotedPath()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    const auto plan = standbyCandidates();
    auto policy = fastPolicy();
    policy.candidateCooldown = 60s;
    policy.minimumDwell = 60s;
    FailoverController controller(plan, policy, agent, clock);
    auto proven = onlineTraffic(32'000U, 45'000U);
    proven.handshakeAgeBucket = 2U;
    proven.probeFresh = true;
    proven.probeAgeMilliseconds = 0U;
    auto nativeOnly = proven;
    nativeOnly.probeFresh = false;
    nativeOnly.probeAgeMilliseconds.reset();
    nativeOnly.egressProbeHealthy = false;
    nativeOnly.lastProofError = 12175U;
    agent.inner.scriptHealth(plan.front().id, proven);
    agent.inner.scriptHealth(plan.back().id, nativeOnly);
    connectAndObserveOnline(controller);
    clock.advance(60s);
    auto outage = nativeOnly;
    outage.egressCheckFailed = true;
    agent.inner.scriptHealth(plan.front().id, outage);
    controller.pollHealth();
    clock.advance(9s);
    controller.pollHealth();
    clock.advance(1s);
    controller.pollHealth();
    const auto promoted = agent.activeTunnel();
    expect(controller.switchSequence() == 1U && controller.activeCandidate()->id == plan.back().id &&
            controller.state() == ConnectionState::Connecting,
        "busy service fixture did not promote a path that still owes its proof");

    HealthSnapshot silent;
    silent.telemetryAvailable = false;
    // A silent service, then a reply that belongs to a newer profile.
    for (const bool busy : {true, false}) {
        silent.serviceBusy = busy;
        clock.advance(12s);
        controller.onHealthSample(silent);
        expect(agent.activeTunnel() == promoted && controller.switchSequence() == 1U &&
                controller.state() == ConnectionState::Connecting,
            "a service that has not answered yet failed the promoted path");
    }
    clock.advance(30s);
    controller.onHealthSample(silent);
    expect(agent.activeTunnel() != promoted || controller.state() != ConnectionState::Connecting,
        "a promoted path without any telemetry waits for ever");
}

void refreshedPlanReturnsTheReserveToTheBestServer()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan.push_back({
        .id = "candidate-other-reserve", .entryCode = "omsk",
        .protocol = "wg_adaptive", .priority = 950,
        .faultDomain = "omsk/rack-a",
    });
    agent.inner.scriptStandbyPrepareFailures("candidate-standby", {"network_guard_failure"});
    const auto policy = fastPolicy();
    FailoverController controller(plan, policy, agent, clock);
    connectAndObserveOnline(controller);
    clock.advance(30s);
    controller.pollHealth();
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Ready &&
        controller.standbyCandidate()->id == "candidate-other-reserve", "second reserve server was not used");
    const auto fallback = controller.standbyTunnelHandle();

    controller.refreshConnectedPlan(plan, policy, 2U, std::nullopt, std::nullopt);
    controller.pollHealth();
    expect(controller.standbyTunnelHandle() == fallback, "refresh ignored the cooldown of the failed server");
    clock.advance(300s);
    controller.pollHealth();
    controller.refreshConnectedPlan(plan, policy, 3U, std::nullopt, std::nullopt);
    controller.pollHealth();
    controller.pollHealth();
    expect(controller.standbyState() == StandbyState::Ready &&
        controller.standbyCandidate()->id == "candidate-standby" && agent.inner.liveTunnelCount() == 2U,
        "refresh left the reserve on the second server after the first one recovered");
}

void promotedStandbyUsesNativeReadinessWithoutEgressProof()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    agent.afterPromotion = [&] {
        auto unproven = HealthSnapshot::online();
        unproven.dnsHealthy = false;
        unproven.egressProbeHealthy = false;
        agent.inner.scriptHealth("candidate-standby", unproven);
    };
    auto policy = fastPolicy();
    policy.connectGrace = 5s;
    FailoverController controller(standbyCandidates(), policy, agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Online);
    const auto promoted = agent.activeTunnel();
    const auto generation = controller.activeGeneration();
    expect(controller.activeCandidate() &&
            controller.activeCandidate()->id == "candidate-standby" &&
            controller.automaticSwitchesInWindow() == 1U,
        "native promotion required public proof or lost native switch accounting");
    clock.advance(120s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(agent.activeTunnel() == promoted && controller.activeGeneration() == generation &&
            controller.switchSequence() == 1U && !controller.automaticRecoveryPending(),
        "missing public proof retired a committed natively alive path");

    agent.inner.scriptHealth("candidate-standby", HealthSnapshot::online());
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.automaticSwitchesInWindow() == 1U,
        "public proof recovery counted the same native promotion twice");
}

void promotedPathWithoutPublicProofRetainsNativeAndUnknownEvidence()
{
    for (const auto [connectGrace, missingTelemetry] : {
             std::pair{5s, false}, std::pair{5s, true},
             std::pair{120s, false}, std::pair{120s, true}}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        agent.afterPromotion = [&] {
            auto unproven = HealthSnapshot::online();
            unproven.dnsHealthy = false;
            unproven.egressProbeHealthy = false;
            unproven.telemetryAvailable = !missingTelemetry;
            agent.inner.scriptHealth("candidate-standby", unproven);
            agent.inner.scriptPrepareFailures("candidate-primary", {"unreachable"});
            agent.inner.scriptPrepareFailures("candidate-standby", {"unreachable"});
        };
        auto plan = standbyCandidates();
        plan.erase(plan.begin() + 1);
        auto policy = fastPolicy();
        policy.connectGrace = connectGrace;
        policy.failureThreshold = 1U;
        FailoverController controller(plan, policy, agent, clock);
        controller.connect();
        controller.onHealthSample(HealthSnapshot::online());
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expectState(controller, ConnectionState::Online);
        expect(controller.setStandbyEligibleCandidateIds({}),
            "unable to isolate committed active path from reserve replenishment");
        const auto promoted = agent.activeTunnel();
        const auto generation = controller.activeGeneration();
        for (unsigned sample = 0U; sample != 4U; ++sample) {
            clock.advance(120s);
            controller.pollHealth();
            expectState(controller, ConnectionState::Online);
            expect(agent.activeTunnel() == promoted && controller.activeGeneration() == generation &&
                    controller.switchSequence() == 1U && !controller.automaticRecoveryPending(),
                "a public-proof deadline retired a native or unknown committed path");
        }
        auto dead = HealthSnapshot::hardFailureSample();
        dead.errorCode = "engine_exited";
        agent.inner.scriptHealth("candidate-standby", dead);
        controller.pollHealth();
        expectState(controller, ConnectionState::OfflineProtected);
        expect(agent.isKillSwitchEnabled() && !agent.inner.activeTunnel() &&
                controller.automaticRecoveryPending(),
            "genuine death after promotion did not retain bounded automatic recovery");
        expectGuardNeverReleased(agent.inner);
        controller.disconnect();
        clock.advance(30s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Disconnected);
        expect(!controller.automaticRecoveryPending(),
            "explicit Stop did not cancel native-death recovery");
    }
}
enum class MissingReadyReserve {
    Preparing,
    Backoff,
    Dropped,
};

void genericFallbackWithoutReadyReserve(
    const MissingReadyReserve scenario)
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan.erase(plan.begin() + 1);
    if (scenario == MissingReadyReserve::Preparing) {
        agent.inner.scriptHealth(
            "candidate-standby", HealthSnapshot::softFailure());
    } else if (scenario == MissingReadyReserve::Backoff) {
        agent.inner.scriptStandbyPrepareFailures(
            "candidate-standby", {"prepare_failed"});
    }
    FailoverController controller(plan, fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());

    if (scenario == MissingReadyReserve::Dropped) {
        agent.inner.scriptHealth(
            "candidate-standby", HealthSnapshot::hardFailureSample());
        controller.onHealthSample(HealthSnapshot::online());
        expect(
            eventIndex(agent.inner.events(),
                       "drop-standby:candidate-standby") <
                agent.inner.events().size(),
            "unhealthy reserve was not dropped");
    }
    expect(
        controller.standbyState() ==
            (scenario == MissingReadyReserve::Preparing
                 ? StandbyState::Preparing
                 : StandbyState::Unavailable),
        "test did not enter the required no-ready-reserve state");
    agent.inner.scriptHealth("candidate-standby", HealthSnapshot::online());

    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Connecting);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-standby",
        "generic failover did not connect the eligible WG candidate");
    expect(
        !agent.genericPrepareWithActive,
        "generic prepare was attempted before old-active teardown");
    expect(
        eventIndex(agent.inner.events(), "destroy:candidate-primary") <
            eventIndex(agent.inner.events(), "prepare:candidate-standby"),
        "dedicated standby backend used generic make-before-break");
    if (scenario == MissingReadyReserve::Preparing) {
        expect(
            eventIndex(agent.inner.events(),
                       "drop-standby:candidate-standby") <
                eventIndex(agent.inner.events(), "prepare:candidate-standby"),
            "preparing reserve was not removed before cold replacement");
    }
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(agent.inner.isKillSwitchEnabled(),
           "generic failover released protection during replacement");
}

void preparingReserveUsesGenericBreakBeforeMakeFallback()
{
    genericFallbackWithoutReadyReserve(MissingReadyReserve::Preparing);
}

void reserveBackoffUsesGenericBreakBeforeMakeFallback()
{
    genericFallbackWithoutReadyReserve(MissingReadyReserve::Backoff);
}

void droppedReserveUsesGenericBreakBeforeMakeFallback()
{
    genericFallbackWithoutReadyReserve(MissingReadyReserve::Dropped);
}

void disabledWarmStandbyHoldsPrimaryThenUsesProtectedColdFailover()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    unsigned standbyPrepareCalls = 0U;
    agent.afterStandbyPrepare = [&] { ++standbyPrepareCalls; };
    agent.capabilityResult = [] {
        return devour::failover::TunnelAgentCapabilities{.supportsWarmStandby = false,
            .maximumConcurrentTunnels = 1U, .supportsMakeBeforeBreak = false};
    };
    auto plan = standbyCandidates();
    plan.erase(plan.begin() + 1);
    FailoverController controller(plan, fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(onlineTraffic(100U, 100U));
    for (std::uint64_t second = 1U; second <= 30U; ++second) {
        clock.advance(1s);
        controller.onHealthSample(onlineTraffic(100U + second * 256U, 100U + second * 256U));
        expectState(controller, ConnectionState::Online);
        expect(controller.standbyState() == StandbyState::Unsupported &&
            controller.activeCandidate() && controller.activeCandidate()->id == "candidate-primary" &&
            agent.inner.liveTunnelCount() == 1U,
            "disabled warm standby disturbed primary during the hold");
    }
    expect(standbyPrepareCalls == 0U && std::ranges::none_of(agent.inner.events(), [](const auto& event) {
        return event.starts_with("prepare-standby");
    }),
        "disabled warm standby dispatched reserve preparation");
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Connecting);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == "candidate-standby" &&
        !agent.genericPrepareWithActive && agent.inner.isKillSwitchEnabled() &&
        eventIndex(agent.inner.events(), "destroy:candidate-primary") <
            eventIndex(agent.inner.events(), "prepare:candidate-standby"),
        "cold failover skipped teardown or released protection");
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
}

void dedicatedReadyReserveStillUsesPromotion()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyState() == StandbyState::Ready,
           "dedicated standby backend did not prepare a ready reserve");

    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Online);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-standby",
        "generic make-before-break capability disabled dedicated promotion");
    expect(eventIndex(agent.inner.events(), "promote:candidate-standby") <
               agent.inner.events().size(),
           "ready reserve did not use its dedicated promotion command");
    expect(!agent.genericPrepareWithActive,
           "ready reserve used generic concurrent prepare");
}

void unknownAuthenticationRetainsEstablishedPathUntilNativeDeath()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    auto policy = fastPolicy();
    policy.minimumDwell = 60s;
    FailoverController controller(standbyCandidates(), policy, agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    HealthSnapshot stale = HealthSnapshot::online();
    stale.nativeAuthenticated = false;
    stale.peerStatisticsAvailable = false;

    controller.onHealthSample(stale);
    expectState(controller, ConnectionState::Online);
    expect(controller.switchSequence() == 0U,
        "unknown authentication switched an established owned path");
    controller.onHealthSample(stale);
    expect(controller.switchSequence() == 0U,
        "repeated Unknown authentication switched the current entry");
    clock.advance(60s);
    controller.onHealthSample(stale);
    expectState(controller, ConnectionState::Online);
    expect(!controller.lastHealthSample().nativeAuthenticated && controller.switchSequence() == 0U,
        "retained Unknown manufactured fresh authentication or consumed a switch");
    auto dead = HealthSnapshot::hardFailureSample();
    dead.errorCode = "engine_exited";
    controller.onHealthSample(dead);

    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-standby",
        "unknown retention suppressed a genuine native-death promotion");
}

void staleHandshakeWithNativeRxOrIdleKeepsEstablishedPath()
{
    for (const bool idle : {false, true}) {
        for (const bool warmStandby : {false, true}) {
            FakeClock clock;
            FakeMultiTunnelAgent agent;
            FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
            if (!warmStandby) expect(controller.setStandbyEligibleCandidateIds({}), "disable reserve");
            controller.connect();
            controller.onHealthSample(onlineTraffic(100U, 100U));
            const auto generation = controller.activeGeneration();
            for (std::uint64_t step = 1U; step <= 24U; ++step) {
                clock.advance(5s);
                auto live = onlineTraffic(idle ? 100U : 100U + step * 256U,
                    idle ? 100U : 100U + step * 256U);
                live.nativeAuthenticated = false;
                live.handshakeAgeBucket = 3U;
                live.dnsHealthy = false;
                live.egressProbeHealthy = false;
                controller.onHealthSample(live);
                expectState(controller, ConnectionState::Online);
                expect(!controller.lastHealthSample().nativeAuthenticated,
                    "retaining Unknown manufactured fresh authentication");
            }
            expect(controller.activeGeneration() == generation && controller.switchSequence() == 0U &&
                controller.consecutiveFailures() == 0U && controller.automaticSwitchesInWindow() == 0U,
                "stale handshake with native RX or idle unknown evidence switched the path");
        }
    }
}

void missingPeerStatisticsDoesNotDeclareEstablishedPathDead()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(onlineTraffic(100U, 100U));
    auto transportGap = HealthSnapshot::softFailure();
    transportGap.telemetryAvailable = false;
    controller.onHealthSample(transportGap);
    expectState(controller, ConnectionState::Online);
    for (unsigned step = 0U; step < 10U; ++step) {
        clock.advance(5s);
        auto missing = HealthSnapshot::online();
        missing.nativeAuthenticated = false;
        missing.rxObserved = false;
        missing.peerStatisticsAvailable = false;
        controller.onHealthSample(missing);
        expectState(controller, ConnectionState::Online);
    }
    expect(controller.switchSequence() == 0U && controller.consecutiveFailures() == 0U,
        "unavailable peer statistics caused failover");
    auto recovered = onlineTraffic(356U, 356U);
    recovered.nativeAuthenticated = false;
    recovered.handshakeAgeBucket = 3U;
    controller.onHealthSample(recovered);
    expectState(controller, ConnectionState::Online);
    expect(controller.switchSequence() == 0U,
        "transport observation gap discarded established same-peer liveness");
}

void promotedNativePeerDoesNotNeedPublicProof()
{
    for (const bool statisticsAvailable : {false, true}) {
    FakeClock clock;
    DedicatedStandbyAgent agent;
    agent.afterPromotion = [&] {
        auto promoted = onlineTraffic(0U, 0U);
        promoted.rxObserved = false;
        promoted.counterIdentity.epoch.fill(2U);
        promoted.nativeAuthenticated = false;
        promoted.handshakeAgeBucket = 3U;
        promoted.dnsHealthy = false;
        promoted.egressProbeHealthy = false;
        promoted.peerStatisticsAvailable = statisticsAvailable;
        agent.inner.scriptHealth("candidate-standby", promoted);
    };
    auto policy = fastPolicy();
    policy.connectGrace = 5s;
    FailoverController controller(standbyCandidates(), policy, agent, clock);
    controller.connect();
    controller.onHealthSample(onlineTraffic(100U, 100U));
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Online);
    for (std::uint64_t step = 1U; step <= 24U; ++step) {
        clock.advance(5s);
        auto live = onlineTraffic(100U + step * 256U, 100U + step * 256U);
        live.counterIdentity.epoch.fill(2U);
        live.nativeAuthenticated = false;
        live.handshakeAgeBucket = 3U;
        live.dnsHealthy = false;
        live.egressProbeHealthy = false;
        agent.inner.scriptHealth("candidate-standby", live);
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
    }
    expect(controller.switchSequence() == 1U && controller.activeCandidate() &&
        controller.activeCandidate()->id == "candidate-standby",
        "promoted native peer inherited public proof or timestamp expiry and flapped");
    }
}

void staleHandshakeStillDetectsRealRxLossAndConfirmedProbeFailure()
{
    for (const bool probeFailure : {false, true}) {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
        controller.connect();
        controller.onHealthSample(onlineTraffic(100U, 100U));
        if (probeFailure) {
            auto reserve = HealthSnapshot::online();
            reserve.probeFresh = true;
            agent.scriptHealth("candidate-standby", reserve);
            auto failed = onlineTraffic(100U, 356U);
            failed.nativeAuthenticated = false;
            failed.handshakeAgeBucket = 3U;
            failed.dnsHealthy = false;
            failed.egressProbeHealthy = false;
            failed.egressCheckFailed = true;
            controller.onHealthSample(failed);
        } else {
            for (std::uint64_t step = 1U; step <= 12U; ++step) {
                clock.advance(5s);
                auto stalled = onlineTraffic(100U, 100U + step * 256U);
                stalled.nativeAuthenticated = false;
                stalled.handshakeAgeBucket = 3U;
                stalled.probeFresh = true;
                controller.onHealthSample(stalled);
            }
        }
        expect(controller.switchSequence() == 1U && controller.activeCandidate() &&
            controller.activeCandidate()->id == "candidate-standby",
            "live-path fallback suppressed real RX loss or confirmed probe failure");
        const auto& inputs = controller.lastSwitchHealthInputs();
        expect(inputs.handshakeAgeBucket == 3U && inputs.peerStatisticsAvailable &&
            inputs.decision == 1U && inputs.probeState == (probeFailure ? 3U : 1U) &&
            controller.lastSwitchReason() == (probeFailure
                ? FailoverController::SwitchReason::ConfirmedProbeFailure
                : FailoverController::SwitchReason::PeerRxStall),
            "switch diagnostics lost the triggering active health inputs");
    }
}

void healthyTwentyMinuteSessionWithWarmStandbyNeverPromotes()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(onlineTraffic(100U, 100U));
    for (std::uint64_t step = 1U; step <= 240U; ++step) {
        clock.advance(5s);
        auto live = onlineTraffic(100U + step * 256U, 100U + step * 256U);
        live.nativeAuthenticated = step <= 36U;
        live.handshakeAgeBucket = live.nativeAuthenticated ? 2U : 3U;
        live.probeFresh = true;
        controller.onHealthSample(live);
        expectState(controller, ConnectionState::Online);
        expect(controller.standbyState() == StandbyState::Ready,
            "healthy warm reserve disappeared");
    }
    expect(controller.switchSequence() == 0U && controller.automaticSwitchesInWindow() == 0U &&
        controller.activeCandidate() && controller.activeCandidate()->id == "candidate-primary",
        "20-minute healthy session promoted, switched, or cooled an active path");
}

void establishedFallbackCannotAuthenticateInitialConnectOrChangedPeerEpoch()
{
    {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        auto policy = fastPolicy();
        policy.connectGrace = 30s;
        FailoverController controller(standbyCandidates(), policy, agent, clock);
        controller.connect();
        for (std::uint64_t step = 1U; step <= 2U; ++step) {
            auto unauthenticated = onlineTraffic(step * 256U, step * 256U);
            unauthenticated.nativeAuthenticated = false;
            unauthenticated.handshakeAgeBucket = 3U;
            unauthenticated.probeFresh = true;
            controller.onHealthSample(unauthenticated);
            expectState(controller, ConnectionState::Connecting);
            clock.advance(5s);
        }
        expect(controller.switchSequence() == 0U && !controller.lastGoodCandidate(),
            "fresh probe/RX bypassed strict initial authentication");
    }
    {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        auto policy = fastPolicy();
        policy.minimumDwell = 60s;
        FailoverController controller(standbyCandidates(), policy, agent, clock);
        controller.connect();
        controller.onHealthSample(onlineTraffic(100U, 100U));
        clock.advance(5s);
        auto changed = onlineTraffic(10000U, 10000U);
        changed.counterIdentity.epoch.fill(2U);
        changed.nativeAuthenticated = false;
        changed.handshakeAgeBucket = 3U;
        controller.onHealthSample(changed);
        expectState(controller, ConnectionState::Degraded);
        expect(controller.consecutiveFailures() == 1U,
            "new peer epoch inherited the old active RX proof");
    }
}

void continuousTxStallPromotesReadyStandby()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U));
    controller.pollHealth();
    for (std::uint64_t step = 1U; step <= 12U; ++step) {
        clock.advance(5s);
        agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U + step * 256U));
        controller.pollHealth();
    }

    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-standby",
        "continuous tx demand with stalled rx did not promote reserve");
}

void readyReserveAuthenticationRecoveryHasBoundedDeadline()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    clock.advance(61s);
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyState() == StandbyState::Ready,
        "healthy Ready reserve expired its preparation timer");
    agent.scriptHealth("candidate-standby", HealthSnapshot::softFailure());
    clock.advance(1s); controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyState() == StandbyState::Preparing, "authentication loss not observed");
    clock.advance(30s); controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyState() == StandbyState::Preparing, "authentication retry deadline shortened");
    clock.advance(1s); controller.onHealthSample(HealthSnapshot::online());
    expect(controller.standbyState() == StandbyState::Unavailable &&
        controller.standbyUnavailableReason() == StandbyUnavailableReason::PrepareFailed,
        "lost authentication left an unbounded reserve preparation");
    expect(agent.isKillSwitchEnabled(), "reserve auth timeout released active protection");
}

void idleAfterOneTxBumpDoesNotPromoteStandby()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 200U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 200U));
    controller.pollHealth();
    clock.advance(15s);
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 200U));
    controller.pollHealth();

    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "idle tx after one bump falsely promoted reserve");
}

void sustainedPeerDemand(FailoverController& controller, FakeMultiTunnelAgent& agent, FakeClock& clock)
{
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U));
    controller.pollHealth();
    for (std::uint64_t step = 1U; step <= 12U; ++step) {
        clock.advance(5s);
        agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U + step * 256U));
        controller.pollHealth();
    }
}

void peerStallWithoutReserveUsesProtectedBreakBeforeMake()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    agent.setStandbySupport({.supported = false,
        .reason = StandbyUnavailableReason::AgentUnsupported});
    FailoverPolicy policy = fastPolicy(); policy.minimumDwell = 5min;
    FailoverController controller(candidates(), policy, agent, clock);
    connectAndObserveOnline(controller);
    sustainedPeerDemand(controller, agent, clock);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == "candidate-backup",
        "peer stall without reserve did not use generic replacement");
    expect(eventIndex(agent.events(), "destroy:candidate-primary") <
        eventIndex(agent.events(), "prepare:candidate-backup"),
        "known-dead primary was retained for generic make-before-break");
    expect(agent.isKillSwitchEnabled(), "generic peer-stall replacement released guard");
    expect(std::find(agent.events().begin(), agent.events().end(), "kill-switch:off") == agent.events().end(),
        "peer-stall automatic cleanup issued guard release");
}

void peerStallFailedReplacementCannotRestoreHistoricalOnline()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    agent.setStandbySupport({.supported = false,
        .reason = StandbyUnavailableReason::AgentUnsupported});
    agent.scriptPrepareFailures("candidate-backup", {"failed"});
    agent.scriptPrepareFailures("candidate-last-resort", {"failed"});
    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    sustainedPeerDemand(controller, agent, clock);
    expectState(controller, ConnectionState::OfflineProtected);
    expect(!controller.activeCandidate() && !agent.activeTunnel(), "known-dead historical Online survived");
    expect(controller.automaticRecoveryPending(), "failed replacement lost Connected intent");
    expectGuardNeverReleased(agent);
    controller.disconnect();
    expect(!agent.isKillSwitchEnabled(), "explicit Stop failed to release after peer stall");
}

void peerStallPreparingReserveUsesGenericReplacement()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    agent.scriptHealth("candidate-standby", HealthSnapshot::softFailure());
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    expect(controller.standbyState() == StandbyState::Preparing, "fixture reserve is not preparing");
    sustainedPeerDemand(controller, agent, clock);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == "candidate-non-wg",
        "non-ready reserve prevented general peer-stall replacement");
    expect(std::find(agent.events().begin(), agent.events().end(), "promote:candidate-standby") == agent.events().end(),
        "non-ready reserve was promoted");
    expect(eventIndex(agent.events(), "destroy:candidate-primary") <
        eventIndex(agent.events(), "prepare:candidate-non-wg"), "known-dead path survived generic prepare");
    expect(agent.isKillSwitchEnabled(), "non-ready generic replacement released guard");
}

void peerStallReadyRollbackCannotRestoreHistoricalOnline()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    agent.scriptPromotionResult({.promoted = false, .errorCode = "rollback",
        .oldActiveRetained = true});
    agent.scriptPrepareFailures("candidate-non-wg", {"failed"});
    agent.scriptPrepareFailures("candidate-standby", {"failed"});
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    sustainedPeerDemand(controller, agent, clock);
    expectState(controller, ConnectionState::OfflineProtected);
    expect(!agent.activeTunnel(), "failed standby rollback retained known-dead primary");
    expect(controller.automaticRecoveryPending(), "failed rollback lost Connected intent");
    expectGuardNeverReleased(agent);
}

void automaticReadyPromotionHonoursBudgetAndPolicyVeto()
{
    for (const bool peerStall : {false, true}) for (const bool expired : {false, true})
    for (const bool proven : {false, true}) {
        FakeClock clock; FakeMultiTunnelAgent agent;
        auto policy = fastPolicy(); policy.maxAutomaticSwitches = 1U;
        auto plan = standbyCandidates();
        plan.push_back({.id = "candidate-third", .entryCode = "fourth",
            .protocol = "wg_adaptive", .priority = 950, .faultDomain = "fourth/rack-d"});
        if (proven) {
            auto proof = HealthSnapshot::online();
            proof.probeFresh = true;
            proof.probeAgeMilliseconds = 0U;
            agent.scriptHealth(plan.back().id, proof);
        }
        FailoverController controller(plan, policy, agent, clock);
        connectAndObserveOnline(controller);
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expect(controller.automaticSwitchesInWindow() == 1U && controller.standbyState() == StandbyState::Ready,
            "first allowed promotion did not prepare the budget-bound next reserve");
        if (expired) clock.advance(16min);
        if (peerStall) {
            controller.onHealthSample(onlineTraffic(100U, 100U));
            for (std::uint64_t step = 1U; step <= 12U; ++step) {
                clock.advance(5s);
                controller.onHealthSample(onlineTraffic(100U, 100U + step * 256U));
            }
        } else controller.onHealthSample(HealthSnapshot::hardFailureSample());
        if (expired || proven) {
            expect(eventIndex(agent.events(), "promote:candidate-third") < agent.events().size(),
                "expired switch window or fresh egress proof did not permit restorative promotion");
            expectState(controller, ConnectionState::Online);
        } else {
            expect(std::find(agent.events().begin(), agent.events().end(), "promote:candidate-third") == agent.events().end(),
                "ready promotion bypassed exhausted switch budget");
            expectState(controller, ConnectionState::OfflineProtected);
            expect(controller.automaticRecoveryPending(), "exhausted budget lost Connected intent");
            expectGuardNeverReleased(agent);
        }
    }
    FakeClock clock; FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    controller.setProtectedAttemptVeto([] { return true; });
    sustainedPeerDemand(controller, agent, clock);
    expectState(controller, ConnectionState::OfflineProtected);
    expect(std::find(agent.events().begin(), agent.events().end(), "promote:candidate-standby") == agent.events().end(),
        "signed policy veto allowed peer-stall promotion");
    expect(controller.automaticRecoveryPending(), "peer-stall policy veto lost Connected intent");
    expectGuardNeverReleased(agent);
}

void promotionProtectedTerminalBeatsOldActiveRetained()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.scriptPromotionResult({
        .promoted = false,
        .errorCode = "rollback_ambiguous",
        .oldActiveRetained = true,
        .protectedTerminal = true,
    });
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::OfflineProtected);
    expect(
        controller.activeCandidate() == nullptr,
        "protected terminal promotion failure kept false old active");
    expect(
        controller.standbyState() == StandbyState::Failed,
        "protected terminal promotion failure was not recorded");
    expect(controller.automaticRecoveryPending(), "terminal promotion failure lost Connected intent");
    expectGuardNeverReleased(agent);
}

void promotionRollbackKeepsOldActiveOnlyWhenReported()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.scriptPromotionResult({
        .promoted = false,
        .errorCode = "reserve_apply_failed",
        .oldActiveRetained = true,
        .protectedTerminal = false,
    });
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Degraded);
    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "reported old-active rollback did not keep the active path");
    expect(controller.consecutiveFailures() != 0U,
           "rollback cleared failure history without a fresh health sample");
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.consecutiveFailures() == 0U,
           "fresh healthy active sample did not clear failure history");
}

void promotionRollbackWaitsForFreshEngineHandshakeAndRx()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    agent.inner.scriptPromotionResult({
        .promoted = false,
        .errorCode = "reserve_freshness_lost_after_suspend",
        .oldActiveRetained = true,
        .protectedTerminal = false,
    });
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 10U;
    policy.minimumDwell = 60s;
    FailoverController controller(standbyCandidates(), policy, agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    const auto generation = controller.activeGeneration();

    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::Degraded);
    std::size_t failures = controller.consecutiveFailures();
    expect(failures != 0U,
           "failed promotion invented an Online retained active");
    for (const unsigned missing : {0U, 1U, 2U}) {
        HealthSnapshot unhealthy = HealthSnapshot::online();
        if (missing == 0U) {
            unhealthy.engineHealthy = false;
        } else if (missing == 1U) {
            unhealthy.nativeAuthenticated = false;
        } else {
            unhealthy.rxObserved = false;
        }
        agent.inner.scriptHealth("candidate-primary", unhealthy);
        controller.pollHealth();
        expectState(controller, ConnectionState::Degraded);
        expect(controller.consecutiveFailures() > failures,
               "unhealthy retained-active sample cleared failure history");
        failures = controller.consecutiveFailures();
        expect(controller.activeGeneration() == generation,
               "retained-active validation changed the active generation");
    }

    HealthSnapshot healthy = HealthSnapshot::online();
    healthy.dnsHealthy = false;
    healthy.egressProbeHealthy = false;
    agent.inner.scriptHealth("candidate-primary", healthy);
    controller.pollHealth();

    expectState(controller, ConnectionState::Online);
    expect(controller.consecutiveFailures() == 0U,
           "fresh engine/handshake/rx sample did not clear failure history");
    expect(controller.activeCandidate() != nullptr &&
               controller.activeCandidate()->id == "candidate-primary",
           "retained active changed before fresh readiness was established");
}

void unhealthyRetainedActiveContinuesGenericFailover()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan.erase(plan.begin() + 1);
    agent.inner.scriptPromotionResult({
        .promoted = false,
        .errorCode = "reserve_apply_failed",
        .oldActiveRetained = true,
        .protectedTerminal = false,
    });
    FailoverController controller(plan, fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Degraded);

    agent.inner.scriptHealth(
        "candidate-primary", HealthSnapshot::hardFailureSample());
    controller.pollHealth();

    expectState(controller, ConnectionState::Connecting);
    expect(controller.activeCandidate() != nullptr &&
               controller.activeCandidate()->id == "candidate-standby",
           "failed promotion prevented subsequent generic recovery");
    expect(!agent.genericPrepareWithActive,
           "retained-active recovery used unsupported generic activation");
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
}

void disconnectDropsActiveAndStandbyBeforeGuardRelease()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.disconnect();

    expectState(controller, ConnectionState::Disconnected);
    expect(
        agent.liveTunnelCount() == 0U,
        "disconnect left active or standby tunnel alive");
    expect(
        eventIndex(agent.events(), "drop-standby:candidate-standby") <
            eventIndex(agent.events(), "destroy:candidate-primary"),
        "disconnect did not drop standby before active teardown");
}

void failedStandbyDropKeepsCleanupDebtUntilRetry()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    agent.scriptDropStandbyFailures({"busy"});
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.disconnect();

    expectState(controller, ConnectionState::Disconnected);
    expect(
        !agent.isKillSwitchEnabled(),
        "failed optional standby drop blocked internet");
    expect(
        agent.liveTunnelCount() == 1U,
        "failed standby drop forgot the cleanup handle");

    controller.disconnect();

    expectState(controller, ConnectionState::Disconnected);
    expect(
        !agent.isKillSwitchEnabled(),
        "retry stop did not release guard after standby cleanup");
    expect(
        agent.liveTunnelCount() == 0U,
        "retry stop left standby cleanup debt");
}

void nonWireGuardTargetFallsBackToBreakBeforeMake()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    std::vector<Candidate> plan{
        {
            .id = "candidate-primary",
            .entryCode = "enx",
            .protocol = "wg_adaptive",
            .priority = 700,
            .faultDomain = "enx/rack-a",
        },
        {
            .id = "candidate-xray",
            .entryCode = "enx2",
            .protocol = "xray_client",
            .priority = 800,
            .faultDomain = "enx/rack-b",
        },
    };
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1U;
    FailoverController controller(plan, policy, agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-xray",
        "non-WireGuard target did not connect");
    expect(
        eventIndex(agent.events(), "destroy:candidate-primary") <
            eventIndex(agent.events(), "prepare:candidate-xray"),
        "non-WireGuard target was prepared concurrently with active WG");
}

void signedWireGuardSameEntryTargetWaitsForCooldown()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    std::vector<Candidate> plan{
        {
            .id = "candidate-primary",
            .entryCode = "enx",
            .protocol = "wg_adaptive",
            .priority = 700,
            .faultDomain = "enx/rack-a",
        },
        {
            .id = "candidate-same-entry",
            .entryCode = "enx",
            .protocol = "wg_adaptive",
            .priority = 800,
            .faultDomain = "enx/rack-b",
        },
    };
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1U;
    FailoverController controller(plan, policy, agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    agent.scriptHealth("candidate-primary", HealthSnapshot::hardFailureSample());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::OfflineProtected);
    expect(controller.automaticRecoveryPending() &&
        std::ranges::find(agent.events(), "prepare:candidate-same-entry") == agent.events().end(),
        "same-entry WireGuard candidate bypassed the failed entry's cooldown");
}

void signedWireGuardSameFaultDomainTargetWaitsForCooldown()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    std::vector<Candidate> plan{
        {
            .id = "candidate-primary",
            .entryCode = "enx",
            .protocol = "wg_adaptive",
            .priority = 700,
            .faultDomain = "enx/rack-a",
        },
        {
            .id = "candidate-same-domain",
            .entryCode = "enx2",
            .protocol = "wg_adaptive",
            .priority = 800,
            .faultDomain = "enx/rack-a",
        },
    };
    FailoverPolicy policy = fastPolicy();
    policy.failureThreshold = 1U;
    FailoverController controller(plan, policy, agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    agent.scriptHealth("candidate-primary", HealthSnapshot::hardFailureSample());
    controller.onHealthSample(HealthSnapshot::hardFailureSample());

    expectState(controller, ConnectionState::OfflineProtected);
    expect(controller.automaticRecoveryPending() &&
        std::ranges::find(agent.events(), "prepare:candidate-same-domain") == agent.events().end(),
        "same-domain WireGuard candidate bypassed the failed fault domain's cooldown");
}

void txStallDetectorResetsOnSampleGap()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U));
    controller.pollHealth();
    clock.advance(6s);
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 200U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 300U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 400U));
    controller.pollHealth();

    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "sample gap did not reset tx-stall detector");
}

void txStallDetectorResetsOnRxProgress()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(150U, 200U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(150U, 300U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(150U, 400U));
    controller.pollHealth();

    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "rx progress did not reset tx-stall detector");
}

void txStallDetectorResetsOnCounterRollback()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(
        standbyCandidates(), fastPolicy(), agent, clock);

    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    agent.scriptHealth("candidate-primary", onlineTraffic(100U, 100U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(90U, 90U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(90U, 200U));
    controller.pollHealth();
    clock.advance(5s);
    agent.scriptHealth("candidate-primary", onlineTraffic(90U, 300U));
    controller.pollHealth();

    expect(
        controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "counter rollback did not reset tx-stall detector");
}

void serviceOwnedCleanupRetainsPrimaryAndRequiresFreshSample()
{
    FakeClock clock;
    RetainedReleaseAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto generation = controller.activeGeneration();
    const auto active = agent.activeTunnel();
    const auto prepareCalls = agent.prepareCalls;
    const auto disableCalls = agent.disableCalls;
    const auto destroyCalls = agent.destroyCalls;

    expect(controller.adoptServiceOwnedCleanup(true, true),
        "service-owned cleanup adoption was rejected");
    expect(agent.adoptCalls == 1U && agent.adoptRetainPrimary && agent.adoptProtectedState,
        "controller did not pass exact service-owned cleanup adoption flags");
    expect(agent.prepareCalls == prepareCalls && agent.disableCalls == disableCalls &&
            agent.destroyCalls == destroyCalls,
        "service-owned cleanup adoption called native prepare/release/destroy operations");
    expectState(controller, ConnectionState::Connecting);
    expectProtection(controller, ProtectionState::DegradedProtected);
    expect(agent.activeTunnel() == active && controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == "candidate-primary",
        "service-owned cleanup did not retain the current primary");
    expect(controller.activeGeneration() == generation + 1U && !controller.lastHealthSample().isOnline(),
        "service-owned cleanup did not start a fresh active generation fence");

    controller.onHealthSample(HealthSnapshot::softFailure());
    expectState(controller, ConnectionState::Connecting);
    expect(!controller.lastHealthSample().isOnline(),
        "non-online sample promoted service-owned cleanup to Online");
    controller.onHealthSample(HealthSnapshot::online());
    expectState(controller, ConnectionState::Online);

    controller.onNetworkUnavailable();
    expect(controller.automaticRecoveryPending() && agent.isKillSwitchEnabled(),
        "retained recovered primary lost its existing reconnect intent");
    controller.onNetworkChanged();
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);

    controller.disconnect();
    const auto afterStop = agent.prepareCalls;
    expect(controller.adoptServiceOwnedCleanup(true, false),
        "clean post-Stop observation was refused");
    controller.onNetworkChanged();
    controller.pollHealth();
    expect(!controller.automaticRecoveryPending() && agent.prepareCalls == afterStop &&
        controller.state() == ConnectionState::Disconnected,
        "service observation resurrected a canceled user request");
}

void serviceOwnedReleaseRemovesLogicalPrimaryAndAllowsExplicitConnect()
{
    FakeClock clock;
    RetainedReleaseAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto prepareCalls = agent.prepareCalls;

    expect(controller.adoptServiceOwnedCleanup(false, false),
        "service-owned release adoption was rejected");
    expectState(controller, ConnectionState::Disconnected);
    expectProtection(controller, ProtectionState::Unprotected);
    expect(controller.activeCandidate() == nullptr && !agent.activeTunnel().has_value(),
        "service-owned release retained a logical primary");
    expect(agent.prepareCalls == prepareCalls && agent.disableCalls == 0U && agent.destroyCalls == 0U,
        "service-owned release adoption called native lifecycle operations");

    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    expect(agent.prepareCalls == prepareCalls + 1U,
        "fresh explicit connect after service-owned release did not prepare a tunnel");
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
}

void fullServiceCleanupClearsStopHandlesAndCancelsRecovery()
{
    for (const bool recoveryWasPending : {false, true}) {
        FakeClock clock;
        RetainedReleaseAgent agent;
        FailoverController controller(candidates(), fastPolicy(), agent, clock);
        connectAndObserveOnline(controller);
        if (recoveryWasPending) {
            controller.onNetworkUnavailable();
            expect(controller.automaticRecoveryPending(), "cleanup recovery fixture was not pending");
        }
        expect(controller.adoptServiceOwnedCleanup(false, false),
            "complete service-owned Stop adoption was rejected");
        expectState(controller, ConnectionState::Disconnected);
        expect(!controller.canDisconnect() && !controller.activeCandidate() &&
                !controller.automaticRecoveryPending(),
            "completed service Stop retained a disconnectable handle or automatic retry");
        const auto prepares = agent.prepareCalls;
        const auto destroys = agent.destroyCalls;
        const auto disables = agent.disableCalls;
        controller.disconnect();
        clock.advance(10min);
        controller.pollHealth();
        controller.onNetworkChanged();
        controller.onNetworkUnavailable();
        controller.onNetworkChanged(std::string(64U, 'b'));
        controller.pollHealth();
        expectState(controller, ConnectionState::Disconnected);
        expect(!controller.canDisconnect() && !controller.automaticRecoveryPending() &&
                agent.prepareCalls == prepares && agent.destroyCalls == destroys &&
                agent.disableCalls == disables,
            "completed service Stop replayed native cleanup or revived reconnect intent");
    }
}

void serviceOwnedCleanupRefusalPreservesControllerState()
{
    FakeClock clock;
    RetainedReleaseAgent agent;
    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto generation = controller.activeGeneration();
    const auto active = agent.activeTunnel();
    agent.adoptResult = false;

    expect(!controller.adoptServiceOwnedCleanup(true, true),
        "controller accepted refused service-owned cleanup adoption");
    expectState(controller, ConnectionState::Online);
    expectProtection(controller, ProtectionState::Protected);
    expect(controller.activeGeneration() == generation && agent.activeTunnel() == active &&
            agent.disableCalls == 0U && agent.destroyCalls == 0U,
        "refused service-owned cleanup changed controller or native state");
}

void machineRefusalDoesNotCoolCandidatesAndRecovers()
{
    for (const auto* code : {"machine_busy", "cleanup_required", "clock_untrusted",
        "recovery_required", "journal_failure", "unavailable", "profile_unavailable",
        "mobile_consent_required", "mobile_consent_pending", "mobile_platform_unavailable",
        "mobile_deadline_enforcement_unavailable", "mobile_profile_validity_rejected",
        "mobile_tunnel_busy", "mobile_already_starting", "mobile_activation_profile_unavailable",
        "mobile_activation_recovery_rejected", "mobile_activation_credential_unavailable",
        "mobile_activation_credential_mismatch", "mobile_activation_profile_expired",
        "mobile_activation_profile_not_yet_valid", "mobile_activation_clock_untrusted",
        "mobile_platform_generation_stale", "mobile_platform_inconsistent"}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter{agent};
        FakeFailoverStateStore store;
        FakeSessionTimeSource time;
        agent.scriptConnectResults("candidate-primary", {AgentConnectResult::failure(code)});
        FailoverController controller(candidates(), fastPolicy(), adapter, clock,
            persistentContext(), store, time);
        controller.connect();
        expectState(controller, ConnectionState::Disconnected);
        expect(!agent.isKillSwitchEnabled() && controller.automaticRecoveryPending(),
            "machine refusal left internet blocked or lost bounded retry");
        expect(controller.lastErrorCode() == code && !attempted(agent, "candidate-backup"),
            "machine-wide refusal was attributed to another candidate");
        const auto beforeRetry = agent.events().size();
        // Background recovery now starts at three seconds. Observe just
        // before that boundary rather than the previous fifteen-second one.
        clock.advance(2s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Disconnected);
        expect(agent.events().size() == beforeRetry && controller.automaticRecoveryPending(),
            "machine refusal retried before its bounded recovery deadline");
        clock.advance(1s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
        expect(controller.activeCandidate()->id == "candidate-primary",
            "machine refusal cooled the primary for five minutes");
        expect(connectsSince(agent, 0U) == std::vector<std::string>{"candidate-primary", "candidate-primary"},
            "machine refusal tried or blamed another candidate during recovery");
        const auto saved = store.load(persistentContext());
        expect(saved.state && saved.state->candidateCooldowns.empty(),
            "machine refusal persisted candidate blame");
    }
}

void foreignVpnPrepareRefusalRecoversWhenAdmissionReturns()
{
    for (const auto* code : {"foreign_vpn_full_tunnel",
        "foreign_vpn_transport_unsupported", "foreign_vpn_transport_untrusted",
        "foreign_vpn_inventory_unavailable", "mobile_consent_denied", "mobile_consent_revoked"}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter{agent};
        FakeFailoverStateStore store;
        FakeSessionTimeSource time;
        const auto scopeA = persistentContext('a');
        agent.scriptConnectResults("candidate-primary", {
            AgentConnectResult::failure(code)});
        FailoverController controller(candidates(), fastPolicy(), adapter, clock,
            scopeA, store, time);

        controller.connect();
        expectState(controller, ConnectionState::Disconnected);
        const bool consentWithdrawn = std::string_view{code}.starts_with("mobile_consent_");
        expect(!agent.isKillSwitchEnabled() && controller.automaticRecoveryPending() != consentWithdrawn &&
                controller.lastErrorCode() == code,
            "initial refusal lost its reason, retained a Normal block or misclassified intent");
        expect(connectsSince(agent, 0U) == std::vector<std::string>{"candidate-primary"} &&
                controller.requestAttempts() == 1U,
            "foreign VPN refusal cycled candidates or protocols");
        const auto saved = store.load(scopeA);
        expect(!saved.state || saved.state->candidateCooldowns.empty(),
            "foreign VPN refusal persisted candidate blame");

        bool admitted = false;
        controller.setAttemptGate([&] { return admitted; });
        clock.advance(3s);
        controller.pollHealth();
        controller.onNetworkChanged(persistentContext('b').networkScopeId);
        controller.onNetworkUnavailable();
        controller.onNetworkChanged(persistentContext('c').networkScopeId);
        controller.onNetworkChanged();
        controller.pollHealth();
        expectState(controller, ConnectionState::Disconnected);
        expect(connectsSince(agent, 0U) == std::vector<std::string>{"candidate-primary"} &&
                controller.automaticRecoveryPending() != consentWithdrawn &&
                controller.lastErrorCode() == code,
            "clock or network notifications bypassed admission or retired retained intent");

        // OS consent denial or revocation is an explicit user action.
        admitted = true;
        if (consentWithdrawn) controller.connect();
        else clock.advance(20s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
        expect(connectsSince(agent, 0U) == std::vector<std::string>{
                "candidate-primary", "candidate-primary"} && controller.lastErrorCode().empty(),
            "current intent could not recover when admission returned");
    }
}

void mobileMachineHealthNeverCoolsTheActiveCandidate()
{
    for (const auto* code : {"mobile_consent_denied", "mobile_consent_revoked",
        "mobile_profile_validity_rejected", "mobile_deadline_enforcement_unavailable"}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter{agent};
        FakeFailoverStateStore store;
        FakeSessionTimeSource time;
        FailoverController controller(candidates(), fastPolicy(), adapter, clock,
            persistentContext(), store, time);
        connectAndObserveOnline(controller);
        auto refused = HealthSnapshot::hardFailureSample();
        refused.errorCode = code;
        controller.onHealthSample(refused);
        expectState(controller, ConnectionState::OfflineProtected);
        const bool consentEnded = refused.errorCode == "mobile_consent_denied" ||
            refused.errorCode == "mobile_consent_revoked";
        expect(controller.lastErrorCode() == code &&
                controller.automaticRecoveryPending() != consentEnded &&
                connectsSince(agent, 0U) == std::vector<std::string>{"candidate-primary"},
            "mobile machine health cycled candidates or lost recovery/refusal semantics");
        const auto saved = store.load(persistentContext());
        expect(!saved.state || saved.state->candidateCooldowns.empty(),
            "mobile machine health blamed the active candidate");
    }
}

void foreignVpnRefusalKeepsEstablishedRecoveryProtected()
{
    for (const int scenario : {0, 1, 2, 3}) {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        if (scenario == 2) {
            agent.scriptStandbyPrepareFailures("candidate-standby", {
                "foreign_vpn_transport_untrusted"});
        }
        FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
        bool foreignPresent = false;
        controller.setAttemptGate([&] { return !foreignPresent; });
        controller.connect();
        controller.pollHealth();
        const auto starts = engineOperationCount(agent.events());
        if (scenario != 2) {
            expectState(controller, ConnectionState::Online);
            expect(controller.standbyState() == StandbyState::Ready &&
                    agent.liveTunnelCount() == 2U,
                "foreign VPN health fixture did not have a ready reserve");
            auto failure = HealthSnapshot::hardFailureSample();
            failure.errorCode = "foreign_vpn_full_tunnel";
            if (scenario == 0) {
                agent.scriptHealth("candidate-primary", failure);
            } else if (scenario == 1) {
                agent.scriptHealth("candidate-standby", failure);
            } else {
                agent.scriptPromotionResult({
                    .promoted = false,
                    .errorCode = "foreign_vpn_full_tunnel",
                    .oldActiveRetained = true,
                    .protectedTerminal = false,
                });
                agent.scriptHealth("candidate-primary", HealthSnapshot::hardFailureSample());
            }
            foreignPresent = true;
            controller.pollHealth();
        }
        foreignPresent = true;
        expectState(controller, ConnectionState::OfflineProtected);
        expect(agent.liveTunnelCount() == 0U && controller.activeCandidate() == nullptr &&
                controller.automaticRecoveryPending(),
            "foreign VPN refusal retained a path or retired Connected intent");
        expectGuardNeverReleased(agent);
        expect(controller.lastErrorCode() == (scenario == 2
                ? "foreign_vpn_transport_untrusted" : "foreign_vpn_full_tunnel"),
            "active/reserve refusal lost the fixed foreign VPN reason");
        expect(engineOperationCount(agent.events()) == starts + (scenario == 3 ? 1U : 0U),
            "foreign VPN observation promoted a reserve or prepared another candidate");

        const auto settledStarts = engineOperationCount(agent.events());
        clock.advance(3s);
        controller.pollHealth();
        controller.onNetworkUnavailable();
        controller.onNetworkChanged(std::string(64U, 'b'));
        controller.pollHealth();
        expect(engineOperationCount(agent.events()) == settledStarts &&
                controller.automaticRecoveryPending(),
            "foreign VPN reserve/health refusal bypassed the veto or lost retry intent");
        expectGuardNeverReleased(agent);

        agent.scriptHealth("candidate-primary", HealthSnapshot::online());
        agent.scriptHealth("candidate-standby", HealthSnapshot::online());
        foreignPresent = false;
        clock.advance(30s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
        expectGuardNeverReleased(agent);
    }
}

void unreadableAdvisoryHintsDoNotBlockSignedProfile()
{
    for (const bool throws : {false, true}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter{agent};
        FakeFailoverStateStore store;
        store.failLoad = !throws; store.throwLoad = throws;
        FakeSessionTimeSource time;
        FailoverController controller(candidates(), fastPolicy(), adapter, clock,
            persistentContext(), store, time);
        connectAndObserveOnline(controller);
        expect(!controller.persistenceHealthy() && controller.activeCandidate() &&
            agent.isKillSwitchEnabled(), "optional unreadable hints blocked the valid profile");
        expect(store.revision(persistentContext()) == 0U,
            "unreadable advisory state was overwritten without authentication");
    }
}

void automaticRecoveryIsBoundedAndExplicitStopCancelsIt()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    auto policy = fastPolicy();
    policy.candidateCooldown = 0s;
    const auto plan = std::vector<Candidate>{candidates().front()};
    agent.scriptConnectResults("candidate-primary", {
        AgentConnectResult::failure("unreachable"),
        AgentConnectResult::failure("unreachable"),
        AgentConnectResult::failure("unreachable")});
    FailoverController controller(plan, policy, adapter, clock);
    controller.connect();
    for (const auto wait : {3s, 6s, 12s}) {
        expect(controller.automaticRecoveryPending() && !agent.isKillSwitchEnabled(),
            "exhausted retry did not release internet");
        const auto before = agent.events().size();
        clock.advance(wait - 1s);
        controller.pollHealth();
        expect(agent.events().size() == before,
            "automatic recovery ignored its backoff");
        clock.advance(1s);
        controller.pollHealth();
    }
    expectState(controller, ConnectionState::Online);
    controller.onNetworkUnavailable();
    expect(agent.isKillSwitchEnabled() && controller.automaticRecoveryPending(),
        "network loss released protection or retired Connected intent");
    controller.disconnect();
    const auto events = agent.events().size();
    clock.advance(10min);
    controller.onNetworkChanged();
    controller.pollHealth();
    expect(!controller.automaticRecoveryPending() && agent.events().size() == events,
        "explicit Stop was undone by background recovery");
}

void manifestRefreshKeepsOnlyThePublishedActiveRoute()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    FailoverController controller(candidates(), fastPolicy(), adapter, clock);
    connectAndObserveOnline(controller);
    auto refreshed = candidates();
    refreshed.erase(refreshed.begin() + 1, refreshed.end());
    refreshed.front().priority = 999;
    expect(controller.activeCandidateStillPublished(refreshed),
        "optional candidate/priority refresh would retire healthy active route");
    refreshed.front().protocol = "xray_client";
    expect(!controller.activeCandidateStillPublished(refreshed),
        "changed active engine was mistaken for an unchanged path");
    refreshed = candidates(); refreshed.front().entryCode = "replacement-entry";
    expect(!controller.activeCandidateStillPublished(refreshed),
        "changed active entry was mistaken for an unchanged path");
    refreshed = candidates(); refreshed.erase(refreshed.begin());
    expect(!controller.activeCandidateStillPublished(refreshed),
        "withdrawn active route was retained");
    controller.disconnect();
    expect(!controller.activeCandidateStillPublished(candidates()),
        "disconnected controller retained a stale manifest binding");
}
void initialAttemptsDiversifyProtocolAndEntry()
{
    FakeClock clock; FakeVpnAgent agent; SingleTunnelAgentAdapter adapter{agent};
    const std::vector<Candidate> plan{
        {.id="wg-a", .entryCode="a", .protocol="wg_adaptive", .priority=500},
        {.id="wg-b", .entryCode="b", .protocol="wg_adaptive", .priority=510},
        {.id="vless-c", .entryCode="c", .protocol="xray_client", .priority=600},
        {.id="hy2-d", .entryCode="d", .protocol="hy2_xray", .priority=700}};
    for (const auto& candidate : plan)
        agent.scriptConnectResults(candidate.id, {AgentConnectResult::failure("unreachable")});
    FailoverController controller(plan, fastPolicy(), adapter, clock);
    controller.connect();
    expect(connectsSince(agent, 0U) == std::vector<std::string>{"wg-a", "vless-c", "wg-b"},
        "initial attempts did not cover TCP before more independent UDP entries");
    expect(controller.automaticSwitchesInWindow() == 0U && !agent.isKillSwitchEnabled(),
        "failed initial paths spent successful-switch budget or blocked internet");
}

void applicationPolicyPrefersWireGuardAndRetainsSupportedFallback()
{
    const std::vector<Candidate> plan{
        {.id="awg", .entryCode="a", .protocol="amneziawg", .priority=0},
        {.id="xray", .entryCode="b", .protocol="xray_client", .priority=1},
        {.id="wg-primary", .entryCode="c", .protocol="wg_adaptive", .priority=2},
        {.id="wg-reserve", .entryCode="d", .protocol="wg_adaptive", .priority=3}};
    const auto appPolicyPreference = [](const Candidate& candidate) {
        if (candidate.protocol == "wg_adaptive") return CandidatePreference::Preferred;
        return candidate.protocol == "amneziawg" ? CandidatePreference::Incompatible
            : CandidatePreference::Normal;
    };

    FakeClock clock;
    DedicatedStandbyAgent noPolicy;
    FailoverController unfiltered(plan, fastPolicy(), noPolicy, clock);
    unfiltered.connect();
    expect(unfiltered.activeCandidate() && unfiltered.activeCandidate()->id == "awg",
        "inactive application policy changed the signed protocol order");

    DedicatedStandbyAgent withPolicy;
    withPolicy.preference = appPolicyPreference;
    withPolicy.inner.scriptPrepareFailures("wg-primary", {"unreachable"});
    withPolicy.inner.scriptPrepareFailures("wg-reserve", {"unreachable"});
    FailoverController filtered(plan, fastPolicy(), withPolicy, clock);
    filtered.connect();
    std::vector<std::string> attempts;
    for (const auto& event : withPolicy.inner.events()) {
        if (event.starts_with("prepare:") || event.starts_with("prepare-failed:"))
            attempts.push_back(event);
    }
    expect(attempts == std::vector<std::string>{"prepare-failed:wg-primary",
        "prepare-failed:wg-reserve", "prepare:xray"},
        "application policy did not choose available WireGuard candidates before supported Xray fallback");

    DedicatedStandbyAgent unavailable;
    unavailable.preference = appPolicyPreference;
    unavailable.inner.scriptPrepareFailures("wg-primary", {"wireguard_unreachable"});
    unavailable.inner.scriptPrepareFailures("xray", {"xray_unreachable"});
    FailoverController exhausted(plan, fastPolicy(), unavailable, clock);
    expect(exhausted.setEligibleCandidateIds({"awg", "wg-primary", "xray"}),
        "mixed plan was rejected by fixture setup");
    exhausted.connect();
    expect(exhausted.lastErrorCode() == "xray_unreachable" &&
        std::ranges::find(unavailable.inner.events(), "prepare:awg") == unavailable.inner.events().end(),
        "exhausting eligible app-capable candidates tried incompatible AWG");

    DedicatedStandbyAgent pinned;
    pinned.preference = appPolicyPreference;
    pinned.inner.scriptPrepareFailures("awg", {"application_split_amneziawg_unsupported"});
    FailoverController incompatibleOnly(plan, fastPolicy(), pinned, clock);
    expect(incompatibleOnly.setEligibleCandidateIds({"awg"}), "AWG-only plan was rejected by fixture setup");
    incompatibleOnly.connect();
    expect(incompatibleOnly.lastErrorCode() == "application_split_amneziawg_unsupported" &&
        !incompatibleOnly.activeCandidate() && incompatibleOnly.automaticRecoveryPending(),
        "AWG-only plan hid its policy refusal, connected outside its pin or retired intent");
}

void unknownHealthDoesNotInventReadinessOrTriggerFailover()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    const auto active = agent.activeTunnel();
    const auto operations = engineOperationCount(agent.events());
    HealthSnapshot unknown{}; unknown.telemetryAvailable = false;
    for (int i=0; i<4; ++i) controller.onHealthSample(unknown);
    expect(!unknown.isOnline() && controller.state() == ConnectionState::Online &&
        controller.consecutiveFailures() == 0U && agent.activeTunnel() == active &&
        engineOperationCount(agent.events()) == operations,
        "lost telemetry invented readiness, blamed the candidate or switched a healthy path");
}

void signedOrdinalOrderAndUdpFailureChooseTcpEvenOnSameEntry()
{
    FakeClock clock; FakeVpnAgent agent; SingleTunnelAgentAdapter adapter{agent};
    const std::vector<Candidate> plan{
        {.id="udp-hy2", .entryCode="c", .protocol="hy2_xray", .priority=2},
        {.id="udp-awg", .entryCode="b", .protocol="amneziawg", .priority=1},
        {.id="tcp", .entryCode="a", .protocol="xray_client", .priority=3},
        {.id="udp-wg", .entryCode="a", .protocol="wg_adaptive", .priority=0}};
    for (const auto& candidate : plan)
        agent.scriptConnectResults(candidate.id, {AgentConnectResult::failure("no_handshake")});
    FailoverController controller(plan, fastPolicy(), adapter, clock);
    controller.connect();
    expect(connectsSince(agent, 0U) == std::vector<std::string>{"udp-wg", "tcp", "udp-awg"},
        "signed zero ordinal or TCP fallback lost to an independent UDP engine");
}

void serviceOwnedSessionCanBeAdoptedAndStoppedWithoutConnecting()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    const auto prepared = agent.prepare(candidates().front());
    expect(prepared.prepared() && agent.activate(prepared.handle), "service fixture did not activate");
    const auto before = engineOperationCount(agent.events());
    FailoverController controller(candidates(), fastPolicy(), agent, clock);
    expect(controller.canDisconnect() && controller.adoptServiceOwnedSession(),
        "restarted controller hid its authenticated live session");
    expect(controller.activeCandidate() && controller.activeCandidate()->id == "candidate-primary" &&
        controller.state() == ConnectionState::Connecting && engineOperationCount(agent.events()) == before,
        "service adoption connected or invented healthy telemetry");
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    controller.disconnect();
    expect(!controller.canDisconnect() && agent.liveTunnelCount() == 0U,
        "Stop did not release the adopted service session");
}

void emptyControllerCanStopAuthenticatedBackendSession()
{
    FakeClock clock; FakeMultiTunnelAgent agent;
    const auto prepared = agent.prepare(candidates().front());
    expect(prepared.prepared() && agent.activate(prepared.handle), "unknown service fixture did not activate");
    FailoverController controller({}, fastPolicy(), agent, clock);
    expect(!controller.adoptServiceOwnedSession() && controller.canDisconnect(),
        "missing current manifest made a service-owned path impossible to stop");
    controller.disconnect();
    expect(!controller.canDisconnect() && agent.liveTunnelCount() == 0U,
        "empty disconnected controller ignored Stop for a backend-owned path");
}

void networkChangeReconnectsWithoutStateStoreAndLossRetriesWithoutEvent()
{
    FakeClock clock; FakeVpnAgent agent; SingleTunnelAgentAdapter adapter{agent};
    FailoverController controller({candidates().front()}, fastPolicy(), adapter, clock);
    connectAndObserveOnline(controller);
    const auto before = connectsSince(agent, 0U).size();
    controller.onNetworkChanged(std::string(64U, 'b'));
    expect(connectsSince(agent, 0U).size() == before + 1U,
        "meaningful underlay change required a persistent state store to reconnect");
    controller.pollHealth();
    controller.onNetworkUnavailable();
    expect(agent.isKillSwitchEnabled() && controller.lastErrorCode() == "network_unavailable",
        "underlay loss released protection or lost the reason");
    clock.advance(3s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(connectsSince(agent, 0U).size() == before + 2U,
        "lost network notification left recovery waiting indefinitely");
}

void newPersistentNetworkBypassesOldBackoffButHonorsStop()
{
    for (const bool stopped : {false, true}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter{agent};
        FakeFailoverStateStore store;
        FakeSessionTimeSource time;
        auto policy = fastPolicy();
        policy.candidateCooldown = 0s;
        FailoverController controller({candidates().front()}, policy, adapter, clock,
            persistentContext('a'), store, time);
        connectAndObserveOnline(controller);
        agent.scriptConnectResults("candidate-primary", std::vector<AgentConnectResult>(5U,
            AgentConnectResult::failure("unreachable")));
        controller.onNetworkUnavailable();
        for (const auto delay : {3s, 6s, 12s, 20s}) {
            clock.advance(delay);
            controller.pollHealth();
        }
        expectState(controller, ConnectionState::OfflineProtected);
        expect(controller.automaticRecoveryPending() && agent.isKillSwitchEnabled(),
            "persistent-scope fixture did not retain protection and retry intent at capped backoff");
        if (stopped) controller.disconnect();
        const auto before = connectsSince(agent, 0U).size();

        controller.onNetworkChanged(persistentContext('b').networkScopeId);
        expect(connectsSince(agent, 0U).size() == before + (stopped ? 0U : 1U),
            "new persistent network waited for the old backoff or resurrected explicit Stop");
        if (stopped) {
            clock.advance(1min);
            controller.pollHealth();
            expectState(controller, ConnectionState::Disconnected);
            expect(!controller.automaticRecoveryPending() &&
                    connectsSince(agent, 0U).size() == before,
                "new network restored reconnect intent canceled by Stop");
        } else {
            // The immediate attempt on B also failed. Its next recovery must
            // use B's fresh three-second delay, rather than A's capped backoff.
            expect(controller.automaticRecoveryPending(),
                "new-network failure lost bounded recovery");
            clock.advance(2s);
            controller.pollHealth();
            expect(connectsSince(agent, 0U).size() == before + 1U,
                "new-network recovery ran before its fresh backoff");
            clock.advance(1s);
            controller.pollHealth();
            expectState(controller, ConnectionState::Online);
            expect(connectsSince(agent, 0U).size() == before + 2U,
                "new network inherited the previous network's recovery deadline");
        }
    }
}

void retryDeadlineIncludesPreflightBeforeNativeConnect()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    const auto candidate = candidates().front();
    agent.inner.scriptPrepareFailures(candidate.id, std::vector<std::string>(7U, "unreachable"));
    FailoverController controller({candidate}, fastPolicy(), agent, clock);
    std::vector<MonotonicTimePoint> attempts;
    agent.afterPrepare = [&] { attempts.push_back(clock.now()); };
    controller.setRecoveryDecisionInterceptor([&] { clock.advance(2s); return false; });
    controller.connect();
    for (const auto delay : {3s, 6s, 12s, 14s, 14s, 14s, 14s}) {
        const auto before = attempts.size();
        expect(controller.automaticRecoveryRemaining() == delay, "retry ignored elapsed preflight work");
        clock.advance(delay - 1s);
        controller.pollHealth();
        expect(attempts.size() == before, "retry ran before its deadline");
        clock.advance(2s); // polling may arrive one second after expiry
        controller.pollHealth();
        expect(attempts.size() == before + 1U &&
            attempts[before] - attempts[before - 1U] <= 30s,
            "retry deadline plus admission missed the actual native attempt bound");
    }
    expectState(controller, ConnectionState::Online);
}

void allCoolingCandidatesStillGetOneBoundedRecoveryProbe()
{
    FakeClock clock; FakeVpnAgent agent; SingleTunnelAgentAdapter adapter{agent};
    for (const auto& candidate : candidates())
        agent.scriptConnectResults(candidate.id, {AgentConnectResult::failure("unreachable")});
    FailoverController controller(candidates(), fastPolicy(), adapter, clock);
    controller.connect();
    expect(connectsSince(agent, 0U).size() == 3U && controller.automaticRecoveryPending(),
        "fixture did not exhaust the candidate pass");
    clock.advance(3s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(connectsSince(agent, 0U).size() == 4U && controller.activeCandidate()->id == "candidate-primary",
        "all cooling entries prevented the bounded network recovery probe");
}

void postOnlineEgressFailureRetainsEntryWithoutReserveProof()
{
    FakeClock clock; FakeVpnAgent agent; SingleTunnelAgentAdapter adapter{agent};
    FailoverController controller({candidates().front()}, fastPolicy(), adapter, clock);
    connectAndObserveOnline(controller);
    auto failure = legacyEgressFailure();
    controller.onHealthSample(failure);
    expect(controller.state() == ConnectionState::Online &&
        controller.lastErrorCode().empty() && !controller.automaticRecoveryPending() &&
        agent.isKillSwitchEnabled(),
        "diagnostic outage without a proven reserve did not retain the protected entry");
    clock.advance(120s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(connectsSince(agent, 0U).size() == 1U && controller.lastErrorCode().empty(),
        "server-side recovery reconnected the entry or retained the outage error");
}

void freshEgressProofClearsAnAlreadyConfirmedEgressOutage()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    const auto plan = candidates();
    FailoverController controller(plan, fastPolicy(), adapter, clock);
    controller.connect();
    controller.onHealthSample(onlineTraffic(256U, 1024U));
    expectState(controller, ConnectionState::Online);
    const auto active = adapter.activeTunnel();
    auto failure = onlineTraffic(256U, 1024U);
    failure.dnsHealthy = false;
    failure.egressProbeHealthy = false;
    failure.egressCheckFailed = true;
    controller.onHealthSample(failure);
    clock.advance(2s);
    auto restored = onlineTraffic(256U, 1024U);
    restored.probeFresh = true;
    controller.onHealthSample(restored);
    for (std::uint64_t sample = 1U; sample <= 10U; ++sample) {
        clock.advance(2s);
        auto receive = failure;
        receive.rxBytes += sample;
        receive.egressCheckFailed = false;
        controller.onHealthSample(receive);
        expect(adapter.activeTunnel() == active && controller.state() == ConnectionState::Online,
            "a latched egress timeout replaced the tunnel after a fresh end-to-end success");
    }
}

void diagnosticOutageWaitsForCurrentIndependentReserveProof()
{
    for (const bool legacyReply : {false, true})
    for (const int reserveEvidence : {0, 1, 2, 3, 4, 5}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
        connectAndObserveOnline(controller);
        const auto active = agent.activeTunnel();
        const auto reserve = controller.standbyTunnelHandle();
        const auto generation = controller.activeGeneration();
        const auto events = agent.inner.events().size();
        auto failed = legacyReply ? legacyEgressFailure() : HealthSnapshot::online();
        failed.dnsHealthy = false;
        failed.egressProbeHealthy = false;
        failed.egressCheckFailed = true;
        auto proof = HealthSnapshot::online();
        if (reserveEvidence == 1) proof = failed;
        if (reserveEvidence == 2) proof.telemetryAvailable = false;
        if (reserveEvidence == 3) { proof.probeFresh = true; proof.dnsHealthy = false; }
        if (reserveEvidence == 4) { proof.probeFresh = true; proof.egressProbeHealthy = false; }
        if (reserveEvidence == 5) { proof.probeFresh = true; proof.nativeAuthenticated = false; }
        agent.inner.scriptHealth("candidate-standby", proof);

        for (int sample = 0; sample < 3; ++sample) {
            clock.advance(legacyReply ? 120s : 1s);
            const auto reads = agent.healthReads;
            controller.onHealthSample(failed);
            expect(agent.healthReads == reads + 1U,
                "diagnostic decision did not observe the reserve exactly once");
            expectState(controller, ConnectionState::Online);
            expect(agent.activeTunnel() == active && controller.activeGeneration() == generation &&
                controller.standbyTunnelHandle() == reserve &&
                agent.inner.events().size() == events &&
                controller.switchSequence() == 0U && controller.automaticSwitchesInWindow() == 0U &&
                controller.requestAttempts() == 0U && !controller.automaticRecoveryPending() &&
                controller.lastErrorCode().empty(),
                "failed, stale or unknown reserve proof churned entry ownership or budgets");
        }

        auto liveReserve = HealthSnapshot::online();
        liveReserve.probeFresh = true;
        agent.inner.scriptHealth("candidate-standby", liveReserve);
        controller.onHealthSample(failed);
        expectState(controller, ConnectionState::Online);
        expect(controller.activeCandidate()->id == "candidate-standby" &&
            controller.switchSequence() == 1U &&
            controller.automaticSwitchesInWindow() == (legacyReply ? 0U : 1U) &&
            controller.lastSwitchReason() == FailoverController::SwitchReason::ConfirmedProbeFailure,
            "a later fresh independent reserve proof did not permit bounded promotion");
        expect(!agent.genericPrepareWithActive,
            "diagnostic outage used generic entry replacement");
    }
}

void diagnosticOutageLogsPeriodicHoldWithoutRouteOperations()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    auto unproven = HealthSnapshot::online();
    unproven.probeAgeMilliseconds = 46000U;
    agent.inner.scriptHealth("candidate-standby", unproven);
    const auto active = agent.activeTunnel();
    const auto reserve = controller.standbyTunnelHandle();
    const auto generation = controller.activeGeneration();
    const auto events = agent.inner.events();

    // Capture only post-Online handling. Retain the small trace under TEMP as
    // test evidence; never recursively delete an environment-derived path.
    const auto temporary = std::filesystem::canonical(std::filesystem::temp_directory_path());
#ifdef _WIN32
    const auto root = temporary.root_name().native();
    expect(root.size() == 2U && root[1] == L':' && root[0] != L'W' && root[0] != L'w',
        "diagnostic test TEMP must resolve to a local drive other than read-only W");
#endif
    const auto name = "devour-failover-egress-diagnostics-" +
        std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    std::filesystem::path parent;
    for (unsigned attempt = 0U; attempt != 64U; ++attempt) {
        const auto candidate = temporary / (name + "-" + std::to_string(attempt));
        if (std::filesystem::create_directory(candidate)) {
            parent = std::filesystem::canonical(candidate);
            break;
        }
    }
    expect(!parent.empty() && parent.parent_path() == temporary,
        "unable to create an isolated diagnostic trace under resolved TEMP");
    const auto directory = parent / "diagnostics";
    struct StopDiagnostics final {
        ~StopDiagnostics() { devour::diagnostics::stop(); }
    } stopDiagnostics;
    devour::diagnostics::stop();
    expect(devour::diagnostics::start({directory, devour::diagnostics::Role::Client}),
        "private diagnostic capture did not start");
    // This positive control makes an empty or disabled capture fail the test.
    devour::diagnostics::record(devour::diagnostics::Event::ProcessStarted);
    for (unsigned sample = 0U; sample != 11U; ++sample) {
        unproven.probeAgeMilliseconds = 46000U + sample * 1000U;
        agent.inner.scriptHealth("candidate-standby", unproven);
        controller.onHealthSample(legacyEgressFailure());
        expectState(controller, ConnectionState::Online);
        clock.advance(1s);
    }
    devour::diagnostics::stop();
    const auto status = devour::diagnostics::status();
    expect(!status.active && !status.writeFailed && status.dropped == 0U,
        "diagnostic capture failed or dropped the tested route-operation trace");
    std::ifstream input(directory / "diagnostic-current.jsonl", std::ios::binary);
    expect(static_cast<bool>(input), "captured diagnostic trace could not be read");
    const std::string trace{
        std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    expect(trace.find("\"event\":\"process_started\"") != std::string::npos,
        "diagnostic positive control was not flushed");
    constexpr std::string_view decision = "\"event\":\"route_switch_decision\"";
    const auto hold = trace.find(decision);
    const auto repeated = hold == std::string::npos ? hold : trace.find(decision, hold + 1U);
    expect(hold != std::string::npos && repeated != std::string::npos &&
            trace.find(decision, repeated + 1U) == std::string::npos &&
            trace.find("\"switch_decision\":11", hold) < trace.find('\n', hold) &&
            trace.find("\"switch_decision\":11", repeated) < trace.find('\n', repeated) &&
            trace.find("\"health_window_milliseconds\":10000", repeated) < trace.find('\n', repeated) &&
            trace.find("\"probe_age_milliseconds\":56000", repeated) < trace.find('\n', repeated) &&
            trace.find("\"event\":\"route_switched\"") == std::string::npos,
        "the diagnostic hold was missing, duplicated or logged as a route operation");
    expect(agent.activeTunnel() == active && controller.standbyTunnelHandle() == reserve &&
            controller.activeGeneration() == generation && agent.inner.events() == events &&
            controller.switchSequence() == 0U && controller.automaticSwitchesInWindow() == 0U &&
            !controller.automaticRecoveryPending(),
        "captured diagnostic failures changed ownership, destroyed paths, or spent failover budget");
}

void diagnosticOutageReplacesDeadReserveAfterBackoff()
{
    for (const int reserveFailure : {0, 1, 2}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        auto plan = standbyCandidates();
        auto replacement = plan.back();
        replacement.id = "candidate-replacement";
        replacement.entryCode = "enx4";
        replacement.faultDomain = "enx/rack-d";
        replacement.priority = 950U;
        plan.push_back(replacement);
        FailoverController controller(plan, fastPolicy(), agent, clock);
        connectAndObserveOnline(controller);
        const auto active = agent.activeTunnel();
        const auto reserve = controller.standbyTunnelHandle();
        const auto generation = controller.activeGeneration();
        const auto events = agent.inner.events().size();
        expect(active && reserve, "diagnostic reserve replacement fixture did not prepare both paths");
        if (reserveFailure == 0) agent.reservePathState = PathState::Failed;
        if (reserveFailure == 1) agent.reservePathState = PathState::Stopped;
        auto dead = HealthSnapshot::hardFailureSample();
        dead.errorCode = "engine_exited";
        if (reserveFailure != 2) dead.telemetryAvailable = false;
        agent.inner.scriptHealth("candidate-standby", dead);
        auto outage = legacyEgressFailure();
        controller.onHealthSample(outage);
        expectState(controller, ConnectionState::Online);
        expect(!controller.standbyTunnelHandle() && agent.activeTunnel() == active &&
            agent.inner.liveTunnelCount() == 1U && controller.activeGeneration() == generation &&
            agent.inner.events().size() == events + 1U &&
            agent.inner.events().back() == "drop-standby:candidate-standby",
            "diagnostic hold retained a definitively dead reserve or retired the active path");
        agent.reservePathState.reset();
        clock.advance(29s);
        controller.onHealthSample(outage);
        expect(!controller.standbyTunnelHandle() && agent.inner.events().size() == events + 1U,
            "diagnostic reserve replacement bypassed prepare backoff");
        clock.advance(1s);
        controller.onHealthSample(outage);
        expect(controller.standbyCandidate() && controller.standbyCandidate()->id == replacement.id &&
            controller.standbyTunnelHandle() != reserve && agent.inner.liveTunnelCount() == 2U &&
            agent.activeTunnel() == active && controller.activeGeneration() == generation &&
            controller.switchSequence() == 0U && controller.automaticSwitchesInWindow() == 0U &&
            !agent.genericPrepareWithActive && !controller.automaticRecoveryPending(),
            "diagnostic hold did not replenish the reserve without switching the active path");
        const auto replenished = controller.standbyTunnelHandle();
        const auto replenishedEvents = agent.inner.events().size();
        agent.inner.scriptHealth(replacement.id, outage);
        clock.advance(120s);
        controller.onHealthSample(outage);
        expect(controller.standbyTunnelHandle() == replenished &&
            agent.inner.events().size() == replenishedEvents && agent.activeTunnel() == active,
            "unproven replacement reserve churned during a shared diagnostic outage");
    }
}

void nativeFailureAfterDiagnosticHoldStillRecovers()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    auto failed = legacyEgressFailure();
    controller.onHealthSample(failed);
    expectState(controller, ConnectionState::Online);
    failed = HealthSnapshot::hardFailureSample();
    failed.errorCode = "engine_exited";
    controller.onHealthSample(failed);
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate()->id == "candidate-standby" &&
        controller.lastSwitchReason() == FailoverController::SwitchReason::HardFailure,
        "diagnostic hold suppressed a subsequent actual engine failure");
}

void diagnosticHoldPreservesEstablishedPeerForRestoredEgress()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    controller.connect();
    controller.onHealthSample(onlineTraffic(100U, 100U));
    const auto generation = controller.activeGeneration();
    auto failed = legacyEgressFailure();
    controller.onHealthSample(failed);
    expectState(controller, ConnectionState::Online);

    clock.advance(120s);
    auto restored = onlineTraffic(356U, 356U);
    restored.nativeAuthenticated = false;
    restored.handshakeAgeBucket = 3U;
    restored.probeFresh = true;
    controller.onHealthSample(restored);
    expectState(controller, ConnectionState::Online);
    expect(controller.activeGeneration() == generation && controller.switchSequence() == 0U &&
        controller.lastErrorCode().empty() && controller.consecutiveFailures() == 0U,
        "restored egress with an old handshake lost the established peer or churned entries");
}

void unknownObservationClearsTemporaryCountryWithoutEntryChurn()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    auto healthy = onlineTraffic(100U, 100U);
    healthy.probeFresh = true;
    healthy.actualExitRegion = "dk";
    controller.onHealthSample(healthy);
    expect(controller.lastHealthSample().actualExitRegion == "dk",
        "a direct current health sample did not retain its country observation");
    const auto active = controller.activeGeneration();
    HealthSnapshot unknown;
    unknown.telemetryAvailable = false;
    controller.onHealthSample(unknown);
    expectState(controller, ConnectionState::Online);
    expect(controller.activeGeneration() == active && controller.switchSequence() == 0U &&
            controller.lastHealthSample().actualExitRegion.empty() &&
            !controller.lastHealthSample().telemetryAvailable,
        "unknown telemetry retained old country evidence or churned the established path");
}

void diagnosticOutageCannotRetainAnUnownedActiveTunnel()
{
    for (const bool healthyCachedSample : {false, true}) {
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    FailoverController controller(standbyCandidates(), fastPolicy(), agent, clock);
    connectAndObserveOnline(controller);
    agent.destroy(*agent.activeTunnel());
    auto stale = healthyCachedSample ? HealthSnapshot::online() : legacyEgressFailure();
    controller.onHealthSample(stale);
    expect(!controller.activeCandidate() || controller.activeCandidate()->id != "candidate-primary",
        "a stale diagnostic observation retained a tunnel the agent no longer owns");
    }
}

void freshNativePeerEvidenceDominatesFailedPayloadReplies()
{
    for (const bool awg : {false, true}) {
        FakeClock clock;
        FakeMultiTunnelAgent agent;
        auto plan = candidates();
        plan.front().protocol = awg ? "amneziawg" : "wg_adaptive";
        FailoverController controller(plan, fastPolicy(), agent, clock);
        expect(controller.setStandbyEligibleCandidateIds({}), "disable reserve for native liveness test");
        controller.connect();
        auto sample = onlineTraffic(100U, 100U);
        if (awg) sample.counterIdentity.provenance =
            devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer;
        sample.handshakeAgeBucket = 2U;
        controller.onHealthSample(sample);
        const auto generation = controller.activeGeneration();
        const auto active = agent.activeTunnel();
        for (unsigned step = 0U; step != 72U; ++step) {
            clock.advance(5s);
            sample.txBytes += 256U;
            sample.dnsHealthy = false;
            sample.egressProbeHealthy = false;
            controller.onHealthSample(sample);
            expectState(controller, ConnectionState::Online);
        }
        expect(agent.activeTunnel() == active && controller.activeGeneration() == generation &&
                controller.switchSequence() == 0U && controller.consecutiveFailures() == 0U &&
                controller.automaticSwitchesInWindow() == 0U && !controller.automaticRecoveryPending(),
            "fresh native peer response lost to sustained payload silence or failed diagnostics");
    }
}

void egressOptimizationUsesSeparateRateLimitAndKeepsStablePresentation()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan.erase(plan.begin() + 1);
    plan.push_back({.id = "candidate-third", .entryCode = "fourth",
        .protocol = "wg_adaptive", .priority = 950, .faultDomain = "fourth/rack-d"});
    auto policy = fastPolicy();
    policy.maxAutomaticSwitches = 1U;
    FailoverController controller(plan, policy, agent, clock);
    connectAndObserveOnline(controller);
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expect(controller.automaticSwitchesInWindow() == 1U &&
            controller.standbyCandidate() && controller.standbyCandidate()->id == "candidate-third",
        "fixture did not exhaust native budget with an independently ready reserve");
    std::size_t busyNotifications = 0U;
    controller.setStateObserver([&] {
        if (controller.state() == ConnectionState::Selecting ||
            controller.state() == ConnectionState::Connecting ||
            controller.state() == ConnectionState::Switching) {
            ++busyNotifications;
        }
    });
    bool observedOptimization = false;
    agent.afterPromotion = [&] {
        observedOptimization = true;
        expectState(controller, ConnectionState::Online);
        expect(controller.egressOptimizationInProgress() &&
                controller.standbyState() != StandbyState::Promoting,
            "egress optimization exposed a busy or takeover presentation");
    };
    auto proof = HealthSnapshot::online();
    proof.probeFresh = true;
    agent.inner.scriptHealth("candidate-third", proof);
    const auto diagnostic = legacyEgressFailure();
    controller.onHealthSample(diagnostic);
    expectState(controller, ConnectionState::Online);
    expect(observedOptimization && busyNotifications == 0U &&
            !controller.egressOptimizationInProgress() && controller.switchSequence() == 2U &&
            controller.activeCandidate()->id == "candidate-third" &&
            controller.automaticSwitchesInWindow() == 1U &&
            controller.standbyCandidate() && controller.standbyCandidate()->id == "candidate-standby",
        "native budget blocked optimization or optimization cooled the previous live entry");
    agent.inner.scriptHealth("candidate-standby", proof);
    const auto active = agent.activeTunnel();
    controller.onHealthSample(diagnostic);
    clock.advance(59s);
    controller.onHealthSample(diagnostic);
    expectState(controller, ConnectionState::Online);
    expect(agent.activeTunnel() == active && controller.switchSequence() == 2U &&
            controller.automaticSwitchesInWindow() == 1U && !controller.automaticRecoveryPending(),
        "optimization rate limit retired the active entry or spent native failover budget");
    clock.advance(1s);
    controller.onHealthSample(diagnostic);
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate()->id == "candidate-standby" &&
            controller.switchSequence() == 3U && controller.automaticSwitchesInWindow() == 1U &&
            busyNotifications == 0U,
        "independent optimization bound did not permit a later stable promotion");
    controller.setProtectedAttemptVeto([] { return true; });
    controller.onHealthSample(diagnostic);
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && !controller.automaticRecoveryPending() &&
            controller.switchSequence() == 3U,
        "policy veto on optional optimization terminated a live established entry");
}

void liveEntryDropReplayPromotesAndAppliesReturnPolicy()
{
    enum class Fault { ClientToEntry, BothDirections, EntryToClient, Brief, StaleProof, FailedProof };
    using CounterProvenance = devour::traffic::TrafficCounterProvenance;
    for (const auto& [primaryProtocol, reserveProtocol] : {
            std::pair{"wg_adaptive", "wg_adaptive"},
            std::pair{"amneziawg", "amneziawg"},
            std::pair{"wg_adaptive", "hy2_adaptive"},
            std::pair{"hy2_adaptive", "hy2_adaptive"}}) {
        for (const auto fault : {Fault::ClientToEntry, Fault::BothDirections, Fault::EntryToClient,
                Fault::Brief, Fault::StaleProof, Fault::FailedProof}) {
            for (const bool preempt : {false, true}) {
                auto plan = standbyCandidates();
                plan[0].protocol = primaryProtocol;
                plan[2].protocol = reserveProtocol;
                plan[1].priority = 950;
                auto policy = fastPolicy();
                policy.minimumDwell = preempt ? 60s : 0s;
                policy.preemptToPrimary = preempt;
                FakeClock clock;
                DedicatedStandbyAgent agent;
                agent.candidateStandbySupport = [](const Candidate&) {
                    return devour::failover::StandbySupportStatus{true, StandbyUnavailableReason::None};
                };
                FailoverController controller(plan, policy, agent, clock);
                auto active = onlineTraffic(32000U, 45000U);
                active.handshakeAgeBucket = 2U;
                if (plan[0].protocol == "amneziawg")
                    active.counterIdentity.provenance = CounterProvenance::AmneziaWireGuardPeer;
                if (plan[0].protocol == "hy2_adaptive") {
                    active.counterIdentity = {};
                    active.peerStatisticsAvailable = false;
                    active.receiveRequired = false;
                    active.rxObserved = false;
                }
                auto reserve = HealthSnapshot::online();
                reserve.probeFresh = true;
                reserve.probeAgeMilliseconds = fault == Fault::StaleProof || fault == Fault::ClientToEntry ? 46000U : 5000U;
                if (fault == Fault::FailedProof) {
                    reserve.egressProbeHealthy = false;
                    reserve.probeFresh = false;
                    reserve.probeAgeMilliseconds.reset();
                }
                if (plan[2].protocol == "hy2_adaptive") {
                    reserve.peerStatisticsAvailable = false;
                    reserve.receiveRequired = false;
                    reserve.rxObserved = false;
                }
                agent.inner.scriptHealth("candidate-primary", active);
                agent.inner.scriptHealth("candidate-standby", reserve);
                controller.connect();
                agent.inner.disableKillSwitch();
                controller.pollHealth();
                const auto oldHandle = agent.activeTunnel();
                const auto reserveHandle = controller.standbyTunnelHandle();
                expect(controller.standbyState() == StandbyState::Ready && reserveHandle &&
                    controller.standbyProofAgeMilliseconds() == reserve.probeAgeMilliseconds,
                    "the pre-fault reserve did not authenticate or publish proof age");

                unsigned refreshRequests = 0U;
                agent.onStandbyProofRequest = [&](const auto handle) {
                    expect(handle == reserveHandle, "on-demand proof used the wrong reserve");
                    ++refreshRequests;
                };
                const auto faultAt = clock.now();
                const auto observeCycle = [&](const bool failed, const bool confirmed) {
                    if (fault != Fault::BothDirections) active.txBytes += 148U;
                    // This directional case still receives authenticated entry traffic.
                    if (fault == Fault::ClientToEntry || fault == Fault::Brief) active.rxBytes += 92U;
                    active.dnsHealthy = fault != Fault::ClientToEntry || !failed;
                    active.egressProbeHealthy = !failed;
                    active.probeFresh = !failed;
                    active.egressCheckFailed = confirmed;
                    agent.inner.scriptHealth("candidate-primary", active);
                    controller.pollHealth();
                };
                clock.advance(3s);
                observeCycle(true, false);
                expect(agent.activeTunnel() == oldHandle && controller.switchSequence() == 0U && refreshRequests == 0U,
                    "a single failed cycle moved traffic or triggered a reserve proof");
                const bool captureNeedsProof = fault == Fault::StaleProof && plan[2].protocol == "hy2_adaptive";
                if (captureNeedsProof) {
                    reserve.nativeAuthenticated = false;
                    agent.inner.scriptHealth("candidate-standby", reserve);
                    agent.reservePathState = PathState::Preparing;
                }
                clock.advance(3s);
                const auto confirmedAt = clock.now();
                observeCycle(fault != Fault::Brief, fault != Fault::Brief);
                if (fault == Fault::Brief) {
                    clock.advance(15s);
                    controller.pollHealth();
                    expect(agent.activeTunnel() == oldHandle && controller.switchSequence() == 0U &&
                        controller.standbyTunnelHandle() == reserveHandle && refreshRequests == 0U,
                        "one failed cycle followed by HTTPS success disturbed the working pair");
                    continue;
                }
                if (fault == Fault::ClientToEntry) {
                    expect(agent.activeTunnel() == oldHandle && refreshRequests == 1U,
                        "the outage did not request fresh proof on the exact reserve");
                    reserve.probeAgeMilliseconds = 0U;
                    agent.inner.scriptHealth("candidate-standby", reserve);
                    clock.advance(1s);
                    // Bound probe telemetry is briefly unavailable. Entry RX
                    // continues but supplies no new proof of working egress.
                    observeCycle(true, false);
                }
                if (fault == Fault::StaleProof || fault == Fault::FailedProof) {
                    expect(agent.activeTunnel() == oldHandle && controller.switchSequence() == 0U &&
                        controller.standbyState() == (captureNeedsProof ? StandbyState::Preparing : StandbyState::Ready) &&
                        refreshRequests == 1U,
                        "an unproven reserve moved traffic or did not start one immediate refresh");
                    clock.advance(1s);
                    observeCycle(true, true);
                    expect(refreshRequests == 1U && controller.switchSequence() == 0U,
                        "polling repeated the proof request or promoted before its result");
                    if (fault == Fault::StaleProof) {
                        reserve.probeAgeMilliseconds = 0U;
                        reserve.nativeAuthenticated = true;
                        agent.reservePathState.reset();
                        agent.inner.scriptHealth("candidate-standby", reserve);
                        clock.advance(1s);
                        observeCycle(true, true);
                    } else {
                        const auto expectedColdDelay = preempt ? 15s : 10s;
                        // A sampling gap after confirmation must not renew the
                        // hold. No newer successful active HTTPS proof exists.
                        active.egressCheckFailed = false;
                        agent.inner.scriptHealth("candidate-primary", active);
                        clock.advance(expectedColdDelay - 2s);
                        controller.pollHealth();
                        expect(agent.activeTunnel() == oldHandle && controller.switchSequence() == 0U,
                            "an unproven reserve bypassed the protected cold recovery delay");
                        clock.advance(1s);
                        controller.pollHealth();
                        expect(controller.switchSequence() == 1U &&
                            clock.now() - confirmedAt == expectedColdDelay && refreshRequests == 1U &&
                            agent.activeTunnel() != oldHandle && agent.activeTunnel() != reserveHandle &&
                            controller.lastSwitchReason() == FailoverController::SwitchReason::ConfirmedProbeFailure,
                            "failed reserve proof stranded the active or authorized a warm promotion");
                        controller.pollHealth();
                        expect(controller.automaticSwitchesInWindow() == 1U && !agent.genericPrepareWithActive,
                            "the cold fallback skipped switch accounting or used the known-dead active");
                        continue;
                    }
                }
                expect(agent.activeTunnel() == reserveHandle && clock.now() - faultAt <= 10s &&
                    controller.lastSwitchReason() == FailoverController::SwitchReason::ConfirmedProbeFailure &&
                    controller.automaticSwitchesInWindow() == 1U && controller.lastHealthSample().egressVerified(),
                    "the confirmed directional failure did not restore HTTPS on the exact reserve within 10 seconds");
                const auto& inputs = controller.lastSwitchHealthInputs();
                expect(inputs.nativeAuthenticated && inputs.handshakeAgeBucket == 2U &&
                    inputs.probeState == (fault == Fault::ClientToEntry ? 2U : 3U) &&
                    (plan[0].protocol == "hy2_adaptive" || inputs.peerRxDelta == (fault == Fault::ClientToEntry ? 2U : 1U)),
                    "switch diagnostics lost the fresh handshake or directional counter evidence");
                expect(controller.standbyState() == StandbyState::Ready && controller.standbyCandidate() &&
                    controller.standbyCandidate()->id == "candidate-non-wg",
                    "the backup did not acquire a new reserve in the third fault domain");

                clock.advance(117s);
                controller.pollHealth();
                expect(agent.activeTunnel() == reserveHandle, "backup flapped during the server drop");
                auto recovered = HealthSnapshot::online();
                recovered.probeFresh = true;
                recovered.probeAgeMilliseconds = 0U;
                agent.inner.scriptHealth("candidate-primary", recovered);
                clock.advance(1'683s);
                controller.pollHealth();
                controller.pollHealth();
                expect(controller.activeCandidate() && controller.activeCandidate()->id ==
                    (preempt ? "candidate-primary" : "candidate-standby"),
                    "recovery did not obey the signed preemption policy");
                expect(controller.switchSequence() == (preempt ? 2U : 1U) &&
                    (!preempt || controller.lastSwitchReason() ==
                        FailoverController::SwitchReason::PreferredPrimaryRecovered),
                    "recovery switched at the wrong time or without a preemption decision");
            }
        }
    }
}

void prooflessNativeReserveRequiresPostPromotionHttps()
{
    enum class Verification { Success, Failed, TimedOut };
    for (const auto& protocol : {"wg_adaptive", "amneziawg"}) {
        for (const auto verification : {Verification::Success, Verification::Failed, Verification::TimedOut}) {
            FakeClock clock;
            DedicatedStandbyAgent agent;
            agent.candidateStandbySupport = [](const Candidate&) {
                return devour::failover::StandbySupportStatus{true, StandbyUnavailableReason::None};
            };
            auto plan = standbyCandidates();
            plan.front().protocol = protocol;
            plan.back().protocol = protocol;
            plan[1].priority = 950;
            FailoverController controller(plan, fastPolicy(), agent, clock);
            auto active = onlineTraffic(32'000U, 45'000U);
            auto reserve = onlineTraffic(512U, 256U);
            active.handshakeAgeBucket = reserve.handshakeAgeBucket = 2U;
            if (plan.front().protocol == "amneziawg") {
                active.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer;
                reserve.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer;
            }
            active.probeFresh = true;
            reserve.egressProbeHealthy = false;
            reserve.lastProofError = 12175U;
            agent.inner.scriptHealth(plan.front().id, active);
            agent.inner.scriptHealth(plan.back().id, reserve);
            connectAndObserveOnline(controller);
            const auto primaryHandle = agent.activeTunnel();
            const auto reserveHandle = controller.standbyTunnelHandle();
            expect(reserveHandle && controller.standbyState() == StandbyState::Ready &&
                    !controller.standbyProofAgeMilliseconds() && !controller.standbyEgressVerified() &&
                    controller.standbyLastProofError() == 12175U,
                "the reserve must be natively Ready with no successful HTTPS proof before the fault");

            unsigned refreshRequests = 0U;
            agent.onStandbyProofRequest = [&](const auto handle) {
                expect(handle == reserveHandle, "refresh targeted the wrong reserve");
                ++refreshRequests;
            };
            active.probeFresh = false;
            active.egressProbeHealthy = false;
            active.egressCheckFailed = true;
            agent.inner.scriptHealth(plan.front().id, active);
            controller.pollHealth();
            clock.advance(9s);
            controller.pollHealth();
            expect(agent.activeTunnel() == primaryHandle && controller.switchSequence() == 0U && refreshRequests == 1U,
                "unproven reserve bypassed its proof window or refreshed on each sample");

            clock.advance(1s);
            controller.pollHealth();
            expect(agent.activeTunnel() == reserveHandle && controller.switchSequence() == 1U &&
                    controller.state() != ConnectionState::Online && refreshRequests == 1U,
                "bounded handover failed to choose and verify the previously authenticated reserve");
            expectGuardNeverReleased(agent.inner);

            if (verification == Verification::Success) {
                reserve.egressProbeHealthy = true;
                reserve.probeFresh = true;
                reserve.probeAgeMilliseconds = 0U;
                agent.inner.scriptHealth(plan.back().id, reserve);
            } else if (verification == Verification::Failed) {
                reserve.egressCheckFailed = true;
                agent.inner.scriptHealth(plan.back().id, reserve);
            }
            for (unsigned second = 1U; second <= 8U; ++second) {
                clock.advance(1s);
                controller.pollHealth();
                expectGuardNeverReleased(agent.inner);
                if (verification == Verification::Failed && second == 1U) {
                    expect(agent.activeTunnel() && agent.activeTunnel() != reserveHandle,
                        "an explicit failed HTTPS result did not immediately retire the promoted path");
                }
                if (verification == Verification::TimedOut && second < 5U) {
                    expect(agent.activeTunnel() == reserveHandle && controller.state() != ConnectionState::Online,
                        "the promoted path left HTTPS verification before its deadline");
                }
                if (verification == Verification::TimedOut && second == 5U) {
                    expect(agent.activeTunnel() && agent.activeTunnel() != reserveHandle,
                        "an unanswered HTTPS check exceeded the five-second verification deadline");
                }
            }
            expectState(controller, ConnectionState::Online);
            expect(controller.activeCandidate() && controller.activeCandidate()->id ==
                (verification == Verification::Success ? plan.back().id : plan[1].id),
                "failed or missing post-promotion HTTPS did not recover to the independent next entry");
            expect(agent.activeTunnel() != primaryHandle && !agent.genericPrepareWithActive &&
                    !controller.automaticRecoveryPending(),
                "verification recovered through the failed entry, attempted concurrent cold prepare or left retry debt");
        }
    }
}

void live0519ProvisionalHandoverKeepsIndependentReserve()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan[1].priority = 950;
    plan[1].protocol = plan.front().protocol;
    auto policy = fastPolicy();
    policy.candidateCooldown = 60s;
    policy.minimumDwell = 60s;
    policy.preemptToPrimary = true;
    FailoverController controller(plan, policy, agent, clock);
    auto proven = onlineTraffic(32'000U, 45'000U);
    proven.handshakeAgeBucket = 2U;
    proven.probeFresh = true;
    proven.probeAgeMilliseconds = 0U;
    auto nativeOnly = proven;
    nativeOnly.probeFresh = false;
    nativeOnly.probeAgeMilliseconds.reset();
    nativeOnly.egressProbeHealthy = false;
    nativeOnly.lastProofError = 12175U;
    agent.inner.scriptHealth(plan.front().id, proven);
    agent.inner.scriptHealth(plan.back().id, nativeOnly);
    agent.inner.scriptHealth(plan[1].id, proven);
    connectAndObserveOnline(controller);
    const auto primary = agent.activeTunnel();
    const auto reserve = controller.standbyTunnelHandle();
    expect(reserve && controller.standbyState() == StandbyState::Ready,
        "12:13 replay started without the native reserve");
    clock.advance(60s);

    // 12:13:30Z: the old entry still authenticates, but its forwarding is down.
    auto outage = nativeOnly;
    outage.egressCheckFailed = true;
    agent.inner.scriptHealth(plan.front().id, outage);
    controller.pollHealth();
    clock.advance(9s);
    controller.pollHealth();
    expect(agent.activeTunnel() == primary && controller.switchSequence() == 0U,
        "native-only reserve bypassed the emergency proof hold");

    // 12:13:40–42Z: emergency promotion, then proof on the newly active path.
    clock.advance(1s);
    controller.pollHealth();
    expect(agent.activeTunnel() == reserve && controller.switchSequence() == 1U &&
            controller.state() == ConnectionState::Connecting,
        "emergency handover did not require active-path verification");
    clock.advance(1s);
    agent.inner.scriptHealth(plan.back().id, proven);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    const auto independent = controller.standbyTunnelHandle();
    expect(independent && controller.standbyCandidate() && controller.standbyCandidate()->id == plan[1].id,
        "promoted entry did not acquire the independent third reserve");
    const auto afterHandover = agent.inner.events().size();

    // 12:14:41–59Z: the old product dropped this reserve and returned into
    // the fault. Even a socket that authenticates afresh cannot do so now.
    agent.inner.scriptHealth(plan.front().id, nativeOnly);
    clock.advance(60s);
    controller.pollHealth();
    clock.advance(19s);
    controller.pollHealth();
    clock.advance(1'718s);
    controller.pollHealth();
    const auto& events = agent.inner.events();
    expect(agent.activeTunnel() == reserve && controller.switchSequence() == 1U &&
            controller.standbyTunnelHandle() == independent &&
            std::none_of(events.begin() + static_cast<std::ptrdiff_t>(afterHandover), events.end(),
                [&](const auto& event) {
                    return event == "drop-standby:" + plan[1].id ||
                        event == "prepare-standby:" + plan.front().id;
                }),
        "the failed entry displaced the working third reserve before the 30-minute cooldown");

    // At 30 minutes a single reserve slot may be restaged for the preferred
    // entry. An unproved or stale path can never take the active route.
    clock.advance(2s);
    controller.pollHealth();
    controller.pollHealth();
    expect(controller.standbyCandidate() && controller.standbyCandidate()->id == plan.front().id &&
            controller.standbyState() == StandbyState::Ready && agent.activeTunnel() == reserve,
        "authenticated but unproved preferred entry bypassed the elective gate");
    clock.advance(5min);
    controller.pollHealth();
    expect(agent.activeTunnel() == reserve && controller.switchSequence() == 1U,
        "waiting longer authorized an elective return without proof");
    proven.probeAgeMilliseconds = 46'000U;
    agent.inner.scriptHealth(plan.front().id, proven);
    controller.pollHealth();
    expect(agent.activeTunnel() == reserve && controller.switchSequence() == 1U,
        "stale egress evidence authorized an elective return");
    proven.probeAgeMilliseconds = 0U;
    agent.inner.scriptHealth(plan.front().id, proven);
    controller.pollHealth();
    expect(controller.activeCandidate() && controller.activeCandidate()->id == plan.front().id &&
            controller.switchSequence() == 2U &&
            controller.lastSwitchReason() == FailoverController::SwitchReason::PreferredPrimaryRecovered,
        "fresh proof after cooldown did not permit the elective return");
    expectGuardNeverReleased(agent.inner);
}

void freshBoundUdpProofAvoidsEmergencyHold()
{
    using devour::agent::EgressProofKind;
    FakeClock clock;
    DedicatedStandbyAgent agent;
    const auto plan = standbyCandidates();
    FailoverController controller(plan, fastPolicy(), agent, clock);
    auto proof = HealthSnapshot::online();
    proof.probeFresh = true;
    proof.probeAgeMilliseconds = 1'500U;
    proof.proofKind = EgressProofKind::BoundUdpDns;
    agent.inner.scriptHealth(plan.back().id, proof);
    connectAndObserveOnline(controller);
    const auto reserve = controller.standbyTunnelHandle();
    expect(reserve && controller.standbyEgressVerified() &&
            controller.standbyProofKind() == EgressProofKind::BoundUdpDns &&
            controller.standbyProofAgeMilliseconds() == 1'500U,
        "controller lost the bound UDP proof or its age");
    agent.onStandbyProofRequest = [](const auto) {
        throw std::runtime_error("fresh bound UDP proof required an on-demand refresh");
    };
    auto outage = HealthSnapshot::online();
    outage.egressProbeHealthy = false;
    outage.egressCheckFailed = true;
    controller.onHealthSample(outage);
    expectState(controller, ConnectionState::Online);
    expect(agent.activeTunnel() == reserve && controller.switchSequence() == 1U &&
            controller.lastSwitchReason() == FailoverController::SwitchReason::ConfirmedProbeFailure &&
            controller.lastSwitchHealthInputs().decision == 1U,
        "fresh bound UDP proof did not give a direct confirmed handover");
    expectGuardNeverReleased(agent.inner);
}

void repeatedActiveEgressFailureHoldExpiresAndTriesThirdRoute()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    const auto& third = plan[1];
    FailoverController controller(plan, fastPolicy(), agent, clock);
    auto proof = HealthSnapshot::online();
    proof.probeFresh = true;
    proof.probeAgeMilliseconds = 0U;
    proof.proofKind = devour::agent::EgressProofKind::BoundUdpDns;
    agent.inner.scriptHealth(plan.back().id, proof);
    agent.inner.scriptHealth(third.id, proof);
    connectAndObserveOnline(controller);
    const auto reserve = controller.standbyTunnelHandle();
    expect(reserve && controller.standbyEgressVerified(), "initial reserve has no independent proof");
    auto failed = HealthSnapshot::online();
    failed.dnsHealthy = failed.egressProbeHealthy = false;
    failed.egressCheckFailed = true;
    controller.onHealthSample(failed);
    expect(agent.activeTunnel() == reserve && controller.switchSequence() == 1U,
        "first egress failure did not permit a proven handover");
    controller.onHealthSample(proof);
    clock.advance(4s);
    controller.onHealthSample(failed);
    expectState(controller, ConnectionState::Degraded);
    const auto heldCandidate = controller.activeCandidate()->id;
    expect(heldCandidate == plan.back().id, "decision 18 fixture did not promote the second route");
    agent.inner.scriptHealth(heldCandidate, failed);
    clock.advance(9s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Degraded);
    expect(agent.activeTunnel() == reserve && controller.switchSequence() == 1U,
        "the repeated DNS failure did not hold the authenticated native entry");
    // An inconclusive sample cannot erase the prior confirmed outage.
    failed.egressCheckFailed = false;
    agent.inner.scriptHealth(heldCandidate, failed);
    clock.advance(1s);
    controller.pollHealth();
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == third.id &&
        agent.activeTunnel() != reserve, "decision 18 stranded an eligible third route");
    expectGuardNeverReleased(agent.inner);
}

void manifestReorderDoesNotFabricateRepeatedEgressFailure()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter(agent);
    auto plan = candidates();
    const std::string initial = plan.front().id;
    auto policy = fastPolicy();
    FailoverController controller(plan, policy, adapter, clock);
    connectAndObserveOnline(controller);
    auto failed = HealthSnapshot::online();
    failed.dnsHealthy = failed.egressProbeHealthy = false;
    failed.egressCheckFailed = true;
    controller.onHealthSample(failed);
    std::swap(plan.front().priority, plan.back().priority);
    controller.refreshConnectedPlan(plan, policy, 2U, std::nullopt, std::nullopt);
    clock.advance(1s);
    controller.onHealthSample(failed);
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == initial,
        "a different signed ordinal was mistaken for a different failed entry");
    clock.advance(9s);
    controller.onHealthSample(failed);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id != initial,
        "reordered manifest prevented a replacement after the proof hold");
}

void coldEntryDropReconnectRespectsEntryCooldownAndPreferredDwell()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan[1].priority = 950;
    auto sameEntry = plan.front();
    sameEntry.id = "candidate-primary-second-socket";
    sameEntry.priority = 710;
    sameEntry.faultDomain = "enx/other-rack";
    auto sameDomain = plan.front();
    sameDomain.id = "candidate-primary-domain-alias";
    sameDomain.priority = 720;
    sameDomain.entryCode = "enx-alias";
    plan.push_back(sameEntry);
    plan.push_back(sameDomain);
    auto policy = fastPolicy();
    policy.candidateCooldown = 60s;
    policy.minimumDwell = 31min;
    policy.preemptToPrimary = true;
    FailoverController controller(plan, policy, agent, clock);

    auto working = onlineTraffic(32'000U, 45'000U);
    working.handshakeAgeBucket = 2U;
    working.probeFresh = true;
    working.probeAgeMilliseconds = 0U;
    auto unproven = working;
    unproven.egressProbeHealthy = false;
    unproven.probeFresh = false;
    unproven.probeAgeMilliseconds.reset();
    unproven.handshakeAgeBucket = 0U;
    agent.inner.scriptHealth(plan.front().id, working);
    agent.inner.scriptHealth(plan[2].id, unproven);
    connectAndObserveOnline(controller);
    const auto primaryHandle = agent.activeTunnel();
    const auto reserveHandle = controller.standbyTunnelHandle();
    expect(reserveHandle && controller.standbyState() == StandbyState::Ready,
        "cold replay did not start with a natively authenticated reserve without egress proof");

    auto outage = unproven;
    outage.handshakeAgeBucket = 2U;
    outage.egressCheckFailed = true;
    agent.inner.scriptHealth(plan.front().id, outage);
    controller.pollHealth();
    agent.afterActivate = [&] { agent.inner.scriptHealth(plan[2].id, working); };
    clock.advance(15s);
    controller.pollHealth();
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    const auto backupHandle = agent.activeTunnel();
    expect(backupHandle && backupHandle != primaryHandle && backupHandle != reserveHandle &&
            controller.activeCandidate() && controller.activeCandidate()->id == plan[2].id &&
            controller.switchSequence() == 1U,
        "cold recovery did not reconnect to the independent entry on a fresh instance");

    const auto events = agent.inner.events().size();
    auto addedDomainAlias = sameDomain;
    addedDomainAlias.id = "candidate-primary-fresh-profile";
    addedDomainAlias.entryCode = "enx-fresh-profile";
    addedDomainAlias.priority = 705;
    for (const auto& candidate : {plan.front(), sameEntry, sameDomain, addedDomainAlias}) {
        // The old INPUT fault only blocked one NAT tuple. A newly prepared
        // socket could reach the entry again, so readiness cannot enforce cooldown.
        agent.inner.scriptHealth(candidate.id, working);
    }
    plan.push_back(addedDomainAlias);
    controller.refreshConnectedPlan(plan, policy, 2U, std::nullopt, std::nullopt);
    clock.advance(32s);
    controller.pollHealth();
    controller.pollHealth();
    for (const auto& candidate : {plan.front(), sameEntry, sameDomain, addedDomainAlias}) {
        const auto& trace = agent.inner.events();
        expect(std::none_of(trace.begin() + static_cast<std::ptrdiff_t>(events), trace.end(),
                [&](const auto& event) { return event.ends_with(":" + candidate.id); }),
            "the failed entry or a fault-domain alias was prepared or promoted inside cooldown");
    }
    expect(agent.activeTunnel() == backupHandle && controller.switchSequence() == 1U,
        "preferred-primary return immediately undid a successful cold reconnect");
    clock.advance(1'827s);
    controller.pollHealth();
    expect(agent.activeTunnel() == backupHandle && controller.switchSequence() == 1U,
        "entry cooldown expiry shortened the signed preferred-primary dwell");
    clock.advance(1s);
    controller.pollHealth();
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == plan.front().id &&
            controller.switchSequence() == 2U &&
            controller.lastSwitchReason() == FailoverController::SwitchReason::PreferredPrimaryRecovered,
        "healthy preferred primary did not return after both dwell and cooldown expired");
    expectGuardNeverReleased(agent.inner);
}

void confirmedEntryCooldownSurvivesRestartAndUserRetry()
{
    namespace record = devour::failover::failover_state_record;
    FakeClock clock;
    FakeSessionTimeSource sessionTime;
    FakeFailoverStateStore store;
    const auto context = persistentContext();
    auto plan = standbyCandidates();
    auto sameEntry = plan.front();
    sameEntry.id = "candidate-entry-alias";
    sameEntry.faultDomain = "enx/other-rack";
    auto sameDomain = plan.front();
    sameDomain.id = "candidate-domain-alias";
    sameDomain.entryCode = "enx-alias";
    plan.push_back(sameEntry);
    plan.push_back(sameDomain);
    auto policy = fastPolicy();
    policy.candidateCooldown = 31min;
    {
        DedicatedStandbyAgent agent;
        FailoverController controller(plan, policy, agent, clock, context, store, sessionTime);
        connectAndObserveOnline(controller);
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expect(controller.activeCandidate() && controller.activeCandidate()->id == "candidate-standby",
            "confirmed entry failure did not switch to an independent entry");
        controller.disconnect();
    }
    const auto saved = store.load(context);
    expect(saved.state && saved.state->failedEntries.size() == 1U &&
            saved.state->failedEntries.front().remainingSeconds == 1'860U,
        "confirmed entry cooldown ignored the longer signed interval or was not persisted");
    const auto bytes = record::serialize(context, {saved.revision, *saved.state});
    const auto reread = record::parse(context, bytes);
    expect(reread && reread->revision == saved.revision && record::sameState(reread->state, *saved.state),
        "failed entry or fault-domain identity was lost during record encoding");

    clock.advance(30min);
    sessionTime.advance(30min);
    DedicatedStandbyAgent restartedAgent;
    FailoverController restarted(plan, policy, restartedAgent, clock, context, store, sessionTime);
    expect(restarted.setEligibleCandidateIds({plan.front().id, sameEntry.id, sameDomain.id}),
        "could not constrain the restart fixture to the failed entry and fault domain");
    restarted.connect();
    expect(!restartedAgent.activeTunnel() && !restarted.standbyTunnelHandle() &&
            engineOperationCount(restartedAgent.inner.events()) == 0U,
        "explicit reconnect cleared the confirmed entry or fault-domain quarantine after restart");

    clock.advance(1min);
    sessionTime.advance(1min);
    restarted.retry();
    restarted.pollHealth();
    expectState(restarted, ConnectionState::Online);
    expect(restartedAgent.activeTunnel().has_value(), "signed entry cooldown did not expire");
}

void exhaustedSwitchBudgetKeepsWorkingBackup()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = standbyCandidates();
    plan[1].priority = 950;
    auto policy = fastPolicy();
    policy.candidateCooldown = 0s;
    policy.minimumDwell = 60s;
    policy.preemptToPrimary = true;
    policy.maxAutomaticSwitches = 1U;
    policy.switchWindow = 45min;
    auto verified = HealthSnapshot::online();
    verified.probeFresh = true;
    verified.probeAgeMilliseconds = 0U;
    for (const auto& candidate : plan) {
        agent.inner.scriptHealth(candidate.id, verified);
    }
    FailoverController controller(plan, policy, agent, clock);
    connectAndObserveOnline(controller);
    controller.onHealthSample(HealthSnapshot::hardFailureSample());
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == plan.back().id &&
            controller.automaticSwitchesInWindow() == policy.maxAutomaticSwitches,
        "first handover did not exhaust the switch budget");
    const auto backup = agent.activeTunnel();
    clock.advance(30min);
    controller.pollHealth();
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(agent.activeTunnel() == backup && controller.switchSequence() == 1U &&
            !controller.automaticRecoveryPending(),
        "exhausted budget interrupted the working backup for preferred primary");
    expectGuardNeverReleased(agent.inner);
    clock.advance(15min + 1s);
    controller.pollHealth();
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == plan.front().id &&
            controller.switchSequence() == 2U,
        "preferred primary could not return after the switch budget expired");
    expectGuardNeverReleased(agent.inner);
}

void coldStopRecoversWithFullBudgetAndEveryEntryCooling()
{
    for (const bool keepFailing : {false, true}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter(agent);
        auto plan = candidates();
        plan.resize(2U);
        auto policy = fastPolicy();
        policy.maxAutomaticSwitches = 1U;
        policy.minimumDwell = 60s;
        policy.candidateCooldown = 5min;
        FailoverController controller(plan, policy, adapter, clock);
        connectAndObserveOnline(controller);
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
        expect(controller.activeCandidate()->id == plan.back().id &&
            controller.automaticSwitchesInWindow() == 1U, "handover did not spend the switch budget");

        auto outage = HealthSnapshot::online();
        outage.egressProbeHealthy = false;
        outage.egressCheckFailed = true;
        controller.onHealthSample(outage);
        clock.advance(10s);
        controller.onHealthSample(outage);
        expectState(controller, ConnectionState::Online);
        clock.advance(5s);
        controller.onHealthSample(outage);
        expectState(controller, ConnectionState::OfflineProtected);
        expect(controller.lastSwitchHealthInputs().decision == 2U &&
            controller.lastSwitchReason() == FailoverController::SwitchReason::ConfirmedProbeFailure &&
            controller.automaticRecoveryRemaining() == 3s && !adapter.activeTunnel(),
            "full switch budget did not cold-stop the failed payload and arm recovery");
        const auto start = agent.events().size();
        clock.advance(2s);
        controller.pollHealth();
        expect(connectsSince(agent, start).empty(), "retry occurred before its deadline");
        clock.advance(1s);
        if (!keepFailing) {
            controller.pollHealth();
            expectState(controller, ConnectionState::Online);
            expect(connectsSince(agent, start).size() == 1U &&
                controller.activeCandidate()->id == plan.front().id &&
                !controller.automaticRecoveryPending() &&
                controller.automaticSwitchesInWindow() >= policy.maxAutomaticSwitches,
                "offline recovery failed to restore a working entry through cooldown and budget");
            continue;
        }

        for (const auto& candidate : plan) {
            agent.scriptConnectResults(candidate.id,
                std::vector<AgentConnectResult>(24U, AgentConnectResult::failure("handshake_timeout")));
        }
        auto elapsed = 3s;
        for (std::size_t attempt = 1U;; ++attempt) {
            controller.pollHealth();
            expect(connectsSince(agent, start).size() == attempt,
                "a scheduled outage pass issued no attempt or exceeded its bound");
            expectState(controller, ConnectionState::OfflineProtected);
            expect(agent.isKillSwitchEnabled(), "automatic recovery released protection");
            const auto next = controller.automaticRecoveryRemaining();
            const auto expected = std::chrono::seconds(attempt < 3U ? 3U << attempt : 20U);
            expect(next == expected, "backoff did not reserve the native admission margin");
            if (elapsed >= 10min) break;
            elapsed += expected;
            clock.advance(expected);
        }
        controller.disconnect();
        const auto afterStop = agent.events().size();
        clock.advance(10min);
        controller.pollHealth();
        expectState(controller, ConnectionState::Disconnected);
        expect(!controller.automaticRecoveryPending() && connectsSince(agent, afterStop).empty() &&
            !agent.isKillSwitchEnabled(), "explicit Disconnect did not cancel scheduled retries");
    }
}

void userspaceUnknownCannotAuthenticateButRetainsAnEstablishedOwnedPath()
{
    FakeClock clock;
    FakeMultiTunnelAgent agent;
    auto policy = fastPolicy();
    policy.connectGrace = 30s;
    FailoverController controller({candidates().back()}, policy, agent, clock);
    controller.connect();
    auto unknown = HealthSnapshot::softFailure();
    unknown.engineHealthy = true;
    unknown.peerStatisticsAvailable = false;
    unknown.receiveRequired = false;
    controller.onHealthSample(unknown);
    expectState(controller, ConnectionState::Connecting);
    expect(!controller.lastGoodCandidate() && !controller.lastHealthSample().nativeAuthenticated,
        "process presence alone manufactured initial userspace authentication");
    auto alive = HealthSnapshot::online();
    alive.receiveRequired = false;
    alive.rxObserved = false;
    controller.onHealthSample(alive);
    expectState(controller, ConnectionState::Online);
    for (unsigned step = 0U; step != 60U; ++step) {
        clock.advance(5s);
        controller.onHealthSample(unknown);
        expectState(controller, ConnectionState::Online);
        expect(!controller.lastHealthSample().nativeAuthenticated,
            "retaining unknown userspace transport manufactured native authentication");
    }
    auto dead = HealthSnapshot::hardFailureSample();
    dead.errorCode = "engine_exited";
    dead.egressCheckFailed = true;
    agent.scriptHealth(candidates().back().id, dead);
    controller.onHealthSample(dead);
    expectState(controller, ConnectionState::OfflineProtected);
    expect(!agent.activeTunnel() && controller.automaticRecoveryPending() && agent.isKillSwitchEnabled(),
        "diagnostic metadata overrode an authoritative userspace engine death");
}

void splitPolicySupersessionRearmsConnectingRecovery()
{
    for (const bool supersedeAfterPrepare : {false, true}) {
        FakeClock clock;
        DedicatedStandbyAgent agent;
        auto plan = candidates();
        plan.resize(2U);
        FailoverController controller(plan, fastPolicy(), agent, clock);
        connectAndObserveOnline(controller);
        bool superseded = !supersedeAfterPrepare;
        if (supersedeAfterPrepare) {
            agent.inner.scriptPrepareFailures(plan.back().id, {"unreachable"});
            agent.afterPrepare = [&] { superseded = true; };
        }
        controller.setRecoveryDecisionInterceptor([&] {
            if (!superseded || controller.state() != ConnectionState::Connecting) return false;
            superseded = false;
            return true;
        });
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        expectState(controller, ConnectionState::OfflineProtected);
        expect(controller.automaticRecoveryRemaining() == 1s,
            "a split-policy change left Connecting without a retry deadline");
        agent.afterPrepare = {};
        clock.advance(1s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
        expect(controller.activeCandidate() && controller.activeCandidate()->id == plan.back().id,
            "current intent did not resume after the split-policy supersession");
    }

    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    const auto candidate = candidates().front();
    agent.scriptConnectResults(candidate.id,
        std::vector<AgentConnectResult>(4U, AgentConnectResult::failure("unreachable")));
    FailoverController controller({candidate}, fastPolicy(), adapter, clock);
    controller.connect();
    for (const auto wait : {3s, 6s, 12s}) {
        clock.advance(wait);
        controller.pollHealth();
    }
    expect(connectsSince(agent, 0U).size() == 4U && controller.automaticRecoveryRemaining() == 20s,
        "supersession fixture did not reach capped backoff");
    controller.setRecoveryDecisionInterceptor([&] { return controller.state() == ConnectionState::Connecting; });
    clock.advance(20s);
    controller.pollHealth();
    expect(connectsSince(agent, 0U).size() == 4U && controller.automaticRecoveryRemaining() == 1s,
        "capped pass supersession spent another backoff without a native Connect");
    controller.setRecoveryDecisionInterceptor({});
    clock.advance(1s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(connectsSince(agent, 0U).size() == 5U, "superseded pass did not resume actual Connect");
}

void preOnlineCleanupDebtKeepsRecoveryPending()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    const auto candidate = candidates().front();
    agent.scriptConnectResults(candidate.id, {AgentConnectResult::failure("stop_cleanup_pending")});
    FailoverController controller({candidate}, fastPolicy(), adapter, clock);
    controller.setRetainProtectionOnRefusal([] { return true; });
    controller.connect();
    expectState(controller, ConnectionState::OfflineProtected);
    expect(controller.automaticRecoveryRemaining() == 3s,
        "cleanup debt under protection retired a request before first Online");
    clock.advance(3s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(connectsSince(agent, 0U).size() == 2U, "cleanup recovery did not retry the real connect");
}

void withdrawnActiveConstraintFallsBackToPublishedPlan()
{
    for (const bool exitUnreachable : {false, true}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter{agent};
        auto plan = candidates();
        auto policy = fastPolicy();
        FailoverController controller(plan, policy, adapter, clock);
        expect(controller.setEligibleCandidateIds({plan.front().id}), "could not pin the initial path");
        connectAndObserveOnline(controller);
        const auto activeId = controller.activeCandidate()->id;
        plan.erase(plan.begin());
        std::optional<std::unordered_set<std::string>> eligible;
        if (exitUnreachable) eligible.emplace();
        controller.refreshConnectedPlan(plan, policy, 2U, std::move(eligible), std::nullopt);
        expect(controller.activeCandidate()->id == activeId &&
            controller.eligibleCandidateCount() == (exitUnreachable ? 0U : plan.size()),
            "refresh discarded a working path or its new recovery scope");
        const auto beforeFailure = connectsSince(agent, 0U).size();
        controller.onHealthSample(HealthSnapshot::hardFailureSample());
        controller.pollHealth();
        if (exitUnreachable) {
            expectState(controller, ConnectionState::OfflineProtected);
            expect(connectsSince(agent, 0U).size() == beforeFailure,
                "recovery attempted a candidate from outside the empty exit scope");
        } else {
            expectState(controller, ConnectionState::Online);
            expect(controller.activeCandidate() && controller.activeCandidate()->id == plan.front().id,
                "withdrawn pin left no route after the retained path failed");
        }
    }
}

void transientEngineAndAdapterStartFailuresRetryBeforeCooldown()
{
    for (const auto* code : {"engine_start_failure", "engine_exited", "adapter_creation_failure"}) {
        FakeClock clock;
        FakeVpnAgent agent;
        SingleTunnelAgentAdapter adapter{agent};
        const auto candidate = candidates().front();
        auto policy = fastPolicy();
        policy.candidateCooldown = 5min;
        agent.scriptConnectResults(candidate.id, {AgentConnectResult::failure(code)});
        FailoverController controller({candidate}, policy, adapter, clock);
        controller.connect();
        clock.advance(3s);
        controller.pollHealth();
        expectState(controller, ConnectionState::Online);
        expect(connectsSince(agent, 0U).size() == 2U,
            std::string("initial recovery never dialed after ") + code);
    }

    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    auto plan = candidates();
    plan.resize(2U);
    auto policy = fastPolicy();
    agent.scriptConnectResults(plan.front().id, {AgentConnectResult::failure("unreachable")});
    FailoverController controller(plan, policy, adapter, clock);
    controller.connect();
    expectState(controller, ConnectionState::Connecting);
    controller.refreshConnectedPlan(plan, policy, 2U, std::nullopt, std::nullopt);
    auto failure = HealthSnapshot::hardFailureSample();
    failure.errorCode = "engine_exited";
    controller.onHealthSample(failure);
    clock.advance(3s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == plan.front().id,
        "Connecting refresh lost the cooling route's eligibility for recovery");
}

void inconclusiveRoutedProbesDetectSparseOwnedPeerSilence()
{
    FakeClock clock;
    FakeVpnAgent agent;
    SingleTunnelAgentAdapter adapter{agent};
    auto policy = fastPolicy();
    policy.minimumDwell = 1h;
    FailoverController controller(candidates(), policy, adapter, clock);
    connectAndObserveOnline(controller);
    auto probe = onlineTraffic(4096U, 4096U);
    probe.handshakeAgeBucket = 3U;
    probe.dnsHealthy = probe.egressProbeHealthy = false;
    controller.onHealthSample(probe);
    for (int second = 1; second <= 24; ++second) {
        clock.advance(1s);
        if (second == 20) probe.txBytes += 384U;
        controller.onHealthSample(probe);
        if (second < 24) expect(connectsSince(agent, 0U).size() == 1U,
            "inconclusive probes alone or recent demand replaced a potentially working tunnel");
    }
    expect(connectsSince(agent, 0U).size() == 2U &&
        controller.lastSwitchReason() == FailoverController::SwitchReason::PeerRxStall,
        "a retained silent peer did not trigger native replacement inside thirty seconds");
}

void allCoolingEscapeRotatesAcrossAgentPreferences()
{
    FakeClock clock;
    DedicatedStandbyAgent agent;
    auto plan = candidates();
    plan.erase(plan.begin() + 1);
    const auto high = plan.front().id;
    const auto low = plan.back().id;
    agent.preference = [&](const Candidate& candidate) {
        return candidate.id == high ? CandidatePreference::Preferred : CandidatePreference::Normal;
    };
    agent.inner.scriptPrepareFailures(high, {"unreachable", "unreachable"});
    agent.inner.scriptPrepareFailures(low, {"unreachable"});
    auto policy = fastPolicy();
    FailoverController controller(plan, policy, agent, clock);
    controller.connect();
    clock.advance(3s);
    controller.pollHealth();
    expect(!controller.activeCandidate(), "first cooling pass did not probe the preferred route");
    std::swap(plan.front().priority, plan.back().priority);
    controller.refreshConnectedPlan(plan, policy, 2U, std::nullopt, std::nullopt);
    clock.advance(6s);
    controller.pollHealth();
    expectState(controller, ConnectionState::Online);
    expect(controller.activeCandidate() && controller.activeCandidate()->id == low,
        "cooling recovery starved the recovered lower-preference route across a refresh");
}

void connectedIntentInvariantAcrossRandomRecoveryEventsUntilStop()
{
    constexpr unsigned scenarioCount = 12U;
    std::array<unsigned, scenarioCount> coverage{};
    std::unordered_set<std::string> dialedRoutes;
    for (const auto seed : {522U, 5221U, 5222U, 5223U}) {
        std::mt19937 random(seed);
        FakeClock clock;
        DedicatedStandbyAgent agent;
        agent.supportsServiceCleanup = true;
        auto plan = candidates();
        auto policy = fastPolicy();
        policy.candidateCooldown = 5min;
        policy.minimumDwell = 1h;
        policy.maxAutomaticSwitches = 1U;
        auto core = std::make_unique<FailoverController>(plan, policy, agent, clock);
        std::optional<MonotonicTimePoint> lostAt;
        std::optional<MonotonicTimePoint> missedReplyUntil;
        std::optional<MonotonicTimePoint> replacementReadyAt;
        bool lateConfirmation = false;
        MonotonicTimePoint lastAttempt{};
        std::size_t attempts = 0U;
        bool superseded = false;
        bool restoredByNativeAttempt = false;
        agent.afterPrepare = [&] {
            ++attempts;
            lastAttempt = clock.now();
            const auto& event = agent.inner.events().back();
            dialedRoutes.insert(event.substr(event.find(':') + 1U));
            constexpr std::string_view prefix = "prepare:";
            if (event.starts_with(prefix)) {
                agent.inner.scriptHealth(event.substr(prefix.size()), HealthSnapshot::online());
                restoredByNativeAttempt = true;
                missedReplyUntil.reset();
            }
        };
        const auto installFence = [&] {
            core->setRecoveryDecisionInterceptor([&] {
                if (!superseded || core->state() != ConnectionState::Connecting) return false;
                superseded = false;
                return true;
            });
        };
        const auto markOutage = [&] {
            if (!lostAt) lostAt = clock.now();
            restoredByNativeAttempt = false;
        };
        const auto stageFailure = [&](const std::string& error) {
            for (const auto& candidate : plan)
                agent.inner.scriptPrepareFailures(candidate.id, {error});
        };
        installFence();
        connectAndObserveOnline(*core);

        for (unsigned second = 1U; second <= 900U; ++second) {
            clock.advance(1s);
            if (replacementReadyAt && clock.now() >= *replacementReadyAt) {
                replacementReadyAt.reset();
                if (lateConfirmation) {
                    expect(core->adoptProtectedDisconnect(true), "fake service lost its late cleanup confirmation");
                    lateConfirmation = false;
                }
                core->resumeAutomaticRecovery();
            }
            if (missedReplyUntil && clock.now() >= *missedReplyUntil) {
                if (const auto* active = core->activeCandidate())
                    agent.inner.scriptHealth(active->id, HealthSnapshot::hardFailureSample());
                missedReplyUntil.reset();
            }
            // Exhaust the switch budget and run through multiple capped
            // passes with every route cooling for longer than the replay.
            if (second == 100U) {
                markOutage();
                for (const auto& candidate : plan) {
                    agent.inner.scriptPrepareFailures(candidate.id, std::vector<std::string>(48U, "unreachable"));
                    agent.inner.scriptHealth(candidate.id, HealthSnapshot::hardFailureSample());
                }
            } else if (second == 190U) {
                for (const auto& candidate : plan) {
                    agent.inner.scriptPrepareFailures(candidate.id, {});
                }
            }
            if (second % 13U == 1U && (second < 100U || second > 190U)) {
                const auto scenario = static_cast<unsigned>(random() % scenarioCount);
                ++coverage[scenario];
                switch (scenario) {
                case 0U: // network change or wake
                    markOutage();
                    core->onNetworkUnavailable();
                    if (random() % 2U == 0U) core->onNetworkChanged();
                    break;
                case 1U: // split-policy supersession during next Prepare
                    superseded = true;
                    [[fallthrough]];
                case 2U: // unavailable engine, possibly during initial readiness
                    if (const auto* active = core->activeCandidate()) {
                        markOutage();
                        agent.inner.scriptHealth(active->id, HealthSnapshot::hardFailureSample());
                    }
                    stageFailure("engine_start_failure");
                    break;
                case 3U: // in-place signed refresh with all entries still eligible for recovery
                    std::swap(plan.front().priority, plan.back().priority);
                    core->refreshConnectedPlan(plan, policy, 1U + second, std::nullopt, std::nullopt);
                    break;
                case 4U: // automatic cleanup debt under retained protection
                    markOutage();
                    core->disconnectProtected();
                    stageFailure("stop_cleanup_pending");
                    core->resumeAutomaticRecovery();
                    break;
                case 5U: { // service or GUI restart, with persisted user intent supplied by its owner
                    markOutage();
                    core->disconnectProtected();
                    auto replacement = std::make_unique<FailoverController>(plan, policy, agent, clock);
                    replacement->inheritRecoveryHistory(*core);
                    core = std::move(replacement);
                    installFence();
                    stageFailure("recovery_failure");
                    core->resumeAutomaticRecovery();
                    break;
                }
                case 6U: // a lost health reply followed by an authenticated failure
                    if (const auto* active = core->activeCandidate()) {
                        markOutage();
                        auto unknown = HealthSnapshot::softFailure();
                        unknown.telemetryAvailable = false;
                        agent.inner.scriptHealth(active->id, unknown);
                        missedReplyUntil = clock.now() + 2s;
                    }
                    break;
                case 7U: // retained owner whose data plane fails the routed proof
                    if (const auto* active = core->activeCandidate()) {
                        markOutage();
                        auto failed = HealthSnapshot::online();
                        failed.dnsHealthy = failed.egressProbeHealthy = false;
                        failed.egressCheckFailed = true;
                        agent.inner.scriptHealth(active->id, failed);
                    }
                    break;
                case 8U: // native crash guard keeps protection and admits bounded retries
                    markOutage();
                    expect(core->adoptServiceOwnedCleanup(false, true), "fake crash guard lost ownership");
                    stageFailure("protection_safe_mode");
                    core->resumeAutomaticRecovery();
                    break;
                case 9U: // Normal lease proves fail-open, while the user intent remains Connected
                    markOutage();
                    expect(core->adoptServiceOwnedCleanup(false, false) && !agent.isKillSwitchEnabled(),
                        "fake Normal expiry did not open protection");
                    core->resumeAutomaticRecovery();
                    break;
                case 10U: // failed LAN roster restage, then replacement binding becomes available
                    markOutage();
                    core->disconnectProtected();
                    stageFailure("profile_not_applied");
                    replacementReadyAt = clock.now() + 5s;
                    break;
                case 11U: // protected Disconnect took effect, but its confirmation arrived late
                    markOutage();
                    core->disconnectProtected();
                    lateConfirmation = true;
                    replacementReadyAt = clock.now() + 4s;
                    break;
                }
            }

            core->pollHealth();
            if (!agent.activeTunnel() && !lostAt) markOutage();
            if (restoredByNativeAttempt && core->state() == ConnectionState::Online &&
                core->lastHealthSample().egressVerified()) {
                lostAt.reset();
            }
            const auto anchor = lostAt ? (std::max)(*lostAt, lastAttempt) : clock.now();
            expect(clock.now() - anchor <= 30s,
                "Connected intent exceeded native attempt cadence at seed " + std::to_string(seed) +
                " second " + std::to_string(second));
        }
        expect(attempts > 20U, "composed replay did not exercise recovery");
        core->disconnect();
        const auto afterStop = attempts;
        for (int second = 0; second < 60; ++second) {
            clock.advance(1s);
            if (second % 10 == 0) core->onNetworkChanged();
            core->pollHealth();
            expect(core->state() == ConnectionState::Disconnected &&
                !core->automaticRecoveryPending() && attempts == afterStop,
                "a recovery event resurrected intent after user Stop");
        }
    }
    expect(std::ranges::all_of(coverage, [](const unsigned visits) { return visits >= 3U; }) &&
        dialedRoutes.size() == candidates().size(), "composed recovery missed an injected event or route");
}

void engineExitHealthKeepsOnlyTheFixedFailureReason()
{
    for (const auto* reason : {"engine_exited", "raw stderr: private path"}) {
        FakeClock clock; FakeVpnAgent agent; SingleTunnelAgentAdapter adapter{agent};
        FailoverController controller({candidates().front()}, fastPolicy(), adapter, clock);
        connectAndObserveOnline(controller);
        auto failure = HealthSnapshot::hardFailureSample();
        failure.errorCode = reason;
        controller.onHealthSample(failure);
        expect(controller.state() == ConnectionState::OfflineProtected &&
                agent.isKillSwitchEnabled() && controller.automaticRecoveryPending() && !controller.activeCandidate(),
            "exited engine retained a dead path or lost protected recovery");
        expect(controller.lastErrorCode() ==
            (std::string_view(reason) == "engine_exited" ? "engine_exited" : ""),
            "hard health lost its fixed cause or accepted arbitrary native output");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"first primary does not wait for blocked capability discovery", firstPrimaryConnectDoesNotWaitForBlockedCapabilityDiscovery},
        {"first primary ignores failed capability discovery", firstPrimaryConnectIgnoresFailedCapabilityDiscovery},
        {"Protected is published before blocked standby", protectedIsPublishedBeforeBlockedStandby},
        {"Stop or generation change suppresses queued reserve", stopOrGenerationChangeSuppressesQueuedReserveWork},
        {"generation change during discovery suppresses stale reserve", generationChangeDuringDiscoverySuppressesStaleReserve},
        {"deferred reserve requires exact owned active handle", deferredReserveRequiresExactOwnedActiveHandle},
        {"generation change during reserve prepare preserves new active", generationChangeDuringReservePreparePreservesNewActive},
        {"Stop during reserve pathState suppresses next health read", stopDuringReservePathStateSuppressesNextHealthRead},
        {"generation change during reconciled support preserves new active and reserve", generationChangeDuringReconciledSupportPreservesNewActiveAndReserve},
        {"signed ordinal and UDP to TCP fallback", signedOrdinalOrderAndUdpFailureChooseTcpEvenOnSameEntry},
        {"adopt authenticated service session", serviceOwnedSessionCanBeAdoptedAndStoppedWithoutConnecting},
        {"empty controller stops backend session", emptyControllerCanStopAuthenticatedBackendSession},
        {"network change and missing event recovery", networkChangeReconnectsWithoutStateStoreAndLossRetriesWithoutEvent},
        {"new persistent network bypasses old backoff but honors Stop", newPersistentNetworkBypassesOldBackoffButHonorsStop},
        {"retry deadline includes preflight before native Connect", retryDeadlineIncludesPreflightBeforeNativeConnect},
        {"one recovery probe when all candidates cool", allCoolingCandidatesStillGetOneBoundedRecoveryProbe},
        {"post-online egress failure retains entry without reserve proof", postOnlineEgressFailureRetainsEntryWithoutReserveProof},
        {"fresh HTTPS proof clears a latched egress outage", freshEgressProofClearsAnAlreadyConfirmedEgressOutage},
        {"diagnostic outage waits for current independent reserve proof", diagnosticOutageWaitsForCurrentIndependentReserveProof},
        {"diagnostic outage logs periodic holds without route operations", diagnosticOutageLogsPeriodicHoldWithoutRouteOperations},
        {"diagnostic outage replaces dead reserve after backoff", diagnosticOutageReplacesDeadReserveAfterBackoff},
        {"native failure after diagnostic hold still recovers", nativeFailureAfterDiagnosticHoldStillRecovers},
        {"diagnostic hold preserves established peer for restored egress", diagnosticHoldPreservesEstablishedPeerForRestoredEgress},
        {"diagnostic outage cannot retain unowned active tunnel", diagnosticOutageCannotRetainAnUnownedActiveTunnel},
        {"fresh native peer evidence dominates failed payload replies", freshNativePeerEvidenceDominatesFailedPayloadReplies},
        {"egress optimization has separate bound and stable presentation", egressOptimizationUsesSeparateRateLimitAndKeepsStablePresentation},
        {"directional entry failures use proven reserves or bounded cold recovery", liveEntryDropReplayPromotesAndAppliesReturnPolicy},
        {"proofless native reserve requires post-promotion HTTPS", prooflessNativeReserveRequiresPostPromotionHttps},
        {"cold entry drop reconnect respects cooldown and preferred dwell", coldEntryDropReconnectRespectsEntryCooldownAndPreferredDwell},
        {"0.5.19 provisional handover keeps independent reserve", live0519ProvisionalHandoverKeepsIndependentReserve},
        {"repeated active egress failure hold expires and tries third route", repeatedActiveEgressFailureHoldExpiresAndTriesThirdRoute},
        {"manifest reorder does not fabricate repeated egress failure", manifestReorderDoesNotFabricateRepeatedEgressFailure},
        {"fresh bound UDP proof avoids emergency hold", freshBoundUdpProofAvoidsEmergencyHold},
        {"confirmed entry cooldown survives restart and user retry", confirmedEntryCooldownSurvivesRestartAndUserRetry},
        {"exhausted switch budget keeps working backup", exhaustedSwitchBudgetKeepsWorkingBackup},
        {"cold stop recovers with full budget and every entry cooling", coldStopRecoversWithFullBudgetAndEveryEntryCooling},
        {"userspace Unknown retains only established owned path", userspaceUnknownCannotAuthenticateButRetainsAnEstablishedOwnedPath},
        {"unknown observation clears temporary country without entry churn", unknownObservationClearsTemporaryCountryWithoutEntryChurn},
        {"split-policy supersession rearms Connecting recovery", splitPolicySupersessionRearmsConnectingRecovery},
        {"pre-Online cleanup debt keeps recovery pending", preOnlineCleanupDebtKeepsRecoveryPending},
        {"withdrawn active constraint falls back to published plan", withdrawnActiveConstraintFallsBackToPublishedPlan},
        {"transient engine and adapter start failures retry before cooldown", transientEngineAndAdapterStartFailuresRetryBeforeCooldown},
        {"inconclusive routed probes detect sparse owned-peer silence", inconclusiveRoutedProbesDetectSparseOwnedPeerSilence},
        {"all-cooling escape rotates across agent preferences", allCoolingEscapeRotatesAcrossAgentPreferences},
        {"Connected intent invariant across random recovery events until Stop", connectedIntentInvariantAcrossRandomRecoveryEventsUntilStop},
        {"initial attempts diversify protocol and entry", initialAttemptsDiversifyProtocolAndEntry},
        {"application policy prefers WireGuard and retains supported fallback", applicationPolicyPrefersWireGuardAndRetainsSupportedFallback},
        {"unknown health never invents readiness or triggers failover", unknownHealthDoesNotInventReadinessOrTriggerFailover},
        {"engine exit health keeps only fixed failure reason", engineExitHealthKeepsOnlyTheFixedFailureReason},
        {"machine refusal never cools candidates", machineRefusalDoesNotCoolCandidatesAndRecovers},
        {"mobile machine health never cools active candidates", mobileMachineHealthNeverCoolsTheActiveCandidate},
        {"foreign VPN prepare refusal recovers when admission returns", foreignVpnPrepareRefusalRecoversWhenAdmissionReturns},
        {"foreign VPN refusal keeps established recovery protected", foreignVpnRefusalKeepsEstablishedRecoveryProtected},
        {"unreadable advisory hints never block signed profile", unreadableAdvisoryHintsDoNotBlockSignedProfile},
        {"automatic recovery is bounded and Stop cancels", automaticRecoveryIsBoundedAndExplicitStopCancelsIt},
        {"manifest refresh preserves only unchanged active route", manifestRefreshKeepsOnlyThePublishedActiveRoute},
        {"connect grace ignores initial soft failures", connectingGraceIgnoresInitialSoftFailures},
        {"connect grace deadline starts threshold", connectingGraceDeadlineStartsFailureThreshold},
        {"healthy sample bypasses connect grace", healthySampleBypassesConnectingGrace},
        {"hard failure bypasses connect grace", hardFailureBypassesConnectingGrace},
        {
            "each candidate gets independent connect grace",
            eachCandidateGetsAnIndependentConnectingGrace,
        },
        {"reconnect starts a new connect grace", reconnectStartsANewConnectingGrace},
        {"negative connect grace rejected", negativeConnectingGraceIsRejected},
        {"initial connect selects highest priority", initialConnectSelectsHighestPriorityCandidate},
        {"threshold triggers protected failover", thresholdTriggersProtectedFailover},
        {"soft failure dwell cannot delay native recovery beyond thirty seconds",
         softFailureDwellCannotDelayNativeRecoveryBeyondThirtySeconds},
        {"hard failure bypasses minimum dwell", hardFailureBypassesMinimumDwell},
        {"hard sample is never online", contradictoryHardSampleCannotBecomeOnline},
        {"probe failures never gate or switch", probeFailuresNeverGateOrSwitch},
        {"exhausted candidates release protection", exhaustedCandidatesReleaseProtectionAfterFailedStart},
        {"protected reconnect retains failure protection and explicit Stop wins", protectedReconnectNeverReleasesOnFailureAndExplicitStopWins},
        {"empty candidate set releases protection", emptyCandidateSetReleasesProtectionAfterFailedStart},
        {"switch budget stops flapping", switchBudgetStopsFlapping},
        {"attempt gate keeps established recovery protected", attemptGateKeepsEstablishedRecoveryProtected},
        {"own source nested veto retains Normal guard until explicit stop",ownSourceRefusalDuringPrepareRetainsNormalGuardUntilExplicitStop},
        {"own source nested attempt refusal retains guard and retries when admitted",
         ownSourceAttemptGateRefusalRetainsGuardAndRetriesWhenAdmitted},
        {"protected veto never installs a new guard", protectedVetoDoesNotInstallNewGuard},
        {"protected veto keeps healthy observation without new reserve",
         protectedVetoKeepsHealthyObservationWithoutStartingReserve},
        {"protected veto blocks all reserve states and permits unblocked retry",
         protectedVetoBlocksReadyPreparingUnavailableAndCoolingReserves},
        {"signed restriction retains protection after network failure",
         protectedVetoRetainsAfterScopedNetworkFailure},
        {"protected veto exceptions fail closed and allow user stop",
         protectedVetoExceptionsFailClosedAndUserStopStillReleases},
        {"signed restriction prevents activation and releases internet",
         protectedVetoDuringPreparePreventsActivationAndTerminalRelease},
        {"protected veto during standby prepare preserves active",
         protectedVetoDuringStandbyPreparePreservesHealthyActive},
        {"protected veto before promotion prevents handover",
         protectedVetoImmediatelyBeforePromotionPreventsHandover},
        {"protected replacement veto observes fresh old path health",
         protectedReplacementVetoUsesFreshOldPathHealth},
        {"network change keeps the attempt budget", networkChangeDoesNotRefillAttemptBudget},
        {"user connect clears cooldown", userConnectClearsCandidateCooldown},
        {"initial connect tries three entries then gives up", initialConnectTriesThreeEntriesThenGivesUp},
        {"cancel during attempt stops at once", cancelDuringAttemptStopsAtOnce},
        {"failed last-good is forgotten for the next start", failedLastGoodIsForgottenForTheNextStart},
        {"last-good failing before online is forgotten", lastGoodFailingBeforeOnlineIsForgotten},
        {"network change clears cooldown", networkChangeClearsCandidateCooldown},
        {"persisted cooldown survives restart", persistedCooldownSurvivesControllerRestart},
        {"budget and last-good survive restart", switchBudgetAndLastGoodSurviveRestart},
        {"network scopes restore independently", networkScopesRestoreIndependentState},
        {"new logon discards only advisory hints", logonSessionChangeDiscardsOnlyHints},
        {"clock rollback discards only advisory hints", sessionMonotonicRollbackDiscardsOnlyHints},
        {"missing advisory clock allows working tunnel", sessionTimeSourceFailureDoesNotBlockTunnel},
        {"unknown hint candidate allows working tunnel", unknownPersistedCandidateDoesNotBlockTunnel},
        {"advisory save failure keeps healthy tunnel", persistenceSaveFailureKeepsHealthyTunnel},
        {"advisory save failure never releases healthy guard", persistenceFailureDoesNotRequestGuardRelease},
        {"invalid persistent context rejected", invalidPersistentContextIsRejected},
        {"unavailable network start releases protection", unavailableNetworkStartReleasesProtection},
        {"staged network wait preserves protection", stagedNetworkWaitPreservesExistingProtection},
        {"unavailable network releases internet and retains retry intent", unavailableNetworkRetainsOnlyProtectedIntent},
        {"user disconnect disables protection", userDisconnectDisablesProtection},
        {"warm standby activates replacement before releasing previous",
         warmStandbySwitchActivatesReplacementBeforeReleasingPrevious},
        {"single-tunnel backend still breaks before making",
         singleTunnelBackendStillBreaksBeforeMaking},
        {"failed warm standby replacement keeps healthy tunnel",
         failedWarmStandbyReplacementKeepsHealthyTunnel},
        {"failed warm standby replacement keeps persisted primary",
         failedWarmStandbyReplacementDoesNotPersistOldCooldown},
        {"exhausted unhealthy switch releases protection",
         exhaustedUnhealthySwitchReleasesProtection},
        {"protection tracks blocking policy, not connection state",
         protectionStateTracksBlockingPolicyRatherThanConnectionState},
        {"explicit disconnect retained guard is retryable",
         explicitDisconnectRetainsVisibleProtectionUntilReleaseSucceeds},
        {"persistent scoped stop retained guard is retryable",
         persistentScopedNetworkChangeKeepsExplicitStopProtected},
        {"offline protected reports degraded, not protected",
         offlineProtectedReportsDegradedRatherThanProtected},
        {"degraded path is protected but not fully protected",
         degradedPathIsProtectedButNotFullyProtected},
        {"split view of the active tunnel fails closed",
         splitViewOfTheActiveTunnelFailsClosed},
        {"paths report every instance the agent owns",
         pathsReportEveryInstanceTheAgentOwns},
        {"hard candidate constraint restricts selection and failover",
         hardCandidateConstraintRestrictsInitialSelectionAndFailover},
        {"candidate constraint changes only while disconnected",
         candidateConstraintChangesOnlyWhileDisconnected},
        {"live constraint keeps the active tunnel and scopes failover",
         liveConstraintKeepsActiveTunnelAndScopesFailover},
        {"standby pool prepares WireGuard reserve after online",
         standbyPoolPreparesWireGuardReserveAfterOnline},
        {"silent service never retires a healthy reserve", silentServiceNeverRetiresHealthyReserve},
        {"reserve prepared while the service goes silent is kept", reservePreparedWhileServiceGoesSilentIsKept},
        {"silence never overrides a refused reserve candidate", silenceNeverOverridesARefusedReserveCandidate},
        {"missing reserve is asked for again after silence", missingReserveIsAskedForAgainAfterSilence},
        {"prepare timer needs an answer before dropping the reserve", prepareTimerNeedsAnAnswerBeforeDroppingReserve},
        {"prepare timer still drops a reserve reported not ready", prepareTimerStillDropsReserveReportedNotReady},
        {"standby pool requires different entry and fault domain",
         standbyPoolRequiresDifferentEntryAndFaultDomain},
        {"standby pool prefers active protocol across all engines",
         standbyPoolPrefersActualActiveProtocolAcrossAllEngines},
        {"mixed-only standby does not require active self pair",
         mixedOnlyStandbyCapabilityDoesNotRequireActiveSelfPair},
        {"superseded standby rebuilds without failure backoff", supersededStandbyRebuildsWithoutFailureBackoff},
        {"standby skips unsupported and cooling candidates",
         standbyPoolSkipsUnsupportedAndCoolingCandidates},
        {"empty standby eligibility is accepted as unavailable",
         emptyStandbyEligibilityIsAcceptedAsUnavailable},
        {"live standby eligibility update drops reserve",
         liveStandbyEligibilityUpdateDropsReserve},
        {"standby readiness ignores payload rx",
         standbyReadinessIgnoresPayloadRx},
        {"standby prepare failure preserves active",
         standbyPrepareFailurePreservesActive},
        {"reserve prepare failure retries another entry after bounded backoff",
         standbyPrepareFailureRetriesAnotherEntryAfterBackoff},
        {"reserve prepare failure retries sole entry after cooldown",
         standbyPrepareFailureRetriesOnlyEntryAfterCooldown},
        {"reserve cooldown expires during unknown primary telemetry",
         standbyCooldownExpiresDuringUnknownPrimaryTelemetry},
        {"reserve prepare retry prefers other entry before same-entry protocol",
         standbyPrepareRetryPrefersAnotherEntryBeforeSameEntryProtocol},
        {"failed reserve cleanup retries before preparing another entry",
         failedReserveCleanupRetriesBeforePreparingAnotherEntry},
        {"diagnostic outage reserve cleanup honors retry backoff",
         diagnosticOutageReserveCleanupHonorsRetryBackoff},
        {"lost reserve reply retains original candidate and reconciles before cooldown",
         lostReserveReplyRetainsOriginalCandidateAndReconcilesBeforeCooldown},
        {"reconciled reserve cannot escape current standby eligibility",
         reconciledReserveCannotEscapeCurrentStandbyEligibility},
        {"Stop before reserve preparation prevents background retry",
         stopBeforeReservePreparePreventsBackgroundRetry},
        {"reserve Preparing observer disconnect cannot restart reserve",
         reservePreparingObserverDisconnectCannotRestartReserve},
        {"hard failure promotes ready standby without dwell",
         hardFailurePromotesReadyStandbyWithoutDwell},
        {"owner Stop fences an in-flight Ready reserve check", ownerStopDuringReadyReserveCheckFencesFailover},
        {"signed refresh replaces reserve roster and promotes without restarting the primary",
         refreshedPlanReplenishesAndPromotesWithoutRestartingPrimary},
        {"refreshed plan keeps the reserve it still contains",
         refreshedPlanKeepsTheReserveItStillContains},
        {"refreshed plan keeps the preferred entry waiting for its return",
         refreshedPlanKeepsThePreferredEntryWaitingForItsReturn},
        {"restarted service does not leave the old reserve behind",
         restartedServiceDoesNotLeaveTheOldReserveBehind},
        {"busy service does not fail a promoted path",
         busyServiceDoesNotFailAPromotedPath},
        {"refreshed plan returns the reserve to the best server",
         refreshedPlanReturnsTheReserveToTheBestServer},
        {"promoted standby uses native readiness without egress proof",
         promotedStandbyUsesNativeReadinessWithoutEgressProof},
        {"promoted path retains native and unknown evidence without public proof",
         promotedPathWithoutPublicProofRetainsNativeAndUnknownEvidence},
        {"preparing reserve uses generic break-before-make fallback",
         preparingReserveUsesGenericBreakBeforeMakeFallback},
        {"reserve backoff uses generic break-before-make fallback",
         reserveBackoffUsesGenericBreakBeforeMakeFallback},
        {"dropped reserve uses generic break-before-make fallback",
         droppedReserveUsesGenericBreakBeforeMakeFallback},
        {"disabled warm standby holds primary then uses protected cold failover",
         disabledWarmStandbyHoldsPrimaryThenUsesProtectedColdFailover},
        {"dedicated ready reserve still uses promotion",
         dedicatedReadyReserveStillUsesPromotion},
        {"unknown authentication retains established path until native death",
         unknownAuthenticationRetainsEstablishedPathUntilNativeDeath},
        {"stale handshake with native RX or idle keeps established path",
         staleHandshakeWithNativeRxOrIdleKeepsEstablishedPath},
        {"missing peer statistics does not declare established path dead",
         missingPeerStatisticsDoesNotDeclareEstablishedPathDead},
        {"promoted native peer does not need public proof",
         promotedNativePeerDoesNotNeedPublicProof},
        {"stale handshake still detects real RX loss and confirmed probe failure",
         staleHandshakeStillDetectsRealRxLossAndConfirmedProbeFailure},
        {"healthy twenty-minute session with warm standby never promotes",
         healthyTwentyMinuteSessionWithWarmStandbyNeverPromotes},
        {"established fallback cannot authenticate initial connect or changed peer epoch",
         establishedFallbackCannotAuthenticateInitialConnectOrChangedPeerEpoch},
        {"continuous tx stall promotes ready standby",
         continuousTxStallPromotesReadyStandby},
        {"ready reserve authentication recovery has bounded deadline",
         readyReserveAuthenticationRecoveryHasBoundedDeadline},
        {"idle after one tx bump does not promote standby",
         idleAfterOneTxBumpDoesNotPromoteStandby},
        {"peer stall without reserve uses protected break before make",
         peerStallWithoutReserveUsesProtectedBreakBeforeMake},
        {"failed replacement cannot restore historical Online",
         peerStallFailedReplacementCannotRestoreHistoricalOnline},
        {"preparing reserve does not prevent generic peer-stall replacement",
         peerStallPreparingReserveUsesGenericReplacement},
        {"ready rollback cannot restore known-dead historical Online",
         peerStallReadyRollbackCannotRestoreHistoricalOnline},
        {"automatic ready promotion honours budget and policy veto",
         automaticReadyPromotionHonoursBudgetAndPolicyVeto},
        {"promotion protected terminal beats old active retained",
         promotionProtectedTerminalBeatsOldActiveRetained},
        {"promotion rollback keeps old active only when reported",
         promotionRollbackKeepsOldActiveOnlyWhenReported},
        {"promotion rollback waits for fresh engine handshake and rx",
         promotionRollbackWaitsForFreshEngineHandshakeAndRx},
        {"unhealthy retained active continues generic failover",
         unhealthyRetainedActiveContinuesGenericFailover},
        {"service-owned cleanup waits for fresh sample", serviceOwnedCleanupRetainsPrimaryAndRequiresFreshSample},
        {"service-owned release enables explicit connect", serviceOwnedReleaseRemovesLogicalPrimaryAndAllowsExplicitConnect},
        {"full service cleanup clears Stop handles and recovery",
         fullServiceCleanupClearsStopHandlesAndCancelsRecovery},
        {"service-owned cleanup refusal preserves state", serviceOwnedCleanupRefusalPreservesControllerState},
        {"disconnect drops active and standby before guard release",
         disconnectDropsActiveAndStandbyBeforeGuardRelease},
        {"failed standby drop keeps cleanup debt until retry",
         failedStandbyDropKeepsCleanupDebtUntilRetry},
        {"non-WireGuard target falls back to break before make",
         nonWireGuardTargetFallsBackToBreakBeforeMake},
        {"signed WireGuard same-entry target waits for cooldown",
         signedWireGuardSameEntryTargetWaitsForCooldown},
        {"signed WireGuard same-fault-domain target waits for cooldown",
         signedWireGuardSameFaultDomainTargetWaitsForCooldown},
        {"tx-stall detector resets on sample gap",
         txStallDetectorResetsOnSampleGap},
        {"tx-stall detector resets on rx progress",
         txStallDetectorResetsOnRxProgress},
        {"tx-stall detector resets on counter rollback",
         txStallDetectorResetsOnCounterRollback},
    };

    std::size_t passed = 0;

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
