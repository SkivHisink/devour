#include "app/ClientLifecycleController.h"
#include "app/ClientLifecycleComposition.h"
#include "app/ClientAccounts.h"
#include "app/ConfiguredClientLifecycleRuntime.h"
#include "app/ResponsiveTunnelAgent.h"
#include "app/SplitTunnelSettings.h"
#include "app/ApplicationController.h"
#include "agent/LocalAgentVpnAgent.h"
#include "client/AccessKey.h"
#include "client/PendingEnrollmentRecordCodec.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"
#include "failover/SingleTunnelAgentAdapter.h"
#ifdef _WIN32
#include "app/SplitTunnelController.h"
#include "app/ApplicationSplitDraft.h"
#include "src/client_runtime/WindowsForeignVpnRouteSource.h"
#include "client/WindowsDpapiCatalogRefreshStateStore.h"
#include "client/WindowsDpapiClientControlOperationJournal.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"
#include "client/WindowsDpapiPendingEnrollmentStore.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "profile/OpenSslCrypto.h"
#include "tests/helpers/WindowsTestJunction.h"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <aclapi.h>
#include <dpapi.h>
#include <sddl.h>
#endif

#include <QCoreApplication>
#include <QDir>
#include <QSettings>
#include <QEventLoop>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QStandardPaths>
#include <QThread>
#include <QTemporaryDir>
#include <QTimer>
#include <QTranslator>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <ranges>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace devour::app {
// Drives the production single-shot timers with deterministic scheduling time;
// the worker, API call counters and real request cancellation still run normally.
struct ClientLifecycleIdleHarness {
    static void clocks(ClientLifecycleController& c,
        std::function<std::chrono::system_clock::time_point()> wall,
        std::function<std::chrono::steady_clock::time_point()> steady)
    { c.refreshWallClock_ = std::move(wall); c.refreshSteadyClock_ = std::move(steady); }
    static bool settled(const ClientLifecycleController& c)
    { return !c.profileRetryBusy_ && !c.exitsRefreshBusy_; }
    static void cancelBackground(ClientLifecycleController& c)
    { c.cancelBackgroundRequests(); }
    static void retryProfile(ClientLifecycleController& c)
    { c.requestProfileRetry(); }
    static void refreshExits(ClientLifecycleController& c)
    { c.requestExitsRefresh(); }
    static void publishExits(ClientLifecycleController& c, client::DeviceExits exits)
    {
        // Inject the same accepted snapshot/signal without writing shared
        // account exit cache for later fixtures in this process.
        c.exits_ = std::move(exits);
        emit c.changed();
    }
    static void receiveExits(ClientLifecycleController& c, client::DeviceExits exits)
    { c.applyExits(std::move(exits)); }
    static void rememberExits(ClientLifecycleController& c, const client::DeviceExits& exits)
    { c.storeCachedExits(exits); }
    static void forgetExits(ClientLifecycleController& c)
    { c.storeCachedExits(std::nullopt); c.storeExitPreference(std::nullopt); }
    static void rememberMode(ClientLifecycleController& c, const devour::app::ExitPreference& preference)
    { c.storeExitPreference(preference); }
    static void refreshCatalog(ClientLifecycleController& c)
    { c.requestCatalogRefresh(); }
    static std::optional<client::DeviceExits> roundTripExits(
        ClientLifecycleController& c, const client::DeviceExits& exits)
    {
        const auto previous = c.loadCachedExits();
        c.storeCachedExits(exits);
        auto restored = c.loadCachedExits();
        c.storeCachedExits(previous);
        return restored;
    }
    static void retryCachedProfile(ClientLifecycleController& c)
    { c.cachedProfileRetryTimer_.stop(); c.requestCachedProfileRetry(); }
    static void publishProfile(ClientLifecycleController& c, ClientLifecycleSnapshot snapshot)
    { c.applySnapshot(std::move(snapshot)); }
    static bool initializationPending(const ClientLifecycleController& c)
    { return c.initializationRetryNeeded_; }
    static void subscription(ClientLifecycleController& c, client::SubscriptionStatus status)
    { c.applySubscription(std::move(status)); }
    static std::vector<QTimer*> timers(ClientLifecycleController& c)
    { return {&c.catalogRefreshTimer_, &c.metadataRefreshTimer_, &c.subscriptionRefreshTimer_,
        &c.profileRenewalTimer_, &c.policyExpiryTimer_, &c.profileRetryTimer_}; }
};
}

namespace {

using devour::app::ClientLifecycleController;
using devour::app::ClientLifecycleSnapshot;
using devour::app::CatalogRefreshSchedule;
using devour::app::CatalogRefreshSnapshot;
using devour::app::IClientLifecycleRuntime;
using devour::app::ApplicationController;
using devour::client::EnrollmentLifecycleError;
using devour::client::EnrollmentState;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

struct RuntimeObservation {
    std::atomic<int> calls{0};
    std::atomic<bool> ranOutsideMainThread{false};
};

struct VpnObservation {
    int connectCalls{0};
    int disconnectCalls{0};
    std::string candidateId;
    bool protectionEnabled{false};
    bool failConnect{false};
    std::optional<
        devour::agent::LocalAgentVpnProfileBinding>
        profile;
};

struct NetworkObservation {
    devour::failover::NetworkScopeResult scope{
        .status =
            devour::failover::NetworkScopeStatus::Available,
        .scopeId = std::string(64U, 'a'),
    };
    devour::failover::NetworkChangeEvents events;
    bool healthy{true};
    devour::failover::FailoverControllerLeaseStatus
        leaseStatus{
            devour::failover::
                FailoverControllerLeaseStatus::Acquired};
    int stateLoads{0};
};

class FakeFailoverControllerLease final
    : public devour::failover::IFailoverControllerLease {
public:
    explicit FakeFailoverControllerLease(
        std::shared_ptr<NetworkObservation> observation)
        : observation_(std::move(observation))
    {
    }

    [[nodiscard]] devour::failover::
        FailoverControllerLeaseStatus
    tryAcquire() noexcept override
    {
        return observation_->leaseStatus;
    }

    [[nodiscard]] devour::failover::
        FailoverControllerLeaseStatus
    status() const noexcept override
    {
        return observation_->leaseStatus;
    }

private:
    std::shared_ptr<NetworkObservation> observation_;
};

class FakeNetworkScopeProvider final
    : public devour::failover::INetworkScopeProvider {
public:
    explicit FakeNetworkScopeProvider(
        std::shared_ptr<NetworkObservation> observation)
        : observation_(std::move(observation))
    {
    }

    [[nodiscard]] devour::failover::NetworkScopeResult
    currentScope() override
    {
        return observation_->scope;
    }

private:
    std::shared_ptr<NetworkObservation> observation_;
};

class FakeNetworkChangeMonitor final
    : public devour::failover::INetworkChangeMonitor {
public:
    explicit FakeNetworkChangeMonitor(
        std::shared_ptr<NetworkObservation> observation)
        : observation_(std::move(observation))
    {
    }

    [[nodiscard]] bool healthy() const noexcept override
    {
        return observation_->healthy;
    }

    [[nodiscard]] devour::failover::NetworkChangeEvents
    consumeEvents() noexcept override
    {
        return std::exchange(
            observation_->events,
            devour::failover::NetworkChangeEvents{});
    }

private:
    std::shared_ptr<NetworkObservation> observation_;
};

class FakeFailoverStateStore final
    : public devour::failover::IFailoverStateStore {
public:
    explicit FakeFailoverStateStore(
        std::shared_ptr<NetworkObservation> observation)
        : observation_(std::move(observation))
    {
    }

    [[nodiscard]] devour::failover::FailoverStateLoadResult
    load(
        const devour::failover::FailoverStateContext&) override
    {
        ++observation_->stateLoads;
        if (!state_.has_value()) {
            return {
                .status = devour::failover::
                    FailoverStateLoadStatus::NotFound,
            };
        }
        return {
            .status = devour::failover::
                FailoverStateLoadStatus::Loaded,
            .revision = revision_,
            .state = state_,
        };
    }

    [[nodiscard]] devour::failover::FailoverStateSaveResult
    save(
        const devour::failover::FailoverStateContext&,
        const std::uint64_t expectedRevision,
        const devour::failover::PersistedFailoverState&
            state) override
    {
        if (expectedRevision != revision_) {
            return {
                .status = devour::failover::
                    FailoverStateSaveStatus::Conflict,
                .revision = revision_,
            };
        }
        state_ = state;
        ++revision_;
        return {
            .status = devour::failover::
                FailoverStateSaveStatus::Saved,
            .revision = revision_,
        };
    }

private:
    std::shared_ptr<NetworkObservation> observation_;
    std::uint64_t revision_{0U};
    std::optional<devour::failover::PersistedFailoverState>
        state_;
};

class FixedFailoverSessionTimeSource final
    : public devour::failover::IFailoverSessionTimeSource {
public:
    [[nodiscard]] std::optional<
        devour::failover::FailoverSessionTimePoint>
    sample() const noexcept override
    {
        return devour::failover::FailoverSessionTimePoint{
            .sessionAnchorId = std::string(64U, 'a'),
            .monotonicMilliseconds = 1'000'000U,
        };
    }
};

[[nodiscard]] devour::app::FailoverPersistenceRuntimeFactory
persistenceFactory(
    const std::shared_ptr<NetworkObservation>& observation)
{
    return [observation] {
        auto runtime = std::make_unique<
            devour::app::FailoverPersistenceRuntime>();
        runtime->controllerLease =
            std::make_unique<FakeFailoverControllerLease>(
                observation);
        runtime->networkScopeProvider =
            std::make_unique<FakeNetworkScopeProvider>(
                observation);
        runtime->networkChangeMonitor =
            std::make_unique<FakeNetworkChangeMonitor>(
                observation);
        runtime->stateStore =
            std::make_unique<FakeFailoverStateStore>(
                observation);
        runtime->sessionTimeSource =
            std::make_unique<
                FixedFailoverSessionTimeSource>();
        return runtime;
    };
}

class RecordingVpnAgent final
    : public devour::failover::IVpnAgent {
public:
    explicit RecordingVpnAgent(
        std::shared_ptr<VpnObservation> observation)
        : observation_(std::move(observation))
    {
    }

    void enableKillSwitch() override
    {
        observation_->protectionEnabled = true;
    }

    void disableKillSwitch() override
    {
        observation_->protectionEnabled = false;
    }

    [[nodiscard]] bool
    isKillSwitchEnabled() const override
    {
        return observation_->protectionEnabled;
    }

    [[nodiscard]] devour::failover::AgentConnectResult
    connect(
        const devour::failover::Candidate& candidate)
        override
    {
        ++observation_->connectCalls;
        observation_->candidateId = candidate.id;
        if (observation_->failConnect) {
            return devour::failover::AgentConnectResult::failure(
                "connect_failed");
        }
        return devour::failover::
            AgentConnectResult::success();
    }

    void disconnect() override
    {
        ++observation_->disconnectCalls;
    }

    [[nodiscard]] devour::failover::HealthSnapshot
    health() override
    {
        return devour::failover::HealthSnapshot::online();
    }

private:
    std::shared_ptr<VpnObservation> observation_;
};

class FakeRuntime final : public IClientLifecycleRuntime {
public:
    FakeRuntime(
        std::shared_ptr<RuntimeObservation> observation,
        QThread* mainThread,
        ClientLifecycleSnapshot snapshot)
        : observation_(std::move(observation))
        , mainThread_(mainThread)
        , snapshot_(snapshot)
    {
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        observation_->calls.fetch_add(1);
        observation_->ranOutsideMainThread.store(
            QThread::currentThread() != mainThread_);
        QThread::msleep(25);
        return snapshot_;
    }

private:
    std::shared_ptr<RuntimeObservation> observation_;
    QThread* mainThread_;
    ClientLifecycleSnapshot snapshot_;
};

struct ActivationObservation {
    std::atomic<int> bootstrapCalls{0};
    std::atomic<int> activateCalls{0};
    std::atomic<bool> ranOutsideMainThread{false};
    std::mutex mutex;
    std::string lastKey;
};

// Reports "no credentials here" at bootstrap and whatever the test scripts on
// activation, recording the key text it was handed.
class FakeActivationRuntime final : public IClientLifecycleRuntime {
public:
    FakeActivationRuntime(
        std::shared_ptr<ActivationObservation> observation,
        QThread* mainThread,
        ClientLifecycleSnapshot bootstrapSnapshot,
        ClientLifecycleSnapshot activationSnapshot)
        : observation_(std::move(observation))
        , mainThread_(mainThread)
        , bootstrapSnapshot_(std::move(bootstrapSnapshot))
        , activationSnapshot_(std::move(activationSnapshot))
    {
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        observation_->bootstrapCalls.fetch_add(1);
        return enrolled_ ? activationSnapshot_ : bootstrapSnapshot_;
    }

    [[nodiscard]] ClientLifecycleSnapshot abandonPendingEnrollment() override
    { enrolled_ = false; return {.state = EnrollmentState::Unenrolled}; }

    [[nodiscard]] ClientLifecycleSnapshot activate(
        const std::string& accessKey) override
    {
        observation_->activateCalls.fetch_add(1);
        observation_->ranOutsideMainThread.store(
            QThread::currentThread() != mainThread_);
        {
            const std::lock_guard<std::mutex> lock(observation_->mutex);
            observation_->lastKey = accessKey;
        }
        enrolled_ = activationSnapshot_.state ==
                EnrollmentState::EnrolledOnline ||
            activationSnapshot_.state ==
                EnrollmentState::EnrolledOffline;
        return activationSnapshot_;
    }

private:
    std::shared_ptr<ActivationObservation> observation_;
    QThread* mainThread_;
    ClientLifecycleSnapshot bootstrapSnapshot_;
    ClientLifecycleSnapshot activationSnapshot_;
    bool enrolled_{false};
};

struct StartupFetchObservation {
    std::atomic<int> catalog{0};
    std::atomic<int> metadata{0};
    std::atomic<int> policy{0};
    std::atomic<int> exits{0};
    std::atomic<int> subscription{0};
};

class StartupFetchRuntime final : public IClientLifecycleRuntime {
public:
    StartupFetchRuntime(std::shared_ptr<StartupFetchObservation> calls,
        ClientLifecycleSnapshot initial)
        : calls_(std::move(calls)), initial_(std::move(initial)) {}
    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override { return initial_; }
    [[nodiscard]] bool catalogRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] bool metadataRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] bool policyRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] bool signedSubscriptionRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] CatalogRefreshSnapshot refreshCatalog() override { ++calls_->catalog; return {}; }
    [[nodiscard]] devour::app::ClientMetadataSnapshot refreshMetadata(std::string_view) override
    { ++calls_->metadata; return {}; }
    [[nodiscard]] devour::app::ClientPolicySnapshot refreshPolicy() override
    { ++calls_->policy; return {}; }
    [[nodiscard]] std::optional<devour::client::DeviceExits> refreshExits() override
    { ++calls_->exits; return {}; }
    [[nodiscard]] devour::app::ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override
    { ++calls_->subscription; return {}; }
    [[nodiscard]] ClientLifecycleSnapshot activate(const std::string&) override
    {
        return {.state = EnrollmentState::EnrolledOnline, .profileReady = true,
            .credentialIdentityEvaluated = true,
            .enrolledDeviceId = "22222222-2222-4222-8222-222222222222"};
    }
private:
    std::shared_ptr<StartupFetchObservation> calls_;
    ClientLifecycleSnapshot initial_;
};

struct RecoveryObservation {
    std::atomic<int> bootstrapCalls{0};
    std::atomic<int> recoverCalls{0};
    std::atomic<bool> ranOutsideMainThread{false};
};

// Starts wherever the test says and reports whatever the test says recovery
// produces, counting the attempts so a refused recovery can be told apart from
// a recovery that ran and failed.
class FakeRecoveryRuntime final : public IClientLifecycleRuntime {
public:
    FakeRecoveryRuntime(
        std::shared_ptr<RecoveryObservation> observation,
        QThread* mainThread,
        ClientLifecycleSnapshot bootstrapSnapshot,
        ClientLifecycleSnapshot recoverySnapshot)
        : observation_(std::move(observation))
        , mainThread_(mainThread)
        , bootstrapSnapshot_(std::move(bootstrapSnapshot))
        , recoverySnapshot_(std::move(recoverySnapshot))
    {
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        observation_->bootstrapCalls.fetch_add(1);
        return bootstrapSnapshot_;
    }

    [[nodiscard]] ClientLifecycleSnapshot recover() override
    {
        observation_->recoverCalls.fetch_add(1);
        observation_->ranOutsideMainThread.store(
            QThread::currentThread() != mainThread_);
        return recoverySnapshot_;
    }

private:
    std::shared_ptr<RecoveryObservation> observation_;
    QThread* mainThread_;
    ClientLifecycleSnapshot bootstrapSnapshot_;
    ClientLifecycleSnapshot recoverySnapshot_;
};

struct AsyncCatalogObservation {
    std::atomic<int> bootstrapCalls{0};
    std::atomic<int> catalogCalls{0};
    std::atomic<bool> catalogRanOutsideMainThread{false};
};

struct PersistentCatalogObservation {
    std::atomic<int> bootstrapCalls{0};
    std::atomic<int> cacheLoads{0};
    std::atomic<int> stateLoads{0};
    std::atomic<int> catalogCalls{0};
    std::atomic<int> stateSaves{0};
    std::mutex mutex;
    devour::client::CatalogRefreshStateLoad stateLoad;
    std::vector<devour::client::CatalogRefreshState> savedStates;
};

class AsyncCatalogRuntime final : public IClientLifecycleRuntime {
public:
    AsyncCatalogRuntime(
        std::shared_ptr<AsyncCatalogObservation> observation,
        QThread* mainThread,
        ClientLifecycleSnapshot profileSnapshot,
        std::vector<CatalogRefreshSnapshot> catalogSnapshots,
        const unsigned long catalogDelayMilliseconds)
        : observation_(std::move(observation))
        , mainThread_(mainThread)
        , profileSnapshot_(std::move(profileSnapshot))
        , catalogSnapshots_(std::move(catalogSnapshots))
        , catalogDelayMilliseconds_(
              catalogDelayMilliseconds)
    {
        if (catalogSnapshots_.empty()) {
            throw std::invalid_argument(
                "catalog snapshot sequence is empty");
        }
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        observation_->bootstrapCalls.fetch_add(1);
        return profileSnapshot_;
    }

    [[nodiscard]] bool
    catalogRefreshEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] CatalogRefreshSnapshot
    refreshCatalog() override
    {
        observation_->catalogRanOutsideMainThread.store(
            QThread::currentThread() != mainThread_);
        const int call =
            observation_->catalogCalls.fetch_add(1);
        QThread::msleep(catalogDelayMilliseconds_);
        const auto index = std::min(
            static_cast<std::size_t>(call),
            catalogSnapshots_.size() - 1U);
        return catalogSnapshots_.at(index);
    }

private:
    std::shared_ptr<AsyncCatalogObservation> observation_;
    QThread* mainThread_;
    ClientLifecycleSnapshot profileSnapshot_;
    std::vector<CatalogRefreshSnapshot> catalogSnapshots_;
    unsigned long catalogDelayMilliseconds_{0};
};

class PersistentCatalogRuntime final : public IClientLifecycleRuntime {
public:
    PersistentCatalogRuntime(
        std::shared_ptr<PersistentCatalogObservation> observation,
        ClientLifecycleSnapshot profileSnapshot,
        CatalogRefreshSnapshot cacheSnapshot,
        std::vector<CatalogRefreshSnapshot> catalogSnapshots,
        const unsigned long catalogDelayMilliseconds)
        : observation_(std::move(observation))
        , profileSnapshot_(std::move(profileSnapshot))
        , cacheSnapshot_(std::move(cacheSnapshot))
        , catalogSnapshots_(std::move(catalogSnapshots))
        , catalogDelayMilliseconds_(
              catalogDelayMilliseconds)
    {
        if (catalogSnapshots_.empty()) {
            throw std::invalid_argument(
                "persistent catalog snapshot sequence is empty");
        }
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        observation_->bootstrapCalls.fetch_add(1);
        return profileSnapshot_;
    }

    [[nodiscard]] bool
    catalogRefreshEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] bool
    catalogRefreshStatePersistenceEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] CatalogRefreshSnapshot
    loadCachedCatalog() override
    {
        observation_->cacheLoads.fetch_add(1);
        return cacheSnapshot_;
    }

    [[nodiscard]] devour::client::CatalogRefreshStateLoad
    loadCatalogRefreshState() override
    {
        observation_->stateLoads.fetch_add(1);
        const std::scoped_lock lock(observation_->mutex);
        return observation_->stateLoad;
    }

    [[nodiscard]] devour::client::CatalogRefreshStateStoreError
    saveCatalogRefreshState(
        const devour::client::CatalogRefreshState& state) override
    {
        const std::scoped_lock lock(observation_->mutex);
        observation_->savedStates.push_back(state);
        observation_->stateLoad = {
            .state = state,
            .error =
                devour::client::
                    CatalogRefreshStateStoreError::None,
        };
        observation_->stateSaves.fetch_add(1);
        return devour::client::CatalogRefreshStateStoreError::None;
    }

    [[nodiscard]] CatalogRefreshSnapshot
    refreshCatalog() override
    {
        const int call = observation_->catalogCalls.fetch_add(1);
        QThread::msleep(catalogDelayMilliseconds_);
        const auto index = std::min(
            static_cast<std::size_t>(call),
            catalogSnapshots_.size() - 1U);
        return catalogSnapshots_.at(index);
    }

private:
    std::shared_ptr<PersistentCatalogObservation> observation_;
    ClientLifecycleSnapshot profileSnapshot_;
    CatalogRefreshSnapshot cacheSnapshot_;
    std::vector<CatalogRefreshSnapshot> catalogSnapshots_;
    unsigned long catalogDelayMilliseconds_{0};
};

[[nodiscard]] CatalogRefreshSnapshot
acceptedStartupCacheCatalog();

#ifdef _WIN32
class DpapiCatalogRuntime final : public IClientLifecycleRuntime {
public:
    DpapiCatalogRuntime(
        std::shared_ptr<PersistentCatalogObservation> observation,
        std::filesystem::path stateRoot,
        CatalogRefreshSnapshot networkSnapshot)
        : observation_(std::move(observation))
        , stateStore_(
              std::move(stateRoot),
              "33333333-3333-4333-8333-333333333333")
        , networkSnapshot_(std::move(networkSnapshot))
    {
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        observation_->bootstrapCalls.fetch_add(1);
        return {
            .state = EnrollmentState::EnrolledOffline,
            .profileReady = true,
        };
    }

    [[nodiscard]] bool
    catalogRefreshEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] bool
    catalogRefreshStatePersistenceEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] CatalogRefreshSnapshot
    loadCachedCatalog() override
    {
        observation_->cacheLoads.fetch_add(1);
        return acceptedStartupCacheCatalog();
    }

    [[nodiscard]] devour::client::CatalogRefreshStateLoad
    loadCatalogRefreshState() override
    {
        observation_->stateLoads.fetch_add(1);
        return stateStore_.load();
    }

    [[nodiscard]] devour::client::CatalogRefreshStateStoreError
    saveCatalogRefreshState(
        const devour::client::CatalogRefreshState& state) override
    {
        const auto error = stateStore_.save(state);
        observation_->stateSaves.fetch_add(1);
        return error;
    }

    [[nodiscard]] CatalogRefreshSnapshot
    refreshCatalog() override
    {
        observation_->catalogCalls.fetch_add(1);
        QThread::msleep(1);
        return networkSnapshot_;
    }

private:
    std::shared_ptr<PersistentCatalogObservation> observation_;
    devour::client::WindowsDpapiCatalogRefreshStateStore
        stateStore_;
    CatalogRefreshSnapshot networkSnapshot_;
};
#endif

[[nodiscard]] CatalogRefreshSnapshot acceptedNetworkCatalog()
{
    return {
        .source = devour::client::CatalogSource::Network,
        .protocols = {"wireguard"},
        .expiresAt =
            std::chrono::system_clock::now() +
            std::chrono::minutes(10),
        .ready = true,
    };
}

[[nodiscard]] CatalogRefreshSnapshot acceptedCacheCatalog()
{
    auto snapshot = acceptedNetworkCatalog();
    snapshot.apiError =
        devour::client::ClientApiError::TransportFailure;
    snapshot.source = devour::client::CatalogSource::Cache;
    return snapshot;
}

[[nodiscard]] CatalogRefreshSnapshot acceptedStartupCacheCatalog()
{
    auto snapshot = acceptedCacheCatalog();
    snapshot.apiError = devour::client::ClientApiError::None;
    return snapshot;
}

void waitUntilFinished(ClientLifecycleController& controller)
{
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(
        &timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ClientLifecycleController::changed,
        &loop,
        [&] {
            if (!controller.busy()) {
                loop.quit();
            }
        });
    timeout.start(2000);
    if (controller.busy()) {
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(!controller.busy(), "lifecycle worker did not finish");
    expect(timeout.isActive(), "lifecycle worker exceeded test deadline");
}

void waitUntilCatalog(
    ClientLifecycleController& controller,
    const std::function<bool()>& predicate)
{
    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(
        &timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ClientLifecycleController::changed,
        &loop,
        [&] {
            if (predicate()) {
                loop.quit();
            }
        });
    timeout.start(2000);
    if (!predicate()) {
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(predicate(), "catalog lifecycle did not reach expected state");
    expect(timeout.isActive(), "catalog lifecycle exceeded test deadline");
}

void waitUntilCondition(
    const std::function<bool()>& predicate,
    const std::string& message,
    const int timeoutMilliseconds = 2000)
{
    QEventLoop loop;
    QTimer timeout;
    QTimer poll;
    timeout.setSingleShot(true);
    poll.setInterval(1);
    QObject::connect(
        &timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
        if (predicate()) {
            loop.quit();
        }
    });
    timeout.start(timeoutMilliseconds);
    poll.start();
    if (!predicate()) {
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(timeout.isActive() && predicate(), message);
}

struct ProfileRefreshObservation {
    std::atomic<int> profileCalls{0};
    std::atomic<std::int64_t> firstProfileStartMilliseconds{0};
    std::atomic<int> catalogCalls{0};
    std::atomic<bool> attemptGuardObserved{false};
    std::atomic<bool> ranOutsideMainThread{false};
    std::atomic<bool> holdRefresh{false};
    std::mutex mutex;
    std::optional<devour::client::SubscriptionStatus> subscriptionReply;
    devour::client::CatalogRefreshStateLoad persisted;
    devour::client::CatalogRefreshStateStoreError saveError{
        devour::client::CatalogRefreshStateStoreError::None};
};

[[nodiscard]] ClientLifecycleSnapshot refreshableProfile(
    const std::uint64_t version,
    const std::chrono::system_clock::time_point refreshAfter)
{
    return {
        .state = EnrollmentState::EnrolledOffline,
        .connectionProfile = devour::agent::LocalAgentVpnProfileBinding{
            .profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222",
            .manifestVersion = version,
        },
        .profileRefreshAfter = refreshAfter,
        .profileReady = true,
    };
}

class ScheduledProfileRuntime final : public IClientLifecycleRuntime {
public:
    ScheduledProfileRuntime(
        std::shared_ptr<ProfileRefreshObservation> observation,
        QThread* mainThread,
        ClientLifecycleSnapshot initial,
        std::vector<ClientLifecycleSnapshot> updates)
        : observation_(std::move(observation))
        , mainThread_(mainThread)
        , initial_(std::move(initial))
        , updates_(std::move(updates))
    {
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        return initial_;
    }
    [[nodiscard]] bool catalogRefreshEnabled() const noexcept override
    {
        return true;
    }
    [[nodiscard]] bool profileRefreshEnabled() const noexcept override
    {
        return true;
    }
    [[nodiscard]] bool catalogRefreshStatePersistenceEnabled()
        const noexcept override
    {
        return true;
    }
    [[nodiscard]] CatalogRefreshSnapshot loadCachedCatalog() override
    {
        return acceptedStartupCacheCatalog();
    }
    [[nodiscard]] devour::client::CatalogRefreshStateLoad
    loadCatalogRefreshState() override
    {
        const std::scoped_lock lock(observation_->mutex);
        return observation_->persisted;
    }
    [[nodiscard]] devour::client::CatalogRefreshStateStoreError
    saveCatalogRefreshState(
        const devour::client::CatalogRefreshState& state) override
    {
        const std::scoped_lock lock(observation_->mutex);
        if (observation_->saveError !=
            devour::client::CatalogRefreshStateStoreError::None) {
            return observation_->saveError;
        }
        observation_->persisted = {
            .state = state,
            .error = devour::client::CatalogRefreshStateStoreError::None,
        };
        return devour::client::CatalogRefreshStateStoreError::None;
    }
    [[nodiscard]] CatalogRefreshSnapshot refreshCatalog() override
    {
        ++observation_->catalogCalls;
        return acceptedNetworkCatalog();
    }
    [[nodiscard]] std::optional<devour::client::SubscriptionStatus> refreshSubscription() override
    {
        const std::scoped_lock lock(observation_->mutex);
        return observation_->subscriptionReply;
    }
    [[nodiscard]] ClientLifecycleSnapshot refreshProfile() override
    {
        observation_->ranOutsideMainThread.store(
            QThread::currentThread() != mainThread_);
        int call;
        {
            const std::scoped_lock lock(observation_->mutex);
            const auto now = std::chrono::duration_cast<
                std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            if (observation_->profileCalls.load() == 0) observation_->firstProfileStartMilliseconds.store(now);
            call = observation_->profileCalls.fetch_add(1);
            observation_->attemptGuardObserved.store(
                observation_->persisted.loaded() &&
                observation_->persisted.state.nextAttemptUnixMilliseconds > now);
        }
        // Bound the fake's wait so a failing assertion cannot wedge destruction.
        const auto until = std::chrono::steady_clock::now() +
            std::chrono::milliseconds(500);
        while (observation_->holdRefresh.load() &&
            std::chrono::steady_clock::now() < until) {
            QThread::msleep(1);
        }
        return updates_.at(std::min(
            static_cast<std::size_t>(call), updates_.size() - 1U));
    }

private:
    std::shared_ptr<ProfileRefreshObservation> observation_;
    QThread* mainThread_;
    ClientLifecycleSnapshot initial_;
    std::vector<ClientLifecycleSnapshot> updates_;
};

[[nodiscard]] CatalogRefreshSchedule profileTestSchedule()
{
    return {
        .regularInterval = std::chrono::milliseconds(600),
        .initialRetry = std::chrono::milliseconds(100),
        .maximumRetry = std::chrono::milliseconds(400),
        .expirySafetyMargin = std::chrono::milliseconds(5),
        .minimumInterval = std::chrono::milliseconds(5),
        .eventMinimumInterval = std::chrono::milliseconds(100),
        .eventJitterMaximum = std::chrono::milliseconds::zero(),
        .startupJitterMaximum = std::chrono::milliseconds::zero(),
    };
}

void signedProfileRefreshDeadlinePreservesReadyProfileDuringFetch()
{
    using namespace std::chrono_literals;
    auto observation = std::make_shared<ProfileRefreshObservation>();
    observation->holdRefresh = true;
    const auto due = std::chrono::system_clock::now() + 180ms;
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread, due] {
            return std::make_unique<ScheduledProfileRuntime>(
                observation, mainThread, refreshableProfile(1U, due),
                std::vector<ClientLifecycleSnapshot>{
                    refreshableProfile(2U, due + 1h)});
        }, profileTestSchedule());
    controller.start();
    waitUntilFinished(controller);
    waitUntilCondition([&] { return observation->catalogCalls.load() == 1; },
        "initial catalog tick did not complete");
    expect(observation->profileCalls.load() == 0,
        "profile fetch ran before its signed refresh_after");
    waitUntilCondition([&] { return observation->profileCalls.load() == 1; },
        "signed refresh_after did not trigger profile refresh");
    expect(std::chrono::system_clock::now() >= due &&
        controller.profileReady() && controller.connectionProfile()->manifestVersion == 1U &&
        !controller.busy() && observation->attemptGuardObserved.load() &&
        observation->ranOutsideMainThread.load(),
        "profile refresh bypassed its guard, blocked UI or dropped the existing binding");
    observation->holdRefresh = false;
    waitUntilCondition([&] {
        return controller.connectionProfile()->manifestVersion == 2U;
    }, "successfully staged profile refresh was not published");
    expect(controller.catalogReady(),
        "publishing refreshed profile discarded the trusted catalog");
}

void profileRefreshRespectsPersistedRetryAndPreservesBindingOnFailure()
{
    using namespace std::chrono_literals;
    auto observation = std::make_shared<ProfileRefreshObservation>();
    // Persisted scheduling has millisecond precision. Keep the asserted
    // deadline identical to the stored one instead of flooring it only on
    // write and then asserting against a later fractional-millisecond time.
    const auto due = std::chrono::ceil<std::chrono::milliseconds>(
        std::chrono::system_clock::now() + 160ms);
    observation->persisted = {
        .state = {
            .nextAttemptUnixMilliseconds =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    due.time_since_epoch()).count(),
            .retryAttempt = 1U,
        },
        .error = devour::client::CatalogRefreshStateStoreError::None,
    };
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread, due] {
            return std::make_unique<ScheduledProfileRuntime>(
                observation, mainThread, refreshableProfile(1U, due - 1h),
                std::vector<ClientLifecycleSnapshot>{
                    {
                        .state = EnrollmentState::RecoveryRequired,
                        .error = EnrollmentLifecycleError::ApiFailure,
                        .apiError = devour::client::ClientApiError::TransportFailure,
                    },
                    refreshableProfile(2U, due + 1h),
                });
        }, profileTestSchedule());
    controller.start();
    waitUntilFinished(controller);
    const auto dueMilliseconds = due.time_since_epoch().count();
    const auto respectedDeadline = [&] {
        return observation->profileCalls.load() == 0 ||
            observation->firstProfileStartMilliseconds.load() >= dueMilliseconds;
    };
    expect(respectedDeadline(),
        "overdue signed refresh ignored persisted retry deadline");
    waitUntilCondition([&] { return !controller.catalogBusy(); },
        "persisted profile retry state did not finish loading");
    controller.setWindowVisible(false);
    controller.setWindowVisible(true);
    expect(respectedDeadline(),
        "foreground restoration bypassed persisted profile retry floor");
    waitUntilCondition([&] {
        return controller.error() == QStringLiteral("transport_failure");
    }, "profile refresh failure was not surfaced");
    const auto failedAt = std::chrono::steady_clock::now();
    expect(observation->firstProfileStartMilliseconds.load() >= dueMilliseconds,
        "profile refresh ran before the persisted retry deadline");
    expect(controller.profileReady() &&
        controller.connectionProfile()->manifestVersion == 1U,
        "failed profile refresh invalidated an existing staged binding");
    waitUntilCondition([&] {
        return controller.connectionProfile()->manifestVersion == 2U;
    }, "failed profile refresh did not recover on bounded retry");
    expect(std::chrono::steady_clock::now() - failedAt >= 150ms &&
        observation->profileCalls.load() == 2,
        "profile retry discarded the persisted backoff attempt");
}

void optionalCatalogGuardCannotBlockProfileAndUnchangedDeadlineDoesNotSpin()
{
    using namespace std::chrono_literals;
    for (const bool failGuard : {true, false}) {
        auto observation = std::make_shared<ProfileRefreshObservation>();
        if (failGuard) {
            observation->saveError =
                devour::client::CatalogRefreshStateStoreError::WriteFailure;
        }
        const auto due = std::chrono::system_clock::now() - 1h;
        QThread* const mainThread = QThread::currentThread();
        ClientLifecycleController controller(
            [observation, mainThread, due] {
                return std::make_unique<ScheduledProfileRuntime>(
                    observation, mainThread, refreshableProfile(1U, due),
                    std::vector<ClientLifecycleSnapshot>{refreshableProfile(1U, due)});
            }, profileTestSchedule());
        controller.start();
        waitUntilFinished(controller);
        waitUntilCondition([&] {
            return observation->catalogCalls.load() >= 1 && !controller.catalogBusy();
        }, "guarded profile refresh did not settle");
        const auto settledAt = std::chrono::steady_clock::now();
        waitUntilCondition([&] {
            return std::chrono::steady_clock::now() - settledAt >= 50ms;
        }, "profile stability wait did not complete");
        expect(observation->profileCalls.load() == 1 &&
            controller.profileReady() && controller.connectionProfile()->manifestVersion == 1U,
            "optional guard blocked profile renewal or unchanged refresh_after caused a fetch loop");
    }
}

void clockRejectedBootstrapRecoversThroughGuardedScheduledRefresh()
{
    using namespace std::chrono_literals;
    auto observation = std::make_shared<ProfileRefreshObservation>();
    const auto due = std::chrono::system_clock::now() + 160ms;
    observation->persisted = {
        .state = {
            .nextAttemptUnixMilliseconds =
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    due.time_since_epoch()).count(),
            .retryAttempt = 1U,
        },
        .error = devour::client::CatalogRefreshStateStoreError::None,
    };
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread, due] {
            return std::make_unique<ScheduledProfileRuntime>(
                observation, mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .activationError =
                        devour::client::ProfileActivationError::AgentRejected,
                    .agentError = devour::agent::LocalAgentError::ClockUntrusted,
                },
                std::vector<ClientLifecycleSnapshot>{
                    {
                        .state = EnrollmentState::EnrolledOnline,
                        .error = EnrollmentLifecycleError::ApiFailure,
                        .apiError = devour::client::ClientApiError::RateLimited,
                    },
                    refreshableProfile(43U, due + 1h),
                });
        }, profileTestSchedule());
    controller.start();
    waitUntilFinished(controller);
    expect(controller.state() == QStringLiteral("recovery_required") &&
               !controller.profileReady() && observation->profileCalls.load() == 0,
           "clock-rejected cache bypassed the persisted refresh delay");
    waitUntilCondition([&] {
        return observation->profileCalls.load() == 1 && !controller.catalogBusy();
    }, "clock-rejected bootstrap did not request profile recovery");
    const auto failedAt = std::chrono::steady_clock::now();
    expect(!controller.profileReady() && observation->attemptGuardObserved.load(),
           "failed temporal recovery exposed a connectable profile or skipped guard");
    waitUntilCondition([&] { return controller.profileReady(); },
        "clock-rejected bootstrap did not recover automatically");
    expect(controller.connectionProfile()->manifestVersion == 43U &&
               observation->profileCalls.load() == 2 &&
               std::chrono::steady_clock::now() - failedAt >= 150ms &&
               observation->ranOutsideMainThread.load(),
           "temporal recovery bypassed backoff or failed to publish renewed binding");
}

struct CachedStageObservation {
    std::atomic<unsigned> stages{0U};
    std::atomic<unsigned> serverRefreshes{0U};
    bool persistentClockRefusal{false};
    std::atomic<bool> holdStage{false};
};

ClientLifecycleSnapshot cachedStagePending()
{
    ClientLifecycleSnapshot snapshot{
        .state = EnrollmentState::EnrolledOffline,
        .activationError = devour::client::ProfileActivationError::AgentRejected,
        .agentError = devour::agent::LocalAgentError::ClockUntrusted,
        .credentialIdentityEvaluated = true,
        .enrolledDeviceId = "22222222-2222-4222-8222-222222222222"};
    snapshot.cachedConnection = devour::app::CachedConnectionPresentation{
        .candidates = {{.id = "cached", .entryCode = "enx", .protocol = "wg_adaptive"}},
        .exitRegion = "de",
        .entryLabels = {{"enx", {.displayName = "Cached entry", .city = "Novosibirsk"}}}};
    snapshot.cachedProfileRetryPending = true;
    return snapshot;
}

class CachedStageRuntime final : public IClientLifecycleRuntime {
public:
    explicit CachedStageRuntime(std::shared_ptr<CachedStageObservation> value) : value_(std::move(value)) {}
    ClientLifecycleSnapshot bootstrap() override { return cachedStagePending(); }
    bool profileRefreshEnabled() const noexcept override { return true; }
    ClientLifecycleSnapshot restageCachedProfile() override
    {
        const auto attempt = ++value_->stages;
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (value_->holdStage && std::chrono::steady_clock::now() < until) QThread::msleep(1);
        if (value_->persistentClockRefusal || attempt == 1U) return cachedStagePending();
        return refreshableProfile(42U, std::chrono::system_clock::now() + std::chrono::hours(1));
    }
    ClientLifecycleSnapshot refreshProfile() override
    { ++value_->serverRefreshes; return cachedStagePending(); }
private:
    std::shared_ptr<CachedStageObservation> value_;
};

void cachedProfileStartupRetriesLocallyWithoutGrantingAuthority()
{
    using namespace std::chrono_literals;
    auto observation = std::make_shared<CachedStageObservation>();
    ClientLifecycleController controller([observation] { return std::make_unique<CachedStageRuntime>(observation); });
    controller.start();
    expect(controller.serviceStarting(), "initial bootstrap was presented as unavailable");
    waitUntilFinished(controller);
    expect(controller.serviceStarting() && !controller.profileReady() && !controller.connectionProfile() &&
        controller.connectionCandidates().empty() && controller.cachedConnectionCandidates().size() == 1U &&
        controller.cachedConnectionExitRegion() == "de" &&
        controller.cachedConnectionEntryLabels().at("enx").displayName == "Cached entry" &&
        observation->stages == 0U && observation->serverRefreshes == 0U,
        "cached startup metadata was lost, became connection authority, or waited on a server");
    devour::app::ClientLifecycleIdleHarness::retryCachedProfile(controller);
    waitUntilCondition([&] { return observation->stages == 1U && controller.serviceStarting(); },
        "first local cached staging retry did not run");
    // Wait for the queued result, so a second request cannot overlap it.
    QCoreApplication::processEvents();
    waitUntilCondition([&] { return controller.findChild<QTimer*>(QStringLiteral("cachedProfileRetryTimer"))->isActive(); },
        "local staging retry did not retain its bounded retry timer");
    devour::app::ClientLifecycleIdleHarness::retryCachedProfile(controller);
    waitUntilCondition([&] { return controller.profileReady(); }, "cached staging did not recover promptly");
    expect(!controller.serviceStarting() && controller.connectionProfile()->manifestVersion == 42U &&
        controller.cachedConnectionCandidates().empty() && observation->stages == 2U && observation->serverRefreshes == 0U,
        "local cache recovery renewed the profile, retained startup UI, or fetched the server first");
}

void mobileInactiveCachedStageWaitsForForeground()
{
    auto observation = std::make_shared<CachedStageObservation>();
    ClientLifecycleController controller([observation] { return std::make_unique<CachedStageRuntime>(observation); });
    controller.start();
    waitUntilFinished(controller);
    auto* timer = controller.findChild<QTimer*>(QStringLiteral("cachedProfileRetryTimer"));
    expect(timer && timer->isActive(), "mobile cached-stage fixture did not arm its local retry");
    controller.setMobileApplicationActive(false);
    // Model an already queued timer callback and a late bootstrap result.
    QMetaObject::invokeMethod(timer, "timeout", Qt::DirectConnection);
    devour::app::ClientLifecycleIdleHarness::publishProfile(controller, cachedStagePending());
    QCoreApplication::processEvents();
    expect(!timer->isActive() && observation->stages == 0U && observation->serverRefreshes == 0U && controller.serviceStarting(),
        "inactive Android cached-stage callback rearmed work or lost the pending local stage");
    controller.setMobileApplicationActive(true);
    expect(timer->isActive(), "Android foreground did not resume the pending cached stage");
    devour::app::ClientLifecycleIdleHarness::retryCachedProfile(controller);
    waitUntilCondition([&] { return observation->stages == 1U && timer->isActive(); },
        "Android foreground local stage did not retain bounded retry behavior");
}

void persistentCachedClockRefusalRemainsBoundedAndCannotConnect()
{
    auto observation = std::make_shared<CachedStageObservation>();
    observation->persistentClockRefusal = true;
    ClientLifecycleController controller([observation] { return std::make_unique<CachedStageRuntime>(observation); });
    controller.start();
    waitUntilFinished(controller);
    for (unsigned attempt = 1U; attempt <= 3U; ++attempt) {
        devour::app::ClientLifecycleIdleHarness::retryCachedProfile(controller);
        waitUntilCondition([&] {
            const auto* timer = controller.findChild<QTimer*>(QStringLiteral("cachedProfileRetryTimer"));
            return observation->stages == attempt && (attempt == 3U ? !controller.serviceStarting() : timer->isActive());
        }, "bounded local cache retry did not settle");
    }
    expect(!controller.profileReady() && !controller.connectionProfile() && !controller.serviceStarting() &&
        controller.error() == QStringLiteral("profile_refresh_required") &&
        controller.cachedConnectionCandidates().empty() && observation->serverRefreshes == 0U,
        "persistent privileged clock refusal was hidden or granted cached connection authority");
}

void canceledCachedStageCanRetryWithoutPublishingTheCanceledResult()
{
    auto observation = std::make_shared<CachedStageObservation>();
    observation->holdStage = true;
    ClientLifecycleController controller([observation] { return std::make_unique<CachedStageRuntime>(observation); });
    controller.start();
    waitUntilFinished(controller);
    devour::app::ClientLifecycleIdleHarness::retryCachedProfile(controller);
    waitUntilCondition([&] { return observation->stages == 1U; }, "held local stage did not enter its worker");
    expect(controller.requestDevices({.action = devour::app::ClientDeviceAction::Refresh,
        .audience = controller.subscriptionAudience()}), "device request could not cancel held background staging");
    observation->holdStage = false;
    expect(controller.serviceStarting() && !controller.profileReady() && !controller.connectionProfile(),
        "canceled cached stage published connection authority");
    waitUntilCondition([&] { return controller.profileReady(); }, "canceled local cache stage stayed permanently busy");
    expect(observation->stages == 2U && observation->serverRefreshes == 0U && !controller.serviceStarting(),
        "canceled local stage could not restage the cached version before a server refresh");
}

void authenticatedActivationSurvivesProfileProvisioningFailure()
{
    using namespace std::chrono_literals;
    for (const bool needsBootRenewal : {false, true}) {
        auto observation = std::make_shared<ProfileRefreshObservation>();
        const auto due = std::chrono::system_clock::now() + 160ms;
        observation->persisted = {
            .state = {.nextAttemptUnixMilliseconds =
                std::chrono::duration_cast<std::chrono::milliseconds>(due.time_since_epoch()).count(),
                .retryAttempt = 1U},
            .error = devour::client::CatalogRefreshStateStoreError::None};
        auto initial = needsBootRenewal ? ClientLifecycleSnapshot{
            .state = EnrollmentState::EnrolledOffline,
            .activationError = devour::client::ProfileActivationError::AgentRejected,
            .agentError = devour::agent::LocalAgentError::ClockUntrusted}
            : refreshableProfile(42U, due - 1h);
        initial.pendingEnrollment = true; // Final cleanup of an already committed activation failed.
        initial.credentialIdentityEvaluated = true;
        initial.enrolledDeviceId = "22222222-2222-4222-8222-222222222222";
        auto* const mainThread = QThread::currentThread();
        ClientLifecycleController controller([observation, mainThread, initial, due] {
            return std::make_unique<ScheduledProfileRuntime>(observation, mainThread, initial,
                std::vector<ClientLifecycleSnapshot>{
                    {.state = EnrollmentState::RecoveryRequired,
                     .error = EnrollmentLifecycleError::ApiFailure,
                     .apiError = devour::client::ClientApiError::ProvisioningFailed},
                    refreshableProfile(43U, due + 1h)});
        }, profileTestSchedule());
        controller.start();
        waitUntilFinished(controller);
        expect(controller.state() == QStringLiteral("enrolled_offline") &&
            !controller.needsAccessKey() && !controller.recoverable() &&
            controller.profileReady() == !needsBootRenewal,
            "authenticated committed activation was replaced by key entry or granted an unusable profile");
        waitUntilCondition([&] {
            return observation->profileCalls == 1 &&
                controller.error() == QStringLiteral("provisioning_failed");
        }, "profile provisioning failure lost its exact API category");
        expect(controller.state() == QStringLiteral("enrolled_offline") &&
            !controller.needsAccessKey() && !controller.recoverable() &&
            controller.profileReady() == !needsBootRenewal &&
            (needsBootRenewal ? !controller.connectionProfile().has_value() :
                controller.connectionProfile()->manifestVersion == 42U),
            "503 refresh erased activation or made an old-boot profile connectable");
        waitUntilCondition([&] {
            return controller.profileReady() && controller.connectionProfile()->manifestVersion == 43U;
        }, "activated profile did not recover through the existing bounded refresh retry");
    }
}

#ifdef _WIN32
int runDpapiCatalogScheduleHelper(
    const QString& root,
    const bool seedRetry)
{
    auto observation =
        std::make_shared<PersistentCatalogObservation>();
    const CatalogRefreshSchedule schedule{
        .regularInterval = std::chrono::seconds(2),
        .initialRetry = std::chrono::milliseconds(1500),
        .maximumRetry = std::chrono::milliseconds(1500),
        .expirySafetyMargin = std::chrono::milliseconds(10),
        .minimumInterval = std::chrono::milliseconds(1),
        .eventMinimumInterval = std::chrono::milliseconds(1),
        .eventJitterMaximum = std::chrono::milliseconds::zero(),
        .startupJitterMaximum = std::chrono::milliseconds::zero(),
    };
    CatalogRefreshSnapshot networkSnapshot;
    if (seedRetry) {
        networkSnapshot = {
            .error =
                devour::client::CatalogLifecycleError::ApiFailure,
            .apiError =
                devour::client::ClientApiError::TransportFailure,
        };
    } else {
        networkSnapshot = acceptedNetworkCatalog();
    }
    // QTemporaryDir returns Qt separators. The Windows storage admission
    // deliberately accepts only native canonical path components.
    const auto stateRoot = std::filesystem::path(root.toStdWString()).make_preferred();
    ClientLifecycleController controller(
        [observation, stateRoot, networkSnapshot] {
            return std::make_unique<DpapiCatalogRuntime>(
                observation, stateRoot, networkSnapshot);
        },
        schedule);
    controller.start();
    waitUntilFinished(controller);

    if (seedRetry) {
        waitUntilCatalog(controller, [&] {
            return observation->catalogCalls.load() == 1 &&
                !controller.catalogBusy();
        });
        waitUntilCondition(
            [&] {
                return observation->stateSaves.load() >= 2;
            },
            "seed process did not persist guard/outcome");
        const bool ready = controller.catalogReady();
        const auto scheduleError = controller.catalogScheduleError();
        expect(
            !ready && scheduleError == QStringLiteral("none"),
            "seed process published failure or schedule error; catalogReady=" + std::to_string(ready) +
                "; catalogScheduleError=" + scheduleError.toStdString());
        return 0;
    }

    waitUntilCondition(
        [&] {
            return observation->cacheLoads.load() == 1 &&
                observation->stateLoads.load() == 1 &&
                observation->catalogCalls.load() == 0 &&
                controller.catalogReady() &&
                !controller.catalogBusy();
        },
        "resume process did not load cache/deadline first");
    QEventLoop quietWindow;
    QTimer::singleShot(100, &quietWindow, &QEventLoop::quit);
    quietWindow.exec(QEventLoop::ExcludeUserInputEvents);
    expect(
        observation->catalogCalls.load() == 0 &&
            controller.catalogSource() ==
                QStringLiteral("cache"),
        "resume process bypassed DPAPI deadline");
    waitUntilCondition(
        [&] {
            return observation->catalogCalls.load() == 1 &&
                controller.catalogReady() &&
                !controller.catalogBusy();
        },
        "resume process did not refresh after DPAPI deadline",
        3000);
    waitUntilCondition(
        [&] {
            return observation->stateSaves.load() >= 2;
        },
        "resume process did not persist guard/success");
    return 0;
}
#endif

void unconfiguredControllerFailsClosed()
{
    ClientLifecycleController controller;
    expect(!controller.configured(), "empty factory was configured");
    expect(
        controller.state() == QStringLiteral("unconfigured"),
        "unconfigured state was not explicit");
    expect(
        controller.error() == QStringLiteral("none"),
        "unconfigured controller reported a synthetic failure");
    expect(!controller.profileReady(), "unconfigured profile was ready");
    expect(
        !controller.catalogBusy() &&
            !controller.catalogReady() &&
            controller.catalogError() ==
                QStringLiteral("not_evaluated") &&
            controller.catalogSource() == QStringLiteral("none") &&
            controller.catalogProtocols().isEmpty(),
        "unconfigured catalog state was not explicit");

    controller.start();
    expect(!controller.busy(), "unconfigured controller started work");
}

void incompleteConfiguredRuntimeFailsClosed()
{
    devour::app::ConfiguredClientLifecycleDependencies dependencies;
    expect(
        !dependencies.valid(),
        "empty portable lifecycle dependencies were accepted");
    expect(
        !devour::app::makeConfiguredClientLifecycleRuntime(
            std::move(dependencies)),
        "incomplete portable lifecycle runtime was constructed");
}

void buildCompositionMatchesExplicitConfiguration()
{
    const bool configured = static_cast<bool>(
        devour::app::makeClientLifecycleRuntimeFactory());
    expect(
        configured ==
            (DEVOUR_EXPECT_CLIENT_LIFECYCLE_CONFIGURED != 0),
        "desktop composition ignored the validated build gate");
    const bool vpnConfigured = static_cast<bool>(
        devour::app::makeLocalAgentVpnAgentFactory());
    expect(
        vpnConfigured ==
            (DEVOUR_EXPECT_LOCAL_AGENT_VPN_AGENT_CONFIGURED != 0),
        "VPN-agent composition ignored the platform build gate");
    const bool persistenceConfigured = static_cast<bool>(
        devour::app::
            makeFailoverPersistenceRuntimeFactory());
    expect(
        persistenceConfigured ==
            (DEVOUR_EXPECT_FAILOVER_PERSISTENCE_CONFIGURED != 0),
        "failover persistence ignored the platform build gate");
}

void signedManifestPolicyMappingIsExact()
{
    const devour::profile::ManifestFailoverPolicy manifestPolicy{
        .failureThreshold = 7,
        .connectGrace = std::chrono::seconds(73),
        .candidateCooldown = std::chrono::seconds(901),
        .minimumDwell = std::chrono::seconds(41),
        .maxSwitchesPer15Minutes = 11,
        .preemptToPrimary = false,
    };

    const auto policy =
        devour::app::connectionPolicyFromManifest(manifestPolicy);
    expect(
        policy.failureThreshold == 7U &&
            policy.connectGrace == std::chrono::seconds(73) &&
            policy.candidateCooldown == std::chrono::seconds(901) &&
            policy.minimumDwell == std::chrono::seconds(41) &&
            policy.maxAutomaticSwitches == 11U &&
            policy.switchWindow == std::chrono::minutes(15),
        "configured runtime policy drifted from the trusted manifest");
}

void mappedConnectGraceWaitsForTheActualNativeDeadline()
{
    class PolicyClock final : public devour::failover::IClock {
    public:
        devour::failover::MonotonicTimePoint value{};
        [[nodiscard]] devour::failover::MonotonicTimePoint now() const override { return value; }
    };
    for (const auto signedGrace : {std::chrono::seconds(5), std::chrono::seconds(120)}) {
        auto manifest = devour::profile::ManifestFailoverPolicy{};
        manifest.connectGrace = signedGrace;
        manifest.failureThreshold = 1U;
        const auto policy = devour::app::connectionPolicyFromManifest(manifest);
        const auto deadline = (std::max)(std::chrono::seconds(15), signedGrace);
        expect(policy.connectGrace == deadline,
            "production mapping shortened the native minimum or longer signed grace");
        PolicyClock clock;
        const auto observation = std::make_shared<VpnObservation>();
        RecordingVpnAgent agent(observation);
        devour::failover::SingleTunnelAgentAdapter adapter(agent);
        devour::failover::FailoverController controller({
            {.id = "primary", .entryCode = "entry-a", .protocol = "wg_adaptive", .priority = 0},
            {.id = "backup", .entryCode = "entry-b", .protocol = "wg_adaptive", .priority = 1}},
            policy, adapter, clock);
        controller.connect();
        clock.value += deadline - std::chrono::seconds(1);
        controller.onHealthSample(devour::failover::HealthSnapshot::softFailure());
        expect(controller.activeCandidate() && controller.activeCandidate()->id == "primary" &&
            observation->connectCalls == 1 && controller.consecutiveFailures() == 0U,
            "production policy tore down a pending connection before the native deadline");
        clock.value += std::chrono::seconds(1);
        controller.onHealthSample(devour::failover::HealthSnapshot::softFailure());
        expect(controller.activeCandidate() && controller.activeCandidate()->id == "backup" &&
            observation->connectCalls == 2,
            "mapped native deadline prevented a genuinely expired connection from switching");
    }
}

void publicCatalogProtocolMappingIsExact()
{
    devour::agent::LocalAgentCapabilities capabilities{
        .available = true,
        .protocolVersion =
            devour::agent::LocalAgentProtocolVersion,
        .maximumRequestBytes =
            devour::agent::MaximumAgentRequestBytes,
        .supportedProtocols = {
            "wg_adaptive",
            "amneziawg",
            "xray_client",
            "hysteria2",
            "hy2_adaptive",
            "hy2_adaptive_lan",
            "hy2_xray",
            "hy2_xray_lan",
            "openvpn",
            "internal_future_protocol",
        },
        .sessionCommandsAvailable = true,
        .healthCommandAvailable = true,
    };
    const auto mapped =
        devour::app::publicCatalogProtocolsFromAgent(
            capabilities);
    expect(
        mapped.size() == 5U &&
            mapped.contains("wireguard") &&
            mapped.contains("amneziawg") &&
            mapped.contains("xray") &&
            mapped.contains("hysteria2") &&
            mapped.contains("openvpn") &&
            !mapped.contains("wg_adaptive") &&
            !mapped.contains("xray_client") &&
            !mapped.contains("hy2_adaptive") &&
            !mapped.contains("internal_future_protocol"),
        "internal agent protocols escaped public catalog namespace");

    capabilities.healthCommandAvailable = false;
    expect(
        devour::app::publicCatalogProtocolsFromAgent(
            capabilities).empty(),
        "incomplete agent capabilities advertised public protocol");

    capabilities.healthCommandAvailable = true;
    capabilities.supportedProtocols = {
        "wireguard",
        "xray",
    };
    expect(
        devour::app::publicCatalogProtocolsFromAgent(
            capabilities).empty(),
        "unmapped agent protocol was guessed as public capability");
}

void temporarilyUnavailableServiceBootstrapsAgainWithoutRestart()
{
    const auto factories = std::make_shared<std::atomic<int>>(0);
    const auto observation = std::make_shared<RuntimeObservation>();
    auto* const ui = QThread::currentThread();
    ClientLifecycleController controller([factories, observation, ui]() -> std::unique_ptr<IClientLifecycleRuntime> {
        if (factories->fetch_add(1) < 2) throw devour::app::LocalVpnServiceUnavailable{};
        return std::make_unique<FakeRuntime>(observation, ui,
            ClientLifecycleSnapshot{.state = EnrollmentState::Unenrolled});
    });
    controller.setInitializationRetrySchedule(std::chrono::milliseconds(20), std::chrono::milliseconds(40));
    controller.start();
    waitUntilCondition([&] { return factories->load() == 3 && !controller.busy() && controller.needsAccessKey(); },
        "service startup race required restarting the application");
    expect(controller.error() == QStringLiteral("none") && observation->calls.load() == 1,
        "successful automatic bootstrap retained the service failure");
    controller.retryInitialization();
    expect(factories->load() == 3 && !controller.busy(),
        "network hint restarted an already healthy enrollment runtime");
}

#ifdef _WIN32
QString canonicalAccountFixtureParent()
{
    // Only inspect the native KnownFolder boundary. Every account file is in
    // a unique synthetic child, never in an installed application's stores.
    static const auto local = devour::agent::resolveWindowsLocalAppDataStorageRoot();
    expect(local.held != nullptr, "cannot resolve isolated account fixture parent: reason=" +
        std::to_string(local.refusalReason) + " native=" + std::to_string(local.nativeError));
    return QString::fromStdWString(local.path.wstring());
}
#endif

void unavailableAccountStorageReportsAPlainPersistentRecoveryError()
{
    ClientLifecycleController controller([]() -> std::unique_ptr<IClientLifecycleRuntime> {
        throw devour::app::ClientStorageUnavailable{};
    });
    controller.start(); waitUntilFinished(controller);
    expect(controller.state() == QStringLiteral("recovery_required") &&
        controller.error() == QStringLiteral("client_storage_unavailable") && !controller.needsAccessKey() && !controller.profileReady(),
        "unavailable native account root was reported as service failure or allowed activation");
}

void bootstrapRunsOffUiThreadAndPublishesOnlyCodes()
{
    auto observation = std::make_shared<RuntimeObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .catalogSource =
                        devour::client::CatalogSource::Network,
                    .catalogProtocols = {"wireguard"},
                    .profileReady = true,
                    .catalogEvaluated = true,
                    .catalogReady = true,
                });
        });

    expect(controller.configured(), "valid factory was not configured");
    expect(
        controller.state() == QStringLiteral("idle"),
        "configured controller did not start idle");
    controller.start();
    controller.start();
    expect(controller.busy(), "bootstrap did not publish busy");
    expect(
        controller.state() == QStringLiteral("loading"),
        "bootstrap did not publish loading");

    waitUntilFinished(controller);
    expect(
        observation->calls.load() == 1,
        "parallel bootstrap was not suppressed");
    expect(
        observation->ranOutsideMainThread.load(),
        "lifecycle executed on the UI thread");
    expect(
        controller.state() == QStringLiteral("enrolled_offline"),
        "typed enrollment state was not published");
    expect(
        controller.error() == QStringLiteral("none"),
        "successful bootstrap reported an error");
    expect(controller.profileReady(), "trusted profile flag was lost");
    expect(
        !controller.catalogBusy() &&
            controller.catalogReady() &&
            controller.catalogError() == QStringLiteral("none") &&
            controller.catalogSource() == QStringLiteral("network") &&
            controller.catalogProtocols() ==
                QStringList{QStringLiteral("wireguard")},
        "trusted catalog status was not published");
}

struct MobileBootstrapObservation {
    std::atomic<int> bootstraps{0};
    std::atomic<int> observations{0};
    std::atomic<bool> releaseBootstrap{false};
    std::atomic<bool> releaseObservation{false};
    std::atomic<bool> cancellationSeen{false};
};

class MobileBootstrapRuntime final : public IClientLifecycleRuntime {
public:
    explicit MobileBootstrapRuntime(std::shared_ptr<MobileBootstrapObservation> value)
        : value_(std::move(value)) {}
    void setOperationRequestControl(const devour::client::ClientApiRequestControl& control) override
    { control_ = control; }
    ClientLifecycleSnapshot bootstrap() override
    {
        if (++value_->bootstraps == 1) {
            waitFor(value_->releaseBootstrap);
            value_->cancellationSeen = control_.stopToken.stop_requested();
        }
        return {.state = EnrollmentState::EnrolledOffline, .profileReady = true};
    }
    ClientLifecycleSnapshot observe() override
    {
        ++value_->observations;
        waitFor(value_->releaseObservation);
        return {.state = EnrollmentState::Unenrolled};
    }
private:
    static void waitFor(const std::atomic<bool>& released)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!released.load() && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
    }
    std::shared_ptr<MobileBootstrapObservation> value_;
    devour::client::ClientApiRequestControl control_;
};

void mobileInactiveInitialBootstrapRetriesOnceOnForeground()
{
    auto observation = std::make_shared<MobileBootstrapObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<MobileBootstrapRuntime>(observation);
    });
    int completions = 0;
    QObject::connect(&controller, &ClientLifecycleController::bootstrapFinished,
        &controller, [&] { ++completions; });
    controller.start();
    waitUntilCondition([&] { return observation->bootstraps == 1; }, "held mobile bootstrap did not start");
    controller.setMobileApplicationActive(false);
    observation->releaseBootstrap = true;
    waitUntilCondition([&] { return completions == 1; }, "cancelled mobile bootstrap did not complete");
    expect(observation->cancellationSeen && !controller.busy() && !controller.profileReady() &&
        devour::app::ClientLifecycleIdleHarness::initializationPending(controller) &&
        observation->bootstraps == 1 &&
        !controller.findChild<QTimer*>(QStringLiteral("initializationRetryTimer"))->isActive(),
        "inactive bootstrap published a cancelled profile, retained busy state, or retried in the background");
    controller.setMobileApplicationActive(true);
    waitUntilCondition([&] { return completions == 2 && !controller.busy() && controller.profileReady(); },
        "foreground did not recover the cancelled initial bootstrap");
    controller.setMobileApplicationActive(true);
    controller.setMobileApplicationActive(false);
    controller.setMobileApplicationActive(true);
    QCoreApplication::processEvents();
    expect(observation->bootstraps == 2 &&
        !devour::app::ClientLifecycleIdleHarness::initializationPending(controller),
        "foreground recovery retried a successful bootstrap more than once");
}

void mobileForegroundBeforeBootstrapCompletionRetriesOnce()
{
    auto observation = std::make_shared<MobileBootstrapObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<MobileBootstrapRuntime>(observation);
    });
    controller.start();
    waitUntilCondition([&] { return observation->bootstraps == 1; }, "held foreground bootstrap did not start");
    controller.setMobileApplicationActive(false);
    controller.setMobileApplicationActive(true);
    expect(controller.busy() && observation->bootstraps == 1,
        "foreground started a second bootstrap before its cancelled predecessor completed");
    observation->releaseBootstrap = true;
    waitUntilCondition([&] { return !controller.busy() && controller.profileReady(); },
        "foreground-before-completion left initial bootstrap stranded");
    controller.setMobileApplicationActive(false);
    controller.setMobileApplicationActive(true);
    QCoreApplication::processEvents();
    expect(observation->cancellationSeen && observation->bootstraps == 2 &&
        !devour::app::ClientLifecycleIdleHarness::initializationPending(controller),
        "cancelled bootstrap completion did not schedule exactly one foreground recovery");
}

void mobileObsoleteBootstrapCannotClearNewerEnrollmentBusy()
{
    auto observation = std::make_shared<MobileBootstrapObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<MobileBootstrapRuntime>(observation);
    });
    int completions = 0;
    QObject::connect(&controller, &ClientLifecycleController::bootstrapFinished,
        &controller, [&] { ++completions; });
    controller.start();
    waitUntilCondition([&] { return observation->bootstraps == 1; }, "obsolete mobile bootstrap did not start");
    controller.setMobileApplicationActive(false);
    controller.beginNewAccessKey();
    observation->releaseBootstrap = true;
    waitUntilCondition([&] { return completions == 1 && observation->observations == 1; },
        "new enrollment observation did not supersede the cancelled bootstrap");
    expect(controller.busy() && !controller.profileReady() &&
        !devour::app::ClientLifecycleIdleHarness::initializationPending(controller),
        "obsolete bootstrap cleared a newer enrollment operation's busy state or marked initialization pending");
    controller.setMobileApplicationActive(true);
    expect(controller.busy() && observation->bootstraps == 1,
        "foreground restarted an obsolete bootstrap over the newer enrollment operation");
    observation->releaseObservation = true;
    waitUntilFinished(controller);
    expect(controller.needsAccessKey() && observation->bootstraps == 1 && observation->observations == 1,
        "new enrollment completion lost its ownership or replayed the obsolete bootstrap");
}

void profilePublishesBeforeSlowCatalogRefresh()
{
    auto observation =
        std::make_shared<AsyncCatalogObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<AsyncCatalogRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .profileReady = true,
                },
                std::vector<CatalogRefreshSnapshot>{
                    acceptedNetworkCatalog(),
                },
                250);
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.profileReady() &&
            controller.state() ==
                QStringLiteral("enrolled_offline") &&
            controller.catalogBusy() &&
            !controller.catalogReady() &&
            controller.catalogError() ==
                QStringLiteral("not_evaluated"),
        "slow catalog refresh delayed trusted profile publication");

    waitUntilCatalog(
        controller,
        [&] {
            return observation->catalogCalls.load() == 1 &&
                !controller.catalogBusy();
        });
    expect(
        observation->bootstrapCalls.load() == 1 &&
            observation->catalogRanOutsideMainThread.load() &&
            controller.catalogReady() &&
            controller.catalogSource() ==
                QStringLiteral("network"),
        "asynchronous catalog refresh was not published");
}

void retryableCatalogFailureUsesBoundedBackoff()
{
    auto observation =
        std::make_shared<AsyncCatalogObservation>();
    QThread* const mainThread = QThread::currentThread();
    const CatalogRefreshSchedule schedule{
        .regularInterval = std::chrono::seconds(1),
        .initialRetry = std::chrono::milliseconds(5),
        .maximumRetry = std::chrono::milliseconds(20),
        .expirySafetyMargin = std::chrono::milliseconds(10),
        .minimumInterval = std::chrono::milliseconds(1),
    };
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<AsyncCatalogRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .profileReady = true,
                },
                std::vector<CatalogRefreshSnapshot>{
                    {
                        .error =
                            devour::client::
                                CatalogLifecycleError::ApiFailure,
                        .apiError =
                            devour::client::
                                ClientApiError::TransportFailure,
                    },
                    acceptedNetworkCatalog(),
                },
                1);
        },
        schedule);

    expect(
        devour::app::catalogRetryDelay(schedule, 0) ==
                std::chrono::milliseconds(5) &&
            devour::app::catalogRetryDelay(schedule, 1) ==
                std::chrono::milliseconds(10) &&
            devour::app::catalogRetryDelay(schedule, 2) ==
                std::chrono::milliseconds(20) &&
            devour::app::catalogRetryDelay(schedule, 50) ==
                std::chrono::milliseconds(20),
        "catalog retry delay was not exponentially capped");

    controller.start();
    waitUntilFinished(controller);
    waitUntilCatalog(
        controller,
        [&] {
            return observation->catalogCalls.load() >= 2 &&
                !controller.catalogBusy() &&
                controller.catalogReady();
        });
    expect(
        observation->catalogCalls.load() == 2 &&
            controller.profileReady() &&
            controller.catalogSource() ==
                QStringLiteral("network"),
        "retryable catalog failure did not recover independently");
}

void catalogRefreshIsScheduledBeforeExpiry()
{
    auto observation =
        std::make_shared<AsyncCatalogObservation>();
    QThread* const mainThread = QThread::currentThread();
    auto expiring = acceptedNetworkCatalog();
    expiring.expiresAt =
        std::chrono::system_clock::now() +
        std::chrono::milliseconds(150);
    const CatalogRefreshSchedule schedule{
        .regularInterval = std::chrono::seconds(1),
        .initialRetry = std::chrono::milliseconds(10),
        .maximumRetry = std::chrono::milliseconds(20),
        .expirySafetyMargin = std::chrono::milliseconds(50),
        .minimumInterval = std::chrono::milliseconds(1),
    };
    ClientLifecycleController controller(
        [observation,
         mainThread,
         expiring = std::move(expiring)]() mutable {
            return std::make_unique<AsyncCatalogRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .profileReady = true,
                },
                std::vector<CatalogRefreshSnapshot>{
                    std::move(expiring),
                    acceptedNetworkCatalog(),
                },
                1);
        },
        schedule);

    controller.start();
    waitUntilFinished(controller);
    waitUntilCatalog(
        controller,
        [&] {
            return observation->catalogCalls.load() >= 2 &&
                !controller.catalogBusy() &&
                controller.catalogReady();
        });
    expect(
        observation->catalogCalls.load() == 2 &&
            controller.catalogSource() ==
                QStringLiteral("network"),
        "catalog refresh was not scheduled before signed expiry");

    auto nearExpiryObservation =
        std::make_shared<AsyncCatalogObservation>();
    auto nearExpiry = acceptedNetworkCatalog();
    nearExpiry.expiresAt =
        std::chrono::system_clock::now();
    ClientLifecycleController nearExpiryController(
        [nearExpiryObservation,
         mainThread,
         nearExpiry = std::move(nearExpiry)]() mutable {
            return std::make_unique<AsyncCatalogRuntime>(
                nearExpiryObservation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .profileReady = true,
                },
                std::vector<CatalogRefreshSnapshot>{
                    std::move(nearExpiry),
                },
                1);
        },
        schedule);
    nearExpiryController.start();
    waitUntilFinished(nearExpiryController);
    waitUntilCatalog(
        nearExpiryController,
        [&] {
            return nearExpiryObservation->catalogCalls.load() == 1 &&
                !nearExpiryController.catalogBusy();
        });
    expect(
        nearExpiryController.profileReady() &&
            !nearExpiryController.catalogReady() &&
            nearExpiryController.catalogError() ==
                QStringLiteral("invalid_snapshot"),
        "near-expiry catalog snapshot was published");
}

void networkEventCatalogRefreshIsCoalesced()
{
    auto observation =
        std::make_shared<AsyncCatalogObservation>();
    auto jitterCalls = std::make_shared<std::atomic<int>>(0);
    QThread* const mainThread = QThread::currentThread();
    const CatalogRefreshSchedule schedule{
        .regularInterval = std::chrono::seconds(1),
        .initialRetry = std::chrono::milliseconds(10),
        .maximumRetry = std::chrono::milliseconds(20),
        .expirySafetyMargin = std::chrono::milliseconds(10),
        .minimumInterval = std::chrono::milliseconds(1),
        .eventMinimumInterval =
            std::chrono::milliseconds(20),
        .eventJitterMaximum =
            std::chrono::milliseconds(15),
    };
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<AsyncCatalogRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .profileReady = true,
                },
                std::vector<CatalogRefreshSnapshot>{
                    acceptedNetworkCatalog(),
                },
                1);
        },
        schedule,
        [jitterCalls](const std::chrono::milliseconds maximum) {
            jitterCalls->fetch_add(1);
            expect(
                maximum == std::chrono::milliseconds(15),
                "controller passed wrong event jitter bound");
            return std::chrono::milliseconds(10);
        });

    controller.start();
    waitUntilFinished(controller);
    waitUntilCatalog(
        controller,
        [&] {
            return observation->catalogCalls.load() == 1 &&
                !controller.catalogBusy();
        });

    controller.refreshCatalogAfterNetworkEvent();
    controller.refreshCatalogAfterNetworkEvent();
    controller.refreshCatalogAfterNetworkEvent();
    expect(
        observation->catalogCalls.load() == 1 &&
            jitterCalls->load() == 1,
        "coalesced event burst resampled or bypassed jitter");
    waitUntilCatalog(
        controller,
        [&] {
            return observation->catalogCalls.load() == 2 &&
                !controller.catalogBusy();
        });
    expect(
        observation->catalogCalls.load() == 2 &&
            controller.profileReady() &&
            controller.catalogReady(),
        "network event catalog refresh was not coalesced");
}

void catalogEventJitterIsStrictlyBounded()
{
    using devour::app::boundedCatalogRefreshJitter;
    const auto maximum = std::chrono::milliseconds(30);
    int calls = 0;
    expect(
        boundedCatalogRefreshJitter(
            [&calls](const std::chrono::milliseconds bound) {
                ++calls;
                return bound / 2;
            },
            maximum) == std::chrono::milliseconds(15) &&
            calls == 1,
        "valid catalog jitter was not preserved");
    expect(
        boundedCatalogRefreshJitter(
            [&calls](const std::chrono::milliseconds) {
                ++calls;
                return std::chrono::milliseconds(-1);
            },
            maximum) == maximum &&
            boundedCatalogRefreshJitter(
                [&calls](const std::chrono::milliseconds bound) {
                    ++calls;
                    return bound + std::chrono::milliseconds(1);
                },
                maximum) == maximum,
        "out-of-range catalog jitter did not fail to maximum");
    expect(
        boundedCatalogRefreshJitter(
            [&calls](const std::chrono::milliseconds)
                -> std::chrono::milliseconds {
                ++calls;
                throw std::runtime_error("jitter source failed");
            },
            maximum) == maximum &&
            boundedCatalogRefreshJitter({}, maximum) == maximum,
        "missing/throwing catalog jitter source did not fail bounded");
    expect(
        boundedCatalogRefreshJitter(
            [&calls](const std::chrono::milliseconds) {
                ++calls;
                return std::chrono::milliseconds(1);
            },
            std::chrono::milliseconds::zero()) ==
                std::chrono::milliseconds::zero() &&
            calls == 4,
        "zero catalog jitter bound invoked source or changed value");
}

void freshCatalogStatePersistsStartupJitter()
{
    auto observation =
        std::make_shared<PersistentCatalogObservation>();
    auto jitterCalls = std::make_shared<std::atomic<int>>(0);
    const CatalogRefreshSchedule schedule{
        .regularInterval = std::chrono::milliseconds(500),
        .initialRetry = std::chrono::milliseconds(20),
        .maximumRetry = std::chrono::milliseconds(40),
        .expirySafetyMargin = std::chrono::milliseconds(10),
        .minimumInterval = std::chrono::milliseconds(1),
        .eventMinimumInterval = std::chrono::milliseconds(1),
        .eventJitterMaximum = std::chrono::milliseconds::zero(),
        .startupJitterMaximum = std::chrono::milliseconds(100),
    };
    ClientLifecycleController controller(
        [observation] {
            return std::make_unique<PersistentCatalogRuntime>(
                observation,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .profileReady = true,
                },
                acceptedStartupCacheCatalog(),
                std::vector<CatalogRefreshSnapshot>{
                    acceptedNetworkCatalog(),
                },
                1);
        },
        schedule,
        [jitterCalls](const std::chrono::milliseconds maximum) {
            jitterCalls->fetch_add(1);
            expect(
                maximum == std::chrono::milliseconds(100),
                "controller passed wrong startup jitter bound");
            return std::chrono::milliseconds(80);
        });

    controller.start();
    waitUntilFinished(controller);
    waitUntilCondition(
        [&] {
            return observation->cacheLoads.load() == 1 &&
                observation->stateLoads.load() == 1 &&
                controller.catalogReady() &&
                !controller.catalogBusy();
        },
        "fresh state did not publish cache before startup jitter");
    waitUntilCondition(
        [&] {
            return observation->stateSaves.load() >= 1;
        },
        "startup jitter deadline was not persisted");
    expect(
        observation->catalogCalls.load() == 0 &&
            jitterCalls->load() == 1,
        "fresh state bypassed or resampled startup jitter");

    QEventLoop quietWindow;
    QTimer::singleShot(20, &quietWindow, &QEventLoop::quit);
    quietWindow.exec(QEventLoop::ExcludeUserInputEvents);
    expect(
        observation->catalogCalls.load() == 0,
        "startup jitter did not preserve quiet window");

    waitUntilCondition(
        [&] {
            return observation->catalogCalls.load() == 1 &&
                controller.catalogReady() &&
                !controller.catalogBusy();
        },
        "startup jitter deadline did not release refresh");
    waitUntilCondition(
        [&] {
            return observation->stateSaves.load() >= 3;
        },
        "startup/guard/outcome ordering was not persisted");
    const std::scoped_lock lock(observation->mutex);
    expect(
        observation->savedStates.size() >= 3U &&
            observation->savedStates[0].retryAttempt == 0U &&
            observation->savedStates[1].retryAttempt == 0U &&
            observation->savedStates[2].retryAttempt == 0U,
        "startup jitter changed retry tier or state ordering");
}

void persistedCatalogScheduleSurvivesRestart()
{
    auto observation =
        std::make_shared<PersistentCatalogObservation>();
    const CatalogRefreshSchedule schedule{
        .regularInterval = std::chrono::seconds(1),
        .initialRetry = std::chrono::milliseconds(500),
        .maximumRetry = std::chrono::milliseconds(500),
        .expirySafetyMargin = std::chrono::milliseconds(10),
        .minimumInterval = std::chrono::milliseconds(1),
        .eventMinimumInterval = std::chrono::milliseconds(1),
        .eventJitterMaximum = std::chrono::milliseconds::zero(),
        .startupJitterMaximum = std::chrono::milliseconds::zero(),
    };
    const ClientLifecycleSnapshot profile{
        .state = EnrollmentState::EnrolledOffline,
        .profileReady = true,
    };
    const CatalogRefreshSnapshot retryableFailure{
        .error =
            devour::client::CatalogLifecycleError::ApiFailure,
        .apiError =
            devour::client::ClientApiError::TransportFailure,
    };
    const auto factory =
        [observation, profile, retryableFailure] {
            return std::make_unique<PersistentCatalogRuntime>(
                observation,
                profile,
                acceptedStartupCacheCatalog(),
                std::vector<CatalogRefreshSnapshot>{
                    retryableFailure,
                    acceptedNetworkCatalog(),
                },
                1);
        };

    {
        ClientLifecycleController first(factory, schedule);
        first.start();
        waitUntilFinished(first);
        waitUntilCatalog(first, [&] {
            return observation->catalogCalls.load() == 1 &&
                !first.catalogBusy();
        });
        waitUntilCondition(
            [&] {
                return observation->stateSaves.load() >= 2;
            },
            "retry result did not persist attempt guard and deadline");
        expect(
            first.profileReady() &&
                !first.catalogReady() &&
                first.catalogScheduleError() ==
                    QStringLiteral("none"),
            "retryable result corrupted profile or persistence status");
        const std::scoped_lock lock(observation->mutex);
        expect(
            observation->savedStates.size() >= 2U &&
                observation->savedStates[0].retryAttempt == 0U &&
                observation->savedStates[1].retryAttempt == 1U &&
                observation->savedStates[1].
                    nextAttemptUnixMilliseconds > 0,
            "attempt guard/outcome state fields were not persisted");
    }

    ClientLifecycleController restarted(factory, schedule);
    restarted.start();
    waitUntilFinished(restarted);
    waitUntilCondition(
        [&] {
            return observation->cacheLoads.load() >= 2 &&
                observation->stateLoads.load() >= 2 &&
                restarted.catalogReady() &&
                !restarted.catalogBusy();
        },
        "restart did not publish cache before persisted deadline");
    expect(
        observation->catalogCalls.load() == 1 &&
            restarted.catalogSource() ==
                QStringLiteral("cache") &&
            restarted.catalogScheduleError() ==
                QStringLiteral("none"),
        "restart bypassed persisted retry or hid trusted cache");

    QEventLoop quietWindow;
    QTimer::singleShot(100, &quietWindow, &QEventLoop::quit);
    quietWindow.exec(QEventLoop::ExcludeUserInputEvents);
    expect(
        observation->catalogCalls.load() == 1,
        "restart performed catalog network work before deadline");

    waitUntilCondition(
        [&] {
            return observation->catalogCalls.load() == 2 &&
                restarted.catalogReady() &&
                !restarted.catalogBusy();
        },
        "persisted retry deadline did not resume network refresh");
    waitUntilCondition(
        [&] {
            return observation->stateSaves.load() >= 4;
        },
        "successful retry did not persist next regular deadline");
    const std::scoped_lock lock(observation->mutex);
    expect(
        observation->savedStates.size() >= 4U &&
            observation->savedStates[2].retryAttempt == 1U &&
            observation->savedStates[3].retryAttempt == 0U,
        "restart guard/success did not preserve retry progression");
}

void invalidPersistedDeadlineFailsOpenToNetwork()
{
    auto observation =
        std::make_shared<PersistentCatalogObservation>();
    {
        const std::scoped_lock lock(observation->mutex);
        observation->stateLoad = {
            .state = {
                .nextAttemptUnixMilliseconds =
                    std::chrono::duration_cast<
                        std::chrono::milliseconds>(
                        std::chrono::system_clock::now()
                            .time_since_epoch())
                        .count() +
                    5000,
                .retryAttempt =
                    devour::client::
                        MaximumCatalogRefreshRetryAttempt,
            },
            .error =
                devour::client::
                    CatalogRefreshStateStoreError::None,
        };
    }
    const CatalogRefreshSchedule schedule{
        .regularInterval = std::chrono::milliseconds(200),
        .initialRetry = std::chrono::milliseconds(20),
        .maximumRetry = std::chrono::milliseconds(40),
        .expirySafetyMargin = std::chrono::milliseconds(10),
        .minimumInterval = std::chrono::milliseconds(1),
        .eventMinimumInterval = std::chrono::milliseconds(1),
        .eventJitterMaximum = std::chrono::milliseconds::zero(),
        .startupJitterMaximum = std::chrono::milliseconds::zero(),
    };
    ClientLifecycleController controller(
        [observation] {
            return std::make_unique<PersistentCatalogRuntime>(
                observation,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .profileReady = true,
                },
                acceptedStartupCacheCatalog(),
                std::vector<CatalogRefreshSnapshot>{
                    acceptedNetworkCatalog(),
                },
                1);
        },
        schedule);
    QStringList observedScheduleErrors;
    QObject::connect(
        &controller,
        &ClientLifecycleController::changed,
        &controller,
        [&] {
            observedScheduleErrors.push_back(
                controller.catalogScheduleError());
        });

    controller.start();
    waitUntilFinished(controller);
    waitUntilCatalog(controller, [&] {
        return observation->catalogCalls.load() == 1 &&
            controller.catalogReady() &&
            !controller.catalogBusy();
    });
    waitUntilCondition(
        [&] {
            return observation->stateSaves.load() >= 2;
        },
        "invalid deadline recovery did not persist fresh schedule");
    const std::scoped_lock lock(observation->mutex);
    expect(
        observedScheduleErrors.contains(
            QStringLiteral("invalid_state")) &&
            observation->savedStates.size() >= 2U &&
            observation->savedStates[0].retryAttempt == 0U &&
            observation->savedStates[1].retryAttempt == 0U,
        "too-far deadline delayed network or retained retry poison");
}

void dpapiCatalogScheduleSurvivesCrossProcessRestart()
{
#ifdef _WIN32
    QTemporaryDir temporary;
    expect(
        temporary.isValid(),
        "unable to create cross-process DPAPI root");

    const auto runHelper =
        [&](const QString& mode) {
            QProcess process;
            process.setProcessChannelMode(
                QProcess::MergedChannels);
            process.start(
                QCoreApplication::applicationFilePath(),
                {
                    QStringLiteral(
                        "--catalog-dpapi-helper"),
                    mode,
                    temporary.path(),
                });
            expect(
                process.waitForStarted(3000),
                "catalog DPAPI helper did not start");
            expect(
                process.waitForFinished(6000),
                "catalog DPAPI helper exceeded deadline");
            const std::string output =
                process.readAll().toStdString();
            expect(
                process.exitStatus() ==
                        QProcess::NormalExit &&
                    process.exitCode() == 0,
                "catalog DPAPI helper failed: " + output);
        };

    runHelper(QStringLiteral("seed"));
    runHelper(QStringLiteral("resume"));
#else
    expect(true, "Windows-only test");
#endif
}

void applicationSwitchesToConfiguredAgentAfterProfileReady()
{
    auto runtimeObservation =
        std::make_shared<AsyncCatalogObservation>();
    auto vpnObservation =
        std::make_shared<VpnObservation>();
    auto networkObservation =
        std::make_shared<NetworkObservation>();
    QThread* const mainThread = QThread::currentThread();
    const devour::agent::LocalAgentVpnProfileBinding profile{
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
    };
    ApplicationController controller(
        [runtimeObservation, mainThread, profile] {
            return std::make_unique<AsyncCatalogRuntime>(
                runtimeObservation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state =
                        EnrollmentState::EnrolledOffline,
                    .connectionProfile = profile,
                    .connectionCandidates = {
                        {
                            .id =
                                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                            .entryCode = "enx_01",
                            .protocol = "wg_adaptive",
                            .priority = 0,
                        },
                        {
                            .id =
                                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                            .entryCode = "enx_02",
                            .protocol = "wg_adaptive",
                            .priority = 1,
                        },
                    },
                    .connectionPolicy =
                        devour::failover::FailoverPolicy{},
                    .profileReady = true,
                },
                std::vector<CatalogRefreshSnapshot>{
                    acceptedCacheCatalog(),
                },
                250);
        },
        [vpnObservation](
            devour::agent::LocalAgentVpnProfileBinding
                selectedProfile) {
            vpnObservation->profile =
                std::move(selectedProfile);
            return std::make_unique<RecordingVpnAgent>(
                vpnObservation);
        },
        persistenceFactory(networkObservation),
        CatalogRefreshSchedule{
            .eventMinimumInterval =
                std::chrono::milliseconds(1),
            .eventJitterMaximum =
                std::chrono::milliseconds(10),
        },
        [](const std::chrono::milliseconds maximum) {
            expect(
                maximum == std::chrono::milliseconds(10),
                "application passed wrong event jitter bound");
            return std::chrono::milliseconds(5);
        });
    expect(
        !controller.canStart(),
        "configured app exposed prototype connect before profile");
    controller.start();
    expect(
        vpnObservation->connectCalls == 0,
        "pre-bootstrap start reached VPN agent");

    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(
        &timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ApplicationController::clientLifecycleChanged,
        &loop,
        [&] {
            if (!controller.clientLifecycleBusy()) {
                loop.quit();
            }
        });
    timeout.start(2000);
    controller.startClientLifecycle();
    if (controller.clientLifecycleBusy()) {
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(
        timeout.isActive() &&
            controller.clientProfileReady() &&
            controller.clientCatalogBusy() &&
            !controller.clientCatalogReady() &&
            controller.clientCatalogError() ==
                QStringLiteral("not_evaluated") &&
            controller.canStart(),
        "slow catalog refresh delayed configured VPN readiness");
    expect(
        vpnObservation->profile ==
            std::optional<
                devour::agent::
                    LocalAgentVpnProfileBinding>{profile},
        "configured agent received wrong profile binding");

    QEventLoop catalogLoop;
    QTimer catalogTimeout;
    catalogTimeout.setSingleShot(true);
    QObject::connect(
        &catalogTimeout,
        &QTimer::timeout,
        &catalogLoop,
        &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ApplicationController::clientLifecycleChanged,
        &catalogLoop,
        [&] {
            if (!controller.clientCatalogBusy()) {
                catalogLoop.quit();
            }
        });
    catalogTimeout.start(2000);
    if (controller.clientCatalogBusy()) {
        catalogLoop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(
        catalogTimeout.isActive() &&
            !controller.clientCatalogBusy() &&
            controller.clientCatalogReady() &&
            controller.clientCatalogError() ==
                QStringLiteral("none") &&
            controller.clientCatalogSource() ==
                QStringLiteral("cache") &&
            controller.clientCatalogProtocols() ==
                QStringList{QStringLiteral("wireguard")} &&
            controller.canStart(),
        "profile/catalog-ready runtime did not publish configured state");

    // A notification that leaves the underlay as it was (Windows raises them
    // for route/address churn, plus the monitor's fallback recheck) must not
    // cost a server round trip.
    networkObservation->events.networkChanged = true;
    controller.processNetworkChangeForTesting();
    {
        // Longer than the fixture's event jitter (5 ms) plus minimum interval.
        QEventLoop settle;
        QTimer::singleShot(60, &settle, &QEventLoop::quit);
        settle.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(runtimeObservation->catalogCalls.load() == 1 &&
            !controller.clientCatalogBusy(),
        "unchanged network scope refreshed the catalog");

    networkObservation->scope.scopeId = std::string(64U, 'c');
    networkObservation->events.networkChanged = true;
    controller.processNetworkChangeForTesting();
    QEventLoop eventCatalogLoop;
    QTimer eventCatalogTimeout;
    eventCatalogTimeout.setSingleShot(true);
    QObject::connect(
        &eventCatalogTimeout,
        &QTimer::timeout,
        &eventCatalogLoop,
        &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ApplicationController::clientLifecycleChanged,
        &eventCatalogLoop,
        [&] {
            if (runtimeObservation->catalogCalls.load() >= 2 &&
                !controller.clientCatalogBusy()) {
                eventCatalogLoop.quit();
            }
        });
    eventCatalogTimeout.start(2500);
    if (runtimeObservation->catalogCalls.load() < 2 ||
        controller.clientCatalogBusy()) {
        eventCatalogLoop.exec(
            QEventLoop::ExcludeUserInputEvents);
    }
    expect(
        eventCatalogTimeout.isActive() &&
            runtimeObservation->catalogCalls.load() == 2 &&
            controller.clientCatalogReady(),
        "usable network event did not refresh catalog");

    controller.start();
    expect(
        vpnObservation->connectCalls == 1 &&
            vpnObservation->candidateId ==
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" &&
            controller.online(),
        "GUI failover path did not use configured agent");
}

void applicationWaitsForUsableNetworkScope()
{
    auto runtimeObservation =
        std::make_shared<RuntimeObservation>();
    auto vpnObservation =
        std::make_shared<VpnObservation>();
    auto networkObservation =
        std::make_shared<NetworkObservation>();
    networkObservation->scope = {
        .status =
            devour::failover::NetworkScopeStatus::Unavailable,
    };
    QThread* const mainThread = QThread::currentThread();
    const devour::agent::LocalAgentVpnProfileBinding profile{
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
    };
    ApplicationController controller(
        [runtimeObservation, mainThread, profile] {
            return std::make_unique<FakeRuntime>(
                runtimeObservation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state =
                        EnrollmentState::EnrolledOffline,
                    .connectionProfile = profile,
                    .connectionCandidates = {{
                        .id =
                            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        .entryCode = "enx_01",
                        .protocol = "wg_adaptive",
                        .priority = 0,
                    }},
                    .connectionPolicy =
                        devour::failover::FailoverPolicy{},
                    .profileReady = true,
                });
        },
        [vpnObservation](
            devour::agent::LocalAgentVpnProfileBinding
                selectedProfile) {
            vpnObservation->profile =
                std::move(selectedProfile);
            return std::make_unique<RecordingVpnAgent>(
                vpnObservation);
        },
        persistenceFactory(networkObservation));

    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(
        &timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ApplicationController::clientLifecycleChanged,
        &loop,
        [&] {
            if (!controller.clientLifecycleBusy()) {
                loop.quit();
            }
        });
    timeout.start(2000);
    controller.startClientLifecycle();
    if (controller.clientLifecycleBusy()) {
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(
        timeout.isActive() &&
            controller.clientProfileReady() &&
            !controller.canStart(),
        "unavailable initial scope exposed Start");

    networkObservation->scope = {
        .status =
            devour::failover::NetworkScopeStatus::Available,
        .scopeId = std::string(64U, 'b'),
    };
    networkObservation->events.networkChanged = true;
    controller.processNetworkChangeForTesting();
    expect(
        controller.canStart(),
        "available scope did not activate persistent failover");

    controller.start();
    expect(
        controller.online(),
        "persistent failover did not reach configured agent");

    networkObservation->events.suspended = true;
    controller.processNetworkChangeForTesting();
    expect(
        controller.connectionState() == QStringLiteral("OfflineProtected") &&
            controller.connectionRequestedForTesting() && vpnObservation->protectionEnabled &&
            vpnObservation->connectCalls == 1,
        "suspend retained a stale route or lost protected reconnect intent");

    networkObservation->events.resumed = true;
    controller.processNetworkChangeForTesting();
    const auto observationDetail = [&] {
        return "; state=" + controller.connectionState().toStdString() +
            "; requested=" + std::to_string(controller.connectionRequestedForTesting()) +
            "; connects=" + std::to_string(vpnObservation->connectCalls) +
            "; protection=" + std::to_string(vpnObservation->protectionEnabled) +
            "; homeError=" + controller.homeActionError().toStdString();
    };
    expect(vpnObservation->connectCalls == 2 && !controller.online() &&
            controller.connectionRequestedForTesting() && vpnObservation->protectionEnabled,
        "resume did not reconnect the original request before a fresh health observation" + observationDetail());
    // Network recovery may reconnect immediately, but Online requires fresh
    // native health; the callback cannot reuse the old underlay's sample.
    controller.pollHealthForTesting();
    expect(
        vpnObservation->connectCalls == 2 && controller.online() &&
            controller.connectionRequestedForTesting() && vpnObservation->protectionEnabled,
        "fresh health did not complete automatic resume without another Start" + observationDetail());

    networkObservation->healthy = false;
    controller.processNetworkChangeForTesting();
    expect(
        controller.connectionState() == QStringLiteral("OfflineProtected") &&
            controller.connectionRequestedForTesting() && vpnObservation->protectionEnabled,
        "unhealthy monitor retained a stale path or lost protected recovery");
    networkObservation->healthy = true;
    networkObservation->events.networkChanged = true;
    controller.processNetworkChangeForTesting();
    expect(vpnObservation->connectCalls == 3 && !controller.online() &&
            controller.connectionRequestedForTesting() && vpnObservation->protectionEnabled,
        "recovered monitor did not reconnect the original request before fresh health" + observationDetail());
    const auto disconnectsBeforeFlap = vpnObservation->disconnectCalls;
    networkObservation->healthy = false;
    controller.processNetworkChangeForTesting();
    expect(vpnObservation->disconnectCalls == disconnectsBeforeFlap,
        "monitor loss tore down a connecting tunnel");
    controller.pollHealthForTesting();
    expect(controller.online() && controller.connectionRequestedForTesting() &&
            vpnObservation->protectionEnabled && vpnObservation->connectCalls == 3,
        "fresh health did not complete automatic monitor recovery" + observationDetail());
    for (int tick = 0; tick < 12; ++tick) {
        networkObservation->healthy = (tick % 2) != 0;
        networkObservation->events.networkChanged = networkObservation->healthy;
        controller.processNetworkChangeForTesting();
        controller.pollHealthForTesting();
    }
    expect(controller.online() && vpnObservation->connectCalls == 3 &&
            vpnObservation->disconnectCalls == disconnectsBeforeFlap,
        "monitor flapping restarted a verified tunnel within the recovery backoff");

    networkObservation->leaseStatus = devour::failover::FailoverControllerLeaseStatus::Contended;
    controller.processNetworkChangeForTesting();
    expect(controller.online() && vpnObservation->disconnectCalls == disconnectsBeforeFlap,
        "a busy controller lease restarted the same recovery episode");
    networkObservation->leaseStatus = devour::failover::FailoverControllerLeaseStatus::Acquired;
    networkObservation->healthy = true;
    controller.processNetworkChangeForTesting();
    const auto stableAt = std::chrono::steady_clock::now() + std::chrono::milliseconds(3100);
    waitUntilCondition([&] { return std::chrono::steady_clock::now() >= stableAt; },
        "network monitor fixture did not span its healthy rearm interval", 4500);
    controller.processNetworkChangeForTesting();

    networkObservation->healthy = false;
    const auto outageStarted = std::chrono::steady_clock::now();
    controller.processNetworkChangeForTesting();
    expect(vpnObservation->connectCalls == 3 && vpnObservation->disconnectCalls == disconnectsBeforeFlap + 1,
        "a new monitor outage bypassed the native reconnect backoff");
    waitUntilCondition([&] { return controller.online() && vpnObservation->connectCalls == 4; },
        "persistent monitor outage prevented the bounded native recovery attempt", 5500);
    expect(std::chrono::steady_clock::now() - outageStarted >= std::chrono::milliseconds(2900),
        "recovery happened before the three-second backoff");
    for (int tick = 0; tick < 12; ++tick) {
        controller.processNetworkChangeForTesting();
        controller.pollHealthForTesting();
    }
    expect(controller.online() && controller.connectionRequestedForTesting() &&
            vpnObservation->connectCalls == 4 && vpnObservation->disconnectCalls == disconnectsBeforeFlap + 1,
        "an always-unhealthy monitor repeatedly tore down the recovered tunnel");
}

void applicationWaitsForControllerLease()
{
    auto runtimeObservation =
        std::make_shared<RuntimeObservation>();
    auto vpnObservation =
        std::make_shared<VpnObservation>();
    auto networkObservation =
        std::make_shared<NetworkObservation>();
    networkObservation->leaseStatus =
        devour::failover::
            FailoverControllerLeaseStatus::Contended;
    QThread* const mainThread = QThread::currentThread();
    const devour::agent::LocalAgentVpnProfileBinding profile{
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
    };
    ApplicationController controller(
        [runtimeObservation, mainThread, profile] {
            return std::make_unique<FakeRuntime>(
                runtimeObservation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state =
                        EnrollmentState::EnrolledOffline,
                    .connectionProfile = profile,
                    .connectionCandidates = {{
                        .id =
                            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        .entryCode = "enx_01",
                        .protocol = "wg_adaptive",
                        .priority = 0,
                    }},
                    .connectionPolicy =
                        devour::failover::FailoverPolicy{},
                    .profileReady = true,
                });
        },
        [vpnObservation](
            devour::agent::LocalAgentVpnProfileBinding
                selectedProfile) {
            vpnObservation->profile =
                std::move(selectedProfile);
            return std::make_unique<RecordingVpnAgent>(
                vpnObservation);
        },
        persistenceFactory(networkObservation));

    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(
        &timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ApplicationController::clientLifecycleChanged,
        &loop,
        [&] {
            if (!controller.clientLifecycleBusy()) {
                loop.quit();
            }
        });
    timeout.start(2000);
    controller.startClientLifecycle();
    if (controller.clientLifecycleBusy()) {
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(
        timeout.isActive() &&
            controller.clientProfileReady() &&
            !controller.canStart() &&
            vpnObservation->connectCalls == 0 &&
            networkObservation->stateLoads == 0,
        "contended controller lease exposed Start");

    networkObservation->leaseStatus =
        devour::failover::
            FailoverControllerLeaseStatus::Acquired;
    controller.processNetworkChangeForTesting();
    expect(
        controller.canStart() &&
            networkObservation->stateLoads == 1,
        "acquired controller lease did not activate runtime");
    controller.start();
    expect(
        controller.online() &&
            vpnObservation->connectCalls == 1,
        "leased runtime did not reach configured agent");
}

void failedConfiguredConnectReturnsToManualStart()
{
    auto runtimeObservation =
        std::make_shared<RuntimeObservation>();
    auto vpnObservation =
        std::make_shared<VpnObservation>();
    vpnObservation->failConnect = true;
    auto networkObservation =
        std::make_shared<NetworkObservation>();
    QThread* const mainThread = QThread::currentThread();
    const devour::agent::LocalAgentVpnProfileBinding profile{
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
    };
    ApplicationController controller(
        [runtimeObservation, mainThread, profile] {
            return std::make_unique<FakeRuntime>(
                runtimeObservation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state =
                        EnrollmentState::EnrolledOffline,
                    .connectionProfile = profile,
                    .connectionCandidates = {{
                        .id =
                            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        .entryCode = "enx_01",
                        .protocol = "wg_adaptive",
                        .priority = 0,
                    }},
                    .connectionPolicy =
                        devour::failover::FailoverPolicy{},
                    .profileReady = true,
                });
        },
        [vpnObservation](
            devour::agent::LocalAgentVpnProfileBinding
                selectedProfile) {
            vpnObservation->profile =
                std::move(selectedProfile);
            return std::make_unique<RecordingVpnAgent>(
                vpnObservation);
        },
        persistenceFactory(networkObservation));

    QEventLoop loop;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(
        &timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(
        &controller,
        &ApplicationController::clientLifecycleChanged,
        &loop,
        [&] {
            if (!controller.clientLifecycleBusy()) {
                loop.quit();
            }
        });
    timeout.start(2000);
    controller.startClientLifecycle();
    if (controller.clientLifecycleBusy()) {
        loop.exec(QEventLoop::ExcludeUserInputEvents);
    }
    expect(
        timeout.isActive() && controller.canStart(),
        "failed-connect fixture did not reach manual start");
    expect(controller.homeActionError().isEmpty(),
        "a disconnected device displayed a connection error before Start");

    controller.start();
    expect(
        controller.canStart() &&
            controller.connectionState() ==
                QStringLiteral("Disconnected") &&
            !controller.offlineProtected() &&
            !vpnObservation->protectionEnabled &&
            vpnObservation->connectCalls == 1,
        "failed connect retained protection or stopped being retryable");
    expect(controller.homeActionError() == QStringLiteral("Could not connect. Try again."),
        "failed Start did not publish its one main-screen action error");
    controller.clearHomeActionError();

    networkObservation->events.networkChanged = true;
    controller.processNetworkChangeForTesting();
    expect(
        controller.canStart() &&
            vpnObservation->connectCalls == 1,
        "network change auto-reconnected after failed start");
    expect(controller.homeActionError().isEmpty(),
        "background network notification repeated a dismissed connection error");
}

void typedFailureCannotPublishRuntimeText()
{
    auto observation = std::make_shared<RuntimeObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::RecoveryRequired,
                    .error = EnrollmentLifecycleError::ApiFailure,
                    .apiError =
                        devour::client::ClientApiError::TransportFailure,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.state() ==
            QStringLiteral("recovery_required"),
        "recovery state code drifted");
    expect(
        controller.error() == QStringLiteral("transport_failure"),
        "runtime failure was not reduced to a fixed code");
    expect(!controller.profileReady(), "failed profile was ready");
}

void factoryExceptionsAreContained()
{
    ClientLifecycleController controller([]()
        -> std::unique_ptr<IClientLifecycleRuntime> {
        throw std::runtime_error(
            "sensitive runtime initialization detail");
    });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.state() ==
            QStringLiteral("recovery_required"),
        "factory exception did not enter recovery");
    expect(
        controller.error() ==
            QStringLiteral("initialization_failure"),
        "factory exception text crossed the controller boundary");
    expect(!controller.profileReady(), "failed initialization was ready");
}

void inconsistentRuntimeSnapshotFailsClosed()
{
    auto observation = std::make_shared<RuntimeObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::RecoveryRequired,
                    .apiError =
                        devour::client::ClientApiError::Unauthorized,
                    .profileReady = true,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.state() ==
            QStringLiteral("recovery_required"),
        "invalid snapshot escaped recovery");
    expect(
        controller.error() == QStringLiteral("invalid_snapshot"),
        "inconsistent typed snapshot was accepted");
    expect(!controller.profileReady(), "invalid snapshot was ready");
}

QString sampleAccessKey()
{
    std::array<std::uint8_t, devour::client::AccessKeySecretBytes> secret{};
    for (std::size_t index = 0; index < secret.size(); ++index) {
        secret[index] = static_cast<std::uint8_t>(0x30U + index * 5U);
    }
    constexpr std::array endpoints{
        devour::client::AccessKeyEndpoint{{203, 0, 113, 7}, 8443},
    };
    return QString::fromStdString(
        devour::client::formatAccessKey(secret, endpoints));
}

enum class ReplacementKeyOutcome { Ready, TransportFailure, PendingProviderFailure };

struct ReplacementKeyObservation {
    std::atomic<int> oldUnbindCalls{0};
    std::atomic<int> newActivationCalls{0};
    std::atomic<int> newRecoveryCalls{0};
    ReplacementKeyOutcome outcome{ReplacementKeyOutcome::Ready};
    std::string submittedKey;
    std::string oldPendingKeyId;
};

class ReplacementKeyRuntime final : public IClientLifecycleRuntime {
public:
    ReplacementKeyRuntime(std::shared_ptr<ReplacementKeyObservation> observation,
        const bool oldAccount)
        : observation_(std::move(observation)), oldAccount_(oldAccount)
    {
    }

    ClientLifecycleSnapshot bootstrap() override
    {
        if (oldAccount_ && !observation_->oldPendingKeyId.empty())
            return {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::ProvisioningFailed, .pendingEnrollment = true,
                .pendingAccessKeyId = observation_->oldPendingKeyId};
        return oldAccount_ ? ready() : ClientLifecycleSnapshot{.state = EnrollmentState::Unenrolled};
    }

    ClientLifecycleSnapshot observe() override { return bootstrap(); }

    ClientLifecycleSnapshot deactivate() override
    {
        ++observation_->oldUnbindCalls;
        // This is the previously activated provider that is now unreachable.
        return {.state = EnrollmentState::EnrolledOffline,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::TransportFailure};
    }

    ClientLifecycleSnapshot activate(const std::string& key) override
    {
        ++observation_->newActivationCalls;
        observation_->submittedKey = key;
        if (observation_->outcome == ReplacementKeyOutcome::Ready) return ready();
        if (observation_->outcome == ReplacementKeyOutcome::PendingProviderFailure)
            return {.state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::ProvisioningFailed,
                .pendingEnrollment = true};
        return {.state = EnrollmentState::Unenrolled,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::TransportFailure};
    }

    ClientLifecycleSnapshot recover() override
    {
        ++observation_->newRecoveryCalls;
        return ready();
    }

private:
    static ClientLifecycleSnapshot ready()
    {
        return {.state = EnrollmentState::EnrolledOffline, .profileReady = true};
    }
    std::shared_ptr<ReplacementKeyObservation> observation_;
    bool oldAccount_;
};

void activatedReplacementKeyDoesNotRequireOldProviderUnbind()
{
    for (const auto outcome : {ReplacementKeyOutcome::Ready, ReplacementKeyOutcome::TransportFailure,
             ReplacementKeyOutcome::PendingProviderFailure}) {
#ifdef _WIN32
        // ClientAccounts exercises the real current-user path admission. Do
        // not depend on a build's redirected TEMP living under the checkout.
        QTemporaryDir temporary(canonicalAccountFixtureParent()
            + QStringLiteral("/Devour-reactivation-test-XXXXXX"));
#else
        QTemporaryDir temporary;
#endif
        expect(temporary.isValid(), "cannot create isolated replacement-key fixture");
        const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
        std::filesystem::create_directories(root);
        auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
        expect(accounts->size() == 1U && accounts->activeId().empty(),
            "synthetic initial activation account was not admitted");
        QFile retained(QString::fromStdWString((root / "old-activation-sentinel").wstring()));
        expect(retained.open(QIODevice::WriteOnly) && retained.write("synthetic old activation") == 24,
            "cannot seed synthetic prior activation sentinel");
        retained.close();
        auto observation = std::make_shared<ReplacementKeyObservation>();
        observation->outcome = outcome;
        ClientLifecycleController controller([accounts, observation] {
            return std::make_unique<ReplacementKeyRuntime>(observation, accounts->activeId().empty());
        });
        controller.setAccounts(accounts);
        controller.setEnrollmentSchedule(std::chrono::seconds(1), std::chrono::minutes(2), std::chrono::minutes(2));
        controller.start();
        waitUntilFinished(controller);
        expect(controller.profileReady() && controller.canDeactivate(), "old activation fixture was not ready");
        bool refusalLookedSuccessful = false;
        QObject::connect(&controller, &ClientLifecycleController::changed, [&] {
            if (outcome == ReplacementKeyOutcome::TransportFailure && observation->newActivationCalls == 1 &&
                !controller.busy() && controller.profileReady() && controller.accountError().isEmpty())
                refusalLookedSuccessful = true;
        });
        controller.deactivate(sampleAccessKey());
        waitUntilFinished(controller);
        expect(observation->oldUnbindCalls == 0 && observation->newActivationCalls == 1 &&
            observation->submittedKey == sampleAccessKey().toStdString(),
            "explicit new-key activation depended on the unreachable old provider's unbind");
        expect(retained.open(QIODevice::ReadOnly) && retained.readAll() == QByteArray("synthetic old activation"),
            "new key deleted or replaced the previous activation");
        retained.close();
        if (outcome == ReplacementKeyOutcome::TransportFailure) {
            expect(accounts->activeId().empty() && accounts->size() == 1U && controller.profileReady() &&
                controller.accountError() == QStringLiteral("transport_failure") &&
                controller.error() != QStringLiteral("deactivation_failed") && !refusalLookedSuccessful,
                "new provider failure did not restore the old activation with its true reason");
            controller.beginNewAccessKey();
            expect(controller.accountError().isEmpty(), "explicit key action retained a stale account error");
        } else {
            expect(!accounts->activeId().empty() && accounts->size() == 2U,
                "new provider activation reused or discarded the previous key account");
            if (outcome == ReplacementKeyOutcome::PendingProviderFailure) {
                expect(controller.recoverable() && controller.error() == QStringLiteral("provisioning_failed") &&
                    controller.accountError().isEmpty(),
                    "accepted new key's provider failure was not kept retryable with its true reason");
                controller.recover();
                waitUntilFinished(controller);
                expect(controller.profileReady() && observation->newRecoveryCalls == 1 &&
                    observation->newActivationCalls == 1,
                    "new pending activation could not finish without spending another key slot");
            }
            controller.switchAccount(QString{});
            waitUntilFinished(controller);
            expect(controller.profileReady() && accounts->activeId().empty() && accounts->size() == 2U,
                "the old activation was not available for a normal switch back");
        }
    }
}

class UnreadableActivationRuntime final : public IClientLifecycleRuntime {
public:
    UnreadableActivationRuntime(std::shared_ptr<ReplacementKeyObservation> observation, bool oldAccount,
        ClientLifecycleSnapshot oldSnapshot)
        : observation_(std::move(observation)), oldAccount_(oldAccount), oldSnapshot_(std::move(oldSnapshot)) {}
    ClientLifecycleSnapshot bootstrap() override
    {
        if (!oldAccount_) return {.state = EnrollmentState::Unenrolled};
        return oldSnapshot_;
    }
    ClientLifecycleSnapshot activate(const std::string& key) override
    {
        expect(!oldAccount_, "explicit key reused unreadable old stores");
        ++observation_->newActivationCalls;
        observation_->submittedKey = key;
        return {.state = EnrollmentState::EnrolledOffline, .profileReady = true};
    }
    ClientLifecycleSnapshot recover() override
    {
        ++observation_->newRecoveryCalls;
        return oldSnapshot_;
    }
private:
    std::shared_ptr<ReplacementKeyObservation> observation_;
    bool oldAccount_;
    ClientLifecycleSnapshot oldSnapshot_;
};

void explicitActivationEscapesUnreadableOldStateWithoutDeletingIt()
{
    const std::vector<ClientLifecycleSnapshot> unreadableStates{
        {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::CredentialStoreFailure,
            .credentialStoreError = devour::client::DeviceCredentialStoreError::UnprotectFailure},
        {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            .pendingEnrollmentStoreError = devour::client::PendingEnrollmentStoreError::UnprotectFailure},
        {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::ControlOperationJournalFailure,
            .controlOperationJournalError = devour::client::ClientControlOperationJournalError::UnprotectFailure}};
    for (const auto& oldSnapshot : unreadableStates) {
#ifdef _WIN32
    QTemporaryDir temporary(canonicalAccountFixtureParent()
        + QStringLiteral("/Devour-unreadable-activation-test-XXXXXX"));
#else
    QTemporaryDir temporary;
#endif
    expect(temporary.isValid(), "cannot create unreadable activation fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
    std::filesystem::create_directories(root);
    auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
    QFile old(QString::fromStdWString((root / "synthetic-unreadable.dpapi").wstring()));
    const QByteArray before("opaque prior-version state; never interpreted as credentials");
    expect(old.open(QIODevice::WriteOnly) && old.write(before) == before.size(), "cannot seed old state");
    old.close();
    const auto observation = std::make_shared<ReplacementKeyObservation>();
    ClientLifecycleController controller([accounts, observation, oldSnapshot] {
        return std::make_unique<UnreadableActivationRuntime>(observation, accounts->activeId().empty(), oldSnapshot);
    });
    controller.setAccounts(accounts);
    controller.start();
    waitUntilFinished(controller);
    expect(controller.needsAccessKey() && controller.error() == QStringLiteral("local_activation_unreadable"),
        "unreadable saved activation offered no honest new-key action");
    controller.activate(sampleAccessKey());
    waitUntilFinished(controller);
    expect(controller.profileReady() && observation->newActivationCalls == 1 &&
        observation->submittedKey == sampleAccessKey().toStdString() && accounts->size() == 2U &&
        controller.accountError().isEmpty(), "explicit key was silently ignored or reused damaged stores");
    expect(old.open(QIODevice::ReadOnly) && old.readAll() == before,
        "isolated activation deleted or admitted unreadable prior bytes");
    }
}

void typedServiceAdmissionFailuresKeepTheirCauseAndRetryPolicy()
{
    using Error = devour::agent::LocalAgentError;
    using namespace std::chrono_literals;
    const std::array<std::pair<Error, const char*>, 3> cases{{
        {Error::AuthenticationRequired, "service_identity_rejected"},
        {Error::ProtocolVersionMismatch, "service_incompatible"},
        {Error::Unavailable, "service_unavailable"},
    }};
    for (const auto& [reason, code] : cases) {
        const auto factories = std::make_shared<std::atomic<int>>(0);
        ClientLifecycleController controller([factories, reason]() -> std::unique_ptr<IClientLifecycleRuntime> {
            factories->fetch_add(1);
            throw devour::app::LocalVpnServiceUnavailable(reason);
        });
        // Accelerate the ordinary two-second retry to expose a wrong automatic
        // admission retry without waiting on real service or installed state.
        controller.setInitializationRetrySchedule(20ms, 40ms);
        controller.start();
        waitUntilFinished(controller);
        expect(controller.state() == QStringLiteral("recovery_required") &&
            controller.error() == QString::fromLatin1(code) && !controller.profileReady() && !controller.needsAccessKey(),
            "typed local-service composition failure lost its cause or admitted a profile/key activation");
        const auto* retry = controller.findChild<QTimer*>(QStringLiteral("initializationRetryTimer"));
        expect(retry, "initialization retry timer was not exposed by its production object name");
        if (reason == Error::Unavailable) {
            waitUntilCondition([&] { return factories->load() >= 2 && !controller.busy() && retry->isActive(); },
                "transient service unavailability did not retain automatic initialization recovery");
            expect(retry->isActive() && controller.error() == QStringLiteral("service_unavailable"),
                "transient service retry lost its cause or stopped before service recovery");
        } else {
            expect(!retry->isActive(), "service identity/protocol refusal armed an automatic restart loop");
            const auto until = std::chrono::steady_clock::now() + 100ms;
            waitUntilCondition([&] { return std::chrono::steady_clock::now() >= until; },
                "service admission refusal observation did not finish");
            expect(factories->load() == 1 && !retry->isActive() && !controller.busy() &&
                controller.error() == QString::fromLatin1(code),
                "service identity/protocol refusal retried composition or drifted into service_unavailable");
        }
    }
}

#ifdef _WIN32
struct StaleIdentityObservation {
    std::filesystem::path originalRoot;
    devour::agent::AgentEncryptionIdentity currentAgent;
    devour::client::DevicePublicKey credentialSigningKey{}, pendingSigningKey{}, accessSigningKey{};
    std::string accessKeyId, origin;
    std::atomic<int> oldActivations{0}, recoveries{0}, challenges{0}, completions{0};
};

bool validEnrollmentTestProof(const std::string_view compact,
    const devour::client::DevicePublicKey& key, const std::string& target, const std::string& nonce)
{
    const auto jwt = QByteArray(compact.data(), static_cast<qsizetype>(compact.size())).split('.');
    if (jwt.size() != 3) return false;
    const auto signature = QByteArray::fromBase64(jwt[2], QByteArray::Base64UrlEncoding);
    if (signature.size() != 64) return false;
    std::array<std::uint8_t, 64> signatureBytes{};
    std::copy(signature.begin(), signature.end(), signatureBytes.begin());
    const auto input = jwt[0] + '.' + jwt[1];
    const auto header = QJsonDocument::fromJson(
        QByteArray::fromBase64(jwt[0], QByteArray::Base64UrlEncoding)).object();
    const auto payload = QJsonDocument::fromJson(
        QByteArray::fromBase64(jwt[1], QByteArray::Base64UrlEncoding)).object();
    const auto embeddedKey = QByteArray::fromBase64(
        header.value(QStringLiteral("jwk")).toObject().value(QStringLiteral("x")).toString().toLatin1(),
        QByteArray::Base64UrlEncoding);
    return embeddedKey == QByteArray(reinterpret_cast<const char*>(key.data()), static_cast<qsizetype>(key.size())) &&
        payload.value(QStringLiteral("htm")).toString() == QStringLiteral("POST") &&
        payload.value(QStringLiteral("htu")).toString() == QString::fromStdString(target) &&
        payload.value(QStringLiteral("nonce")).toString() == QString::fromStdString(nonce) &&
        devour::profile::verifyEd25519(key, signatureBytes,
            std::string_view(input.constData(), static_cast<std::size_t>(input.size()))) ==
            devour::profile::SignatureVerification::Valid;
}

// Runs the real lifecycle and DPAPI stores. The endpoint accepts only a fresh,
// correctly signed request and deliberately returns provisioning failure;
// neither this endpoint nor the runtime can manufacture a ready profile.
class StaleIdentityEnrollmentEndpoint final : public devour::client::IClientApi {
public:
    StaleIdentityEnrollmentEndpoint(std::shared_ptr<StaleIdentityObservation> value,
        std::filesystem::path root) : value_(std::move(value)), root_(std::move(root)) {}

    devour::client::ClientApiResult<devour::client::EnrollmentChallenge> createEnrollmentChallenge(
        const devour::client::ClientRequestContext& context,
        const devour::client::EnrollmentChallengeRequest& request) override
    {
        ++value_->challenges;
        const auto nonce = devour::client::accessKeyProofNonce(request.signingPublicKey,
            request.encryptionKeyId, request.platform, request.appVersion);
        if (root_ == value_->originalRoot || request.accessKeyId != value_->accessKeyId ||
            !request.enrollmentCode.empty() || context.idempotencyKey.empty() || !nonce ||
            request.signingPublicKey == value_->credentialSigningKey ||
            request.signingPublicKey == value_->pendingSigningKey ||
            request.encryptionKeyId != value_->currentAgent.keyId ||
            request.encryptionPublicKey != value_->currentAgent.publicKey ||
            !validEnrollmentTestProof(request.accessKeyProof, value_->accessSigningKey,
                value_->origin + "/v1/enrollment/challenge", *nonce))
            return {.error = devour::client::ClientApiError::InvalidRequest};
        newSigningKey_ = request.signingPublicKey;
        const auto now = devour::client::SystemClientClock{}.unixSeconds();
        return {.value = devour::client::EnrollmentChallenge{
            .challengeId = "99999999-9999-4999-8999-999999999999", .nonce = "fresh_verified_nonce",
            .expiresAtUnixSeconds = now + 300, .serverTimeUnixSeconds = now}};
    }

    devour::client::ClientApiResult<devour::client::EnrollmentCompletion> completeEnrollment(
        const devour::client::ClientRequestContext& context, const std::string_view challenge,
        const std::string_view proof) override
    {
        ++value_->completions;
        devour::client::WindowsDpapiPendingEnrollmentStore pendingStore(root_);
        const auto saved = pendingStore.load();
        if (!saved.loaded() || saved.pending->accessKeyId != value_->accessKeyId ||
            saved.pending->idempotencyKey != context.idempotencyKey ||
            saved.pending->challengeId != challenge ||
            saved.pending->apiOrigin != value_->origin ||
            saved.pending->identity.signingPublicKey != newSigningKey_ ||
            saved.pending->identity.encryptionKeyOwner != devour::client::DeviceEncryptionKeyOwner::LocalAgent ||
            !saved.pending->identity.encryptionPrivateKey.bytes().empty() ||
            saved.pending->identity.encryptionKeyId != value_->currentAgent.keyId ||
            !validEnrollmentTestProof(proof, newSigningKey_,
                value_->origin + "/v1/enrollment/complete", saved.pending->challengeNonce))
            return {.error = devour::client::ClientApiError::InvalidDpopProof};
        return {.error = devour::client::ClientApiError::ProvisioningFailed};
    }

    devour::client::ClientApiResult<devour::client::CatalogFetchResponse> fetchCatalog(
        const devour::client::ClientRequestContext&) override { return {.error = devour::client::ClientApiError::InvalidRequest}; }
    devour::client::ClientApiResult<devour::client::SessionTokens> refreshSession(
        const devour::client::ClientRequestContext&, std::string_view,
        std::span<const std::uint8_t>, std::string_view) override { return {.error = devour::client::ClientApiError::InvalidRequest}; }
    devour::client::ClientApiResult<devour::client::ProfileFetchResponse> fetchProfile(
        const devour::client::ClientRequestContext&, std::string_view,
        std::span<const std::uint8_t>, std::string_view, std::string_view) override
        { return {.error = devour::client::ClientApiError::InvalidRequest}; }
    devour::client::ClientApiResult<devour::client::ReconcileResponse> reconcileProfile(
        const devour::client::ClientRequestContext&, std::string_view, std::string_view,
        devour::client::ReconcileReason, std::uint64_t, std::span<const std::uint8_t>, std::string_view) override
        { return {.error = devour::client::ClientApiError::InvalidRequest}; }
    devour::client::ClientApiResult<devour::client::RevokeResponse> revokeDevice(
        const devour::client::ClientRequestContext&, std::string_view,
        std::span<const std::uint8_t>, std::string_view) override { return {.error = devour::client::ClientApiError::InvalidRequest}; }
private:
    std::shared_ptr<StaleIdentityObservation> value_;
    std::filesystem::path root_;
    devour::client::DevicePublicKey newSigningKey_{};
};

class ForbiddenEnrollmentProfile final : public devour::client::IProfileLifecycle {
public:
    devour::client::ProfileLifecycleResult install(std::string_view, std::string_view,
        std::string_view, std::string_view) override { throw std::runtime_error("rejected enrollment installed a profile"); }
    devour::client::ProfileLifecycleResult load(std::string_view, std::string_view,
        std::string_view) override { throw std::runtime_error("rejected enrollment loaded a profile"); }
    devour::client::ProfileLifecycleError clearAuthorized(std::string_view, std::string_view) override
        { throw std::runtime_error("new-key enrollment cleared the retained profile"); }
};

class StaleIdentityDpapiRuntime final : public IClientLifecycleRuntime {
public:
    StaleIdentityDpapiRuntime(std::shared_ptr<StaleIdentityObservation> value, std::filesystem::path root)
        : value_(std::move(value)), root_(std::move(root)), credentials_(root_), pending_(root_),
          control_(root_), endpoint_(value_, root_) {}
    ClientLifecycleSnapshot bootstrap() override
    {
        const auto credentials = credentials_.load();
        const auto pending = pending_.load();
        const auto control = control_.load();
        if (devour::app::localEnrollmentRequiresFreshAccount(
                credentials, pending, control, value_->currentAgent, true))
            return {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::IdentityFailure,
                .pendingEnrollment = pending.loaded(), .pendingAccessKeyId = pending.loaded() ? pending.pending->accessKeyId : "",
                .localEnrollmentResetRequired = true};
        expect(credentials.error == devour::client::DeviceCredentialStoreError::NotFound &&
            pending.error == devour::client::PendingEnrollmentStoreError::NotFound &&
            control.error == devour::client::ClientControlOperationJournalError::NotFound,
            "fresh enrollment account inherited stored identity state");
        return {.state = EnrollmentState::Unenrolled};
    }
    ClientLifecycleSnapshot activate(const std::string& text) override
    {
        if (root_ == value_->originalRoot) {
            ++value_->oldActivations;
            return bootstrap();
        }
        auto key = devour::client::parseAccessKey(text);
        expect(key.parsed(), "fresh runtime received invalid access key");
        devour::client::EnrollmentLifecycle lifecycle({.apiBaseUrl = value_->origin,
            .platform = "windows", .appVersion = "0.3.103", .agentEncryptionIdentity = value_->currentAgent,
            .requireAgentEncryptionIdentity = true}, endpoint_, credentials_, pending_, control_, profile_, clock_, ids_);
        const auto result = lifecycle.enrollWithAccessKey(std::move(*key.material));
        const auto pending = pending_.load();
        return {.state = result.state, .error = result.error, .apiError = result.apiError,
            .credentialStoreError = result.credentialStoreError, .pendingEnrollmentStoreError = result.pendingEnrollmentStoreError,
            .controlOperationJournalError = result.controlOperationJournalError, .profileError = result.profileError,
            .pendingEnrollment = pending.loaded(), .pendingAccessKeyId = pending.loaded() ? pending.pending->accessKeyId : ""};
    }
    ClientLifecycleSnapshot recover() override
    {
        ++value_->recoveries;
        return {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::IdentityFailure};
    }
private:
    std::shared_ptr<StaleIdentityObservation> value_;
    std::filesystem::path root_;
    devour::client::WindowsDpapiDeviceCredentialStore credentials_;
    devour::client::WindowsDpapiPendingEnrollmentStore pending_;
    devour::client::WindowsDpapiClientControlOperationJournal control_;
    StaleIdentityEnrollmentEndpoint endpoint_;
    ForbiddenEnrollmentProfile profile_;
    devour::client::SystemClientClock clock_;
    devour::client::OpenSslRequestIdGenerator ids_;
};

void realShapeStaleDpapiEnrollmentStartsFreshAndPreservesCiphertext()
{
    QTemporaryDir temporary(canonicalAccountFixtureParent() + QStringLiteral("/Devour-stale-identity-test-XXXXXX"));
    expect(temporary.isValid(), "cannot create isolated stale identity fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
    std::filesystem::create_directories(root);
    auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
    auto value = std::make_shared<StaleIdentityObservation>();
    value->originalRoot = root;
    auto oldAgent = devour::agent::generateAgentEncryptionIdentity();
    auto pendingAgent = devour::agent::generateAgentEncryptionIdentity();
    expect(oldAgent.loaded() && pendingAgent.loaded(), "cannot generate sanitized agent fixture");
    // Pending already belongs to the current service. The conflicting old
    // credentials alone must not block the fresh-key path.
    value->currentAgent = pendingAgent.material->identity;
    auto oldDevice = devour::client::generateDeviceIdentityForAgent(oldAgent.material->identity);
    auto pendingDevice = devour::client::generateDeviceIdentityForAgent(pendingAgent.material->identity);
    expect(oldDevice.generated() && pendingDevice.generated(), "cannot generate sanitized local-agent device fixture");
    value->credentialSigningKey = oldDevice.identity->signingPublicKey;
    value->pendingSigningKey = pendingDevice.identity->signingPublicKey;
    const auto key = devour::client::parseAccessKey(sampleAccessKey().toStdString());
    expect(key.parsed(), "cannot parse synthetic access key");
    value->accessKeyId = key.material->keyId;
    value->accessSigningKey = key.material->signingPublicKey;
    value->origin = key.material->bootstrapOrigins.front();
    devour::client::EnrolledDeviceCredentials credentials{.identity = std::move(*oldDevice.identity),
        .deviceId = "22222222-2222-4222-8222-222222222222", .profileId = "11111111-1111-4111-8111-111111111111",
        .refreshFamilyId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .refreshCredential = devour::profile::SecretBytes(std::vector<std::uint8_t>(32U, 0x6bU))};
    // Real backup shape: RBPE0001, origin present, key ID absent, valid
    // DPAPI + signing pairs, but credentials and pending own different keys.
    devour::client::PendingEnrollmentCompletion pending{.identity = std::move(*pendingDevice.identity),
        .idempotencyKey = "66666666-6666-4666-8666-666666666666", .challengeId = "33333333-3333-4333-8333-333333333333",
        .challengeNonce = "sanitized_legacy_nonce", .retryUntilUnixSeconds = 1'900'000'000, .apiOrigin = value->origin};
    expect(devour::client::WindowsDpapiDeviceCredentialStore(root).save(credentials) == devour::client::DeviceCredentialStoreError::None &&
        devour::client::WindowsDpapiPendingEnrollmentStore(root).save(pending) == devour::client::PendingEnrollmentStoreError::None,
        "cannot save real DPAPI fixture");
    const auto readCiphertext = [](const std::filesystem::path& path) {
        QFile file(QString::fromStdWString(path.wstring()));
        expect(file.open(QIODevice::ReadOnly), "cannot read isolated ciphertext");
        return file.readAll();
    };
    const auto oldCredentials = readCiphertext(root / "device-credentials.dpapi");
    const auto oldPending = readCiphertext(root / "pending-enrollment.dpapi");
    ClientLifecycleController controller([accounts, value] {
        return std::make_unique<StaleIdentityDpapiRuntime>(value, accounts->activeDirectory());
    });
    controller.setAccounts(accounts);
    controller.setEnrollmentSchedule(std::chrono::seconds(1), std::chrono::minutes(1), std::chrono::minutes(1));
    controller.start(); waitUntilFinished(controller);
    expect(controller.needsAccessKey() && !controller.recoverable() &&
        controller.error() == QStringLiteral("local_activation_unusable"), "stale pending identity still blocks explicit new key");
    controller.activate(QStringLiteral("incomplete"));
    expect(accounts->size() == 1U && value->challenges == 0, "invalid draft created a fresh account");
    controller.activate(sampleAccessKey()); waitUntilFinished(controller);
    expect(accounts->size() == 2U && !accounts->activeId().empty() && value->oldActivations == 0 &&
        value->recoveries == 0 && value->challenges == 1 && value->completions == 1 &&
        !controller.profileReady() && controller.recoverable() && controller.error() == QStringLiteral("provisioning_failed"),
        "explicit fresh enrollment did not reach the verifying provisioning refusal exactly once");
    expect(readCiphertext(root / "device-credentials.dpapi") == oldCredentials &&
        readCiphertext(root / "pending-enrollment.dpapi") == oldPending,
        "new enrollment changed the retained encrypted backup");
    const auto freshPending = devour::client::WindowsDpapiPendingEnrollmentStore(accounts->activeDirectory()).load();
    expect(freshPending.loaded() && freshPending.pending->accessKeyId == value->accessKeyId &&
        freshPending.pending->identity.signingPublicKey != value->pendingSigningKey &&
        freshPending.pending->identity.signingPublicKey != value->credentialSigningKey,
        "provisioning refusal did not preserve the fresh authenticated pending record");
}
#endif

void unusableEnrollmentFlagCannotBypassInvalidSnapshotOrServiceFailure()
{
    for (int variant = 0; variant < 6; ++variant) {
#ifdef _WIN32
        QTemporaryDir temporary(canonicalAccountFixtureParent() + QStringLiteral("/Devour-reset-guard-test-XXXXXX"));
#else
        QTemporaryDir temporary;
#endif
        expect(temporary.isValid(), "cannot create reset guard fixture");
        const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
        std::filesystem::create_directories(root);
        auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
        ClientLifecycleSnapshot snapshot{.state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::IdentityFailure, .pendingEnrollment = true,
            .localEnrollmentResetRequired = true};
        switch (variant) {
        case 0: snapshot.profileReady = true; break;
        case 1: snapshot.state = EnrollmentState::Unenrolled; break;
        case 2: snapshot.error = EnrollmentLifecycleError::None; break;
        case 3: snapshot.serviceUnavailable = true; snapshot.initializationFailure = true; break;
        case 4: snapshot.apiDiscoveryRequired = true; break;
        default: break;
        }
        auto value = std::make_shared<ReplacementKeyObservation>();
        ClientLifecycleController controller([accounts, value, snapshot] {
            return std::make_unique<UnreadableActivationRuntime>(value, accounts->activeId().empty(), snapshot);
        });
        controller.setAccounts(accounts);
        controller.setEnrollmentSchedule(std::chrono::seconds(1), std::chrono::milliseconds(20), std::chrono::milliseconds(40));
        controller.start(); waitUntilFinished(controller);
        if (variant == 5) {
            expect(controller.needsAccessKey() && !controller.recoverable() &&
                controller.error() == QStringLiteral("local_activation_unusable"), "valid unusable state did not offer an explicit key");
            controller.recover();
            QEventLoop loop; QTimer::singleShot(100, &loop, &QEventLoop::quit); loop.exec();
            expect(value->newRecoveryCalls == 0 && value->newActivationCalls == 0 && accounts->size() == 1U,
                "unusable local identity retried or spent an account without explicit submission");
            continue;
        }
        expect(!controller.needsAccessKey() && !controller.recoverable(), "invalid reset flag enabled activation or recovery");
        controller.activate(sampleAccessKey()); waitUntilFinished(controller);
        controller.addAccount(sampleAccessKey()); waitUntilFinished(controller);
        controller.beginNewAccessKey(); waitUntilFinished(controller);
        controller.activate(sampleAccessKey()); waitUntilFinished(controller);
        expect(accounts->size() == 1U && value->newActivationCalls == 0,
            "invalid snapshot/service failure spent a fresh account slot: variant=" + std::to_string(variant) +
            " state=" + controller.state().toStdString() + " error=" + controller.error().toStdString() +
            " accounts=" + std::to_string(accounts->size()));
    }
}

struct SameKeyPendingObservation {
    std::vector<std::uint8_t> journal;
    std::vector<std::uint8_t> serverCommittedJournal;
    std::string serverCommittedKeyId;
    std::atomic<int> factories{0}, completions{0}, abandonments{0}, observations{0};
    ~SameKeyPendingObservation()
    {
        devour::profile::secureWipe(journal);
        devour::profile::secureWipe(serverCommittedJournal);
    }
};

class SameKeyPendingRuntime final : public IClientLifecycleRuntime {
public:
    explicit SameKeyPendingRuntime(std::shared_ptr<SameKeyPendingObservation> value) : value_(std::move(value)) {}
    ClientLifecycleSnapshot bootstrap() override { return pending(); }
    ClientLifecycleSnapshot observe() override { ++value_->observations; return pending(); }
    ClientLifecycleSnapshot activate(const std::string& text) override
    {
        const auto key = devour::client::parseAccessKey(text);
        if (!key.parsed() || key.material->keyId != value_->serverCommittedKeyId)
            return pending(devour::client::ClientApiError::Conflict);
        return recover();
    }
    ClientLifecycleSnapshot activateReplacement(const std::string& text) override { return activate(text); }
    ClientLifecycleSnapshot recover() override
    {
        ++value_->completions;
        // Model a server that already committed this operation. It refuses
        // every changed challenge/identity/idempotency; it never returns a
        // convenient unconditional success to the controller. Lost replies
        // preserve the same authenticated pending bytes for another delivery.
        const auto record = devour::client::pending_enrollment_record::parse(value_->journal);
        if (!record || value_->journal != value_->serverCommittedJournal)
            return pending(devour::client::ClientApiError::Conflict);
        return pending(devour::client::ClientApiError::RequestTimeout);
    }
    ClientLifecycleSnapshot abandonPendingEnrollment() override
    {
        ++value_->abandonments;
        devour::profile::secureWipe(value_->journal);
        value_->journal.clear();
        return {.state = EnrollmentState::Unenrolled};
    }
private:
    ClientLifecycleSnapshot pending(const devour::client::ClientApiError error =
        devour::client::ClientApiError::RequestTimeout) const
    {
        const auto record = devour::client::pending_enrollment_record::parse(value_->journal);
        if (!record) return {.state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            .pendingEnrollmentStoreError = devour::client::PendingEnrollmentStoreError::InvalidRecord};
        return {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = error, .pendingEnrollment = true, .pendingAccessKeyId = record->accessKeyId};
    }
    std::shared_ptr<SameKeyPendingObservation> value_;
};

void samePendingKeySubmittedTwiceKeepsJournalAndAccountAcrossControllerRestart()
{
    for (const bool legacy : {false, true}) {
#ifdef _WIN32
        QTemporaryDir temporary(canonicalAccountFixtureParent()
            + QStringLiteral("/Devour-same-pending-key-test-XXXXXX"));
#else
        QTemporaryDir temporary;
#endif
        expect(temporary.isValid(), "cannot create isolated same-key account fixture");
        const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
        std::filesystem::create_directories(root);
        auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
        expect(accounts->describe({.title = "pending original account"}), "cannot persist original pending account slot");
        auto value = std::make_shared<SameKeyPendingObservation>();
        const auto key = devour::client::parseAccessKey(sampleAccessKey().toStdString());
        auto identity = devour::client::generateDeviceIdentity();
        expect(key.parsed() && identity.generated(), "cannot generate same-key pending fixture");
        devour::client::PendingEnrollmentCompletion original{
            .identity = std::move(*identity.identity),
            .idempotencyKey = "22222222-2222-4222-8222-222222222222",
            .challengeId = "11111111-1111-4111-8111-111111111111",
            .challengeNonce = "committed_lost_response_nonce", .retryUntilUnixSeconds = 1'900'000'000,
            .apiOrigin = key.material->bootstrapOrigins.front(),
            .accessKeyId = legacy ? std::string{} : key.material->keyId};
        value->journal = devour::client::pending_enrollment_record::serialize(original);
        value->serverCommittedJournal = value->journal;
        value->serverCommittedKeyId = key.material->keyId;
        const auto factory = [value]() -> std::unique_ptr<IClientLifecycleRuntime> {
            ++value->factories;
            return std::make_unique<SameKeyPendingRuntime>(value);
        };
        {
            ClientLifecycleController controller(factory);
            controller.setAccounts(accounts);
            controller.setEnrollmentSchedule(std::chrono::seconds(1), std::chrono::minutes(1), std::chrono::minutes(1));
            controller.start(); waitUntilFinished(controller);
            controller.activate(sampleAccessKey()); waitUntilFinished(controller);
            controller.beginNewAccessKey(); waitUntilFinished(controller);
            expect(controller.needsAccessKey(), "same-key draft did not reopen after an ambiguous response");
            controller.activate(sampleAccessKey()); waitUntilFinished(controller);
            expect(value->completions == 2 && value->factories == 1 && value->abandonments == 0 && value->observations == 1 &&
                value->journal == value->serverCommittedJournal && accounts->size() == 1U && accounts->activeId().empty() &&
                controller.recoverable() && controller.error() == QStringLiteral("request_timeout"),
                "same-key submission/edit changed the journal, spent a new account slot, or retired committed recovery");
        }
        accounts = std::make_shared<devour::app::ClientAccounts>(root);
        ClientLifecycleController restarted(factory);
        restarted.setAccounts(accounts);
        restarted.setEnrollmentSchedule(std::chrono::seconds(1), std::chrono::minutes(1), std::chrono::minutes(1));
        restarted.start(); waitUntilFinished(restarted);
        restarted.activate(sampleAccessKey()); waitUntilFinished(restarted);
        expect(value->completions == 3 && value->factories == 2 && value->abandonments == 0 &&
            value->journal == value->serverCommittedJournal && accounts->size() == 1U && accounts->activeId().empty() &&
            restarted.recoverable() && restarted.error() == QStringLiteral("request_timeout"),
            "controller/account restart lost the same key's exact pending operation or created another slot");
    }
}

void differentKnownPendingKeyUsesDurableSeparateAccountSlot()
{
#ifdef _WIN32
    QTemporaryDir temporary(canonicalAccountFixtureParent()
        + QStringLiteral("/Devour-pending-account-test-XXXXXX"));
#else
    QTemporaryDir temporary;
#endif
    expect(temporary.isValid(), "cannot create isolated pending account fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
    std::filesystem::create_directories(root);
    auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
    auto observation = std::make_shared<ReplacementKeyObservation>();
    observation->oldPendingKeyId = devour::client::parseAccessKey(sampleAccessKey().toStdString()).material->keyId;
    observation->outcome = ReplacementKeyOutcome::PendingProviderFailure;
    std::array<std::uint8_t, devour::client::AccessKeySecretBytes> differentSecret{};
    differentSecret.fill(0x71U);
    constexpr std::array endpoints{devour::client::AccessKeyEndpoint{{203, 0, 113, 7}, 8443}};
    const auto differentKey = QString::fromStdString(devour::client::formatAccessKey(differentSecret, endpoints));
    expect(devour::client::parseAccessKey(differentKey.toStdString()).material->keyId != observation->oldPendingKeyId,
        "different account fixture reused the original key identity");
    ClientLifecycleController controller([accounts, observation] {
        return std::make_unique<ReplacementKeyRuntime>(observation, accounts->activeId().empty());
    });
    controller.setAccounts(accounts);
    controller.start(); waitUntilFinished(controller);
    controller.beginNewAccessKey(); waitUntilFinished(controller);
    expect(accounts->size() == 1U && controller.needsAccessKey(), "editing created or removed an account slot");
    controller.activate(differentKey); waitUntilFinished(controller);
    expect(accounts->size() == 2U && !accounts->activeId().empty() && observation->newActivationCalls == 1 &&
        observation->oldUnbindCalls == 0 && controller.recoverable(),
        "different pending key did not use a new durable slot while preserving old recovery");
    devour::app::ClientAccounts restarted(root);
    expect(restarted.indexReadable() && restarted.size() == 2U && restarted.activeId() == accounts->activeId(),
        "new pending account was lost after index reload");
    controller.switchAccount(QString{}); waitUntilFinished(controller);
    expect(accounts->activeId().empty() && controller.recoverable() && observation->newRecoveryCalls == 0,
        "old pending account was inaccessible or replayed while switching back");
}

void accountIndexWriteFailuresRollbackAndPreventEnrollment()
{
#ifdef _WIN32
    QTemporaryDir temporary(canonicalAccountFixtureParent()
        + QStringLiteral("/Devour-index-failure-test-XXXXXX"));
#else
    QTemporaryDir temporary;
#endif
    expect(temporary.isValid(), "cannot create isolated index failure fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
    std::filesystem::create_directories(root);
    auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
    expect(accounts->describe({.title = "persisted old account"}), "cannot persist initial accounts fixture");
    const auto second = accounts->create();
    expect(!second.empty(), "cannot persist inactive account fixture");
    const auto path = root / "accounts.json";
    auto observation = std::make_shared<ReplacementKeyObservation>();
    ClientLifecycleController controller([accounts, observation] {
        return std::make_unique<ReplacementKeyRuntime>(observation, accounts->activeId().empty());
    });
    controller.setAccounts(accounts);
    controller.start(); waitUntilFinished(controller);
    // Bootstrap publishes the active account's current display metadata.
    // The failed transaction must preserve that state, not an older fixture
    // title that a successful bootstrap has legitimately replaced.
    const auto beforeBlockedWrites = accounts->list();
    const auto sameAccounts = [&beforeBlockedWrites](const auto& after) {
        return std::ranges::equal(after, beforeBlockedWrites, [](const auto& left, const auto& right) {
            return left.id == right.id && left.title == right.title && left.titles == right.titles &&
                left.expiresAtUnixSeconds == right.expiresAtUnixSeconds && left.exitRegion == right.exitRegion &&
                left.enrolled == right.enrolled;
        });
    };
    QFile persistedIndex(QString::fromStdWString(path.wstring()));
    expect(persistedIndex.open(QIODevice::ReadOnly), "cannot read isolated index before replacement lock");
    const auto beforeIndexBytes = persistedIndex.readAll();
    persistedIndex.close();
    // The real index replacement fails while a separate account directory
    // remains writable. This does not fake credential-store success.
#ifdef _WIN32
    const HANDLE held = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(held != INVALID_HANDLE_VALUE, "cannot hold accounts index against replacement");
    struct HeldIndex { HANDLE value; ~HeldIndex() { CloseHandle(value); } } heldIndex{held};
#else
    std::filesystem::rename(path, root / "accounts.saved");
    std::filesystem::create_directory(path);
#endif
    QFile independent(QString::fromStdWString((root / "accounts" / second / "synthetic-pending-store").wstring()));
    expect(independent.open(QIODevice::WriteOnly) && independent.write("independent writable store") > 0,
        "independent pending directory is not writable");
    independent.close();
    const auto size = accounts->size();
    expect(accounts->create().empty() && accounts->size() == size,
        "failed index creation leaked a live in-memory account");
    expect(!accounts->setActive(second) && accounts->activeId().empty(),
        "failed active-index write switched memory to an undiscoverable account");
    expect(!accounts->describe({.title = "unpersisted replacement"}) && sameAccounts(accounts->list()),
        "failed index description changed memory");
    controller.addAccount(sampleAccessKey()); waitUntilFinished(controller);
    expect(observation->newActivationCalls == 0 && accounts->size() == size && accounts->activeId().empty() &&
        controller.profileReady() && controller.accountError() == QStringLiteral("account_index_write_failed"),
        "enrollment started after failed accounts persistence or lost the old activation");
#ifdef _WIN32
    devour::app::ClientAccounts reloaded(root);
    expect(reloaded.indexReadable() && reloaded.size() == size && reloaded.activeId().empty(),
        "failed account writes changed the persisted index");
    expect(sameAccounts(reloaded.list()) && persistedIndex.open(QIODevice::ReadOnly) &&
        persistedIndex.readAll() == beforeIndexBytes,
        "failed account writes changed persisted metadata or bytes");
#endif
}

void corruptExistingAccountIndexRequiresRecoveryWithoutEnrollment()
{
#ifdef _WIN32
    QTemporaryDir temporary(canonicalAccountFixtureParent()
        + QStringLiteral("/Devour-index-corrupt-test-XXXXXX"));
#else
    QTemporaryDir temporary;
#endif
    expect(temporary.isValid(), "cannot create corrupt index fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
    std::filesystem::create_directories(root);
    QFile index(QString::fromStdWString((root / "accounts.json").wstring()));
    const QByteArray invalid("{\"accounts\":[");
    expect(index.open(QIODevice::WriteOnly) && index.write(invalid) == invalid.size(), "cannot seed corrupt index");
    index.close();
    auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
    expect(!accounts->indexReadable() && accounts->size() == 0U && accounts->storageError() == "account_index_invalid",
        "corrupt existing index silently created a default account");
    int compositions = 0;
    ClientLifecycleController controller([&compositions] { ++compositions; return std::unique_ptr<IClientLifecycleRuntime>{}; });
    controller.setAccounts(accounts);
    controller.start();
    controller.activate(sampleAccessKey());
    controller.addAccount(sampleAccessKey());
    expect(compositions == 0 && !controller.needsAccessKey() && controller.state() == QStringLiteral("recovery_required") &&
        controller.accountError() == QStringLiteral("account_index_invalid"),
        "corrupt index started enrollment through the fallback root");
    expect(index.open(QIODevice::ReadOnly) && index.readAll() == invalid, "corrupt index was overwritten during recovery");
}

void corruptAccountIndexResetPreservesEncryptedBackupAndFreshScope()
{
#ifdef _WIN32
    QTemporaryDir temporary(canonicalAccountFixtureParent()
        + QStringLiteral("/Devour-index-reset-test-XXXXXX"));
    expect(temporary.isValid(), "cannot create account index reset fixture");
    const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
    std::filesystem::create_directories(root);
    const QByteArray invalid("{\"accounts\":[");
    const QByteArray oldProtectedBytes("synthetic old protected record; never an installed account");
    const auto indexPath = root / "accounts.json";
    const auto oldRecordPath = root / "synthetic-old-store.dpapi";
    const auto write = [](const std::filesystem::path& path, const QByteArray& bytes) {
        QFile file(QString::fromStdWString(path.wstring()));
        return file.open(QIODevice::WriteOnly) && file.write(bytes) == bytes.size();
    };
    expect(write(indexPath, invalid) && write(oldRecordPath, oldProtectedBytes), "cannot seed index reset inputs");
    auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
    auto observation = std::make_shared<RuntimeObservation>();
    auto compositions = std::make_shared<std::atomic<int>>(0);
    QThread* const mainThread = QThread::currentThread();
    std::filesystem::path composedDirectory;
    std::string composedId;
    ClientLifecycleController controller([accounts, observation, compositions, mainThread,
        &composedDirectory, &composedId] {
        ++*compositions;
        composedDirectory = accounts->activeDirectory();
        composedId = accounts->activeId();
        return std::make_unique<FakeRuntime>(observation, mainThread,
            ClientLifecycleSnapshot{.state = EnrollmentState::Unenrolled});
    });
    controller.setAccounts(accounts);
    controller.start(true);
    expect(!controller.canResetSavedAccounts(), "observational startup exposed a local index reset mutation");
    controller.resetSavedAccounts();
    expect(compositions->load() == 0 && !accounts->indexReadable(), "observational mode reset the account index");
    controller.start();
    expect(controller.canResetSavedAccounts() && !controller.needsAccessKey() && compositions->load() == 0,
        "corrupt index did not offer its single explicit reset before enrollment");
    controller.resetSavedAccounts();
    controller.resetSavedAccounts();
    expect(!controller.canResetSavedAccounts(), "duplicate reset remained enabled during its worker transaction");
    waitUntilFinished(controller);
    expect(compositions->load() == 1 && observation->calls.load() == 1 && observation->ranOutsideMainThread.load(),
        "index reset did not compose and bootstrap exactly once on the worker");
    const auto id = accounts->activeId();
    expect(accounts->indexReadable() && accounts->size() == 1U && id.size() == 32U &&
        accounts->activeDirectory() == root / "accounts" / id && composedDirectory == accounts->activeDirectory() &&
        composedId == id && !std::filesystem::exists(composedDirectory / oldRecordPath.filename()),
        "index reset reused the old root account stores instead of a fresh UUID scope");
    expect(controller.needsAccessKey() && !controller.canResetSavedAccounts() && controller.accountError().isEmpty(),
        "successful local reset did not return to the access-key page");
    devour::app::ClientAccounts reopened(root);
    expect(reopened.indexReadable() && reopened.activeId() == id && reopened.size() == 1U,
        "reset account selection did not survive a fresh index reader");
    QFile retained(QString::fromStdWString(oldRecordPath.wstring()));
    expect(retained.open(QIODevice::ReadOnly) && retained.readAll() == oldProtectedBytes,
        "index reset altered a retained old protected store");
    std::vector<std::filesystem::path> backups;
    for (const auto& item : std::filesystem::directory_iterator(root)) {
        const auto name = item.path().filename().wstring();
        if (name.starts_with(L"accounts-index-backup-") && item.path().extension() == L".dpapi") backups.push_back(item.path());
    }
    expect(backups.size() == 1U, "one reset did not produce exactly one encrypted index backup");
    QFile backup(QString::fromStdWString(backups.front().wstring()));
    expect(backup.open(QIODevice::ReadOnly), "cannot read synthetic encrypted index backup");
    const auto ciphertext = backup.readAll();
    expect(ciphertext != invalid && !ciphertext.contains(invalid), "index backup retained raw corrupt JSON");
    constexpr char entropyText[] = "Devour account index recovery v1";
    DATA_BLOB input{static_cast<DWORD>(ciphertext.size()), reinterpret_cast<BYTE*>(const_cast<char*>(ciphertext.constData()))};
    DATA_BLOB entropy{sizeof(entropyText) - 1U, reinterpret_cast<BYTE*>(const_cast<char*>(entropyText))};
    DATA_BLOB output{};
    expect(CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output) != FALSE,
        "encrypted backup could not be authenticated by the same scratch-fixture user");
    const QByteArray restored(reinterpret_cast<const char*>(output.pbData), static_cast<qsizetype>(output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    expect(restored == QByteArrayLiteral("RBACCTBK1") + invalid, "encrypted backup did not preserve exact original index bytes");
#endif
}

void corruptAccountIndexResetRefusesUnsafeObjectsAndPreservesFailedTransaction()
{
#ifdef _WIN32
    for (const int kind : {0, 1, 2, 3, 4}) {
        QTemporaryDir temporary(canonicalAccountFixtureParent()
            + QStringLiteral("/Devour-index-reset-refusal-test-XXXXXX"));
        expect(temporary.isValid(), "cannot create index reset refusal fixture");
        const auto root = std::filesystem::path(temporary.path().toStdWString()).make_preferred() / "client";
        std::filesystem::create_directories(root);
        const auto path = root / "accounts.json";
        const QByteArray invalid("{broken account index");
        QFile seed(QString::fromStdWString(path.wstring()));
        expect(seed.open(QIODevice::WriteOnly) && seed.write(invalid) == invalid.size(), "cannot seed index refusal fixture");
        seed.close();
        auto accounts = std::make_shared<devour::app::ClientAccounts>(root);
        expect(accounts->canResetLocalIndex(), "owned corrupt scratch index was not admitted before tampering");
        HANDLE held = INVALID_HANDLE_VALUE;
        if (kind == 0) {
            PSECURITY_DESCRIPTOR descriptor{};
            expect(ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;FA;;;WD)", SDDL_REVISION_1,
                &descriptor, nullptr) != FALSE, "cannot create unsafe synthetic DACL");
            PACL dacl{}; BOOL present{}, defaulted{};
            const bool parsed = GetSecurityDescriptorDacl(descriptor, &present, &dacl, &defaulted) != FALSE && present;
            const auto applied = parsed ? SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr, nullptr, dacl, nullptr) : ERROR_INVALID_ACL;
            LocalFree(descriptor);
            expect(applied == ERROR_SUCCESS, "cannot apply unsafe DACL to the owned scratch index");
        } else if (kind == 1) {
            expect(CreateHardLinkW((root / "scratch-index-alias").c_str(), path.c_str(), nullptr) != FALSE,
                "cannot create scratch index hard-link refusal input");
        } else if (kind == 2) {
            held = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            expect(held != INVALID_HANDLE_VALUE, "cannot hold scratch index without delete sharing");
        } else if (kind == 3) {
            // A second admitted reader repaired the index while this object
            // still remembered the corrupt bytes. Never reset that new list.
            expect(seed.open(QIODevice::WriteOnly | QIODevice::Truncate), "cannot replace stale corrupt index");
            const QByteArray repaired("{\"active\":\"\",\"accounts\":[{\"id\":\"\"}]}");
            expect(seed.write(repaired) == repaired.size(), "cannot seed repaired index");
            seed.close();
        } else {
            // A future child would inherit this mutation grant even though
            // it has no effect on the existing root directory itself.
            PSECURITY_DESCRIPTOR descriptor{}; PACL original{}; PSID everyone{}; PACL combined{};
            expect(GetNamedSecurityInfoW(const_cast<wchar_t*>(root.c_str()), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION, nullptr, nullptr, &original, nullptr, &descriptor) == ERROR_SUCCESS,
                "cannot observe owned scratch root DACL");
            const bool sidReady = ConvertStringSidToSidW(L"S-1-1-0", &everyone) != FALSE;
            EXPLICIT_ACCESS_W entry{};
            entry.grfAccessPermissions = FILE_ALL_ACCESS;
            entry.grfAccessMode = GRANT_ACCESS;
            entry.grfInheritance = SUB_CONTAINERS_AND_OBJECTS_INHERIT | INHERIT_ONLY_ACE;
            BuildTrusteeWithSidW(&entry.Trustee, everyone);
            const auto merged = sidReady ? SetEntriesInAclW(1U, &entry, original, &combined) : ERROR_INVALID_SID;
            const auto applied = merged == ERROR_SUCCESS ? SetNamedSecurityInfoW(const_cast<wchar_t*>(root.c_str()),
                SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, combined, nullptr) : merged;
            if (combined) LocalFree(combined);
            if (everyone) LocalFree(everyone);
            LocalFree(descriptor);
            expect(applied == ERROR_SUCCESS, "cannot apply inherited-only mutation to scratch root");
        }
        const bool eligible = accounts->canResetLocalIndex();
        const bool reset = accounts->resetLocalIndex();
        if (held != INVALID_HANDLE_VALUE) CloseHandle(held);
        expect(!reset && !accounts->indexReadable() && accounts->size() == 0U && accounts->activeId().empty(),
            "failed index recovery published or selected an in-memory replacement account");
        if (kind != 2) expect(!eligible, "unsafe DACL or hard-linked index exposed a recovery action");
        QFile original(QString::fromStdWString(path.wstring()));
        const QByteArray expected = kind == 3 ? QByteArray("{\"active\":\"\",\"accounts\":[{\"id\":\"\"}]}") : invalid;
        expect(original.open(QIODevice::ReadOnly) && original.readAll() == expected,
            "refused index recovery changed original index bytes");
        const auto accountParent = root / "accounts";
        expect(!std::filesystem::exists(accountParent) || std::filesystem::is_empty(accountParent),
            "failed index recovery left a selectable account scope");
        if (kind != 2) {
            expect(std::ranges::none_of(std::filesystem::directory_iterator(root), [](const auto& item) {
                return item.path().filename().wstring().starts_with(L"accounts-index-backup-");
            }), "unsafe object refusal wrote a backup before admission");
        }
    }
#endif
}

void accountStorageCompositionFailureCanRetryWithoutRestart()
{
    auto attempts = std::make_shared<std::atomic<int>>(0);
    auto observation = std::make_shared<RuntimeObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller([attempts, observation, mainThread]() -> std::unique_ptr<IClientLifecycleRuntime> {
        if (++*attempts == 1) throw devour::app::ClientStorageUnavailable{};
        return std::make_unique<FakeRuntime>(observation, mainThread,
            ClientLifecycleSnapshot{.state = EnrollmentState::Unenrolled});
    });
    controller.setInitializationRetrySchedule(std::chrono::hours(1), std::chrono::hours(1));
    controller.start();
    waitUntilFinished(controller);
    expect(controller.error() == QStringLiteral("client_storage_unavailable") && !controller.needsAccessKey(),
        "initial storage admission failure did not retain a visible recovery state");
    controller.retryInitialization();
    waitUntilFinished(controller);
    expect(attempts->load() == 2 && observation->calls.load() == 1 && controller.needsAccessKey() &&
        controller.error() == QStringLiteral("none"), "transient storage failure stayed cached after an explicit retry");
}

void corruptAccountIndexResetRefusesReferencedReparseDirectory()
{
#ifdef _WIN32
    QTemporaryDir temporary(canonicalAccountFixtureParent()
        + QStringLiteral("/Devour-index-reset-junction-test-XXXXXX"));
    expect(temporary.isValid(), "cannot create reset reparse refusal fixture");
    const auto fixture = std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    const auto root = fixture / "client";
    const auto target = fixture / "synthetic-retained-store";
    const std::string id(32U, 'a');
    const auto link = root / "accounts" / id;
    std::filesystem::create_directories(link.parent_path());
    std::filesystem::create_directories(target);
    const QByteArray protectedBytes("synthetic protected contents must survive rejected reset");
    QFile record(QString::fromStdWString((target / "old-record.dpapi").wstring()));
    expect(record.open(QIODevice::WriteOnly) && record.write(protectedBytes) == protectedBytes.size(),
        "cannot seed retained reparse target record");
    record.close();
    expect(devour::tests::createWindowsTestDirectoryJunction(fixture, link, target), "cannot create owned scratch junction");
    struct RemoveJunction {
        std::filesystem::path path;
        ~RemoveJunction() { RemoveDirectoryW(path.c_str()); }
    } removeJunction{link};
    const QByteArray indexBytes = QByteArray("{\"active\":\"") + QByteArray::fromStdString(id) +
        QByteArray("\",\"accounts\":[{\"id\":\"") + QByteArray::fromStdString(id) + QByteArray("\"}]}");
    QFile index(QString::fromStdWString((root / "accounts.json").wstring()));
    expect(index.open(QIODevice::WriteOnly) && index.write(indexBytes) == indexBytes.size(), "cannot seed referenced reparse index");
    index.close();
    devour::app::ClientAccounts accounts(root);
    expect(!accounts.indexReadable() && !accounts.canResetLocalIndex() && !accounts.resetLocalIndex(),
        "referenced reparse account was accepted as a corrupt local index to reset");
    expect(record.open(QIODevice::ReadOnly) && record.readAll() == protectedBytes,
        "rejected recovery altered a referenced reparse target's protected records");
    expect(index.open(QIODevice::ReadOnly) && index.readAll() == indexBytes,
        "rejected recovery replaced a reparse index");
    expect(std::ranges::none_of(std::filesystem::directory_iterator(root), [](const auto& item) {
        return item.path().filename().wstring().starts_with(L"accounts-index-backup-");
    }), "referenced reparse refusal wrote an index backup");
#endif
}

void accessKeyFormAcceptsBothEndpointLengthsAndChecksEveryWholeKey()
{
    const QString oneEndpoint = sampleAccessKey();
    expect(oneEndpoint.size() == 49,
        "one-endpoint activation key has the wrong displayed length");
    expect(ApplicationController::isCompleteAccessKey(oneEndpoint) &&
        !ApplicationController::isAccessKeyInputRejected(oneEndpoint),
        "one-endpoint activation key was not usable in the key form");
    QString damaged = oneEndpoint;
    damaged[damaged.size() - 2] = damaged[damaged.size() - 2] == QLatin1Char('Z')
        ? QLatin1Char('Y') : QLatin1Char('Z');
    expect(!ApplicationController::isCompleteAccessKey(damaged) &&
        ApplicationController::isAccessKeyInputRejected(damaged),
        "one-endpoint checksum error waited for the two-endpoint length");
    expect(!ApplicationController::isAccessKeyInputRejected(
        oneEndpoint.left(oneEndpoint.size() - 1)),
        "a partial activation key was rejected while it was still being typed");

    std::array<std::uint8_t, devour::client::AccessKeySecretBytes> secret{};
    constexpr std::array endpoints{
        devour::client::AccessKeyEndpoint{{203, 0, 113, 7}, 8443},
        devour::client::AccessKeyEndpoint{{198, 51, 100, 9}, 443},
    };
    const QString twoEndpoints = QString::fromStdString(
        devour::client::formatAccessKey(secret, endpoints));
    expect(twoEndpoints.size() == 62 &&
        ApplicationController::accessKeyInputLength() == 62,
        "two-endpoint activation form disagreed with the codec's maximum length");
    expect(ApplicationController::isCompleteAccessKey(twoEndpoints) &&
        !ApplicationController::isAccessKeyInputRejected(twoEndpoints),
        "two-endpoint activation key was not usable in the key form");
    expect(ApplicationController::formatAccessKeyInput(
        QStringLiteral("  ") + twoEndpoints.toLower().replace(
            QLatin1Char('-'), QLatin1Char('\n')) + QStringLiteral("\r\n")) ==
        twoEndpoints,
        "pasting a wrapped, full-length activation key lost its contents");
}

void legacyAccessKeyFormExplainsHowToObtainANewKey()
{
    const QString legacyKey = QStringLiteral("208H-44RM-2MB1-E60S-38DH-R78Y-3W69");
    expect(!ApplicationController::isCompleteAccessKey(legacyKey),
        "a legacy key enabled activation without bootstrap addresses");
    expect(ApplicationController::accessKeyInputGuidance(legacyKey) ==
        QStringLiteral("This is an old-format key — get a new key from your VPN provider"),
        "a legacy key did not explain how to obtain a current key");
    expect(ApplicationController::accessKeyInputGuidance(legacyKey.toLower()) ==
        ApplicationController::accessKeyInputGuidance(legacyKey),
        "lower-case legacy input lost the old-key guidance");
    expect(ApplicationController::accessKeyInputGuidance(
        sampleAccessKey().left(34)).isEmpty(),
        "a partial new-format key was misidentified as an old key");
}

std::unique_ptr<ClientLifecycleController> activationController(
    const std::shared_ptr<ActivationObservation>& observation,
    ClientLifecycleSnapshot activationSnapshot)
{
    QThread* const mainThread = QThread::currentThread();
    return std::make_unique<ClientLifecycleController>(
        [observation,
         mainThread,
         activationSnapshot = std::move(activationSnapshot)] {
            return std::make_unique<FakeActivationRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::Unenrolled,
                },
                activationSnapshot);
        });
}

void accessKeyIsOnlyRequestedOnceBootstrapSaysSo()
{
    auto observation = std::make_shared<ActivationObservation>();
    auto controller = activationController(
        observation,
        ClientLifecycleSnapshot{
            .state = EnrollmentState::EnrolledOnline,
            .profileReady = true,
        });

    // Before bootstrap the device state is unknown. Asking for a key here
    // would spend a device slot on a subscription that may already have one.
    expect(
        !controller->needsAccessKey(),
        "a key was requested before bootstrap reported the device state");

    controller->start();
    waitUntilFinished(*controller);
    expect(
        controller->needsAccessKey(),
        "an unenrolled device did not ask for a key");

    controller->activate(sampleAccessKey());
    waitUntilFinished(*controller);
    expect(
        observation->activateCalls.load() == 1,
        "activation did not reach the runtime");
    expect(
        observation->ranOutsideMainThread.load(),
        "activation blocked the main thread");
    expect(
        controller->state() == QStringLiteral("enrolled_online"),
        "a successful activation did not publish the enrolled state");
    expect(
        !controller->needsAccessKey(),
        "an enrolled device still asks for a key");
}

void authenticatedLegacyIdentityOffersExplicitReactivation()
{
    auto observation = std::make_shared<ActivationObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller([observation, mainThread] {
        return std::make_unique<FakeActivationRuntime>(
            observation,
            mainThread,
            ClientLifecycleSnapshot{
                .state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::IdentityFailure,
                .identityReactivationRequired = true,
            },
            ClientLifecycleSnapshot{
                .state = EnrollmentState::EnrolledOnline,
                .profileReady = true,
            });
    });

    expect(!controller.needsAccessKey(),
        "legacy identity reactivation was offered before bootstrap");
    controller.start();
    waitUntilFinished(controller);
    expect(controller.state() == QStringLiteral("activation_required") &&
            controller.needsAccessKey() && !controller.profileReady() &&
            !controller.recoverable() && controller.canDeactivate(),
        "authenticated stale identity did not offer explicit activation");
    expect(observation->activateCalls.load() == 0,
        "legacy credentials triggered activation without the owner");

    controller.activate(QStringLiteral("incomplete"));
    expect(!controller.busy() && observation->activateCalls.load() == 0 &&
            controller.needsAccessKey(),
        "an invalid reactivation key reached the runtime or removed retry");

    controller.activate(sampleAccessKey());
    waitUntilFinished(controller);
    expect(observation->activateCalls.load() == 1 &&
            observation->ranOutsideMainThread.load() &&
            controller.state() == QStringLiteral("enrolled_online") &&
            controller.profileReady() && !controller.needsAccessKey(),
        "explicit legacy identity reactivation did not finish exactly once");
    controller.activate(sampleAccessKey());
    expect(!controller.busy() && observation->activateCalls.load() == 1,
        "a completed legacy identity reactivation enrolled twice");
}

void authenticatedDeviceCanExplicitlyRestoreApiDiscovery()
{
    const std::string deviceId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const auto discovery = [&deviceId] {
        return ClientLifecycleSnapshot{
            .state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::SessionUnavailable,
            .credentialIdentityEvaluated = true,
            .enrolledDeviceId = deviceId,
            .apiDiscoveryRequired = true,
        };
    };
    for (const bool transportFails : {false, true}) {
        auto observation = std::make_shared<ActivationObservation>();
        QThread* const mainThread = QThread::currentThread();
        auto result = transportFails ? discovery() : ClientLifecycleSnapshot{
            .state = EnrollmentState::EnrolledOnline,
            .profileReady = true,
            .credentialIdentityEvaluated = true,
            .enrolledDeviceId = deviceId,
        };
        if (transportFails) {
            result.apiError = devour::client::ClientApiError::TransportFailure;
        }
        ClientLifecycleController controller([observation, mainThread,
            initial = discovery(), result = std::move(result)] {
            return std::make_unique<FakeActivationRuntime>(
                observation, mainThread, initial, result);
        });
        controller.start();
        waitUntilFinished(controller);
        expect(controller.state() == QStringLiteral("discovery_required") &&
            controller.needsAccessKey() && !controller.recoverable() &&
            !controller.profileReady() && controller.subscriptionAudience() == deviceId &&
            observation->activateCalls.load() == 0,
            "an existing authenticated device did not offer explicit address discovery");
        controller.activate(sampleAccessKey());
        waitUntilFinished(controller);
        expect(observation->activateCalls.load() == 1 &&
            observation->ranOutsideMainThread.load() &&
            controller.subscriptionAudience() == deviceId,
            "address discovery was automatic or discarded the existing device identity");
        expect(transportFails
            ? controller.state() == QStringLiteral("discovery_required") &&
                controller.needsAccessKey() && !controller.profileReady() &&
                controller.error() == QStringLiteral("transport_failure")
            : controller.state() == QStringLiteral("enrolled_online") &&
                !controller.needsAccessKey() && controller.profileReady(),
            "explicit address discovery lost retry or failed to publish the refreshed device");
    }

    auto unproven = discovery();
    unproven.credentialIdentityEvaluated = false;
    ClientLifecycleController controller([unproven] {
        return std::make_unique<FakeActivationRuntime>(
            std::make_shared<ActivationObservation>(), QThread::currentThread(),
            unproven, ClientLifecycleSnapshot{});
    });
    controller.start();
    waitUntilFinished(controller);
    expect(controller.state() == QStringLiteral("recovery_required") &&
        controller.error() == QStringLiteral("invalid_snapshot") &&
        !controller.needsAccessKey(),
        "an unproven device identity offered address-only recovery");
}

void unprovenIdentityFailureCannotReactivate()
{
    auto observation = std::make_shared<ActivationObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller([observation, mainThread] {
        return std::make_unique<FakeActivationRuntime>(
            observation,
            mainThread,
            ClientLifecycleSnapshot{
                .state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::IdentityFailure,
            },
            ClientLifecycleSnapshot{
                .state = EnrollmentState::EnrolledOnline,
                .profileReady = true,
            });
    });
    controller.start();
    waitUntilFinished(controller);
    expect(controller.state() == QStringLiteral("recovery_required") &&
            controller.error() == QStringLiteral("identity_failure") &&
            !controller.needsAccessKey() && !controller.profileReady(),
        "an unproven identity failure offered replacement activation");
    controller.activate(sampleAccessKey());
    expect(!controller.busy() && observation->activateCalls.load() == 0,
        "an unproven identity failure accepted activation");
}

void boundLegacyReactivationKeyLeavesExplicitRetryAvailable()
{
    auto observation = std::make_shared<ActivationObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller([observation, mainThread] {
        return std::make_unique<FakeActivationRuntime>(
            observation,
            mainThread,
            ClientLifecycleSnapshot{
                .state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::IdentityFailure,
                .identityReactivationRequired = true,
            },
            ClientLifecycleSnapshot{
                .state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::AccessKeyBound,
                .identityReactivationRequired = true,
            });
    });
    controller.start();
    waitUntilFinished(controller);
    expect(observation->activateCalls.load() == 0,
        "legacy identity reactivation ran without explicit submission");

    for (int attempt = 1; attempt <= 2; ++attempt) {
        controller.activate(sampleAccessKey());
        waitUntilFinished(controller);
        expect(observation->activateCalls.load() == attempt &&
                controller.state() == QStringLiteral("activation_required") &&
                controller.needsAccessKey() && !controller.profileReady() &&
                controller.error() == QStringLiteral("access_key_bound") &&
                !controller.recoverable(),
            "a key bound to the old identity blocked explicit retry or retried itself");
    }
}

void invalidChallengeLeavesLegacyReactivationRetryAvailable()
{
    auto observation = std::make_shared<ActivationObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller([observation, mainThread] {
        return std::make_unique<FakeActivationRuntime>(
            observation,
            mainThread,
            ClientLifecycleSnapshot{
                .state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::IdentityFailure,
                .identityReactivationRequired = true,
            },
            ClientLifecycleSnapshot{
                .state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::InvalidApiResponse,
                .apiError = devour::client::ClientApiError::InvalidResponse,
                .identityReactivationRequired = true,
            });
    });
    controller.start();
    waitUntilFinished(controller);
    expect(observation->activateCalls.load() == 0,
        "legacy identity reactivation ran before the owner submitted a key");

    for (int attempt = 1; attempt <= 2; ++attempt) {
        controller.activate(sampleAccessKey());
        waitUntilFinished(controller);
        expect(observation->activateCalls.load() == attempt &&
                controller.state() == QStringLiteral("activation_required") &&
                controller.needsAccessKey() && !controller.profileReady() &&
                controller.error() == QStringLiteral("invalid_api_response") &&
                !controller.recoverable(),
            "an invalid challenge blocked legacy identity retry or retried itself");
    }
}

void contradictoryIdentityReactivationSnapshotsFailClosed()
{
    const ClientLifecycleSnapshot valid{
        .state = EnrollmentState::RecoveryRequired,
        .error = EnrollmentLifecycleError::IdentityFailure,
        .identityReactivationRequired = true,
    };
    for (int variant = 0; variant < 6; ++variant) {
        auto snapshot = valid;
        switch (variant) {
        case 0: snapshot.profileReady = true; break;
        case 1: snapshot.initializationFailure = true; break;
        case 2: snapshot.pendingEnrollment = true; break;
        case 3: snapshot.state = EnrollmentState::EnrolledOffline; break;
        case 4: snapshot.error = EnrollmentLifecycleError::None; break;
        default:
            snapshot.apiError = devour::client::ClientApiError::Unauthorized;
            break;
        }
        auto observation = std::make_shared<ActivationObservation>();
        QThread* const mainThread = QThread::currentThread();
        ClientLifecycleController controller([observation, mainThread, snapshot] {
            return std::make_unique<FakeActivationRuntime>(
                observation,
                mainThread,
                snapshot,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOnline,
                    .profileReady = true,
                });
        });
        controller.start();
        waitUntilFinished(controller);
        expect(controller.state() == QStringLiteral("recovery_required") &&
                controller.error() == (snapshot.initializationFailure
                    ? QStringLiteral("initialization_failure")
                    : QStringLiteral("invalid_snapshot")) &&
                !controller.needsAccessKey() && !controller.profileReady(),
            "a contradictory reactivation snapshot escaped recovery");
        controller.activate(sampleAccessKey());
        expect(!controller.busy() && observation->activateCalls.load() == 0,
            "a contradictory reactivation snapshot accepted activation");
    }
}

void malformedAccessKeyNeverLeavesTheDevice()
{
    auto observation = std::make_shared<ActivationObservation>();
    auto controller = activationController(
        observation,
        ClientLifecycleSnapshot{
            .state = EnrollmentState::EnrolledOnline,
            .profileReady = true,
        });
    controller->start();
    waitUntilFinished(*controller);

    QString damaged = sampleAccessKey();
    // One wrong character, which is what a misread key looks like. The
    // checksum exists so this costs nothing on the network.
    damaged[0] = damaged[0] == QLatin1Char('Z')
        ? QLatin1Char('Y')
        : QLatin1Char('Z');

    for (const QString& rejected :
         {QString(), QStringLiteral("ABCD"), damaged,
          QStringLiteral("inv_synthetic_friend"),
          QStringLiteral("https://t.me/fixture_bot?start=inv_synthetic"),
          QStringLiteral("devour://invite/synthetic"),
          QStringLiteral("208H44RM2MB1E60S38DHR78Y3W69ABCDEFGHIJKL")}) {
        controller->activate(rejected);
        expect(
            !controller->busy(),
            "a malformed key started a network operation");
        expect(
            observation->activateCalls.load() == 0,
            "a malformed key was sent to the runtime");
        expect(
            controller->error() == QStringLiteral("invalid_access_key"),
            "a malformed key was not reported as such");
        expect(
            controller->needsAccessKey(),
            "a malformed key left the device unable to retry");
    }
}

void failedActivationLeavesTheDeviceRetryable()
{
    auto observation = std::make_shared<ActivationObservation>();
    auto controller = activationController(
        observation,
        ClientLifecycleSnapshot{
            .state = EnrollmentState::Unenrolled,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::Unauthorized,
        });
    controller->start();
    waitUntilFinished(*controller);

    controller->activate(sampleAccessKey());
    waitUntilFinished(*controller);

    expect(
        observation->activateCalls.load() == 1,
        "a well-formed key did not reach the runtime");
    expect(
        controller->error() == QStringLiteral("unauthorized"),
        "a rejected key did not publish the typed failure");
    expect(
        !controller->profileReady(),
        "a rejected key produced a ready profile");
    expect(
        controller->needsAccessKey(),
        "a rejected key left no way to try again");

    // The whole key text must reach the runtime unaltered - the runtime is
    // what derives the signing key, and a single dropped character would fail
    // the checksum there instead of here.
    const std::lock_guard<std::mutex> lock(observation->mutex);
    expect(
        observation->lastKey == sampleAccessKey().toStdString(),
        "the runtime received a different key than the user typed");
}

void failedPreChallengeTransportAndCancellationDoNotRejectTheKey()
{
    for (const auto apiError : {devour::client::ClientApiError::TransportFailure,
            devour::client::ClientApiError::Cancelled}) {
        auto observation = std::make_shared<ActivationObservation>();
        auto controller = activationController(observation, ClientLifecycleSnapshot{
            .state = EnrollmentState::Unenrolled,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = apiError,
            .pendingEnrollment = false});
        QString explicitResult;
        QObject::connect(controller.get(), &ClientLifecycleController::activationFinished,
            [&](const QString& code) { explicitResult = code; });
        controller->start();
        waitUntilFinished(*controller);
        controller->activate(sampleAccessKey());
        waitUntilFinished(*controller);
        const auto expected = apiError == devour::client::ClientApiError::TransportFailure
            ? QStringLiteral("transport_failure") : QStringLiteral("cancelled");
        expect(controller->state() == QStringLiteral("unenrolled") && controller->needsAccessKey() &&
            !controller->recoverable() && !controller->profileReady() && controller->error() == expected &&
            explicitResult == expected && observation->activateCalls == 1,
            "pre-challenge transport/cancellation falsely rejected the key or blocked editing");
    }
}

void keyFormDoesNotFetchAnyBackgroundResource()
{
    const std::vector<ClientLifecycleSnapshot> initialStates{
        {.state = EnrollmentState::Unenrolled},
        {.state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::IdentityFailure,
            .identityReactivationRequired = true},
        {.state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::SessionUnavailable,
            .credentialIdentityEvaluated = true,
            .enrolledDeviceId = "22222222-2222-4222-8222-222222222222",
            .apiDiscoveryRequired = true},
    };
    for (const auto& initial : initialStates) {
        const auto calls = std::make_shared<StartupFetchObservation>();
        ClientLifecycleController controller([calls, initial] {
            return std::make_unique<StartupFetchRuntime>(calls, initial);
        });
        int activationResults = 0;
        QObject::connect(&controller, &ClientLifecycleController::activationFinished,
            &controller, [&](const QString&) { ++activationResults; });
        controller.start();
        waitUntilFinished(controller);
        controller.refreshMetadata();
        controller.refreshPolicy();
        controller.refreshSignedSubscription();
        controller.refreshCatalogAfterNetworkEvent();
        controller.setMetadataLocale(QStringLiteral("en"));
        // Flush queued worker/UI work: capability flags alone must not cause
        // even one HTTP operation while the app is asking for a key.
        QEventLoop flush;
        QTimer::singleShot(30, &flush, &QEventLoop::quit);
        flush.exec(QEventLoop::ExcludeUserInputEvents);
        expect(controller.needsAccessKey() && !controller.metadataEnabled() &&
            !controller.metadataBusy() && !controller.catalogBusy() &&
            !controller.policyBusy() && !controller.signedSubscriptionBusy() &&
            calls->catalog == 0 && calls->metadata == 0 && calls->policy == 0 &&
            calls->exits == 0 && calls->subscription == 0 && activationResults == 0,
            "a pre-activation key form fetched background resources or published an action failure");
    }
}

void preChallengeServerFailureRetriesWithinOneLeaseAndEditingCancelsIt()
{
    for (const bool edit : {false, true}) {
        const auto observation = std::make_shared<ActivationObservation>();
        auto controller = activationController(observation, ClientLifecycleSnapshot{
            .state = EnrollmentState::Unenrolled,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::ServerUnavailable});
        controller->setEnrollmentSchedule(std::chrono::milliseconds(160),
            std::chrono::milliseconds(20), std::chrono::milliseconds(40));
        controller->start(); waitUntilFinished(*controller);
        controller->activate(sampleAccessKey()); waitUntilFinished(*controller);
        expect(controller->needsAccessKey() && !controller->recoverable() &&
            controller->error() == QStringLiteral("server_unavailable"),
            "pre-challenge 503 hid the editable key or reported a network/key error");
        if (edit) {
            controller->beginNewAccessKey(); waitUntilFinished(*controller);
        } else {
            waitUntilCondition([&] { return observation->activateCalls.load() >= 2; },
                "pre-challenge 503 did not retry without a pending enrollment");
        }
        QEventLoop expiry; QTimer::singleShot(220, &expiry, &QEventLoop::quit); expiry.exec();
        const int expiredCalls = observation->activateCalls.load();
        QEventLoop quiet; QTimer::singleShot(80, &quiet, &QEventLoop::quit); quiet.exec();
        expect(observation->activateCalls.load() == expiredCalls && !controller->busy() && controller->needsAccessKey() &&
            (edit ? expiredCalls == 1 : expiredCalls >= 2),
            "challenge retry outlived its original lease or survived entering another key");
    }
}

void activationReenablesBackgroundResourcesAfterSuccess()
{
    const auto calls = std::make_shared<StartupFetchObservation>();
    ClientLifecycleController controller([calls] {
        return std::make_unique<StartupFetchRuntime>(calls,
            ClientLifecycleSnapshot{.state = EnrollmentState::Unenrolled});
    });
    QStringList activationResults;
    QObject::connect(&controller, &ClientLifecycleController::activationFinished,
        &controller, [&](const QString& code) { activationResults.push_back(code); });
    controller.start();
    waitUntilFinished(controller);
    controller.activate(sampleAccessKey());
    waitUntilCondition([&] {
        return controller.profileReady() && calls->catalog > 0 && calls->policy > 0;
    }, "successful activation did not re-enable enrolled background work");
    expect(controller.metadataEnabled() && activationResults == QStringList{QString{}},
        "successful activation published an error or left service metadata disabled");
}

void mainActionErrorIgnoresStartupAndIsShownOncePerAction()
{
    const auto observation = std::make_shared<ActivationObservation>();
    auto* const ui = QThread::currentThread();
    ApplicationController controller([observation, ui] {
        return std::make_unique<FakeActivationRuntime>(observation, ui,
            ClientLifecycleSnapshot{.state = EnrollmentState::RecoveryRequired,
                .error = EnrollmentLifecycleError::IdentityFailure,
                .identityReactivationRequired = true},
            ClientLifecycleSnapshot{.state = EnrollmentState::Unenrolled,
                .error = EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::Unauthorized});
    });
    int errorChanges = 0;
    QObject::connect(&controller, &ApplicationController::homeActionErrorChanged,
        &controller, [&] { ++errorChanges; });
    controller.startClientLifecycle();
    waitUntilCondition([&] { return controller.clientNeedsAccessKey(); },
        "main-screen error fixture did not reach activation");
    expect(controller.homeActionError().isEmpty() && errorChanges == 0 &&
        controller.clientLifecycleError() == QStringLiteral("identity_failure"),
        "startup diagnostics became a main-screen action error");
    controller.activateWithAccessKey(sampleAccessKey());
    waitUntilCondition([&] { return !controller.clientLifecycleBusy() &&
        observation->activateCalls == 1 && !controller.homeActionError().isEmpty(); },
        "failed explicit activation did not publish its one-line result");
    expect(errorChanges == 1,
        "one failed activation produced duplicate main-screen errors");
    expect(controller.homeActionError() == QStringLiteral(
        "The key was not accepted: it may be revoked, replaced or mistyped. Get the current key from your VPN provider."),
        "failed activation did not preserve the truthful key-rejection message");
    controller.clearHomeActionError();
    controller.startClientLifecycle();
    waitUntilCondition([&] { return !controller.clientLifecycleBusy(); },
        "second startup did not finish");
    expect(controller.homeActionError().isEmpty() && errorChanges == 2,
        "startup/background work resurrected a dismissed action error");
    controller.activateWithAccessKey(QStringLiteral("incomplete"));
    expect(controller.homeActionError() == QStringLiteral("That key is incomplete or mistyped.") &&
        errorChanges == 3 && observation->activateCalls == 1,
        "local validation did not produce exactly one user-action error");
}

void connectPreparationReportsOnlyExplicitUserFailure()
{
    ApplicationController controller;
    int errorChanges = 0;
    QObject::connect(&controller, &ApplicationController::homeActionErrorChanged,
        &controller, [&] { ++errorChanges; });
    expect(!controller.setManagedProtocolPin(QStringLiteral("unknown_fixture_protocol")) &&
        !controller.routePreferenceError().isEmpty() && controller.homeActionError().isEmpty() &&
        errorChanges == 0,
        "a route preference refusal displayed an unsolicited main-screen error");
    controller.reportConnectPreparationFailure();
    controller.reportConnectPreparationFailure();
    expect(controller.homeActionError() == QStringLiteral("Could not connect. Try again.") &&
        errorChanges == 1,
        "an explicit Connect preparation failure was silent or duplicated");
    controller.clearHomeActionError();
    (void)controller.setManagedProtocolPin(QStringLiteral("another_unknown_fixture_protocol"));
    expect(controller.homeActionError().isEmpty() && errorChanges == 2,
        "a background preference check repeated a dismissed Connect error");
}

void activationIsRefusedOnceTheDeviceHoldsCredentials()
{
    auto observation = std::make_shared<ActivationObservation>();
    auto controller = activationController(
        observation,
        ClientLifecycleSnapshot{
            .state = EnrollmentState::EnrolledOnline,
            .profileReady = true,
        });
    controller->start();
    waitUntilFinished(*controller);
    controller->activate(sampleAccessKey());
    waitUntilFinished(*controller);
    expect(
        observation->activateCalls.load() == 1,
        "the first activation did not run");

    // Enrolling again would consume a second device slot on the same
    // subscription without the user asking for one.
    controller->activate(sampleAccessKey());
    expect(
        !controller->busy() && observation->activateCalls.load() == 1,
        "an enrolled device enrolled itself a second time");
}

void inconsistentCatalogSnapshotDoesNotCorruptProfileState()
{
    auto observation = std::make_shared<RuntimeObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .catalogSource =
                        devour::client::CatalogSource::Network,
                    .catalogProtocols = {"WireGuard"},
                    .profileReady = true,
                    .catalogEvaluated = true,
                    .catalogReady = true,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.profileReady() &&
            controller.state() ==
                QStringLiteral("enrolled_offline"),
        "invalid optional catalog corrupted trusted profile state");
    expect(
        !controller.catalogReady() &&
            controller.catalogError() ==
                QStringLiteral("invalid_snapshot") &&
            controller.catalogSource() == QStringLiteral("none") &&
            controller.catalogProtocols().isEmpty(),
        "inconsistent catalog snapshot was published");
}

void catalogFailureDoesNotBlockTrustedOfflineProfile()
{
    auto observation = std::make_shared<RuntimeObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .catalogError =
                        devour::client::CatalogLifecycleError::
                            ApiFailure,
                    .catalogApiError =
                        devour::client::ClientApiError::
                            TransportFailure,
                    .profileReady = true,
                    .catalogEvaluated = true,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.profileReady() &&
            controller.state() ==
                QStringLiteral("enrolled_offline") &&
            controller.error() == QStringLiteral("none"),
        "catalog transport failure blocked trusted offline profile");
    expect(
        !controller.catalogReady() &&
            controller.catalogError() ==
                QStringLiteral("api_failure") &&
            controller.catalogSource() == QStringLiteral("none") &&
            controller.catalogProtocols().isEmpty(),
        "catalog transport failure status was not isolated");
}

void activationFailurePublishesOnlyTypedCode()
{
    auto observation = std::make_shared<RuntimeObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOffline,
                    .activationError =
                        devour::client::
                            ProfileActivationError::
                                AgentUnavailable,
                    .agentError =
                        devour::agent::LocalAgentError::
                            Unavailable,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.state() ==
            QStringLiteral("recovery_required"),
        "activation failure did not enter recovery");
    expect(
        controller.error() ==
            QStringLiteral("agent_unavailable"),
        "activation failure did not publish its fixed code");
    expect(
        !controller.profileReady(),
        "failed activation was reported ready");
}

// Recovery is offered on evidence, not on the state name alone.
//
// Reaching recovery says nothing about what caused it, and most causes leave
// nothing a user can act on. Only an enrolment still on file does - so that is
// what the offer is made on, and the two are checked apart here because
// offering a recovery that will be refused is the same dead end from the user's
// side as offering nothing at all.
struct PendingRetryObservation {
    std::atomic<int> bootstrap{0}, observe{0}, recover{0}, replacement{0}, abandon{0}, activation{0}, active{0}, maxActive{0};
    std::atomic<bool> hold{false}, entered{false}, finished{false}, lateOldWrite{false};
    std::mutex mutex;
    std::vector<std::chrono::steady_clock::time_point> starts;
    std::string lastKey;
    int failures{2};
    bool activateSucceeds{false};
    bool reportHiddenPending{false};
    devour::client::ClientApiError initialApiError{devour::client::ClientApiError::None};
    std::optional<std::chrono::milliseconds> initialRetryAfter;
    std::atomic<bool> providerRecovered{true};
};

class PendingRetryRuntime final : public IClientLifecycleRuntime {
public:
    explicit PendingRetryRuntime(std::shared_ptr<PendingRetryObservation> observation) : value_(std::move(observation)) {}
    static ClientLifecycleSnapshot pending()
    { return {.state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::ApiFailure,
        .apiError = devour::client::ClientApiError::ProvisioningFailed, .pendingEnrollment = true}; }
    ClientLifecycleSnapshot bootstrap() override
    {
        ++value_->bootstrap;
        if (value_->initialRetryAfter || value_->initialApiError != devour::client::ClientApiError::None) {
            auto result = pending();
            if (value_->initialApiError != devour::client::ClientApiError::None)
                result.apiError = value_->initialApiError;
            result.retryAfter = value_->initialRetryAfter;
            return result;
        }
        return value_->reportHiddenPending ? ClientLifecycleSnapshot{
            .state = EnrollmentState::RecoveryRequired, .error = EnrollmentLifecycleError::IdentityFailure,
            .pendingEnrollment = true} : pending();
    }
    ClientLifecycleSnapshot observe() override { ++value_->observe; return pending(); }
    ClientLifecycleSnapshot abandonPendingEnrollment() override
    { ++value_->abandon; hasPending_ = false; return {.state = EnrollmentState::Unenrolled}; }
    void setEnrollmentRequestControl(const devour::client::ClientApiRequestControl& control) override { control_ = control; }
    ClientLifecycleSnapshot recover() override
    {
        const int call = ++value_->recover;
        const auto concurrent = ++value_->active;
        value_->maxActive.store((std::max)(value_->maxActive.load(), concurrent));
        { std::lock_guard lock(value_->mutex); value_->starts.push_back(std::chrono::steady_clock::now()); }
        value_->entered = true;
        while (value_->hold && !control_.stopToken.stop_requested()) QThread::msleep(1);
        if (value_->activation > 0) value_->lateOldWrite = true;
        --value_->active;
        value_->finished = true;
        if (control_.stopToken.stop_requested() || call <= value_->failures || !value_->providerRecovered) {
            auto result = pending();
            if (!value_->providerRecovered && value_->initialApiError != devour::client::ClientApiError::None)
                result.apiError = value_->initialApiError;
            return result;
        }
        return {.state = EnrollmentState::EnrolledOnline, .profileReady = true};
    }
    ClientLifecycleSnapshot activateReplacement(const std::string& key) override
    {
        ++value_->replacement;
        // Key-aware runtime preserves pending and decides whether it can resume.
        return activate(key);
    }
    ClientLifecycleSnapshot activate(const std::string& key) override
    {
        ++value_->activation;
        { std::lock_guard lock(value_->mutex); value_->lastKey = key; }
        if (value_->activateSucceeds) return {.state = EnrollmentState::EnrolledOnline, .profileReady = true};
        hasPending_ = true;
        return pending();
    }
private:
    std::shared_ptr<PendingRetryObservation> value_;
    devour::client::ClientApiRequestControl control_;
    bool hasPending_{true};
};

void deferredProvisioningReasonsRecoverWithoutRestart()
{
    using Api=devour::client::ClientApiError;
    using namespace std::chrono_literals;
    for (const auto reason : {Api::SubscriptionInactive, Api::PlanQuotaExhausted, Api::NoRoutes}) {
        const auto pending = std::make_shared<PendingRetryObservation>();
        pending->initialApiError = reason;
        pending->failures = 0;
        pending->providerRecovered = false;
        ClientLifecycleController controller([pending] { return std::make_unique<PendingRetryRuntime>(pending); });
        controller.setEnrollmentSchedule(300ms, 20ms, 20ms);
        controller.start(); waitUntilFinished(controller);
        expect(controller.error() == QString::fromLatin1(devour::client::clientApiErrorCode(reason).data()),
            "permanent provisioning cause was not shown precisely");
        const auto pendingUntil=std::chrono::steady_clock::now()+100ms;
        waitUntilCondition([&] { return std::chrono::steady_clock::now()>=pendingUntil; }, "pending observation did not finish");
        expect(pending->recover == 0 && !controller.busy(), "provider refusal started a fast activation loop");
        const auto* retry = controller.findChild<QTimer*>(QStringLiteral("enrollmentRetryTimer"));
        expect(retry, "pending enrollment retry timer is not a named child of its controller");
        expect(retry->isActive() && retry->interval() == 15 * 60 * 1000,
            "provider refusal has no bounded slow revalidation timer");
        // Server/provider availability changes independently of retry count.
        // The public network event is what must make the controller recheck it.
        pending->providerRecovered = true;
        controller.refreshCatalogAfterNetworkEvent();
        waitUntilCondition([&] { return controller.profileReady(); }, "network event did not resume pending activation");
        expect(pending->recover == 1 && pending->maxActive == 1,
            "network recovery relied on a success-after-N-calls fake or duplicated enrollment recovery");

        const auto observation=std::make_shared<ProfileRefreshObservation>();
        auto* const ui=QThread::currentThread();
        const auto initial=refreshableProfile(42U,std::chrono::system_clock::now()-1h);
        ClientLifecycleController refreshed([observation,ui,initial,reason] {
            return std::make_unique<ScheduledProfileRuntime>(observation,ui,initial,
                std::vector<ClientLifecycleSnapshot>{{.state=EnrollmentState::RecoveryRequired,
                    .error=EnrollmentLifecycleError::ApiFailure,.apiError=reason},
                    refreshableProfile(43U,std::chrono::system_clock::now()+1h)});
        },profileTestSchedule());
        refreshed.start();waitUntilFinished(refreshed);
        waitUntilCondition([&] { return observation->profileCalls==1 && refreshed.error()!=QStringLiteral("none"); },
            "profile refusal never arrived");
        const auto* profileRetry = refreshed.findChild<QTimer*>(QStringLiteral("profileRetryTimer"));
        expect(profileRetry, "profile retry timer is not a named child of its controller");
        expect(profileRetry->isActive() && profileRetry->interval() == 15 * 60 * 1000,
            "profile refusal has no slow revalidation timer");
        {
            const std::scoped_lock lock(observation->mutex);
            observation->subscriptionReply = devour::client::SubscriptionStatus{.available=true,
                .expiresAtUnixSeconds=std::chrono::duration_cast<std::chrono::seconds>(
                    (std::chrono::system_clock::now()+1h).time_since_epoch()).count()};
        }
        // The actual regular catalog worker delivers the fresh subscription;
        // do not bypass its public event path by calling a private UI method.
        waitUntilCondition([&] { return observation->profileCalls==2 && refreshed.error()==QStringLiteral("none"); },
            "active subscription did not request a new profile without restart");
        const auto until=std::chrono::steady_clock::now()+250ms;
        waitUntilCondition([&] { return std::chrono::steady_clock::now()>=until; }, "profile observation did not finish");
        expect(observation->profileCalls==2 && refreshed.profileReady() && refreshed.connectionProfile() &&
            refreshed.connectionProfile()->manifestVersion == 43U,
            "subscription recovery discarded the profile or started a retry storm");
    }
}

void russianServiceAndProtectionMessagesUseActualContext()
{
    QTranslator translator;
    expect(translator.load(QString::fromUtf8(DEVOUR_TEST_TRANSLATION_PATH)), "Russian translation did not compile/load");
    ApplicationController controller;
    const auto* context = controller.metaObject()->className();
    const auto service=translator.translate(context,
        "The VPN service is starting or restarting. Reconnecting automatically.");
    const auto warning=translator.translate(context,
        "The VPN service is restoring the connection. It will try again automatically.");
    expect(!service.isEmpty() && service.contains(QString::fromUtf8("Служба")) && !warning.isEmpty(),
        "service/protection translation is still in a different Qt context");
    for (const auto* source : {
        "Could not confirm VPN cleanup. Automatic retries have stopped. Try Connect again or press Disconnect to retry.",
        "Could not update the exceptions. Connect again.",
        "Could not verify access to the local network. Refresh the connection and try again.",
        "The app and VPN service do not match. Run the installer to repair the app.",
        "Cannot reach the VPN service. Retrying shortly.",
        "Antivirus software or a proxy is intercepting the secure connection. Add Devour to its exceptions."}) {
        const auto translated = translator.translate(context, source);
        expect(!translated.isEmpty() && translated != QString::fromLatin1(source),
            "new plain-language error is missing from the real controller metaobject context");
    }
    const auto unusable = translator.translate("Diagnostics",
        "The saved activation no longer matches this device. Enter your access key again.");
    const auto identity = translator.translate("Diagnostics",
        "The app could not prepare activation data. Enter your access key again.");
    expect(unusable.contains(QString::fromUtf8("Введите ключ доступа")) &&
        !identity.isEmpty() && !identity.contains(QString::fromUtf8("служба"), Qt::CaseInsensitive),
        "local identity error lacks an actionable translation or falsely blames the service");
}

void pendingEnrollmentPreservesServerDelayDespiteAnEarlyRetryTimer()
{
    using namespace std::chrono_literals;
    const auto observation = std::make_shared<PendingRetryObservation>();
    observation->initialRetryAfter = 60s;
    ClientLifecycleController controller([observation] { return std::make_unique<PendingRetryRuntime>(observation); });
    controller.setEnrollmentSchedule(300ms, 20ms, 20ms);
    const auto started = std::chrono::steady_clock::now();
    controller.start();
    waitUntilFinished(controller);
    expect(controller.recoverable() && controller.error() == QStringLiteral("provisioning_failed") &&
        observation->recover == 0,
        "pending bootstrap lost its retryable service cause or recovered before scheduling the server delay");
    auto* retry = controller.findChild<QTimer*>(QStringLiteral("enrollmentRetryTimer"));
    expect(retry, "pending enrollment retry timer is not a named child of its controller");
    expect(retry->isActive(), "retryable pending enrollment did not arm its server-delay timer");
    const auto scheduled = std::chrono::milliseconds(retry->interval());
    const auto elapsed = std::chrono::ceil<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
    expect(scheduled >= 59s && scheduled + elapsed >= 60s,
        "60-second server delay was clamped to the configured 20-millisecond retry backoff");

    // Exercise the actual timeout connection early, as if a coarse timer or
    // queued wake arrived before its monotonic not-before timestamp.
    retry->start(20);
    const auto until = std::chrono::steady_clock::now() + 100ms;
    waitUntilCondition([&] { return std::chrono::steady_clock::now() >= until; },
        "early enrollment timer observation did not finish");
    const auto remaining = std::chrono::milliseconds(retry->interval());
    const auto totalElapsed = std::chrono::ceil<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);
    expect(observation->bootstrap == 1 && observation->recover == 0 && !controller.busy() &&
        retry->isActive() && remaining >= 59s && remaining + totalElapsed >= 60s,
        "early timer wake bypassed server Retry-After or failed to restore the remaining monotonic delay");
}

void pendingEnrollmentRetriesBackOffWithoutSpinnerOrDuplicateCompletion()
{
    auto observation = std::make_shared<PendingRetryObservation>();
    ClientLifecycleController controller([observation] { return std::make_unique<PendingRetryRuntime>(observation); });
    controller.setEnrollmentSchedule(std::chrono::milliseconds(500), std::chrono::milliseconds(30), std::chrono::milliseconds(120));
    controller.start();
    waitUntilFinished(controller);
    expect(controller.error() == QStringLiteral("provisioning_failed"), "provider 503 was not shown as the actual server failure");
    bool backgroundSpinner = false;
    int explicitResults = 0;
    QObject::connect(&controller, &ClientLifecycleController::changed, [&] { backgroundSpinner |= controller.busy(); });
    QObject::connect(&controller, &ClientLifecycleController::activationFinished, [&] { ++explicitResults; });
    waitUntilCondition([&] { return controller.profileReady(); }, "pending activation did not complete after provider recovered");
    const std::lock_guard lock(observation->mutex);
    const auto retryGap = [&](const std::size_t index) -> std::int64_t {
        return observation->starts.size() > index
            ? std::chrono::duration_cast<std::chrono::microseconds>(
                observation->starts[index] - observation->starts[index - 1]).count()
            : -1;
    };
    expect(observation->recover == 3 && observation->maxActive == 1 && !backgroundSpinner && explicitResults == 0 &&
        observation->starts[1] - observation->starts[0] >= std::chrono::milliseconds(60) &&
        observation->starts[2] - observation->starts[1] >= std::chrono::milliseconds(120),
        "pending retries overlapped, restarted backoff, or held the visible spinner: calls=" +
        std::to_string(observation->recover.load()) + ", max_active=" +
        std::to_string(observation->maxActive.load()) + ", spinner=" +
        std::to_string(backgroundSpinner) + ", explicit_results=" + std::to_string(explicitResults) +
        ", gaps_us=" + std::to_string(retryGap(1)) + "," + std::to_string(retryGap(2)));
}

void pendingObservationDoesNotReplayAndMemoryPressureKeepsEssentialRecovery()
{
    auto observation = std::make_shared<PendingRetryObservation>();
    ClientLifecycleController controller([observation] { return std::make_unique<PendingRetryRuntime>(observation); });
    controller.setEnrollmentSchedule(std::chrono::milliseconds(100), std::chrono::milliseconds(20), std::chrono::milliseconds(40));
    controller.start(true);
    waitUntilFinished(controller);
    QEventLoop loop; QTimer::singleShot(80, &loop, &QEventLoop::quit); loop.exec();
    expect(observation->observe == 1 && observation->bootstrap == 0 && observation->recover == 0 && controller.recoverable(),
        "read-only status replayed pending enrollment or armed background work");

    auto suspended = std::make_shared<PendingRetryObservation>();
    ClientLifecycleController halted([suspended] { return std::make_unique<PendingRetryRuntime>(suspended); });
    halted.setEnrollmentSchedule(std::chrono::milliseconds(100), std::chrono::milliseconds(20), std::chrono::milliseconds(40));
    halted.start(); waitUntilFinished(halted);
    halted.suspendBackgroundWork();
    waitUntilCondition([&] { return halted.profileReady(); }, "memory pressure stopped essential enrollment recovery");
    expect(suspended->recover == 3 && !halted.busy(), "memory pressure disabled foreground activation or pending retries");
}

void pendingForegroundWaitIsBoundedAndEditingSerializesAfterCancellation()
{
    auto observation = std::make_shared<PendingRetryObservation>();
    observation->hold = true;
    ClientLifecycleController controller([observation] { return std::make_unique<PendingRetryRuntime>(observation); });
    controller.setEnrollmentSchedule(std::chrono::milliseconds(40), std::chrono::milliseconds(500), std::chrono::milliseconds(500));
    controller.start(); waitUntilFinished(controller);
    controller.recover();
    waitUntilCondition([&] { return observation->entered.load(); }, "foreground recovery never entered runtime");
    waitUntilFinished(controller);
    expect(controller.error() == QStringLiteral("request_timeout") && controller.recoverable(),
        "deadline left a spinner or removed the Finish activation action");
    controller.beginNewAccessKey();
    waitUntilFinished(controller);
    expect(observation->finished && observation->observe == 1 && observation->abandon == 0 &&
        controller.needsAccessKey() && !controller.recoverable() && controller.error() == QStringLiteral("none"),
        "draft editing retired pending, raced old completion, or retained its error");
    controller.activate(sampleAccessKey());
    waitUntilFinished(controller);
    expect(observation->replacement == 1 && controller.recoverable() &&
        controller.error() == QStringLiteral("provisioning_failed"),
        "new key's provider failure was misreported as local retirement failure");
    const int calls = observation->recover;
    QEventLoop quiet; QTimer::singleShot(70, &quiet, &QEventLoop::quit); quiet.exec();
    expect(observation->recover == calls && observation->maxActive == 1, "key editing silently restarted pending requests");
}

void pendingAnotherAndDirectNewKeyNeverRequireOldRecoveryOrObservation()
{
    for (const bool anotherFirst : {true, false}) {
        for (const bool hiddenPending : {false, true}) {
            auto observation = std::make_shared<PendingRetryObservation>();
            observation->activateSucceeds = true;
            observation->reportHiddenPending = hiddenPending;
            ClientLifecycleController controller([observation] { return std::make_unique<PendingRetryRuntime>(observation); });
            controller.start(); waitUntilFinished(controller);
            if (anotherFirst) {
                controller.beginNewAccessKey(); waitUntilFinished(controller);
                expect(controller.state() == QStringLiteral("recovery_required") && controller.needsAccessKey() &&
                    !controller.recoverable() && controller.error() == QStringLiteral("none"),
                    "Another key did not preserve pending while opening a usable draft");
            }
            controller.activate(sampleAccessKey()); waitUntilFinished(controller);
            expect(controller.profileReady() && controller.state() == QStringLiteral("enrolled_online") &&
                observation->activation == 1 && observation->abandon == 0 && observation->observe == (anotherFirst ? 1 : 0) &&
                observation->recover == 0 && observation->lastKey == sampleAccessKey().toStdString(),
                "a new key replayed old enrollment, required another step, or used an observation success gate");
            controller.beginNewAccessKey();
            expect(controller.profileReady() && observation->abandon == 0,
                "opening an idle enrolled draft removed the existing active profile");
        }
    }

    auto held = std::make_shared<PendingRetryObservation>();
    held->hold = true;
    held->activateSucceeds = true;
    ClientLifecycleController controller([held] { return std::make_unique<PendingRetryRuntime>(held); });
    controller.start(); waitUntilFinished(controller);
    controller.recover();
    waitUntilCondition([&] { return held->entered.load(); }, "held old recovery fixture never started");
    controller.activate(sampleAccessKey());
    waitUntilFinished(controller);
    expect(held->finished && !held->lateOldWrite && held->activation == 1 && held->abandon == 0 &&
        held->observe == 0 && controller.profileReady() && !controller.busy(),
        "direct new activation raced or was overwritten by a late old response");
}

void recoveryIsOfferedOnlyWhenAnEnrolmentIsOnFile()
{
    auto observation = std::make_shared<RecoveryObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRecoveryRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::RecoveryRequired,
                    .error =
                        devour::client::EnrollmentLifecycleError::
                            ApiFailure,
                    .apiError =
                        devour::client::ClientApiError::
                            TransportFailure,
                    .pendingEnrollment = true,
                },
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOnline,
                    .profileReady = true,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.state() == QStringLiteral("recovery_required") &&
            controller.recoverable() && !controller.needsAccessKey(),
        "an interrupted enrolment did not offer recovery");

    controller.recover();
    waitUntilFinished(controller);
    expect(
        observation->recoverCalls.load() == 1 &&
            observation->ranOutsideMainThread.load(),
        "recovery did not reach the runtime off the main thread");
    expect(
        controller.state() == QStringLiteral("enrolled_online") &&
            controller.profileReady() && !controller.recoverable(),
        "a completed recovery did not publish the enrolled state");
}

void recoveryIsRefusedWithNothingToFinish()
{
    auto observation = std::make_shared<RecoveryObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRecoveryRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::RecoveryRequired,
                    .activationError =
                        devour::client::ProfileActivationError::
                            AgentUnavailable,
                    .agentError =
                        devour::agent::LocalAgentError::Unavailable,
                },
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::EnrolledOnline,
                    .profileReady = true,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    expect(
        controller.state() == QStringLiteral("recovery_required") &&
            !controller.recoverable(),
        "recovery was offered with no enrolment to finish");

    controller.recover();
    waitUntilFinished(controller);
    expect(
        observation->recoverCalls.load() == 0 &&
            controller.state() ==
                QStringLiteral("recovery_required"),
        "a recovery with nothing to finish still ran");
}

// The other end of the same story: recovery that cannot complete has to hand
// the device back to activation, or the key the user already paid for buys them
// a screen with no way forward.
void exhaustedRecoveryReturnsTheDeviceToActivation()
{
    auto observation = std::make_shared<RecoveryObservation>();
    QThread* const mainThread = QThread::currentThread();
    ClientLifecycleController controller(
        [observation, mainThread] {
            return std::make_unique<FakeRecoveryRuntime>(
                observation,
                mainThread,
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::RecoveryRequired,
                    .error =
                        devour::client::EnrollmentLifecycleError::
                            ApiFailure,
                    .apiError =
                        devour::client::ClientApiError::
                            TransportFailure,
                    .pendingEnrollment = true,
                },
                ClientLifecycleSnapshot{
                    .state = EnrollmentState::Unenrolled,
                    .error =
                        devour::client::EnrollmentLifecycleError::
                            PendingEnrollmentExpired,
                });
        });

    controller.start();
    waitUntilFinished(controller);
    controller.recover();
    waitUntilFinished(controller);
    expect(
        controller.state() == QStringLiteral("unenrolled") &&
            controller.error() ==
                QStringLiteral("pending_enrollment_expired"),
        "an exhausted recovery did not report why it gave up");
    expect(
        controller.needsAccessKey() && !controller.recoverable(),
        "an exhausted recovery left the device unable to activate");
}

struct ApplicationRefreshObservation {
    bool localNetworkFixture{false};
    bool localNetworkRepeatProfile{false};
    bool localNetworkRawRoster{false};
    std::atomic<int> localNetworkReadCalls{0};
    std::atomic<bool> localNetworkFollowupFails{false};
    std::atomic<int> localNetworkMutationCalls{0};
    std::atomic<bool> localNetworkHoldProfile{false},localNetworkReleaseProfile{false},localNetworkProfileEntered{false},localNetworkCancelled{false};
    std::atomic<int> refreshCalls{0};
    std::atomic<bool> revokeNextRefresh{false};
    std::atomic<int> catalogCalls{0};
    std::atomic<bool> holdFirstCatalogUntilDeadline{false};
    std::atomic<bool> catalogHeldBeforeDeadline{false};
    std::atomic<bool> failFirstCatalogAfterDeadline{false};
    std::atomic<bool> failAttemptGuard{false};
    std::atomic<std::int64_t> firstCatalogReturnMilliseconds{0};
    std::atomic<std::int64_t> secondCatalogStartMilliseconds{0};
    std::atomic<std::int64_t> firstCatalogFailureMilliseconds{0};
    std::atomic<std::int64_t> firstProfileStartMilliseconds{0};
    std::vector<std::uint64_t> boundVersions;
    std::vector<std::uint64_t> connectedVersions;
    std::unordered_set<std::string> latestPendingConnectEligibility;
    std::vector<std::string> events;
    std::string connectedCandidate;
    std::string connectFailureCode;
    // Paths of older profiles no longer work.
    std::uint64_t oldestWorkingVersion{0};
    // Mirrors the latest protection change of any agent; each agent keeps
    // its own flag, as LocalAgentVpnAgent does in production.
    bool protectionEnabled{false};
    // The service refuses ReleaseProtection: the guard stays on.
    bool failRelease{false};
    // Runs once, on the agent worker thread, inside the next disconnect.
    std::function<void()> onDisconnect;
    bool rejectReplacement{false};
    bool permitInPlaceRefresh{false};
    int persistenceCreations{0};
    // The operator's exits; every accepted switch moves `current`.
    std::optional<devour::client::DeviceExits> exits;
    std::atomic<bool> refuseExits{false}, serveExits{false};
    std::vector<std::string> selectedExits;
    std::vector<std::uint64_t> supersededVersions;
};

class ApplicationRefreshRuntime final : public IClientLifecycleRuntime {
public:
    ApplicationRefreshRuntime(
        ClientLifecycleSnapshot initial,
        ClientLifecycleSnapshot replacement,
        std::shared_ptr<ApplicationRefreshObservation> observation)
        : initial_(std::move(initial))
        , replacement_(std::move(replacement))
        , observation_(std::move(observation))
    {
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        initial_.profileRefreshAfter = std::chrono::system_clock::now() +
            (observation_->localNetworkFixture ? std::chrono::milliseconds(3600000) : std::chrono::milliseconds(150));
        return initial_;
    }

    [[nodiscard]] bool catalogRefreshEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] bool profileRefreshEnabled() const noexcept override
    {
        return true;
    }

    [[nodiscard]] bool catalogRefreshStatePersistenceEnabled() const noexcept override
    {
        return observation_->failAttemptGuard.load();
    }

    [[nodiscard]] CatalogRefreshSnapshot loadCachedCatalog() override
    {
        return acceptedStartupCacheCatalog();
    }

    [[nodiscard]] devour::client::CatalogRefreshStateLoad loadCatalogRefreshState() override
    {
        return {.state = {.nextAttemptUnixMilliseconds =
            std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::system_clock::now().time_since_epoch()).count() - 1},
            .error = devour::client::CatalogRefreshStateStoreError::None};
    }

    [[nodiscard]] devour::client::CatalogRefreshStateStoreError saveCatalogRefreshState(
        const devour::client::CatalogRefreshState&) override
    {
        return observation_->failAttemptGuard.load()
            ? devour::client::CatalogRefreshStateStoreError::WriteFailure
            : devour::client::CatalogRefreshStateStoreError::None;
    }

    [[nodiscard]] CatalogRefreshSnapshot refreshCatalog() override
    {
        const int call = observation_->catalogCalls.fetch_add(1);
        if (call == 1) {
            observation_->secondCatalogStartMilliseconds.store(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count());
        }
        if (call == 0 && observation_->holdFirstCatalogUntilDeadline.load()) {
            observation_->catalogHeldBeforeDeadline.store(
                observation_->refreshCalls.load() == 0 && initial_.profileRefreshAfter &&
                std::chrono::system_clock::now() < *initial_.profileRefreshAfter);
            // Deliberately cross the signed deadline while a catalog-only
            // request is already in flight, independently of timer precision.
            const auto stop = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            while (initial_.profileRefreshAfter &&
                   std::chrono::system_clock::now() <= *initial_.profileRefreshAfter &&
                   std::chrono::steady_clock::now() < stop) {
                QThread::msleep(1);
            }
            observation_->firstCatalogReturnMilliseconds.store(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count());
            if (observation_->failFirstCatalogAfterDeadline.load()) {
                observation_->firstCatalogFailureMilliseconds.store(
                    std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count());
                return {.error = devour::client::CatalogLifecycleError::ApiFailure,
                    .apiError = devour::client::ClientApiError::TransportFailure};
            }
        }
        return acceptedNetworkCatalog();
    }

    [[nodiscard]] ClientLifecycleSnapshot refreshProfile() override
    {
        const auto call=observation_->refreshCalls.fetch_add(1);
        if (call == 0) {
            observation_->firstProfileStartMilliseconds.store(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::steady_clock::now().time_since_epoch()).count());
        }
        if (observation_->revokeNextRefresh.load()) return {
            .state = EnrollmentState::Revoked,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::Revoked};
        if (observation_->localNetworkHoldProfile) {
            observation_->localNetworkProfileEntered=true;
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
            while (!observation_->localNetworkReleaseProfile && !localNetworkControl_.stopToken.stop_requested() &&
                std::chrono::steady_clock::now()<deadline) QThread::msleep(1);
            if (localNetworkControl_.stopToken.stop_requested()) {
                observation_->localNetworkCancelled=true;
                return {.error=EnrollmentLifecycleError::ApiFailure,.apiError=devour::client::ClientApiError::Cancelled};
            }
        }
        auto replacement=replacement_;
        if (observation_->localNetworkFixture && !observation_->localNetworkRepeatProfile && replacement.connectionProfile)
            replacement.connectionProfile->manifestVersion+=static_cast<std::uint64_t>(call);
        return replacement;
    }

    [[nodiscard]] ClientLifecycleSnapshot refreshProfileAfterExitChange(
        const devour::agent::LocalAgentVpnProfileBinding& superseded) override
    {
        observation_->supersededVersions.push_back(superseded.manifestVersion);
        return refreshProfile();
    }

    [[nodiscard]] std::optional<devour::client::DeviceExits> refreshExits() override
    {
        return observation_->serveExits ? observation_->exits : std::nullopt;
    }

    [[nodiscard]] devour::client::ClientApiResult<devour::client::DeviceExits> selectExit(
        const std::string& code) override
    {
        if (!observation_->exits) return {.error = devour::client::ClientApiError::CapabilityUnavailable};
        observation_->selectedExits.push_back(code);
        if (observation_->refuseExits) return {.error = devour::client::ClientApiError::ServerUnavailable};
        observation_->exits->current = code;
        return {.value = *observation_->exits};
    }

    devour::client::ClientApiResult<devour::client::LocalNetworks> executeLocalNetworks(
        const devour::client::LocalNetworkCommand& command) override
    {
        if (observation_->localNetworkRawRoster)
            return localNetworkRoster_.execute(command,[this](const auto& request) {
                return executeLocalNetworkRequest(request);
            });
        return executeLocalNetworkRequest(command);
    }

    devour::client::ClientApiResult<devour::client::LocalNetworks> executeLocalNetworkRequest(
        const devour::client::LocalNetworkCommand& command)
    {
        if (!observation_->localNetworkFixture) return {.value=devour::client::LocalNetworks{}};
        if (command.action==devour::client::LocalNetworkAction::Refresh) ++observation_->localNetworkReadCalls;
        if (command.action!=devour::client::LocalNetworkAction::Refresh) ++observation_->localNetworkMutationCalls;
        if (command.action==devour::client::LocalNetworkAction::Create) localNetworkMember_=true;
        if (command.action==devour::client::LocalNetworkAction::Close) localNetworkMember_=false;
        if (observation_->localNetworkFollowupFails && observation_->localNetworkRawRoster &&
            command.action==devour::client::LocalNetworkAction::Refresh)
            return {.error=devour::client::ClientApiError::ServerUnavailable}; // GET 503 after POST 200.
        if (observation_->localNetworkFollowupFails && !observation_->localNetworkRawRoster) {
            // A successful POST plus failed GET can arrive before the runtime
            // has cached a full roster. Later preflight failures have no value.
            if (command.action!=devour::client::LocalNetworkAction::Refresh)
                return {.value=devour::client::LocalNetworks{.available=true,.refreshRequired=true},
                    .error=devour::client::ClientApiError::ServerUnavailable};
            return {.error=devour::client::ClientApiError::TransportFailure};
        }
        devour::client::LocalNetworks result{.available=true};
        if (localNetworkMember_) result.networks.push_back({.id="33333333-3333-4333-8333-333333333333",.name="Fixture",.entryCode="enx_01",
            .ownerDeviceId=initial_.connectionProfile->deviceId,.members={{.deviceId=initial_.connectionProfile->deviceId,
                .name="Fixture device",.tunnelAddresses={"10.90.0.11"},.availableOnEntry=true}}});
        return {.value=std::move(result)};
    }
    void setOperationRequestControl(const devour::client::ClientApiRequestControl& control) override
    { localNetworkControl_=control; }

private:
    ClientLifecycleSnapshot initial_;
    ClientLifecycleSnapshot replacement_;
    std::shared_ptr<ApplicationRefreshObservation> observation_;
    bool localNetworkMember_{false};
    devour::app::ConfiguredLocalNetworksRoster localNetworkRoster_;
    devour::client::ClientApiRequestControl localNetworkControl_;
};

class ApplicationRefreshAgent final : public devour::failover::IVpnAgent,
    public devour::agent::ILocalAgentSessionControl {
public:
    ApplicationRefreshAgent(
        const std::uint64_t version,
        std::shared_ptr<ApplicationRefreshObservation> observation)
        : version_(version)
        , observation_(std::move(observation))
    {
    }

    void enableKillSwitch() override
    {
        protectionEnabled_ = true;
        observation_->protectionEnabled = true;
    }

    void disableKillSwitch() override
    {
        observation_->events.push_back("disable_guard");
        if (observation_->failRelease) {
            observation_->events.push_back("release_failed");
            return;
        }
        protectionEnabled_ = false;
        observation_->protectionEnabled = false;
    }

    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return protectionEnabled_;
    }

    [[nodiscard]] devour::failover::AgentConnectResult connect(
        const devour::failover::Candidate& candidate) override
    {
        expect(protectionEnabled_,
               "profile replacement connected without requesting protection");
        observation_->connectedVersions.push_back(version_);
        observation_->connectedCandidate = candidate.id;
        observation_->events.push_back("connect:" + std::to_string(version_));
        if (!observation_->connectFailureCode.empty())
            return devour::failover::AgentConnectResult::failure(observation_->connectFailureCode);
        if (version_ < observation_->oldestWorkingVersion)
            return devour::failover::AgentConnectResult::failure("authentication_failure");
        return devour::failover::AgentConnectResult::success();
    }

    void disconnect() override
    {
        observation_->events.push_back("disconnect:" + std::to_string(version_));
        if (observation_->onDisconnect) {
            const auto hook = std::exchange(observation_->onDisconnect, {});
            hook();
        }
    }

    [[nodiscard]] devour::failover::HealthSnapshot health() override
    {
        return devour::failover::HealthSnapshot::online();
    }

    void cancelPendingConnect() noexcept override {}
    void retireExcludedPendingConnect(const std::unordered_set<std::string>& eligible) override
    { observation_->latestPendingConnectEligibility = eligible; }
    bool adoptServiceSession(const devour::agent::LocalAgentSessionResult&,
        const std::vector<devour::failover::Candidate>&) override { return false; }
    bool advanceProfile(const devour::agent::LocalAgentVpnProfileBinding& binding) noexcept override
    {
        if (!observation_->permitInPlaceRefresh) return false;
        version_ = binding.manifestVersion;
        return true;
    }

private:
    std::uint64_t version_;
    std::shared_ptr<ApplicationRefreshObservation> observation_;
    bool protectionEnabled_{false};
};

class ApplicationRefreshStateStore final
    : public devour::failover::IFailoverStateStore {
public:
    [[nodiscard]] devour::failover::FailoverStateLoadResult load(
        const devour::failover::FailoverStateContext&) override
    {
        // Every test replacement has a new manifest context and no saved state.
        return {.status = devour::failover::FailoverStateLoadStatus::NotFound};
    }

    [[nodiscard]] devour::failover::FailoverStateSaveResult save(
        const devour::failover::FailoverStateContext&,
        const std::uint64_t revision,
        const devour::failover::PersistedFailoverState&) override
    {
        return {
            .status = devour::failover::FailoverStateSaveStatus::Saved,
            .revision = revision + 1U,
        };
    }
};

[[nodiscard]] ClientLifecycleSnapshot applicationRefreshProfile(
    const std::uint64_t version)
{
    return {
        .state = EnrollmentState::EnrolledOnline,
        .connectionProfile = devour::agent::LocalAgentVpnProfileBinding{
            .profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222",
            .manifestVersion = version,
        },
        .connectionCandidates = {{
            .id = version == 42U ? "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
                                 : "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            .entryCode = "enx_01",
            .protocol = "wg_adaptive",
            .priority = 0,
        }},
        .connectionPolicy = devour::failover::FailoverPolicy{},
        .profileRefreshAfter = std::chrono::system_clock::now() +
            std::chrono::hours(1),
        .profileReady = true,
    };
}

struct LocalSourceLifecycleObservation {
    std::atomic<int> bootstraps{0};
    std::atomic<int> profiles{0};
    std::atomic<int> activations{0};
    std::atomic<int> recoveries{0};
    std::atomic<int> deactivations{0};
    std::atomic<int> imports{0};
    std::atomic<int> exits{0};
    std::atomic<bool> holdProfile{false};
    std::atomic<bool> releaseProfile{false};
};

class LocalSourceLifecycleRuntime final : public IClientLifecycleRuntime {
public:
    explicit LocalSourceLifecycleRuntime(std::shared_ptr<LocalSourceLifecycleObservation> observation)
        : observation_(std::move(observation)) {}
    ClientLifecycleSnapshot bootstrap() override
    {
        return applicationRefreshProfile(41U + ++observation_->bootstraps);
    }
    bool profileRefreshEnabled() const noexcept override { return true; }
    ClientLifecycleSnapshot refreshProfile() override
    {
        ++observation_->profiles;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        // Ignore cancellation deliberately: source isolation must wait for a
        // committed stage to unwind, even if an API cannot stop immediately.
        while (observation_->holdProfile && !observation_->releaseProfile &&
            std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
        return applicationRefreshProfile(99U);
    }
    ClientLifecycleSnapshot activate(const std::string&) override
    { ++observation_->activations; return applicationRefreshProfile(100U); }
    ClientLifecycleSnapshot recover() override
    { ++observation_->recoveries; return applicationRefreshProfile(100U); }
    ClientLifecycleSnapshot deactivate() override
    { ++observation_->deactivations; return {.state = EnrollmentState::Unenrolled}; }
    ClientLifecycleSnapshot importProfile(const std::string&) override
    { ++observation_->imports; return applicationRefreshProfile(100U); }
    devour::client::ClientApiResult<devour::client::DeviceExits> selectExit(const std::string&) override
    { ++observation_->exits; return {.error = devour::client::ClientApiError::CapabilityUnavailable}; }
private:
    std::shared_ptr<LocalSourceLifecycleObservation> observation_;
};

void localSourceSuppressesOperatorStagesAndRestagesOnReturn()
{
    const auto observation = std::make_shared<LocalSourceLifecycleObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<LocalSourceLifecycleRuntime>(observation);
    });
    controller.start();
    waitUntilFinished(controller);
    expect(controller.profileReady() && controller.connectionProfile()->manifestVersion == 42U,
        "operator bootstrap did not stage the initial fixture");
    const auto audience = controller.subscriptionAudience();
    devour::app::ClientLifecycleIdleHarness::subscription(controller,
        {.available = true, .title = "retained operator plan"});
    waitUntilCondition([&] { return controller.setLocalSourceActive(true); },
        "settled operator lifecycle did not admit the local source");
    expect(controller.localSourceActive() && !controller.profileReady() && !controller.connectionProfile() &&
        controller.connectionCandidates().empty() && !controller.connectionPolicy(),
        "local admission left an operator connection binding usable");
    expect(controller.subscriptionAudience() == audience && controller.subscription() &&
        controller.subscription()->title == "retained operator plan",
        "selecting a local source erased the operator subscription");
    expect(!controller.canImportProfile() && !controller.canDeactivate() &&
        !controller.canSwitchAccount() && !controller.needsAccessKey() && !controller.recoverable(),
        "local source advertised an operator mutation");

    controller.start();
    controller.activate(sampleAccessKey());
    controller.recover();
    controller.beginNewAccessKey();
    controller.deactivate();
    controller.importProfileText(QStringLiteral("fixture signed document"));
    controller.selectExit(QStringLiteral("de"));
    controller.retryInitialization();
    controller.refreshCatalogAfterNetworkEvent();
    controller.revalidateProvisioningAfterEvent();
    devour::app::ClientLifecycleIdleHarness::retryProfile(controller);
    // Also exercise a previously queued UI result after local admission.
    devour::app::ClientLifecycleIdleHarness::publishProfile(controller, applicationRefreshProfile(200U));
    QCoreApplication::processEvents();
    expect(observation->bootstraps == 1 && observation->profiles == 0 && observation->activations == 0 &&
        observation->recoveries == 0 && observation->deactivations == 0 && observation->imports == 0 &&
        observation->exits == 0 && !controller.connectionProfile() && !controller.profileReady(),
        "an operator stage crossed the active local-source barrier");

    expect(controller.setLocalSourceActive(false) && !controller.localSourceActive() &&
        !controller.profileReady() && !controller.connectionProfile() && controller.busy(),
        "returning to the operator reused a stale connection binding");
    waitUntilFinished(controller);
    expect(observation->bootstraps == 2 && controller.profileReady() &&
        controller.connectionProfile()->manifestVersion == 43U && controller.subscriptionAudience() == audience,
        "returning to the operator did not explicitly bootstrap and stage its profile");
}

void localSourceWaitsForCancelledWorkerAndQueuedPublication()
{
    const auto observation = std::make_shared<LocalSourceLifecycleObservation>();
    observation->holdProfile = true;
    ClientLifecycleController controller([observation] {
        return std::make_unique<LocalSourceLifecycleRuntime>(observation);
    });
    controller.start();
    expect(!controller.setLocalSourceActive(true) && !controller.localSourceActive(),
        "local admission bypassed an in-flight operator bootstrap");
    waitUntilFinished(controller);
    devour::app::ClientLifecycleIdleHarness::retryProfile(controller);
    waitUntilCondition([&] { return observation->profiles == 1; }, "operator profile fixture did not start");
    devour::app::ClientLifecycleIdleHarness::cancelBackground(controller);
    expect(!controller.busy() && !controller.catalogBusy() &&
        !controller.setLocalSourceActive(true) && !controller.localSourceActive(),
        "cleared UI flags hid a cancelled but still executing operator stage");

    observation->releaseProfile = true;
    // Do not process queued UI results while waiting for the serial worker to
    // finish. The stop token must fence that late publication as well.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    bool admitted = false;
    while (!(admitted = controller.setLocalSourceActive(true)) &&
        std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
    expect(admitted, "drained cancelled operator stage did not release local admission");
    QCoreApplication::processEvents();
    expect(controller.localSourceActive() && !controller.connectionProfile() && !controller.profileReady() &&
        observation->profiles == 1 && observation->bootstraps == 1,
        "a cancelled queued operator result replaced the local source");
}

[[nodiscard]] std::unique_ptr<ApplicationController> applicationWithRefresh(
    const std::shared_ptr<ApplicationRefreshObservation>& observation,
    const std::shared_ptr<NetworkObservation>& network,
    ClientLifecycleSnapshot replacement,
    ClientLifecycleSnapshot initial = applicationRefreshProfile(42U))
{
    return std::make_unique<ApplicationController>(
        [initial = std::move(initial), replacement = std::move(replacement),
         observation] {
            return std::make_unique<ApplicationRefreshRuntime>(
                initial, replacement, observation);
        },
        [observation](devour::agent::LocalAgentVpnProfileBinding binding)
            -> std::unique_ptr<devour::failover::IVpnAgent> {
            observation->boundVersions.push_back(binding.manifestVersion);
            if (binding.manifestVersion != 42U &&
                observation->rejectReplacement) {
                return nullptr;
            }
            return std::make_unique<ApplicationRefreshAgent>(
                binding.manifestVersion, observation);
        },
        [observation, network] {
            ++observation->persistenceCreations;
            auto runtime = persistenceFactory(network)();
            runtime->stateStore =
                std::make_unique<ApplicationRefreshStateStore>();
            return runtime;
        },
        CatalogRefreshSchedule{
            .regularInterval = std::chrono::hours(1),
            .initialRetry = std::chrono::hours(1),
            .maximumRetry = std::chrono::hours(1),
            .minimumInterval = std::chrono::milliseconds(5),
        },
        devour::app::CatalogRefreshJitterSource{});
}

void waitForApplicationRefresh(const std::function<bool()>& predicate)
{
    if (predicate()) {
        return;
    }
    QEventLoop loop;
    QTimer poll;
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
        if (predicate()) {
            loop.quit();
        }
    });
    timeout.start(3000);
    poll.start(5);
    loop.exec(QEventLoop::ExcludeUserInputEvents);
    expect(predicate(), "application profile refresh did not finish");
}

void applicationLocalNetworkRoutesRebindHealthyCandidate()
{
    const auto observation=std::make_shared<ApplicationRefreshObservation>();
    observation->localNetworkFixture=true;
    const auto network=std::make_shared<NetworkObservation>();
    auto initial=applicationRefreshProfile(42U), replacement=applicationRefreshProfile(43U);
    replacement.connectionCandidates=initial.connectionCandidates;
    auto controller=applicationWithRefresh(observation,network,replacement,initial);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start(); expect(controller->online(),"local network fixture initially online");
    auto* local=qobject_cast<devour::app::LocalNetworkController*>(controller->localNetworkController());
    waitForApplicationRefresh([&] { return local && !local->busy(); });
    expect(local && local->createNetwork(QStringLiteral("enx_01"),QStringLiteral("Fixture")),"local network create submits");
    waitForApplicationRefresh([&] { return observation->boundVersions==std::vector<std::uint64_t>{42U,43U}; });
    waitForApplicationRefresh([&] { return observation->connectedVersions==std::vector<std::uint64_t>{42U,43U}; });
    expect(observation->connectedCandidate==initial.connectionCandidates[0].id,"route refresh preserves entry/protocol");
    expect(local->closeNetwork(QStringLiteral("33333333-3333-4333-8333-333333333333")),"owner closes local network");
    waitForApplicationRefresh([&] { return observation->boundVersions==std::vector<std::uint64_t>{42U,43U,44U}; });
    waitForApplicationRefresh([&] { return observation->connectedVersions==std::vector<std::uint64_t>{42U,43U,44U}; });
    expect(local->networks().isEmpty() && observation->protectionEnabled,"leave removes routes through accepted profile and preserves connected-session protection");
    const auto calls=observation->refreshCalls.load();
    expect(local->refresh(),"unchanged empty roster refresh");
    waitForApplicationRefresh([&] { return !local->busy(); });
    expect(observation->refreshCalls==calls,"unchanged roster does not reconnect the VPN");
}

void applicationLocalNetworkRoutesRebindAlreadyStagedProfile()
{
    const auto observation=std::make_shared<ApplicationRefreshObservation>();
    observation->localNetworkFixture=true; observation->localNetworkRepeatProfile=true;
    const auto network=std::make_shared<NetworkObservation>();
    auto initial=applicationRefreshProfile(42U), replacement=applicationRefreshProfile(43U);
    replacement.connectionCandidates=initial.connectionCandidates;
    auto controller=applicationWithRefresh(observation,network,replacement,initial);
    controller->startClientLifecycle(); waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start(); expect(controller->online(),"already staged route fixture initially online");
    auto* lifecycle=controller->findChild<ClientLifecycleController*>();
    auto* local=qobject_cast<devour::app::LocalNetworkController*>(controller->localNetworkController());
    expect(lifecycle && local,"real lifecycle and local network controller exposed");
    waitForApplicationRefresh([&] { return !local->busy(); });
    devour::app::ClientLifecycleIdleHarness::retryProfile(*lifecycle);
    waitForApplicationRefresh([&] { return lifecycle->connectionProfile() && lifecycle->connectionProfile()->manifestVersion==43U; });
    expect(observation->boundVersions==std::vector<std::uint64_t>{42U},"ordinary healthy refresh deliberately retained original tunnel");
    expect(local->createNetwork(QStringLiteral("enx_01"),QStringLiteral("Fixture")),"roster observes membership after signed profile");
    waitForApplicationRefresh([&] { return observation->boundVersions==std::vector<std::uint64_t>{42U,43U}; });
    expect(observation->refreshCalls==2,"post-roster revalidation may return already staged manifest version");
}

void applicationLocalNetworkFailedFollowupKeepsListAndRevalidatesRoutes()
{
    const auto observation=std::make_shared<ApplicationRefreshObservation>();
    observation->localNetworkFixture=true;
    const auto network=std::make_shared<NetworkObservation>();
    auto initial=applicationRefreshProfile(42U), replacement=applicationRefreshProfile(43U);
    replacement.connectionCandidates=initial.connectionCandidates;
    auto controller=applicationWithRefresh(observation,network,replacement,initial);
    controller->startClientLifecycle();waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    auto* lifecycle=controller->findChild<ClientLifecycleController*>();
    auto* local=qobject_cast<devour::app::LocalNetworkController*>(controller->localNetworkController());
    expect(lifecycle && local,"stale roster fixture exposes lifecycle and room controller");
    waitForApplicationRefresh([&] { return !local->busy(); });
    expect(local->createNetwork(QStringLiteral("enx_01"),QStringLiteral("Fixture")),"stale fixture creates first room");
    waitForApplicationRefresh([&] { return observation->connectedVersions==std::vector<std::uint64_t>{42U,43U}; });
    expect(local->networks().size()==1,"complete fixture room was not displayed");
    observation->localNetworkFollowupFails=true;
    expect(local->closeNetwork(QStringLiteral("33333333-3333-4333-8333-333333333333")),"applied close submits once");
    waitForApplicationRefresh([&] { return observation->connectedVersions==std::vector<std::uint64_t>{42U,43U,44U} && !local->busy(); });
    expect(local->networks().size()==1 && lifecycle->localNetworksSnapshot().value &&
        lifecycle->localNetworksSnapshot().value->refreshRequired &&
        lifecycle->localNetworksSnapshot().error==devour::client::ClientApiError::ServerUnavailable &&
        observation->localNetworkMutationCalls==2,
        "failed follow-up hid cached rooms, replayed close, or skipped signed route revalidation");
    const auto profileCalls=observation->refreshCalls.load();
    expect(local->refresh(),"stale roster permits a read retry");
    waitForApplicationRefresh([&] { return !local->busy(); });
    expect(local->networks().size()==1 && lifecycle->localNetworksSnapshot().value->refreshRequired &&
        lifecycle->localNetworksSnapshot().error==devour::client::ClientApiError::TransportFailure &&
        observation->refreshCalls==profileCalls && observation->localNetworkMutationCalls==2,
        "failed retry cleared cached stale roster or restarted an already accepted signed profile");
    observation->localNetworkFollowupFails=false;
    expect(local->refresh(),"complete roster retry submits");
    waitForApplicationRefresh([&] { return !local->busy(); });
    expect(lifecycle->localNetworksSnapshot().succeeded() && !lifecycle->localNetworksSnapshot().value->refreshRequired &&
        local->networks().isEmpty() && observation->localNetworkMutationCalls==2,
        "complete GET failed to replace stale room list or replayed mutation");
}

void applicationLocalNetworkRouteMutationsAlwaysRecheckSignedProfile()
{
    using devour::client::LocalNetworkAction;
    const auto observation=std::make_shared<ApplicationRefreshObservation>();
    observation->localNetworkFixture=true; observation->localNetworkRepeatProfile=true;
    const auto network=std::make_shared<NetworkObservation>();
    auto initial=applicationRefreshProfile(42U), replacement=applicationRefreshProfile(43U);
    replacement.connectionCandidates=initial.connectionCandidates;
    auto controller=applicationWithRefresh(observation,network,replacement,initial);
    controller->startClientLifecycle(); waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    auto* lifecycle=controller->findChild<ClientLifecycleController*>();
    auto* local=qobject_cast<devour::app::LocalNetworkController*>(controller->localNetworkController());
    expect(lifecycle && local,"route mutation regression exposes lifecycle and room controller");
    waitForApplicationRefresh([&] { return !local->busy(); });
    for (const auto action:{LocalNetworkAction::Create,LocalNetworkAction::Join,LocalNetworkAction::Leave,
        LocalNetworkAction::Kick,LocalNetworkAction::Close,LocalNetworkAction::SetActive}) {
        const auto profiles=observation->refreshCalls.load();
        const auto revision=lifecycle->localNetworkRoutesRevision();
        expect(lifecycle->requestLocalNetworks({.action=action,.audience=lifecycle->subscriptionAudience(),
            .networkId="33333333-3333-4333-8333-333333333333"}),"route mutation submits");
        waitForApplicationRefresh([&] { return !devour::app::agentCallInFlight() &&
            observation->refreshCalls==profiles+1 && devour::app::ClientLifecycleIdleHarness::settled(*lifecycle) &&
            !local->busy() && controller->online(); });
        expect(lifecycle->localNetworkRoutesRevision()==revision+1 && controller->online(),
            "applied route mutation omitted mandatory signed-profile recheck for an unchanged manifest/roster");
    }
}

void applicationLocalNetworkMetadataFailureKeepsHealthyWireGuard()
{
    using devour::client::LocalNetworkAction;
    for (const auto action:{LocalNetworkAction::Rename,LocalNetworkAction::RotateInvite}) {
        const auto observation=std::make_shared<ApplicationRefreshObservation>();
        observation->localNetworkFixture=true;
        observation->localNetworkRepeatProfile=true;
        observation->localNetworkRawRoster=true;
        const auto network=std::make_shared<NetworkObservation>();
        auto initial=applicationRefreshProfile(42U), replacement=applicationRefreshProfile(43U);
        replacement.connectionCandidates=initial.connectionCandidates;
        auto controller=applicationWithRefresh(observation,network,replacement,initial);
        controller->startClientLifecycle(); waitForApplicationRefresh([&] { return controller->canStart(); });
        controller->start();
        auto* lifecycle=controller->findChild<ClientLifecycleController*>();
        auto* local=qobject_cast<devour::app::LocalNetworkController*>(controller->localNetworkController());
        expect(lifecycle && local,"metadata regression exposes real lifecycle and room controller");
        waitForApplicationRefresh([&] { return !local->busy(); });
        expect(local->createNetwork(QStringLiteral("enx_01"),QStringLiteral("Fixture")),"metadata fixture creates room");
        waitForApplicationRefresh([&] { return !devour::app::agentCallInFlight() && controller->online() &&
            devour::app::ClientLifecycleIdleHarness::settled(*lifecycle) && !local->busy() &&
            observation->connectedVersions==std::vector<std::uint64_t>{42U,43U}; });
        const auto events=observation->events;
        const auto bound=observation->boundVersions, connected=observation->connectedVersions;
        const auto revision=lifecycle->localNetworkRoutesRevision();
        const auto profiles=observation->refreshCalls.load(), reads=observation->localNetworkReadCalls.load();
        observation->localNetworkFollowupFails=true;
        expect(lifecycle->requestLocalNetworks({.action=action,.audience=lifecycle->subscriptionAudience(),
            .networkId="33333333-3333-4333-8333-333333333333",.name="Renamed"}),"metadata POST admitted");
        waitForApplicationRefresh([&] { return !local->busy() && lifecycle->localNetworksSnapshot().value &&
            lifecycle->localNetworksSnapshot().value->refreshRequired; });
        expect(observation->localNetworkMutationCalls==2 && observation->localNetworkReadCalls==reads+1 &&
            local->networks().size()==1 && lifecycle->localNetworksSnapshot().value->invite.empty() &&
            lifecycle->localNetworksSnapshot().error==devour::client::ClientApiError::ServerUnavailable &&
            observation->refreshCalls==profiles && lifecycle->localNetworkRoutesRevision()==revision,
            "POST200/GET503 lost roster, replayed mutation, retained invite, or dirtied metadata-only routes");
        expect(!local->createNetwork(QStringLiteral("enx_01"),QStringLiteral("Blocked while stale")),
            "stale display allowed another room mutation");
        // Feed the same accepted signed-profile snapshot through the real
        // lifecycle refresh and application binding path, including its floor.
        devour::app::ClientLifecycleIdleHarness::retryProfile(*lifecycle);
        waitForApplicationRefresh([&] { return !devour::app::agentCallInFlight() && observation->refreshCalls==profiles+1 &&
            devour::app::ClientLifecycleIdleHarness::settled(*lifecycle); });
        expect(controller->online() && lifecycle->connectionProfile()->manifestVersion==43U &&
            lifecycle->localNetworkRoutesRevision()==revision && observation->boundVersions==bound &&
            observation->connectedVersions==connected && observation->events==events,
            "same signed manifest after metadata GET503 reconnected or disconnected healthy WireGuard");
        observation->localNetworkFollowupFails=false;
        expect(local->refresh(),"metadata stale roster allows read recovery");
        waitForApplicationRefresh([&] { return !local->busy(); });
        expect(lifecycle->localNetworksSnapshot().succeeded() && !lifecycle->localNetworksSnapshot().value->refreshRequired &&
            observation->localNetworkMutationCalls==2 && observation->events==events,
            "metadata recovery replayed POST or changed healthy WireGuard counters");
    }
}

void applicationLocalNetworkRefreshPreservesPendingRouteProfile()
{
    const auto observation=std::make_shared<ApplicationRefreshObservation>();
    observation->localNetworkFixture=true; observation->localNetworkHoldProfile=true;
    const auto network=std::make_shared<NetworkObservation>();
    auto initial=applicationRefreshProfile(42U), replacement=applicationRefreshProfile(43U);
    replacement.connectionCandidates=initial.connectionCandidates;
    auto controller=applicationWithRefresh(observation,network,replacement,initial);
    controller->startClientLifecycle(); waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    auto* local=qobject_cast<devour::app::LocalNetworkController*>(controller->localNetworkController());
    waitForApplicationRefresh([&] { return local && !local->busy(); });
    expect(local->createNetwork(QStringLiteral("enx_01"),QStringLiteral("Fixture")),"network mutation queues route profile");
    waitForApplicationRefresh([&] { return observation->localNetworkProfileEntered.load(); });
    expect(local->refresh(),"page refresh may queue while route profile is being validated");
    observation->localNetworkReleaseProfile=true;
    waitForApplicationRefresh([&] { return observation->boundVersions==std::vector<std::uint64_t>{42U,43U} && !local->busy(); });
    expect(!observation->localNetworkCancelled && observation->refreshCalls==1,"equal roster refresh neither cancelled nor restarted route profile");
}

void applicationRebindsDisconnectedProfileWithoutConnecting()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U));
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] {
        return observation->boundVersions == std::vector<std::uint64_t>{42U, 43U};
    });
    expect(controller->canStart() && observation->connectedVersions.empty(),
           "disconnected refresh created a connection without user intent");
    expect(observation->persistenceCreations == 1,
           "profile refresh reacquired its own controller lease");
    controller->start();
    expect(observation->connectedVersions == std::vector<std::uint64_t>{43U} &&
               observation->connectedCandidate ==
                   "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
           "Start after refresh used the previous profile or candidate plan");
}

void applicationRefreshDeadlineCrossedDuringCatalogIsNotLost()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    observation->holdFirstCatalogUntilDeadline = true;
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U));
    controller->startClientLifecycle();
    waitUntilCondition([&] { return observation->catalogHeldBeforeDeadline.load(); },
        "deadline-race fixture did not begin a catalog-only request before refresh_after");
    waitForApplicationRefresh([&] {
        return observation->boundVersions == std::vector<std::uint64_t>{42U, 43U};
    });
    expect(observation->refreshCalls.load() == 1 && controller->canStart() &&
               observation->connectedVersions.empty(),
           "crossed catalog deadline did not publish exactly one new disconnected binding");
}

void interruptedCatalogRefreshRunsAgain()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    observation->holdFirstCatalogUntilDeadline = true;
    ClientLifecycleController controller(
        [observation] {
            return std::make_unique<ApplicationRefreshRuntime>(
                applicationRefreshProfile(42U), applicationRefreshProfile(43U), observation);
        },
        CatalogRefreshSchedule{
            .regularInterval = std::chrono::hours(1),
            .initialRetry = std::chrono::milliseconds(20),
            .maximumRetry = std::chrono::milliseconds(20),
            .minimumInterval = std::chrono::milliseconds(5),
        });
    controller.start();
    waitUntilCondition([&] { return observation->catalogHeldBeforeDeadline.load(); },
        "interrupted catalog fixture did not reach its worker");
    // Opening the device list takes the worker away from the catalog.
    expect(controller.requestDevices({.action = devour::app::ClientDeviceAction::Refresh,
        .audience = controller.subscriptionAudience()}), "device request was refused");
    waitUntilCondition([&] {
        return observation->catalogCalls.load() >= 2 && !controller.catalogBusy() &&
            controller.connectionProfile() && controller.connectionProfile()->manifestVersion == 43U;
    }, "an interrupted catalog waited for its next regular interval");
    expect(observation->catalogCalls.load() == 2 && observation->refreshCalls.load() == 1,
        "an interrupted catalog was repeated more than once");
}

void crossedProfileDeadlineDoesNotBypassCatalogFailureBackoff()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    observation->holdFirstCatalogUntilDeadline = true;
    observation->failFirstCatalogAfterDeadline = true;
    ClientLifecycleController controller(
        [observation] {
            return std::make_unique<ApplicationRefreshRuntime>(
                applicationRefreshProfile(42U), applicationRefreshProfile(43U), observation);
        },
        CatalogRefreshSchedule{
            .regularInterval = std::chrono::hours(1),
            .initialRetry = std::chrono::milliseconds(180),
            .maximumRetry = std::chrono::milliseconds(180),
            .minimumInterval = std::chrono::milliseconds(5),
        });
    controller.start();
    waitUntilCondition([&] { return observation->catalogHeldBeforeDeadline.load(); },
        "backoff fixture did not cross deadline during catalog-only work");
    waitUntilCondition([&] {
        return controller.connectionProfile() && controller.connectionProfile()->manifestVersion == 43U;
    }, "profile did not resume after held catalog failure backoff");
    expect(observation->refreshCalls.load() == 1 &&
           observation->firstCatalogFailureMilliseconds.load() > 0 &&
           observation->firstProfileStartMilliseconds.load() -
               observation->firstCatalogFailureMilliseconds.load() >= 180,
           "crossed profile deadline replaced transport retry backoff with minimum interval");
}

void crossedProfileDeadlineDoesNotBypassCatalogOnlyGuardFailureBackoff()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    observation->holdFirstCatalogUntilDeadline = true;
    observation->failAttemptGuard = true;
    ClientLifecycleController controller(
        [observation] {
            return std::make_unique<ApplicationRefreshRuntime>(
                applicationRefreshProfile(42U), applicationRefreshProfile(43U), observation);
        },
        CatalogRefreshSchedule{
            .regularInterval = std::chrono::hours(1),
            .initialRetry = std::chrono::milliseconds(180),
            .maximumRetry = std::chrono::milliseconds(180),
            .minimumInterval = std::chrono::milliseconds(5),
        });
    controller.start();
    waitUntilCondition([&] { return observation->catalogHeldBeforeDeadline.load(); },
        "guard fixture did not cross deadline during catalog-only work");
    waitUntilCondition([&] {
        // The catalog and independent profile renewal use separate queued
        // completions. A cleared catalog busy flag does not prove that the
        // profile result has reached the UI thread, especially under load.
        return observation->catalogCalls.load() >= 2 && !controller.catalogBusy() &&
            devour::app::ClientLifecycleIdleHarness::settled(controller) &&
            controller.connectionProfile() &&
            controller.connectionProfile()->manifestVersion == 43U && controller.profileReady();
    }, "catalog-only guard retry or independent profile renewal did not settle");
    // The optional catalog retry journal cannot veto the baseline profile
    // request. Its own failure still retains bounded catalog backoff; profile
    // credential mutations remain guarded by the lifecycle's separate journal.
    const auto catalogRetryGap = observation->secondCatalogStartMilliseconds.load() -
        observation->firstCatalogReturnMilliseconds.load();
    expect(observation->refreshCalls.load() == 1 &&
           observation->firstCatalogReturnMilliseconds.load() > 0 &&
           catalogRetryGap >= 180,
           "optional catalog guard duplicated profile renewal or bypassed catalog retry backoff: profile_calls=" +
               std::to_string(observation->refreshCalls.load()) +
               " catalog_retry_gap_ms=" + std::to_string(catalogRetryGap));
}

void applicationRebindsConnectedProfileWithProtectionIntent()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U));
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(controller->online(), "initial profile did not connect");
    waitForApplicationRefresh([&] {
        return observation->connectedVersions.size() == 2U;
    });
    expect(controller->online() && observation->protectionEnabled &&
               observation->connectedVersions ==
                   std::vector<std::uint64_t>{42U, 43U},
           "connected refresh lost protection or connection intent");
    expect(observation->events == std::vector<std::string>{
               "connect:42", "disconnect:42", "connect:43"},
           "replacement reused the old session or released the guard");
    expect(observation->persistenceCreations == 1,
           "connected replacement created a competing controller lease");
}

void applicationKeepsBindingAfterFailedProfileStage()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(observation, network, {
        .state = EnrollmentState::EnrolledOnline,
        .activationError = devour::client::ProfileActivationError::AgentUnavailable,
        .agentError = devour::agent::LocalAgentError::Unavailable,
    });
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    waitForApplicationRefresh([&] {
        return observation->refreshCalls.load() != 0 &&
            controller->clientLifecycleError() != QStringLiteral("none");
    });
    expect(controller->online() && controller->clientProfileReady() &&
               observation->boundVersions == std::vector<std::uint64_t>{42U} &&
               observation->events == std::vector<std::string>{"connect:42"},
           "failed refresh retired the last successfully staged binding");
}

void backgroundUnauthorizedKeepsValidActiveProfile()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(observation, network, {
        .state = EnrollmentState::EnrolledOnline,
        .error = EnrollmentLifecycleError::ApiFailure,
        .apiError = devour::client::ClientApiError::Unauthorized});
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    waitForApplicationRefresh([&] { return observation->refreshCalls.load() > 0; });
    expect(controller->clientLifecycleError() == QStringLiteral("none"),
        "background 401 was incorrectly shown as an access-key rejection");
    expect(controller->online() && controller->clientProfileReady() && controller->canDisconnect() &&
        observation->boundVersions == std::vector<std::uint64_t>{42U} &&
        observation->events == std::vector<std::string>{"connect:42"},
        "background token authorization failure retired a valid active staged profile");
    controller->suspendBackgroundWorkForMemoryLimit();
    controller->stop();
    expect(!controller->online() && !controller->canDisconnect(), "memory pressure disabled explicit Stop");
}

void transientProfileRefreshErrorsStayQuietOnlyWhileOnline()
{
    using ApiError = devour::client::ClientApiError;
    for (const bool online : {false, true}) {
        for (const auto error : {ApiError::ServerUnavailable, ApiError::TransportFailure,
                ApiError::RequestTimeout, ApiError::RateLimited, ApiError::RequestInProgress,
                ApiError::ProvisioningFailed, ApiError::SubscriptionInactive}) {
            const auto observation = std::make_shared<ApplicationRefreshObservation>();
            const auto network = std::make_shared<NetworkObservation>();
            auto controller = applicationWithRefresh(observation, network, {
                .state = EnrollmentState::EnrolledOnline,
                .error = EnrollmentLifecycleError::ApiFailure, .apiError = error});
            const auto published = std::make_shared<bool>(false);
            QObject::connect(controller.get(), &ApplicationController::clientLifecycleChanged,
                controller.get(), [observation, published] {
                    if (observation->refreshCalls.load() > 0) *published = true;
                });
            controller->startClientLifecycle();
            waitForApplicationRefresh([&] { return controller->canStart(); });
            if (online) controller->start();
            waitForApplicationRefresh([&] { return *published; });
            const bool shouldHide = online && error != ApiError::SubscriptionInactive;
            expect((controller->clientLifecycleError() == QStringLiteral("none")) == shouldHide,
                "background transient visibility ignored Online or hid a permanent refusal");
            expect(controller->clientProfileReady() && controller->online() == online,
                "background availability error changed the current connection/profile");
            controller->suspendBackgroundWorkForMemoryLimit();
            if (online) controller->stop();
        }
    }
}

struct ServiceSessionObservation {
    std::atomic<int> disconnects{0}, releases{0}, statuses{0};
    int busyDisconnects{0};
    devour::agent::LocalAgentSessionResult session{
        .state = devour::agent::LocalAgentConnectionState::Connected,
        .selection = devour::agent::LocalAgentSessionSelection{
            .profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222",
            .manifestVersion = 99,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}};
};

class ExistingServiceSessionClient final : public devour::agent::ILocalAgentClient {
public:
    explicit ExistingServiceSessionClient(std::shared_ptr<ServiceSessionObservation> observation)
        : observation_(std::move(observation)) { }
    // The incompatible surviving-session fixture predates typed protection.
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return true; }
    devour::agent::LocalAgentCapabilities capabilities() override
    { return {.available = true, .unavailableProtocols = {{"hysteria2", "access_denied"}}}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override { return {}; }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    { ++observation_->statuses; return observation_->session; }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string) override
    { ++observation_->disconnects;
      if (observation_->disconnects <= observation_->busyDisconnects)
          return {.error=devour::agent::LocalAgentError::Rejected, .adapterErrorCode="machine_busy"};
      observation_->session = {}; return observation_->session; }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    { ++observation_->releases; return observation_->session; }
private:
    std::shared_ptr<ServiceSessionObservation> observation_;
};

void unadoptableServiceSessionStillShowsStopAndConfirmsCleanup()
{
    const auto service = std::make_shared<ServiceSessionObservation>();
    ApplicationController controller;
    controller.setSessionControlClientFactory([service] { return std::make_unique<ExistingServiceSessionClient>(service); });
    waitUntilCondition([&] { return controller.canDisconnect(); }, "live service session had no Stop after GUI restart");
    expect(!controller.canStart(), "unadopted service session admitted a second connection");
    expect(controller.unavailableProtocolMessages().size() == 1 &&
        controller.unavailableProtocolMessages().front().contains(QStringLiteral("Hysteria2")) &&
        !controller.unavailableProtocolMessages().front().contains(QStringLiteral("access_denied")),
        "optional engine reason was hidden or leaked its diagnostic code");
    controller.stop();
    expect(!controller.canDisconnect() && service->disconnects == 1 && service->releases == 1 && service->statuses >= 2,
        "Stop did not explicitly disconnect, release and confirm an incompatible live service session");
}

void serviceDisconnectRetriesBusyWithoutCreatingAnotherSession()
{
    const auto service = std::make_shared<ServiceSessionObservation>();
    service->busyDisconnects = 2;
    ApplicationController controller;
    controller.setSessionControlClientFactory([service] { return std::make_unique<ExistingServiceSessionClient>(service); });
    waitUntilCondition([&] { return controller.canDisconnect(); }, "busy Stop fixture never discovered session");
    expect(controller.disconnectServiceAndConfirm() && service->disconnects == 3 && service->releases == 1 &&
        !controller.canDisconnect(), "CLI Stop did not retry two busy replies and confirm cleanup");
}

struct ExitCancellationObservation {
    std::atomic<int> posts{0};
    std::atomic<bool> returnedLateSelection{false};
};

class ExitCancellationRuntime final : public IClientLifecycleRuntime {
public:
    explicit ExitCancellationRuntime(std::shared_ptr<ExitCancellationObservation> observation)
        : observation_(std::move(observation)) {}

    ClientLifecycleSnapshot bootstrap() override { return applicationRefreshProfile(42U); }
    bool exitsRefreshEnabled() const noexcept override { return true; }
    std::optional<devour::client::DeviceExits> refreshExits() override
    {
        return devour::client::DeviceExits{.available = true, .current = "pol",
            .options = {{.code = "pol"}, {.code = "ams"}}};
    }
    void setOperationRequestControl(const devour::client::ClientApiRequestControl& control) override
    {
        control_ = control;
    }
    devour::client::ClientApiResult<devour::client::DeviceExits> selectExit(const std::string& code) override
    {
        ++observation_->posts;
        const auto retry = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!control_.stopToken.stop_requested() && std::chrono::steady_clock::now() < retry)
            QThread::msleep(2);
        if (!control_.stopToken.stop_requested()) ++observation_->posts;
        // Model a success already on its way to the UI when Stop arrives.
        auto selection = refreshExits();
        selection->current = code;
        observation_->returnedLateSelection = true;
        return {.value = std::move(selection)};
    }

private:
    std::shared_ptr<ExitCancellationObservation> observation_;
    devour::client::ClientApiRequestControl control_;
};

void explicitConnectionActionsCancelExitSwitch()
{
    for (const auto action : {QStringLiteral("Stop"), QStringLiteral("Cancel"), QStringLiteral("Disconnect")}) {
        const auto observation = std::make_shared<ExitCancellationObservation>();
        ApplicationController controller([observation] {
            return std::make_unique<ExitCancellationRuntime>(observation);
        });
        if (action == QStringLiteral("Disconnect")) {
            const auto service = std::make_shared<ServiceSessionObservation>();
            controller.setSessionControlClientFactory([service] {
                return std::make_unique<ExistingServiceSessionClient>(service);
            });
        }
        controller.startClientLifecycle();
        waitUntilCondition([&] { return controller.exits().value(QStringLiteral("available")).toBool(); },
            "initial exit list was not published");
        int changes = 0;
        QObject::connect(&controller, &ApplicationController::clientLifecycleChanged, &controller, [&] { ++changes; });
        controller.selectExit(QStringLiteral("ams"));
        expect(changes > 0 && controller.exits().value(QStringLiteral("pendingCode")).toString() == QStringLiteral("ams") &&
            controller.exits().value(QStringLiteral("busy")).toBool(), "shared exit switch state lost the new page's pending target");
        waitUntilCondition([&] { return observation->posts == 1; }, "exit switch never posted");
        const auto beforeStop = changes;
        if (action == QStringLiteral("Stop")) controller.stop();
        else if (action == QStringLiteral("Cancel")) controller.cancelConnection();
        else expect(controller.disconnectServiceAndConfirm(), "fixture Disconnect was not service-confirmed");
        expect(changes > beforeStop && controller.exits().value(QStringLiteral("pendingCode")).toString().isEmpty() &&
            !controller.exits().value(QStringLiteral("busy")).toBool(), "cancellation left an active pending row");
        waitUntilCondition([&] { return observation->returnedLateSelection.load(); }, "switch worker ignored cancellation");
        QEventLoop settle;
        QTimer::singleShot(50, &settle, &QEventLoop::quit);
        settle.exec();
        expect(observation->posts == 1 && controller.exits().value(QStringLiteral("current")).toString() == QStringLiteral("pol"),
            "explicit connection action allowed another POST or a late selection");
    }
}

struct StopConfirmationObservation {
    bool applicationPolicyAvailable{false};
    std::atomic<bool> connectUnavailable{false};
    std::mutex applicationPolicyMutex;
    devour::agent::SplitTunnelPolicy retainedPolicy;
    std::atomic<int> mismatchedConnects{0};
    std::atomic<int> disconnects{0}, releases{0}, statuses{0}, protectionReads{0}, connects{0}, typedReleases{0}, localHealthReads{0};
    bool supportsProtectedReconnect{false};
    bool cleanupFails{false};
    bool disconnectReplyLost{false};
    bool typedReleaseFails{false};
    bool ownerReleaseCleanupPending{false};
    devour::agent::protection::ProtectionError ownerReleaseError{
        devour::agent::protection::ProtectionError::CleanupRequired};
    std::atomic<devour::agent::OwnerStopCleanup> ownerStopCleanup{devour::agent::OwnerStopCleanup::None};
    std::atomic<bool> stopTrafficReleaseProven{true};
    bool holdOwnerStopReply{false};
    std::atomic<bool> releaseHeldStopReply{false};
    std::atomic<bool> holdDiscoveryReply{false}, discoveryReplyEntered{false};
    std::atomic<bool> discoveryUnavailable{false};
    std::atomic<bool> hideOwnerStopWatermark{false};
    // The service answers its owner lane but not ordinary requests.
    std::atomic<bool> ordinaryLaneSilent{false};
    std::atomic<int> silentOrdinaryReads{0};
    // Releases that never reach the service.
    std::atomic<int> loseReleases{0}, lostReleases{0};
    // The owner lane reports outstanding DNS cleanup this way.
    std::atomic<bool> ownerLaneCleanupRequired{false};
    std::chrono::milliseconds stopSettling{550};
    std::atomic<bool> heldStopPublished{false};
    bool holdStopBeforePublication{false};
    bool delayStopConfirmation{false};
    std::chrono::steady_clock::time_point stopConfirmationReady{};
    int invalidReleaseProof{-1};
    devour::agent::LocalAgentSessionResult session{
        .state = devour::agent::LocalAgentConnectionState::Connected,
        .selection = devour::agent::LocalAgentSessionSelection{
            .profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222",
            .manifestVersion = 42U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}};
    devour::agent::ProtectionSnapshot protection{
        .available = true,
        .mode = devour::agent::protection::ProtectionMode::Strict,
        .phase = devour::agent::protection::ProtectionPhase::DisconnectedProtected,
        .generation = {.machineSessionId = {1U}, .value = 2U},
        .observed = devour::agent::ProtectionObservation::Protected,
        .error = devour::agent::protection::ProtectionError::None,
    };
};

// Legacy control reproduces the incident's cleanup failure and Strict refusal.
// Explicit user Stop must instead use the authenticated typed Release receipt.
class StopConfirmationClient final : public devour::agent::ILocalAgentClient {
public:
    explicit StopConfirmationClient(std::shared_ptr<StopConfirmationObservation> value)
        : value_(std::move(value)) {}
    devour::agent::LocalAgentCapabilities capabilities() override
    { return {.available = true, .applicationSplitTunnelAvailable = value_->applicationPolicyAvailable}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override { return {}; }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    {
        ++value_->statuses;
        if (value_->discoveryUnavailable) return {.error = devour::agent::LocalAgentError::Unavailable};
        const auto session = value_->session;
        if (value_->holdDiscoveryReply) {
            value_->discoveryReplyEntered = true;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(4);
            while (value_->holdDiscoveryReply && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return session;
    }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string) override
    {
        ++value_->disconnects;
        if (value_->disconnectReplyLost) return {.error = devour::agent::LocalAgentError::Unavailable};
        if (value_->cleanupFails) {
            value_->session.error = devour::agent::LocalAgentError::Rejected;
            value_->session.sessionError = devour::agent::LocalAgentSessionError::CleanupFailure;
            value_->session.adapterErrorCode = "cleanup_required";
            value_->session.state = devour::agent::LocalAgentConnectionState::CleanupRequired;
            return value_->session;
        }
        value_->session = {};
        return {};
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    {
        ++value_->releases;
        return {.error = devour::agent::LocalAgentError::Rejected,
            .sessionError = devour::agent::LocalAgentSessionError::RecoveryRequired,
            .state = devour::agent::LocalAgentConnectionState::Disconnected};
    }
    devour::agent::ProtectionSnapshot protectionStatus() override
    {
        if (value_->ordinaryLaneSilent) {
            ++value_->silentOrdinaryReads;
            // The real request blocks until its own or its caller's limit.
            std::this_thread::sleep_until((std::min)(devour::diagnostics::currentRequestDeadline,
                std::chrono::steady_clock::now() + std::chrono::seconds(3)));
            return {};
        }
        return currentProtection();
    }
    devour::agent::ProtectionSnapshot protectionStatusForOwnerRelease() override
    {
        auto snapshot = currentProtection();
        // Like the real lane, which never claims a fresh native observation.
        if (value_->ordinaryLaneSilent) snapshot.observed = devour::agent::ProtectionObservation::Unknown;
        if (value_->ownerLaneCleanupRequired &&
            snapshot.ownerStopCleanup == devour::agent::OwnerStopCleanup::Retrying)
            snapshot.error = devour::agent::protection::ProtectionError::CleanupRequired;
        return snapshot;
    }
    devour::agent::ProtectionSnapshot currentProtection()
    {
        ++value_->protectionReads;
        if (value_->discoveryUnavailable) return {};
        auto snapshot = value_->protection;
        using namespace devour::agent::protection;
        if (value_->delayStopConfirmation && value_->stopConfirmationReady != std::chrono::steady_clock::time_point{}) {
            const bool settled = std::chrono::steady_clock::now() >= value_->stopConfirmationReady;
            snapshot.phase = settled ? ProtectionPhase::IdleOpen : ProtectionPhase::RecoveryProtected;
            snapshot.error = settled ? ProtectionError::None : ProtectionError::DurableWriteRequired;
            snapshot.ownerStopCleanup = settled ? devour::agent::OwnerStopCleanup::None : devour::agent::OwnerStopCleanup::Retrying;
            return snapshot;
        }
        if (snapshot.lastOwnerStop == snapshot.generation && !value_->stopTrafficReleaseProven) {
            if (snapshot.mode == ProtectionMode::NoBlocking)
                snapshot.observed = devour::agent::ProtectionObservation::Unknown;
            else
                snapshot.phase = ProtectionPhase::RecoveryProtected;
        }
        if (snapshot.lastOwnerStop == snapshot.generation && snapshot.phase == ProtectionPhase::IdleOpen)
            snapshot.ownerStopCleanup = value_->ownerStopCleanup;
        if (value_->hideOwnerStopWatermark) snapshot.lastOwnerStop.reset();
        return snapshot;
    }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation, std::string) override
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        if (value_->supportsProtectedReconnect && operation == ProtectionOperation::DisconnectProtected) {
            ++value_->disconnects;
            ++value_->protection.generation.value;
            value_->session = {};
            auto retained = value_->protection;
            retained.reconnectEpoch = retained.generation;
            return retained;
        }
        if (value_->loseReleases > 0) {
            --value_->loseReleases;
            ++value_->lostReleases;
            return {};
        }
        ++value_->typedReleases;
        expect(operation == ProtectionOperation::Release && mutation.expected == value_->protection.generation,
            "Stop did not use a fresh generation for typed Release");
        auto released = value_->protection;
        if (value_->holdStopBeforePublication) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(8);
            while (!value_->releaseHeldStopReply && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        if (value_->ownerReleaseCleanupPending) {
            std::this_thread::sleep_for(std::chrono::milliseconds(80));
            ++released.generation.value;
            released.lastOwnerStop = released.generation;
            released.phase = ProtectionPhase::RecoveryProtected;
            released.observed = ProtectionObservation::Open;
            released.error = value_->ownerReleaseError;
            value_->protection = released;
            // The serial lane proves routes and DNS released before its first
            // status poll, while the journal still has cleanup debt.
            value_->protection.phase = ProtectionPhase::IdleOpen;
            value_->session = {.error = LocalAgentError::Rejected,
                .sessionError = LocalAgentSessionError::CleanupFailure,
                .adapterErrorCode = "cleanup_required", .state = LocalAgentConnectionState::CleanupRequired};
            return released;
        }
        if (value_->typedReleaseFails) { released.error = ProtectionError::CleanupRequired; return released; }
        ++released.generation.value;
        released.phase = ProtectionPhase::IdleOpen;
        released.observed = ProtectionObservation::Open;
        released.error = ProtectionError::None;
        released.lanRestoreRequired = false;
        if (value_->holdStopBeforePublication) {
            released.lastOwnerStop = released.generation;
            value_->protection = released;
            value_->session = {};
            value_->heldStopPublished = true;
            return released;
        }
        if (value_->delayStopConfirmation) {
            value_->stopConfirmationReady = std::chrono::steady_clock::now() + value_->stopSettling;
            released.lastOwnerStop = released.generation;
            value_->protection = released;
            value_->session = {};
            released.phase = ProtectionPhase::RecoveryProtected;
            released.error = ProtectionError::DurableWriteRequired;
            released.lastOwnerStop.reset(); // The legacy mutation reply omits the watermark.
            return released;
        }
        if (value_->holdOwnerStopReply) {
            released.lastOwnerStop = released.generation;
            value_->protection = released;
            value_->session = {};
            const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(12);
            while (!value_->releaseHeldStopReply && std::chrono::steady_clock::now() < until)
                std::this_thread::sleep_for(std::chrono::milliseconds(10));
            return {}; // The accepted service mutation lost its reply.
        }
        switch (value_->invalidReleaseProof) {
        case 0: released.phase = ProtectionPhase::DisconnectedProtected; released.observed = ProtectionObservation::Protected; break;
        case 1: released.available = false; break;
        case 2: released.phase = ProtectionPhase::OnlineProtected; released.observed = ProtectionObservation::Protected; break;
        case 3: released.observed = ProtectionObservation::Unknown; break;
        case 4: released.error = ProtectionError::RecoveryRequired; break;
        case 5: released.lanRestoreRequired = true; break;
        case 6: released.generation = {}; break;
        case 7: released.mode = ProtectionMode::Normal; break;
        default: value_->protection = released; value_->session = {}; break;
        }
        return released;
    }
    devour::agent::LocalAgentSessionResult connectSession(
        devour::agent::LocalAgentSessionSelection selection, std::string) override
    {
        ++value_->connects;
        if (value_->connectUnavailable) return {.error = devour::agent::LocalAgentError::Unavailable};
        if (value_->cleanupFails) return value_->session;
        value_->protection.phase = devour::agent::protection::ProtectionPhase::OnlineProtected;
        value_->protection.observed = devour::agent::ProtectionObservation::Protected;
        value_->session = {.state = devour::agent::LocalAgentConnectionState::Connected,
            .selection = std::move(selection)};
        return value_->session;
    }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection,
        std::string key, devour::agent::SplitTunnelPolicy policy) override
    {
        if (value_->applicationPolicyAvailable && !value_->connectUnavailable) {
            const std::lock_guard lock(value_->applicationPolicyMutex);
            if (policy != value_->retainedPolicy) {
                ++value_->mismatchedConnects;
                return {.error = devour::agent::LocalAgentError::Rejected};
            }
        }
        return connectSession(std::move(selection), std::move(key));
    }
    devour::agent::LocalAgentResult setSplitTunnelPolicy(devour::agent::SplitTunnelPolicy policy) override
    {
        if (!value_->applicationPolicyAvailable) return {.error = devour::agent::LocalAgentError::CapabilityUnavailable};
        const std::lock_guard lock(value_->applicationPolicyMutex);
        value_->retainedPolicy = std::move(policy);
        return {};
    }
    devour::agent::LocalAgentHealthResult sessionHealth() override
    {
        if (!value_->session.selection || !value_->session.succeeded())
            return {.error = devour::agent::LocalAgentError::Rejected};
        return {.snapshot = devour::agent::LocalAgentHealthSnapshot{
            .selection = *value_->session.selection, .engineHealthy = true,
            .nativeAuthenticated = true, .rxObserved = true, .dnsHealthy = true,
            .egressProbeHealthy = true}};
    }
    devour::agent::LocalAgentHealthResult counterHealth() override { return sessionHealth(); }
private:
    std::shared_ptr<StopConfirmationObservation> value_;
};

class StopConfirmationIds final : public devour::client::IRequestIdGenerator {
public:
    std::string nextUuid() override { return "stop-confirmation-" + std::to_string(++next_); }
private:
    unsigned next_{0U};
};

struct StopConfirmationBridge {
    explicit StopConfirmationBridge(const std::shared_ptr<StopConfirmationObservation>& value) : client(value) {}
    StopConfirmationClient client;
    StopConfirmationIds ids;
};

std::unique_ptr<ApplicationController> applicationWithStopConfirmation(
    const std::shared_ptr<StopConfirmationObservation>& value)
{
    const auto runtime = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    const auto bridge = std::make_shared<StopConfirmationBridge>(value);
    const auto profile = applicationRefreshProfile(42U);
    auto controller = std::make_unique<ApplicationController>(
        [profile, runtime] { return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime); },
        [bridge](devour::agent::LocalAgentVpnProfileBinding binding) {
            return std::make_unique<devour::agent::LocalAgentVpnAgent>(
                std::move(binding), bridge->client, bridge->ids);
        }, persistenceFactory(network));
    controller->setForeignVpnSourceForTesting([] { return QString{}; });
    return controller;
}

#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
void productionWrapperExplicitStopRetiresAmbiguousReceipt()
{
    const auto service = std::make_shared<StopConfirmationObservation>();
    const auto runtime = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    const auto profile = applicationRefreshProfile(42U);
    devour::failover::IVpnAgent* owned = nullptr;
    ApplicationController controller([profile, runtime] {
        return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime);
    }, [service, &owned](devour::agent::LocalAgentVpnProfileBinding binding) {
        auto wrapper = devour::app::makeLocalAgentVpnAgentForClient(
            std::move(binding), std::make_unique<StopConfirmationClient>(service));
        owned = wrapper.get();
        return wrapper;
    }, persistenceFactory(network));
    controller.setForeignVpnSourceForTesting([] { return QString{}; });
    controller.startClientLifecycle();
    waitUntilCondition([&] { return controller.canStart(); }, "production wrapper profile was not ready");
    controller.setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    waitUntilCondition([&] { return controller.online(); }, "production wrapper did not adopt active service session");
    service->disconnectReplyLost = true;
    owned->disconnect();
    expect(!owned->adoptServiceOwnedCleanup(false, false), "wrapper fixture did not retain its ambiguous cleanup receipt");
    const auto oldDisconnects = service->disconnects.load();
    controller.stop();
    expect(controller.connectionState() == "Disconnected" && controller.canStart() && !controller.canDisconnect() &&
        !controller.online() && !controller.offlineProtected() && controller.serviceDisconnectError().isEmpty() &&
        service->typedReleases == 1 && service->disconnects == oldDisconnects && service->releases == 0,
        "production wrapper failed to forward explicit release and retire the old cleanup receipt");
    network->events.networkChanged = true;
    network->scope.scopeId = std::string(64U, 'b');
    controller.processNetworkChangeForTesting();
    controller.pollHealthForTesting();
    expect(service->connects == 0, "completed production Stop reconnected without a new user Start");
    service->disconnectReplyLost = false;
    controller.start();
    expect(controller.online() && service->connects == 1, "production wrapper replayed old cleanup instead of a fresh Start");
    controller.stop();
    expect(!controller.canDisconnect() && service->typedReleases == 2 && service->disconnects == oldDisconnects,
        "later production Stop retained the active handle or replayed legacy cleanup");
    controller.shutdownForTesting();
}
#endif

#ifdef _WIN32
void lostApplicationReceiptReconcilesAfterAutomaticReconnect()
{
    using namespace devour;
    QTemporaryDir directory;
    expect(directory.isValid(), "could not isolate application policy settings");
    const auto shared = std::make_shared<app::SplitTunnelSettings>();
    app::SplitTunnelController split(shared, {.settingsFile = directory.filePath("split.ini")});
    auto* draft = qobject_cast<app::ApplicationSplitDraft*>(split.applicationDraft());
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->session = {};
    service->applicationPolicyAvailable = true;
    const auto runtime = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto profile = applicationRefreshProfile(42U);
    profile.connectionCandidates.front().protocol = "xray_client";
    ApplicationController controller([profile, runtime] {
        return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime);
    }, [service, shared](agent::LocalAgentVpnProfileBinding binding) {
        return app::makeLocalAgentVpnAgentForClient(std::move(binding),
            std::make_unique<StopConfirmationClient>(service), shared);
    }, persistenceFactory(network));
    controller.setForeignVpnSourceForTesting([] { return QString{}; });
    QObject::connect(&controller, &ApplicationController::connectionChanged, &split, [&] {
        split.setApplicationConnectionState(controller.canDisconnect() || controller.stopping(),
            controller.online() && !controller.stopping());
    });
    split.setApplicationProtocol(QStringLiteral("xray_client"));
    auto admit = app::makeSplitTunnelPolicyAdmission(std::make_shared<StopConfirmationClient>(service));
    split.setPolicyAdmission([&](const auto& policy) {
        return app::SplitTunnelController::agentPolicyError(admit(policy).error);
    });
    expect(draft && draft->addExecutable("C:\\Apps\\first.exe").isEmpty() &&
        split.requestApplicationsEnabled(true).isEmpty(), "could not save the initial application policy");
    const auto saved = shared->policy();
    controller.startClientLifecycle();
    waitUntilCondition([&] { return controller.canStart(); }, "application recovery profile was not ready");
    controller.start();
    const auto retainedPolicy = [&] {
        const std::lock_guard lock(service->applicationPolicyMutex);
        return service->retainedPolicy;
    };
    expect(controller.online() && retainedPolicy() == saved && service->mismatchedConnects == 0,
        "initial Connect omitted the saved policy");
    split.setApplicationRoutingCapabilities({.available = true, .applicationSplitTunnelAvailable = true,
        .liveApplicationPolicyAvailable = true});
    std::vector<agent::SplitTunnelPolicy> liveRequests;
    split.setLiveApplicationPolicyAdmission([&](const auto& policy) {
        liveRequests.push_back(policy);
        expect(liveRequests.size() == 1U && admit(policy).succeeded(), "fixture did not commit the edit");
        service->connectUnavailable = true;
        controller.submitHealthSampleForTesting(failover::HealthSnapshot::hardFailureSample());
        return QStringLiteral("pending");
    }, [&](const auto& policy) {
        if (service->mismatchedConnects == 0) return QStringLiteral("pending");
        expect(!controller.online() && controller.canDisconnect(), "receipt replay did not use the offline policy path");
        liveRequests.push_back(policy);
        return app::SplitTunnelController::agentPolicyError(admit(policy).error);
    });
    expect(draft->addExecutable("C:\\Apps\\browser.exe") == "pending" &&
        controller.canDisconnect() && !controller.online() && split.liveApplicationPolicyRecoveryPending() &&
        shared->validationError().empty() && shared->policy() == saved && liveRequests.size() == 1U &&
        draft->clear() == "busy", "offline receipt loss fenced Connect, replayed the edit, or ungated edits");
    service->connectUnavailable = false;
    network->events.networkChanged = true;
    network->scope.scopeId = std::string(64U, 'b');
    controller.processNetworkChangeForTesting();
    controller.pollHealthForTesting();
    waitUntilCondition([&] { return controller.online() && !split.liveApplicationPolicyRecoveryPending(); },
        "automatic recovery did not bind the acknowledged replay", 11000);
    expect(service->mismatchedConnects > 0 && liveRequests.size() == 2U && liveRequests[0] == liveRequests[1] &&
        retainedPolicy() == liveRequests[0] && shared->policy() == liveRequests[0] &&
        draft->entries() == QStringList{QStringLiteral("C:\\Apps\\first.exe"), QStringLiteral("C:\\Apps\\browser.exe")} &&
        app::ApplicationSplitDraft(directory.filePath("split.ini")).entries() == draft->entries() &&
        !split.mutationPending() && service->typedReleases == 0 && service->releases == 0,
        "automatic recovery did not persist the identical committed edit and reconnect without Stop");
    controller.shutdownForTesting();
}
#endif


#if defined(__linux__) && !defined(__ANDROID__)
struct LinuxOwnedSessionFixture {
    std::shared_ptr<StopConfirmationObservation> service = std::make_shared<StopConfirmationObservation>();
    std::atomic_bool available{true};
    bool reportMissingActiveSession{false};
    std::atomic<int> cancellations{0};
    std::atomic<int> stopAttempts{0};
    std::optional<devour::agent::SplitTunnelPolicy> receivedConnectPolicy;
};

// A real Linux production wrapper must adopt with legacy authenticated
// session control alone: this fixture deliberately has no ProtectionStatus.
class LinuxOwnedSessionClient final : public devour::agent::ILocalAgentClient {
public:
    explicit LinuxOwnedSessionClient(std::shared_ptr<LinuxOwnedSessionFixture> fixture)
        : fixture_(std::move(fixture)), legacy_(fixture_->service) {}
    devour::agent::LocalAgentCapabilities capabilities() override
    { return {.available = fixture_->available.load(), .admissionError = fixture_->available
        ? devour::agent::LocalAgentError::None : devour::agent::LocalAgentError::Unavailable}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest request) override
    { return legacy_.stageProfile(std::move(request)); }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    { return fixture_->available ? legacy_.sessionStatus() : devour::agent::LocalAgentSessionResult{.error = devour::agent::LocalAgentError::Unavailable}; }
    devour::agent::LocalAgentHealthResult sessionHealth() override
    {
        using namespace devour::agent;
        if (!fixture_->available) return {.error = LocalAgentError::Unavailable};
        if (fixture_->reportMissingActiveSession && !fixture_->service->session.selection)
            return {.sessionError = LocalAgentSessionError::ProfileUnavailable, .adapterErrorCode = "no_active_linux_session"};
        return legacy_.sessionHealth();
    }
    devour::agent::LocalAgentHealthResult counterHealth() override { return sessionHealth(); }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection, std::string key) override
    { return legacy_.connectSession(std::move(selection), std::move(key)); }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection,
        std::string key, devour::agent::SplitTunnelPolicy policy) override
    {
        fixture_->receivedConnectPolicy = std::move(policy);
        return legacy_.connectSession(std::move(selection), std::move(key));
    }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string key) override
    {
        ++fixture_->stopAttempts;
        if (!fixture_->available) return {.error = devour::agent::LocalAgentError::Unavailable};
        return legacy_.disconnectSession(std::move(key));
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    {
        if (!fixture_->available) return {.error = devour::agent::LocalAgentError::Unavailable};
        ++fixture_->service->releases;
        fixture_->service->session = {};
        return {};
    }
    devour::agent::LocalAgentResult cancelConnect() override
    { ++fixture_->cancellations; return {}; }
    // As LinuxSystemBusAgentClient after the agent's authenticated
    // CapabilityUnavailable for ProtectionStatus.
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return true; }
private:
    std::shared_ptr<LinuxOwnedSessionFixture> fixture_;
    StopConfirmationClient legacy_;
};

void linuxProductionPrepareBindsCurrentRoutingPolicy()
{
    using namespace devour;
    const auto profile = applicationRefreshProfile(42U);
    auto candidate = profile.connectionCandidates.front();
    candidate.protocol = "xray_client";
    const agent::SplitTunnelPolicy policy{
        .routingRulesEnabled = true,
        .routingRules = {{.action = agent::RoutingRuleAction::Block, .domains = {"domain:example.org"}}},
    };

    for (const bool recovery : {false, true}) {
        const auto fixture = std::make_shared<LinuxOwnedSessionFixture>();
        fixture->service->session = {};
        const auto settings = std::make_shared<app::SplitTunnelSettings>();
        auto wrapper = app::makeLocalAgentVpnAgentForClient(*profile.connectionProfile,
            std::make_unique<LinuxOwnedSessionClient>(fixture), settings);
        wrapper->enableKillSwitch();
        app::ResponsiveTunnelAgent responsive(*wrapper);
        const auto prepare = [&] {
            return recovery ? responsive.prepareForRecovery(candidate) : responsive.prepare(candidate);
        };

        settings->set(policy);
        expect(prepare().prepared() && fixture->service->connects == 1 &&
            fixture->receivedConnectPolicy == policy,
            "responsive Linux prepare omitted the saved routing rules from Connect");

        settings->set(policy, "invalid routing rules");
        expect(prepare().errorCode == "split_policy_invalid" &&
            responsive.prepareStandby(candidate).errorCode == "split_policy_invalid" &&
            fixture->service->connects == 1,
            "Linux prepare accepted an invalid policy snapshot");
    }
}

void linuxProductionWrapperForwardsExactReadOnlyAdoption()
{
    const auto profile = applicationRefreshProfile(42U);
    const auto fixture = std::make_shared<LinuxOwnedSessionFixture>();
    auto wrapper = devour::app::makeLocalAgentVpnAgentForClient(*profile.connectionProfile,
        std::make_unique<LinuxOwnedSessionClient>(fixture));
    auto* multi = dynamic_cast<devour::failover::IMultiTunnelAgent*>(wrapper.get());
    auto* session = dynamic_cast<devour::agent::ILocalAgentSessionControl*>(wrapper.get());
    expect(multi && session, "Linux production wrapper hides native session interfaces");
    expect(!multi->activeTunnel(), "wrapper construction mutated the service session");
    const auto sequence = session->acceptedConnectSequence();
    expect(session->adoptServiceSession(fixture->service->session, profile.connectionCandidates) &&
        session->adoptServiceSession(fixture->service->session, profile.connectionCandidates, std::nullopt),
        "Linux wrapper did not forward both exact adoption overloads");
    expect(multi->activeTunnel() && multi->tunnels().size() == 1U &&
        session->acceptedConnectSequence() == sequence && fixture->service->connects == 0,
        "read-only Linux adoption created a connection or renewed its health lifetime");
    session->cancelPendingConnect();
    expect(fixture->cancellations == 1, "Linux wrapper lost independent cancellation");
    for (int field = 0; field != 4; ++field) {
        auto invalid = fixture->service->session;
        if (field == 0) invalid.selection->profileId = "33333333-3333-4333-8333-333333333333";
        if (field == 1) invalid.selection->deviceId = "33333333-3333-4333-8333-333333333333";
        if (field == 2) ++invalid.selection->manifestVersion;
        if (field == 3) invalid.selection->candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        auto fresh = devour::app::makeLocalAgentVpnAgentForClient(*profile.connectionProfile,
            std::make_unique<LinuxOwnedSessionClient>(fixture));
        auto* freshSession = dynamic_cast<devour::agent::ILocalAgentSessionControl*>(fresh.get());
        auto* freshMulti = dynamic_cast<devour::failover::IMultiTunnelAgent*>(fresh.get());
        expect(freshSession && freshMulti && !freshSession->adoptServiceSession(invalid, profile.connectionCandidates) && !freshMulti->activeTunnel(),
            "Linux production wrapper adopted a mismatched service identity");
    }
    const auto heldHandle = multi->activeTunnel();
    auto renewed = *profile.connectionProfile;
    ++renewed.manifestVersion;
    ++fixture->service->session.selection->manifestVersion;
    expect(session->advanceProfile(renewed) && multi->activeTunnel() == heldHandle &&
        multi->health(*heldHandle).isOnline(), "Linux wrapper did not advance live health to the renewed profile");
    expect(fixture->service->connects == 0 && fixture->service->disconnects == 0 &&
        fixture->service->releases == 0, "Linux discovery or renewal mutated a native lifetime");
}

void linuxProductionAdoptionAndOutageUseIndependentAuthenticatedDiscovery()
{
    const auto fixture = std::make_shared<LinuxOwnedSessionFixture>();
    const auto runtime = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    const auto profile = applicationRefreshProfile(42U);
    ApplicationController controller([profile, runtime] {
        return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime);
    }, [fixture](devour::agent::LocalAgentVpnProfileBinding binding) {
        return devour::app::makeLocalAgentVpnAgentForClient(std::move(binding),
            std::make_unique<LinuxOwnedSessionClient>(fixture));
    }, persistenceFactory(network));
    controller.setForeignVpnSourceForTesting([] { return QString{}; });
    controller.startClientLifecycle();
    waitUntilCondition([&] { return controller.canStart(); }, "Linux profile not ready");
    controller.setSessionControlClientFactory([fixture] { return std::make_unique<LinuxOwnedSessionClient>(fixture); });
    waitUntilCondition([&] { return controller.online(); }, "Linux production wrapper did not adopt agent-owned session without ProtectionStatus");
    expect(fixture->service->connects == 0, "Linux restart replayed Connect instead of adoption");
    fixture->available = false;
    controller.pollHealthForTesting();
    waitUntilCondition([&] { return !controller.online(); }, "Linux agent outage retained stale Online", 12000);
    expect(fixture->service->connects == 0 && fixture->service->disconnects == 0,
        "read-only Linux outage discovery changed native connection state");
    fixture->available = true;
    controller.pollHealthForTesting();
    waitUntilCondition([&] { return controller.online(); }, "Linux surviving agent session was not rediscovered", 12000);
    expect(fixture->service->connects == 0, "Linux outage recovery created another session");
    controller.stop();
    expect(!controller.online() && !controller.canDisconnect() && fixture->service->disconnects == 1 &&
        fixture->service->releases == 1 && fixture->service->typedReleases == 0,
        "Linux adopted session did not retain exact legacy owner Stop cleanup: online=" +
        std::to_string(controller.online()) + " canDisconnect=" + std::to_string(controller.canDisconnect()) +
        " disconnects=" + std::to_string(fixture->service->disconnects.load()) +
        " releases=" + std::to_string(fixture->service->releases.load()) +
        " typedReleases=" + std::to_string(fixture->service->typedReleases.load()) +
        " state=" + controller.connectionState().toStdString() +
        " error=" + controller.serviceDisconnectError().toStdString());
    controller.shutdownForTesting();
}

void linuxDesktopSignInRestoresRetainedConnectionAfterLateNetwork(
    const bool retiredEntry, const bool replacementHasPinnedProtocol = true)
{
    using namespace devour;
    QTemporaryDir directory;
    expect(directory.isValid(), "Linux desktop intent fixture directory is unavailable");
    const auto settingsFile = directory.filePath(QStringLiteral("desktop.ini"));
    const auto fixture = std::make_shared<LinuxOwnedSessionFixture>();
    const auto network = std::make_shared<NetworkObservation>();
    auto profile = applicationRefreshProfile(42U);
    profile.connectionExitRegion = "pol";
    profile.connectionCandidates.push_back({
        .id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc", .entryCode = "enx_02",
        .protocol = "xray_client", .priority = 1});
    const auto split = std::make_shared<app::SplitTunnelSettings>();
    const agent::SplitTunnelPolicy policy{
        .routingRulesEnabled = true,
        .routingRules = {{.action = agent::RoutingRuleAction::Direct, .domains = {"domain:example.org"}}},
    };
    split->set(policy);
    fixture->service->session = {};
    const auto openDesktop = [&]() {
        const auto runtime = std::make_shared<ApplicationRefreshObservation>();
        auto controller = std::make_unique<ApplicationController>([profile, runtime] {
            return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime);
        }, [fixture, split](agent::LocalAgentVpnProfileBinding binding) {
            return app::makeLocalAgentVpnAgentForClient(std::move(binding),
                std::make_unique<LinuxOwnedSessionClient>(fixture), split);
        }, persistenceFactory(network));
        controller->setForeignVpnSourceForTesting([] { return QString{}; });
        controller->enableDesktopConnectionIntent(settingsFile);
        controller->setSessionControlClientFactory([fixture] { return std::make_unique<LinuxOwnedSessionClient>(fixture); });
        controller->startClientLifecycle();
        return controller;
    };
    {
        const auto desktop = openDesktop();
        waitUntilCondition([&] { return desktop->canStart(); }, "original Linux desktop did not become ready");
        expect(desktop->setManagedProtocolPin(QStringLiteral("xray")) &&
            desktop->setEntryPool({QStringLiteral("enx_02")}), "fixture could not select the original Linux route");
        desktop->start();
        waitUntilCondition([&] { return desktop->online(); }, "original Linux desktop did not connect");
    }
    expect(QSettings(settingsFile, QSettings::IniFormat).contains(QStringLiteral("runtime/desktopConnectionIntent")),
        "passive session end erased the Linux request");
    auto selection = fixture->service->session.selection;
    expect(selection.has_value(), "original Linux route has no selection");
    if (retiredEntry) {
        ++profile.connectionProfile->manifestVersion;
        auto& replacement = profile.connectionCandidates.back();
        replacement.id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
        replacement.entryCode = "enx_03";
        if (!replacementHasPinnedProtocol) replacement.protocol = "wg_adaptive";
        selection->manifestVersion = profile.connectionProfile->manifestVersion;
        selection->candidateId = replacement.id;
    }
    fixture->service->session = {};
    const auto connectsBefore = fixture->service->connects.load();
    const auto disconnectsBefore = fixture->service->disconnects.load();
    network->scope = {.status = failover::NetworkScopeStatus::Unavailable};
    {
        const auto desktop = openDesktop();
        desktop->setWindowVisible(false);
        waitUntilCondition([&] { return desktop->clientProfileReady() && !desktop->serviceSessionDiscoveryPending(); },
            "hidden Linux desktop did not finish signed bootstrap while offline");
        expect(fixture->service->connects == connectsBefore, "sign-in attempted to start before underlay was ready");
        network->scope = {.status = failover::NetworkScopeStatus::Available, .scopeId = std::string(64U, 'b')};
        network->events.networkChanged = true;
        desktop->processNetworkChangeForTesting();
        if (!replacementHasPinnedProtocol) {
            waitUntilCondition([&] {
                return desktop->homeActionError() ==
                    QStringLiteral("No server matches the saved connection. Select an available protocol or exit, then connect.");
            }, "unavailable saved protocol did not expose a route error", 7500);
            expect(fixture->service->connects == connectsBefore && !desktop->connectionRequestedForTesting(),
                "Linux sign-in restore ignored the mandatory saved protocol");
            return;
        }
        try {
            waitUntilCondition([&] { return desktop->online(); }, "saved Linux connection did not recover on late network", 7500);
        } catch (...) {
            std::cerr << "Restored intent recorded="
                << QSettings(settingsFile, QSettings::IniFormat).contains(QStringLiteral("runtime/desktopConnectionIntent"))
                << " requested=" << desktop->connectionRequestedForTesting()
                << " profileReady=" << desktop->clientProfileReady()
                << " lifecycleBusy=" << desktop->clientLifecycleBusy()
                << " discoveryPending=" << desktop->serviceSessionDiscoveryPending()
                << " canStart=" << desktop->canStart()
                << " nextRetry=" << desktop->automaticReconnectSeconds()
                << " state=" << desktop->connectionState().toStdString()
                << " statusReads=" << fixture->service->statuses.load()
                << " connects=" << fixture->service->connects.load() << '\n';
            throw;
        }
        expect(fixture->service->connects == connectsBefore + 1 &&
            fixture->service->session.selection == selection &&
            desktop->managedProtocolPin() == QStringLiteral("xray") &&
            fixture->receivedConnectPolicy == policy &&
            fixture->service->disconnects == disconnectsBefore,
            "Linux sign-in restore changed the selection, rules or Stop state");
        desktop->quitDevour();
        waitUntilCondition([&] { return !desktop->stopping() && fixture->service->disconnects == disconnectsBefore + 1; },
            "explicit Linux Quit did not stop the restored connection");
    }
    expect(!QSettings(settingsFile, QSettings::IniFormat).contains(QStringLiteral("runtime/desktopConnectionIntent")),
        "explicit Linux Quit retained a boot request");
    const auto desktop = openDesktop();
    waitUntilCondition([&] { return desktop->canStart(); }, "Linux desktop after Quit did not become ready");
    expect(!desktop->online() && fixture->service->connects == connectsBefore + 1,
        "a prior explicit Quit was replayed as a Linux Connect");
}

void linuxExternalCliStopRetiresRunningDesktopIntent()
{
    using namespace devour;
    struct RestoreApplicationName {
        QString value;
        ~RestoreApplicationName() { QCoreApplication::setApplicationName(value); }
    } restore{QCoreApplication::applicationName()};
    QCoreApplication::setApplicationName(restore.value + QStringLiteral("-ExternalCliStop"));

    const auto fixture = std::make_shared<LinuxOwnedSessionFixture>();
    fixture->service->session = {};
    fixture->reportMissingActiveSession = true;
    const auto network = std::make_shared<NetworkObservation>();
    const auto profile = applicationRefreshProfile(42U);
    const auto runtime = std::make_shared<ApplicationRefreshObservation>();
    ApplicationController desktop([profile, runtime] {
        return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime);
    }, [fixture](agent::LocalAgentVpnProfileBinding binding) {
        return app::makeLocalAgentVpnAgentForClient(std::move(binding),
            std::make_unique<LinuxOwnedSessionClient>(fixture));
    }, persistenceFactory(network));
    const auto clients = [fixture] { return std::make_unique<LinuxOwnedSessionClient>(fixture); };
    desktop.setForeignVpnSourceForTesting([] { return QString{}; });
    desktop.enableDesktopConnectionIntent();
    desktop.setSessionControlClientFactory(clients);
    desktop.startClientLifecycle();
    waitUntilCondition([&] { return desktop.canStart(); }, "Linux desktop did not finish setup");
    desktop.start();
    waitUntilCondition([&] { return desktop.online(); }, "Linux desktop did not connect");
    const auto intent = QStringLiteral("runtime/desktopConnectionIntent");
    expect(QSettings().contains(intent) && fixture->service->connects == 1,
        "Linux desktop did not retain its first Connect request");

    ApplicationController cli(app::ClientLifecycleRuntimeFactory{});
    cli.setSessionControlClientFactory(clients);
    expect(cli.disconnectServiceAndConfirm() && !QSettings().contains(intent),
        "Linux CLI Stop failed before the active desktop observed it");
    desktop.pollHealthForTesting();
    waitUntilCondition([&] { return !desktop.connectionRequestedForTesting() && !desktop.canDisconnect() &&
        !desktop.online() && !desktop.stopping(); }, "Linux GUI kept reconnect authority after explicit CLI Stop", 10'000);
    network->events.networkChanged = true;
    desktop.processNetworkChangeForTesting();
    expect(!QSettings().contains(intent) && fixture->service->connects == 1 && fixture->service->disconnects == 1,
        "retired Linux GUI request rewrote intent, reconnected, or duplicated native Stop");

    desktop.start();
    waitUntilCondition([&] { return desktop.online() && fixture->service->connects == 2; },
        "Linux external Stop fenced a later manual Connect");
    expect(QSettings().contains(intent), "later manual Connect did not persist its new request");

    const auto successorSelection = *fixture->service->session.selection;
    expect(cli.disconnectServiceAndConfirm(), "second CLI Stop was not confirmed");
    const auto successor = clients()->connectSession(successorSelection, "connect-session:successor");
    expect(successor.succeeded(), "fixture could not start a newer service session");
    desktop.pollHealthForTesting();
    waitUntilCondition([&] { return desktop.online() && !desktop.stopping() &&
        !QSettings().contains(QStringLiteral("runtime/desktopOwnerStopPending")); },
        "desktop did not reattach after observing the successor session", 10'000);
    expect(fixture->service->disconnects == 2 && fixture->service->connects == 3 &&
        fixture->service->session.selection == successorSelection,
        "a prior CLI Stop retired a newer Linux service session");
    desktop.shutdownForTesting();
}

void linuxPendingDesktopStopReplaysWithoutTypedProtection()
{
    using namespace devour;
    QTemporaryDir directory;
    expect(directory.isValid(), "Linux desktop Stop fixture directory is unavailable");
    const auto settingsFile = directory.filePath(QStringLiteral("desktop.ini"));
    const auto fixture = std::make_shared<LinuxOwnedSessionFixture>();
    const auto network = std::make_shared<NetworkObservation>();
    const auto profile = applicationRefreshProfile(42U);
    {
        QSettings retained(settingsFile, QSettings::IniFormat);
        retained.setValue(QStringLiteral("runtime/desktopConnectionIntent"), QVariantMap{
            {QStringLiteral("profile"), QString::fromStdString(profile.connectionProfile->profileId)},
            {QStringLiteral("device"), QString::fromStdString(profile.connectionProfile->deviceId)}});
        retained.sync();
    }
    const auto openDesktop = [&]() {
        const auto runtime = std::make_shared<ApplicationRefreshObservation>();
        auto controller = std::make_unique<ApplicationController>([profile, runtime] {
            return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime);
        }, [fixture](agent::LocalAgentVpnProfileBinding binding) {
            return app::makeLocalAgentVpnAgentForClient(std::move(binding),
                std::make_unique<LinuxOwnedSessionClient>(fixture));
        }, persistenceFactory(network));
        controller->setForeignVpnSourceForTesting([] { return QString{}; });
        controller->enableDesktopConnectionIntent(settingsFile);
        controller->setSessionControlClientFactory([fixture] { return std::make_unique<LinuxOwnedSessionClient>(fixture); });
        controller->startClientLifecycle();
        return controller;
    };
    fixture->available = false;
    {
        const auto desktop = openDesktop();
        desktop->quitDevour();
        waitUntilCondition([&] { return fixture->stopAttempts > 0 && !desktop->stopping(); },
            "explicit Linux Quit did not attempt Stop while the agent was unavailable");
    }
    {
        QSettings retained(settingsFile, QSettings::IniFormat);
        expect(retained.value(QStringLiteral("runtime/desktopOwnerStopPending")).toBool() &&
            !retained.contains(QStringLiteral("runtime/desktopConnectionIntent")),
            "unacknowledged Linux Quit failed to fence the saved Connect");
    }
    const auto desktop = openDesktop();
    desktop->setWindowVisible(false);
    fixture->available = true;
    waitUntilCondition([&] {
        return fixture->service->disconnects == 1 && fixture->service->releases == 1 &&
            !QSettings(settingsFile, QSettings::IniFormat).contains(QStringLiteral("runtime/desktopOwnerStopPending"));
    }, "restarted Linux desktop did not replay the native Stop and clear its receipt", 7500);
    expect(fixture->service->connects == 0 && !desktop->online(), "pending Linux Stop allowed a replacement Connect");
}
#endif

#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
void adoptedTunnelOutsideTheRequiredExitIsDropped()
{
    using devour::app::ClientLifecycleIdleHarness;
    // The choice was made while an earlier session kept running.
    ClientLifecycleController choice;
    struct Forget {
        ClientLifecycleController& choice;
        ~Forget() { ClientLifecycleIdleHarness::forgetExits(choice); }
    } forget{choice};
    ClientLifecycleIdleHarness::rememberExits(choice, {.available = true, .current = "one", .options = {
        {.code = "one", .region = "de", .label = "One", .entries = {"enx_01"}, .exactProtocols = {"hysteria2"}}}});
    ClientLifecycleIdleHarness::rememberMode(choice, {.mode = devour::app::ExitMode::Required, .code = "one"});
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->supportsProtectedReconnect = true;
    auto controller = applicationWithStopConfirmation(service);
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return service->disconnects > 0 && !controller->online(); },
        "an adopted tunnel outside the required exit stayed in use");
    expect(controller->connectionRequestedForTesting() && controller->eligibleCandidateCount() == 0 && service->connects == 0,
        "the adopted request was lost or left through another exit");
    controller->stop();
    controller->shutdownForTesting();
}
#endif

class RefusingReleaseAdoptionAgent final : public devour::failover::IVpnAgent,
    public devour::agent::ILocalAgentSessionControl {
public:
    explicit RefusingReleaseAdoptionAgent(std::shared_ptr<StopConfirmationObservation> service) : service_(std::move(service)) {}
    void enableKillSwitch() override { protected_ = true; }
    void disableKillSwitch() override { protected_ = false; }
    bool isKillSwitchEnabled() const override { return protected_; }
    devour::failover::AgentConnectResult connect(const devour::failover::Candidate&) override
    { ++service_->connects; return devour::failover::AgentConnectResult::success(); }
    void disconnect() override {}
    devour::failover::HealthSnapshot health() override
    { ++service_->localHealthReads; return devour::failover::HealthSnapshot::online(); }
    bool adoptServiceOwnedCleanup(const bool retainPrimary, bool) override { return retainPrimary; }
    void cancelPendingConnect() noexcept override {}
    bool adoptServiceSession(const devour::agent::LocalAgentSessionResult&,
        const std::vector<devour::failover::Candidate>&) override { return false; }
    // Explicit release keeps the conservative false default. Retain-primary
    // adoption succeeds so a later OnlineProtected poll exercises resume.
private:
    std::shared_ptr<StopConfirmationObservation> service_;
    bool protected_{false};
};

void failedLocalReleaseAdoptionCannotReportStopOrReconnect()
{
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->protection.mode = devour::agent::protection::ProtectionMode::NoBlocking;
    const auto runtime = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    const auto profile = applicationRefreshProfile(42U);
    ApplicationController controller([profile, runtime] {
        return std::make_unique<ApplicationRefreshRuntime>(profile, profile, runtime);
    }, [service](devour::agent::LocalAgentVpnProfileBinding) {
        return std::make_unique<RefusingReleaseAdoptionAgent>(service);
    }, persistenceFactory(network));
    controller.setForeignVpnSourceForTesting([] { return QString{}; });
    controller.startClientLifecycle();
    waitUntilCondition([&] { return controller.canStart(); }, "refused adoption profile was not ready");
    controller.start();
    expect(controller.online(), "refused adoption fixture never became Online");
    controller.setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    expect(!controller.disconnectServiceAndConfirm() && !controller.serviceDisconnectError().isEmpty() &&
        !controller.online() && !controller.connectionRequestedForTesting() && service->typedReleases == 1,
        "Stop reported success or retained Online after local receipt adoption failed");
    auto* lifecycle = controller.findChild<ClientLifecycleController*>();
    expect(lifecycle != nullptr, "refused adoption fixture lost its lifecycle signal source");
    auto oldOnline = service->protection;
    oldOnline.phase = devour::agent::protection::ProtectionPhase::OnlineProtected;
    oldOnline.observed = devour::agent::ProtectionObservation::Open;
    const auto healthReads = service->localHealthReads.load();
    lifecycle->protectionStatusReceived(oldOnline, lifecycle->subscriptionGeneration(), 1'000'000U);
    expect(!controller.online() && service->localHealthReads == healthReads,
        "read-only OnlineProtected status revived the connection while Stop remained unconfirmed");
    const auto connects = service->connects.load();
    network->events.networkChanged = true;
    network->scope.scopeId = std::string(64U, 'b');
    controller.processNetworkChangeForTesting();
    controller.pollHealthForTesting();
    expect(service->connects == connects && service->protection.mode == devour::agent::protection::ProtectionMode::NoBlocking &&
        service->protection.phase == devour::agent::protection::ProtectionPhase::IdleOpen,
        "failed local adoption reconnected automatically or changed the user's completed NoBlocking Stop");
    controller.shutdownForTesting();
}

void strictServiceStopReleasesProtectionThroughRealBridge()
{
    for (const bool adopted : {false, true}) {
        const auto service = std::make_shared<StopConfirmationObservation>();
        if (!adopted) service->session.selection->manifestVersion = 99U;
        auto controller = applicationWithStopConfirmation(service);
        controller->startClientLifecycle();
        waitUntilCondition([&] { return controller->canStart(); }, "Strict Stop profile was not ready");
        controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        waitUntilCondition([&] { return adopted ? controller->online() : controller->canDisconnect(); },
            "Strict Stop did not discover/adopt its service session");
        expect(!controller->canStart() && controller->online() == adopted,
            "Strict Stop fixture did not exercise the intended adopted/unadopted path");

        controller->stop();
        expect(controller->connectionState() == QStringLiteral("Disconnected") &&
                !controller->offlineProtected() && controller->protectionState() == QStringLiteral("Unprotected") &&
                !controller->online() && controller->canStart() && !controller->connectionRequestedForTesting() &&
                controller->serviceDisconnectError().isEmpty() && controller->homeActionError().isEmpty(),
            "explicit Strict Stop did not settle Disconnected with working Internet");
        expect(service->protectionReads >= 1 && service->typedReleases == 1 && service->disconnects == 0 &&
                service->releases == 0 && service->connects == 0 &&
                service->protection.mode == devour::agent::protection::ProtectionMode::Strict,
            "Strict Stop used legacy cleanup, changed the selected mode or started another session");

        // A successful confirmation must not leave the old 2.5-second Stop
        // timer behind, for either adoption path.
        const auto disconnects = service->disconnects.load();
        QEventLoop quiet;
        QTimer::singleShot(2800, &quiet, &QEventLoop::quit);
        quiet.exec(QEventLoop::ExcludeUserInputEvents);
        expect(service->disconnects == disconnects && service->connects == 0,
            "confirmed Strict Stop kept an automatic Stop/reconnect timer");
        controller->start();
        expect(controller->online() && service->connects == 1 &&
                service->protection.mode == devour::agent::protection::ProtectionMode::Strict &&
                service->protection.observed == devour::agent::ProtectionObservation::Protected,
            "explicit Stop prevented a fresh Start or lost the selected Strict mode");
        controller->shutdownForTesting();
    }
}

void strictServiceStopBeforeProfileReleasesProtection()
{
    const auto service = std::make_shared<StopConfirmationObservation>();
    ApplicationController controller;
    controller.setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    waitUntilCondition([&] { return controller.canDisconnect(); }, "profile-free Strict session was not discovered");
    controller.stop();
    expect(controller.connectionState() == QStringLiteral("Disconnected") && !controller.offlineProtected() &&
            controller.protectionState() == QStringLiteral("Unprotected") && !controller.canDisconnect() &&
            !controller.canStart() && controller.serviceDisconnectError().isEmpty(),
        "explicit Stop before profile admission retained the service-owned Strict guard");
    controller.shutdownForTesting();
}

void explicitStopRequiresValidTypedOpenReleaseProof()
{
    for (const int invalidProof : {0, 1, 2, 3, 4, 5, 6, 7}) {
        const auto service = std::make_shared<StopConfirmationObservation>();
        service->invalidReleaseProof = invalidProof;
        ApplicationController controller;
        controller.setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        waitUntilCondition([&] { return controller.canDisconnect(); }, "negative Strict proof fixture was not discovered");
        expect(!controller.disconnectServiceAndConfirm() && !controller.serviceDisconnectError().isEmpty() &&
                controller.canDisconnect(),
            "Stop accepted an invalid typed open receipt");
        expect(service->connects == 0 && service->typedReleases == 1 && service->releases == 0 &&
                service->disconnects == 0 && service->protectionReads >= 1,
            "invalid typed release proof fell back to legacy control or started another connection");
        controller.shutdownForTesting();
    }
}

void failedServiceStopHasABoundedRetryBudgetAndExplicitRecovery()
{
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->session.selection->manifestVersion = 99U;
    auto controller = applicationWithStopConfirmation(service);
    controller->startClientLifecycle();
    waitUntilCondition([&] { return controller->canStart(); }, "bounded Stop profile was not ready");
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    waitUntilCondition([&] { return controller->canDisconnect(); }, "bounded Stop did not discover its unadopted session");
    service->cleanupFails = true;
    service->typedReleaseFails = true;
    service->session.error = devour::agent::LocalAgentError::Rejected;
    service->session.sessionError = devour::agent::LocalAgentSessionError::CleanupFailure;
    service->session.adapterErrorCode = "cleanup_required";
    service->session.state = devour::agent::LocalAgentConnectionState::CleanupRequired;
    controller->stop();
    expect(service->typedReleases == 1,
        "scheduling a Stop confirmation retry sent an uncounted owner Release before its backoff");
    waitUntilCondition([&] { return controller->serviceDisconnectError().contains(QStringLiteral("Automatic retries have stopped")); },
        "service cleanup kept retrying Stop without a bounded failure", 8000);
    expect(service->typedReleases == 3 && service->disconnects == 0 && service->releases == 0 && service->connects == 0 &&
            controller->canDisconnect() && controller->canStart() &&
            controller->homeActionError() == controller->serviceDisconnectError() && !controller->connectionRequestedForTesting() &&
            service->session.state == devour::agent::LocalAgentConnectionState::CleanupRequired,
        "Stop retry exhaustion lost real cleanup debt, failed to expose its cause or kept manual Connect locked");
    QEventLoop quiet;
    QTimer::singleShot(2800, &quiet, &QEventLoop::quit);
    quiet.exec(QEventLoop::ExcludeUserInputEvents);
    expect(service->typedReleases == 3 && service->disconnects == 0 && service->connects == 0,
        "exhausted Stop timer continued cleanup or reconnected automatically");

    // A new explicit Stop renews the bounded cleanup budget.
    controller->stop();
    expect(service->typedReleases == 4 && service->disconnects == 0 && !controller->serviceDisconnectError().contains(QStringLiteral("Automatic retries have stopped")),
        "new explicit Stop inherited the exhausted confirmation budget");
    service->cleanupFails = false;
    service->typedReleaseFails = false;
    // That Stop's own retry is queued with backoff; a repeated Stop meanwhile
    // is ignored (no budget renewal), so wait for the automatic retry.
    waitUntilCondition([&] { return controller->serviceDisconnectError().isEmpty() && !controller->stopping(); },
        "queued Stop retry did not confirm after service cleanup recovered", 8000);
    expect(!controller->offlineProtected() && controller->serviceDisconnectError().isEmpty() && controller->canStart(),
        "a later successful Stop could not release Strict protection and clear its failure");
    controller->start();
    expect(controller->online() && service->connects == 1,
        "explicit Connect/Retry remained blocked after service cleanup recovered");
    controller->shutdownForTesting();
}

#ifdef _WIN32
void desktopQuitAfterFailedDiscoveryStopsService()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create desktop Quit settings");
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->session = {.error = LocalAgentError::Unavailable};
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("desktop.ini")));
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] {
        return service->statuses > 0 && !controller->serviceSessionDiscoveryPending();
    }, "GUI did not complete its failed first discovery");
    expect(!controller->canDisconnect(), "failed discovery unexpectedly revealed the owner's request");
    controller->quitDevour();
    waitUntilCondition([&] { return service->typedReleases > 0; },
        "Quit after failed discovery skipped the service owner Stop", 2000);
    controller->shutdownForTesting();
}

void unadmittedDesktopIntentDoesNotLockAccountActions()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto intentKey = QStringLiteral("runtime/desktopConnectionIntent");
    for (const bool serviceUnavailable : {true, false}) {
        QTemporaryDir temporary;
        expect(temporary.isValid(), "cannot create saved intent settings");
        const auto settings = temporary.filePath(QStringLiteral("desktop.ini"));
        QSettings retained(settings, QSettings::IniFormat);
        retained.setValue(intentKey, QVariantMap{
            {QStringLiteral("profile"), QStringLiteral("old-profile")},
            {QStringLiteral("device"), QStringLiteral("old-device")}});
        retained.sync();
        const auto service = std::make_shared<StopConfirmationObservation>();
        service->session = {};
        service->protection.phase = ProtectionPhase::IdleOpen;
        service->protection.observed = ProtectionObservation::Open;
        service->discoveryUnavailable = serviceUnavailable;
        auto controller = applicationWithStopConfirmation(service);
        controller->enableDesktopConnectionIntent(settings);
        controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        controller->startClientLifecycle();
        waitUntilCondition([&] { return controller->clientProfileReady() && controller->canStart() && service->statuses > 0; },
            "desktop intent fixture did not reach the disconnected state");
        expect(!controller->canDisconnect() && controller->clientCanDeactivate(),
            "a saved intent without an admitted connection locked account actions");
        const auto intentSaved = [&] { return QSettings(settings, QSettings::IniFormat).contains(intentKey); };
        if (serviceUnavailable) {
            expect(intentSaved() && controller->desktopRestorePending(),
                "a temporary discovery failure discarded saved intent");
            controller->cancelDesktopRestore();
            expect(!intentSaved() && !controller->desktopRestorePending(),
                "cancel restore retained the saved request");
        } else {
            waitUntilCondition([&] { return !intentSaved(); }, "an obsolete profile remained eligible for replay");
            expect(controller->homeActionError() == QStringLiteral("The saved connection is no longer available."),
                "obsolete intent was discarded without an explanation");
        }
        expect(service->connects == 0 && service->typedReleases == 0,
            "classifying saved intent contacted a native mutation lane");
        controller->shutdownForTesting();
    }
}

void desktopPendingServiceReconnectWaitsAndCanStop()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    for (const bool quit : {false, true}) {
        QTemporaryDir temporary;
        expect(temporary.isValid(), "cannot create desktop reconnect settings");
        const auto settings = temporary.filePath(QStringLiteral("desktop.ini"));
        const auto service = std::make_shared<StopConfirmationObservation>();
        if (!quit) {
            // Same-machine saved GUI authority would otherwise replay Connect.
            QSettings retained(settings, QSettings::IniFormat);
            const auto& machine = service->protection.generation.machineSessionId;
            retained.setValue(QStringLiteral("runtime/desktopConnectionIntent"), QVariantMap{
                {QStringLiteral("profile"), QString::fromStdString(service->session.selection->profileId)},
                {QStringLiteral("device"), QString::fromStdString(service->session.selection->deviceId)},
                {QStringLiteral("machine"), QByteArray(reinterpret_cast<const char*>(machine.data()),
                    static_cast<qsizetype>(machine.size()))},
                {QStringLiteral("generation"), QVariant::fromValue<qulonglong>(service->protection.generation.value)}});
            retained.sync();
        }
        service->session = {.error = LocalAgentError::Rejected, .sessionError = LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = "service_reconnect_pending"};
        service->protection.phase = ProtectionPhase::IdleOpen;
        service->protection.observed = ProtectionObservation::Open;
        auto controller = applicationWithStopConfirmation(service);
        controller->enableDesktopConnectionIntent(settings);
        controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        controller->startClientLifecycle();
        waitUntilCondition([&] { return controller->clientProfileReady() && controller->canDisconnect() && service->statuses > 0; },
            "GUI did not discover the service retry with internet open");
        expect(controller->busy() && !controller->canStart() && !controller->trafficProtected() &&
            !controller->connectionRequestedForTesting(), "GUI did not show an independent service retry");
        controller->start();
        expect(!controller->connectionRequestedForTesting() && service->connects == 0 &&
            !QSettings(settings, QSettings::IniFormat).contains(QStringLiteral("runtime/desktopConnectionIntent")),
            "GUI overrode the pending service retry with its own start authority");
        if (quit) controller->quitDevour();
        else controller->cancelConnection();
        waitUntilCondition([&] { return service->typedReleases == 1 && controller->canStart(); },
            "explicit desktop action did not Stop the pending service reconnect");
        expect(!controller->canDisconnect() && !controller->busy() && service->connects == 0,
            "completed owner Stop left the service retry visible or started another tunnel");
        controller->shutdownForTesting();
    }
}

void desktopSessionEndPreservesServiceAndColdGuiShowsExpiredProfile()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create desktop startup settings");
    const auto service = std::make_shared<StopConfirmationObservation>();
    const auto factory = [service] { return std::make_unique<StopConfirmationClient>(service); };
    {
        auto controller = applicationWithStopConfirmation(service);
        controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("old-gui.ini")));
        controller->setSessionControlClientFactory(factory);
        controller->startClientLifecycle();
        waitUntilCondition([&] { return controller->online(); }, "GUI did not adopt the service tunnel");
        // Session end destroys the GUI without calling quitDevour().
    }
    expect(service->connects == 0 && service->typedReleases == 0 && service->disconnects == 0,
        "passive GUI exit must neither replace nor Stop the service session");
    service->session = {};
    service->protection = {.available = true, .mode = ProtectionMode::Strict,
        .phase = ProtectionPhase::IdleOpen, .generation = {.machineSessionId = {2U}, .value = 1U},
        .observed = ProtectionObservation::Open, .error = ProtectionError::ProfileExpired};
    auto later = applicationWithStopConfirmation(service);
    later->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("new-gui.ini")));
    later->setSessionControlClientFactory(factory);
    later->startClientLifecycle();
    waitUntilCondition([&] { return later->canStart(); }, "cold GUI did not settle with manual Connect available");
    expect(later->homeActionError().contains(QStringLiteral("expired")) && !later->canDisconnect() &&
        !later->trafficProtected() && !later->connectionRequestedForTesting() && service->connects == 0,
        "the cold GUI did not display the expired service profile with the internet open");
    const auto startupNotice = later->homeActionError();
    later->startOnApplicationStartup();
    expect(later->homeActionError() == startupNotice && service->connects == 0 && !later->connectionRequestedForTesting(),
        "Connect on start dismissed the terminal recovery notice");
    later->start();
    expect(later->homeActionError() != startupNotice,
        "an explicit Connect could not dismiss the terminal recovery notice");
    later->shutdownForTesting();
}

void startupConnectRechecksAfterUnavailableDiscovery()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create startup settings");
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->session = {};
    service->protection = {.available = true, .mode = ProtectionMode::Strict,
        .phase = ProtectionPhase::IdleOpen, .generation = {.machineSessionId = {2U}, .value = 1U},
        .observed = ProtectionObservation::Open, .error = ProtectionError::ProfileExpired};
    service->discoveryUnavailable = true;
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("startup.ini")));
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return service->statuses > 0 && controller->canStart(); },
        "cold unavailable discovery did not expose manual Connect");
    service->discoveryUnavailable = false;
    controller->startOnApplicationStartup();
    expect(controller->homeActionError().contains(QStringLiteral("expired")) &&
        service->connects == 0 && !controller->connectionRequestedForTesting(),
        "startup Connect overtook the expired-profile notice after a failed discovery");
    controller->shutdownForTesting();
}

void desktopStopThenQuitFencesStaleConnectedDiscovery()
{
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create desktop Stop settings");
    const auto settings = temporary.filePath(QStringLiteral("desktop.ini"));
    const auto service = std::make_shared<StopConfirmationObservation>();
    const auto factory = [service] { return std::make_unique<StopConfirmationClient>(service); };
    {
        QSettings retained(settings, QSettings::IniFormat);
        retained.setValue(QStringLiteral("runtime/desktopConnectionIntent"), QVariantMap{
            {QStringLiteral("profile"), QString::fromStdString(service->session.selection->profileId)},
            {QStringLiteral("device"), QString::fromStdString(service->session.selection->deviceId)}});
        retained.sync();
    }
    const auto make = [&] {
        auto controller = applicationWithStopConfirmation(service);
        controller->enableDesktopConnectionIntent(settings);
        return controller;
    };
    bool intentRevokedWhileStopping = false;
    {
        auto controller = make();
        service->holdDiscoveryReply = true;
        service->holdStopBeforePublication = true;
        QTimer stopThenQuit;
        stopThenQuit.setInterval(10);
        QObject::connect(&stopThenQuit, &QTimer::timeout, [&] {
            if (!service->discoveryReplyEntered) return;
            stopThenQuit.stop();
            controller->stop();
            controller->quitDevour();
            service->holdDiscoveryReply = false;
        });
        stopThenQuit.start();
        controller->setSessionControlClientFactory(factory);
        controller->startClientLifecycle();
        waitUntilCondition([&] { return !stopThenQuit.isActive() && service->typedReleases == 1; },
            "Stop and Quit did not dispatch the independent owner release");
        intentRevokedWhileStopping = controller->stopping() && !controller->connectionRequestedForTesting() &&
            !QSettings(settings, QSettings::IniFormat).contains(QStringLiteral("runtime/desktopConnectionIntent"));
    }
    service->releaseHeldStopReply = true;
    waitUntilCondition([&] { return service->heldStopPublished.load(); },
        "owner release did not finish after the old GUI exited");
    auto controller = make();
    controller->setSessionControlClientFactory(factory);
    controller->startClientLifecycle();
    waitUntilCondition([&] { return controller->canStart() && controller->homeActionError().isEmpty(); },
        "relaunched GUI did not settle to Ready", 7000);
    expect(intentRevokedWhileStopping && !controller->connectionRequestedForTesting() &&
        service->typedReleases == 1 && service->connects == 0,
        "stale Connected discovery rewrote the revoked desktop intent before Quit");
}

void hiddenPendingStopUsesDormantLocalPolling()
{
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create pending Stop settings");
    const auto path = temporary.filePath(QStringLiteral("pending.ini"));
    {
        QSettings settings(path, QSettings::IniFormat);
        settings.setValue(QStringLiteral("runtime/desktopOwnerStopPending"), true);
        settings.sync();
    }
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->session = {};
    service->discoveryUnavailable = true;
    auto controller = applicationWithStopConfirmation(service);
    controller->setWindowVisible(false);
    controller->enableDesktopConnectionIntent(path);
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    expect(controller->awaitingDesktopOwnerStop(), "fixture has no pending Stop to reconcile");
    waitUntilCondition([&] { return service->protectionReads > 0 && !controller->clientLifecycleBusy(); },
        "initial dormant Stop discovery did not run");
    const auto reads = service->protectionReads.load();
    QEventLoop hidden;
    QTimer::singleShot(4500, &hidden, &QEventLoop::quit);
    hidden.exec(QEventLoop::ExcludeUserInputEvents);
    expect(service->protectionReads == reads, "hidden pending Stop still polled the service at a sub-minute cadence");
    controller->setWindowVisible(true);
    waitUntilCondition([&] { return service->protectionReads > reads; }, "showing the desktop did not resume local reconciliation");
    controller->shutdownForTesting();
}

void hiddenLocalDiscoveryDoesNotRevalidateProvisioning()
{
    using Api = devour::client::ClientApiError;
    using namespace std::chrono_literals;
    int hiddenRequests = 0;
    for (const auto reason : {Api::SubscriptionInactive, Api::PlanQuotaExhausted, Api::NoRoutes}) {
        const auto enrollment = std::make_shared<PendingRetryObservation>();
        enrollment->initialApiError = reason;
        enrollment->failures = 0;
        enrollment->providerRecovered = false;
        const auto service = std::make_shared<StopConfirmationObservation>();
        service->session = {};
        const auto network = std::make_shared<NetworkObservation>();
        ApplicationController controller(
            [enrollment] { return std::make_unique<PendingRetryRuntime>(enrollment); },
            {}, persistenceFactory(network));
        auto* const lifecycle = controller.findChild<ClientLifecycleController*>();
        expect(lifecycle, "provisioning fixture has no lifecycle controller");
        controller.startClientLifecycle();
        waitUntilFinished(*lifecycle);
        expect(controller.clientRecoverable() && enrollment->recover == 0 &&
                controller.clientLifecycleError() == QString::fromLatin1(devour::client::clientApiErrorCode(reason).data()),
            "fixture did not publish the permanent provisioning refusal");
        controller.setWindowVisible(false);
        controller.setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        waitUntilCondition([&] { return service->statuses > 0; }, "hidden local service discovery did not run");
        expect(controller.localPollingScheduleForTesting().value(QStringLiteral("dormant")).toBool() &&
                !controller.online(), "local discovery did not leave the disconnected fixture dormant");
        QEventLoop hidden;
        QTimer::singleShot(100, &hidden, &QEventLoop::quit);
        hidden.exec(QEventLoop::ExcludeUserInputEvents);
        const auto beforeAction = enrollment->recover.load();
        hiddenRequests += beforeAction;
        std::cout << "HIDDEN_PROVISIONING_POLL reason=" << devour::client::clientApiErrorCode(reason)
                  << " server_requests=" << beforeAction << '\n';

        enrollment->providerRecovered = true;
        if (reason == Api::PlanQuotaExhausted) controller.recoverClient();
        else controller.setWindowVisible(true);
        waitUntilCondition([&] { return lifecycle->profileReady(); }, "wake or manual recovery did not resume enrollment");
        expect(enrollment->recover == beforeAction + 1, "wake or manual recovery duplicated enrollment");
        controller.shutdownForTesting();
    }

    const auto pending = std::make_shared<PendingRetryObservation>();
    pending->initialApiError = Api::SubscriptionInactive;
    pending->initialRetryAfter = 1s;
    pending->failures = 0;
    pending->providerRecovered = false;
    bool refusalApplied = false;
    ClientLifecycleController lifecycle([pending] { return std::make_unique<PendingRetryRuntime>(pending); });
    lifecycle.setWindowVisible(false);
    lifecycle.start();
    waitUntilFinished(lifecycle);
    lifecycle.retryInitialization();
    const auto deadline = std::chrono::steady_clock::now() + *pending->initialRetryAfter;
    waitUntilCondition([&] { return std::chrono::steady_clock::now() >= deadline; },
        "server retry deadline did not elapse");
    expect(pending->recover == 0, "hidden retry ignored the server delay");

    QObject::connect(&lifecycle, &ClientLifecycleController::changed, &lifecycle, [&] {
        refusalApplied |= pending->finished.load();
    });
    lifecycle.retryInitialization();
    waitUntilCondition([&] { return refusalApplied; }, "elapsed server delay did not admit retry in the tray");
    lifecycle.retryInitialization();
    const auto observeUntil = std::chrono::steady_clock::now() + 100ms;
    waitUntilCondition([&] { return std::chrono::steady_clock::now() >= observeUntil; },
        "hidden retry observation did not finish");
    expect(pending->recover == 1, "elapsed server delay admitted another poll after a refusal without Retry-After");

    expect(hiddenRequests == 0, "successful hidden local discovery contacted the provider " +
        std::to_string(hiddenRequests) + " times");
}

void desktopStopWithDelayedConfirmationNeverProjectsAnError()
{
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create desktop Stop settings");
    const auto service = std::make_shared<StopConfirmationObservation>();
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("desktop.ini")));
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return controller->online(); }, "desktop Stop did not adopt its session");
    service->delayStopConfirmation = true;
    bool sawStopping = false;
    bool sawError = false;
    const auto observeHome = [&] {
        sawStopping |= controller->stopping();
        sawError |= !controller->homeActionError().isEmpty() || !controller->serviceDisconnectError().isEmpty();
    };
    QObject::connect(controller.get(), &ApplicationController::connectionChanged, observeHome);
    QObject::connect(controller.get(), &ApplicationController::homeActionErrorChanged, observeHome);
    controller->stop();
    waitUntilCondition([&] { return !controller->stopping() && controller->canStart(); },
        "desktop Stop did not settle to Ready", 7000);
    expect(sawStopping && !sawError && service->typedReleases == 1 && service->connects == 0,
        "a successful Stop showed a cleanup error between Stopping and Ready");
    controller->shutdownForTesting();
}

void desktopStopFollowsTheOwnerLaneWhileTheServiceIsSlow()
{
    using namespace std::chrono_literals;
    // The service accepts Stop at once and finishes in half a second, but its
    // ordinary requests stay silent: within, then beyond, the Stop budget.
    for (const auto silence : {1500ms, 9000ms}) {
        QTemporaryDir temporary;
        expect(temporary.isValid(), "cannot create slow Stop settings");
        const auto service = std::make_shared<StopConfirmationObservation>();
        auto controller = applicationWithStopConfirmation(service);
        controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("desktop.ini")));
        controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        controller->startClientLifecycle();
        waitUntilCondition([&] { return controller->online(); }, "slow Stop did not adopt its session");
        service->delayStopConfirmation = true;
        service->ordinaryLaneSilent = true;
        const auto pressed = std::chrono::steady_clock::now();
        controller->stop();
        expect(controller->stopping(), "Stop was not shown at once");
        bool sawError = false;
        bool stoppedEarly = false;
        waitUntilCondition([&] {
            const bool silent = std::chrono::steady_clock::now() - pressed < silence;
            if (!silent) service->ordinaryLaneSilent = false;
            sawError |= !controller->homeActionError().isEmpty();
            stoppedEarly |= silent && controller->canStart();
            expect(!controller->serviceDisconnectError().contains(QStringLiteral("Automatic retries have stopped")),
                "a Stop the service had accepted was reported as given up");
            return !silent && !controller->stopping() && controller->canStart();
        }, "an accepted Stop did not settle by itself after the service answered again", 16000);
        expect(!stoppedEarly && sawError == (silence > 7s) && service->typedReleases == 1 && service->connects == 0 &&
                controller->homeActionError().isEmpty() && controller->serviceDisconnectError().isEmpty(),
            "a slow service made Stop claim success without proof, repeat itself or keep an error");
        controller->shutdownForTesting();
    }
}

void desktopStopLostByASlowServiceIsSentAgain()
{
    using namespace std::chrono_literals;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create lost Stop settings");
    const auto service = std::make_shared<StopConfirmationObservation>();
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("desktop.ini")));
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return controller->online(); }, "lost Stop did not adopt its session");
    service->delayStopConfirmation = true;
    service->ordinaryLaneSilent = true;
    service->loseReleases = 1;
    controller->stop();
    // The owner lane alone shows that nothing arrived.
    waitUntilCondition([&] { return service->typedReleases == 1; },
        "a Stop that never arrived waited for ordinary requests before it was sent again", 14000);
    expect(service->lostReleases == 1 && service->ordinaryLaneSilent && !controller->canStart(),
        "a repeated Stop claimed success without proof");
    service->ordinaryLaneSilent = false;
    waitUntilCondition([&] { return !controller->stopping() && controller->canStart(); },
        "a repeated Stop did not settle", 10000);
    expect(service->typedReleases == 1 && service->connects == 0 && controller->homeActionError().isEmpty(),
        "a repeated Stop was sent twice or kept an error");
    controller->shutdownForTesting();
}

void desktopStopKeepsItsReceiptWhileCleanupOutlastsTheBudget()
{
    using namespace std::chrono_literals;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create cleanup Stop settings");
    const auto settingsFile = temporary.filePath(QStringLiteral("desktop.ini"));
    const auto service = std::make_shared<StopConfirmationObservation>();
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(settingsFile);
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return controller->online(); }, "cleanup Stop did not adopt its session");
    service->delayStopConfirmation = true;
    service->stopSettling = 9s;
    service->ownerLaneCleanupRequired = true;
    service->ordinaryLaneSilent = true;
    controller->stop();
    waitUntilCondition([&] { return !controller->homeActionError().isEmpty(); }, "a long cleanup was never reported", 9000);
    expect(service->silentOrdinaryReads == 0 &&
            QSettings(settingsFile, QSettings::IniFormat).value(QStringLiteral("runtime/desktopOwnerStopPending")).toString() ==
                QStringLiteral("stop_acknowledged"),
        "a Stop with outstanding cleanup spent its time on blocked requests or lost its receipt");
    std::this_thread::sleep_until(service->stopConfirmationReady);
    expect(!controller->canStart(), "an unfinished cleanup was shown as a finished Stop");
    service->ordinaryLaneSilent = false;
    waitUntilCondition([&] { return !controller->stopping() && controller->canStart(); },
        "a finished cleanup did not settle its Stop", 10000);
    expect(service->typedReleases == 1 && service->connects == 0 && controller->homeActionError().isEmpty(),
        "a Stop with a long cleanup was sent twice or kept an error");
    controller->shutdownForTesting();
}

void verifyDesktopOwnerStopHandsOffCleanupAndReconnectsAfterRestart(
    const devour::agent::protection::ProtectionError cleanupError)
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create the desktop Stop settings fixture");
    const auto settings = temporary.filePath(QStringLiteral("desktop.ini"));
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->ownerReleaseError = cleanupError;
    if (cleanupError == ProtectionError::DurableWriteRequired)
        service->protection.mode = ProtectionMode::NoBlocking;
    const auto make = [&] {
        auto controller = applicationWithStopConfirmation(service);
        controller->enableDesktopConnectionIntent(settings);
        controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        controller->startClientLifecycle();
        return controller;
    };
    {
        auto controller = make();
        waitUntilCondition([&] { return controller->online(); }, "desktop Stop did not adopt its service session");
        service->ownerReleaseCleanupPending = true;
        service->stopTrafficReleaseProven = false;
        bool quitReturnedWhileStopping = false;
        QTimer::singleShot(10, controller.get(), [&] {
            const bool wasStopping = controller->stopping();
            controller->quitDevour();
            quitReturnedWhileStopping = wasStopping && controller->stopping();
        });
        controller->stop();
        waitUntilCondition([&] { return !controller->stopping(); }, "owner Stop did not return its pending receipt");
        expect(!controller->serviceStopCleanupPending() && !controller->offlineProtected() &&
            controller->connectionState() == QStringLiteral("StopUnconfirmed"),
            "an owner Stop watermark was mistaken for proof of traffic release");
        if (service->protection.mode == ProtectionMode::NoBlocking) {
            // Let the read-only poll receive IdleOpen/Unknown with real debt.
            const auto reads = service->protectionReads.load();
            QEventLoop unverified;
            QTimer::singleShot(3000, &unverified, &QEventLoop::quit);
            unverified.exec(QEventLoop::ExcludeUserInputEvents);
            expect(service->protectionReads > reads && !controller->serviceStopCleanupPending() &&
                    controller->connectionState() == QStringLiteral("StopUnconfirmed"),
                "IdleOpen without observed Open was treated as confirmed Stop cleanup");
        }
        service->stopTrafficReleaseProven = true;
        QEventLoop quiet;
        QTimer::singleShot(10500, &quiet, &QEventLoop::quit);
        quiet.exec(QEventLoop::ExcludeUserInputEvents);
        expect(service->typedReleases == 1,
            "the desktop Stop budget was reset and resent Release " + std::to_string(service->typedReleases.load()) + " times");
        expect(quitReturnedWhileStopping, "Quit did not return while the desktop Stop was pending");
        expect(controller->serviceStopCleanupPending() && !controller->stopping() && !controller->online() &&
                !controller->connectionRequestedForTesting() &&
                !controller->canStart() && !controller->canDisconnect() &&
                controller->connectionState() == QStringLiteral("StoppedWithCleanupPending") &&
                controller->homeActionError() == QStringLiteral("Stopped, finishing cleanup"),
            "accepted owner Stop did not present a final cleanup state");
        expect(!controller->desktopInstallerExitReady(),
            "installer exit accepted the provisional Stop before the durable receipt");
        controller->quitDevour();
        expect(service->typedReleases == 1, "Quit resent an already-accepted Stop");
    }
    auto controller = make();
    waitUntilCondition([&] { return controller->homeActionError() == QStringLiteral("Stopped, finishing cleanup"); },
        "restarted GUI did not recognize the agent's pending cleanup");
    expect(controller->serviceStopCleanupPending() && !controller->stopping() && !controller->canStart() &&
            !controller->connectionRequestedForTesting() &&
            service->typedReleases == 1 && service->connects == 0,
        "restarted GUI repeated Stop or restored the revoked Connected intent");
    expect(!controller->serviceSessionDiscoveryPending() && !controller->clientServiceStarting() &&
            controller->startUnavailableReason() == QStringLiteral("The VPN service is finishing cleanup."),
        "authenticated Stop cleanup debt left restarted GUI stuck in service discovery");
    const bool nativeSweepSucceeded = cleanupError == ProtectionError::DurableWriteRequired;
    service->ownerStopCleanup = nativeSweepSucceeded
        ? OwnerStopCleanup::EmergencySweepCompleted : OwnerStopCleanup::EmergencySweepFailed;
    const auto escalationMessage = nativeSweepSucceeded
        ? QStringLiteral("Emergency network cleanup finished. The VPN service is completing the Stop.")
        : QStringLiteral("The VPN service could not finish emergency cleanup.");
    waitUntilCondition([&] { return controller->startUnavailableReason() == escalationMessage; },
        "restarted GUI did not publish the emergency cleanup status", 5000);
    expect(!controller->canStart(), "GUI offered Connect while emergency cleanup debt still blocked admission");
    service->ownerStopCleanup = OwnerStopCleanup::None;
    service->ownerReleaseCleanupPending = false;
    service->session = {};
    service->protection.phase = ProtectionPhase::IdleOpen;
    service->protection.observed = ProtectionObservation::Open;
    service->protection.error = ProtectionError::None;
    waitUntilCondition([&] { return controller->canStart() && controller->homeActionError().isEmpty(); },
        "read-only discovery did not settle the desktop Stop", 5000);
    expect(controller->desktopInstallerExitReady(), "settled Stop refused installer exit");
    controller->start();
    expect(controller->online() && !controller->serviceStopCleanupPending() &&
            service->connects == 1 && service->typedReleases == 1,
        "Connect did not work after the agent finished cleanup");
    controller->shutdownForTesting();
}

void desktopOwnerStopHandsOffCleanupAndReconnectsAfterRestart()
{
    using devour::agent::protection::ProtectionError;
    verifyDesktopOwnerStopHandsOffCleanupAndReconnectsAfterRestart(ProtectionError::CleanupRequired);
    verifyDesktopOwnerStopHandsOffCleanupAndReconnectsAfterRestart(ProtectionError::DurableWriteRequired);
}

void desktopInstallerRequiresAnExactSettledStop()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create installer Stop settings");
    const auto path = temporary.filePath(QStringLiteral("installer.ini"));
    {
        QSettings settings(path, QSettings::IniFormat);
        settings.setValue(QStringLiteral("runtime/desktopOwnerStopPending"), QStringLiteral("cleanup_accepted"));
        settings.sync();
    }
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->session = {};
    service->protection.phase = ProtectionPhase::IdleOpen;
    service->protection.observed = ProtectionObservation::Open;
    service->protection.lastOwnerStop = service->protection.generation;
    service->typedReleaseFails = true;
    service->hideOwnerStopWatermark = true;
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(path);
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return service->protectionReads > 0; }, "installer fixture did not read service status");
    QEventLoop provisional;
    QTimer::singleShot(2300, &provisional, &QEventLoop::quit);
    provisional.exec(QEventLoop::ExcludeUserInputEvents);
    expect(!controller->desktopInstallerExitReady(), "generic IdleOpen status admitted installer exit without the Stop watermark");
    service->hideOwnerStopWatermark = false;
    waitUntilCondition([&] { return controller->desktopInstallerExitReady(); }, "exact settled Stop did not release installer exit");
    controller->shutdownForTesting();
}

void desktopOwnerStopTimesOutBeforeLostReplyAndObservesItsReceipt()
{
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create the lost Stop reply settings fixture");
    const auto service = std::make_shared<StopConfirmationObservation>();
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("desktop.ini")));
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return controller->online(); }, "lost Stop reply fixture did not adopt the service session");
    service->holdOwnerStopReply = true;
    const auto started = std::chrono::steady_clock::now();
    controller->stop();
    const auto elapsed = std::chrono::steady_clock::now() - started;
    expect(elapsed < std::chrono::milliseconds(500) && controller->stopping() &&
            !controller->connectionRequestedForTesting(),
        "the GUI Stop invocation waited for the owner Release reply");
    waitUntilCondition([&] { return !controller->stopping(); },
        "a missing Release reply exceeded the desktop Stop exchange budget", 8500);
    waitUntilCondition([&] { return controller->canStart() && controller->homeActionError().isEmpty(); },
        "read-only discovery could not confirm the Stop while its reply remained held", 4000);
    expect(service->typedReleases == 1 && service->disconnects == 0 && service->releases == 0 && service->connects == 0,
        "lost-reply reconciliation repeated a service mutation");
    service->releaseHeldStopReply = true;
    controller->shutdownForTesting();
}

void desktopOwnerStopFencesFailoverDuringNativeTeardown()
{
    using namespace devour::agent::protection;
    QTemporaryDir temporary;
    expect(temporary.isValid(), "cannot create the Stop teardown settings fixture");
    const auto service = std::make_shared<StopConfirmationObservation>();
    service->protection.mode = ProtectionMode::NoBlocking;
    auto controller = applicationWithStopConfirmation(service);
    controller->enableDesktopConnectionIntent(temporary.filePath(QStringLiteral("desktop.ini")));
    controller->setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
    controller->startClientLifecycle();
    waitUntilCondition([&] { return controller->online(); }, "Stop did not adopt its active session");
    service->holdOwnerStopReply = true;
    bool injected = false;
    QTimer::singleShot(50, controller.get(), [&] {
        controller->submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
        injected = true;
    });
    controller->stop();
    waitUntilCondition([&] { return injected; }, "teardown health was not delivered");
    service->releaseHeldStopReply = true;
    expect(service->disconnects == 0 && service->releases == 0 && service->connects == 0 &&
            !controller->offlineProtected(),
        "owner Stop teardown triggered ColdSwitch, a reconnect or OfflineProtected");
    waitUntilCondition([&] { return controller->canStart() && controller->homeActionError().isEmpty(); },
        "an accepted Stop did not settle to Disconnected", 8500);
    controller->shutdownForTesting();
}
#endif

struct ConcurrentCancelObservation {
    std::atomic<bool> entered{false}, cancelled{false}, protection{false}, concurrentCancel{false};
    std::atomic<int> cancelCalls{0};
};

class CancellableApplicationAgent final : public devour::failover::IVpnAgent,
    public devour::agent::ILocalAgentSessionControl {
public:
    explicit CancellableApplicationAgent(std::shared_ptr<ConcurrentCancelObservation> value) : value_(std::move(value)) { }
    void enableKillSwitch() override { value_->protection = true; }
    void disableKillSwitch() override { value_->protection = false; }
    bool isKillSwitchEnabled() const override { return value_->protection; }
    devour::failover::AgentConnectResult connect(const devour::failover::Candidate&) override {
        value_->entered = true;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!value_->cancelled && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
        value_->entered = false;
        return devour::failover::AgentConnectResult::failure("cancelled");
    }
    void disconnect() override { }
    devour::failover::HealthSnapshot health() override { return devour::failover::HealthSnapshot::online(); }
    void cancelPendingConnect() noexcept override {
        value_->concurrentCancel = value_->entered.load();
        if (++value_->cancelCalls >= 3) value_->cancelled = true;
    }
    bool adoptServiceSession(const devour::agent::LocalAgentSessionResult&,
        const std::vector<devour::failover::Candidate>&) override { return false; }
private:
    std::shared_ptr<ConcurrentCancelObservation> value_;
};

void applicationStopCancelsServiceConnectOutsideSerialMutex()
{
    const auto value = std::make_shared<ConcurrentCancelObservation>();
    const auto lifecycle = std::make_shared<RuntimeObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto* const ui = QThread::currentThread();
    ApplicationController controller([lifecycle, ui] {
        return std::make_unique<FakeRuntime>(lifecycle, ui, applicationRefreshProfile(42));
    }, [value](devour::agent::LocalAgentVpnProfileBinding) { return std::make_unique<CancellableApplicationAgent>(value); },
        persistenceFactory(network));
    controller.startClientLifecycle();
    waitUntilCondition([&] { return controller.canStart(); }, "cancellation fixture never became ready");
    QTimer stop;
    stop.setInterval(1);
    QObject::connect(&stop, &QTimer::timeout, [&] {
        if (value->entered) { stop.stop(); controller.stop(); }
    });
    stop.start();
    controller.start();
    expect(value->cancelCalls == 3 && value->cancelled && value->concurrentCancel && !value->entered && !value->protection && !controller.canDisconnect(),
        "Stop waited for the serial Connect call or failed to complete queued cleanup");
}

void unchangedManifestRetainsLiveTunnelButRevocationRetiresIt()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto initial = applicationRefreshProfile(42U);
    auto replacement = applicationRefreshProfile(43U);
    replacement.connectionCandidates = initial.connectionCandidates;
    replacement.profileRefreshAfter = std::chrono::system_clock::now() +
        std::chrono::milliseconds(500);
    auto controller = applicationWithRefresh(observation, network, replacement, initial);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    waitForApplicationRefresh([&] {
        return observation->refreshCalls.load() >= 1 && !controller->clientLifecycleBusy();
    });
    expect(controller->online() && controller->clientProfileReady() &&
        observation->boundVersions == std::vector<std::uint64_t>{42U} &&
        observation->connectedVersions == std::vector<std::uint64_t>{42U} &&
        observation->events == std::vector<std::string>{"connect:42"},
        "routine same-route manifest refresh interrupted the healthy original session");
    observation->revokeNextRefresh.store(true);
    waitForApplicationRefresh([&] {
        return controller->clientLifecycleState() == QStringLiteral("revoked");
    });
    controller->start();
    controller->retry();
    network->events.networkChanged = true;
    controller->processNetworkChangeForTesting();
    controller->pollHealthForTesting();
    expect(!controller->clientProfileReady() && !controller->canStart() &&
        !controller->canRetry() && !controller->connectionRequestedForTesting() &&
        !observation->protectionEnabled && observation->connectedVersions ==
            std::vector<std::uint64_t>{42U},
        "deferred old manifest reconnected after explicit device revocation");
}

void applicationRevocationRetiresOldProfile()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(observation, network, {
        .state = EnrollmentState::Revoked,
        .error = EnrollmentLifecycleError::ApiFailure,
        .apiError = devour::client::ClientApiError::Revoked,
    });
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    waitForApplicationRefresh([&] {
        return controller->clientLifecycleState() == QStringLiteral("revoked");
    });
    controller->retry();
    controller->start();
    network->events.networkChanged = true;
    controller->processNetworkChangeForTesting();
    expect(controller->connectionState() == QStringLiteral("Disconnected") &&
               !observation->protectionEnabled && !controller->connectionRequestedForTesting() &&
               !controller->clientProfileReady() && !controller->canStart() &&
               !controller->canRetry() && observation->events ==
                   std::vector<std::string>{"connect:42", "disconnect:42", "disable_guard"},
           "revoked profile was still available for reconnect");
}

void networkNotificationsRecomputeTheOnlineScope()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(observation, network, applicationRefreshProfile(42U));
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(controller->online(), "network-route fixture did not connect");
    controller->reportConnectPreparationFailure();
    controller->pollHealthForTesting();
    expect(!controller->homeActionError().isEmpty(),
        "an unchanged healthy route erased the current action failure");
    network->scope.scopeId = std::string(64U, 'b');
    network->events.networkChanged = true;
    controller->processNetworkChangeForTesting();
    expect(observation->connectedVersions == std::vector<std::uint64_t>{42U, 42U},
        "Online short-circuited the changed scope and retained the old underlay");
    // Rebinding starts a new connection; only its fresh native health may
    // publish Online. The network callback must not reuse the old sample.
    controller->pollHealthForTesting();
    expect(controller->online(), "fresh health did not complete the rebound path");
    expect(controller->homeActionError().isEmpty(), "a completed automatic reconnect kept the previous Connect error");
    network->scope = {.status = devour::failover::NetworkScopeStatus::Unavailable};
    network->events = {.suspended = true, .resumed = true};
    controller->processNetworkChangeForTesting();
    expect(!controller->online() && observation->protectionEnabled && controller->connectionRequestedForTesting() &&
        observation->connectedVersions == std::vector<std::uint64_t>{42U, 42U},
        "network absence retained stale Online state or lost protected recovery intent");
}

void foreignFullTunnelAppearingOnlineStopsOnlyOurPath()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(observation, network, applicationRefreshProfile(42U));
    auto foreign = std::make_shared<QString>();
    controller->setForeignVpnSourceForTesting([foreign] { return *foreign; });
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(controller->online(), "online conflict fixture did not connect");
    *foreign = QStringLiteral("WorkAlt");
    controller->pollHealthForTesting();
    expect(!controller->online() && controller->connectionRequestedForTesting() &&
        observation->protectionEnabled && observation->connectedVersions == std::vector<std::uint64_t>{42U} &&
        controller->homeActionError().contains(QStringLiteral("WorkAlt")),
        "foreign full tunnel did not stop only our path with its actual adapter name");
    expect(observation->events == std::vector<std::string>{"connect:42", "disconnect:42"},
        "foreign conflict performed unexpected network lifecycle operations");
    expect(controller->connectionState() == QStringLiteral("ForeignVpn") && controller->connectionRequestedForTesting(),
        "foreign full tunnel hid its cause behind a reconnect countdown or discarded Connected intent");

    controller->start();
    expect(!controller->online() && observation->connectedVersions == std::vector<std::uint64_t>{42U} &&
        controller->homeActionError().contains(QStringLiteral("WorkAlt")),
        "Connect hid or bypassed a still-present foreign adapter");

    foreign->clear();
    network->events.networkChanged = true;
    controller->processNetworkChangeForTesting();
    expect(controller->otherVpnName().isEmpty() && controller->homeActionError().isEmpty(),
        "the next inventory check kept the removed adapter's error");
    if (!controller->online()) controller->start();
    controller->pollHealthForTesting();
    expect(controller->online() && controller->trafficProtected() && controller->homeActionError().isEmpty() &&
        observation->connectedVersions == std::vector<std::uint64_t>{42U, 42U},
        "successful Connect kept the foreign adapter's error");
}

void nativeForeignVpnRefusalClearsAfterRemoval()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(observation, network, applicationRefreshProfile(42U));
    controller->setForeignVpnSourceForTesting([] { return QString{}; });
    // The full-tunnel conflict appears after the GUI gate but before native Connect.
    observation->connectFailureCode = "foreign_vpn_full_tunnel";
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(!controller->online() && controller->connectionFailure() == QStringLiteral("foreign_vpn_full_tunnel") &&
        controller->homeActionError().contains(QStringLiteral("Another VPN")),
        "native full-tunnel refusal lost its Home error");
    observation->connectFailureCode.clear();
    controller->pollHealthForTesting();
    expect(controller->connectionFailure().isEmpty() && controller->homeActionError().isEmpty(),
        "the previous native rejection resurfaced after the next clear inventory check");
    if (!controller->online()) controller->start();
    expect(controller->online() && controller->homeActionError().isEmpty(),
        "a native full-tunnel refusal survived successful Connect");
}

#ifdef _WIN32
class ForeignVpnRouteFixture {
public:
    ForeignVpnRouteFixture()
        : routes{route(1U, 0x0a000000U, 8U, 1U), route(2U, 0U, 0U, 1U),
            route(3U, 0U, 0U, 20U)}
    {}

    void attach(ApplicationController& controller, bool includeUnrelatedSplit = false)
    {
        controller.setOwnedAdapterIdsSource([] {
            std::array<std::uint8_t, 16> owned{};
            owned[0] = 0xffU;
            return std::vector{owned};
        });
        controller.setWindowsForeignVpnRouteSourceForTesting(
            std::make_shared<devour::app::WindowsForeignVpnRouteSource>(
                devour::app::WindowsForeignVpnRouteSource{
                    .routes = std::span{routes}.subspan(includeUnrelatedSplit ? 0U : 1U),
                    .getIfEntry = [this](MIB_IF_ROW2* row) -> NETIO_STATUS {
                        const auto id = row->InterfaceLuid.Value;
                        if (id == 2U && failLinkLookup) return ERROR_NOT_FOUND;
                        row->OperStatus = IfOperStatusUp;
                        row->Type = id == 3U ? IF_TYPE_ETHERNET_CSMACD : IF_TYPE_PROP_VIRTUAL;
                        row->InterfaceAndOperStatusFlags.HardwareInterface = id == 3U;
                        const std::wstring_view name = id == 1U ? L"UnrelatedSplit" :
                            id == 2U ? L"WorkAlt" : L"Physical";
                        std::ranges::copy(name, row->Alias);
                        return NO_ERROR;
                    },
                    .getIpInterfaceEntry = [this](MIB_IPINTERFACE_ROW* row) -> NETIO_STATUS {
                        if (row->InterfaceLuid.Value == 2U && failIpLookup) return ERROR_NOT_FOUND;
                        row->Connected = TRUE;
                        return NO_ERROR;
                    },
                }));
    }

    void usePrivateRoute() { routes[1] = route(2U, 0xc0a80000U, 16U, 1U); }

    bool failLinkLookup{false};
    bool failIpLookup{false};

private:
    static MIB_IPFORWARD_ROW2 route(const std::uint64_t id, const std::uint32_t network,
        const std::uint8_t prefix, const ULONG metric)
    {
        MIB_IPFORWARD_ROW2 row{};
        row.InterfaceLuid.Value = id;
        row.DestinationPrefix.Prefix.Ipv4.sin_family = AF_INET;
        row.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = htonl(network);
        row.DestinationPrefix.PrefixLength = prefix;
        row.ValidLifetime = 60U;
        row.Metric = metric;
        return row;
    }

    std::array<MIB_IPFORWARD_ROW2, 3> routes;
};

void nativeForeignVpnRefusalDoesNotNameAnotherAdapter()
{
    ForeignVpnRouteFixture routes;
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    auto controller = applicationWithRefresh(observation, std::make_shared<NetworkObservation>(),
        applicationRefreshProfile(42U));
    routes.attach(*controller, true);
    observation->connectFailureCode = "foreign_vpn_full_tunnel";
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(observation->connectedVersions == std::vector<std::uint64_t>{42U} &&
        controller->connectionFailure() == QStringLiteral("foreign_vpn_full_tunnel"),
        "the native refusal fixture never reached Connect");
    expect(controller->otherVpnName().isEmpty() &&
        controller->homeActionError().contains(QStringLiteral("Another VPN")),
        "the native code-only refusal borrowed an adapter name from inventory");
}

void nativeForeignVpnRefusalClearsAfterSwitchToPrivateRoutes()
{
    ForeignVpnRouteFixture routes;
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    auto controller = applicationWithRefresh(observation, std::make_shared<NetworkObservation>(),
        applicationRefreshProfile(42U));
    routes.attach(*controller);
    observation->connectFailureCode = "foreign_vpn_full_tunnel";
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(controller->connectionFailure() == QStringLiteral("foreign_vpn_full_tunnel"),
        "the native refusal fixture did not report a conflict");
    observation->connectFailureCode.clear();
    controller->start();
    expect(!controller->online() && observation->connectedVersions == std::vector<std::uint64_t>{42U} &&
        !controller->homeActionError().isEmpty(),
        "a still-present public default did not retain the native refusal");
    routes.usePrivateRoute();
    controller->start();
    expect(controller->online() && controller->homeActionError().isEmpty() &&
        controller->connectionFailure().isEmpty() &&
        observation->connectedVersions == std::vector<std::uint64_t>{42U, 42U},
        "a private route kept blocking Connect after the native conflict went away");
}

void nativeForeignVpnRefusalSurvivesIncompleteRouteInventory()
{
    for (auto failedLookup : {&ForeignVpnRouteFixture::failLinkLookup, &ForeignVpnRouteFixture::failIpLookup}) {
        ForeignVpnRouteFixture routes;
        const auto observation = std::make_shared<ApplicationRefreshObservation>();
        auto controller = applicationWithRefresh(observation, std::make_shared<NetworkObservation>(),
            applicationRefreshProfile(42U));
        routes.attach(*controller);
        observation->connectFailureCode = "foreign_vpn_full_tunnel";
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->canStart(); });
        controller->start();
        const auto notice = controller->homeActionError();
        expect(!notice.isEmpty() && controller->connectionFailure() == QStringLiteral("foreign_vpn_full_tunnel"),
            "the partial read fixture did not report a native refusal");
        observation->connectFailureCode.clear();
        routes.*failedLookup = true;
        controller->start();
        expect(!controller->online() && controller->homeActionError() == notice &&
            controller->connectionFailure() == QStringLiteral("foreign_vpn_full_tunnel") &&
            observation->connectedVersions == std::vector<std::uint64_t>{42U},
            failedLookup == &ForeignVpnRouteFixture::failLinkLookup
                ? "a failed GetIfEntry2 cleared the unresolved native refusal"
                : "a failed GetIpInterfaceEntry cleared the unresolved native refusal");
        routes.*failedLookup = false;
        routes.usePrivateRoute();
        controller->start();
        expect(controller->online() && controller->homeActionError().isEmpty() &&
            controller->connectionFailure().isEmpty(),
            "a later complete, clear inventory did not allow Connect");
    }
}
#endif

void nativeConnectionFailureKeepsSpecificSafeScreenReason()
{
    for (const auto* code : {"engine_exited", "engine_start_failure", "driver_upgrade_required", "endpoint_resolution_failure",
        "connect_deadline_exceeded", "network_commit_failure", "protocol_version_mismatch"}) {
        const auto observation = std::make_shared<ApplicationRefreshObservation>();
        observation->connectFailureCode = code;
        const auto network = std::make_shared<NetworkObservation>();
        auto controller = applicationWithRefresh(observation, network, applicationRefreshProfile(42U));
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->canStart(); });
        controller->start();
        expect(!controller->online() && !observation->protectionEnabled &&
            controller->connectionFailure() == QString::fromLatin1(code) &&
            !controller->homeActionError().isEmpty() &&
            !controller->homeActionError().contains(QString::fromLatin1(code)) &&
            controller->homeActionError() != QStringLiteral("Could not connect. Try again."),
            "native fixed error was flattened or exposed as technical screen text");
    }
}

void liveEngineExitKeepsSpecificSafeScreenReason()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(observation, network, applicationRefreshProfile(42U));
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(controller->online(), "live engine-exit fixture did not connect");
    auto failure = devour::failover::HealthSnapshot::hardFailureSample();
    failure.errorCode = "engine_exited";
    controller->submitHealthSampleForTesting(failure);
    expect(!controller->online() && observation->protectionEnabled && controller->connectionRequestedForTesting() &&
        controller->connectionFailure() == QStringLiteral("engine_exited") &&
        controller->homeActionError() ==
            QStringLiteral("The VPN engine stopped unexpectedly. Try another protocol."),
        "live engine exit lost protected recovery intent or its specific screen error");
}

void applicationReplacementFactoryFailureCannotReuseOldProfile()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    observation->rejectReplacement = true;
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U));
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    waitForApplicationRefresh([&] { return observation->boundVersions.size() >= 2U; });
    controller->retry();
    controller->start();
    expect(!controller->online() && observation->protectionEnabled && !controller->canStart() &&
               !controller->canRetry() && observation->connectedVersions ==
                   std::vector<std::uint64_t>{42U},
           "failed new binding allowed a superseded profile to reconnect");
    observation->rejectReplacement = false;
    controller->processNetworkChangeForTesting();
    expect(controller->online() && observation->connectedVersions ==
               std::vector<std::uint64_t>{42U, 43U},
           "replacement retry failed to retain connection intent");
}

void applicationStopDuringProfileReplacementCancelsReconnect()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U));
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    network->scope.status = devour::failover::NetworkScopeStatus::Unavailable;
    waitForApplicationRefresh([&] { return observation->boundVersions.size() == 2U; });
    expect(!controller->online() && observation->protectionEnabled && controller->canDisconnect(),
        "replacement lost protection or cancellable intent while waiting for network");
    controller->stop();
    network->scope.status = devour::failover::NetworkScopeStatus::Available;
    controller->processNetworkChangeForTesting();
    expect(controller->canStart() && observation->connectedVersions ==
               std::vector<std::uint64_t>{42U},
           "network recovery reconnected despite the user's Stop");
    controller->start();
    expect(observation->connectedVersions == std::vector<std::uint64_t>{42U, 43U},
           "new explicit Start did not use the replacement profile");
}

void applicationStopQueuedDuringOldTeardownReleasesProtection()
{
    // A signed-profile refresh replaces binding 42 by 43 while connected. The
    // old teardown keeps the service's block; the user presses Stop while
    // that teardown is still running, so the Stop is queued. The replacement
    // must take over the retained protection and the Stop must release it -
    // or, when the release fails, stay visibly OfflineProtected.
    for (const bool releaseFails : {false, true}) {
        const auto observation = std::make_shared<ApplicationRefreshObservation>();
        const auto network = std::make_shared<NetworkObservation>();
        auto controller = applicationWithRefresh(
            observation, network, applicationRefreshProfile(43U));
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->canStart(); });
        controller->start();
        expect(controller->online(), "initial profile did not connect");

        observation->failRelease = releaseFails;
        ApplicationController* const target = controller.get();
        observation->onDisconnect = [target] {
            QMetaObject::invokeMethod(
                target, [target] { target->stop(); }, Qt::QueuedConnection);
            // Keep the teardown in flight while the UI thread takes the click.
            QThread::msleep(150);
        };
        waitForApplicationRefresh([&] {
            return observation->boundVersions.size() == 2U &&
                std::ranges::find(observation->events, "disable_guard") !=
                    observation->events.end();
        });

        expect(observation->connectedVersions == std::vector<std::uint64_t>{42U},
               "a Stop queued during the old teardown reconnected the replacement");
        expect(observation->events.size() >= 2U &&
                   observation->events[0] == "connect:42" &&
                   observation->events[1] == "disconnect:42",
               "old binding fixture changed");
        if (!releaseFails) {
            expect(controller->canStart() && !controller->offlineProtected() &&
                       !observation->protectionEnabled &&
                       controller->protectionState() == QStringLiteral("Unprotected"),
                   "queued Stop did not release the protection the old binding left");
        } else {
            expect(controller->offlineProtected() && !controller->canStart() &&
                       observation->protectionEnabled &&
                       std::ranges::find(observation->events, "release_failed") !=
                           observation->events.end(),
                   "failed release was shown as unprotected Disconnected");
        }
    }
}

void applicationProfileRevokedDuringOldTeardownIsNotBound()
{
    // Binding 42 is replaced by 43. While 42 is torn down the next refresh
    // reports the device as revoked, so 43 no longer exists afterwards.
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto replacement = applicationRefreshProfile(43U);
    replacement.profileRefreshAfter = std::chrono::system_clock::now() +
        std::chrono::milliseconds(700);
    auto controller = applicationWithRefresh(observation, network, replacement);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    expect(controller->online(), "initial profile did not connect");
    ApplicationController* const target = controller.get();
    std::atomic<bool> revokedInTeardown{false};
    observation->onDisconnect = [&observation, &revokedInTeardown, target] {
        observation->revokeNextRefresh.store(true);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (!revokedInTeardown.load() && std::chrono::steady_clock::now() < deadline) {
            QMetaObject::invokeMethod(target, [&revokedInTeardown, target] {
                if (target->clientLifecycleState() == QStringLiteral("revoked")) revokedInTeardown.store(true);
            }, Qt::BlockingQueuedConnection);
            QThread::msleep(10);
        }
    };
    waitForApplicationRefresh([&] {
        return revokedInTeardown.load() && !observation->protectionEnabled;
    });
    expect(observation->boundVersions == std::vector<std::uint64_t>{42U} &&
        observation->connectedVersions == std::vector<std::uint64_t>{42U},
        "a profile revoked during the old teardown was still bound");
    expect(!controller->online() && !controller->canStart() && !controller->connectionRequestedForTesting() &&
        controller->clientLifecycleState() == QStringLiteral("revoked"),
        "revocation during the old teardown was lost");
}

void applicationReplacementDoesNotRelaxProtocolPin()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto initial = applicationRefreshProfile(42U);
    initial.connectionCandidates.front().protocol = "xray_client";
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U), initial);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    expect(controller->setManagedProtocolPin(QStringLiteral("xray")),
           "initial profile could not be pinned");
    controller->start();
    waitForApplicationRefresh([&] { return observation->boundVersions.size() == 2U; });
    expect(controller->online() && controller->managedProtocolPin().isEmpty() &&
               controller->routePreferenceError().isEmpty() &&
               observation->connectedVersions == std::vector<std::uint64_t>{42U, 43U},
           "withdrawn protocol pin prevented automatic selection from the signed replacement");
    controller->stop();
    expect(controller->canStart() && controller->setManagedProtocolPin(QString{}),
           "automatic replacement could not be stopped normally");
    controller->processNetworkChangeForTesting();
    expect(observation->connectedVersions == std::vector<std::uint64_t>{42U, 43U},
           "network event undid the user's explicit Stop");
}

void compatibleExitRefreshUpdatesRecoveryWithoutRestart()
{
    using devour::app::ClientLifecycleIdleHarness;
    enum class Scenario { Restrict, Widen, ChangeWhileOffline };
    for (const auto scenario : {Scenario::Restrict, Scenario::Widen, Scenario::ChangeWhileOffline}) {
        const bool widen = scenario == Scenario::Widen;
        auto observation = std::make_shared<ApplicationRefreshObservation>();
        observation->localNetworkFixture = true;
        observation->permitInPlaceRefresh = true;
        auto initial = applicationRefreshProfile(42U);
        auto second = initial.connectionCandidates.front();
        second.id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
        second.entryCode = "entry_b";
        second.priority = 1;
        initial.connectionCandidates.push_back(second);
        const auto network = std::make_shared<NetworkObservation>();
        auto controller = applicationWithRefresh(observation, network, initial, initial);
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->canStart(); });
        controller->start();
        auto* lifecycle = controller->findChild<ClientLifecycleController*>();
        const auto first = initial.connectionCandidates.front().id;
        expect(lifecycle && controller->online() && observation->connectedCandidate == first &&
            controller->eligibleCandidateCount() == 2, "exit fixture did not start with two candidates");
        ClientLifecycleIdleHarness::publishExits(*lifecycle, {.available = true, .current = "only_a",
            .options = {{.code = "only_a", .region = "de", .entries = {"enx_01"}}}});
        expect(controller->online() && controller->eligibleCandidateCount() == 1 &&
            controller->standbyEligibleCandidateCount() == 1 && observation->connectedVersions.size() == 1,
            "narrowing exit did not restrict primary and standby without a restart");
        if (widen) {
            ClientLifecycleIdleHarness::publishExits(*lifecycle, {.available = true, .current = "both",
                .options = {{.code = "both", .region = "de", .entries = {"enx_01", "entry_b"}}}});
            expect(controller->online() && controller->eligibleCandidateCount() == 2 &&
                controller->standbyEligibleCandidateCount() == 2 && observation->connectedVersions.size() == 1,
                "widening exit did not restore both candidates in place");
        }
        controller->submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
        if (widen) {
            waitForApplicationRefresh([&] { return controller->online(); });
            expect(observation->connectedCandidate == second.id, "newly reachable entry not used for recovery");
        } else {
            expect(!controller->online() && observation->connectedVersions.size() == 1 &&
                controller->eligibleCandidateCount() == 1 && controller->automaticReconnectSeconds() >= 0 &&
                controller->connectionRequestedForTesting(), "recovery escaped the selected exit");
            const bool change = scenario == Scenario::ChangeWhileOffline;
            if (change) {
                ClientLifecycleIdleHarness::publishExits(*lifecycle, {.available = true, .current = "only_b",
                    .options = {{.code = "only_b", .region = "fr", .entries = {"entry_b"}}}});
            }
            // Cooldown belongs to the old network. A fresh underlay must use
            // exactly the current exit's entry for the next recovery attempt.
            network->scope.scopeId = std::string(64U, 'b');
            network->events.networkChanged = true;
            controller->processNetworkChangeForTesting();
            controller->pollHealthForTesting();
            waitForApplicationRefresh([&] { return controller->online(); });
            expect(observation->connectedVersions.size() == 2 &&
                observation->connectedCandidate == (change ? second.id : first) &&
                controller->eligibleCandidateCount() == 1, "wrong exit after offline recovery");
        }
        controller->stop();
    }
}

void exitChoiceRespectsEntryAndProtocolBeforeSubmission()
{
    using devour::app::ClientLifecycleIdleHarness;
    for (const bool pinProtocol : {false, true}) {
        auto observation = std::make_shared<ApplicationRefreshObservation>();
        observation->localNetworkFixture = true;
        observation->permitInPlaceRefresh = true;
        auto initial = applicationRefreshProfile(42U);
        auto second = initial.connectionCandidates.front();
        initial.connectionCandidates.front().protocol = "xray_client";
        second.id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
        second.entryCode = "entry_b";
        second.priority = 1;
        initial.connectionCandidates.push_back(second);
        auto controller = applicationWithRefresh(observation, std::make_shared<NetworkObservation>(), initial, initial);
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->canStart(); });
        auto* lifecycle = controller->findChild<ClientLifecycleController*>();
        expect(lifecycle != nullptr, "missing exit lifecycle");
        devour::client::DeviceExits exits{.available = true, .current = "both",
            .options = {{.code = "both", .region = "de"}, {.code = "only_b", .region = "fr", .entries = {"entry_b"}}}};
        ClientLifecycleIdleHarness::publishExits(*lifecycle, exits);
        const auto compatible = [&] {
            return controller->exits().value("options").toList().value(1).toMap().value("compatible").toBool();
        };
        expect(compatible(), "exit incorrectly disabled without preferences");
        expect(pinProtocol ? controller->setManagedProtocolPin(QStringLiteral("xray"))
                           : controller->setEntryPool({QStringLiteral("enx_01")}), "cannot pin route");
        controller->start();
        expect(controller->online() && !compatible(), "exit compatibility ignores route preferences");
        const auto before = lifecycle->exitIntentObservation().sequence;
        controller->selectExit(QStringLiteral("only_b"));
        expect(!lifecycle->exitBusy() && lifecycle->exitIntentObservation().sequence == before &&
            controller->routePreferenceError() == QStringLiteral("no_eligible_candidate"),
            "incompatible exit was submitted to the provider");
        exits.current = "only_b";
        ClientLifecycleIdleHarness::publishExits(*lifecycle, exits);
        expect(controller->exits().value("error").toString() == QStringLiteral("exit_route_conflict") &&
            controller->online() && observation->connectedVersions.size() == 1,
            "external exit conflict was hidden or disconnected the working session");
        exits.current = "both";
        ClientLifecycleIdleHarness::publishExits(*lifecycle, exits);
        expect(controller->routePreferenceError().isEmpty() && controller->exits().value("error").toString().isEmpty() &&
            controller->eligibleCandidateCount() == 1, "resolved exit conflict left stale state");
        controller->stop();
    }
}

// Two exits; WireGuard first and Hysteria2 second in the signed plan. Only
// Hysteria2 is exact.
struct ExitModeFixture {
    std::shared_ptr<ApplicationRefreshObservation> observation = std::make_shared<ApplicationRefreshObservation>();
    ClientLifecycleSnapshot initial = applicationRefreshProfile(42U);
    ClientLifecycleSnapshot replacement;
    std::unique_ptr<ApplicationController> controller;
    ClientLifecycleController* lifecycle{};

    static constexpr auto ExactId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";

    explicit ExitModeFixture(const bool connect = true, const char* const nextRegion = "nl",
        const std::uint64_t nextVersion = 43U)
    {
        observation->localNetworkFixture = true;
        observation->permitInPlaceRefresh = true;
        auto exact = initial.connectionCandidates.front();
        exact.id = ExactId;
        exact.protocol = "hysteria2";
        exact.priority = 1;
        exact.faultDomain = "b";
        initial.connectionCandidates.push_back(exact);
        initial.connectionExitRegion = "de";
        initial.connectionEntryLabels["enx_01"].pingHost = "entry-a.example.test";
        replacement = initial;
        replacement.connectionProfile->manifestVersion = nextVersion;
        replacement.connectionExitRegion = nextRegion;
        observation->localNetworkRepeatProfile = nextVersion == 42U;
        observation->exits = devour::client::DeviceExits{.available = true, .current = "one", .options = {
            {.code = "one", .region = "de", .label = "One", .entries = {"enx_01"},
                .entryPings = {{"enx_01", 60}}, .exactProtocols = {"hysteria2"}},
            {.code = "two", .region = "nl", .label = "Two", .entries = {"enx_01"},
                .entryPings = {{"enx_01", 30}}, .exactProtocols = {"hysteria2"}},
            {.code = "locked", .region = "fr", .label = "Three", .entries = {"enx_01"}, .locked = true},
        }};
        controller = applicationWithRefresh(observation, std::make_shared<NetworkObservation>(), replacement, initial);
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->canStart(); });
        lifecycle = controller->findChild<ClientLifecycleController*>();
        expect(lifecycle != nullptr, "exit mode fixture has no lifecycle");
        devour::app::ClientLifecycleIdleHarness::receiveExits(*lifecycle, *observation->exits);
        if (connect) {
            controller->start();
            expect(controller->online() && observation->connectedCandidate == initial.connectionCandidates.front().id,
                "exit mode fixture did not connect its first candidate");
        }
    }
    ~ExitModeFixture()
    {
        controller->stop();
        devour::app::ClientLifecycleIdleHarness::forgetExits(*lifecycle);
    }
    [[nodiscard]] QString mode() const { return controller->exits().value("mode").toString(); }
    [[nodiscard]] QString blocked() const { return controller->exits().value("blocked").toString(); }
    [[nodiscard]] std::string describe() const
    {
        std::string text = " online=" + std::to_string(controller->online()) + " busy=" + std::to_string(controller->busy()) +
            " requested=" + std::to_string(controller->connectionRequestedForTesting()) +
            " eligible=" + std::to_string(controller->eligibleCandidateCount()) + " blocked=" + blocked().toStdString() +
            " route=" + controller->routePreferenceError().toStdString() + " exit=" + observation->exits->current +
            " asked=" + std::to_string(observation->selectedExits.size()) + " lifecycle=" + lifecycle->error().toStdString() + " events:";
        for (const auto& event : observation->events) text += ' ' + event;
        return text;
    }
    void serverMovesTo(const char* code)
    {
        observation->exits->current = code;
        devour::app::ClientLifecycleIdleHarness::receiveExits(*lifecycle, *observation->exits);
    }
};

void requiredExitUsesOnlyItsExactProtocols()
{
    ExitModeFixture fixture;
    auto& controller = *fixture.controller;
    expect(fixture.mode() == QStringLiteral("automatic"), "a new device did not start in the automatic mode");
    expect(controller.eligibleCandidateCount() == 2, "automatic mode restricted the plan");
    expect(controller.setExitMode(QStringLiteral("preferred")) && controller.online() &&
        controller.eligibleCandidateCount() == 2 && fixture.observation->connectedVersions.size() == 1U,
        "preferred mode touched a working connection");
    expect(controller.setExitMode(QStringLiteral("required")), "required mode was refused");
    waitForApplicationRefresh([&] { return controller.online(); });
    expect(fixture.observation->connectedCandidate == ExitModeFixture::ExactId &&
        fixture.observation->connectedVersions.size() == 2U && controller.eligibleCandidateCount() == 1 &&
        controller.standbyEligibleCandidateCount() == 1 && fixture.blocked().isEmpty(),
        "required mode kept a protocol that can leave elsewhere");

    controller.submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
    controller.pollHealthForTesting();
    expect(controller.eligibleCandidateCount() == 1 &&
        fixture.observation->connectedCandidate == ExitModeFixture::ExactId,
        "a failed required exit fell back to another protocol");
}

void requiredExitDropsTheTunnelWhenTheOperatorMovesTheDevice()
{
    ExitModeFixture fixture;
    auto& controller = *fixture.controller;
    expect(controller.setExitMode(QStringLiteral("required")), "required mode was refused");
    waitForApplicationRefresh([&] { return controller.online(); });
    const auto connections = fixture.observation->connectedVersions.size();
    fixture.serverMovesTo("two");
    expect(!controller.online() && controller.connectionRequestedForTesting() &&
        controller.eligibleCandidateCount() == 0 && !fixture.blocked().isEmpty(),
        "required exit kept a tunnel through the replacement:" + fixture.describe());
    controller.pollHealthForTesting();
    controller.start();
    expect(!controller.online() && fixture.observation->connectedVersions.size() == connections,
        "an unavailable required exit still connected");
    // Start asks the operator for the exit back; its profile follows.
    waitForApplicationRefresh([&] { return !fixture.observation->selectedExits.empty(); });
    expect(fixture.observation->selectedExits.front() == "one", "another exit was requested back");
}

void waitingForTheRequiredExitEndsByItself()
{
    enum class Return { Asked, Listed, Catalog };
    for (const auto way : {Return::Asked, Return::Listed, Return::Catalog}) {
        ExitModeFixture fixture(true, "de");
        auto& controller = *fixture.controller;
        auto& observation = *fixture.observation;
        expect(controller.setExitMode(QStringLiteral("required")), "required mode was refused");
        waitForApplicationRefresh([&] { return controller.online(); });
        const auto connections = observation.connectedVersions.size();
        if (way == Return::Catalog) {
            // The regular refresh notices the replacement and asks for the exit.
            observation.exits->current = "two";
            observation.refuseExits = true;
            observation.serveExits = true;
            devour::app::ClientLifecycleIdleHarness::refreshCatalog(*fixture.lifecycle);
            waitForApplicationRefresh([&] { return !observation.selectedExits.empty() && !controller.online(); });
            observation.refuseExits = false;
            controller.start();
        } else {
            observation.refuseExits = way == Return::Listed;
            fixture.serverMovesTo("two");
            // The request for the exit can already be on its way.
            expect(!controller.online() && !fixture.blocked().isEmpty(),
                "required exit kept a tunnel through the replacement:" + fixture.describe());
            controller.start();
            waitForApplicationRefresh([&] { return !observation.selectedExits.empty() && !fixture.lifecycle->exitBusy(); });
        }
        if (way == Return::Listed) {
            // Refused now, listed again later: the waiting device looks itself.
            auto* const check = fixture.lifecycle->findChild<QTimer*>(QStringLiteral("requiredExitTimer"));
            expect(!controller.online() && controller.connectionRequestedForTesting() && check && check->isActive(),
                "nothing looks for the required exit while the device waits");
            observation.exits->current = "one";
            observation.serveExits = true;
            check->start(0);
        }
        try {
            waitForApplicationRefresh([&] {
                return controller.online() && observation.exits->current == "one" && fixture.blocked().isEmpty() &&
                    observation.connectedVersions.size() > connections;
            });
        } catch (const std::exception&) {
            throw std::runtime_error("the wait for the required exit never ended, way " +
                std::to_string(static_cast<int>(way)) + ":" + fixture.describe());
        }
        expect(observation.selectedExits.front() == "one" && observation.connectedCandidate == ExitModeFixture::ExactId &&
            (way == Return::Listed || observation.connectedVersions.back() != 42U),
            "the returned required exit was not used, or was used with the profile of the replacement");
    }
}

void requiredExitThatStopsAnsweringIsLookedUpAgain()
{
    // The operator replaced the exit, or reissued its paths, and this device
    // still works from the list and the profile of before.
    enum class Change { Replaced, Reissued };
    for (const auto change : {Change::Replaced, Change::Reissued}) for (const bool coldStart : {false, true}) {
        ExitModeFixture fixture(false, "de");
        auto& controller = *fixture.controller;
        auto& observation = *fixture.observation;
        expect(controller.setExitMode(QStringLiteral("required")), "required mode was refused");
        const auto lose = [&] {
            observation.serveExits = true;
            if (change == Change::Reissued) { observation.oldestWorkingVersion = 43U; return; }
            observation.exits->current = "two";
            observation.refuseExits = true;
            observation.connectFailureCode = "handshake_timeout";
        };
        if (coldStart) lose();
        controller.start();
        if (!coldStart) {
            expect(controller.online(), "the required exit did not connect:" + fixture.describe());
            lose();
            controller.submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
            controller.pollHealthForTesting();
        }
        const std::string way = " change " + std::to_string(static_cast<int>(change)) + " cold " + std::to_string(coldStart);
        try {
            if (change == Change::Replaced) {
                waitForApplicationRefresh([&] { return !observation.selectedExits.empty() && !fixture.lifecycle->exitBusy(); });
                expect(observation.selectedExits.front() == "one" && !fixture.blocked().isEmpty(),
                    "the replaced exit was not noticed:" + fixture.describe());
                observation.refuseExits = false;
                observation.connectFailureCode.clear();
                controller.start();
            }
            waitForApplicationRefresh([&] {
                if (!controller.online()) controller.pollHealthForTesting();
                return controller.online() && fixture.blocked().isEmpty();
            });
        } catch (const std::exception& error) {
            throw std::runtime_error(error.what() + way + fixture.describe());
        }
        expect(observation.connectedCandidate == ExitModeFixture::ExactId && observation.exits->current == "one",
            "the required exit came back through another path," + way + fixture.describe());
    }
}

void exitSwitchAsksAgainOnlyForAProfileOfAnotherExit()
{
    const auto settle = [] {
        QEventLoop loop;
        QTimer::singleShot(100, &loop, &QEventLoop::quit);
        loop.exec();
    };
    {
        // The newer profile was issued for the switch before this one.
        ExitModeFixture fixture;
        fixture.observation->exits->options[2].locked = false;
        fixture.serverMovesTo("one");
        expect(fixture.controller->setExitMode(QStringLiteral("preferred")), "preferred mode was refused");
        fixture.controller->selectExit(QStringLiteral("locked"));
        waitForApplicationRefresh([&] { return fixture.observation->supersededVersions.size() >= 2U; });
        settle();
        expect(fixture.observation->supersededVersions == std::vector<std::uint64_t>{42U, 43U},
            "a profile of another exit was taken for the new one, or was asked for without end");
    }
    // A service that keeps one version for every exit is asked once.
    ExitModeFixture fixture(true, "de", 42U);
    expect(fixture.controller->setExitMode(QStringLiteral("preferred")), "preferred mode was refused");
    fixture.controller->selectExit(QStringLiteral("two"));
    waitForApplicationRefresh([&] { return !fixture.observation->supersededVersions.empty(); });
    settle();
    expect(fixture.observation->supersededVersions == std::vector<std::uint64_t>{42U} && fixture.controller->online() &&
        fixture.lifecycle->error() == QStringLiteral("none"),
        "an unchanged profile version became a failure");
}

void exitModeSetByAnotherProcessIsKept()
{
    ExitModeFixture fixture(false);
    ClientLifecycleController commandLine;
    devour::app::ClientLifecycleIdleHarness::rememberMode(commandLine,
        {.mode = devour::app::ExitMode::Preferred, .code = "one"});
    fixture.serverMovesTo("one");
    expect(fixture.mode() == QStringLiteral("preferred"), "the window wrote its old exit mode back");
}

void exitsOfOneCountryCannotBeRequired()
{
    ExitModeFixture fixture;
    fixture.observation->exits->options[1].region = "de";
    fixture.serverMovesTo("one");
    expect(!fixture.controller->setExitMode(QStringLiteral("required")) && fixture.controller->online(),
        "an exit was required that the signed profile cannot tell from another");
}

void leavingTheRequiredModeResumesTheWaitingConnection()
{
    ExitModeFixture fixture;
    auto& controller = *fixture.controller;
    expect(controller.setExitMode(QStringLiteral("required")), "required mode was refused");
    waitForApplicationRefresh([&] { return controller.online(); });
    // An entry's own list cannot bring the exit back, so nothing else helps.
    fixture.observation->exits->fromEntry = true;
    fixture.serverMovesTo("two");
    expect(!controller.online() && fixture.blocked() == QStringLiteral("exit_replaced"),
        "required exit accepted the entry's replacement");
    controller.selectExit(QStringLiteral("two"));
    expect(fixture.observation->selectedExits.empty() && controller.exits().value("error").toString() ==
        QStringLiteral("required_exit_needs_service"), "a required exit was changed without its profile");
    expect(controller.setExitMode(QStringLiteral("preferred")), "the required mode could not be left");
    waitForApplicationRefresh([&] { return controller.online(); });
    expect(fixture.blocked().isEmpty() && controller.eligibleCandidateCount() == 2,
        "leaving the required mode kept its restriction");
}

void exitSwitchWaitsForTheProfileOfTheNewExit()
{
    for (const bool required : {true, false}) {
        ExitModeFixture fixture;
        auto& controller = *fixture.controller;
        expect(controller.setExitMode(required ? QStringLiteral("required") : QStringLiteral("preferred")),
            "exit mode was refused");
        waitForApplicationRefresh([&] { return controller.online(); });
        const auto before = fixture.observation->connectedVersions.size();
        controller.selectExit(QStringLiteral("two"));
        waitForApplicationRefresh([&] {
            return fixture.observation->boundVersions.back() != 42U && controller.online();
        });
        expect(fixture.observation->selectedExits == std::vector<std::string>{"two"} &&
            fixture.observation->supersededVersions == std::vector<std::uint64_t>{42U},
            "an exit switch did not ask for the profile of the new exit exactly once");
        const auto& connected = fixture.observation->connectedVersions;
        expect(!required || std::none_of(connected.begin() + static_cast<std::ptrdiff_t>(before), connected.end(),
                [](const auto version) { return version == 42U; }),
            "a required exit connected with the profile of the previous one");
        const auto preference = fixture.lifecycle->exitPreference();
        expect(preference.code == "two" && fixture.blocked().isEmpty() &&
            fixture.mode() == (required ? QStringLiteral("required") : QStringLiteral("preferred")),
            "the picked exit was not remembered with its mode");
    }
}

void requiredModeIsRefusedWithoutAnExactRoute()
{
    ExitModeFixture fixture;
    auto& controller = *fixture.controller;
    expect(controller.reconnectWithProtocol(QStringLiteral("wireguard")), "protocol pin was refused");
    waitForApplicationRefresh([&] { return controller.online(); });
    const auto connections = fixture.observation->connectedVersions.size();
    expect(!controller.setExitMode(QStringLiteral("required")) && controller.online() &&
        fixture.mode() == QStringLiteral("automatic") &&
        fixture.observation->connectedVersions.size() == connections,
        "required mode accepted a protocol that can leave elsewhere");
    expect(!controller.setExitMode(QStringLiteral("anything")), "an unknown mode was accepted");
    // The plan lost the choice: the stored mode stays, but is not applied.
    expect(controller.reconnectWithProtocol(QString{}) && controller.setExitMode(QStringLiteral("required")),
        "required mode was refused without a pin");
    fixture.observation->exits->chooseExit = false;
    fixture.serverMovesTo("two");
    expect(fixture.blocked().isEmpty() && controller.eligibleCandidateCount() == 2,
        "a plan without a choice was still restricted");
}

void automaticExitIsChosenOnceByMeasuredDelay()
{
    ExitModeFixture fixture(false);
    auto& controller = *fixture.controller;
    const auto host = QStringLiteral("entry-a.example.test");
    expect(controller.setExitMode(QStringLiteral("automatic")) &&
        controller.automaticExitHosts() == QStringList{host}, "automatic mode has nothing to measure");
    controller.chooseAutomaticExit({});
    controller.chooseAutomaticExit({{host, -1}});
    expect(fixture.observation->selectedExits.empty() && !fixture.lifecycle->exitBusy(),
        "an exit was moved without a measurement");
    controller.chooseAutomaticExit({{host, 20}});
    waitForApplicationRefresh([&] { return !fixture.observation->selectedExits.empty() && !fixture.lifecycle->exitBusy(); });
    expect(fixture.observation->selectedExits == std::vector<std::string>{"two"} &&
        fixture.mode() == QStringLiteral("automatic"), "the fastest exit was not chosen or the mode changed");
    // Within the noise the exit in use stays.
    fixture.observation->exits->options[0].entryPings[0].milliseconds = 25;
    fixture.serverMovesTo("two");
    controller.chooseAutomaticExit({{host, 20}});
    expect(fixture.observation->selectedExits.size() == 1U && !fixture.lifecycle->exitBusy(),
        "a few milliseconds moved the device");
    expect(controller.setExitMode(QStringLiteral("preferred")) && controller.automaticExitHosts().isEmpty(),
        "a fixed exit still measures");

    // Connected, a ping would measure the tunnel: the reported delays decide.
    ExitModeFixture connected;
    connected.serverMovesTo("one");
    expect(connected.controller->setExitMode(QStringLiteral("automatic")) &&
        connected.controller->automaticExitHosts().isEmpty(), "a live tunnel is still measured from inside");
    connected.controller->chooseAutomaticExit({});
    waitForApplicationRefresh([&] { return !connected.observation->selectedExits.empty(); });
    expect(connected.observation->selectedExits.front() == "two", "the shorter path from the entry in use was not chosen");
}

void exitModeOfEarlierVersionsIsPreferred()
{
    using devour::app::ClientLifecycleIdleHarness;
    using devour::app::ExitMode;
    ClientLifecycleController controller;
    ClientLifecycleIdleHarness::forgetExits(controller);
    expect(controller.exitPreference().mode == ExitMode::Automatic, "a new device has a fixed exit");
    const devour::client::DeviceExits exits{.available = true, .current = "ams",
        .options = {{.code = "ams", .region = "nl", .label = "Amsterdam"}}};
    ClientLifecycleIdleHarness::rememberExits(controller, exits);
    const auto preference = controller.exitPreference();
    expect(preference.mode == ExitMode::Preferred && preference.code == "ams",
        "the exit picked in an earlier version was not kept");
    ClientLifecycleIdleHarness::forgetExits(controller);
}

void emptyRefreshOrExitIntersectionKeepsWorkingPathAndAllowsSignedRecovery()
{
    using devour::app::ClientLifecycleIdleHarness;
    enum class Scenario { RefreshProfile, ExitWhileOnline, ExitWhileOffline, UnreachableExit, IncompatibleProtocol, SecondExit };
    for (const auto scenario : {Scenario::RefreshProfile, Scenario::ExitWhileOnline,
             Scenario::ExitWhileOffline, Scenario::UnreachableExit, Scenario::IncompatibleProtocol, Scenario::SecondExit}) {
        const bool updateExit = scenario != Scenario::RefreshProfile;
        const bool offline = scenario == Scenario::ExitWhileOffline;
        const bool unreachableExit = scenario == Scenario::UnreachableExit;
        const bool incompatibleProtocol = scenario == Scenario::IncompatibleProtocol;
        const bool secondExit = scenario == Scenario::SecondExit;
        const auto observation = std::make_shared<ApplicationRefreshObservation>();
        observation->localNetworkFixture = true; // Keep the signed timer out of the forced refresh.
        observation->permitInPlaceRefresh = true;
        const auto network = std::make_shared<NetworkObservation>();
        auto initial = applicationRefreshProfile(42U);
        initial.connectionCandidates.front().protocol = "xray_client";
        auto replacement = applicationRefreshProfile(43U);
        replacement.connectionCandidates.front().id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
        replacement.connectionCandidates.front().entryCode = "entry_b";
        if (!updateExit) replacement.connectionCandidates.front().protocol = "xray_client";
        const auto expectedReplacement = replacement.connectionCandidates.front().id;
        if (updateExit) {
            initial.connectionCandidates.front().faultDomain = "a";
            initial.connectionCandidates.push_back({
                .id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                .entryCode = "entry_c",
                .protocol = "xray_client",
                .priority = secondExit ? 2U : 1U,
                .faultDomain = "c",
            });
            auto reachable = replacement.connectionCandidates.front();
            if (!incompatibleProtocol) reachable.protocol = "xray_client";
            reachable.priority = secondExit ? 1 : 2;
            reachable.faultDomain = "b";
            initial.connectionCandidates.push_back(std::move(reachable));
        }
        auto controller = applicationWithRefresh(observation, network, replacement, initial);
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->canStart(); });
        expect(controller->setManagedProtocolPin(QStringLiteral("xray")),
            "intersection fixture failed to pin the old protocol");
        expect(controller->setEntryPool({QStringLiteral("enx_01")}),
            "intersection fixture failed to prefer entry A");
        controller->start();
        expect(controller->online() && observation->connectedCandidate == initial.connectionCandidates.front().id,
            "intersection fixture did not connect entry A");
        if (offline) {
            observation->connectFailureCode = "engine_start_failure";
            controller->submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
            expect(!controller->online() && controller->automaticReconnectSeconds() >= 0,
                "offline intersection fixture did not arm native recovery on the old scope");
        }
        auto* lifecycle = controller->findChild<ClientLifecycleController*>();
        expect(lifecycle != nullptr, "intersection fixture is missing its lifecycle controller");
        if (updateExit) {
            auto entries = std::vector<std::string>{unreachableExit ? "entry_d" : "entry_b"};
            if (secondExit) entries.push_back("entry_c");
            ClientLifecycleIdleHarness::publishExits(*lifecycle,
                {.available = true, .current = "fixture-exit",
                    .options = {{.code = "fixture-exit", .region = "de",
                        .entries = std::move(entries)}}});
        } else ClientLifecycleIdleHarness::publishProfile(*lifecycle, replacement);
        expect(controller->online() != offline && controller->connectionRequestedForTesting() &&
            controller->routePreferenceError() == QStringLiteral("no_eligible_candidate"),
            "empty candidate intersection tore down the working path or failed to surface the conflict");
        if (offline) {
            expect(controller->automaticReconnectSeconds() >= 0,
                "empty offline intersection retired the scheduled recovery");
            observation->connectFailureCode.clear();
            network->scope.scopeId = std::string(64U, 'b');
            network->events.networkChanged = true;
            controller->processNetworkChangeForTesting();
            controller->pollHealthForTesting();
        } else {
            expect(observation->connectedVersions.size() == 1,
                "working path was replaced in response to the empty intersection");
            controller->submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
        }
        if (unreachableExit || incompatibleProtocol) {
            expect(!controller->online() && controller->eligibleCandidateCount() == 0 &&
                observation->connectedVersions.size() == 1 && observation->protectionEnabled,
                "recovery ignored the exit or the protocol pin");
            controller->stop();
            continue;
        }
        waitForApplicationRefresh([&] { return controller->online(); });
        expect(observation->connectedCandidate == expectedReplacement && observation->connectedVersions.size() == 2 &&
            controller->eligibleCandidateCount() == (secondExit ? 2 : 1) && controller->connectionRequestedForTesting(),
            "cold recovery did not select only the entry that reaches the exit");
        if (secondExit) {
            ClientLifecycleIdleHarness::publishExits(*lifecycle,
                {.available = true, .current = "fixture-exit",
                    .options = {{.code = "fixture-exit", .region = "de", .entries = {"enx_01", "entry_b"}}}});
            expect(controller->online() && observation->connectedCandidate == expectedReplacement &&
                observation->connectedVersions.size() == 2, "second exit refresh unnecessarily replaced B");
            expect(observation->latestPendingConnectEligibility ==
                std::unordered_set<std::string>{initial.connectionCandidates.front().id},
                "the latest cold scope did not reach pending agent Connect cleanup");
            controller->submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
            expect(controller->eligibleCandidateCount() == 1 &&
                observation->connectedCandidate != "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                "cold recovery after the second exit refresh still considered C");
        }
        controller->stop();
    }
}

void applicationRouteDataComesOnlyFromSignedProfile()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto initial = applicationRefreshProfile(42U);
    initial.connectionCandidates.insert(initial.connectionCandidates.begin(), {
        .id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        .entryCode = "entry_b",
        .protocol = "xray_client",
        .priority = 2,
    });
    initial.connectionCandidates.insert(initial.connectionCandidates.begin(), {
        .id = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        .entryCode = "enx_01",
        .protocol = "xray_client",
        .priority = 3,
    });
    initial.connectionCandidates.push_back({
        .id = "ffffffff-ffff-4fff-8fff-ffffffffffff",
        .entryCode = "enx_01",
        .protocol = "wg_adaptive",
        .priority = 1,
    });
    initial.connectionExitRegion = "de";
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U), initial);
    expect(controller->entryServers().isEmpty() &&
               controller->exitRegion().isEmpty(),
           "a configured client exposed servers before any signed profile");

    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    const QVariantList servers = controller->entryServers();
    expect(servers.size() == 2 &&
               servers.at(0).toMap().value(QStringLiteral("code")).toString() ==
                   QStringLiteral("enx_01") &&
               servers.at(1).toMap().value(QStringLiteral("code")).toString() ==
                   QStringLiteral("entry_b") &&
               controller->exitRegion() == QStringLiteral("de"),
           "entry servers or exit region did not come from the signed profile");
    expect(servers.at(0).toMap().value(QStringLiteral("protocols")).toStringList() ==
               QStringList{QStringLiteral("wireguard"), QStringLiteral("xray")} &&
               servers.at(1).toMap().value(QStringLiteral("protocols")).toStringList() ==
               QStringList{QStringLiteral("xray")},
           "entry protocols were duplicated, lost or reordered");

    expect(!controller->setEntryPool({QStringLiteral("not_in_plan")}) &&
               controller->routePreferenceError() == QStringLiteral("unknown_entry"),
           "an entry outside the signed plan was accepted");
    expect(controller->setEntryPool({QStringLiteral("entry_b")}) &&
               controller->eligibleCandidateCount() == 1,
           "the entry pool did not restrict the signed plan");
    expect(!controller->setManagedProtocolPin(QStringLiteral("wireguard")) &&
               controller->routePreferenceError() ==
                   QStringLiteral("no_eligible_candidate"),
           "a protocol pin ignored the active entry pool");
    expect(controller->setEntryPool({}) &&
               controller->eligibleCandidateCount() == 4,
           "an empty pool did not restore automatic entry selection");
}

void applicationRefreshReplacesFailoverPolicy()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto replacement = applicationRefreshProfile(43U);
    replacement.connectionPolicy->failureThreshold = 1U;
    replacement.connectionPolicy->minimumDwell = std::chrono::seconds(0);
    replacement.connectionCandidates.push_back({
        .id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        .entryCode = "enx_02",
        .protocol = "wg_adaptive",
        .priority = 1,
    });
    auto controller = applicationWithRefresh(observation, network, replacement);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->canStart(); });
    controller->start();
    waitForApplicationRefresh([&] {
        return observation->connectedVersions.size() == 2U;
    });
    controller->submitHealthSampleForTesting(
        devour::failover::HealthSnapshot::softFailure());
    expect(observation->connectedVersions ==
               std::vector<std::uint64_t>{42U, 43U, 43U} &&
               observation->connectedCandidate ==
                   "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
           "replacement retained the prior failover policy or candidate plan");
}

void applicationPublishesRefreshOnlyAfterRebinding()
{
    const auto observation = std::make_shared<ApplicationRefreshObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto controller = applicationWithRefresh(
        observation, network, applicationRefreshProfile(43U));
    QObject::connect(
        controller.get(), &ApplicationController::clientLifecycleChanged,
        controller.get(), [&] {
            if (observation->refreshCalls.load() != 0 &&
                observation->connectedVersions.empty()) {
                controller->start();
            }
        });
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] {
        return !observation->connectedVersions.empty();
    });
    expect(observation->connectedVersions == std::vector<std::uint64_t>{43U},
           "synchronous lifecycle observer connected the obsolete profile");
}

struct OfflineImportObservation {
    std::atomic<int> imports{0};
    std::atomic<int> requests{0};
    std::atomic<bool> outsideMainThread{false};
    std::mutex mutex;
    std::string importedBytes;
};

class OfflineImportRuntime final : public IClientLifecycleRuntime {
public:
    OfflineImportRuntime(std::shared_ptr<OfflineImportObservation> observation,
                         ClientLifecycleSnapshot result)
        : observation_(std::move(observation)), result_(std::move(result)) {}
    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        return applicationRefreshProfile(42U);
    }
    [[nodiscard]] ClientLifecycleSnapshot importProfile(const std::string& document) override
    {
        observation_->outsideMainThread = QThread::currentThread() != QCoreApplication::instance()->thread();
        { const std::scoped_lock lock(observation_->mutex); observation_->importedBytes = document; }
        observation_->imports.fetch_add(1);
        return result_;
    }
    [[nodiscard]] devour::client::SignedProfileImportDocument offlineProfileRequest() override
    {
        observation_->outsideMainThread = QThread::currentThread() != QCoreApplication::instance()->thread();
        observation_->requests.fetch_add(1);
        return {.document = "{\"schema\":1,\"kind\":\"devour-offline-profile-request\"}"};
    }
private:
    std::shared_ptr<OfflineImportObservation> observation_;
    ClientLifecycleSnapshot result_;
};

std::unique_ptr<ApplicationController> applicationWithOfflineImport(
    const std::shared_ptr<OfflineImportObservation>& imports,
    const std::shared_ptr<ApplicationRefreshObservation>& vpn,
    ClientLifecycleSnapshot result = applicationRefreshProfile(43U))
{
    auto network = std::make_shared<NetworkObservation>();
    return std::make_unique<ApplicationController>(
        [imports, result = std::move(result)] {
            return std::make_unique<OfflineImportRuntime>(imports, result);
        },
        [vpn](devour::agent::LocalAgentVpnProfileBinding binding) {
            vpn->boundVersions.push_back(binding.manifestVersion);
            return std::make_unique<ApplicationRefreshAgent>(binding.manifestVersion, vpn);
        },
        [network] {
            auto runtime = persistenceFactory(network)();
            runtime->stateStore = std::make_unique<ApplicationRefreshStateStore>();
            return runtime;
        });
}

void offlineImportRebindsDisconnectedProfileOnWorker()
{
    const auto imports = std::make_shared<OfflineImportObservation>();
    const auto vpn = std::make_shared<ApplicationRefreshObservation>();
    auto controller = applicationWithOfflineImport(imports, vpn);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->importSignedProfileText(QStringLiteral("{\"signed\":true}\n"));
    expect(controller->clientLifecycleBusy() && !controller->clientCanImportProfile(),
           "import did not serialize lifecycle work");
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    expect(controller->clientProfileImportState() == QStringLiteral("imported") &&
           controller->clientProfileImportError() == QStringLiteral("none") &&
           vpn->boundVersions == std::vector<std::uint64_t>{42U, 43U} &&
           vpn->connectedVersions.empty() && controller->canStart(),
           "offline import did not replace disconnected binding exactly once");
    expect(imports->outsideMainThread && imports->imports == 1, "import ran on GUI thread");
    const std::scoped_lock lock(imports->mutex);
    expect(imports->importedBytes == "{\"signed\":true}\n", "pasted signed bytes changed");
}

void offlineImportRebindsConnectedProfileWithoutReleasingProtection()
{
    const auto imports = std::make_shared<OfflineImportObservation>();
    const auto vpn = std::make_shared<ApplicationRefreshObservation>();
    auto controller = applicationWithOfflineImport(imports, vpn);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->start();
    expect(controller->online(), "connected import fixture failed");
    controller->importSignedProfileText(QStringLiteral("signed-profile"));
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    // The lifecycle worker can finish while reentryBlocked defers the
    // accepted profile's GUI binding to lifecycleChangeTimer_. Observe the
    // replacement itself before checking its complete event sequence.
    waitForApplicationRefresh([&] { return controller->online() && vpn->connectedVersions.size() >= 2U; });
    expect(controller->online() && vpn->connectedVersions == std::vector<std::uint64_t>{42U, 43U} &&
           vpn->protectionEnabled && vpn->events == std::vector<std::string>{
               "connect:42", "disconnect:42", "connect:43"},
           "signed import lost intent or reused the superseded connection; online=" +
               std::to_string(controller->online()) + "; protection=" + std::to_string(vpn->protectionEnabled) +
               "; connects=" + std::to_string(vpn->connectedVersions.size()) + "; events=" +
               [&] { std::string text; for (const auto& event : vpn->events) { if (!text.empty()) text += ','; text += event; } return text; }());
}

void offlineImportFailurePreservesCurrentBinding()
{
    for (const bool malformedSuccess : {false, true}) {
        const auto imports = std::make_shared<OfflineImportObservation>();
        const auto vpn = std::make_shared<ApplicationRefreshObservation>();
        auto rejected = applicationRefreshProfile(43U);
        if (malformedSuccess) rejected.pendingEnrollmentStoreError =
            devour::client::PendingEnrollmentStoreError::StorageFailure;
        else rejected.activationError = devour::client::ProfileActivationError::AgentRejected;
        auto controller = applicationWithOfflineImport(imports, vpn, rejected);
        controller->startClientLifecycle();
        waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
        controller->start();
        controller->importSignedProfileText(QStringLiteral("bad-signature-or-stage"));
        waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
        expect(controller->clientProfileImportState() == QStringLiteral("failed") &&
               controller->clientProfileImportError() != QStringLiteral("none") && controller->online() &&
               controller->clientProfileReady() && vpn->boundVersions == std::vector<std::uint64_t>{42U} &&
               vpn->connectedVersions == std::vector<std::uint64_t>{42U} && vpn->protectionEnabled,
               "failed import published malformed success or retired active binding");
    }
}

void offlineImportBoundsInputBeforeRuntime()
{
    const auto imports = std::make_shared<OfflineImportObservation>();
    const auto vpn = std::make_shared<ApplicationRefreshObservation>();
    auto controller = applicationWithOfflineImport(imports, vpn);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->importSignedProfileText(QString(5 * 1024 * 1024 + 1, QChar('x')));
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    expect(controller->clientProfileImportError() == QStringLiteral("too_large") && imports->imports == 0,
           "oversized input reached runtime");
    controller->importSignedProfileText(QString{});
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    expect(controller->clientProfileImportError() == QStringLiteral("invalid_input"), "empty paste accepted");
    controller->importSignedProfileFile(QUrl(QStringLiteral("https://example.invalid/profile.json")));
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    expect(controller->clientProfileImportError() == QStringLiteral("unsafe_path") && imports->imports == 0 &&
           vpn->boundVersions == std::vector<std::uint64_t>{42U}, "remote file URL reached import runtime");
}

void offlineFileImportPreservesExactBytes()
{
    QTemporaryDir fixture;
    expect(fixture.isValid(), "cannot create file import fixture");
    QFile input(fixture.filePath(QStringLiteral("profile.json")));
    expect(input.open(QIODevice::WriteOnly), "cannot write file import fixture");
    const QByteArray body("{\"signed\":\"profile\"}\r\n");
    expect(input.write(body) == body.size(), "cannot write complete fixture");
    input.close();
    const auto imports = std::make_shared<OfflineImportObservation>();
    const auto vpn = std::make_shared<ApplicationRefreshObservation>();
    auto controller = applicationWithOfflineImport(imports, vpn);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->importSignedProfileFile(QUrl::fromLocalFile(input.fileName()));
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    expect(controller->clientProfileImportState() == QStringLiteral("imported") && imports->outsideMainThread,
           "file import failed or ran on GUI thread");
    const std::scoped_lock lock(imports->mutex);
    expect(imports->importedBytes == body.toStdString(), "file import changed signed contents");
}

void offlineRequestDoesNotChangeActiveProfile()
{
    const auto imports = std::make_shared<OfflineImportObservation>();
    const auto vpn = std::make_shared<ApplicationRefreshObservation>();
    auto controller = applicationWithOfflineImport(imports, vpn);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->start();
    controller->prepareOfflineProfileRequest();
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    expect(controller->clientProfileImportState() == QStringLiteral("request_ready") &&
           !controller->clientProfileImportRequest().isEmpty() && controller->online() &&
           vpn->boundVersions == std::vector<std::uint64_t>{42U} && imports->requests == 1 &&
           imports->imports == 0 && imports->outsideMainThread,
           "public request export changed profile or ran on UI thread");
}

void offlineImportUnavailableWithoutConfiguredEnrollment()
{
    ApplicationController controller;
    expect(!controller.clientCanImportProfile(), "unconfigured app exposes signed import");
    controller.importSignedProfileText(QStringLiteral("{}"));
    controller.prepareOfflineProfileRequest();
    expect(controller.clientProfileImportState() == QStringLiteral("idle") &&
           controller.clientProfileImportRequest().isEmpty(), "unconfigured import changed lifecycle");
}

class ControllerDiagnosticFixture final {
public:
    ControllerDiagnosticFixture()
    {
        expect(directory_.isValid(), "cannot create private diagnostic fixture directory");
        const auto child = directory_.filePath(QStringLiteral("diagnostics"));
#ifdef _WIN32
        const std::filesystem::path native(child.toStdWString());
#else
        const std::filesystem::path native(child.toStdString());
#endif
        expect(devour::diagnostics::start({.directory = native}), "diagnostic fixture did not start");
    }
    ~ControllerDiagnosticFixture() { devour::diagnostics::stop(); }

    [[nodiscard]] std::vector<QJsonObject> finish()
    {
        devour::diagnostics::stop();
        QFile file(directory_.filePath(QStringLiteral("diagnostics/diagnostic-current.jsonl")));
        expect(file.open(QIODevice::ReadOnly), "diagnostic fixture file was not created");
        bytes_ = file.readAll();
        std::vector<QJsonObject> events;
        for (const auto& line : bytes_.split('\n')) {
            if (line.isEmpty()) continue;
            QJsonParseError error;
            const auto document = QJsonDocument::fromJson(line, &error);
            expect(error.error == QJsonParseError::NoError && document.isObject(), "invalid diagnostic JSONL");
            const auto event = document.object();
            expect(event.value(QStringLiteral("schema")).toInt() == 1 &&
                   event.value(QStringLiteral("fields")).isObject(), "diagnostic shape drifted");
            const auto fields = event.value(QStringLiteral("fields")).toObject();
            expect(static_cast<std::size_t>(fields.size()) <= devour::diagnostics::MaximumDiagnosticEventFields,
                "controller exceeded bounded diagnostic fields");
            for (auto it = fields.begin(); it != fields.end(); ++it) {
                expect(it.value().isDouble(), "controller diagnostic included nonnumeric data");
            }
            events.push_back(event);
        }
        expect(!events.empty(), "controller produced no diagnostic events");
        return events;
    }

    void expectRedacted() const
    {
        for (const QByteArray& forbidden : std::vector<QByteArray>{
                 sampleAccessKey().toUtf8(), "diagnostic-access-input", "diagnostic-document-payload",
                 "diagnostic-private-output", "diagnostic-raw-exception", "diagnostic-file-path",
                 "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222",
                 "https://diagnostic-origin.invalid", directory_.path().toUtf8()}) {
            expect(!bytes_.contains(forbidden), "diagnostics exposed input, identity, path or exception text");
        }
    }
private:
    QTemporaryDir directory_;
    QByteArray bytes_;
};

[[nodiscard]] QString diagnosticEventName(const devour::diagnostics::Event event)
{
    const auto name = devour::diagnostics::eventName(event);
    return QString::fromLatin1(name.data(), static_cast<qsizetype>(name.size()));
}

[[nodiscard]] QString diagnosticFieldName(const devour::diagnostics::Field field)
{
    const auto name = devour::diagnostics::fieldName(field);
    return QString::fromLatin1(name.data(), static_cast<qsizetype>(name.size()));
}

[[nodiscard]] bool diagnosticHasField(const std::vector<QJsonObject>& events,
    const devour::diagnostics::Event event, const devour::diagnostics::Field field,
    const std::uint64_t value)
{
    return std::ranges::any_of(events, [&](const QJsonObject& record) {
        const auto fields = record.value(QStringLiteral("fields")).toObject();
        return record.value(QStringLiteral("event")).toString() == diagnosticEventName(event) &&
            fields.contains(diagnosticFieldName(field)) &&
            fields.value(diagnosticFieldName(field)).toInteger(-1) == static_cast<qint64>(value);
    });
}

void expectDiagnosticOrder(const std::vector<QJsonObject>& events,
    const std::initializer_list<devour::diagnostics::Event> expected)
{
    auto next = events.begin();
    for (const auto event : expected) {
        next = std::find_if(next, events.end(), [&](const QJsonObject& record) {
            return record.value(QStringLiteral("event")).toString() == diagnosticEventName(event);
        });
        expect(next != events.end(), "diagnostic lifecycle event missing or out of order");
        ++next;
    }
}

class DiagnosticLifecycleRuntime final : public IClientLifecycleRuntime {
public:
    explicit DiagnosticLifecycleRuntime(const bool recovery = false, const bool refreshThrows = false)
        : recovery_(recovery), refreshThrows_(refreshThrows) {}
    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        if (refreshThrows_) {
            auto snapshot = applicationRefreshProfile(42U);
            snapshot.profileRefreshAfter = std::chrono::system_clock::now() - std::chrono::hours(1);
            return snapshot;
        }
        if (!recovery_) return {.state = EnrollmentState::Unenrolled};
        return {.state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::ProfileFailure,
            .apiError = devour::client::ClientApiError::TransportFailure,
            .credentialStoreError = devour::client::DeviceCredentialStoreError::UnprotectFailure,
            .pendingEnrollmentStoreError = devour::client::PendingEnrollmentStoreError::UnprotectFailure,
            .profileError = devour::client::ProfileLifecycleError::TrustRejected,
            .pendingEnrollment = true};
    }
    [[nodiscard]] ClientLifecycleSnapshot activate(const std::string&) override
    {
        return applicationRefreshProfile(42U);
    }
    [[nodiscard]] ClientLifecycleSnapshot recover() override { return applicationRefreshProfile(43U); }
    [[nodiscard]] ClientLifecycleSnapshot importProfile(const std::string&) override
    {
        throw std::runtime_error("diagnostic-raw-exception diagnostic-document-payload");
    }
    [[nodiscard]] devour::client::SignedProfileImportDocument offlineProfileRequest() override
    {
        return {.document = "diagnostic-private-output"};
    }
    [[nodiscard]] bool catalogRefreshEnabled() const noexcept override { return refreshThrows_; }
    [[nodiscard]] bool profileRefreshEnabled() const noexcept override { return refreshThrows_; }
    [[nodiscard]] ClientLifecycleSnapshot refreshProfile() override
    {
        throw std::runtime_error("diagnostic-raw-exception diagnostic-document-payload");
    }
    [[nodiscard]] CatalogRefreshSnapshot refreshCatalog() override
    {
        throw std::runtime_error("diagnostic-raw-exception https://diagnostic-origin.invalid");
    }
private:
    bool recovery_;
    bool refreshThrows_;
};

void lifecycleDiagnosticsPreserveTypedOutcomesAndRedactInputs()
{
    using Event = devour::diagnostics::Event;
    using Field = devour::diagnostics::Field;
    ControllerDiagnosticFixture log;
    {
        ClientLifecycleController controller([] { return std::make_unique<DiagnosticLifecycleRuntime>(); });
        controller.start();
        waitUntilFinished(controller);
        controller.activate(QStringLiteral("diagnostic-access-input"));
        expect(!controller.busy(), "diagnostic invalid activation changed control flow");
        controller.activate(sampleAccessKey());
        waitUntilFinished(controller);
        controller.importProfileText(QStringLiteral("diagnostic-document-payload"));
        waitUntilFinished(controller);
        controller.importProfileFile(QUrl(QStringLiteral("https://diagnostic-origin.invalid/diagnostic-file-path")));
        waitUntilFinished(controller);
        controller.prepareOfflineProfileRequest();
        waitUntilFinished(controller);
    }
    {
        ClientLifecycleController controller([] { return std::make_unique<DiagnosticLifecycleRuntime>(true); });
        controller.start();
        waitUntilFinished(controller);
        expect(controller.recoverable(), "diagnostic recovery fixture did not preserve pending enrollment");
        controller.recover();
        waitUntilFinished(controller);
    }
    {
        // Agent rejection is coherent only for an enrolled snapshot whose
        // lifecycle itself succeeded. Keep its typed diagnostic coverage
        // separate from the unreadable pending-enrollment recovery above.
        auto observation = std::make_shared<RuntimeObservation>();
        auto* const mainThread = QThread::currentThread();
        ClientLifecycleController controller([observation, mainThread] {
            return std::make_unique<FakeRuntime>(observation, mainThread, ClientLifecycleSnapshot{
                .state = EnrollmentState::EnrolledOffline,
                .activationError = devour::client::ProfileActivationError::AgentRejected,
                .agentError = devour::agent::LocalAgentError::ClockUntrusted,
                .credentialIdentityEvaluated = true,
                .enrolledDeviceId = "22222222-2222-4222-8222-222222222222"});
        });
        controller.start();
        waitUntilFinished(controller);
        expect(controller.state() == QStringLiteral("enrolled_offline") && !controller.profileReady(),
            "diagnostic agent-rejection fixture violated the lifecycle snapshot contract");
    }
    {
        ClientLifecycleController controller([]() -> std::unique_ptr<IClientLifecycleRuntime> {
            throw std::runtime_error("diagnostic-raw-exception diagnostic-private-output");
        });
        controller.start();
        waitUntilFinished(controller);
    }
    const auto events = log.finish();
    expectDiagnosticOrder(events, {Event::BootstrapStarted, Event::BootstrapResult,
        Event::ActivationStarted, Event::ActivationResult, Event::ActivationStarted, Event::ActivationResult,
        Event::ProfileImportStarted, Event::RuntimeFailure, Event::ProfileImportResult,
        Event::ProfileImportStarted, Event::ProfileImportResult, Event::OfflineRequestResult,
        Event::BootstrapStarted, Event::BootstrapResult, Event::RecoveryStarted, Event::RecoveryResult,
        Event::BootstrapStarted, Event::BootstrapResult,
        Event::BootstrapStarted, Event::RuntimeFailure, Event::BootstrapResult});
    expect(diagnosticHasField(events, Event::ActivationResult, Field::Error,
               static_cast<std::uint64_t>(EnrollmentLifecycleError::InvalidInput)) &&
           diagnosticHasField(events, Event::ActivationResult, Field::ManifestVersion, 42U) &&
           diagnosticHasField(events, Event::RecoveryResult, Field::ManifestVersion, 43U) &&
           diagnosticHasField(events, Event::BootstrapResult, Field::InitializationFailure, 1U),
           "activation, recovery or exception diagnostics lost typed outcomes");
    expect(diagnosticHasField(events, Event::BootstrapResult, Field::CredentialStoreError,
               static_cast<std::uint64_t>(devour::client::DeviceCredentialStoreError::UnprotectFailure)) &&
           diagnosticHasField(events, Event::BootstrapResult, Field::PendingEnrollmentStoreError,
               static_cast<std::uint64_t>(devour::client::PendingEnrollmentStoreError::UnprotectFailure)) &&
           diagnosticHasField(events, Event::BootstrapResult, Field::AgentError,
               static_cast<std::uint64_t>(devour::agent::LocalAgentError::ClockUntrusted)) &&
           diagnosticHasField(events, Event::ProfileImportResult, Field::ImportError,
               static_cast<std::uint64_t>(devour::client::SignedProfileImportError::UnsafePath)) &&
           diagnosticHasField(events, Event::ProfileImportResult, Field::ImportError,
               static_cast<std::uint64_t>(devour::client::SignedProfileImportError::Unavailable)),
           "diagnostics replaced original typed errors with normalized UI state");
    log.expectRedacted();
}

void refreshDiagnosticsPreserveProfileVersionGuardAndBackoff()
{
    using Event = devour::diagnostics::Event;
    using Field = devour::diagnostics::Field;
    ControllerDiagnosticFixture log;
    applicationRebindsDisconnectedProfileWithoutConnecting();
    crossedProfileDeadlineDoesNotBypassCatalogOnlyGuardFailureBackoff();
    {
        ClientLifecycleController controller(
            [] { return std::make_unique<DiagnosticLifecycleRuntime>(false, true); },
            profileTestSchedule());
        controller.start();
        waitUntilCondition([&] {
            return !controller.catalogBusy() && controller.error() == QStringLiteral("transport_failure") &&
                controller.catalogError() == QStringLiteral("api_failure");
        }, "throwing refresh diagnostic fixture did not settle");
        expect(controller.profileReady() && controller.connectionProfile()->manifestVersion == 42U,
            "logging exceptions changed prior binding preservation");
    }
    const auto events = log.finish();
    expectDiagnosticOrder(events, {Event::BootstrapStarted, Event::BootstrapResult,
        Event::CatalogRefreshStarted, Event::CatalogRefreshResult, Event::RefreshScheduled,
        Event::ProfileRefreshStarted, Event::ProfileRefreshResult, Event::CatalogRefreshResult,
        Event::RefreshScheduled});
    expect(diagnosticHasField(events, Event::ProfileRefreshResult, Field::ManifestVersion, 43U) &&
           diagnosticHasField(events, Event::ProfileRefreshResult, Field::Success, 1U) &&
           diagnosticHasField(events, Event::ProfileRefreshResult, Field::GuardError,
               static_cast<std::uint64_t>(devour::client::CatalogRefreshStateStoreError::WriteFailure)) &&
           diagnosticHasField(events, Event::CatalogRefreshResult, Field::GuardError,
               static_cast<std::uint64_t>(devour::client::CatalogRefreshStateStoreError::WriteFailure)) &&
           diagnosticHasField(events, Event::RefreshScheduled, Field::DelayMilliseconds, 180U) &&
           diagnosticHasField(events, Event::RefreshScheduled, Field::RetryAttempt, 1U) &&
           diagnosticHasField(events, Event::RuntimeFailure, Field::Operation,
               static_cast<std::uint64_t>(Event::ProfileRefreshResult)) &&
           diagnosticHasField(events, Event::RuntimeFailure, Field::Operation,
               static_cast<std::uint64_t>(Event::CatalogRefreshResult)) &&
           diagnosticHasField(events, Event::ProfileRefreshResult, Field::ApiError,
               static_cast<std::uint64_t>(devour::client::ClientApiError::TransportFailure)) &&
           diagnosticHasField(events, Event::CatalogRefreshResult, Field::ApiError,
               static_cast<std::uint64_t>(devour::client::ClientApiError::TransportFailure)),
           "refresh diagnostics lost staged version or guard/backoff details");
    log.expectRedacted();
}

struct OpenVpnLanObservation {
    std::mutex mutex;
    devour::agent::OpenVpnLanStatus status{
        .error = devour::agent::LocalAgentError::None, .available = true};
    std::atomic<int> connects{0}, disconnects{0}, releases{0}, statusCalls{0};
    std::atomic<int> activeCalls{0}, maximumActiveCalls{0};
    std::atomic<bool> factoryOutsideUi{false}, callsOutsideUi{true};
    std::atomic<bool> exactProfile{false}, validKeys{true}, holdConnect{false}, holdStatus{false};
    std::atomic<bool> transportFails{false}, rejectConnect{false};
};

class OpenVpnLanFakeClient final : public devour::agent::ILocalAgentClient {
public:
    explicit OpenVpnLanFakeClient(std::shared_ptr<OpenVpnLanObservation> observation)
        : observation_(std::move(observation)) {}
    devour::agent::LocalAgentCapabilities capabilities() override { return {}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override
    {
        return {.error = devour::agent::LocalAgentError::Rejected};
    }
    devour::agent::OpenVpnLanStatus openVpnLanStatus() override
    {
        Call call(*observation_);
        ++observation_->statusCalls;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (observation_->holdStatus && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
        if (observation_->transportFails) return {
            .error = devour::agent::LocalAgentError::Unavailable,
            .errorCode = "private-profile-sentinel raw-exception /private/path"};
        const std::scoped_lock lock(observation_->mutex);
        return observation_->status;
    }
    devour::agent::OpenVpnLanStatus connectOpenVpnLan(
        devour::agent::OpenVpnLanConnectRequest request, std::string key) override
    {
        Call call(*observation_);
        ++observation_->connects;
        observation_->exactProfile = std::string_view(
            reinterpret_cast<const char*>(request.profile.bytes().data()), request.profile.size()) ==
            "private-profile-sentinel\n";
        if (!devour::agent::isValidOpenVpnLanIdempotencyKey(
                devour::agent::OpenVpnLanOperation::Connect, key)) observation_->validKeys = false;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (observation_->holdConnect && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
        const std::scoped_lock lock(observation_->mutex);
        auto& status = observation_->status;
        if (observation_->rejectConnect) {
            status.error = devour::agent::LocalAgentError::Rejected;
            status.errorCode = "private-profile-sentinel raw-exception /private/path";
            return status;
        }
        if (status.protectionRetained && request.routesText != "192.168.50.0/24") {
            auto rejected = status;
            rejected.error = devour::agent::LocalAgentError::Rejected;
            rejected.errorCode = "lan_routes_unavailable";
            return rejected;
        }
        status = {.error = devour::agent::LocalAgentError::None, .available = true,
            .connected = true, .protectionRetained = true, .interfaceLuid = 123U,
            .nativeAuthenticated = true, .routes = {"192.168.50.0/24"}};
        return status;
    }
    devour::agent::OpenVpnLanStatus disconnectOpenVpnLan(std::string key) override
    {
        Call call(*observation_);
        ++observation_->disconnects;
        if (!devour::agent::isValidOpenVpnLanIdempotencyKey(
                devour::agent::OpenVpnLanOperation::Disconnect, key)) observation_->validKeys = false;
        const std::scoped_lock lock(observation_->mutex);
        auto& status = observation_->status;
        status.error = devour::agent::LocalAgentError::None;
        status.errorCode.clear();
        status.connected = false;
        status.nativeAuthenticated = false;
        status.interfaceLuid = 0;
        return status;
    }
    devour::agent::OpenVpnLanStatus releaseOpenVpnLanProtection(std::string key) override
    {
        Call call(*observation_);
        ++observation_->releases;
        if (!devour::agent::isValidOpenVpnLanIdempotencyKey(
                devour::agent::OpenVpnLanOperation::ReleaseProtection, key)) observation_->validKeys = false;
        const std::scoped_lock lock(observation_->mutex);
        observation_->status = {.error = devour::agent::LocalAgentError::None, .available = true};
        return observation_->status;
    }
private:
    struct Call {
        OpenVpnLanObservation& observation;
        explicit Call(OpenVpnLanObservation& value) : observation(value)
        {
            if (QThread::currentThread() == QCoreApplication::instance()->thread()) observation.callsOutsideUi = false;
            const int count = ++observation.activeCalls;
            int highest = observation.maximumActiveCalls;
            while (count > highest && !observation.maximumActiveCalls.compare_exchange_weak(highest, count)) {}
        }
        ~Call() { --observation.activeCalls; }
    };
    std::shared_ptr<OpenVpnLanObservation> observation_;
};

void configureOpenVpnLan(ApplicationController& controller,
    const std::shared_ptr<OpenVpnLanObservation>& observation)
{
    controller.setOpenVpnLanClientFactory([observation] {
        observation->factoryOutsideUi = QThread::currentThread() != QCoreApplication::instance()->thread();
        return std::make_unique<OpenVpnLanFakeClient>(observation);
    });
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "LAN initialization did not finish");
    expect(controller.openVpnLanAvailable(), "fake LAN capability was not published");
}

std::unique_ptr<ApplicationController> managedWireGuardApplicationForLanTests()
{
    auto controller = applicationWithOfflineImport(std::make_shared<OfflineImportObservation>(),
        std::make_shared<ApplicationRefreshObservation>());
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->start();
    expect(controller->openVpnLanParentReady(), "LAN fixture did not establish healthy managed WireGuard");
    return controller;
}

QUrl writeOpenVpnLanFixture(QTemporaryDir& directory, const int size = 0)
{
    expect(directory.isValid(), "LAN temporary directory unavailable");
    QFile file(directory.filePath(QStringLiteral("test-profile.ovpn")));
    expect(file.open(QIODevice::WriteOnly), "LAN fixture could not open");
    const QByteArray bytes = size > 0 ? QByteArray(size, 'x') : QByteArray("private-profile-sentinel\n");
    expect(file.write(bytes) == bytes.size(), "LAN fixture write failed");
    file.close();
    return QUrl::fromLocalFile(file.fileName());
}

void openVpnLanDefaultsUnavailableWithoutComposition()
{
    ApplicationController controller;
    expect(!controller.openVpnLanAvailable() && !controller.openVpnLanBusy() &&
        controller.openVpnLanState() == QStringLiteral("unavailable"), "LAN falsely advertised without composition");
    controller.connectOpenVpnLanFile(QUrl(QStringLiteral("file:///not-read.ovpn")),
        QStringLiteral("192.168.50.0/24"), {});
    expect(!controller.openVpnLanBusy() && !controller.openVpnLanConnected(), "unconfigured LAN invoked work");
}

void openVpnLanCommandsRunOffUiAndRespectWireGuardParentReplacement()
{
    const auto imports = std::make_shared<OfflineImportObservation>();
    const auto vpn = std::make_shared<ApplicationRefreshObservation>();
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    auto controller = applicationWithOfflineImport(imports, vpn);
    configureOpenVpnLan(*controller, lan);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->start();
    expect(controller->online(), "primary fixture did not connect");
    const auto primaryEvents = vpn->events;
    QTemporaryDir directory;
    const auto file = writeOpenVpnLanFixture(directory);
    controller->connectOpenVpnLanFile(file, QStringLiteral("192.168.50.0/24"), {});
    waitUntilCondition([&] { return !controller->openVpnLanBusy(); }, "LAN connection did not finish");
    expect(controller->online() && controller->openVpnLanConnected() && vpn->events == primaryEvents,
        "LAN connect touched primary agent");
    controller->releaseOpenVpnLanProtection();
    expect(lan->releases == 0, "LAN release was allowed while connected");
    {
        // Model the service's parent-owned teardown; Qt must consume this
        // status without sending a competing LAN disconnect or auto-reconnect.
        const std::scoped_lock lock(lan->mutex);
        lan->status.connected = false;
        lan->status.nativeAuthenticated = false;
        lan->status.interfaceLuid = 0;
    }
    controller->importSignedProfileText(QStringLiteral("signed-profile"));
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    waitUntilCondition([&] { return !controller->openVpnLanBusy() && controller->openVpnLanAvailable() &&
        controller->openVpnLanState() == QStringLiteral("protected"); }, "LAN parent-rebind reconciliation did not finish");
    expect(controller->online() && !controller->openVpnLanConnected() && controller->openVpnLanProtectionRetained() &&
        vpn->connectedVersions == std::vector<std::uint64_t>{42U, 43U} &&
        lan->connects == 1 && lan->disconnects == 0 && lan->releases == 0,
        "primary replacement kept stale LAN connected state or implicitly released/reconnected LAN");
    controller->connectOpenVpnLanFile(file, QStringLiteral("192.168.50.0/24"), {});
    waitUntilCondition([&] { return !controller->openVpnLanBusy(); }, "LAN reconnect to new parent did not finish");
    expect(controller->openVpnLanConnected(), "LAN explicit reconnect to new parent failed");
    const auto reboundEvents = vpn->events;
    controller->disconnectOpenVpnLan();
    waitUntilCondition([&] { return !controller->openVpnLanBusy(); }, "LAN disconnect did not finish");
    expect(controller->online() && !controller->openVpnLanConnected() &&
        controller->openVpnLanProtectionRetained() && vpn->events == reboundEvents,
        "LAN disconnect released protection or changed primary");
    controller->releaseOpenVpnLanProtection();
    waitUntilCondition([&] { return !controller->openVpnLanBusy(); }, "LAN release did not finish");
    expect(controller->online() && !controller->openVpnLanProtectionRetained() &&
        vpn->events == reboundEvents && lan->releases == 1 && lan->validKeys &&
        lan->exactProfile && lan->factoryOutsideUi && lan->callsOutsideUi && lan->maximumActiveCalls == 1,
        "LAN transport ownership, input bytes or primary isolation failed");
}

void openVpnLanBusyWorkIsSerializedWithoutBlockingUi()
{
    auto owner = managedWireGuardApplicationForLanTests();
    auto& controller = *owner;
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    configureOpenVpnLan(controller, lan);
    QTemporaryDir directory;
    const auto file = writeOpenVpnLanFixture(directory);
    lan->holdConnect = true;
    controller.connectOpenVpnLanFile(file, QStringLiteral("192.168.50.0/24"), {});
    waitUntilCondition([&] { return lan->connects == 1; }, "LAN worker did not start held connect");
    expect(controller.openVpnLanBusy(), "LAN busy state not retained during IPC");
    controller.connectOpenVpnLanFile(file, QStringLiteral("192.168.50.0/24"), {});
    controller.disconnectOpenVpnLan();
    controller.refreshOpenVpnLanStatus();
    bool eventProcessed = false;
    QTimer::singleShot(0, &controller, [&] { eventProcessed = true; });
    waitUntilCondition([&] { return eventProcessed; }, "LAN IPC blocked UI event processing");
    lan->holdConnect = false;
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "held LAN connect did not finish");
    expect(lan->connects == 1 && lan->disconnects == 0 && lan->maximumActiveCalls == 1,
        "busy LAN queued duplicate or competing operations");
}

void openVpnLanReconnectKeepsProtectionAndRejectsRouteChange()
{
    auto owner = managedWireGuardApplicationForLanTests();
    auto& controller = *owner;
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    lan->status.protectionRetained = true;
    lan->status.routes = {"192.168.50.0/24"};
    configureOpenVpnLan(controller, lan);
    QTemporaryDir directory;
    const auto file = writeOpenVpnLanFixture(directory);
    controller.connectOpenVpnLanFile(file, QStringLiteral("192.168.60.0/24"), {});
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "LAN route conflict did not finish");
    expect(!controller.openVpnLanConnected() && controller.openVpnLanProtectionRetained() &&
        controller.openVpnLanError() == QStringLiteral("lan_routes_unavailable") && lan->releases == 0,
        "route conflict released retained protection");
    controller.connectOpenVpnLanFile(file, QStringLiteral("192.168.50.0/24"), {});
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "LAN protected reconnect did not finish");
    expect(controller.openVpnLanConnected() && controller.openVpnLanProtectionRetained() &&
        lan->connects == 2 && lan->releases == 0, "reconnect required an unsafe protection release");
}

void openVpnLanFileAndMetadataBoundsRejectBeforeConnect()
{
    auto owner = managedWireGuardApplicationForLanTests();
    auto& controller = *owner;
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    configureOpenVpnLan(controller, lan);
    const auto routes = QStringLiteral("192.168.50.0/24");
    controller.connectOpenVpnLanFile(QUrl(QStringLiteral("https://example.invalid/profile.ovpn")), routes, {});
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "unsafe LAN URL did not finish");
    expect(controller.openVpnLanError() == QStringLiteral("unsafe_path") && lan->connects == 0,
        "remote profile URL reached LAN connect");
    QTemporaryDir directory;
    const auto file = writeOpenVpnLanFixture(directory, static_cast<int>(devour::agent::MaximumOpenVpnLanProfileBytes + 1U));
    controller.connectOpenVpnLanFile(file, routes, {});
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "oversized LAN file did not finish");
    expect(controller.openVpnLanError() == QStringLiteral("profile_too_large") && lan->connects == 0,
        "oversized profile reached LAN connect");
    controller.connectOpenVpnLanFile(file, {}, {});
    expect(controller.openVpnLanError() == QStringLiteral("routes_required") && !controller.openVpnLanBusy(),
        "empty routes started LAN work");
    controller.connectOpenVpnLanFile(file, QString(4097, QChar('x')), {});
    expect(controller.openVpnLanError() == QStringLiteral("routes_too_large"), "LAN route bound was ignored");
    controller.connectOpenVpnLanFile(file, routes, QStringLiteral("server\nscript"));
    expect(controller.openVpnLanError() == QStringLiteral("invalid_tls_identity") && lan->connects == 0,
        "control characters reached LAN TLS override");
}

void openVpnLanUnknownStatusPreservesProtectionAndRedactsErrors()
{
    auto owner = managedWireGuardApplicationForLanTests();
    auto& controller = *owner;
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    lan->status = {.error = devour::agent::LocalAgentError::None, .available = true,
        .connected = true, .protectionRetained = true, .interfaceLuid = 123U,
        .nativeAuthenticated = true, .routes = {"192.168.50.0/24"}};
    configureOpenVpnLan(controller, lan);
    lan->transportFails = true;
    controller.refreshOpenVpnLanStatus();
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "failed LAN status did not finish");
    expect(controller.openVpnLanState() == QStringLiteral("unknown") && !controller.openVpnLanConnected() &&
        controller.openVpnLanProtectionRetained() && !controller.openVpnLanAvailable() &&
        controller.openVpnLanError() == QStringLiteral("unavailable"),
        "unknown LAN status released state or exposed arbitrary backend text");
    controller.releaseOpenVpnLanProtection();
    expect(lan->releases == 0, "unknown LAN state authorized release");
    lan->transportFails = false;
    controller.refreshOpenVpnLanStatus();
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "LAN status recovery did not finish");
    expect(controller.openVpnLanConnected() && controller.openVpnLanProtectionRetained(),
        "LAN status did not recover authenticated session");
}

void openVpnLanUnavailableStatusDoesNotBlinkCheckingOnEveryRefresh()
{
    ApplicationController controller;
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    lan->transportFails = true;
    controller.setOpenVpnLanClientFactory([lan] {
        return std::make_unique<OpenVpnLanFakeClient>(lan);
    });
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "initial unavailable LAN status did not finish");
    expect(controller.openVpnLanState() == QStringLiteral("unknown") &&
        controller.openVpnLanError() == QStringLiteral("unavailable"),
        "unavailable LAN service did not publish a stable actionable status");

    lan->holdStatus = true;
    controller.refreshOpenVpnLanStatus();
    expect(controller.openVpnLanBusy() && controller.openVpnLanState() == QStringLiteral("unknown"),
        "background LAN retry re-entered the initial checking state");
    lan->holdStatus = false;
    waitUntilCondition([&] { return !controller.openVpnLanBusy(); }, "unavailable LAN retry did not finish");
    expect(controller.openVpnLanState() == QStringLiteral("unknown") && !controller.openVpnLanAvailable(),
        "unavailable LAN retry advertised a connection");
}

void openVpnLanRequiresHealthyManagedPrimary()
{
    ApplicationController disconnected;
    const auto unavailableParent = std::make_shared<OpenVpnLanObservation>();
    configureOpenVpnLan(disconnected, unavailableParent);
    disconnected.connectOpenVpnLanFile(QUrl(QStringLiteral("file:///must-not-read.ovpn")),
        QStringLiteral("192.168.50.0/24"), {});
    expect(!disconnected.openVpnLanParentReady() && !disconnected.openVpnLanBusy() &&
        disconnected.openVpnLanError() == QStringLiteral("primary_vpn_required") && unavailableParent->connects == 0,
        "LAN connect was admitted without a managed parent");

    const auto imports = std::make_shared<OfflineImportObservation>();
    auto openVpnPrimary = applicationRefreshProfile(43U);
    openVpnPrimary.connectionCandidates[0].protocol = "openvpn";
    auto controller = applicationWithOfflineImport(imports, std::make_shared<ApplicationRefreshObservation>(), openVpnPrimary);
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    configureOpenVpnLan(*controller, lan);
    controller->startClientLifecycle();
    waitForApplicationRefresh([&] { return controller->clientCanImportProfile(); });
    controller->start();
    expect(controller->openVpnLanParentReady(), "initial managed primary was not accepted as LAN parent");
    controller->importSignedProfileText(QStringLiteral("signed-profile"));
    waitForApplicationRefresh([&] { return !controller->clientLifecycleBusy(); });
    expect(controller->online() && controller->openVpnLanParentReady(),
        "healthy managed OpenVPN primary was not accepted as LAN parent");
    QTemporaryDir directory;
    const auto file = writeOpenVpnLanFixture(directory);
    controller->connectOpenVpnLanFile(file, QStringLiteral("192.168.50.0/24"), {});
    waitUntilCondition([&] { return !controller->openVpnLanBusy(); }, "LAN over OpenVPN primary did not finish");
    expect(controller->openVpnLanConnected() && lan->connects == 1,
        "LAN over a healthy managed OpenVPN primary was rejected");
}

void openVpnLanParentStopSuppressesStaleConnectedStatus()
{
    auto controller = managedWireGuardApplicationForLanTests();
    const auto lan = std::make_shared<OpenVpnLanObservation>();
    lan->status = {.error = devour::agent::LocalAgentError::None, .available = true,
        .connected = true, .protectionRetained = true, .interfaceLuid = 123U,
        .nativeAuthenticated = true, .routes = {"192.168.50.0/24"}};
    configureOpenVpnLan(*controller, lan);
    expect(controller->openVpnLanConnected(), "LAN fixture was not connected over WireGuard");
    controller->stop();
    expect(!controller->openVpnLanParentReady() && !controller->openVpnLanConnected() &&
        controller->openVpnLanState() == QStringLiteral("parent_unavailable") &&
        controller->openVpnLanProtectionRetained() && lan->disconnects == 0 && lan->releases == 0,
        "stopped parent left a usable LAN claim or raced service-owned teardown");
    controller->releaseOpenVpnLanProtection();
    expect(lan->releases == 0, "stale LAN snapshot authorized release during parent teardown");
}

struct Wave2LifecycleObservation {
    std::atomic<int> refreshes{0}, signouts{0}, cancellations{0}, policyCalls{0};
    std::atomic<bool> policyStarted{false}, policyCancelled{false}, foregroundCancelled{false};
};

struct ConnectionFailureRenewalObservation {
    std::atomic<int> observations{0}, refreshes{0}, failureReports{0};
    std::atomic<bool> release{true}, reportedBeforeRefresh{false};
    bool returnSameFirst{true};
};

class ConnectionFailureRenewalRuntime final : public IClientLifecycleRuntime {
public:
    explicit ConnectionFailureRenewalRuntime(std::shared_ptr<ConnectionFailureRenewalObservation> observation)
        : observation_(std::move(observation)) {}
    ClientLifecycleSnapshot bootstrap() override { return applicationRefreshProfile(42U); }
    ClientLifecycleSnapshot observe() override
    {
        ++observation_->observations;
        return {.state = EnrollmentState::EnrolledOffline,
            .activationError = devour::client::ProfileActivationError::AgentRejected,
            .agentError = devour::agent::LocalAgentError::ClockUntrusted};
    }
    bool profileRefreshEnabled() const noexcept override { return true; }
    bool recordConnectionProfileFailure(const devour::agent::LocalAgentVpnProfileBinding& failedProfile) override
    {
        if (failedProfile != *applicationRefreshProfile(42U).connectionProfile) return false;
        ++observation_->failureReports;
        return true;
    }
    ClientLifecycleSnapshot refreshProfile() override
    {
        const int call = ++observation_->refreshes;
        observation_->reportedBeforeRefresh = observation_->failureReports == call;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        while (!observation_->release && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
        return applicationRefreshProfile(observation_->returnSameFirst && call == 1 ? 42U : 43U);
    }
private:
    std::shared_ptr<ConnectionFailureRenewalObservation> observation_;
};

void nativeProfileFailureReobservesOnceAndRequiresHigherSignedRevision()
{
    auto observation = std::make_shared<ConnectionFailureRenewalObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<ConnectionFailureRenewalRuntime>(observation);
    });
    controller.setProfileRetrySchedule(std::chrono::milliseconds(80), std::chrono::milliseconds(160));
    controller.start();
    waitUntilFinished(controller);
    const auto failed = *controller.connectionProfile();
    for (int repeat = 0; repeat < 20; ++repeat)
        controller.requestProfileRenewalAfterConnectionFailure(failed);
    expect(!controller.profileReady() && !controller.connectionProfile(),
        "native-rejected binding remained connectable while renewal was pending");
    waitUntilCondition([&] { return observation->refreshes == 1 &&
        controller.error() == QStringLiteral("profile_refresh_required"); },
        "same-version recovery response did not settle behind its signed-version floor");
    expect(!controller.profileReady() && observation->observations == 0 && observation->failureReports == 1 &&
        observation->reportedBeforeRefresh,
        "repeated native samples triggered duplicate recovery or accepted the rejected revision");
    waitUntilCondition([&] { return controller.profileReady(); }, "higher signed profile did not recover readiness");
    expect(controller.connectionProfile()->manifestVersion == 43U && observation->refreshes == 2 &&
        observation->observations == 0 && observation->failureReports == 2,
        "native profile recovery bypassed bounded retry or missed the explicit floor before a retry");
}

struct CommandLineProfileObservation {
    std::atomic<int> refreshes{0};
    std::atomic<int> refusals{0};
};

// A fresh enrolment whose first profile the agent refused (its clock anchor is
// not established yet): enrolled, nothing connectable until a retry succeeds.
class CommandLineProfileRuntime final : public IClientLifecycleRuntime {
public:
    explicit CommandLineProfileRuntime(std::shared_ptr<CommandLineProfileObservation> observation)
        : observation_(std::move(observation)) {}
    ClientLifecycleSnapshot bootstrap() override { return refused(); }
    bool profileRefreshEnabled() const noexcept override { return true; }
    ClientLifecycleSnapshot refreshProfile() override
    {
        const int call = ++observation_->refreshes;
        return call <= observation_->refusals ? refused() : applicationRefreshProfile(43U);
    }
private:
    [[nodiscard]] static ClientLifecycleSnapshot refused()
    {
        return {.state = EnrollmentState::EnrolledOffline,
            .activationError = devour::client::ProfileActivationError::AgentRejected,
            .agentError = devour::agent::LocalAgentError::ClockUntrusted};
    }
    std::shared_ptr<CommandLineProfileObservation> observation_;
};

[[nodiscard]] ClientLifecycleController::ProfileExpedite expediteWhenIdle(ClientLifecycleController& controller)
{
    auto result = ClientLifecycleController::ProfileExpedite::Deferred;
    waitUntilCondition([&] {
        result = controller.expediteProfileAcquisition();
        return result != ClientLifecycleController::ProfileExpedite::Deferred;
    }, "profile expedite stayed deferred behind unrelated refresh work");
    return result;
}

void commandLineExpeditesTheProfileWithoutWaitingForTheBackoff()
{
    auto observation = std::make_shared<CommandLineProfileObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<CommandLineProfileRuntime>(observation);
    });
    // Far beyond the test deadline: only the explicit request can fetch now.
    controller.setProfileRetrySchedule(std::chrono::seconds(30), std::chrono::seconds(60));
    controller.start();
    waitUntilFinished(controller);
    expect(!controller.profileReady() && controller.error() == QStringLiteral("profile_refresh_required") &&
            observation->refreshes == 0,
        "fixture did not start as a refused profile awaiting refresh: state=" +
            controller.state().toStdString() + " error=" + controller.error().toStdString());
    expect(expediteWhenIdle(controller) == ClientLifecycleController::ProfileExpedite::Started,
        "a one-shot command could not request the missing profile");
    waitUntilCondition([&] { return controller.profileReady(); },
        "expedited profile request did not make the device connectable");
    expect(observation->refreshes == 1, "expedite issued more than one profile request");
    expect(!controller.profileAcquisitionPending() &&
        controller.expediteProfileAcquisition() == ClientLifecycleController::ProfileExpedite::Unavailable,
        "a ready profile still reported a pending acquisition or accepted another request");
}

void commandLineKeepsWaitingThroughARefusedProfileRetry()
{
    auto observation = std::make_shared<CommandLineProfileObservation>();
    observation->refusals = 1;
    ClientLifecycleController controller([observation] {
        return std::make_unique<CommandLineProfileRuntime>(observation);
    });
    controller.setProfileRetrySchedule(std::chrono::milliseconds(300), std::chrono::milliseconds(600));
    controller.start();
    waitUntilFinished(controller);
    const auto result = expediteWhenIdle(controller);
    expect(result == ClientLifecycleController::ProfileExpedite::Started,
        "a one-shot command could not request the missing profile");
    waitUntilCondition([&] { return observation->refreshes >= 1 && !controller.profileReady(); },
        "the refused first profile request did not complete");
    // Between the refusal and its retry the command must keep waiting: the
    // backoff timer is the answer on its way, not a reason to give up.
    expect(controller.profileReady() || controller.profileAcquisitionPending(),
        "a refused profile with a scheduled retry was reported as not pending");
    waitUntilCondition([&] { return controller.profileReady(); },
        "the scheduled retry after a refused profile did not recover readiness", 5000);
    expect(observation->refreshes == 2, "the refused profile was retried more than once");
}

void nativeProfileRenewalPreservesOriginalConnectAndResumesOnce(const std::string& refusalCode)
{
    auto renewal = std::make_shared<ConnectionFailureRenewalObservation>();
    renewal->returnSameFirst = false;
    renewal->release = false;
    auto vpn = std::make_shared<ApplicationRefreshObservation>();
    vpn->connectFailureCode = refusalCode;
    auto network = std::make_shared<NetworkObservation>();
    ApplicationController controller(
        [renewal] { return std::make_unique<ConnectionFailureRenewalRuntime>(renewal); },
        [vpn](devour::agent::LocalAgentVpnProfileBinding binding) -> std::unique_ptr<devour::failover::IVpnAgent> {
            vpn->boundVersions.push_back(binding.manifestVersion);
            return std::make_unique<ApplicationRefreshAgent>(binding.manifestVersion, vpn);
        },
        [network] {
            auto runtime = persistenceFactory(network)();
            runtime->stateStore = std::make_unique<ApplicationRefreshStateStore>();
            return runtime;
        });
    controller.startClientLifecycle();
    waitForApplicationRefresh([&] { return controller.canStart(); });
    controller.start();
    waitForApplicationRefresh([&] { return renewal->refreshes == 1; });
    expect(controller.connectionRequestedForTesting() && renewal->failureReports == 1,
        "validity renewal discarded the original authorized Connect or duplicated refresh");
    vpn->connectFailureCode.clear();
    renewal->release = true;
    waitForApplicationRefresh([&] { return controller.online(); });
    expect(controller.connectionRequestedForTesting() && renewal->reportedBeforeRefresh &&
        renewal->refreshes == 1 && renewal->failureReports == 1 && renewal->observations == 0 &&
        vpn->connectedVersions == std::vector<std::uint64_t>{42U, 43U},
        "renewed signed profile did not resume original Connect exactly once");
    controller.stop();
}

#ifdef _WIN32
void coldDesktopRenewsSignedIntentWithoutOverridingSavedPoolChoice()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    for (const bool savedPoolChoice : {true, false}) {
        QTemporaryDir temporary;
        expect(temporary.isValid(), "cannot create desktop renewal settings");
        const auto settings = temporary.filePath(QStringLiteral("desktop.ini"));
        if (savedPoolChoice) {
            QSettings retained(settings, QSettings::IniFormat);
            retained.setValue(QStringLiteral("runtime/desktopConnectionIntent"),
                QVariantMap{{QStringLiteral("poolKey"), QStringLiteral("saved-local-key")}});
            retained.sync();
        }
        const auto service = std::make_shared<StopConfirmationObservation>();
        service->session = {.sessionError = LocalAgentSessionError::ClockUntrusted};
        service->protection.phase = ProtectionPhase::IdleOpen;
        service->protection.observed = ProtectionObservation::Open;
        service->protection.error = ProtectionError::ClockUntrusted;
        service->protection.profileExpired = true;
        const auto renewal = std::make_shared<ConnectionFailureRenewalObservation>();
        renewal->returnSameFirst = false;
        const auto vpn = std::make_shared<ApplicationRefreshObservation>();
        const auto network = std::make_shared<NetworkObservation>();
        ApplicationController controller(
            [renewal] { return std::make_unique<ConnectionFailureRenewalRuntime>(renewal); },
            [vpn](LocalAgentVpnProfileBinding binding) -> std::unique_ptr<devour::failover::IVpnAgent> {
                return std::make_unique<ApplicationRefreshAgent>(binding.manifestVersion, vpn);
            },
            [network] {
                auto runtime = persistenceFactory(network)();
                runtime->stateStore = std::make_unique<ApplicationRefreshStateStore>();
                return runtime;
            });
        controller.enableDesktopConnectionIntent(settings);
        controller.startClientLifecycle();
        waitForApplicationRefresh([&] { return controller.clientProfileReady(); });
        controller.setSessionControlClientFactory([service] { return std::make_unique<StopConfirmationClient>(service); });
        waitUntilCondition([&] { return service->statuses > 0 && !controller.serviceSessionDiscoveryPending(); },
            "desktop did not read the authenticated signed-renewal status");
        if (savedPoolChoice) {
            expect(!controller.connectionRequestedForTesting() && renewal->refreshes == 0 && vpn->connectedVersions.empty() &&
                QSettings(settings, QSettings::IniFormat).contains(QStringLiteral("runtime/desktopConnectionIntent")),
                "signed renewal overrode an existing saved local-key choice");
        } else {
            waitForApplicationRefresh([&] { return controller.online(); });
            expect(renewal->failureReports == 1 && renewal->refreshes == 1 &&
                vpn->connectedVersions == std::vector<std::uint64_t>{43U},
                "cold desktop did not renew and reconnect the owner's signed request once");
        }
        controller.shutdownForTesting();
    }
}
#endif

void stopDuringNativeProfileRenewalDoesNotReconnect()
{
    auto renewal = std::make_shared<ConnectionFailureRenewalObservation>();
    renewal->returnSameFirst = false;
    renewal->release = false;
    auto vpn = std::make_shared<ApplicationRefreshObservation>();
    vpn->connectFailureCode = "mobile_activation_clock_untrusted";
    auto network = std::make_shared<NetworkObservation>();
    ApplicationController controller(
        [renewal] { return std::make_unique<ConnectionFailureRenewalRuntime>(renewal); },
        [vpn](devour::agent::LocalAgentVpnProfileBinding binding) -> std::unique_ptr<devour::failover::IVpnAgent> {
            vpn->boundVersions.push_back(binding.manifestVersion);
            return std::make_unique<ApplicationRefreshAgent>(binding.manifestVersion, vpn);
        },
        [network] {
            auto runtime = persistenceFactory(network)();
            runtime->stateStore = std::make_unique<ApplicationRefreshStateStore>();
            return runtime;
        });
    controller.startClientLifecycle();
    waitForApplicationRefresh([&] { return controller.canStart(); });
    controller.start();
    waitForApplicationRefresh([&] { return renewal->refreshes == 1; });
    controller.stop();
    vpn->connectFailureCode.clear();
    renewal->release = true;
    waitForApplicationRefresh([&] { return controller.clientProfileReady() && controller.canStart(); });
    expect(renewal->reportedBeforeRefresh && renewal->observations == 0 && renewal->failureReports == 1 &&
        !controller.connectionRequestedForTesting() && !controller.online() &&
        vpn->connectedVersions == std::vector<std::uint64_t>{42U},
        "profile refresh lost its rejected-stage probe or revived a Connect cancelled by Stop");
}

class Wave2LifecycleRuntime final : public IClientLifecycleRuntime {
public:
    Wave2LifecycleRuntime(std::shared_ptr<Wave2LifecycleObservation> observation,
        bool bootClockFailure, bool slowPolicy, bool pendingSignOut = false)
        : observation_(std::move(observation)), bootClockFailure_(bootClockFailure),
          slowPolicy_(slowPolicy), pendingSignOut_(pendingSignOut) {}
    ClientLifecycleSnapshot bootstrap() override
    {
        if (bootClockFailure_) return {.state = EnrollmentState::EnrolledOffline,
            .activationError = devour::client::ProfileActivationError::AgentRejected,
            .agentError = devour::agent::LocalAgentError::ClockUntrusted,
            .credentialIdentityEvaluated = true,
            .enrolledDeviceId = "22222222-2222-4222-8222-222222222222"};
        auto result = applicationRefreshProfile(42U);
        result.pendingDeactivation = pendingSignOut_;
        return result;
    }
    bool profileRefreshEnabled() const noexcept override { return bootClockFailure_; }
    ClientLifecycleSnapshot refreshProfile() override
    {
        const int call = ++observation_->refreshes;
        if (call == 1) return {.state = EnrollmentState::EnrolledOffline,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::TransportFailure};
        return applicationRefreshProfile(43U);
    }
    void setOperationRequestControl(const devour::client::ClientApiRequestControl& value) override
    { control_ = value; }
    bool policyRefreshEnabled() const noexcept override { return slowPolicy_; }
    devour::app::ClientPolicySnapshot loadCachedPolicy() override
    { return {.available = true, .fresh = true,
        .expiresAt = std::chrono::system_clock::now() + std::chrono::hours(1)}; }
    devour::app::ClientPolicySnapshot refreshPolicy() override
    {
        ++observation_->policyCalls;
        observation_->policyStarted = true;
        const auto until = std::chrono::steady_clock::now() + std::chrono::milliseconds(800);
        QEventLoop nestedNetworkLoop;
        QTimer tick;
        tick.setInterval(1);
        QObject::connect(&tick, &QTimer::timeout, &nestedNetworkLoop, [&] {
            if (control_.stopToken.stop_requested() || std::chrono::steady_clock::now() >= until)
                nestedNetworkLoop.quit();
        });
        tick.start();
        // This is the same reentrancy condition as QNetworkReply's nested
        // loop: MetaCall delivery remains enabled despite excluded input.
        nestedNetworkLoop.exec(QEventLoop::ExcludeUserInputEvents);
        observation_->policyCancelled = control_.stopToken.stop_requested();
        return {.apiError = devour::client::ClientApiError::Cancelled};
    }
    ClientLifecycleSnapshot deactivate() override
    {
        ++observation_->signouts;
        observation_->foregroundCancelled = control_.stopToken.stop_requested();
        if (slowPolicy_) return {.state = EnrollmentState::Unenrolled};
        pendingSignOut_ = true;
        return {.state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::TransportFailure,
            .pendingDeactivation = true};
    }
    ClientLifecycleSnapshot cancelDeactivation() override
    {
        ++observation_->cancellations;
        pendingSignOut_ = false;
        return applicationRefreshProfile(42U);
    }
private:
    std::shared_ptr<Wave2LifecycleObservation> observation_;
    bool bootClockFailure_, slowPolicy_, pendingSignOut_;
    devour::client::ClientApiRequestControl control_;
};

void failedSignOutRetainsProfileAndExplicitCancelRestoresCalmState()
{
    auto observation = std::make_shared<Wave2LifecycleObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<Wave2LifecycleRuntime>(observation, false, false);
    });
    controller.start();
    waitUntilFinished(controller);
    controller.deactivate();
    waitUntilFinished(controller);
    expect(controller.profileReady() && controller.connectionProfile()->manifestVersion == 42U &&
        controller.pendingDeactivation() && controller.error() == QStringLiteral("transport_failure"),
        "ambiguous sign-out erased the working profile or claimed success");
    controller.cancelDeactivation();
    waitUntilFinished(controller);
    expect(controller.profileReady() && !controller.pendingDeactivation() &&
        observation->signouts == 1 && observation->cancellations == 1,
        "explicit cancel retried a remote revoke or failed to retain activation");
}

void bootProfileFailureRetriesIndependentlyOfOptionalCatalog()
{
    auto observation = std::make_shared<Wave2LifecycleObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<Wave2LifecycleRuntime>(observation, true, false);
    });
    controller.setProfileRetrySchedule(std::chrono::milliseconds(20), std::chrono::milliseconds(40));
    controller.start();
    waitUntilFinished(controller);
    expect(!controller.profileReady() && !controller.catalogBusy(),
        "invalid boot lease was exposed as connectable");
    waitUntilCondition([&] { return controller.profileReady(); },
        "boot profile recovery depended on the optional catalog retry");
    expect(observation->refreshes == 2 && controller.connectionProfile()->manifestVersion == 43U,
        "profile retry did not use bounded backoff and a newly authorized profile");

    auto networkObservation = std::make_shared<Wave2LifecycleObservation>();
    ClientLifecycleController networkRecovery([networkObservation] {
        return std::make_unique<Wave2LifecycleRuntime>(networkObservation, true, false);
    });
    // Production's five-second backoff remains armed; a real network-change
    // hint can request the same bounded work immediately, with no sleep here.
    networkRecovery.start();
    waitUntilFinished(networkRecovery);
    networkRecovery.refreshCatalogAfterNetworkEvent();
    waitUntilCondition([&] { return networkObservation->refreshes == 1 &&
        networkRecovery.error() == QStringLiteral("transport_failure"); }, "first network retry did not settle");
    const auto eventAt = std::chrono::steady_clock::now();
    networkRecovery.refreshCatalogAfterNetworkEvent();
    waitUntilCondition([&] { return networkRecovery.profileReady(); }, "network hint waited for metadata backoff");
    expect(networkObservation->refreshes == 2 && std::chrono::steady_clock::now() - eventAt < std::chrono::seconds(1),
        "network hint did not accelerate recovery without extending the old lease");
}

void foregroundSignOutCancelsOnlyBackgroundWorkAndSkipsQueuedDuplicates()
{
    auto observation = std::make_shared<Wave2LifecycleObservation>();
    ClientLifecycleController controller([observation] {
        return std::make_unique<Wave2LifecycleRuntime>(observation, false, true);
    });
    controller.start();
    waitUntilCondition([&] { return observation->policyStarted.load(); },
        "slow optional background request never started");
    for (int i = 0; i < 5; ++i) controller.refreshPolicy();
    const auto before = std::chrono::steady_clock::now();
    controller.deactivate();
    waitUntilFinished(controller);
    expect(observation->policyCancelled && !observation->foregroundCancelled &&
        observation->signouts == 1 && observation->policyCalls == 1 &&
        std::chrono::steady_clock::now() - before < std::chrono::milliseconds(500) &&
        controller.state() == QStringLiteral("unenrolled"),
        "foreground action waited for metadata or inherited its cancellation token");
}

struct PolicyObservation {
    std::mutex mutex;
    devour::app::ClientPolicySnapshot snapshot;
    std::atomic<int> refreshCalls{0};
    std::atomic<bool> outsideUi{false};
};

class FakePolicyRuntime final : public IClientLifecycleRuntime {
public:
    FakePolicyRuntime(std::shared_ptr<PolicyObservation> observation, QThread* ui)
        : observation_(std::move(observation)), ui_(ui) {}
    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override { return applicationRefreshProfile(42U); }
    [[nodiscard]] bool policyRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] devour::app::ClientPolicySnapshot loadCachedPolicy() override
    {
        const std::lock_guard lock(observation_->mutex);
        return observation_->snapshot;
    }
    [[nodiscard]] devour::app::ClientPolicySnapshot refreshPolicy() override
    {
        observation_->refreshCalls.fetch_add(1);
        observation_->outsideUi.store(QThread::currentThread() != ui_);
        return loadCachedPolicy();
    }
private:
    std::shared_ptr<PolicyObservation> observation_;
    QThread* ui_;
};

[[nodiscard]] devour::app::ClientPolicySnapshot freshTestPolicy()
{
    return {.available = true, .fresh = true,
        .minimumVersion = "0.3.47", .recommendedVersion = "0.3.47",
        .flags = {{"openvpn_lan", true}, {"diagnostics", false}},
        .expiresAt = std::chrono::system_clock::now() + std::chrono::hours(1)};
}

void policyBootstrapRefreshAndExpiryAreIndependentOfCatalog()
{
    const auto observation = std::make_shared<PolicyObservation>();
    observation->snapshot = freshTestPolicy();
    observation->snapshot.expiresAt = std::chrono::system_clock::now() + std::chrono::milliseconds(100);
    auto* const ui = QThread::currentThread();
    ClientLifecycleController controller([observation, ui] { return std::make_unique<FakePolicyRuntime>(observation, ui); });
    controller.start();
    waitUntilCondition([&] { return controller.policyFresh() && observation->refreshCalls.load() > 0; },
        "policy did not refresh independently of catalog capability");
    expect(controller.policyFlagEnabled(QStringLiteral("openvpn_lan")) &&
        !controller.policyFlagEnabled(QStringLiteral("diagnostics")) &&
        !controller.policyFlagEnabled(QStringLiteral("unrecognized_future_feature")) && observation->outsideUi.load(),
        "signed policy flag defaults or worker isolation changed");
    waitUntilCondition([&] { return !controller.policyFresh(); },
        "policy did not expire without restart");
    expect(controller.profileReady() && controller.connectionProfile() &&
        !controller.policyRestricted() && !controller.policyFlagEnabled(QStringLiteral("openvpn_lan")) && controller.policyError() == QStringLiteral("expired"),
        "expired policy erased a staged profile or retained feature authorization");
}

void optionalPolicyCacheFailureDoesNotVetoValidProfile()
{
    const auto observation = std::make_shared<PolicyObservation>();
    observation->snapshot = freshTestPolicy();
    observation->snapshot.cacheError = devour::profile::ManifestCacheError::WriteFailure;
    auto* const ui = QThread::currentThread();
    ClientLifecycleController controller([observation, ui] {
        return std::make_unique<FakePolicyRuntime>(observation, ui);
    });
    controller.start();
    waitUntilCondition([&] { return !controller.busy() && !controller.policyBusy() &&
        observation->refreshCalls.load() > 0; }, "optional cache fixture did not initialize");
    expect(controller.profileReady() && controller.connectionProfile() && !controller.policyRestricted(),
        "optional policy cache failure vetoed an authenticated VPN profile");
    {
        const std::lock_guard lock(observation->mutex);
        observation->snapshot = {.apiError = devour::client::ClientApiError::TransportFailure};
    }
    controller.refreshPolicy();
    waitUntilCondition([&] { return !controller.policyBusy(); }, "unavailable policy refresh remained busy");
    expect(controller.profileReady() && !controller.policyRestricted(),
        "metadata outage converted optional cache failure to a connection restriction");
}

void policyRestrictionPreservesTunnelGuardAndRecoveryCommands()
{
    const auto observation = std::make_shared<PolicyObservation>();
    observation->snapshot = freshTestPolicy();
    const auto vpn = std::make_shared<VpnObservation>();
    const auto network = std::make_shared<NetworkObservation>();
    auto* const ui = QThread::currentThread();
    ApplicationController controller(
        [observation, ui] { return std::make_unique<FakePolicyRuntime>(observation, ui); },
        [vpn](devour::agent::LocalAgentVpnProfileBinding) { return std::make_unique<RecordingVpnAgent>(vpn); },
        persistenceFactory(network));
    controller.startClientLifecycle();
    waitUntilCondition([&] { return controller.canStart() && controller.clientPolicyFresh() && !controller.clientPolicyBusy(); }, "policy app did not initialize");
    controller.start();
    expect(controller.online() && vpn->protectionEnabled, "policy fixture never connected");
    {
        const std::lock_guard lock(observation->mutex);
        observation->snapshot.restricted = true;
        observation->snapshot.minimumVersion = "0.3.99";
    }
    controller.refreshClientPolicy();
    waitUntilCondition([&] { return controller.clientPolicyRestricted() && !controller.clientPolicyBusy(); }, "new policy restriction was not published");
    expect(controller.online() && vpn->protectionEnabled && controller.canDisconnect() && !controller.canRetry(),
        "policy restriction disconnected the current tunnel or lost recovery commands");
    expect(!controller.reconnectWithProtocol(QStringLiteral("wireguard")) &&
        controller.online() && vpn->protectionEnabled && vpn->connectCalls == 1,
        "restricted protocol reconnect stopped the current tunnel or its guard");
    controller.connectOpenVpnLanFile(QUrl(QStringLiteral("file:///must-not-read.ovpn")), QStringLiteral("192.168.50.0/24"), {});
    expect(controller.openVpnLanError() == QStringLiteral("client_policy_restricted") && !controller.openVpnLanBusy(),
        "restricted policy admitted LAN profile reads or connect work");
    controller.submitHealthSampleForTesting(devour::failover::HealthSnapshot::hardFailureSample());
    expect(controller.connectionState() == QStringLiteral("OfflineProtected") &&
        controller.connectionRequestedForTesting() && vpn->protectionEnabled && !controller.canStart() &&
        !controller.canRetry() && vpn->connectCalls == 1,
        "restricted path failure lost protected intent or started a replacement tunnel");
    controller.stop();
    expect(!vpn->protectionEnabled && !controller.canStart(), "Stop failed or required-update policy permitted restart");
    controller.start();
    controller.retry();
    expect(vpn->connectCalls == 1, "direct commands bypassed signed policy gate");
    {
        const std::lock_guard lock(observation->mutex);
        observation->snapshot = {.apiError = devour::client::ClientApiError::TransportFailure};
    }
    controller.refreshClientPolicy();
    waitUntilCondition([&] { return controller.clientPolicyError() == QStringLiteral("api_failure"); }, "policy failure was not reported");
    expect(controller.clientPolicyRestricted() && !controller.canStart(), "network failure cleared accepted version restriction");
}

void explicitLanPolicyFlagKeepsAcceptedBaselineAndRecovery()
{
    const auto observation = std::make_shared<PolicyObservation>();
    observation->snapshot = freshTestPolicy();
    observation->snapshot.flags["openvpn_lan"] = false;
    auto* const ui = QThread::currentThread();
    ClientLifecycleController controller([observation, ui] { return std::make_unique<FakePolicyRuntime>(observation, ui); });
    controller.start();
    waitUntilCondition([&] { return controller.policyFresh(); }, "LAN flag policy was not published");
    expect(!controller.policyRestricted() && !controller.policyAllowsLegacyFeature(QStringLiteral("openvpn_lan")) &&
        controller.policyAllowsLegacyFeature(QStringLiteral("existing_unnamed_capability")),
        "explicit LAN flag was ignored or absent legacy capability lost its baseline");
}

void policyDurabilityFailureSurvivesUnavailableRefresh()
{
    const auto observation = std::make_shared<PolicyObservation>();
    observation->snapshot = freshTestPolicy();
    observation->snapshot.restricted = true;
    observation->snapshot.cacheError = devour::profile::ManifestCacheError::WriteFailure;
    auto* const ui = QThread::currentThread();
    ClientLifecycleController controller([observation, ui] { return std::make_unique<FakePolicyRuntime>(observation, ui); });
    controller.start();
    waitUntilCondition([&] { return controller.policyAvailable() && observation->refreshCalls.load() > 0 && !controller.policyBusy(); },
        "durability failure policy did not initialize");
    expect(controller.policyRestricted() && !controller.policyFlagEnabled(QStringLiteral("openvpn_lan")),
        "policy with failed durable cache enabled a feature");
    {
        const std::lock_guard lock(observation->mutex);
        observation->snapshot = {.apiError = devour::client::ClientApiError::TransportFailure};
    }
    const auto calls = observation->refreshCalls.load();
    controller.refreshPolicy();
    waitUntilCondition([&] { return observation->refreshCalls.load() > calls && controller.policyError() == QStringLiteral("api_failure"); },
        "unavailable policy refresh was not published");
    expect(controller.policyRestricted() && !controller.policyFlagEnabled(QStringLiteral("openvpn_lan")),
        "transport failure removed the durable-cache restriction");
    {
        const std::lock_guard lock(observation->mutex);
        observation->snapshot = freshTestPolicy();
    }
    controller.refreshPolicy();
    waitUntilCondition([&] { return !controller.policyRestricted(); }, "durable fresh policy did not clear restriction");
}

void policyExpiredAbsoluteDeadlineOverridesFreshWallAndRelativeLease()
{
    const auto observation = std::make_shared<PolicyObservation>();
    observation->snapshot = freshTestPolicy();
    // Model a snapshot delivered after its runtime lease expired while wall
    // time and a previously captured relative sample still suggest freshness.
    // This changes only fake data; the computer's clocks remain untouched.
    observation->snapshot.freshnessRemaining = std::chrono::hours(1);
    observation->snapshot.freshnessDeadline = std::chrono::steady_clock::now() - std::chrono::seconds(1);
    auto* const ui = QThread::currentThread();
    ClientLifecycleController controller([observation, ui] { return std::make_unique<FakePolicyRuntime>(observation, ui); });
    controller.start();
    waitUntilCondition([&] { return !controller.busy() && controller.policyAvailable() &&
        observation->refreshCalls.load() > 0 && !controller.policyBusy(); }, "late policy snapshot did not finish delivery");
    expect(!controller.policyFresh() && !controller.policyRestricted() &&
        controller.policyError() == QStringLiteral("expired") &&
        !controller.policyFlagEnabled(QStringLiteral("openvpn_lan")) && controller.profileReady(),
        "expired absolute runtime authority became fresh after UI queue delivery");
}

void policyRepeatedImmutableDeadlineCannotRestartAuthority()
{
    const auto observation = std::make_shared<PolicyObservation>();
    observation->snapshot = freshTestPolicy();
    auto* const ui = QThread::currentThread();
    ClientLifecycleController controller([observation, ui] { return std::make_unique<FakePolicyRuntime>(observation, ui); });
    // One immutable response lease. A repeated 200/304-equivalent fake
    // response deliberately retains an optimistic positive relative sample.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
    observation->snapshot.freshnessDeadline = deadline;
    observation->snapshot.freshnessRemaining = std::chrono::milliseconds(200);
    bool freshAfterAbsoluteExpiry = false;
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] {
        if (std::chrono::steady_clock::now() >= deadline && controller.policyFresh()) {
            freshAfterAbsoluteExpiry = true;
        }
    });
    controller.start();
    waitUntilCondition([&] { return !controller.busy() && controller.policyAvailable() &&
        observation->refreshCalls.load() > 0 && !controller.policyBusy(); }, "immutable policy fixture did not initialize");
    if (std::chrono::steady_clock::now() < deadline) {
        expect(controller.policyFresh(), "future absolute deadline was rejected prematurely");
    }
    // Re-deliver the same snapshot before or around expiry as a 304 would.
    auto calls = observation->refreshCalls.load();
    controller.refreshPolicy();
    waitUntilCondition([&] { return observation->refreshCalls.load() > calls && !controller.policyBusy(); },
        "immutable policy replay did not finish");
    waitUntilCondition([&] { return std::chrono::steady_clock::now() >= deadline + std::chrono::milliseconds(20); },
        "absolute fake policy deadline did not elapse");
    expect(!controller.policyFresh() && !controller.policyRestricted(),
        "relative remaining lease extended the immutable runtime deadline");
    for (int attempt = 0; attempt < 3; ++attempt) {
        waitUntilCondition([&] { return !controller.policyBusy(); }, "expiry refresh did not settle before replay");
        {
            const std::lock_guard lock(observation->mutex);
            observation->snapshot.fresh = true;
            observation->snapshot.restricted = false;
            observation->snapshot.expiresAt = std::chrono::system_clock::now() + std::chrono::hours(1);
            observation->snapshot.freshnessRemaining = std::chrono::milliseconds(200);
            // freshnessDeadline intentionally remains the original deadline.
        }
        calls = observation->refreshCalls.load();
        controller.refreshPolicy();
        waitUntilCondition([&] { return observation->refreshCalls.load() > calls && !controller.policyBusy(); },
            "expired immutable policy response did not finish");
        expect(!controller.policyFresh() && !controller.policyRestricted() &&
            !controller.policyFlagEnabled(QStringLiteral("openvpn_lan")),
            "repeated signed-document snapshot renewed expired authority");
    }
    expect(!freshAfterAbsoluteExpiry && controller.profileReady(),
        "expired policy transiently reopened a feature or discarded the profile");
}


struct IdleRequestObservation {
    std::atomic<std::int64_t> elapsedMs{0};
    std::chrono::system_clock::time_point wallBase{std::chrono::system_clock::now()};
    std::chrono::steady_clock::time_point steadyBase{std::chrono::steady_clock::now()};
    std::chrono::milliseconds profileInterval{std::chrono::hours(1)};
    std::array<std::atomic<int>, 7> calls{}; // catalog, exits, policy, notices, status, subscription, profile
    std::atomic<int> sessions{0};
    std::atomic<int> exitFailuresRemaining{0};
    std::atomic<bool> failOptional{false};
    std::atomic<bool> failProfile{false};
    std::atomic<bool> blockExits{false}, exitsEntered{false}, exitsCancelled{false}, exitsContinued{false};
    std::atomic<bool> blockProfile{false}, profileEntered{false}, profileCancelled{false}, releaseProfile{false};
    std::int64_t tokenUntil{0}; // serial worker only
    auto wall() const { return wallBase + std::chrono::milliseconds(elapsedMs.load()); }
    auto steady() const { return steadyBase + std::chrono::milliseconds(elapsedMs.load()); }
    void request(const std::size_t resource) {
        if (elapsedMs.load() + 30000 >= tokenUntil) {
            ++sessions;
            tokenUntil = elapsedMs.load() + 300000;
        }
        ++calls[resource];
    }
    int total() const { int n = sessions; for (const auto& c : calls) n += c.load(); return n; }
    void resetCounts() { for (auto& c : calls) c = 0; sessions = 0; }
};

class IdleRequestRuntime final : public IClientLifecycleRuntime {
public:
    explicit IdleRequestRuntime(std::shared_ptr<IdleRequestObservation> o) : o_(std::move(o)) {}
    void setOperationRequestControl(const devour::client::ClientApiRequestControl& control) override
    { control_ = control; }
    ClientLifecycleSnapshot bootstrap() override { return profile(); }
    bool catalogRefreshEnabled() const noexcept override { return true; }
    bool profileRefreshEnabled() const noexcept override { return true; }
    bool policyRefreshEnabled() const noexcept override { return true; }
    bool metadataRefreshEnabled() const noexcept override { return true; }
    bool signedSubscriptionRefreshEnabled() const noexcept override { return true; }
    ClientLifecycleSnapshot refreshProfile() override {
        o_->request(6);
        if (o_->failProfile) return {.state = EnrollmentState::RecoveryRequired,
            .error = EnrollmentLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::TransportFailure};
        if (o_->blockProfile.exchange(false)) {
            o_->profileEntered = true;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            while (!o_->releaseProfile && !control_.stopToken.stop_requested() &&
                std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            o_->profileCancelled = control_.stopToken.stop_requested();
        }
        return profile();
    }
    CatalogRefreshSnapshot refreshCatalog() override {
        o_->request(0);
        auto v = acceptedNetworkCatalog(); v.expiresAt = o_->wall() + std::chrono::hours(1); return v;
    }
    bool exitsRefreshEnabled() const noexcept override { return true; }
    std::optional<devour::client::DeviceExits> refreshExits() override {
        o_->request(1);
        if (o_->blockExits.exchange(false)) {
            o_->exitsEntered = true;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
            while (!control_.stopToken.stop_requested() && std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            if (control_.stopToken.stop_requested()) { o_->exitsCancelled = true; return std::nullopt; }
            o_->exitsContinued = true;
        }
        if (o_->exitFailuresRemaining.load()>0) { --o_->exitFailuresRemaining; return std::nullopt; }
        return devour::client::DeviceExits{};
    }
    devour::app::ClientPolicySnapshot loadCachedPolicy() override { return {}; }
    devour::app::ClientPolicySnapshot refreshPolicy() override {
        o_->request(2);
        return {.available=true, .fresh=true, .expiresAt=o_->wall()+std::chrono::hours(1),
            .freshnessDeadline=o_->steady()+std::chrono::hours(1)};
    }
    devour::app::ClientMetadataSnapshot loadCachedMetadata(std::string_view locale) override {
        return {.locale=std::string(locale)};
    }
    devour::app::ClientMetadataSnapshot refreshMetadata(std::string_view locale) override {
        o_->request(3); o_->request(4);
        devour::app::ClientMetadataSnapshot v; v.locale=std::string(locale);
        if (o_->failOptional) { v.notices.apiError=devour::client::ClientApiError::TransportFailure;
            v.status.apiError=devour::client::ClientApiError::TransportFailure; return v; }
        v.notices.empty=true; v.notices.fresh=true; v.notices.freshnessDeadline=o_->steady()+std::chrono::minutes(30);
        v.status.empty=true; v.status.fresh=true; v.status.freshnessDeadline=o_->steady()+std::chrono::minutes(30);
        return v;
    }
    devour::app::ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override {
        o_->request(5);
        if (o_->failOptional) return {.audience="22222222-2222-4222-8222-222222222222",
            .apiError=devour::client::ClientApiError::TransportFailure};
        devour::client::SignedSubscriptionSnapshot value;
        value.version=++version_; value.audience="22222222-2222-4222-8222-222222222222";
        value.issuedAt=o_->wall(); value.asOf=o_->wall();
        // A five-minute signed lease must not force five-minute network polls.
        value.metadataExpiresAt=o_->wall()+std::chrono::minutes(5);
        value.paidExpiresAt=o_->wall()+std::chrono::hours(24);
        value.entitlementState=devour::client::SubscriptionEntitlementState::Active;
        return {.signedValue=value, .provenance=devour::app::SubscriptionProvenance::SignedSchema2,
            .audience=value.audience, .available=true, .authenticated=true, .freshSigned=true,
            .freshnessDeadline=o_->steady()+std::chrono::minutes(5),
            .actionableDeadline=o_->steady()+std::chrono::minutes(5)};
    }
private:
    ClientLifecycleSnapshot profile() const {
        auto v=applicationRefreshProfile(42U); v.profileRefreshAfter=o_->wall()+o_->profileInterval; return v;
    }
    std::shared_ptr<IdleRequestObservation> o_;
    devour::client::ClientApiRequestControl control_;
    std::uint64_t version_{0};
};

void settleIdle(ClientLifecycleController& c) {
    waitUntilCondition([&] { return !c.busy() && !c.catalogBusy() && !c.metadataBusy() &&
        !c.signedSubscriptionBusy() && !c.policyBusy() &&
        devour::app::ClientLifecycleIdleHarness::settled(c); }, "idle worker did not settle");
    QCoreApplication::processEvents();
}

// Advances to each real QTimer interval. A new timer id records rearming by
// production code, including cancellation, retry and foreground transitions.
void simulateIdle(ClientLifecycleController& c, const std::shared_ptr<IdleRequestObservation>& o,
    const std::chrono::milliseconds duration) {
    struct Due { int id; std::int64_t at; };
    std::map<QTimer*, Due> pending;
    const auto end=o->elapsedMs.load()+duration.count();
    for (int iteration=0; iteration<1000; ++iteration) {
        settleIdle(c);
        for (auto* timer : devour::app::ClientLifecycleIdleHarness::timers(c)) {
            if (!timer->isActive()) { pending.erase(timer); continue; }
            auto found=pending.find(timer);
            if (found==pending.end() || found->second.id!=timer->timerId())
                pending[timer]={timer->timerId(),o->elapsedMs.load()+timer->interval()};
        }
        auto next=std::min_element(pending.begin(),pending.end(),[](const auto& a,const auto& b) {
            return a.second.at<b.second.at;
        });
        if (next==pending.end() || next->second.at>end) { o->elapsedMs=end; return; }
        auto* timer=next->first; o->elapsedMs=next->second.at; pending.erase(next);
        timer->stop();
        QMetaObject::invokeMethod(timer,"timeout",Qt::DirectConnection);
    }
    throw std::runtime_error("idle hour produced a timer storm");
}

void cachedExitLabelsRetainUnicodeCodePoints()
{
    using devour::app::ClientLifecycleIdleHarness;
    ClientLifecycleController controller;
    const std::string globe = "\xf0\x9f\x8c\x8f";
    std::string fullLabel;
    for (int i = 0; i < 64; ++i) fullLabel += globe;
    devour::client::DeviceExits exits{.available = true, .current = "ams", .options = {
        {.code = "ams", .region = "nl", .label = std::string(63U, 'a') + globe,
            .exactProtocols = {"hysteria2", "openvpn"}},
        {.code = "par", .region = "fr", .label = fullLabel},
    }};
    const auto restored = ClientLifecycleIdleHarness::roundTripExits(controller, exits);
    expect(restored && restored->options.size() == 2U &&
            restored->options[0].label == exits.options[0].label && restored->options[1].label == fullLabel &&
            restored->options[0].exactProtocols == exits.options[0].exactProtocols &&
            restored->options[1].exactProtocols.empty(),
        "cached exit label was split or truncated at a UTF-16 boundary");
    exits.options[0].label += 'x';
    expect(!ClientLifecycleIdleHarness::roundTripExits(controller, exits),
        "cache silently accepted a 65-code-point exit label");
}

void idleHourRequestBudgetAndDormancy() {
    expect(CatalogRefreshSchedule{}.regularInterval==std::chrono::minutes(30) &&
        devour::app::MetadataRefreshSchedule{}.regularInterval==std::chrono::minutes(30),
        "planned refresh defaults must be thirty minutes");
    for (const auto profileMinutes : {60,20}) {
    for (const bool connected : {false,true}) {
        auto o=std::make_shared<IdleRequestObservation>(); o->profileInterval=std::chrono::minutes(profileMinutes);
        ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
        devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
        c.start(); settleIdle(c);
        c.setConnectionOnline(connected);
        if (connected) c.setWindowVisible(false);
        o->resetCounts(); simulateIdle(c,o,std::chrono::hours(1));
        expect(o->calls[0]==2 && o->calls[1]==2 && o->calls[3]==2 && o->calls[4]==2 &&
            o->calls[5]>=1 && o->calls[5]<=2 && o->calls[6]==60/profileMinutes &&
            (profileMinutes==60 ? o->total()<=15 : o->total()>15),
            "active idle hour exceeded its call budget or lost profile renewal");
        std::cout << "IDLE_API_HOUR mode=" << (connected?"hidden_connected":"visible")
            << " profile_interval_s=" << profileMinutes*60 << " requests=" << o->total() << " sessions=" << o->sessions
            << " profile=" << o->calls[6] << " catalog=" << o->calls[0] << " exits=" << o->calls[1]
            << " policy=" << o->calls[2] << " notices=" << o->calls[3] << " status=" << o->calls[4]
            << " subscription=" << o->calls[5] << '\n';
    }
    }
    for (const auto profileMinutes : {60,20}) {
        auto o=std::make_shared<IdleRequestObservation>(); o->profileInterval=std::chrono::minutes(profileMinutes);
        ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
        devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
        c.start(); settleIdle(c); c.setWindowVisible(false); o->resetCounts();
        simulateIdle(c,o,std::chrono::hours(1));
        expect(c.dormant() && o->total()==0,
            "dormant hour still made periodic server requests: " + std::to_string(o->total()));
        std::cout << "IDLE_API_HOUR mode=dormant profile_interval_s=" << profileMinutes*60
            << " requests=" << o->total() << " sessions=" << o->sessions << " profile=" << o->calls[6] << " catalog=" << o->calls[0] << " exits=" << o->calls[1]
            << " policy=" << o->calls[2] << " notices=" << o->calls[3] << " status=" << o->calls[4]
            << " subscription=" << o->calls[5] << '\n';
    }
}

void dormantProfileFailureWaitsForWake()
{
    using devour::app::ClientLifecycleIdleHarness;
    using namespace std::chrono_literals;
    auto observation = std::make_shared<IdleRequestObservation>();
    ClientLifecycleController controller([observation] { return std::make_unique<IdleRequestRuntime>(observation); });
    ClientLifecycleIdleHarness::clocks(controller, [observation] { return observation->wall(); },
        [observation] { return observation->steady(); });
    controller.start();
    settleIdle(controller);
    observation->failProfile = true;
    ClientLifecycleIdleHarness::retryProfile(controller);
    waitUntilCondition([&] { return controller.error() == QStringLiteral("transport_failure"); },
        "profile refresh failure was not observed");
    controller.setWindowVisible(false);
    observation->resetCounts();
    simulateIdle(controller, observation, 1h);
    expect(controller.dormant() && observation->total() == 0,
        "dormant profile retry still contacted the server after a failure");
    observation->failProfile = false;
    controller.setWindowVisible(true);
    waitUntilCondition([&] { return observation->calls[6] == 1 && controller.error() == QStringLiteral("none"); },
        "wake did not reconcile the failed profile refresh exactly once");
}

void dormantPendingEnrollmentWaitsForWake()
{
    using namespace std::chrono_literals;
    auto observation = std::make_shared<PendingRetryObservation>();
    observation->failures = 0;
    observation->providerRecovered = false;
    ClientLifecycleController controller([observation] { return std::make_unique<PendingRetryRuntime>(observation); });
    controller.setEnrollmentSchedule(300ms, 40ms, 80ms);
    controller.start();
    waitUntilFinished(controller);
    expect(controller.recoverable(), "pending enrollment was not loaded");
    controller.setWindowVisible(false);
    const auto hiddenUntil = std::chrono::steady_clock::now() + 200ms;
    waitUntilCondition([&] { return std::chrono::steady_clock::now() >= hiddenUntil; },
        "hidden enrollment observation did not finish");
    expect(observation->recover == 0, "dormant pending enrollment still retried the provider");
    observation->providerRecovered = true;
    controller.setWindowVisible(true);
    waitUntilCondition([&] { return controller.profileReady(); }, "wake did not resume pending enrollment");
    expect(observation->recover == 1, "wake duplicated pending enrollment recovery");
}

void dormantServiceBootstrapWaitsForWakeWithoutFlicker()
{
    using namespace std::chrono_literals;
    using devour::agent::LocalAgentError;
    auto calls = std::make_shared<std::atomic<int>>(0);
    ClientLifecycleController controller([calls]() -> std::unique_ptr<IClientLifecycleRuntime> {
        ++*calls;
        throw devour::app::LocalVpnServiceUnavailable(LocalAgentError::Unavailable);
    });
    controller.setInitializationRetrySchedule(40ms, 80ms);
    controller.start();
    waitUntilFinished(controller);
    expect(*calls == 1 && controller.error() == QStringLiteral("service_unavailable"),
        "initial service-unavailable result was not published");
    bool flickered = false;
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] {
        flickered |= controller.error() != QStringLiteral("service_unavailable") || controller.busy();
    });
    controller.setWindowVisible(false);
    const auto hiddenUntil = std::chrono::steady_clock::now() + 200ms;
    waitUntilCondition([&] { return std::chrono::steady_clock::now() >= hiddenUntil; },
        "hidden service observation did not finish");
    const int hiddenAttempts = calls->load() - 1;
    controller.setWindowVisible(true);
    waitUntilCondition([&] { return calls->load() > hiddenAttempts + 1 && !controller.busy(); },
        "service recovery was not resumed when the window was shown");
    expect(hiddenAttempts == 0 && !flickered,
        "unavailable service retried while dormant or flashed the startup state: hidden=" +
        std::to_string(hiddenAttempts) + ", flickered=" + std::to_string(flickered));
}

void mobileInactiveConnectedHourPausesAutomaticRequests() {
    auto o=std::make_shared<IdleRequestObservation>(); o->profileInterval=std::chrono::minutes(20);
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
    c.start(); settleIdle(c);
    c.setConnectionOnline(true); c.setConnectionActive(true);
    c.setMobileApplicationActive(false); o->resetCounts();
    c.refreshCatalogAfterNetworkEvent();
    simulateIdle(c,o,std::chrono::hours(1));
    expect(c.dormant() && o->total()==0 && o->sessions==0,
        "inactive Android UI fetched resources or renewed a soft profile deadline");
    const auto timers=devour::app::ClientLifecycleIdleHarness::timers(c);
    for (const auto index : {0U,1U,2U,3U,5U})
        expect(!timers[index]->isActive(), "inactive Android UI retained an automatic refresh timer");
    c.setMobileApplicationActive(true); settleIdle(c);
    expect(!c.dormant() && o->calls[0]>0 && o->calls[5]>0 && o->calls[6]>0,
        "Android foreground did not reconcile overdue catalog/subscription/profile resources");
}

void exitsFailureKeepsShortRetryAndDormantSuppression() {
    auto o=std::make_shared<IdleRequestObservation>(); o->exitFailuresRemaining=2;
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
    c.start(); settleIdle(c);
    const auto timers=devour::app::ClientLifecycleIdleHarness::timers(c);
    expect(o->calls[0]==1 && o->calls[1]==2 && timers[0]->interval()==30000,
        "failed exits did not retain short catalog retry");
    // Startup has an independent best-effort exits read; the cycle's failure
    // still uses the same30-second retry rather than the healthy30-minute gap.
    c.setWindowVisible(false);
    o->elapsedMs=10000; c.setWindowVisible(true); settleIdle(c);
    expect(o->calls[0]==1 && timers[0]->interval()==20000,
        "Show replaced an exits-failure retry with the healthy cadence");
    simulateIdle(c,o,std::chrono::seconds(20));
    expect(o->calls[0]==2 && o->calls[1]==3 && timers[0]->interval()==1800000,
        "exits retry did not recover the healthy thirty-minute cadence");
    c.setWindowVisible(false); o->resetCounts(); simulateIdle(c,o,std::chrono::minutes(30));
    expect(o->calls[0]==0 && o->calls[1]==0,"dormant mode retained periodic exits retries");
}

void foregroundPreservesMetadataAndSubscriptionRetryDeadlines() {
    auto o=std::make_shared<IdleRequestObservation>();
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
    c.start(); settleIdle(c);
    o->elapsedMs=60000; o->failOptional=true;
    c.refreshMetadata(); c.refreshSignedSubscription(); settleIdle(c);
    c.setWindowVisible(false); o->elapsedMs=70000; c.setWindowVisible(true); settleIdle(c);
    const auto timers=devour::app::ClientLifecycleIdleHarness::timers(c);
    expect(timers[1]->interval()==20000 && timers[2]->interval()==20000,
        "Show extended or bypassed pending metadata/subscription backoff");
}

void foregroundRefreshUsesLastSuccessAndFiveMinuteAge() {
    auto o=std::make_shared<IdleRequestObservation>();
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
    c.start(); settleIdle(c); c.setWindowVisible(false); o->resetCounts();
    o->elapsedMs=240000; c.setWindowVisible(true); settleIdle(c);
    expect(o->total()==0,"showing a fresh window fetched resources younger than five minutes");
    const auto timers=devour::app::ClientLifecycleIdleHarness::timers(c);
    expect(timers[0]->interval()<=26*60*1000 && timers[1]->interval()<=26*60*1000 &&
        timers[2]->interval()<=26*60*1000,
        "restoring a fresh window postponed refresh beyond thirty minutes since success");
    c.setWindowVisible(false); o->elapsedMs=360000; c.setWindowVisible(true); settleIdle(c);
    expect(o->calls[0]==1 && o->calls[1]==1 && o->calls[3]==1 && o->calls[4]==1 && o->calls[5]==1,
        "showing an old window did not immediately refresh all foreground resources");
    c.setWindowVisible(false); o->elapsedMs=720000; c.setConnectionActive(true); settleIdle(c);
    expect(!c.dormant() && o->calls[0]==2 && o->calls[5]==2,
        "tray Connect did not immediately leave dormant mode");
    c.setConnectionActive(false); o->resetCounts();
    c.refreshCatalogAfterNetworkEvent();
    // Default event jitter remains bounded/coalesced. Fire the event's real timer.
    simulateIdle(c,o,std::chrono::seconds(31));
    expect(c.dormant() && o->calls[0]==1 && o->calls[1]==1 && o->calls[3]==0 && o->calls[5]==0,
        "dormant network event caused unrelated refreshes or failed to refresh scope resources");
}

void firstNativeProofPausesOptionalRefreshAndResumesFreshly() {
    auto o=std::make_shared<IdleRequestObservation>();
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
    c.start(); settleIdle(c); o->resetCounts(); o->elapsedMs=360000;
    c.setConnectionProofPending(true);
    c.setConnectionActive(true);
    c.refreshMetadata(); c.refreshSignedSubscription(); c.refreshPolicy();
    c.setWindowVisible(false); c.setWindowVisible(true); settleIdle(c);
    expect(devour::app::primaryProofHasPriority() && o->total()==0 && o->sessions==0,
        "optional foreground/API work entered the first native proof window");
    c.setConnectionProofPending(false);
    QCoreApplication::processEvents(); // Admit the deliberately queued resume before awaiting its worker.
    settleIdle(c);
    expect(!devour::app::primaryProofHasPriority() && o->calls[0]==1 && o->calls[1]==1 &&
        o->calls[3]==1 && o->calls[4]==1 && o->calls[5]==1,
        "proof completion did not resume stale optional resources through normal freshness gates");
    // Online is observable before the queued proof resume. A user's immediate
    // explicit refresh must retain its short coalescing deadline through it.
    c.setConnectionProofPending(true);
    c.setWindowVisible(false); c.setWindowVisible(true); // Queue a real deferred foreground hint.
    c.setConnectionProofPending(false);
    c.refreshMetadata();
    c.refreshSignedSubscription();
    const auto timers=devour::app::ClientLifecycleIdleHarness::timers(c);
    const auto explicitDelay=timers[1]->interval();
    const auto subscriptionDelay=timers[2]->interval();
    QCoreApplication::processEvents();
    expect(timers[1]->isActive() && timers[1]->interval()<=explicitDelay && explicitDelay<=1001,
        "queued proof resume postponed explicit post-Online metadata refresh to its periodic cadence");
    expect(timers[2]->isActive() && timers[2]->interval()<=subscriptionDelay && subscriptionDelay<=1001,
        "queued proof resume postponed explicit post-Online subscription refresh to its periodic cadence");
    simulateIdle(c,o,std::chrono::milliseconds(1100));
    expect(o->calls[3]==2 && o->calls[4]==2,
        "explicit post-Online metadata refresh disappeared behind proof-resume scheduling");
    expect(o->calls[5]==2,
        "explicit post-Online subscription timer retained an overwritten thirty-minute admission floor");
}

void firstNativeProofCancelsAlreadyAdmittedOptionalRequestAndReplaysIt() {
    auto o=std::make_shared<IdleRequestObservation>();
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
    c.start(); settleIdle(c); o->resetCounts();
    o->blockExits=true;
    devour::app::ClientLifecycleIdleHarness::refreshExits(c);
    waitUntilCondition([&] { return o->exitsEntered.load(); }, "pre-Start exits request did not enter runtime");
    c.setConnectionProofPending(true);
    waitUntilCondition([&] { return o->exitsCancelled.load() || o->exitsContinued.load(); },
        "pre-Start exits request did not observe its cancellation contract");
    expect(o->exitsCancelled && !o->exitsContinued && o->calls[1]==1,
        "first-proof ownership left a pre-Start optional API continuation running");
    QCoreApplication::processEvents();
    expect(devour::app::primaryProofHasPriority() && o->calls[1]==1,
        "canceled optional work replayed before authenticated proof completed");
    c.setConnectionProofPending(false);
    QCoreApplication::processEvents(); settleIdle(c);
    expect(!devour::app::primaryProofHasPriority() && o->calls[1]==2,
        "proof completion lost or duplicated the canceled optional exits request");
}

void firstNativeProofDefersNewExitsRequestsUntilFreshResume() {
    auto o=std::make_shared<IdleRequestObservation>();
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    c.start(); settleIdle(c); o->resetCounts();
    c.setConnectionProofPending(true);
    devour::app::ClientLifecycleIdleHarness::refreshExits(c);
    devour::app::ClientLifecycleIdleHarness::refreshExits(c);
    QCoreApplication::processEvents();
    expect(o->calls[1]==0, "startup/explicit exits refresh escaped the first-proof scheduling gate");
    c.setConnectionProofPending(false);
    QCoreApplication::processEvents(); settleIdle(c);
    expect(o->calls[1]==1, "deferred exits requests did not coalesce into one fresh post-proof request");
}

void firstNativeProofPreservesAdmittedProfileAuthority() {
    auto o=std::make_shared<IdleRequestObservation>();
    ClientLifecycleController c([o] { return std::make_unique<IdleRequestRuntime>(o); });
    devour::app::ClientLifecycleIdleHarness::clocks(c,[o] { return o->wall(); },[o] { return o->steady(); });
    c.start(); settleIdle(c); o->resetCounts();
    o->elapsedMs=3600000; o->blockProfile=true;
    devour::app::ClientLifecycleIdleHarness::retryProfile(c);
    waitUntilCondition([&] { return o->profileEntered.load(); }, "profile authority fixture did not enter runtime");
    c.setConnectionProofPending(true);
    o->releaseProfile=true;
    waitUntilCondition([&] { return devour::app::ClientLifecycleIdleHarness::settled(c); },
        "admitted profile authority did not finish during proof scheduling");
    expect(!o->profileCancelled && o->calls[6]==1 && c.profileReady(),
        "optional proof scheduling canceled or replayed admitted profile/credential authority");
    c.setConnectionProofPending(false);
    QCoreApplication::processEvents(); settleIdle(c);
    expect(o->calls[6]==1, "proof scheduling duplicated the completed mandatory profile operation");
}

} // namespace

int main(int argc, char* argv[])
{
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
    QCoreApplication application(argc, argv);
    // Public exit-cache writes also belong to the isolated test checkout.
    const auto scratch = QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("offline-test-settings"));
    if (!QDir().mkpath(scratch)) return 2;
    QTemporaryDir settings(scratch + QStringLiteral("/lifecycle-settings-XXXXXX"));
    settings.setAutoRemove(false);
    if (!settings.isValid()) return 2;
    QCoreApplication::setOrganizationName(QStringLiteral("DevourOfflineTests"));
    QCoreApplication::setApplicationName(QStringLiteral("ClientLifecycleControllerTests"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path() + QStringLiteral("/user"));
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path() + QStringLiteral("/system"));
#ifdef _WIN32
    const QStringList arguments = application.arguments();
    if (arguments.size() == 4 &&
        arguments[1] ==
            QStringLiteral("--catalog-dpapi-helper")) {
        try {
            if (arguments[2] == QStringLiteral("seed")) {
                return runDpapiCatalogScheduleHelper(
                    arguments[3], true);
            }
            if (arguments[2] == QStringLiteral("resume")) {
                return runDpapiCatalogScheduleHelper(
                    arguments[3], false);
            }
            std::cerr << "unknown catalog DPAPI helper mode\n";
            return 2;
        } catch (const std::exception& error) {
            std::cerr << "catalog DPAPI helper failed: "
                      << error.what() << '\n';
            return 1;
        }
    }
#endif
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"local source suppresses operator stages and explicitly restages on return",
                localSourceSuppressesOperatorStagesAndRestagesOnReturn},
            {"local source waits for cancelled worker and rejects queued publication",
                localSourceWaitsForCancelledWorkerAndQueuedPublication},
            {"mobile inactive connected hour pauses automatic requests", mobileInactiveConnectedHourPausesAutomaticRequests},
            {"mobile inactive cached stage waits for foreground", mobileInactiveCachedStageWaitsForForeground},
            {"mobile inactive initial bootstrap retries once on foreground", mobileInactiveInitialBootstrapRetriesOnceOnForeground},
            {"mobile foreground before bootstrap completion retries once", mobileForegroundBeforeBootstrapCompletionRetriesOnce},
            {"mobile obsolete bootstrap cannot clear newer enrollment busy", mobileObsoleteBootstrapCannotClearNewerEnrollmentBusy},
            {"exits failure keeps short retry and dormant suppression", exitsFailureKeepsShortRetryAndDormantSuppression},
            {"cached exit labels retain Unicode code points", cachedExitLabelsRetainUnicodeCodePoints},
            {"idle hour request budget and dormancy", idleHourRequestBudgetAndDormancy},
            {"dormant profile failure waits for wake", dormantProfileFailureWaitsForWake},
            {"dormant pending enrollment waits for wake", dormantPendingEnrollmentWaitsForWake},
            {"dormant service bootstrap waits for wake without flicker", dormantServiceBootstrapWaitsForWakeWithoutFlicker},
            {"first native proof pauses optional refresh and resumes freshly", firstNativeProofPausesOptionalRefreshAndResumesFreshly},
            {"first native proof cancels pre-Start optional work and replays it", firstNativeProofCancelsAlreadyAdmittedOptionalRequestAndReplaysIt},
            {"first native proof defers exits until fresh resume", firstNativeProofDefersNewExitsRequestsUntilFreshResume},
            {"first native proof preserves admitted profile authority", firstNativeProofPreservesAdmittedProfileAuthority},
            {"foreground preserves metadata and subscription retry deadlines", foregroundPreservesMetadataAndSubscriptionRetryDeadlines},
            {"foreground refresh uses last success and five minute age", foregroundRefreshUsesLastSuccessAndFiveMinuteAge},
            {
                "signed profile refresh preserves active binding",
                signedProfileRefreshDeadlinePreservesReadyProfileDuringFetch,
            },
            {
                "profile refresh respects persisted retry and preserves failed binding",
                profileRefreshRespectsPersistedRetryAndPreservesBindingOnFailure,
            },
            {
                "optional catalog guard cannot block profile and unchanged deadline does not spin",
                optionalCatalogGuardCannotBlockProfileAndUnchangedDeadlineDoesNotSpin,
            },
            {
                "clock-rejected bootstrap recovers through guarded refresh",
                clockRejectedBootstrapRecoversThroughGuardedScheduledRefresh,
            },
            {"cached startup retries local staging before server and keeps display only metadata",
                cachedProfileStartupRetriesLocallyWithoutGrantingAuthority},
            {"persistent cached clock refusal remains bounded and cannot connect",
                persistentCachedClockRefusalRemainsBoundedAndCannotConnect},
            {"canceled cached staging re-arms locally and drops the canceled result",
                canceledCachedStageCanRetryWithoutPublishingTheCanceledResult},
            {"authenticated activation survives profile provisioning failure",
                authenticatedActivationSurvivesProfileProvisioningFailure},
            {
                "unconfigured controller fails closed",
                unconfiguredControllerFailsClosed,
            },
            {
                "incomplete configured runtime fails closed",
                incompleteConfiguredRuntimeFailsClosed,
            },
            {
                "build composition matches configuration",
                buildCompositionMatchesExplicitConfiguration,
            },
            {
                "signed manifest policy mapping is exact",
                signedManifestPolicyMappingIsExact,
            },
            {"mapped connect grace waits for actual native deadline",
                mappedConnectGraceWaitsForTheActualNativeDeadline},
            {
                "catalog protocol mapping is exact",
                publicCatalogProtocolMappingIsExact,
            },
            {
                "bootstrap is off UI thread and redacted",
                bootstrapRunsOffUiThreadAndPublishesOnlyCodes,
            },
            {
                "profile publishes before catalog refresh",
                profilePublishesBeforeSlowCatalogRefresh,
            },
            {
                "catalog retry uses bounded backoff",
                retryableCatalogFailureUsesBoundedBackoff,
            },
            {
                "catalog refresh precedes expiry",
                catalogRefreshIsScheduledBeforeExpiry,
            },
            {
                "network event catalog refresh is coalesced",
                networkEventCatalogRefreshIsCoalesced,
            },
            {
                "catalog event jitter is strictly bounded",
                catalogEventJitterIsStrictlyBounded,
            },
            {
                "fresh catalog state persists startup jitter",
                freshCatalogStatePersistsStartupJitter,
            },
            {
                "persisted catalog schedule survives restart",
                persistedCatalogScheduleSurvivesRestart,
            },
            {
                "invalid persisted deadline fails open",
                invalidPersistedDeadlineFailsOpenToNetwork,
            },
            {
                "DPAPI catalog schedule survives process restart",
                dpapiCatalogScheduleSurvivesCrossProcessRestart,
            },
            {
                "application uses configured VPN agent",
                applicationSwitchesToConfiguredAgentAfterProfileReady,
            },
            {
                "application waits for network scope",
                applicationWaitsForUsableNetworkScope,
            },
            {
                "application waits for controller lease",
                applicationWaitsForControllerLease,
            },
            {
                "failed configured connect returns to manual start",
                failedConfiguredConnectReturnsToManualStart,
            },
            {
                "typed failure publishes only codes",
                typedFailureCannotPublishRuntimeText,
            },
            {
                "factory exceptions are contained",
                factoryExceptionsAreContained,
            },
            {
                "inconsistent snapshot fails closed",
                inconsistentRuntimeSnapshotFailsClosed,
            },
            {
                "inconsistent catalog is isolated",
                inconsistentCatalogSnapshotDoesNotCorruptProfileState,
            },
            {
                "catalog failure keeps offline profile",
                catalogFailureDoesNotBlockTrustedOfflineProfile,
            },
            {
                "activated replacement key does not require old provider unbind",
                activatedReplacementKeyDoesNotRequireOldProviderUnbind,
            },
            {
                "activation failure publishes only codes",
                activationFailurePublishesOnlyTypedCode,
            },
            {
                "recovery offered only with an enrolment on file",
                recoveryIsOfferedOnlyWhenAnEnrolmentIsOnFile,
            },
            {"pending retry backoff and single flight", pendingEnrollmentRetriesBackOffWithoutSpinnerOrDuplicateCompletion},
            {"pending observation and essential recovery under memory pressure", pendingObservationDoesNotReplayAndMemoryPressureKeepsEssentialRecovery},
            {"pending bounded wait and serialized key editing", pendingForegroundWaitIsBoundedAndEditingSerializesAfterCancellation},
            {"pending Another and direct key preserve journals", pendingAnotherAndDirectNewKeyNeverRequireOldRecoveryOrObservation},
            {"different known pending key uses durable separate account", differentKnownPendingKeyUsesDurableSeparateAccountSlot},
            {"same pending key keeps journal and account across controller restart", samePendingKeySubmittedTwiceKeepsJournalAndAccountAcrossControllerRestart},
            {"accounts index failures rollback and prevent enrollment", accountIndexWriteFailuresRollbackAndPreventEnrollment},
            {"corrupt accounts index requires recovery", corruptExistingAccountIndexRequiresRecoveryWithoutEnrollment},
            {"corrupt index reset encrypts backup and selects a fresh account", corruptAccountIndexResetPreservesEncryptedBackupAndFreshScope},
            {"corrupt index reset refuses unsafe objects and rolls back failure", corruptAccountIndexResetRefusesUnsafeObjectsAndPreservesFailedTransaction},
            {"account storage composition retries after admission failure", accountStorageCompositionFailureCanRetryWithoutRestart},
            {"corrupt index reset refuses referenced reparse account", corruptAccountIndexResetRefusesReferencedReparseDirectory},
            {
                "recovery refused with nothing to finish",
                recoveryIsRefusedWithNothingToFinish,
            },
            {
                "exhausted recovery returns to activation",
                exhaustedRecoveryReturnsTheDeviceToActivation,
            },
            {
                "access key requested only after bootstrap",
                accessKeyIsOnlyRequestedOnceBootstrapSaysSo,
            },
            {"authenticated legacy identity offers explicit reactivation",
                authenticatedLegacyIdentityOffersExplicitReactivation},
            {"authenticated existing device restores API discovery explicitly",
                authenticatedDeviceCanExplicitlyRestoreApiDiscovery},
            {"unproven identity failure refuses reactivation",
                unprovenIdentityFailureCannotReactivate},
            {"bound legacy reactivation key keeps explicit retry",
                boundLegacyReactivationKeyLeavesExplicitRetryAvailable},
            {"invalid challenge keeps legacy reactivation retry",
                invalidChallengeLeavesLegacyReactivationRetryAvailable},
            {"contradictory identity reactivation fails closed",
                contradictoryIdentityReactivationSnapshotsFailClosed},
            {
                "malformed access key stays local",
                malformedAccessKeyNeverLeavesTheDevice,
            },
            {"access key form validates both endpoint lengths",
                accessKeyFormAcceptsBothEndpointLengthsAndChecksEveryWholeKey},
            {"legacy key form explains replacement",
                legacyAccessKeyFormExplainsHowToObtainANewKey},
            {
                "failed activation stays retryable",
                failedActivationLeavesTheDeviceRetryable,
            },
            {"key form performs no background fetch", keyFormDoesNotFetchAnyBackgroundResource},
            {"pre-challenge transport and cancellation preserve editable key", failedPreChallengeTransportAndCancellationDoNotRejectTheKey},
            {"pre-challenge 503 uses bounded retry lease", preChallengeServerFailureRetriesWithinOneLeaseAndEditingCancelsIt},
            {"transient service startup automatically recovers", temporarilyUnavailableServiceBootstrapsAgainWithoutRestart},
            {"unavailable account root shows storage recovery", unavailableAccountStorageReportsAPlainPersistentRecoveryError},
            {"failed sign-out preserves profile and supports cancel", failedSignOutRetainsProfileAndExplicitCancelRestoresCalmState},
            {"boot profile retries without optional catalog", bootProfileFailureRetriesIndependentlyOfOptionalCatalog},
            {"foreground cancels background but not user command", foregroundSignOutCancelsOnlyBackgroundWorkAndSkipsQueuedDuplicates},
            {"explicit activation isolates unreadable old state", explicitActivationEscapesUnreadableOldStateWithoutDeletingIt},
#ifdef _WIN32
            {"real-shape stale DPAPI activation preserves ciphertext", realShapeStaleDpapiEnrollmentStartsFreshAndPreservesCiphertext},
#endif
            {"unusable activation flag guards invalid snapshot and background retry", unusableEnrollmentFlagCannotBypassInvalidSnapshotOrServiceFailure},
            {"activation resumes background resources", activationReenablesBackgroundResourcesAfterSuccess},
            {"main action error ignores startup and duplicates", mainActionErrorIgnoresStartupAndIsShownOncePerAction},
            {"Connect preparation reports only explicit failure", connectPreparationReportsOnlyExplicitUserFailure},
            {
                "enrolled device refuses re-activation",
                activationIsRefusedOnceTheDeviceHoldsCredentials,
            },
            {
                "application replaces disconnected refreshed profile",
                applicationRebindsDisconnectedProfileWithoutConnecting,
            },
            {"application does not lose deadline crossed during catalog",
                applicationRefreshDeadlineCrossedDuringCatalogIsNotLost},
            {"interrupted catalog refresh runs again",
                interruptedCatalogRefreshRunsAgain},
            {"crossed profile deadline preserves catalog failure backoff",
                crossedProfileDeadlineDoesNotBypassCatalogFailureBackoff},
            {"crossed profile deadline preserves catalog-only guard failure backoff",
                crossedProfileDeadlineDoesNotBypassCatalogOnlyGuardFailureBackoff},
            {
                "application replaces connected profile with protection intent",
                applicationRebindsConnectedProfileWithProtectionIntent,
            },
            {
                "application keeps staged profile after refresh failure",
                applicationKeepsBindingAfterFailedProfileStage,
            },
            {"background unauthorized preserves active staged profile", backgroundUnauthorizedKeepsValidActiveProfile},
            {"transient profile refresh quiet only Online", transientProfileRefreshErrorsStayQuietOnlyWhileOnline},
            {"deferred provisioning revalidates on active subscription and network", deferredProvisioningReasonsRecoverWithoutRestart},
            {"pending enrollment preserves server delay despite an early retry timer", pendingEnrollmentPreservesServerDelayDespiteAnEarlyRetryTimer},
            {"typed service admission failures keep cause and retry policy", typedServiceAdmissionFailuresKeepTheirCauseAndRetryPolicy},
            {"Russian service protection context", russianServiceAndProtectionMessagesUseActualContext},
            {"unadoptable service session retains explicit Stop", unadoptableServiceSessionStillShowsStopAndConfirmsCleanup},
            {"Stop Cancel and confirmed Disconnect cancel exit switch", explicitConnectionActionsCancelExitSwitch},
            {"service disconnect retries busy without replacement", serviceDisconnectRetriesBusyWithoutCreatingAnotherSession},
            {"Strict service Stop releases through real bridge and preserves selected mode", strictServiceStopReleasesProtectionThroughRealBridge},
#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
            {"production wrapper explicit Stop retires ambiguous receipt", productionWrapperExplicitStopRetiresAmbiguousReceipt},
#ifdef _WIN32
            {"lost application policy receipt reconciles through automatic reconnect", lostApplicationReceiptReconcilesAfterAutomaticReconnect},
#endif
#endif
#if defined(__linux__) && !defined(__ANDROID__)
            {"Linux production prepare binds current routing policy", linuxProductionPrepareBindsCurrentRoutingPolicy},
            {"Linux production wrapper exact read-only adoption", linuxProductionWrapperForwardsExactReadOnlyAdoption},
            {"Linux production adoption and agent outage discovery", linuxProductionAdoptionAndOutageUseIndependentAuthenticatedDiscovery},
            {"Linux desktop sign-in restores retained connection after late network",
                [] { linuxDesktopSignInRestoresRetainedConnectionAfterLateNetwork(false); }},
            {"Linux desktop sign-in prunes a retired entry and preserves the protocol",
                [] { linuxDesktopSignInRestoresRetainedConnectionAfterLateNetwork(true); }},
            {"Linux desktop sign-in reports no route for a mandatory saved protocol",
                [] { linuxDesktopSignInRestoresRetainedConnectionAfterLateNetwork(true, false); }},
            {"Linux external CLI Stop retires running desktop intent", linuxExternalCliStopRetiresRunningDesktopIntent},
            {"Linux desktop replays pending Stop without typed protection", linuxPendingDesktopStopReplaysWithoutTypedProtection},
#endif
            {"failed local release adoption cannot report Stop or reconnect", failedLocalReleaseAdoptionCannotReportStopOrReconnect},
            {"Strict Stop before profile releases protection", strictServiceStopBeforeProfileReleasesProtection},
            {"explicit Stop requires a valid typed open receipt", explicitStopRequiresValidTypedOpenReleaseProof},
            {"service Stop retries are bounded and explicitly recoverable", failedServiceStopHasABoundedRetryBudgetAndExplicitRecovery},
#ifdef _WIN32
            {"desktop Quit after failed discovery stops service", desktopQuitAfterFailedDiscoveryStopsService},
            {"unadmitted desktop intent leaves account actions available", unadmittedDesktopIntentDoesNotLockAccountActions},
            {"desktop pending service reconnect waits and can stop", desktopPendingServiceReconnectWaitsAndCanStop},
            {"desktop session end preserves service and cold GUI shows expired profile", desktopSessionEndPreservesServiceAndColdGuiShowsExpiredProfile},
            {"startup Connect rechecks after unavailable discovery", startupConnectRechecksAfterUnavailableDiscovery},
            {"hidden pending Stop uses dormant local polling", hiddenPendingStopUsesDormantLocalPolling},
            {"hidden local discovery defers permanent provisioning retries", hiddenLocalDiscoveryDoesNotRevalidateProvisioning},
            {"desktop Stop then Quit fences stale Connected discovery", desktopStopThenQuitFencesStaleConnectedDiscovery},
            {"desktop Stop delayed confirmation goes from Stopping to Ready", desktopStopWithDelayedConfirmationNeverProjectsAnError},
            {"desktop Stop follows the owner lane while the service is slow", desktopStopFollowsTheOwnerLaneWhileTheServiceIsSlow},
            {"desktop Stop lost by a slow service is sent again", desktopStopLostByASlowServiceIsSentAgain},
            {"desktop Stop keeps its receipt while cleanup outlasts the budget", desktopStopKeepsItsReceiptWhileCleanupOutlastsTheBudget},
            {"desktop owner Stop hands off cleanup and reconnects after restart", desktopOwnerStopHandsOffCleanupAndReconnectsAfterRestart},
            {"desktop installer requires an exact settled Stop", desktopInstallerRequiresAnExactSettledStop},
            {"desktop owner Stop bounds a lost reply and observes its receipt", desktopOwnerStopTimesOutBeforeLostReplyAndObservesItsReceipt},
            {"desktop owner Stop fences failover during native teardown", desktopOwnerStopFencesFailoverDuringNativeTeardown},
#endif
            {"Stop cancels service Connect independently", applicationStopCancelsServiceConnectOutsideSerialMutex},
            {"unchanged active manifest survives refresh but never revocation",
                unchangedManifestRetainsLiveTunnelButRevocationRetiresIt},
            {
                "application revocation disables old profile reconnect",
                applicationRevocationRetiresOldProfile,
            },
            {"local network routes rebind a healthy candidate",applicationLocalNetworkRoutesRebindHealthyCandidate},
            {"local network routes rebind an already staged profile",applicationLocalNetworkRoutesRebindAlreadyStagedProfile},
            {"failed local network follow-up keeps rooms and revalidates signed routes",applicationLocalNetworkFailedFollowupKeepsListAndRevalidatesRoutes},
            {"local network routes refresh preserves pending profile",applicationLocalNetworkRefreshPreservesPendingRouteProfile},
            {"local network routes metadata POST200 GET503 keeps healthy WireGuard",applicationLocalNetworkMetadataFailureKeepsHealthyWireGuard},
            {"local network routes mutations always recheck signed profile",applicationLocalNetworkRouteMutationsAlwaysRecheckSignedProfile},
            {"network notifications recompute Online scope", networkNotificationsRecomputeTheOnlineScope},
            {"foreign full tunnel appearing Online stops only ours", foreignFullTunnelAppearingOnlineStopsOnlyOurPath},
            {"native foreign VPN refusal clears after removal", nativeForeignVpnRefusalClearsAfterRemoval},
#ifdef _WIN32
            {"native foreign VPN refusal does not name another adapter", nativeForeignVpnRefusalDoesNotNameAnotherAdapter},
            {"native foreign VPN refusal clears after switch to private routes", nativeForeignVpnRefusalClearsAfterSwitchToPrivateRoutes},
            {"native foreign VPN refusal survives incomplete route inventory", nativeForeignVpnRefusalSurvivesIncompleteRouteInventory},
#endif
            {"native connection failure keeps a specific safe screen reason", nativeConnectionFailureKeepsSpecificSafeScreenReason},
            {"live engine exit keeps a specific safe screen reason", liveEngineExitKeepsSpecificSafeScreenReason},
            {
                "application replacement factory cannot revive old profile",
                applicationReplacementFactoryFailureCannotReuseOldProfile,
            },
            {
                "application Stop cancels replacement reconnect",
                applicationStopDuringProfileReplacementCancelsReconnect,
            },
            {
                "application Stop queued during old teardown releases protection",
                applicationStopQueuedDuringOldTeardownReleasesProtection,
            },
            {
                "application does not bind a profile revoked during the old teardown",
                applicationProfileRevokedDuringOldTeardownIsNotBound,
            },
            {
                "application route data comes only from the signed profile",
                applicationRouteDataComesOnlyFromSignedProfile,
            },
            {
                "application replacement preserves hard protocol pin",
                applicationReplacementDoesNotRelaxProtocolPin,
            },
            {
                "compatible exit refresh updates recovery without restart",
                compatibleExitRefreshUpdatesRecoveryWithoutRestart,
            },
            {
                "exit choice respects entry and protocol before submission",
                exitChoiceRespectsEntryAndProtocolBeforeSubmission,
            },
            {"required exit uses only its exact protocols", requiredExitUsesOnlyItsExactProtocols},
            {
                "required exit drops the tunnel when the operator moves the device",
                requiredExitDropsTheTunnelWhenTheOperatorMovesTheDevice,
            },
            {
                "leaving the required mode resumes the waiting connection",
                leavingTheRequiredModeResumesTheWaitingConnection,
            },
            {"exit switch waits for the profile of the new exit", exitSwitchWaitsForTheProfileOfTheNewExit},
            {"required mode is refused without an exact route", requiredModeIsRefusedWithoutAnExactRoute},
            {"automatic exit is chosen once by measured delay", automaticExitIsChosenOnceByMeasuredDelay},
            {"exit mode of earlier versions is preferred", exitModeOfEarlierVersionsIsPreferred},
            {"waiting for the required exit ends by itself", waitingForTheRequiredExitEndsByItself},
            {"required exit that stops answering is looked up again", requiredExitThatStopsAnsweringIsLookedUpAgain},
            {"exit switch asks again only for a profile of another exit", exitSwitchAsksAgainOnlyForAProfileOfAnotherExit},
            {"exit mode set by another process is kept", exitModeSetByAnotherProcessIsKept},
            {"exits of one country cannot be required", exitsOfOneCountryCannotBeRequired},
#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
            {"adopted tunnel outside the required exit is dropped", adoptedTunnelOutsideTheRequiredExitIsDropped},
#endif
            {
                "empty refresh or exit intersection keeps working path and allows signed recovery",
                emptyRefreshOrExitIntersectionKeepsWorkingPathAndAllowsSignedRecovery,
            },
            {
                "application refresh replaces signed failover policy",
                applicationRefreshReplacesFailoverPolicy,
            },
            {
                "application publishes refresh after profile rebinding",
                applicationPublishesRefreshOnlyAfterRebinding,
            },
            {"offline import rebinds disconnected profile on worker", offlineImportRebindsDisconnectedProfileOnWorker},
            {"offline import preserves connected protection", offlineImportRebindsConnectedProfileWithoutReleasingProtection},
            {"offline import failure preserves binding", offlineImportFailurePreservesCurrentBinding},
            {"offline import input bounds", offlineImportBoundsInputBeforeRuntime},
            {"offline file import exact bytes", offlineFileImportPreservesExactBytes},
            {"offline request preserves active profile", offlineRequestDoesNotChangeActiveProfile},
            {"offline import requires configured enrollment", offlineImportUnavailableWithoutConfiguredEnrollment},
            {"lifecycle diagnostics typed and redacted", lifecycleDiagnosticsPreserveTypedOutcomesAndRedactInputs},
            {"refresh diagnostics version guard and backoff", refreshDiagnosticsPreserveProfileVersionGuardAndBackoff},
            {"LAN unavailable without native composition", openVpnLanDefaultsUnavailableWithoutComposition},
            {"LAN commands respect WireGuard parent replacement", openVpnLanCommandsRunOffUiAndRespectWireGuardParentReplacement},
            {"LAN worker serializes without blocking UI", openVpnLanBusyWorkIsSerializedWithoutBlockingUi},
            {"LAN protected reconnect keeps guard", openVpnLanReconnectKeepsProtectionAndRejectsRouteChange},
            {"LAN file and metadata input bounds", openVpnLanFileAndMetadataBoundsRejectBeforeConnect},
            {"LAN unknown state retains protection and redacts errors", openVpnLanUnknownStatusPreservesProtectionAndRedactsErrors},
            {"unavailable LAN status does not blink checking", openVpnLanUnavailableStatusDoesNotBlinkCheckingOnEveryRefresh},
            {"LAN requires healthy managed primary", openVpnLanRequiresHealthyManagedPrimary},
            {"LAN parent stop suppresses stale connected status", openVpnLanParentStopSuppressesStaleConnectedStatus},
            {"policy refresh and expiry independent of catalog", policyBootstrapRefreshAndExpiryAreIndependentOfCatalog},
            {"optional policy cache cannot veto VPN", optionalPolicyCacheFailureDoesNotVetoValidProfile},
            {"policy preserves tunnel guard and recovery", policyRestrictionPreservesTunnelGuardAndRecoveryCommands},
            {"explicit LAN policy flag retains legacy baseline", explicitLanPolicyFlagKeepsAcceptedBaselineAndRecovery},
            {"policy durability failure survives unavailable refresh", policyDurabilityFailureSurvivesUnavailableRefresh},
            {"policy absolute deadline overrides queued freshness", policyExpiredAbsoluteDeadlineOverridesFreshWallAndRelativeLease},
            {"policy immutable deadline survives repeated responses", policyRepeatedImmutableDeadlineCannotRestartAuthority},
            {"native profile failure coalesces and requires higher revision", nativeProfileFailureReobservesOnceAndRequiresHigherSignedRevision},
            {"command line expedites a missing profile once", commandLineExpeditesTheProfileWithoutWaitingForTheBackoff},
            {"command line waits through a refused profile retry", commandLineKeepsWaitingThroughARefusedProfileRetry},
            {"Stop during native profile renewal prevents reconnect", stopDuringNativeProfileRenewalDoesNotReconnect},
            {"mobile native profile renewal resumes original Connect once", [] {
                nativeProfileRenewalPreservesOriginalConnectAndResumesOnce("mobile_activation_clock_untrusted"); }},
            {"desktop native profile renewal resumes original Connect once", [] {
                nativeProfileRenewalPreservesOriginalConnectAndResumesOnce("clock_untrusted"); }},
#ifdef _WIN32
            {"cold desktop renews signed intent and preserves saved pool choice", coldDesktopRenewsSignedIntentWithoutOverridingSavedPoolChoice},
#endif
        };

    const auto cliArguments = application.arguments();
    const auto filterIndex = cliArguments.indexOf(QStringLiteral("--case-filter"));
    const QString filter = filterIndex >= 0 && filterIndex + 1 < cliArguments.size()
        ? cliArguments[filterIndex + 1] : QString{};
    const auto filters = filter.split(QLatin1Char('|'), Qt::SkipEmptyParts);
    std::size_t passed = 0, selected = 0;
    for (const auto& [name, test] : tests) {
        if (!filter.isEmpty() && !std::ranges::any_of(filters, [&](const auto& part) {
            return QString::fromStdString(name).contains(part, Qt::CaseInsensitive); })) continue;
        ++selected;
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << selected
              << " tests passed\n";
    return selected > 0 && passed == selected ? 0 : 1;
}
