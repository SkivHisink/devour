#include "app/ApplicationController.h"
#include "app/ClientAccounts.h"
#include "app/ClientLifecycleController.h"
#include "app/ClientSubscriptionController.h"
#include "app/SignedSubscriptionRuntime.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QUrl>
#include <QVariantMap>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::app::ApplicationController;
using devour::app::CatalogRefreshSnapshot;
using devour::app::ClientAccounts;
using devour::app::ClientLifecycleController;
using devour::app::ClientLifecycleSnapshot;
using devour::app::ClientSubscriptionController;
using devour::app::ClientSubscriptionControllerOptions;
using devour::app::ClientSubscriptionResourceSnapshot;
using devour::app::IClientLifecycleRuntime;
using devour::app::SubscriptionProvenance;
using devour::client::EnrollmentState;
using namespace std::chrono_literals;

constexpr std::string_view AudienceA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view AudienceB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view RenewalUrl = "https://t.me/fixture_bot?start=topup_fixture";

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

void waitUntil(const std::function<bool()>& predicate, const std::string& message,
    const int timeoutMilliseconds = 3000)
{
    if (predicate()) return;
    QEventLoop loop;
    QTimer poll;
    QTimer deadline;
    deadline.setSingleShot(true);
    poll.setInterval(1);
    QObject::connect(&deadline, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (predicate()) loop.quit(); });
    deadline.start(timeoutMilliseconds);
    poll.start();
    loop.exec(QEventLoop::ExcludeUserInputEvents);
    expect(deadline.isActive() && predicate(), message);
}

std::filesystem::path localPath(const QString& value)
{
#ifdef _WIN32
    return std::filesystem::path(value.toStdWString()).make_preferred();
#else
    return std::filesystem::path(value.toStdString());
#endif
}

class CallGate final {
public:
    void hold()
    {
        const std::lock_guard lock(mutex_);
        held_ = true;
    }
    void release() noexcept
    {
        {
            const std::lock_guard lock(mutex_);
            held_ = false;
        }
        condition_.notify_all();
    }
    void checkpoint()
    {
        entered.fetch_add(1);
        std::unique_lock lock(mutex_);
        if (!condition_.wait_for(lock, 6s, [&] { return !held_; })) {
            throw std::runtime_error("offline subscription gate deadline");
        }
    }
    std::atomic<int> entered{0};
private:
    std::mutex mutex_;
    std::condition_variable condition_;
    bool held_{false};
};

struct FakeClocks {
    std::chrono::system_clock::time_point wall{std::chrono::system_clock::now()};
    std::chrono::steady_clock::time_point steady{std::chrono::steady_clock::now()};
};

ClientSubscriptionResourceSnapshot acceptedReply(const std::string& audience,
    const std::string& title, const std::shared_ptr<FakeClocks>& clocks,
    const std::uint64_t version = 7U)
{
    devour::client::SignedSubscriptionSnapshot value;
    value.version = version;
    value.audience = audience;
    value.issuedAt = clocks->wall - 1s;
    value.metadataExpiresAt = clocks->wall + 1h;
    value.asOf = value.issuedAt;
    value.plan.titleUtf8 = title;
    value.plan.titlesUtf8 = {{"ru", title}, {"en", "Fixture plan"}};
    value.paidExpiresAt = clocks->wall + 96h;
    value.graceUntil = value.paidExpiresAt + 24h;
    value.entitlementState = devour::client::SubscriptionEntitlementState::Active;
    value.autoRenew = true;
    value.renewUrl = std::string(RenewalUrl);
    value.deviceLimit = 3U;
    value.traffic = {.usedBytes = 1000U, .limitBytes = 10000U, .deviceUsedBytes = 250U};
    ClientSubscriptionResourceSnapshot snapshot;
    snapshot.signedValue = std::move(value);
    snapshot.provenance = SubscriptionProvenance::SignedSchema2;
    snapshot.audience = audience;
    snapshot.available = true;
    snapshot.authenticated = true;
    snapshot.freshSigned = true;
    snapshot.legacyFallbackBlocked = true;
    snapshot.signedFloorPresence = devour::profile::VersionRecordPresence::Present;
    snapshot.freshnessDeadline = clocks->steady + 1h;
    snapshot.actionableDeadline = clocks->steady + 1h;
    return snapshot;
}

ClientLifecycleSnapshot profileReply(const std::string& audience, const std::uint64_t version = 42U,
    const bool due = false)
{
    return {
        .state = EnrollmentState::EnrolledOffline,
        .connectionProfile = devour::agent::LocalAgentVpnProfileBinding{
            .profileId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            .deviceId = audience, .manifestVersion = version,
        },
        .connectionCandidates = {{
            .id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            .entryCode = "entry_fixture", .protocol = "wg_adaptive", .priority = 100,
        }},
        .connectionPolicy = devour::failover::FailoverPolicy{},
        .profileRefreshAfter = std::chrono::system_clock::now() + (due ? -1h : 1h),
        .profileReady = true,
    };
}

CatalogRefreshSnapshot healthyCatalog(const bool cached)
{
    return {
        .source = cached ? devour::client::CatalogSource::Cache : devour::client::CatalogSource::Network,
        .protocols = {"wireguard"}, .expiresAt = std::chrono::system_clock::now() + 1h,
        .ready = true, .startupCache = cached,
    };
}

devour::app::CatalogRefreshSchedule catalogSchedule()
{
    return {
        .regularInterval = 1h, .initialRetry = 1h, .maximumRetry = 1h,
        .expirySafetyMargin = 0ms, .minimumInterval = 5ms, .eventMinimumInterval = 5ms,
        .eventJitterMaximum = 0ms, .startupJitterMaximum = 0ms,
    };
}

devour::app::CatalogRefreshJitterSource zeroJitter()
{
    return [](std::chrono::milliseconds) { return 0ms; };
}

struct RuntimeObservation {
    explicit RuntimeObservation(std::string labelValue = "account-a",
        std::string audienceValue = std::string(AudienceA))
        : label(std::move(labelValue)), audience(std::move(audienceValue)), ui(QThread::currentThread()),
          clocks(std::make_shared<FakeClocks>()), initialProfile(profileReply(audience)), profileResult(initialProfile),
          cacheResult(acceptedReply(audience, "Cached " + label, clocks)),
          fetchResult(acceptedReply(audience, "Fresh " + label, clocks, 8U))
    {
    }
    void releaseAll() noexcept
    {
        bootstrapGate.release();
        cacheGate.release();
        fetchGate.release();
        profileGate.release();
        catalogGate.release();
    }
    std::string label;
    std::string audience;
    QThread* ui;
    std::shared_ptr<FakeClocks> clocks;
    bool signedEnabled{true};
    bool catalogEnabled{false};
    bool profileEnabled{false};
    bool persistenceEnabled{false};
    bool retryComposition{false};
    std::mutex mutex;
    ClientLifecycleSnapshot initialProfile;
    ClientLifecycleSnapshot profileResult;
    ClientSubscriptionResourceSnapshot cacheResult;
    ClientSubscriptionResourceSnapshot fetchResult;
    std::vector<std::chrono::steady_clock::time_point> fetchStarted;
    devour::client::CatalogRefreshStateStoreError saveError{devour::client::CatalogRefreshStateStoreError::None};
    std::atomic<int> catalogFailureMode{0}; // 0 healthy, 1 typed failure, 2 exception
    std::atomic<bool> throwNextFetch{false};
    std::atomic<bool> throwEveryFetch{false};
    std::atomic<bool> legacyForbidden{false};
    std::atomic<int> bootstrapCalls{0};
    std::atomic<int> runtimeConstructions{0};
    std::atomic<int> cacheCalls{0};
    std::atomic<int> fetchCalls{0};
    std::atomic<int> cacheCompleted{0};
    std::atomic<int> fetchCompleted{0};
    std::atomic<int> revalidationCalls{0};
    std::atomic<int> catalogCalls{0};
    std::atomic<int> catalogCompleted{0};
    std::atomic<int> profileCalls{0};
    std::atomic<int> exitsCalls{0};
    std::atomic<int> legacyCalls{0};
    std::atomic<int> saveCalls{0};
    std::atomic<int> deactivateCalls{0};
    std::atomic<int> activeCalls{0};
    std::atomic<int> maximumActiveCalls{0};
    std::atomic<bool> outsideUi{true};
    CallGate bootstrapGate;
    CallGate cacheGate;
    CallGate fetchGate;
    CallGate profileGate;
    CallGate catalogGate;
};

class ActiveCall final {
public:
    explicit ActiveCall(RuntimeObservation& observation) : observation_(observation)
    {
        if (QThread::currentThread() == observation_.ui) observation_.outsideUi = false;
        const int active = observation_.activeCalls.fetch_add(1) + 1;
        int maximum = observation_.maximumActiveCalls.load();
        while (maximum < active && !observation_.maximumActiveCalls.compare_exchange_weak(maximum, active)) { }
    }
    ~ActiveCall() { observation_.activeCalls.fetch_sub(1); }
private:
    RuntimeObservation& observation_;
};

// This class intentionally does not override ANY new signed subscription
// hooks. Its optional defaults are the backward compatibility test boundary.
class LegacyRuntime : public IClientLifecycleRuntime {
public:
    explicit LegacyRuntime(std::shared_ptr<RuntimeObservation> observation) : observation_(std::move(observation))
    { observation_->runtimeConstructions.fetch_add(1); }
    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        const ActiveCall call(*observation_);
        observation_->bootstrapCalls.fetch_add(1);
        ClientLifecycleSnapshot snapshot;
        {
            const std::lock_guard lock(observation_->mutex);
            snapshot = observation_->initialProfile;
        }
        observation_->bootstrapGate.checkpoint();
        return snapshot;
    }
    [[nodiscard]] bool catalogRefreshEnabled() const noexcept override { return observation_->catalogEnabled; }
    [[nodiscard]] bool profileRefreshEnabled() const noexcept override { return observation_->profileEnabled; }
    [[nodiscard]] CatalogRefreshSnapshot loadCachedCatalog() override { return healthyCatalog(true); }
    [[nodiscard]] CatalogRefreshSnapshot refreshCatalog() override
    {
        const ActiveCall call(*observation_);
        observation_->catalogCalls.fetch_add(1);
        const int mode = observation_->catalogFailureMode.load();
        observation_->catalogGate.checkpoint();
        observation_->catalogCompleted.fetch_add(1);
        if (mode == 2) throw std::runtime_error("synthetic catalog failure");
        if (mode == 1) return {.error = devour::client::CatalogLifecycleError::ApiFailure,
            .apiError = devour::client::ClientApiError::TransportFailure};
        return healthyCatalog(false);
    }
    [[nodiscard]] bool catalogRefreshStatePersistenceEnabled() const noexcept override { return observation_->persistenceEnabled; }
    [[nodiscard]] devour::client::CatalogRefreshStateLoad loadCatalogRefreshState() override
    { return {.error = devour::client::CatalogRefreshStateStoreError::NotFound}; }
    [[nodiscard]] devour::client::CatalogRefreshStateStoreError saveCatalogRefreshState(
        const devour::client::CatalogRefreshState&) override
    {
        observation_->saveCalls.fetch_add(1);
        return observation_->saveError;
    }
    [[nodiscard]] ClientLifecycleSnapshot refreshProfile() override
    {
        const ActiveCall call(*observation_);
        observation_->profileCalls.fetch_add(1);
        ClientLifecycleSnapshot snapshot;
        {
            const std::lock_guard lock(observation_->mutex);
            snapshot = observation_->profileResult;
        }
        observation_->profileGate.checkpoint();
        return snapshot;
    }
    [[nodiscard]] std::optional<devour::client::SubscriptionStatus> refreshSubscription() override
    {
        const ActiveCall call(*observation_);
        observation_->legacyCalls.fetch_add(1);
        if (observation_->legacyForbidden.load()) throw std::runtime_error("legacy fetch is forbidden in signed catalog path");
        return devour::client::SubscriptionStatus{
            .available = true, .title = "Legacy fixture", .expiresAtUnixSeconds = 2000000000,
            .autoRenew = true, .usedBytes = 123U, .limitBytes = 1000U, .deviceUsedBytes = 23U,
        };
    }
    [[nodiscard]] std::optional<devour::client::DeviceExits> refreshExits() override
    {
        const ActiveCall call(*observation_);
        observation_->exitsCalls.fetch_add(1);
        return std::nullopt;
    }
    [[nodiscard]] ClientLifecycleSnapshot deactivate() override
    {
        const ActiveCall call(*observation_);
        observation_->deactivateCalls.fetch_add(1);
        return {.state = EnrollmentState::Unenrolled};
    }
protected:
    std::shared_ptr<RuntimeObservation> observation_;
};

class SignedRuntime final : public LegacyRuntime {
public:
    explicit SignedRuntime(std::shared_ptr<RuntimeObservation> observation) : LegacyRuntime(std::move(observation)) { }
    [[nodiscard]] bool signedSubscriptionRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] bool retryCompositionOnBootstrap() const noexcept override { return observation_->retryComposition; }
    [[nodiscard]] ClientSubscriptionResourceSnapshot revalidateSubscriptionMetadata() override
    {
        observation_->revalidationCalls.fetch_add(1);
        return refreshSubscriptionMetadata();
    }
    [[nodiscard]] ClientSubscriptionResourceSnapshot loadCachedSubscriptionMetadata() override
    {
        const ActiveCall call(*observation_);
        observation_->cacheCalls.fetch_add(1);
        ClientSubscriptionResourceSnapshot snapshot;
        {
            const std::lock_guard lock(observation_->mutex);
            snapshot = observation_->cacheResult;
        }
        observation_->cacheGate.checkpoint();
        observation_->cacheCompleted.fetch_add(1);
        return snapshot;
    }
    [[nodiscard]] ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override
    {
        const ActiveCall call(*observation_);
        observation_->fetchCalls.fetch_add(1);
        ClientSubscriptionResourceSnapshot snapshot;
        {
            const std::lock_guard lock(observation_->mutex);
            snapshot = observation_->fetchResult;
            observation_->fetchStarted.push_back(std::chrono::steady_clock::now());
        }
        // All identity/value/leases are captured before the gate. A queued
        // result cannot be repaired by changing the fake's current account.
        observation_->fetchGate.checkpoint();
        observation_->fetchCompleted.fetch_add(1);
        if (observation_->throwEveryFetch.load() || observation_->throwNextFetch.exchange(false)) {
            throw std::runtime_error("synthetic subscription failure");
        }
        return snapshot;
    }
};

devour::app::ClientLifecycleRuntimeFactory factory(const std::shared_ptr<RuntimeObservation>& observation)
{
    return [observation]() -> std::unique_ptr<IClientLifecycleRuntime> {
        if (observation->signedEnabled) return std::make_unique<SignedRuntime>(observation);
        return std::make_unique<LegacyRuntime>(observation);
    };
}

struct ReleaseWorkerGates final {
    std::vector<std::shared_ptr<RuntimeObservation>> observations;
    ~ReleaseWorkerGates() { for (const auto& observation : observations) observation->releaseAll(); }
};

std::string signedTitle(const ClientLifecycleController& controller)
{
    const auto& value = controller.subscriptionSnapshot().signedValue;
    return value ? value->plan.titleUtf8 : std::string{};
}

void settle(ClientLifecycleController& controller, const std::shared_ptr<RuntimeObservation>& observation,
    const bool includeCatalog = false)
{
    waitUntil([&] {
        return !controller.busy() && controller.profileReady() && controller.subscriptionRefreshEnabled() &&
            !controller.signedSubscriptionBusy() && controller.subscriptionSnapshot().signedValue &&
            observation->fetchCompleted.load() >= 1 &&
            (!includeCatalog || (observation->catalogCompleted.load() >= 1 && !controller.catalogBusy()));
    }, "fake signed subscription bootstrap did not settle");
}

void allowNextFetch(const std::shared_ptr<RuntimeObservation>& observation)
{
    waitUntil([&] {
        const std::lock_guard lock(observation->mutex);
        return !observation->fetchStarted.empty() &&
            std::chrono::steady_clock::now() - observation->fetchStarted.back() >= 1100ms;
    }, "subscription coalescing floor did not elapse");
}

class MemoryLedger final : public devour::app::ISubscriptionNotificationLedger {
public:
    [[nodiscard]] devour::app::SubscriptionNotificationClaim claim(
        const devour::app::SubscriptionNotificationKey& key) override
    {
        ++claims;
        for (const auto& previous : keys) {
            if (previous.accountScope == key.accountScope && previous.audience == key.audience &&
                previous.paidExpiryUnixSeconds == key.paidExpiryUnixSeconds &&
                static_cast<int>(previous.stage) >= static_cast<int>(key.stage)) {
                return devour::app::SubscriptionNotificationClaim::AlreadyClaimed;
            }
        }
        keys.push_back(key);
        return devour::app::SubscriptionNotificationClaim::Claimed;
    }
    int claims{0};
    std::vector<devour::app::SubscriptionNotificationKey> keys;
};

struct ActionObservation {
    int opens{0};
    int notifications{0};
    int ledgerRequests{0};
    bool notificationsAvailable{false};
    std::shared_ptr<MemoryLedger> ledger{std::make_shared<MemoryLedger>()};
};

ClientSubscriptionControllerOptions options(const std::shared_ptr<FakeClocks>& clocks,
    const std::shared_ptr<ActionObservation>& actions)
{
    return {
        .wallNow = [clocks] { return clocks->wall; },
        .steadyNow = [clocks] { return clocks->steady; },
        .openUrl = [actions](const QUrl& url) {
            expect(url == QUrl(QString::fromLatin1(RenewalUrl.data(), static_cast<qsizetype>(RenewalUrl.size()))),
                "unexpected URL crossed fake renewal opener");
            ++actions->opens;
            return true;
        },
        .notificationsAvailable = [actions] { return actions->notificationsAvailable; },
        .notify = [actions](const devour::app::SubscriptionNotification&) {
            ++actions->notifications;
            return devour::app::SubscriptionNotificationDelivery::Submitted;
        },
        .ledgerForScope = [actions](const devour::app::SubscriptionControllerScope& scope)
            -> std::shared_ptr<devour::app::ISubscriptionNotificationLedger> {
            // The original account slot is represented by an exact empty
            // account scope; only the current canonical audience is required.
            expect(!scope.canonicalAudience.empty(),
                "notification ledger requested without a current trusted scope");
            ++actions->ledgerRequests;
            return actions->ledger;
        },
    };
}

void cacheThenFetchSerializesWithoutGenericLifecyclePublication()
{
    const auto state = std::make_shared<RuntimeObservation>();
    state->cacheGate.hold();
    state->fetchGate.hold();
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    int generic = 0;
    int specific = 0;
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] { ++generic; });
    QObject::connect(&controller, &ClientLifecycleController::subscriptionChanged, &controller, [&] { ++specific; });
    controller.start();
    waitUntil([&] { return state->cacheGate.entered.load() == 1; }, "subscription cache did not enter worker gate");
    const auto binding = controller.connectionProfile();
    const int genericBaseline = generic;
    expect(!controller.busy() && controller.signedSubscriptionBusy() && controller.profileReady(),
        "subscription loading was confused with profile bootstrap busy");
    controller.refreshSignedSubscription();
    controller.refreshSignedSubscription();
    expect(state->fetchCalls.load() == 0, "subscription fetch overtook blocked cache work");
    state->cacheGate.release();
    waitUntil([&] { return state->fetchGate.entered.load() == 1; }, "cache completion did not enqueue one signed fetch");
    expect(controller.signedSubscriptionBusy() && signedTitle(controller) == "Cached account-a",
        "cached accepted subscription was lost during fresh fetch");
    controller.refreshSignedSubscription();
    controller.refreshSignedSubscription();
    state->fetchGate.release();
    settle(controller, state);
    expect(state->cacheCalls.load() == 1 && state->fetchCalls.load() == 1 && state->maximumActiveCalls.load() == 1 &&
        state->outsideUi.load() && specific >= 4 && generic == genericBaseline && controller.connectionProfile() == binding &&
        state->profileCalls.load() == 0, "subscription cache/fetch duplicated, overlapped, ran on UI or churned lifecycle/profile");
}

void subscriptionLoadsWithCatalogCapabilityDisabled()
{
    const auto state = std::make_shared<RuntimeObservation>();
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    const auto actions = std::make_shared<ActionObservation>();
    ClientSubscriptionController view(controller, options(state->clocks, actions));
    controller.start();
    settle(controller, state);
    expect(view.enabled() && view.subscription().value(QStringLiteral("signed")).toBool() && view.renewAvailable() &&
        state->catalogCalls.load() == 0 && state->profileCalls.load() == 0 && state->legacyCalls.load() == 0 &&
        signedTitle(controller) == "Fresh account-a", "signed plan still depended on catalog/profile or legacy capability");
}

void catalogAndGuardFailuresDoNotBlockSignedSubscription()
{
    for (const int failure : {1, 2, 3}) {
        const auto state = std::make_shared<RuntimeObservation>();
        state->catalogEnabled = true;
        state->catalogFailureMode = failure == 3 ? 0 : failure;
        state->persistenceEnabled = failure == 3;
        state->saveError = failure == 3 ? devour::client::CatalogRefreshStateStoreError::WriteFailure
                                      : devour::client::CatalogRefreshStateStoreError::None;
        ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
        const ReleaseWorkerGates cleanup{{state}};
        controller.start();
        settle(controller, state, true);
        expect(controller.subscriptionSnapshot().freshSigned && controller.profileReady() &&
            state->cacheCalls.load() == 1 && state->fetchCalls.load() == 1 && state->legacyCalls.load() == 0 &&
            state->exitsCalls.load() > 0, "catalog/guard fault prevented independent signed subscription or exits");
        if (failure == 3) {
            expect(state->saveCalls.load() > 0 && controller.catalogScheduleError() == QStringLiteral("write_failure"),
                "successful subscription erased catalog durable guard failure");
        } else {
            expect(controller.catalogError() != QStringLiteral("none"), "signed subscription hid catalog failure");
        }
    }
}

void signedFetchFailureClearsBusyAndRecoversWithoutProfileChurn()
{
    const auto state = std::make_shared<RuntimeObservation>();
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    controller.start();
    settle(controller, state);
    const auto binding = controller.connectionProfile();
    int generic = 0;
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] { ++generic; });
    state->throwNextFetch = true;
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 2 && !controller.signedSubscriptionBusy(); },
        "subscription exception left independent worker request busy");
    expect(controller.subscriptionSnapshot().apiError == devour::client::ClientApiError::TransportFailure &&
        !controller.subscriptionSnapshot().freshSigned && controller.connectionProfile() == binding &&
        controller.profileReady() && generic == 0, "subscription exception changed profile or fabricated freshness");
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 3 && !controller.signedSubscriptionBusy(); },
        "subscription retry after exception did not complete");
    expect(controller.subscriptionSnapshot().freshSigned && generic == 0 && controller.connectionProfile() == binding,
        "subscription retry did not recover independently of lifecycle");
}

void lateAccountResultCannotRestoreCardActionsOrSuccessorBusy()
{
    QTemporaryDir directory(QDir::tempPath() + QStringLiteral("/devour-subscription-accounts-XXXXXX"));
    expect(directory.isValid(), "temporary account root unavailable");
    const auto accounts = std::make_shared<ClientAccounts>(localPath(directory.path()));
    const std::string secondId = accounts->create();
    expect(!secondId.empty(), "second fake account could not be created");
    const auto stateA = std::make_shared<RuntimeObservation>();
    const auto stateB = std::make_shared<RuntimeObservation>("account-b", std::string(AudienceB));
    ClientLifecycleController controller([accounts, secondId, stateA, stateB]() -> std::unique_ptr<IClientLifecycleRuntime> {
        return std::make_unique<SignedRuntime>(accounts->activeId() == secondId ? stateB : stateA);
    }, catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{stateA, stateB}};
    const auto actions = std::make_shared<ActionObservation>();
    ClientSubscriptionController view(controller, options(stateA->clocks, actions));
    controller.setAccounts(accounts);
    controller.start();
    settle(controller, stateA);
    expect(view.renewSubscription() && actions->opens == 1, "initial account renewal action not established");
    stateA->fetchGate.hold();
    stateB->bootstrapGate.hold();
    stateB->cacheGate.hold();
    controller.refreshSignedSubscription();
    waitUntil([&] { return stateA->fetchGate.entered.load() == 2; }, "old account subscription did not enter gate");
    const auto oldGeneration = controller.subscriptionGeneration();
    bool oldPublished = false;
    QObject::connect(&controller, &ClientLifecycleController::subscriptionChanged, &controller, [&] {
        const auto& snapshot = controller.subscriptionSnapshot();
        if (snapshot.signedValue && snapshot.signedValue->audience != AudienceB) oldPublished = true;
    });
    controller.switchAccount(QString::fromStdString(secondId));
    expect(controller.busy() && !controller.signedSubscriptionBusy() && !controller.subscriptionSnapshot().signedValue &&
        !controller.subscriptionSnapshot().legacyValue && !controller.subscriptionSnapshot().freshnessDeadline &&
        controller.subscriptionGeneration() > oldGeneration && !view.renewSubscription() && actions->opens == 1,
        "account switch failed to withdraw old card, leases, busy or renewal authority immediately");
    stateA->fetchGate.release();
    waitUntil([&] { return stateB->bootstrapGate.entered.load() == 1; }, "new account bootstrap did not follow old request");
    expect(!oldPublished && !controller.subscriptionSnapshot().signedValue && !view.renewAvailable(),
        "old account response repopulated card during successor bootstrap");
    stateB->bootstrapGate.release();
    waitUntil([&] { return stateB->cacheGate.entered.load() == 1; }, "successor cache load did not start");
    expect(!oldPublished && controller.signedSubscriptionBusy() && controller.subscriptionAudience() == AudienceB,
        "old completion cleared successor metadata busy or audience");
    stateB->cacheGate.release();
    settle(controller, stateB);
    expect(!oldPublished && controller.subscriptionSnapshot().audience == AudienceB &&
        signedTitle(controller) == "Fresh account-b" && actions->notifications == 0,
        "successor accepted an old account plan or notification");
}

void prepareProfileRace(const std::shared_ptr<RuntimeObservation>& state)
{
    state->catalogEnabled = true;
    state->profileEnabled = true;
    // A real initial profile attempt suppresses the already-due deadline until
    // a public network event; no sleep/clock crossing is needed to force the next.
    state->initialProfile = profileReply(state->audience, 42U, true);
    state->profileResult = state->initialProfile;
}

void sameAccountLateDeviceResponseCannotClearNewScopeBusy()
{
    const auto state = std::make_shared<RuntimeObservation>();
    prepareProfileRace(state);
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    controller.start();
    settle(controller, state, true);
    allowNextFetch(state);
    const auto accountScope = controller.subscriptionAccountScope();
    const auto oldGeneration = controller.subscriptionGeneration();
    const int profiles = state->profileCalls.load();
    {
        const std::lock_guard lock(state->mutex);
        state->profileResult = profileReply(std::string(AudienceB), 43U);
    }
    state->profileGate.hold();
    state->fetchGate.hold();
    state->cacheGate.hold();
    controller.refreshCatalogAfterNetworkEvent();
    waitUntil([&] { return state->profileGate.entered.load() > profiles; }, "replacement profile did not enter catalog worker gate");
    controller.refreshSignedSubscription();
    expect(controller.catalogBusy() && !controller.busy() && controller.signedSubscriptionBusy(),
        "catalog busy incorrectly prevented independent queued subscription request");
    bool oldPublished = false;
    bool replacementSeen = false;
    QObject::connect(&controller, &ClientLifecycleController::subscriptionChanged, &controller, [&] {
        replacementSeen = replacementSeen || controller.subscriptionAudience() == AudienceB;
        if (replacementSeen && controller.subscriptionSnapshot().signedValue &&
            controller.subscriptionSnapshot().signedValue->audience != AudienceB) oldPublished = true;
    });
    state->profileGate.release();
    waitUntil([&] { return controller.subscriptionAudience() == AudienceB && state->fetchGate.entered.load() == 2; },
        "profile B was not applied before old A subscription callback");
    expect(controller.subscriptionAccountScope() == accountScope && controller.subscriptionGeneration() > oldGeneration &&
        !controller.subscriptionSnapshot().signedValue, "device replacement did not clear old plan in same account");
    {
        const std::lock_guard lock(state->mutex);
        state->cacheResult = acceptedReply(std::string(AudienceB), "Cached device-b", state->clocks, 9U);
        state->fetchResult = acceptedReply(std::string(AudienceB), "Fresh device-b", state->clocks, 10U);
    }
    state->fetchGate.release();
    waitUntil([&] { return state->cacheGate.entered.load() == 2; }, "new device cached load did not follow stale subscription");
    expect(!oldPublished && controller.signedSubscriptionBusy() && !controller.subscriptionSnapshot().signedValue,
        "late A device reply published or cleared B cached-load busy");
    state->cacheGate.release();
    waitUntil([&] { return !controller.signedSubscriptionBusy() && signedTitle(controller) == "Fresh device-b"; },
        "new device subscription did not finish");
    expect(!oldPublished && controller.subscriptionSnapshot().audience == AudienceB,
        "same-account device fence allowed old signed metadata into successor");
}

void wrongAudienceReplyIsDiscardedWithoutRepairAndValidRetryWorks()
{
    const auto state = std::make_shared<RuntimeObservation>("account-b", std::string(AudienceB));
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    controller.start();
    settle(controller, state);
    const auto retained = signedTitle(controller);
    bool wrongPublished = false;
    QObject::connect(&controller, &ClientLifecycleController::subscriptionChanged, &controller, [&] {
        const auto& value = controller.subscriptionSnapshot().signedValue;
        if (value && value->audience != AudienceB) wrongPublished = true;
    });
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult = acceptedReply(std::string(AudienceA), "Wrong audience marker", state->clocks, 9U);
    }
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 2 && !controller.signedSubscriptionBusy(); },
        "wrong audience completion did not clear current request busy");
    expect(!wrongPublished && signedTitle(controller) != "Wrong audience marker" &&
        controller.subscriptionAudience() == AudienceB, "wrong signed audience was repaired into current identity");
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult = acceptedReply(std::string(AudienceB), "Recovered device-b", state->clocks, 10U);
    }
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 3 && !controller.signedSubscriptionBusy(); },
        "valid reply after audience rejection did not complete");
    expect(!wrongPublished && signedTitle(controller) == "Recovered device-b" && signedTitle(controller) != retained,
        "wrong audience response poisoned subsequent valid refresh");
}

void sameDeviceManifestReplacementPreservesSubscriptionScope()
{
    const auto state = std::make_shared<RuntimeObservation>();
    prepareProfileRace(state);
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    controller.start();
    settle(controller, state, true);
    const auto generation = controller.subscriptionGeneration();
    const auto beforeTitle = signedTitle(controller);
    const int cacheCalls = state->cacheCalls.load();
    {
        const std::lock_guard lock(state->mutex);
        state->profileResult = profileReply(std::string(AudienceA), 43U);
    }
    controller.refreshCatalogAfterNetworkEvent();
    waitUntil([&] { return !controller.catalogBusy() && controller.connectionProfile()->manifestVersion == 43U; },
        "same-device manifest refresh did not apply");
    expect(controller.subscriptionGeneration() == generation && controller.subscriptionAudience() == AudienceA &&
        controller.subscriptionSnapshot().authenticated && signedTitle(controller) == beforeTitle &&
        state->cacheCalls.load() == cacheCalls && state->legacyCalls.load() == 0,
        "same-device manifest update discarded plan scope or invoked duplicate legacy/cache refresh");
}

void revokedAndUnenrolledScopesClearAndRejectLateSubscription()
{
    {
        const auto state = std::make_shared<RuntimeObservation>();
        prepareProfileRace(state);
        ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
        const ReleaseWorkerGates cleanup{{state}};
        const auto actions = std::make_shared<ActionObservation>();
        ClientSubscriptionController view(controller, options(state->clocks, actions));
        controller.start();
        settle(controller, state, true);
        allowNextFetch(state);
        const int profiles = state->profileCalls.load();
        {
            const std::lock_guard lock(state->mutex);
            state->profileResult = {.state = EnrollmentState::Revoked,
                .error = devour::client::EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::Revoked};
        }
        state->profileGate.hold();
        state->fetchGate.hold();
        controller.refreshCatalogAfterNetworkEvent();
        waitUntil([&] { return state->profileGate.entered.load() > profiles; }, "revoked profile result did not enter worker");
        controller.refreshSignedSubscription();
        bool revived = false;
        QObject::connect(&controller, &ClientLifecycleController::subscriptionChanged, &controller, [&] {
            if (controller.state() == QStringLiteral("revoked") && controller.subscriptionSnapshot().signedValue) revived = true;
        });
        state->profileGate.release();
        waitUntil([&] { return controller.state() == QStringLiteral("revoked") && state->fetchGate.entered.load() == 2; },
            "revocation did not apply before old subscription callback");
        expect(!controller.subscriptionSnapshot().signedValue && !controller.signedSubscriptionBusy() &&
            !view.renewSubscription() && !controller.profileReady(), "revocation retained plan or renewal authority");
        state->fetchGate.release();
        waitUntil([&] { return state->fetchCompleted.load() == 2; }, "old revoked-scope subscription did not return");
        // A worker-side return counter does not acknowledge its queued UI
        // callback. A local protection read is a serial-worker barrier even
        // after revocation; terminal identities must not authorize catalog RPCs.
        const int catalogs = state->catalogCalls.load();
        bool barrierCompleted = false;
        const auto barrier = QObject::connect(&controller, &ClientLifecycleController::protectionStatusReceived,
            &controller, [&](const auto&, quint64 context, quint64 sequence) {
                if (context == 17U && sequence == 1U) barrierCompleted = true;
            });
        controller.requestProtectionStatus(17U, 1U);
        waitUntil([&] { return barrierCompleted; },
            "late revoked subscription UI callback did not pass the local worker barrier");
        QObject::disconnect(barrier);
        expect(state->catalogCalls.load() == catalogs, "revoked identity requested a catalog during local drain");
        controller.refreshSignedSubscription();
        expect(!revived && !controller.subscriptionSnapshot().signedValue && !controller.signedSubscriptionBusy() &&
            !view.renewAvailable() && actions->opens == 0 && state->fetchCalls.load() == 2,
            "late result resurrected revoked subscription authority or scheduled new terminal work");
    }
    {
        const auto state = std::make_shared<RuntimeObservation>();
        ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
        const ReleaseWorkerGates cleanup{{state}};
        controller.start();
        settle(controller, state);
        const auto generation = controller.subscriptionGeneration();
        controller.deactivate();
        waitUntil([&] { return controller.state() == QStringLiteral("unenrolled") && !controller.busy(); },
            "fake deactivate did not reach unenrolled");
        expect(state->deactivateCalls.load() == 1 && controller.subscriptionGeneration() > generation &&
            !controller.subscriptionSnapshot().signedValue && !controller.subscriptionSnapshot().legacyValue &&
            !controller.subscriptionSnapshot().freshnessDeadline && !controller.signedSubscriptionBusy(),
            "unenrollment retained signed card, busy or immutable authority");
        const int fetches = state->fetchCalls.load();
        controller.refreshSignedSubscription();
        expect(state->fetchCalls.load() == fetches && !controller.signedSubscriptionBusy(),
            "unenrolled scope accepted new subscription work");
    }
}

struct VpnObservation {
    int bindings{0};
    int connections{0};
    int disconnects{0};
    int guardEnables{0};
    int guardReleases{0};
};
class FakeVpnAgent final : public devour::failover::IVpnAgent {
public:
    explicit FakeVpnAgent(std::shared_ptr<VpnObservation> observation) : observation_(std::move(observation)) { }
    void enableKillSwitch() override { ++observation_->guardEnables; protected_ = true; }
    void disableKillSwitch() override { ++observation_->guardReleases; protected_ = false; }
    [[nodiscard]] bool isKillSwitchEnabled() const override { return protected_; }
    [[nodiscard]] devour::failover::AgentConnectResult connect(const devour::failover::Candidate&) override
    { ++observation_->connections; return devour::failover::AgentConnectResult::success(); }
    void disconnect() override { ++observation_->disconnects; }
    [[nodiscard]] devour::failover::HealthSnapshot health() override { return devour::failover::HealthSnapshot::online(); }
private:
    std::shared_ptr<VpnObservation> observation_;
    bool protected_{false};
};
class FakeLease final : public devour::failover::IFailoverControllerLease {
public:
    [[nodiscard]] devour::failover::FailoverControllerLeaseStatus tryAcquire() noexcept override
    { return devour::failover::FailoverControllerLeaseStatus::Acquired; }
    [[nodiscard]] devour::failover::FailoverControllerLeaseStatus status() const noexcept override
    { return devour::failover::FailoverControllerLeaseStatus::Acquired; }
};
class FakeScope final : public devour::failover::INetworkScopeProvider {
public:
    [[nodiscard]] devour::failover::NetworkScopeResult currentScope() override
    { return {.status = devour::failover::NetworkScopeStatus::Available, .scopeId = std::string(64U, 'a')}; }
};
class FakeNetworkChanges final : public devour::failover::INetworkChangeMonitor {
public:
    [[nodiscard]] bool healthy() const noexcept override { return true; }
    [[nodiscard]] devour::failover::NetworkChangeEvents consumeEvents() noexcept override { return {}; }
};
class FakeStateStore final : public devour::failover::IFailoverStateStore {
public:
    [[nodiscard]] devour::failover::FailoverStateLoadResult load(const devour::failover::FailoverStateContext&) override
    { return {.status = devour::failover::FailoverStateLoadStatus::NotFound}; }
    [[nodiscard]] devour::failover::FailoverStateSaveResult save(const devour::failover::FailoverStateContext&,
        const std::uint64_t revision, const devour::failover::PersistedFailoverState&) override
    { return {.status = devour::failover::FailoverStateSaveStatus::Saved, .revision = revision + 1U}; }
};
class FakeSessionTime final : public devour::failover::IFailoverSessionTimeSource {
public:
    [[nodiscard]] std::optional<devour::failover::FailoverSessionTimePoint> sample() const noexcept override
    { return devour::failover::FailoverSessionTimePoint{.sessionAnchorId = std::string(64U, 'b'), .monotonicMilliseconds = 1000000U}; }
};

std::unique_ptr<ApplicationController> applicationWithFakeAgent(const std::shared_ptr<RuntimeObservation>& state,
    const std::shared_ptr<VpnObservation>& vpn)
{
    return std::make_unique<ApplicationController>(std::vector<devour::failover::Candidate>{},
        devour::failover::FailoverPolicy{}, factory(state),
        [vpn](const devour::agent::LocalAgentVpnProfileBinding&) -> std::unique_ptr<devour::failover::IVpnAgent> {
            ++vpn->bindings;
            return std::make_unique<FakeVpnAgent>(vpn);
        }, [] {
            auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
            runtime->controllerLease = std::make_unique<FakeLease>();
            runtime->networkScopeProvider = std::make_unique<FakeScope>();
            runtime->networkChangeMonitor = std::make_unique<FakeNetworkChanges>();
            runtime->stateStore = std::make_unique<FakeStateStore>();
            runtime->sessionTimeSource = std::make_unique<FakeSessionTime>();
            return runtime;
        }, catalogSchedule(), zeroJitter());
}

void oldFakeDefaultsRemainDisabledAndLegacyInformational()
{
    const auto state = std::make_shared<RuntimeObservation>();
    state->signedEnabled = false;
    state->catalogEnabled = true;
    const auto vpn = std::make_shared<VpnObservation>();
    auto application = applicationWithFakeAgent(state, vpn);
    const ReleaseWorkerGates cleanup{{state}};
    auto* const lifecycle = application->findChild<ClientLifecycleController*>();
    expect(lifecycle, "fake application lifecycle missing");
    application->startClientLifecycle();
    waitUntil([&] { return !lifecycle->busy() && !lifecycle->catalogBusy() && lifecycle->subscription().has_value(); },
        "default legacy fake subscription did not finish catalog path");
    expect(!lifecycle->subscriptionRefreshEnabled() && !lifecycle->signedSubscriptionBusy() &&
        !lifecycle->subscriptionSnapshot().authenticated && !lifecycle->subscriptionSnapshot().freshSigned &&
        !lifecycle->subscriptionSnapshot().signedValue && state->cacheCalls.load() == 0 && state->fetchCalls.load() == 0 &&
        state->legacyCalls.load() == 1, "default fake gained signed subscription authority or lost legacy path");
    const auto map = application->subscription();
    expect(map.value(QStringLiteral("available")).toBool() && map.value(QStringLiteral("title")).toString() ==
        QStringLiteral("Legacy fixture") && !map.value(QStringLiteral("signed")).toBool() &&
        !map.value(QStringLiteral("renewAvailable")).toBool() && vpn->connections == 0,
        "legacy compatibility map was erased or gained signed renewal authority");
}

void signedCatalogSkipsLegacyButStillRefreshesExits()
{
    const auto state = std::make_shared<RuntimeObservation>();
    state->catalogEnabled = true;
    state->legacyForbidden = true;
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    controller.start();
    settle(controller, state, true);
    const int exits = state->exitsCalls.load();
    const int catalogs = state->catalogCalls.load();
    controller.refreshCatalogAfterNetworkEvent();
    waitUntil([&] { return state->catalogCompleted.load() > catalogs && !controller.catalogBusy(); },
        "signed catalog path did not complete independent refresh");
    expect(state->legacyCalls.load() == 0 && state->exitsCalls.load() > exits &&
        controller.subscriptionSnapshot().authenticated && signedTitle(controller) == "Fresh account-a",
        "signed catalog still fetched legacy or accidentally skipped exits");
}

void applicationSubscriptionRefreshDoesNotRebindOrStartFakeVpn()
{
    const auto state = std::make_shared<RuntimeObservation>();
    const auto vpn = std::make_shared<VpnObservation>();
    const auto actions = std::make_shared<ActionObservation>();
    auto application = applicationWithFakeAgent(state, vpn);
    const ReleaseWorkerGates cleanup{{state}};
    application->configureClientSubscription(options(state->clocks, actions));
    auto* const lifecycle = application->findChild<ClientLifecycleController*>();
    auto* const view = qobject_cast<ClientSubscriptionController*>(application->subscriptionController());
    expect(lifecycle && view, "application did not compose attached subscription view");
    application->startClientLifecycle();
    settle(*lifecycle, state);
    expect(vpn->bindings == 1 && application->canStart() && view->renewAvailable(), "initial fake profile/subscription did not bind");
    const auto binding = lifecycle->connectionProfile();
    int generic = 0;
    int routeChanges = 0;
    int specific = 0;
    QObject::connect(application.get(), &ApplicationController::clientLifecycleChanged, application.get(), [&] { ++generic; });
    QObject::connect(application.get(), &ApplicationController::routeDataChanged, application.get(), [&] { ++routeChanges; });
    QObject::connect(lifecycle, &ClientLifecycleController::subscriptionChanged, application.get(), [&] { ++specific; });
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult.signedValue->version = 9U;
        state->fetchResult.signedValue->plan.titleUtf8 = "Updated fake plan";
        state->fetchResult.signedValue->plan.titlesUtf8["ru"] = "Updated fake plan";
    }
    view->setLocale(QStringLiteral("ru"));
    state->fetchGate.hold();
    view->refresh();
    waitUntil([&] { return state->fetchGate.entered.load() == 2; }, "application subscription refresh did not reach worker");
    expect(view->busy() && !application->clientLifecycleBusy() && vpn->bindings == 1,
        "subscription loading triggered generic profile lifecycle busy");
    state->fetchGate.release();
    waitUntil([&] { return !view->busy() && signedTitle(*lifecycle) == "Updated fake plan"; },
        "application subscription did not publish refreshed title");
    expect(specific >= 2 && generic == 0 && routeChanges == 0 && lifecycle->connectionProfile() == binding &&
        vpn->bindings == 1 && vpn->connections == 0 && vpn->disconnects == 0 && vpn->guardEnables == 0 &&
        vpn->guardReleases == 0 && !application->online() && actions->notifications == 0,
        "subscription-only refresh changed profile, core bindings, VPN, guard or Online");
}

void currentActionHonorsImmutableDeadlineAndCacheFailure()
{
    const auto state = std::make_shared<RuntimeObservation>();
    state->cacheResult.actionableDeadline = state->clocks->steady + 10s;
    state->fetchResult.actionableDeadline = state->cacheResult.actionableDeadline;
    const auto actions = std::make_shared<ActionObservation>();
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    ClientSubscriptionController view(controller, options(state->clocks, actions));
    controller.start();
    settle(controller, state);
    expect(view.renewSubscription() && actions->opens == 1, "fresh fake signed renewal did not open injected safe action");
    const auto capturedDeadline = controller.subscriptionSnapshot().actionableDeadline;
    state->clocks->steady += 11s;
    expect(!view.renewAvailable() && !view.renewSubscription() && actions->opens == 1,
        "optimistic signed flag revived expired monotonic action authority while wall data remained fresh");
    state->clocks->wall -= 1h; // wall rollback cannot revive the captured action lease
    expect(!view.renewAvailable() && !view.renewSubscription() && actions->opens == 1,
        "wall rollback revived expired captured monotonic action authority");
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 2 && !controller.signedSubscriptionBusy(); },
        "immutable same-snapshot renewal refresh did not complete");
    expect(controller.subscriptionSnapshot().actionableDeadline == capturedDeadline && !view.renewSubscription() && actions->opens == 1,
        "repeated snapshot delivery reanchored renewal authority");
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult.freshSigned = false;
        state->fetchResult.cacheError = devour::profile::ManifestCacheError::WriteFailure;
    }
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 3 && !controller.signedSubscriptionBusy(); },
        "writefailed subscription snapshot did not complete");
    expect(controller.subscriptionSnapshot().authenticated && !view.renewSubscription() && actions->opens == 1 &&
        view.error() == QStringLiteral("cache_failure"), "authenticated writefailed snapshot authorized renewal action");
}

void refreshCoalescesAndFailureRetriesRespectBackoff()
{
    {
        const auto state = std::make_shared<RuntimeObservation>();
        ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
        const ReleaseWorkerGates cleanup{{state}};
        controller.start();
        settle(controller, state);
        state->fetchGate.hold();
        int generic = 0;
        QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] { ++generic; });
        for (int request = 0; request < 5; ++request) controller.refreshSignedSubscription();
        waitUntil([&] { return state->fetchGate.entered.load() == 2; }, "coalesced subscription request did not enter gate");
        for (int request = 0; request < 5; ++request) controller.refreshSignedSubscription();
        state->fetchGate.release();
        waitUntil([&] { return state->fetchCompleted.load() == 2 && !controller.signedSubscriptionBusy(); },
            "coalesced subscription refresh did not settle");
        std::vector<std::chrono::steady_clock::time_point> attempts;
        {
            const std::lock_guard lock(state->mutex);
            attempts = state->fetchStarted;
        }
        expect(attempts.size() == 2 && attempts[1] - attempts[0] >= 1s && generic == 0 &&
            state->maximumActiveCalls.load() == 1, "manual subscription requests bypassed floor, duplicated or overlapped");
    }
    {
        const auto state = std::make_shared<RuntimeObservation>();
        state->throwEveryFetch = true;
        ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
        const ReleaseWorkerGates cleanup{{state}};
        controller.setSubscriptionRefreshSchedule({.regularInterval = 1s, .initialRetry = 1s, .maximumRetry = 2s, .minimumInterval = 1s});
        controller.start();
        waitUntil([&] { return state->fetchCompleted.load() == 1 && !controller.signedSubscriptionBusy() && !controller.busy(); },
            "initial failed subscription did not settle");
        int generic = 0;
        QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] { ++generic; });
        waitUntil([&] { return state->fetchCompleted.load() >= 3 && !controller.signedSubscriptionBusy(); },
            "subscription failure did not perform initial and doubled bounded retries", 5000);
        std::vector<std::chrono::steady_clock::time_point> attempts;
        {
            const std::lock_guard lock(state->mutex);
            attempts = state->fetchStarted;
        }
        expect(attempts.size() >= 3, "subscription retry count is below three");
        const auto firstGap = attempts[1] - attempts[0];
        const auto secondGap = attempts[2] - attempts[1];
        expect(firstGap >= 1s, "subscription initial retry was early: " +
            std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(firstGap).count()) + " us");
        expect(secondGap >= 2s, "subscription doubled retry was early: " +
            std::to_string(std::chrono::duration_cast<std::chrono::microseconds>(secondGap).count()) + " us");
        expect(generic == 0, "subscription retry published generic lifecycle changes: " + std::to_string(generic));
        expect(controller.profileReady(), "subscription retry withdrew profile readiness");
        expect(state->maximumActiveCalls.load() == 1, "subscription retries overlapped worker calls");
    }
}

void earlyTimerWakeupCannotBypassAutomaticBackoff()
{
    const auto state = std::make_shared<RuntimeObservation>();
    state->throwEveryFetch = true;
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    controller.setSubscriptionRefreshSchedule({.regularInterval = 1s, .initialRetry = 1s,
        .maximumRetry = 4s, .minimumInterval = 1s});
    controller.start();
    waitUntil([&] { return state->fetchCompleted.load() == 3 && !controller.signedSubscriptionBusy(); },
        "automatic retry did not reach doubled backoff", 5000);
    std::chrono::steady_clock::time_point thirdAttempt;
    {
        const std::lock_guard lock(state->mutex);
        expect(state->fetchStarted.size() == 3, "unexpected attempt before early timer wakeup");
        thirdAttempt = state->fetchStarted.back();
    }
    waitUntil([&] { return std::chrono::steady_clock::now() - thirdAttempt >= 1100ms; },
        "minimum request floor did not elapse", 2000);
    expect(std::chrono::steady_clock::now() - thirdAttempt < 3s,
        "test scheduling missed the early-backoff window");
    auto* timer = controller.findChild<QTimer*>(QStringLiteral("subscriptionRefreshTimer"));
    expect(timer && QMetaObject::invokeMethod(timer, "timeout", Qt::DirectConnection),
        "could not simulate an early automatic timer wakeup");
    waitUntil([&] { return state->fetchCompleted.load() == 4 && !controller.signedSubscriptionBusy(); },
        "automatic retry did not resume at its original deadline", 5000);
    const std::lock_guard lock(state->mutex);
    expect(state->fetchStarted.size() == 4 && state->fetchStarted[3] - thirdAttempt >= 4s,
        "early timer wakeup bypassed the selected four-second retry floor");
    expect(controller.profileReady() && state->maximumActiveCalls.load() == 1,
        "timer wakeup changed profile authority or overlapped worker calls");
}

ClientLifecycleSnapshot credentialOnlySnapshot(const std::string& audience)
{
    return {.state = EnrollmentState::EnrolledOffline,
        .credentialIdentityEvaluated = true, .enrolledDeviceId = audience};
}

void setBootstrapSnapshot(const std::shared_ptr<RuntimeObservation>& state, ClientLifecycleSnapshot snapshot)
{
    const std::lock_guard lock(state->mutex);
    state->initialProfile = std::move(snapshot);
}

void settleSubscriptionWithoutProfile(ClientLifecycleController& controller,
    const std::shared_ptr<RuntimeObservation>& state, const int expectedFetches = 1)
{
    waitUntil([&] { return !controller.busy() && !controller.signedSubscriptionBusy() &&
        state->fetchCompleted.load() >= expectedFetches && controller.subscriptionSnapshot().signedValue.has_value(); },
        "credential-only signed subscription did not settle");
}

void knownCredentialsAllowSubscriptionWhenProfileCannotRun()
{
    for (const int scenario : {0, 1, 2, 3}) {
        const auto state = std::make_shared<RuntimeObservation>();
        auto snapshot = credentialOnlySnapshot(std::string(AudienceA));
        if (scenario == 1) {
            snapshot.activationError = devour::client::ProfileActivationError::AgentRejected;
            snapshot.agentError = devour::agent::LocalAgentError::ProfileExpired;
        } else if (scenario == 2) {
            snapshot.activationError = devour::client::ProfileActivationError::AgentUnavailable;
            snapshot.agentError = devour::agent::LocalAgentError::Unavailable;
        } else if (scenario == 3) {
            snapshot.state = EnrollmentState::RecoveryRequired;
            snapshot.initializationFailure = true;
            snapshot.serviceUnavailable = true;
        }
        setBootstrapSnapshot(state, std::move(snapshot));
        const auto vpn = std::make_shared<VpnObservation>();
        const auto actions = std::make_shared<ActionObservation>();
        auto application = applicationWithFakeAgent(state, vpn);
        const ReleaseWorkerGates cleanup{{state}};
        application->configureClientSubscription(options(state->clocks, actions));
        auto* const lifecycle = application->findChild<ClientLifecycleController*>();
        auto* const view = qobject_cast<ClientSubscriptionController*>(application->subscriptionController());
        expect(lifecycle && view, "credential-only fake application did not compose subscription bridge");
        application->startClientLifecycle();
        settleSubscriptionWithoutProfile(*lifecycle, state);
        expect(lifecycle->subscriptionAudience() == AudienceA && !lifecycle->profileReady() &&
            !lifecycle->connectionProfile() && !application->canStart() && !application->online() &&
            lifecycle->subscriptionSnapshot().freshSigned && view->subscription().value(QStringLiteral("signed")).toBool() &&
            view->renewSubscription() && actions->opens == 1 && state->cacheCalls.load() == 1 &&
            state->fetchCalls.load() == 1 && state->legacyCalls.load() == 0 && vpn->bindings == 0 &&
            vpn->connections == 0 && vpn->disconnects == 0 && vpn->guardEnables == 0 && vpn->guardReleases == 0,
            "known credential identity depended on profile activation or authorized VPN mutations");
        if (scenario == 3) expect(lifecycle->error() == QStringLiteral("service_unavailable"),
            "subscription success erased the service-unavailable lifecycle failure");
    }
}

void evaluatedCredentialLossCorruptionAndRevocationWithdrawAuthority()
{
    for (const int scenario : {0, 1, 2, 3, 4, 5, 6}) {
        const auto state = std::make_shared<RuntimeObservation>();
        state->retryComposition = true;
        setBootstrapSnapshot(state, credentialOnlySnapshot(std::string(AudienceA)));
        const auto actions = std::make_shared<ActionObservation>();
        ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
        const ReleaseWorkerGates cleanup{{state}};
        ClientSubscriptionController view(controller, options(state->clocks, actions));
        controller.start();
        settleSubscriptionWithoutProfile(controller, state);
        expect(view.renewSubscription() && actions->opens == 1, "credential authority was not established before loss");
        const auto generation = controller.subscriptionGeneration();
        auto lost = credentialOnlySnapshot(std::string(AudienceA));
        if (scenario == 0) lost.enrolledDeviceId.clear();
        else if (scenario == 1) lost.enrolledDeviceId = "noncanonical-device";
        else if (scenario == 2 || scenario == 3) {
            lost.state = EnrollmentState::RecoveryRequired;
            lost.error = devour::client::EnrollmentLifecycleError::CredentialStoreFailure;
            lost.credentialStoreError = scenario == 2 ? devour::client::DeviceCredentialStoreError::InvalidRecord
                : devour::client::DeviceCredentialStoreError::UnprotectFailure;
        } else if (scenario == 4) lost.state = EnrollmentState::Revoked;
        else if (scenario == 5) {
            lost.error = devour::client::EnrollmentLifecycleError::ApiFailure;
            lost.apiError = devour::client::ClientApiError::Revoked;
        } else lost.state = EnrollmentState::Unenrolled;
        setBootstrapSnapshot(state, std::move(lost));
        controller.start();
        waitUntil([&] { return state->bootstrapCalls.load() == 2 && !controller.busy(); },
            "evaluated credential-loss snapshot did not apply");
        expect(controller.subscriptionAudience().empty() && controller.subscriptionGeneration() > generation &&
            !controller.subscriptionSnapshot().signedValue && !controller.subscriptionSnapshot().legacyValue &&
            !controller.subscriptionSnapshot().freshnessDeadline && !controller.subscriptionSnapshot().actionableDeadline &&
            !controller.signedSubscriptionBusy() && !view.renewSubscription() && actions->opens == 1,
            "explicit credential loss/corruption/revocation fell back to stale subscription authority");
        const int fetches = state->fetchCalls.load();
        controller.refreshSignedSubscription();
        expect(state->fetchCalls.load() == fetches && !controller.signedSubscriptionBusy(),
            "evaluated absent identity scheduled subscription work");
        setBootstrapSnapshot(state, credentialOnlySnapshot(std::string(AudienceA)));
        controller.start();
        settleSubscriptionWithoutProfile(controller, state, 2);
        expect(state->runtimeConstructions.load() == 3 && controller.subscriptionAudience() == AudienceA &&
            view.renewSubscription() && actions->opens == 2,
            "restored protected credential identity did not independently recover signed subscription");
    }
}

void injectedApplicationNotificationOwnsDeliveryWithoutTrayForwarding()
{
    const auto state = std::make_shared<RuntimeObservation>();
    setBootstrapSnapshot(state, credentialOnlySnapshot(std::string(AudienceA)));
    state->fetchResult.signedValue->paidExpiresAt = state->clocks->wall + 48h;
    state->fetchResult.signedValue->graceUntil = state->clocks->wall + 72h;
    state->cacheResult = state->fetchResult;
    const auto vpn = std::make_shared<VpnObservation>();
    const auto actions = std::make_shared<ActionObservation>();
    actions->notificationsAvailable = true;
    auto application = applicationWithFakeAgent(state, vpn);
    const ReleaseWorkerGates cleanup{{state}};
    int forwarded = 0;
    QObject::connect(application.get(), &ApplicationController::subscriptionReminderMessage, application.get(),
        [&](const QString&, const QString&) { ++forwarded; });
    application->configureClientSubscription(options(state->clocks, actions));
    auto* const lifecycle = application->findChild<ClientLifecycleController*>();
    auto* const view = qobject_cast<ClientSubscriptionController*>(application->subscriptionController());
    expect(lifecycle && view, "injected notification fake application bridge missing");
    application->startClientLifecycle();
    settleSubscriptionWithoutProfile(*lifecycle, state);
    view->reevaluateNotifications();
    view->reevaluateNotifications();
    expect(actions->notifications == 1 && forwarded == 0 && actions->ledger->keys.size() == 1U &&
        actions->ledger->keys.front().stage == devour::client::SubscriptionReminderStage::T3 &&
        actions->ledger->keys.front().accountScope.empty() && actions->ledger->keys.front().audience == AudienceA &&
        view->notificationError() == QStringLiteral("none") && vpn->bindings == 0 && vpn->connections == 0 &&
        vpn->guardEnables == 0 && vpn->guardReleases == 0,
        "injected submitted sink duplicated delivery through Application native tray forwarding");
}

void recompositionCannotExtendSameVersionLeaseButNewVersionCanRecover()
{
    const auto state = std::make_shared<RuntimeObservation>();
    state->retryComposition = true;
    setBootstrapSnapshot(state, credentialOnlySnapshot(std::string(AudienceA)));
    state->cacheResult.freshnessDeadline = state->clocks->steady + 10s;
    state->cacheResult.actionableDeadline = state->cacheResult.freshnessDeadline;
    state->fetchResult.freshnessDeadline = state->cacheResult.freshnessDeadline;
    state->fetchResult.actionableDeadline = state->cacheResult.actionableDeadline;
    const auto actions = std::make_shared<ActionObservation>();
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    ClientSubscriptionController view(controller, options(state->clocks, actions));
    controller.start();
    settleSubscriptionWithoutProfile(controller, state);
    expect(view.renewSubscription() && actions->opens == 1, "short captured action lease was not established");
    const auto metadataDeadline = controller.subscriptionSnapshot().freshnessDeadline;
    const auto actionDeadline = controller.subscriptionSnapshot().actionableDeadline;
    state->clocks->steady += 11s;
    state->clocks->wall -= 500ms; // still after issuedAt: wall projection remains fresh
    expect(controller.subscriptionSnapshot().signedValue->dataFreshAt(state->clocks->wall) && !view.renewAvailable(),
        "recomposition fixture did not isolate consumed monotonic authority from fresh wall projection");
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult.freshnessDeadline = state->clocks->steady + 1h;
        state->fetchResult.actionableDeadline = state->clocks->steady + 1h;
    }
    controller.start();
    waitUntil([&] { return state->runtimeConstructions.load() == 2 && state->bootstrapCalls.load() == 2 && !controller.busy(); },
        "public bootstrap did not actually recompose the fake runtime");
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 2 && !controller.signedSubscriptionBusy(); },
        "same-version recomposed subscription fetch did not complete");
    expect(controller.subscriptionSnapshot().freshnessDeadline == metadataDeadline &&
        controller.subscriptionSnapshot().actionableDeadline == actionDeadline && !view.renewSubscription() && actions->opens == 1,
        "runtime recreation or wall rollback extended immutable same-version process leases");
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult = acceptedReply(std::string(AudienceA), "New temporal authority", state->clocks, 9U);
        state->fetchResult.durableModifiedResponse = true;
    }
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 3 && !controller.signedSubscriptionBusy(); },
        "new authenticated subscription version did not complete");
    expect(controller.subscriptionSnapshot().signedValue->version == 9U &&
        controller.subscriptionSnapshot().actionableDeadline > actionDeadline && view.renewSubscription() && actions->opens == 2,
        "strictly newer authenticated version could not establish fresh temporal authority");
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult = acceptedReply(std::string(AudienceA), "Lower version replay", state->clocks, 8U);
    }
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 4 && !controller.signedSubscriptionBusy(); },
        "lower version replay did not complete");
    expect(controller.subscriptionSnapshot().trustError == devour::client::SignedPolicyError::Rollback &&
        !view.renewSubscription() && actions->opens == 2,
        "process-wide latest-version authority permitted rollback after recomposition");
}

void retainedLeasesUseExactAccountScopeAndSurviveRoundTrip()
{
    QTemporaryDir directory(QDir::tempPath() + QStringLiteral("/devour-subscription-lease-scopes-XXXXXX"));
    expect(directory.isValid(), "temporary lease-scope accounts unavailable");
    const auto accounts = std::make_shared<ClientAccounts>(localPath(directory.path()));
    const std::string secondId = accounts->create();
    expect(!secondId.empty(), "lease-scope second account unavailable");
    const auto stateA = std::make_shared<RuntimeObservation>();
    const auto stateB = std::make_shared<RuntimeObservation>("account-b", std::string(AudienceA));
    stateB->clocks = stateA->clocks;
    stateA->cacheResult = acceptedReply(std::string(AudienceA), "Account A short lease", stateA->clocks, 8U);
    stateA->fetchResult = stateA->cacheResult;
    stateA->cacheResult.freshnessDeadline = stateA->clocks->steady + 10s;
    stateA->cacheResult.actionableDeadline = stateA->cacheResult.freshnessDeadline;
    stateA->fetchResult = stateA->cacheResult;
    stateB->cacheResult = acceptedReply(std::string(AudienceA), "Account B independent lease", stateB->clocks, 8U);
    stateB->fetchResult = stateB->cacheResult;
    const auto actions = std::make_shared<ActionObservation>();
    ClientLifecycleController controller([accounts, secondId, stateA, stateB]() -> std::unique_ptr<IClientLifecycleRuntime> {
        return std::make_unique<SignedRuntime>(accounts->activeId() == secondId ? stateB : stateA);
    }, catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{stateA, stateB}};
    ClientSubscriptionController view(controller, options(stateA->clocks, actions));
    controller.setAccounts(accounts);
    controller.start();
    settle(controller, stateA);
    expect(view.renewSubscription() && actions->opens == 1, "account A short lease was not actionable");
    const auto deadlineA = controller.subscriptionSnapshot().actionableDeadline;
    stateA->clocks->steady += 11s;
    expect(!view.renewAvailable(), "account A lease was not consumed before switching");
    controller.switchAccount(QString::fromStdString(secondId));
    settle(controller, stateB);
    expect(controller.subscriptionAccountScope() == secondId && controller.subscriptionAudience() == AudienceA &&
        view.renewSubscription() && actions->opens == 2,
        "account A consumed lease contaminated independent account B with the same device/version");
    {
        const std::lock_guard lock(stateA->mutex);
        stateA->cacheResult.freshnessDeadline = stateA->clocks->steady + 1h;
        stateA->cacheResult.actionableDeadline = stateA->clocks->steady + 1h;
        stateA->fetchResult = stateA->cacheResult;
    }
    controller.switchAccount(QString{});
    waitUntil([&] { return stateA->cacheCalls.load() == 2 && stateA->fetchCompleted.load() == 2 &&
        !controller.busy() && !controller.signedSubscriptionBusy(); }, "account A round-trip subscription did not settle");
    expect(controller.subscriptionAccountScope().empty() && controller.subscriptionSnapshot().actionableDeadline == deadlineA &&
        !view.renewSubscription() && actions->opens == 2 && stateA->runtimeConstructions.load() == 2,
        "account reset/factory recreation erased account A consumed immutable lease");
}

void emptyScoped404SurvivesRecompositionAndOnlyDurable200Clears()
{
    const auto state = std::make_shared<RuntimeObservation>();
    state->retryComposition = true;
    setBootstrapSnapshot(state, credentialOnlySnapshot(std::string(AudienceA)));
    state->cacheResult = state->fetchResult;
    const auto actions = std::make_shared<ActionObservation>();
    ClientLifecycleController controller(factory(state), catalogSchedule(), zeroJitter());
    const ReleaseWorkerGates cleanup{{state}};
    ClientSubscriptionController view(controller, options(state->clocks, actions));
    controller.start();
    settleSubscriptionWithoutProfile(controller, state);
    expect(view.renewSubscription() && actions->opens == 1, "signed authority before scoped404 was not established");
    const auto restoredCache = state->fetchResult;
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult = {.audience = std::string(AudienceA), .capabilityUnavailable = true,
            .signedFloorPresence = devour::profile::VersionRecordPresence::Present};
    }
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 2 && !controller.signedSubscriptionBusy(); },
        "empty-document scoped404 did not complete");
    expect(controller.subscriptionSnapshot().capabilityUnavailable && !controller.subscriptionSnapshot().signedValue &&
        !view.renewSubscription() && actions->opens == 1, "scoped404 without a document retained renewal authority");
    setBootstrapSnapshot(state, credentialOnlySnapshot(std::string{}));
    controller.start();
    waitUntil([&] { return state->bootstrapCalls.load() == 2 && !controller.busy(); },
        "identity-loss recomposition after scoped404 did not apply");
    expect(controller.subscriptionAudience().empty() && !controller.subscriptionSnapshot().signedValue,
        "identity loss after scoped404 did not clear the visible resource");
    {
        const std::lock_guard lock(state->mutex);
        state->initialProfile = credentialOnlySnapshot(std::string(AudienceA));
        state->cacheResult = restoredCache;
        state->fetchResult = restoredCache;
    }
    state->fetchGate.hold();
    controller.start();
    waitUntil([&] { return state->cacheCalls.load() == 2 && state->fetchGate.entered.load() == 3; },
        "restored cache after scoped404 did not request unconditional revalidation");
    expect(state->runtimeConstructions.load() == 3 && state->revalidationCalls.load() == 1 &&
        controller.subscriptionSnapshot().signedValue && controller.subscriptionSnapshot().capabilityUnavailable &&
        !controller.subscriptionSnapshot().freshSigned && !view.renewAvailable(),
        "runtime recreation/cache restore erased an empty-document process404 tombstone");
    state->fetchGate.release();
    waitUntil([&] { return state->fetchCompleted.load() == 3 && !controller.signedSubscriptionBusy(); },
        "non-durable restored same-version subscription response did not complete");
    expect(controller.subscriptionSnapshot().capabilityUnavailable && !view.renewSubscription() && actions->opens == 1,
        "restored cache or non-durable response cleared process404 withdrawal");
    {
        const std::lock_guard lock(state->mutex);
        state->fetchResult.durableModifiedResponse = true;
    }
    controller.refreshSignedSubscription();
    waitUntil([&] { return state->fetchCompleted.load() == 4 && !controller.signedSubscriptionBusy(); },
        "durable authenticated revalidation did not complete");
    expect(state->revalidationCalls.load() == 2 && !controller.subscriptionSnapshot().capabilityUnavailable &&
        controller.subscriptionSnapshot().freshSigned && view.renewSubscription() && actions->opens == 2,
        "explicit durable Modified200 with intact protected floor did not clear scoped404 withdrawal");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    QTemporaryDir settingsDirectory(QDir::tempPath() + QStringLiteral("/devour-subscription-settings-XXXXXX"));
    if (!settingsDirectory.isValid()) {
        std::cerr << "temporary offline subscription settings unavailable\n";
        return 1;
    }
    // Legacy exits code still calls QSettings(). Explicit INI user/system
    // roots isolate even those reads from owner registry/default AppData.
    QCoreApplication::setOrganizationName(QStringLiteral("DevourOfflineTests"));
    QCoreApplication::setApplicationName(QStringLiteral("ClientSubscriptionBridge"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDirectory.path() + QStringLiteral("/user"));
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settingsDirectory.path() + QStringLiteral("/system"));
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"cache then signed fetch serialize without lifecycle publication", cacheThenFetchSerializesWithoutGenericLifecyclePublication},
        {"signed subscription loads without catalog capability", subscriptionLoadsWithCatalogCapabilityDisabled},
        {"catalog and guard failures do not block signed subscription", catalogAndGuardFailuresDoNotBlockSignedSubscription},
        {"signed worker failure clears busy and recovers", signedFetchFailureClearsBusyAndRecoversWithoutProfileChurn},
        {"late account result cannot restore actions or successor busy", lateAccountResultCannotRestoreCardActionsOrSuccessorBusy},
        {"same-account late device response cannot clear successor busy", sameAccountLateDeviceResponseCannotClearNewScopeBusy},
        {"wrong audience discarded without repair and valid retry works", wrongAudienceReplyIsDiscardedWithoutRepairAndValidRetryWorks},
        {"same-device manifest refresh preserves plan scope", sameDeviceManifestReplacementPreservesSubscriptionScope},
        {"revoked and unenrolled scopes clear and reject late plan", revokedAndUnenrolledScopesClearAndRejectLateSubscription},
        {"old fake defaults stay disabled and legacy informational", oldFakeDefaultsRemainDisabledAndLegacyInformational},
        {"signed catalog skips legacy but refreshes exits", signedCatalogSkipsLegacyButStillRefreshesExits},
        {"application subscription refresh does not rebind or start fake VPN", applicationSubscriptionRefreshDoesNotRebindOrStartFakeVpn},
        {"renewal honors immutable action lease and cache failure", currentActionHonorsImmutableDeadlineAndCacheFailure},
        {"refresh coalesces and retries respect bounded backoff", refreshCoalescesAndFailureRetriesRespectBackoff},
        {"early timer wakeup cannot bypass automatic backoff", earlyTimerWakeupCannotBypassAutomaticBackoff},
        {"known credentials allow signed plan without runnable profile", knownCredentialsAllowSubscriptionWhenProfileCannotRun},
        {"evaluated credential loss corruption and revocation withdraw authority", evaluatedCredentialLossCorruptionAndRevocationWithdrawAuthority},
        {"injected Application notification owns delivery without tray forwarding", injectedApplicationNotificationOwnsDeliveryWithoutTrayForwarding},
        {"recomposition cannot extend same-version lease but newer version recovers", recompositionCannotExtendSameVersionLeaseButNewVersionCanRecover},
        {"retained leases use exact account scope and survive round-trip", retainedLeasesUseExactAccountScopeAndSurviveRoundTrip},
        {"empty scoped404 survives recomposition until durable200 revalidation", emptyScoped404SurvivesRecompositionAndOnlyDurable200Clears},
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
