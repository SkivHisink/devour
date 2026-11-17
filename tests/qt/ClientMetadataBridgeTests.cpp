#include "app/ApplicationController.h"
#include "app/ClientAccounts.h"
#include "app/ClientLifecycleController.h"
#include "app/ClientMetadataController.h"

#include <QCoreApplication>
#include <QDir>
#include <QEventLoop>
#include <QSettings>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QUrl>

#include <algorithm>
#include <array>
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
using devour::app::ClientAccounts;
using devour::app::ClientLifecycleController;
using devour::app::ClientLifecycleSnapshot;
using devour::app::ClientMetadataController;
using devour::app::ClientMetadataControllerOptions;
using devour::app::ClientMetadataSnapshot;
using devour::app::ClientPolicySnapshot;
using devour::app::IClientLifecycleRuntime;
using namespace std::chrono_literals;

constexpr std::string_view AudienceA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view AudienceB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view SupportOrigin = "https://support.example.com";

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

void waitUntil(const std::function<bool()>& predicate, const std::string& message,
    const int timeoutMilliseconds = 2500)
{
    if (predicate()) return;
    QEventLoop loop;
    QTimer poll;
    QTimer deadline;
    deadline.setSingleShot(true);
    poll.setInterval(1);
    QObject::connect(&deadline, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
        if (predicate()) loop.quit();
    });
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

// Gates are released by each fixture before the lifecycle destructor joins its
// worker, including assertion failure. Their own timeout is an additional
// bound; no test uses an unbounded worker-side wait or a timing-only race.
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
            throw std::runtime_error("offline test gate deadline");
        }
    }

    std::atomic<int> entered{0};

private:
    std::mutex mutex_;
    std::condition_variable condition_;
    bool held_{false};
};

struct RuntimeObservation {
    explicit RuntimeObservation(std::string labelValue = "account-a",
        std::string audienceValue = std::string(AudienceA))
        : label(std::move(labelValue)), audience(std::move(audienceValue)), ui(QThread::currentThread())
    {
    }

    void releaseAll() noexcept
    {
        bootstrapGate.release();
        cacheGate.release();
        refreshGate.release();
        policyGate.release();
    }

    std::string label;
    std::string audience;
    QThread* ui;
    bool policyEnabled{false};
    std::mutex mutex;
    ClientPolicySnapshot policy;
    std::string forcedResponseLocale;
    std::vector<std::chrono::steady_clock::time_point> refreshStarted;
    std::atomic<int> bootstrapCalls{0};
    std::atomic<int> cacheCalls{0};
    std::atomic<int> refreshCalls{0};
    std::atomic<int> cacheCompleted{0};
    std::atomic<int> refreshCompleted{0};
    std::atomic<int> policyCalls{0};
    std::atomic<int> profileRefreshCalls{0};
    std::atomic<int> activeCalls{0};
    std::atomic<int> maximumActiveCalls{0};
    std::atomic<bool> allCallsOutsideUi{true};
    std::atomic<bool> throwNextRefresh{false};
    std::atomic<bool> throwEveryRefresh{false};
    CallGate bootstrapGate;
    CallGate cacheGate;
    CallGate refreshGate;
    CallGate policyGate;
};

class ActiveCall final {
public:
    explicit ActiveCall(RuntimeObservation& observation) : observation_(observation)
    {
        if (QThread::currentThread() == observation_.ui) observation_.allCallsOutsideUi = false;
        const int active = observation_.activeCalls.fetch_add(1) + 1;
        int maximum = observation_.maximumActiveCalls.load();
        while (maximum < active && !observation_.maximumActiveCalls.compare_exchange_weak(maximum, active)) { }
    }

    ~ActiveCall() { observation_.activeCalls.fetch_sub(1); }

private:
    RuntimeObservation& observation_;
};

ClientLifecycleSnapshot readyProfile(const RuntimeObservation& observation)
{
    return {
        .state = devour::client::EnrollmentState::EnrolledOffline,
        .connectionProfile = devour::agent::LocalAgentVpnProfileBinding{
            .profileId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
            .deviceId = observation.audience,
            .manifestVersion = 42U,
        },
        .connectionCandidates = {{
            .id = "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
            .entryCode = "entry_fixture",
            .protocol = "wg_adaptive",
            .priority = 100,
        }},
        .connectionPolicy = devour::failover::FailoverPolicy{},
        .profileRefreshAfter = std::chrono::system_clock::now() + 1h,
        .profileReady = true,
    };
}

ClientPolicySnapshot freshPolicy(std::vector<std::string> origins = {})
{
    ClientPolicySnapshot snapshot;
    snapshot.available = true;
    snapshot.fresh = true;
    snapshot.minimumVersion = "0.3.47";
    snapshot.recommendedVersion = "0.3.47";
    snapshot.trustedNoticeActionOrigins = std::move(origins);
    snapshot.expiresAt = std::chrono::system_clock::now() + 1h;
    snapshot.freshnessDeadline = std::chrono::steady_clock::now() + 1h;
    return snapshot;
}

ClientMetadataSnapshot metadataReply(const RuntimeObservation& observation,
    const std::string& locale, const bool cached, const int ordinal)
{
    const auto wall = std::chrono::system_clock::now();
    const auto steady = std::chrono::steady_clock::now();
    devour::client::ClientNotice notice;
    notice.id = observation.label + "-" + locale + (cached ? "-cache-" : "-fresh-") + std::to_string(ordinal);
    notice.revision = 1U;
    notice.startsAt = wall - 1min;
    notice.endsAt = wall + 1h;
    notice.textUtf8 = "Offline fixture " + observation.label + " " + locale;
    notice.action = devour::client::NoticeAction{
        .url = std::string(SupportOrigin) + "/fixture-notice",
        .origin = std::string(SupportOrigin),
    };
    devour::client::NoticeSnapshot notices;
    notices.version = static_cast<std::uint64_t>(ordinal);
    notices.sourceRevision = 1U;
    notices.sourcePublicationVersion = 1U;
    notices.audience = observation.audience;
    notices.locale = locale;
    notices.issuedAt = wall - 1s;
    notices.expiresAt = wall + 1h;
    notices.notices.push_back(notice);
    devour::client::StatusSnapshot status;
    status.version = static_cast<std::uint64_t>(ordinal);
    status.issuedAt = wall - 1s;
    status.expiresAt = wall + 1h;
    status.asOf = wall - 1s;
    constexpr std::array protocols{"wireguard", "amneziawg", "vless", "hysteria2", "openvpn"};
    for (std::size_t index = 0; index < status.services.size(); ++index) {
        status.services[index] = {
            .role = index < protocols.size() ? "entry" : "exit",
            .protocol = protocols[index % protocols.size()],
            .state = devour::client::ServiceState::Up,
        };
    }
    ClientMetadataSnapshot snapshot;
    snapshot.audience = observation.audience;
    snapshot.locale = locale;
    snapshot.notices.value = std::move(notices);
    snapshot.notices.available = true;
    snapshot.notices.fresh = true;
    snapshot.notices.freshnessDeadline = steady + 1h;
    snapshot.status.value = std::move(status);
    snapshot.status.available = true;
    snapshot.status.fresh = true;
    snapshot.status.freshnessDeadline = steady + 1h;
    snapshot.noticeEndDeadlines.push_back({
        .audience = observation.audience, .id = notice.id, .revision = notice.revision,
        .deadline = steady + 1h,
    });
    return snapshot;
}

class FakeMetadataRuntime final : public IClientLifecycleRuntime {
public:
    explicit FakeMetadataRuntime(std::shared_ptr<RuntimeObservation> observation)
        : observation_(std::move(observation))
    {
    }

    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        const ActiveCall call(*observation_);
        observation_->bootstrapCalls.fetch_add(1);
        observation_->bootstrapGate.checkpoint();
        return readyProfile(*observation_);
    }

    [[nodiscard]] bool metadataRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] bool policyRefreshEnabled() const noexcept override { return observation_->policyEnabled; }

    [[nodiscard]] ClientPolicySnapshot loadCachedPolicy() override
    {
        const ActiveCall call(*observation_);
        const std::lock_guard lock(observation_->mutex);
        return observation_->policy;
    }

    [[nodiscard]] ClientPolicySnapshot refreshPolicy() override
    {
        const ActiveCall call(*observation_);
        observation_->policyCalls.fetch_add(1);
        ClientPolicySnapshot snapshot;
        {
            const std::lock_guard lock(observation_->mutex);
            snapshot = observation_->policy;
        }
        observation_->policyGate.checkpoint();
        return snapshot;
    }

    [[nodiscard]] ClientMetadataSnapshot loadCachedMetadata(const std::string_view locale) override
    {
        return metadata(locale, true);
    }

    [[nodiscard]] ClientMetadataSnapshot refreshMetadata(const std::string_view locale) override
    {
        return metadata(locale, false);
    }

    [[nodiscard]] ClientLifecycleSnapshot refreshProfile() override
    {
        observation_->profileRefreshCalls.fetch_add(1);
        return readyProfile(*observation_);
    }

private:
    ClientMetadataSnapshot metadata(const std::string_view requestedLocale, const bool cached)
    {
        const ActiveCall call(*observation_);
        const int ordinal = (cached ? observation_->cacheCalls : observation_->refreshCalls).fetch_add(1) + 1;
        std::string locale(requestedLocale);
        {
            const std::lock_guard lock(observation_->mutex);
            if (!observation_->forcedResponseLocale.empty()) locale = observation_->forcedResponseLocale;
            if (!cached) observation_->refreshStarted.push_back(std::chrono::steady_clock::now());
        }
        // Snapshot the response before blocking, so a UI namespace change
        // cannot make an old in-flight request pretend to belong to its successor.
        auto snapshot = metadataReply(*observation_, locale, cached, ordinal);
        (cached ? observation_->cacheGate : observation_->refreshGate).checkpoint();
        if (!cached && (observation_->throwEveryRefresh.load() || observation_->throwNextRefresh.exchange(false))) {
            observation_->refreshCompleted.fetch_add(1);
            throw std::runtime_error("synthetic offline metadata failure");
        }
        (cached ? observation_->cacheCompleted : observation_->refreshCompleted).fetch_add(1);
        return snapshot;
    }

    std::shared_ptr<RuntimeObservation> observation_;
};

struct ReleaseWorkerGates final {
    std::vector<std::shared_ptr<RuntimeObservation>> observations;
    ~ReleaseWorkerGates()
    {
        for (const auto& observation : observations) observation->releaseAll();
    }
};

devour::app::ClientLifecycleRuntimeFactory runtimeFactory(const std::shared_ptr<RuntimeObservation>& observation)
{
    return [observation] { return std::make_unique<FakeMetadataRuntime>(observation); };
}

void settle(ClientLifecycleController& controller, const std::shared_ptr<RuntimeObservation>& observation)
{
    waitUntil([&] {
        return !controller.busy() && controller.profileReady() && controller.metadataEnabled() &&
            !controller.metadataBusy() && controller.metadataSnapshot().notices.value.has_value() &&
            observation->refreshCompleted.load() >= 1 &&
            (!observation->policyEnabled || (!controller.policyBusy() && observation->policyCalls.load() >= 1));
    }, "fake lifecycle metadata bootstrap did not settle");
}

std::string firstNoticeId(const ClientLifecycleController& controller)
{
    const auto& notices = controller.metadataSnapshot().notices.value;
    return notices && !notices->notices.empty() ? notices->notices.front().id : std::string{};
}

void cachedLoadAndRefreshAreSerializedWithoutLifecycleSignals()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    observation->cacheGate.hold();
    observation->refreshGate.hold();
    ClientLifecycleController controller(runtimeFactory(observation));
    const ReleaseWorkerGates cleanup{{observation}};
    int lifecycleSignals = 0;
    int metadataSignals = 0;
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] { ++lifecycleSignals; });
    QObject::connect(&controller, &ClientLifecycleController::metadataChanged, &controller, [&] { ++metadataSignals; });
    controller.start();
    waitUntil([&] { return observation->cacheGate.entered.load() == 1; }, "cached metadata did not run on worker");
    expect(!controller.busy() && controller.metadataBusy() && controller.profileReady(),
        "metadata cache load incorrectly held the profile lifecycle busy");
    const auto profile = controller.connectionProfile();
    const int baselineSignals = lifecycleSignals;
    controller.refreshMetadata();
    controller.refreshMetadata();
    expect(observation->refreshCalls.load() == 0, "refresh overtook its blocked cache load");
    observation->cacheGate.release();
    waitUntil([&] { return observation->refreshGate.entered.load() == 1; }, "cache completion did not schedule one refresh");
    expect(controller.metadataBusy() && observation->cacheCalls.load() == 1 &&
        firstNoticeId(controller).find("-cache-") != std::string::npos,
        "cache-to-refresh transition lost its cached snapshot or busy state");
    controller.refreshMetadata();
    controller.refreshMetadata();
    observation->refreshGate.release();
    settle(controller, observation);
    expect(observation->cacheCalls.load() == 1 && observation->refreshCalls.load() == 1 &&
        observation->maximumActiveCalls.load() == 1 && observation->allCallsOutsideUi.load(),
        "metadata requests duplicated, overlapped or ran on the UI thread");
    expect(metadataSignals >= 4 && lifecycleSignals == baselineSignals &&
        controller.connectionProfile() == profile && observation->profileRefreshCalls.load() == 0,
        "metadata publication emitted a generic lifecycle signal or replaced the profile");
}

void delayedOldLocaleCannotPublishOrClearNewRequestBusy()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    ClientLifecycleController controller(runtimeFactory(observation));
    const ReleaseWorkerGates cleanup{{observation}};
    controller.start();
    settle(controller, observation);
    observation->refreshGate.hold();
    controller.refreshMetadata();
    waitUntil([&] { return observation->refreshGate.entered.load() == 2; }, "old-locale refresh did not enter gate");
    observation->cacheGate.hold();
    bool oldLocalePublished = false;
    QObject::connect(&controller, &ClientLifecycleController::metadataChanged, &controller, [&] {
        const auto& snapshot = controller.metadataSnapshot();
        if (snapshot.notices.value && snapshot.notices.value->locale != "en") oldLocalePublished = true;
    });
    controller.setMetadataLocale(QStringLiteral("en"));
    expect(controller.metadataLocale() == QStringLiteral("en") && controller.metadataBusy() &&
        !controller.metadataSnapshot().notices.value && controller.metadataSnapshot().locale == "en",
        "locale switch retained the old snapshot or failed to enqueue the new cache load");
    controller.refreshMetadata();
    observation->refreshGate.release();
    waitUntil([&] { return observation->cacheGate.entered.load() == 2; }, "new-locale cache did not follow old worker request");
    expect(!oldLocalePublished && controller.metadataBusy() && !controller.metadataSnapshot().notices.value,
        "late old-locale result reached UI or cleared new-locale busy");
    observation->cacheGate.release();
    waitUntil([&] {
        return !controller.metadataBusy() && controller.metadataSnapshot().locale == "en" &&
            firstNoticeId(controller).find("-en-fresh-") != std::string::npos;
    }, "new locale did not finish cache and fresh metadata delivery");
    expect(!oldLocalePublished && observation->cacheCalls.load() == 2 && observation->refreshCalls.load() == 3,
        "locale change published an obsolete response or issued extra requests");
    const int calls = observation->cacheCalls.load();
    controller.setMetadataLocale(QStringLiteral("en"));
    controller.setMetadataLocale(QStringLiteral("en-US"));
    expect(controller.metadataLocale() == QStringLiteral("en") && !controller.metadataBusy() &&
        observation->cacheCalls.load() == calls, "same or invalid locale started another namespace request");
}

void delayedOldAccountIsResetAndCannotPublishIntoSuccessor()
{
    QTemporaryDir directory(QDir::tempPath() + QStringLiteral("/devour-metadata-accounts-XXXXXX"));
    expect(directory.isValid(), "temporary account directory unavailable");
    const auto accounts = std::make_shared<ClientAccounts>(localPath(directory.path()));
    const std::string accountB = accounts->create();
    expect(!accountB.empty(), "second synthetic account slot was not created");
    const auto oldAccount = std::make_shared<RuntimeObservation>();
    const auto newAccount = std::make_shared<RuntimeObservation>("account-b", std::string(AudienceB));
    oldAccount->policyEnabled = true;
    oldAccount->policy = freshPolicy({std::string(SupportOrigin)});
    newAccount->policyEnabled = true;
    newAccount->policy = freshPolicy();
    ClientLifecycleController controller([accounts, accountB, oldAccount, newAccount] {
        return std::make_unique<FakeMetadataRuntime>(accounts->activeId() == accountB ? newAccount : oldAccount);
    });
    const ReleaseWorkerGates cleanup{{oldAccount, newAccount}};
    controller.setAccounts(accounts);
    controller.start();
    settle(controller, oldAccount);
    expect(controller.allowsNoticeAction(SupportOrigin), "old account support authority was not established");
    oldAccount->refreshGate.hold();
    newAccount->bootstrapGate.hold();
    controller.refreshMetadata();
    waitUntil([&] { return oldAccount->refreshGate.entered.load() == 2; }, "old-account request did not enter gate");
    bool oldAudiencePublished = false;
    QObject::connect(&controller, &ClientLifecycleController::metadataChanged, &controller, [&] {
        const auto& snapshot = controller.metadataSnapshot();
        if (snapshot.notices.value && snapshot.audience != AudienceB) oldAudiencePublished = true;
    });
    controller.switchAccount(QString::fromStdString(accountB));
    expect(accounts->activeId() == accountB && controller.busy() && !controller.metadataBusy() &&
        controller.metadataSnapshot().audience.empty() && !controller.metadataSnapshot().notices.value &&
        !controller.metadataSnapshot().status.value && controller.metadataSnapshot().noticeEndDeadlines.empty() &&
        !controller.allowsNoticeAction(SupportOrigin) && !controller.policyAvailable(),
        "account switch did not immediately clear old metadata, deadlines, busy and support authority");
    oldAccount->refreshGate.release();
    waitUntil([&] { return newAccount->bootstrapGate.entered.load() == 1; }, "new account bootstrap did not reach worker");
    expect(!oldAudiencePublished && controller.busy() && !controller.metadataBusy() &&
        !controller.metadataSnapshot().notices.value && !controller.allowsNoticeAction(SupportOrigin),
        "old-account result repopulated metadata or policy while successor bootstrap was blocked");
    newAccount->bootstrapGate.release();
    settle(controller, newAccount);
    expect(!oldAudiencePublished && controller.metadataSnapshot().audience == AudienceB &&
        firstNoticeId(controller).find("account-b-") == 0 &&
        controller.connectionProfile()->deviceId == AudienceB && !controller.allowsNoticeAction(SupportOrigin),
        "successor account received an old audience/profile/support grant");
    expect(oldAccount->bootstrapCalls.load() == 1 && newAccount->bootstrapCalls.load() == 1,
        "account switch reused or duplicated its runtime bootstrap");
}

void mismatchedRuntimeLocaleIsDiscardedAndBusyClears()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    ClientLifecycleController controller(runtimeFactory(observation));
    const ReleaseWorkerGates cleanup{{observation}};
    controller.start();
    settle(controller, observation);
    const auto retainedId = firstNoticeId(controller);
    {
        const std::lock_guard lock(observation->mutex);
        observation->forcedResponseLocale = "de";
    }
    controller.refreshMetadata();
    waitUntil([&] { return observation->refreshCompleted.load() == 2 && !controller.metadataBusy(); },
        "mismatched runtime response left metadata busy");
    expect(controller.metadataSnapshot().locale == "ru" && firstNoticeId(controller) == retainedId,
        "runtime response for a different locale replaced the accepted namespace");
    {
        const std::lock_guard lock(observation->mutex);
        observation->forcedResponseLocale.clear();
    }
    controller.refreshMetadata();
    waitUntil([&] { return observation->refreshCompleted.load() == 3 && !controller.metadataBusy(); },
        "request following wrong-locale response did not complete");
    expect(firstNoticeId(controller) != retainedId && controller.metadataSnapshot().locale == "ru",
        "wrong-locale response prevented a later valid refresh");
}

void workerExceptionClearsMetadataBusyWithoutProfileChurn()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    ClientLifecycleController controller(runtimeFactory(observation));
    const ReleaseWorkerGates cleanup{{observation}};
    controller.start();
    settle(controller, observation);
    const auto binding = controller.connectionProfile();
    int lifecycleSignals = 0;
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] { ++lifecycleSignals; });
    observation->throwNextRefresh = true;
    controller.refreshMetadata();
    waitUntil([&] { return observation->refreshCompleted.load() == 2 && !controller.metadataBusy(); },
        "worker exception did not finish metadata request");
    expect(controller.metadataSnapshot().notices.apiError == devour::client::ClientApiError::TransportFailure &&
        controller.metadataSnapshot().status.apiError == devour::client::ClientApiError::TransportFailure &&
        controller.metadataSnapshot().locale == "ru" && lifecycleSignals == 0 &&
        controller.profileReady() && controller.connectionProfile() == binding && !controller.busy(),
        "metadata exception leaked through generic lifecycle state or left a busy/profile change");
    controller.refreshMetadata();
    waitUntil([&] { return observation->refreshCompleted.load() == 3 && !controller.metadataBusy(); },
        "metadata retry after exception did not finish");
    expect(controller.metadataSnapshot().notices.apiError == devour::client::ClientApiError::None &&
        controller.metadataSnapshot().notices.value && lifecycleSignals == 0 &&
        controller.connectionProfile() == binding, "metadata retry failed to recover independently of profile lifecycle");
}

void currentPolicyRevokesNoticeClickWithoutRefreshingMetadata()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    observation->policyEnabled = true;
    observation->policy = freshPolicy({std::string(SupportOrigin)});
    ClientLifecycleController controller(runtimeFactory(observation));
    const ReleaseWorkerGates cleanup{{observation}};
    int openedUrls = 0;
    const auto wall = std::chrono::system_clock::now();
    const auto steady = std::chrono::steady_clock::now();
    ClientMetadataController view(controller, ClientMetadataControllerOptions{
        .wallNow = [wall] { return wall; },
        .steadyNow = [steady] { return steady; },
        .openUrl = [&](const QUrl& url) {
            expect(url == QUrl(QStringLiteral("https://support.example.com/fixture-notice")),
                "unexpected URL crossed fake action boundary");
            ++openedUrls;
            return true;
        },
    });
    controller.start();
    settle(controller, observation);
    const auto id = QString::fromStdString(firstNoticeId(controller));
    expect(view.notices().size() == 1 && view.openNoticeAction(id, QStringLiteral("1")) && openedUrls == 1,
        "fresh policy did not authorize the fake support action");
    const int metadataCalls = observation->refreshCalls.load();
    {
        const std::lock_guard lock(observation->mutex);
        observation->policy = freshPolicy({"https://replacement.example.com"});
    }
    const int policyCalls = observation->policyCalls.load();
    controller.refreshPolicy();
    waitUntil([&] { return observation->policyCalls.load() > policyCalls && !controller.policyBusy(); },
        "replacement support policy did not reach UI");
    expect(!controller.allowsNoticeAction(SupportOrigin) && !view.openNoticeAction(id, QStringLiteral("1")) &&
        openedUrls == 1 && observation->refreshCalls.load() == metadataCalls && firstNoticeId(controller) == id.toStdString(),
        "retained notice action survived origin revocation or required a metadata refresh");
    {
        const std::lock_guard lock(observation->mutex);
        observation->policy = freshPolicy({std::string(SupportOrigin)});
        // Required updates inhibit VPN operations, but a fresh authenticated
        // support link remains a useful recovery action.
        observation->policy.restricted = true;
    }
    controller.refreshPolicy();
    waitUntil([&] { return !controller.policyBusy() && controller.allowsNoticeAction(SupportOrigin); },
        "fresh restricted policy incorrectly disabled its trusted support action");
    expect(view.openNoticeAction(id, QStringLiteral("1")) && openedUrls == 2,
        "version restriction removed the support recovery action");
    {
        const std::lock_guard lock(observation->mutex);
        observation->policy.cacheError = devour::profile::ManifestCacheError::WriteFailure;
    }
    controller.refreshPolicy();
    waitUntil([&] { return !controller.policyBusy() && controller.policyError() == QStringLiteral("write_failure"); },
        "support policy cache failure did not reach UI");
    expect(!view.openNoticeAction(id, QStringLiteral("1")) && openedUrls == 2 &&
        !controller.allowsNoticeAction("https://support.example.com.evil.example") &&
        !controller.allowsNoticeAction("https://support.example.com/fixture-notice"),
        "durability failure or an inexact origin authorized an external action");
}

void immutableExpiredPolicyDeadlineCannotAuthorizeSupport()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    observation->policyEnabled = true;
    observation->policy = freshPolicy({std::string(SupportOrigin)});
    // No sleep or timing race: authority was already expired before delivery,
    // despite fresh=true and optimistic wall/relative lease samples.
    observation->policy.freshnessDeadline = std::chrono::steady_clock::now() - 1s;
    observation->policy.freshnessRemaining = 1h;
    ClientLifecycleController controller(runtimeFactory(observation));
    const ReleaseWorkerGates cleanup{{observation}};
    bool transientActionAuthority = false;
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] {
        transientActionAuthority = transientActionAuthority || controller.allowsNoticeAction(SupportOrigin);
    });
    controller.start();
    settle(controller, observation);
    expect(!transientActionAuthority && !controller.policyFresh() && !controller.allowsNoticeAction(SupportOrigin) &&
        controller.profileReady(), "expired monotonic policy authority was restarted by queued UI delivery");
    controller.refreshPolicy();
    waitUntil([&] { return observation->policyCalls.load() >= 2 && !controller.policyBusy(); },
        "repeated expired policy did not settle");
    expect(!transientActionAuthority && !controller.allowsNoticeAction(SupportOrigin),
        "repeated expired policy snapshot regained support authority");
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
    {
        ++observation_->connections;
        return devour::failover::AgentConnectResult::success();
    }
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

void applicationMetadataRefreshNeverRebindsOrStartsFakeVpn()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    const auto vpn = std::make_shared<VpnObservation>();
    ApplicationController application(std::vector<devour::failover::Candidate>{}, devour::failover::FailoverPolicy{},
        runtimeFactory(observation),
        [vpn](const devour::agent::LocalAgentVpnProfileBinding&) -> std::unique_ptr<devour::failover::IVpnAgent> {
            ++vpn->bindings;
            return std::make_unique<FakeVpnAgent>(vpn);
        },
        [] {
            auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
            runtime->controllerLease = std::make_unique<FakeLease>();
            runtime->networkScopeProvider = std::make_unique<FakeScope>();
            runtime->networkChangeMonitor = std::make_unique<FakeNetworkChanges>();
            runtime->stateStore = std::make_unique<FakeStateStore>();
            runtime->sessionTimeSource = std::make_unique<FakeSessionTime>();
            return runtime;
        }, devour::app::CatalogRefreshSchedule{}, devour::app::CatalogRefreshJitterSource{});
    const ReleaseWorkerGates cleanup{{observation}};
    auto* const lifecycle = application.findChild<ClientLifecycleController*>();
    auto* const metadata = qobject_cast<ClientMetadataController*>(application.metadataController());
    expect(lifecycle && metadata, "application did not compose the typed metadata bridge");
    application.startClientLifecycle();
    settle(*lifecycle, observation);
    expect(vpn->bindings == 1 && metadata->notices().size() == 1 && application.canStart(),
        "fake profile did not bind before isolated metadata refresh");
    const auto binding = lifecycle->connectionProfile();
    int genericSignals = 0;
    QObject::connect(&application, &ApplicationController::clientLifecycleChanged, &application, [&] { ++genericSignals; });
    observation->refreshGate.hold();
    metadata->refresh();
    waitUntil([&] { return observation->refreshGate.entered.load() == 2; }, "application metadata refresh did not enter fake worker");
    expect(metadata->busy() && !application.clientLifecycleBusy() && vpn->bindings == 1,
        "application metadata refresh triggered profile replacement or lifecycle loading");
    observation->refreshGate.release();
    waitUntil([&] { return !metadata->busy() && observation->refreshCompleted.load() == 2; },
        "application metadata refresh did not clear view busy");
    expect(genericSignals == 0 && lifecycle->connectionProfile() == binding && vpn->bindings == 1 &&
        vpn->connections == 0 && vpn->disconnects == 0 && vpn->guardEnables == 0 && vpn->guardReleases == 0 &&
        !application.online() && observation->profileRefreshCalls.load() == 0,
        "metadata refresh changed profile, Online, fake VPN connection or protection intent");
}

void metadataFailureRetriesRespectMinimumBackoff()
{
    const auto observation = std::make_shared<RuntimeObservation>();
    observation->throwEveryRefresh = true;
    ClientLifecycleController controller(runtimeFactory(observation));
    const ReleaseWorkerGates cleanup{{observation}};
    controller.setMetadataRefreshSchedule({
        .regularInterval = 1s, .initialRetry = 1s, .maximumRetry = 2s, .minimumInterval = 1s,
    });
    int genericSignals = 0;
    controller.start();
    waitUntil([&] { return observation->refreshCompleted.load() == 1 && !controller.metadataBusy() && !controller.busy(); },
        "first metadata retry fixture failure did not settle");
    QObject::connect(&controller, &ClientLifecycleController::changed, &controller, [&] { ++genericSignals; });
    waitUntil([&] { return observation->refreshCompleted.load() >= 2 && !controller.metadataBusy(); },
        "metadata failure did not retry on bounded schedule", 3500);
    std::vector<std::chrono::steady_clock::time_point> attempts;
    {
        const std::lock_guard lock(observation->mutex);
        attempts = observation->refreshStarted;
    }
    expect(attempts.size() >= 2 && attempts[1] - attempts[0] >= 1s &&
        observation->maximumActiveCalls.load() == 1 && genericSignals == 0 && controller.profileReady() &&
        controller.metadataSnapshot().notices.apiError == devour::client::ClientApiError::TransportFailure,
        "metadata failure bypassed retry floor, overlapped work or churned the lifecycle");
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    // Existing lifecycle exit caches use QSettings(). All such reads/writes
    // are routed to this explicit temporary INI root, never the owner registry
    // or default AppData. Metadata dismissals themselves remain in memory.
    QTemporaryDir settingsDirectory(QDir::tempPath() + QStringLiteral("/devour-metadata-settings-XXXXXX"));
    if (!settingsDirectory.isValid()) {
        std::cerr << "temporary offline settings directory unavailable\n";
        return 1;
    }
    QCoreApplication::setOrganizationName(QStringLiteral("DevourOfflineTests"));
    QCoreApplication::setApplicationName(QStringLiteral("ClientMetadataBridge"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDirectory.path() + QStringLiteral("/user"));
    QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settingsDirectory.path() + QStringLiteral("/system"));
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"cached load and refresh serialize without lifecycle signals", cachedLoadAndRefreshAreSerializedWithoutLifecycleSignals},
        {"late locale result cannot publish or clear successor busy", delayedOldLocaleCannotPublishOrClearNewRequestBusy},
        {"late account result resets and cannot publish into successor", delayedOldAccountIsResetAndCannotPublishIntoSuccessor},
        {"wrong runtime locale is discarded and busy clears", mismatchedRuntimeLocaleIsDiscardedAndBusyClears},
        {"worker exception clears metadata busy without profile churn", workerExceptionClearsMetadataBusyWithoutProfileChurn},
        {"current policy revokes notice click without metadata refresh", currentPolicyRevokesNoticeClickWithoutRefreshingMetadata},
        {"expired immutable policy cannot authorize support", immutableExpiredPolicyDeadlineCannotAuthorizeSupport},
        {"application metadata cannot rebind or start fake VPN", applicationMetadataRefreshNeverRebindsOrStartsFakeVpn},
        {"metadata failure retries respect minimum backoff", metadataFailureRetriesRespectMinimumBackoff},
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
