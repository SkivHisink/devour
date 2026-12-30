#include "app/ClientUpdateDiscoveryController.h"
#include "profile/SigningTrustConfiguration.h"

#include <QAbstractEventDispatcher>
#include <QCoreApplication>
#include <QEventLoop>
#include <QFile>
#include <QBuffer>
#include <QDir>
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <cstring>
#include <QLockFile>
#include <QSettings>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <atomic>
#include <fstream>
#include <future>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <vector>

namespace {
using namespace devour::app;
using namespace std::chrono_literals;
constexpr auto Device = "11111111-2222-3333-4444-555555555555";
constexpr auto OtherDevice = "22222222-3333-4444-5555-666666666666";

void expect(const bool value, const char* message)
{ if (!value) throw std::runtime_error(message); }

std::string fixture()
{
    std::ifstream file(std::string(DEVOUR_W1_FIXTURE_DIR) + "/update-release-golden.json");
    expect(file.good(), "public signed release fixture exists");
    return {std::istreambuf_iterator<char>(file), {}};
}

devour::client::PolicyUpdateFeed feed()
{
    devour::client::PolicyUpdateFeed value;
    value.url = "https://updates.example.com/latest.json";
    value.pageUrl = "https://example.com/releases/latest";
    value.redirectOrigins = {"https://release-assets.example.com"};
    return value;
}

struct Clock {
    std::chrono::system_clock::time_point wall = std::chrono::sys_days(std::chrono::year{2026}/10/10);
    std::chrono::steady_clock::time_point steady{1000s};
    void advance(const std::chrono::seconds duration) { wall += duration; steady += duration; }
};

ClientUpdateDiscoveryOptions options(QTemporaryDir& directory, Clock& clock,
    std::atomic<unsigned>& requests, std::string document = fixture())
{
    ClientUpdateDiscoveryOptions value;
    value.settingsPath = directory.filePath(QStringLiteral("updates.ini"));
    value.wallNow = [&clock] { return clock.wall; };
    value.steadyNow = [&clock] { return clock.steady; };
    value.installedVersion = "0.3.46";
    value.expectedChannel = "stable";
    value.trustedUpdateKeys = devour::profile::trustedSigningKeysFromConfiguration("fixture.update",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664", {}, {});
    value.fetch = [&requests, document = std::move(document)]
        (const devour::client::PolicyUpdateFeed&, std::stop_token) {
        ++requests;
        return UpdateFeedFetchResult{document, QStringLiteral("none")};
    };
    return value;
}

void bind(ClientUpdateDiscoveryController& controller, const Clock& clock, const bool network = true,
    const std::string& device = Device)
{ controller.setSource(feed(), device, clock.wall + 7 * 24h, clock.steady + 7 * 24h, network); }

void settle(ClientUpdateDiscoveryController& controller, const std::chrono::seconds timeout = 5s)
{
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    while (controller.busy() && std::chrono::steady_clock::now() < deadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        std::this_thread::sleep_for(1ms);
    }
    expect(!controller.busy(), "offline discovery worker completed");
}

void verifiedOfferAndExplicitAction()
{
    QTemporaryDir directory;
    expect(directory.isValid(), "temporary settings directory");
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = options(directory, clock, requests);
    unsigned opens = 0;
    configuration.openUrl = [&](const QUrl& url) {
        expect(url.toString() == QString::fromStdString(feed().pageUrl), "only signed page is opened");
        ++opens;
        return true;
    };
    ClientUpdateDiscoveryController controller(configuration);
    expect(!controller.available() && !controller.openReleasePage(), "no unconfigured action");
    bind(controller, clock);
    settle(controller);
    expect(requests == 1 && controller.available() && controller.version() == "0.3.47" && opens == 0,
        "verified newer release is offered without browser or artifact effects");
    expect(controller.openReleasePage() && opens == 1, "explicit action opens operator page");
    for (unsigned i = 0; i < 10; ++i) { bind(controller, clock); controller.checkDue(); }
    expect(requests == 1 && controller.available(), "same policy renewal preserves offer without a request");
    QFile file(configuration.settingsPath);
    expect(file.open(QIODevice::ReadOnly), "read own generated schedule");
    const auto bytes = file.readAll();
    expect(bytes.size() < 4096 && !bytes.contains("example.com") && !bytes.contains(Device) &&
        !bytes.contains("0.3.47"), "schedule persists only anonymous timing metadata");
    controller.setSource(std::nullopt, Device, {}, {}, false);
    expect(!controller.available() && !controller.openReleasePage() && opens == 1, "removed policy revokes action");
}

void dailyAttemptsSurviveFailureAndRestart()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = options(directory, clock, requests);
    configuration.fetch = [&requests](const devour::client::PolicyUpdateFeed&, std::stop_token) {
        ++requests;
        return UpdateFeedFetchResult{{}, QStringLiteral("arbitrary_remote_text")};
    };
    {
        ClientUpdateDiscoveryController controller(configuration);
        bind(controller, clock);
        settle(controller);
        expect(requests == 1 && !controller.available() && controller.errorCode() == "network_error",
            "failed attempt consumes daily budget and errors remain fixed");
        for (unsigned i = 0; i < 20; ++i) controller.checkDue();
        expect(requests == 1, "failure never enables rapid retry");
    }
    clock.advance(23h + 59min);
    ClientUpdateDiscoveryController restarted(configuration);
    bind(restarted, clock);
    expect(!restarted.busy() && requests == 1, "restart retains app-wide daily budget");
    clock.advance(1min);
    restarted.checkDue();
    settle(restarted);
    expect(requests == 2, "next attempt becomes eligible at one day");
}

void processSteadyClockAndFutureTimestampAreConservative()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = options(directory, clock, requests);
    {
        ClientUpdateDiscoveryController controller(configuration);
        bind(controller, clock);
        settle(controller);
        clock.wall += 24h;
        controller.checkDue();
        expect(requests == 1 && !controller.busy(), "wall forward jump cannot accelerate steady cooldown");
        clock.steady += 24h;
        controller.checkDue();
        settle(controller);
        expect(requests == 2, "both daily clocks must pass");
    }
    clock.wall -= 48h;
    ClientUpdateDiscoveryController futureTimestamp(configuration);
    bind(futureTimestamp, clock);
    expect(requests == 2 && !futureTimestamp.busy(), "future persisted timestamp defers checks after rollback");
    clock.advance(24h);
    bind(futureTimestamp, clock);
    expect(requests == 2, "one day of steady time cannot bypass future wall timestamp");
}

void authorityAndNetworkAdmission()
{
    for (unsigned scenario = 0; scenario < 6; ++scenario) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto configuration = options(directory, clock, requests);
        if (scenario == 0) configuration.trustedUpdateKeys.clear();
        if (scenario == 1) configuration.settingsPath.clear();
        if (scenario == 2) configuration.installedVersion = "unknown";
        if (scenario == 3) configuration.expectedChannel = "unknown";
        ClientUpdateDiscoveryController controller(configuration);
        if (scenario == 4) controller.setSource(feed(), Device, clock.wall - 1s, clock.steady + 1h, true);
        else if (scenario == 5) bind(controller, clock, true, "not-a-device");
        else bind(controller, clock);
        expect(!controller.busy() && !controller.available() && !controller.openReleasePage() && requests == 0,
            "missing authority, identity, clocks or durable schedule causes no request");
    }
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    ClientUpdateDiscoveryController controller(options(directory, clock, requests));
    bind(controller, clock, false);
    expect(!controller.busy() && requests == 0, "background admission disabled");
    bind(controller, clock);
    settle(controller);
    expect(requests == 1 && controller.available(), "fresh admitted policy may check");
    expect(!controller.openReleasePage(), "missing opener never invokes external application");
}

void invalidAndNonNewReleasesNeverOffer()
{
    for (unsigned scenario = 0; scenario < 6; ++scenario) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto document = fixture();
        if (scenario == 0) document = "{}";
        if (scenario == 1) document = std::string(65537, 'x');
        if (scenario == 2) document.replace(document.find("Fixture release"), 15, "Modified release");
        auto configuration = options(directory, clock, requests, document);
        if (scenario == 3) configuration.expectedChannel = "canary";
        if (scenario == 4) configuration.installedVersion = "0.3.47";
        if (scenario == 5) clock.wall = std::chrono::sys_days(std::chrono::year{2026}/10/21);
        ClientUpdateDiscoveryController controller(configuration);
        bind(controller, clock);
        settle(controller);
        expect(requests == 1 && !controller.available() && !controller.openReleasePage(),
            "malformed, oversized, tampered, wrong-channel, same-version or expired release cannot offer");
        expect(controller.errorCode() == (scenario == 4 ? "none" : "verification_failed"),
            "no-new-version differs from rejected release");
    }
}

void policyAndReleaseExpiryRevokeWithoutNetwork()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    unsigned opens = 0;
    auto configuration = options(directory, clock, requests);
    configuration.openUrl = [&](const QUrl&) { ++opens; return true; };
    ClientUpdateDiscoveryController controller(configuration);
    controller.setSource(feed(), Device, clock.wall + 10s, clock.steady + 10s, true);
    settle(controller);
    expect(controller.available(), "short-lived policy permits initial offer");
    clock.steady += 10s;
    expect(!controller.available() && !controller.openReleasePage() && opens == 0,
        "getter rechecks monotonic policy authority");
    controller.checkDue();
    expect(requests == 1, "expiry consumes no network");
    controller.setSource(feed(), Device, clock.wall, clock.steady, false);
    expect(!controller.available(), "expired source identity hides retained verified offer");
    bind(controller, clock);
    expect(controller.available() && requests == 1, "fresh same-source policy can retain verified release");
    clock.wall = std::chrono::sys_days(std::chrono::year{2026}/10/20);
    clock.steady += 10 * 24h;
    controller.checkDue();
    expect(!controller.available() && requests == 1, "expired release and policy do not poll");
    clock.wall -= 5 * 24h;
    bind(controller, clock, false);
    expect(!controller.available(), "expired release cannot revive after wall rollback");
}

void observedReleaseSurvivesRestartAndRejectsReplay()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = options(directory, clock, requests);
    {
        ClientUpdateDiscoveryController first(configuration);
        bind(first, clock);
        settle(first);
        expect(first.available(), "first verified release recorded");
    }
    clock.advance(24h);
    {
        ClientUpdateDiscoveryController same(configuration);
        bind(same, clock);
        settle(same);
        expect(same.available() && requests == 2, "same immutable observed release accepted after restart");
    }
    {
        QSettings settings(configuration.settingsPath, QSettings::IniFormat);
        for (const auto& key : settings.allKeys()) {
            if (key.startsWith("observed/") && key.endsWith("/sequence")) settings.setValue(key, 3U);
        }
        settings.sync();
        expect(settings.status() == QSettings::NoError, "synthetic higher observed release floor");
    }
    clock.advance(24h);
    ClientUpdateDiscoveryController replay(configuration);
    bind(replay, clock);
    settle(replay);
    expect(requests == 3 && !replay.available() && replay.errorCode() == "verification_failed",
        "older signed release cannot replace persisted higher release sequence");
    {
        QSettings settings(configuration.settingsPath, QSettings::IniFormat);
        for (const auto& key : settings.allKeys()) {
            if (key.startsWith("observed/") && key.endsWith("/sequence")) settings.setValue(key, 2U);
            if (key.startsWith("observed/") && key.endsWith("/digest")) settings.setValue(key, QString(64, QLatin1Char('0')));
        }
        settings.sync();
    }
    clock.advance(24h);
    ClientUpdateDiscoveryController conflicting(configuration);
    bind(conflicting, clock);
    settle(conflicting);
    expect(requests == 4 && !conflicting.available() && conflicting.errorCode() == "verification_failed",
        "conflicting body at an observed sequence cannot replace retained identity");
}

void staleWorkerAndChangedScopeCannotPublish()
{
    for (unsigned scenario = 0; scenario < 3; ++scenario) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        std::atomic<bool> complete{false};
        auto configuration = options(directory, clock, requests);
        const auto document = fixture();
        configuration.fetch = [&](const devour::client::PolicyUpdateFeed&, std::stop_token stop) {
            ++requests;
            while (!complete && !stop.stop_requested()) std::this_thread::sleep_for(1ms);
            return UpdateFeedFetchResult{document, QStringLiteral("none")};
        };
        ClientUpdateDiscoveryController controller(configuration);
        controller.setSource(feed(), Device, clock.wall + 10s, clock.steady + 10s, true);
        if (scenario == 0) bind(controller, clock, true, OtherDevice);
        if (scenario == 1) bind(controller, clock, false);
        if (scenario == 2) { clock.advance(11s); bind(controller, clock); }
        complete = true;
        settle(controller);
        expect(requests == 1 && !controller.available(), "late result has no authority after scope/admission/captured expiry change");
        controller.checkDue();
        expect(requests == 1, "invalidation does not refund daily budget");
    }
}

void globalBudgetAcrossAccountsAndProcesses()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = options(directory, clock, requests);
    ClientUpdateDiscoveryController first(configuration), second(configuration);
    bind(first, clock);
    settle(first);
    bind(second, clock, true, OtherDevice);
    expect(requests == 1 && !second.busy(), "second process re-reads shared budget before request");
    bind(first, clock, true, OtherDevice);
    expect(requests == 1 && !first.available(), "account change revokes offer without resetting budget");
    clock.advance(24h);
    bind(first, clock, true, OtherDevice);
    settle(first);
    expect(requests == 2 && first.available(), "new scope checks only when global daily budget permits");
}

void brokenScheduleAndLockFailClosed()
{
    for (unsigned scenario = 0; scenario < 4; ++scenario) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto configuration = options(directory, clock, requests);
        std::unique_ptr<QLockFile> lock;
        if (scenario < 2) {
            QFile file(configuration.settingsPath);
            expect(file.open(QIODevice::WriteOnly), "synthetic broken schedule");
            file.write(scenario == 0 ? QByteArray("[General]\nschema=1\nlast_attempt_utc=bad\n") : QByteArray(4097, 'x'));
        } else if (scenario == 2) {
            configuration.settingsPath = directory.path();
        } else {
            lock = std::make_unique<QLockFile>(configuration.settingsPath + ".discovery-lock");
            expect(lock->tryLock(0), "synthetic competing schedule writer");
        }
        ClientUpdateDiscoveryController controller(configuration);
        bind(controller, clock);
        expect(!controller.busy() && requests == 0 && controller.errorCode() == "settings_error",
            "corrupt/unwritable/locked persistence never permits requests");
        if (scenario == 3) {
            lock->unlock();
            controller.checkDue();
            expect(requests == 0 && !controller.busy(), "lock release does not trigger rapid retry");
            clock.advance(1h);
            controller.checkDue();
            settle(controller);
            expect(requests == 1 && controller.available(), "transient schedule lock recovers after conservative delay");
        }
    }
}

void sourceAndRedirectValidationIsOffline()
{
    expect(isValidUpdateFeedSource(feed()), "safe synthetic signed source");
    for (const std::string url : {"http://example.com/feed", "https://127.0.0.1/feed", "https://10.0.0.1/feed",
            "https://[::1]/feed", "https://user@example.com/feed", "https://example.com:443/feed",
            "https://example.com/feed#fragment", "https://example.com\\evil/feed", "https://localhost/feed"}) {
        expect(!isSafeUpdateFeedUrl(url), "unsafe source rejected without DNS or HTTP");
    }
    expect(isAllowedUpdateFeedRedirect(feed(), "https://updates.example.com/next.json", 0), "same-origin redirect allowed");
    expect(isAllowedUpdateFeedRedirect(feed(), "https://release-assets.example.com/file.json?download=1", 2),
        "signed redirect origin allowed within cap");
    expect(!isAllowedUpdateFeedRedirect(feed(), "https://other.example.com/file.json", 0) &&
        !isAllowedUpdateFeedRedirect(feed(), "https://release-assets.example.com/file.json", 3) &&
        !isAllowedUpdateFeedRedirect(feed(), "http://release-assets.example.com/file.json", 0),
        "unsigned origin, fourth redirect and downgrade rejected");
    auto source = feed();
    source.redirectOrigins = {"https://release-assets.example.com/extra"};
    expect(!isValidUpdateFeedSource(source), "redirect entries are exact origins only");
    source = feed();
    source.redirectOrigins.push_back(source.redirectOrigins.front());
    expect(!isValidUpdateFeedSource(source), "duplicate redirect origins rejected");
}

void freshWorkerCreatesDispatcherBeforeTransportAdmission()
{
    bool initiallyAbsent = false;
    bool dispatcherReady = false;
    UpdateFeedFetchResult result;
    std::jthread worker([&](const std::stop_token) {
        initiallyAbsent = QAbstractEventDispatcher::instance() == nullptr;
        std::stop_source cancellation;
        cancellation.request_stop();
        // Cancellation admits no proxy, DNS lookup or HTTP request.
        result = fetchQtUpdateFeed(feed(), cancellation.get_token());
        dispatcherReady = QAbstractEventDispatcher::instance() != nullptr;
    });
    worker.join();
    expect(initiallyAbsent && dispatcherReady,
        "fresh standard worker initializes dispatcher before proxy admission");
    expect(result.document.empty() && result.errorCode == "network_error",
        "cancelled transport remains offline after dispatcher initialization");
}

ClientUpdateDiscoveryOptions githubOptions(QTemporaryDir& directory, Clock& clock, std::atomic<unsigned>& requests,
    const std::string& document)
{
    auto configuration = options(directory, clock, requests, document);
    configuration.installedVersion = "0.6.2";
    configuration.trustedUpdateKeys = {};
    configuration.checkGitHubReleases = true;
    return configuration;
}

void gitHubAutomaticallyChecksAndRestoresNewerRelease(const QString& nextVersion,
    const std::string& installedVersion = "0.6.2")
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = githubOptions(directory, clock, requests, {});
    configuration.installedVersion = installedVersion;
    configuration.fetch = [&requests, nextVersion](const devour::client::PolicyUpdateFeed& source, std::stop_token) {
        ++requests;
        if (source.url != "https://api.github.com/repos/SkivHisink/devour/releases/latest" ||
            !source.redirectOrigins.empty()) return UpdateFeedFetchResult{{}, QStringLiteral("network_error")};
        return UpdateFeedFetchResult{
            R"({"tag_name":"v)" + nextVersion.toStdString() +
                R"(","draft":false,"prerelease":false,"html_url":"https://unrelated.example.com"})"};
    };
    unsigned opens = 0;
    configuration.openUrl = [&](const QUrl& url) {
        ++opens;
        return url.toString() == QStringLiteral("https://github.com/SkivHisink/devour/releases/tag/v") + nextVersion;
    };
    {
        ClientUpdateDiscoveryController controller(configuration);
        const auto deadline = std::chrono::steady_clock::now() + 5s;
        while (requests == 0 && std::chrono::steady_clock::now() < deadline) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
            std::this_thread::sleep_for(1ms);
        }
        settle(controller);
        expect(requests == 1 && controller.available() && controller.version() == nextVersion && opens == 0,
            "anonymous automatic check offers a numerically newer stable GitHub release");
        bind(controller, clock, false);
        expect(controller.openReleasePage() && opens == 1, "GitHub page is fixed and only opened on explicit action");
    }
    clock.advance(14min);
    {
        ClientUpdateDiscoveryController restarted(configuration);
        restarted.checkDue();
        expect(requests == 1 && restarted.available() && restarted.version() == nextVersion,
            "a quick restart restores the offer without another request");
    }
    configuration.installedVersion = nextVersion.toStdString();
    ClientUpdateDiscoveryController upgraded(configuration);
    upgraded.checkDue();
    expect(requests == 1 && !upgraded.available(), "installed release suppresses the cached offer");
}

void gitHubNoticesANewReleaseSoonAfterStartAndWhileRunning()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    std::atomic<bool> offline{false};
    std::atomic<bool> released{false};
    auto configuration = githubOptions(directory, clock, requests, {});
    configuration.installedVersion = "0.7.1";
    configuration.fetch = [&](const devour::client::PolicyUpdateFeed&, std::stop_token) {
        ++requests;
        if (offline) return UpdateFeedFetchResult{{}, QStringLiteral("network_error")};
        return UpdateFeedFetchResult{released
            ? R"({"tag_name":"v0.7.2","draft":false,"prerelease":false})"
            : R"({"tag_name":"v0.7.1","draft":false,"prerelease":false})"};
    };
    const auto due = [&](ClientUpdateDiscoveryController& controller) {
        controller.checkDue();
        settle(controller);
        return requests.load();
    };
    {
        ClientUpdateDiscoveryController controller(configuration);
        expect(controller.checkState() == "idle" && due(controller) == 1 && controller.checkState() == "current",
            "the first start checks for a release");
        clock.advance(5h + 59min);
        expect(due(controller) == 1, "a running app repeated the check too early");
        clock.advance(1min);
        expect(due(controller) == 2 && !controller.available(), "a running app did not repeat the check");
    }
    // A release published right after that check is offered at the next start.
    released = true;
    clock.advance(20min);
    {
        ClientUpdateDiscoveryController controller(configuration);
        expect(due(controller) == 3 && controller.available() && controller.checkState() == "available",
            "a new release stayed hidden after a restart");
    }
    // The network is usually missing when the app starts with Windows.
    QTemporaryDir second;
    configuration.settingsPath = second.filePath(QStringLiteral("updates.ini"));
    offline = true;
    requests = 0;
    ClientUpdateDiscoveryController controller(configuration);
    expect(due(controller) == 1 && controller.checkState() == "failed", "offline start fixture");
    offline = false;
    clock.advance(14min);
    expect(due(controller) == 1, "a failed check was repeated too early");
    clock.advance(1min);
    expect(due(controller) == 2 && controller.available(), "one failed check cost the whole interval");
}

void gitHubAnnouncedVersionIsFoundWithinMinutes()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto latest = std::make_shared<std::atomic<int>>(2);
    auto configuration = githubOptions(directory, clock, requests, {});
    configuration.installedVersion = "0.7.2";
    configuration.fetch = [&requests, latest](const devour::client::PolicyUpdateFeed&, std::stop_token) {
        ++requests;
        return UpdateFeedFetchResult{R"({"tag_name":"v0.7.)" + std::to_string(latest->load()) +
            R"(","draft":false,"prerelease":false})"};
    };
    ClientUpdateDiscoveryController controller(configuration);
    const auto due = [&] {
        controller.checkDue();
        settle(controller);
        return requests.load();
    };
    const auto announce = [&](const char* version) {
        controller.setAnnouncedVersion(QString::fromLatin1(version));
        settle(controller);
        return requests.load();
    };
    expect(due() == 1 && !controller.available(), "announcement fixture");
    clock.advance(1h);
    for (const auto* other : {"0.7.2", "0.7.1", "", "0.8", "v0.7.3", "0.7.3-beta"})
        expect(announce(other) == 1, "a version that is not newer or not valid caused a check");
    // Published an hour after the last check and announced by the operator.
    latest->store(3);
    expect(announce("0.7.3") == 2 && controller.available() && controller.version() == "0.7.3",
        "an announced release waited for the regular check");
    clock.advance(5h);
    expect(announce("0.7.3") == 2 && due() == 2, "a found release was asked for again");
    // Announced before the release service shows it, minutes after a check.
    clock.advance(1h);
    expect(due() == 3, "regular check fixture");
    clock.advance(5min);
    expect(announce("0.7.4") == 3, "an announcement overrode the minimum pause between checks");
    clock.advance(10min);
    expect(due() == 4 && controller.version() == "0.7.3", "an announced release was not looked for");
    clock.advance(14min);
    expect(due() == 4, "a missing announced release was asked for too often");
    latest->store(4);
    clock.advance(1min);
    expect(due() == 5 && controller.version() == "0.7.4", "an announced release was not found on the next try");
    clock.advance(1h);
    expect(due() == 5, "the regular schedule did not come back");
    // A withdrawn recommendation stops the search.
    clock.advance(5h);
    expect(due() == 6 && announce("0.7.5") == 6, "withdrawal fixture");
    clock.advance(15min);
    expect(due() == 7, "an announced release was not looked for");
    expect(announce("") == 7, "a withdrawal caused a check");
    clock.advance(5h);
    expect(due() == 7, "a withdrawn release was still looked for every 15 minutes");
    clock.advance(1h);
    expect(due() == 8, "the regular schedule did not come back after a withdrawal");
}

void gitHubRequestedCheckIgnoresTheScheduleOnly()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    std::atomic<bool> offline{false};
    std::atomic<bool> released{false};
    auto configuration = githubOptions(directory, clock, requests, {});
    configuration.installedVersion = "0.7.2";
    configuration.fetch = [&](const devour::client::PolicyUpdateFeed&, std::stop_token) {
        ++requests;
        return offline ? UpdateFeedFetchResult{{}, QStringLiteral("network_error")}
            : UpdateFeedFetchResult{released ? R"({"tag_name":"v0.7.3","draft":false,"prerelease":false})"
                                             : R"({"tag_name":"v0.7.2","draft":false,"prerelease":false})"};
    };
    ClientUpdateDiscoveryController controller(configuration);
    controller.checkDue();
    settle(controller);
    controller.checkNow();
    expect(!controller.busy() && requests == 1 && controller.checkState() == "current",
        "a fresh answer was requested again");
    clock.advance(1min);
    controller.checkNow();
    expect(controller.checkState() == "checking" && !controller.canCheck(), "the requested check is not visible");
    controller.checkNow();
    settle(controller);
    expect(requests == 2 && controller.checkState() == "current" && controller.canCheck(),
        "the user's request waited for the schedule");
    clock.advance(1min);
    offline = true;
    controller.checkNow();
    settle(controller);
    expect(requests == 3 && controller.checkState() == "failed", "a failed request looks successful");
    offline = false;
    controller.checkNow();
    settle(controller);
    expect(requests == 4 && controller.checkState() == "current", "a failed request cannot be repeated at once");
    // With an offer on screen the outcome of the check is still told apart from it.
    released = true;
    clock.advance(1min);
    controller.checkNow();
    settle(controller);
    expect(requests == 5 && controller.checkState() == "available" && controller.version() == "0.7.3", "offer fixture");
    offline = true;
    clock.advance(1min);
    controller.checkNow();
    settle(controller);
    expect(requests == 6 && controller.checkState() == "failed" && controller.available() &&
        controller.version() == "0.7.3" && controller.canCheck(), "a saved offer hid a failed check");
    offline = false;
    controller.checkNow();
    settle(controller);
    expect(requests == 7 && controller.checkState() == "available", "the check could not be repeated at once");

    // The signed feed keeps its own schedule and offers no manual check.
    QTemporaryDir signedDirectory;
    std::atomic<unsigned> signedRequests{0};
    ClientUpdateDiscoveryController signedFeed(options(signedDirectory, clock, signedRequests));
    signedFeed.checkNow();
    expect(signedRequests == 0 && !signedFeed.canCheck() && signedFeed.checkState().isEmpty(),
        "a manual check reached the signed feed");
}

void gitHubScheduleSurvivesDamageAndClockCorrection()
{
    for (const auto& contents : {QByteArray(512, '\0'), QByteArray("[General]\nschema=1\nlast_attempt_utc=bad\n")}) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        const auto configuration = githubOptions(directory, clock, requests,
            R"({"tag_name":"v0.7.0","draft":false,"prerelease":false})");
        QFile file(configuration.settingsPath);
        expect(file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size(), "damaged schedule fixture");
        file.close();
        ClientUpdateDiscoveryController controller(configuration);
        controller.checkDue();
        settle(controller);
        expect(requests == 1 && controller.available(), "a damaged schedule ended update checks");
    }
    {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        const auto configuration = githubOptions(directory, clock, requests,
            R"({"tag_name":"v0.7.0","draft":false,"prerelease":false})");
        ClientUpdateDiscoveryController controller(configuration);
        controller.checkDue();
        settle(controller);
        expect(requests == 1, "write failure fixture");
        const auto writable = QFile::permissions(configuration.settingsPath);
        expect(QFile::setPermissions(configuration.settingsPath, QFileDevice::ReadOwner | QFileDevice::ReadUser),
            "write failure fixture permissions");
        // The Linux root account writes past these permissions, so no write fails there.
        if (QFile probe(configuration.settingsPath); !probe.open(QIODevice::ReadWrite)) {
            clock.advance(24h);
            controller.checkDue();
            settle(controller);
            expect(requests == 1 && controller.errorCode() == "settings_error", "an unwritable schedule allowed a request");
            expect(QFile::setPermissions(configuration.settingsPath, writable), "write failure fixture repair");
            // The file is read again after an hour; the attempt itself still counts.
            clock.advance(1h);
            controller.checkDue();
            settle(controller);
            clock.advance(5h);
            controller.checkDue();
            settle(controller);
            expect(requests == 2 && controller.errorCode() == "none", "one failed write ended update checks");
        }
    }
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    const auto configuration = githubOptions(directory, clock, requests,
        R"({"tag_name":"v0.7.0","draft":false,"prerelease":false})");
    clock.wall += 24h * 365;
    {
        ClientUpdateDiscoveryController wrongClock(configuration);
        wrongClock.checkDue();
        settle(wrongClock);
    }
    clock.wall -= 24h * 365;
    ClientUpdateDiscoveryController controller(configuration);
    clock.advance(15min);
    controller.checkDue();
    settle(controller);
    expect(requests == 2 && controller.available() && controller.errorCode() == "none",
        "a corrected clock stopped update checks");
}

void gitHubDoesNotOfferSupersededReleases()
{
    for (const std::string_view tag : {"v0.6.11", "v0.6.12", "v0.7.0", "v0.7.1", "v0.7.2", "v0.7.3"}) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto configuration = githubOptions(directory, clock, requests,
            R"({"tag_name":")" + std::string(tag) + R"(","draft":false,"prerelease":false})");
        configuration.installedVersion = "0.7.4";
        ClientUpdateDiscoveryController controller(configuration);
        controller.checkDue();
        settle(controller);
        expect(requests == 1 && !controller.available() && controller.errorCode() == "none",
            "a valid stable tag older than 0.7.4 must not offer an update");
    }
}

void gitHubRejectsDraftsPreviewsAndNoncanonicalTags()
{
    for (const auto* body : {
        R"({"tag_name":"v0.6.1","draft":false,"prerelease":false})",
        R"({"tag_name":"v0.6.2","draft":false,"prerelease":false})",
        R"({"tag_name":"v0.7.0","draft":true,"prerelease":false})",
        R"({"tag_name":"v0.6.3","draft":false,"prerelease":true})",
        R"({"tag_name":"v0.7.0","draft":0,"prerelease":false})",
        R"({"tag_name":"v0.7.0","draft":false})",
        R"({"tag_name":"v0.07.0","draft":false,"prerelease":false})",
        R"({"tag_name":"v0.7.0.1","draft":false,"prerelease":false})",
        R"({"tag_name":"v0.7.0-rc.1","draft":false,"prerelease":false})",
        R"({"tag_name":"v0.7.0/../../other","draft":false,"prerelease":false})"}) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        ClientUpdateDiscoveryController controller(githubOptions(directory, clock, requests, body));
        controller.checkDue();
        settle(controller);
        expect(requests == 1 && !controller.available() && !controller.openReleasePage(),
            "unsupported or non-newer GitHub release cannot surface an announcement");
    }
}

void gitHubRefreshFailureKeepsOfferOnlyUntilExpiry()
{
    for (const bool wallClockLags : {false, true}) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto configuration = githubOptions(directory, clock, requests, {});
        configuration.fetch = [&requests](const devour::client::PolicyUpdateFeed&, std::stop_token) {
            if (++requests == 1) {
                return UpdateFeedFetchResult{R"({"tag_name":"v0.7.0","draft":false,"prerelease":false})"};
            }
            return UpdateFeedFetchResult{{}, QStringLiteral("network_error")};
        };
        ClientUpdateDiscoveryController controller(configuration);
        controller.checkDue();
        settle(controller);
        expect(controller.available(), "valid GitHub check caches the offer");
        if (wallClockLags) {
            clock.wall += 25h;
            clock.steady += 49h;
        } else {
            clock.advance(24h);
            controller.checkDue();
            settle(controller);
            expect(requests == 2 && controller.available() && controller.errorCode() == "network_error",
                "temporary failure keeps the still-fresh cached public announcement");
            clock.advance(25h);
        }
        controller.checkDue();
        settle(controller);
        expect(requests == (wallClockLags ? 2 : 3) && !controller.available(),
            "expired announcement cannot be restored by a failed request or lagging wall clock");
        if (!wallClockLags) {
            ClientUpdateDiscoveryController restarted(configuration);
            expect(!restarted.available(), "expired offer remains expired after restart");
        }
    }
}

// Two failed requests within one second: the schedule keeps whole seconds and
// must not read its own rounding as a clock that was set back.
void gitHubRepeatedFailureKeepsTheOffer()
{
    for (const auto pause : {0ms, 300ms, 899ms, 1200ms}) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto configuration = githubOptions(directory, clock, requests, {});
        configuration.fetch = [&requests](const devour::client::PolicyUpdateFeed&, std::stop_token) {
            if (++requests == 1)
                return UpdateFeedFetchResult{R"({"tag_name":"v0.7.0","draft":false,"prerelease":false})"};
            return UpdateFeedFetchResult{{}, QStringLiteral("network_error")};
        };
        const auto found = clock.wall;
        const auto pass = [&clock](const std::chrono::milliseconds duration) {
            clock.wall += duration;
            clock.steady += duration;
        };
        ClientUpdateDiscoveryController controller(configuration);
        controller.checkDue();
        settle(controller);
        pass(60s + 100ms);
        controller.checkNow();
        settle(controller);
        pass(pause);
        controller.checkNow();
        settle(controller);
        expect(requests == 3 && controller.version() == "0.7.0" && controller.errorCode() == "network_error",
            "a repeated failure removed a valid offer");
        expect(controller.checkState() == "failed" && controller.canCheck(),
            "a saved offer hid the failure of the requested check");
        // Neither failure moved the end of the offer.
        pass(std::chrono::duration_cast<std::chrono::milliseconds>(found + 48h - clock.wall) - 1ms);
        expect(controller.available(), "a repeated failure shortened the offer");
        pass(1ms);
        expect(!controller.available(), "a repeated failure extended the offer");
    }
    // A clock that really was set back still ends an offer with the wrong time.
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = githubOptions(directory, clock, requests, {});
    configuration.fetch = [&requests](const devour::client::PolicyUpdateFeed&, std::stop_token) {
        if (++requests == 1)
            return UpdateFeedFetchResult{R"({"tag_name":"v0.7.0","draft":false,"prerelease":false})"};
        return UpdateFeedFetchResult{{}, QStringLiteral("network_error")};
    };
    ClientUpdateDiscoveryController controller(configuration);
    controller.checkDue();
    settle(controller);
    expect(controller.available(), "clock correction fixture");
    clock.wall -= 1min;
    clock.steady += 1min;
    controller.checkNow();
    settle(controller);
    expect(requests == 2 && !controller.available(), "an offer outlived the clock it was dated by");
}

void configuredSigningKeysRetainSignedDiscovery()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = options(directory, clock, requests);
    configuration.checkGitHubReleases = true;
    ClientUpdateDiscoveryController controller(configuration);
    controller.checkDue();
    expect(!controller.busy() && requests == 0, "configured signing keys require operator policy");
    bind(controller, clock);
    settle(controller);
    expect(requests == 1 && controller.available() && controller.version() == "0.3.47",
        "signed policy uses the existing signed release path");
}

std::string githubSample()
{
    QFile file(QStringLiteral(DEVOUR_W1_FIXTURE_DIR "/github-latest-v0.6.11.json"));
    expect(file.open(QIODevice::ReadOnly), "real GitHub fixture exists");
    return file.readAll().toStdString();
}

void githubPlatformAssetsAndCache()
{
    for (const auto& [kind, name] : {
            std::pair{GitHubAssetKind::LinuxDeb, "devour_0.6.11-1_amd64.deb"},
            std::pair{GitHubAssetKind::AndroidApk, "Devour-0.6.11-Android-arm64.apk"}}) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto config = githubOptions(directory, clock, requests, githubSample());
        config.assetKind = kind;
        QUrl opened;
        config.openUrl = [&](const QUrl& url) { opened = url; return true; };
        {
            ClientUpdateDiscoveryController controller(config);
            controller.checkDue();
            settle(controller);
            expect(controller.available() && controller.directDownloadName() == QLatin1String(name),
                "real release selects only exact platform artifact");
            expect(!controller.canInstallMsi() && opened.isEmpty(), "link opening is explicit and never elevates");
        }
        ClientUpdateDiscoveryController cached(config);
        expect(requests == 1 && cached.openDirectDownload(), "validated artifact survives restart");
        expect(opened.toString() == QLatin1String("https://github.com/SkivHisink/devour/releases/download/v0.6.11/") +
            QLatin1String(name), "direct action opens the exact asset");
        expect(cached.installCommand() == (kind == GitHubAssetKind::LinuxDeb
            ? QStringLiteral("sudo apt install \"") +
                QDir(QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)).filePath(QLatin1String(name)) +
                QLatin1Char('"') : QString{}),
            "only DEB offers provide an apt command with an absolute download path");
    }
}

void githubInvalidAssetsFallBack()
{
    const auto sample = QJsonDocument::fromJson(QByteArray::fromStdString(githubSample())).object();
    const auto assets = sample.value(QStringLiteral("assets")).toArray();
    QJsonObject valid;
    for (const auto& value : assets) {
        if (value.toObject().value(QStringLiteral("name")) == QStringLiteral("Devour-0.6.11-Windows-AMD64.msi"))
            valid = value.toObject();
    }
    expect(!valid.isEmpty(), "real payload has the MSI");
    const auto test = [&](QJsonArray variants) {
        auto release = sample;
        release.insert(QStringLiteral("assets"), variants);
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto config = githubOptions(directory, clock, requests, QJsonDocument(release).toJson().toStdString());
        config.assetKind = GitHubAssetKind::WindowsMsi;
        config.updatesDirectory = directory.path();
        config.installMsi = [](const auto&, const auto&, auto, auto, auto) { return true; };
        config.openUrl = [](const QUrl& url) {
            return url.toString() == QStringLiteral("https://github.com/SkivHisink/devour/releases/tag/v0.6.11");
        };
        ClientUpdateDiscoveryController controller(config);
        controller.checkDue();
        settle(controller);
        expect(controller.available() && !controller.canInstallMsi() && !controller.openDirectDownload() &&
            controller.openReleasePage(), "malformed asset preserves the release page");
    };
    test({});
    test({valid, valid});
    for (const auto& [key, value] : std::initializer_list<std::pair<QString, QJsonValue>>{
            {QStringLiteral("digest"), QJsonValue{}},
            {QStringLiteral("digest"), QStringLiteral("sha256:xyz")},
            {QStringLiteral("size"), 512LL * 1024 * 1024 + 1},
            {QStringLiteral("size"), 0},
            {QStringLiteral("size"), 123.5},
            {QStringLiteral("browser_download_url"), QStringLiteral("https://release-assets.githubusercontent.com/file")},
            {QStringLiteral("name"), QStringLiteral("Devour-0.6.11-Windows-AMD64.msi.sha256")}}) {
        auto invalid = valid;
        invalid.insert(key, value);
        test({invalid});
    }
}

void githubMsiCancellationAndLaunchSignals()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto config = githubOptions(directory, clock, requests, githubSample());
    const auto assertInstaller = [](const GitHubReleaseAsset& asset) {
        expect(asset.name == QStringLiteral("Devour-0.6.11-Windows-AMD64.msi") && asset.sha256.size() == 32,
            "installer receives the validated MSI identity");
    };
    config.updatesDirectory = directory.filePath(QStringLiteral("updates"));
    config.assetKind = GitHubAssetKind::WindowsMsi;
    {
        ClientUpdateDiscoveryController portable(config);
        portable.checkDue();
        settle(portable);
        expect(portable.available() && !portable.canInstallMsi(), "ZIP/dev configuration stays link-only");
    }

    config.settingsPath = directory.filePath(QStringLiteral("msi.ini"));
    std::atomic<unsigned> attempts{0};
    config.installMsi = [&](const QString&, const GitHubReleaseAsset& asset, std::stop_token,
                            GitHubMsiProgress progress, GitHubMsiHandoff handoff) {
        assertInstaller(asset);
        progress(GitHubMsiStatus::Downloading, 42);
        progress(GitHubMsiStatus::Checking, 100);
        progress(GitHubMsiStatus::Confirming, 100);
        if (!handoff([] { return true; })) return false;
        if (++attempts == 2) return true;
        progress(GitHubMsiStatus::Cancelled, 0);
        return false;
    };
    ClientUpdateDiscoveryController msi(config);
    msi.checkDue();
    settle(msi);
    expect(msi.canInstallMsi() && attempts == 0, "MSI update needs an explicit action");
    unsigned launched = 0;
    QObject::connect(&msi, &ClientUpdateDiscoveryController::msiLaunched, &msi, [&] { ++launched; });
    QStringList statuses;
    QObject::connect(&msi, &ClientUpdateDiscoveryController::changed, &msi, [&] { statuses.append(msi.updateStatus()); });
    msi.startMsiUpdate();
    settle(msi);
    expect(msi.updateStatus() == QStringLiteral("cancelled") && launched == 0 && attempts == 1,
        "UAC cancellation reports status and keeps the GUI open");
    expect(statuses.contains(QStringLiteral("checking")) && statuses.contains(QStringLiteral("confirming")),
        "progress phases reach the controller thread");
    msi.startMsiUpdate();
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!launched && std::chrono::steady_clock::now() < deadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        std::this_thread::sleep_for(1ms);
    }
    expect(launched == 1 && attempts == 2, "launch success requests installer handoff exactly once");
    msi.installerExitExpired();
    expect(msi.updateStatus() == QStringLiteral("launch_failed") && msi.canInstallMsi() && msi.canCheck(),
        "an expired handoff must offer the update again");
    msi.startMsiUpdate();
    settle(msi);
    expect(attempts == 3 && launched == 1, "the update must be repeatable after an expired handoff");
}

void githubQuitCancelsBeforeElevation()
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto config = githubOptions(directory, clock, requests, githubSample());
    config.assetKind = GitHubAssetKind::WindowsMsi;
    config.updatesDirectory = directory.path();
    std::atomic_bool downloading{false};
    std::atomic_bool stopObserved{false};
    std::atomic_uint launches{0};
    config.installMsi = [&](const QString&, const GitHubReleaseAsset&, std::stop_token stop,
                            GitHubMsiProgress, GitHubMsiHandoff handoff) {
        downloading = true;
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!stop.stop_requested() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(1ms);
        stopObserved = stop.stop_requested();
        return handoff([&] { ++launches; return true; });
    };
    ClientUpdateDiscoveryController controller(config);
    controller.checkDue();
    settle(controller);
    controller.startMsiUpdate();
    const auto deadline = std::chrono::steady_clock::now() + 1s;
    while (!downloading && std::chrono::steady_clock::now() < deadline) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        std::this_thread::sleep_for(1ms);
    }
    expect(downloading, "fake download entered the worker");
    controller.cancelForQuit();
    settle(controller);
    expect(stopObserved && launches == 0, "Quit stops the update worker and refuses elevation before starting the launcher");
    controller.startMsiUpdate();
    expect(!controller.busy(), "pending Quit cannot start another update");
}

// An offer found before a newer release came out: Update installs the newer one.
void githubUpdateInstallsTheLatestRelease()
{
    const auto sample = githubSample();
    auto newer = QString::fromStdString(sample).replace(QStringLiteral("0.6.11"), QStringLiteral("0.6.12")).toStdString();
    auto withoutInstaller = QJsonDocument::fromJson(QByteArray::fromStdString(newer)).object();
    withoutInstaller.insert(QStringLiteral("assets"), QJsonArray{});
    struct Case {
        const char* name;
        UpdateFeedFetchResult answer;
        QString installed;
        QString offered;
    };
    const std::vector<Case> cases{
        {"newer release", {newer}, QStringLiteral("Devour-0.6.12-Windows-AMD64.msi"), QStringLiteral("0.6.12")},
        {"same release", {sample}, QStringLiteral("Devour-0.6.11-Windows-AMD64.msi"), QStringLiteral("0.6.11")},
        {"no answer", {{}, QStringLiteral("network_error")}, QStringLiteral("Devour-0.6.11-Windows-AMD64.msi"),
            QStringLiteral("0.6.11")},
        {"damaged answer", {"{}"}, QStringLiteral("Devour-0.6.11-Windows-AMD64.msi"), QStringLiteral("0.6.11")},
        {"no installer yet", {QJsonDocument(withoutInstaller).toJson().toStdString()}, {}, QStringLiteral("0.6.12")},
        {"withdrawn", {R"({"tag_name":"v0.6.2","draft":false,"prerelease":false})"}, {}, {}},
    };
    // Another Devour process writes its schedule at this very moment, keeps it
    // locked until the answer is handled, or the file cannot be written.
    enum class Schedule { Busy, Locked, ReadOnly };
    for (const auto schedule : {Schedule::Busy, Schedule::Locked, Schedule::ReadOnly}) for (const auto& item : cases) {
        QTemporaryDir directory;
        Clock clock;
        std::atomic<unsigned> requests{0};
        auto config = githubOptions(directory, clock, requests, {});
        config.assetKind = GitHubAssetKind::WindowsMsi;
        config.updatesDirectory = directory.path();
        std::promise<void> handled;
        const auto release = handled.get_future().share();
        std::atomic<bool> online{true};
        std::jthread neighbour;
        config.fetch = [&](const devour::client::PolicyUpdateFeed&, std::stop_token) {
            if (++requests != 2) return online ? UpdateFeedFetchResult{sample}
                : UpdateFeedFetchResult{{}, QStringLiteral("network_error")};
            if (schedule == Schedule::ReadOnly) {
                (void)QFile::setPermissions(config.settingsPath, QFileDevice::ReadOwner | QFileDevice::ReadUser);
                return item.answer;
            }
            const auto held = std::make_shared<std::promise<void>>();
            neighbour = std::jthread([held, release, schedule, path = config.settingsPath] {
                QLockFile lock(path + ".discovery-lock");
                (void)lock.tryLock(0);
                held->set_value();
                if (schedule == Schedule::Busy) std::this_thread::sleep_for(30ms);
                else (void)release.wait_for(5s);
            });
            held->get_future().wait();
            return item.answer;
        };
        QStringList installed;
        config.installMsi = [&](const QString&, const GitHubReleaseAsset& asset, std::stop_token,
                                GitHubMsiProgress progress, GitHubMsiHandoff) {
            installed.append(asset.name);
            progress(GitHubMsiStatus::Cancelled, 0);
            return false;
        };
        ClientUpdateDiscoveryController controller(config);
        controller.checkDue();
        settle(controller);
        clock.advance(1h);
        expect(requests == 1 && controller.version() == QStringLiteral("0.6.11"), item.name);
        controller.startMsiUpdate();
        expect(controller.busy() && controller.updateStatus() == QStringLiteral("downloading"), item.name);
        settle(controller);
        expect(requests == 2 && controller.version() == item.offered, item.name);
        expect(installed == (item.installed.isEmpty() ? QStringList{} : QStringList{item.installed}), item.name);
        expect(!item.installed.isEmpty() || controller.updateStatus().isEmpty(), item.name);
        // An answer that could not be saved is an answer: the check did not fail.
        expect(controller.checkState() == (item.name == std::string_view("damaged answer") ? "failed"
            : item.offered.isEmpty() ? "current" : "available"), item.name);
        // The answer stands although the file still names the older offer.
        handled.set_value();
        if (neighbour.joinable()) neighbour.join();
        online = false;
        clock.advance(1min);
        controller.checkNow();
        settle(controller);
        expect(controller.version() == item.offered && controller.checkState() == "failed", item.name);
        // The next answer that can be saved replaces it.
        (void)QFile::setPermissions(config.settingsPath, QFileDevice::ReadOwner | QFileDevice::WriteOwner |
            QFileDevice::ReadUser | QFileDevice::WriteUser);
        online = true;
        controller.checkNow();
        settle(controller);
        expect(controller.version() == QStringLiteral("0.6.11") && controller.errorCode() == QStringLiteral("none"), item.name);
        // The outcome of one release is not shown beside another, nor while
        // the next check runs.
        const auto outcome = item.installed.contains(QStringLiteral("0.6.11"))
            ? QStringLiteral("cancelled") : QString{};
        expect(controller.updateStatus() == outcome, item.name);
        clock.advance(1min);
        controller.checkNow();
        expect(controller.busy() && controller.updateStatus() == outcome, item.name);
        settle(controller);
    }
    // Quit while GitHub is still being asked: nothing is downloaded.
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    std::atomic_uint installs{0};
    auto config = githubOptions(directory, clock, requests, {});
    config.assetKind = GitHubAssetKind::WindowsMsi;
    config.updatesDirectory = directory.path();
    config.fetch = [&](const devour::client::PolicyUpdateFeed&, std::stop_token stop) {
        if (++requests == 1) return UpdateFeedFetchResult{sample};
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        while (!stop.stop_requested() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(1ms);
        return UpdateFeedFetchResult{newer};
    };
    config.installMsi = [&](const auto&, const auto&, auto, auto, auto) { ++installs; return true; };
    ClientUpdateDiscoveryController controller(config);
    controller.checkDue();
    settle(controller);
    controller.startMsiUpdate();
    controller.cancelForQuit();
    settle(controller);
    expect(requests == 2 && installs == 0, "Quit during the last look at GitHub downloads nothing");
}

class AssetReply final : public QNetworkReply {
public:
    AssetReply(const QNetworkRequest& request, QByteArray body, const QUrl& redirect)
        : body_(std::move(body))
    {
        setRequest(request);
        setUrl(request.url());
        setAttribute(QNetworkRequest::HttpStatusCodeAttribute, redirect.isEmpty() ? 200 : 302);
        if (!redirect.isEmpty()) setAttribute(QNetworkRequest::RedirectionTargetAttribute, redirect);
        open(QIODevice::ReadOnly | QIODevice::Unbuffered);
        QTimer::singleShot(0, this, [this] {
            emit readyRead();
            if (!isFinished()) { setFinished(true); emit finished(); }
        });
    }
    void abort() override {
        if (isFinished()) return;
        setError(QNetworkReply::OperationCanceledError, QStringLiteral("aborted"));
        setFinished(true);
        emit finished();
    }
    qint64 bytesAvailable() const override { return body_.size() + QNetworkReply::bytesAvailable(); }

protected:
    qint64 readData(char* data, qint64 maximum) override {
        const auto length = qMin(maximum, static_cast<qint64>(body_.size()));
        if (length == 0) return -1;
        std::memcpy(data, body_.constData(), static_cast<std::size_t>(length));
        body_.remove(0, length);
        return length;
    }

private:
    QByteArray body_;
};

class AssetManager final : public QNetworkAccessManager {
public:
    AssetManager(QByteArray body, QUrl redirect, unsigned& requests)
        : body_(std::move(body)), redirect_(std::move(redirect)), requests_(requests) {}

protected:
    QNetworkReply* createRequest(Operation, const QNetworkRequest& request, QIODevice*) override {
        ++requests_;
        const auto next = requests_ == 1 ? redirect_ : QUrl{};
        return new AssetReply(request, next.isEmpty() ? body_ : QByteArray{}, next);
    }

private:
    QByteArray body_;
    QUrl redirect_;
    unsigned& requests_;
};

void githubMsiStreamingAndRedirects()
{
    const auto hash = QCryptographicHash::hash("fixture", QCryptographicHash::Sha256);
    const GitHubReleaseAsset asset{QStringLiteral("Devour-0.6.11-Windows-AMD64.msi"),
        QUrl(QStringLiteral("https://github.com/SkivHisink/devour/releases/download/v0.6.11/Devour-0.6.11-Windows-AMD64.msi")),
        7, hash};
    const QUrl valid(QStringLiteral("https://release-assets.githubusercontent.com/file?ticket=1"));
    expect(allowGitHubAssetRedirect(valid, 4) && !allowGitHubAssetRedirect(valid, 5), "five hops at most");
    for (const auto* target : {"http://github.com/file", "https://github.com.attacker.test/file",
            "https://user@github.com/file", "https://github.com:444/file", "https://github.com/file#test"}) {
        expect(!allowGitHubAssetRedirect(QUrl(QString::fromLatin1(target)), 0), "unsafe redirects are refused");
    }
    QTemporaryDir directory;
    const auto oldName = directory.filePath(QStringLiteral("Devour-0.6.10-Windows-AMD64.msi"));
    QFile old(oldName);
    expect(old.open(QIODevice::WriteOnly), "stale fixture created");
    old.close();
    for (const auto& [body, redirect, succeed, count] : {
            std::tuple<QByteArray, QUrl, bool, unsigned>{"fixture", valid, true, 2},
            {"fixtures", {}, false, 1}, {"fix", {}, false, 1}, {"damaged", {}, false, 1},
            {"fixture", QUrl(QStringLiteral("https://wrong.test/file")), false, 1}}) {
        unsigned requests = 0;
        const auto path = downloadGitHubMsi(directory.path(), asset, {}, [](auto, int) {},
            [&] { return std::make_unique<AssetManager>(body, redirect, requests); });
        expect((!path.isEmpty()) == succeed && requests == count, "size, hash and redirect bound gate completion");
        expect(!QFileInfo::exists(oldName) &&
            !QFileInfo::exists(directory.filePath(asset.name + QStringLiteral(".part"))),
            "stale files and partials are cleaned");
        if (succeed) {
            QFile file(path);
            expect(file.open(QIODevice::ReadOnly) && verifyGitHubAsset(file, asset, {}),
                "renamed file passes independent verification");
            file.close();
            expect(file.open(QIODevice::WriteOnly | QIODevice::Truncate) && file.write("damaged") == 7,
                "same-size tampering fixture");
            file.close();
            expect(file.open(QIODevice::ReadOnly) && !verifyGitHubAsset(file, asset, {}),
                "prelaunch rehash refuses same-size tampering");
            file.close();
            expect(file.remove(), "fixture cleanup");
        }
    }
}

void liveGitHubRelease(const QString& expectedVersion)
{
    QTemporaryDir directory;
    ClientUpdateDiscoveryOptions configuration;
    configuration.settingsPath = directory.filePath(QStringLiteral("live-github.ini"));
    configuration.installedVersion = "0.1.0";
    configuration.checkGitHubReleases = true;
    ClientUpdateDiscoveryController controller(configuration);
    controller.checkDue();
    settle(controller, 30s);
    expect(controller.available() && controller.version() == expectedVersion && controller.errorCode() == "none",
        "configured transport discovers the expected stable release from GitHub");
}
} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"verified offer and explicit action", verifiedOfferAndExplicitAction},
        {"daily failure and restart budget", dailyAttemptsSurviveFailureAndRestart},
        {"steady clock and future persisted time", processSteadyClockAndFutureTimestampAreConservative},
        {"authority and network admission", authorityAndNetworkAdmission},
        {"invalid and non-new release rejection", invalidAndNonNewReleasesNeverOffer},
        {"policy and release expiry without network", policyAndReleaseExpiryRevokeWithoutNetwork},
        {"observed release restart and replay rejection", observedReleaseSurvivesRestartAndRejectsReplay},
        {"stale worker invalidation", staleWorkerAndChangedScopeCannotPublish},
        {"global budget across accounts and processes", globalBudgetAcrossAccountsAndProcesses},
        {"broken schedule and lock fail closed", brokenScheduleAndLockFailClosed},
        {"source and redirect URL validation", sourceAndRedirectValidationIsOffline},
        {"fresh worker dispatcher before transport admission", freshWorkerCreatesDispatcherBeforeTransportAdmission},
        {"0.6.2 detects a stable 0.6.3 update", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.6.3")); }},
        {"0.6.2 detects a stable 0.6.4 update", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.6.4")); }},
        {"GitHub compares versions numerically", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.6.10")); }},
        {"0.6.11 detects a stable 0.7.0 update", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.7.0"), "0.6.11"); }},
        {"0.7.0 detects a stable 0.7.1 update", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.7.1"), "0.7.0"); }},
        {"0.7.1 detects a stable 0.7.2 update", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.7.2"), "0.7.1"); }},
        {"0.7.2 detects a stable 0.7.3 update", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.7.3"), "0.7.2"); }},
        {"0.7.3 detects a stable 0.7.4 update", [] { gitHubAutomaticallyChecksAndRestoresNewerRelease(QStringLiteral("0.7.4"), "0.7.3"); }},
        {"GitHub release is noticed after start and while running", gitHubNoticesANewReleaseSoonAfterStartAndWhileRunning},
        {"announced GitHub release is found within minutes", gitHubAnnouncedVersionIsFoundWithinMinutes},
        {"GitHub requested check ignores only the schedule", gitHubRequestedCheckIgnoresTheScheduleOnly},
        {"GitHub schedule survives damage and clock correction", gitHubScheduleSurvivesDamageAndClockCorrection},
        {"0.7.4 rejects older stable tags", gitHubDoesNotOfferSupersededReleases},
        {"GitHub rejects unsupported release metadata", gitHubRejectsDraftsPreviewsAndNoncanonicalTags},
        {"GitHub failed refresh and cached offer expiry", gitHubRefreshFailureKeepsOfferOnlyUntilExpiry},
        {"GitHub repeated failure keeps the offer", gitHubRepeatedFailureKeepsTheOffer},
        {"configured keys retain signed discovery", configuredSigningKeysRetainSignedDiscovery},
    };
    tests.emplace_back("GitHub DEB and Android APK assets survive cache reload", githubPlatformAssetsAndCache);
    tests.emplace_back("GitHub malformed installer assets retain release link", githubInvalidAssetsFallBack);
    tests.emplace_back("GitHub MSI cancellation and success handoff", githubMsiCancellationAndLaunchSignals);
    tests.emplace_back("GitHub MSI Quit cancels before elevation", githubQuitCancelsBeforeElevation);
    tests.emplace_back("GitHub MSI update installs the latest release", githubUpdateInstallsTheLatestRelease);
    tests.emplace_back("GitHub MSI byte verification, redirects and partial cleanup", githubMsiStreamingAndRedirects);
    if (const auto expected = qEnvironmentVariable("DEVOUR_TEST_PUBLIC_GITHUB_STABLE_VERSION"); !expected.isEmpty()) {
        tests.emplace_back("public GitHub stable release transport", [expected] { liveGitHubRelease(expected); });
    }
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
