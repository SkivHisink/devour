#include "app/ClientUpdateDiscoveryController.h"
#include "profile/SigningTrustConfiguration.h"

#include <QAbstractEventDispatcher>
#include <QCoreApplication>
#include <QEventLoop>
#include <QFile>
#include <QLockFile>
#include <QSettings>
#include <QTemporaryDir>
#include <atomic>
#include <fstream>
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

void gitHubAutomaticallyChecksAndRestoresNewerRelease(const QString& nextVersion)
{
    QTemporaryDir directory;
    Clock clock;
    std::atomic<unsigned> requests{0};
    auto configuration = githubOptions(directory, clock, requests, {});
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
    clock.advance(23h);
    {
        ClientUpdateDiscoveryController restarted(configuration);
        restarted.checkDue();
        expect(requests == 1 && restarted.available() && restarted.version() == nextVersion,
            "restart restores the offer and retains the daily request interval");
    }
    configuration.installedVersion = nextVersion.toStdString();
    ClientUpdateDiscoveryController upgraded(configuration);
    upgraded.checkDue();
    expect(requests == 1 && !upgraded.available(), "installed release suppresses the cached offer");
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
        {"GitHub rejects unsupported release metadata", gitHubRejectsDraftsPreviewsAndNoncanonicalTags},
        {"GitHub failed refresh and cached offer expiry", gitHubRefreshFailureKeepsOfferOnlyUntilExpiry},
        {"configured keys retain signed discovery", configuredSigningKeysRetainSignedDiscovery},
    };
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
