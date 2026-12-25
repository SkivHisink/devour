#include "app/ApplicationController.h"
#include "app/ClientLifecycleController.h"
#include "profile/SigningTrustConfiguration.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QTemporaryDir>
#include <QThread>
#include <atomic>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>

namespace {
using namespace std::chrono_literals;
using namespace devour;
constexpr auto Device = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

void expect(bool value, const char* message)
{
    if (!value) throw std::runtime_error(message);
}

template<class Predicate> void waitFor(Predicate predicate)
{
    QElapsedTimer timer;
    timer.start();
    while (!predicate() && timer.elapsed() < 3000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        QThread::msleep(2);
    }
    expect(predicate(), "offline lifecycle bridge timed out");
}

struct State {
    std::mutex mutex;
    app::ClientPolicySnapshot policy;
    std::atomic<int> policyReads{0};
};

class Runtime final : public app::IClientLifecycleRuntime {
public:
    explicit Runtime(std::shared_ptr<State> state) : state_(std::move(state)) {}
    app::ClientLifecycleSnapshot bootstrap() override
    {
        return {.state = client::EnrollmentState::EnrolledOffline,
            .credentialIdentityEvaluated = true, .enrolledDeviceId = Device};
    }
    app::ClientLifecycleSnapshot observe() override { return bootstrap(); }
    bool policyRefreshEnabled() const noexcept override { return true; }
    app::ClientPolicySnapshot loadCachedPolicy() override
    {
        const std::lock_guard lock(state_->mutex);
        return state_->policy;
    }
    app::ClientPolicySnapshot refreshPolicy() override
    {
        ++state_->policyReads;
        return loadCachedPolicy();
    }
private:
    std::shared_ptr<State> state_;
};

app::ClientPolicySnapshot freshPolicy()
{
    app::ClientPolicySnapshot policy;
    policy.available = true;
    policy.fresh = true;
    policy.expiresAt = std::chrono::system_clock::now() + 1h;
    policy.freshnessDeadline = std::chrono::steady_clock::now() + 1h;
    policy.updateFeed = client::PolicyUpdateFeed{
        "https://releases.example.com/feed.json", "https://releases.example.com/releases", {}};
    policy.updateDeviceId = Device;
    return policy;
}

void runCase(app::ClientPolicySnapshot policy, bool allowed, bool observational = false)
{
    QTemporaryDir temp;
    expect(temp.isValid(), "temporary directory");
    auto state = std::make_shared<State>();
    state->policy = std::move(policy);
    std::atomic<int> requests{0};
    int browserCalls = 0;
    app::ApplicationController controller([state] { return std::make_unique<Runtime>(state); });
    app::ClientUpdateDiscoveryOptions options;
    options.settingsPath = temp.filePath("attempt.ini");
    options.installedVersion = "0.3.46";
    options.expectedChannel = "stable";
    // Public fixture authority only; no signing secret is loaded or used.
    options.trustedUpdateKeys = profile::trustedSigningKeysFromConfiguration(
        "rb-update-fixture", "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664");
    options.fetch = [&requests](const client::PolicyUpdateFeed& source, std::stop_token) {
        expect(source.url == "https://releases.example.com/feed.json", "exact signed source projection");
        ++requests;
        return app::UpdateFeedFetchResult{{}, QStringLiteral("offline")};
    };
    options.openUrl = [&browserCalls](const QUrl&) { ++browserCalls; return true; };
    controller.configureUpdateDiscovery(std::move(options));
    auto* discovery = qobject_cast<app::ClientUpdateDiscoveryController*>(controller.updateDiscoveryController());
    expect(discovery != nullptr, "production QML property has a discovery controller");
    controller.startClientLifecycle(observational);
    waitFor([&] { return !controller.clientLifecycleBusy() && !controller.clientPolicyBusy() &&
        (observational || state->policyReads.load() > 0); });
    if (allowed) waitFor([&] { return requests.load() == 1 && !discovery->busy(); });
    for (int index = 0; index < 5; ++index) {
        discovery->checkDue();
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    }
    expect(requests == (allowed ? 1 : 0), "only fresh matching signed policy may fetch, at most once");
    expect(!discovery->available() && !discovery->openReleasePage() && browserCalls == 0,
        "failed discovery cannot offer or open an update");
    controller.setWindowVisible(false);
    discovery->checkDue();
    expect(requests == (allowed ? 1 : 0), "tray transition does not reset daily budget");
}

void expiredPolicyRenewalRetainsVerifiedOffer()
{
    QTemporaryDir temp;
    expect(temp.isValid(), "temporary directory");
    auto state = std::make_shared<State>();
    state->policy = freshPolicy();
    std::atomic<int> requests{0};
    app::ApplicationController controller([state] { return std::make_unique<Runtime>(state); });
    app::ClientUpdateDiscoveryOptions options;
    options.settingsPath = temp.filePath("attempt.ini");
    options.installedVersion = "0.3.46";
    options.expectedChannel = "stable";
    options.wallNow = [] { return std::chrono::sys_days(std::chrono::year{2026}/10/10); };
    options.trustedUpdateKeys = profile::trustedSigningKeysFromConfiguration(
        "fixture.update", "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664");
    QFile fixture(QString::fromUtf8(DEVOUR_W1_FIXTURE_DIR) + "/update-release-golden.json");
    expect(fixture.open(QIODevice::ReadOnly), "signed public fixture");
    options.fetch = [document = fixture.readAll().toStdString(), &requests]
        (const client::PolicyUpdateFeed&, std::stop_token) {
        ++requests;
        return app::UpdateFeedFetchResult{document, QStringLiteral("none")};
    };
    controller.configureUpdateDiscovery(std::move(options));
    auto* discovery = qobject_cast<app::ClientUpdateDiscoveryController*>(controller.updateDiscoveryController());
    auto* lifecycle = controller.findChild<app::ClientLifecycleController*>();
    expect(discovery && lifecycle, "production child controllers");
    controller.startClientLifecycle();
    waitFor([&] { return discovery->available() && !controller.clientPolicyBusy(); });
    expect(requests == 1, "initial offer uses one fetch");
    {
        const std::lock_guard lock(state->mutex);
        state->policy.freshnessDeadline = std::chrono::steady_clock::now() - 1s;
    }
    lifecycle->refreshPolicy();
    waitFor([&] { return !controller.clientPolicyBusy() && !discovery->available(); });
    expect(lifecycle->updateDiscoveryPolicy().updateFeed.has_value(),
        "expired policy retains identity without fetch authority");
    {
        const std::lock_guard lock(state->mutex);
        state->policy = freshPolicy();
    }
    lifecycle->refreshPolicy();
    waitFor([&] { return !controller.clientPolicyBusy() && discovery->available(); });
    expect(requests == 1, "renewal restores offer without spending daily budget");
    {
        const std::lock_guard lock(state->mutex);
        state->policy.updateFeed.reset();
    }
    lifecycle->refreshPolicy();
    waitFor([&] { return !controller.clientPolicyBusy() && !discovery->available(); });
    expect(!lifecycle->updateDiscoveryPolicy().updateFeed && !discovery->openReleasePage(),
        "explicit signed removal revokes retained offer");
}

void announcedVersionReachesTheReleaseCheck()
{
    QTemporaryDir temp;
    expect(temp.isValid(), "temporary directory");
    auto state = std::make_shared<State>();
    state->policy = freshPolicy();
    state->policy.updateFeed.reset(); // The live operator policy has no feed.
    state->policy.recommendedVersion = "0.2.0";
    std::atomic<int> requests{0};
    auto elapsed = std::make_shared<std::atomic<int>>(0);
    const auto wall = std::chrono::system_clock::now();
    const auto steady = std::chrono::steady_clock::now();
    app::ApplicationController controller([state] { return std::make_unique<Runtime>(state); });
    app::ClientUpdateDiscoveryOptions options;
    options.settingsPath = temp.filePath("attempt.ini");
    options.installedVersion = "0.7.2";
    options.checkGitHubReleases = true;
    options.wallNow = [wall, elapsed] { return wall + std::chrono::minutes(elapsed->load()); };
    options.steadyNow = [steady, elapsed] { return steady + std::chrono::minutes(elapsed->load()); };
    options.fetch = [&requests](const client::PolicyUpdateFeed&, std::stop_token) {
        return app::UpdateFeedFetchResult{++requests == 1
            ? R"({"tag_name":"v0.7.2","draft":false,"prerelease":false})"
            : R"({"tag_name":"v0.7.3","draft":false,"prerelease":false})", QStringLiteral("none")};
    };
    controller.configureUpdateDiscovery(std::move(options));
    auto* discovery = qobject_cast<app::ClientUpdateDiscoveryController*>(controller.updateDiscoveryController());
    auto* lifecycle = controller.findChild<app::ClientLifecycleController*>();
    expect(discovery && lifecycle, "production child controllers");
    controller.startClientLifecycle();
    waitFor([&] { return requests.load() == 1 && !discovery->busy() && state->policyReads.load() > 0 &&
        !controller.clientPolicyBusy(); });
    *elapsed = 20;
    lifecycle->refreshPolicy();
    waitFor([&] { return !controller.clientPolicyBusy(); });
    expect(requests == 1 && !discovery->available(), "an old recommended version caused a check");
    {
        const std::lock_guard lock(state->mutex);
        state->policy.recommendedVersion = "0.7.3";
        state->policy.updateRecommended = true;
    }
    lifecycle->refreshPolicy();
    waitFor([&] { return discovery->available() && !discovery->busy(); });
    expect(requests == 2 && discovery->version() == QStringLiteral("0.7.3"),
        "the operator's recommended version did not bring the update offer");
    const auto recommend = [&](const char* version, const bool recommended) {
        {
            const std::lock_guard lock(state->mutex);
            state->policy.recommendedVersion = version;
            state->policy.updateRecommended = recommended;
        }
        lifecycle->refreshPolicy();
        waitFor([&] { return !controller.clientPolicyBusy() && !discovery->busy(); });
    };
    *elapsed = 40;
    recommend("0.7.4", true);
    waitFor([&] { return requests.load() == 3 && !discovery->busy(); });
    recommend("0.7.3", false);
    *elapsed = 60;
    discovery->checkDue();
    waitFor([&] { return !discovery->busy(); });
    expect(requests == 3, "a withdrawn recommendation was still looked for");
}
}

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    try {
        runCase(freshPolicy(), true);
        auto policy = freshPolicy(); policy.restricted = true;
        runCase(policy, true); // Updating remains possible for an obsolete client.
        policy = freshPolicy(); policy.updateFeed.reset(); runCase(policy, false);
        policy = freshPolicy(); policy.trustError = client::SignedPolicyError::BadSignature; runCase(policy, false);
        policy = freshPolicy(); policy.cacheError = profile::ManifestCacheError::WriteFailure; runCase(policy, false);
        policy = freshPolicy(); policy.updateDeviceId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"; runCase(policy, false);
        policy = freshPolicy(); policy.expiresAt = std::chrono::system_clock::now() - 1s; runCase(policy, false);
        policy = freshPolicy(); policy.freshnessDeadline = std::chrono::steady_clock::now() - 1s; runCase(policy, false);
        runCase(freshPolicy(), false, true);
        expiredPolicyRenewalRetainsVerifiedOffer();
        announcedVersionReachesTheReleaseCheck();
        std::cout << "11/11 update discovery bridge cases passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
