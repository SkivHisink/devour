#include "app/ClientLifecycleController.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "The A1 runtime consumer must compile with QtCore/Network only"
#endif

namespace {

using namespace devour;
using namespace std::chrono_literals;

void expect(const bool condition, const char* const message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Observation final {
    const std::thread::id mainThread{std::this_thread::get_id()};
    std::atomic<unsigned> factories{0U};
    std::atomic<unsigned> bootstraps{0U};
    std::atomic<unsigned> destructions{0U};
    std::atomic<unsigned> optionalCalls{0U};
    std::mutex threadMutex;
    std::thread::id factoryThread;
    std::thread::id bootstrapThread;
    std::thread::id destructionThread;
};

// This is an in-memory dependency at the production lifecycle boundary. It
// never constructs a platform composition, transport, secure store or agent.
// Every optional effect is a counted trap, so an accidental call cannot reach
// the machine or be hidden by an unavailable/default virtual implementation.
class IdleRuntime final : public app::IClientLifecycleRuntime {
public:
    explicit IdleRuntime(std::shared_ptr<Observation> observation)
        : observation_(std::move(observation)) { }

    ~IdleRuntime() override
    {
        const std::lock_guard lock(observation_->threadMutex);
        observation_->destructionThread = std::this_thread::get_id();
        ++observation_->destructions;
    }

    app::ClientLifecycleSnapshot bootstrap() override
    {
        const std::lock_guard lock(observation_->threadMutex);
        observation_->bootstrapThread = std::this_thread::get_id();
        ++observation_->bootstraps;
        return {.state = client::EnrollmentState::Unenrolled};
    }

    bool policyRefreshEnabled() const noexcept override { return false; }
    bool metadataRefreshEnabled() const noexcept override { return false; }
    bool signedSubscriptionRefreshEnabled() const noexcept override { return false; }
    bool diagnosticsEnabled() const noexcept override { return false; }
    bool catalogRefreshEnabled() const noexcept override { return false; }
    bool profileRefreshEnabled() const noexcept override { return false; }
    bool exitsRefreshEnabled() const noexcept override { return false; }
    bool catalogRefreshStatePersistenceEnabled() const noexcept override { return false; }

    app::ClientLifecycleSnapshot observe() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot restageCachedProfile() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot abandonPendingEnrollment() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot activate(const std::string&) override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot activateReplacement(const std::string&) override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot recover() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot deactivate() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot cancelDeactivation() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot refreshProfile() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot importProfile(const std::string&) override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientPolicySnapshot loadCachedPolicy() override { return trap<app::ClientPolicySnapshot>(); }
    app::ClientPolicySnapshot refreshPolicy() override { return trap<app::ClientPolicySnapshot>(); }
    app::ClientMetadataSnapshot loadCachedMetadata(std::string_view) override { return trap<app::ClientMetadataSnapshot>(); }
    app::ClientMetadataSnapshot refreshMetadata(std::string_view) override { return trap<app::ClientMetadataSnapshot>(); }
    app::ClientSubscriptionResourceSnapshot loadCachedSubscriptionMetadata() override
    { return trap<app::ClientSubscriptionResourceSnapshot>(); }
    app::ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override
    { return trap<app::ClientSubscriptionResourceSnapshot>(); }
    app::ClientSubscriptionResourceSnapshot revalidateSubscriptionMetadata() override
    { return trap<app::ClientSubscriptionResourceSnapshot>(); }
    app::ClientDevicesResourceSnapshot executeDevices(const app::ClientDeviceCommand&) override
    { return trap<app::ClientDevicesResourceSnapshot>(); }
    client::ClientApiResult<client::LocalNetworks> executeLocalNetworks(const client::LocalNetworkCommand&) override
    { return trap<client::ClientApiResult<client::LocalNetworks>>(); }
    app::ClientPairingResult executePairing(app::ClientPairingOperation, const std::string&) override
    { return trap<app::ClientPairingResult>(); }
    agent::ProtectionSnapshot protectionStatus() override { return trap<agent::ProtectionSnapshot>(); }
    agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation, agent::ProtectionMutation,
        const std::string&) override { return trap<agent::ProtectionSnapshot>(); }
    void setDiagnosticsContext(const app::DiagnosticUiFence&, diagnostics::LocalDiagnosticProtocol) override
    { ++observation_->optionalCalls; }
    app::DiagnosticUiSnapshot loadSavedDiagnostics(const app::DiagnosticUiFence&) override
    { return trap<app::DiagnosticUiSnapshot>(); }
    app::DiagnosticUiSnapshot executeDiagnosticsCommand(const app::DiagnosticUiCommand&,
        const client::ClientApiRequestControl&) override { return trap<app::DiagnosticUiSnapshot>(); }
    bool recordConnectionProfileFailure(const agent::LocalAgentVpnProfileBinding&) override
    { return trap<bool>(); }
    std::optional<client::SubscriptionStatus> refreshSubscription() override
    { return trap<std::optional<client::SubscriptionStatus>>(); }
    std::optional<client::DeviceExits> refreshExits() override
    { return trap<std::optional<client::DeviceExits>>(); }
    client::ClientApiResult<client::DeviceExits> selectExit(const std::string&) override
    { return trap<client::ClientApiResult<client::DeviceExits>>(); }
    client::ClientApiResult<client::DeviceExits> selectExitThroughEntry(const std::string&) override
    { return trap<client::ClientApiResult<client::DeviceExits>>(); }
    client::SignedProfileImportDocument offlineProfileRequest() override
    { return trap<client::SignedProfileImportDocument>(); }
    app::CatalogRefreshSnapshot refreshCatalog() override { return trap<app::CatalogRefreshSnapshot>(); }
    app::CatalogRefreshSnapshot loadCachedCatalog() override { return trap<app::CatalogRefreshSnapshot>(); }
    client::CatalogRefreshStateLoad loadCatalogRefreshState() override
    { return trap<client::CatalogRefreshStateLoad>(); }
    client::CatalogRefreshStateStoreError saveCatalogRefreshState(const client::CatalogRefreshState&) override
    { return trap<client::CatalogRefreshStateStoreError>(); }

private:
    template <typename Value> Value trap()
    {
        ++observation_->optionalCalls;
        return {};
    }

    std::shared_ptr<Observation> observation_;
};

bool waitUntil(const std::function<bool()>& predicate)
{
    QElapsedTimer deadline;
    deadline.start();
    while (!predicate() && deadline.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        std::this_thread::sleep_for(1ms);
    }
    return predicate();
}

void checkIdleCycle(const unsigned cycle)
{
    const auto observed = std::make_shared<Observation>();
    {
        app::ClientLifecycleController controller([observed] {
            {
                const std::lock_guard lock(observed->threadMutex);
                observed->factoryThread = std::this_thread::get_id();
                ++observed->factories;
            }
            return std::make_unique<IdleRuntime>(observed);
        });
        expect(controller.configured(), "the injected lifecycle must be configured");
        expect(controller.state() == QStringLiteral("idle") && !controller.busy(),
            "construction must leave the production controller idle");
        expect(observed->factories == 0U && observed->bootstraps == 0U,
            "construction must not invoke the runtime factory or bootstrap");

        unsigned bootstrapSignals = 0U;
        QObject::connect(&controller, &app::ClientLifecycleController::bootstrapFinished,
            &controller, [&bootstrapSignals] { ++bootstrapSignals; });
        controller.start(false);
        expect(waitUntil([&] {
            return bootstrapSignals == 1U && !controller.busy() &&
                controller.state() == QStringLiteral("unenrolled");
        }), "the production worker did not finish the inert bootstrap");
        expect(controller.error() == QStringLiteral("none"), "idle bootstrap reported a lifecycle error");
        expect(!controller.profileReady() && !controller.connectionProfile() &&
            controller.connectionCandidates().empty(), "idle bootstrap published a connection profile");
        expect(!controller.metadataEnabled() && !controller.subscriptionRefreshEnabled() &&
            !controller.diagnosticsEnabled(), "idle bootstrap enabled optional runtime work");

        // Allow queued continuations and ordinary timers a second event-loop
        // turn; startup must not turn this empty identity into optional work.
        QEventLoop idle;
        QTimer::singleShot(50, &idle, &QEventLoop::quit);
        idle.exec();
        expect(observed->factories == 1U && observed->bootstraps == 1U &&
            observed->destructions == 0U && observed->optionalCalls == 0U,
            "idle startup performed extra composition, bootstrap or optional effects");
        {
            const std::lock_guard lock(observed->threadMutex);
            expect(observed->factoryThread != observed->mainThread &&
                observed->bootstrapThread == observed->factoryThread,
                "factory and bootstrap must run on the same non-main lifecycle worker");
        }
    }
    expect(observed->factories == 1U && observed->bootstraps == 1U &&
        observed->destructions == 1U && observed->optionalCalls == 0U,
        "shutdown must synchronously destroy exactly one inert runtime without extra effects");
    {
        const std::lock_guard lock(observed->threadMutex);
        expect(observed->destructionThread == observed->factoryThread,
            "the runtime must be destroyed on the worker that created it");
    }
    QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    expect(observed->optionalCalls == 0U && observed->bootstraps == 1U,
        "a queued continuation survived controller shutdown");
    std::cout << "PASS headless idle cycle " << cycle
              << ": factory=1 bootstrap=1 destruction=1 optional=0 worker-affinity=preserved\n";
}

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("DevourCliA1Tests"));
    QCoreApplication::setApplicationName(QStringLiteral("HeadlessClientRuntime"));
    try {
        QTemporaryDir sandbox(QDir::tempPath() + QStringLiteral("/devour-cli-a1-headless-XXXXXX"));
        expect(sandbox.isValid(), "cannot create the settings sandbox below TEMP");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, sandbox.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, sandbox.path());
        expect(QDir::fromNativeSeparators(QSettings().fileName()).startsWith(sandbox.path() + QLatin1Char('/')),
            "default QSettings escaped the temporary sandbox");
        checkIdleCycle(1U);
        checkIdleCycle(2U);
        QSettings settings;
        settings.sync();
        expect(settings.status() == QSettings::NoError, "sandboxed settings failed to synchronize");
        std::cout << "PASS QCoreApplication construction, production lifecycle worker, repeated shutdown; no platform factory or optional effects\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& exception) {
        std::cerr << "FAIL headless client runtime: " << exception.what() << '\n';
        return EXIT_FAILURE;
    }
}
