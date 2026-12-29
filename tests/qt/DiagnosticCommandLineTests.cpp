#include "app/ApplicationController.h"
#include "app/ClientLifecycleController.h"
#include "app/ClientLifecycleComposition.h"
#include "app/CommandLine.h"
#include "app/DesktopDiagnostics.h"
#include "app/SplitTunnelController.h"
#include "app/ResponsiveTunnelAgent.h"
#include "agent/ProtocolDescriptor.h"
#if defined(__linux__) && !defined(__ANDROID__)
#include "agent/linux/LinuxAgentIpcContract.h"
#endif
#include "diagnostics/DiagnosticLog.h"

#include <QCoreApplication>
#include <QElapsedTimer>
#include <QFile>
#include <QEvent>
#include <QEventLoop>
#include <QHostAddress>
#include <QHostInfo>
#include <QMetaObject>
#include <QPointer>
#include <QProcess>
#include <QTemporaryDir>
#include <QSettings>
#include <QTimer>
#include <QThread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include "ProtectionReconnectPipeFixture.h"
#endif

#include <nlohmann/json.hpp>

#include <filesystem>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void expect(const bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

std::filesystem::path nativePath(const QString& value)
{
#ifdef _WIN32
    return value.toStdWString();
#else
    return value.toStdString();
#endif
}

int probe(const QString& directory)
{
    qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/transcript.txt").toUtf8());
    expect(devour::diagnostics::start({.directory = nativePath(directory + "/events")}),
        "probe log could not start");
    int bootstrapCalls = 0;
    devour::app::ApplicationController controller(
        [&bootstrapCalls]() -> std::unique_ptr<devour::app::IClientLifecycleRuntime> {
            ++bootstrapCalls;
            return {};
        });
    const auto result = devour::app::runCommandLine(
        devour::app::parseCommandLine({"Devour", "--diagnostics"}), controller);
    devour::diagnostics::stop();
    expect(result == 0 && bootstrapCalls == 0, "diagnostics command invoked bootstrap or failed");
    return 0;
}

class CatalogRuntime final : public devour::app::IClientLifecycleRuntime {
public:
    CatalogRuntime(int& bootstrapCalls, const bool issuedProfile, const bool catalogReady = true,
        const bool restricted = false, const bool combinedExitFixture = false, const bool secondExitHasWireGuard = true,
        std::string singleProtocol = {})
        : bootstrapCalls_(bootstrapCalls), issuedProfile_(issuedProfile), catalogReady_(catalogReady), restricted_(restricted),
          combinedExitFixture_(combinedExitFixture), secondExitHasWireGuard_(secondExitHasWireGuard), singleProtocol_(std::move(singleProtocol)) {}
    bool policyRefreshEnabled() const noexcept override { return restricted_; }
    devour::app::ClientPolicySnapshot loadCachedPolicy() override
    { return {.available = true, .fresh = true, .restricted = restricted_,
        .expiresAt = std::chrono::system_clock::now() + std::chrono::hours(1)}; }
    devour::app::ClientLifecycleSnapshot bootstrap() override
    {
        ++bootstrapCalls_;
        return observe();
    }
    devour::app::ClientLifecycleSnapshot observe() override
    {
        devour::app::ClientLifecycleSnapshot snapshot{
            .state = devour::client::EnrollmentState::EnrolledOffline,
            .catalogSource = devour::client::CatalogSource::Network,
            .catalogProtocols = {"xray", "wireguard", "secret_sentinel_do_not_log", "amneziawg",
                "openvpn", "hysteria2"},
            .catalogEvaluated = true, .catalogReady = catalogReady_};
        if (issuedProfile_) {
            snapshot.connectionProfile = devour::agent::LocalAgentVpnProfileBinding{
                .profileId = "11111111-1111-4111-8111-111111111111",
                .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 42U};
            snapshot.connectionCandidates = {
                {.id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", .entryCode = "fixture_entry",
                    .protocol = "wg_adaptive", .priority = 100},
                {.id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", .entryCode = "fixture_entry",
                    .protocol = "xray_client", .priority = 90},
                {.id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc", .entryCode = "fixture_other",
                    .protocol = "wg_adaptive", .priority = 80}};
            snapshot.connectionPolicy = devour::failover::FailoverPolicy{};
            snapshot.profileReady = true;
            if (!singleProtocol_.empty()) {
                snapshot.connectionCandidates.resize(1U);
                snapshot.connectionCandidates.front().protocol = singleProtocol_;
            }
            if (combinedExitFixture_) {
                snapshot.connectionCandidates[1].entryCode = "fixture_other";
                snapshot.connectionCandidates[1].priority = 10;
                snapshot.connectionCandidates[2].priority = 20;
                if (!secondExitHasWireGuard_) snapshot.connectionCandidates.pop_back();
            }
        }
        return snapshot;
    }
    std::optional<devour::client::DeviceExits> refreshExits() override
    {
        if (!combinedExitFixture_) return std::nullopt;
        return devour::client::DeviceExits{.available = true, .current = selectedExit_,
            .options = {{.code = "entry-a", .region = "de", .label = "A", .entries = {"fixture_entry"}},
                {.code = "entry-b", .region = "de", .label = "B", .entries = {"fixture_other"}}}};
    }
    devour::client::ClientApiResult<devour::client::DeviceExits> selectExit(const std::string& code) override
    {
        if (code == "entry-c") {
            QThread::msleep(1350);
            return {.error = devour::client::ClientApiError::RequestInProgress,
                .problemCode = "request_in_progress"};
        }
        if (code == "entry-a" || code == "entry-b") selectedExit_ = code;
        return {.value = refreshExits()};
    }
private:
    int& bootstrapCalls_;
    bool issuedProfile_;
    bool catalogReady_;
    bool restricted_;
    bool combinedExitFixture_;
    bool secondExitHasWireGuard_;
    std::string singleProtocol_;
    std::string selectedExit_{"entry-a"};
};

int probeCatalog(const QString& directory, const bool statusOnly, const bool issuedProfile,
    const bool catalogReady = true)
{
    qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/catalog-transcript.txt").toUtf8());
    int bootstrapCalls = 0;
    devour::app::ApplicationController controller([&bootstrapCalls, issuedProfile, catalogReady] {
        return std::make_unique<CatalogRuntime>(bootstrapCalls, issuedProfile, catalogReady);
    });
    const auto result = devour::app::runCommandLine(devour::app::parseCommandLine(
        {"Devour", statusOnly ? "--status" : "--protocols"}), controller);
    expect(result == (statusOnly || issuedProfile ? 0 : 1) &&
        bootstrapCalls == (statusOnly ? 0 : 1),
        "catalog-only state passed issued-profile readiness or observational status changed");
    return 0;
}

void cliExitSwitchReportsProgressAndServerRefusal(const QString& directory)
{
    using namespace devour::app;
    const QString path = directory + "/exit-switch-transcript.txt";
    qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", path.toUtf8());
    int bootstrapCalls = 0;
    ApplicationController controller([&] {
        return std::make_unique<CatalogRuntime>(bootstrapCalls, true, true, false, true);
    });
    bool progressPublished = false;
    QObject::connect(&controller, &ApplicationController::exitSwitchProgressChanged,
        &controller, [&] {
            progressPublished |= controller.exitSwitchElapsedSeconds() >= 1 &&
                controller.exits().value("busy").toBool();
        });
    expect(runCommandLine(parseCommandLine({"Devour", "--select-exit", "entry-c"}), controller) == 1,
        "CLI reported a successful exit switch on a server refusal");
    QFile transcript(path);
    expect(transcript.open(QIODevice::ReadOnly), "exit switch transcript unavailable");
    const auto output = transcript.readAll();
    expect(progressPublished && controller.exitSwitchElapsedSeconds() == 0 &&
        controller.exits().value("error").toString() == "request_in_progress" &&
        output.contains(QStringLiteral("switching location\u2026 1 s").toUtf8()) &&
        output.contains("(request_in_progress)"),
        "controller or CLI lost exit switch progress or the server reason");
    std::cout << "[PASS] exit switch progress and server refusal survive lifecycle and CLI publication\n";
}

struct ServiceStopObservation {
    devour::agent::LocalAgentSessionResult disconnect;
    devour::agent::LocalAgentSessionResult release;
    devour::agent::LocalAgentSessionResult status;
    std::vector<std::string> commands;
    std::function<void()> onDisconnect;
    std::function<void()> onRelease;
    std::function<void()> onHeldOwnerDisconnect;
};

class SessionControlClient final : public devour::agent::ILocalAgentClient {
public:
    explicit SessionControlClient(ServiceStopObservation& observation) : observation_(observation) {}
    // These command-order cases intentionally exercise the legacy service.
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return true; }
    devour::agent::LocalAgentCapabilities capabilities() override { return {}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override { return {}; }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string key) override
    {
#if defined(__linux__) && !defined(__ANDROID__)
        if (key.starts_with(devour::agent::LinuxOwnerDisconnectKeyPrefix)) {
            expect(static_cast<bool>(observation_.onHeldOwnerDisconnect), "unexpected held-owner Disconnect");
            observation_.commands.push_back("owner-disconnect");
            observation_.onHeldOwnerDisconnect();
            return observation_.disconnect;
        }
#endif
        expect(key.starts_with("disconnect-session:")
#if defined(__linux__) && !defined(__ANDROID__)
            || key.starts_with(devour::agent::LinuxExplicitRecoveryDisconnectKeyPrefix)
#endif
            , "Stop used the wrong operation identity");
        observation_.commands.push_back("disconnect");
        if (observation_.onDisconnect) observation_.onDisconnect();
        return observation_.disconnect;
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string key) override
    {
        expect(key.starts_with("release-protection:"), "release used the wrong operation identity");
        observation_.commands.push_back("release");
        if (observation_.onRelease) observation_.onRelease();
        return observation_.release;
    }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    {
        observation_.commands.push_back("status");
        return observation_.status;
    }
private:
    ServiceStopObservation& observation_;
};

class SplitLease final : public devour::failover::IFailoverControllerLease {
public:
    devour::failover::FailoverControllerLeaseStatus tryAcquire() noexcept override
    { return devour::failover::FailoverControllerLeaseStatus::Acquired; }
    devour::failover::FailoverControllerLeaseStatus status() const noexcept override
    { return devour::failover::FailoverControllerLeaseStatus::Acquired; }
};
class SplitScope final : public devour::failover::INetworkScopeProvider {
public:
    devour::failover::NetworkScopeResult currentScope() override
    { return {.status = devour::failover::NetworkScopeStatus::Available, .scopeId = std::string(64U, 'a')}; }
};
class SplitNetworkEvents final : public devour::failover::INetworkChangeMonitor {
public:
    bool healthy() const noexcept override { return true; }
    devour::failover::NetworkChangeEvents consumeEvents() noexcept override { return {}; }
};
class SplitStateStore final : public devour::failover::IFailoverStateStore {
public:
    devour::failover::FailoverStateLoadResult load(const devour::failover::FailoverStateContext&) override
    {
        if (state_) return {.status = devour::failover::FailoverStateLoadStatus::Loaded, .revision = revision_, .state = state_};
        return {.status = devour::failover::FailoverStateLoadStatus::NotFound};
    }
    devour::failover::FailoverStateSaveResult save(const devour::failover::FailoverStateContext&,
        const std::uint64_t expected, const devour::failover::PersistedFailoverState& state) override
    {
        if (expected != revision_) return {.status = devour::failover::FailoverStateSaveStatus::Conflict, .revision = revision_};
        state_ = state;
        return {.status = devour::failover::FailoverStateSaveStatus::Saved, .revision = ++revision_};
    }
private:
    std::uint64_t revision_{0U};
    std::optional<devour::failover::PersistedFailoverState> state_;
};
class SplitSessionTime final : public devour::failover::IFailoverSessionTimeSource {
public:
    std::optional<devour::failover::FailoverSessionTimePoint> sample() const noexcept override
    { return devour::failover::FailoverSessionTimePoint{std::string(64U, 'b'), 1000000U}; }
};

devour::app::FailoverPersistenceRuntimeFactory splitPersistence()
{
    return [] {
        auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
        runtime->controllerLease = std::make_unique<SplitLease>();
        runtime->networkScopeProvider = std::make_unique<SplitScope>();
        runtime->networkChangeMonitor = std::make_unique<SplitNetworkEvents>();
        runtime->stateStore = std::make_unique<SplitStateStore>();
        runtime->sessionTimeSource = std::make_unique<SplitSessionTime>();
        return runtime;
    };
}

struct CliStartupDiscovery {
    std::atomic<int> statusReads{0};
    std::atomic<int> connects{0};
    std::atomic<int> disconnects{0};
    std::atomic<int> protectionReleases{0};
    bool awgOnly{false};
    std::atomic<bool> transportUnavailable{false};
    std::atomic<bool> restoreTerminal{false};
    std::atomic<int> unavailableHealthReads{0};
    std::atomic<int> healthyReadsAfterOutage{0};
    std::function<void()> beforeDisconnect;
    std::optional<devour::agent::LocalAgentSessionSelection> selection;
    std::vector<devour::agent::LocalAgentSessionSelection> connections;
};

class CliStartupClient final : public devour::agent::ILocalAgentClient {
public:
    explicit CliStartupClient(std::shared_ptr<CliStartupDiscovery> state) : state_(std::move(state)) {}
    // Ordinary discovery has the modern authority prefix. The independent
    // owner-release lane remains an explicit legacy-refusal cleanup fixture.
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return true; }
    devour::agent::ProtectionSnapshot protectionStatusForOwnerRelease() override { return {}; }
    devour::agent::ProtectionSnapshot protectionStatus() override
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        if (state_->transportUnavailable) return {};
        ProtectionSnapshot snapshot{.available = true, .mode = ProtectionMode::NoBlocking,
            .phase = state_->selection ? ProtectionPhase::OnlineProtected : ProtectionPhase::IdleOpen,
            .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
            .observed = ProtectionObservation::Open, .error = ProtectionError::None};
        snapshot.generation.machineSessionId.fill(7U);
        snapshot.generation.value = 2U;
        return snapshot;
    }
    devour::agent::LocalAgentCapabilities capabilities() override
    { return {.available = true, .protocolVersion = devour::agent::LocalAgentProtocolVersion,
        .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes,
        .supportedProtocols = {state_->awgOnly ? "amneziawg" : "wg_adaptive"},
        .sessionCommandsAvailable = true, .healthCommandAvailable = true}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override { return {}; }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    { if (state_->statusReads.fetch_add(1) == 0) QThread::msleep(80); return result(); }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection,
        std::string, devour::agent::SplitTunnelPolicy) override
    { ++state_->connects; state_->connections.push_back(selection); state_->selection = std::move(selection); return result(); }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string) override
    {
        if (state_->beforeDisconnect) state_->beforeDisconnect();
        ++state_->disconnects; state_->selection.reset(); return result();
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    { ++state_->protectionReleases; return result(); }
    devour::agent::LocalAgentHealthResult counterHealth() override
    {
        if (state_->transportUnavailable) {
            ++state_->unavailableHealthReads;
            return {.error = devour::agent::LocalAgentError::Unavailable};
        }
        // A failed native restore cannot simultaneously supply fresh positive
        // CounterHealth for the selection retained only for cleanup/Stop.
        if (state_->restoreTerminal && state_->selection) return {
            .sessionError = devour::agent::LocalAgentSessionError::AdapterFailure,
            .adapterErrorCode = "engine_start_failure"};
        if (!state_->selection) return {.error = devour::agent::LocalAgentError::Unavailable};
        if (state_->unavailableHealthReads > 0) ++state_->healthyReadsAfterOutage;
        return {.snapshot = devour::agent::LocalAgentHealthSnapshot{
            .selection = *state_->selection, .engineHealthy = true, .nativeAuthenticated = true,
            .rxObserved = true, .dnsHealthy = true, .egressProbeHealthy = true, .rxBytes = 1024U, .txBytes = 512U}};
    }
private:
    devour::agent::LocalAgentSessionResult result() const
    {
        if (state_->transportUnavailable) return {.error = devour::agent::LocalAgentError::Unavailable};
        if (state_->restoreTerminal && state_->selection) return {
            .sessionError = devour::agent::LocalAgentSessionError::AdapterFailure,
            .adapterErrorCode = "engine_start_failure", .state = devour::agent::LocalAgentConnectionState::Disconnected};
        return {.state = state_->selection ? devour::agent::LocalAgentConnectionState::Connected :
            devour::agent::LocalAgentConnectionState::Disconnected, .selection = state_->selection};
    }
    std::shared_ptr<CliStartupDiscovery> state_;
};

void cliExitModeReportsTheChoiceAndItsRefusal(const QString& directory)
{
    using namespace devour::app;
    for (const auto* mode : {"automatic", "preferred", "required"}) {
        const auto request = parseCommandLine({"Devour", "--exit-mode", mode});
        expect(request.kind == CommandLineRequest::Kind::ExitMode && request.exitMode == mode &&
            request.error.isEmpty(), "location mode rejected by the command line");
    }
    for (const auto& invalid : {QStringList{"Devour", "--exit-mode"},
            QStringList{"Devour", "--exit-mode", "best"}}) {
        const auto request = parseCommandLine(invalid);
        expect(request.kind == CommandLineRequest::Kind::Help && !request.error.isEmpty(),
            "unknown location mode accepted");
    }
    const auto previousSettingsFormat = QSettings::defaultFormat();
    struct RestoreSettingsFormat {
        QSettings::Format value;
        ~RestoreSettingsFormat() { QSettings::setDefaultFormat(value); }
    } restoreSettingsFormat{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory + "/exit-mode-settings");
    int bootstrapCalls = 0;
    ApplicationController controller([&] {
        return std::make_unique<CatalogRuntime>(bootstrapCalls, true, true, false, true);
    });
    expect(runCommandLine(parseCommandLine({"Devour", "--exit-mode", "preferred"}), controller) == 0 &&
        controller.exits().value("mode").toString() == "preferred",
        "CLI could not prefer the location in use");
    // This service names no protocol that stays on the chosen location.
    expect(runCommandLine(parseCommandLine({"Devour", "--exit-mode", "required"}), controller) == 1 &&
        controller.exits().value("mode").toString() == "preferred",
        "CLI required a location that nothing can guarantee");
    std::cout << "[PASS] location mode and its refusal are reported by the command line\n";
}

void cliConnectWaitsForStartupDiscovery(const QString& directory, const bool exerciseLinuxOwner = false)
{
    using namespace devour::app;
    const unsigned scenarioCount = exerciseLinuxOwner ? 4U : 3U;
    for (unsigned scenario = 0U; scenario < scenarioCount; ++scenario) {
        const bool untilStopped = scenario == 3U;
        const bool alreadyConnected = scenario == 1U || untilStopped;
        const bool restricted = scenario == 2U;
        auto state = std::make_shared<CliStartupDiscovery>();
        if (alreadyConnected) state->selection = devour::agent::LocalAgentSessionSelection{
            .profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 42U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
        CliStartupClient managedClient(state);
        devour::client::OpenSslRequestIdGenerator operationIds;
        int bootstraps = 0;
        ApplicationController controller([&] {
            return std::make_unique<CatalogRuntime>(bootstraps, true, true, restricted);
        }, [&](devour::agent::LocalAgentVpnProfileBinding binding) {
            return std::make_unique<devour::agent::LocalAgentVpnAgent>(std::move(binding), managedClient, operationIds);
        }, splitPersistence());
        controller.setSessionControlClientFactory([state] { return std::make_unique<CliStartupClient>(state); });
        bool readyBeforeDiscovery = false;
        bool adoptedWithoutMutation = false;
        QObject::connect(&controller, &ApplicationController::clientLifecycleChanged, &controller, [&] {
            if (controller.clientProfileReady() && controller.serviceSessionDiscoveryPending())
                readyBeforeDiscovery = true;
        });
        QObject::connect(&controller, &ApplicationController::connectionChanged, &controller, [&] {
            if (alreadyConnected && controller.online() && state->connects.load() == 0 &&
                state->disconnects.load() == 0 && state->protectionReleases.load() == 0)
                adoptedWithoutMutation = true;
        });
        qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/startup-connect-transcript.txt").toUtf8());
        QElapsedTimer elapsed;
        elapsed.start();
        QStringList args{"Devour", "--connect", "--connect-timeout", "2"};
        if (untilStopped) args.append(QStringLiteral("--until-stopped"));
        else args.append(QStringList{QStringLiteral("--hold"),
            exerciseLinuxOwner && alreadyConnected ? QStringLiteral("1") : QStringLiteral("0")});
        const int result = runCommandLine(parseCommandLine(args), controller);
        expect(readyBeforeDiscovery && bootstraps == 1,
            "CLI fixture did not publish cached Ready before initial discovery");
        if (restricted) {
#if defined(__linux__) && !defined(__ANDROID__)
            // Restricted Linux admission still probes startup recovery once.
            expect(result == 1 && elapsed.elapsed() < 1000 && state->statusReads.load() == 1 &&
                state->connects.load() == 0 && state->disconnects.load() == 0 && state->protectionReleases.load() == 0,
                "CLI policy refusal did not complete with one read-only startup recovery probe");
#else
            expect(result == 1 && elapsed.elapsed() < 1000 && state->statusReads.load() == 0 && state->connects.load() == 0,
                "CLI policy refusal waited for irrelevant discovery or issued Connect");
#endif
        } else if (exerciseLinuxOwner && alreadyConnected) {
            expect(result == 1 && elapsed.elapsed() < 1500 && !controller.serviceSessionDiscoveryPending() &&
                state->statusReads.load() > 0 && state->selection && !controller.online() && !adoptedWithoutMutation &&
                state->connects.load() == 0 && state->disconnects.load() == 0 && state->protectionReleases.load() == 0,
                "Linux CLI accepted an existing hold, sent teardown, or failed to inspect the service");
        } else {
            expect(result == 0 && !controller.serviceSessionDiscoveryPending() && state->statusReads.load() > 0 &&
                state->connects.load() == (alreadyConnected ? 0 : 1) && !state->selection,
                "CLI did not await discovery, duplicated adopted Connect, or left its session behind");
            expect(!alreadyConnected || adoptedWithoutMutation,
                "CLI adopted the existing service tunnel only after a destructive command");
        }
    }
    std::cout << (exerciseLinuxOwner
        ? "[PASS] Linux CLI waits for startup discovery, refuses both holds on an existing session, and promptly refuses restricted policy\n"
        : "[PASS] CLI waits for delayed startup discovery, adopts without Connect, and promptly refuses restricted policy\n");
}

void cliHoldAllowsServiceCrashRecoveryButKeepsItsDeadlineAndExplicitStop(const QString& directory)
{
    using namespace devour::app;
    for (unsigned scenario = 0U; scenario < 5U; ++scenario) {
        const bool restores = scenario == 0U;
        const bool terminal = scenario == 1U;
        const bool expires = scenario == 2U;
        const bool explicitStop = scenario == 3U;
        const bool transientNearDeadline = scenario == 4U;
        auto state = std::make_shared<CliStartupDiscovery>();
        state->awgOnly = true;
        CliStartupClient managedClient(state);
        devour::client::OpenSslRequestIdGenerator operationIds;
        int bootstraps = 0;
        ApplicationController controller([&] {
            return std::make_unique<CatalogRuntime>(bootstraps, true, true, false, false, true, "amneziawg");
        }, [&](devour::agent::LocalAgentVpnProfileBinding binding) {
            return std::make_unique<devour::agent::LocalAgentVpnAgent>(std::move(binding), managedClient, operationIds);
        }, splitPersistence());
        controller.setSessionControlClientFactory([state] { return std::make_unique<CliStartupClient>(state); });
        bool outageScheduled = false, recoveryObserved = false;
        std::atomic<bool> restoredOnline{false}, stoppedBeforeRestoredOnline{false};
        QElapsedTimer held;
        state->beforeDisconnect = [&] {
            if (!restoredOnline) stoppedBeforeRestoredOnline = true;
            // Stop has its own authenticated control lane in production.
            state->transportUnavailable = false;
        };
        const auto observedConnection = QObject::connect(&controller, &ApplicationController::connectionChanged, &controller, [&] {
            if (controller.serviceConnectionRecoveryPending()) recoveryObserved = true;
            if (controller.online() && controller.connectionRequestedForTesting() && !state->transportUnavailable &&
                !controller.serviceConnectionRecoveryPending() && state->healthyReadsAfterOutage > 0 && recoveryObserved)
                restoredOnline = true;
            if (!controller.online() || outageScheduled) return;
            outageScheduled = true;
            held.start();
            QTimer::singleShot(transientNearDeadline ? 750 : 50, &controller, [&] {
                state->transportUnavailable = true;
                controller.pollHealthForTesting();
                if (transientNearDeadline) state->transportUnavailable = false;
            });
            if (restores || terminal) QTimer::singleShot(300, &controller, [&, terminal] {
                state->restoreTerminal = terminal;
                state->transportUnavailable = false;
            });
            if (explicitStop) QTimer::singleShot(500, &controller, [&] {
                state->transportUnavailable = false;
                controller.stop();
            });
        });
        qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/hold-service-restart-" + QString::number(scenario) + ".txt").toUtf8());
#ifdef _WIN32
        const auto holdSeconds = expires || transientNearDeadline ? "1" : terminal ? "6" : "4";
#else
        const auto holdSeconds = expires || transientNearDeadline ? "1" : "4";
#endif
        const int result = runCommandLine(parseCommandLine({"Devour", "--connect", "--protocol", "amneziawg",
            "--hold", holdSeconds, "--connect-timeout", "2"}), controller);
        QObject::disconnect(observedConnection);
        state->beforeDisconnect = {};
        expect(outageScheduled && recoveryObserved && state->unavailableHealthReads > 0,
            "CLI recovery fixture never exercised unavailable IPC");
#ifdef _WIN32
        expect(terminal ? state->connects >= 2 : state->connects == 1,
            "CLI did not attempt recovery after the failed startup receipt or duplicated a live adoption");
#else
        expect(state->connects == 1, "CLI duplicated a live native session");
#endif
        if (restores) {
#if defined(__linux__) && !defined(__ANDROID__)
            // The Linux held-owner Disconnect acknowledges the complete
            // teardown. There is no separate protection Release on this lane.
            const bool stopUsedExpectedLane = state->protectionReleases == 0;
#else
            const bool stopUsedExpectedLane = state->protectionReleases > 0;
#endif
            if (!(result == 0 && restoredOnline && !stoppedBeforeRestoredOnline && held.elapsed() >= 3700 &&
                !state->selection && state->disconnects > 0 && stopUsedExpectedLane))
                throw std::runtime_error("CLI hold failed read-only recovery or final Stop: result=" + std::to_string(result) +
                    " restored=" + std::to_string(restoredOnline.load()) +
                    " premature_stop=" + std::to_string(stoppedBeforeRestoredOnline.load()) +
                    " elapsed=" + std::to_string(held.elapsed()) + " selected=" + std::to_string(state->selection.has_value()) +
                    " disconnects=" + std::to_string(state->disconnects.load()) +
                    " releases=" + std::to_string(state->protectionReleases.load()));
        } else if (terminal) {
#ifdef _WIN32
            expect(result == 1 && !restoredOnline && state->healthyReadsAfterOutage == 0 &&
                held.elapsed() >= 5700 && held.elapsed() < 8200 && !state->selection && state->disconnects > 0,
                "failed restore did not preserve the finite hold and bound its final Stop");
#else
            expect(result == 1 && !restoredOnline && state->healthyReadsAfterOutage == 0 &&
                held.elapsed() < 3900 && !state->selection && state->disconnects > 0,
                "an authoritative failed restore was hidden until the hold deadline or started another connection");
#endif
        } else if (expires) {
            // Permit the final cleanup only once the unchanged finite hold
            // expires. The fake service becomes reachable for that Stop.
            if(!(result == 1 && !restoredOnline && held.elapsed() >= 900 && held.elapsed() < 2500))
                throw std::runtime_error("IPC recovery extended the finite hold or manufactured successful Online: result="+
                    std::to_string(result)+" restored="+std::to_string(restoredOnline.load())+
                    " elapsed="+std::to_string(held.elapsed()));
        } else if (explicitStop) {
            expect(result == 1 && !restoredOnline && held.elapsed() < 1500 && !state->selection && state->disconnects > 0,
                "service recovery delayed an explicit owner Stop");
        } else {
            expect(result == 0 && restoredOnline && !stoppedBeforeRestoredOnline && held.elapsed() >= 900 &&
                held.elapsed() < 2000 && !state->selection && state->disconnects > 0,
                "one transient health IPC failure near the hold deadline lacked prompt fresh proof or changed the finite hold");
        }
    }
    std::cout << "[PASS] AWG CLI hold preserves crash restore, requires fresh Online, remains finite, and honors explicit Stop\n";
}

void cliCombinesExitAndProtocolBeforeReconnectingAdoptedSession(const QString& directory,
    const bool exerciseLinuxOwner = false)
{
    using namespace devour::app;
    const auto previousSettingsFormat = QSettings::defaultFormat();
    struct RestoreSettingsFormat {
        QSettings::Format value;
        ~RestoreSettingsFormat() { QSettings::setDefaultFormat(value); }
    } restoreSettingsFormat{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    for (unsigned scenario = 0U; scenario < 4U; ++scenario) {
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope,
            directory + "/combined-exit-settings-" + QString::number(scenario));
        const bool compatible = scenario != 1U;
        const bool invalidExit = scenario == 2U;
        const bool absentProtocol = scenario == 3U;
        auto state = std::make_shared<CliStartupDiscovery>();
        state->selection = devour::agent::LocalAgentSessionSelection{
            .profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 42U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
        CliStartupClient managedClient(state);
        devour::client::OpenSslRequestIdGenerator operationIds;
        int bootstraps = 0;
        ApplicationController controller([&] {
            return std::make_unique<CatalogRuntime>(bootstraps, true, true, false, true, compatible);
        }, [&](devour::agent::LocalAgentVpnProfileBinding binding) {
            return std::make_unique<devour::agent::LocalAgentVpnAgent>(std::move(binding), managedClient, operationIds);
        }, splitPersistence());
        controller.setSessionControlClientFactory([state] { return std::make_unique<CliStartupClient>(state); });
        bool adoptedWithoutMutation = false;
        QObject::connect(&controller, &ApplicationController::connectionChanged, &controller, [&] {
            if (controller.online() && state->connects.load() == 0 && state->disconnects.load() == 0 &&
                state->protectionReleases.load() == 0) adoptedWithoutMutation = true;
        });
        qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/combined-route-transcript.txt").toUtf8());
        const int result = runCommandLine(parseCommandLine({"Devour", "--connect", "--exit",
            invalidExit ? "missing-exit" : "entry-b", "--protocol", absentProtocol ? "hysteria2" : "wireguard",
            "--hold", "0", "--connect-timeout", "2"}), controller);
        if (exerciseLinuxOwner) {
            expect(result == 1 && !adoptedWithoutMutation && state->selection && state->connects.load() == 0 &&
                state->disconnects.load() == 0 && state->protectionReleases.load() == 0 &&
                controller.exits().value(QStringLiteral("current")).toString() == QStringLiteral("entry-a") &&
                controller.managedProtocolPin().isEmpty(), "Linux CLI changed an existing session to meet its route constraints");
            continue;
        }
        expect(adoptedWithoutMutation, "combined CLI routing destroyed the service session before adopting it");
        if (invalidExit || absentProtocol) {
            expect(result == 1 && state->connects.load() == 0 && state->disconnects.load() == 0 &&
                state->protectionReleases.load() == 0 && state->selection.has_value(),
                "known invalid CLI options disrupted the adopted healthy service session");
        } else if (compatible) {
            expect(result == 0 && state->connects.load() == 1 && state->connections.size() == 1U &&
                state->connections.front().candidateId == "cccccccc-cccc-4ccc-8ccc-cccccccccccc" && !state->selection,
                "combined exit/protocol selected preferred Xray, duplicated Connect, or skipped cleanup");
        } else {
            expect(result == 1 && state->connects.load() == 0 && !state->selection &&
                state->disconnects.load() > 0 && state->protectionReleases.load() > 0,
                "incompatible combined constraints started an unpinned route or skipped shared cleanup");
        }
    }
    std::cout << (exerciseLinuxOwner
        ? "[PASS] Linux CLI refuses to switch the route of an existing session\n"
        : "[PASS] adopted CLI exit/protocol constraints precede reconnect and every routed failure is cleaned up\n");
}

struct SplitNativeObservation {
    struct Call { std::string command; devour::agent::SplitTunnelPolicy policy; };
    std::mutex mutex;
    std::vector<Call> calls;
    std::function<void()> duringDisconnect;
    std::atomic<bool> connected{false}, protection{false}, overlappedConnect{false}, protectionLost{false};
    std::vector<Call> snapshot()
    {
        const std::lock_guard lock(mutex);
        return calls;
    }
};

// Only connect/disconnect implement native-shaped effects. There is no
// SetSplitTunnelPolicy acknowledgment in this fixture: the actual application
// controller must stop the existing session and issue a new admitted connect.
class SplitRecordingAgent final : public devour::failover::IVpnAgent {
public:
    SplitRecordingAgent(std::shared_ptr<SplitNativeObservation> observation,
        std::shared_ptr<devour::app::SplitTunnelSettings> settings)
        : observation_(std::move(observation)), settings_(std::move(settings)) {}
    void enableKillSwitch() override { record("protect"); observation_->protection = true; }
    void disableKillSwitch() override { record("release"); observation_->protection = false; }
    bool isKillSwitchEnabled() const override { return observation_->protection; }
    devour::failover::AgentConnectResult connect(const devour::failover::Candidate&) override
    {
        if (!observation_->protection) observation_->protectionLost = true;
        if (observation_->connected.exchange(true)) observation_->overlappedConnect = true;
        record("connect");
        return devour::failover::AgentConnectResult::success();
    }
    void disconnect() override
    {
        if (!observation_->protection) observation_->protectionLost = true;
        record("disconnect");
        std::function<void()> delayed;
        {
            const std::lock_guard lock(observation_->mutex);
            delayed = observation_->duringDisconnect;
        }
        if (delayed) delayed();
        observation_->connected = false;
    }
    devour::failover::HealthSnapshot health() override
    { return observation_->connected ? devour::failover::HealthSnapshot::online() : devour::failover::HealthSnapshot{}; }
    bool adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState) override
    {
        // The inert service callback must have actually retired the owned
        // path. Adoption only reconciles this agent's cached protection.
        if (!retainPrimary && observation_->connected) return false;
        observation_->protection = protectedState;
        return true;
    }
private:
    void record(const char* command)
    {
        auto policy = settings_->policy();
        const std::lock_guard lock(observation_->mutex);
        observation_->calls.push_back({command, std::move(policy)});
    }
    std::shared_ptr<SplitNativeObservation> observation_;
    std::shared_ptr<devour::app::SplitTunnelSettings> settings_;
};

void waitSplitCondition(const std::function<bool()>& condition, const char* message, const int milliseconds = 2500)
{
    QEventLoop loop;
    QTimer deadline, poll;
    deadline.setSingleShot(true);
    poll.setInterval(1);
    QObject::connect(&deadline, &QTimer::timeout, &loop, &QEventLoop::quit);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (condition()) loop.quit(); });
    deadline.start(milliseconds);
    poll.start();
    if (!condition()) loop.exec(QEventLoop::ExcludeUserInputEvents);
    expect(deadline.isActive() && condition(), message);
}

struct CrashRestoreState {
    std::mutex mutex;
    std::string protocol;
    std::optional<devour::agent::LocalAgentSessionSelection> selection;
    std::atomic<bool> unavailable{false}, restarted{false}, restoreComplete{false}, freshHealth{false};
    std::atomic<bool> explicitStop{false}, unexpectedMutation{false};
    std::atomic<int> connects{0}, disconnects{0}, releases{0}, unavailableReads{0};
    std::atomic<int> startingStatuses{0}, restoredStatuses{0}, unknownSamples{0}, freshSamples{0};
    std::function<void()> duringUnknownHealth;
    bool cli{false};
    std::chrono::steady_clock::time_point holdStarted{};
    std::atomic<long long> firstStopMs{-1};

    void observeStop()
    {
        const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - holdStarted).count();
        long long unset = -1;
        firstStopMs.compare_exchange_strong(unset, elapsed);
        if (!explicitStop && !(cli && restarted && elapsed >= 900)) unexpectedMutation = true;
    }
};

// Use LocalAgentVpnAgent, ResponsiveTunnelAgent and the real controller/CLI
// watchers. Only the authenticated service boundary is replaced; the injected
// health clock expires the old process's handles without an eleven-second wait.
class CrashRestoreClient final : public devour::agent::ILocalAgentClient {
public:
    explicit CrashRestoreClient(std::shared_ptr<CrashRestoreState> state) : state_(std::move(state)) {}
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return true; }
    devour::agent::LocalAgentCapabilities capabilities() override
    { return {.available = true, .protocolVersion = devour::agent::LocalAgentProtocolVersion,
        .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes,
        .supportedProtocols = {state_->protocol}, .sessionCommandsAvailable = true, .healthCommandAvailable = true}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override { return {}; }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    {
        const std::lock_guard lock(state_->mutex);
        if (state_->unavailable) return {.error = devour::agent::LocalAgentError::Unavailable};
        if (state_->selection && state_->restarted) {
            if (!state_->restoreComplete) {
                ++state_->startingStatuses;
                return {.state = devour::agent::LocalAgentConnectionState::Disconnected};
            }
            ++state_->restoredStatuses;
        }
        return result();
    }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection,
        std::string, devour::agent::SplitTunnelPolicy) override
    {
        const std::lock_guard lock(state_->mutex);
        if (++state_->connects != 1) state_->unexpectedMutation = true;
        state_->selection = std::move(selection);
        return result();
    }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string) override
    {
        const std::lock_guard lock(state_->mutex);
        state_->observeStop();
        ++state_->disconnects;
        // The authenticated Stop lane becomes available independently of the
        // health channel, as it does in the existing deadline/Stop fixtures.
        state_->unavailable = false;
        state_->selection.reset();
        return result();
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    {
        const std::lock_guard lock(state_->mutex);
        state_->observeStop();
        ++state_->releases;
        return result();
    }
    devour::agent::LocalAgentHealthResult counterHealth() override
    {
        std::unique_lock lock(state_->mutex);
        if (state_->unavailable) {
            ++state_->unavailableReads;
            return {.error = devour::agent::LocalAgentError::Unavailable};
        }
        if (!state_->selection) return {.error = devour::agent::LocalAgentError::Unavailable};
        if (state_->restarted && !state_->freshHealth) {
            ++state_->unknownSamples;
            lock.unlock();
            if (state_->duringUnknownHealth) state_->duringUnknownHealth();
            return {.sessionError = devour::agent::LocalAgentSessionError::HealthUnavailable};
        }
        if (state_->restarted) ++state_->freshSamples;
        return {.snapshot = devour::agent::LocalAgentHealthSnapshot{.selection = *state_->selection,
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
            .dnsHealthy = true, .egressProbeHealthy = true, .rxBytes = 1024U, .txBytes = 512U}};
    }
private:
    devour::agent::LocalAgentSessionResult result() const
    { return {.state = state_->selection ? devour::agent::LocalAgentConnectionState::Connected :
        devour::agent::LocalAgentConnectionState::Disconnected, .selection = state_->selection}; }
    std::shared_ptr<CrashRestoreState> state_;
};

class RecoveryHoldTickObserver final : public QObject {
public:
    explicit RecoveryHoldTickObserver(CrashRestoreState& state) : state_(state) {}
    bool observed{false};
    std::function<void()> duringTick;
protected:
    bool eventFilter(QObject* receiver, QEvent* event) override
    {
        // watchConnection owns an unparented 500 ms timer. Observing its
        // delivered event proves the CLI has polled while fresh proof is
        // withheld, rather than assuming a sleep crossed that boundary.
        const auto* timer = qobject_cast<QTimer*>(receiver);
        if (event->type() == QEvent::Timer && timer && !timer->parent() && timer->interval() == 500) {
            if (state_.restarted && state_.unknownSamples > 0 && state_.freshSamples == 0) observed = true;
            if (duringTick) duringTick();
        }
        return false;
    }
private:
    CrashRestoreState& state_;
};

void cliAndOpenGuiRetainRestoredSessionsAcrossBothPollOrders(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    unsigned rows = 0U;
    for (const auto* protocol : {"wg_adaptive", "amneziawg", "xray_client", "hysteria2"}) {
        const auto* descriptor = findProtocolDescriptor(protocol);
        const QString publicProtocol = QString::fromLatin1(descriptor->publicCatalogCode.data(),
            static_cast<qsizetype>(descriptor->publicCatalogCode.size()));
        for (const bool restoreBeforePoll : {true, false}) {
#if defined(__linux__) && !defined(__ANDROID__)
            // The Linux desktop agent restores no session and answers only after
            // its startup cleanup, so its clean Disconnected after a restart is
            // final: it ends recovery with an owner Stop (ClientOrchestrator
            // CleanDisconnectEndsServiceRecovery). A restore that completes after
            // that read cannot happen there; the restored-first rows still run.
            if (!restoreBeforePoll) continue;
#endif
            for (const bool cli : {true, false}) {
                // The original four AWG cases above remain intact. These rows
                // additionally retire old handles and withhold fresh native
                // proof after Connected adoption, exposing both race windows.
                for (unsigned outcome = 0U; outcome < (cli ? 4U : 3U); ++outcome) {
                    const bool stopDuringRestore = outcome == 1U;
                    const bool stopBeforeFreshHealth = outcome == 2U;
                    const bool neverFresh = outcome == 3U;
                    const std::string row = std::string(cli ? "cli_" : "gui_") + protocol +
                        (restoreBeforePoll ? "_restore_before_poll_" : "_restore_after_poll_") + std::to_string(outcome);
                    try {
                        auto state = std::make_shared<CrashRestoreState>();
                        state->protocol = protocol;
                        state->cli = cli;
                        RecoveryHoldTickObserver holdTick(*state);
                        if (cli) QCoreApplication::instance()->installEventFilter(&holdTick);
                        CrashRestoreClient managed(state);
                        devour::client::OpenSslRequestIdGenerator ids;
                        const auto healthBase = std::chrono::steady_clock::now();
                        std::atomic<int> healthSeconds{0};
                        int bootstraps = 0;
                        ApplicationController controller([&] {
                            return std::make_unique<CatalogRuntime>(bootstraps, true, true, false, false, true, protocol);
                        }, [&](LocalAgentVpnProfileBinding binding) {
                            return std::make_unique<LocalAgentVpnAgent>(std::move(binding), managed, ids,
                                [&] { return healthBase + std::chrono::seconds(healthSeconds.load()); });
                        }, splitPersistence());
                        controller.setForeignVpnSourceForTesting([] { return QString{}; });
                        controller.setSessionControlClientFactory([state] { return std::make_unique<CrashRestoreClient>(state); });
                        controller.setWindowVisible(true);
                        bool scheduled = false, phasesFinished = false, restoredOnline = false;
                        std::atomic<bool> nestedStopSent{false}, nestedStopDelivered{false}, nestedStopTimedOut{false};
                        std::string phaseFailure;
                        if (stopBeforeFreshHealth) state->duringUnknownHealth = [&] {
                            if (nestedStopSent.exchange(true)) return;
                            QMetaObject::invokeMethod(&controller, [&] {
                                state->explicitStop = true;
                                controller.stop();
                                nestedStopDelivered = true;
                            }, Qt::QueuedConnection);
                            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                            while (!nestedStopDelivered && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
                            nestedStopTimedOut = !nestedStopDelivered;
                        };
                        const auto unchanged = [&] {
                            return state->connects == 1 && state->disconnects == 0 && state->releases == 0 &&
                                !state->unexpectedMutation;
                        };
                        const auto nextStatusPoll = [&] {
                            // Resume reconciliation performs the same production
                            // service-status poll immediately, without waiting for
                            // a guessed timer offset or accessing private slots.
                            controller.setMobileApplicationActive(false);
                            controller.setMobileApplicationActive(true);
                        };
                        const auto observed = QObject::connect(&controller, &ApplicationController::connectionChanged,
                            &controller, [&] {
                                if (!controller.online() || scheduled) return;
                                scheduled = true;
                                state->holdStarted = std::chrono::steady_clock::now();
                                QTimer::singleShot(0, &controller, [&] {
                                    try {
                                        state->restarted = true;
                                        state->unavailable = true;
                                        controller.pollHealthForTesting();
                                        expect(controller.serviceConnectionRecoveryPending(), "IPC outage did not retain the original request");
                                        healthSeconds = 11;
                                        controller.pollHealthForTesting();
                                        expect(!controller.online() && controller.serviceConnectionRecoveryPending() && unchanged() &&
                                            state->unavailableReads >= 2, "expired IPC grace mutated the saved session or retained stale Online");
                                        if (stopDuringRestore) {
                                            state->explicitStop = true;
                                            controller.stop();
                                        } else {
                                            state->unavailable = false;
                                            state->restoreComplete = restoreBeforePoll;
                                            nextStatusPoll();
                                            if (!restoreBeforePoll) {
                                                expect(state->startingStatuses > 0 && state->restoredStatuses == 0 &&
                                                    controller.serviceConnectionRecoveryPending() && unchanged(),
                                                    "a poll before restore completion stopped or replaced the pending session");
                                                state->restoreComplete = true;
                                                nextStatusPoll();
                                            }
                                            if (stopBeforeFreshHealth) {
                                                expect(state->restoredStatuses > 0 && state->unknownSamples > 0 &&
                                                    state->freshSamples == 0 && nestedStopSent && nestedStopDelivered && !nestedStopTimedOut,
                                                    "Stop was not delivered inside the adopted health call's nested loop");
                                            } else {
                                                expect(state->restoredStatuses > 0 && state->unknownSamples > 0 &&
                                                    state->freshSamples == 0 && !controller.online() &&
                                                    controller.serviceConnectionRecoveryPending() && unchanged(),
                                                    "Connected adoption cleared recovery before fresh Online proof");
                                                if (cli) {
                                                    waitSplitCondition([&] { return holdTick.observed; },
                                                        "CLI hold watcher did not poll while adopted health remained UNKNOWN", 1500);
                                                    expect(controller.serviceConnectionRecoveryPending() && unchanged(),
                                                        "CLI watcher cancelled a restored session while fresh proof was pending");
                                                }
                                                if (!neverFresh) {
                                                    const auto statusesBeforeFresh = state->restoredStatuses.load();
                                                    state->freshHealth = true;
                                                    // Expired UNKNOWN now retires the local core path.
                                                    // Use production discovery to actually acquire fresh
                                                    // health before asking that core to poll its new path.
                                                    nextStatusPoll();
                                                    controller.pollHealthForTesting();
                                                    restoredOnline = controller.online();
                                                    expect(state->restoredStatuses > statusesBeforeFresh && state->freshSamples > 0,
                                                        "fresh restoration did not perform discovery and acquire native proof");
                                                    expect(restoredOnline && !controller.serviceConnectionRecoveryPending() && unchanged(),
                                                        "a fresh native sample did not complete read-only restored-session adoption");
                                                }
                                            }
                                        }
                                    } catch (const std::exception& failure) {
                                        phaseFailure = failure.what();
                                        state->explicitStop = true;
                                        controller.stop();
                                    }
                                    phasesFinished = true;
                                });
                            });
                        if (cli) {
                            qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + '/' + QString::fromStdString(row) + ".txt").toUtf8());
                            const int result = runCommandLine(parseCommandLine({"Devour", "--connect", "--protocol",
                                publicProtocol, "--hold", "1", "--connect-timeout", "2"}), controller);
                            if (!phaseFailure.empty()) throw std::runtime_error(phaseFailure);
                            expect(result == (outcome == 0U ? 0 : 1), "CLI recovery returned the wrong success/failure result");
                            if (outcome == 0U || neverFresh)
                                expect(state->firstStopMs >= 900 && state->firstStopMs < 2500,
                                    "recovery shortened or extended the original finite CLI hold");
                            else expect(state->firstStopMs >= 0 && state->firstStopMs < 900,
                                "CLI recovery postponed an explicit user Stop until its hold deadline");
                        } else {
                            controller.startClientLifecycle();
                            waitSplitCondition([&] { return controller.canStart() && !controller.clientLifecycleBusy() &&
                                !controller.serviceSessionDiscoveryPending(); }, "GUI recovery fixture did not finish discovery");
                            expect(controller.setManagedProtocolPin(publicProtocol), "GUI recovery fixture refused its protocol");
                            controller.start();
                            waitSplitCondition([&] { return phasesFinished; }, "GUI recovery phases did not run");
                            if (!phaseFailure.empty()) throw std::runtime_error(phaseFailure);
                            if (outcome == 0U) {
                                expect(restoredOnline && controller.online() && unchanged(),
                                    "open GUI stopped or replaced a restored service session");
                                state->explicitStop = true;
                                controller.stop();
                            }
                        }
                        QObject::disconnect(observed);
                        if (!phaseFailure.empty()) throw std::runtime_error(phaseFailure);
                        expect(scheduled && phasesFinished && !state->unexpectedMutation && state->connects == 1,
                            "recovery sent an automatic Connect, Disconnect or protection Release");
                        waitSplitCondition([&] { return !controller.stopping() && !agentCallInFlight() &&
                            controller.connectionState() == "Disconnected"; }, "final explicit Stop did not settle");
#if defined(__linux__) && !defined(__ANDROID__)
                        // The injected controller Stop uses the legacy GUI
                        // lane. The CLI's own final Stop needs only Disconnect.
                        const bool stopUsedExpectedLane = !cli || stopDuringRestore || stopBeforeFreshHealth
                            ? state->releases > 0 : state->releases == 0;
#else
                        const bool stopUsedExpectedLane = state->releases > 0;
#endif
                        expect(state->disconnects > 0 && stopUsedExpectedLane && !controller.connectionRequestedForTesting(),
                            "explicit Stop failed to release the restored/pending session or retained its request");
                        {
                            const std::lock_guard lock(state->mutex);
                            expect(!state->selection, "explicit Stop left a service selection that could be readopted");
                        }
                        controller.shutdownForTesting();
                        state->duringUnknownHealth = {};
                        ++rows;
                    } catch (const std::exception& failure) {
                        throw std::runtime_error(row + ": " + failure.what());
                    }
                }
            }
        }
    }
#if defined(__linux__) && !defined(__ANDROID__)
    constexpr unsigned expectedRows = 28U;
#else
    constexpr unsigned expectedRows = 56U;
#endif
    expect(rows == expectedRows, "crash-restore protocol/order/owner matrix omitted rows");
    std::cout << "[PASS] crash restore " << rows << " cases: four protocols, poll orders, CLI/open GUI, fresh Online, explicit Stop and finite no-proof hold\n";
}

bool hasSplitAddress(const devour::agent::SplitTunnelPolicy& policy, const char* address, const std::uint8_t length)
{
    const devour::agent::SplitTunnelPrefix expected{QHostAddress(QString::fromLatin1(address)).toIPv4Address(), length};
    return std::find(policy.prefixes.begin(), policy.prefixes.end(), expected) != policy.prefixes.end();
}

bool hasSplitDomain(const devour::agent::SplitTunnelPolicy& policy, const char* domain)
{
    return std::ranges::find(policy.domains, domain) != policy.domains.end();
}

void applySplitProtectionMode(devour::app::ApplicationController& controller,
    const devour::agent::protection::ProtectionMode mode)
{
    using namespace devour::agent;
    auto* lifecycle = controller.findChild<devour::app::ClientLifecycleController*>();
    auto* protection = qobject_cast<devour::app::ProtectionController*>(controller.protectionController());
    expect(lifecycle && protection, "split fixture is missing its real lifecycle/protection controller");
    ProtectionSnapshot snapshot{.available = true, .mode = mode,
        .phase = protection::ProtectionPhase::OnlineProtected,
        .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
        .observed = mode == protection::ProtectionMode::NoBlocking ? ProtectionObservation::Open : ProtectionObservation::Protected,
        .error = protection::ProtectionError::None};
    snapshot.generation.machineSessionId.fill(7U);
    snapshot.generation.value = 7U;
    expect(protection->applyStatus(snapshot, lifecycle->subscriptionGeneration(), 100U) &&
        protection->available() && !protection->busy(), "split fixture protection mode was not confirmed");
}

void splitCliAndActivePolicyUseTheRealConnectLifecycle(const QString& directory)
{
    using namespace devour::app;
    const auto settingsFile = directory + "/split-cli.ini";
    {
        QSettings saved(settingsFile, QSettings::IniFormat);
        saved.setValue("splitTunnel/enabled", true);
        saved.setValue("splitTunnel/entries", QStringList{"8.8.8.0/24", "cached.example"});
        saved.sync();
        expect(saved.status() == QSettings::NoError, "temporary CLI split preferences could not be saved");
    }
    struct DnsRequest { QPointer<QObject> owner; SplitTunnelControllerOptions::LookupCallback callback; };
    std::vector<DnsRequest> dns;
    int dnsStarts = 0;
    const auto shared = std::make_shared<SplitTunnelSettings>();
    SplitTunnelController split(shared, {.settingsFile = settingsFile,
        .lookupHost = [&](const QString&, QObject* owner, SplitTunnelControllerOptions::LookupCallback callback) {
            dns.push_back({owner, std::move(callback)});
            return ++dnsStarts;
        }, .abortLookup = [](int) {}});
    // Prime a previous good UI observation. The subsequent Connect refresh
    // remains pending, but native routing must use the domain suffix and
    // immediate numeric rules, never this independent resolver's stale IP.
    QHostInfo cached;
    cached.setError(QHostInfo::NoError);
    cached.setAddresses({QHostAddress("1.1.1.1")});
    const auto initialDns = dns;
    for (const auto& request : initialDns)
        QMetaObject::invokeMethod(request.owner.data(), [callback = request.callback, cached] { callback(cached); }, Qt::QueuedConnection);
    QCoreApplication::sendPostedEvents(nullptr, QEvent::MetaCall);
    expect(hasSplitAddress(shared->policy(), "8.8.8.0", 24U) && hasSplitDomain(shared->policy(), "cached.example") &&
        !hasSplitAddress(shared->policy(), "1.1.1.1", 32U),
        "temporary saved CIDR/domain authority was missing or the independent UI resolver supplied a native route");

    int bootstrapCalls = 0, refreshCalls = 0;
    const auto native = std::make_shared<SplitNativeObservation>();
    ApplicationController controller([&] { return std::make_unique<CatalogRuntime>(bootstrapCalls, true); },
        [native, shared](devour::agent::LocalAgentVpnProfileBinding) { return std::make_unique<SplitRecordingAgent>(native, shared); },
        splitPersistence());
    controller.setSplitTunnelRefreshCallback([&] { ++refreshCalls; split.refresh(); });
    QObject::connect(&split, &SplitTunnelController::policyUpdated, &controller, &ApplicationController::splitTunnelPolicyUpdated);
    ServiceStopObservation cleanup;
    const auto observeDisconnect = [native, shared](const bool completeTeardown) {
        const auto policy = shared->policy();
        const std::lock_guard lock(native->mutex);
        native->calls.push_back({"disconnect", policy});
        native->connected = false;
        if (completeTeardown) native->protection = false;
    };
    cleanup.onDisconnect = [&] { observeDisconnect(false); };
    cleanup.onHeldOwnerDisconnect = [&] { observeDisconnect(true); };
    cleanup.onRelease = [native, shared] {
        const auto policy = shared->policy();
        const std::lock_guard lock(native->mutex);
        native->calls.push_back({"release", policy});
        native->protection = false;
    };
    controller.setSessionControlClientFactory([&] { return std::make_unique<SessionControlClient>(cleanup); });
    qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/split-connect-transcript.txt").toUtf8());
    expect(runCommandLine(parseCommandLine({"Devour", "--connect", "--hold", "0", "--connect-timeout", "2"}), controller) == 0,
        "actual CLI Connect did not complete with the temporary split-policy hook");
#if defined(__linux__) && !defined(__ANDROID__)
    expect(std::ranges::count(cleanup.commands, "owner-disconnect") == 1 && std::ranges::count(cleanup.commands, "release") == 0,
        "Linux split-policy fixture did not confirm clean Stop on the held-owner lane");
#endif
    const auto calls = native->snapshot();
    const auto connected = std::find_if(calls.begin(), calls.end(), [](const auto& call) { return call.command == "connect"; });
    expect(bootstrapCalls == 1 && refreshCalls > 0 && dnsStarts > 2 && split.resolving() && !calls.empty() && connected != calls.end() &&
        hasSplitAddress(calls.front().policy, "8.8.8.0", 24U) && hasSplitDomain(calls.front().policy, "cached.example") &&
        hasSplitAddress(connected->policy, "8.8.8.0", 24U) && hasSplitDomain(connected->policy, "cached.example") &&
        !hasSplitAddress(connected->policy, "1.1.1.1", 32U) &&
        !native->connected && !native->overlappedConnect,
        "CLI first native operation missed numeric/retained policy, waited for DNS, or overlapped a session");

    int statusBootstrap = 0, statusRefresh = 0;
    const auto dnsBeforeStatus = dnsStarts;
    ApplicationController status([&] { return std::make_unique<CatalogRuntime>(statusBootstrap, false); });
    status.setSplitTunnelRefreshCallback([&] { ++statusRefresh; split.refresh(); });
    qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/split-status-transcript.txt").toUtf8());
    expect(runCommandLine(parseCommandLine({"Devour", "--status"}), status) == 0 && statusBootstrap == 0 &&
        statusRefresh == 0 && dnsStarts == dnsBeforeStatus, "observational CLI Status invoked the split refresh/DNS hook");

    // Reuse the real controller/core path while the only native lane is inert.
    // No session-control discovery timer is installed in this second instance.
    using Mode = devour::agent::protection::ProtectionMode;
    for (const auto mode : {Mode::NoBlocking, Mode::Normal, Mode::Strict}) {
    if (mode != Mode::NoBlocking) {
        const auto index = split.entries().indexOf(QStringLiteral("4.4.4.0/24"));
        expect(index >= 0, "active split fixture lost the previous mode's test policy");
        split.removeEntry(index);
    }
    int activeBootstrap = 0;
    const auto active = std::make_shared<SplitNativeObservation>();
    ApplicationController live([&] { return std::make_unique<CatalogRuntime>(activeBootstrap, true); },
        [active, shared](devour::agent::LocalAgentVpnProfileBinding) { return std::make_unique<SplitRecordingAgent>(active, shared); },
        splitPersistence());
    live.setSplitTunnelRefreshCallback([&] { split.refresh(); });
    QObject::connect(&split, &SplitTunnelController::policyUpdated, &live, &ApplicationController::splitTunnelPolicyUpdated);
    live.startClientLifecycle();
    waitSplitCondition([&] { return !live.clientLifecycleBusy() && live.canStart(); }, "active split fixture never accepted its issued profile");
    live.start();
    waitSplitCondition([&] { return live.connectionState() == "Online"; }, "active split fixture never connected");
    applySplitProtectionMode(live, mode);
    const auto before = active->snapshot();
    expect(std::count_if(before.begin(), before.end(), [](const auto& call) { return call.command == "connect"; }) == 1,
        "active split fixture had an unexpected initial connect count");
    expect(split.addEntry("4.4.4.0/24").isEmpty(), "active split fixture could not add its ready numeric policy");
    live.applySplitTunnelPolicyUpdate();
    waitSplitCondition([&] {
        const auto current = active->snapshot();
        return live.connectionState() == "Online" &&
            std::count_if(current.begin(), current.end(), [](const auto& call) { return call.command == "connect"; }) == 2;
    }, "ready split-policy update did not perform one controlled owned reconnect");
    const auto after = active->snapshot();
    auto firstConnect = std::find_if(after.begin(), after.end(), [](const auto& call) { return call.command == "connect"; });
    auto disconnected = std::find_if(firstConnect + 1, after.end(), [](const auto& call) { return call.command == "disconnect"; });
    auto reconnected = disconnected == after.end() ? after.end() :
        std::find_if(disconnected + 1, after.end(), [](const auto& call) { return call.command == "connect"; });
    expect(disconnected != after.end() && reconnected != after.end() &&
        !hasSplitAddress(firstConnect->policy, "4.4.4.0", 24U) && hasSplitAddress(reconnected->policy, "4.4.4.0", 24U) &&
        hasSplitDomain(reconnected->policy, "cached.example") && !hasSplitAddress(reconnected->policy, "1.1.1.1", 32U) &&
        !active->overlappedConnect && live.homeActionError().isEmpty(),
        "active update skipped Stop-before-Connect, lost retained DNS, or pretended an unchecked SetPolicy succeeded");
    expect(active->protection && !active->protectionLost &&
        std::none_of(after.begin(), after.end(), [](const auto& call) { return call.command == "release"; }),
        "split policy reconnect released protection between the old and new tunnel");
    live.stop();
    waitSplitCondition([&] { return live.connectionState() == "Disconnected"; }, "active split test did not release its inert session");
    const auto stopped = active->snapshot();
    expect(!active->protection && std::count_if(stopped.begin(), stopped.end(),
        [](const auto& call) { return call.command == "release"; }) == 1,
        "explicit Stop after protected split reconnect must still release once");
    }
    std::cout << "[PASS] CLI split snapshot before native connect, no status DNS, and actual controlled active reconnect\n";
}

void explicitStopDuringSplitPolicyReconnectNeverRestarts(const QString& directory)
{
    using namespace devour::app;
    using namespace std::chrono_literals;
    using Mode = devour::agent::protection::ProtectionMode;
    for (const auto mode : {Mode::NoBlocking, Mode::Normal, Mode::Strict}) {
    for (const bool cancel : {false, true}) {
        const auto settingsFile = directory + (cancel ? "/split-cancel-race.ini" : "/split-stop-race.ini");
        {
            QSettings saved(settingsFile, QSettings::IniFormat);
            saved.setValue("splitTunnel/enabled", true);
            saved.setValue("splitTunnel/entries", QStringList{"8.8.8.0/24"});
            saved.sync();
            expect(saved.status() == QSettings::NoError, "split Stop-race settings could not be saved");
        }
        const auto shared = std::make_shared<SplitTunnelSettings>();
        SplitTunnelController split(shared, {.settingsFile = settingsFile,
            .lookupHost = [](const QString&, QObject*, SplitTunnelControllerOptions::LookupCallback) { return -1; }});
        const auto native = std::make_shared<SplitNativeObservation>();
        int bootstrapCalls = 0;
        std::atomic<bool> nativeStopEntered{false}, publicActionApplied{false}, actionInsideNativeCall{false}, timedOut{false};
        ApplicationController controller([&] { return std::make_unique<CatalogRuntime>(bootstrapCalls, true); },
            [native, shared](devour::agent::LocalAgentVpnProfileBinding) { return std::make_unique<SplitRecordingAgent>(native, shared); },
            splitPersistence());
        controller.setSplitTunnelRefreshCallback([&] { split.refresh(); });
        QObject::connect(&split, &SplitTunnelController::policyUpdated, &controller, &ApplicationController::splitTunnelPolicyUpdated);
        controller.startClientLifecycle();
        waitSplitCondition([&] { return !controller.clientLifecycleBusy() && controller.canStart(); },
            "split Stop-race fixture never accepted its issued profile");
        controller.start();
        waitSplitCondition([&] { return controller.connectionState() == "Online"; },
            "split Stop-race fixture did not make its initial connection");
        applySplitProtectionMode(controller, mode);
        const auto before = native->snapshot();
        expect(std::count_if(before.begin(), before.end(), [](const auto& call) { return call.command == "connect"; }) == 1,
            "split Stop-race fixture had an unexpected initial connection count");
        {
            const std::lock_guard lock(native->mutex);
            native->duringDisconnect = [&, owner = QPointer<ApplicationController>(&controller)] {
                if (nativeStopEntered.exchange(true)) return;
                // This runs inside the actual disconnect worker. Completion
                // waits while runAgentCall's nested UI loop handles user Stop.
                if (owner) QMetaObject::invokeMethod(owner.data(), [&, owner] {
                    if (!owner) return;
                    actionInsideNativeCall = agentCallInFlight();
                    if (cancel) owner->cancelConnection();
                    else owner->stop();
                    publicActionApplied = true;
                }, Qt::QueuedConnection);
                const auto deadline = std::chrono::steady_clock::now() + 2s;
                while (!publicActionApplied && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
                timedOut = !publicActionApplied;
            };
        }
        expect(split.addEntry("4.4.4.0/24").isEmpty(), "split Stop-race policy could not be updated");
        controller.applySplitTunnelPolicyUpdate();
        waitSplitCondition([&] {
            return publicActionApplied && controller.connectionState() == "Disconnected" && !agentCallInFlight();
        }, "explicit Stop/Cancel during a policy reconnect did not finish disconnected");
        // Also cross the real750ms coalescing interval: a stale timer must not
        // restart once the explicit public action cancelled the pending work.
        const auto quietUntil = std::chrono::steady_clock::now() + 850ms;
        waitSplitCondition([&] { return std::chrono::steady_clock::now() >= quietUntil; },
            "split Stop-race quiet observation did not finish");
        const auto after = native->snapshot();
        expect(nativeStopEntered && publicActionApplied && actionInsideNativeCall && !timedOut &&
            !native->connected && !native->overlappedConnect && !controller.connectionRequestedForTesting() &&
            controller.connectionState() == "Disconnected" &&
            std::count_if(after.begin(), after.end(), [](const auto& call) { return call.command == "connect"; }) == 1,
            "policy reconnect resurrected a connection after explicit Stop/Cancel inside its native Stop event loop");
        expect(std::count_if(after.begin(), after.end(), [](const auto& call) { return call.command == "release"; }) == 1 &&
            !native->protection, "Stop/Cancel during protected reconnect did not perform exactly one explicit release");
        {
            const std::lock_guard lock(native->mutex);
            native->duringDisconnect = {};
        }
    }
    }
    std::cout << "[PASS] explicit Stop and Cancel inside policy reconnect native Stop never restart\n";
}

struct ProtectedReconnectServiceState {
    std::mutex mutex;
    devour::agent::ProtectionSnapshot protection;
    std::optional<devour::agent::protection::Generation> reconnectEpoch;
    std::optional<devour::agent::LocalAgentSessionSelection> selection;
    std::atomic<int> connects{0}, disconnects{0}, legacyReleases{0}, typedReleases{0}, protectedDisconnects{0};
    std::atomic<int> heldOwnerDisconnects{0};
    bool oldService{false};
    bool failTeardown{false};
    std::atomic<bool> loseDisconnectReply{false};
    std::atomic<bool> loseReconnectStatus{false};
    std::string protectedDisconnectKey;
    std::atomic<bool> failConnect{false};
    std::atomic<bool> openDuringReconnect{false};
    std::function<void()> duringProtectedDisconnect;
    std::function<void()> duringProtectionStatus;
    std::atomic<bool> protectedStatusArmed{true};
    std::atomic<unsigned> protectedStatusReadsToSkip{0U};
};

// An entirely in-memory IPC boundary. The application uses its production
// LocalAgentVpnAgent and the real session discovery/adoption path.
class ProtectedReconnectServiceClient final : public devour::agent::ILocalAgentClient {
public:
    explicit ProtectedReconnectServiceClient(std::shared_ptr<ProtectedReconnectServiceState> state)
        : state_(std::move(state)) {}
    devour::agent::LocalAgentCapabilities capabilities() override
    { return {.available = true, .protocolVersion = devour::agent::LocalAgentProtocolVersion,
        .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes,
        .supportedProtocols = {"wg_adaptive", "xray_client"},
        .sessionCommandsAvailable = true, .healthCommandAvailable = true}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override { return {}; }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    { const std::lock_guard lock(state_->mutex); return result(); }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection,
        std::string, devour::agent::SplitTunnelPolicy) override
    {
        using namespace devour::agent;
        const std::lock_guard lock(state_->mutex);
        ++state_->connects;
        if (state_->protection.mode != protection::ProtectionMode::NoBlocking &&
            state_->connects > 1 && state_->protection.observed != ProtectionObservation::Protected)
            state_->openDuringReconnect = true;
        if (state_->failConnect) return {.error = LocalAgentError::Rejected};
        state_->selection = std::move(selection);
        state_->protection.phase = protection::ProtectionPhase::OnlineProtected;
        state_->protection.observed = state_->protection.mode == protection::ProtectionMode::NoBlocking
            ? ProtectionObservation::Open : ProtectionObservation::Protected;
        ++state_->protection.generation.value;
        return result();
    }
    devour::agent::LocalAgentSessionResult disconnectSession([[maybe_unused]] std::string key) override
    {
        const std::lock_guard lock(state_->mutex);
#if defined(__linux__) && !defined(__ANDROID__)
        if (key.starts_with(devour::agent::LinuxOwnerDisconnectKeyPrefix)) ++state_->heldOwnerDisconnects;
#endif
        ++state_->disconnects;
        state_->selection.reset();
        return result();
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    { const std::lock_guard lock(state_->mutex); ++state_->legacyReleases; return result(); }
    devour::agent::ProtectionSnapshot protectionStatus() override
    {
        std::function<void()> delayed;
        { const std::lock_guard lock(state_->mutex);
          if (state_->protectedStatusReadsToSkip) --state_->protectedStatusReadsToSkip;
          else {
              state_->protectedStatusArmed = true;
              delayed = std::move(state_->duringProtectionStatus);
          } }
        if (delayed) delayed();
        const std::lock_guard lock(state_->mutex);
        return state_->protection;
    }
    devour::agent::ProtectionSnapshot protectionStatusForReconnect(
        devour::agent::protection::Generation epoch) override
    {
        if (state_->loseReconnectStatus) return {};
        auto snapshot = protectionStatus();
        const std::lock_guard lock(state_->mutex);
        if (!state_->reconnectEpoch || *state_->reconnectEpoch != epoch)
            snapshot.error = devour::agent::protection::ProtectionError::StaleGeneration;
        return snapshot;
    }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation, std::string idempotencyKey) override
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        std::unique_lock lock(state_->mutex);
        auto& snapshot = state_->protection;
        if (operation == ProtectionOperation::DisconnectProtected && state_->reconnectEpoch &&
            state_->protectedDisconnectKey == idempotencyKey) {
            if (state_->loseDisconnectReply) return {};
            auto replay = snapshot;
            replay.reconnectEpoch = state_->reconnectEpoch;
            return replay;
        }
        if (mutation.expected != snapshot.generation) {
            auto stale = snapshot; stale.error = ProtectionError::StaleGeneration; return stale;
        }
        if (operation == ProtectionOperation::DisconnectProtected) {
            ++state_->protectedDisconnects;
            if (state_->oldService) {
                auto unsupported = snapshot; unsupported.error = ProtectionError::Unavailable; return unsupported;
            }
            state_->selection.reset();
            snapshot.phase = snapshot.mode == ProtectionMode::NoBlocking
                ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected;
            snapshot.observed = snapshot.mode == ProtectionMode::NoBlocking
                ? ProtectionObservation::Open : ProtectionObservation::Protected;
            const auto delayed = state_->duringProtectedDisconnect;
            if (delayed) { lock.unlock(); delayed(); lock.lock(); }
        } else if (operation == ProtectionOperation::Release) {
            ++state_->typedReleases;
            state_->selection.reset();
            snapshot.phase = ProtectionPhase::IdleOpen;
            snapshot.observed = ProtectionObservation::Open;
        } else {
            auto unsupported = snapshot; unsupported.error = ProtectionError::Unavailable; return unsupported;
        }
        ++snapshot.generation.value;
        if (operation == ProtectionOperation::DisconnectProtected) {
            state_->reconnectEpoch = snapshot.generation;
            state_->protectedDisconnectKey = std::move(idempotencyKey);
        }
        else if (operation == ProtectionOperation::Release) {
            state_->reconnectEpoch.reset();
            snapshot.lastOwnerStop = snapshot.generation;
        }
        snapshot.error = ProtectionError::None;
        if (operation == ProtectionOperation::DisconnectProtected && state_->loseDisconnectReply)
            throw std::runtime_error("synthetic lost protected disconnect reply after apply");
        if (operation == ProtectionOperation::DisconnectProtected && state_->failTeardown) {
            auto failed = snapshot; failed.error = ProtectionError::CleanupRequired; return failed;
        }
        return snapshot;
    }
    devour::agent::LocalAgentHealthResult counterHealth() override
    {
        const std::lock_guard lock(state_->mutex);
        if (!state_->selection) return {.error = devour::agent::LocalAgentError::Unavailable};
        return {.snapshot = devour::agent::LocalAgentHealthSnapshot{.selection = *state_->selection,
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
            .dnsHealthy = true, .egressProbeHealthy = true}};
    }
private:
    devour::agent::LocalAgentSessionResult result() const
    { return {.state = state_->selection ? devour::agent::LocalAgentConnectionState::Connected :
        devour::agent::LocalAgentConnectionState::Disconnected, .selection = state_->selection}; }
    std::shared_ptr<ProtectedReconnectServiceState> state_;
};

struct ExternalStopFixture {
    std::shared_ptr<ProtectedReconnectServiceState> service = std::make_shared<ProtectedReconnectServiceState>();
    std::atomic<int> guiConnects{0}, cliConnects{0}, guiMutations{0}, guiNativeStops{0};
    std::atomic<int> guiProtectionStatusReads{0}, guiProtectionStatusInFlight{0};
    std::atomic<bool> networkAvailable{true}, networkChanged{false};
    std::atomic<char> networkScopeMarker{'a'};
    std::atomic<bool> serviceUnavailable{false};
    std::atomic<bool> capabilitiesUnavailable{false}, sessionStatusUnavailable{false}, counterHealthUnavailable{false};
    std::atomic<int> capabilityReads{0}, connectedStatusReads{0}, failedCapabilityReads{0}, failedStatusReads{0}, counterHealthReads{0};
    std::atomic<bool> minimalOwnerStatus{false};
    bool terminalErrorAfterStop{false};
    devour::agent::protection::ProtectionError stopDebt{devour::agent::protection::ProtectionError::None};
    std::mutex observationMutex;
    std::vector<std::optional<devour::agent::protection::Generation>> guiAuthorities;
    std::optional<devour::agent::ProtectionSnapshot> staleGuiStatus;
    std::function<void()> duringNextGuiHealth;
    std::function<void()> afterNextGuiDisconnectApplied;
    std::atomic<bool> staleDelivered{false};
    std::atomic<bool> failNextConnectedHealth{false};
    std::atomic<int> missingHealthConnectOrdinal{0};
    std::atomic<int> missingNativeHealthReads{0};
    std::optional<devour::agent::LocalAgentSessionSelection> failedNativeSelection;
};

class ExternalStopScope final : public devour::failover::INetworkScopeProvider {
public:
    explicit ExternalStopScope(std::shared_ptr<ExternalStopFixture> fixture):fixture_(std::move(fixture)){}
    devour::failover::NetworkScopeResult currentScope() override
    { return fixture_->networkAvailable ? devour::failover::NetworkScopeResult{
        .status=devour::failover::NetworkScopeStatus::Available,.scopeId=std::string(64U,fixture_->networkScopeMarker.load())} :
        devour::failover::NetworkScopeResult{.status=devour::failover::NetworkScopeStatus::Unavailable}; }
private:
    std::shared_ptr<ExternalStopFixture> fixture_;
};
class ExternalStopNetworkEvents final : public devour::failover::INetworkChangeMonitor {
public:
    explicit ExternalStopNetworkEvents(std::shared_ptr<ExternalStopFixture> fixture):fixture_(std::move(fixture)){}
    bool healthy() const noexcept override { return true; }
    devour::failover::NetworkChangeEvents consumeEvents() noexcept override
    { return {.networkChanged=fixture_->networkChanged.exchange(false)}; }
private:
    std::shared_ptr<ExternalStopFixture> fixture_;
};
devour::app::FailoverPersistenceRuntimeFactory externalStopPersistence(std::shared_ptr<ExternalStopFixture> fixture)
{
    return [fixture] {
        auto runtime=splitPersistence()();
        runtime->networkScopeProvider=std::make_unique<ExternalStopScope>(fixture);
        runtime->networkChangeMonitor=std::make_unique<ExternalStopNetworkEvents>(fixture);
        return runtime;
    };
}

class ExternalStopServiceClient final : public devour::agent::ILocalAgentClient {
public:
    ExternalStopServiceClient(std::shared_ptr<ExternalStopFixture> fixture, bool gui)
        : fixture_(std::move(fixture)), inner_(fixture_->service), gui_(gui) {}
    devour::agent::LocalAgentCapabilities capabilities() override
    {
        ++fixture_->capabilityReads;
        if (fixture_->capabilitiesUnavailable) {
            ++fixture_->failedCapabilityReads;
            return {.admissionError=devour::agent::LocalAgentError::Unavailable};
        }
        auto value=inner_.capabilities(); value.supportedProtocols.push_back("hysteria2"); return value;
    }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest request) override
    { return inner_.stageProfile(std::move(request)); }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    {
        if(fixture_->serviceUnavailable || fixture_->sessionStatusUnavailable) {
            ++fixture_->failedStatusReads;
            return {.error=devour::agent::LocalAgentError::Unavailable};
        }
        auto value=inner_.sessionStatus();
        if (value.state==devour::agent::LocalAgentConnectionState::Connected) ++fixture_->connectedStatusReads;
        return value;
    }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection,
        std::string key, devour::agent::SplitTunnelPolicy policy) override
    {
        if(gui_) ++fixture_->guiConnects; else ++fixture_->cliConnects;
        return inner_.connectSession(std::move(selection),std::move(key),std::move(policy));
    }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection selection,
        std::string key, devour::agent::SplitTunnelPolicy policy,
        std::optional<devour::agent::protection::Generation> authority) override
    {
        if(gui_) {
            const std::lock_guard lock(fixture_->observationMutex);
            fixture_->guiAuthorities.push_back(authority);
        }
        {
            const std::lock_guard lock(fixture_->service->mutex);
            const auto& stop=fixture_->service->protection.lastOwnerStop;
            if(authority&&stop&&(authority->machineSessionId!=stop->machineSessionId||authority->value<stop->value)) {
                if(gui_)++fixture_->guiConnects;else ++fixture_->cliConnects;
                return {.error=devour::agent::LocalAgentError::Rejected};
            }
        }
        return connectSession(std::move(selection),std::move(key),std::move(policy));
    }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string key) override
    {
        if(gui_)++fixture_->guiNativeStops;
        const auto result=inner_.disconnectSession(std::move(key));
        if(gui_) {
            std::function<void()> afterApplied;
            { const std::lock_guard lock(fixture_->observationMutex);
              afterApplied=std::move(fixture_->afterNextGuiDisconnectApplied); }
            // Keep the successful reply in the worker after service-side
            // application. No fixture/service mutex is held across the gate.
            if(afterApplied)afterApplied();
        }
        return result;
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string key) override
    { if(gui_)++fixture_->guiNativeStops;return inner_.releaseProtection(std::move(key)); }
    devour::agent::ProtectionSnapshot protectionStatus() override
    {
        if(gui_) { ++fixture_->guiProtectionStatusReads; ++fixture_->guiProtectionStatusInFlight; }
        struct FinishRead {
            ExternalStopFixture& fixture; bool gui;
            ~FinishRead(){if(gui)--fixture.guiProtectionStatusInFlight;}
        } finish{*fixture_,gui_};
        if(fixture_->serviceUnavailable) return {};
        if(gui_&&fixture_->minimalOwnerStatus) {
            const auto actual=inner_.protectionStatus();
            return {.generation=actual.lastOwnerStop.value_or(actual.generation),
                .error=devour::agent::protection::ProtectionError::MachineBusy,.lastOwnerStop=actual.lastOwnerStop};
        }
        if(gui_) {
            const std::lock_guard lock(fixture_->observationMutex);
            if(fixture_->staleGuiStatus) {
                auto value=*fixture_->staleGuiStatus; fixture_->staleGuiStatus.reset();
                fixture_->staleDelivered=true; return value;
            }
        }
        return withStopDebt(inner_.protectionStatus());
    }
    devour::agent::ProtectionSnapshot protectionStatusForReconnect(devour::agent::protection::Generation epoch) override
    {
        if(gui_) { ++fixture_->guiProtectionStatusReads; ++fixture_->guiProtectionStatusInFlight; }
        struct FinishRead {
            ExternalStopFixture& fixture; bool gui;
            ~FinishRead(){if(gui)--fixture.guiProtectionStatusInFlight;}
        } finish{*fixture_,gui_};
        return inner_.protectionStatusForReconnect(epoch);
    }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation,std::string key) override
    { if(gui_)++fixture_->guiMutations;return withStopDebt(inner_.mutateProtection(operation,mutation,std::move(key))); }
    devour::agent::LocalAgentHealthResult counterHealth() override
    {
        ++fixture_->counterHealthReads;
        if(gui_) {
            std::function<void()> duringHealth;
            { const std::lock_guard lock(fixture_->observationMutex);
              duringHealth=std::move(fixture_->duringNextGuiHealth); }
            if(duringHealth) duringHealth();
        }
        if(fixture_->serviceUnavailable || fixture_->counterHealthUnavailable)
            return {.error=devour::agent::LocalAgentError::Unavailable};
        { const std::lock_guard lock(fixture_->service->mutex);
          // Match WindowsWireGuardSession::health after a completed external
          // Stop: IPC works, but no native selection can supply telemetry.
          // A cancelled restored watchdog can retain its terminal deadline
          // error instead. That first hard sample must not start a fallback.
          if(!fixture_->service->selection) return {.sessionError=fixture_->terminalErrorAfterStop
              ? devour::agent::LocalAgentSessionError::ConnectDeadlineExceeded
              : devour::agent::LocalAgentSessionError::HealthUnavailable}; }
        if (fixture_->failNextConnectedHealth.exchange(false)) {
            const std::lock_guard lock(fixture_->observationMutex);
            fixture_->failedNativeSelection = inner_.sessionStatus().selection;
            return {.sessionError = devour::agent::LocalAgentSessionError::HealthUnavailable,
                .adapterErrorCode = "engine_exited"};
        }
        if (fixture_->missingHealthConnectOrdinal > 0 &&
            fixture_->guiConnects == fixture_->missingHealthConnectOrdinal) {
            ++fixture_->missingNativeHealthReads;
            return {.sessionError = devour::agent::LocalAgentSessionError::HealthUnavailable};
        }
        return inner_.counterHealth();
    }
private:
    devour::agent::ProtectionSnapshot withStopDebt(devour::agent::ProtectionSnapshot snapshot) const
    {
        const std::lock_guard lock(fixture_->service->mutex);
        if(fixture_->service->connects>0&&!fixture_->service->selection&&
            snapshot.available&&snapshot.phase==devour::agent::protection::ProtectionPhase::IdleOpen)
            snapshot.error=fixture_->stopDebt;
        return snapshot;
    }
    std::shared_ptr<ExternalStopFixture> fixture_;
    ProtectedReconnectServiceClient inner_;
    bool gui_;
};

class ExternalStopCatalogRuntime final : public devour::app::IClientLifecycleRuntime {
public:
    ExternalStopCatalogRuntime(int& calls,std::shared_ptr<ExternalStopFixture> fixture,bool gui)
        :inner_(calls,true,true,false,false,true,gui?std::string{}:"hysteria2"),service_(std::move(fixture),gui){}
    bool policyRefreshEnabled() const noexcept override { return inner_.policyRefreshEnabled(); }
    devour::app::ClientPolicySnapshot loadCachedPolicy() override { return inner_.loadCachedPolicy(); }
    devour::app::ClientLifecycleSnapshot bootstrap() override { return withHy2(inner_.bootstrap()); }
    devour::app::ClientLifecycleSnapshot observe() override { return withHy2(inner_.observe()); }
    devour::agent::ProtectionSnapshot protectionStatus() override { return service_.protectionStatus(); }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation,const std::string& key) override
    { return service_.mutateProtection(operation,mutation,key); }
private:
    static devour::app::ClientLifecycleSnapshot withHy2(devour::app::ClientLifecycleSnapshot value)
    {
        value.connectionCandidates.front().protocol="hysteria2";
        return value;
    }
    CatalogRuntime inner_;
    ExternalStopServiceClient service_;
};

// Unlike the earlier crash fixtures, ProtectionStatus succeeds across the
// restart. There is no failed health/IPC prefix to set recovery-pending first.
class RestartReleaseCatalogRuntime final : public devour::app::IClientLifecycleRuntime {
public:
    RestartReleaseCatalogRuntime(int& calls, std::shared_ptr<ExternalStopFixture> fixture,
        const std::string& protocol, const bool independentEntries = false)
        : inner_(calls, true, true, false, false, true, protocol), service_(std::move(fixture), true),
          independentEntries_(independentEntries) {}
    devour::app::ClientLifecycleSnapshot bootstrap() override { return withRecoveryPlan(inner_.bootstrap()); }
    devour::app::ClientLifecycleSnapshot observe() override { return withRecoveryPlan(inner_.observe()); }
    devour::agent::ProtectionSnapshot protectionStatus() override { return service_.protectionStatus(); }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation, const std::string& key) override
    { return service_.mutateProtection(operation, mutation, key); }
private:
    devour::app::ClientLifecycleSnapshot withRecoveryPlan(devour::app::ClientLifecycleSnapshot snapshot) const
    {
        // The A/B/C fence fixture needs three independently eligible entries.
        // The shared catalog otherwise puts its last two choices on one entry.
        if (independentEntries_) snapshot.connectionCandidates.front().entryCode = "fixture_third";
        return snapshot;
    }
    CatalogRuntime inner_;
    ExternalStopServiceClient service_;
    bool independentEntries_;
};

void successfulStatusAcrossRestartDoesNotCancelServiceRestore(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousSettingsFormat = QSettings::defaultFormat();
    struct RestoreFormat { QSettings::Format value; ~RestoreFormat() { QSettings::setDefaultFormat(value); } } restore{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    unsigned rows = 0U;
    for (const auto* protocol : {"wg_adaptive", "amneziawg", "xray_client", "hysteria2", "openvpn"}) {
        const auto* descriptor = findProtocolDescriptor(protocol);
        expect(descriptor != nullptr, "restart-release matrix contains an unknown protocol");
        const QString publicProtocol = QString::fromLatin1(descriptor->publicCatalogCode.data(),
            static_cast<qsizetype>(descriptor->publicCatalogCode.size()));
        for (const bool cli : {true, false}) {
            for (unsigned outcome = 0U; outcome != 4U; ++outcome) {
                const bool ownerStop = outcome == 1U, failedRestore = outcome == 2U, stopBeforeRestore = outcome == 3U;
                const std::string row = std::string(cli ? "cli_" : "gui_") + protocol + '_' + std::to_string(outcome);
                try {
                    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope,
                        directory + "/restart-release-" + QString::number(rows));
                    auto fixture = std::make_shared<ExternalStopFixture>();
                    auto service = fixture->service;
                    service->protection = {.available = true, .mode = ProtectionMode::NoBlocking, .phase = ProtectionPhase::IdleOpen,
                        .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
                        .observed = ProtectionObservation::Open, .error = ProtectionError::None};
                    service->protection.generation.machineSessionId.fill(7U);
                    service->protection.generation.value = 1U;
                    ExternalStopServiceClient managed(fixture, true);
                    devour::client::OpenSslRequestIdGenerator ids;
                    const auto healthBase = std::chrono::steady_clock::now();
                    std::atomic<int> healthSeconds{0};
                    int bootstraps = 0;
                    ApplicationController controller([&] {
                        return std::make_unique<RestartReleaseCatalogRuntime>(bootstraps, fixture, protocol);
                    }, [&](LocalAgentVpnProfileBinding binding) {
                        return std::make_unique<LocalAgentVpnAgent>(std::move(binding), managed, ids,
                            [&] { return healthBase + std::chrono::seconds(healthSeconds.load()); });
                    }, externalStopPersistence(fixture));
                    controller.setForeignVpnSourceForTesting([] { return QString{}; });
                    controller.setSessionControlClientFactory([fixture] { return std::make_unique<ExternalStopServiceClient>(fixture, true); });
                    controller.setWindowVisible(true);
                    CrashRestoreState holdObservation;
                    RecoveryHoldTickObserver holdTick(holdObservation);
                    if (cli) QCoreApplication::instance()->installEventFilter(&holdTick);
                    bool scheduled = false, phasesFinished = false, restoredOnline = false, explicitStopSent = false;
                    std::atomic<bool> crossedRestart{false};
                    std::string phaseFailure;
                    QElapsedTimer holdClock;
                    const auto runPhases = [&] {
                        if (!controller.online() || scheduled) return;
                        scheduled = true;
                        try {
                            waitSplitCondition([&] { return !agentCallInFlight() && fixture->guiProtectionStatusInFlight == 0; },
                                "initial Online status work did not settle before crossing restart");
                            const auto connects = fixture->guiConnects.load(), mutations = fixture->guiMutations.load();
                            const auto nativeStops = fixture->guiNativeStops.load(), healthReads = fixture->counterHealthReads.load();
                            const auto unchanged = [&] {
                                return fixture->guiConnects == connects && fixture->guiMutations == mutations &&
                                    fixture->guiNativeStops == nativeStops;
                            };
                            std::optional<LocalAgentSessionSelection> savedSelection;
                            Generation before{}, recoveryRelease{};
                            {
                                const std::lock_guard lock(service->mutex);
                                savedSelection = service->selection;
                                before = service->protection.generation;
                                expect(savedSelection.has_value(), "restart fixture had no native session to restore");
                                service->duringProtectionStatus = [&, service] {
                                    if (ownerStop) {
                                        // A separate client performs the real typed release,
                                        // including its durable owner-Stop watermark.
                                        ProtectedReconnectServiceClient otherClient(service);
                                        const auto current = otherClient.protectionStatus();
                                        const auto stopped = otherClient.mutateProtection(ProtectionOperation::Release,
                                            {.expected = current.generation}, "restart-race-external-owner-stop");
                                        recoveryRelease = stopped.generation;
                                        crossedRestart = true;
                                        return;
                                    }
                                    const std::lock_guard lock(service->mutex);
                                    // This runs inside the old in-flight request. The transparent
                                    // retry returns the new service's successful recovery release.
                                    service->selection.reset();
                                    service->protection.phase = ProtectionPhase::IdleOpen;
                                    service->protection.observed = ProtectionObservation::Open;
                                    ++service->protection.generation.value;
                                    recoveryRelease = service->protection.generation;
                                    crossedRestart = true;
                                };
                            }
                            expect(!controller.serviceConnectionRecoveryPending(),
                                "restart-release fixture accidentally prefixed a failed health/IPC reply");
                            controller.refreshProtectionStatus();
                            waitSplitCondition([&] {
                                return crossedRestart && !agentCallInFlight() && fixture->guiProtectionStatusInFlight == 0 &&
                                    !controller.protectionController()->property("refreshing").toBool() &&
                                    controller.protectionController()->property("generationValue").toULongLong() >= recoveryRelease.value;
                            }, "successful in-flight ProtectionStatus never projected the restarted service release");
                            expect(recoveryRelease.machineSessionId == before.machineSessionId && recoveryRelease.value > before.value,
                                "restart fixture did not retain the machine id and advance the recovery generation");
                            expect(fixture->counterHealthReads == healthReads && unchanged(),
                                "crossing ProtectionStatus required an unavailable health prefix or mutated the native session");
                            if (ownerStop) {
                                if (cli) expect(!controller.connectionRequestedForTesting() && !controller.online(),
                                    "an explicit external owner Stop failed to retire automatic intent");
                            } else {
                                expect(controller.connectionRequestedForTesting(),
                                    "successful ProtectionStatus across restart cancelled intent on the service's own recovery release");
                                controller.pollHealthForTesting();
                                expect(controller.connectionRequestedForTesting() && unchanged(),
                                    "the restart's first missing native sample cancelled or mutated the recovery intent");
                                holdObservation.restarted = true;
                                holdObservation.unknownSamples = 1;
                                if (cli) {
                                    waitSplitCondition([&] { return holdTick.observed; },
                                        "CLI hold did not poll before the service made its restore decision", 1500);
                                    expect(controller.connectionRequestedForTesting() && unchanged(),
                                        "CLI hold synthesized Stop/Release before the pending service restore");
                                }
                                if (failedRestore) {
                                    // Use the real LocalAgentVpnAgent's injected monotonic clock.
                                    // Repeated status discovery must not restart the ten-second bound.
                                    const auto discoverAgain = [&] {
                                        const auto reads = fixture->guiProtectionStatusReads.load();
                                        controller.setMobileApplicationActive(false);
                                        controller.setMobileApplicationActive(true);
                                        controller.refreshProtectionStatus();
                                        waitSplitCondition([&] {
                                            return fixture->guiProtectionStatusReads > reads &&
                                                fixture->guiProtectionStatusInFlight == 0 && !agentCallInFlight() &&
                                                !controller.protectionController()->property("refreshing").toBool();
                                        }, "no-restore control did not deliver repeated successful status discovery");
                                    };
                                    for (const int seconds : {4, 9}) {
                                        healthSeconds = seconds;
                                        discoverAgain();
                                        controller.pollHealthForTesting();
                                        expect(controller.connectionRequestedForTesting() && unchanged(),
                                            "repeated pre-deadline discovery cancelled the pending restore or mutated its session");
                                    }
                                    healthSeconds = 11;
                                    controller.pollHealthForTesting();
                                    expect(!controller.online() && !controller.busy() && unchanged(),
                                        "failed service restore retained stale Online/busy after bounded health grace or mutated the session");
                                    for (const int seconds : {12, 20}) {
                                        healthSeconds = seconds;
                                        discoverAgain();
                                        controller.pollHealthForTesting();
                                        expect(!controller.online() && !controller.busy() && unchanged(),
                                            "repeated post-deadline discovery restarted expired restore grace or mutated its session");
                                    }
                                } else if (stopBeforeRestore) {
                                    explicitStopSent = true;
                                    controller.stop();
                                    waitSplitCondition([&] { return !controller.stopping() && !agentCallInFlight() &&
                                        !controller.connectionRequestedForTesting(); }, "explicit Stop did not supersede pending service restore");
                                    const std::lock_guard lock(service->mutex);
                                    expect(service->protection.lastOwnerStop &&
                                        service->protection.lastOwnerStop->value > recoveryRelease.value && !service->selection,
                                        "Stop failed to invalidate the old service restore generation");
                                } else {
                                    const auto readsBeforeRestore = fixture->counterHealthReads.load();
                                    {
                                        const std::lock_guard lock(service->mutex);
                                        expect(service->protection.generation == recoveryRelease && !service->protection.lastOwnerStop,
                                            "a client Stop invalidated the service's pending restore authority");
                                        service->selection = savedSelection;
                                        service->protection.phase = ProtectionPhase::OnlineProtected;
                                        ++service->protection.generation.value;
                                    }
                                    controller.setMobileApplicationActive(false);
                                    controller.setMobileApplicationActive(true);
                                    controller.pollHealthForTesting();
                                    waitSplitCondition([&] { return controller.online() && !controller.serviceConnectionRecoveryPending(); },
                                        "service restore after a successful crossing ProtectionStatus did not return Online");
                                    restoredOnline = true;
                                    expect(controller.connectionRequestedForTesting() && unchanged() &&
                                        fixture->counterHealthReads > readsBeforeRestore,
                                        "service restore caused a duplicate Connect, Disconnect or Release");
                                }
                            }
                        } catch (const std::exception& failure) {
                            phaseFailure = failure.what();
                            explicitStopSent = true;
                            controller.stop();
                        }
                        phasesFinished = true;
                    };
                    const auto observed = QObject::connect(&controller, &ApplicationController::connectionChanged, &controller, [&] {
                        if (controller.online() && !holdClock.isValid()) holdClock.start();
                    });
                    // A zero-delay callback from connectionChanged can run in
                    // ResponsiveTunnelAgent's nested Start loop while the core
                    // is still publishing. The CLI's own hold timer exists only
                    // after Start returned; its actual event is the gate here.
                    holdTick.duringTick = [&] {
                        if (!scheduled && controller.online()) QTimer::singleShot(0, &controller, runPhases);
                    };
                    int result = 0;
                    if (cli) {
                        qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/restart-release-" + QString::fromStdString(row) + ".txt").toUtf8());
                        result = runCommandLine(parseCommandLine({"Devour", "--connect", "--protocol", publicProtocol,
                            "--hold", "2", "--connect-timeout", "2"}), controller);
                    } else {
                        controller.startClientLifecycle();
                        waitSplitCondition([&] { return controller.canStart() && !controller.clientLifecycleBusy() &&
                            !controller.serviceSessionDiscoveryPending(); }, "restart-release GUI did not finish initial discovery");
                        expect(controller.setManagedProtocolPin(publicProtocol), "restart-release GUI refused its protocol");
                        controller.start();
                        waitSplitCondition([&] { return controller.online(); }, "restart-release GUI Start did not return Online");
                        runPhases();
                        waitSplitCondition([&] { return phasesFinished; }, "restart-release GUI phases did not complete", 6000);
                    }
                    QObject::disconnect(observed);
                    if (!phaseFailure.empty()) throw std::runtime_error(phaseFailure);
                    expect(scheduled && phasesFinished && crossedRestart, "restart-release matrix omitted its in-flight status boundary");
                    if (ownerStop && !cli) {
                        // A projection applied inside another agent call may
                        // defer reconciliation. Observe again after the phase
                        // unwinds, before this GUI sends its own explicit Stop.
                        controller.refreshProtectionStatus();
                        waitSplitCondition([&] { return !controller.connectionRequestedForTesting() && !controller.online(); },
                            "an explicit external owner Stop failed to retire automatic intent");
                        expect(fixture->guiMutations == 0 && fixture->guiNativeStops == 0 && fixture->guiConnects == 1,
                            "observing external owner Stop mutated the GUI's native session");
                    }
                    if (cli) {
                        expect(result == (outcome == 0U ? 0 : 1), "restart-release CLI hold returned the wrong result");
                        if (outcome == 0U || failedRestore)
                            expect(holdClock.elapsed() >= 1900 && holdClock.elapsed() < 4000,
                                "restart-release recovery shortened or extended the original finite CLI hold");
                    }
                    if (!cli && !explicitStopSent) controller.stop();
                    waitSplitCondition([&] { return !controller.stopping() && !agentCallInFlight() &&
                        controller.connectionState() == "Disconnected" && !controller.connectionRequestedForTesting(); },
                        "final explicit Stop did not settle the restart-release case");
                    expect(service->connects == 1 && (outcome != 0U || restoredOnline),
                        "restart-release matrix duplicated Connect or skipped restored Online proof");
#if defined(__linux__) && !defined(__ANDROID__)
                    if (cli) {
                        const std::lock_guard lock(service->mutex);
                        expect(service->heldOwnerDisconnects == 1 && !service->selection &&
                            service->typedReleases == (ownerStop || stopBeforeRestore ? 1 : 0) && service->legacyReleases == 0,
                            "final Linux CLI Stop did not clear the session with its owner Disconnect acknowledgement");
                    } else
#endif
                    expect(service->typedReleases > 0 && service->legacyReleases == 0,
                        "final Stop did not complete through the typed owner release lane");
                    controller.shutdownForTesting();
                    if (cli) QCoreApplication::instance()->removeEventFilter(&holdTick);
                    std::cout << "[PASS] restart release race " << row << " successful-crossing-status=1\n";
                    ++rows;
                } catch (const std::exception& failure) {
                    throw std::runtime_error(row + ": " + failure.what());
                }
            }
        }
    }
    expect(rows == 40U, "restart-release protocol/client/outcome matrix omitted rows");
    std::cout << "[PASS] restart release race 40 cases: five protocols, CLI/GUI, restored Online, external owner Stop, bounded failure and Stop during restore\n";
}

void freshRequestNativeFailureAfterRecovery(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousFormat = QSettings::defaultFormat();
    struct Restore { QSettings::Format value; ~Restore() { QSettings::setDefaultFormat(value); } } restore{previousFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    for (const bool retry : {false, true}) {
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope,
            directory + "/fresh-request-native-failure-" + QString::number(retry));
        auto fixture = std::make_shared<ExternalStopFixture>();
        auto service = fixture->service;
        service->protection = {.available = true, .mode = ProtectionMode::NoBlocking, .phase = ProtectionPhase::IdleOpen,
            .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
            .observed = ProtectionObservation::Open, .error = ProtectionError::None};
        service->protection.generation.machineSessionId.fill(7U);
        service->protection.generation.value = 1U;
        ExternalStopServiceClient managed(fixture, true);
        devour::client::OpenSslRequestIdGenerator ids;
        int bootstraps = 0;
        ApplicationController controller([&] {
            // Empty protocol retains all three real candidates, including a working fallback.
            return std::make_unique<RestartReleaseCatalogRuntime>(bootstraps, fixture, "");
        }, [&](LocalAgentVpnProfileBinding binding) {
            return std::make_unique<LocalAgentVpnAgent>(std::move(binding), managed, ids);
        }, externalStopPersistence(fixture));
        controller.setForeignVpnSourceForTesting([] { return QString{}; });
        controller.setSessionControlClientFactory([fixture] { return std::make_unique<ExternalStopServiceClient>(fixture, true); });
        controller.setWindowVisible(true);
        controller.startClientLifecycle();
        waitSplitCondition([&] { return controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(); }, "fresh-request fixture did not finish discovery");
        controller.start();
        waitSplitCondition([&] { return controller.online() && fixture->guiConnects == 1; },
            "fresh-request fixture never established its old session");
        const auto oldRequest = controller.requestGenerationForTesting();
        {
            const std::lock_guard lock(service->mutex);
            service->selection.reset();
            service->protection.phase = ProtectionPhase::IdleOpen;
            ++service->protection.generation.value;
        }
        controller.refreshProtectionStatus();
        waitSplitCondition([&] { return controller.serviceConnectionRecoveryPending() && !agentCallInFlight(); },
            "fresh-request control did not enter the old session's recovery");
        ProtectedReconnectServiceClient otherClient(service);
        const auto status = otherClient.protectionStatus();
        const auto stopped = otherClient.mutateProtection(ProtectionOperation::Release,
            {.expected = status.generation}, "fresh-request-external-owner-stop");
        expect(stopped.lastOwnerStop == stopped.generation, "fresh-request external typed Stop omitted its watermark");
        controller.refreshProtectionStatus();
        waitSplitCondition([&] { return !controller.connectionRequestedForTesting() && !controller.online() &&
            !controller.busy() && !agentCallInFlight(); }, "external Stop failed to retire the recovery intent");
        fixture->failNextConnectedHealth = true;
        if (retry) controller.retry(); else controller.start();
        waitSplitCondition([&] { return !agentCallInFlight(); }, "new explicit request did not settle");
        // Assert the failure reached the real bridge before judging the fallback outcome.
        expect(fixture->failedNativeSelection.has_value() && fixture->guiConnects >= 2,
            "new candidate A did not accept Connect and return engine_exited as its first health");
        std::cout << "[OBSERVE] fresh request explicit=" << (retry ? "Retry" : "Start")
            << " connects=" << fixture->guiConnects << " state=" << controller.connectionState().toStdString()
            << " recovery=" << controller.serviceConnectionRecoveryPending() << '\n';
        waitSplitCondition([&] { return controller.online() && fixture->guiConnects == 3; },
            "new candidate B did not reach fresh native Online after A's engine_exited", 6000);
        const auto selection = managed.sessionStatus().selection;
        expect(controller.online() && controller.connectionRequestedForTesting() && fixture->guiConnects == 3 &&
            selection && selection->candidateId != fixture->failedNativeSelection->candidateId &&
            controller.requestGenerationForTesting() > oldRequest && !controller.serviceConnectionRecoveryPending(),
            "old recovery swallowed the new request's engine_exited instead of failing over to candidate B Online");
        controller.stop();
        waitSplitCondition([&] { return !controller.stopping() && !agentCallInFlight() &&
            !controller.connectionRequestedForTesting(); }, "fresh-request final Stop did not settle");
        controller.shutdownForTesting();
        std::cout << "[PASS] fresh request native failover explicit=" << (retry ? "Retry" : "Start")
            << " old-recovery=1 typed-external-stop=1 A-first-health=engine_exited B-Online=1\n";
    }
}

void recoveredSessionFailureThenMissingHealthFailsOverAgain(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousFormat = QSettings::defaultFormat();
    struct Restore { QSettings::Format value; ~Restore() { QSettings::setDefaultFormat(value); } } restore{previousFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory + "/recovered-native-three-candidates");
    auto fixture = std::make_shared<ExternalStopFixture>();
    auto service = fixture->service;
    service->protection = {.available = true, .mode = ProtectionMode::NoBlocking, .phase = ProtectionPhase::IdleOpen,
        .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
        .observed = ProtectionObservation::Open, .error = ProtectionError::None};
    service->protection.generation.machineSessionId.fill(7U);
    service->protection.generation.value = 1U;
    ExternalStopServiceClient managed(fixture, true);
    devour::client::OpenSslRequestIdGenerator ids;
    const auto healthBase = std::chrono::steady_clock::now();
    std::atomic<int> healthSeconds{0};
    int bootstraps = 0;
    ApplicationController controller([&] {
        return std::make_unique<RestartReleaseCatalogRuntime>(bootstraps, fixture, "", true);
    }, [&](LocalAgentVpnProfileBinding binding) {
        return std::make_unique<LocalAgentVpnAgent>(std::move(binding), managed, ids,
            [&] { return healthBase + std::chrono::seconds(healthSeconds.load()); });
    }, externalStopPersistence(fixture));
    controller.setForeignVpnSourceForTesting([] { return QString{}; });
    controller.setSessionControlClientFactory([fixture] { return std::make_unique<ExternalStopServiceClient>(fixture, true); });
    controller.setWindowVisible(true);
    controller.startClientLifecycle();
    waitSplitCondition([&] { return controller.canStart() && !controller.clientLifecycleBusy() &&
        !controller.serviceSessionDiscoveryPending(); }, "three-candidate recovery fixture did not finish discovery");
    controller.start();
    waitSplitCondition([&] { return controller.online() && fixture->guiConnects == 1; }, "candidate A never reached Online");
    const auto originalSelection = managed.sessionStatus().selection;
    const auto originalRequest = controller.requestGenerationForTesting();
    const auto mutations = fixture->guiMutations.load();
    {
        const std::lock_guard lock(service->mutex);
        service->selection.reset();
        service->protection.phase = ProtectionPhase::IdleOpen;
        ++service->protection.generation.value;
    }
    controller.refreshProtectionStatus();
    waitSplitCondition([&] { return controller.serviceConnectionRecoveryPending() && !agentCallInFlight(); },
        "successful restart status did not enter A recovery");
    fixture->failNextConnectedHealth = true;
    fixture->missingHealthConnectOrdinal = 2;
    healthSeconds = 4;
    {
        const std::lock_guard lock(service->mutex);
        service->selection = originalSelection;
        service->protection.phase = ProtectionPhase::OnlineProtected;
    }
    // Discovery adopts the restored A. Its first native health fails, then the
    // actual bridge accepts B and starts B's independent missing-health budget.
    controller.setMobileApplicationActive(false);
    controller.setMobileApplicationActive(true);
    waitSplitCondition([&] { return !agentCallInFlight() && fixture->guiConnects == 2 && fixture->failedNativeSelection; },
        "restored A did not fail engine_exited and accept candidate B");
    expect(fixture->failedNativeSelection == originalSelection, "engine_exited did not belong to restored A");
    const auto bSelection = managed.sessionStatus().selection;
    expect(bSelection && originalSelection && bSelection != originalSelection, "candidate B reused A's selection");
    expect(!controller.serviceConnectionRecoveryPending(), "B's accepted Connect retained A's recovery binding");
    const auto requestWithB = controller.requestGenerationForTesting();
    expect(requestWithB > originalRequest && controller.connectionRequestedForTesting(),
        "read-only adoption did not carry the same intent through its local request generation");
    controller.pollHealthForTesting();
    expect(fixture->missingNativeHealthReads > 0 && !controller.online() && fixture->guiConnects == 2,
        "B did not enter its own real native missing-health grace");
    healthSeconds = 13;
    controller.pollHealthForTesting();
    expect(fixture->guiConnects == 2 && !controller.online() && controller.connectionRequestedForTesting(),
        "B's fresh ten-second health budget expired early");
    healthSeconds = 14;
    controller.pollHealthForTesting();
    std::cout << "[OBSERVE] recovered A engine_exited; B missing-health expiry connects=" << fixture->guiConnects
        << " state=" << controller.connectionState().toStdString()
        << " recovery=" << controller.serviceConnectionRecoveryPending() << '\n';
    waitSplitCondition([&] { return controller.online() && fixture->guiConnects == 3; },
        "A recovery fence swallowed B's native-health timeout instead of failing over to C Online", 6000);
    const auto cSelection = managed.sessionStatus().selection;
    expect(cSelection && cSelection != bSelection && cSelection != originalSelection &&
        controller.connectionRequestedForTesting() && !controller.serviceConnectionRecoveryPending() &&
        controller.requestGenerationForTesting() == requestWithB && fixture->guiMutations == mutations,
        "three-candidate failover changed intent/authority or retained the previous recovery binding");
    {
        const std::lock_guard lock(fixture->observationMutex);
        expect(fixture->guiAuthorities.size() == 3U && fixture->guiAuthorities[0] &&
            fixture->guiAuthorities[0] == fixture->guiAuthorities[1] &&
            fixture->guiAuthorities[1] == fixture->guiAuthorities[2],
            "in-intent A/B/C failover replaced the original Connect authority");
    }
    controller.stop();
    waitSplitCondition([&] { return !controller.stopping() && !agentCallInFlight() &&
        !controller.connectionRequestedForTesting(); }, "three-candidate final Stop did not settle");
    controller.shutdownForTesting();
    std::cout << "[PASS] recovered A engine_exited -> B accepted Connect -> B native-health timeout -> C Online; same intent=1\n";
}

#ifdef _WIN32
void externalCliStopRetiresObservedGuiIntent(const QString& directory, const bool restored = false,
    const unsigned recoveryFirst = 0U)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    using namespace std::chrono_literals;
    const auto previousSettingsFormat=QSettings::defaultFormat();
    struct RestoreSettingsFormat {
        QSettings::Format value;
        ~RestoreSettingsFormat(){QSettings::setDefaultFormat(value);}
    } restoreSettingsFormat{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    unsigned rows=0U;
    for(const auto mode:{ProtectionMode::NoBlocking,ProtectionMode::Normal,ProtectionMode::Strict}) {
        for(const bool healthFirst:{false,true}) {
            QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,
                directory+"/external-stop-settings-"+QString::number(rows));
            auto fixture=std::make_shared<ExternalStopFixture>();
            fixture->terminalErrorAfterStop=restored;
            if(restored) fixture->stopDebt=healthFirst ? ProtectionError::DurableWriteRequired : ProtectionError::CleanupRequired;
            fixture->service->protection={.available=true,.mode=mode,.phase=ProtectionPhase::IdleOpen,
                .capabilities={.status=true,.mode=true,.guardedEngineAvailable=true},
                .observed=ProtectionObservation::Open,.error=ProtectionError::None};
            fixture->service->protection.generation.machineSessionId.fill(7U);
            fixture->service->protection.generation.value=1U;
            ExternalStopServiceClient guiClient(fixture,true),cliClient(fixture,false);
            devour::client::OpenSslRequestIdGenerator guiIds,cliIds;
            const auto healthBase=std::chrono::steady_clock::now();
            std::atomic<int> healthSeconds{0};
            int guiBootstraps=0,cliBootstraps=0;
            ApplicationController gui([&]{return std::make_unique<ExternalStopCatalogRuntime>(guiBootstraps,fixture,true);},
                [&](LocalAgentVpnProfileBinding binding){return std::make_unique<LocalAgentVpnAgent>(std::move(binding),guiClient,guiIds,
                    [&]{return healthBase+std::chrono::seconds(healthSeconds.load());});},externalStopPersistence(fixture));
            ApplicationController cli([&]{return std::make_unique<ExternalStopCatalogRuntime>(cliBootstraps,fixture,false);},
                [&](LocalAgentVpnProfileBinding binding){return std::make_unique<LocalAgentVpnAgent>(std::move(binding),cliClient,cliIds);},splitPersistence());
            gui.setForeignVpnSourceForTesting([]{return QString{};});
            cli.setForeignVpnSourceForTesting([]{return QString{};});
            gui.setSessionControlClientFactory([fixture]{return std::make_unique<ExternalStopServiceClient>(fixture,true);});
            cli.setSessionControlClientFactory([fixture]{return std::make_unique<ExternalStopServiceClient>(fixture,false);});
            gui.setWindowVisible(true);
            cli.startClientLifecycle();
            waitSplitCondition([&]{return cli.canStart()&&!cli.clientLifecycleBusy()&&!cli.serviceSessionDiscoveryPending();},
                "external Stop CLI fixture did not finish its initial composition");
            gui.startClientLifecycle();
            waitSplitCondition([&]{return gui.canStart()&&!gui.clientLifecycleBusy()&&!gui.serviceSessionDiscoveryPending();},
                "external Stop GUI fixture did not finish its initial composition");
            bool scheduled=false,adopted=false;
            std::string adoptionError;
            const auto observe=QObject::connect(&cli,&ApplicationController::connectionChanged,&cli,[&]{
                if(!cli.online()||scheduled)return;
                scheduled=true;
                QTimer::singleShot(0,&gui,[&]{try {
                    gui.setMobileApplicationActive(false);
                    gui.setMobileApplicationActive(true);
                    waitSplitCondition([&]{return gui.online();},"GUI did not adopt the CLI-owned HY2 session");
                    gui.refreshProtectionStatus();
                    waitSplitCondition([&]{return gui.protectionController()->property("phase").toString()=="online_protected"&&
                        !gui.protectionController()->property("refreshing").toBool();},
                        "GUI did not observe authoritative Online protection generation");
                    if(restored) {
                        fixture->serviceUnavailable=true;
                        gui.pollHealthForTesting();
                        expect(gui.serviceConnectionRecoveryPending()&&gui.connectionRequestedForTesting(),
                            "GUI did not retain the adopted connection during service IPC loss");
                        fixture->serviceUnavailable=false;
                        { const std::lock_guard lock(fixture->service->mutex);
                          ++fixture->service->protection.generation.value; }
                        // The service restores its durable selection without
                        // another client Connect. Resume drives production
                        // discovery, adoption and fresh native health proof.
                        gui.setMobileApplicationActive(false);
                        gui.setMobileApplicationActive(true);
                        waitSplitCondition([&]{return gui.online()&&!gui.serviceConnectionRecoveryPending();},
                            "GUI did not adopt the service-restored session with fresh native proof");
                        expect(gui.connectionRequestedForTesting()&&fixture->guiConnects==0&&
                            fixture->guiNativeStops==0&&fixture->guiMutations==0,
                            "genuine service crash recovery mutated or retired the user's request");
                    }
                    const auto online=guiClient.protectionStatus();
                    for(unsigned boundary=0U;boundary<6U;++boundary) {
                        auto uncertain=online;
                        uncertain.phase=ProtectionPhase::IdleOpen;
                        uncertain.observed=ProtectionObservation::Open;
                        ++uncertain.generation.value;
                        if(restored) uncertain.error=fixture->stopDebt;
                        if(boundary==0U)uncertain.observed=ProtectionObservation::Unknown;
                        else if(boundary==1U)uncertain={};
                        else if(boundary==2U)uncertain.generation.machineSessionId.fill(8U);
                        else if(boundary==3U)uncertain.generation=online.generation;
                        else if(boundary==4U)uncertain.lanRestoreRequired=true;
                        else uncertain.error=ProtectionError::RecoveryRequired;
                        { const std::lock_guard lock(fixture->observationMutex);fixture->staleGuiStatus=uncertain;fixture->staleDelivered=false; }
                        gui.refreshProtectionStatus();
                        waitSplitCondition([&]{return fixture->staleDelivered&&!agentCallInFlight()&&
                            !gui.protectionController()->property("refreshing").toBool();},
                            "uncertain/older external status boundary was not delivered");
                        expect(gui.connectionRequestedForTesting()&&gui.online()&&fixture->guiConnects==0,
                            "uncertain/older status cancelled the adopted request");
                    }
                    gui.refreshProtectionStatus();
                    waitSplitCondition([&]{return gui.protectionController()->property("phase").toString()=="online_protected"&&
                        !gui.protectionController()->property("refreshing").toBool();},
                        "GUI did not restore the actual Online observation");
                    adopted=true;
                }catch(const std::exception& failure){adoptionError=failure.what();}});
            });
            qputenv("DEVOUR_CLI_TRANSCRIPT_PATH",(directory+"/external-stop-"+QString::number(rows)+".txt").toUtf8());
            QElapsedTimer holdClock;holdClock.start();
            const int result=runCommandLine(parseCommandLine({"Devour","--connect","--protocol","hysteria2","--hold","1","--connect-timeout","2"}),cli);
            QObject::disconnect(observe);
            expect(adoptionError.empty(),adoptionError.c_str());
            expect(result==0&&scheduled&&adopted&&fixture->cliConnects==1&&fixture->guiConnects==0,
                "finite CLI hold failed or GUI adoption mutated its session");
            expect(holdClock.elapsed()>=900&&holdClock.elapsed()<4000&&cli.managedProtocolPin().isEmpty(),
                "external Stop regression extended the hold or lost immutable protocol-pin restoration");
            const auto idle=guiClient.protectionStatus();
            std::cout<<"external Stop service phase="<<static_cast<unsigned>(idle.phase)
                <<" typed="<<fixture->service->typedReleases<<" legacy="<<fixture->service->legacyReleases
                <<" disconnects="<<fixture->service->disconnects<<" guiConnects="<<fixture->guiConnects<<"\n";
            expect(idle.phase==ProtectionPhase::IdleOpen&&fixture->service->typedReleases>=1,
                "second-client finite hold did not perform its typed global Stop");
            const auto missing=guiClient.counterHealth();
            expect(missing.error==LocalAgentError::None&&missing.sessionError==(restored
                ? LocalAgentSessionError::ConnectDeadlineExceeded : LocalAgentSessionError::HealthUnavailable)&&!missing.snapshot,
                "external Stop fixture did not preserve the expected no-selection native result");
            int splitRefreshes=0;
            if(recoveryFirst!=0U) {
                // Withdrawal of the externally stopped adapter raises network
                // notifications before this GUI receives its next health or
                // periodic protection observation. Use the real controller
                // path, including the ordinary split refresh callback.
                gui.setSplitTunnelRefreshCallback([&]{++splitRefreshes;});
                if(healthFirst) {
                    // The first read began while the old tunnel was still
                    // Online. The second observation, after split refresh,
                    // must catch Stop before the native network teardown.
                    auto beforeStop=idle;
                    beforeStop.phase=ProtectionPhase::OnlineProtected;
                    beforeStop.observed=mode==ProtectionMode::NoBlocking
                        ? ProtectionObservation::Open : ProtectionObservation::Protected;
                    beforeStop.error=ProtectionError::None;
                    --beforeStop.generation.value;
                    const std::lock_guard lock(fixture->observationMutex);
                    fixture->staleGuiStatus=beforeStop;
                }
                if(recoveryFirst==1U) {
                    fixture->networkAvailable=false;fixture->networkChanged=true;
                    gui.processNetworkChangeForTesting();
                } else {
                    gui.splitTunnelPolicyUpdated();
                    gui.applySplitTunnelPolicyUpdate();
                }
                expect(!gui.connectionRequestedForTesting()&&gui.connectionState()=="Disconnected"&&
                    fixture->guiConnects==0&&fixture->guiNativeStops==0&&fixture->guiMutations==0,
                    "automatic recovery after external Stop retained intent or sent native teardown/release");
                fixture->networkAvailable=true;fixture->networkChanged=true;
                gui.processNetworkChangeForTesting();
                expect(splitRefreshes>0&&fixture->guiConnects==0&&!gui.connectionRequestedForTesting(),
                    "network recovery resurrected the GUI after another client's explicit Stop");
            }
            if(healthFirst) {
                gui.pollHealthForTesting();
                healthSeconds=11;
                gui.pollHealthForTesting();
                expect(fixture->guiConnects==0,
                    "GUI sent fallback Connect after another client's completed global Stop");
            }
            auto* protection=qobject_cast<ProtectionController*>(gui.protectionController());
            auto* lifecycle=gui.findChild<ClientLifecycleController*>();
            expect(protection&&lifecycle,"external Stop fixture lost its public protection status lane");
            QObject statusObserver;
            bool issuingPublicRead=false,publicReadRequested=false,publicReadDelivered=false;
            quint64 publicReadContext=0U,publicReadSequence=0U;
            int readsBeforePublicRequest=0;
            QEventLoop publicStatusLoop;
            QTimer publicStatusDeadline,publicStatusPoll;
            publicStatusDeadline.setSingleShot(true);
            publicStatusPoll.setInterval(1);
            QElapsedTimer publicStatusClock;publicStatusClock.start();
            std::vector<std::string> publicStatusTrace;
            const auto publicStatusSettled=[&] {
                return publicReadDelivered&&fixture->guiProtectionStatusReads>readsBeforePublicRequest&&
                    !agentCallInFlight()&&protection->phase()=="idle_open"&&!protection->refreshing();
            };
            const auto observeCompletedPublicStatus=[&] {
                if(publicStatusSettled())publicStatusLoop.quit();
            };
            QObject::connect(protection,&ProtectionController::statusRequested,&statusObserver,
                [&](quint64 context,quint64 sequence) {
                    publicStatusTrace.push_back("requested ms="+std::to_string(publicStatusClock.elapsed())+
                        " context="+std::to_string(context)+" sequence="+std::to_string(sequence)+
                        " refreshing="+std::to_string(protection->refreshing()));
                    if(issuingPublicRead&&!publicReadRequested) {
                        publicReadRequested=true;publicReadContext=context;publicReadSequence=sequence;
                    }
                });
            QObject::connect(lifecycle,&ClientLifecycleController::protectionStatusReceived,&statusObserver,
                [&](const ProtectionSnapshot& snapshot,quint64 context,quint64 sequence) {
                    publicStatusTrace.push_back("received ms="+std::to_string(publicStatusClock.elapsed())+
                        " context="+std::to_string(context)+" sequence="+std::to_string(sequence)+
                        " snapshotPhase="+std::to_string(static_cast<unsigned>(snapshot.phase))+
                        " snapshotError="+std::to_string(static_cast<unsigned>(snapshot.error))+
                        " publicPhase="+protection->phase().toStdString()+
                        " refreshing="+std::to_string(protection->refreshing()));
                    if(publicReadRequested&&context==publicReadContext&&sequence==publicReadSequence)
                        publicReadDelivered=true;
                    // The controller's projection slot was connected first.
                    // Observe its completed state in this delivery event, so
                    // a later periodic read cannot hide the quiescent boundary
                    // between one-millisecond polling callbacks.
                    observeCompletedPublicStatus();
                });
            QObject::connect(protection,&ProtectionController::changed,&statusObserver,observeCompletedPublicStatus);
            QObject::connect(&publicStatusDeadline,&QTimer::timeout,&publicStatusLoop,&QEventLoop::quit);
            QObject::connect(&publicStatusPoll,&QTimer::timeout,&statusObserver,[&] {
                if(!publicReadRequested&&!agentCallInFlight()&&!protection->refreshing()) {
                    readsBeforePublicRequest=fixture->guiProtectionStatusReads.load();
                    issuingPublicRead=true;
                    gui.refreshProtectionStatus();
                    issuingPublicRead=false;
                }
                observeCompletedPublicStatus();
            });
            try {
                // Keep the original 2500 ms budget and current-state assertion.
                // A reply can finish between poll ticks; leave its event before
                // checking again, and keep waiting if a newer read is pending.
                publicStatusDeadline.start(2500);publicStatusPoll.start();
                while(publicStatusDeadline.isActive()&&!publicStatusSettled())
                    publicStatusLoop.exec(QEventLoop::ExcludeUserInputEvents);
                expect(publicStatusDeadline.isActive()&&publicStatusSettled(),
                    "external Stop public status was not delivered");
                publicStatusDeadline.stop();publicStatusPoll.stop();
            } catch(...) {
                publicStatusDeadline.stop();publicStatusPoll.stop();
                std::cerr<<"[CONTEXT] external Stop public status mode="<<static_cast<unsigned>(mode)
                    <<" healthFirst="<<healthFirst<<" restored="<<restored<<" recoveryFirst="<<recoveryFirst
                    <<" requested="<<publicReadRequested<<" delivered="<<publicReadDelivered
                    <<" sequence="<<publicReadSequence<<" readsBefore="<<readsBeforePublicRequest
                    <<" readsNow="<<fixture->guiProtectionStatusReads.load()
                    <<" readsInFlight="<<fixture->guiProtectionStatusInFlight.load()
                    <<" agentCallInFlight="<<agentCallInFlight()<<" phase="<<protection->phase().toStdString()
                    <<" refreshing="<<protection->refreshing()
                    <<" generation="<<protection->generationValue().toULongLong()
                    <<" error="<<protection->errorMessage().toStdString()<<'\n';
                for(const auto& trace:publicStatusTrace)std::cerr<<"[STATUS-TRACE] "<<trace<<'\n';
                throw;
            }
            if(!healthFirst)gui.pollHealthForTesting();
            healthSeconds=11;
            gui.pollHealthForTesting();
            std::cout<<"GUI after external Stop state="<<gui.connectionState().toStdString()
                <<" requested="<<gui.connectionRequestedForTesting()<<" connects="<<fixture->guiConnects<<"\n";
            QEventLoop backoff;QTimer::singleShot(3200,&backoff,&QEventLoop::quit);backoff.exec();
            gui.pollHealthForTesting();
            std::cout<<"GUI after backoff state="<<gui.connectionState().toStdString()
                <<" requested="<<gui.connectionRequestedForTesting()<<" connects="<<fixture->guiConnects<<"\n";
            expect(!gui.connectionRequestedForTesting()&&gui.connectionState()=="Disconnected"&&fixture->guiConnects==0,
                "GUI reasserted its observed service session after another client's global Stop");
            expect(fixture->guiConnects==0&&!gui.connectionRequestedForTesting(),"GUI background recovery resurrected external Stop after backoff");
            expect(fixture->guiMutations==0&&fixture->guiNativeStops==0,
                "read-only GUI reconciliation sent a native Stop or protection mutation");
            fixture->networkAvailable=false;fixture->networkChanged=true;
            gui.processNetworkChangeForTesting();
            gui.start();
            expect(gui.connectionRequestedForTesting()&&!gui.online()&&fixture->guiConnects==0,
                "fresh Start did not retain its request while waiting for underlay");
            const auto freshRequest=gui.requestGenerationForTesting();
            const auto freshMutations=fixture->guiMutations.load(),freshStops=fixture->guiNativeStops.load();
            std::uint64_t freshIdleGeneration=0U;
            { const std::lock_guard lock(fixture->service->mutex);freshIdleGeneration=++fixture->service->protection.generation.value; }
            gui.refreshProtectionStatus();
            waitSplitCondition([&]{return !agentCallInFlight()&&!gui.protectionController()->property("refreshing").toBool()&&
                gui.protectionController()->property("generationValue").toULongLong()==freshIdleGeneration;},
                "fresh waiting request did not receive the newer Idle observation");
            std::cout<<"fresh waiting Start requested="<<gui.connectionRequestedForTesting()
                <<" generation="<<gui.requestGenerationForTesting()<<" expected_generation="<<freshRequest
                <<" observed_idle="<<freshIdleGeneration<<" guiConnects="<<fixture->guiConnects
                <<" mutations="<<fixture->guiMutations<<" baseline_mutations="<<freshMutations
                <<" nativeStops="<<fixture->guiNativeStops<<" baseline_nativeStops="<<freshStops<<"\n";
            expect(gui.connectionRequestedForTesting()&&!gui.online()&&fixture->guiConnects==0&&
                gui.requestGenerationForTesting()==freshRequest&&fixture->guiMutations==freshMutations&&fixture->guiNativeStops==freshStops,
                "newer Idle status cancelled a fresh Start waiting for underlay");
            fixture->networkAvailable=true;fixture->networkChanged=true;
            gui.processNetworkChangeForTesting();
            waitSplitCondition([&]{return gui.online()&&fixture->guiConnects==1;},"explicit fresh Start after external Stop was refused");
            { const std::lock_guard lock(fixture->observationMutex);fixture->staleGuiStatus=idle;fixture->staleDelivered=false; }
            gui.refreshProtectionStatus();
            waitSplitCondition([&]{return fixture->staleDelivered&&!agentCallInFlight()&&
                !gui.protectionController()->property("refreshing").toBool();},"old Idle status was not exercised after new Start");
            expect(gui.online()&&gui.connectionRequestedForTesting()&&fixture->guiConnects==1,
                "old Idle status cancelled a fresh explicit Start");
            const auto establishedMutations=fixture->guiMutations.load(),establishedStops=fixture->guiNativeStops.load();
            if(restored&&healthFirst) {
                // Complete the external Stop inside the native sample: a
                // read before pollHealth cannot close this decision race.
                { const std::lock_guard lock(fixture->observationMutex);
                  fixture->duringNextGuiHealth=[&] {
                    const auto before=cliClient.protectionStatus();
                    const auto released=cliClient.mutateProtection(ProtectionOperation::Release,
                        {.expected=before.generation},"release-during-gui-health");
                    expect(released.phase==ProtectionPhase::IdleOpen&&released.error==fixture->stopDebt,
                        "external Stop inside GUI health did not finish");
                  }; }
            } else expect(cli.disconnectServiceAndConfirm(),"other client could not stop the fresh GUI-owned session");
            if(healthFirst)gui.pollHealthForTesting();
            gui.refreshProtectionStatus();
            waitSplitCondition([&]{return !gui.protectionController()->property("refreshing").toBool()&&
                gui.connectionState()=="Disconnected"&&!gui.connectionRequestedForTesting();},
                "external Stop did not retire the established fresh GUI-owned session");
            gui.pollHealthForTesting();
            expect(fixture->guiConnects==1&&fixture->guiMutations==establishedMutations&&fixture->guiNativeStops==establishedStops,
                "GUI-owned session reconciliation sent a mutation after external Stop");
            gui.stop();
            waitSplitCondition([&]{return !gui.stopping()&&gui.connectionState()=="Disconnected";},"final GUI cleanup did not settle");
            gui.shutdownForTesting();cli.shutdownForTesting();
            std::cout<<"[PASS] external global Stop mode="<<static_cast<unsigned>(mode)<<" healthFirst="<<healthFirst
                <<" restored="<<restored<<" recoveryFirst="<<recoveryFirst<<"\n";
            ++rows;
        }
    }
    expect(rows==6U,"external global Stop matrix omitted mode/poll order");
}

#endif

enum class ExternalStopNetworkScenario {
    StopWhileWaitingForUnderlay,
    StopDuringYieldingDisconnect,
    NetworkReturnWithoutStop,
    NewStartWhileOffline,
    StopAfterNewStartWhileOffline,
    StopThenAnotherClientStart,
    ScopeMoveWithoutStop,
    ReentrantStartDuringStopRetirement,
};

void externalStopNetworkOrderingRegression(const QString& directory, const ExternalStopNetworkScenario scenario)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousSettingsFormat=QSettings::defaultFormat();
    struct RestoreSettingsFormat {
        QSettings::Format value;
        ~RestoreSettingsFormat(){QSettings::setDefaultFormat(value);}
    } restoreSettingsFormat{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    unsigned rows=0U;
    for(const auto mode:{ProtectionMode::NoBlocking,ProtectionMode::Normal,ProtectionMode::Strict}) {
        QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,directory+"/external-stop-network-order-"+
            QString::number(static_cast<unsigned>(scenario))+"-"+QString::number(rows));
        auto fixture=std::make_shared<ExternalStopFixture>();
        fixture->service->protection={.available=true,.mode=mode,.phase=ProtectionPhase::IdleOpen,
            .capabilities={.status=true,.mode=true,.guardedEngineAvailable=true},
            .observed=ProtectionObservation::Open,.error=ProtectionError::None};
        fixture->service->protection.generation.machineSessionId.fill(7U);
        fixture->service->protection.generation.value=1U;
        ExternalStopServiceClient guiClient(fixture,true),cliClient(fixture,false);
        devour::client::OpenSslRequestIdGenerator ids;
        int bootstraps=0,agentCreations=0;
        ApplicationController gui([&]{return std::make_unique<ExternalStopCatalogRuntime>(bootstraps,fixture,true);},
            [&](LocalAgentVpnProfileBinding binding){++agentCreations;return std::make_unique<LocalAgentVpnAgent>(std::move(binding),guiClient,ids);},
            externalStopPersistence(fixture));
        gui.setForeignVpnSourceForTesting([]{return QString{};});
        gui.setSessionControlClientFactory([fixture]{return std::make_unique<ExternalStopServiceClient>(fixture,true);});
        gui.setWindowVisible(true);
        gui.startClientLifecycle();
        waitSplitCondition([&]{return gui.canStart()&&!gui.clientLifecycleBusy()&&!gui.serviceSessionDiscoveryPending();},
            "network-order fixture did not finish composition");
        expect(gui.setManagedProtocolPin("wireguard"),"network-order fixture refused WireGuard");
        gui.start();
        waitSplitCondition([&]{return gui.online()&&fixture->guiConnects==1;},
            "network-order fixture did not reach its initial Online session");
        gui.refreshProtectionStatus();
        waitSplitCondition([&]{return gui.protectionController()->property("phase").toString()=="online_protected"&&
            !gui.protectionController()->property("refreshing").toBool();},
            "network-order fixture did not observe the initial Online generation");
        const auto initialServiceSelection=guiClient.sessionStatus().selection;
        expect(initialServiceSelection.has_value(),"network-order fixture has no initial service selection");
        const auto authorities=[&] {
            const std::lock_guard lock(fixture->observationMutex);
            return fixture->guiAuthorities;
        };
        const auto initialAuthorities=authorities();
        expect(initialAuthorities.size()==1U&&initialAuthorities.front().has_value(),
            "initial GUI Start did not carry an explicit service authority");
        const auto initialAuthority=initialAuthorities.front();
        const auto assertIdlePollingHasNoStatusIpc=[&] {
            waitSplitCondition([&]{return !agentCallInFlight()&&!fixture->guiProtectionStatusInFlight&&
                !gui.protectionController()->property("refreshing").toBool();},
                "idle network polling fixture still has a status worker in flight");
            const auto reads=fixture->guiProtectionStatusReads.load();
            for(unsigned poll=0U;poll<8U;++poll)gui.processNetworkChangeForTesting();
            expect(fixture->guiProtectionStatusReads==reads,
                "network polling without events added protection status IPC");
        };
        assertIdlePollingHasNoStatusIpc();

        bool releaseApplied=false;
        std::optional<Generation> externalStopGeneration,freshOfflineBaseline;
        std::optional<Generation> reentrantBaseline;
        std::optional<LocalAgentSessionSelection> newerServiceSelection;
        std::optional<Generation> newerServiceGeneration;
        int beforeRecoveryStops=0,beforeRecoveryMutations=0;
        const auto externalStop=[&] {
            // A second authenticated client fully completes Stop in the
            // in-memory service. Calling its raw client avoids acquiring the
            // GUI's responsive-worker serialization mutex from its UI loop.
            const auto before=cliClient.protectionStatus();
            const auto released=cliClient.mutateProtection(ProtectionOperation::Release,
                {.expected=before.generation},"external-stop-network-order-"+std::to_string(rows));
            releaseApplied=released.available&&released.error==ProtectionError::None&&
                released.phase==ProtectionPhase::IdleOpen&&released.observed==ProtectionObservation::Open&&
                released.generation.value>before.generation.value;
            expect(releaseApplied,"second-client Stop did not complete before GUI recovery");
            externalStopGeneration=released.generation;
            expect(released.lastOwnerStop==externalStopGeneration,
                "completed external Stop did not retain its authority invalidation marker");
        };
        std::atomic<bool> disconnectReplyGate{false};
        std::atomic<bool> delayedDisconnect{false};
        std::string nestedStopError;
        bool reentrantStartObserved=false,reentrantStartQueuedWithoutWork=false;
        const auto reentrantStart=QObject::connect(&gui,&ApplicationController::connectionChanged,&gui,[&] {
            if(scenario!=ExternalStopNetworkScenario::ReentrantStartDuringStopRetirement||!releaseApplied||
                reentrantStartObserved||gui.connectionRequestedForTesting()||gui.connectionState()!="Disconnected")return;
            reentrantStartObserved=true;
            const auto request=gui.requestGenerationForTesting();
            const auto creations=agentCreations,connects=fixture->guiConnects.load();
            reentrantBaseline=cliClient.protectionStatus().generation;
            gui.start();
            reentrantStartQueuedWithoutWork=gui.requestGenerationForTesting()==request&&
                fixture->guiConnects==connects&&agentCreations==creations;
        });
        if(scenario==ExternalStopNetworkScenario::StopDuringYieldingDisconnect||
            scenario==ExternalStopNetworkScenario::ReentrantStartDuringStopRetirement) {
            {
                const std::lock_guard lock(fixture->observationMutex);
                fixture->afterNextGuiDisconnectApplied=[&] {
                    delayedDisconnect=true;
                    const bool queued=QMetaObject::invokeMethod(&gui,[&] {
                        try { externalStop(); }
                        catch(const std::exception& failure){nestedStopError=failure.what();}
                        disconnectReplyGate.store(true,std::memory_order_release);
                        disconnectReplyGate.notify_one();
                    },Qt::QueuedConnection);
                    if(!queued)throw std::runtime_error("could not queue Stop into the yielding DisconnectSession");
                    disconnectReplyGate.wait(false,std::memory_order_acquire);
                };
            }
            fixture->networkScopeMarker='b';
            fixture->networkChanged=true;
            gui.processNetworkChangeForTesting();
            expect(delayedDisconnect&&disconnectReplyGate.load()&&nestedStopError.empty()&&releaseApplied,
                "scope-change test did not complete external Stop before delivering the GUI disconnect reply");
        } else if(scenario==ExternalStopNetworkScenario::ScopeMoveWithoutStop) {
            fixture->networkScopeMarker='b';
            fixture->networkChanged=true;
            gui.processNetworkChangeForTesting();
        } else {
            const bool freshOffline=scenario==ExternalStopNetworkScenario::NewStartWhileOffline||
                scenario==ExternalStopNetworkScenario::StopAfterNewStartWhileOffline;
            if(freshOffline) {
                gui.stop();
                waitSplitCondition([&]{return !gui.stopping()&&!gui.connectionRequestedForTesting()&&
                    gui.connectionState()=="Disconnected";},"offline-new-Start control did not finish its prior Stop");
            }
            fixture->networkAvailable=false;
            fixture->networkChanged=true;
            gui.processNetworkChangeForTesting();
            expect(!gui.online()&&fixture->guiConnects==1,
                "underlay loss did not finish before the second-client Stop");
            if(freshOffline) {
                freshOfflineBaseline=cliClient.protectionStatus().generation;
                gui.start();
                expect(!gui.online()&&fixture->guiConnects==1,
                    "new explicit offline Start sent Connect before network return");
            }
            expect(gui.connectionRequestedForTesting(),"network-order fixture lost its waiting request before Stop");
            if(scenario==ExternalStopNetworkScenario::StopWhileWaitingForUnderlay||
                scenario==ExternalStopNetworkScenario::StopAfterNewStartWhileOffline||
                scenario==ExternalStopNetworkScenario::StopThenAnotherClientStart)externalStop();
            if(scenario==ExternalStopNetworkScenario::StopThenAnotherClientStart) {
                auto selected=*initialServiceSelection;
                selected.candidateId="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
                const auto beforeStart=cliClient.protectionStatus();
                const auto connected=cliClient.connectSession(selected,"newer-other-client-start",{},beforeStart.generation);
                expect(connected.succeeded()&&connected.state==LocalAgentConnectionState::Connected&&connected.selection==selected,
                    "new explicit Start by the other client failed after its completed Stop");
                newerServiceSelection=selected;
                newerServiceGeneration=cliClient.protectionStatus().generation;
                fixture->minimalOwnerStatus=true;
                beforeRecoveryStops=fixture->guiNativeStops.load();
                beforeRecoveryMutations=fixture->guiMutations.load();
            }
            fixture->networkAvailable=true;
            fixture->networkChanged=true;
            gui.processNetworkChangeForTesting();
        }

        const bool stopped=scenario==ExternalStopNetworkScenario::StopWhileWaitingForUnderlay||
            scenario==ExternalStopNetworkScenario::StopDuringYieldingDisconnect||
            scenario==ExternalStopNetworkScenario::StopAfterNewStartWhileOffline||
            scenario==ExternalStopNetworkScenario::StopThenAnotherClientStart;
        QObject::disconnect(reentrantStart);
        if(scenario==ExternalStopNetworkScenario::ReentrantStartDuringStopRetirement) {
            expect(reentrantStartObserved&&reentrantStartQueuedWithoutWork,
                "Start from the stopped-intent signal performed IPC or replaced its request/agent inside core recovery");
            waitSplitCondition([&]{return gui.online()&&fixture->guiConnects==2&&gui.connectionRequestedForTesting();},
                "explicit Start queued by the stopped-intent signal did not connect once after recovery unwound");
            const auto freshAuthorities=authorities();
            expect(freshAuthorities.size()==2U&&freshAuthorities.back()==reentrantBaseline&&
                freshAuthorities.back()!=initialAuthority,
                "reentrant explicit Start reused the pre-Stop authority or connected more than once");
        } else if(stopped) {
            expect(fixture->guiConnects==1,
                scenario==ExternalStopNetworkScenario::StopWhileWaitingForUnderlay
                    ? "network return sent Connect after external Stop while GUI waited for underlay"
                    : "scope-change recovery sent Connect after external Stop inside yielding DisconnectSession");
            waitSplitCondition([&]{return !gui.connectionRequestedForTesting()&&gui.connectionState()=="Disconnected";},
                "completed external Stop did not retire the older automatic reconnect intent");
            gui.pollHealthForTesting();
            expect(fixture->guiConnects==1&&!gui.connectionRequestedForTesting(),
                "health polling resurrected the automatic reconnect intent ended by external Stop");
            expect(authorities()==initialAuthorities,
                "ended automatic intent sent a new Connect authority before an explicit Start");
            if(newerServiceSelection) {
                const auto current=cliClient.sessionStatus();
                const auto protection=cliClient.protectionStatus();
                expect(current.succeeded()&&current.selection==newerServiceSelection&&
                    protection.phase==ProtectionPhase::OnlineProtected&&protection.generation==newerServiceGeneration&&
                    fixture->guiNativeStops==beforeRecoveryStops&&fixture->guiMutations==beforeRecoveryMutations,
                    "old GUI intent mutated the newer session started by the other client after Stop");
            }
            fixture->minimalOwnerStatus=false;
            const auto freshBaseline=cliClient.protectionStatus().generation;
            gui.start();
            waitSplitCondition([&]{return gui.online()&&fixture->guiConnects==2;},
                "new explicit Start was refused after the network-order external Stop");
            const auto freshAuthorities=authorities();
            expect(freshAuthorities.size()==2U&&freshAuthorities.back()==freshBaseline&&
                freshAuthorities.back()!=initialAuthority&&externalStopGeneration&&
                freshBaseline.machineSessionId==externalStopGeneration->machineSessionId&&
                freshBaseline.value>=externalStopGeneration->value,
                "new explicit Start did not replace the invalidated pre-Stop authority with its fresh baseline");
        } else {
            waitSplitCondition([&]{return gui.online()&&fixture->guiConnects==2&&gui.connectionRequestedForTesting();},
                scenario==ExternalStopNetworkScenario::NetworkReturnWithoutStop
                    ? "network loss and return without Stop failed to recover"
                    : "new explicit Start while offline failed to connect on network return");
            const auto recoveredAuthorities=authorities();
            expect(recoveredAuthorities.size()==2U&&recoveredAuthorities.back()==
                (freshOfflineBaseline?freshOfflineBaseline:initialAuthority),
                "automatic network recovery upgraded its original authority or offline Start lost its fresh baseline");
        }
        assertIdlePollingHasNoStatusIpc();
        gui.stop();
        waitSplitCondition([&]{return !gui.stopping()&&!gui.connectionRequestedForTesting()&&
            gui.connectionState()=="Disconnected";},"network-order cleanup Stop did not settle");
        assertIdlePollingHasNoStatusIpc();
        gui.shutdownForTesting();
        std::cout<<"[PASS] external Stop network ordering scenario="<<static_cast<unsigned>(scenario)
            <<" mode="<<static_cast<unsigned>(mode)<<" guiConnects="<<fixture->guiConnects
            <<" releaseApplied="<<releaseApplied<<" delayedDisconnect="<<delayedDisconnect<<"\n";
        ++rows;
    }
    expect(rows==3U,"external Stop network-order matrix omitted a protection mode");
}

#ifdef _WIN32
class ProductionPipeCatalogRuntime final : public devour::app::IClientLifecycleRuntime {
public:
    ProductionPipeCatalogRuntime(int& calls, reconnect_pipe_test::Service& service)
        : inner_(calls, true), service_(service) {}
    bool policyRefreshEnabled() const noexcept override { return false; }
    devour::app::ClientLifecycleSnapshot bootstrap() override { return inner_.bootstrap(); }
    devour::app::ClientLifecycleSnapshot observe() override { return inner_.observe(); }
    devour::agent::ProtectionSnapshot protectionStatus() override { return service_.client()->protectionStatus(); }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation, const std::string& key) override
    { return service_.client()->mutateProtection(operation, mutation, key); }
private:
    CatalogRuntime inner_;
    reconnect_pipe_test::Service& service_;
};

// No LocalAgentVpnAgent-shaped test wrapper participates here. Every Connect
// crosses ClientLifecycleComposition's owned production wrapper and the real
// authenticated Windows pipe client before reaching the inert service native.
void productionCompositionAuthoritySmoke(const QString& directory, const bool savedSession,
    const bool handoff = false, const bool legacySchema = false)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousSettingsFormat = QSettings::defaultFormat();
    struct RestoreFormat { QSettings::Format value; ~RestoreFormat() { QSettings::setDefaultFormat(value); } } restore{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    unsigned rows = 0U;
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        // Strict's clean owner handoff is deliberately disallowed by the
        // existing machine policy; its ordinary Start/recovery smoke remains.
        if (handoff && mode == ProtectionMode::Strict) continue;
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, directory + "/production-authority-" +
            QString::number(savedSession) + '-' + QString::number(handoff) + '-' + QString::number(legacySchema) + '-' + QString::number(rows));
        reconnect_pipe_test::Service service(mode);
        service.control->native.scopedUsers = handoff;
        auto network = std::make_shared<ExternalStopFixture>();
        const LocalAgentSessionSelection selection{.profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 42U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
        auto native = service.client();
        if (savedSession || handoff) {
            auto seedSelection = selection;
            if (handoff) {
                seedSelection.profileId = "33333333-3333-4333-8333-333333333333";
                seedSelection.deviceId = "44444444-4444-4444-8444-444444444444";
                seedSelection.candidateId = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
            }
            const auto baseline = native->protectionStatus();
            expect(baseline.available && baseline.error == ProtectionError::None,
                "production pipe seed has no initial authority");
            expect(native->connectSession(seedSelection, "production-seed-start", {}, baseline.generation).succeeded(),
                "production pipe seed Start did not connect");
        }
        if (handoff) {
            const auto current = native->protectionStatus();
            (void)native->mutateProtection(ProtectionOperation::Release,
                {.expected = current.generation}, "production-seed-owner-stop");
            service.control->completeOwnerStop();
            const auto stopped = native->protectionStatus();
            const bool cleanStopped = stopped.available && stopped.error == ProtectionError::None &&
                stopped.phase == ProtectionPhase::IdleOpen && stopped.lastOwnerStop &&
                !service.control->native.connected && !service.control->native.requested &&
                service.control->native.cleanHandoffNativeProof() &&
                canWindowsUserIdleHandoff(service.control->coordinator.snapshot().record,
                    service.control->native.cleanHandoffNativeProof(), service.control->native.networkDebtsClean);
            if (!cleanStopped) throw std::runtime_error("A owner Stop did not positively confirm clean native release: available=" +
                std::to_string(stopped.available) + " error=" + std::to_string(static_cast<unsigned>(stopped.error)) +
                " phase=" + std::to_string(static_cast<unsigned>(stopped.phase)) + " observed=" +
                std::to_string(static_cast<unsigned>(stopped.observed)) + " marker=" + std::to_string(stopped.lastOwnerStop.has_value()) +
                " connected=" + std::to_string(service.control->native.connected.load()) +
                " requested=" + std::to_string(service.control->native.requested.load()));
            service.control->seedForeignStoppedOwner(legacySchema);
            const auto foreign = native->protectionStatus();
            expect(!foreign.available && !foreign.capabilities.status && !foreign.capabilities.mode,
                "B ordinary status disclosed A's protection state");
            if (legacySchema) expect(foreign.lastOwnerStop.has_value(),
                "legacy schema-3 clean Release did not migrate its Stop watermark before B discovery");
        }
        if (savedSession) service.control->loseProtectionAfterConnectedStatus = true;
        int bootstraps = 0;
        ApplicationController gui([&] { return std::make_unique<ProductionPipeCatalogRuntime>(bootstraps, service); },
            [&](LocalAgentVpnProfileBinding profile) {
                return makeLocalAgentVpnAgentForClient(std::move(profile), service.client());
            }, externalStopPersistence(network));
        gui.setForeignVpnSourceForTesting([] { return QString{}; });
        gui.setSessionControlClientFactory([&] { return service.client(); });
        gui.setWindowVisible(true);
        gui.startClientLifecycle();
        if (savedSession) {
            waitSplitCondition([&] { return service.control->lostProtectionStatuses == 1U && !agentCallInFlight(); },
                "saved-session regression did not lose the required ProtectionStatus");
            expect(!gui.connectionRequestedForTesting() && !gui.online() && gui.serviceSessionDiscoveryPending(),
                "saved-session adoption acquired intent without its usable protection authority prefix");
            waitSplitCondition([&] { return gui.online() && !gui.serviceSessionDiscoveryPending(); },
                "saved-session discovery did not retry and adopt after transient ProtectionStatus loss", 6000);
            expect(service.control->connects == 1U, "saved-session adoption sent a duplicate Connect");
        } else {
            waitSplitCondition([&] { return gui.canStart() && !gui.clientLifecycleBusy() && !gui.serviceSessionDiscoveryPending(); },
                "production pipe GUI did not finish profile/discovery bootstrap", 6000);
            expect(gui.setManagedProtocolPin("wireguard"), "production pipe GUI refused WireGuard");
            gui.start();
            waitSplitCondition([&] { return gui.online(); },
                "ordinary GUI Start through production composition never reached native Connect with an authority", 6000);
        }
        if (handoff) {
            // CatalogRuntime offers two WireGuard candidates. The signed
            // ordinal is ascending, so ordinary GUI Start chooses c (80),
            // before the saved-session seed a (100). Check B's complete
            // profile/device/version/candidate binding, not the seed route.
            auto expectedBSelection = selection;
            expectedBSelection.candidateId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
            expect(native->sessionStatus().selection == expectedBSelection && service.control->connects == 2U &&
                service.control->coordinator.snapshot().record.owner.principalDigest ==
                    windowsUserPrincipalDigest(service.control->native.canonicalSid),
                "B Start did not bind B's own ready profile and admitted owner after A's clean owner handoff");
        }
        std::optional<Generation> initialAuthority;
        {
            const std::lock_guard lock(service.control->mutex);
            const auto& authorities = service.control->connectAuthorities;
            expect(!authorities.empty() && authorities.back() && authorities.back()->value != 0U &&
                !isZeroSessionId(authorities.back()->machineSessionId), "production native Connect received an empty authority");
            initialAuthority = authorities.back();
        }
        if (savedSession) initialAuthority = native->protectionStatus().generation;
        const auto connectsBeforeCrash = service.control->connects.load();
        const auto disconnectsBeforeCrash = service.control->legacyDisconnectCalls.load();
        const auto releasesBeforeCrash = service.control->legacyReleaseCalls.load();
        const auto explicitStopsBeforeCrash = service.control->explicitOwnerReleases.load();
        const auto stopBeforeCrash = lastExplicitOwnerStopGeneration(service.control->coordinator.snapshot().record);
        const auto lostStatusesBeforeCrash = service.control->lostProtectionStatuses.load();
        service.control->healthUnavailable = true;
        gui.pollHealthForTesting();
        expect(gui.connectionRequestedForTesting() && gui.serviceConnectionRecoveryPending(),
            "production crash fixture lost the existing recovery intent");
        service.control->restartCoordinator();
        const auto startupRecovery = native->protectionStatus();
        expect(startupRecovery.generation.machineSessionId == initialAuthority->machineSessionId &&
            startupRecovery.generation.value > initialAuthority->value && startupRecovery.lastOwnerStop == stopBeforeCrash,
            "real coordinator recovery release did not advance the same machine generation without an owner Stop");
        if (mode == ProtectionMode::NoBlocking)
            expect(startupRecovery.phase == ProtectionPhase::IdleOpen && startupRecovery.observed == ProtectionObservation::Open,
                "real NoBlocking coordinator recovery did not expose the startup IdleOpen release before restore");
        service.control->restoreRestartedSession();
        service.control->healthUnavailable = false;
        service.control->loseProtectionAfterConnectedStatus = true;
        gui.setMobileApplicationActive(false);
        gui.setMobileApplicationActive(true);
        waitSplitCondition([&] { return gui.online() && !gui.serviceConnectionRecoveryPending(); },
            "normal production-composition agent crash did not restore the existing intent", 6000);
        expect(service.control->connects == connectsBeforeCrash && service.control->legacyDisconnectCalls == disconnectsBeforeCrash &&
            service.control->legacyReleaseCalls == releasesBeforeCrash &&
            service.control->lostProtectionStatuses == lostStatusesBeforeCrash + 1U && service.control->native.resumes == 1U,
            "normal production crash discovery mutated the existing service session");
        network->networkAvailable = false;
        network->networkChanged = true;
        gui.processNetworkChangeForTesting();
        waitSplitCondition([&] { return !gui.online() && gui.connectionRequestedForTesting(); },
            "production network-loss smoke did not retain its reconnect intent", 6000);
        network->networkAvailable = true;
        network->networkChanged = true;
        gui.processNetworkChangeForTesting();
        waitSplitCondition([&] { return gui.online() && service.control->connects > connectsBeforeCrash; },
            "production network-return smoke did not reconnect without an explicit Stop", 6000);
        {
            const std::lock_guard lock(service.control->mutex);
            expect(service.control->connectAuthorities.back() == initialAuthority,
                "automatic recovery after crash/network return replaced the original authority");
        }
        expect(service.control->explicitOwnerReleases == explicitStopsBeforeCrash &&
            lastExplicitOwnerStopGeneration(service.control->coordinator.snapshot().record) == stopBeforeCrash,
            "production automatic recovery created an explicit owner Stop or changed its revocation watermark");
        expect(!service.transportFailures, "production smoke recorded an authenticated pipe transport failure");
        gui.stop();
        waitSplitCondition([&] { return !gui.stopping() && !gui.connectionRequestedForTesting(); },
            "production smoke final explicit Stop did not complete", 6000);
        gui.shutdownForTesting();
        std::cout << "[PASS] production-composition authority mode=" << static_cast<unsigned>(mode)
            << " saved=" << savedSession << " handoff=" << handoff << " legacySchema3=" << legacySchema << '\n';
        ++rows;
    }
    expect(rows == (handoff ? 2U : 3U), "production authority smoke omitted an allowed protection mode");
}
#endif

#include "AdministrativeRecoveryRegression.h"

void transientServiceHealthFailureKeepsEstablishedOnline(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousSettingsFormat=QSettings::defaultFormat();
    struct RestoreSettingsFormat {
        QSettings::Format value;
        ~RestoreSettingsFormat(){QSettings::setDefaultFormat(value);}
    } restoreSettingsFormat{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,directory+"/transient-service-health");
    auto fixture=std::make_shared<ExternalStopFixture>();
    fixture->service->protection={.available=true,.mode=ProtectionMode::NoBlocking,.phase=ProtectionPhase::IdleOpen,
        .capabilities={.status=true,.mode=true,.guardedEngineAvailable=true},
        .observed=ProtectionObservation::Open,.error=ProtectionError::None};
    fixture->service->protection.generation.machineSessionId.fill(7U);
    fixture->service->protection.generation.value=1U;
    ExternalStopServiceClient managed(fixture,true);
    devour::client::OpenSslRequestIdGenerator ids;
    const auto healthBase=std::chrono::steady_clock::now();
    std::atomic<int> healthSeconds{0};
    int bootstraps=0;
    ApplicationController gui([&]{return std::make_unique<ExternalStopCatalogRuntime>(bootstraps,fixture,true);},
        [&](LocalAgentVpnProfileBinding binding){return std::make_unique<LocalAgentVpnAgent>(std::move(binding),managed,ids,
            [&]{return healthBase+std::chrono::seconds(healthSeconds.load());});},externalStopPersistence(fixture));
    gui.setForeignVpnSourceForTesting([]{return QString{};});
    gui.setSessionControlClientFactory([fixture]{return std::make_unique<ExternalStopServiceClient>(fixture,true);});
    gui.setWindowVisible(true);
    gui.startClientLifecycle();
    waitSplitCondition([&]{return gui.canStart()&&!gui.clientLifecycleBusy()&&!gui.serviceSessionDiscoveryPending();},
        "transient health fixture did not finish composition");
    expect(gui.setManagedProtocolPin("wireguard"),"transient health fixture refused WireGuard");
    gui.start();
    waitSplitCondition([&]{return gui.online();},"transient health fixture never reached Online");
    const auto mutations=fixture->guiMutations.load(),stops=fixture->guiNativeStops.load();
    bool transientDemoted=false;
    const auto observe=QObject::connect(&gui,&ApplicationController::connectionChanged,&gui,[&] {
        if(!gui.online()) transientDemoted=true;
    });
    fixture->serviceUnavailable=true;
    gui.pollHealthForTesting();
    expect(gui.online()&&gui.connectionRequestedForTesting()&&gui.serviceConnectionRecoveryPending(),
        "one unavailable health reply demoted the established path inside the ten-second grace");
    fixture->serviceUnavailable=false;
    gui.setMobileApplicationActive(false);
    gui.setMobileApplicationActive(true);
    waitSplitCondition([&]{return gui.online()&&!gui.serviceConnectionRecoveryPending();},
        "read-only discovery did not recover from one transient health-channel failure");
    QObject::disconnect(observe);
    expect(!transientDemoted&&fixture->guiConnects==1&&fixture->guiMutations==mutations&&fixture->guiNativeStops==stops,
        "transient health recovery demoted or mutated the existing native session");
    fixture->serviceUnavailable=true;
    gui.pollHealthForTesting();
    expect(gui.online()&&gui.serviceConnectionRecoveryPending(),
        "a second health outage bypassed the established grace");
    healthSeconds=11;
    gui.pollHealthForTesting();
    expect(!gui.online()&&gui.serviceConnectionRecoveryPending()&&gui.connectionRequestedForTesting()&&
        fixture->guiConnects==1&&fixture->guiMutations==mutations&&fixture->guiNativeStops==stops,
        "persistent IPC loss retained stale Online or mutated the durable recovery request");
    fixture->serviceUnavailable=false;
    gui.stop();
    waitSplitCondition([&]{return !gui.stopping()&&gui.connectionState()=="Disconnected"&&
        !gui.connectionRequestedForTesting();},"explicit Stop was delayed by persistent health recovery");
    gui.shutdownForTesting();
    std::cout<<"[PASS] transient WireGuard health failure keeps Online within grace, persistent loss expires, Stop remains available\n";
}

void repeatedReadOnlyAdoptionKeepsOneHealthDeadline(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    const auto previousSettingsFormat=QSettings::defaultFormat();
    struct RestoreSettingsFormat {
        QSettings::Format value;
        ~RestoreSettingsFormat(){QSettings::setDefaultFormat(value);}
    } restoreSettingsFormat{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    for (const int stopAt : {0, 6, 15, -1}) {
        QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,
            directory+"/repeated-health-adoption-"+QString::number(stopAt));
        auto fixture=std::make_shared<ExternalStopFixture>();
        fixture->service->protection={.available=true,.mode=ProtectionMode::NoBlocking,.phase=ProtectionPhase::IdleOpen,
            .capabilities={.status=true,.mode=true,.guardedEngineAvailable=true},
            .observed=ProtectionObservation::Open,.error=ProtectionError::None};
        fixture->service->protection.generation.machineSessionId.fill(7U);
        fixture->service->protection.generation.value=1U;
        ExternalStopServiceClient managed(fixture,true);
        devour::client::OpenSslRequestIdGenerator ids;
        const auto healthBase=std::chrono::steady_clock::now();
        std::atomic<int> healthSeconds{0};
        int bootstraps=0;
        ApplicationController gui([&]{return std::make_unique<ExternalStopCatalogRuntime>(bootstraps,fixture,true);},
            [&](LocalAgentVpnProfileBinding binding){return std::make_unique<LocalAgentVpnAgent>(std::move(binding),managed,ids,
                [&]{return healthBase+std::chrono::seconds(healthSeconds.load());});},externalStopPersistence(fixture));
        gui.setForeignVpnSourceForTesting([]{return QString{};});
        gui.setSessionControlClientFactory([fixture]{return std::make_unique<ExternalStopServiceClient>(fixture,true);});
        gui.setWindowVisible(true);
        gui.startClientLifecycle();
        waitSplitCondition([&]{return gui.canStart()&&!gui.clientLifecycleBusy()&&!gui.serviceSessionDiscoveryPending();},
            "repeated adoption fixture did not finish composition");
        expect(gui.setManagedProtocolPin("wireguard"),"repeated adoption fixture refused WireGuard");
        gui.start();
        waitSplitCondition([&]{return gui.online();},"repeated adoption fixture never reached Online");
        const auto mutations=fixture->guiMutations.load(),stops=fixture->guiNativeStops.load();
        auto discover=[&] {
            gui.setMobileApplicationActive(false);
            gui.setMobileApplicationActive(true);
            waitSplitCondition([&]{return !gui.serviceSessionDiscoveryPending();},"read-only discovery did not finish");
        };
        fixture->counterHealthUnavailable=true;
        gui.pollHealthForTesting();
        expect(gui.online()&&gui.serviceConnectionRecoveryPending(),"one health miss did not retain Online inside grace");
        // These channels fail independently: a failed capability read still
        // gets Connected; a failed status read still gets capabilities.
        fixture->capabilitiesUnavailable=true;
        const auto connected=fixture->connectedStatusReads.load();
        discover();
        expect(fixture->failedCapabilityReads>0&&fixture->connectedStatusReads>connected,
            "capability-only outage did not independently preserve Connected discovery");
        fixture->capabilitiesUnavailable=false;
        fixture->sessionStatusUnavailable=true;
        const auto capabilities=fixture->capabilityReads.load();
        discover();
        expect(fixture->failedStatusReads>0&&fixture->capabilityReads>capabilities,
            "status-only outage did not independently preserve capability discovery");
        fixture->sessionStatusUnavailable=false;
        for (const int seconds : {2,4,6,8,11,15,20}) {
            healthSeconds=seconds;
            const auto before=fixture->connectedStatusReads.load();
            discover();
            gui.pollHealthForTesting();
            expect(fixture->connectedStatusReads>before,"health-only outage omitted successful Connected discovery");
            expect(gui.connectionRequestedForTesting()&&gui.serviceConnectionRecoveryPending()&&gui.canDisconnect()&&
                fixture->guiConnects==1&&fixture->guiMutations==mutations&&fixture->guiNativeStops==stops,
                "read-only recovery lost Stop/intent or synthesized a native lifecycle mutation");
            if (seconds>=10) {
                expect(!gui.busy()&&!gui.online()&&!gui.homeActionError().isEmpty(),
                    "repeated Connected discovery restarted the expired health deadline or retained an endless spinner");
            }
            if (seconds==stopAt) break;
        }
        if (stopAt==0) {
            // An authenticated new service generation is a real new wait,
            // unlike another Connected snapshot of the expired lifetime.
            { const std::lock_guard lock(fixture->service->mutex);
              ++fixture->service->protection.generation.value; }
            discover();
            expect(gui.busy()&&!gui.online()&&gui.canDisconnect()&&gui.serviceConnectionRecoveryPending(),
                "a genuine new service generation did not receive its own health grace");
            healthSeconds=29;
            discover();
            expect(gui.busy()&&!gui.online(),"new service generation lost its grace before ten seconds");
            healthSeconds=30;
            discover();
            expect(!gui.busy()&&!gui.online()&&!gui.homeActionError().isEmpty()&&gui.canDisconnect()&&
                fixture->guiConnects==1&&fixture->guiMutations==mutations&&fixture->guiNativeStops==stops,
                "repeated discovery renewed the new service generation's own deadline");
            fixture->counterHealthUnavailable=false;
            discover();
            waitSplitCondition([&]{return gui.online()&&!gui.serviceConnectionRecoveryPending();},
                "fresh positive health did not recover after repeated-adoption timeout");
            expect(gui.homeActionError().isEmpty()&&fixture->guiConnects==1&&
                fixture->guiMutations==mutations&&fixture->guiNativeStops==stops,
                "fresh health recovery retained its error or mutated the native session");
            // A new loss gets its own grace after that positive sample.
            fixture->counterHealthUnavailable=true;
            gui.pollHealthForTesting();
            healthSeconds=35;
            discover();
            expect(gui.online()&&gui.serviceConnectionRecoveryPending(),"fresh health did not reset the next grace");
        }
        bool stopIssued=false, revivedAfterStop=false;
        const auto observeStop=QObject::connect(&gui,&ApplicationController::connectionChanged,&gui,[&] {
            if(stopAt==-1&&stopIssued&&(gui.online()||gui.busy())) revivedAfterStop=true;
        });
        if (stopAt==-1) {
            // Deliver Stop inside the new post-timeout read's nested event
            // loop, before its continuation can adopt a core generation.
            { const std::lock_guard lock(fixture->observationMutex);
              fixture->duringNextGuiHealth=[&] {
                  QMetaObject::invokeMethod(&gui,[&] {stopIssued=true;gui.stop();},Qt::BlockingQueuedConnection);
              }; }
            discover();
        } else {
            stopIssued=true;
            gui.stop();
        }
        waitSplitCondition([&]{return !gui.stopping()&&!gui.connectionRequestedForTesting()&&
            gui.connectionState()=="Disconnected"&&!gui.canDisconnect();},"Stop lost to repeated read-only adoption");
        fixture->counterHealthUnavailable=false;
        discover();
        gui.pollHealthForTesting();
        expect(!gui.online()&&!gui.busy()&&!gui.connectionRequestedForTesting()&&!gui.serviceConnectionRecoveryPending()&&
            fixture->guiConnects==1&&fixture->guiMutations==mutations+1&&fixture->guiNativeStops==stops,
            "fresh health or a delayed discovery revived the explicitly stopped request");
        expect(!revivedAfterStop,"a yielding health probe revived Online/Connecting after explicit Stop");
        QObject::disconnect(observeStop);
        gui.setWindowVisible(false);
        const auto dormantCapabilities=fixture->capabilityReads.load(),dormantHealth=fixture->counterHealthReads.load();
        QElapsedTimer dormant; dormant.start();
        while(dormant.elapsed()<2800) QCoreApplication::processEvents(QEventLoop::AllEvents,20);
        expect(fixture->capabilityReads==dormantCapabilities&&fixture->counterHealthReads==dormantHealth,
            "stopped dormant tray session kept periodic recovery requests");
        gui.shutdownForTesting();
        std::cout<<"[PASS] repeated read-only adoption bounded health recovery, fresh proof and Stop at "<<stopAt<<" s\n";
    }
}

#ifdef _WIN32
void protectedServiceReconnectAndOldServiceFallback(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    using namespace devour::agent::protection;
    using namespace std::chrono_literals;
    const auto previousSettingsFormat = QSettings::defaultFormat();
    struct RestoreSettingsFormat {
        QSettings::Format value;
        ~RestoreSettingsFormat() { QSettings::setDefaultFormat(value); }
    } restoreSettingsFormat{previousSettingsFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const auto* path : {"entry", "protocol", "exit", "split"}) {
            for (const auto* scenario : {"success", "failure", "old_service", "stop", "stop_preflight", "stop_status", "teardown_failure", "lost_disconnect_reply_after_apply"}) {
                const std::string pathName(path), scenarioName(scenario);
                const auto modeName = mode == ProtectionMode::NoBlocking ? "no_blocking" :
                    mode == ProtectionMode::Normal ? "normal" : "strict";
                QSettings::setPath(QSettings::IniFormat, QSettings::UserScope,
                    directory + "/protected-service-" + QString::fromLatin1(modeName) + '-' +
                    QString::fromStdString(pathName) + '-' + QString::fromStdString(scenarioName));
                try {
                auto state = std::make_shared<ProtectedReconnectServiceState>();
                state->oldService = scenarioName == "old_service";
                state->failTeardown = scenarioName == "teardown_failure";
                state->loseDisconnectReply = scenarioName == "lost_disconnect_reply_after_apply";
                state->loseReconnectStatus = state->loseDisconnectReply.load();
                state->protection = {.available = true, .mode = mode,
                    .phase = mode == ProtectionMode::Strict ? ProtectionPhase::DisconnectedProtected : ProtectionPhase::IdleOpen,
                    .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
                    .observed = mode == ProtectionMode::Strict ? ProtectionObservation::Protected : ProtectionObservation::Open,
                    .error = ProtectionError::None};
                state->protection.generation.machineSessionId.fill(7U);
                state->protection.generation.value = 1U;
                ProtectedReconnectServiceClient managed(state);
                devour::client::OpenSslRequestIdGenerator ids;
                const auto healthBase = std::chrono::steady_clock::now();
                std::atomic<int> healthSeconds{0};
                int bootstrapCalls = 0;
                ApplicationController controller([&] {
                    return std::make_unique<CatalogRuntime>(bootstrapCalls, true, true, false, pathName == "exit");
                }, [&](LocalAgentVpnProfileBinding binding) {
                    return std::make_unique<LocalAgentVpnAgent>(std::move(binding), managed, ids,
                        [&] { return healthBase + std::chrono::seconds(healthSeconds.load()); });
                }, splitPersistence());
                controller.setForeignVpnSourceForTesting([] { return QString{}; });
                controller.setSessionControlClientFactory([state] { return std::make_unique<ProtectedReconnectServiceClient>(state); });
                controller.startClientLifecycle();
                waitSplitCondition([&] { return !controller.clientLifecycleBusy() && controller.canStart() &&
                    !controller.serviceSessionDiscoveryPending() && (pathName != "exit" || controller.exits().value("available").toBool()); },
                    "protected service fixture did not finish profile/discovery bootstrap");
                expect(controller.setManagedProtocolPin("wireguard"), "protected service fixture initial protocol was refused");
                if (pathName != "exit" && !controller.setEntryPool({"fixture_entry"}))
                    throw std::runtime_error("protected service fixture initial entry was refused: " +
                        controller.routePreferenceError().toStdString() + " state=" + controller.connectionState().toStdString());
                controller.start();
                waitSplitCondition([&] { return controller.online(); }, "protected service fixture did not initially connect");
                state->failConnect = scenarioName == "failure" || state->failTeardown;
                std::atomic<bool> stopped{false}, timedOut{false};
                const auto deliverStop = [&] {
                    QMetaObject::invokeMethod(&controller, [&] { controller.stop(); stopped = true; }, Qt::QueuedConnection);
                    const auto deadline = std::chrono::steady_clock::now() + 2s;
                    while (!stopped && std::chrono::steady_clock::now() < deadline) QThread::msleep(1);
                    timedOut = !stopped;
                };
                if (scenarioName == "stop") state->duringProtectedDisconnect = deliverStop;
                if (scenarioName == "stop_preflight" || scenarioName == "stop_status") {
                    state->duringProtectionStatus = deliverStop;
                    if (scenarioName == "stop_status") {
                        // Keep this callback inside the typed reconnect's
                        // initial status read. The separate preflight read
                        // now has its own Stop scenario above.
                        state->protectedStatusArmed = false;
                        state->protectedStatusReadsToSkip = 1U;
                    }
                }
                if (pathName == "entry") (void)controller.reconnectWithEntryPool({"fixture_other"});
                else if (pathName == "protocol") (void)controller.reconnectWithProtocol("xray");
                else if (pathName == "exit") controller.selectExit("entry-b");
                else { controller.splitTunnelPolicyUpdated(); controller.applySplitTunnelPolicyUpdate(); }

                const bool stoppedDuringStatus = scenarioName == "stop_preflight" || scenarioName == "stop_status";
                waitSplitCondition([&] { return (stoppedDuringStatus ? stopped.load() : state->protectedDisconnects >= 1) &&
                    !agentCallInFlight() && !controller.busy(); },
                    "protected reconnect did not finish its typed operation");
                if (stoppedDuringStatus)
                    expect(state->protectedDisconnects == 0 &&
                        (scenarioName != "stop_status" || state->protectedStatusArmed),
                        "Stop during preflight/typed status authorized command39 after the owner release");
                if (scenarioName == "old_service") {
                    expect(controller.online() && state->connects == 1 && state->disconnects == 0,
                        "old service fallback stopped the working connection");
                    if (pathName == "entry" || pathName == "protocol")
                        expect(controller.routePreferenceError() == "protection_reconnect_unsupported", "old service reconnect lost its explicit refusal reason");
                    else expect(!controller.homeActionError().isEmpty(), "old service automatic reconnect lost its waiting explanation");
                } else if (state->loseDisconnectReply) {
                    expect(controller.connectionRequestedForTesting() && state->connects == 1 &&
                        state->protectedDisconnects == 1, "ambiguous receipt lost intent or replayed teardown");
                    state->loseDisconnectReply = false;
                    state->loseReconnectStatus = false;
                    controller.refreshProtectionStatus();
                    waitSplitCondition([&] { return controller.online() && state->connects == 2; },
                        "late protected-disconnect confirmation did not autonomously resume the replacement", 6000);
                } else if (state->failTeardown) {
                    // An applied teardown with an error or lost reply leaves
                    // the old GUI handle ambiguous. Exercise its real health
                    // grace and terminal replacement path without wall time.
                    controller.pollHealthForTesting();
                    healthSeconds = 30;
                    controller.pollHealthForTesting();
                    waitSplitCondition([&] { return !controller.online() && !controller.busy(); },
                        "ambiguous protected teardown kept a stale Online handle after health reconciliation");
                    controller.retry();
                    waitSplitCondition([&] { return !controller.online() && !controller.busy(); },
                        "ambiguous protected teardown retry did not finish");
                } else if (scenarioName == "failure") {
                    waitSplitCondition([&] { return state->connects >= 2 && !controller.online() && !controller.busy(); },
                        "failed protected replacement did not end its attempt");
                } else if (scenarioName == "stop" || stoppedDuringStatus) {
                    waitSplitCondition([&] { return stopped && controller.connectionState() == "Disconnected" && !controller.stopping(); },
                        "explicit Stop during typed protected teardown did not finish");
                    expect(!timedOut && state->connects == 1 && state->typedReleases == 1,
                        "Stop during typed protected teardown restarted or did not release once");
                } else waitSplitCondition([&] { return state->connects == 2 && controller.online(); },
                    "protected service replacement did not come online");
                expect(state->legacyReleases == 0 && !state->openDuringReconnect &&
                    state->typedReleases == (scenarioName == "stop" || stoppedDuringStatus ? 1 : 0),
                    "in-app reconnect issued Release or opened blocking protection");
                if (scenarioName != "stop" && !stoppedDuringStatus) {
                    if (mode != ProtectionMode::NoBlocking) {
                        const auto retained = managed.protectionStatus();
                        expect(retained.observed == ProtectionObservation::Protected, "reconnect failure lost the owned blocking policy");
                    }
                    controller.stop();
                    waitSplitCondition([&] { return controller.connectionState() == "Disconnected" && !controller.stopping(); },
                        "explicit service Stop after protected reconnect did not finish");
                    expect(state->typedReleases == 1 && state->legacyReleases == 0, "explicit service Stop did not release exactly once");
                }
                state->duringProtectedDisconnect = {};
                controller.shutdownForTesting();
                } catch (const std::exception& failure) {
                    throw std::runtime_error("protected_service_" + std::string(modeName) + '_' + pathName + '_' + scenarioName + ": " + failure.what());
                }
            }
        }
    }
    std::cout << "[PASS] protected service reconnect 96 cases: four paths, three modes, success/failure/old-service/Stop/preflight-Stop/typed-status-Stop/teardown-error/lost-reply\n";
}
#endif

void explicitCliStopRevokesSavedDesktopIntent(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    const auto previousFormat = QSettings::defaultFormat();
    struct RestoreFormat {
        QSettings::Format format;
        ~RestoreFormat() { QSettings::setDefaultFormat(format); }
    } restore{previousFormat};
    QSettings::setDefaultFormat(QSettings::IniFormat);
    const auto disconnect = parseCommandLine({"Devour", "--disconnect"});

    for (const bool serviceAvailable : {true, false}) {
        const auto scope = directory + QStringLiteral("/explicit-cli-stop-") + QString::number(serviceAvailable);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, scope);
        const auto intent = QStringLiteral("runtime/desktopConnectionIntent");
        const auto startup = QStringLiteral("app/connectOnStart");
        QSettings settings;
        settings.setValue(intent, QVariantMap{{QStringLiteral("poolKey"), QStringLiteral("saved-key")}});
        settings.setValue(startup, true);
        settings.sync();
        expect(settings.status() == QSettings::NoError && settings.contains(intent),
            "CLI Stop fixture could not save the desktop intent");

        ServiceStopObservation observation;
        if (!serviceAvailable) observation.release.error = LocalAgentError::Unavailable;
        bool revokedBeforeTeardown = false;
        observation.onDisconnect = [&] { revokedBeforeTeardown = !QSettings().contains(intent); };
        ApplicationController controller(ClientLifecycleRuntimeFactory{});
        controller.setSessionControlClientFactory([&observation] {
            return std::make_unique<SessionControlClient>(observation);
        });
        expect(runCommandLine(disconnect, controller) == (serviceAvailable ? 0 : 1),
            "CLI Stop changed its native confirmation result");
        settings.sync();
        expect(revokedBeforeTeardown && !settings.contains(intent),
            "explicit CLI Stop left a desktop intent available for sign-in replay");
        expect(settings.value(startup).toBool(), "explicit CLI Stop changed Connect on start");
    }
    std::cout << "[PASS] explicit CLI Stop revokes saved desktop intent before native teardown\n";
}

void serviceOwnedDisconnectRegression(const QString& directory)
{
    using namespace devour::app;
    using namespace devour::agent;
    qputenv("DEVOUR_CLI_TRANSCRIPT_PATH", (directory + "/disconnect-transcript.txt").toUtf8());
    const LocalAgentSessionSelection active{
        .profileId = "11111111-1111-4111-8111-111111111111",
        .deviceId = "22222222-2222-4222-8222-222222222222", .manifestVersion = 42U,
        .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"};
    for (unsigned failure = 0U; failure < 12U; ++failure) {
        ServiceStopObservation observation;
        if (failure == 1U) observation.disconnect.error = LocalAgentError::Unavailable;
        if (failure == 2U) {
            observation.disconnect.state = LocalAgentConnectionState::Connected;
            observation.disconnect.selection = active;
        }
        if (failure == 3U) observation.disconnect.selection = active;
        if (failure == 4U) observation.disconnect.sessionError = LocalAgentSessionError::CleanupFailure;
        if (failure == 5U) observation.disconnect.adapterErrorCode = "SECRET_SENTINEL_DO_NOT_LOG";
        if (failure == 6U) observation.release.error = LocalAgentError::Unavailable;
        if (failure == 7U) {
            observation.status.state = LocalAgentConnectionState::Connected;
            observation.status.selection = active;
        }
        if (failure == 8U) observation.status.state = LocalAgentConnectionState::CleanupRequired;
        if (failure == 9U) observation.status.error = LocalAgentError::Unavailable;
        if (failure == 10U) {
            observation.disconnect.error = LocalAgentError::Unavailable;
            observation.release.error = LocalAgentError::Unavailable;
        }
        if (failure == 11U) {
            observation.disconnect.sessionError = LocalAgentSessionError::CleanupFailure;
            observation.status.state = LocalAgentConnectionState::Connected;
            observation.status.selection = active;
        }
        int bootstrapCalls = 0;
        ApplicationController controller([&bootstrapCalls] {
            ++bootstrapCalls;
            return std::make_unique<CatalogRuntime>(bootstrapCalls, true);
        });
        controller.setSessionControlClientFactory([&observation] {
            return std::make_unique<SessionControlClient>(observation);
        });
        // This is the real separate-process regression: the core is empty,
        // even though the service has the session another process started.
        expect(controller.connectionState() == "Disconnected", "fixture unexpectedly adopted a local session");
        const auto result = runCommandLine(parseCommandLine({"Devour", "--disconnect"}), controller);
        // Explicit owner Release must be attempted even when legacy teardown
        // reports debt. Its clean receipt and fresh Status are the authority;
        // neither a failed Release nor a contradictory Status may pass.
        const bool confirmed = failure <= 5U;
        if (result != (confirmed ? 0 : 1)) throw std::runtime_error(
            "legacy_service_stop_failure_" + std::to_string(failure) +
            ": a local Disconnected state bypassed authenticated service Stop or its confirmation");
        expect(bootstrapCalls == 0, "explicit Stop depended on API/enrollment bootstrap");
        const std::vector<std::string> expected = failure == 6U || failure == 10U
            ? std::vector<std::string>{"disconnect", "release"}
            : std::vector<std::string>{"disconnect", "release", "status"};
        expect(observation.commands == expected,
            "explicit Stop skipped Release after teardown debt or omitted its required clean receipt/fresh status");
        expect(controller.serviceDisconnectError().isEmpty() == confirmed &&
            !controller.serviceDisconnectError().contains("SECRET_SENTINEL"),
            "service refusal lost its bounded stage or exposed adapter detail");
    }
    ApplicationController unavailable(ClientLifecycleRuntimeFactory{});
    expect(runCommandLine(parseCommandLine({"Devour", "--disconnect"}), unavailable) == 1 &&
        !unavailable.serviceDisconnectError().isEmpty(),
        "a missing authenticated service was reported as a successful local disconnect");
    std::cout << "[PASS] new-process Stop always attempts owner Release after teardown debt and requires clean Release plus fresh Status\n";
}
} // namespace

int main(int argc, char** argv)
{
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
    QCoreApplication application(argc, argv);
    QCoreApplication::setOrganizationName("DevourDiagnosticTests");
    QCoreApplication::setApplicationName("DevourDiagnosticTests");
    try {
        const auto arguments = application.arguments();
        if (arguments.size() == 2 && arguments[1] == "--probe-explicit-cli-stop-intent") {
            QTemporaryDir temporary;
            expect(temporary.isValid(), "temporary directory unavailable");
            explicitCliStopRevokesSavedDesktopIntent(temporary.path());
            return 0;
        }
        if (arguments.size() == 2 && arguments[1] == "--probe-exit-switch") {
            QTemporaryDir temporary;
            expect(temporary.isValid(), "temporary directory unavailable");
            cliExitSwitchReportsProgressAndServerRefusal(temporary.path());
            cliExitModeReportsTheChoiceAndItsRefusal(temporary.path());
            return 0;
        }
#if defined(__linux__) && !defined(__ANDROID__)
        if (arguments.size() == 2 && arguments[1] == "--probe-linux-held-admission") {
            QTemporaryDir temporary;
            expect(temporary.isValid(), "temporary directory unavailable");
            expect(devour::app::armLinuxConnectionOwner(), "could not arm the Linux CLI owner process");
            cliConnectWaitsForStartupDiscovery(temporary.path(), true);
            cliCombinesExitAndProtocolBeforeReconnectingAdoptedSession(temporary.path(), true);
            return 0;
        }
#endif
#ifdef _WIN32
        if (arguments.size() == 2 && arguments[1] == "--external-administrative-cleanup") {
            QTemporaryDir temporary; expect(temporary.isValid(), "temporary directory unavailable");
            externalAdministrativeCleanupRevokesPriorAuthority(temporary.path()); return 0;
        }
        if (arguments.size() == 2 && (arguments[1] == "--probe-production-authority" ||
            arguments[1] == "--probe-saved-authority-prefix" || arguments[1] == "--probe-clean-owner-handoff" ||
            arguments[1] == "--probe-legacy-owner-handoff")) {
            QTemporaryDir temporary; expect(temporary.isValid(), "temporary directory unavailable");
            productionCompositionAuthoritySmoke(temporary.path(), arguments[1] == "--probe-saved-authority-prefix",
                arguments[1] == "--probe-clean-owner-handoff" || arguments[1] == "--probe-legacy-owner-handoff",
                arguments[1] == "--probe-legacy-owner-handoff");
            return 0;
        }
#endif
#ifdef _WIN32
        if(arguments.size()==2&&arguments[1]=="--external-global-stop") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            externalCliStopRetiresObservedGuiIntent(temporary.path());return 0;
        }
        if(arguments.size()==2&&arguments[1]=="--external-stop-after-restore") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            externalCliStopRetiresObservedGuiIntent(temporary.path(),true);return 0;
        }
        if(arguments.size()==2&&arguments[1]=="--external-stop-network-first") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            externalCliStopRetiresObservedGuiIntent(temporary.path(),true,1U);return 0;
        }
        if(arguments.size()==2&&arguments[1]=="--external-stop-split-first") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            externalCliStopRetiresObservedGuiIntent(temporary.path(),true,2U);return 0;
        }
#endif
        if(arguments.size()==2&&(arguments[1]=="--probe-external-stop-underlay"||
            arguments[1]=="--probe-external-stop-yielding-teardown"||
            arguments[1]=="--probe-network-return-no-stop"||arguments[1]=="--probe-offline-fresh-start"||
            arguments[1]=="--probe-stop-after-offline-start"||arguments[1]=="--probe-stop-then-other-start"||
            arguments[1]=="--probe-scope-move-no-stop"||arguments[1]=="--probe-stop-reentrant-start")) {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            const auto scenario=arguments[1]=="--probe-external-stop-underlay"
                ? ExternalStopNetworkScenario::StopWhileWaitingForUnderlay
                : arguments[1]=="--probe-external-stop-yielding-teardown"
                ? ExternalStopNetworkScenario::StopDuringYieldingDisconnect
                : arguments[1]=="--probe-network-return-no-stop"
                ? ExternalStopNetworkScenario::NetworkReturnWithoutStop
                : arguments[1]=="--probe-offline-fresh-start"
                ? ExternalStopNetworkScenario::NewStartWhileOffline
                : arguments[1]=="--probe-stop-after-offline-start"
                ? ExternalStopNetworkScenario::StopAfterNewStartWhileOffline
                : arguments[1]=="--probe-stop-then-other-start"
                ? ExternalStopNetworkScenario::StopThenAnotherClientStart
                : arguments[1]=="--probe-scope-move-no-stop"
                ? ExternalStopNetworkScenario::ScopeMoveWithoutStop
                : ExternalStopNetworkScenario::ReentrantStartDuringStopRetirement;
            externalStopNetworkOrderingRegression(temporary.path(),scenario);return 0;
        }
#ifdef _WIN32
        if(arguments.size()==2&&arguments[1]=="--protected-service-reconnect") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            protectedServiceReconnectAndOldServiceFallback(temporary.path());return 0;
        }
#endif
        if(arguments.size()==2&&arguments[1]=="--transient-service-health") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            transientServiceHealthFailureKeepsEstablishedOnline(temporary.path());return 0;
        }
        if(arguments.size()==2&&arguments[1]=="--repeated-adoption-health") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            repeatedReadOnlyAdoptionKeepsOneHealthDeadline(temporary.path());return 0;
        }
        if(arguments.size()==2&&arguments[1]=="--service-recovery-hold") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            cliHoldAllowsServiceCrashRecoveryButKeepsItsDeadlineAndExplicitStop(temporary.path());return 0;
        }
        if(arguments.size()==2&&arguments[1]=="--startup-restore-ordering") {
            QTemporaryDir temporary;expect(temporary.isValid(),"temporary directory unavailable");
            cliAndOpenGuiRetainRestoredSessionsAcrossBothPollOrders(temporary.path());return 0;
        }
        if (arguments.size() == 2 && arguments[1] == "--restart-release-race") {
            QTemporaryDir temporary; expect(temporary.isValid(), "temporary directory unavailable");
            successfulStatusAcrossRestartDoesNotCancelServiceRestore(temporary.path()); return 0;
        }
        if (arguments.size() == 2 && arguments[1] == "--fresh-request-native-failover") {
            QTemporaryDir temporary; expect(temporary.isValid(), "temporary directory unavailable");
            freshRequestNativeFailureAfterRecovery(temporary.path()); return 0;
        }
        if (arguments.size() == 2 && arguments[1] == "--recovered-native-three-candidates") {
            QTemporaryDir temporary; expect(temporary.isValid(), "temporary directory unavailable");
            recoveredSessionFailureThenMissingHealthFailsOverAgain(temporary.path()); return 0;
        }
        if (arguments.size() == 3 && arguments[1] == "--probe-diagnostics") {
            return probe(arguments[2]);
        }
        if (arguments.size() == 3 && (arguments[1] == "--probe-status-catalog" ||
                arguments[1] == "--probe-protocols" || arguments[1] == "--probe-issued-protocols" ||
                arguments[1] == "--probe-issued-without-catalog")) {
            return probeCatalog(arguments[2], arguments[1] == "--probe-status-catalog",
                arguments[1] == "--probe-issued-protocols" || arguments[1] == "--probe-issued-without-catalog",
                arguments[1] != "--probe-issued-without-catalog");
        }
        using namespace devour::app;
        const auto diagnostic = parseCommandLine({"Devour", "--diagnostics"});
        expect(diagnostic.kind == CommandLineRequest::Kind::Diagnostics &&
            diagnostic.error.isEmpty() && diagnostic.accessKey.isEmpty(), "diagnostic parsing failed");
        std::cout << "[PASS] diagnostic command parsing\n";

        const auto protocols = parseCommandLine({"Devour", "--protocols"});
        expect(protocols.kind == CommandLineRequest::Kind::Protocols && protocols.error.isEmpty(),
            "protocol catalog command parsing failed");
        for (const auto& protocol : {"wireguard", "amneziawg", "xray", "hysteria2", "openvpn"}) {
            const auto connection = parseCommandLine({"Devour", "--connect", "--protocol", protocol,
                "--hold", "20", "--connect-timeout", "15"});
            expect(connection.kind == CommandLineRequest::Kind::Connect && connection.error.isEmpty() &&
                connection.protocolCode == protocol && connection.holdSeconds == 20 &&
                connection.connectTimeoutSeconds == 15, "offered protocol or bounded timeout rejected");
        }
        const auto defaults = parseCommandLine({"Devour", "--connect"});
        expect(defaults.protocolCode.isEmpty() && defaults.connectTimeoutSeconds == 90 &&
            defaults.holdSeconds == 60, "existing connection defaults changed");
        for (const auto& invalid : {
                QStringList{"Devour", "--connect", "--protocol", "SECRET_SENTINEL_DO_NOT_LOG"},
                QStringList{"Devour", "--connect", "--protocol", "wg_adaptive"},
                QStringList{"Devour", "--connect", "--protocol"},
                QStringList{"Devour", "--protocol", "wireguard"},
                QStringList{"Devour", "--status", "--protocol", "wireguard"},
                QStringList{"Devour", "--connect", "--connect-timeout", "0"},
                QStringList{"Devour", "--connect", "--connect-timeout", "121"},
                QStringList{"Devour", "--connect", "--connect-timeout", "invalid"},
                QStringList{"Devour", "--connect", "--connect-timeout"},
                QStringList{"Devour", "--connect-timeout", "15"},
                QStringList{"Devour", "--protocols", "--connect"}}) {
            const auto rejected = parseCommandLine(invalid);
            expect(rejected.kind == CommandLineRequest::Kind::Help && !rejected.error.isEmpty() &&
                rejected.accessKey.isEmpty() && !rejected.error.contains("SECRET_SENTINEL"),
                "unsafe protocol/timeout combination accepted or reflected input");
        }
        expect(parseCommandLine({"Devour", "--protocol", "xray", "--connect-timeout", "1",
            "--connect"}).kind == CommandLineRequest::Kind::Connect,
            "connection options became order-dependent");
        expect(parseCommandLine({"Devour", "--connect", "--connect-timeout", "120"})
            .connectTimeoutSeconds == 120, "maximum connection timeout rejected");
        std::cout << "[PASS] protocol pins, timeout bounds and option isolation\n";

        expect(commandLineProtocolMatches("wireguard", "wg_adaptive") &&
            commandLineProtocolMatches("amneziawg", "amneziawg") &&
            commandLineProtocolMatches("xray", "xray_client") &&
            commandLineProtocolMatches("hysteria2", "hy2_adaptive") &&
            commandLineProtocolMatches("hysteria2", "hy2_xray_lan") &&
            commandLineProtocolMatches("openvpn", "openvpn"),
            "actual engine codes did not match their public protocol constraints");
        const auto pinnedConnection = parseCommandLine(
            {"Devour", "--connect", "--protocol", "xray", "--hold", "20"});
        // Profile replacement can clear the controller's pin and immediately
        // connect a different offered protocol. The command's original
        // requirement must still reject that Online path.
        expect(commandLineProtocolMatches(pinnedConnection.protocolCode, "xray_client") &&
            !commandLineProtocolMatches(pinnedConnection.protocolCode, "hysteria2") &&
            !commandLineProtocolMatches(pinnedConnection.protocolCode, "wg_adaptive") &&
            !commandLineProtocolMatches(pinnedConnection.protocolCode, {}) &&
            !commandLineProtocolMatches(pinnedConnection.protocolCode, "unknown_engine") &&
            commandLineProtocolMatches({}, "hysteria2"),
            "withdrawn pin let a replacement Online protocol satisfy the original command");
        std::cout << "[PASS] actual protocol remains pinned after signed profile replacement\n";

        const auto installed = parseCommandLine({"Devour", "--after-install"});
        expect(installed.kind == CommandLineRequest::Kind::None && installed.afterInstall &&
            !installed.atSignIn && installed.error.isEmpty(), "installer restart became a CLI action");
        const auto installedInTray = parseCommandLine({"Devour", "--after-install", "--at-sign-in"});
#if defined(__linux__) && !defined(__ANDROID__)
        expect(installedInTray.kind == CommandLineRequest::Kind::None && installedInTray.afterInstall &&
            installedInTray.atSignIn && installedInTray.error.isEmpty(),
            "Linux installer restart could not preserve tray visibility with startup suppressed");
#else
        expect(installedInTray.kind == CommandLineRequest::Kind::Help, "installer restart accepted sign-in mode");
#endif
        for (const auto& mixed : {QStringList{"Devour", "--after-install", "--connect"},
                QStringList{"Devour", "--activate", "SYNTHETIC_ACCESS_KEY", "--after-install"}}) {
            const auto rejected = parseCommandLine(mixed);
            expect(rejected.kind == CommandLineRequest::Kind::Help && rejected.accessKey.isEmpty(),
                "installer restart allowed connection or key entry");
        }
        std::cout << "[PASS] installer restart only opens the window\n";

        const auto unknown = parseCommandLine({"Devour", "SECRET_SENTINEL_DO_NOT_LOG"});
        expect(unknown.kind == CommandLineRequest::Kind::Help &&
            unknown.error == "unknown argument" &&
            !unknown.error.contains("SECRET_SENTINEL"), "unknown argument leaked into transcript error");
        std::cout << "[PASS] unknown arguments redacted\n";

        for (const auto& mixed : {
                QStringList{"Devour", "--diagnostics", "--activate", "SYNTHETIC_ACCESS_KEY"},
                QStringList{"Devour", "--activate", "SYNTHETIC_ACCESS_KEY", "--diagnostics"}}) {
            const auto rejected = parseCommandLine(mixed);
            expect(rejected.kind == CommandLineRequest::Kind::Help && rejected.accessKey.isEmpty() &&
                rejected.error == "commands are mutually exclusive", "diagnostics allowed a mixed activation");
        }
        std::cout << "[PASS] diagnostics cannot be combined with activation\n";

        const auto activation = parseCommandLine({"Devour", "--activate", "SYNTHETIC_ACCESS_KEY"});
        expect(activation.kind == CommandLineRequest::Kind::Activate && activation.error.isEmpty(),
            "activation parser regressed");
        expect(parseCommandLine({"Devour", "--activate"}).error == "--activate needs an access key",
            "missing-key diagnostic regressed");
        std::cout << "[PASS] activation parsing unchanged\n";

        QTemporaryDir temporary;
        expect(temporary.isValid(), "temporary directory unavailable");
        cliExitSwitchReportsProgressAndServerRefusal(temporary.path());
        cliExitModeReportsTheChoiceAndItsRefusal(temporary.path());
#ifdef _WIN32
        productionCompositionAuthoritySmoke(temporary.path(), false);
        productionCompositionAuthoritySmoke(temporary.path(), true);
        productionCompositionAuthoritySmoke(temporary.path(), false, true);
        productionCompositionAuthoritySmoke(temporary.path(), false, true, true);
        externalAdministrativeCleanupRevokesPriorAuthority(temporary.path());
#endif
        explicitCliStopRevokesSavedDesktopIntent(temporary.path());
        serviceOwnedDisconnectRegression(temporary.path());
        cliConnectWaitsForStartupDiscovery(temporary.path());
        cliHoldAllowsServiceCrashRecoveryButKeepsItsDeadlineAndExplicitStop(temporary.path());
        cliAndOpenGuiRetainRestoredSessionsAcrossBothPollOrders(temporary.path());
        successfulStatusAcrossRestartDoesNotCancelServiceRestore(temporary.path());
        freshRequestNativeFailureAfterRecovery(temporary.path());
        recoveredSessionFailureThenMissingHealthFailsOverAgain(temporary.path());
#ifdef _WIN32
        externalCliStopRetiresObservedGuiIntent(temporary.path());
        externalCliStopRetiresObservedGuiIntent(temporary.path(),true);
        externalCliStopRetiresObservedGuiIntent(temporary.path(),true,1U);
        externalCliStopRetiresObservedGuiIntent(temporary.path(),true,2U);
#endif
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::StopWhileWaitingForUnderlay);
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::StopDuringYieldingDisconnect);
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::NetworkReturnWithoutStop);
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::NewStartWhileOffline);
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::StopAfterNewStartWhileOffline);
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::StopThenAnotherClientStart);
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::ScopeMoveWithoutStop);
        externalStopNetworkOrderingRegression(temporary.path(),ExternalStopNetworkScenario::ReentrantStartDuringStopRetirement);
        transientServiceHealthFailureKeepsEstablishedOnline(temporary.path());
        repeatedReadOnlyAdoptionKeepsOneHealthDeadline(temporary.path());
        cliCombinesExitAndProtocolBeforeReconnectingAdoptedSession(temporary.path());
        splitCliAndActivePolicyUseTheRealConnectLifecycle(temporary.path());
        explicitStopDuringSplitPolicyReconnectNeverRestarts(temporary.path());
#ifdef _WIN32
        protectedServiceReconnectAndOldServiceFallback(temporary.path());
#endif
        QProcess child;
#ifdef _WIN32
        child.setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments* args) { args->flags |= CREATE_NO_WINDOW; });
#endif
        child.start(QCoreApplication::applicationFilePath(), {"--probe-diagnostics", temporary.path()});
        expect(child.waitForStarted(5000) && child.waitForFinished(10000) &&
            child.exitStatus() == QProcess::NormalExit && child.exitCode() == 0,
            "diagnostic no-bootstrap child failed");
        QFile transcript(temporary.filePath("transcript.txt"));
        expect(transcript.open(QIODevice::ReadOnly), "diagnostic transcript unavailable");
        const auto text = transcript.readAll();
        expect(text.contains("diagnostics directory:") && text.contains("active in this process: yes") &&
            !text.contains("SYNTHETIC_ACCESS_KEY") && !text.contains("SECRET_SENTINEL"),
            "diagnostic report lost status or included secret fixture");
        transcript.close();
        std::cout << "[PASS] diagnostic command avoids enrollment and network\n";

        for (const auto& mode : {"--probe-status-catalog", "--probe-protocols", "--probe-issued-protocols",
                "--probe-issued-without-catalog"}) {
            QProcess catalogChild;
#ifdef _WIN32
            catalogChild.setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments* args) { args->flags |= CREATE_NO_WINDOW; });
#endif
            catalogChild.start(QCoreApplication::applicationFilePath(), {mode, temporary.path()});
            expect(catalogChild.waitForStarted(5000) && catalogChild.waitForFinished(10000) &&
                catalogChild.exitStatus() == QProcess::NormalExit && catalogChild.exitCode() == 0,
                "safe catalog-reporting child failed");
            QFile catalogTranscript(temporary.filePath("catalog-transcript.txt"));
            expect(catalogTranscript.open(QIODevice::ReadOnly), "catalog transcript unavailable");
            const auto catalogText = catalogTranscript.readAll();
            const bool withoutCatalog = QString::fromLatin1(mode) == "--probe-issued-without-catalog";
            expect(catalogText.contains(withoutCatalog ? "offered protocols: unavailable" :
                    "offered protocols: amneziawg,hysteria2,openvpn,wireguard,xray") &&
                !catalogText.contains("secret_sentinel") && !catalogText.contains("SECRET_SENTINEL"),
                "catalog report lost public codes or exposed unrecognized content");
            const bool hasIssuedProfile = QString::fromLatin1(mode) == "--probe-issued-protocols" || withoutCatalog;
            expect(catalogText.contains(hasIssuedProfile
                    ? "issued protocols: wireguard,xray" : "issued protocols: unavailable"),
                "issued-profile protocols were confused with the larger signed catalog");
        }
        std::cout << "[PASS] status and protocol list print only safe public codes\n";

        using namespace devour::diagnostics;
        expect(start({.directory = nativePath(temporary.filePath("connection-events"))}),
            "connection logger failed");
        {
            ApplicationController controller(ClientLifecycleRuntimeFactory{});
            expect(controller.diagnosticsState() == "active", "active diagnostic state missing from UI");
            controller.start();
            controller.stop();
            controller.stop();
            controller.retry();
            stop();
            expect(controller.diagnosticsState() == "unavailable", "stopped diagnostic state missing from UI");
        }
        stop();
        QFile events(temporary.filePath("connection-events/diagnostic-current.jsonl"));
        expect(events.open(QIODevice::ReadOnly), "connection log unavailable");
        int commands = 0;
        int states = 0;
        while (!events.atEnd()) {
            const auto line = events.readLine();
            if (line.trimmed().isEmpty()) continue;
            const auto record = nlohmann::json::parse(line.toStdString());
            const auto event = record.at("event").get<std::string>();
            if (event == eventName(Event::ConnectionCommand)) ++commands;
            if (event == eventName(Event::ConnectionStateChanged)) ++states;
        }
        expect(commands == 4 && states == 1, "commands lost or unchanged connection state flooded logs");
        std::cout << "[PASS] connection commands and deduplicated state\n";
        return 0;
    } catch (const std::exception& exception) {
        devour::diagnostics::stop();
        std::cerr << "[FAIL] " << exception.what() << '\n';
        return 1;
    }
}
