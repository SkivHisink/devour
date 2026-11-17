#include "app/ApplicationController.h"
#include "app/ClientDevicesController.h"
#include "app/ClientLifecycleController.h"
#include "app/ProtectionController.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QLocale>
#include <QQmlContext>
#include <QQmlEngine>
#include <QQmlExpression>
#include <QSettings>
#include <QTemporaryDir>
#include <QTranslator>

#include <array>
#include <atomic>
#include <chrono>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>

namespace {

using devour::app::ApplicationController;
using devour::app::ClientDevicesController;
using devour::app::ClientLifecycleController;
using devour::app::ProtectionController;

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

// Every operation is an in-memory observation. No native VPN composition or
// client lifecycle runtime is created by this executable.
class CountingVpnAgent final : public devour::failover::IVpnAgent {
public:
    int mutations{0};
    int healthReads{0};
    void enableKillSwitch() override { ++mutations; }
    void disableKillSwitch() override { ++mutations; }
    bool isKillSwitchEnabled() const override { return false; }
    devour::failover::AgentConnectResult connect(const devour::failover::Candidate&) override
    {
        ++mutations;
        return devour::failover::AgentConnectResult::failure("synthetic_test_refusal");
    }
    void disconnect() override { ++mutations; }
    devour::failover::HealthSnapshot health() override { ++healthReads; return {}; }
};

struct ServiceObservation {
    std::atomic<int> reads{0};
    std::atomic<int> mutations{0};
};

class SyntheticServiceClient final : public devour::agent::ILocalAgentClient {
public:
    explicit SyntheticServiceClient(std::shared_ptr<ServiceObservation> observation)
        : observation_(std::move(observation)) {}
    // This fixture implements only the legacy session-control capability.
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return true; }

    devour::agent::LocalAgentCapabilities capabilities() override
    {
        ++observation_->reads;
        return {.available = true, .unavailableProtocols = {{"hysteria2", "access_denied"}}};
    }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override
    {
        ++observation_->mutations;
        return {};
    }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    {
        ++observation_->reads;
        return {};
    }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string) override
    {
        ++observation_->mutations;
        return {};
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    {
        ++observation_->mutations;
        return {};
    }

private:
    std::shared_ptr<ServiceObservation> observation_;
};

class ObservedBinding {
public:
    ObservedBinding(QQmlEngine& engine, const QString& source)
        : expression_(engine.rootContext(), nullptr, source)
    {
        expression_.setNotifyOnValueChanged(true);
        QObject::connect(&expression_, &QQmlExpression::valueChanged, &expression_, [this] {
            ++changes;
            evaluate();
        });
        evaluate();
    }

    QString text() const { return value_.toString(); }
    QStringList strings() const { return value_.toStringList(); }
    int changes{0};

private:
    void evaluate()
    {
        value_ = expression_.evaluate();
        expect(!expression_.hasError(), expression_.error().toString().toStdString());
    }
    QQmlExpression expression_;
    QVariant value_;
};

struct LocaleCase {
    const char* code;
    const char* country;
};

void translatedBindingsDoNotChangeConnectionState()
{
    CountingVpnAgent agent;
    ApplicationController controller(std::vector<devour::failover::Candidate>{}, {});
    expect(!controller.clientLifecycleConfigured(), "language test unexpectedly has a client runtime");
    controller.setPrototypeAgentForTesting(agent);

    // This public failure branch returns before any service call when no
    // service factory exists. It seeds the formerly cached translated error.
    expect(!controller.disconnectServiceAndConfirm(), "absent service factory unexpectedly confirmed Stop");
    const auto service = std::make_shared<ServiceObservation>();
    controller.setSessionControlClientFactory([service] {
        return std::make_unique<SyntheticServiceClient>(service);
    });
    QElapsedTimer deadline;
    deadline.start();
    while (controller.serviceSessionDiscoveryPending() && deadline.elapsed() < 2000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    }
    expect(!controller.serviceSessionDiscoveryPending(), "synthetic service discovery did not finish");
    expect(controller.unavailableProtocolMessages().size() == 1, "synthetic unavailable protocol was not retained");

    auto* lifecycle = controller.findChild<ClientLifecycleController*>();
    auto* devices = qobject_cast<ClientDevicesController*>(controller.devicesController());
    expect(lifecycle && devices, "application presentation controllers were not composed");
    // A synthetic completion signal supplies an existing error code directly;
    // no activation, key parsing, or enrollment operation is submitted.
    lifecycle->activationFinished(QStringLiteral("invalid_access_key"));
    devices->setSnapshot({.pending = true}, {});
    const auto fixedNow = std::chrono::steady_clock::now();
    controller.configureProtectionController({.steadyNow = [fixedNow] { return fixedNow; }});
    auto* protection = qobject_cast<ProtectionController*>(controller.protectionController());
    expect(protection != nullptr, "protection presentation controller was not composed");
    expect(protection->applyStatus({.error = devour::agent::protection::ProtectionError::StaleGeneration},
        lifecycle->subscriptionGeneration(), 1U), "synthetic protection error was not accepted");

    QQmlEngine engine;
    engine.rootContext()->setContextProperty(QStringLiteral("controller"), &controller);
    engine.rootContext()->setContextProperty(QStringLiteral("devices"), devices);
    engine.rootContext()->setContextProperty(QStringLiteral("protection"), protection);
    ObservedBinding homeError(engine, QStringLiteral("controller.homeActionError"));
    ObservedBinding unavailable(engine, QStringLiteral("controller.unavailableProtocolMessages"));
    ObservedBinding deviceMessage(engine, QStringLiteral("devices.message"));
    ObservedBinding protectionMessage(engine, QStringLiteral("protection.errorMessage"));
    ObservedBinding country(engine, QStringLiteral(
        "(function() { const revision = controller.translationRevision || 0; return controller.countryName('de'); })()"));
    ObservedBinding guidance(engine, QStringLiteral(
        "(function() { const revision = controller.translationRevision || 0; return controller.accessKeyInputGuidance('https://example.invalid'); })()"));

    int connectionChanges = 0, lifecycleChanges = 0, deviceChanges = 0, protectionChanges = 0;
    int protectionRequests = 0, presentationChanges = 0, translationChanges = 0;
    QObject::connect(&controller, &ApplicationController::connectionChanged, [&] { ++connectionChanges; });
    QObject::connect(&controller, &ApplicationController::clientLifecycleChanged, [&] { ++lifecycleChanges; });
    QObject::connect(&controller, &ApplicationController::presentationChanged, [&] { ++presentationChanges; });
    QObject::connect(&controller, &ApplicationController::translationChanged, [&] { ++translationChanges; });
    QObject::connect(devices, &ClientDevicesController::changed, [&] { ++deviceChanges; });
    QObject::connect(protection, &ProtectionController::changed, [&] { ++protectionChanges; });
    QObject::connect(protection, &ProtectionController::statusRequested, [&] { ++protectionRequests; });
    QObject::connect(protection, &ProtectionController::mutationRequested, [&] { ++protectionRequests; });

    const auto originalState = controller.connectionState();
    const auto originalRequest = controller.requestGenerationForTesting();
    const auto originalIntent = controller.connectionRequestedForTesting();
    const auto originalAgentMutations = agent.mutations;
    const auto originalAgentReads = agent.healthReads;
    const auto originalServiceReads = service->reads.load();
    const auto originalProtectionRevision = protection->consentRevision();
    const auto originalPolling = controller.localPollingScheduleForTesting();
    const auto originalLocale = QLocale();
    QTranslator translator;
    constexpr std::array locales{
        LocaleCase{"ru", "Германия"}, LocaleCase{"en", "Germany"},
        LocaleCase{"de", "Deutschland"}, LocaleCase{"fr", "Allemagne"},
        LocaleCase{"hi", "जर्मनी"}, LocaleCase{"zh", "德国"},
        LocaleCase{"es", "Alemania"}, LocaleCase{"ru", "Германия"},
    };
    quint32 revision = controller.translationRevision();
    for (const auto& locale : locales) {
        QCoreApplication::removeTranslator(&translator);
        expect(translator.load(QStringLiteral(":/devour/i18n/devour_%1.qm").arg(QString::fromLatin1(locale.code))),
            std::string("compiled catalog is missing: ") + locale.code);
        expect(QCoreApplication::installTranslator(&translator), "compiled catalog could not be installed");
        const auto temporaryExit = translator.translate("HomePage", "Temporarily: %1");
        expect(!temporaryExit.isEmpty() && temporaryExit.count(QStringLiteral("%1")) == 1 &&
            !temporaryExit.arg(ApplicationController::countryName(QStringLiteral("dk"))).contains(QStringLiteral("%1")),
            std::string("temporary exit label missing or malformed in ") + locale.code);
        QLocale::setDefault(QLocale(QString::fromLatin1(locale.code)));
        controller.retranslate();
        ++revision;

        const auto applicationText = [&](const char* source) {
            const auto translated = translator.translate(controller.metaObject()->className(), source);
            expect(!translated.isEmpty(), std::string("missing ApplicationController translation in ") + locale.code + ": " + source);
            return translated;
        };
        expect(homeError.text() == applicationText("That key is incomplete or mistyped."), "home error binding did not retranslate");
        expect(guidance.text() == applicationText("Enter an access key or a device pairing code from your VPN provider."),
            "access-key guidance invokable binding did not retranslate");
        expect(controller.serviceDisconnectError() == applicationText("The authenticated VPN service control is unavailable."),
            "cached Stop error did not retranslate");
        expect(unavailable.strings() == QStringList{applicationText(
            "%1 is unavailable because Windows denied access to its component. Check antivirus software or choose another protocol.")
            .arg(QStringLiteral("Hysteria2"))}, "unavailable protocol binding did not retranslate");
        const auto expectedDeviceMessage = translator.translate(devices->metaObject()->className(),
            "The result of the last change is unknown. You can retry the saved request.");
        expect(!expectedDeviceMessage.isEmpty() && deviceMessage.text() == expectedDeviceMessage,
            "device message binding did not retranslate");
        const auto expectedProtectionMessage = translator.translate("ProtectionController",
            "Protection could not be updated. Try again.");
        expect(!expectedProtectionMessage.isEmpty() && protectionMessage.text() == expectedProtectionMessage,
            "cached protection message binding did not retranslate");
        expect(country.text() == QString::fromUtf8(locale.country), "country invokable binding did not retranslate");
        expect(controller.translationRevision() == revision, "translation revision did not advance");
        expect(controller.connectionState() == originalState && controller.requestGenerationForTesting() == originalRequest &&
            controller.connectionRequestedForTesting() == originalIntent, "language switching changed connection state or intent");
        expect(protection->consentRevision() == originalProtectionRevision &&
            controller.localPollingScheduleForTesting() == originalPolling, "language switching changed protection consent or polling");
        expect(connectionChanges == 0 && lifecycleChanges == 0 && deviceChanges == 0 && protectionChanges == 0,
            "language switching published a state event");
        expect(agent.mutations == originalAgentMutations && agent.healthReads == originalAgentReads &&
            service->reads.load() == originalServiceReads && service->mutations.load() == 0 && protectionRequests == 0,
            "language switching performed background work or a VPN operation");
        std::cout << "PASS controller translation " << locale.code << '\n';
    }
    const auto expectedChanges = static_cast<int>(locales.size());
    expect(presentationChanges == expectedChanges && translationChanges == expectedChanges &&
        homeError.changes == expectedChanges && unavailable.changes == expectedChanges &&
        deviceMessage.changes == expectedChanges && protectionMessage.changes == expectedChanges &&
        country.changes == expectedChanges && guidance.changes == expectedChanges,
        "a translated presentation binding was not notified exactly once per switch");
    QCoreApplication::removeTranslator(&translator);
    QLocale::setDefault(originalLocale);

    // The normal state-to-presentation path must continue to update the same
    // bindings after their NOTIFY signals have been separated.
    lifecycle->activationFinished(QStringLiteral("request_timeout"));
    expect(homeError.text() == ApplicationController::tr("The server did not respond in time. Try again."),
        "normal activation completion no longer updates the home error binding");
    devices->setSnapshot({}, {});
    expect(deviceMessage.text().isEmpty(), "normal device state no longer updates its message binding");
    expect(protection->applyStatus({.error = devour::agent::protection::ProtectionError::None},
        lifecycle->subscriptionGeneration(), 2U), "synthetic cleared protection status was not accepted");
    expect(protectionMessage.text().isEmpty(), "normal protection state no longer updates its error binding");
    std::cout << "PASS presentation notifications preserve state and normal updates\n";
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication application(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("DevourLanguageTests"));
    QCoreApplication::setApplicationName(QStringLiteral("ControllerPresentation"));
    try {
        const QString base = QString::fromUtf8(DEVOUR_LANGUAGE_TEST_TMP);
        expect(QDir().mkpath(base), "could not create build-local settings fixture directory");
        QTemporaryDir settings(base + QStringLiteral("/controller-XXXXXX"));
        expect(settings.isValid(), "could not create isolated settings fixture");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settings.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settings.path());
        translatedBindingsDoNotChangeConnectionState();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL controller translations: " << error.what() << '\n';
        return 1;
    }
}
