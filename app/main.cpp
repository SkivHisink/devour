#include "app/ApplicationVersion.h"
#include "profile/ClientStoragePaths.h"
#include "app/ApplicationController.h"
#include "app/BackgroundMemoryGuard.h"
#if defined(__ANDROID__)
#include "app/AndroidDiagnostics.h"
#include "app/AndroidRoutingRules.h"
#include "app/RoutingRulesController.h"
#include "app/AndroidProfileRenewal.h"
#endif
#include "app/WindowsUsersRuntime.h"
#include "app/ClientLifecycleComposition.h"
#include "app/KeyPoolController.h"
#include "app/ClientAccounts.h"
#include "app/SplitTunnelSettings.h"
#include "client/UpdateProductionTrustConfiguration.h"
#ifdef DEVOUR_DESKTOP_CLI
#include "app/AgentLogSwitch.h"
#include "app/AgentMcp.h"
#include "app/AppPreferences.h"
#include "app/GuiInstanceIdentity.h"
#include "app/GuiInstanceHealth.h"
#include "app/ModManager.h"
#include "app/OpenVpnComponentReport.h"
#include "app/SplitTunnelController.h"
#include "app/RoutingRulesController.h"
#include "app/ResponsiveTunnelAgent.h"
#include "app/CommandLine.h"
#include "app/DesktopDiagnostics.h"
#endif

#include <QColor>
#include <QClipboard>
#include <QDesktopServices>
#include <QDir>
#include <QGuiApplication>
#include <QIcon>
#include <QImage>
#include <QLocalServer>
#include <QLocalSocket>
#include <QPointer>
#include <QPalette>
#include <QLocale>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QScreen>
#include <QTimer>
#include <QTranslator>
#include <QSettings>
#include <QQmlPropertyMap>
#include <QStandardPaths>
#include <QSysInfo>
#include <QVariant>
#include <QWindow>

#if defined(__linux__) && !defined(__ANDROID__)
#include "client/linux/InvokingUser.h"
#ifdef DEVOUR_DESKTOP_CLI
#include <QFileInfo>
#include <QProcess>
#include <sys/stat.h>
#include <unistd.h>
#endif
#endif
#ifdef _WIN32
#include "app/CrashCapture.h"
#ifdef DEVOUR_DESKTOP_CLI
#include "agent/RoutingRulesCodec.h"
#include "app/WindowsGuiProcessHardening.h"
#include "diagnostics/DiagnosticLog.h"
#include <QFile>
#endif
#define NOMINMAX
#include <windows.h>
#include <dwmapi.h>
#include <shobjidl.h>
#ifdef DEVOUR_DESKTOP_CLI
#include "app/WindowsDesktopQuit.h"
#include "agent/windows/WindowsOfflineOwnerStop.h"
#include "packaging/windows/DesktopUpdateHandoff.h"
#endif
#endif

#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <cstdint>
#include <memory>
#include <optional>
#include <utility>

namespace {

#if defined(DEVOUR_DESKTOP_CLI) && defined(__linux__) && !defined(__ANDROID__)
constexpr auto LinuxInstalledDesktop = "/usr/bin/Devour";
constexpr auto LinuxUpgradeFence = "/run/systemd/system/devour-vpn-agent.service.d/90-devour-058-migration.conf";

bool linuxDesktopExecutableWasReplaced()
{
    struct stat running{}, installed{};
    if (::stat("/proc/self/exe", &running) != 0 || ::lstat(LinuxInstalledDesktop, &installed) != 0 ||
        !S_ISREG(installed.st_mode) || installed.st_uid != 0 ||
        (installed.st_mode & (S_IWGRP | S_IWOTH | S_ISUID | S_ISGID)) != 0 ||
        (installed.st_mode & S_IXOTH) == 0) return false;
    return running.st_dev != installed.st_dev || running.st_ino != installed.st_ino;
}
#endif

// The dark theme, expressed once more in the terms the controls themselves
// understand.
//
// Every control in this app draws its own background from Theme.qml but leaves
// its foreground to the style, and the Basic style takes that from the palette.
// The default palette is the light one, so unstyled text came out near-black on
// the dark blue surfaces underneath - the access key was typed into a field
// that showed nothing back. Setting the palette fixes the foreground everywhere
// at once instead of per control, which is also why it cannot drift: a control
// added later inherits it without anyone remembering to.
//
// Kept in step with qml/theme/Theme.qml by hand. There are only these few
// values, and reading them out of QML would mean starting an engine before the
// palette a window needs at creation time.
[[nodiscard]] QPalette themedPalette()
{
    const QColor background(0x08, 0x0D, 0x16);
    const QColor surface(0x11, 0x1A, 0x28);
    const QColor surfaceElevated(0x19, 0x26, 0x3A);
    const QColor surfaceInteractive(0x22, 0x32, 0x4A);
    const QColor primary(0x55, 0xF6, 0xB3);
    const QColor textPrimary(0xF3, 0xF7, 0xFC);
    const QColor textSecondary(0x9A, 0xAB, 0xC2);
    const QColor outline(0x2A, 0x3A, 0x52);

    QPalette palette;
    palette.setColor(QPalette::Window, background);
    palette.setColor(QPalette::WindowText, textPrimary);
    palette.setColor(QPalette::Base, surfaceElevated);
    palette.setColor(QPalette::AlternateBase, surface);
    palette.setColor(QPalette::Text, textPrimary);
    palette.setColor(QPalette::PlaceholderText, textSecondary);
    palette.setColor(QPalette::Button, surfaceElevated);
    palette.setColor(QPalette::ButtonText, textPrimary);
    palette.setColor(QPalette::Highlight, primary);
    palette.setColor(QPalette::HighlightedText, background);
    palette.setColor(QPalette::ToolTipBase, surface);
    palette.setColor(QPalette::ToolTipText, textPrimary);
    palette.setColor(QPalette::Mid, outline);
    palette.setColor(QPalette::Dark, surfaceInteractive);

    // Disabled has to stay legible: a control the user cannot use still has to
    // say what it is, or the reason it is unavailable cannot be read either.
    palette.setColor(
        QPalette::Disabled, QPalette::Text, textSecondary);
    palette.setColor(
        QPalette::Disabled, QPalette::ButtonText, textSecondary);
    palette.setColor(
        QPalette::Disabled, QPalette::WindowText, textSecondary);
    palette.setColor(QPalette::Disabled, QPalette::Button, surface);
    palette.setColor(QPalette::Disabled, QPalette::Base, surface);
    return palette;
}

#ifdef DEVOUR_DESKTOP_CLI
#ifdef _WIN32
// The window draws its own frame, which Windows 11 leaves square: a frameless
// window gets neither the rounded corners nor the border every other window
// has unless it asks for them. Older Windows ignores the attributes.
void roundWindowCorners(QWindow* window)
{
    const auto handle = reinterpret_cast<HWND>(window->winId());
    // DWMWA_WINDOW_CORNER_PREFERENCE (33) = DWMWCP_ROUND (2).
    const DWORD corners = 2;
    DwmSetWindowAttribute(handle, 33, &corners, sizeof(corners));
    // DWMWA_BORDER_COLOR (34): the theme's outline, as a COLORREF.
    const COLORREF border = RGB(0x2A, 0x3A, 0x52);
    DwmSetWindowAttribute(handle, 34, &border, sizeof(border));
}

// A pinned app's taskbar button keeps its shortcut's icon whatever the window
// icon is; the overlay badge is how Windows shows a program's state there.
// The shield-check while the VPN is connected, nothing otherwise.
void setTaskbarOverlay(QWindow* window, const bool connected)
{
    static const HICON badge = [] {
        const QImage image(QStringLiteral(":/devour/taskbar-connected-32.png"));
        return image.isNull() ? HICON{} : image.toHICON();
    }();
    ITaskbarList3* taskbar = nullptr;
    if (FAILED(CoCreateInstance(CLSID_TaskbarList, nullptr, CLSCTX_INPROC_SERVER,
            IID_PPV_ARGS(&taskbar)))) {
        return;
    }
    if (SUCCEEDED(taskbar->HrInit())) {
        const auto description = QCoreApplication::translate("TaskbarOverlay", "VPN connected");
        (void)taskbar->SetOverlayIcon(reinterpret_cast<HWND>(window->winId()),
            connected ? badge : nullptr,
            connected ? reinterpret_cast<LPCWSTR>(description.utf16()) : L"");
    }
    taskbar->Release();
}

// Every top-level window's taskbar button follows the VPN. A button exists
// only while its window is shown (hiding to the tray removes it), so a window
// shown again gets the current state once Explorer has created its button.
void followVpnOnTaskbar(const QQmlApplicationEngine& engine,
                        devour::app::ApplicationController& controller)
{
    for (QObject* root : engine.rootObjects()) {
        auto* window = qobject_cast<QWindow*>(root);
        if (window == nullptr) {
            continue;
        }
        auto shown = std::make_shared<std::optional<bool>>();
        const auto apply = [window, &controller, shown](const bool force) {
            const bool online = controller.online();
            if (!force && *shown == online) {
                return;
            }
            *shown = online;
            if (window->isVisible()) {
                setTaskbarOverlay(window, online);
            }
        };
        QObject::connect(&controller, &devour::app::ApplicationController::connectionChanged,
            window, [apply] { apply(false); });
        // Refresh the accessible description even if the VPN state is unchanged.
        QObject::connect(&controller, &devour::app::ApplicationController::translationChanged,
            window, [apply] { apply(true); });
        QObject::connect(window, &QWindow::visibleChanged, window, [window, apply](const bool visible) {
            if (visible) {
                QTimer::singleShot(500, window, [apply] { apply(true); });
            }
        });
        apply(true);
    }
}
#endif

// The fixed window height must fit the work area of the monitor the window
// is on. QML's Screen only offers the whole virtual desktop's available
// height, so publish the current monitor's own work-area height to the root
// window (App.qml screenAvailableHeight) and keep it current.
void followScreenWorkArea(const QQmlApplicationEngine& engine)
{
    for (QObject* root : engine.rootObjects()) {
        auto* window = qobject_cast<QWindow*>(root);
        if (window == nullptr) {
            continue;
        }
        auto geometryConnection = std::make_shared<QMetaObject::Connection>();
        const auto publish = [window] {
            const QScreen* screen = window->screen();
            window->setProperty("screenAvailableHeight",
                screen != nullptr ? screen->availableGeometry().height() : 0);
        };
        const auto track = [window, geometryConnection, publish](QScreen* screen) {
            QObject::disconnect(*geometryConnection);
            if (screen != nullptr) {
                *geometryConnection = QObject::connect(
                    screen, &QScreen::availableGeometryChanged, window, publish);
            }
            publish();
        };
        QObject::connect(window, &QWindow::screenChanged, window, track);
        track(window->screen());
    }
}

void showWindows(const QQmlApplicationEngine& engine)
{
    for (QObject* root : engine.rootObjects()) {
        auto* window = qobject_cast<QWindow*>(root);
        if (window == nullptr) {
            continue;
        }
        if (window->windowStates().testFlag(Qt::WindowMinimized) ||
            !window->isVisible()) {
            window->showNormal();
        } else {
            window->show();
        }
        window->raise();
        window->requestActivate();
    }
}
#endif

#if defined(__linux__) && !defined(__ANDROID__) && defined(DEVOUR_DESKTOP_CLI)
// Mirrors the command words of parseCommandLine(), which needs a Qt
// application object; this runs before one exists.
[[nodiscard]] bool isLinuxCommandInvocation(int argc, char* argv[])
{
    static constexpr std::string_view commands[] = {"--help", "-h", "--status", "--recover", "--activate",
        "--diagnostics", "--connect", "--disconnect", "--exits", "--protocols", "--select-exit"};
    for (int index = 1; index < argc; ++index) {
        for (const auto command : commands) {
            if (argv[index] != nullptr && command == argv[index]) {
                return true;
            }
        }
    }
    return false;
}
#endif

#if defined(_WIN32) && defined(DEVOUR_DESKTOP_CLI)
[[nodiscard]] int applyLiveRoutingRulesCommand(const QStringList& arguments)
{
    using namespace devour::agent;
    if (arguments.size() < 3 || arguments[1] != QStringLiteral("--apply-routing-rules")) {
        std::fputs("Usage: devour-cli --apply-routing-rules <off|on|file.json> "
                   "[--keep-app-include|--keep-app-exclude [exe ...]]\n", stderr);
        return 2;
    }

    SplitTunnelPolicy policy;
    if (arguments[2] == QStringLiteral("on")) {
        policy.routingRulesEnabled = true;
    } else if (arguments[2] != QStringLiteral("off")) {
        constexpr auto maximumDocumentBytes = static_cast<qint64>(MaximumRoutingRulesDocumentBytes);
        QFile file(arguments[2]);
        if (!file.open(QIODevice::ReadOnly) || file.size() > maximumDocumentBytes) {
            std::fputs("Routing rules document unreadable or too large\n", stderr);
            return 2;
        }
        const auto bytes = file.read(maximumDocumentBytes + 1);
        if (bytes.size() > maximumDocumentBytes || file.error() != QFile::NoError) return 2;
        const auto imported = importRoutingRulesJson({bytes.constData(), static_cast<std::size_t>(bytes.size())});
        if (!imported.document || imported.skippedRules || imported.skippedValues) {
            std::fputs("Routing rules document contains invalid or unsupported entries\n", stderr);
            return 2;
        }
        policy = routingRulesPolicy(*imported.document);
    }
    if (arguments.size() > 3) {
        if (arguments[3] == QStringLiteral("--keep-app-include")) policy.mode = SplitTunnelMode::Include;
        else if (arguments[3] == QStringLiteral("--keep-app-exclude")) policy.mode = SplitTunnelMode::Exclude;
        else return 2;
        policy.applicationsMode = policy.mode;
        for (qsizetype index = 4; index < arguments.size(); ++index)
            policy.executables.push_back(arguments[index].toUtf8().toStdString());
        if (!isValidSplitTunnelPolicy(policy)) return 2;
    }

    const auto factory = devour::app::makeTrafficJournalClientFactory();
    const auto client = factory ? factory() : nullptr;
    if (!client || !client->capabilities().liveRoutingRulesAvailable) {
        std::fputs("Live routing rules capability unavailable\n", stderr);
        return 1;
    }
    const auto active = client->sessionStatus();
    if (!active.succeeded() || active.state != LocalAgentConnectionState::Connected) {
        std::fputs("An active VPN session is required\n", stderr);
        return 1;
    }
    const auto result = client->setSplitTunnelPolicy(std::move(policy));
    if (!result.succeeded()) {
        const auto error = localAgentErrorCode(result.error);
        std::fprintf(stderr, "%.*s\n", static_cast<int>(error.size()), error.data());
        return 1;
    }
    std::puts("Applied.");
    return 0;
}
#endif

} // namespace

int main(int argc, char* argv[])
{
#if defined(_WIN32) && defined(DEVOUR_DESKTOP_CLI)
    const auto processHardening = devour::app::hardenWindowsGuiProcess();
#endif
#if defined(__ANDROID__)
    if (devour::app::isAndroidProfileRenewalInvocation(argc, argv))
        return devour::app::runAndroidProfileRenewal(argc, argv);
#endif
#if defined(__linux__) && !defined(__ANDROID__)
    // `sudo Devour ...` is the invoking user's Devour, not a root profile.
    if (!devour::client::linux_desktop::adoptInvokingUser("Devour"))
        return 77;
#ifdef DEVOUR_DESKTOP_CLI
    for (int index = 1; index < argc; ++index) {
        if (argv[index] != nullptr && std::string_view(argv[index]) == "--connect") {
            if (!devour::app::armLinuxConnectionOwner()) {
                std::fputs("could not watch for a connection stop request\n", stderr);
                return 1;
            }
            break;
        }
    }
    // A command over SSH or from a console has no display. Commands never show
    // a window, so they run on the bundled offscreen platform instead of
    // failing to open one. An explicit QT_QPA_PLATFORM is kept.
    if (isLinuxCommandInvocation(argc, argv) && std::getenv("DISPLAY") == nullptr &&
        std::getenv("WAYLAND_DISPLAY") == nullptr && std::getenv("QT_QPA_PLATFORM") == nullptr)
        ::setenv("QT_QPA_PLATFORM", "offscreen", 1);
#endif
#endif
#ifdef DEVOUR_DESKTOP_CLI
    if (argc == 2 && std::string_view(argv[1]) == "--mcp") {
        QCoreApplication app(argc, argv);
        return devour::app::runAgentMcp(devour::app::currentGuiInstanceScope().serverName,
            QString::fromLatin1(devour::app::version::String.data(),
                static_cast<qsizetype>(devour::app::version::String.size())));
    }
#endif
    QGuiApplication app(argc, argv);
#if defined(_WIN32) && defined(DEVOUR_DESKTOP_CLI)
    const auto arguments = QCoreApplication::arguments();
    if (arguments.contains(QStringLiteral("--apply-routing-rules"))) return applyLiveRoutingRulesCommand(arguments);
#endif
#if defined(__ANDROID__)
    // The VPN service owns tunnel lifetime. A UI close is never a Stop.
    app.setQuitOnLastWindowClosed(false);
#endif
    QCoreApplication::setOrganizationName(QString::fromLatin1(devour::profile::storage::ClientOrganization.data()));
    QCoreApplication::setApplicationName(QString::fromLatin1(devour::profile::storage::ClientApplication.data()));
    // Display only (About, Settings); API requests carry version::String.
    QCoreApplication::setApplicationVersion(
        QString::fromLatin1(
            devour::app::version::Display.data(),
            static_cast<qsizetype>(
                devour::app::version::Display.size())));

    QGuiApplication::setPalette(themedPalette());
#if defined(__ANDROID__)
    devour::app::AndroidDiagnostics androidDiagnostics;
#endif

#ifdef DEVOUR_DESKTOP_CLI
    // The frameless window has no title-bar icon of its own; the taskbar and
    // Alt+Tab take this one (PNG: built into QtGui, no image plugin needed).
    {
        QIcon windowIcon;
        for (const int size : {16, 24, 32, 48, 64, 256}) {
            windowIcon.addFile(QStringLiteral(":/devour/app-icon-%1.png").arg(size), QSize(size, size));
        }
        QGuiApplication::setWindowIcon(windowIcon);
    }
    devour::app::DesktopDiagnostics diagnostics;
#ifdef _WIN32
    const auto recordHardeningError = [](std::uint64_t component, std::uint32_t error) {
        if (error == 0) return;
        devour::diagnostics::record(devour::diagnostics::Event::RuntimeFailure, {
            {devour::diagnostics::Field::Operation, 743U},
            {devour::diagnostics::Field::Error, component},
            {devour::diagnostics::Field::SystemError, error},
        });
    };
    recordHardeningError(1U, processHardening.processAccessError);
    recordHardeningError(2U, processHardening.imageLoadError);
    recordHardeningError(3U, processHardening.extensionPointError);
    devour::app::installCrashCapture();
#endif
    // CLI commands never participate in GUI handoff. Claim a GUI instance
    // before controller startup can issue agent RPCs or resolve routing names
    // underneath the local handoff event loop.
    const auto request = devour::app::parseCommandLine(QCoreApplication::arguments());
    const bool guiLaunch = request.kind == devour::app::CommandLineRequest::Kind::None;
    const auto instanceScope = guiLaunch ? devour::app::currentGuiInstanceScope() : devour::app::GuiInstanceScope{};
    std::optional<devour::app::AppPreferences> desktopPreferences;
    if (guiLaunch) {
        desktopPreferences.emplace(request.atSignIn && !instanceScope.requiresVisibleWindow());
    }
#ifdef _WIN32
    // The atom lives as long as the Windows session: Explorer's late start does
    // not bring back an application the user has quit since signing in.
    constexpr auto QuitSinceSignIn = L"Devour.QuitSinceSignIn";
    const auto quitSinceSignIn = [&] { return request.atSignIn && GlobalFindAtomW(QuitSinceSignIn) != 0; };
    if (guiLaunch && quitSinceSignIn()) return EXIT_SUCCESS;
#endif
    QLocalServer instanceServer;
    if (instanceScope.enabled()) {
#ifdef _WIN32
        // Windows lets two processes listen on one pipe name. Look for the
        // first instance and take its place one process at a time.
        const auto claimName = QStringLiteral("Local\\") + instanceScope.serverName + QStringLiteral(".claim");
        const std::unique_ptr<void, decltype(&CloseHandle)> claim(
            CreateMutexW(nullptr, FALSE, reinterpret_cast<const wchar_t*>(claimName.utf16())), &CloseHandle);
        const auto claimed = claim ? WaitForSingleObject(claim.get(), 10'000U) : WAIT_FAILED;
        const auto releaseClaim = std::shared_ptr<void>(nullptr, [&](void*) {
            if (claimed == WAIT_OBJECT_0 || claimed == WAIT_ABANDONED) ReleaseMutex(claim.get());
        });
        // Another start is still taking the place on a slow sign-in. Only a
        // start the user asked for goes on without its turn.
        if (claimed == WAIT_TIMEOUT && request.atSignIn) return EXIT_SUCCESS;
#endif
        // Windows includes the account SID and interactive SessionId, so a
        // shortcut launch shows a tray window only in its own session.
#ifdef _WIN32
        AllowSetForegroundWindow(ASFW_ANY);
#endif
        using Handoff = devour::app::GuiInstanceHandoff;
        using Request = devour::app::GuiInstanceRequest;
        const auto handoffToPrimary = [&instanceScope, atSignIn = request.atSignIn] {
            using devour::app::awaitGuiInstanceHandoff;
            using devour::app::requestGuiInstanceHealth;
            // On Windows the service starts the application at sign-in and
            // Explorer follows with the same entry. Nobody asked for a window,
            // so the second start only checks that the first one is there.
            if (atSignIn) {
                const auto present = awaitGuiInstanceHandoff(instanceScope.serverName,
                    requestGuiInstanceHealth(instanceScope.serverName, Request::Presence), Request::Presence);
                return present == Handoff::Recovery ? Handoff::Ready : present;
            }
            auto result = awaitGuiInstanceHandoff(instanceScope.serverName,
                requestGuiInstanceHealth(instanceScope.serverName));
            if (result == Handoff::Recovery) {
                result = awaitGuiInstanceHandoff(instanceScope.serverName,
                    requestGuiInstanceHealth(instanceScope.serverName, Request::Restart));
            }
            return result;
        };
        auto handoff = handoffToPrimary();
        if (handoff == Handoff::Ready || handoff == Handoff::Starting) return EXIT_SUCCESS;
        if (handoff != Handoff::Missing) {
            qWarning("single-instance handoff did not acknowledge a ready instance");
            return EXIT_FAILURE;
        }
        instanceServer.setSocketOptions(QLocalServer::UserAccessOption);
        if (!instanceServer.listen(instanceScope.serverName)) {
            // Remove only an endpoint proven absent above. A concurrent/live
            // listener is never displaced, including an unresponsive one.
            handoff = handoffToPrimary();
            if (handoff == Handoff::Ready || handoff == Handoff::Starting) return EXIT_SUCCESS;
            if (handoff != Handoff::Missing) return EXIT_FAILURE;
            QLocalServer::removeServer(instanceScope.serverName);
            if (!instanceServer.listen(instanceScope.serverName)) {
                qWarning("single-instance endpoint unavailable");
                return EXIT_FAILURE;
            }
        }
#ifdef _WIN32
        // The user may have quit the first instance while this one was asking.
        if (quitSinceSignIn()) return EXIT_SUCCESS;
#endif
    } else if (guiLaunch) {
        // Fixed, bounded diagnostic: no account, SID or endpoint is logged.
        qWarning("single-instance identity unavailable; opening local GUI without handoff");
    }
    // Only the instance that stays writes the entry: a second start could undo
    // the choice the first one is storing.
    if (desktopPreferences) desktopPreferences->reconcileLaunchAtSignIn();
    const auto startingInstanceHandler = QObject::connect(&instanceServer, &QLocalServer::newConnection,
        &instanceServer, [&instanceServer] {
            while (auto* peer = instanceServer.nextPendingConnection()) {
                devour::app::serveGuiInstanceHealth(peer, [](devour::app::GuiInstanceRequest) {
                    return devour::app::GuiInstanceHealth::Starting;
                });
            }
        });
#endif
#ifdef _WIN32
    // Each access key on this device has its own directory; the lifecycle
    // runs on the active one.
    auto clientAccounts = devour::app::makeClientAccounts();
    auto clientLifecycleFactory =
        devour::app::makeClientLifecycleRuntimeFactory(clientAccounts);
    // Sites that bypass the VPN: resolved by the app, applied by the service.
    auto splitTunnelSettings = std::make_shared<devour::app::SplitTunnelSettings>();
    auto vpnAgentFactory =
        devour::app::makeLocalAgentVpnAgentFactory(splitTunnelSettings);
#elif defined(__linux__) && !defined(__ANDROID__)
    auto clientLifecycleFactory =
        devour::app::makeClientLifecycleRuntimeFactory();
    // Device routing rules (ROADMAP 19) ride every Connect; Linux has no
    // other split mode.
    auto splitTunnelSettings = std::make_shared<devour::app::SplitTunnelSettings>();
    auto vpnAgentFactory =
        devour::app::makeLocalAgentVpnAgentFactory(splitTunnelSettings);
#else
    auto clientLifecycleFactory =
        devour::app::makeClientLifecycleRuntimeFactory();
    auto vpnAgentFactory = devour::app::makeLocalAgentVpnAgentFactory();
#endif
    devour::app::ApplicationController applicationController(
        std::move(clientLifecycleFactory),
        std::move(vpnAgentFactory),
        devour::app::makeFailoverPersistenceRuntimeFactory());
    devour::app::BackgroundMemoryGuard memoryGuard([&applicationController] {
        applicationController.suspendBackgroundWorkForMemoryLimit();
    });
#ifdef DEVOUR_DESKTOP_CLI
    // The taskbar / Alt+Tab icon follows the VPN like the tray icon does: the
    // same robot with the shield-check badge while connected.
    {
        const auto iconSet = [](const QString& stem) {
            QIcon icon;
            for (const int size : {16, 24, 32, 48, 64, 256}) {
                icon.addFile(QStringLiteral(":/devour/%1-%2.png").arg(stem).arg(size), QSize(size, size));
            }
            return icon;
        };
        QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged, &app,
            [&applicationController, plain = iconSet(QStringLiteral("app-icon")),
             connected = iconSet(QStringLiteral("app-icon-connected")), shownOnline = false]() mutable {
                const bool online = applicationController.online();
                if (online == shownOnline) {
                    return;
                }
                shownOnline = online;
                const QIcon& icon = online ? connected : plain;
                QGuiApplication::setWindowIcon(icon);
                for (QWindow* window : QGuiApplication::topLevelWindows()) {
                    window->setIcon(icon);
                }
            });
    }
#endif
    devour::app::ClientMetadataControllerOptions metadataOptions;
    const auto metadataDirectory = QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if (!metadataDirectory.isEmpty()) {
        metadataOptions.dismissalSettingsPath = QDir(metadataDirectory).filePath(QStringLiteral("notice-dismissals.ini"));
    }
    metadataOptions.openUrl = [](const QUrl& url) { return QDesktopServices::openUrl(url); };
    applicationController.configureClientMetadata(std::move(metadataOptions));
#if defined(DEVOUR_DESKTOP_CLI) || defined(Q_OS_ANDROID)
    devour::app::ClientUpdateDiscoveryOptions updateOptions;
    updateOptions.installedVersion = std::string(devour::app::version::String);
#ifdef _WIN32
    updateOptions.expectedChannel = std::string(devour::client::compiledUpdateReleaseChannel());
    updateOptions.trustedUpdateKeys = devour::client::compiledUpdateReleaseKeys();
#endif
#if defined(Q_OS_ANDROID)
    updateOptions.checkGitHubReleases = true;
    updateOptions.assetKind = devour::app::GitHubAssetKind::AndroidApk;
#else
    updateOptions.checkGitHubReleases = guiLaunch && updateOptions.trustedUpdateKeys.empty();
#if defined(_WIN32)
    updateOptions.assetKind = devour::app::GitHubAssetKind::WindowsMsi;
    if (guiLaunch && devour::app::isCanonicalMsiInstall() && !metadataDirectory.isEmpty()) {
        if (const auto identity = devour::app::currentWindowsGuiIdentity()) {
            updateOptions.updatesDirectory = QDir(metadataDirectory).filePath(QStringLiteral("updates"));
            updateOptions.installMsi = [sid = identity->userSid](const auto& directory,
                const auto& asset, std::stop_token stop, const auto& progress, const auto& handoff) {
                return devour::app::installGitHubMsi(directory, asset, stop, progress, handoff, sid);
            };
        }
    }
#elif defined(Q_OS_LINUX)
    if (QSysInfo::currentCpuArchitecture() == QStringLiteral("x86_64"))
        updateOptions.assetKind = devour::app::GitHubAssetKind::LinuxDeb;
#endif
#endif
    if (!metadataDirectory.isEmpty() && QDir().mkpath(metadataDirectory)) {
        updateOptions.settingsPath = QDir(metadataDirectory).filePath(updateOptions.checkGitHubReleases
            ? QStringLiteral("github-release-discovery.ini") : QStringLiteral("update-discovery.ini"));
    }
    updateOptions.openUrl = [](const QUrl& url) { return QDesktopServices::openUrl(url); };
    applicationController.configureUpdateDiscovery(std::move(updateOptions));
#endif
    devour::app::ClientSubscriptionControllerOptions subscriptionOptions;
    subscriptionOptions.openUrl = [](const QUrl& url) { return QDesktopServices::openUrl(url); };
#ifdef _WIN32
    subscriptionOptions.ledgerForScope = [accounts = clientAccounts](const devour::app::SubscriptionControllerScope& scope)
        -> std::shared_ptr<devour::app::ISubscriptionNotificationLedger> {
        if (!accounts || accounts->activeId() != scope.opaqueAccountScope) return {};
        return std::make_shared<devour::app::SubscriptionNotificationLedger>(
            devour::app::SubscriptionNotificationLedgerOptions{
                .filePath = accounts->activeDirectory() / "subscription-notifications.json",
            });
    };
#else
    if (!metadataDirectory.isEmpty()) {
        subscriptionOptions.ledgerForScope = [metadataDirectory](const devour::app::SubscriptionControllerScope& scope)
            -> std::shared_ptr<devour::app::ISubscriptionNotificationLedger> {
            if (!scope.opaqueAccountScope.empty()) return {};
            return std::make_shared<devour::app::SubscriptionNotificationLedger>(
                devour::app::SubscriptionNotificationLedgerOptions{
                    .filePath = std::filesystem::path(QDir(metadataDirectory).filePath(QStringLiteral("subscription-notifications.json")).toStdString()),
                });
        };
    }
#endif
    applicationController.configureClientSubscription(std::move(subscriptionOptions));
    devour::app::DiagnosticsControllerOptions diagnosticsOptions;
    diagnosticsOptions.copyTicket = [](const QString& ticket) {
        auto* clipboard = QGuiApplication::clipboard();
        if (!clipboard) return false;
        clipboard->setText(ticket, QClipboard::Clipboard);
        return true;
    };
    applicationController.configureDiagnosticsController(std::move(diagnosticsOptions));

#ifdef _WIN32
    applicationController.setClientAccounts(std::move(clientAccounts));
    auto keyPool = std::make_unique<devour::app::KeyPoolController>(
        devour::app::makeKeyPoolControllerOptions());
    applicationController.setKeyPool(keyPool.get());
    applicationController.configureWindowsUsers(devour::app::makeWindowsUsersRuntime());
    // Resolved at each check: the OpenVPN component can add adapters later.
    applicationController.setOwnedAdapterIdsSource(
        &devour::app::windowsOwnedAdapterGuids);
    applicationController.setOpenVpnLanClientFactory(
        devour::app::makeOpenVpnLanClientFactory());
#elif defined(__ANDROID__)
    auto keyPool = std::make_unique<devour::app::KeyPoolController>(
        devour::app::makeKeyPoolControllerOptions());
    applicationController.setKeyPool(keyPool.get());
#endif

#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
    applicationController.setSessionControlClientFactory(
        devour::app::makeSessionControlClientFactory());
#endif
#if defined(__ANDROID__)
    // Device routing rules + traffic journal (ROADMAP 18/19): the VPN process
    // binds the published rules at every engine start.
    auto androidRoutingRules = std::make_unique<devour::app::RoutingRulesController>(
        devour::app::RoutingRulesController::Publisher(&devour::app::publishAndroidRoutingRules),
        devour::app::makeAndroidTrafficJournalClientFactory(),
        [&applicationController] { return applicationController.canDisconnect(); });
    {
        const auto updateRulesProtocol = [&applicationController, rules = androidRoutingRules.get()] {
            const auto pin = applicationController.managedProtocolPin();
            const auto active = applicationController.activeProtocol();
            rules->setProtocol(applicationController.poolSourceActive() || (pin.isEmpty() && active.isEmpty())
                ? applicationController.selectedPoolProtocol() : (pin.isEmpty() ? active : pin));
            rules->connectionChanged();
        };
        updateRulesProtocol();
        QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged,
            androidRoutingRules.get(), updateRulesProtocol);
        QObject::connect(&applicationController, &devour::app::ApplicationController::keyPoolChanged,
            androidRoutingRules.get(), updateRulesProtocol);
    }
#endif

#ifdef DEVOUR_DESKTOP_CLI
    // GUI and --connect share the same saved policy before either can start
    // a tunnel. Observational/status commands do not start background DNS.
    std::unique_ptr<devour::app::SplitTunnelController> splitTunnel;
    std::unique_ptr<devour::app::RoutingRulesController> routingRules;
    if (request.kind == devour::app::CommandLineRequest::Kind::None ||
        request.kind == devour::app::CommandLineRequest::Kind::Connect) {
#ifdef _WIN32
        splitTunnel = std::make_unique<devour::app::SplitTunnelController>(splitTunnelSettings);
        const auto updateApplicationProtocol = [&applicationController, controller = splitTunnel.get()] {
            controller->setApplicationProtocol(applicationController.applicationRoutingProtocol());
        };
        updateApplicationProtocol();
        QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged,
            splitTunnel.get(), updateApplicationProtocol);
        QObject::connect(&applicationController, &devour::app::ApplicationController::keyPoolChanged,
            splitTunnel.get(), updateApplicationProtocol);
        QObject::connect(&applicationController, &devour::app::ApplicationController::routeDataChanged,
            splitTunnel.get(), updateApplicationProtocol);
        const auto admitLiveApplicationPolicy =
            [admit = devour::app::makeSplitTunnelPolicyAdmission()](
                const devour::agent::SplitTunnelPolicy& policy) mutable -> QString {
            const auto result = devour::app::runAgentCall([&] { return admit(policy); });
            if (result.policyOutcomeUnknown) return QStringLiteral("pending");
            return devour::app::SplitTunnelController::agentPolicyError(result.error);
        };
        splitTunnel->setLiveApplicationPolicyAdmission(
            [&applicationController, admit = admitLiveApplicationPolicy](const auto& policy) mutable {
                if (!applicationController.online() || applicationController.stopping())
                    return QStringLiteral("disconnect");
                return admit(policy);
            },
            [&applicationController, admit = admitLiveApplicationPolicy](const auto& policy) mutable {
                if (!applicationController.canDisconnect() || applicationController.stopping())
                    return QStringLiteral("disconnect");
                return admit(policy);
            });
        const auto refreshApplicationCapabilities = [controller = QPointer(splitTunnel.get()),
            probe = request.kind == devour::app::CommandLineRequest::Kind::None,
            generation = std::make_shared<std::uint64_t>(0U)] {
            if (!probe) return;
            const auto requested = ++*generation;
            QTimer::singleShot(0, controller.data(), [controller, generation, requested] {
                if (!controller || requested != *generation) return;
                auto capabilities = devour::app::runAgentCall(devour::app::readApplicationRoutingCapabilities);
                if (controller && requested == *generation)
                    controller->setApplicationRoutingCapabilities(std::move(capabilities));
            });
        };
        auto updateApplicationConnection = [&applicationController, controller = splitTunnel.get(),
            refreshApplicationCapabilities, lastConnected = std::optional<bool>{}]() mutable {
            const bool connected = applicationController.online() && !applicationController.stopping();
            controller->setApplicationConnectionState(
                applicationController.canDisconnect() || applicationController.stopping(), connected);
            if (lastConnected == connected) return;
            lastConnected = connected;
            refreshApplicationCapabilities();
        };
        updateApplicationConnection();
        QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged,
            splitTunnel.get(), std::move(updateApplicationConnection));
        QObject::connect(splitTunnel.get(), &devour::app::SplitTunnelController::liveApplicationPolicyContextChanged,
            splitTunnel.get(), refreshApplicationCapabilities);
        auto splitPolicyAdmission =
            [&applicationController, &routingRules, splitTunnelSettings,
             admit = devour::app::makeSplitTunnelPolicyAdmission()](
                const devour::agent::SplitTunnelPolicy& policy) mutable {
                const auto& current = splitTunnelSettings->policy();
                // Stored rules the service has not answered for are not in use
                // by any connection yet, so a requested one cannot veto them.
                const bool unanswered = policy.routingRulesEnabled &&
                    (splitTunnelSettings->validationError() == "admission" ||
                        (routingRules && routingRules->publicationUnanswered()));
                if (!unanswered && (policy.mode != current.mode || policy.applicationsMode != current.applicationsMode ||
                     policy.executables != current.executables ||
                     policy.routingRulesEnabled != current.routingRulesEnabled ||
                     policy.routingFinal != current.routingFinal || policy.routingRules != current.routingRules) &&
                    (applicationController.canDisconnect() || applicationController.stopping()))
                    return QStringLiteral("disconnect");
                // Retained app protection is admitted before a candidate exists.
                // Every candidate is checked for engine support before Connect/Prepare.
                const auto result = devour::app::runAgentCall([&] { return admit(policy); });
                return devour::app::SplitTunnelController::agentPolicyError(result.error);
            };
        // Give saved routing rules first use of the policy lane. The legacy
        // startup reconciliation would otherwise infer Off from empty legacy drafts.
        splitTunnel->setRuntimePolicyAdmission(splitPolicyAdmission);
        // Device routing rules + traffic journal (ROADMAP 18/19). Rules ride
        // the split policy; the journal has its own authenticated transport.
        routingRules = std::make_unique<devour::app::RoutingRulesController>(splitTunnel.get(),
            devour::app::makeTrafficJournalClientFactory(),
            [&applicationController] { return applicationController.canDisconnect(); });
        if (!routingRules->enabled()) splitTunnel->setPolicyAdmission(std::move(splitPolicyAdmission));
        const auto updateRulesProtocol = [&applicationController, rules = routingRules.get()] {
            const auto pin = applicationController.managedProtocolPin();
            const auto active = applicationController.activeProtocol();
            rules->setProtocol(applicationController.poolSourceActive() || (pin.isEmpty() && active.isEmpty())
                ? applicationController.selectedPoolProtocol() : (pin.isEmpty() ? active : pin));
            rules->connectionChanged();
        };
        updateRulesProtocol();
        QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged,
            routingRules.get(), updateRulesProtocol);
        QObject::connect(&applicationController, &devour::app::ApplicationController::keyPoolChanged,
            routingRules.get(), updateRulesProtocol);
#else
        splitTunnel = std::make_unique<devour::app::SplitTunnelController>(nullptr);
#if defined(__linux__) && !defined(__ANDROID__)
        routingRules = std::make_unique<devour::app::RoutingRulesController>(splitTunnelSettings,
            devour::app::makeTrafficJournalClientFactory(),
            [&applicationController] { return applicationController.canDisconnect(); });
        const auto updateRulesProtocol = [&applicationController, rules = routingRules.get()] {
            const auto pin = applicationController.managedProtocolPin();
            const auto active = applicationController.activeProtocol();
            rules->setProtocol(pin.isEmpty() ? active : pin);
            rules->connectionChanged();
        };
        updateRulesProtocol();
        QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged,
            routingRules.get(), updateRulesProtocol);
#endif
#endif
        applicationController.setSplitTunnelRefreshCallback([controller=QPointer(splitTunnel.get()),
            rules=QPointer(routingRules.get())] {
            if (controller) controller->refresh();
            if (rules) rules->retryPublication();
        });
        QObject::connect(splitTunnel.get(), &devour::app::SplitTunnelController::policyUpdated,
            &applicationController, &devour::app::ApplicationController::splitTunnelPolicyUpdated);
        applicationController.refreshSplitTunnelPolicy();
    }
    if (request.kind != devour::app::CommandLineRequest::Kind::None) {
        const auto result = devour::app::runCommandLine(request, applicationController);
#if defined(__linux__) && !defined(__ANDROID__)
        devour::app::setHeldCommandExitCode(result);
#elif defined(_WIN32)
        if (result != 0 && request.kind == devour::app::CommandLineRequest::Kind::Disconnect) {
            if (const auto identity = devour::app::currentWindowsGuiIdentity())
                (void)devour::agent::queueWindowsOfflineOwnerStop(identity->userSid.toStdString());
        }
#endif
        return result;
    }

#endif

#ifdef DEVOUR_DESKTOP_CLI
    const auto modsPath = metadataDirectory.isEmpty() ? QString{} :
        QDir(metadataDirectory).filePath(QStringLiteral("mods-v1.json"));
    devour::app::ModManager mods(modsPath, instanceScope.enabled());
    devour::app::AgentMcp agentMcp(instanceScope.serverName, mods, applicationController);
    mods.setAgentAvailable(agentMcp.isListening());
#endif
    QQmlApplicationEngine engine;
#if defined(_WIN32) && defined(DEVOUR_DESKTOP_CLI)
    auto* updates = qobject_cast<devour::app::ClientUpdateDiscoveryController*>(
        applicationController.updateDiscoveryController());
    applicationController.enableDesktopConnectionIntent();
    // Qt.quit() is emitted by the explicit tray and Settings actions. Close,
    // session shutdown and installer handoff preserve the service request.
    QObject::disconnect(&engine, &QQmlEngine::quit, &app, nullptr);
    devour::app::WindowsDesktopQuit explicitQuit(
        [&applicationController, updates, QuitSinceSignIn] {
            GlobalAddAtomW(QuitSinceSignIn);
            applicationController.quitDevour();
            if (!applicationController.desktopInstallerExitReady()) {
                if (const auto identity = devour::app::currentWindowsGuiIdentity())
                    (void)devour::agent::queueWindowsOfflineOwnerStop(identity->userSid.toStdString());
            }
            if (updates) updates->cancelForQuit();
        },
        [&applicationController] { return applicationController.stopping(); },
        [&applicationController] { return applicationController.awaitingDesktopOwnerStop(); },
        [&applicationController] {
            return applicationController.desktopInstallerExitReady() && devour::installer::acknowledgeDesktopUpdateExit();
        });
    QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged,
        &explicitQuit, &devour::app::WindowsDesktopQuit::finishIfStopped, Qt::QueuedConnection);
    QObject::connect(&engine, &QQmlEngine::quit, &explicitQuit, &devour::app::WindowsDesktopQuit::request);
    if (updates)
        QObject::connect(updates, &devour::app::ClientUpdateDiscoveryController::msiLaunched,
            &explicitQuit, &devour::app::WindowsDesktopQuit::requestInstallerExit);
#elif defined(DEVOUR_DESKTOP_CLI) && defined(__linux__) && !defined(__ANDROID__)
    applicationController.enableDesktopConnectionIntent();
    const bool restoreLinuxDesktopInTray = request.atSignIn && applicationController.hasSavedDesktopConnectionIntent();
    bool linuxQuitRequested = false;
    const auto finishLinuxQuit = [&] {
        if (linuxQuitRequested && !applicationController.stopping()) QCoreApplication::quit();
    };
    QObject::disconnect(&engine, &QQmlEngine::quit, &app, nullptr);
    QObject::connect(&engine, &QQmlEngine::quit, &app, [&] {
        if (std::exchange(linuxQuitRequested, true)) return;
        applicationController.quitDevour();
        finishLinuxQuit();
    });
    QObject::connect(&applicationController, &devour::app::ApplicationController::connectionChanged,
        &app, finishLinuxQuit, Qt::QueuedConnection);

    // The old GUI pins the previous installed agent hash. A package upgrade
    // leaves this user session running, so reopen through the replaced GUI
    // after dpkg has lifted the activation fence.
    if (::geteuid() != 0 && QCoreApplication::applicationFilePath() == QString::fromLatin1(LinuxInstalledDesktop)) {
        const auto* const endpoint = &instanceScope.serverName;
        auto* const upgradeWatch = new QTimer(&app);
        QObject::connect(upgradeWatch, &QTimer::timeout, &engine, [&, endpoint] {
            if (linuxQuitRequested || applicationController.stopping() || devour::app::agentCallInFlight() ||
                QFileInfo::exists(QString::fromLatin1(LinuxUpgradeFence)) || !linuxDesktopExecutableWasReplaced()) return;
            const auto arguments = applicationController.windowVisible() ? QStringList{}
                : QStringList{QStringLiteral("--at-sign-in")};
            const auto hadEndpoint = instanceServer.isListening();
            if (hadEndpoint) instanceServer.close();
            if (QProcess::startDetached(QString::fromLatin1(LinuxInstalledDesktop), arguments))
                QCoreApplication::exit(EXIT_SUCCESS);
            else if (hadEndpoint)
                instanceServer.listen(*endpoint);
        });
        upgradeWatch->start(2000);
    }
#endif
#if defined(__ANDROID__)
    engine.rootContext()->setContextProperty(QStringLiteral("androidDiagnostics"), &androidDiagnostics);
    applicationController.setDiagnosticsEraser([&androidDiagnostics] { return androidDiagnostics.erase(); });
#endif
#ifdef DEVOUR_DESKTOP_CLI
    auto& preferences = *desktopPreferences;
    QObject::connect(&app, &QGuiApplication::applicationStateChanged, &preferences,
        [&preferences](Qt::ApplicationState state) {
            if (state == Qt::ApplicationActive) emit preferences.changed();
        });
    // Before the window exists, so it opens in the chosen language.
    preferences.attachEngine(&engine);
    const auto synchronizeMetadataLocale = [&applicationController, &preferences] {
        const auto selected = preferences.effectiveLanguage();
        // Keep the deployed metadata API's locale contract unchanged. Hindi
        // and Spanish UI text is local; operator content uses English.
        const auto metadataLocale = selected == QStringLiteral("hi") || selected == QStringLiteral("es")
            ? QStringLiteral("en") : selected;
        qobject_cast<devour::app::ClientMetadataController*>(applicationController.metadataController())->setLocale(metadataLocale);
        qobject_cast<devour::app::ClientSubscriptionController*>(applicationController.subscriptionController())->setLocale(metadataLocale);
    };
    synchronizeMetadataLocale();
    QObject::connect(&preferences, &devour::app::AppPreferences::languageChanged,
        &applicationController, synchronizeMetadataLocale);
    QObject::connect(&preferences, &devour::app::AppPreferences::languageChanged,
        &applicationController, &devour::app::ApplicationController::retranslate);
    const auto eraseWindowLogs = [] {
        const bool erased = devour::app::eraseClientDiagnostics();
#ifdef _WIN32
        return devour::app::eraseCrashFiles() && erased;
#else
        return erased;
#endif
    };
#if defined(_WIN32) || (defined(__linux__) && !defined(__ANDROID__))
    // The same switch covers the window's own log and the VPN service's.
    devour::app::AgentLogSwitch agentLogSwitch(
        devour::app::makeTrafficJournalClientFactory(), &devour::app::diagnosticsChoiceByUser);
    QObject::connect(&preferences, &devour::app::AppPreferences::changed,
        &agentLogSwitch, [&agentLogSwitch] { agentLogSwitch.synchronize(); });
    agentLogSwitch.setErase(&devour::app::agentLogErasePending, [] { devour::app::setAgentLogErasePending(false); });
    applicationController.setDiagnosticsEraser([&agentLogSwitch, eraseWindowLogs] {
        devour::app::setAgentLogErasePending(true);
        agentLogSwitch.synchronize();
        return eraseWindowLogs();
    });
    QTimer::singleShot(0, &agentLogSwitch, [&agentLogSwitch] { agentLogSwitch.synchronize(); });
#else
    applicationController.setDiagnosticsEraser(eraseWindowLogs);
#endif
    devour::app::OpenVpnComponentReport openVpnComponent;
    QObject::disconnect(startingInstanceHandler);
#ifdef _WIN32
    const auto guiInstanceClosing = [&explicitQuit] { return explicitQuit.pending(); };
#elif defined(__linux__) && !defined(__ANDROID__)
    const auto guiInstanceClosing = [&linuxQuitRequested] { return linuxQuitRequested; };
#else
    const auto guiInstanceClosing = [] { return false; };
#endif
    QObject::connect(
        &instanceServer,
        &QLocalServer::newConnection,
        &app,
        [&instanceServer, &engine, &applicationController, &app, guiInstanceClosing] {
            while (QLocalSocket* peer =
                       instanceServer.nextPendingConnection()) {
                devour::app::serveGuiInstanceHealth(peer,
                    [peer, &engine, &applicationController, &app, guiInstanceClosing](devour::app::GuiInstanceRequest request) {
                        using Health = devour::app::GuiInstanceHealth;
                        if (guiInstanceClosing()) return Health::Closing;
                        if (request == devour::app::GuiInstanceRequest::Presence) return Health::Ready;
                        const bool recovering = !applicationController.clientProfileReady() &&
                            (applicationController.canResetLocalKeys() ||
                             applicationController.clientLifecycleState() == QStringLiteral("recovery_required"));
                        if (request == devour::app::GuiInstanceRequest::Restart && recovering &&
                            !applicationController.canDisconnect() && !applicationController.busy() &&
                            !applicationController.clientLifecycleBusy()) {
                            QObject::connect(peer, &QLocalSocket::disconnected, &app,
                                [] { QCoreApplication::quit(); });
                            return Health::Closing;
                        }
                        showWindows(engine);
                        if (applicationController.busy() || applicationController.clientLifecycleBusy())
                            return Health::Starting;
                        return recovering ? Health::Recovery : Health::Ready;
                    });
            }
        });
#endif
    // Phones have no desktop preferences object, only the language choice:
    // empty follows the system display language. The same bundled catalogs
    // are installed before the first QML window and again on every change,
    // rather than translating only metadata returned by the API.
#if defined(Q_OS_ANDROID) || defined(Q_OS_IOS)
    QTranslator mobileTranslator;
    bool mobileTranslationInstalled = false;
    QSettings mobileSettings;
    const auto mobileSupportedLanguage = [](const QString& language) {
        return language.isEmpty() || language == QStringLiteral("en")
            || language == QStringLiteral("ru") || language == QStringLiteral("de")
            || language == QStringLiteral("fr") || language == QStringLiteral("hi")
            || language == QStringLiteral("zh") || language == QStringLiteral("es");
    };
    QString mobileStoredLanguage = mobileSettings.value(QStringLiteral("app/language")).toString();
    if (!mobileSupportedLanguage(mobileStoredLanguage)) mobileStoredLanguage.clear();
    QQmlPropertyMap mobileLanguagePreference;
    mobileLanguagePreference.insert(QStringLiteral("language"), mobileStoredLanguage);
    const auto applyMobileLanguage = [&](const QString& selected) {
        QString mobileUiLanguage = selected;
        if (mobileUiLanguage.isEmpty()) {
            const QStringList mobileDisplayLanguages = QLocale::system().uiLanguages();
            const QLocale mobileDisplayLocale(mobileDisplayLanguages.isEmpty()
                ? QStringLiteral("ru") : mobileDisplayLanguages.constFirst());
            switch (mobileDisplayLocale.language()) {
            case QLocale::English: mobileUiLanguage = QStringLiteral("en"); break;
            case QLocale::German: mobileUiLanguage = QStringLiteral("de"); break;
            case QLocale::French: mobileUiLanguage = QStringLiteral("fr"); break;
            case QLocale::Hindi: mobileUiLanguage = QStringLiteral("hi"); break;
            case QLocale::Chinese: mobileUiLanguage = QStringLiteral("zh"); break;
            case QLocale::Spanish: mobileUiLanguage = QStringLiteral("es"); break;
            default: mobileUiLanguage = QStringLiteral("ru"); break;
            }
        }
        if (mobileTranslationInstalled) {
            QCoreApplication::removeTranslator(&mobileTranslator);
            mobileTranslationInstalled = false;
        }
        QLocale::setDefault(QLocale(mobileUiLanguage));
        mobileTranslationInstalled = mobileTranslator.load(
                QStringLiteral(":/devour/i18n/devour_%1.qm").arg(mobileUiLanguage))
            && QCoreApplication::installTranslator(&mobileTranslator);
        applicationController.retranslate();
        engine.retranslate();
        qInfo("DevourUi code=110 language=%s catalog=%d chosen=%d",
            qPrintable(mobileUiLanguage), mobileTranslationInstalled ? 1 : 0,
            selected.isEmpty() ? 0 : 1);
        const QString mobileMetadataLanguage = mobileUiLanguage == QStringLiteral("hi")
                || mobileUiLanguage == QStringLiteral("es")
            ? QStringLiteral("en") : mobileUiLanguage;
        qobject_cast<devour::app::ClientMetadataController*>(applicationController.metadataController())->setLocale(mobileMetadataLanguage);
        qobject_cast<devour::app::ClientSubscriptionController*>(applicationController.subscriptionController())->setLocale(mobileMetadataLanguage);
    };
    applyMobileLanguage(mobileStoredLanguage);
    // QML writes the property; unsupported values snap back to the stored one.
    QObject::connect(&mobileLanguagePreference, &QQmlPropertyMap::valueChanged, &app,
        [&](const QString& key, const QVariant& value) {
            if (key != QStringLiteral("language")) return;
            const QString selected = value.toString();
            if (!mobileSupportedLanguage(selected)) {
                mobileLanguagePreference.insert(QStringLiteral("language"),
                    mobileSettings.value(QStringLiteral("app/language")).toString());
                return;
            }
            mobileSettings.setValue(QStringLiteral("app/language"), selected);
            mobileSettings.sync();
            applyMobileLanguage(selected);
        });
    engine.rootContext()->setContextProperty(
        QStringLiteral("mobileLanguagePreference"), &mobileLanguagePreference);
#elif !defined(DEVOUR_DESKTOP_CLI)
    // Other platforms without desktop preferences retain their metadata policy.
    qobject_cast<devour::app::ClientMetadataController*>(applicationController.metadataController())->setLocale(
        QLocale::system().language() == QLocale::Russian ? QStringLiteral("ru") : QStringLiteral("en"));
    qobject_cast<devour::app::ClientSubscriptionController*>(applicationController.subscriptionController())->setLocale(
        QLocale::system().language() == QLocale::Russian ? QStringLiteral("ru") : QStringLiteral("en"));
#endif
#if defined(Q_OS_IOS)
    // Raise the number when the notice changes in substance: it is then shown again.
    static constexpr int PrivacyNoticeVersion = 1;
    QQmlPropertyMap privacyNotice;
    privacyNotice.insert(QStringLiteral("accepted"),
        QSettings().value(QStringLiteral("privacy/noticeVersion")).toInt() >= PrivacyNoticeVersion);
    QObject::connect(&privacyNotice, &QQmlPropertyMap::valueChanged, &app,
        [](const QString& key, const QVariant& value) {
            if (key != QStringLiteral("accepted") || !value.toBool()) return;
            QSettings().setValue(QStringLiteral("privacy/noticeVersion"), PrivacyNoticeVersion);
        });
#endif
    engine.setInitialProperties({
        {QStringLiteral("restoreLinuxDesktopInTray"),
#if defined(DEVOUR_DESKTOP_CLI) && defined(__linux__) && !defined(__ANDROID__)
            restoreLinuxDesktopInTray
#else
            false
#endif
        },
        {QStringLiteral("suppressAutoConnect"),
#ifdef DEVOUR_DESKTOP_CLI
            request.afterInstall
#else
            false
#endif
        },
        {
            QStringLiteral("applicationController"),
            QVariant::fromValue(static_cast<QObject*>(&applicationController)),
        },
#ifdef DEVOUR_DESKTOP_CLI
        {
            QStringLiteral("mods"),
            QVariant::fromValue(static_cast<QObject*>(&mods)),
        },
        {
            QStringLiteral("preferences"),
            QVariant::fromValue(static_cast<QObject*>(&preferences)),
        },
        {
            QStringLiteral("splitTunnel"),
            QVariant::fromValue(static_cast<QObject*>(splitTunnel.get())),
        },
        {
            QStringLiteral("routingRules"),
            QVariant::fromValue(static_cast<QObject*>(routingRules.get())),
        },
        {
            QStringLiteral("openVpnComponent"),
            QVariant::fromValue(static_cast<QObject*>(&openVpnComponent)),
        },
#endif
#if defined(__ANDROID__)
        {
            QStringLiteral("routingRules"),
            QVariant::fromValue(static_cast<QObject*>(androidRoutingRules.get())),
        },
#endif
#if defined(Q_OS_IOS)
        {
            QStringLiteral("privacyNotice"),
            QVariant::fromValue(static_cast<QObject*>(&privacyNotice)),
        },
#endif
    });
    QObject::connect(
        &engine,
        &QQmlApplicationEngine::objectCreationFailed,
        &app,
        []() { QCoreApplication::exit(EXIT_FAILURE); },
        Qt::QueuedConnection);
#ifdef _WIN32
    // All composition and locale wiring is complete. The lifecycle worker
    // can validate/stage the cached profile while the GUI thread loads QML.
    applicationController.startClientLifecycle();
#endif
    engine.loadFromModule(QStringLiteral("Devour"), QStringLiteral("App"));
#ifdef DEVOUR_DESKTOP_CLI
    followScreenWorkArea(engine);
#endif
#if defined(DEVOUR_DESKTOP_CLI) && defined(_WIN32)
    for (QObject* root : engine.rootObjects()) {
        if (auto* window = qobject_cast<QWindow*>(root)) {
            roundWindowCorners(window);
        }
    }
    followVpnOnTaskbar(engine, applicationController);
#endif
#ifndef _WIN32
    QTimer::singleShot(0, &applicationController, [&applicationController] {
        applicationController.startClientLifecycle();
    });
#endif
    QObject::connect(&app, &QGuiApplication::applicationStateChanged,
        &applicationController, [&applicationController](Qt::ApplicationState state) {
            if (state == Qt::ApplicationActive)
                applicationController.retryClientLifecycleInitialization();
        });
#ifdef Q_OS_ANDROID
    const auto updateAndroidActivity = [&applicationController, &memoryGuard](const Qt::ApplicationState state) {
        const bool active = state == Qt::ApplicationActive;
        applicationController.setMobileApplicationActive(active);
        memoryGuard.setApplicationActive(active);
    };
    QObject::connect(&app, &QGuiApplication::applicationStateChanged,
        &applicationController, updateAndroidActivity);
    updateAndroidActivity(app.applicationState());
#endif

    const int result = app.exec();
#ifdef DEVOUR_DESKTOP_CLI
    instanceServer.close();
#endif
    return result;
}
