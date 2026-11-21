#include "app/CommandLine.h"

#include "app/ApplicationController.h"
#include "app/DesktopDiagnostics.h"
#include "diagnostics/DiagnosticLog.h"
#include "agent/ProtocolDescriptor.h"

#include <QCoreApplication>
#include <QDir>
#include <QDateTime>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QStandardPaths>
#include <QTextStream>
#include <QTimer>
#include <QVariant>
#include <QVariantMap>
#include <QtGlobal>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <ranges>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <thread>
#else
#include <csignal>
#endif

namespace devour::app {
namespace {

// --connect --until-stopped ends on a stop request instead of a timer.
std::atomic_bool stopRequested{false};
std::atomic_int stopSignals{0};
static_assert(std::atomic_bool::is_always_lock_free && std::atomic_int::is_always_lock_free,
    "stop requests are set from a signal handler");

#ifndef _WIN32
void onStopSignal(int)
{
    // The first signal asks for the normal clean disconnect; a second one
    // means the user insists, so leave at once (the agent still owns cleanup).
    if (stopSignals.fetch_add(1) >= 1) {
        std::_Exit(130);
    }
    stopRequested.store(true);
}
#endif

void armStopRequests()
{
#ifdef _WIN32
    // Devour.exe has no console, so Ctrl+C reaches only the devour-cli
    // launcher. It keeps this process's stdin pipe open while the connection
    // should stay and closes it to ask for the disconnect. Without a pipe
    // (started from a shortcut or a script) nothing here can be asked to stop;
    // `Devour --disconnect` from another process still stops the service.
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    if (input == nullptr || input == INVALID_HANDLE_VALUE || GetFileType(input) != FILE_TYPE_PIPE) {
        return;
    }
    std::thread([input] {
        char buffer[64];
        DWORD read = 0;
        while (ReadFile(input, buffer, sizeof buffer, &read, nullptr) && read > 0) {
        }
        stopRequested.store(true);
    }).detach();
#else
    struct sigaction action {};
    action.sa_handler = onStopSignal;
    sigemptyset(&action.sa_mask);
    for (const int signal : {SIGINT, SIGTERM, SIGHUP}) {
        sigaction(signal, &action, nullptr);
    }
#endif
}

// One line, at most 4 KiB, read straight from the standard input handle (a
// GUI-subsystem process cannot rely on the C runtime having wired it).
[[nodiscard]] QString accessKeyFromStandardInput()
{
    QByteArray line;
#ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    if (input == nullptr || input == INVALID_HANDLE_VALUE) return {};
    char character = 0;
    DWORD read = 0;
    while (line.size() < 4096 && ReadFile(input, &character, 1, &read, nullptr) && read == 1) {
        if (character == '\n') break;
        line.append(character);
    }
#else
    int character = 0;
    while (line.size() < 4096 && (character = std::fgetc(stdin)) != EOF && character != '\n') {
        line.append(static_cast<char>(character));
    }
#endif
    return QString::fromUtf8(line).trimmed();
}

// A runtime that is Disconnected and not recovering for this long has given
// up (revoked key, plan ended); a held command must not wait forever on it.
constexpr qint64 UntilStoppedDisconnectedGraceMs = 120000;

// Long enough for a slow entry server to provision a peer, short enough that a
// script does not hang forever on a service that will never answer.
constexpr int OperationTimeoutMs = 120000;

// Everything printed is also written to a file.
//
// The application is built for the GUI subsystem so that ordinary users do not
// get a console window, which means a process started without one has nowhere
// to send stdout: the text is produced and discarded. Mirroring to a known path
// makes the command usable from a script, from a service, and from someone who
// can only be asked to send a file.
[[nodiscard]] QString transcriptPath()
{
    const QString configuredPath =
        qEnvironmentVariable("DEVOUR_CLI_TRANSCRIPT_PATH").trimmed();
    if (!configuredPath.isEmpty()) {
        const QFileInfo configuredFile(configuredPath);
        QDir().mkpath(configuredFile.absolutePath());
        return configuredFile.absoluteFilePath();
    }

    const QString base = QStandardPaths::writableLocation(
        QStandardPaths::AppLocalDataLocation);
    if (base.isEmpty()) {
        return {};
    }
    QDir().mkpath(base);
    return base + QStringLiteral("/cli-last.txt");
}

class Output final {
public:
    Output()
        : console_(stdout)
    {
        const QString path = transcriptPath();
        if (path.isEmpty()) {
            return;
        }
        file_.setFileName(path);
        if (file_.open(QIODevice::WriteOnly | QIODevice::Truncate |
                       QIODevice::Text)) {
            transcript_.setDevice(&file_);
        }
    }

    Output& operator<<(const QString& text)
    {
        console_ << text;
        if (transcript_.device() != nullptr) {
            transcript_ << text;
        }
        return *this;
    }

    Output& operator<<(const char* text)
    {
        return *this << QString::fromLatin1(text);
    }

    Output& operator<<(const char character)
    {
        return *this << QString(QChar::fromLatin1(character));
    }

    void flush()
    {
        console_.flush();
        if (transcript_.device() != nullptr) {
            transcript_.flush();
            file_.flush();
        }
    }

private:
    QTextStream console_;
    QFile file_;
    QTextStream transcript_;
};

[[nodiscard]] Output& out()
{
    static Output stream;
    return stream;
}

[[nodiscard]] bool knownProtocol(const QString& code)
{
    const auto requested = code.toStdString();
    return std::ranges::any_of(agent::protocolDescriptors(),
        [&requested](const agent::ProtocolDescriptor& descriptor) {
            return descriptor.publicCatalogCode == requested;
        });
}

[[nodiscard]] bool printProtocols(const ApplicationController& controller)
{
    if (!controller.clientCatalogReady()) {
        out() << "offered protocols: unavailable\n";
    } else {
        QStringList offered;
        for (const auto& protocol : controller.clientCatalogProtocols()) {
            if (knownProtocol(protocol) && !offered.contains(protocol)) offered.append(protocol);
        }
        offered.sort();
        out() << "offered protocols: " << offered.join(QLatin1Char(',')) << '\n';
    }
    if (!controller.clientProfileReady()) {
        out() << "issued protocols: unavailable\n";
        out().flush();
        return false;
    }
    QStringList issued;
    for (const auto& entry : controller.entryServers()) {
        for (const auto& protocol :
             entry.toMap().value(QStringLiteral("protocols")).toStringList()) {
            if (knownProtocol(protocol) && !issued.contains(protocol)) issued.append(protocol);
        }
    }
    issued.sort();
    out() << "issued protocols: " << issued.join(QLatin1Char(',')) << '\n';
    out().flush();
    // The accepted device profile is sufficient authority for this list. An
    // optional catalog refresh must not turn usable issued candidates into a
    // failure (including first startup before that refresh has completed).
    return !issued.isEmpty();
}

void report(const ApplicationController& controller)
{
    out() << "configured:      "
          << (controller.clientLifecycleConfigured() ? "yes" : "no") << '\n'
          << "demo mode:       "
          << (controller.demoMode() ? "yes" : "no") << '\n'
          << "can start:       "
          << (controller.canStart() ? "yes" : "no") << '\n'
          << "state:           " << controller.clientLifecycleState() << '\n'
          << "busy:            "
          << (controller.clientLifecycleBusy() ? "yes" : "no") << '\n'
          << "needs access key:"
          << (controller.clientNeedsAccessKey() ? " yes" : " no") << '\n'
          << "recoverable:     "
          << (controller.clientRecoverable() ? "yes" : "no") << '\n'
          << "profile ready:   "
          << (controller.clientProfileReady() ? "yes" : "no") << '\n';
    const QString error = controller.clientLifecycleError();
    if (!error.isEmpty()) {
        out() << "error:           " << error << '\n';
    }
    if (controller.clientCatalogReady()) {
        (void)printProtocols(controller);
    }
    out().flush();
}

void reportConnection(const ApplicationController& controller, const QElapsedTimer* elapsed)
{
    out() << "observed utc:    " << QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)
          << " elapsed_ms=" << (elapsed ? QString::number(elapsed->elapsed()) : QStringLiteral("0"))
          << " protocol=" << controller.activeProtocol()
          << " entry=" << controller.activeEntryCode()
          << " candidate=" << controller.activeCandidateId()
          << " rx_bytes=" << QString::number(controller.sessionReceivedBytes(), 'f', 0)
          << " tx_bytes=" << QString::number(controller.sessionSentBytes(), 'f', 0) << '\n';
    out().flush();
}

// Waits for lifecycle or connection-state publication under one bounded
// operation budget. Returns false on timeout.
[[nodiscard]] bool waitFor(
    ApplicationController& controller,
    const std::function<bool()>& settled)
{
    if (settled()) {
        return true;
    }
    QEventLoop loop;
    bool timedOut = false;
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline, &QTimer::timeout, &loop, [&] {
        timedOut = true;
        loop.quit();
    });
    const auto connection = QObject::connect(
        &controller,
        &ApplicationController::clientLifecycleChanged,
        &loop,
        [&] {
            if (settled()) {
                loop.quit();
            }
        });
    const auto connectionState = QObject::connect(
        &controller, &ApplicationController::connectionChanged, &loop,
        [&] { if (settled()) loop.quit(); });
    deadline.start(OperationTimeoutMs);
    loop.exec();
    QObject::disconnect(connection);
    QObject::disconnect(connectionState);
    return !timedOut;
}

// The device profile of a fresh (or freshly refused) enrolment arrives from
// background work the GUI simply outlives: the jittered startup catalog refresh
// and the 5 s..60 s profile retry. A one-shot command asks for it once, as a
// foreground action, and waits only while one is genuinely on its way; a
// refusal (revoked, plan, a server Retry-After) ends the wait at once.
constexpr int ProfileWaitTimeoutMs = 90000;

void waitForClientProfile(ApplicationController& controller)
{
    // recovery_required is included: the same agent refusal of a stale or
    // not-yet-trusted profile can land there, and a retry recovers it. An
    // interrupted enrolment reports nothing pending and ends the wait at once.
    const auto settled = [&] {
        const QString state = controller.clientLifecycleState();
        return controller.clientProfileReady() || controller.clientPolicyRestricted() ||
            (!state.startsWith(QStringLiteral("enrolled")) && state != QStringLiteral("recovery_required"));
    };
    if (settled()) return;
    bool asked = false;
    const auto ask = [&] {
        // 1 = other refresh work in flight: ask again on a later tick.
        if (!asked && controller.expediteClientProfile() != 1) asked = true;
    };
    const auto done = [&] {
        return settled() || (asked && !controller.clientProfileAcquisitionPending());
    };
    ask();
    if (done()) return;
    QEventLoop loop;
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline, &QTimer::timeout, &loop, &QEventLoop::quit);
    QTimer tick;
    QObject::connect(&tick, &QTimer::timeout, &loop, [&] {
        ask();
        if (done()) loop.quit();
    });
    const auto lifecycle = QObject::connect(&controller, &ApplicationController::clientLifecycleChanged,
        &loop, [&] { if (done()) loop.quit(); });
    const auto profile = QObject::connect(&controller, &ApplicationController::clientProfileReadyChanged,
        &loop, [&] { if (done()) loop.quit(); });
    deadline.start(ProfileWaitTimeoutMs);
    tick.start(500);
    loop.exec();
    QObject::disconnect(lifecycle);
    QObject::disconnect(profile);
}

// Runs the event loop for at most `timeoutMs`, printing every connection
// state change, until `done` is true. Returns false on timeout.
[[nodiscard]] bool watchConnection(
    ApplicationController& controller,
    const int timeoutMs,
    const std::function<bool()>& done,
    const QElapsedTimer* elapsed = nullptr)
{
    QString printed;
    const auto print = [&] {
        const QString state = controller.connectionState();
        if (state != printed) {
            printed = state;
            out() << "connection:      " << state
                  << " (protection " << controller.protectionState() << ")\n";
            reportConnection(controller, elapsed);
        }
    };
    print();
    if (done()) {
        return true;
    }
    QEventLoop loop;
    bool timedOut = false;
    QTimer deadline;
    deadline.setSingleShot(true);
    QObject::connect(&deadline, &QTimer::timeout, &loop, [&] {
        timedOut = true;
        loop.quit();
    });
    QTimer tick;
    QObject::connect(&tick, &QTimer::timeout, &loop, [&] {
        print();
        if (done()) {
            loop.quit();
        }
    });
    const auto changed = QObject::connect(
        &controller, &ApplicationController::connectionChanged, &loop, [&] {
            print();
            if (done()) {
                loop.quit();
            }
        });
    deadline.start(timeoutMs);
    tick.start(500);
    loop.exec();
    QObject::disconnect(changed);
    print();
    return !timedOut;
}

void printExits(const ApplicationController& controller)
{
    const QVariantMap exits = controller.exits();
    if (!exits.value(QStringLiteral("available")).toBool()) {
        out() << "no locations offered to this device\n";
        out().flush();
        return;
    }
    const QString current = exits.value(QStringLiteral("current")).toString();
    for (const QVariant& value : exits.value(QStringLiteral("options")).toList()) {
        const QVariantMap option = value.toMap();
        const QString code = option.value(QStringLiteral("code")).toString();
        out() << (code == current ? "* " : "  ") << code.leftJustified(10)
              << option.value(QStringLiteral("region")).toString() << "  "
              << option.value(QStringLiteral("label")).toString()
              << (option.value(QStringLiteral("locked")).toBool() ? "  (not in plan)" : "")
              << '\n';
    }
    out().flush();
}

[[nodiscard]] bool selectExit(ApplicationController& controller, const QString& code)
{
    controller.selectExit(code);
    const bool settled = waitFor(controller, [&] {
        const QVariantMap exits = controller.exits();
        return !exits.value(QStringLiteral("busy")).toBool() &&
            (exits.value(QStringLiteral("current")).toString() == code ||
             !exits.value(QStringLiteral("error")).toString().isEmpty());
    });
    const QVariantMap exits = controller.exits();
    if (!settled || exits.value(QStringLiteral("current")).toString() != code) {
        out() << "the location could not be switched to " << code << '\n';
        out().flush();
        return false;
    }
    out() << "location:        " << code << '\n';
    out().flush();
    return true;
}

[[nodiscard]] int runConnectionCommand(
    const CommandLineRequest& request,
    ApplicationController& controller)
{
    // The list is fetched right after start-up; wait for it, not for luck.
    const bool needsExits = request.kind != CommandLineRequest::Kind::Disconnect &&
        request.kind != CommandLineRequest::Kind::Protocols &&
        (request.kind != CommandLineRequest::Kind::Connect || !request.exitCode.isEmpty());
    if (needsExits) {
        (void)waitFor(controller, [&] {
            return controller.exits().value(QStringLiteral("available")).toBool();
        });
    }
    if (request.kind == CommandLineRequest::Kind::Exits) {
        printExits(controller);
        return controller.exits().value(QStringLiteral("available")).toBool() ? 0 : 1;
    }
    if (request.kind == CommandLineRequest::Kind::SelectExit) {
        return selectExit(controller, request.exitCode) ? 0 : 1;
    }
    if (request.kind == CommandLineRequest::Kind::Protocols) {
        waitForClientProfile(controller);
        (void)waitFor(controller, [&] {
            return controller.clientCatalogReady() || !controller.clientCatalogBusy();
        });
        return printProtocols(controller) ? 0 : 1;
    }

    if (request.kind == CommandLineRequest::Kind::Disconnect) {
        const bool confirmed = controller.disconnectServiceAndConfirm();
        out() << "disconnected:    " << (confirmed ? "yes (confirmed by service)" : "NO") << '\n';
        if (!confirmed) out() << controller.serviceDisconnectError() << '\n';
        out().flush();
        return confirmed ? 0 : 1;
    }

    // --connect
    if (request.holdUntilStopped) {
        armStopRequests();
    }
    waitForClientProfile(controller);
    const bool onlineAtAdmission = controller.online();
    if (!controller.clientProfileReady() || controller.clientPolicyRestricted() ||
        (!onlineAtAdmission && !controller.canStart())) {
        out() << "this device cannot connect right now\n";
        report(controller);
        return 1;
    }
    const QString previousProtocolPin = controller.managedProtocolPin();
    const bool explicitProtocol = !request.protocolCode.isEmpty();
    if (explicitProtocol) {
        const QString protocol = request.protocolCode.trimmed().toLower();
        const QVariantList entries = controller.entryServers();
        const bool offered = knownProtocol(protocol) && std::ranges::any_of(entries, [&](const QVariant& value) {
            return value.toMap().value(QStringLiteral("protocols")).toStringList().contains(protocol);
        });
        if (!offered) {
            out() << "protocol unavailable: " << request.protocolCode << '\n';
            out().flush();
            return 1;
        }
    }
    if (!request.exitCode.isEmpty()) {
        const QVariantMap exits = controller.exits();
        const QVariantList options = exits.value(QStringLiteral("options")).toList();
        const auto option = std::ranges::find_if(options, [&](const QVariant& value) {
            return value.toMap().value(QStringLiteral("code")).toString() == request.exitCode;
        });
        const bool current = exits.value(QStringLiteral("current")).toString() == request.exitCode;
        if (option == options.end() || option->toMap().value(QStringLiteral("locked")).toBool() ||
            option->toMap().value(QStringLiteral("entryCount")).toInt() == 0 ||
            (!current && !exits.value(QStringLiteral("chooseExit")).toBool())) {
            out() << "the location is unavailable: " << request.exitCode << '\n';
            out().flush();
            return 1;
        }
    }
    const bool exitChanges = !request.exitCode.isEmpty() &&
        request.exitCode != controller.exits().value(QStringLiteral("current")).toString();
    const bool protocolChanges = explicitProtocol &&
        !commandLineProtocolMatches(request.protocolCode, controller.activeProtocol());
    bool setupSucceeded = true;
    bool protocolPinApplied = false;
    QElapsedTimer connectionElapsed;
    connectionElapsed.start();
    if (onlineAtAdmission && (exitChanges || protocolChanges)) {
        // Exit publication can reconnect a live session by itself. Clear that
        // intent first, then validate/install both constraints while stopped.
        // No replacement tunnel may start until its requested protocol and
        // selected exit have both been applied.
        controller.stop();
        if (controller.connectionState() != QStringLiteral("Disconnected")) {
            out() << "the existing connection could not be stopped for the requested route\n";
            out().flush();
            setupSucceeded = false;
        }
    }
    if (setupSucceeded && !request.exitCode.isEmpty() && !selectExit(controller, request.exitCode))
        setupSucceeded = false;
    if (setupSucceeded && explicitProtocol && !controller.online()) {
        if (controller.setManagedProtocolPin(request.protocolCode)) {
            protocolPinApplied = true;
        } else {
            out() << "protocol unavailable: " << request.protocolCode
                  << " reason=" << controller.routePreferenceError() << '\n';
            out().flush();
            setupSucceeded = false;
        }
    }
    if (setupSucceeded && controller.online() && explicitProtocol &&
        !commandLineProtocolMatches(request.protocolCode, controller.activeProtocol())) {
        out() << "the active service connection does not match the requested protocol\n";
        out().flush();
        setupSucceeded = false;
    }
    const auto restoreProtocol = [&] {
        if (!protocolPinApplied) return true;
        const bool restored = controller.setManagedProtocolPin(previousProtocolPin);
        if (!restored) {
            out() << "previous protocol selection could not be restored\n";
            out().flush();
        }
        return restored;
    };
    // Selection may have changed the session; use its current state rather
    // than the Online observation taken before applying route requirements.
    if (setupSucceeded && !controller.online()) {
        if (controller.canStart()) controller.start();
        else {
            out() << "this device cannot start the requested route right now\n";
            out().flush();
            setupSucceeded = false;
        }
    }
    if (setupSucceeded && !controller.otherVpnName().isEmpty()) {
        out() << "refused: VPN adapter \"" << controller.otherVpnName()
              << "\" is active; Devour cannot run alongside it\n";
        out().flush();
        setupSucceeded = false;
    }
    bool left = false;
    const auto online = [&] {
        return controller.connectionState() == QStringLiteral("Online");
    };
    const bool settled = !setupSucceeded || watchConnection(controller, request.connectTimeoutSeconds * 1000, [&] {
        if (request.holdUntilStopped && stopRequested.load()) {
            return true;
        }
        const QString state = controller.connectionState();
        left = left || state != QStringLiteral("Disconnected");
        return state == QStringLiteral("Online") ||
            state == QStringLiteral("OfflineProtected") ||
            ((left || !controller.homeActionError().isEmpty()) &&
                state == QStringLiteral("Disconnected"));
    }, &connectionElapsed);
    const bool connected = setupSucceeded && settled && online();
    if (settled && !connected && !controller.homeActionError().isEmpty()) {
        out() << "connection failed: " << controller.homeActionError() << '\n';
        out().flush();
    }
    bool protocolMismatch = false;
    const auto requestedProtocolStillActive = [&] {
        if (commandLineProtocolMatches(request.protocolCode, controller.activeProtocol()))
            return true;
        if (!protocolMismatch) {
            const auto* actual = agent::findProtocolDescriptor(controller.activeProtocol().toStdString());
            out() << "requested protocol is no longer active: requested="
                  << request.protocolCode << " actual="
                  << (actual ? QString::fromLatin1(actual->publicCatalogCode.data(),
                          static_cast<qsizetype>(actual->publicCatalogCode.size()))
                             : QStringLiteral("unknown"))
                  << "; disconnecting\n";
            out().flush();
        }
        protocolMismatch = true;
        return false;
    };
    bool heldOnline = connected && requestedProtocolStillActive();
    if (connected) {
        out() << "time to online ms: " << QString::number(connectionElapsed.elapsed()) << '\n';
        reportConnection(controller, &connectionElapsed);
    }
    if (heldOnline && request.holdUntilStopped) {
        out() << "connected; press Ctrl+C to disconnect\n";
        out().flush();
        // Unlike the bounded hold, a reconnect or failover by the runtime is
        // part of normal life here: only a stop request, a protocol that is no
        // longer the requested one, or a runtime that stays Disconnected
        // without recovering ends the hold.
        QElapsedTimer disconnectedFor;
        bool ended = false;
        while (!ended) {
            ended = watchConnection(controller, 3600 * 1000, [&] {
                if (stopRequested.load()) return true;
                if (online()) {
                    disconnectedFor.invalidate();
                    return !requestedProtocolStillActive();
                }
                if (controller.connectionState() == QStringLiteral("Disconnected") &&
                    !controller.serviceConnectionRecoveryPending()) {
                    if (!disconnectedFor.isValid()) disconnectedFor.start();
                    return disconnectedFor.elapsed() >= UntilStoppedDisconnectedGraceMs;
                }
                disconnectedFor.invalidate();
                return false;
            }, &connectionElapsed);
        }
        heldOnline = stopRequested.load() && !protocolMismatch;
        reportConnection(controller, &connectionElapsed);
        if (!stopRequested.load() && !protocolMismatch) {
            out() << "the connection was lost and did not come back\n";
            out().flush();
        }
    } else if (heldOnline && request.holdSeconds > 0) {
        out() << "holding the connection for " << QString::number(request.holdSeconds)
              << " s\n";
        out().flush();
        (void)watchConnection(controller, request.holdSeconds * 1000, [&] {
            if (online() && requestedProtocolStillActive()) return false;
            // Losing IPC can move the local path to Connecting while SCM
            // restarts the service. Ending the hold here sent an owner Stop
            // just as startup was restoring the saved AWG generation. Keep
            // observing within this same finite hold; fresh Online must still
            // satisfy the immutable protocol constraint before success.
            if (!online() && controller.serviceConnectionRecoveryPending()) return false;
            heldOnline = false;
            return true;
        }, &connectionElapsed);
        heldOnline = heldOnline && online() && !controller.serviceConnectionRecoveryPending() && requestedProtocolStillActive();
        reportConnection(controller, &connectionElapsed);
        if (!heldOnline && !protocolMismatch) {
            out() << "connection was lost during hold\n";
            out().flush();
        }
    }
    // Always: a script must never leave the computer behind the leak guard.
    controller.stop();
#ifdef _WIN32
    const bool released = controller.disconnectServiceAndConfirm();
    if (!released) out() << controller.serviceDisconnectError() << '\n';
#else
    // The desktop Windows composition has a process-independent authenticated
    // Stop transport. Other platforms retain their existing in-process hold
    // cleanup until their native composition supplies that control lane.
    const auto disconnected = [&] {
        return controller.connectionState() == QStringLiteral("Disconnected");
    };
    const bool released = watchConnection(controller, 30000, disconnected, &connectionElapsed) && disconnected();
#endif
    const bool restoredProtocol = restoreProtocol();
    out() << "disconnected:    " << (released ? "yes" : "NO - press Stop in the app") << '\n';
    out().flush();
    if (!settled) {
        out() << "timed out waiting for the connection\n";
        out().flush();
        return 3;
    }
    if (request.holdUntilStopped && stopRequested.load() && !connected) {
        return 130; // stopped by the user before the connection came up
    }
    return connected && heldOnline && released && restoredProtocol ? 0 : 1;
}

} // namespace

bool commandLineProtocolMatches(
    const QString& requestedPublicCode, const QString& activeEngineCode)
{
    if (requestedPublicCode.isEmpty()) return true;
    const auto* actual = agent::findProtocolDescriptor(activeEngineCode.toStdString());
    return actual != nullptr && actual->publicCatalogCode == requestedPublicCode.toStdString();
}

CommandLineRequest parseCommandLine(const QStringList& arguments)
{
    CommandLineRequest request;
    bool connectTimeoutSpecified = false;
    bool holdSpecified = false;
    for (int index = 1; index < arguments.size(); ++index) {
        const QString& argument = arguments.at(index);
        if (argument == QStringLiteral("--help") ||
            argument == QStringLiteral("-h")) {
            request.kind = CommandLineRequest::Kind::Help;
            return request;
        }
        const bool command = argument == QStringLiteral("--status") ||
            argument == QStringLiteral("--recover") ||
            argument == QStringLiteral("--activate") ||
            argument == QStringLiteral("--diagnostics") ||
            argument == QStringLiteral("--connect") ||
            argument == QStringLiteral("--disconnect") ||
            argument == QStringLiteral("--exits") ||
            argument == QStringLiteral("--protocols") ||
            argument == QStringLiteral("--select-exit");
        if (command && request.kind != CommandLineRequest::Kind::None) {
            request.kind = CommandLineRequest::Kind::Help;
            request.accessKey.clear();
            request.error = QStringLiteral("commands are mutually exclusive");
            return request;
        }
        if (argument == QStringLiteral("--at-sign-in")) {
            request.atSignIn = true;
            continue;
        }
        if (argument == QStringLiteral("--after-install")) {
            request.afterInstall = true;
            continue;
        }
        if (argument == QStringLiteral("--recover")) {
            request.kind = CommandLineRequest::Kind::Recover;
            continue;
        }
        if (argument == QStringLiteral("--status")) {
            request.kind = CommandLineRequest::Kind::Status;
            continue;
        }
        if (argument == QStringLiteral("--diagnostics")) {
            request.kind = CommandLineRequest::Kind::Diagnostics;
            continue;
        }
        if (argument == QStringLiteral("--connect")) {
            request.kind = CommandLineRequest::Kind::Connect;
            continue;
        }
        if (argument == QStringLiteral("--disconnect")) {
            request.kind = CommandLineRequest::Kind::Disconnect;
            continue;
        }
        if (argument == QStringLiteral("--exits")) {
            request.kind = CommandLineRequest::Kind::Exits;
            continue;
        }
        if (argument == QStringLiteral("--select-exit") ||
            argument == QStringLiteral("--exit")) {
            if (argument == QStringLiteral("--select-exit")) {
                request.kind = CommandLineRequest::Kind::SelectExit;
            }
            if (index + 1 >= arguments.size() ||
                arguments.at(index + 1).size() < 2 ||
                arguments.at(index + 1).size() > 16) {
                request.kind = CommandLineRequest::Kind::Help;
                request.error = argument + QStringLiteral(" needs a location code (see --exits)");
                return request;
            }
            request.exitCode = arguments.at(++index);
            continue;
        }
        if (argument == QStringLiteral("--until-stopped")) {
            request.holdUntilStopped = true;
            continue;
        }
        if (argument == QStringLiteral("--hold")) {
            bool ok = false;
            const int seconds = index + 1 < arguments.size()
                ? arguments.at(index + 1).toInt(&ok) : 0;
            if (!ok || seconds < 0 || seconds > 3600) {
                request.kind = CommandLineRequest::Kind::Help;
                request.error = QStringLiteral("--hold needs 0..3600 seconds");
                return request;
            }
            request.holdSeconds = seconds;
            holdSpecified = true;
            ++index;
            continue;
        }
        if (argument == QStringLiteral("--activate")) {
            request.kind = CommandLineRequest::Kind::Activate;
            if (index + 1 >= arguments.size()) {
                request.error =
                    QStringLiteral("--activate needs an access key");
                return request;
            }
            request.accessKey = arguments.at(++index);
            continue;
        }
        if (argument == QStringLiteral("--protocols")) {
            request.kind = CommandLineRequest::Kind::Protocols;
            continue;
        }
        if (argument == QStringLiteral("--protocol")) {
            const QString code = index + 1 < arguments.size()
                ? arguments.at(++index).trimmed().toLower() : QString{};
            if (!knownProtocol(code)) {
                request.kind = CommandLineRequest::Kind::Help;
                request.accessKey.clear();
                request.error = QStringLiteral("--protocol needs an offered protocol code");
                return request;
            }
            request.protocolCode = code;
            continue;
        }
        if (argument == QStringLiteral("--connect-timeout")) {
            bool ok = false;
            const int seconds = index + 1 < arguments.size()
                ? arguments.at(index + 1).toInt(&ok) : 0;
            if (!ok || seconds < 1 || seconds > 120) {
                request.kind = CommandLineRequest::Kind::Help;
                request.accessKey.clear();
                request.error = QStringLiteral("--connect-timeout needs 1..120 seconds");
                return request;
            }
            request.connectTimeoutSeconds = seconds;
            connectTimeoutSpecified = true;
            ++index;
            continue;
        }
        request.kind = CommandLineRequest::Kind::Help;
        // Mistyped access keys or tokens must never be echoed into transcripts.
        request.error = QStringLiteral("unknown argument");
        return request;
    }
    if ((!request.protocolCode.isEmpty() || connectTimeoutSpecified) &&
        request.kind != CommandLineRequest::Kind::Connect) {
        request.kind = CommandLineRequest::Kind::Help;
        request.accessKey.clear();
        request.error = QStringLiteral("--protocol and --connect-timeout require --connect");
        return request;
    }
    if (request.holdUntilStopped &&
        (request.kind != CommandLineRequest::Kind::Connect || holdSpecified)) {
        request.kind = CommandLineRequest::Kind::Help;
        request.accessKey.clear();
        request.error = QStringLiteral("--until-stopped requires --connect and replaces --hold");
        return request;
    }
    if (request.afterInstall && (request.kind != CommandLineRequest::Kind::None || request.atSignIn)) {
        request.kind = CommandLineRequest::Kind::Help;
        request.accessKey.clear();
        request.error = QStringLiteral("--after-install only opens the app");
    }
    return request;
}

void printCommandLineHelp()
{
    out()
        << "Devour [--status | --activate <access-key> | --recover | --diagnostics\n"
        << "           | --exits | --protocols | --select-exit <code>\n"
        << "           | --connect [--exit <code>] [--hold <s> | --until-stopped]\n"
        << "             [--protocol <code>] [--connect-timeout <s>]\n"
        << "           | --disconnect]\n"
        << "\n"
        << "  --status               print local enrolment state and cached protocol codes\n"
        << "  --diagnostics          print safe log location/status; no activation or HTTP\n"
        << "  --activate <key>       enrol this device with an access key\n"
        << "                         (`-` reads the key from standard input)\n"
        << "  --recover              finish an interrupted enrolment, or clear\n"
        << "                         one that can no longer be finished\n"
        << "  --exits                list the locations offered to this device\n"
        << "  --protocols            list catalog and issued-profile protocol codes; no credentials\n"
        << "  --select-exit <code>   switch the location\n"
        << "  --connect              connect, print every state change, stay connected for\n"
        << "                         --hold seconds (default 60, 0..3600), then disconnect.\n"
        << "                         It ALWAYS disconnects and releases the leak guard\n"
        << "                         before exiting, also after a failure or a timeout.\n"
        << "  --protocol <code>      use an offered wireguard/amneziawg/xray/hysteria2/openvpn\n"
        << "                         protocol for this connection; restore the previous pin.\n"
        << "  --connect-timeout <s>  wait 1..120 seconds for Online (default 90).\n"
        << "  --until-stopped        with --connect: stay connected until Ctrl+C\n"
        << "                         (SIGINT/SIGTERM/SIGHUP), then disconnect.\n"
        << "  --disconnect           disconnect and release the leak guard\n"
        << "\n"
        << "Close the app window first: the window and the command line would be two\n"
        << "separate clients of the one service. Do not run --connect on a computer\n"
        << "that must keep its network: the selected protection mode may block traffic\n"
        << "outside the tunnel while it connects.\n"
        << "\n"
        << "With no arguments the application starts normally.\n"
        << "\n"
        << "Exit codes: 0 success, 1 failed, 2 bad usage, 3 timed out.\n";
    out().flush();
}

int runCommandLine(
    const CommandLineRequest& request,
    ApplicationController& controller)
{
    if (request.kind == CommandLineRequest::Kind::Help) {
        if (!request.error.isEmpty()) {
            out() << request.error << "\n\n";
        }
        printCommandLineHelp();
        return request.error.isEmpty() ? 0 : 2;
    }

    if (request.kind == CommandLineRequest::Kind::Diagnostics) {
        const auto state = diagnostics::status();
        out() << "diagnostics directory: " << diagnosticsDirectoryPath() << '\n'
              << "active in this process: " << (state.active ? "yes" : "no") << '\n'
              << "write failure: " << (state.writeFailed ? "yes" : "no") << '\n'
              << "dropped events: " << QString::number(state.dropped) << '\n'
              << "Files: diagnostic-*.jsonl (current + three generations per client slot; up to four slots)\n"
              << "No access keys, tokens, VPN configuration, addresses or payloads are recorded.\n"
              << "Each running client leases an independent file set; this reports only this process.\n";
        out().flush();
        return state.active && !state.writeFailed ? 0 : 1;
    }

    // Stop must work when the API is down, a profile is stale, or another
    // process owns the local failover lease. Only the authenticated service
    // can say whether its tunnel is gone; a fresh controller cannot.
    if (request.kind == CommandLineRequest::Kind::Disconnect) {
        return runConnectionCommand(request, controller);
    }

    // Status observes persisted state. It must not replay an unfinished
    // enrollment or submit API requests merely to report that it is pending.
    controller.startClientLifecycle(
        request.kind == CommandLineRequest::Kind::Status);

    // The controller reports "configured" once it has read its stores and
    // spoken to the privileged agent. Nothing below can be believed before
    // that, so it is waited on rather than assumed.
    if (!waitFor(controller, [&] {
            if (controller.clientLifecycleBusy()) return false;
            // Cached Ready precedes the first service-session read. Connect
            // shares this startup budget with adoption; independent profile
            // and policy refusals are reported without waiting for discovery.
            return request.kind != CommandLineRequest::Kind::Connect ||
                !controller.clientProfileReady() || controller.clientPolicyRestricted() ||
                !controller.serviceSessionDiscoveryPending();
        })) {
        out() << "timed out waiting for the client to start up\n";
        out().flush();
        return 3;
    }

    if (request.kind == CommandLineRequest::Kind::Status) {
        report(controller);
        return 0;
    }

    if (!controller.clientLifecycleConfigured()) {
        out() << "this build has no client lifecycle configured\n";
        out().flush();
        return 1;
    }

    if (request.kind == CommandLineRequest::Kind::Exits ||
        request.kind == CommandLineRequest::Kind::Protocols ||
        request.kind == CommandLineRequest::Kind::SelectExit ||
        request.kind == CommandLineRequest::Kind::Connect ||
        request.kind == CommandLineRequest::Kind::Disconnect) {
        return runConnectionCommand(request, controller);
    }

    const QString before = controller.clientLifecycleState();
    if (request.kind == CommandLineRequest::Kind::Recover) {
        // Said here rather than left to the timeout. The controller ignores a
        // recovery it cannot perform, and an ignored request looks exactly like
        // a hung one from the outside.
        if (!controller.clientRecoverable()) {
            out() << "there is no interrupted enrolment to finish\n";
            report(controller);
            return 1;
        }
        controller.recoverClient();
    } else {
        // `--activate -`: the key comes on stdin (devour-cli prompts for it
        // without echo), so it never appears in a process list or history.
        const QString accessKey = request.accessKey == QStringLiteral("-")
            ? accessKeyFromStandardInput() : request.accessKey;
        if (accessKey.isEmpty()) {
            out() << "no access key on standard input\n";
            out().flush();
            return 2;
        }
        controller.activateWithAccessKey(accessKey);
    }
    if (!waitFor(controller, [&] {
            return !controller.clientLifecycleBusy() &&
                (controller.clientLifecycleState() != before ||
                 !controller.clientLifecycleError().isEmpty());
        })) {
        out() << "timed out waiting for activation\n";
        report(controller);
        return 3;
    }

    // Leave a usable device: the next --connect is a new process, and only a
    // profile accepted (and cached) here spares it the same wait.
    waitForClientProfile(controller);
    report(controller);
    // Enrolled is the only outcome that means the device can be used; anything
    // else is a failure however encouraging the state name sounds.
    const bool enrolled =
        controller.clientLifecycleState().startsWith(
            QStringLiteral("enrolled"));
    return enrolled ? 0 : 1;
}

} // namespace devour::app
