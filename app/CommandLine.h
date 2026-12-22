#pragma once

#include <QObject>
#include <QString>

namespace devour::app {

class ApplicationController;

// Headless entry points for the desktop client.
//
// Everything here drives the same controller the interface drives, through the
// same methods, so a result obtained on the command line says something about
// the application people actually run. A separate code path that "does the same
// thing" would only prove that the separate code path works.
//
// This exists because activation is otherwise reachable only by clicking, which
// makes it untestable from a script and unreportable when it goes wrong: the
// interface can say no more than one sentence, while the exit code and the
// printed state say exactly which step failed.
struct CommandLineRequest {
    enum class Kind {
        None,      // no command given; run the interface
        Status,    // print the lifecycle state and exit
        Activate,  // activate with an access key and exit
        Recover,   // finish an interrupted enrolment and exit
        Diagnostics, // print safe log location/status without enrollment or HTTP
        Connect,   // connect, hold for a bounded time, always disconnect
        Disconnect, // disconnect and release the leak guard
        Exits,     // list the locations offered to this device
        Protocols, // list public codes from the accepted protocol catalog
        SelectExit, // switch the location
        ExitMode,  // choose who decides the location
        Help,
    };

    Kind kind{Kind::None};
    QString accessKey;
    // --select-exit <code>, or --connect --exit <code>.
    QString exitCode;
    // --exit-mode automatic|preferred|required, for the location in use.
    QString exitMode;
    // A public catalog code, applied through the same pin as the interface
    // for this command only. Never an engine-specific bypass.
    QString protocolCode;
    // Establishment deadline; the hold and cleanup are separate.
    int connectTimeoutSeconds{90};
    // --connect --hold <seconds>: how long to stay connected before the
    // command disconnects by itself. Bounded so a script can never leave the
    // computer behind the leak guard.
    int holdSeconds{60};
    // --connect --until-stopped: stay connected (the full client runtime keeps
    // renewing and failing over, as in the window) until SIGINT/SIGTERM/SIGHUP
    // or until the lifetime pipe of the devour-cli launcher closes.
    // The same always-disconnect cleanup then releases the leak guard.
    bool holdUntilStopped{false};
    QString error;
    // Started by the sign-in entry the "Launch at sign-in" setting writes,
    // not by the user; the interface may then start hidden in the tray.
    bool atSignIn{false};
    // An installer may reopen the window, but it never starts a VPN connection.
    bool afterInstall{false};
};

[[nodiscard]] CommandLineRequest parseCommandLine(const QStringList& arguments);

// Match the immutable CLI constraint against the actual engine code. A
// refreshed profile may clear the controller's pin; it cannot clear this
// requirement for the command already in progress.
[[nodiscard]] bool commandLineProtocolMatches(
    const QString& requestedPublicCode, const QString& activeEngineCode);

void printCommandLineHelp();

// Runs the request to completion. Returns the process exit code.
[[nodiscard]] int runCommandLine(
    const CommandLineRequest& request,
    ApplicationController& controller);

#if defined(__linux__) && !defined(__ANDROID__)
// The Linux executable calls this before creating Qt or controller workers.
[[nodiscard]] bool armLinuxConnectionOwner();
// Preserve the CLI result if a shutdown join reaches the process deadline.
void setHeldCommandExitCode(int result) noexcept;
#endif

} // namespace devour::app
