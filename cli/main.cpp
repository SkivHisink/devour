#include "cli/CommandDispatcher.h"
#include "cli/JsonOutput.h"
#include "cli/PlainConsole.h"
#include "cli/TuiConsole.h"
#if defined(__linux__) && !defined(__ANDROID__)
#include "client/linux/InvokingUser.h"
#include "client_runtime/PlatformCompositionLinux.h"
#endif
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QTimer>
#include <atomic>
#include <csignal>
#include <cstdio>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

namespace {
std::atomic_bool detached{false};
static_assert(std::atomic_bool::is_always_lock_free, "console detach handlers require lock-free atomics");
void detachSignal(int) { detached.store(true, std::memory_order_relaxed); }
#ifdef _WIN32
BOOL WINAPI detachControl(DWORD event)
{
    if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT) { detached.store(true, std::memory_order_relaxed); return TRUE; }
    return FALSE;
}
#endif
bool writeBytes(const QByteArray& bytes, FILE* stream)
{ return std::fwrite(bytes.constData(), 1, size_t(bytes.size()), stream) == size_t(bytes.size()) && std::fflush(stream) == 0; }
}
int main(int argc, char** argv)
{
#if defined(__linux__) && !defined(__ANDROID__)
    // `sudo devour ...` acts for the invoking user, never a separate root profile.
    if (!devour::client::linux_desktop::adoptInvokingUser("devour")) return 77;
#endif
    QCoreApplication core(argc, argv);
    QCoreApplication::setApplicationName("devour");
    auto arguments = core.arguments().mid(1);
    auto command = devour::cli::parseCommandLine(arguments);
    const bool json = arguments.contains("--json");
    if (!command.accepted()) {
        const auto envelope = devour::control::errorEnvelope("cli-input", devour::control::ControlError::InvalidRequest);
        writeBytes(json ? devour::cli::jsonLine(envelope) : QByteArray("invalid_request: use --help; private values are never accepted in arguments\n"), json ? stdout : stderr);
        return 2;
    }
    // Streaming output has one unambiguous machine format even without an
    // additional --json spelling: one complete v1 envelope per line.
    const bool logFollow=command.commandId=="logs" && command.parameters.value("follow").toBool();
    if (command.watch || logFollow) command.json = true;
    if (command.commandId.isEmpty() || command.commandId == "plain") {
        if (!devour::cli::interactiveTerminal() || command.nonInteractive) {
            writeBytes(devour::cli::commandHelp().toUtf8(), stderr);
            return 2;
        }
#if defined(__linux__) && !defined(__ANDROID__)
        std::fputs(devour::client_runtime::linuxRuntimeUnsupportedMessage(), stderr);
        std::fputc('\n', stderr);
#endif
        return devour::cli::runProductConsole(command, devour::cli::nativeControlClientOptions(command.timeoutSeconds * 1000));
    }
    devour::cli::CommandDispatcher dispatcher(devour::cli::nativeControlClientOptions(command.timeoutSeconds * 1000));
    auto emitResult = [&](const QJsonObject& envelope) {
#if defined(__linux__) && !defined(__ANDROID__)
        if (envelope.value("request_id") == QJsonValue("linux-unsupported-until-A17")) {
            std::fputs(devour::client_runtime::linuxRuntimeUnsupportedMessage(), stderr);
            std::fputc('\n', stderr);
        }
#endif
        const auto code = devour::cli::outputExitCode(envelope);
        const bool local = envelope.contains("result");
        const auto bytes = command.json ? devour::cli::jsonLine(envelope)
            : local && command.commandId == "help" ? envelope.value("result").toObject().value("text").toString().toUtf8()
            : devour::cli::humanOutput(envelope).toUtf8();
        return writeBytes(bytes, command.json || code == 0 ? stdout : stderr);
    };
    auto result = dispatcher.dispatch(command);
    if (!emitResult(result)) return 0; // stdout closure is frontend detach only
    const int initialCode = devour::cli::outputExitCode(result);
    if ((!command.watch && !logFollow) || initialCode != 0) return initialCode;
    // Always resnapshot instead of applying event deltas. Each line is the same
    // canonical v1 response envelope; boot/sequence gaps cannot leave stale data.
    std::signal(SIGINT, detachSignal);
    std::signal(SIGTERM, detachSignal);
#ifndef _WIN32
    std::signal(SIGPIPE, SIG_IGN);
#else
    SetConsoleCtrlHandler(detachControl, TRUE);
#endif
    QElapsedTimer duration;
    duration.start();
    int exitCode = 0;
    QTimer timer;
    timer.setInterval(200);
    QObject::connect(&timer, &QTimer::timeout, &core, [&] {
        if (detached.load(std::memory_order_relaxed) || duration.elapsed() >= qint64(command.timeoutSeconds) * 1000) { core.quit(); return; }
        const auto snapshot = logFollow?dispatcher.logPage():dispatcher.watchSnapshot();
        if (!emitResult(snapshot)) { core.quit(); return; }
        exitCode = devour::cli::outputExitCode(snapshot);
        if (exitCode) core.quit();
    });
    timer.start();
    core.exec();
    return exitCode;
}
