#include "cli/PlainConsole.h"
#include "cli/CommandDispatcher.h"
#include "cli/JsonOutput.h"
#include "control/CommandCatalog.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QJsonArray>
#include <QJsonDocument>
#include <QThread>
#include <QTimer>
#include <optional>
#include <cstdio>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <cerrno>
#include <poll.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace devour::cli {
namespace {
bool output(const QString& text, FILE* destination = stdout)
{
    const auto bytes = text.toUtf8();
    return std::fwrite(bytes.constData(), 1, size_t(bytes.size()), destination) == size_t(bytes.size())
        && std::fflush(destination) == 0;
}
void clear(QString& text) { text.fill(QChar(0)); text.clear(); }

// Echo remains disabled for the entire session, including dispatch and review.
// A private dispatcher prompt saves/restores this already-private native mode.
class PrivateConsole final {
public:
    PrivateConsole()
    {
#ifdef _WIN32
        input_ = GetStdHandle(STD_INPUT_HANDLE);
        if (!GetConsoleMode(input_, &saved_)) return;
        DWORD mode = saved_ & ~DWORD(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT | ENABLE_VIRTUAL_TERMINAL_INPUT);
        active_ = SetConsoleMode(input_, mode) != FALSE;
#else
        if (tcgetattr(STDIN_FILENO, &saved_) != 0) return;
        auto mode = saved_;
        mode.c_lflag &= ~(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
        mode.c_iflag &= ~IXON;
        mode.c_cc[VMIN] = 0;
        mode.c_cc[VTIME] = 0;
        active_ = tcsetattr(STDIN_FILENO, TCSANOW, &mode) == 0;
#endif
    }
    ~PrivateConsole()
    {
        if (!active_) return;
#ifdef _WIN32
        FlushConsoleInputBuffer(input_);
        SetConsoleMode(input_, saved_);
#else
        tcsetattr(STDIN_FILENO, TCSAFLUSH, &saved_);
#endif
    }
    bool active() const { return active_; }
    // Collect one bounded burst. Commands are interpreted only after 80 ms of
    // quiet, so pasted command/newline/submit sequences are refused together.
    enum class Read { Ready, Refused, Detached, Error };
    Read line(QString* destination)
    {
        QString draft;
        QString burst;
#ifndef _WIN32
        QByteArray utf8;
#endif
        bool overflow = false;
        QElapsedTimer quiet;
        quiet.start();
        auto wipe = [&] {
            clear(draft); clear(burst);
#ifndef _WIN32
            utf8.fill('\0'); utf8.clear();
#endif
        };
        for (;;) {
            bool received = false;
#ifdef _WIN32
            DWORD available = 0;
            if (!GetNumberOfConsoleInputEvents(input_, &available)) { wipe(); return Read::Error; }
            if (available) {
                INPUT_RECORD records[128]{};
                DWORD count = 0;
                if (!ReadConsoleInputW(input_, records, qMin<DWORD>(available, 128), &count)) { wipe(); return Read::Error; }
                for (DWORD i = 0; i < count; ++i) {
                    const auto& record = records[i];
                    if (record.EventType != KEY_EVENT || !record.Event.KeyEvent.bKeyDown) continue;
                    const auto character = record.Event.KeyEvent.uChar.UnicodeChar;
                    if (!character) continue;
                    received = true;
                    for (WORD repeat = 0; repeat < qMin<WORD>(record.Event.KeyEvent.wRepeatCount, 128); ++repeat) {
                        if (burst.size() < 65536 && !overflow) burst += QChar(ushort(character));
                        else { clear(burst); overflow = true; }
                    }
                }
                SecureZeroMemory(records, sizeof(records));
            }
#else
            pollfd descriptor{STDIN_FILENO, POLLIN | POLLHUP, 0};
            const int ready = ::poll(&descriptor, 1, 0);
            if (ready < 0 && errno != EINTR) { wipe(); return Read::Error; }
            if (ready > 0) {
                char bytes[512]{};
                const auto count = ::read(STDIN_FILENO, bytes, sizeof(bytes));
                if (count == 0) { wipe(); return Read::Detached; }
                if (count < 0 && errno != EINTR && errno != EAGAIN) { wipe(); return Read::Error; }
                if (count > 0) {
                    received = true;
                    if (utf8.size() + count <= 65536 && !overflow) utf8.append(bytes, qsizetype(count));
                    else { utf8.fill('\0'); utf8.clear(); overflow = true; }
                }
                volatile char* erased = bytes;
                for (size_t i = 0; i < sizeof(bytes); ++i) erased[i] = 0;
            }
#endif
            if (received) quiet.restart();
#ifndef _WIN32
            const bool buffered = !utf8.isEmpty();
#else
            const bool buffered = !burst.isEmpty();
#endif
            if ((buffered || overflow) && quiet.elapsed() >= 80) {
#ifndef _WIN32
                burst = QString::fromUtf8(utf8);
                // Round-trip validation prevents malformed UTF-8 substitution.
                if (burst.toUtf8() != utf8) { wipe(); return Read::Refused; }
                utf8.fill('\0'); utf8.clear();
#endif
                burst.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
                burst.replace('\r', '\n');
                const auto newline = burst.indexOf('\n');
                if (overflow || (newline >= 0 && newline != burst.size() - 1)
                    || burst.contains(QStringLiteral("\x1b[200~")) || burst.contains(QStringLiteral("\x1b[201~"))) {
                    wipe(); return Read::Refused;
                }
                bool complete = false;
                for (const auto character : burst) {
                    if (character == QChar(3) || character == QChar(4) || character == QChar(26)) { wipe(); return Read::Detached; }
                    if (character == '\n') { complete = true; continue; }
                    if (character == QChar(8) || character == QChar(127)) {
                        if (!draft.isEmpty()) draft.chop(1);
                    } else if (character.unicode() < 0x20 || (character.unicode() >= 0x7f && character.unicode() <= 0x9f)) {
                        wipe(); return Read::Refused;
                    } else if (draft.size() < 4096) draft += character;
                    else { wipe(); return Read::Refused; }
                }
                clear(burst);
                if (complete) {
                    *destination = std::move(draft);
                    return Read::Ready;
                }
            }
            QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
            QThread::msleep(10);
        }
    }
private:
    bool active_{false};
#ifdef _WIN32
    HANDLE input_{INVALID_HANDLE_VALUE};
    DWORD saved_{};
#else
    termios saved_{};
#endif
};

int runPlain(const ParsedCommand& options, ControlClientOptions clientOptions)
{
    auto translated = [](const char* source) { return QString::fromUtf8(source); };
    PrivateConsole terminal;
    if (!terminal.active()) { output("policy_denied: secure console input unavailable\n", stderr); return 9; }
    CommandDispatcher dispatcher(clientOptions);
    std::optional<ParsedCommand> review;
    if (!output(QStringLiteral("Devour plain console.\n")
        + translated("Devour console (plain). /help for commands; /quit leaves the connection running.") + '\n'
        + translated("Command input is hidden to protect private pastes. Press Enter to submit; /quit detaches.") + '\n'
        + translated("Mutating commands require review. Type submit on a new line to apply, or cancel.") + '\n')) return 0;
    ControlClientOptions statusOptions = clientOptions;
    statusOptions.timeoutMilliseconds = qMin(750, options.timeoutSeconds * 1000);
    ControlClient statusClient(statusOptions);
    std::optional<control::ClientSnapshot> snapshot;
    QVector<control::RouteChoiceSnapshot> menu;
    QString menuCommand;
    quint64 menuRevision = 0;
    quint64 menuOwner = 0;
    QString menuBoot;
    QString reviewedBoot;
    quint64 reviewedOwner = 0;
    QByteArray previousState;
    bool dispatching = false;
    bool polling = false;
    bool outputOpen = true;
    bool awaitingInput = false;
    auto returnedPrompt = [&] { return awaitingInput ? QStringLiteral("devour> ") : QString{}; };
    auto clearMenu = [&] { menu.clear(); menuCommand.clear(); menuBoot.clear(); };
    auto refresh = [&] {
        if (dispatching || polling) return snapshot.has_value();
        polling = true;
        const auto response = statusClient.execute("status");
        polling = false;
        control::ClientSnapshot next;
        if (!response.value("ok").toBool()
            || !control::snapshotFromJson(response.value("snapshot").toObject(), &next)) {
            snapshot.reset();
            clearMenu();
            const auto error = response.value("error_code").toString("invalid_envelope");
            const auto state = QStringLiteral("error/") + error;
            if (previousState != state.toUtf8()) {
                previousState = state.toUtf8();
                outputOpen = output(QStringLiteral("\nState update: runtime_running=unknown connection_state=unknown error_code=")
                    + error + '\n' + returnedPrompt()) && outputOpen;
            }
            return false;
        }
        const auto object = control::snapshotToJson(next);
        // Traffic counters, snapshot age and sequence are deliberately absent:
        // idle polling reports meaningful state transitions rather than traffic.
        QJsonObject meaningful;
        for (const auto* field : {"runtime_boot_id", "revision", "owner_epoch", "runtime_running", "connection_state",
                 "desired_connected", "mode", "coverage", "protection", "route", "profile", "reserve", "pending_operations", "capabilities"})
            meaningful.insert(QLatin1String(field), object.value(QLatin1String(field)));
        const auto state = QJsonDocument(meaningful).toJson(QJsonDocument::Compact);
        if (review && (next.runtimeBootId != reviewedBoot || next.ownerEpoch != reviewedOwner)) {
            review.reset();
            reviewedBoot.clear();
            outputOpen = output(QStringLiteral("\nreview_conflict: runtime boot or owner changed; review cancelled.\n")) && outputOpen;
        }
        if (!menu.isEmpty() && (next.revision != menuRevision || next.runtimeBootId != menuBoot || next.ownerEpoch != menuOwner)) {
            clearMenu();
            outputOpen = output(QStringLiteral("\nSelection menu expired: snapshot changed.\n")) && outputOpen;
        }
        snapshot = next;
        if (previousState != state) {
            previousState = state;
            const auto protection = object.value("protection").toObject();
            const auto active = protection.value("active");
            auto knownId = [](const QString& id) { return id.isEmpty() ? QStringLiteral("unknown") : id; };
            const auto text = QStringLiteral("\nState update: runtime_running=%1 connection_state=%2 revision=%3\n")
                .arg(next.runtimeRunning ? "true" : "false", object.value("connection_state").toString(), QString::number(next.revision))
                + QStringLiteral("desired_connected=%1 mode=%2 coverage=%3 protection_mode=%4 protection_active=%5\n")
                    .arg(next.desiredConnected ? "true" : "false", object.value("mode").toString(), object.value("coverage").toString(),
                        protection.value("mode").toString(), active.isNull() ? QStringLiteral("unknown") : active.toBool() ? QStringLiteral("true") : QStringLiteral("false"))
                + QStringLiteral("entry_id=%1 exit_id=%2 protocol=%3 runtime_boot_id=%4\n")
                    .arg(knownId(next.route.entryId), knownId(next.route.exitId), knownId(next.route.protocol), knownId(next.runtimeBootId))
                + returnedPrompt();
            outputOpen = output(text) && outputOpen;
        }
        return true;
    };
    (void)refresh();
    QTimer stateUpdates;
    stateUpdates.setInterval(750);
    QObject::connect(&stateUpdates, &QTimer::timeout, &stateUpdates, [&] { (void)refresh(); });
    stateUpdates.start();
    auto emitResult = [&](const ParsedCommand& command) {
        dispatching = true;
        const auto envelope = command.watch
            ? control::errorEnvelope("cli-plain", control::ControlError::UnsupportedCapability)
            : dispatcher.dispatch(command);
        dispatching = false;
        if (command.json) return output(QString::fromUtf8(jsonLine(envelope)));
        const auto text = command.commandId == "help" && envelope.value("ok").toBool()
            ? commandHelp(command.parameters.value("command").toString(), true) : humanOutput(envelope);
        return output(text, outputExitCode(envelope) == 0 ? stdout : stderr);
    };
    for (;;) {
        if (!outputOpen) return 0;
        if (!output(QStringLiteral("devour> "), stderr)) return 0;
        QString line;
        awaitingInput = true;
        const auto read = terminal.line(&line);
        awaitingInput = false;
        if (read == PrivateConsole::Read::Detached) break;
        if (read == PrivateConsole::Read::Error) { output("operational_failure: console input unavailable\n", stderr); return 8; }
        if (read == PrivateConsole::Read::Refused) {
            review.reset();
            clearMenu();
            if (!output("\ninput_refused: multiline, control or overlong input; nothing executed\n", stderr)) return 0;
            continue;
        }
        if (!output(QStringLiteral("\n"), stderr)) { clear(line); return 0; }
        const auto action = line.trimmed();
        if (action == "/quit" || action == "quit") { clear(line); break; }
        // An explicit safety Stop remains reachable during a pending review and
        // while ordinary status/store reads fail. It uses the existing owner.
        const auto urgent = parseConsoleLine(line);
        if (urgent.accepted() && (urgent.commandId == "disconnect" || urgent.commandId == "operation.cancel")) {
            review.reset(); clearMenu(); clear(line);
            if (!emitResult(urgent)) return 0;
            continue;
        }
        if (review) {
            if (action == "cancel") { review.reset(); output(translated("Cancelled.") + '\n'); }
            else if (action == "submit") {
                auto approved = std::move(*review);
                const auto capturedBoot = reviewedBoot;
                const auto capturedOwner = reviewedOwner;
                review.reset();
                clear(line);
                // A timer snapshot is not a submit-time authority check. Refresh
                // explicitly and retain the exact preview revision/owner/boot;
                // an absent or successor owner cannot inherit an old approval.
                if (!refresh() || !snapshot || !approved.expectedRevision
                    || snapshot->runtimeBootId != capturedBoot || snapshot->ownerEpoch != capturedOwner
                    || snapshot->revision != *approved.expectedRevision) {
                    clearMenu();
                    if (!output("review_conflict: state or owner changed; review the command again\n", stderr)) return 0;
                    continue;
                }
                approved.confirmed = true;
                if (!emitResult(approved)) return 0;
            } else output("Review pending. Type submit or cancel on a separate line.\n", stderr);
            clear(line);
            continue;
        }
        if (action.isEmpty()) { clear(line); continue; }
        bool numeric = true;
        for (const auto character : action)
            if (character < QLatin1Char('0') || character > QLatin1Char('9')) { numeric = false; break; }
        ParsedCommand command;
        std::optional<quint64> selectionRevision;
        QString selectionBoot;
        quint64 selectionOwner = 0;
        if (numeric) {
            bool valid = false;
            const auto selected = action.toInt(&valid);
            if (!refresh() || menu.isEmpty() || !valid || selected < 1 || selected > menu.size()) {
                clear(line);
                output("invalid_request: choose a number from a current selection menu\n", stderr);
                continue;
            }
            const auto choice = menu[selected - 1];
            if (!choice.available) {
                clear(line);
                output(QStringLiteral("unsupported_capability: ") + control::capabilityReasonId(choice.reason) + '\n', stderr);
                continue;
            }
            const auto family = menuCommand == "entry.select" ? QStringLiteral("entry")
                : menuCommand == "exit.select" ? QStringLiteral("exit") : QStringLiteral("protocol");
            command = parseCommandLine({family, QStringLiteral("select"), choice.id});
            selectionRevision = menuRevision;
            selectionBoot = menuBoot;
            selectionOwner = menuOwner;
        } else command = parseConsoleLine(line);
        clear(line);
        if (!command.accepted()) { output("invalid_request: use /help; private values require a protected prompt\n", stderr); continue; }
        if (command.commandId == "plain") { output("Plain console is active.\n"); continue; }
        if (command.commandId == "home") command = parseCommandLine({"status"});
        if (!command.json && (command.commandId == "entries" || command.commandId == "exits" || command.commandId == "protocols")) {
            if (!refresh() || !snapshot) { output("operational_failure: selection snapshot unavailable\n", stderr); continue; }
            menu = command.commandId == "entries" ? snapshot->entries
                : command.commandId == "exits" ? snapshot->exits : snapshot->protocols;
            menuCommand = command.commandId == "entries" ? QStringLiteral("entry.select")
                : command.commandId == "exits" ? QStringLiteral("exit.select") : QStringLiteral("protocol.select");
            menuRevision = snapshot->revision;
            menuBoot = snapshot->runtimeBootId;
            menuOwner = snapshot->ownerEpoch;
            outputOpen = output(QStringLiteral("Selection menu: ") + menuCommand + QStringLiteral(" revision=")
                + QString::number(menuRevision) + '\n') && outputOpen;
            for (qsizetype i = 0; i < menu.size(); ++i) {
                // JSON quoting turns any embedded formatting/control bytes into
                // visible escapes; labels are never interpreted as terminal text.
                const auto escaped = QJsonDocument(QJsonArray{menu[i].label}).toJson(QJsonDocument::Compact);
                const auto label = QString::fromUtf8(escaped.mid(1, escaped.size() - 2));
                outputOpen = output(QStringLiteral("%1) %2 id=%3 available=%4 reason=%5\n")
                    .arg(QString::number(i + 1), label, menu[i].id, menu[i].available ? "true" : "false",
                        control::capabilityReasonId(menu[i].reason))) && outputOpen;
            }
            if (menu.isEmpty()) output("No choices available.\n");
            else output("Type a number to review a selection, or enter another command.\n");
            continue;
        }
        const auto* descriptor = control::findCommand(command.commandId);
        if (descriptor && descriptor->effect == control::CommandEffect::Mutation) {
            if (!refresh() || !snapshot) { output("operational_failure: review snapshot unavailable\n", stderr); continue; }
            if (selectionRevision && (snapshot->revision != *selectionRevision || snapshot->runtimeBootId != selectionBoot
                || snapshot->ownerEpoch != selectionOwner)) {
                clearMenu();
                output("revision_conflict: selection menu changed; open it again\n", stderr);
                continue;
            }
            // Store parsed, validated metadata only, never the raw input line.
            command.confirmed = false;
            command.expectedRevision = snapshot->revision;
            reviewedBoot = snapshot->runtimeBootId;
            reviewedOwner = snapshot->ownerEpoch;
            clearMenu();
            review = std::move(command);
            if (!output(translated("Review command: %1").arg(review->commandId) + '\n'
                + QStringLiteral("Reviewed revision: ") + QString::number(*review->expectedRevision) + '\n'
                + translated("Mutating commands require review. Type submit on a new line to apply, or cancel.") + '\n')) return 0;
        } else if (!emitResult(command)) return 0;
    }
    output('\n' + translated("Console detached. Connection and protection remain under runtime control.") + '\n');
    return 0;
}
} // namespace

bool interactiveTerminal()
{
#ifdef _WIN32
    DWORD mode;
    return GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mode)
        && GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mode);
#else
    return isatty(STDIN_FILENO) && isatty(STDOUT_FILENO);
#endif
}
int runConsole(const ParsedCommand& options, ControlClientOptions clientOptions)
{
    if (options.mode == FrontendMode::Tui) {
        output("unsupported_capability: fullscreen frontend belongs to A11/A12\n", stderr);
        return 7;
    }
    if (options.nonInteractive || !interactiveTerminal()) return 2;
    return runPlain(options, std::move(clientOptions));
}
QJsonObject runLegacyDiagnosticHold(ControlClient& client, const QJsonObject& parameters,
    int holdSeconds, const std::function<void(int)>& wait, const QString& operationId,
    std::optional<quint64> expectedRevision)
{
    if (holdSeconds < 0 || holdSeconds > 600)
        return control::errorEnvelope("cli-hold", control::ControlError::InvalidRequest);
    const auto accepted = client.execute("connect", parameters, {}, operationId, expectedRevision);
    if (accepted.value("ok") != QJsonValue(true)) return accepted;
    const auto connected = client.awaitDiagnosticStart(accepted);
    if (connected.value("ok") != QJsonValue(true)) return connected;
    const auto captured = client.captureForCleanup(connected);
    if (!captured) return control::errorEnvelope("cli-hold", control::ControlError::ReceiptMismatch,
        connected.value("operation_id").toString());
    try {
        if (wait) wait(holdSeconds);
        else {
            QElapsedTimer duration; duration.start();
            while (duration.elapsed() < qint64(holdSeconds) * 1000) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 5);
                QThread::msleep(10);
            }
        }
    } catch (...) {
        // A failed wait must still attempt only the original exact cleanup.
        // Stale/lost authority stays refused; no replacement ticket is acquired.
        (void)client.cancelCaptured(*captured);
        return control::errorEnvelope("cli-hold", control::ControlError::OutcomeUnknown, captured->operationId);
    }
    return client.cancelCaptured(*captured);
}
}
