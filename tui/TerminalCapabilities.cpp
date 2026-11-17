#include "tui/TerminalCapabilities.h"

#include <QByteArray>
#include <QCoreApplication>

#include <cstdio>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <io.h>
#else
#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>
#endif

namespace devour::tui {

TerminalSelection selectTerminal(const TerminalProbe& p, const TerminalOptions& o)
{
    TerminalSelection result;
    result.ascii = o.ascii;
    if (!p.inputTty || !p.outputTty) {
        result.reason = QCoreApplication::translate("Tui", "Interactive console requires terminal stdin and stdout.");
        return result;
    }
    result.mode = TerminalMode::Plain;
    if (o.forcePlain) {
        return result;
    }
    if (p.dumb || !p.vtAvailable) {
        result.reason = p.dumb ? QCoreApplication::translate("Tui", "TERM=dumb: using plain console.")
                              : QCoreApplication::translate("Tui", "VT unavailable: using plain console.");
        return result;
    }
    if (p.width < 60 || p.height < 18) {
        result.reason = QCoreApplication::translate("Tui", "Terminal below 60x18: using plain console.");
        return result;
    }
    result.mode = TerminalMode::Fullscreen;
    result.mouse = o.mouse != MousePreference::Off;
    if (o.color == ColorPreference::Never || (p.noColor && o.color != ColorPreference::Always)) {
        result.colorDepth = ColorDepth::None;
    } else {
        result.colorDepth = o.color == ColorPreference::Always ? ColorDepth::TrueColor : p.colorDepth;
    }
    return result;
}

struct ConsoleSession::State {
#ifdef _WIN32
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE output = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD inputMode = 0;
    DWORD outputMode = 0;
    UINT inputCodePage = 0;
    UINT outputCodePage = 0;
    CONSOLE_CURSOR_INFO cursor{};
    bool inputValid = false;
    bool outputValid = false;
    bool cursorValid = false;
#else
    termios inputMode{};
    bool inputValid = false;
#endif
    bool changed = false;
    bool privateInput = false;
};

ConsoleSession::ConsoleSession() : state_(std::make_unique<State>())
{
#ifdef _WIN32
    state_->inputValid = GetConsoleMode(state_->input, &state_->inputMode) != FALSE;
    state_->outputValid = GetConsoleMode(state_->output, &state_->outputMode) != FALSE;
    state_->inputCodePage = GetConsoleCP();
    state_->outputCodePage = GetConsoleOutputCP();
    state_->cursorValid = GetConsoleCursorInfo(state_->output, &state_->cursor) != FALSE;
#else
    state_->inputValid = tcgetattr(STDIN_FILENO, &state_->inputMode) == 0;
#endif
}

ConsoleSession::~ConsoleSession()
{
#ifdef _WIN32
    if (state_->inputValid && (state_->changed || state_->privateInput)) {
        SetConsoleMode(state_->input, state_->inputMode);
    }
    if (state_->outputValid && state_->changed) {
        SetConsoleMode(state_->output, state_->outputMode);
        if (state_->cursorValid) {
            SetConsoleCursorInfo(state_->output, &state_->cursor);
        }
    }
    if (state_->changed) {
        if (state_->inputCodePage != 0) SetConsoleCP(state_->inputCodePage);
        if (state_->outputCodePage != 0) SetConsoleOutputCP(state_->outputCodePage);
    }
#else
    if (state_->inputValid && state_->privateInput) tcsetattr(STDIN_FILENO, TCSANOW, &state_->inputMode);
#endif
}

TerminalProbe ConsoleSession::probe(const bool tryEnableVt)
{
    TerminalProbe p;
    p.noColor = !qgetenv("NO_COLOR").isEmpty();
    const QByteArray term = qgetenv("TERM").toLower();
    const QByteArray colorTerm = qgetenv("COLORTERM").toLower();
    p.dumb = term == "dumb";
    p.colorDepth = colorTerm == "truecolor" || colorTerm == "24bit" || !qgetenv("WT_SESSION").isEmpty()
        ? ColorDepth::TrueColor : term.contains("256color") ? ColorDepth::Indexed256 : ColorDepth::Basic16;
#ifdef _WIN32
    p.inputTty = state_->inputValid && _isatty(_fileno(stdin));
    p.outputTty = state_->outputValid && _isatty(_fileno(stdout));
    CONSOLE_SCREEN_BUFFER_INFO dimensions{};
    if (state_->outputValid && GetConsoleScreenBufferInfo(state_->output, &dimensions)) {
        p.width = dimensions.srWindow.Right - dimensions.srWindow.Left + 1;
        p.height = dimensions.srWindow.Bottom - dimensions.srWindow.Top + 1;
    }
    if (p.inputTty && p.outputTty && !p.dumb && tryEnableVt) {
        DWORD current = 0;
        GetConsoleMode(state_->output, &current);
        p.vtAvailable = SetConsoleMode(state_->output, current | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != FALSE;
        state_->changed = p.vtAvailable;
    } else {
        p.vtAvailable = (state_->outputMode & ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0;
    }
    // UTF-8 is also needed by the plain console's redirected-safe writer.
    if (p.inputTty && p.outputTty) {
        SetConsoleCP(CP_UTF8);
        SetConsoleOutputCP(CP_UTF8);
        state_->changed = true;
    }
#else
    p.inputTty = isatty(STDIN_FILENO);
    p.outputTty = isatty(STDOUT_FILENO);
    p.vtAvailable = p.inputTty && p.outputTty && !p.dumb;
    winsize dimensions{};
    if (ioctl(STDOUT_FILENO, TIOCGWINSZ, &dimensions) == 0) {
        p.width = dimensions.ws_col;
        p.height = dimensions.ws_row;
    }
#endif
    return p;
}

bool ConsoleSession::setPrivateInput(const bool enabled)
{
#ifdef _WIN32
    if (!state_->inputValid) return false;
    DWORD mode = 0;
    if (!GetConsoleMode(state_->input, &mode)) return false;
    if (enabled) mode &= ~ENABLE_ECHO_INPUT;
    else if (state_->inputMode & ENABLE_ECHO_INPUT) mode |= ENABLE_ECHO_INPUT;
    if (!SetConsoleMode(state_->input, mode)) return false;
#else
    if (!state_->inputValid) return false;
    termios mode{};
    if (tcgetattr(STDIN_FILENO, &mode) != 0) return false;
    if (enabled) mode.c_lflag &= ~ECHO;
    else if (state_->inputMode.c_lflag & ECHO) mode.c_lflag |= ECHO;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &mode) != 0) return false;
#endif
    state_->privateInput = enabled;
    return true;
}

} // namespace devour::tui
