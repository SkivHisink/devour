#pragma once

#include <QString>

#include <memory>

namespace devour::tui {

enum class TerminalMode { NonInteractive, Plain, Fullscreen };
enum class ColorPreference { Auto, Always, Never };
enum class MousePreference { Auto, On, Off };
enum class ColorDepth { None, Basic16, Indexed256, TrueColor };

struct TerminalOptions {
    bool forceTui = false;
    bool forcePlain = false;
    bool ascii = false;
    ColorPreference color = ColorPreference::Auto;
    MousePreference mouse = MousePreference::Auto;
};

// Kept separate from Win32 probing so fallback decisions have deterministic tests.
struct TerminalProbe {
    bool inputTty = false;
    bool outputTty = false;
    bool vtAvailable = false;
    bool noColor = false;
    bool dumb = false;
    int width = 80;
    int height = 24;
    ColorDepth colorDepth = ColorDepth::Basic16;
};

struct TerminalSelection {
    TerminalMode mode = TerminalMode::NonInteractive;
    ColorDepth colorDepth = ColorDepth::None;
    bool mouse = false;
    bool ascii = false;
    QString reason;
};

TerminalSelection selectTerminal(const TerminalProbe& probe, const TerminalOptions& options);

// Captures only this process's console state. FTXUI restores its own escape
// modes first; this outer guard then restores original Win32 modes/code pages.
class ConsoleSession final {
public:
    ConsoleSession();
    ~ConsoleSession();
    ConsoleSession(const ConsoleSession&) = delete;
    ConsoleSession& operator=(const ConsoleSession&) = delete;

    TerminalProbe probe(bool tryEnableVt = true);
    bool setPrivateInput(bool enabled);

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace devour::tui
