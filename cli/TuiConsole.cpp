#include "cli/TuiConsole.h"
#include "cli/PlainConsole.h"
#include "tui/TerminalCapabilities.h"
#include "tui/TuiApplication.h"
#include "tui/TuiEventLoop.h"
#include <QCoreApplication>
#include <cstdio>
#if defined(__linux__) && !defined(__ANDROID__)
#include <QScopeGuard>
#include <ftxui/screen/terminal.hpp>
#endif

namespace devour::cli {
int runProductConsole(const ParsedCommand& options, ControlClientOptions clientOptions)
{
    // This guard precedes console state changes, input, transport discovery and
    // application construction. Redirected bare input is never consumed.
    if (options.nonInteractive || !interactiveTerminal()) return 2;
    if (options.mode == FrontendMode::Plain || options.commandId == "plain")
        return runConsole(options, std::move(clientOptions));

    tui::TerminalOptions terminalOptions;
    terminalOptions.forceTui = options.mode == FrontendMode::Tui;
    terminalOptions.ascii = options.ascii;
    terminalOptions.color = options.color == "always" ? tui::ColorPreference::Always
        : options.color == "never" ? tui::ColorPreference::Never : tui::ColorPreference::Auto;
    terminalOptions.mouse = options.mouse == "on" ? tui::MousePreference::On
        : options.mouse == "off" ? tui::MousePreference::Off : tui::MousePreference::Auto;
    bool plainRequested = false;
    int code = 0;
    {
        tui::ConsoleSession session;
        const auto selected = tui::selectTerminal(session.probe(), terminalOptions);
        if (selected.mode == tui::TerminalMode::NonInteractive) return 2;
        if (selected.mode == tui::TerminalMode::Plain) {
            plainRequested = true;
        } else {
#if defined(__linux__) && !defined(__ANDROID__)
            // FTXUI independently honors NO_COLOR when constructing colors.
            // Apply the already selected explicit override before the first frame.
            const bool forceColor = options.color == "always";
            const auto previousColorSupport = forceColor
                ? ftxui::Terminal::ColorSupport() : ftxui::Terminal::Palette1;
            if (forceColor)
                ftxui::Terminal::SetColorSupport(ftxui::Terminal::TrueColor);
            const auto restoreColorSupport = qScopeGuard([forceColor, previousColorSupport] {
                if (forceColor)
                    ftxui::Terminal::SetColorSupport(previousColorSupport);
            });
#endif
            tui::TuiApplication application(options.language, selected.ascii,
                selected.colorDepth != tui::ColorDepth::None, clientOptions);
            code = tui::runTuiEventLoop(*QCoreApplication::instance(), application, selected.mouse);
            plainRequested = application.plainRequested();
        }
    }
    // Finish detaching the fullscreen bridge and restore its owned terminal
    // state before entering the line frontend in this same executable.
    if (plainRequested) {
        auto plain = options;
        plain.mode = FrontendMode::Plain;
        return runConsole(plain, std::move(clientOptions));
    }
    return code;
}
}
