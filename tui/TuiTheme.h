#pragma once
#include "control/ClientSnapshot.h"
#include <QString>
#include <ftxui/screen/color.hpp>
#include <vector>
namespace ftxui
{
class Screen;
}
namespace devour::tui
{
struct ThemeToken
{
    const char *name;
    const char *hex;
    int palette;
    ftxui::Color::Palette16 fallback;
};
const std::vector<ThemeToken> &themeTokens();
void setTheme(bool light);
ftxui::Color themeColor(const char *token);
ftxui::Color stateColor(control::ConnectionState state);
QString terminalText(QString value, int maximum = 256);
QString translated(const char *source);
QString screenText(const ftxui::Screen &screen);
QString fitTerminalText(QString value, int columns);
} // namespace devour::tui
