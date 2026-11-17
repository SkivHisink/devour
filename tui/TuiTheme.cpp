#include "tui/TuiTheme.h"
#include <QCoreApplication>
#include <algorithm>
#include <QHash>
#include <array>
#include <ftxui/screen/screen.hpp>
#include <ftxui/screen/string.hpp>
#include <ftxui/screen/terminal.hpp>
namespace devour::tui
{
namespace { bool lightTheme = false; }
void setTheme(bool light) { lightTheme = light; }
const std::vector<ThemeToken> &themeTokens()
{
    using C = ftxui::Color;
    static const std::vector<ThemeToken> values{
        {"background", "#080D16", 232, C::Black},        {"surface", "#111A28", 234, C::Black},
        {"surfaceElevated", "#19263A", 235, C::Black},   {"surfaceInteractive", "#22324A", 236, C::GrayDark},
        {"primary", "#55F6B3", 85, C::GreenLight},       {"primaryStrong", "#20D994", 41, C::Green},
        {"primaryPressed", "#18BA7D", 35, C::Green},     {"primaryMuted", "#163D34", 23, C::Green},
        {"accent", "#7794FF", 105, C::BlueLight},        {"warning", "#F9C86B", 222, C::YellowLight},
        {"danger", "#FF7A8A", 210, C::RedLight},         {"textPrimary", "#F3F7FC", 255, C::White},
        {"textSecondary", "#9AABC2", 248, C::GrayLight}, {"outline", "#2A3A52", 237, C::GrayDark},
        {"outlineStrong", "#3B526F", 240, C::GrayLight}};
    static const std::vector<ThemeToken> lightValues{
        {"background", "#F3F7FC", 255, C::White}, {"surface", "#E7EDF5", 254, C::GrayLight},
        {"surfaceElevated", "#FFFFFF", 231, C::White}, {"surfaceInteractive", "#DCE5F1", 253, C::GrayLight},
        {"primary", "#006B49", 29, C::Green}, {"accent", "#294EBD", 26, C::Blue},
        {"warning", "#8F5600", 130, C::Yellow}, {"danger", "#B42543", 125, C::Red},
        {"textPrimary", "#111A28", 234, C::Black}, {"textSecondary", "#3B526F", 240, C::GrayDark},
        {"outline", "#9AABC2", 248, C::GrayDark}, {"outlineStrong", "#3B526F", 240, C::GrayDark}};
    return lightTheme ? lightValues : values;
}
ftxui::Color themeColor(const char *token)
{
    // FTXUI color construction consults native quirks. Build both immutable
    // palettes during the initial Qt frame, before its presentation thread
    // starts. Subsequent Qt frames only copy these color values.
    static const auto palettes = [] {
        std::array<QHash<QString,ftxui::Color>,2> values;
        const bool saved=lightTheme;
        for (int palette=0;palette<2;++palette) {
            lightTheme=palette==1;
            for (const auto& token : themeTokens()) {
                const auto rgb=QString::fromLatin1(token.hex).mid(1).toUInt(nullptr,16);
                values[palette].insert(QString::fromLatin1(token.name),ftxui::Color::RGB((rgb>>16)&255,(rgb>>8)&255,rgb&255));
            }
        }
        lightTheme=saved;return values;
    }();
    return palettes[lightTheme ? 1 : 0].value(QString::fromLatin1(token),ftxui::Color::Default);
}
ftxui::Color stateColor(control::ConnectionState s)
{
    using S = control::ConnectionState;
    if (s == S::Online)
        return themeColor("primary");
    if (s == S::Connecting || s == S::Selecting || s == S::Switching)
        return themeColor("accent");
    if (s == S::Degraded || s == S::Cooldown)
        return themeColor("warning");
    if (s == S::OfflineProtected)
        return themeColor("danger");
    return themeColor("textSecondary");
}
// Strip complete terminal escape strings, bidi controls and line overwrites.
QString terminalText(QString value, int maximum)
{
    QString out;
    int state = 0;
    for (QChar ch : value)
    {
        const auto u = ch.unicode();
        if (state == 1)
        {
            if (ch == '[')
                state = 2;
            else if (ch == ']' || ch == 'P' || ch == '^' || ch == '_')
                state = 3;
            else
                state = 0;
            continue;
        }
        if (state == 2)
        {
            if (u >= 0x40 && u <= 0x7e)
                state = 0;
            continue;
        }
        if (state == 3)
        {
            if (u == 7 || u == 0x9c)
                state = 0;
            else if (u == 27)
                state = 4;
            continue;
        }
        if (state == 4)
        {
            state = ch == '\\' ? 0 : 3;
            continue;
        }
        if (u == 27)
        {
            state = 1;
            continue;
        }
        if (u == 0x9b)
        {
            state = 2;
            continue;
        }
        if (u == 0x90 || u == 0x98 || u == 0x9d || u == 0x9e || u == 0x9f)
        {
            state = 3;
            continue;
        }
        if (u < 32 || (u >= 127 && u <= 159) || (u >= 0x202a && u <= 0x202e) || (u >= 0x2066 && u <= 0x2069))
            continue;
        out += ch;
        if (out.size() >= maximum)
            break;
    }
    return out;
}
QString translated(const char *source)
{
    return QCoreApplication::translate("Tui", source);
}
QString fitTerminalText(QString value, int columns)
{
    const auto safe = terminalText(std::move(value), 1024).toUtf8().toStdString();
    if (ftxui::string_width(safe) <= columns)
        return QString::fromUtf8(safe);
    if (columns <= 3)
        return QString(std::max(0, columns), '.');
    std::string result;
    int width = 0;
    for (const auto &glyph : ftxui::Utf8ToGlyphs(safe))
    {
        const auto cells = ftxui::string_width(glyph);
        if (width + cells > columns - 3)
            break;
        result += glyph;
        width += cells;
    }
    return QString::fromUtf8(result) + "...";
}
QString screenText(const ftxui::Screen &screen)
{
    QString result;
    for (int y = 0; y < screen.dimy(); ++y)
    {
        bool continuation = false;
        for (int x = 0; x < screen.dimx(); ++x)
        {
            if (continuation)
            {
                continuation = false;
                continue;
            }
            const auto &glyph = screen.CellAt(x, y).character;
            result += glyph.empty() ? QStringLiteral(" ") : QString::fromUtf8(glyph);
            continuation = !glyph.empty() && ftxui::string_width(glyph) == 2;
        }
        result += '\n';
    }
    return result;
}
} // namespace devour::tui
