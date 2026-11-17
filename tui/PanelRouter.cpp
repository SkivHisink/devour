#include "tui/PanelRouter.h"
#include "tui/TuiTheme.h"
namespace devour::tui
{
QVector<Panel> PanelRouter::panels()
{
    return {Panel::Overview, Panel::Keys,          Panel::Entries,    Panel::Exits, Panel::Protocols,
            Panel::Split,    Panel::LocalNetworks, Panel::Protection, Panel::Logs,  Panel::Settings};
}
void PanelRouter::next(int d)
{
    current_ = static_cast<Panel>((static_cast<int>(current_) + d + 10) % 10);
}
QString PanelRouter::title(Panel p)
{
    switch (p)
    {
    case Panel::Overview:
        return translated("Overview");
    case Panel::Keys:
        return translated("Keys & accounts");
    case Panel::Entries:
        return translated("Entries");
    case Panel::Exits:
        return translated("Exits");
    case Panel::Protocols:
        return translated("Protocols");
    case Panel::Split:
        return translated("Split tunneling");
    case Panel::LocalNetworks:
        return translated("LAN & rooms");
    case Panel::Protection:
        return translated("Protection");
    case Panel::Logs:
        return translated("Logs");
    case Panel::Settings:
        return translated("Settings & help");
    }
    return {};
}
} // namespace devour::tui
