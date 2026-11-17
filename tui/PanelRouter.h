#pragma once
#include <QString>
#include <QVector>
namespace devour::tui
{
enum class Panel
{
    Overview,
    Keys,
    Entries,
    Exits,
    Protocols,
    Split,
    LocalNetworks,
    Protection,
    Logs,
    Settings
};
class PanelRouter
{
  public:
    Panel current() const
    {
        return current_;
    }
    void select(Panel panel)
    {
        current_ = panel;
    }
    void next(int delta);
    static QString title(Panel panel);
    static QVector<Panel> panels();

  private:
    Panel current_{Panel::Overview};
};
} // namespace devour::tui
