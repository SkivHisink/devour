#pragma once
#include "src/presentation/TranslationService.h"
#include "tui/CommandPrompt.h"
#include "tui/PanelRouter.h"
#include "tui/RuntimeBridge.h"
#include <ftxui/component/component.hpp>
#include <ftxui/component/event.hpp>
#include <ftxui/dom/elements.hpp>
#include <functional>
namespace devour::tui
{
class TuiApplication
{
  public:
    TuiApplication(QString language, bool ascii, bool color, cli::ControlClientOptions options = {});
    ~TuiApplication();
    ftxui::Component component();
    ftxui::Element render(int width, int height);
    void submit(QString command);
    bool detached() const
    {
        return detached_;
    }
    bool plainRequested() const
    {
        return plain_;
    }
    QString plainSnapshot() const;
    void setRenderRequested(std::function<void()> callback)
    {
        redraw_ = std::move(callback);
    }
    bool privateInputActive() const
    {
        return private_;
    }
    void appendPrivate(QString text);
    void cancelPrivate();
    void submitPrivate();
    void rejectInputBurst();
    bool handleEvent(ftxui::Event event);
    const RuntimeBridge &bridge() const
    {
        return bridge_;
    }
    const CommandPrompt &prompt() const
    {
        return prompt_;
    }
    QString promptText() const
    {
        return input_;
    }
    QString commandPreview(const QString &command) const;

  private:
    void changed();
    void result(const DispatchResult &r);
    void navigate(Panel panel);
    void complete(int delta);
    void chooseRow();
    QStringList lines() const;
    control::ClientSnapshot view() const;
    RuntimeBridge bridge_;
    presentation::TranslationService translations_;
    CommandPrompt prompt_;
    PanelRouter router_;
    ftxui::Component component_;
    QString input_, search_, notice_, privateCommand_, helpTopic_, lastRuntimePresentation_;
    QByteArray privateBytes_;
    QChar privateHighSurrogate_;
    bool privateOverflow_{false};
    QStringList logs_;
    QVector<ftxui::Box> navBoxes_;
    QVector<ftxui::Box> rowBoxes_;
    ftxui::Box promptBox_, applyBox_, discardBox_;
    bool ascii_, color_, colorAllowed_, detached_{false}, plain_{false}, private_{false}, confirm_{false}, draftConfirm_{false};
    bool completionOpen_{false}, paused_{false}, searching_{false}, review_{false};
    int completionIndex_{-1}, row_{0}, scroll_{0}, historyIndex_{0}, focus_{2};
    int width_{80}, height_{24};
    int cursor_{0};
    std::function<void()> redraw_;
    QJsonObject privateParameters_;
    QStringList pasteCommands_;
    bool privateReview_{false};
    int pasteIndex_{0};
    QString appliedLanguage_;
    void reviewPaste(QString text, bool includePrompt = false);
};
} // namespace devour::tui
