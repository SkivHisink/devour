#include "tui/TuiApplication.h"
#include "tui/CompletionModel.h"
#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
#include <QCoreApplication>
#include <QTextBoundaryFinder>
#include <QVariant>
#include <QJsonArray>
#include <QJsonDocument>
#include <algorithm>
#include <ftxui/dom/node.hpp>
#include <ftxui/screen/terminal.hpp>
namespace devour::tui
{
using namespace ftxui;
using namespace control;
namespace
{
std::string u8(const QString &s)
{
    return s.toUtf8().toStdString();
}
Element txt(const QString &s)
{
    return text(u8(terminalText(s, 1024)));
}
void eraseLast(QString &s)
{
    if (s.isEmpty())
        return;
    const bool low = s.back().isLowSurrogate();
    s.chop(low && s.size() > 1 ? 2 : 1);
}
// Echo only known grammar/metadata prefixes. Unrecognized argument text is
// masked from its first character, before a full secret pattern can form.
QString safePrompt(const QString &input, const ClientSnapshot &snapshot)
{
    if (input.isEmpty())
        return {};
    if (!input.startsWith('/'))
        return QString(input.size(), '*');
    const auto words = input.mid(1).split(' ', Qt::KeepEmptyParts);
    QStringList allowed;
    for (const auto &d : commandCatalog())
    {
        allowed.append(d.slashPath.split(' '));
        for (const auto &p : d.parameters)
        {
            allowed.append(p.choices);
            QString f = p.name;
            f.replace("entry_id", "entry").replace("exit_id", "exit").replace('_', '-');
            allowed.append("--" + f);
        }
    }
    for (const auto &list : {snapshot.entries, snapshot.exits, snapshot.protocols})
        for (const auto &v : list)
            allowed.append(v.id);
    for (const auto &list : {snapshot.accounts, snapshot.keys})
        for (const auto &v : list)
            allowed.append(v.id);
    QStringList out;
    for (const auto &word : words)
    {
        bool safe = word.isEmpty();
        for (const auto &v : allowed)
            if (v.startsWith(word) && word.size() <= v.size())
            {
                safe = true;
                break;
            }
        bool digits = !word.isEmpty() && word.size() <= 9;
        for (const auto c : word)
            digits = digits && c.isDigit();
        safe = safe || digits;
        out.append(safe ? word : QString(word.size(), '*'));
    }
    return '/' + out.join(' ');
}
QString safeSearch(const QString &search, const ClientSnapshot &s)
{
    if (search.isEmpty())
        return {};
    for (const auto &list : {s.entries, s.exits, s.protocols})
        for (const auto &v : list)
            if (v.label.contains(search, Qt::CaseInsensitive) || v.id.contains(search, Qt::CaseInsensitive))
                return search;
    for (const auto &list : {s.accounts, s.keys})
        for (const auto &v : list)
            if (v.label.contains(search, Qt::CaseInsensitive) || v.id.contains(search, Qt::CaseInsensitive))
                return search;
    return QString(search.size(), '*');
}
class AsciiBorders final : public Node
{
  public:
    explicit AsciiBorders(Element child) : Node({std::move(child)})
    {
    }
    void ComputeRequirement() override
    {
        children_[0]->ComputeRequirement();
        requirement_ = children_[0]->requirement();
    }
    void SetBox(Box box) override
    {
        Node::SetBox(box);
        children_[0]->SetBox(box);
    }
    void Render(Screen &screen) override
    {
        children_[0]->Render(screen);
        for (int y = std::max(0, box_.y_min); y <= std::min(screen.dimy() - 1, box_.y_max); ++y)
            for (int x = std::max(0, box_.x_min); x <= std::min(screen.dimx() - 1, box_.x_max); ++x)
            {
                auto &c = screen.CellAt(x, y);
                const auto ch = QString::fromUtf8(c.character);
                if (ch.size() != 1)
                    continue;
                const auto u = ch.front().unicode();
                if (u >= 0x2500 && u <= 0x257f)
                {
                    if (u == 0x2500 || u == 0x2501 || u == 0x254c)
                        c.character = "-";
                    else if (u == 0x2502 || u == 0x2503 || u == 0x254e)
                        c.character = "|";
                    else
                        c.character = "+";
                    c.automerge = false;
                }
            }
    }
};
class AppComponent final : public ComponentBase
{
  public:
    explicit AppComponent(TuiApplication *app) : app_(app)
    {
    }
    Element OnRender() override
    {
        auto d = Terminal::Size();
        return app_->render(d.dimx, d.dimy);
    }
    bool OnEvent(Event e) override
    {
        return app_->handleEvent(std::move(e));
    }
    bool Focusable() const override
    {
        return true;
    }

  private:
    TuiApplication *app_;
};
} // namespace
TuiApplication::TuiApplication(QString language, bool ascii, bool color, cli::ControlClientOptions options)
    : bridge_(std::move(options)), ascii_(ascii), color_(color), colorAllowed_(color)
{
    (void)translations_.apply(language);
    appliedLanguage_ = language;
    bridge_.setChangedCallback([this] {
        const auto& snapshot = bridge_.snapshot();
        if (snapshot.languageAvailable && snapshot.language != appliedLanguage_) {
            if (translations_.apply(snapshot.language)) appliedLanguage_ = snapshot.language;
        }
        if (confirm_ && bridge_.pendingCommand().isEmpty()) confirm_ = false;
        changed();
    });
    notice_ = translated("Type /help for commands.");
    component_ = std::make_shared<AppComponent>(this);
    bridge_.attach();
}
TuiApplication::~TuiApplication()
{
    cancelPrivate();
    bridge_.setChangedCallback({});
    bridge_.detach();
}
Component TuiApplication::component()
{
    return component_;
}
void TuiApplication::changed()
{
    confirm_ = !bridge_.pendingCommand().isEmpty();
    if (redraw_)
        redraw_();
}
ClientSnapshot TuiApplication::view() const
{
    auto snapshot = bridge_.snapshot();
    snapshot.lastUpdateAgeMilliseconds = bridge_.snapshotAgeMilliseconds();
    return snapshot;
}
void TuiApplication::navigate(Panel panel)
{
    router_.select(panel); row_ = scroll_ = 0; search_.clear(); searching_ = false;
    QStringList reads;
    if (panel == Panel::Keys) reads = {"account.list", "keys.list"};
    if (panel == Panel::Entries) reads = {"entries"};
    if (panel == Panel::Exits) reads = {"exits"};
    if (panel == Panel::Protocols) reads = {"protocols"};
    if (panel == Panel::Split) reads = {"split.status"};
    if (panel == Panel::Protection) reads = {"protection.status"};
    if (panel == Panel::LocalNetworks) reads = {"local-networks.list", "lan.status"};
    if (panel == Panel::Logs) reads = {"logs", "diagnostics"};
    for (const auto& command : reads)
        bridge_.dispatch(command, command == "logs" ? QJsonObject{{"follow",true}} : QJsonObject{}, [this](const auto& response) { result(response); });
    changed();
}
QStringList TuiApplication::lines() const
{
    const auto s = view();
    switch (router_.current())
    {
    case Panel::Overview:
        return overviewLines(s);
    case Panel::Keys:
        return keysLines(s);
    case Panel::Entries:
    case Panel::Exits:
    case Panel::Protocols:
        return routeLines(s, router_.current(), search_, row_);
    case Panel::Split:
        return splitLines(s, bridge_.workflowPayload("split.status"));
    case Panel::LocalNetworks:
        return localNetworksLines(s, bridge_.workflowPayload("local-networks.list"), bridge_.workflowPayload("lan.status"));
    case Panel::Logs: {
        QStringList filtered;
        const auto payload = bridge_.workflowPayload("logs");
        if (payload.value("gap").toBool()) filtered << "[!] retention_gap";
        for (const auto& entry : payload.value("events").toArray())
            filtered << terminalText(QString::fromUtf8(QJsonDocument(entry.toObject()).toJson(QJsonDocument::Compact)),2048);
        for (const auto &v : logs_)
            if (v.contains(search_, Qt::CaseInsensitive))
                filtered << v;
        return logsLines(filtered, paused_, bridge_.workflowPayload("diagnostics"));
    }
    case Panel::Settings: {
        auto r = settingsLines(s);
        if (!helpTopic_.isEmpty())
        {
            const CommandDescriptor *command = findCommand(helpTopic_);
            if (!command)
                for (const auto &d : commandCatalog())
                    if (d.slashPath == helpTopic_)
                        command = &d;
            if (command)
            {
                r = {translated("Help") + " / " + command->id, "/" + command->slashPath,
                     translated("These actions use the frozen command catalog.")};
                for (const auto &p : command->parameters)
                    r << "  " + p.name + (p.required ? " *" : "") + "  " + p.choices.join(" | ");
                r << translated(command->confirmationRequired ? "Changes need review."
                                                              : "Tab completes; Enter submits.");
            }
        }
        else
        {
            r << "";
            for (const auto &d : commandCatalog())
                if (!d.slashPath.isEmpty())
                    r << "/" + d.slashPath;
        }
        return r;
    }
    case Panel::Protection: {
        const auto details = bridge_.workflowPayload("protection.status").value("protection").toObject();
        QStringList rows{translated("Protection"),
                "",
                coverageLabel(s),
                translated(s.protectionMode == ProtectionMode::Strict   ? "Strict"
                           : s.protectionMode == ProtectionMode::Normal ? "Normal"
                           : s.protectionMode == ProtectionMode::NoBlocking ? "No blocking" : "unknown"),
                s.protectionActive ? translated(*s.protectionActive ? "active" : "No blocking") : translated("unknown"),
                "",
                translated(s.mode == ExecutionMode::Proxy ? "No system kill switch in proxy mode."
                                                          : "Guard is retained when leaving the console."),
                "/protection mode strict",
                "/protection pause SECONDS",
                "/protection release",
                translated("Protection release removes the owned guard.")};
        if (!details.isEmpty()) {
            rows.insert(2, translated("Mode") + ": " + terminalText(details.value("mode").toString("unknown")) +
                        " / " + terminalText(details.value("phase").toString("unknown")));
            if (details.contains("reason")) rows.insert(3, "[!] " + terminalText(details.value("reason").toString()));
            if (details.contains("operation_status")) rows.insert(3, terminalText(details.value("operation_status").toString()) +
                " / " + terminalText(details.value("operation_id").toString()) + " / " + terminalText(details.value("operation_reason").toString()));
        }
        return rows;
    }
    }
    return {};
}
Element TuiApplication::render(int width, int height)
{
    width_ = std::max(1, width);
    height_ = std::max(1, height);
    auto s = view();
    auto decorated = [this](Element e, const char *token) { return color_ ? e | color(themeColor(token)) : e; };
    auto box = [this](Element e) -> Element {
        auto bordered = color_ ? borderStyled(ascii_ ? LIGHT : ROUNDED, themeColor("outline"))(std::move(e))
                               : (ascii_ ? borderLight(std::move(e)) : borderRounded(std::move(e)));
        return ascii_ ? std::make_shared<AsciiBorders>(std::move(bordered)) : bordered;
    };
    QString account;
    for (const auto &a : s.accounts)
        if (a.selected)
            account = terminalText(a.label) + " [" + terminalText(a.id).left(8) + "...]";
    const auto age = s.lastUpdateAgeMilliseconds.value_or(0);
    QString health = age >= 10000 || !s.runtimeRunning ? translated("RUNTIME UNREACHABLE")
                     : age > 5000                      ? translated("STALE")
                                                       : translated("Runtime") + " OK";
    auto header =
        vbox({hbox({decorated(txt("Devour"), "primary") | bold, txt("  " + account) | flex,
                    decorated(txt(bridge_.attached() ? translated("Runtime") : translated("RUNTIME UNREACHABLE")), bridge_.attached() ? "primary" : "warning")}),
              hbox({color_ ? txt(stateLabel(s.connectionState)) | color(stateColor(s.connectionState)) | bold
                           : txt(stateLabel(s.connectionState)) | bold,
                    txt("  " + terminalText(s.route.entryId) + " -> " + terminalText(s.route.exitId) + "  " +
                        terminalText(s.route.protocol)) |
                        flex,
                    txt("rev " + QString::number(s.revision))}),
              hbox({decorated(txt(coverageLabel(s)), s.mode == ExecutionMode::Proxy ? "warning" : "primary") | bold,
                    txt("  " + translated("Protection") + ": " +
                        translated(s.protectionMode == ProtectionMode::Strict   ? "Strict"
                                   : s.protectionMode == ProtectionMode::Normal ? "Normal"
                                   : s.protectionMode == ProtectionMode::NoBlocking ? "No blocking" : "unknown") +
                        " / " +
                        (s.protectionActive ? translated(*s.protectionActive ? "active" : "No blocking")
                                            : translated("unknown"))) |
                        flex,
                    txt(health)}),
              hbox({txt(translated("Traffic") + "  " + measurement(s.receivedBytesPerSecond, true) + " / " +
                        measurement(s.sentBytesPerSecond, true)) |
                        flex,
                    txt(translated("Duration") + " " +
                        (s.connectedSeconds ? QString::number(*s.connectedSeconds) + "s" : "--"))}),
              hbox({txt(translated("Profile") + ": " +
                        translated(s.profile.health == ProfileHealth::Valid ? "valid" : "unknown") + "  " +
                        translated("Reserve") + ": " +
                        translated(s.reserve.state == ReserveState::Ready ? "ready" : "unknown")) |
                        flex,
                    txt(translated("Desired") + ": " + translated(s.desiredConnected ? "ONLINE" : "DISCONNECTED"))})});
    if (height < 24) {
        header = vbox({hbox({decorated(txt("Devour"), "primary") | bold, txt("  " + stateLabel(s.connectionState)) | flex,
                           txt("rev " + QString::number(s.revision))}),
            txt(coverageLabel(s) + " / " + translated("Protection") + ": " +
                (s.protectionActive ? translated(*s.protectionActive ? "active" : "No blocking") : translated("unknown"))),
            txt(terminalText(s.route.entryId) + " -> " + terminalText(s.route.exitId) + " / " + terminalText(s.route.protocol))});
    }
    Elements nav;
    navBoxes_.resize(10);
    const auto ps = PanelRouter::panels();
    for (int i = 0; i < 10; ++i)
    {
        auto e =
            txt(QString(router_.current() == ps[i] ? "> " : "  ") + fitTerminalText(PanelRouter::title(ps[i]), 19));
        if (router_.current() == ps[i])
            e = decorated(e, "primary") | bold;
        if (width >= 110)
            e = e | reflect(navBoxes_[i]);
        nav.push_back(e);
    }
    Elements content;
    auto ls = lines();
    rowBoxes_.resize(ls.size());
    const int maxRows = std::max(1, height - (height < 24 ? 13 : 15));
    int start = std::clamp(scroll_, 0, std::max(0, int(ls.size()) - maxRows));
    for (int i = start; i < ls.size() && int(content.size()) < maxRows; ++i)
        content.push_back(txt(ls[i]) | reflect(rowBoxes_[i]));
    content.push_back(filler());
    auto center = vbox(std::move(content)) | flex | size(HEIGHT, LESS_THAN, maxRows);
    if (width >= 110)
    {
        auto rail = vbox(std::move(nav));
        if (color_)
        {
            rail = rail | bgcolor(themeColor("surface"));
            center = center | bgcolor(themeColor("surfaceElevated"));
        }
        center = hbox({box(rail) | size(WIDTH, EQUAL, 23), box(center) | flex});
    }
    else
    {
        QString tabs;
        const auto current = static_cast<int>(router_.current());
        for (int i = std::max(0, current - 1); i < std::min(10, current + 2); ++i)
            tabs += QString(i == current ? "> " : "  ") + fitTerminalText(PanelRouter::title(ps[i]), 21) + "   ";
        center = vbox({txt(tabs), separator(), center});
    }
    Elements lower;
    if (bridge_.draft().present)
    {
        const auto &d = bridge_.draft();
        lower.push_back(decorated(
            txt(translated("Draft") + ": " + d.route.entryId + " -> " + d.route.exitId + " / " + d.route.protocol),
            "accent"));
        lower.push_back(
            hbox({txt("[ " + translated("Apply") + " ]") | reflect(applyBox_),
                  txt("  [ " + translated("Discard") + " ]") | reflect(discardBox_), txt("   Alt+A / Esc")}));
        if (d.conflict)
            lower.push_back(decorated(txt(translated("Revision changed. Review the draft again.")), "danger"));
    }
    if (private_)
    {
        lower.push_back(decorated(txt(translated("Private input")), "accent") | bold);
        lower.push_back(txt("[ **************** ]"));
        lower.push_back(txt(translated("Private values never enter history.")));
        lower.push_back(txt(translated(privateReview_ ? "Private input is ready. Enter submits; Esc cancels." : "Enter reviews; Esc cancels.")));
    }
    else if (review_ && !pasteCommands_.isEmpty()) {
        lower.push_back(txt(translated("Review pasted commands")) | bold);
        lower.push_back(txt(QString::number(pasteIndex_ + 1) + "/" + QString::number(pasteCommands_.size()) + " " + commandPreview(pasteCommands_[pasteIndex_])));
        lower.push_back(txt(translated("Select one command; Enter copies it, then Enter submits.")));
    }
    else if (confirm_ || draftConfirm_)
    {
        lower.push_back(decorated(txt(translated("Changes need review.")), "warning") | bold);
        lower.push_back(
            txt(bridge_.pendingCommand() + " / rev " + QString::number(bridge_.pendingRevision()) + " / " + account));
        QStringList params;
        const auto pending = bridge_.pendingParameters();
        for (auto it = pending.begin(); it != pending.end(); ++it)
            params << it.key() + "=" + safePrompt("/" + terminalText(it.value().toVariant().toString(), 128), s).mid(1);
        if (!params.isEmpty())
            lower.push_back(txt(params.join("  ")));
        if (bridge_.pendingCommand() == "protection.release")
            lower.push_back(txt(translated("Protection release removes the owned guard.")));
        if (bridge_.pendingCommand() == "mode.proxy")
            lower.push_back(txt(translated("Covers proxy-aware applications only.")));
        lower.push_back(txt(translated("Enter confirms; Esc cancels.")));
    }
    else
    {
        auto cs = completionOpen_ ? CompletionModel::complete(input_, s, width) : QVector<CompletionItem>{};
        for (int i = 0; i < cs.size(); ++i)
        {
            const auto &c = cs[i];
            lower.push_back(decorated(txt(QString(i == completionIndex_ ? "> " : "  ") + c.replacement + "  " +
                                          terminalText(c.label) + (c.available ? "" : " [!] " + c.reason) +
                                          (c.stale ? " STALE" : "")),
                                      i == completionIndex_ ? "primary" : "textSecondary"));
        }
        if (searching_)
            lower.push_back(txt(translated("Search") + ": " + safeSearch(search_, s)) | reflect(promptBox_));
        else
        {
            const auto display = safePrompt(input_, s);
            cursor_ = std::clamp(cursor_, 0, int(display.size()));
            auto caret = txt(cursor_ < display.size() ? display.mid(cursor_, 1) : " ");
            if (focus_ == 2)
                caret = caret | inverted;
            lower.push_back(hbox({txt("> " + display.left(cursor_)), caret, txt(display.mid(cursor_ + 1))}) |
                            reflect(promptBox_));
        }
    }
    lower.push_back(decorated(txt(notice_), "textSecondary"));
    auto result = box(vbox({header, separator(), center | flex, separator(), vbox(std::move(lower)), separator(),
                            hbox({txt(QString(focus_ == 0   ? "[Tab] "
                                              : focus_ == 1 ? "[Enter] "
                                                            : "[>] ") +
                                      translated("Ctrl+K commands; Ctrl+D detach") + " / " + translated("Stop: Ctrl+X")),
                                  filler()})}));
    // Keep state/coverage and the command area anchored even in compact layouts.
    if (color_)
        result = result | bgcolor(themeColor("background")) | color(themeColor("textPrimary"));
    return result;
}
void TuiApplication::result(const DispatchResult &r)
{
    confirm_ = r.confirmationRequired || !bridge_.pendingCommand().isEmpty();
    if (r.confirmationRequired)
        notice_ = translated("Changes need review.");
    else if (r.draftStaged)
        notice_ = translated("New route is applied only after confirmation.");
    else if (r.outcomeUnknown)
        notice_ = translated("Operation outcome unknown; query the same ID.") + " " + terminalText(r.operationId);
    else if (r.ok && !r.operationState.isEmpty() && r.operationState != "completed")
        notice_ = translated("Command pending.") + " / " + terminalText(r.operationState) + " / " +
                  terminalText(r.operationId);
    else
        notice_ =
            r.ok ? translated("Completed.") : translated("Invalid command.") + " [" + terminalText(r.errorCode) + "]";
    const auto command = r.envelope.value("command").toString();
    const auto workflow = r.envelope.value("workflow").toObject();
    if (command.startsWith("split.") && command != "split.status")
        bridge_.dispatch("split.status", {}, [this](const auto& response) { result(response); });
    if ((command == "logs" || command == "logs.export") && !paused_) {
        const auto payload = workflow.value("payload").toObject();
        if (payload.value("gap").toBool()) logs_ << "[!] retention_gap";
        if (payload.value("restart").toBool()) logs_ << "[!] runtime_restart";
        for (const auto& entry : payload.value("events").toArray())
            logs_ << terminalText(QString::fromUtf8(QJsonDocument(entry.toObject()).toJson(QJsonDocument::Compact)), 2048);
    }
    if (!paused_)
    {
        logs_ << QString(r.ok ? "INFO " : "WARN ") + terminalText(r.operationId) + " " + terminalText(r.errorCode);
        while (logs_.size() > MaximumRedactedLogEvents)
            logs_.removeFirst();
    }
    changed();
}
void TuiApplication::submit(QString command)
{
    const auto stop = cli::parseConsoleLine(command);
    if (stop.accepted() && stop.commandId == "disconnect") {
        cancelPrivate(); bridge_.cancelPending(); bridge_.discardDraft();
        confirm_ = draftConfirm_ = review_ = false; pasteCommands_.clear(); input_.clear(); cursor_ = 0;
        bridge_.dispatch("disconnect", stop.parameters, [this](const auto& response) { result(response); });
        return;
    }
    if (command.contains('\n') || command.contains('\r')) { reviewPaste(std::move(command)); return; }

    if (confirm_ || draftConfirm_)
    {
        if (command.trimmed() == "confirm" || command.trimmed() == "submit")
            handleEvent(Event::Return);
        else if (command.trimmed() == "cancel")
            handleEvent(Event::Escape);
        return;
    }
    if (bridge_.draft().present && command.trimmed() == "apply")
    {
        bridge_.applyDraft([this](const auto &r) { result(r); }, bridge_.draft().conflict);
        return;
    }
    if (bridge_.draft().present && command.trimmed() == "discard")
    {
        bridge_.discardDraft();
        return;
    }
    if (private_)
    {
        notice_ = translated("Use private input.");
        changed();
        return;
    }
    if (confirm_ || draftConfirm_)
    {
        notice_ = translated("Enter confirms; Esc cancels.");
        return;
    }
    bool numeric = false;
    const int number = command.toInt(&numeric);
    if (numeric && number >= 1 && number <= 512)
    {
        row_ = number - 1;
        chooseRow();
        return;
    }
    const auto p = prompt_.submit(command);
    command.fill(QChar(0));
    input_.clear();
    cursor_ = 0;
    completionOpen_ = false;
    completionIndex_ = -1;
    historyIndex_ = int(prompt_.history().size());
    if (!p.accepted())
    {
        notice_ =
            translated(p.status == PromptStatus::ReviewRequired ? "Multiline paste needs review; nothing was executed."
                                                                : "Input was rejected. It was not saved.");
        changed();
        return;
    }
    const auto &id = p.commandId;
    if (id == "quit")
    {
        detached_ = true;
        bridge_.detach();
        notice_ = translated("Console detached. Connection intent and protection are retained.");
        changed();
        return;
    }
    if (id == "plain")
    {
        plain_ = true;
        changed();
        return;
    }
    if (id == "home")
        navigate(Panel::Overview);
    else if (id == "theme") {
        const auto selected = p.parameters.value("theme").toString();
        if (selected == "monochrome" || selected == "none") color_ = false;
        else if (selected == "dark" || selected == "light" || selected.isEmpty()) { color_ = colorAllowed_; setTheme(selected == "light"); }
        else notice_ = translated("Invalid command.");
        navigate(Panel::Settings);
    }
    else if (id == "help" || id == "version")
    {
        helpTopic_ = p.parameters.value("command").toString();
        navigate(Panel::Settings);
    }
    else if (id == "language")
    {
        const auto language = p.parameters.value("language").toString();
        auto parameters = p.parameters;
        if (!parameters.contains("language_revision") && bridge_.snapshot().languageAvailable)
            parameters.insert("language_revision",QString::number(bridge_.snapshot().languageRevision));
        bridge_.dispatch(id, parameters, [this, language](const auto &r) {
            if (r.ok && r.operationState == "completed") { (void)translations_.apply(language); appliedLanguage_ = language; }
            result(r);
        });
        changed();
        return;
    }
    else if (id == "keys.list" || id.startsWith("account."))
        navigate(Panel::Keys);
    else if (id == "entries" || id == "entry.select")
        navigate(Panel::Entries);
    else if (id == "exits" || id == "exit.select")
        navigate(Panel::Exits);
    else if (id == "protocols" || id == "protocol.select")
        navigate(Panel::Protocols);
    else if (id.startsWith("split."))
        navigate(Panel::Split);
    else if (id.startsWith("lan.") || id.startsWith("local-networks."))
        navigate(Panel::LocalNetworks);
    else if (id.startsWith("protection."))
        navigate(Panel::Protection);
    else if (id.startsWith("logs") || id.startsWith("diagnostics"))
        navigate(Panel::Logs);
    else if (id.startsWith("mode.") || id.startsWith("proxy."))
        navigate(Panel::Settings);
    if (p.status == PromptStatus::PrivateInput)
    {
        const auto *descriptor = findCommand(id);
        bool available = false;
        for (const auto &cap : bridge_.snapshot().capabilities)
            if (descriptor && cap.capability == descriptor->capability)
                available = cap.available;
        if (!available)
        {
            notice_ = translated("Runtime control lost; mutations are disabled.") + " [unsupported_capability]";
            changed();
            return;
        }
        private_ = true;
        privateCommand_ = id;
        privateParameters_ = p.parameters;
        privateReview_ = false;
        notice_ = translated("Private values never enter history.");
        changed();
        return;
    }
    if (p.draftSelection) {
        const auto stableId = p.parameters.value(id == "entry.select" ? "entry_id" : id == "exit.select" ? "exit_id" : "protocol").toString();
        bridge_.stageRoute(id, stableId);
        notice_ = translated("New route is applied only after confirmation.");
    }
    else if (!p.local)
    {
        bridge_.dispatch(id, p.parameters, [this](const auto &r) { result(r); });
        notice_ = translated("Command pending.");
    }
    changed();
}
void TuiApplication::rejectInputBurst()
{
    cancelPrivate(); bridge_.cancelPending();
    input_.fill(QChar(0)); input_.clear(); cursor_=0;
    pasteCommands_.clear(); review_=confirm_=draftConfirm_=false;
    completionOpen_=false;completionIndex_=-1;
    notice_=translated("Input was rejected. It was not saved.");
    changed();
}
void TuiApplication::appendPrivate(QString text)
{
    if (!private_)
        return;
    privateReview_ = false;
    if (text == "\b")
    {
        privateBytes_.fill('\0');
        privateBytes_.clear();
        privateHighSurrogate_ = {};
        privateOverflow_ = false;
        changed();
        return;
    }
    if (privateOverflow_)
    {
        text.fill(QChar(0));
        return;
    }
    if (!privateHighSurrogate_.isNull())
    {
        text.prepend(privateHighSurrogate_);
        privateHighSurrogate_ = {};
    }
    if (!text.isEmpty() && text.back().isHighSurrogate())
    {
        privateHighSurrogate_ = text.back();
        text.chop(1);
    }
    for (const auto character : text) {
        const auto code = character.unicode();
        if ((code < 0x20 && character != '\n' && character != '\r' && character != '\t') || (code >= 0x7f && code <= 0x9f)) {
            text.fill(QChar(0)); cancelPrivate(); notice_ = translated("Input was rejected. It was not saved."); return;
        }
    }
    auto bytes = text.toUtf8();
    if (privateBytes_.size() + bytes.size() <= MaximumSecretInputBytes)
        privateBytes_.append(bytes);
    else
    {
        privateBytes_.fill('\0');
        privateBytes_.clear();
        privateOverflow_ = true;
        notice_ = translated("Input was rejected. It was not saved.");
    }
    bytes.fill('\0');
    text.fill(QChar(0));
    changed();
}
void TuiApplication::cancelPrivate()
{
    privateBytes_.fill('\0');
    privateBytes_.clear();
    privateHighSurrogate_ = {};
    privateOverflow_ = false;
    private_ = false;
    privateCommand_.clear();
    privateParameters_ = {};
    privateReview_ = false;
    changed();
}
void TuiApplication::submitPrivate()
{
    if (!private_)
        return;
    if (privateOverflow_ || !privateHighSurrogate_.isNull())
    {
        cancelPrivate();
        notice_ = translated("Input was rejected. It was not saved.");
        changed();
        return;
    }
    if (!privateReview_) { privateReview_ = true; notice_ = translated("Review private input"); changed(); return; }
    SensitiveInput secret(std::move(privateBytes_));
    const auto cmd = privateCommand_;
    private_ = false;
    privateCommand_.clear();
    auto parameters = std::move(privateParameters_);
    privateParameters_ = {}; privateReview_ = false;
    bridge_.dispatch(cmd, parameters, [this](const auto &r) { result(r); }, false, std::move(secret));
    changed();
}
void TuiApplication::complete(int delta)
{
    auto cs = CompletionModel::complete(input_, view(), width_);
    if (cs.isEmpty())
        return;
    completionOpen_ = true;
    completionIndex_ = (completionIndex_ + delta + cs.size()) % cs.size();
    notice_ = translated("Tab completes; Enter submits.");
    changed();
}
void TuiApplication::chooseRow()
{
    auto s = view();
    const auto p = router_.current();
    const auto &choices = p == Panel::Entries ? s.entries : p == Panel::Exits ? s.exits : s.protocols;
    if (p != Panel::Entries && p != Panel::Exits && p != Panel::Protocols)
        return;
    QVector<RouteChoiceSnapshot> filtered;
    for (const auto &v : choices)
        if (v.id.contains(search_, Qt::CaseInsensitive) || v.label.contains(search_, Qt::CaseInsensitive))
            filtered.push_back(v);
    if (filtered.isEmpty())
        return;
    row_ = std::clamp(row_, 0, int(filtered.size()) - 1);
    const auto &c = filtered[row_];
    if (!c.available)
    {
        notice_ = "[!] " + capabilityReasonId(c.reason);
        return;
    }
    submit(QString(p == Panel::Entries ? "/entry " : p == Panel::Exits ? "/exit " : "/protocol ") + c.id);
}
bool TuiApplication::handleEvent(Event e)
{
    if (e == Event::CtrlX) { submit("/disconnect"); return true; }
    if (review_ && !pasteCommands_.isEmpty()) {
        if (e == Event::Escape || e == Event::CtrlC) { pasteCommands_.clear(); review_ = false; }
        else if (e == Event::ArrowUp || e == Event::ArrowDown)
            pasteIndex_ = (pasteIndex_ + (e == Event::ArrowDown ? 1 : int(pasteCommands_.size()) - 1)) % pasteCommands_.size();
        else if (e == Event::Return) {
            input_ = pasteCommands_[pasteIndex_]; cursor_ = input_.size(); pasteCommands_.clear(); review_ = false;
            focus_ = 2; completionOpen_ = false; notice_ = translated("Tab completes; Enter submits.");
        }
        changed(); return true;
    }

    if (e == Event::Custom)
        return true;
    if (private_)
    {
        if (e == Event::Escape || e == Event::CtrlC)
        {
            cancelPrivate();
            return true;
        }
        if (e == Event::Return)
        {
            submitPrivate();
            return true;
        }
        if (e == Event::Backspace)
        {
            appendPrivate("\b");
            return true;
        }
        if (e.is_character())
        {
            appendPrivate(QString::fromUtf8(e.character()));
            return true;
        }
        return true;
    }
    if (confirm_ || draftConfirm_)
    {
        if (e == Event::Escape || e == Event::CtrlC)
        {
            confirm_ = draftConfirm_ = false;
            bridge_.cancelPending();
            changed();
            return true;
        }
        if (e == Event::Return)
        {
            const bool draft = draftConfirm_;
            confirm_ = draftConfirm_ = false;
            if (draft)
                bridge_.applyDraft([this](const auto &r) { result(r); }, true);
            else
                bridge_.confirmPending([this](const auto &r) { result(r); });
            changed();
            return true;
        }
        return true;
    }
    if (e == Event::CtrlC)
    {
        if (searching_)
        {
            searching_ = false;
            search_.clear();
        }
        else if (!input_.isEmpty() || completionOpen_)
        {
            input_.clear();
            completionOpen_ = false;
        }
        else
            submit("/quit");
        changed();
        return true;
    }
    if (e == Event::CtrlD)
    {
        if (input_.isEmpty())
            submit("/quit");
        return true;
    }
    if (e == Event::Escape)
    {
        if (completionOpen_)
        {
            completionOpen_ = false;
        }
        else if (searching_)
        {
            searching_ = false;
            search_.clear();
        }
        else if (bridge_.draft().present)
            bridge_.discardDraft();
        else
        {
            input_.clear();
            navigate(Panel::Overview);
        }
        changed();
        return true;
    }
    if (e == Event::CtrlK)
    {
        searching_ = false;
        focus_ = 2;
        input_ = "/";
        cursor_ = 1;
        completionOpen_ = true;
        changed();
        return true;
    }
    if (e == Event::CtrlL)
    {
        changed();
        return true;
    }
    if (focus_ == 2 && !searching_ && (e == Event::ArrowLeft || e == Event::ArrowRight))
    {
        QTextBoundaryFinder finder(QTextBoundaryFinder::Grapheme, input_);
        finder.setPosition(cursor_);
        const auto next = e == Event::ArrowLeft ? finder.toPreviousBoundary() : finder.toNextBoundary();
        if (next >= 0)
            cursor_ = next;
        changed();
        return true;
    }
    if (e == Event::AltA && bridge_.draft().present)
    {
        bridge_.applyDraft([this](const auto &r) { result(r); }, bridge_.draft().conflict);
        changed();
        return true;
    }
    if (e == Event::F1)
    {
        navigate(Panel::Settings);
        return true;
    }
    const std::vector<Event> keys{Event::F2, Event::F3, Event::F4, Event::F5,
                                  Event::F6, Event::F7, Event::F8, Event::F9};
    for (int i = 0; i < int(keys.size()); ++i)
        if (e == keys[i])
        {
            navigate(static_cast<Panel>(i + 1));
            focus_ = 1;
            return true;
        }
    if (e == Event::Tab || e == Event::TabReverse)
    {
        if (completionOpen_)
        {
            if (completionIndex_ < 0)
                complete(e == Event::Tab ? 1 : -1);
            else
            {
                const auto cs = CompletionModel::complete(input_, view(), width_);
                if (!cs.isEmpty())
                {
                    input_ = cs[std::clamp(completionIndex_, 0, int(cs.size()) - 1)].replacement;
                    cursor_ = input_.size();
                    completionOpen_ = false;
                    completionIndex_ = -1;
                }
            }
        }
        else
            focus_ = (focus_ + (e == Event::Tab ? 1 : 2)) % 3;
        changed();
        return true;
    }
    if (e == Event::ArrowLeft && focus_ == 0)
    {
        router_.next(-1);
        row_ = scroll_ = 0;
        changed();
        return true;
    }
    if (e == Event::ArrowRight && focus_ == 0)
    {
        router_.next(1);
        row_ = scroll_ = 0;
        changed();
        return true;
    }
    if (e == Event::ArrowDown || e == Event::ArrowUp)
    {
        int d = e == Event::ArrowDown ? 1 : -1;
        if (completionOpen_)
            complete(d);
        else if (focus_ == 0)
            router_.next(d);
        else if (focus_ == 1)
        {
            row_ = std::max(0, row_ + d);
            scroll_ = std::max(0, scroll_ + d);
        }
        else if (!prompt_.history().isEmpty())
        {
            historyIndex_ = std::clamp(historyIndex_ - d, 0, int(prompt_.history().size()) - 1);
            input_ = prompt_.history()[historyIndex_];
            cursor_ = input_.size();
        }
        changed();
        return true;
    }
    if (e == Event::PageDown || e == Event::PageUp)
    {
        scroll_ = std::max(0, scroll_ + (e == Event::PageDown ? 5 : -5));
        changed();
        return true;
    }
    if (e == Event::Home)
    {
        if (focus_ == 2)
            cursor_ = 0;
        else
            scroll_ = row_ = 0;
        changed();
        return true;
    }
    if (e == Event::End)
    {
        if (focus_ == 2)
            cursor_ = input_.size();
        else
            scroll_ = std::max(0, int(lines().size()) - 4);
        changed();
        return true;
    }
    if (e == Event::Return)
    {
        if (searching_)
        {
            searching_ = false;
            focus_ = 1;
        }
        else if (focus_ == 1)
            chooseRow();
        else if (completionOpen_ && completionIndex_ >= 0)
        {
            const auto cs = CompletionModel::complete(input_, view(), width_);
            if (completionIndex_ < cs.size())
                input_ = cs[completionIndex_].replacement;
            cursor_ = input_.size();
            completionOpen_ = false;
            completionIndex_ = -1;
        }
        else if (!review_)
            submit(input_);
        changed();
        return true;
    }
    if (e == Event::Backspace)
    {
        if (searching_)
            eraseLast(search_);
        else if (cursor_ > 0)
        {
            QTextBoundaryFinder f(QTextBoundaryFinder::Grapheme, input_);
            f.setPosition(cursor_);
            int previous = f.toPreviousBoundary();
            if (previous >= 0)
            {
                input_.remove(previous, cursor_ - previous);
                cursor_ = previous;
            }
        }
        review_ = false;
        changed();
        return true;
    }
    if (e == Event::Delete && cursor_ < input_.size())
    {
        QTextBoundaryFinder f(QTextBoundaryFinder::Grapheme, input_);
        f.setPosition(cursor_);
        int next = f.toNextBoundary();
        if (next >= 0)
            input_.remove(cursor_, next - cursor_);
        changed();
        return true;
    }
    if (e.is_mouse())
    {
        const auto &m = e.mouse();
        if (m.button == Mouse::WheelDown)
            scroll_ += 3;
        if (m.button == Mouse::WheelUp)
            scroll_ = std::max(0, scroll_ - 3);
        if (m.button == Mouse::Left && m.motion == Mouse::Pressed)
        {
            for (int i = 0; i < navBoxes_.size(); ++i)
                if (width_ >= 110 && navBoxes_[i].Contain(m.x, m.y))
                {
                    navigate(static_cast<Panel>(i));
                    focus_ = 1;
                }
            if (promptBox_.Contain(m.x, m.y))
                focus_ = 2;
            const auto p = router_.current();
            if (p == Panel::Entries || p == Panel::Exits || p == Panel::Protocols)
            {
                const auto s = view();
                const auto &choices = p == Panel::Entries ? s.entries : p == Panel::Exits ? s.exits : s.protocols;
                int count = 0;
                for (const auto &v : choices)
                    if (v.id.contains(search_, Qt::CaseInsensitive) || v.label.contains(search_, Qt::CaseInsensitive))
                        ++count;
                for (int i = 0; i < std::min(count, int(rowBoxes_.size())); ++i)
                    if (rowBoxes_[i].Contain(m.x, m.y))
                    {
                        row_ = i;
                        focus_ = 1;
                        chooseRow();
                        break;
                    }
            }
            if (bridge_.draft().present && applyBox_.Contain(m.x, m.y))
                bridge_.applyDraft([this](const auto &r) { result(r); }, bridge_.draft().conflict);
            if (bridge_.draft().present && discardBox_.Contain(m.x, m.y))
                bridge_.discardDraft();
        }
        changed();
        return true;
    }
    if (e.is_character())
    {
        auto chars = QString::fromUtf8(e.character());
        if (chars == " " && router_.current() == Panel::Logs && focus_ == 1)
        {
            paused_ = !paused_;
            changed();
            return true;
        }
        if (searching_ && (chars.contains('\n') || chars.contains('\r') || search_.size() + chars.size() > 128 ||
                           CommandPrompt::looksSensitive(search_ + chars)))
        {
            search_.clear();
            notice_ = translated("Use private input.");
        }
        else if (chars == "/" && focus_ != 2)
        {
            searching_ = false;
            focus_ = 2;
            input_ = "/";
            cursor_ = 1;
        }
        else if (chars == "?" && focus_ == 1)
        {
            searching_ = true;
            search_.clear();
        }
        else if (searching_)
        {
            search_ += terminalText(chars, 128);
            row_ = scroll_ = 0;
        }
        else if (chars.contains('\n') || chars.contains('\r'))
        {
            reviewPaste(std::move(chars), true);
        }
        else if (input_.size() + chars.size() > 1024 || CommandPrompt::looksSensitive(input_ + chars))
        {
            input_.clear();
            notice_ = translated("Use private input.");
        }
        else
        {
            cursor_ = std::clamp(cursor_, 0, int(input_.size()));
            auto value = terminalText(chars);
            input_.insert(cursor_, value);
            cursor_ += value.size();
            review_ = false;
            focus_ = 2;
            completionOpen_ = input_.startsWith('/');
            completionIndex_ = -1;
        }
        changed();
        return true;
    }
    return false;
}
void TuiApplication::reviewPaste(QString text, bool includePrompt)
{
    if (includePrompt) text.prepend(input_);
    input_.fill(QChar(0)); input_.clear(); cursor_ = 0; pasteCommands_.clear(); pasteIndex_ = 0; completionOpen_ = false;
    text.replace("\r\n", "\n"); text.replace('\r', '\n');
    const auto parts = text.split('\n', Qt::SkipEmptyParts);
    bool accepted = text.size() <= 4096 && parts.size() <= 16;
    for (const auto& part : parts) {
        const auto parsed = CommandPrompt::parse(part);
        if (!parsed.accepted() || parsed.status == PromptStatus::PrivateInput) { accepted = false; break; }
        pasteCommands_.append(part.trimmed());
    }
    text.fill(QChar(0));
    if (!accepted || pasteCommands_.isEmpty()) pasteCommands_.clear();
    review_ = !pasteCommands_.isEmpty();
    notice_ = translated(accepted ? "Multiline paste needs review; nothing was executed." : "Input was rejected. It was not saved.");
    changed();
}
QString TuiApplication::commandPreview(const QString &command) const
{
    return safePrompt(command, view());
}
QString TuiApplication::plainSnapshot() const
{
    const auto s = view();
    QStringList r{"Devour / " + translated("Runtime"), coverageLabel(s),
                  stateLabel(s.connectionState) + "; " + terminalText(s.route.entryId) + " -> " +
                      terminalText(s.route.exitId) + "; " + terminalText(s.route.protocol),
                  PanelRouter::title(router_.current())};
    r.append(lines());
    if (private_)
        r << translated("Private input") << translated("Private values never enter history.");
    if (confirm_ || draftConfirm_)
    {
        r << bridge_.pendingCommand() + " / rev " + QString::number(bridge_.pendingRevision());
        const auto parameters = bridge_.pendingParameters();
        for (auto it = parameters.begin(); it != parameters.end(); ++it)
            r << it.key() + "=" + safePrompt("/" + terminalText(it.value().toVariant().toString(), 128), s).mid(1);
        r << translated("Type confirm to apply, or cancel.");
    }
    if (bridge_.draft().present)
        r << translated("Draft") + ": " + bridge_.draft().route.entryId + " -> " + bridge_.draft().route.exitId +
                 " / " + bridge_.draft().route.protocol + " / apply / discard";
    r << notice_;
    return r.join('\n');
}
} // namespace devour::tui
