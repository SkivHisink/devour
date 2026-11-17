#include "tests/unit/TuiPresentationTests.h"
#include "tui/TuiApplication.h"
#include "tui/CompletionModel.h"
#include "tui/TerminalCapabilities.h"
#include "tui/TuiTheme.h"
#include "tui/TuiEventLoop.h"
#include "tui/panels/Panels.h"
#include "cli/CommandParser.h"
#include <QCoreApplication>
#include <QJsonArray>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QTimer>
#include <ftxui/dom/elements.hpp>
#include <ftxui/screen/screen.hpp>
#include <ftxui/screen/string.hpp>
#include <iostream>
#include <stdexcept>
namespace {
using namespace devour;
using namespace devour::tui;
void expect(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
cli::ControlClientOptions offline() { return {[] { return std::unique_ptr<cli::ControlChannel>{}; },50}; }
QString capture(TuiApplication& app, int width, int height)
{
    auto screen = ftxui::Screen::Create(ftxui::Dimension::Fixed(width), ftxui::Dimension::Fixed(height));
    renderTuiFrame(screen, app.render(width, height));
    const auto result = screenText(screen);
    const auto rows = result.split('\n');
    expect(rows.size() == height + 1, "rendered height escaped viewport");
    for (int i = 0; i < height; ++i)
        expect(ftxui::string_width(rows[i].toUtf8().toStdString()) == width, "wide/combining rendering escaped viewport");
    expect(!result.contains(QChar(27)), "screen text contains terminal control");
    return result;
}
void layout()
{
    TuiApplication app("en", false, false, offline());
    for (const auto dimensions : {QPair<int,int>{120,36}, {80,24}, {60,18}}) {
        const auto rendered = capture(app, dimensions.first, dimensions.second);
        expect(rendered.contains("Devour"), "product header missing");
        expect(rendered.contains("UNKNOWN"), "missing runtime must remain unknown");
        expect(rendered.contains("Stop:") || rendered.contains("Ctrl+X"), "compact Stop hint missing");
        expect(!rendered.contains("DEMO") && !rendered.contains("fixture"), "placeholder presentation shipped");
        for (const auto& command : {"/keys", "/entry", "/exit", "/protocol", "/split", "/local-networks", "/protection", "/logs", "/help"}) {
            app.submit(command);
            const auto panel = capture(app, dimensions.first, dimensions.second);
            expect(panel.contains("Devour"), "navigation lost product header");
        }
        app.submit("/home");
    }
    control::ClientSnapshot snapshot;
    snapshot.exits = {{"jp", QString::fromUtf8("東京 / Cafe\u0301 / Токио"), false, true, control::CapabilityReason::None}};
    const auto rows = routeLines(snapshot, Panel::Exits, {}, 0).join('\n');
    expect(rows.contains(QString::fromUtf8("東京")), "CJK choice missing");
    expect(rows.contains(QString::fromUtf8("Токио")), "Russian choice missing");
    for (const auto value : {QString::fromUtf8("Cafe\u0301 東京"), QString::fromUtf8("Русский язык"), QString::fromUtf8("英語中文界")})
        expect(ftxui::string_width(fitTerminalText(value, 8).toUtf8().toStdString()) <= 8, "cell-aware truncation failed");
    const QJsonObject policy{{"split",QJsonObject{{"base_revision","base-3"},{"available",true},
        {"current",QJsonObject{{"sites_mode","bypass"},{"apps_mode","off"},{"bypass_sites",QJsonArray{QJsonObject{{"id","site-1"},{"value","actual.example"}}}}}},
        {"sites_draft",QJsonObject{{"sites_mode","inverse"},{"apps_mode","off"}}}}}};
    const auto split=splitLines(snapshot,policy).join('\n');
    expect(split.contains("actual.example") && split.contains("site-1") && split.contains("base-3") && split.contains("inverse"),"split panel ignored actual draft/CAS payload");
    const auto rooms=localNetworksLines(snapshot,{{"available",true},{"source","own"},{"source_binding","own-main"},
        {"items",QJsonArray{QJsonObject{{"id","room-1"},{"label","Actual room"},{"active",true}}}}},
        {{"available",false},{"reason","physical_lan_backend_absent"}}).join('\n');
    expect(rooms.contains("Actual room") && rooms.contains("own-main") && rooms.contains("physical_lan_backend_absent") && rooms.contains("Auxiliary tunnel"),"rooms/physical LAN/auxiliary metadata conflated");
    const auto logs=logsLines({"event-17"},false,{{"state","checking"},{"job_id","job-7"}}).join('\n');
    expect(logs.contains("event-17") && logs.contains("checking") && logs.contains("job-7"),"logs/diagnostics panel ignored actual public payload");
    TuiApplication ascii("en", true, false, offline());
    const auto plain = capture(ascii, 60, 18);
    for (const auto character : plain) expect(character.unicode() < 0x2500 || character.unicode() > 0x257f, "ascii mode kept box glyphs");
    app.submit("/theme light"); expect(capture(app,80,24).contains("Devour"), "theme switch lost layout");
    app.submit("/theme monochrome"); expect(capture(app,80,24).contains("Devour"), "monochrome switch lost layout");
    std::cout << "layout: real product panels 120x36/80x24/60x18, Unicode and resize passed\n";
}
void commands()
{
    // Compare with the actual A9/A10 parser, including its optional slash grammar.
    for (const auto& text : {"status", "/status", "/entry jp", "/protection mode strict", "/split sites discard",
             "/diagnostics cancel --job-id job-1", "/local-networks rename --network-id room-1 --label Main --source-binding own",
             "/language de --language-revision 3", "/keys import", "/account remove acct-1"}) {
        const auto canonical = cli::parseConsoleLine(text);
        const auto parsed = CommandPrompt::parse(text);
        expect(canonical.accepted(), "test uses invalid canonical command");
        expect(parsed.accepted(), "product prompt diverges from shared console grammar");
        expect(parsed.commandId == canonical.commandId && parsed.parameters == canonical.parameters, "prompt duplicated/changed catalog grammar");
    }
    for (const auto& text : {"/connect; ignored", "/keys import PRIVATEKEY=ab", "/unknown", "/status\n/disconnect"})
        expect(!CommandPrompt::parse(text).accepted(), "unsafe command accepted");
    CommandPrompt prompt;
    prompt.submit("/status"); prompt.submit("/keys import"); prompt.submit("/keys import token=private-material");
    expect(prompt.history() == QStringList{"/status"}, "private input entered history");
    control::ClientSnapshot snapshot; snapshot.revision=42;
    snapshot.exits = {{"jp",QString::fromUtf8("東京"),false,true,control::CapabilityReason::None},
                      {"de",QString::fromUtf8("東京"),false,false,control::CapabilityReason::PolicyDenied}};
    const auto choices=CompletionModel::complete("/exit ",snapshot,60);
    expect(choices.size()==2 && choices[0].id=="jp" && choices[1].id=="de", "completion substituted label for stable ID");
    expect(!choices[1].available && !choices[1].reason.isEmpty(), "unavailable completion lost reason");
    expect(CompletionModel::complete("/keys import token=secret",snapshot).isEmpty(), "completion disclosed private paste");
    TuiApplication app("en",false,false,offline());
    app.handleEvent(ftxui::Event::CtrlK);
    app.handleEvent(ftxui::Event::Character("status"));
    const auto before=app.bridge().lastResponse();
    app.handleEvent(ftxui::Event::ArrowDown);
    app.handleEvent(ftxui::Event::Return);
    expect(app.bridge().lastResponse()==before,"completion selection autoexecuted");
    expect(!app.promptText().isEmpty(),"completion selection did not populate prompt");
    app.submit("/quit"); expect(app.detached(),"quit did not detach");
    std::cout << "commands: one canonical parser/catalog, completion never executes, private history excluded\n";
}
void terminalContract()
{
    TerminalProbe probe; probe.inputTty=probe.outputTty=probe.vtAvailable=true;probe.width=60;probe.height=18;
    expect(selectTerminal(probe,{}).mode==TerminalMode::Fullscreen,"bare 60x18 tty refused product TUI");
    probe.noColor=true;
    const auto monochrome=selectTerminal(probe,{});
    expect(monochrome.mode==TerminalMode::Fullscreen && monochrome.colorDepth==ColorDepth::None,"NO_COLOR lost product TUI/monochrome");
    probe.inputTty=false;
    expect(selectTerminal(probe,{}).mode==TerminalMode::NonInteractive,"redirected input accepted interactive mode");
    probe.inputTty=true;probe.vtAvailable=false;
    expect(selectTerminal(probe,{}).mode==TerminalMode::Plain,"VT refusal lacked safe plain fallback");
    probe.vtAvailable=true;TerminalOptions options;options.forcePlain=true;
    expect(selectTerminal(probe,options).mode==TerminalMode::Plain,"explicit plain option ignored");
    const auto safe=terminalText(QString::fromUtf8("before\x1b[31mRED\x1b[0m\x1b]52;c;stolen\007after\r\x1bPpayload\x1b\\\u202e" "end"),200);
    expect(!safe.contains(QChar(27)) && !safe.contains("stolen") && !safe.contains("payload") && !safe.contains(QChar(0x202e)),"terminal escape injection survived");
    expect(safe.contains("before") && safe.contains("after"),"sanitization discarded ordinary content");
    expect(terminalText(QString(10000,'x'),64).size()==64,"terminal buffer is unbounded");
    TuiApplication app("en",false,false,offline());
    app.handleEvent(ftxui::Event::Character("/status\n/disconnect"));
    expect(app.bridge().lastResponse().isEmpty(),"multiline paste executed without review");
    const auto review=capture(app,80,24);
    expect(review.contains("Review pasted commands"),"multiline paste has no review presentation");
    app.handleEvent(ftxui::Event::Return);
    expect(app.bridge().lastResponse().isEmpty() && app.promptText()=="/status","review copied more than one command or autoexecuted");
    app.handleEvent(ftxui::Event::Escape);
    app.handleEvent(ftxui::Event::Character("token=DO_NOT_RENDER_PRIVATE"));
    expect(!app.plainSnapshot().contains("DO_NOT_RENDER_PRIVATE") && !capture(app,80,24).contains("DO_NOT_RENDER_PRIVATE"),"private paste reached display");
    app.handleEvent(ftxui::Event::Character(std::string(9000,'x')));
    expect(app.promptText().size()<=4096,"prompt buffer exceeded bound");
    bool timerObserved=false;
    QTimer::singleShot(0,[&] {timerObserved=true;});
    QElapsedTimer deadline;deadline.start();
    for(int burst=0;burst<32 && !timerObserved;++burst) {
        for(int event=0;event<64;++event) app.handleEvent(ftxui::Event::Custom);
        QCoreApplication::processEvents(QEventLoop::AllEvents,5);
    }
    expect(timerObserved && deadline.elapsed()<500,"Qt event source starved by input burst");
    TuiInputQueue queue;
    for (std::size_t i=0;i<MaximumTuiQueuedEvents;++i) expect(queue.push(ftxui::Event::Custom),"queue rejected capacity boundary");
    expect(!queue.push(ftxui::Event::Custom) && queue.size()==0 && queue.takeOverflow(),"saturated input was not rejected as one bounded burst");
    expect(!queue.push(ftxui::Event::Character(std::string(MaximumTuiQueuedBytes+1,'x'))) && queue.takeOverflow(),"oversized native event exceeded byte budget");
    for (std::size_t i=0;i<MaximumTuiQueuedEvents;++i) queue.push(ftxui::Event::Custom);
    const auto drained=drainTuiInput(app,queue,1000,1000);
    expect(drained>0 && drained<=MaximumTuiEventsPerTick && queue.size()>=MaximumTuiQueuedEvents-MaximumTuiEventsPerTick,"production input drain did not preserve per-tick budget");
    for (std::size_t i=queue.size();i<MaximumTuiQueuedEvents;++i) queue.push(ftxui::Event::Custom);
    expect(queue.push(ftxui::Event::CtrlX),"Stop was rejected by input saturation");
    ftxui::Event prioritized;
    expect(queue.pop(&prioritized) && prioritized==ftxui::Event::CtrlX,"Stop did not bypass pending input burst");
    QEventLoop eventLoop;
    QTimer inputPump;inputPump.setInterval(0);int ticks=0;bool independentTimer=false;
    QObject::connect(&inputPump,&QTimer::timeout,&eventLoop,[&] {
        ++ticks;
        while(queue.size()<MaximumTuiQueuedEvents) queue.push(ftxui::Event::Custom);
        expect(drainTuiInput(app,queue)<=MaximumTuiEventsPerTick,"sustained producer escaped drain bound");
    });
    QTimer::singleShot(5,&eventLoop,[&] {independentTimer=true;});
    QTimer::singleShot(30,&eventLoop,&QEventLoop::quit);
    inputPump.start();eventLoop.exec();inputPump.stop();
    expect(independentTimer && ticks>1,"independent Qt timer starved under sustained bounded input");
    TuiInputQueue cancelQueue;ftxui::Event cancelled;
    cancelQueue.push(ftxui::Event::Character("discard"));cancelQueue.push(ftxui::Event::Escape);
    expect(cancelQueue.pop(&cancelled) && cancelled==ftxui::Event::Escape && cancelQueue.bytes()==0,"Escape byte accounting underflowed");
    cancelQueue.push(ftxui::Event::CtrlC);expect(cancelQueue.pop(&cancelled) && cancelQueue.bytes()==0,"CtrlC byte accounting underflowed");
    expect(cancelQueue.push(ftxui::Event::Character(std::string(MaximumTuiQueuedBytes,'x'))) && cancelQueue.bytes()==MaximumTuiQueuedBytes,"cancel corrupted subsequent exact byte capacity");
    TuiInputQueue pasteQueue;
    app.handleEvent(ftxui::Event::Escape);
    pasteQueue.push(ftxui::Event::Character("/status"));pasteQueue.push(ftxui::Event::Return);
    pasteQueue.push(ftxui::Event::Character("/disconnect"));pasteQueue.push(ftxui::Event::Return);
    const auto unchanged=app.bridge().lastResponse();
    drainTuiInput(app,pasteQueue);
    expect(app.promptText()=="/status" && app.bridge().lastResponse()==unchanged,"unbracketed Return escaped quiet fence");
    QEventLoop pasteQuiet;QTimer::singleShot(100,&pasteQuiet,&QEventLoop::quit);pasteQuiet.exec();
    drainTuiInput(app,pasteQueue);
    expect(app.bridge().lastResponse()==unchanged && capture(app,80,24).contains("Review pasted commands"),"unbracketed multiline burst executed after quiet");
    app.handleEvent(ftxui::Event::Escape);
    TuiInputQueue singleReturn;
    singleReturn.push(ftxui::Event::Character("/help"));singleReturn.push(ftxui::Event::Return);
    drainTuiInput(app,singleReturn);
    expect(app.promptText()=="/help","single Enter was not deferred");
    QEventLoop singleQuiet;QTimer::singleShot(100,&singleQuiet,&QEventLoop::quit);singleQuiet.exec();
    drainTuiInput(app,singleReturn);
    expect(app.promptText().isEmpty() && app.prompt().history().contains("/help"),"single Enter did not dispatch after quiet");
    app.submit("/disconnect");
    app.submit("/quit");
    std::cout << "terminal-contract: selection/sanitization/bounds/multiline review/Qt fairness passed; native terminal cases remain A12\n";
}
}
int runTuiPresentationTests(QString selector)
{
    try {
        if(selector=="layout")layout();
        else if(selector=="commands")commands();
        else if(selector=="terminal-contract")terminalContract();
        else throw std::runtime_error("unknown TUI presentation selector");
        return 0;
    } catch(const std::exception& error) {
        std::cerr<<"FAIL "<<selector.toStdString()<<": "<<error.what()<<'\n';return 1;
    }
}
