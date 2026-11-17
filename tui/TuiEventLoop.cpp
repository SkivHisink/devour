#include "tui/TuiEventLoop.h"
#include "tui/TuiApplication.h"
#include "tui/TuiTheme.h"
#include <QCoreApplication>
#include <QElapsedTimer>
#include <QTimer>
#include <ftxui/component/app.hpp>
#include <ftxui/component/component.hpp>
#include <ftxui/component/loop.hpp>
#include <ftxui/dom/node.hpp>
#include <ftxui/screen/screen.hpp>
#include <ftxui/screen/terminal.hpp>
#include <algorithm>
#include <atomic>
#include <csignal>
#include <cstdio>
#include <thread>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif
namespace devour::tui {
bool TuiInputQueue::push(ftxui::Event event)
{
    const auto length = event.input().size();
    std::lock_guard<std::mutex> guard(mutex_);
    if (event != ftxui::Event::Custom) lastInput_=std::chrono::steady_clock::now();
    if (event == ftxui::Event::CtrlX) {
        events_.clear(); bytes_=0; stopPending_=true; return true;
    }
    if (event == ftxui::Event::Escape || event == ftxui::Event::CtrlC) {
        events_.clear();bytes_=length;
        events_.push_back(std::move(event));return true;
    }
    if (events_.size() >= MaximumTuiQueuedEvents - std::size_t(stopPending_) || length > MaximumTuiQueuedBytes - bytes_) {
        events_.clear(); bytes_ = 0; overflow_ = true; return false;
    }
    if (overflow_) return false;
    bytes_ += length; events_.push_back(std::move(event)); return true;
}
void TuiInputQueue::rejectBurst()
{
    std::lock_guard<std::mutex> guard(mutex_);
    events_.clear();bytes_=0;overflow_=true;
}
bool TuiInputQueue::pop(ftxui::Event* event)
{
    std::lock_guard<std::mutex> guard(mutex_);
    if (stopPending_) {stopPending_=false;*event=ftxui::Event::CtrlX;return true;}
    if (events_.empty()) return false;
    if (events_.front()==ftxui::Event::Return) {
        // Characters paint immediately; Enter waits for 80 ms of quiet. A
        // pasted second line therefore never becomes a second submit event.
        if (std::chrono::steady_clock::now()-lastInput_<std::chrono::milliseconds(80)) return false;
        std::string text;
        std::size_t count=0;
        for (const auto& pending : events_) {
            if (pending==ftxui::Event::Return) text+='\n';
            else if (pending==ftxui::Event::Tab) text+='\t';
            else if (pending.is_character()) text+=pending.character();
            else break;
            ++count;
        }
        if (count>1) {
            for (std::size_t index=0;index<count;++index) {
                bytes_-=events_.front().input().size();events_.pop_front();
            }
            *event=ftxui::Event::Character(std::move(text));return true;
        }
    }
    bytes_ -= events_.front().input().size(); *event=std::move(events_.front()); events_.pop_front(); return true;
}
bool TuiInputQueue::takeOverflow() { std::lock_guard<std::mutex> guard(mutex_); const bool value=overflow_; overflow_=false; return value; }
std::size_t TuiInputQueue::size() const { std::lock_guard<std::mutex> guard(mutex_); return events_.size()+std::size_t(stopPending_); }
std::size_t TuiInputQueue::bytes() const { std::lock_guard<std::mutex> guard(mutex_); return bytes_; }
int drainTuiInput(TuiApplication& application, TuiInputQueue& queue, int maximumEvents, int maximumMilliseconds)
{
    maximumEvents=std::clamp(maximumEvents,0,MaximumTuiEventsPerTick);
    maximumMilliseconds=std::clamp(maximumMilliseconds,1,5);
    if (queue.takeOverflow()) {
        application.rejectInputBurst();
    }
    QElapsedTimer budget;budget.start();int count=0;ftxui::Event event;
    while (count<maximumEvents && budget.elapsed()<maximumMilliseconds && queue.pop(&event)) {
        application.handleEvent(std::move(event));++count;
    }
    return count;
}
void renderTuiFrame(ftxui::Screen& screen, const ftxui::Element& element)
{
    const ftxui::Box box{0,screen.dimx()-1,0,screen.dimy()-1};
    ftxui::Node::Status status;
    element->Check(&status);
    while(status.need_iteration && status.iteration<20) {
        element->ComputeRequirement();element->SetBox(box);
        status.need_iteration=false;++status.iteration;element->Check(&status);
    }
    screen.SetCursor({screen.dimx()-1,screen.dimy()-1,ftxui::Screen::Cursor::Shape::Hidden});
    screen.stencil=box;element->Render(screen);screen.ApplyShader();
}
namespace {
static_assert(std::atomic<int>::is_always_lock_free);
std::atomic<int> pendingSignal{0};
void deferSignal(int signal) { pendingSignal.store(signal,std::memory_order_relaxed); }
#ifdef _WIN32
BOOL WINAPI deferConsoleControl(DWORD event) {
    if(event==CTRL_C_EVENT || event==CTRL_BREAK_EVENT) {deferSignal(SIGINT);return TRUE;}
    if(event==CTRL_CLOSE_EVENT || event==CTRL_LOGOFF_EVENT || event==CTRL_SHUTDOWN_EVENT) {deferSignal(SIGTERM);return TRUE;}
    return FALSE;
}
#endif
class DeferredSignals final {
public:
    DeferredSignals() {
        pendingSignal=0;interrupt_=std::signal(SIGINT,deferSignal);terminate_=std::signal(SIGTERM,deferSignal);
#ifdef _WIN32
        SetConsoleCtrlHandler(deferConsoleControl,TRUE);
#endif
    }
    ~DeferredSignals() {
#ifdef _WIN32
        SetConsoleCtrlHandler(deferConsoleControl,FALSE);
#endif
        std::signal(SIGINT,interrupt_);std::signal(SIGTERM,terminate_);
    }
private:
    using Handler=void(*)(int);Handler interrupt_=SIG_DFL,terminate_=SIG_DFL;
};
class BracketedPaste final {
public:
    BracketedPaste() {std::fputs("\x1b[?2004h",stdout);std::fflush(stdout);}
    ~BracketedPaste() {std::fputs("\x1b[?2004l",stdout);std::fflush(stdout);}
};
// Reflected hit boxes are computed by Qt's Render before publication. The
// presentation thread only copies an immutable pixel frame; it never owns DOM
// references into TuiApplication or invokes a QObject/model callback.
class FrameNode final : public ftxui::Node {
public:
    explicit FrameNode(std::shared_ptr<const ftxui::Screen> frame):frame_(std::move(frame)) {}
    void ComputeRequirement() override {requirement_.min_x=frame_->dimx();requirement_.min_y=frame_->dimy();}
    void Render(ftxui::Screen& screen) override {
        for(int y=0;y<frame_->dimy() && box_.y_min+y<=box_.y_max;++y)
            for(int x=0;x<frame_->dimx() && box_.x_min+x<=box_.x_max;++x) {
                const int destinationX=box_.x_min+x,destinationY=box_.y_min+y;
                if(destinationX>=0 && destinationY>=0 && destinationX<screen.dimx() && destinationY<screen.dimy())
                    screen.CellAt(destinationX,destinationY)=frame_->CellAt(x,y);
            }
    }
private:
    std::shared_ptr<const ftxui::Screen> frame_;
};
}
int runTuiEventLoop(QCoreApplication& core,TuiApplication& application,bool mouse)
{
    (void)themeColor("background"); // Freeze color values before native discovery can update FTXUI quirks.
    auto terminal=ftxui::App::FullscreenAlternateScreen();
    terminal.HandlePipedInput(false);terminal.TrackMouse(mouse);terminal.ForceHandleCtrlC(false);terminal.ForceHandleCtrlZ(false);
    const auto initial=ftxui::Terminal::Size();
    std::atomic<int> width{std::clamp(initial.dimx,1,512)},height{std::clamp(initial.dimy,1,256)};
    auto makeFrame=[&] {
        auto frame=std::make_shared<ftxui::Screen>(ftxui::Screen::Create(ftxui::Dimension::Fixed(width.load()),ftxui::Dimension::Fixed(height.load())));
        renderTuiFrame(*frame,application.render(frame->dimx(),frame->dimy()));return frame;
    };
    std::mutex frameMutex;std::shared_ptr<const ftxui::Screen> frame=makeFrame();
    TuiInputQueue input;
    bool pasting=false,pasteOverflow=false;std::string paste;
    auto clearPaste=[&] {std::fill(paste.begin(),paste.end(),'\0');paste.clear();pasting=pasteOverflow=false;};
    auto renderer=ftxui::Renderer([&] {
        const auto dimensions=ftxui::Terminal::Size();
        width.store(std::clamp(dimensions.dimx,1,512));height.store(std::clamp(dimensions.dimy,1,256));
        std::lock_guard<std::mutex> guard(frameMutex);return std::make_shared<FrameNode>(frame);
    });
    auto component=ftxui::CatchEvent(renderer,[&](const ftxui::Event& event) {
        if(event==ftxui::Event::Custom)return false;
        if(event.input()=="\x1b[200~") {clearPaste();pasting=true;return true;}
        if(event.input()=="\x1b[201~") {
            if(pasting) {
                if(pasteOverflow)input.rejectBurst();
                else input.push(ftxui::Event::Character(paste));
            }
            clearPaste();return true;
        }
        if(pasting) {
            if(event==ftxui::Event::CtrlC || event==ftxui::Event::Escape || event==ftxui::Event::CtrlX) {
                clearPaste();input.push(event);
            } else {
                const auto value=event==ftxui::Event::Return ? std::string("\n") : event==ftxui::Event::Tab ? std::string("\t") : event.is_character() ? event.character() : std::string{};
                if(!pasteOverflow && paste.size()+value.size()<=MaximumTuiQueuedBytes)paste+=value;
                else {std::fill(paste.begin(),paste.end(),'\0');paste.clear();pasteOverflow=true;}
            }
            return true;
        }
        input.push(event);return true;
    });
    std::atomic_bool dirty{true},finished{false};
    application.setRenderRequested([&] {dirty.store(true,std::memory_order_relaxed);});
    // FTXUI's own drain can run until idle. Isolating it here gives Qt a bounded
    // application queue even when the native producer saturates its input lane.
    std::thread presentation([&] {
        ftxui::Loop loop(&terminal,component);
        DeferredSignals signalGuard;BracketedPaste bracketedPaste;
        while(!finished.load(std::memory_order_relaxed) && !loop.HasQuitted())loop.RunOnceBlocking();
        clearPaste();finished.store(true,std::memory_order_relaxed);
    });
    QElapsedTimer activity;activity.start();
    QTimer pump;pump.setTimerType(Qt::PreciseTimer);pump.setInterval(33);
    QObject::connect(&pump,&QTimer::timeout,&core,[&] {
        const int signal=pendingSignal.exchange(0,std::memory_order_relaxed);
        if(signal) {
            application.handleEvent(ftxui::Event::CtrlC);
            if(signal==SIGTERM) {application.handleEvent(ftxui::Event::CtrlC);application.handleEvent(ftxui::Event::CtrlC);}
        }
        if(drainTuiInput(application,input)>0)activity.restart();
        if(dirty.exchange(false,std::memory_order_relaxed) || frame->dimx()!=width.load() || frame->dimy()!=height.load()) {
            auto next=makeFrame();{std::lock_guard<std::mutex> guard(frameMutex);frame=std::move(next);}
            terminal.PostEvent(ftxui::Event::Custom);
        }
        if(application.detached() || application.plainRequested() || finished.load(std::memory_order_relaxed))core.quit();
        const int interval=activity.elapsed()<1500 ? 33 : 100;
        if(pump.interval()!=interval)pump.setInterval(interval);
    });
    QTimer age;age.setInterval(1000);QObject::connect(&age,&QTimer::timeout,&core,[&] {dirty.store(true,std::memory_order_relaxed);});
    pump.start();age.start();const int result=core.exec();pump.stop();age.stop();application.setRenderRequested({});
    finished.store(true,std::memory_order_relaxed);terminal.Exit();terminal.PostEvent(ftxui::Event::Custom);
    presentation.join();return result;
}
}
