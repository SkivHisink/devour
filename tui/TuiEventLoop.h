#pragma once
#include <ftxui/component/event.hpp>
#include <ftxui/dom/node.hpp>
#include <deque>
#include <mutex>
#include <cstddef>
#include <chrono>
class QCoreApplication;
namespace devour::tui {
class TuiApplication;
// Product-owned backpressure. No input event can grow this queue past either limit.
inline constexpr std::size_t MaximumTuiQueuedEvents = 128;
inline constexpr std::size_t MaximumTuiQueuedBytes = 65536;
inline constexpr int MaximumTuiEventsPerTick = 32;
class TuiInputQueue final {
public:
    bool push(ftxui::Event event);
    bool pop(ftxui::Event* event);
    void rejectBurst();
    bool takeOverflow();
    std::size_t size() const;
    std::size_t bytes() const;
private:
    mutable std::mutex mutex_;
    std::deque<ftxui::Event> events_;
    std::size_t bytes_{};
    bool overflow_{};
    bool stopPending_{};
    std::chrono::steady_clock::time_point lastInput_{};
};
// Used by the real Qt timer and deterministic tests; all model work stays on Qt.
int drainTuiInput(TuiApplication&, TuiInputQueue&, int maximumEvents = MaximumTuiEventsPerTick,
                  int maximumMilliseconds = 5);
// Layout/reflection and pixel generation run on Qt without consulting mutable
// native-terminal quirks. The application paints its own caret.
void renderTuiFrame(ftxui::Screen&, const ftxui::Element&);
int runTuiEventLoop(QCoreApplication&, TuiApplication&, bool mouse);
}
