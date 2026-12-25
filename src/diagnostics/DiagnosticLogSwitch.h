#pragma once

#include "diagnostics/DiagnosticLog.h"

#include <functional>
#include <mutex>
#include <utility>

namespace devour::diagnostics {

// The privileged agent's side of the user's "Diagnostic log" switch. The agent
// starts before anyone signs in, so it keeps the last choice itself: with the
// log off it writes nothing to disk, also after a restart.
class DiagnosticLogSwitch final {
public:
    using ReadOff = std::function<bool()>;
    using StoreOff = std::function<bool(bool off)>;

    DiagnosticLogSwitch(ReadOff readOff, StoreOff storeOff)
        : readOff_(std::move(readOff)), storeOff_(std::move(storeOff)) {}

    // False only when the log is wanted and its storage refused.
    bool start(const Options& options, const std::uint64_t protocolVersion) noexcept
    {
        try {
            const std::lock_guard lock(mutex_);
            options_ = options;
            protocolVersion_ = protocolVersion;
            ready_ = true;
            return readOff_() || open();
        } catch (...) { return false; }
    }

    // Repeating the current choice touches neither the log nor the disk. A
    // choice that could not be stored still applies until the next restart.
    bool setEnabled(const bool enabled) noexcept
    {
        try {
            const std::lock_guard lock(mutex_);
            if (!ready_) return false;
            const bool stored = readOff_() == !enabled || storeOff_(!enabled);
            if (!enabled) close();
            else if (!status().active && !open()) return false;
            return stored;
        } catch (...) { return false; }
    }

    // Deletes what was logged so far, also while the log is off. A log that is
    // on starts again empty.
    bool erase() noexcept
    {
        try {
            const std::lock_guard lock(mutex_);
            if (!ready_) return false;
            diagnostics::stop();
            const bool erased = diagnostics::erase(options_);
            return (readOff_() || open()) && erased;
        } catch (...) { return false; }
    }

    void stop() noexcept
    {
        try {
            const std::lock_guard lock(mutex_);
            ready_ = false;
            close();
        } catch (...) {}
    }

private:
    bool open()
    {
        // Also retires a writer that ended after a storage failure.
        diagnostics::stop();
        if (!diagnostics::start(options_)) return false;
        record(Event::ProcessStarted, {{Field::LocalAgentProtocol, protocolVersion_}});
        return true;
    }
    static void close()
    {
        if (status().active) record(Event::ProcessStopping);
        diagnostics::stop();
    }

    ReadOff readOff_;
    StoreOff storeOff_;
    std::mutex mutex_;
    Options options_;
    std::uint64_t protocolVersion_{0U};
    bool ready_{false};
};

} // namespace devour::diagnostics
