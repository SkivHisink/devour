#pragma once

#include "diagnostics/DiagnosticSpan.h"

#include <algorithm>
#include <array>
#include <optional>

namespace devour::diagnostics {

// Buffers only phase/span events on the current thread. Safety and state
// events are published as usual, and exceptions retain the phase detail.
class DiagnosticPhaseBatch final {
public:
    DiagnosticPhaseBatch() noexcept;
    ~DiagnosticPhaseBatch();
    DiagnosticPhaseBatch(const DiagnosticPhaseBatch&) = delete;
    DiagnosticPhaseBatch& operator=(const DiagnosticPhaseBatch&) = delete;
    [[nodiscard]] bool required() const noexcept;
    void discard() noexcept { keep_ = false; }
    // Drops only the timings; phase events that report a change still go out.
    void discardTimings() noexcept { keep_ = false; keepEvents_ = true; }
private:
    bool ownsCapture_;
    bool keep_{true};
    bool keepEvents_{false};
};

// One instance per read command or maintenance operation. Timestamps and
// counters are intentionally excluded from the caller's comparison key.
class PollLog final {
public:
    using Outcome = std::array<std::uint64_t, 19U>;
    enum class PeriodicRecord { SummaryAndDetail, SummaryOnly };

    bool recordDetail(const Outcome& outcome, SpanClock::time_point now,
        SpanClock::duration elapsed, std::uint64_t command, SpanPhase phase = {}, bool force = false,
        PeriodicRecord periodic = PeriodicRecord::SummaryAndDetail) noexcept
    {
        const bool changed = !last_ || *last_ != outcome;
        const bool intervalElapsed = now - since_ >= std::chrono::seconds(60);
        const bool detail = force || changed || (intervalElapsed && periodic == PeriodicRecord::SummaryAndDetail);
        if (!detail) {
            ++count_;
            maximumMicroseconds_ = (std::max)(maximumMicroseconds_, spanMicroseconds(elapsed));
        }
        if (detail || intervalElapsed) {
            if (count_ != 0U) record(Event::PollSummary, {
                {Field::Command, command}, {Field::SpanPhase, static_cast<std::uint64_t>(phase)},
                {Field::Count, count_}, {Field::DurationMicroseconds, maximumMicroseconds_},
                {Field::HealthWindowMilliseconds, static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::milliseconds>(now - since_).count())},
            });
            last_ = outcome;
            since_ = now;
            count_ = 0U;
            maximumMicroseconds_ = 0U;
        }
        return detail;
    }

private:
    std::optional<Outcome> last_;
    SpanClock::time_point since_{};
    std::uint64_t count_{0U};
    std::uint64_t maximumMicroseconds_{0U};
};

} // namespace devour::diagnostics
