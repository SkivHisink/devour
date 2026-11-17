#pragma once

#include "diagnostics/DiagnosticSpan.h"

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <array>
#include <cstddef>
#include <utility>

namespace devour::agent::detail {

// Stack storage only. Helpers add numeric totals to the current operation;
// only its outer scope enqueues rows, never individual components or filters.
class WindowsNativeDiagnosticAccumulator final {
public:
    using Phase = diagnostics::SpanPhase;
    using Clock = diagnostics::SpanClock;

    void start(const std::uint64_t operation) noexcept
    {
        const DWORD error = GetLastError();
        trace_ = diagnostics::currentRequestTrace;
        operation_ = operation;
        started_ = Clock::now();
        SetLastError(error);
    }

    void add(const Phase phase, const Clock::duration duration,
        const std::uint64_t count = 1U) noexcept
    {
        const auto ordinal = static_cast<std::uint64_t>(phase);
        if (ordinal < First || ordinal > Last) return;
        auto& bucket = buckets_[static_cast<std::size_t>(ordinal - First)];
        bucket.duration += duration;
        bucket.count += count;
    }

    void emit(const Phase totalPhase) noexcept
    {
        const DWORD error = GetLastError();
        const auto ended = Clock::now();
        add(totalPhase, ended - started_);
        for (std::size_t index = 0U; index != buckets_.size(); ++index) {
            const auto& bucket = buckets_[index];
            if (bucket.count == 0U) continue;
            diagnostics::record(diagnostics::Event::ConnectPhase, {
                {diagnostics::Field::RequestCorrelation, trace_.correlation},
                {diagnostics::Field::RequestCorrelationHigh, trace_.correlationHigh},
                {diagnostics::Field::Command, trace_.command},
                {diagnostics::Field::SpanPhase, First + index},
                {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(bucket.duration)},
                {diagnostics::Field::ElapsedMicroseconds, diagnostics::spanMicroseconds(ended - trace_.started)},
                {diagnostics::Field::Count, bucket.count},
                {diagnostics::Field::Operation, operation_},
            });
        }
        SetLastError(error);
    }

private:
    static constexpr auto First = static_cast<std::uint64_t>(Phase::ProtectedReadbackDetails);
    static constexpr auto Last = static_cast<std::uint64_t>(Phase::WfpOwnedBlockCandidates);
    struct Bucket { Clock::duration duration{}; std::uint64_t count{}; };
    std::array<Bucket, static_cast<std::size_t>(Last - First + 1U)> buckets_{};
    diagnostics::RequestTrace trace_{.started = Clock::time_point{}};
    Clock::time_point started_{};
    std::uint64_t operation_{};
};

inline thread_local WindowsNativeDiagnosticAccumulator* protectedReadbackDiagnostics = nullptr;
inline thread_local WindowsNativeDiagnosticAccumulator* wfpSweepDiagnostics = nullptr;

class WindowsNativeDiagnosticScope final {
public:
    WindowsNativeDiagnosticScope(WindowsNativeDiagnosticAccumulator*& active,
        const diagnostics::SpanPhase totalPhase, const std::uint64_t operation) noexcept
        : active_(active), previous_(active), totalPhase_(totalPhase)
    {
        if (previous_ == nullptr) {
            accumulator_.start(operation);
            active_ = &accumulator_;
        }
    }
    ~WindowsNativeDiagnosticScope()
    {
        if (previous_ == nullptr) {
            active_ = previous_;
            accumulator_.emit(totalPhase_);
        }
    }
    WindowsNativeDiagnosticScope(const WindowsNativeDiagnosticScope&) = delete;
    WindowsNativeDiagnosticScope& operator=(const WindowsNativeDiagnosticScope&) = delete;
private:
    WindowsNativeDiagnosticAccumulator*& active_;
    WindowsNativeDiagnosticAccumulator* previous_;
    diagnostics::SpanPhase totalPhase_;
    WindowsNativeDiagnosticAccumulator accumulator_;
};

class WindowsNativeDiagnosticTimer final {
public:
    WindowsNativeDiagnosticTimer(WindowsNativeDiagnosticAccumulator* accumulator,
        const diagnostics::SpanPhase phase) noexcept : accumulator_(accumulator), phase_(phase)
    {
        if (accumulator_) {
            const DWORD error = GetLastError();
            started_ = diagnostics::SpanClock::now();
            SetLastError(error);
        }
    }
    ~WindowsNativeDiagnosticTimer()
    {
        if (accumulator_) {
            // Capture the native error before either the clock or enqueueing.
            // In particular, HANDLE-returning helpers retain their error for
            // callers that read GetLastError only after the helper returns.
            const DWORD error = GetLastError();
            accumulator_->add(phase_, diagnostics::SpanClock::now() - started_);
            SetLastError(error);
        }
    }
    WindowsNativeDiagnosticTimer(const WindowsNativeDiagnosticTimer&) = delete;
    WindowsNativeDiagnosticTimer& operator=(const WindowsNativeDiagnosticTimer&) = delete;
private:
    WindowsNativeDiagnosticAccumulator* accumulator_;
    diagnostics::SpanPhase phase_;
    diagnostics::SpanClock::time_point started_{};
};

template<class Function>
decltype(auto) measureWindowsNativeDiagnostic(WindowsNativeDiagnosticAccumulator* accumulator,
    const diagnostics::SpanPhase phase, Function&& function)
{
    if (!accumulator) return std::forward<Function>(function)();
    WindowsNativeDiagnosticTimer timer(accumulator, phase);
    return std::forward<Function>(function)();
}

inline void countWindowsNativeDiagnostic(WindowsNativeDiagnosticAccumulator* accumulator,
    const diagnostics::SpanPhase phase, const std::uint64_t count = 1U) noexcept
{
    if (accumulator) accumulator->add(phase, diagnostics::SpanClock::duration::zero(), count);
}

} // namespace devour::agent::detail
#endif
