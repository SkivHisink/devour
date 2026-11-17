#include "app/BackgroundMemoryGuard.h"
#include "diagnostics/DiagnosticLog.h"

#include <utility>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <psapi.h>
#elif defined(__linux__)
#include <cstdio>
#endif

namespace devour::app {

BackgroundMemoryGuard::BackgroundMemoryGuard(std::function<void()> stopBackgroundWork,
    QObject* parent, Probe probe, const std::uint64_t limitBytes, const bool startTimer)
    : QObject(parent), probe_(probe ? std::move(probe) : Probe{privateBytes}),
      stopBackgroundWork_(std::move(stopBackgroundWork)), limitBytes_(limitBytes)
{
    timer_.setInterval(10000);
    timer_.setTimerType(Qt::CoarseTimer);
    QObject::connect(&timer_, &QTimer::timeout, this, [this] { sampleNow(); });
    if (startTimer) {
        timer_.start();
        sampleNow();
    }
}

void BackgroundMemoryGuard::sampleNow()
{
    if (tripped_ || !applicationActive_) return;
    const auto used = probe_();
    if (!used || *used <= limitBytes_) return;
    tripped_ = true;
    timer_.stop();
    diagnostics::record(diagnostics::Event::MemoryBudgetExceeded, {
        {diagnostics::Field::PrivateBytes, *used},
        {diagnostics::Field::LimitBytes, limitBytes_},
    });
    if (stopBackgroundWork_) stopBackgroundWork_();
}

void BackgroundMemoryGuard::setApplicationActive(const bool active)
{
    if (applicationActive_ == active) return;
    applicationActive_ = active;
    if (!active) { resumeSampling_ = timer_.isActive(); timer_.stop(); }
    else if (!tripped_ && resumeSampling_) { sampleNow(); if (!tripped_) timer_.start(); }
}

std::optional<std::uint64_t> BackgroundMemoryGuard::privateBytes() noexcept
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS_EX counters{};
    counters.cb = sizeof(counters);
    if (GetProcessMemoryInfo(GetCurrentProcess(),
            reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&counters), sizeof(counters))) {
        return static_cast<std::uint64_t>(counters.PrivateUsage);
    }
#elif defined(__linux__)
    // smaps_rollup is bounded kernel metadata for this process; no user paths
    // or contents are traversed. Private bytes excludes shared mappings.
    if (auto* input = std::fopen("/proc/self/smaps_rollup", "r")) {
        char line[256]{};
        unsigned long long total = 0;
        while (std::fgets(line, sizeof(line), input)) {
            unsigned long long kib = 0;
            if (std::sscanf(line, "Private_Clean: %llu kB", &kib) == 1 ||
                std::sscanf(line, "Private_Dirty: %llu kB", &kib) == 1 ||
                std::sscanf(line, "Private_Hugetlb: %llu kB", &kib) == 1) total += kib;
        }
        std::fclose(input);
        return static_cast<std::uint64_t>(total) * 1024U;
    }
#endif
    return std::nullopt;
}

} // namespace devour::app
