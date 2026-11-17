#pragma once
#include <QtGlobal>
#include <cstddef>
#include <cstdint>
#include <functional>

namespace devour::runtime {
enum class DrainPhase { Running, Draining, Flushed, TimedOut, FlushFailed };
struct MaintenanceHooks {
    std::function<void()> freeze;
    std::function<std::size_t()> outstanding;
    // Must verify the exact current desired state AND ledger are committed.
    // A successful stale checkpoint is not a completed drain.
    std::function<bool()> flush;
};
// Owner-thread policy. Never exits the host, releases A3, performs Stop or
// unfreezes admission. Even a completed/timed-out drain retains the Stop lane.
class WindowsRuntimeMaintenance final {
public:
    explicit WindowsRuntimeMaintenance(MaintenanceHooks,qint64 boundMs=2000);
    void beginDrain(qint64 monotonicMs);
    void pump(qint64 monotonicMs);
    void dirty();
    [[nodiscard]] DrainPhase phase() const noexcept { return phase_; }
    [[nodiscard]] bool frozen() const noexcept { return phase_!=DrainPhase::Running; }
    [[nodiscard]] bool timedOut() const noexcept { return timedOut_; }
private:
    MaintenanceHooks hooks_;
    qint64 boundMs_{}, deadline_{}, lastNow_{};
    std::uint64_t dirtyEpoch_{};
    DrainPhase phase_{DrainPhase::Running};
    bool timedOut_{}, pumping_{}, freezeSucceeded_{};
};
}
