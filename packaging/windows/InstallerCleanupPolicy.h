#pragma once
#include <cstdint>

namespace devour::installer {
inline constexpr std::uint32_t provisionerWaitBudgetMs = 600000;
inline bool requiresRollbackInfrastructure(bool removing, bool upgradingProduct) noexcept {
    return !removing || !upgradingProduct;
}
enum class NativeWaitDisposition { Wait, Terminal, RetainedPending };
inline NativeWaitDisposition nativeWaitDisposition(std::uint64_t now,
        std::uint64_t deadline, bool childTerminal, bool jobObserved,
        std::uint32_t activeProcesses) noexcept {
    // A terminal result wins even when observed after the diagnostic deadline.
    if (childTerminal && jobObserved && activeProcesses == 0)
        return NativeWaitDisposition::Terminal;
    // The parent may have exited while its normal console child is draining.
    // The same overall budget covers both; observing a live tail is not a timeout.
    if (now >= deadline)
        return NativeWaitDisposition::RetainedPending;
    return NativeWaitDisposition::Wait;
}
inline bool uninstallFailureCanRollback(bool irreversible, bool durableCommitDebt) noexcept {
    return !irreversible && !durableCommitDebt;
}
inline bool olderThanDays(std::uint64_t now, std::uint64_t lastWrite, unsigned days) noexcept {
    constexpr std::uint64_t day = 24ULL * 60ULL * 60ULL * 10000000ULL;
    return lastWrite != 0 && now >= lastWrite && now - lastWrite >= days * day;
}
}
