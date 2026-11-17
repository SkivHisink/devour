#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardNetworkPolicy.h"

#include <cstdint>
#include <filesystem>
#include <functional>

namespace devour::agent {

// Separate from per-tunnel leg journals: bypass routes may be shared by active
// and reserve legs, and live on an unrelated physical interface.
class WindowsBypassRouteJournal final : public IWindowsBypassRouteJournal {
public:
    explicit WindowsBypassRouteJournal(std::filesystem::path rootDirectory);
    [[nodiscard]] std::optional<std::vector<WindowsBypassRouteReceipt>> load() override;
    [[nodiscard]] bool replace(const std::vector<WindowsBypassRouteReceipt>& expected,
        const std::vector<WindowsBypassRouteReceipt>& desired) override;
private:
    [[nodiscard]] std::optional<std::vector<WindowsBypassRouteReceipt>> loadLocked();
    std::filesystem::path rootDirectory_;
};

// Per-call, in-process diagnostics only. Never serialized or accepted as
// cleanup authority; the original clear error remains the decision surface.
enum class WindowsWireGuardNetworkJournalClearSite : std::uint8_t {
    None, PreDeleteValidation, Disposition, TargetConfirmation, PostDeleteValidation,
};
struct WindowsWireGuardNetworkJournalClearDiagnostics {
    WindowsWireGuardNetworkJournalClearSite site{WindowsWireGuardNetworkJournalClearSite::None};
    WindowsWireGuardNetworkJournalLoadFailureStage loadStage{WindowsWireGuardNetworkJournalLoadFailureStage::None};
};

struct WindowsWireGuardNetworkJournalReadOnlySnapshot {
    WindowsWireGuardNetworkJournalLoad state;
    std::uint32_t win32Error{0U};
};

// The caller holds the journal writer lock. Re-read only transient full-
// namespace failures within a fixed budget; never mutate before the callback
// supplies a fully valid snapshot. Other failures and persistent debt remain
// errors. The callback must perform read-only loadLocked-equivalent validation.
[[nodiscard]] WindowsWireGuardNetworkJournalLoad loadWindowsWireGuardNetworkJournalForMutation(
    const std::function<WindowsWireGuardNetworkJournalLoad()>& readLocked) noexcept;

// Post-disposition proof only: two complete valid namespace snapshots must
// exclude the target leg. Bounded unreadable-name/read observations reset the
// proof; persistent debt, corruption and any target reappearance fail closed.
[[nodiscard]] WindowsWireGuardNetworkJournalError confirmClearedWindowsWireGuardNetworkJournal(
    IWindowsWireGuardNetworkJournal& journal, std::uint64_t interfaceLuid,
    WindowsWireGuardNetworkJournalClearDiagnostics& diagnostics) noexcept;

// Explicit global protection-release proof, not a general journal-read retry.
// No unknown file or record is ignored; persistent debt stays fail-closed.
// Two successful snapshots are read immediately; only transient failures
// back off. An optional retry waiter permits deterministic scheduling tests.
[[nodiscard]] bool confirmEmptyWindowsWireGuardNetworkJournal(
    IWindowsWireGuardNetworkJournal& journal,
    const std::function<void()>& waitForRetry = {}) noexcept;

class WindowsWireGuardNetworkJournal final
    : public IWindowsWireGuardNetworkJournal {
public:
    explicit WindowsWireGuardNetworkJournal(
        std::filesystem::path rootDirectory);

    [[nodiscard]] WindowsWireGuardNetworkJournalLoad
    load() override;

    // Does not create directories/locks, seal inherited ACLs or publish files.
    // No cleanup authority is granted by an unlocked inspection snapshot.
    [[nodiscard]] WindowsWireGuardNetworkJournalReadOnlySnapshot
    readOnlySnapshot() noexcept;

    [[nodiscard]] WindowsWireGuardNetworkJournalError
    save(
        const WindowsWireGuardNetworkJournalRecord&
            record) override;

    [[nodiscard]] WindowsWireGuardNetworkJournalError
    clear(const WindowsWireGuardNetworkJournalRecord& expectedRecord) override;

    [[nodiscard]] WindowsWireGuardNetworkJournalError clearWithDiagnostics(
        const WindowsWireGuardNetworkJournalRecord& expectedRecord,
        WindowsWireGuardNetworkJournalClearDiagnostics& diagnostics);

    // One file per leg. A shared file would have to be rewritten whole to add
    // the second leg, and a torn rewrite would lose the leg already carrying
    // traffic.
    [[nodiscard]] std::filesystem::path journalPath(
        std::uint64_t interfaceLuid) const;

private:
    // Caller holds JournalLock. The same full namespace/record validation
    // precedes destructive clear and ordinary reads.
    [[nodiscard]] WindowsWireGuardNetworkJournalLoad loadLocked(
        bool readOnly = false, std::uint32_t* nativeError = nullptr);
    std::filesystem::path rootDirectory_;
};

} // namespace devour::agent

#endif
