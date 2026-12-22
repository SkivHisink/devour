#pragma once

#include "agent/ProtectionState.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"

#include <atomic>
#include <cstdint>
#include <memory>
#include <functional>
#include <optional>

namespace devour::agent {

enum class WindowsProtectionStateStoreError : std::uint8_t {
    None = 0,
    NotFound = 1,
    Unavailable = 2,
    StampConflict = 3,
    CodecInvalid = 4,
    RecoveryRequired = 5,
    ReadbackMismatch = 6,
    FloorOverflow = 7,
};

struct WindowsProtectionStateStamp {
    std::uint64_t generationFloor{0U};
    std::uint64_t revision{0U};
    protection::Digest32 recordDigest{};

    [[nodiscard]] bool operator==(const WindowsProtectionStateStamp&) const noexcept = default;
};

enum class WindowsProtectionStateLoadIssue : std::uint8_t {
    None, Lock, FloorRead, RecordRead, FloorCodec, FloorIncomplete,
    RecordCodec, RecordDigest, GenerationFloor
};

// Published only by the incoming installer BEFORE the old service stops.
// Binds its exact live locator to an already accepted signed stage successor.
// The original capsule JournalRecord remains unchanged for revocation checks.
struct WindowsProtectionReplacementSelection {
    protection::Digest32 originalLocatorDigest{};
    protection::SelectionReference refreshedSelection{};
    [[nodiscard]] bool operator==(const WindowsProtectionReplacementSelection&) const noexcept = default;
};
[[nodiscard]] protection::Digest32 windowsProtectionReplacementProofBinding(
    const protection::SelectionReference&);

struct WindowsProtectionStateLoadResult {
    std::optional<protection::JournalRecord> record;
    std::optional<WindowsProtectionStateStamp> stamp;
    WindowsProtectionStateStoreError error{WindowsProtectionStateStoreError::None};
    WindowsProtectionStateLoadIssue issue{WindowsProtectionStateLoadIssue::None};
    std::optional<WindowsProtectionReplacementSelection> replacementSelection;

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.has_value() && stamp.has_value() && error == WindowsProtectionStateStoreError::None;
    }
};

struct WindowsProtectionStateSaveResult {
    std::optional<WindowsProtectionStateStamp> stamp;
    WindowsProtectionStateStoreError error{WindowsProtectionStateStoreError::None};
    // Authority could not be authenticated/read, including a readback after
    // publication. Runtime callers must preserve native state and reconcile;
    // a storage-write failure alone does not carry this restriction.
    bool authorityReadFailed{false};

    [[nodiscard]] bool saved() const noexcept
    {
        return stamp.has_value() && error == WindowsProtectionStateStoreError::None;
    }
};

// The interval covers the connection's durable authority and a mutation that
// may already have reserved its next generation when Stop bypasses that writer.
// A newer accepted user Connect is outside the interval and must not be stopped.
struct WindowsProtectionStopTombstone {
    protection::Generation earliestConnection{};
    protection::Generation latestConnection{};
    protection::JournalRecord releasedRecord{};
    // Startup can accept an authenticated open-only Stop while the journal is
    // unreadable. Its separate leaf retains that request across a crash and
    // binds it to the same principal's authenticated journal before restoration.
    // The authenticated floor captured before enqueue is the durable ceiling
    // this unbound request may bind to. A later accepted Connect raises it
    // first and supersedes even bytes committed by an older process. With no
    // known floor, a distinct leased format is allowed only while the actual
    // retained journal writer lease and shared in-flight debt prevent any new
    // Start from overtaking that writer. Without either proof it is RAM debt.
    bool pendingJournalBinding{false};
    std::optional<std::uint64_t> pendingBindingFloor;
    bool pendingBindingLeased{false};

    [[nodiscard]] bool matches(const protection::JournalRecord& record) const noexcept;
};

struct WindowsProtectionStopLoadResult {
    std::optional<WindowsProtectionStopTombstone> tombstone;
    WindowsProtectionStateStoreError error{WindowsProtectionStateStoreError::None};
};

// Exact terminal Normal request proof, including its original reconnect
// receipt identity. The independent release leaf can carry this certificate
// when the admitted monotonic deadline expires during main-journal uncertainty.
[[nodiscard]] bool windowsProtectionNormalTerminalRelease(const protection::JournalRecord& record) noexcept;

class WindowsProtectionUnknownPublicationDebt final {
public:
    explicit WindowsProtectionUnknownPublicationDebt(std::shared_ptr<IWindowsProtectionStateFileIo> io) noexcept;
    ~WindowsProtectionUnknownPublicationDebt();
    void release() noexcept;
    [[nodiscard]] bool active() const noexcept;
    [[nodiscard]] bool tryClaimWriter() noexcept;
private:
    std::shared_ptr<IWindowsProtectionStateFileIo> io_;
    std::atomic<bool> released_{false};
    std::atomic<bool> writerClaimed_{false};
};

class WindowsProtectionStateStore final {
public:
    explicit WindowsProtectionStateStore(IWindowsProtectionStateFileIo& io) noexcept;
    explicit WindowsProtectionStateStore(std::shared_ptr<IWindowsProtectionStateFileIo> io) noexcept;
    [[nodiscard]] std::shared_ptr<WindowsProtectionStateStore> sharedPublicationStore() const;
    // The production service configures these before sharing the store. A
    // read-only observer or independently queued Stop writer has no mailbox.
    void setOfflineOwnerStopMailbox(
        std::function<std::optional<protection::Generation>(const protection::JournalRecord&)> read,
        std::function<void(const protection::JournalRecord&)> publish);
    [[nodiscard]] std::optional<protection::Generation> offlineOwnerStop(const protection::JournalRecord&) const;
    // Captured by successful journal reads/publications, including a readable
    // floor with an unreadable record. Reading this cache performs no IO.
    [[nodiscard]] std::optional<std::uint64_t> lastAuthenticatedFloor() const noexcept;
    [[nodiscard]] bool hasRetainedJournalLease() const noexcept;
    [[nodiscard]] std::shared_ptr<WindowsProtectionUnknownPublicationDebt> acquireUnknownPublicationDebt();
    [[nodiscard]] bool hasUnknownPublicationDebt() const noexcept;

    [[nodiscard]] WindowsProtectionStateLoadResult load();
    // Validate the same committed/prepared authority without publishing its
    // authenticated interrupted write. Intended for read-only bootstrap views.
    [[nodiscard]] WindowsProtectionStateLoadResult loadReadOnly();

    [[nodiscard]] WindowsProtectionStateSaveResult saveRecord(
        const protection::JournalRecord& record,
        const std::optional<WindowsProtectionStateStamp>& expected);

    [[nodiscard]] WindowsProtectionStateSaveResult commitRecovery(
        const protection::JournalRecord& recoveredRecord,
        const WindowsProtectionStateStamp& existingFloor);

    // These calls never acquire the journal lease. The protected IO adapter
    // authenticates a separate leaf and uses atomic write/rename publication.
    // Loading additionally authenticates its generation against the monotonic
    // floor: a newer durable Connect supersedes an unretired Stop leaf. Call
    // load() first to establish the protected journal reader's lease; failure
    // to read that floor never grants Stop authority.
    [[nodiscard]] WindowsProtectionStopLoadResult loadOwnerStop();
    // Optional publication detail distinguishes a transient storage-write
    // failure from reparse/size/codec rejection without changing error mapping.
    [[nodiscard]] WindowsProtectionStateStoreError writeOwnerStop(const WindowsProtectionStopTombstone& tombstone,
        WindowsProtectionStateFileIoError* publicationError = nullptr);
    // Retirement is itself an authenticated atomic publication, not a delete.
    [[nodiscard]] WindowsProtectionStateStoreError retireOwnerStop();

    // Installer-only handoff. The separate protected leaf can be published
    // while an immutable older service still owns the journal writer lease.
    [[nodiscard]] WindowsProtectionStateStoreError saveReplacementSession(
        const std::optional<protection::JournalRecord>& record,
        const std::optional<WindowsProtectionReplacementSelection>& successor = std::nullopt);
    [[nodiscard]] WindowsProtectionStateLoadResult loadReplacementSession();
    [[nodiscard]] WindowsProtectionStateStoreError validateReplacementSessionBeforeCleanup(
        const protection::JournalRecord& current);
    // Called only after verified internal replacement cleanup. Rechecks Stop,
    // owner, request lineage and the durable consumed-generation floor.
    [[nodiscard]] WindowsProtectionStateSaveResult restoreReplacementSession();

private:
    void rememberAuthenticatedFloor(const std::optional<WindowsProtectionStateStamp>&) noexcept;
    void publishOfflineOwnerScope(const protection::JournalRecord&) const noexcept;
    void rememberJournalLease() noexcept;
    std::atomic<std::uint64_t> authenticatedFloor_{0U};
    std::atomic<bool> hasAuthenticatedFloor_{false};
    std::shared_ptr<IWindowsProtectionStateFileIo> ioOwner_;
    IWindowsProtectionStateFileIo& io_;
    std::function<std::optional<protection::Generation>(const protection::JournalRecord&)> readOfflineStop_;
    std::function<void(const protection::JournalRecord&)> publishOfflineScope_;
};

} // namespace devour::agent
