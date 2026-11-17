#pragma once
#include <atomic>
#include <memory>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <vector>

namespace devour::agent {

#ifdef _WIN32
// In-memory descriptor validation; no filesystem, registry, DPAPI or WFP IO.
[[nodiscard]] bool validWindowsProtectionStateSecurityDescriptor(const void*) noexcept;
#endif

enum class WindowsProtectionStateFile : std::uint8_t {
    Record = 1,
    Floor = 2,
    OwnerStop = 3,
    ReplacementSession = 4,
};

enum class WindowsProtectionStateFileIoError : std::uint8_t {
    None = 0,
    NotFound = 1,
    Unavailable = 2,
    ReparseDetected = 3,
    Oversize = 4,
    StorageFailure = 5,
    LockFailure = 6,
};

enum class WindowsProtectionStateReadOperation : std::uint8_t {
    None, Lock, Ancestors, ParentPath, IdentityDirectory, StateDirectory,
    Open, ObjectMetadata, Size, Read, Unprotect, PlaintextSize
};
struct WindowsProtectionStateReadDiagnostic {
    WindowsProtectionStateReadOperation operation{WindowsProtectionStateReadOperation::None};
    std::uint32_t win32Error{};
};

struct WindowsProtectionStateFileRead {
    std::vector<std::uint8_t> bytes;
    WindowsProtectionStateFileIoError error{WindowsProtectionStateFileIoError::None};
    WindowsProtectionStateReadDiagnostic diagnostic{};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == WindowsProtectionStateFileIoError::None;
    }
};

struct WindowsProtectionPublicationControl {
    std::atomic<bool> journalLeaseKnown{false};
    std::atomic<unsigned> unknownPublicationDebt{0U};
    std::atomic<std::uint64_t> unknownPublicationEpoch{0U};
};

class IWindowsProtectionStateFileIo {
public:
    [[nodiscard]] virtual WindowsProtectionStateFileIoError lock() = 0;
    // A successful observation-only lock is not a retained writer lease.
    [[nodiscard]] virtual bool retainsJournalLease() const noexcept { return false; }
    [[nodiscard]] WindowsProtectionPublicationControl& publicationControl() noexcept { return publicationControl_; }
    [[nodiscard]] virtual WindowsProtectionStateFileRead readProtected(
        WindowsProtectionStateFile file,
        std::size_t maximumBytes) = 0;
    [[nodiscard]] virtual WindowsProtectionStateFileIoError writeAtomicProtected(
        WindowsProtectionStateFile file,
        std::span<const std::uint8_t> plaintext) = 0;
    // A separate authenticated owner-Stop publication. It must remain usable
    // while an ordinary journal write holds its writer lease or is stalled.
    [[nodiscard]] virtual WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t)
    { return {.error = WindowsProtectionStateFileIoError::NotFound}; }
    [[nodiscard]] virtual WindowsProtectionStateFileIoError writeOwnerStopProtected(std::span<const std::uint8_t>)
    { return WindowsProtectionStateFileIoError::Unavailable; }
    [[nodiscard]] virtual WindowsProtectionStateFileRead readReplacementSessionProtected(std::size_t)
    { return {.error = WindowsProtectionStateFileIoError::NotFound}; }
    [[nodiscard]] virtual WindowsProtectionStateFileIoError writeReplacementSessionProtected(std::span<const std::uint8_t>)
    { return WindowsProtectionStateFileIoError::Unavailable; }
    virtual ~IWindowsProtectionStateFileIo() = default;
private:
    WindowsProtectionPublicationControl publicationControl_;
};

class WindowsProtectionStateFileIo final : public IWindowsProtectionStateFileIo {
public:
    explicit WindowsProtectionStateFileIo(std::filesystem::path identityDirectory);

    [[nodiscard]] WindowsProtectionStateFileIoError lock() override;
    [[nodiscard]] bool retainsJournalLease() const noexcept override { return locked_; }
    [[nodiscard]] WindowsProtectionStateFileRead readProtected(
        WindowsProtectionStateFile file,
        std::size_t maximumBytes) override;
    // C12 read-only snapshot while the service owns its writer lock. The
    // store's separate floor/digest must still agree; incomplete writes fail.
    // This grants no write/recovery/initialization authority.
    [[nodiscard]] WindowsProtectionStateFileRead readOnlySnapshotProtected(
        WindowsProtectionStateFile file, std::size_t maximumBytes);
    [[nodiscard]] WindowsProtectionStateFileIoError writeAtomicProtected(
        WindowsProtectionStateFile file,
        std::span<const std::uint8_t> plaintext) override;
    [[nodiscard]] WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximumBytes) override;
    [[nodiscard]] WindowsProtectionStateFileIoError writeOwnerStopProtected(std::span<const std::uint8_t> plaintext) override;
    [[nodiscard]] WindowsProtectionStateFileRead readReplacementSessionProtected(std::size_t maximumBytes) override;
    [[nodiscard]] WindowsProtectionStateFileIoError writeReplacementSessionProtected(std::span<const std::uint8_t> plaintext) override;

    ~WindowsProtectionStateFileIo() override;

    [[nodiscard]] const std::filesystem::path& identityDirectory() const noexcept;
    [[nodiscard]] std::filesystem::path stateDirectory() const;
    [[nodiscard]] std::filesystem::path filePath(WindowsProtectionStateFile file) const;

private:
    WindowsProtectionStateFileRead readProtectedImpl(WindowsProtectionStateFile,std::size_t,bool requireLock);
    WindowsProtectionStateFileIoError writeAtomicProtectedImpl(WindowsProtectionStateFile,std::span<const std::uint8_t>,bool requireLock);
    std::filesystem::path identityDirectory_;
    std::shared_ptr<void> lockParent_;
    void* lockHandle_{nullptr};
    bool locked_{false};
};

// Observation only while the service retains its writer lease. The ordinary
// store reader still validates floor/record digests and interrupted snapshots;
// this adapter removes only the authority to lock, create, repair or publish.
// Source must expose the native readOnlySnapshotProtected contract explicitly.
template<class SnapshotSource>
class WindowsProtectionStateSnapshotIo final : public IWindowsProtectionStateFileIo {
public:
    explicit WindowsProtectionStateSnapshotIo(SnapshotSource& source) noexcept : source_(source) {}
    [[nodiscard]] WindowsProtectionStateFileIoError lock() override
    { return WindowsProtectionStateFileIoError::None; }
    [[nodiscard]] WindowsProtectionStateFileRead readProtected(
        WindowsProtectionStateFile file, std::size_t maximumBytes) override
    { return source_.readOnlySnapshotProtected(file, maximumBytes); }
    [[nodiscard]] WindowsProtectionStateFileIoError writeAtomicProtected(
        WindowsProtectionStateFile, std::span<const std::uint8_t>) override
    { return WindowsProtectionStateFileIoError::LockFailure; }
    [[nodiscard]] WindowsProtectionStateFileRead readOwnerStopProtected(const std::size_t maximumBytes) override
    { return source_.readOwnerStopProtected(maximumBytes); }
private:
    SnapshotSource& source_;
};

} // namespace devour::agent

