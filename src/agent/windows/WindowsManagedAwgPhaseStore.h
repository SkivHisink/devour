#pragma once
#ifdef _WIN32
#include "agent/AgentManagedAwgContract.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"
#include <memory>
#include <mutex>
#include <cstdint>

namespace devour::agent {
enum class WindowsManagedAwgStoreError { None, NotFound, InvalidRecord, StorageFailure, Conflict };
enum class WindowsManagedAwgNativeRootAdmission { Existing, Missing, Refused };
enum class WindowsManagedAwgNativeDirectory { Missing, Private, InheritedPrivate, Refused };
// Narrow native boundary shared by admission/initialization and their tests.
// Observation is read-only; creation must retain the existing private-parent
// and exact legacy-descriptor checks of ensureWindowsPrivateStateDirectory.
class IWindowsManagedAwgPhaseRootIo {
public:
    virtual WindowsManagedAwgNativeDirectory directory(const std::filesystem::path&, std::uint32_t& win32Error) noexcept = 0;
    virtual bool knownNamespace(const std::filesystem::path&) noexcept = 0;
    virtual bool ensurePrivateDirectory(const std::filesystem::path&) noexcept = 0;
    virtual ~IWindowsManagedAwgPhaseRootIo() = default;
};
struct WindowsManagedAwgPhaseLoad {
    std::optional<AgentManagedAwgJournalRecord> record;
    std::uint64_t generationFloor{0U};
    WindowsManagedAwgStoreError error{WindowsManagedAwgStoreError::None};
    // A valid one-write-ahead record is cleanup authority only, never launch.
    bool interruptedWrite{false};
    [[nodiscard]] bool loaded() const noexcept { return record && error == WindowsManagedAwgStoreError::None; }
};
class IWindowsManagedAwgPhaseStore {
public:
    [[nodiscard]] virtual WindowsManagedAwgPhaseLoad load() noexcept = 0;
    [[nodiscard]] virtual WindowsManagedAwgStoreError prepare(const AgentManagedAwgStartRequest&) noexcept = 0;
    [[nodiscard]] virtual WindowsManagedAwgStoreError replace(const AgentManagedAwgJournalRecord& expected,
        AgentManagedAwgJournalRecord next) noexcept = 0;
    virtual ~IWindowsManagedAwgPhaseStore() = default;
};
class WindowsManagedAwgPhaseStore final : public IWindowsManagedAwgPhaseStore {
public:
    explicit WindowsManagedAwgPhaseStore(std::filesystem::path identityDirectory);
    explicit WindowsManagedAwgPhaseStore(std::shared_ptr<IWindowsProtectionStateFileIo>);
    WindowsManagedAwgPhaseStore(std::filesystem::path identityDirectory,
        std::shared_ptr<IWindowsProtectionStateFileIo>, std::shared_ptr<IWindowsManagedAwgPhaseRootIo>);
    [[nodiscard]] WindowsManagedAwgPhaseLoad load() noexcept override;
    [[nodiscard]] WindowsManagedAwgStoreError prepare(const AgentManagedAwgStartRequest&) noexcept override;
    [[nodiscard]] WindowsManagedAwgStoreError replace(const AgentManagedAwgJournalRecord&, AgentManagedAwgJournalRecord) noexcept override;
    [[nodiscard]] static WindowsManagedAwgPhaseLoad readOnlySnapshot(const std::filesystem::path&) noexcept;
    [[nodiscard]] static WindowsManagedAwgNativeRootAdmission admitNativeRoot(
        const std::filesystem::path& identityDirectory, std::uint32_t* win32Error = nullptr) noexcept;
    [[nodiscard]] static WindowsManagedAwgNativeRootAdmission admitNativeRoot(
        const std::filesystem::path& identityDirectory, IWindowsManagedAwgPhaseRootIo&,
        std::uint32_t* win32Error = nullptr) noexcept;
private:
    bool initializeNativeRoot();
    WindowsManagedAwgPhaseLoad loadLocked();
    WindowsManagedAwgStoreError writeLocked(AgentManagedAwgJournalRecord);
    std::shared_ptr<IWindowsProtectionStateFileIo> io_;
    std::optional<std::filesystem::path> nativeRoot_;
    std::shared_ptr<IWindowsManagedAwgPhaseRootIo> rootIo_;
    std::mutex mutex_;
};
} // namespace devour::agent
#endif
