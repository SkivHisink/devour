#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardSession.h"

#include <filesystem>
#include <optional>
#include <string>

namespace devour::agent {

enum class WindowsWireGuardSessionOperation {
    Connect = 1,
    Disconnect = 2,
    ReleaseProtection = 3,
};

enum class WindowsWireGuardSessionJournalPhase {
    Prepared = 1,
    Applied = 2,
    Recovered = 3,
    Acknowledged = 4,
};

using WindowsWireGuardConnectionState =
    LocalAgentConnectionState;

struct WindowsWireGuardSessionJournalRecord {
    WindowsWireGuardSessionOperation operation{
        WindowsWireGuardSessionOperation::Connect};
    WindowsWireGuardSessionJournalPhase phase{
        WindowsWireGuardSessionJournalPhase::Prepared};
    WindowsWireGuardConnectionState state{
        WindowsWireGuardConnectionState::Disconnected};
    WindowsWireGuardSessionError result{
        WindowsWireGuardSessionError::RecoveryRequired};
    WindowsWireGuardAdapterError adapterError{
        WindowsWireGuardAdapterError::None};
    std::string idempotencyKey;
    WindowsWireGuardSessionSelection selection;

    [[nodiscard]] bool operator==(
        const WindowsWireGuardSessionJournalRecord&)
        const noexcept = default;
};

enum class WindowsWireGuardSessionJournalError {
    None,
    NotFound,
    InvalidRecord,
    Conflict,
    InvalidTransition,
    StorageFailure,
};

struct WindowsWireGuardSessionJournalLoad {
    std::optional<WindowsWireGuardSessionJournalRecord>
        record;
    WindowsWireGuardSessionJournalError error{
        WindowsWireGuardSessionJournalError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.has_value() &&
            error ==
                WindowsWireGuardSessionJournalError::None;
    }
};

[[nodiscard]] bool
isValidWindowsWireGuardSessionIdempotencyKey(
    WindowsWireGuardSessionOperation operation,
    const std::string& idempotencyKey) noexcept;

[[nodiscard]] bool
isValidWindowsWireGuardSessionJournalRecord(
    const WindowsWireGuardSessionJournalRecord& record)
    noexcept;

class IWindowsWireGuardSessionJournal {
public:
    [[nodiscard]] virtual
    WindowsWireGuardSessionJournalLoad load() = 0;

    [[nodiscard]] virtual
    WindowsWireGuardSessionJournalError prepare(
        WindowsWireGuardSessionOperation operation,
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionSelection&
            selection) = 0;

    [[nodiscard]] virtual
    WindowsWireGuardSessionJournalError markApplied(
        const std::string& idempotencyKey,
        WindowsWireGuardSessionError result,
        WindowsWireGuardAdapterError adapterError,
        WindowsWireGuardConnectionState state) = 0;

    [[nodiscard]] virtual
    WindowsWireGuardSessionJournalError
    markConnectTerminated(
        const std::string& idempotencyKey,
        WindowsWireGuardSessionError result,
        WindowsWireGuardAdapterError adapterError,
        WindowsWireGuardConnectionState state) = 0;

    [[nodiscard]] virtual
    WindowsWireGuardSessionJournalError markRecovered(
        const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual
    WindowsWireGuardSessionJournalError markAcknowledged(
        const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual
    WindowsWireGuardSessionJournalError mirrorPromotedActive(
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionSelection& selection)
    {
        (void)idempotencyKey;
        (void)selection;
        return WindowsWireGuardSessionJournalError::InvalidTransition;
    }

    virtual ~IWindowsWireGuardSessionJournal() = default;
};

class WindowsWireGuardSessionJournal final
    : public IWindowsWireGuardSessionJournal {
public:
    explicit WindowsWireGuardSessionJournal(
        std::filesystem::path rootDirectory);

    [[nodiscard]] WindowsWireGuardSessionJournalLoad
    load() override;
    // Snapshot only: no writer lock, directory creation or ACL resealing.
    [[nodiscard]] WindowsWireGuardSessionJournalLoad loadReadOnly();

    [[nodiscard]] WindowsWireGuardSessionJournalError
    prepare(
        WindowsWireGuardSessionOperation operation,
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionSelection&
            selection) override;

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markApplied(
        const std::string& idempotencyKey,
        WindowsWireGuardSessionError result,
        WindowsWireGuardAdapterError adapterError,
        WindowsWireGuardConnectionState state) override;

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markConnectTerminated(
        const std::string& idempotencyKey,
        WindowsWireGuardSessionError result,
        WindowsWireGuardAdapterError adapterError,
        WindowsWireGuardConnectionState state) override;

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markRecovered(
        const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardSessionJournalError
    markAcknowledged(
        const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardSessionJournalError
    mirrorPromotedActive(
        const std::string& idempotencyKey,
        const WindowsWireGuardSessionSelection& selection) override;

    // Call only after native/network cleanup is proved and the receipt is
    // recovered and acknowledged. The atomic rewrite keeps the V1 record
    // readable by agents that do not know the standby operation key.
    [[nodiscard]] WindowsWireGuardSessionJournalError
    normalizeRecoveredForRollback(const std::string& idempotencyKey);

    [[nodiscard]] std::filesystem::path
    journalPath() const;

private:
    std::filesystem::path rootDirectory_;
};

} // namespace devour::agent

#endif
