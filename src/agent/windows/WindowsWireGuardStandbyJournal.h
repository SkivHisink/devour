#pragma once

#ifdef _WIN32

#include "agent/LocalAgentContract.h"
#include "agent/VpnAdapter.h"

#include <filesystem>
#include <optional>
#include <string>
#include <string_view>

namespace devour::agent {

enum class WindowsWireGuardStandbyOperation : std::uint8_t {
    PrepareReserve = 1,
    DropReserve = 2,
    Promote = 3,
};

enum class WindowsWireGuardStandbyJournalPhase : std::uint8_t {
    Intent = 1,
    FreshnessVerified = 2,
    OldSuspended = 3,
    ReserveCommitted = 4,
    ActivePublished = 5,
    OldDestroyed = 6,
    Acknowledged = 7,
    ReservePreparing = 8,
    ReserveReady = 9,
    DropPrepared = 10,
    DropApplied = 11,
    ProtectedTerminal = 12,
    RolledBack = 13,
};

enum class WindowsWireGuardStandbyJournalError {
    None,
    NotFound,
    InvalidRecord,
    Conflict,
    InvalidTransition,
    StorageFailure,
};

struct WindowsWireGuardStandbyJournalRecord {
    WindowsWireGuardStandbyOperation operation{
        WindowsWireGuardStandbyOperation::Promote};
    WindowsWireGuardStandbyJournalPhase phase{
        WindowsWireGuardStandbyJournalPhase::Intent};
    std::string idempotencyKey;
    std::optional<LocalAgentTunnelIdentity> active;
    std::optional<LocalAgentTunnelIdentity> reserve;
    LocalAgentSessionError result{
        LocalAgentSessionError::None};
    VpnAdapterError adapterError{VpnAdapterError::None};
    bool oldActiveRetained{false};
    bool protectedTerminal{false};
    bool acknowledged{false};
    // Version-1 records represented WireGuard only. Version 2 binds every
    // role to its exact executable protocol as handles are engine-local.
    std::string activeProtocol{"wg_adaptive"};
    std::string reserveProtocol{"wg_adaptive"};

    [[nodiscard]] bool operator==(
        const WindowsWireGuardStandbyJournalRecord&)
        const noexcept = default;
};

struct WindowsWireGuardStandbyJournalLoad {
    std::optional<WindowsWireGuardStandbyJournalRecord>
        record;
    WindowsWireGuardStandbyJournalError error{
        WindowsWireGuardStandbyJournalError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.has_value() &&
            error == WindowsWireGuardStandbyJournalError::None;
    }
};

[[nodiscard]] bool
isValidWindowsWireGuardStandbyJournalRecord(
    const WindowsWireGuardStandbyJournalRecord& record)
    noexcept;

class IWindowsWireGuardStandbyJournal {
public:
    [[nodiscard]] virtual
    WindowsWireGuardStandbyJournalLoad load() = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    prepareReserve(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    prepareReserveForProtocol(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve, std::string_view protocol)
    {
        return protocol == "wg_adaptive" ? prepareReserve(idempotencyKey, reserve)
            : WindowsWireGuardStandbyJournalError::InvalidRecord;
    }

    // A reserve prepare also retains the primary engine's cleanup ownership,
    // even before a promotion needs both complete role identities.
    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    prepareReserveForProtocols(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve, std::string_view activeProtocol,
        std::string_view reserveProtocol)
    {
        return activeProtocol == "wg_adaptive"
            ? prepareReserveForProtocol(idempotencyKey, reserve, reserveProtocol)
            : WindowsWireGuardStandbyJournalError::InvalidRecord;
    }

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markReserveReady(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) = 0;

    // Raises the manifest version of the exact Ready reserve this key prepared.
    // The tunnel itself does not change. A receipt the client has not
    // acknowledged keeps its old identity, so its replay still matches.
    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    rebindReadyReserve(const std::string&, const LocalAgentTunnelIdentity&,
        std::uint64_t)
    {
        return WindowsWireGuardStandbyJournalError::InvalidTransition;
    }

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    prepareDrop(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    prepareDropForProtocol(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve, std::string_view protocol)
    {
        return protocol == "wg_adaptive" ? prepareDrop(idempotencyKey, reserve)
            : WindowsWireGuardStandbyJournalError::InvalidRecord;
    }

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markDropApplied(const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    preparePromotion(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& active,
        const LocalAgentTunnelIdentity& reserve) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    preparePromotionForProtocols(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& active, const LocalAgentTunnelIdentity& reserve,
        std::string_view activeProtocol, std::string_view reserveProtocol)
    {
        return activeProtocol == "wg_adaptive" && reserveProtocol == "wg_adaptive"
            ? preparePromotion(idempotencyKey, active, reserve)
            : WindowsWireGuardStandbyJournalError::InvalidRecord;
    }

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markFreshnessVerified(const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markOldSuspended(const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markReserveCommitted(const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markActivePublished(const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markOldDestroyed(const std::string& idempotencyKey) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markProtectedTerminal(
        const std::string& idempotencyKey,
        LocalAgentSessionError result,
        VpnAdapterError adapterError) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markRolledBack(
        const std::string& idempotencyKey,
        bool oldActiveRetained,
        LocalAgentSessionError result = LocalAgentSessionError::AdapterFailure,
        VpnAdapterError adapterError = VpnAdapterError::None) = 0;

    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markAcknowledged(const std::string& idempotencyKey) = 0;

    // Precondition: the caller has already proven native adapter, network
    // policy and guard cleanup for every active/reserve role recorded here.
    [[nodiscard]] virtual WindowsWireGuardStandbyJournalError
    markRecoveredAfterCleanup() = 0;

    virtual ~IWindowsWireGuardStandbyJournal() = default;
};

class WindowsWireGuardStandbyJournal final
    : public IWindowsWireGuardStandbyJournal {
public:
    explicit WindowsWireGuardStandbyJournal(
        std::filesystem::path rootDirectory);

    [[nodiscard]] WindowsWireGuardStandbyJournalLoad load()
        override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    prepareReserve(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    prepareReserveForProtocol(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve, std::string_view protocol) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    prepareReserveForProtocols(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve, std::string_view activeProtocol,
        std::string_view reserveProtocol) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markReserveReady(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    rebindReadyReserve(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve,
        std::uint64_t manifestVersion) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    prepareDrop(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    prepareDropForProtocol(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& reserve, std::string_view protocol) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markDropApplied(const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    preparePromotion(
        const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& active,
        const LocalAgentTunnelIdentity& reserve) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    preparePromotionForProtocols(const std::string& idempotencyKey,
        const LocalAgentTunnelIdentity& active, const LocalAgentTunnelIdentity& reserve,
        std::string_view activeProtocol, std::string_view reserveProtocol) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markFreshnessVerified(
        const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markOldSuspended(const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markReserveCommitted(
        const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markActivePublished(
        const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markOldDestroyed(const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markProtectedTerminal(
        const std::string& idempotencyKey,
        LocalAgentSessionError result,
        VpnAdapterError adapterError) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markRolledBack(
        const std::string& idempotencyKey,
        bool oldActiveRetained,
        LocalAgentSessionError result = LocalAgentSessionError::AdapterFailure,
        VpnAdapterError adapterError = VpnAdapterError::None) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markAcknowledged(const std::string& idempotencyKey) override;

    [[nodiscard]] WindowsWireGuardStandbyJournalError
    markRecoveredAfterCleanup() override;

    [[nodiscard]] std::filesystem::path journalPath() const;

    [[nodiscard]] static WindowsWireGuardStandbyJournalError
    finalizeCleanupForDowngrade(
        const std::filesystem::path& rootDirectory);

private:
    std::filesystem::path rootDirectory_;
};

} // namespace devour::agent

#endif
