#include "agent/windows/WindowsStandbyRollbackCleanup.h"

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardNetworkJournal.h"

#include <algorithm>
#include <utility>
#include <vector>

namespace devour::agent {
bool removeWindowsLegacyNamespaceOwnedGuard(const bool elevatedAdministrator,
    const bool servicesStopped, const std::function<bool()>& removeExactlyOwnedLivePolicy) noexcept
{
    if (!elevatedAdministrator || !servicesStopped || !removeExactlyOwnedLivePolicy) return false;
    try { return removeExactlyOwnedLivePolicy(); } catch (...) { return false; }
}

namespace {

[[nodiscard]] bool dependenciesPresent(
    const WindowsStandbyRollbackCleanupDependencies& dependencies) noexcept
{
    return dependencies.environmentReady &&
        dependencies.wireGuardAvailable &&
        dependencies.recoverWireGuard &&
        dependencies.loadStandbyJournal &&
        dependencies.finalizeStandbyJournal &&
        dependencies.loadNetworkJournal &&
        dependencies.loadSessionJournal &&
        dependencies.markSessionRecovered &&
        dependencies.markSessionAcknowledged &&
        dependencies.normalizeSessionForRollback &&
        dependencies.recoverChildBackends[0] && dependencies.recoverChildBackends[1] &&
        dependencies.recoverChildBackends[2] &&
        dependencies.confirmAllNetworkJournalsEmpty &&
        dependencies.removeOwnedWfpPolicy;
}

[[nodiscard]] bool needsAdapterProof(
    const WindowsWireGuardStandbyJournalLoad& standby,
    const WindowsWireGuardNetworkJournalLoad& network,
    const WindowsWireGuardSessionJournalLoad& session) noexcept
{
    // V1 roles decode as WG. Only a complete, valid protocol-bound record
    // can establish that every role belongs to another engine; incomplete
    // records and unattributed shared network debt still need WG recovery.
    const bool nonWireGuardRoles = standby.loaded() &&
        isValidWindowsWireGuardStandbyJournalRecord(*standby.record) &&
        standby.record->activeProtocol != "wg_adaptive" &&
        (!standby.record->reserve || standby.record->reserveProtocol != "wg_adaptive");
    const bool promotionReceipt = session.loaded() &&
        session.record->operation == WindowsWireGuardSessionOperation::Connect &&
        session.record->idempotencyKey.starts_with("promote-standby:");
    // The legacy session mirror does not carry a protocol. Its exact WAL
    // operation and selection can attribute it to a non-WG role; a standalone
    // or mismatched mirror retains the conservative legacy requirement.
    const bool attributedNonWireGuardReceipt = nonWireGuardRoles && promotionReceipt &&
        standby.record->operation == WindowsWireGuardStandbyOperation::Promote &&
        standby.record->idempotencyKey == session.record->idempotencyKey &&
        ((standby.record->active && standby.record->active->selection == session.record->selection) ||
            (standby.record->reserve && standby.record->reserve->selection == session.record->selection));
    return (standby.loaded() && !nonWireGuardRoles) ||
        (network.loaded() && !network.records.empty()) ||
        (promotionReceipt && !attributedNonWireGuardReceipt);
}

} // namespace

bool confirmEmptyWindowsRollbackNetworkJournals(
    const std::filesystem::path& identityDirectory) noexcept
{
    try {
        for (const auto& directory : {
                 identityDirectory,
                 identityDirectory / L"xray-network",
                 identityDirectory / L"openvpn-network",
                 identityDirectory / L"openvpn-lan-network"}) {
            WindowsWireGuardNetworkJournal journal(directory);
            if (!confirmEmptyWindowsWireGuardNetworkJournal(journal)) {
                return false;
            }
        }
        return true;
    } catch (...) {
        return false;
    }
}

WindowsStandbyRollbackCleanupResult prepareWindowsStandbyRollbackState(
    const WindowsStandbyRollbackCleanupDependencies& dependencies) noexcept
{
    WindowsStandbyRollbackCleanupResult result;
    try {
        if (!dependenciesPresent(dependencies)) {
            result.error =
                WindowsStandbyRollbackCleanupError::InvalidEnvironment;
            return result;
        }
        if (!dependencies.environmentReady()) {
            result.error =
                WindowsStandbyRollbackCleanupError::ServiceBarrierFailed;
            return result;
        }

        const auto standby = dependencies.loadStandbyJournal();
        if (standby.error != WindowsWireGuardStandbyJournalError::NotFound &&
            !standby.loaded()) {
            result.error =
                WindowsStandbyRollbackCleanupError::StandbyJournalFailure;
            result.standbyJournalError = standby.error;
            return result;
        }
        result.standbyJournalPresent = standby.loaded();

        auto network = dependencies.loadNetworkJournal();
        if (!network.loaded()) {
            result.error =
                WindowsStandbyRollbackCleanupError::NetworkJournalFailure;
            result.networkJournalError = network.error;
            return result;
        }
        result.networkCleanupRequired = !network.records.empty();

        const auto session = dependencies.loadSessionJournal();
        if (session.error != WindowsWireGuardSessionJournalError::NotFound &&
            !session.loaded()) {
            result.error = WindowsStandbyRollbackCleanupError::
                LegacySessionJournalFailure;
            result.sessionJournalError = session.error;
            return result;
        }
        result.legacySessionJournalPresent = session.loaded();

        const bool backendRequired = dependencies.requireWireGuardRecovery ||
            needsAdapterProof(standby, network, session);
        if (backendRequired && !dependencies.wireGuardAvailable()) {
            result.error =
                WindowsStandbyRollbackCleanupError::WireGuardUnavailable;
            return result;
        }

        if (backendRequired) {
            const auto recovered = dependencies.recoverWireGuard();
            if (!recovered.succeeded()) {
                result.error = WindowsStandbyRollbackCleanupError::
                    AdapterRecoveryFailure;
                result.adapterError = recovered.error;
                return result;
            }
            result.adapterRecovered = true;
            network = dependencies.loadNetworkJournal();
            if (!network.loaded() || !network.records.empty()) {
                result.error = WindowsStandbyRollbackCleanupError::
                    NetworkJournalFailure;
                result.networkJournalError = network.error;
                result.networkCleanupRequired =
                    network.loaded() && !network.records.empty();
                return result;
            }
            result.networkCleanupRequired = false;
        }

        if (standby.loaded()) {
            std::vector<std::string_view> recoveredProtocols;
            for (const auto& role : {
                     std::pair{standby.record->active.has_value() ||
                             standby.record->operation == WindowsWireGuardStandbyOperation::PrepareReserve ||
                             standby.record->operation == WindowsWireGuardStandbyOperation::DropReserve,
                         std::string_view(standby.record->activeProtocol)},
                     std::pair{standby.record->reserve.has_value(), std::string_view(standby.record->reserveProtocol)}}) {
                if (!role.first || role.second == "wg_adaptive" ||
                    std::ranges::find(recoveredProtocols, role.second) != recoveredProtocols.end()) continue;
                if (!dependencies.environmentReady() || !dependencies.recoverProtocol) {
                    result.error = WindowsStandbyRollbackCleanupError::AdapterRecoveryFailure;
                    result.adapterError = VpnAdapterError::BackendUnavailable;
                    return result;
                }
                const auto recovered = dependencies.recoverProtocol(role.second);
                if (!recovered.succeeded()) {
                    result.error = WindowsStandbyRollbackCleanupError::AdapterRecoveryFailure;
                    result.adapterError = recovered.error;
                    return result;
                }
                recoveredProtocols.push_back(role.second);
            }
        }

        if (session.loaded()) {
            auto journalError = dependencies.markSessionRecovered(
                session.record->idempotencyKey);
            if (journalError != WindowsWireGuardSessionJournalError::None) {
                result.error = WindowsStandbyRollbackCleanupError::
                    LegacySessionJournalFailure;
                result.sessionJournalError = journalError;
                return result;
            }
            journalError = dependencies.markSessionAcknowledged(
                session.record->idempotencyKey);
            if (journalError != WindowsWireGuardSessionJournalError::None) {
                result.error = WindowsStandbyRollbackCleanupError::
                    LegacySessionJournalFailure;
                result.sessionJournalError = journalError;
                return result;
            }
            result.legacySessionAcknowledged = true;
            journalError = dependencies.normalizeSessionForRollback(
                session.record->idempotencyKey);
            if (journalError != WindowsWireGuardSessionJournalError::None) {
                result.error = WindowsStandbyRollbackCleanupError::
                    LegacySessionJournalFailure;
                result.sessionJournalError = journalError;
                return result;
            }
            result.legacySessionNormalized = true;
        }

        for (const auto& recover : dependencies.recoverChildBackends) {
            if (!dependencies.environmentReady() || !recover()) {
                result.error = WindowsStandbyRollbackCleanupError::ChildBackendRecoveryFailure;
                return result;
            }
        }
        result.childBackendsRecovered = true;
        result.networkCleanupRequired = true;
        if (!dependencies.confirmAllNetworkJournalsEmpty()) {
            result.error =
                WindowsStandbyRollbackCleanupError::NetworkJournalFailure;
            return result;
        }
        result.networkCleanupRequired = false;
        result.allNetworkJournalsEmptyConfirmed = true;

        if (!dependencies.removeOwnedWfpPolicy()) {
            result.error =
                WindowsStandbyRollbackCleanupError::WfpCleanupFailure;
            return result;
        }
        result.wfpOwnedPolicyRemoved = true;

        const auto finalized = dependencies.finalizeStandbyJournal();
        if (finalized != WindowsWireGuardStandbyJournalError::None) {
            result.error =
                WindowsStandbyRollbackCleanupError::StandbyJournalFailure;
            result.standbyJournalError = finalized;
            return result;
        }
        result.standbyJournalFinalized = true;
        return result;
    } catch (...) {
        result.error =
            WindowsStandbyRollbackCleanupError::InvalidEnvironment;
        return result;
    }
}

} // namespace devour::agent

#endif
