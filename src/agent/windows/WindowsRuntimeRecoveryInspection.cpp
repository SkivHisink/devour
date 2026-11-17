#include "agent/windows/WindowsRuntimeRecoveryInspection.h"
#ifdef _WIN32
#include "agent/ProtectionJournalCodec.h"
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#include "agent/windows/WindowsManagedAwgPhaseStore.h"
#include "agent/windows/WindowsManagedAwgNetworkObserver.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#define NOMINMAX
#include <windows.h>
#include <algorithm>
#include <set>
#include <utility>

namespace devour::agent {
namespace {
using Object = WindowsRuntimeRecoveryObject;
using Operation = WindowsRuntimeRecoveryOperation;
using State = WindowsRuntimeRecoveryObservationState;
using Observation = WindowsRuntimeRecoveryObservation;
WindowsRuntimeRecoveryInspection refusedInspection() noexcept
{
    return {.detail = {.object = Object::Inspection, .operation = Operation::Inspection, .state = State::Refused}};
}
bool validObservationKey(const Observation& item) noexcept
{
    if (item.object >= Object::NetworkPrimary && item.object <= Object::NetworkOpenVpnLan)
        return item.operation == Operation::JournalSnapshot;
    if (item.object == Object::AwgPrimary || item.object == Object::AwgReserve)
        return item.operation >= Operation::PrivateRootInitialization && item.operation <= Operation::PhaseDecode;
    if (item.object >= Object::HysteriaPrimaryAdapter && item.object <= Object::AwgReserveAdapter)
        return item.operation == Operation::AdapterAbsence;
    if (item.object == Object::BootstrapProtectionRelease) {
        if (item.operation != Operation::BootstrapReleaseAdmission) return false;
        const auto policy = static_cast<WindowsWfpProtectionObservation>(item.storeError);
        if (item.state == State::Clear) return policy == WindowsWfpProtectionObservation::Absent ||
            policy == WindowsWfpProtectionObservation::OwnedOpen;
        return item.state == State::NeedsRecovery ? policy == WindowsWfpProtectionObservation::Protected
            : item.state == State::Refused && policy == WindowsWfpProtectionObservation::Unknown;
    }
    return false;
}
Observation phaseRead(const Object object, const Operation operation,
    const WindowsProtectionStateFileRead& read) noexcept
{
    const bool acceptable = read.error == WindowsProtectionStateFileIoError::None ||
        read.error == WindowsProtectionStateFileIoError::NotFound;
    return {.object = object, .operation = operation,
        .state = acceptable ? State::Clear : State::Refused,
        .storeError = static_cast<std::uint32_t>(read.error),
        .failureStage = static_cast<std::uint32_t>(read.diagnostic.operation),
        .win32Error = read.diagnostic.win32Error};
}
void inspectPhase(const std::filesystem::path& identity, const Object object,
    const bool legacyLockSemantics, std::vector<Observation>& result)
{
    const auto root = identity / L"managed-awg-v1";
    Observation admission{.object = object, .operation = Operation::PrivateRootInitialization};
    const auto rootAdmission = WindowsManagedAwgPhaseStore::admitNativeRoot(identity, &admission.win32Error);
    admission.wouldInitialize = rootAdmission == WindowsManagedAwgNativeRootAdmission::Missing;
    const DWORD rootAttributes = GetFileAttributesW(root.c_str());
    const DWORD rootError = rootAttributes == INVALID_FILE_ATTRIBUTES ? GetLastError() : ERROR_SUCCESS;
    const bool rootMissing = rootAttributes == INVALID_FILE_ATTRIBUTES &&
        (rootError == ERROR_FILE_NOT_FOUND || rootError == ERROR_PATH_NOT_FOUND);
    if (rootMissing && rootAdmission != WindowsManagedAwgNativeRootAdmission::Refused) admission.win32Error = rootError;
    admission.state = rootAdmission == WindowsManagedAwgNativeRootAdmission::Refused ? State::Refused :
        rootMissing && legacyLockSemantics ? State::NeedsRecovery : State::Clear;
    if (admission.state != State::Clear) admission.storeError = static_cast<std::uint32_t>(WindowsManagedAwgStoreError::StorageFailure);
    result.push_back(admission);
    Observation lockObservation{.object = object, .operation = Operation::PhaseLockRead};
    const auto lockPath = root / L"protection-v2" / L".protection-state-v2.lock";
    const HANDLE lock = CreateFileW(lockPath.c_str(), GENERIC_READ | READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (lock == INVALID_HANDLE_VALUE) {
        lockObservation.win32Error = GetLastError();
        if (lockObservation.win32Error == ERROR_FILE_NOT_FOUND || lockObservation.win32Error == ERROR_PATH_NOT_FOUND) {
            lockObservation.state = rootAdmission == WindowsManagedAwgNativeRootAdmission::Refused ? State::Refused : State::Clear;
            lockObservation.wouldInitialize = lockObservation.state == State::Clear;
        } else lockObservation.state = State::Refused;
    } else {
        LARGE_INTEGER length{};
        const BOOL sized = GetFileSizeEx(lock, &length);
        const DWORD sizeError = sized ? ERROR_SUCCESS : GetLastError();
        if (!sized || length.QuadPart != 0 || !validWindowsPrivateHandle(lock, false, true)) {
            lockObservation.state = State::Refused;
            lockObservation.win32Error = sizeError;
        }
        CloseHandle(lock);
    }
    if (lockObservation.state == State::Refused) lockObservation.storeError =
        static_cast<std::uint32_t>(WindowsProtectionStateFileIoError::LockFailure);
    result.push_back(lockObservation);
    WindowsProtectionStateFileIo io(root);
    auto record = io.readOnlySnapshotProtected(WindowsProtectionStateFile::Record, MaximumAgentManagedAwgJournalBytes);
    // A Prepared floor can carry the exact authenticated recovery record.
    auto floor = io.readOnlySnapshotProtected(WindowsProtectionStateFile::Floor, 8192U);
    result.push_back(phaseRead(object, Operation::PhaseRecordRead, record));
    result.push_back(phaseRead(object, Operation::PhaseFloorRead, floor));
    // Do not retain decrypted bodies in the diagnostic collection.
    if (!record.bytes.empty()) SecureZeroMemory(record.bytes.data(), record.bytes.size());
    if (!floor.bytes.empty()) SecureZeroMemory(floor.bytes.data(), floor.bytes.size());
    const auto phase = WindowsManagedAwgPhaseStore::readOnlySnapshot(identity);
    const bool absent = phase.error == WindowsManagedAwgStoreError::NotFound;
    const bool completed = phase.loaded() && !phase.interruptedWrite &&
        phase.record->phase == AgentManagedAwgJournalPhase::Completed;
    result.push_back({.object = object, .operation = Operation::PhaseDecode,
        .state = absent || completed ? State::Clear : phase.loaded() ? State::NeedsRecovery : State::Refused,
        .storeError = static_cast<std::uint32_t>(phase.error)});
}
} // namespace

WindowsRuntimeRecoveryInspection evaluateWindowsRuntimeRecoveryInspection(
    const std::span<const Observation> observations) noexcept
{
    try {
        if (observations.size() != MaximumWindowsRuntimeRecoveryObservations) return refusedInspection();
        std::set<std::pair<Object, Operation>> keys;
        WindowsRuntimeRecoveryInspection result{.predictedSuccess = true};
        result.observations.assign(observations.begin(), observations.end());
        for (const auto& observation : observations) {
            if (!validObservationKey(observation) || observation.state > State::Refused ||
                !keys.emplace(observation.object, observation.operation).second) return refusedInspection();
            if (observation.state == State::NeedsRecovery) {
                result.needsRecovery = true;
                if (result.detail.state == State::Clear) result.detail = observation;
            } else if (observation.state == State::Refused && result.detail.state != State::Refused) {
                result.detail = observation;
            }
            if (observation.state != State::Clear) result.predictedSuccess = false;
        }
        return result;
    } catch (...) { return refusedInspection(); }
}

WindowsRuntimeRecoveryObservation windowsRuntimeUserspaceAdapterRecoveryObservation(
    const Object object, const WindowsUserspaceAdapterCleanupResult& native) noexcept
{
    if (object < Object::HysteriaPrimaryAdapter || object > Object::XrayReserveAdapter)
        return {.object = Object::Inspection, .operation = Operation::Inspection, .state = State::Refused};
    return {.object = object, .operation = Operation::AdapterAbsence,
        .state = native.retired() ? State::Clear :
            native.state == WindowsUserspaceAdapterCleanupState::Eligible || windowsUserspaceAdapterOwnedRetirementDebt(native)
                ? State::NeedsRecovery : State::Refused,
        .storeError = static_cast<std::uint32_t>(native.state),
        .failureStage = native.stage, .win32Error = native.win32Error};
}

bool hasOnlyWindowsOwnedAdapterRetirementDebtReadOnly(const WindowsRuntimeRecoveryInspection& inspection) noexcept
{
    const auto checked = evaluateWindowsRuntimeRecoveryInspection(inspection.observations);
    return checked.needsRecovery && checked.detail.state != State::Refused &&
        std::ranges::all_of(checked.observations, [](const auto& item) {
            if (item.state == State::Clear) return true;
            return item.state == State::NeedsRecovery && item.object >= Object::HysteriaPrimaryAdapter &&
                item.object <= Object::XrayReserveAdapter && item.operation == Operation::AdapterAbsence &&
                windowsUserspaceAdapterOwnedRetirementDebt({
                    .state = static_cast<WindowsUserspaceAdapterCleanupState>(item.storeError),
                    .stage = item.failureStage, .win32Error = item.win32Error});
        });
}

bool canRestartWindowsBaselineWithOwnedAdapterDebtReadOnly(const WindowsRuntimeRecoveryInspection& inspection,
    const WindowsProtectionStateLoadResult& protectionState) noexcept
{
    try {
        if (!hasOnlyWindowsOwnedAdapterRetirementDebtReadOnly(inspection) ||
            (protectionState.loaded() && protectionState.record->mode != protection::ProtectionMode::NoBlocking))
            return false;
        // Reuse all authenticated idle/open checks. The original observation
        // stays NeedsRecovery and predictedSuccess stays false: this proof
        // admits service availability, never Connect or fixed-slot reuse.
        auto quiescent = inspection.observations;
        for (auto& item : quiescent) item.state = State::Clear;
        return canRestartWindowsBaselineReadOnly(evaluateWindowsRuntimeRecoveryInspection(quiescent), protectionState);
    } catch (...) { return false; }
}

bool canRecoverWindowsUninstalledRuntimeDebtReadOnly(const WindowsRuntimeRecoveryInspection& inspection) noexcept
{
    const auto checked = evaluateWindowsRuntimeRecoveryInspection(inspection.observations);
    return checked.detail.state != State::Refused &&
        (checked.predictedSuccess || checked.needsRecovery) &&
        std::ranges::none_of(checked.observations,
            [](const auto& item) { return item.state == State::Refused; });
}

bool canRestartWindowsBaselineReadOnly(const WindowsRuntimeRecoveryInspection& inspection,
    const WindowsProtectionStateLoadResult& protectionState) noexcept
{
    if (!inspection.predictedSuccess || inspection.needsRecovery ||
        inspection.detail.state != State::Clear ||
        !evaluateWindowsRuntimeRecoveryInspection(inspection.observations).predictedSuccess ||
        protectionState.issue != WindowsProtectionStateLoadIssue::None) return false;
    if (protectionState.error == WindowsProtectionStateStoreError::NotFound)
        return !protectionState.record && !protectionState.stamp;
    if (!protectionState.loaded()) return false;
    const auto& record = *protectionState.record;
    if (!protection::validProtectionJournalRecord(record) ||
        protectionState.stamp->recordDigest != protection::digestJournalRecord(record) ||
        protectionState.stamp->generationFloor != record.generationFloor ||
        record.phase != protection::ProtectionPhase::IdleOpen || record.pause || record.resumeSelection ||
        record.pendingTransition || record.pendingStage || record.crash.markerOpen || record.legacyUnmanagedSession)
        return false;
    if (record.mode == protection::ProtectionMode::Strict) {
        // An explicit Strict preference survives an update. Restart is safe
        // only after its current generation has an authenticated completed
        // cleanup receipt; DisconnectedProtected would re-arm on startup.
        if (record.stageReceiptCount == 0U) return false;
        const auto& receipt = record.stageReceipts[record.stageReceiptCount - 1U];
        return receipt.stage == protection::StageKind::Cleanup && receipt.generation == record.generation &&
            receipt.durableCommitted && receipt.nativeApplied && receipt.result == protection::ProtectionError::None;
    }
    return (record.mode == protection::ProtectionMode::Normal ||
            record.mode == protection::ProtectionMode::NoBlocking) &&
        !record.pendingTransition && !record.pendingStage &&
        !record.crash.markerOpen && !record.legacyUnmanagedSession;
}

WindowsRuntimeRecoveryInspection inspectWindowsRuntimeRecoveryReadOnly(
    const std::filesystem::path& identityDirectory, const bool legacyLockSemantics) noexcept
{
    try {
        if (identityDirectory.empty() || !identityDirectory.is_absolute()) return refusedInspection();
        const std::array<std::filesystem::path, 8U> roots{identityDirectory, identityDirectory / L"awg-reserve",
            identityDirectory / L"hysteria-network", identityDirectory / L"hysteria-reserve-network",
            identityDirectory / L"xray-network", identityDirectory / L"xray-reserve-network",
            identityDirectory / L"openvpn-network", identityDirectory / L"openvpn-lan-network"};
        std::vector<Observation> observations;
        observations.reserve(MaximumWindowsRuntimeRecoveryObservations);
        for (std::size_t i = 0U; i < roots.size(); ++i) {
            WindowsWireGuardNetworkJournal journal(roots[i]);
            const auto read = journal.readOnlySnapshot();
            observations.push_back({.object = static_cast<Object>(static_cast<unsigned>(Object::NetworkPrimary) + i),
                .operation = Operation::JournalSnapshot,
                .state = !read.state.loaded() ? State::Refused : read.state.records.empty() ? State::Clear : State::NeedsRecovery,
                .storeError = static_cast<std::uint32_t>(read.state.error),
                .failureStage = static_cast<std::uint32_t>(read.state.failureStage), .win32Error = read.win32Error});
        }
        inspectPhase(identityDirectory, Object::AwgPrimary, legacyLockSemantics, observations);
        inspectPhase(identityDirectory / L"awg-reserve", Object::AwgReserve, legacyLockSemantics, observations);
        WindowsSystemManagedAwgNetworkObserver observer;
        unsigned adapter = static_cast<unsigned>(Object::HysteriaPrimaryAdapter);
        const auto inspectAdapter = [&](const std::array<std::uint8_t, 16U>& guid) {
            const auto exists = observer.adapterExists(guid);
            observations.push_back({.object = static_cast<Object>(adapter++), .operation = Operation::AdapterAbsence,
                .state = !exists ? State::Refused : *exists ? State::NeedsRecovery : State::Clear});
        };
        for (const auto engine : {ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality})
            for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
                const auto native = inspectWindowsUserspaceAdapterCleanup(windowsUserspaceSlotIdentity(engine, slot));
                observations.push_back(windowsRuntimeUserspaceAdapterRecoveryObservation(static_cast<Object>(adapter++), native));
            }
        for (const auto service : {WindowsAmneziaWireGuardServiceName, WindowsAmneziaWireGuardReserveServiceName}) {
            const auto guid = windowsAmneziaWireGuardAdapterGuid(service);
            if (!guid) return refusedInspection();
            inspectAdapter(*guid);
        }
        WindowsSystemWfpNativeApi wfp;
        auto policy = WindowsWfpProtectionObservation::Unknown;
        const bool noOpAdmitted = completeWindowsProtectionRecoveryRelease(false, false,
            [&] { policy = wfp.observeProtectionPolicy(); return policy; }, [] { return false; });
        observations.push_back({.object = Object::BootstrapProtectionRelease,
            .operation = Operation::BootstrapReleaseAdmission,
            // Deferred startup release is accepted, but a retained block is
            // still real recovery work, never a clean baseline restart proof.
            .state = policy == WindowsWfpProtectionObservation::Protected ? State::NeedsRecovery
                : noOpAdmitted ? State::Clear : State::Refused,
            .storeError = static_cast<std::uint32_t>(policy)});
        return evaluateWindowsRuntimeRecoveryInspection(observations);
    } catch (...) { return refusedInspection(); }
}

std::string_view windowsRuntimeRecoveryObjectName(const Object value) noexcept
{
    constexpr std::array names{"complete", "network-primary", "network-awg-reserve", "network-hysteria",
        "network-hysteria-reserve", "network-xray", "network-xray-reserve", "network-openvpn", "network-openvpn-lan",
        "awg-primary", "awg-reserve", "hysteria-primary-adapter", "hysteria-reserve-adapter", "xray-primary-adapter",
        "xray-reserve-adapter", "awg-primary-adapter", "awg-reserve-adapter", "bootstrap-protection-release", "inspection"};
    const auto index = static_cast<std::size_t>(value);
    return index < names.size() ? names[index] : "invalid-object";
}
std::string_view windowsRuntimeRecoveryOperationName(const Operation value) noexcept
{
    constexpr std::array names{"complete", "journal-snapshot", "private-root-initialization", "phase-lock-read", "phase-record-read",
        "phase-floor-read", "phase-decode", "adapter-absence", "bootstrap-release-admission", "inspection"};
    const auto index = static_cast<std::size_t>(value);
    return index < names.size() ? names[index] : "invalid-operation";
}
} // namespace devour::agent
#endif
