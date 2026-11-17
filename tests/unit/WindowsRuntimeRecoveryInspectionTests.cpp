#include "agent/windows/WindowsRuntimeRecoveryInspection.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include "agent/ProtectionJournalCodec.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <algorithm>
#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace devour::agent;
using Object = WindowsRuntimeRecoveryObject;
using Operation = WindowsRuntimeRecoveryOperation;
using State = WindowsRuntimeRecoveryObservationState;
using Observation = WindowsRuntimeRecoveryObservation;
void expect(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
std::vector<Observation> emptyMachine()
{
    std::vector<Observation> result;
    for (unsigned object = static_cast<unsigned>(Object::NetworkPrimary); object <= static_cast<unsigned>(Object::NetworkOpenVpnLan); ++object)
        result.push_back({.object = static_cast<Object>(object), .operation = Operation::JournalSnapshot});
    for (const auto object : {Object::AwgPrimary, Object::AwgReserve})
        for (unsigned operation = static_cast<unsigned>(Operation::PrivateRootInitialization); operation <= static_cast<unsigned>(Operation::PhaseDecode); ++operation)
            result.push_back({.object = object, .operation = static_cast<Operation>(operation)});
    for (unsigned object = static_cast<unsigned>(Object::HysteriaPrimaryAdapter); object <= static_cast<unsigned>(Object::AwgReserveAdapter); ++object)
        result.push_back({.object = static_cast<Object>(object), .operation = Operation::AdapterAbsence});
    result.push_back({.object = Object::BootstrapProtectionRelease, .operation = Operation::BootstrapReleaseAdmission, .storeError = 1U});
    return result;
}
void projectionTests()
{
    auto inputs = emptyMachine();
    auto state = evaluateWindowsRuntimeRecoveryInspection(inputs);
    expect(state.predictedSuccess && !state.needsRecovery, "complete empty machine was not admitted");
    expect(canRecoverWindowsUninstalledRuntimeDebtReadOnly(state), "clean uninstalled namespace was refused");
    const auto hy2 = std::find_if(inputs.begin(), inputs.end(), [](const auto& item) {
        return item.object == Object::HysteriaPrimaryAdapter;
    });
    expect(hy2 != inputs.end(), "Hy2 observation missing");
    // Native state 5 is positive devnode AND driver-binding absence plus the
    // exact inactive historical MIB row, not a present Down adapter.
    hy2->storeError = 5U;
    expect(evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess,
        "a positively retired native MIB tombstone became permanent boot debt");
    hy2->state = State::NeedsRecovery; hy2->storeError = 1U;
    expect(!evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess,
        "a still-present owned devnode was mistaken for retired MIB history");
    *hy2 = {.object = Object::HysteriaPrimaryAdapter, .operation = Operation::AdapterAbsence};
    inputs[0].state = State::NeedsRecovery;
    state = evaluateWindowsRuntimeRecoveryInspection(inputs);
    expect(!state.predictedSuccess && state.needsRecovery && state.detail.object == Object::NetworkPrimary,
        "outstanding journal debt incorrectly predicted successful read-only startup");
    expect(canRecoverWindowsUninstalledRuntimeDebtReadOnly(state),
        "recognized protected old journals were made a permanent reinstall refusal");
    const auto floor = std::find_if(inputs.begin(), inputs.end(), [](const auto& item) {
        return item.object == Object::AwgPrimary && item.operation == Operation::PhaseFloorRead;
    });
    expect(floor != inputs.end(), "test floor observation missing");
    *floor = {.object = Object::AwgPrimary, .operation = Operation::PhaseFloorRead, .state = State::Refused,
        .storeError = 5U, .failureStage = 11U, .win32Error = 13U};
    state = evaluateWindowsRuntimeRecoveryInspection(inputs);
    expect(!state.predictedSuccess && state.detail.object == Object::AwgPrimary && state.detail.win32Error == 13U &&
        state.detail.failureStage == 11U, "exact native refusal was lost behind earlier cleanup debt");
    expect(!canRecoverWindowsUninstalledRuntimeDebtReadOnly(state),
        "foreign or unreadable debt was granted reinstall recovery authority");
    inputs = emptyMachine(); inputs[8].wouldInitialize = true; inputs[8].win32Error = ERROR_PATH_NOT_FOUND;
    expect(evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess, "admitted lazy initialization was treated as an unsafe state");
    inputs.pop_back();
    expect(!evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess, "partial inspection predicted success");
    expect(!canRecoverWindowsUninstalledRuntimeDebtReadOnly(evaluateWindowsRuntimeRecoveryInspection(inputs)),
        "partial inspection authorized uninstalled cleanup");
    inputs = emptyMachine(); inputs[1] = inputs[0];
    expect(!evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess, "duplicate observation hid an uninspected root");
    inputs = emptyMachine(); inputs[0].object = static_cast<Object>(255U);
    expect(!evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess, "unbounded object reached diagnostic output");
    inputs = emptyMachine(); inputs.back().state = State::NeedsRecovery; inputs.back().storeError = 3U;
    state = evaluateWindowsRuntimeRecoveryInspection(inputs);
    expect(!state.predictedSuccess && state.needsRecovery && state.detail.object == Object::BootstrapProtectionRelease &&
        state.detail.win32Error == 0U, "protected bootstrap policy incorrectly predicted startup success");
    inputs.back().state = State::Refused; inputs.back().storeError = 0U;
    expect(!evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess, "unknown bootstrap policy was accepted");
    inputs.back().state = State::Clear;
    expect(!evaluateWindowsRuntimeRecoveryInspection(inputs).predictedSuccess, "optimistic unknown-policy classification was accepted");
    expect(windowsRuntimeRecoveryObjectName(static_cast<Object>(255U)) == "invalid-object", "invalid object was not bounded");
    expect(windowsRuntimeRecoveryOperationName(static_cast<Operation>(255U)) == "invalid-operation", "invalid operation was not bounded");
}
void baselineRestartTests()
{
    auto inspection = evaluateWindowsRuntimeRecoveryInspection(emptyMachine());
    WindowsProtectionStateLoadResult state{.error = WindowsProtectionStateStoreError::NotFound};
    expect(canRestartWindowsBaselineReadOnly(inspection, state), "clean default state could not recover stopped/Disabled own service");
    state = {.record = protection::JournalRecord{}, .stamp = WindowsProtectionStateStamp{}};
    state.stamp->recordDigest = protection::digestJournalRecord(*state.record);
    expect(canRestartWindowsBaselineReadOnly(inspection, state), "authenticated Normal/IdleOpen state was refused");
    state.record->mode = protection::ProtectionMode::LegacyProtected;
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "legacy restricted mode could rearm a baseline block");
    state.record->mode = protection::ProtectionMode::Strict;
    state.stamp->recordDigest = protection::digestJournalRecord(*state.record);
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "Strict protection could be rearmed by rollback");
    auto strict = *state.record;
    strict.generation.value = 7U;
    strict.generationFloor = 6U;
    strict.generation.machineSessionId.fill(3U);
    strict.owner.principalDigest.fill(1U);
    strict.owner.logonDigest.fill(2U);
    strict.owner.authorizationEpoch = 1U;
    strict.modeExplicitlyChosen = true;
    const auto intent = prepareWindowsProtectionUninstallIntent(strict,
        protection::ProtectionReleaseReason::AdministrativeRecovery);
    expect(intent.has_value(), "strict maintenance restart intent fixture failed");
    const auto completed = completeWindowsProtectionUninstallIntent(*intent, true);
    expect(completed.has_value(), "strict maintenance restart completion fixture failed");
    state.record = *completed;
    state.stamp->generationFloor = state.record->generationFloor;
    state.stamp->recordDigest = protection::digestJournalRecord(*state.record);
    expect(canRestartWindowsBaselineReadOnly(inspection, state),
        "native-clean authenticated Strict IdleOpen cleanup receipt could not restart the prior service");
    state.record->phase = protection::ProtectionPhase::DisconnectedProtected;
    state.stamp->recordDigest = protection::digestJournalRecord(*state.record);
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "Strict DisconnectedProtected could rearm during rollback");
    state.record->phase = protection::ProtectionPhase::IdleOpen;
    state.record->stageReceipts[state.record->stageReceiptCount - 1U].nativeApplied = false;
    state.stamp->recordDigest = protection::digestJournalRecord(*state.record);
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "unapplied Strict cleanup receipt allowed restart");
    state = {.record = protection::JournalRecord{}, .stamp = WindowsProtectionStateStamp{}};
    state.record->mode = protection::ProtectionMode::Normal;
    state.record->phase = protection::ProtectionPhase::RecoveryProtected;
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "pending protected recovery could restart an old agent");
    state.record->phase = protection::ProtectionPhase::IdleOpen;
    state.record->pendingTransition = protection::PendingTransition{};
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "pending mode transition passed idle restart proof");
    state.record->pendingTransition.reset();state.record->pendingStage = protection::StageReceipt{};
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "pending native effect passed idle restart proof");
    state.record->pendingStage.reset();state.record->crash.markerOpen = true;
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "incomplete risky start passed restart proof");
    state.record->crash.markerOpen = false;state.record->legacyUnmanagedSession = true;
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "legacy protected session passed restart proof");
    state = {.error = WindowsProtectionStateStoreError::Unavailable};
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "unreadable protection was treated as absent");
    state = {.error = WindowsProtectionStateStoreError::NotFound, .issue = WindowsProtectionStateLoadIssue::FloorIncomplete};
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "interrupted floor was treated as clean missing state");
    state = {.error = WindowsProtectionStateStoreError::NotFound};
    inspection.observations[0].state = State::NeedsRecovery;
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "optimistic summary hid actual network journal debt");
    inspection = evaluateWindowsRuntimeRecoveryInspection(emptyMachine());
    inspection.observations.back().storeError = 3U;
    expect(!canRestartWindowsBaselineReadOnly(inspection, state), "live owned block passed absent-state restart proof");
}
void ownPhantomBindingBusyIsDebtNotAServiceOrUpgradeVeto()
{
    // Captured TrialStation 0.3.103 failure shape: no present devnode, exact
    // xray-primary Wintun binding retained by Windows, ERROR_BUSY on absence.
    const WindowsUserspaceAdapterCleanupResult busy{
        .state = WindowsUserspaceAdapterCleanupState::PendingRemoval,
        .stage = 27U, .win32Error = ERROR_BUSY};
    auto inputs = emptyMachine();
    const auto xray = std::ranges::find(inputs, Object::XrayPrimaryAdapter, &Observation::object);
    expect(xray != inputs.end(), "xray-primary observation missing");
    *xray = windowsRuntimeUserspaceAdapterRecoveryObservation(Object::XrayPrimaryAdapter, busy);
    auto inspected = evaluateWindowsRuntimeRecoveryInspection(inputs);
    expect(xray->state == State::NeedsRecovery && !inspected.predictedSuccess && inspected.needsRecovery &&
        inspected.detail.object == Object::XrayPrimaryAdapter && inspected.detail.storeError == 4U &&
        inspected.detail.failureStage == 27U && inspected.detail.win32Error == ERROR_BUSY,
        "real own phantom Wintun ERROR_BUSY was hidden or made a fatal native refusal");
    expect(hasOnlyWindowsOwnedAdapterRetirementDebtReadOnly(inspected) &&
        canRecoverWindowsUninstalledRuntimeDebtReadOnly(inspected),
        "exact own pending native retirement could not enter product recovery");
    WindowsProtectionStateLoadResult savedProtection{.record = protection::JournalRecord{},
        .stamp = WindowsProtectionStateStamp{}};
    savedProtection.record->mode = protection::ProtectionMode::NoBlocking;
    savedProtection.stamp->recordDigest = protection::digestJournalRecord(*savedProtection.record);
    expect(!canRestartWindowsBaselineReadOnly(inspected, savedProtection) &&
        canRestartWindowsBaselineWithOwnedAdapterDebtReadOnly(inspected, savedProtection),
        "inert own debt denied open-mode service availability or pretended physical absence");
    expect(!windowsUserspaceSlotRetirementProven(busy, false, WAIT_OBJECT_0),
        "availability exception allowed reuse of a fixed slot before native retirement");
    for (const auto mode : {protection::ProtectionMode::Normal, protection::ProtectionMode::Strict}) {
        savedProtection.record->mode = mode;
        savedProtection.stamp->recordDigest = protection::digestJournalRecord(*savedProtection.record);
        expect(!canRestartWindowsBaselineWithOwnedAdapterDebtReadOnly(inspected, savedProtection),
            "owned-debt restart certificate could rearm a protected baseline");
    }
    savedProtection.record->mode = protection::ProtectionMode::NoBlocking;
    savedProtection.stamp->recordDigest = protection::digestJournalRecord(*savedProtection.record);
    const auto refused = [&](auto change) {
        auto other = inputs; change(other);
        const auto result = evaluateWindowsRuntimeRecoveryInspection(other);
        expect(!hasOnlyWindowsOwnedAdapterRetirementDebtReadOnly(result) &&
            !canRestartWindowsBaselineWithOwnedAdapterDebtReadOnly(result, savedProtection),
            "foreign, active, unknown or additional runtime debt gained optional busy-state authority");
    };
    refused([](auto& items) { items.front().state = State::NeedsRecovery; });
    refused([](auto& items) { items.back().state = State::NeedsRecovery; items.back().storeError = 3U; });
    refused([](auto& items) { items.pop_back(); });
    refused([](auto& items) {
        auto& item = *std::ranges::find(items, Object::XrayPrimaryAdapter, &Observation::object);
        item.failureStage = 33U; // a live helper's mutex is not inert phantom proof
    });
    refused([](auto& items) {
        auto& item = *std::ranges::find(items, Object::XrayPrimaryAdapter, &Observation::object);
        item.storeError = static_cast<unsigned>(WindowsUserspaceAdapterCleanupState::Refused);
    });
    refused([](auto& items) {
        auto& item = *std::ranges::find(items, Object::XrayPrimaryAdapter, &Observation::object);
        item.win32Error = ERROR_ACCESS_DENIED;
    });
    const auto foreign = windowsRuntimeUserspaceAdapterRecoveryObservation(Object::XrayPrimaryAdapter,
        {.state = WindowsUserspaceAdapterCleanupState::Refused, .stage = 27U, .win32Error = ERROR_BUSY});
    expect(foreign.state == State::Refused, "ERROR_BUSY alone overrode explicit foreign-state refusal");
}
std::wstring descriptor(const std::filesystem::path& path)
{
    PSECURITY_DESCRIPTOR raw{};
    const auto error = GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
        nullptr, nullptr, nullptr, nullptr, &raw);
    expect(error == ERROR_SUCCESS && raw, "test metadata read failed");
    LPWSTR text{};
    const BOOL encoded = ConvertSecurityDescriptorToStringSecurityDescriptorW(raw, SDDL_REVISION_1,
        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &text, nullptr);
    LocalFree(raw);
    expect(encoded && text, "test metadata encoding failed");
    const std::wstring result(text); LocalFree(text); return result;
}
void noMutationTest()
{
    std::array<wchar_t, 32768U> buffer{};
    const DWORD count = GetTempPathW(static_cast<DWORD>(buffer.size()), buffer.data());
    expect(count && count < buffer.size(), "temporary directory lookup failed");
    const auto root = std::filesystem::path(buffer.data()) / (L"DevourRuntimeInspectionTests-" + std::to_wstring(GetCurrentProcessId()));
    expect(!std::filesystem::exists(root), "test root already exists");
    std::filesystem::create_directory(root);
    struct Cleanup { std::filesystem::path path; ~Cleanup() { std::error_code error; std::filesystem::remove_all(path, error); } } cleanup{root};
    WindowsWireGuardNetworkJournal journal(root);
    expect(journal.load().loaded(), "test journal initialization failed");
    const auto lock = root / L".wireguard-network-journal.lock";
    const auto rootDescriptor = descriptor(root), lockDescriptor = descriptor(lock);
    const auto rootTime = std::filesystem::last_write_time(root), lockTime = std::filesystem::last_write_time(lock);
    const auto first = journal.readOnlySnapshot();
    expect(first.state.loaded() && first.state.records.empty(), "readonly empty journal failed");
    expect(descriptor(root) == rootDescriptor && descriptor(lock) == lockDescriptor, "readonly snapshot changed an ACL");
    expect(std::filesystem::last_write_time(root) == rootTime && std::filesystem::last_write_time(lock) == lockTime,
        "readonly snapshot changed file/directory timestamps");
    const auto malformed = root / L"wireguard-network-leg.v1.0000000000000001";
    { std::ofstream stream(malformed, std::ios::binary); stream << "invalid"; }
    const auto malformedTime = std::filesystem::last_write_time(malformed);
    const auto refused = journal.readOnlySnapshot();
    expect(!refused.state.loaded(), "invalid record was accepted");
    expect(std::filesystem::file_size(malformed) == 7U && std::filesystem::last_write_time(malformed) == malformedTime,
        "invalid published state was modified by inspection");
    expect(std::distance(std::filesystem::directory_iterator(root), std::filesystem::directory_iterator{}) == 2,
        "readonly snapshot published scratch or lock files");
    // The real lock is HIDDEN. CREATE_ALWAYS used by ofstream/trunc refuses
    // an existing hidden Windows file; open the existing object explicitly.
    const HANDLE lockWriter = CreateFileW(lock.c_str(), GENERIC_WRITE, FILE_SHARE_READ,
        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    expect(lockWriter != INVALID_HANDLE_VALUE, "test could not open existing hidden lock");
    DWORD written{};
    const BOOL wrote = WriteFile(lockWriter, "lock-debt", 9U, &written, nullptr);
    CloseHandle(lockWriter);
    expect(wrote && written == 9U && std::filesystem::file_size(lock) == 9U,
        "test did not publish nonempty lock material");
    const auto lockRefused = journal.readOnlySnapshot();
    expect(!lockRefused.state.loaded() && lockRefused.state.failureStage == WindowsWireGuardNetworkJournalLoadFailureStage::JournalLock,
        "existing nonempty lock incorrectly predicted writer admission");
    expect(std::filesystem::file_size(lock) == 9U, "readonly snapshot cleared invalid lock material");
}
}
int main() { try { projectionTests(); baselineRestartTests(); ownPhantomBindingBusyIsDebtNotAServiceOrUpgradeVeto(); noMutationTest(); std::cout << "PASS bounded runtime recovery inspection and zero-write snapshot\n"; return 0; }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; } }
#else
int main() { return 0; }
#endif
