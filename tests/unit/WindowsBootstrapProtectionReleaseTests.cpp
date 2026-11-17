#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#ifdef _WIN32
#include <array>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace devour::agent;
using Observation = WindowsWfpProtectionObservation;
void expect(const bool value, const char* text) { if (!value) throw std::runtime_error(text); }
void bootstrapNoOp()
{
    for (const auto policy : {Observation::Absent, Observation::OwnedOpen, Observation::Protected, Observation::Unknown}) {
        unsigned observations = 0U, mutations = 0U;
        const bool result = completeWindowsProtectionRecoveryRelease(false, false,
            [&] { ++observations; return policy; }, [&] { ++mutations; return true; });
        expect(observations == 1U, "bootstrap did not positively observe policy exactly once");
        expect(mutations == 0U, "bootstrap invoked WFP release without a coordinator");
        expect(result == (policy == Observation::Absent || policy == Observation::OwnedOpen || policy == Observation::Protected),
            "bootstrap failed to defer an owned held guard or admitted an unknown policy");
    }
    unsigned mutations = 0U;
    expect(!completeWindowsProtectionRecoveryRelease(false, true,
        []() -> Observation { throw std::runtime_error("observation unavailable"); }, [&] { ++mutations; return true; }),
        "failed bootstrap observation was treated as open");
    expect(mutations == 0U, "failed observation triggered WFP mutation");
    expect(!completeWindowsProtectionRecoveryRelease(false, true,
        [] { return static_cast<Observation>(255U); }, [&] { ++mutations; return true; }),
        "unrecognized native observation was admitted");
    expect(mutations == 0U, "invalid observation triggered WFP mutation");
}
void coordinatorPermit()
{
    unsigned observations = 0U, mutations = 0U;
    const auto observe = [&] { ++observations; return Observation::Absent; };
    const auto release = [&] { ++mutations; return true; };
    expect(!completeWindowsProtectionRecoveryRelease(true, false, observe, release), "published coordinator permit was bypassed");
    expect(observations == 0U && mutations == 0U, "denied coordinator permit performed native work");
    expect(completeWindowsProtectionRecoveryRelease(true, true, observe, release), "valid permitted release failed");
    expect(observations == 0U && mutations == 1U, "permitted release did not use exactly the release path");
    expect(!completeWindowsProtectionRecoveryRelease(true, true, observe, [&] { ++mutations; return false; }),
        "native release refusal was hidden");
    expect(!completeWindowsProtectionRecoveryRelease(true, true, observe, [&]() -> bool {
        ++mutations; throw std::runtime_error("release unavailable"); }), "native release exception was hidden");
    expect(observations == 0U && mutations == 3U, "published coordinator fell back to bootstrap observation");
}

void successfulStartupSessionRecoveryDoesNotRepeatAfterCoordinatorPublication()
{
    struct Session {
        struct Result { bool success; bool succeeded() const { return success; } };
        bool coordinatorPublished{false}, nativeCleanupSucceeds{true}, throws{false};
        unsigned recoveries{0U}, observations{0U}, releases{0U};
        Result recover()
        {
            ++recoveries;
            if (throws) throw std::runtime_error("temporary native recovery failure");
            if (!nativeCleanupSucceeds) return {false};
            return {completeWindowsProtectionRecoveryRelease(coordinatorPublished, false,
                [&] { ++observations; return Observation::Protected; },
                [&] { ++releases; return true; })};
        }
    } session;
    std::atomic<bool> complete{false};
    session.nativeCleanupSucceeds = false;
    expect(!recoverWindowsBootstrapSession(session, complete) && !complete.load() && session.recoveries == 1U,
        "failed native cleanup became a completed startup proof");
    session.nativeCleanupSucceeds = true; session.throws = true;
    expect(!recoverWindowsBootstrapSession(session, complete) && !complete.load() && session.recoveries == 2U,
        "throwing native recovery became a completed startup proof");
    session.throws = false;
    expect(recoverWindowsBootstrapSession(session, complete) && complete.load() && session.recoveries == 3U &&
        session.observations == 1U && session.releases == 0U, "successful bootstrap recovery was not retained");
    session.coordinatorPublished = true;
    expect(recoverWindowsBootstrapSession(session, complete) && session.recoveries == 3U && session.releases == 0U,
        "Sites selector retry repeated destructive recovery after coordinator publication");
    std::atomic<bool> anotherStartup{false};
    expect(!recoverWindowsBootstrapSession(session, anotherStartup) && !anotherStartup.load() &&
        session.recoveries == 4U && session.observations == 1U && session.releases == 0U,
        "a different startup inherited success or bypassed the current coordinator release permit");
}

void bootstrapSelectorAuthority()
{
    protection::JournalRecord disconnected;
    disconnected.mode = protection::ProtectionMode::Strict;
    expect(windowsBootstrapProtectionHasNoConnectionRequest(disconnected),
        "stored Strict preference invented a new connection request");
    disconnected.phase = protection::ProtectionPhase::RecoveryProtected;
    disconnected.pendingTransition = protection::PendingTransition{
        .command = protection::ProtectionCommandKind::SetMode, .targetPhase = protection::ProtectionPhase::IdleOpen};
    expect(windowsBootstrapProtectionHasNoConnectionRequest(disconnected),
        "interrupted disconnected mode preference invented a new connection request");
    disconnected.pendingTransition.reset(); disconnected.phase = protection::ProtectionPhase::DisconnectedProtected;
    expect(!windowsBootstrapProtectionHasNoConnectionRequest(disconnected),
        "disconnected requested connection lost protection at bootstrap");
    disconnected.modeExplicitlyChosen = true;
    const auto strictPlan = makeWindowsBootstrapProtectionRestorePlan(&disconnected, false, false, false, true);
    expect(!strictPlan.stopConnection && !strictPlan.openGlobal && strictPlan.persistent && strictPlan.globalProtectionRequested,
        "requested Strict bootstrap admitted a global release");
    const auto fresh = makeWindowsBootstrapProtectionRestorePlan(nullptr, true, false, true, false);
    expect(fresh.stopConnection && fresh.openGlobal && !fresh.persistent && !fresh.globalProtectionRequested,
        "fresh authenticated missing journal and native absence armed cached selectors");
    const auto unknown = makeWindowsBootstrapProtectionRestorePlan(nullptr, false, false, true, false);
    expect(!unknown.stopConnection && !unknown.openGlobal && !unknown.globalProtectionRequested,
        "failed journal read was treated as authenticated absence or default NoBlocking release authority");
    const auto retainedSelectors = makeWindowsBootstrapProtectionRestorePlan(nullptr, true, false, false, false);
    expect(!retainedSelectors.stopConnection && retainedSelectors.openGlobal,
        "journal absence gained authority to drop positively retained native selectors");
    disconnected.mode = protection::ProtectionMode::Normal;
    disconnected.phase = protection::ProtectionPhase::OnlineProtected;
    const auto normalOnline = makeWindowsBootstrapProtectionRestorePlan(&disconnected, false, false, false, false);
    expect(normalOnline.openGlobal && !normalOnline.globalProtectionRequested,
        "ordinary Normal Online bootstrap armed global policy before publishing a finite watchdog lease");
    disconnected.phase = protection::ProtectionPhase::DisconnectedProtected;
    const auto normalRetained = makeWindowsBootstrapProtectionRestorePlan(&disconnected, false, false, false, true);
    expect(!normalRetained.openGlobal && normalRetained.globalProtectionRequested,
        "valid retained Normal window lost its already watched global fallback authority");
    disconnected.phase = protection::ProtectionPhase::PausedOpen;
    const auto paused = makeWindowsBootstrapProtectionRestorePlan(&disconnected, false, false, false, false);
    expect(paused.openGlobal && !paused.globalProtectionRequested,
        "Normal paused bootstrap Off selector restore rearmed global protection");
    disconnected.phase = protection::ProtectionPhase::PausePreparing;
    disconnected.pendingTransition = protection::PendingTransition{
        .command = protection::ProtectionCommandKind::Pause, .targetPhase = protection::ProtectionPhase::PausedOpen};
    const auto pausePreparing = makeWindowsBootstrapProtectionRestorePlan(&disconnected, false, false, false, false);
    expect(pausePreparing.openGlobal && !pausePreparing.globalProtectionRequested,
        "pending Normal pause regained global arm authority during selector restore");
    struct Guard {
        bool pending{false}, stopped{false}; unsigned completed{0U};
        void deferSelectivePolicyRestoration() noexcept { pending = true; }
        void stopConnectionProtection() noexcept { stopped = true; pending = false; }
        void completeSelectivePolicyRestoration() noexcept { pending = false; ++completed; }
    } guard;
    beginWindowsBootstrapProtectionRestore(guard, false);
    expect(guard.pending && !guard.stopped, "bootstrap discarded unauthenticated native selectors");
    expect(!restoreWindowsBootstrapSelectivePolicy(guard, [] { return false; }) && guard.pending && guard.completed == 0U,
        "refused selector journal granted global cleanup release authority");
    expect(!restoreWindowsBootstrapSelectivePolicy(guard, []() -> bool { throw std::runtime_error("read failed"); }) &&
        guard.pending && guard.completed == 0U, "selector read exception released inherited selectors");
    expect(restoreWindowsBootstrapSelectivePolicy(guard, [] { return true; }) && !guard.pending && guard.completed == 1U,
        "authenticated selector restore did not complete bootstrap");
    beginWindowsBootstrapProtectionRestore(guard, true);
    expect(guard.stopped && !guard.pending, "authenticated Stop did not revoke inherited selector protection");
}

void bootstrapAdmissionCanRecoverWithoutWeakeningAuthentication()
{
    using Error = protection::ProtectionError;
    std::atomic<bool> denied{true};
    unsigned checks = 0U;
    expect(revalidateWindowsBootstrapConnectionAdmission(denied, false, [&] { ++checks; return false; }) ==
        Error::RecoveryRequired && denied.load() && checks == 1U,
        "failed ownership/scope reauthentication cleared bootstrap denial");
    expect(revalidateWindowsBootstrapConnectionAdmission(denied, false, [&]() -> bool {
        ++checks; throw std::runtime_error("scope unavailable"); }) == Error::RecoveryRequired && denied.load(),
        "reauthentication exception cleared bootstrap denial");
    expect(revalidateWindowsBootstrapConnectionAdmission(denied, true, [&] { ++checks; return true; }) ==
        Error::CleanupRequired && !denied.load() && checks == 3U,
        "successful reauthentication kept permanent denial or bypassed cleanup");
    expect(revalidateWindowsBootstrapConnectionAdmission(denied, false, [&] { ++checks; return false; }) ==
        Error::None && checks == 3U, "completed bootstrap reintroduced a captured process veto");
}

// This adapter implements the real protected-IO contract, rather than mocking
// store results: bounded reads, independent Stop leaf, authenticated journal
// lease, atomic complete byte publication and distinct missing/error outcomes.
class AuthorityIo final : public IWindowsProtectionStateFileIo {
public:
    WindowsProtectionStateFileIoError lock() override
    {
        locked = true;
        return WindowsProtectionStateFileIoError::None;
    }
    WindowsProtectionStateFileRead readProtected(const WindowsProtectionStateFile file,
        const std::size_t maximumBytes) override
    {
        if (!locked) return {.error = WindowsProtectionStateFileIoError::LockFailure};
        if (file == WindowsProtectionStateFile::Floor && ++floorReads == failingFloorRead)
            return {.error = WindowsProtectionStateFileIoError::StorageFailure};
        if (file == WindowsProtectionStateFile::Record && ++recordReads == failingRecordRead)
            return {.error = WindowsProtectionStateFileIoError::StorageFailure};
        if (file == WindowsProtectionStateFile::OwnerStop) return read(stop, maximumBytes);
        return read(files[file == WindowsProtectionStateFile::Record ? 0U : 1U], maximumBytes);
    }
    WindowsProtectionStateFileIoError writeAtomicProtected(const WindowsProtectionStateFile file,
        const std::span<const std::uint8_t> bytes) override
    {
        if (!locked) return WindowsProtectionStateFileIoError::LockFailure;
        if (file == WindowsProtectionStateFile::OwnerStop) {
            stop = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
            return WindowsProtectionStateFileIoError::None;
        }
        files[file == WindowsProtectionStateFile::Record ? 0U : 1U] =
            std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return WindowsProtectionStateFileIoError::None;
    }
    WindowsProtectionStateFileRead readOwnerStopProtected(const std::size_t maximumBytes) override
    {
        if (failStopRead) return {.error = WindowsProtectionStateFileIoError::StorageFailure};
        return read(stop, maximumBytes);
    }
    WindowsProtectionStateFileIoError writeOwnerStopProtected(const std::span<const std::uint8_t> bytes) override
    {
        stop = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return WindowsProtectionStateFileIoError::None;
    }
    static WindowsProtectionStateFileRead read(const std::optional<std::vector<std::uint8_t>>& bytes,
        const std::size_t maximumBytes)
    {
        if (!bytes) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (bytes->size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *bytes};
    }
    std::array<std::optional<std::vector<std::uint8_t>>, 2U> files;
    std::optional<std::vector<std::uint8_t>> stop;
    unsigned floorReads{0U}, failingFloorRead{0U}, recordReads{0U}, failingRecordRead{0U};
    bool locked{false}, failStopRead{false};
};

protection::JournalRecord activeAuthority(const protection::ProtectionMode mode)
{
    protection::JournalRecord record;
    record.mode = mode; record.modeExplicitlyChosen = true;
    record.phase = protection::ProtectionPhase::DisconnectedProtected;
    record.owner.principalDigest.fill(11U); record.owner.logonDigest.fill(12U);
    record.owner.authorizationEpoch = 1U;
    record.generation.machineSessionId.fill(13U); record.generation.value = 7U;
    record.generationFloor = 6U;
    return record;
}

void bootstrapEveryAuthorityReadErrorPreservesNativeStateUntilRetry()
{
    using namespace protection;
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        // Floor #2 is the independent authenticated supersession read inside
        // loadOwnerStop(), after the journal has already loaded successfully.
        for (unsigned fault = 0U; fault != 6U; ++fault) {
            AuthorityIo io;
            WindowsProtectionStateStore store(io);
            const auto active = activeAuthority(mode);
            expect(store.saveRecord(active, std::nullopt).saved(), "authority journal fixture did not save");
            auto released = active;
            released.phase = ProtectionPhase::ReleasePreparing;
            ++released.generation.value; ++released.generationFloor;
            released.pendingTransition = PendingTransition{.command = ProtectionCommandKind::Release,
                .targetPhase = ProtectionPhase::IdleOpen, .waitingFor = StageKind::Cleanup,
                .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
            released.pendingTransition->idempotency.keyDigest.fill(14U);
            released.pendingTransition->idempotency.requestDigest.fill(15U);
            const WindowsProtectionStopTombstone stop{.earliestConnection = active.generation,
                .latestConnection = active.generation, .releasedRecord = released,
                .pendingJournalBinding = fault >= 4U,
                .pendingBindingFloor = fault >= 4U ? store.lastAuthenticatedFloor() : std::nullopt};
            expect(store.writeOwnerStop(stop) == WindowsProtectionStateStoreError::None,
                "successfully written Stop fixture was invalid");
            io.floorReads = 0U; io.recordReads = 0U;
            io.failingFloorRead = fault == 0U ? 1U : (fault == 3U || fault == 4U ? 2U : 0U);
            io.failingRecordRead = fault == 1U ? 1U : (fault == 5U ? 2U : 0U);
            io.failStopRead = fault == 2U;
            WindowsProtectionStateStore restarted(io);
            const auto uncertain = readWindowsBootstrapProtectionAuthority(restarted);
            expect(!uncertain.authenticated() && !uncertain.ownerStopRequested(),
                "authority read error became authenticated absence or release authority");
            struct Guard {
                unsigned mutations{0U};
                bool setBootstrapGlobalProtectionRequested(bool, bool) noexcept { ++mutations; return true; }
                void completeSelectivePolicyRestoration() noexcept { ++mutations; }
            } guard;
            unsigned restores = 0U;
            expect(!restoreWindowsBootstrapSelectivePolicy(guard, uncertain, true, true,
                [&] { ++restores; return true; }) && guard.mutations == 0U && restores == 0U,
                "authority read error mutated global lifetime or rearmed selected policy");
            std::atomic<bool> blocked{true};
            io.floorReads = 0U; io.recordReads = 0U;
            expect(revalidateWindowsBootstrapConnectionAdmission(blocked, true,
                [&] { return readWindowsBootstrapProtectionAuthority(restarted, true).authenticated(); }) ==
                    ProtectionError::RecoveryRequired && blocked.load(),
                "uncertain Stop authority cleared bootstrap admission denial");
            io.failingFloorRead = 0U; io.failingRecordRead = 0U; io.failStopRead = false;
            const auto recovered = readWindowsBootstrapProtectionAuthority(restarted, true);
            expect(recovered.authenticated() && recovered.ownerStopRequested(),
                "transient authority failure lost the successful durable Stop after retry");
            expect(revalidateWindowsBootstrapConnectionAdmission(blocked, false,
                [&] { return readWindowsBootstrapProtectionAuthority(restarted, true).authenticated(); }) ==
                    ProtectionError::None && !blocked.load(),
                "authenticated authority retry did not recover admission");
        }
    }
}

void bootstrapAuthenticatedMissingStopRemainsDistinctFromReadError()
{
    AuthorityIo io;
    WindowsProtectionStateStore store(io);
    const auto fresh = readWindowsBootstrapProtectionAuthority(store);
    expect(fresh.authenticated() && fresh.state.error == WindowsProtectionStateStoreError::NotFound &&
        fresh.ownerStop.error == WindowsProtectionStateStoreError::NotFound && !fresh.ownerStopRequested(),
        "authenticated fresh journal/Stop absence was refused");
    expect(store.saveRecord(activeAuthority(protection::ProtectionMode::Strict), std::nullopt).saved(),
        "missing Stop fixture did not save");
    const auto noStop = readWindowsBootstrapProtectionAuthority(store);
    expect(noStop.authenticated() && noStop.state.loaded() && !noStop.ownerStopRequested(),
        "missing independent Stop leaf was treated as an IO failure");
    io.failStopRead = true;
    expect(!readWindowsBootstrapProtectionAuthority(store).authenticated(),
        "independent Stop IO failure was treated as NotFound");
}

void bootstrapMaintenancePrepareCancelsRequestWithoutAStart()
{
    using namespace protection;
    for (const auto reason : {ProtectionReleaseReason::Uninstall, ProtectionReleaseReason::AdministrativeRecovery}) {
        const auto prepared = prepareWindowsProtectionUninstallIntent(activeAuthority(ProtectionMode::Strict), reason);
        expect(prepared && windowsBootstrapProtectionHasNoConnectionRequest(*prepared),
            "durable maintenance prepare reconstructed a stopped Strict request");
        const auto plan = makeWindowsBootstrapProtectionRestorePlan(&*prepared, false, false, false, false);
        expect(plan.stopConnection && plan.openGlobal && !plan.globalProtectionRequested && !plan.persistent,
            "maintenance cleanup crash regained Strict or selector arm authority");
        auto refused = *prepared;
        refused.pendingStage->durableCommitted = false;
        expect(!windowsBootstrapProtectionHasNoConnectionRequest(refused),
            "non-durable pending cleanup acquired maintenance terminal authority");
        const auto completed = completeWindowsProtectionUninstallIntent(*prepared, true, false);
        expect(completed.has_value(), "completed maintenance fixture was invalid");
        // Reconstruct the authenticated pre-H artifact: old completed cleanup
        // copied the command-39 marker instead of retiring its request.
        auto old = *completed;
        old.idempotencyReceiptCount = 1U;
        auto& receipt = old.idempotencyReceipts[0U];
        receipt.idempotency.keyDigest.fill(16U); receipt.idempotency.requestDigest.fill(17U);
        receipt.generation = activeAuthority(ProtectionMode::Strict).generation;
        receipt.command = ProtectionCommandKind::DisconnectProtected;
        receipt.result = ProtectionError::None; receipt.completed = true;
        receipt.deadlineElapsedMs = RetainedReconnectDeadline;
        expect(retainsReconnectProtection(old) && windowsBootstrapProtectionHasNoConnectionRequest(old),
            "old completed maintenance artifact regained a connection through its retained receipt");
        const auto oldPlan = makeWindowsBootstrapProtectionRestorePlan(&old, false, false, false, true);
        expect(oldPlan.stopConnection && oldPlan.openGlobal && !oldPlan.globalProtectionRequested,
            "old maintenance artifact restored selected or Strict protection without Start");
    }
}

void bootstrapFreshNormalRecoveryUsesTheFirstReadBudget()
{
    using namespace protection;
    const auto firstRead = std::chrono::steady_clock::time_point{std::chrono::seconds(10)};
    for (const auto phase : {ProtectionPhase::OnlineProtected, ProtectionPhase::ConnectingProtected}) {
        auto record = activeAuthority(ProtectionMode::Normal);
        record.phase = phase;
        const auto deadline = windowsBootstrapNormalRecoveryDeadline(record, firstRead);
        expect(deadline && *deadline == firstRead + std::chrono::seconds(45),
            "fresh Normal bootstrap did not anchor the one 45-second budget at its first authority read");
        const auto delayedRetry = firstRead + std::chrono::seconds(46);
        expect(*deadline < delayedRetry,
            "late coordinator retry invented another Normal bootstrap window");
        record.recoveryDeadlineElapsedMs = 70'000U;
        expect(!windowsBootstrapNormalRecoveryDeadline(record, firstRead),
            "persisted Normal deadline gained an extra fresh bootstrap budget");
        record.recoveryDeadlineElapsedMs.reset();
        record.mode = ProtectionMode::Strict;
        expect(!windowsBootstrapNormalRecoveryDeadline(record, firstRead),
            "Strict acquired an automatic Normal bootstrap deadline");
        record.mode = ProtectionMode::NoBlocking;
        expect(!windowsBootstrapNormalRecoveryDeadline(record, firstRead),
            "NoBlocking acquired a global reconnect budget");
    }
}
}
int main() { try { bootstrapNoOp(); coordinatorPermit(); bootstrapSelectorAuthority();
    successfulStartupSessionRecoveryDoesNotRepeatAfterCoordinatorPublication();
    bootstrapAdmissionCanRecoverWithoutWeakeningAuthentication();
    bootstrapEveryAuthorityReadErrorPreservesNativeStateUntilRetry();
    bootstrapAuthenticatedMissingStopRemainsDistinctFromReadError();
    bootstrapMaintenancePrepareCancelsRequestWithoutAStart();
    bootstrapFreshNormalRecoveryUsesTheFirstReadBudget();
    std::cout << "9/9 tests passed: startup no-op, coordinator permit, selector authority, completed session recovery, recoverable admission, "
        "all authority read faults, authenticated Stop absence, durable maintenance prepare, first-read Normal budget\n"; return 0; }
    catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; } }
#else
int main() { return 0; }
#endif
