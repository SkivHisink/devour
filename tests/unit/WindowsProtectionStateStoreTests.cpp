#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/ProtectionJournalCodec.h"
#include "FrozenWindowsProtectionLegacy042Fixture.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#endif

namespace {
using namespace devour::agent;
using namespace devour::agent::protection;

void descriptorAuthorityIsRestrictedToSystemAndAdministratorsInMemory()
{
#ifdef _WIN32
    const auto admitted = [](const wchar_t* sddl) {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &descriptor, nullptr))
            throw std::runtime_error("synthetic security descriptor fixture is invalid");
        const bool result = validWindowsProtectionStateSecurityDescriptor(descriptor);
        LocalFree(descriptor); return result;
    };
    if (!admitted(L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)") ||
        !admitted(L"O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"))
        throw std::runtime_error("protected descriptor rejected machine authorities");
    for (const auto* denied : {L"O:WDG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)",
            L"O:SYG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)", L"O:SYG:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)",
            L"O:SYG:SYD:P(A;;FA;;;SY)", L"O:SYG:SYD:P(A;;FR;;;SY)(A;;FA;;;BA)",
            L"O:SYG:SYD:P(A;IO;FA;;;SY)(A;IO;FA;;;BA)", L"O:SYG:SYD:NO_ACCESS_CONTROL"}) {
        if (admitted(denied)) throw std::runtime_error("unsafe owner/DACL descriptor was admitted");
    }
    if (validWindowsProtectionStateSecurityDescriptor(nullptr)) throw std::runtime_error("null descriptor admitted");
#endif
}

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

Digest32 digest(const std::uint8_t seed)
{
    Digest32 value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}

SessionId session(const std::uint8_t seed)
{
    SessionId value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}

JournalRecord record(const std::uint64_t generation, const std::uint64_t floor, const ProtectionPhase phase = ProtectionPhase::OnlineProtected)
{
    JournalRecord value;
    value.mode = ProtectionMode::Normal;
    value.phase = phase;
    value.owner = {.principalDigest = digest(10U), .logonDigest = digest(20U), .authorizationEpoch = 3U};
    value.generation = {.machineSessionId = session(30U), .value = generation};
    value.generationFloor = floor;
    value.capabilities = {.status = true, .mode = true, .normalPause = true, .strictPause = false, .ownerReattach = true, .guardedEngineAvailable = true};
    value.clockAnchor = {.bootIdDigest = digest(40U), .bootElapsedMs = 10'000U, .wallUnixSeconds = 2'000'000'000U, .trusted = true};
    return value;
}

class FakeIo final : public IWindowsProtectionStateFileIo {
public:
    WindowsProtectionStateFileIoError lock() override
    {
        ++locks;
        if (lockError == WindowsProtectionStateFileIoError::None) journalLeaseAcquired = true;
        return lockError;
    }

    bool retainsJournalLease() const noexcept override { return journalLeaseAcquired; }

    WindowsProtectionStateFileRead readProtected(const WindowsProtectionStateFile file, const std::size_t maximumBytes) override
    {
        if (requireJournalLease && !journalLeaseAcquired)
            return {.error = WindowsProtectionStateFileIoError::LockFailure};
        const auto index = slot(file);
        if (readErrors[index] != WindowsProtectionStateFileIoError::None) return {.error = readErrors[index]};
        if (!files[index].has_value()) return {.error = WindowsProtectionStateFileIoError::NotFound};
        auto bytes = *files[index];
        if (corruptNextRecordRead && file == WindowsProtectionStateFile::Record) {
            corruptNextRecordRead = false;
            if (!bytes.empty()) bytes.front() ^= 0xffU;
        }
        if (bytes.size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = std::move(bytes), .error = WindowsProtectionStateFileIoError::None};
    }

    WindowsProtectionStateFileIoError writeAtomicProtected(const WindowsProtectionStateFile file, std::span<const std::uint8_t> plaintext) override
    {
        writes.push_back(file);
        if (!writeFaults.empty()) {
            const auto fault = writeFaults.front();
            writeFaults.erase(writeFaults.begin());
            if (fault != WindowsProtectionStateFileIoError::None) return fault;
        }
        files[slot(file)] = std::vector<std::uint8_t>(plaintext.begin(), plaintext.end());
        return WindowsProtectionStateFileIoError::None;
    }

    WindowsProtectionStateFileRead readOwnerStopProtected(const std::size_t maximumBytes) override
    {
        ++ownerStopReads;
        if (ownerStopReadError != WindowsProtectionStateFileIoError::None) return {.error = ownerStopReadError};
        if (!ownerStopBytes) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (ownerStopBytes->size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *ownerStopBytes};
    }

    WindowsProtectionStateFileIoError writeOwnerStopProtected(std::span<const std::uint8_t> plaintext) override
    {
        ++ownerStopWrites;
        if (ownerStopWriteError != WindowsProtectionStateFileIoError::None) return ownerStopWriteError;
        ownerStopBytes = std::vector<std::uint8_t>(plaintext.begin(), plaintext.end());
        return WindowsProtectionStateFileIoError::None;
    }

    WindowsProtectionStateFileRead readReplacementSessionProtected(const std::size_t maximumBytes) override
    {
        if (replacementReadError != WindowsProtectionStateFileIoError::None) return {.error = replacementReadError};
        if (!replacementBytes) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (replacementBytes->size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *replacementBytes};
    }

    WindowsProtectionStateFileIoError writeReplacementSessionProtected(std::span<const std::uint8_t> plaintext) override
    {
        if (replacementWriteError != WindowsProtectionStateFileIoError::None) return replacementWriteError;
        replacementBytes = std::vector<std::uint8_t>(plaintext.begin(), plaintext.end());
        return WindowsProtectionStateFileIoError::None;
    }

    static std::size_t slot(const WindowsProtectionStateFile file) noexcept
    {
        return file == WindowsProtectionStateFile::Record ? 0U : 1U;
    }

    std::array<std::optional<std::vector<std::uint8_t>>, 2> files{};
    std::array<WindowsProtectionStateFileIoError, 2> readErrors{WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::None};
    WindowsProtectionStateFileIoError lockError{WindowsProtectionStateFileIoError::None};
    std::vector<WindowsProtectionStateFileIoError> writeFaults;
    std::vector<WindowsProtectionStateFile> writes;
    int locks{0};
    bool requireJournalLease{false};
    bool journalLeaseAcquired{false};
    bool corruptNextRecordRead{false};
    std::optional<std::vector<std::uint8_t>> ownerStopBytes;
    WindowsProtectionStateFileIoError ownerStopReadError{WindowsProtectionStateFileIoError::None};
    WindowsProtectionStateFileIoError ownerStopWriteError{WindowsProtectionStateFileIoError::None};
    int ownerStopReads{};
    int ownerStopWrites{};
    std::optional<std::vector<std::uint8_t>> replacementBytes;
    WindowsProtectionStateFileIoError replacementReadError{WindowsProtectionStateFileIoError::None};
    WindowsProtectionStateFileIoError replacementWriteError{WindowsProtectionStateFileIoError::None};
};

[[nodiscard]] std::vector<std::uint8_t>& floorBytes(FakeIo& io)
{
    auto& slot = io.files[FakeIo::slot(WindowsProtectionStateFile::Floor)];
    expect(slot.has_value(), "floor fixture missing");
    return *slot;
}

[[nodiscard]] std::vector<std::uint8_t>& recordBytes(FakeIo& io)
{
    auto& slot = io.files[FakeIo::slot(WindowsProtectionStateFile::Record)];
    expect(slot.has_value(), "record fixture missing");
    return *slot;
}

void setFloorPrepared(FakeIo& io)
{
    auto& bytes = floorBytes(io);
    expect(bytes.size() > 8U, "floor fixture too short");
    bytes[8] = 1U;
}

void setFloorRevisionMax(FakeIo& io)
{
    auto& bytes = floorBytes(io);
    expect(bytes.size() >= 25U, "floor fixture too short for revision");
    for (std::size_t offset = 17U; offset < 25U; ++offset) bytes[offset] = 0xffU;
}

bool containsAscii(const std::vector<std::uint8_t>& bytes, const std::string& needle)
{
    return std::search(bytes.begin(), bytes.end(), needle.begin(), needle.end()) != bytes.end();
}

void missingRoundTripSameGenerationAndConflict()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    expect(store.load().error == WindowsProtectionStateStoreError::NotFound, "missing-both state was not NotFound");

    const auto firstRecord = record(7U, 6U);
    auto saved = store.saveRecord(firstRecord, std::nullopt);
    expect(saved.saved() && saved.stamp->generationFloor == 6U && saved.stamp->revision == 1U,
        "initial state did not save with revision 1");
    expect(io.writes.size() == 3U && io.writes[0] == WindowsProtectionStateFile::Floor &&
        io.writes[1] == WindowsProtectionStateFile::Record && io.writes[2] == WindowsProtectionStateFile::Floor,
        "save did not order floor-state-floor");

    const auto loaded = store.load();
    expect(loaded.loaded() && loaded.stamp == saved.stamp && digestJournalRecord(*loaded.record) == saved.stamp->recordDigest,
        "saved state did not load with matching completed floor");

    auto sameGeneration = firstRecord;
    sameGeneration.phase = ProtectionPhase::DisconnectedProtected;
    auto second = store.saveRecord(sameGeneration, saved.stamp);
    expect(second.saved() && second.stamp->generationFloor == 6U && second.stamp->revision == 2U,
        "same-generation native stage write did not advance only revision");
    expect(store.saveRecord(record(8U, 7U), saved.stamp).error == WindowsProtectionStateStoreError::StampConflict,
        "stale compare stamp was accepted");
}

void restartedOldStateReplayFailsClosed()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    auto first = store.saveRecord(record(7U, 6U), std::nullopt);
    expect(first.saved(), "unable to seed replay fixture");
    const auto oldRecordBytes = recordBytes(io);
    auto secondRecord = record(8U, 7U, ProtectionPhase::DisconnectedProtected);
    auto second = store.saveRecord(secondRecord, first.stamp);
    expect(second.saved(), "unable to advance replay fixture");
    recordBytes(io) = oldRecordBytes;
    auto replayed = store.load();
    expect(replayed.error == WindowsProtectionStateStoreError::RecoveryRequired && replayed.issue == WindowsProtectionStateLoadIssue::RecordDigest && !replayed.record && replayed.stamp == second.stamp,
        "old state replay with a newer completed floor loaded as authority");
    expect(store.saveRecord(record(9U, 8U), first.stamp).error == WindowsProtectionStateStoreError::RecoveryRequired,
        "old restarted writer did not fail closed after floor/state mismatch");
}

void readOnlySnapshotDoesNotTakeTheServicesWriterLeaseOrRepair()
{
    FakeIo io;
    WindowsProtectionStateStore writer(io);
    const auto value = record(7U, 6U);
    expect(writer.saveRecord(value, std::nullopt).saved(), "snapshot seed failed");
    const auto locks = io.locks;
    const auto writes = io.writes.size();
    io.lockError = WindowsProtectionStateFileIoError::LockFailure;
    struct SnapshotSource {
        FakeIo& io;
        WindowsProtectionStateFileRead readOnlySnapshotProtected(
            WindowsProtectionStateFile file, std::size_t maximumBytes)
        { return io.readProtected(file, maximumBytes); }
        WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximumBytes)
        { return io.readOwnerStopProtected(maximumBytes); }
    } source{io};
    WindowsProtectionStateSnapshotIo snapshot(source);
    WindowsProtectionStateStore reader(snapshot);
    const auto observed = reader.loadReadOnly();
    expect(observed.loaded() && digestJournalRecord(*observed.record) == digestJournalRecord(value) &&
        io.locks == locks && io.writes.size() == writes,
        "observer contended for the live service writer lease or changed protected state");
    expect(reader.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
        "snapshot did not preserve authenticated Stop absence");
    for (const auto error : {WindowsProtectionStateFileIoError::Unavailable,
            WindowsProtectionStateFileIoError::ReparseDetected, WindowsProtectionStateFileIoError::StorageFailure,
            WindowsProtectionStateFileIoError::Oversize, WindowsProtectionStateFileIoError::LockFailure}) {
        io.ownerStopReadError = error;
        const auto stop = reader.loadOwnerStop();
        expect(stop.error != WindowsProtectionStateStoreError::None &&
            stop.error != WindowsProtectionStateStoreError::NotFound && !stop.tombstone,
            "snapshot adapter converted an authority read failure to NotFound");
    }
    io.ownerStopReadError = WindowsProtectionStateFileIoError::None;
    setFloorPrepared(io);
    const auto preparedBytes = io.files;
    expect(reader.loadReadOnly().loaded() && io.files == preparedBytes &&
        io.locks == locks && io.writes.size() == writes,
        "observation completed an authenticated Prepared floor instead of only validating it");
    floorBytes(io).front() ^= 0xffU;
    const auto corrupt = reader.loadReadOnly();
    expect(!corrupt.loaded() && corrupt.issue == WindowsProtectionStateLoadIssue::FloorCodec &&
        io.locks == locks && io.writes.size() == writes,
        "unlocked observation bypassed the authenticated floor or repaired tampering");
    floorBytes(io).front() ^= 0xffU;
    expect(snapshot.writeAtomicProtected(WindowsProtectionStateFile::Record, {}) == WindowsProtectionStateFileIoError::LockFailure &&
        io.locks == locks && io.writes.size() == writes, "observation adapter exposed writer authority");
}
void partialFailureRetainsFloorAndCompletesAuthenticatedReplay()
{
    const auto value = record(7U, 6U);
    {
        FakeIo io;
        io.writeFaults = {WindowsProtectionStateFileIoError::StorageFailure};
        WindowsProtectionStateStore store(io);
        expect(store.saveRecord(value, std::nullopt).error == WindowsProtectionStateStoreError::RecoveryRequired,
            "first floor write failure did not fail closed");
        expect(!io.files[FakeIo::slot(WindowsProtectionStateFile::Floor)].has_value() &&
            !io.files[FakeIo::slot(WindowsProtectionStateFile::Record)].has_value(),
            "failed initial floor write left unexpected state");
    }
    {
        FakeIo io;
        io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
        WindowsProtectionStateStore store(io);
        const auto saved = store.saveRecord(value, std::nullopt);
        expect(saved.error == WindowsProtectionStateStoreError::RecoveryRequired && saved.stamp,
            "state write failure did not return retained prepared floor");
        const auto writes = io.writes.size();
        const auto preview = store.loadReadOnly();
        expect(preview.loaded() && preview.stamp == saved.stamp && io.writes.size() == writes,
            "read-only Prepared replay did not validate without publishing");
        const auto loaded = store.load();
        expect(loaded.loaded() && loaded.stamp == saved.stamp && digestJournalRecord(*loaded.record) == digestJournalRecord(value),
            "matching authenticated Prepared replay did not finish interrupted record publication");
    }
    {
        FakeIo io;
        io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
        WindowsProtectionStateStore store(io);
        const auto failed = store.saveRecord(value, std::nullopt);
        expect(failed.error == WindowsProtectionStateStoreError::RecoveryRequired && failed.stamp,
            "completed-floor failure did not retain highest floor");
        expect(store.load().loaded(), "matching Prepared floor plus published record did not complete");
        const auto recovered = store.commitRecovery(value, *failed.stamp);
        expect(recovered.saved() && recovered.stamp->revision == failed.stamp->revision + 1U,
            "explicit recovery commit did not complete from existing floor");
    }
}

void readbackCorruptionCorruptFloorAndUnavailableFailClosed()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    io.corruptNextRecordRead = true;
    const auto failed = store.saveRecord(record(7U, 6U), std::nullopt);
    expect(failed.error == WindowsProtectionStateStoreError::ReadbackMismatch && failed.stamp,
        "readback mismatch was not reported");

    io.corruptNextRecordRead = false;
    auto loaded = store.load();
    expect(loaded.loaded(), "one-shot readback corruption damaged stored record");

    floorBytes(io).front() ^= 0xffU;
    const auto corrupt=store.load();
    expect(corrupt.error == WindowsProtectionStateStoreError::RecoveryRequired && corrupt.issue == WindowsProtectionStateLoadIssue::FloorCodec,
        "corrupt floor did not fail closed");

    FakeIo unavailable;
    unavailable.lockError = WindowsProtectionStateFileIoError::Unavailable;
    WindowsProtectionStateStore unavailableStore(unavailable);
    expect(unavailableStore.load().error == WindowsProtectionStateStoreError::Unavailable,
        "unavailable lock was not propagated");

    FakeIo reparse;
    reparse.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::ReparseDetected;
    WindowsProtectionStateStore reparseStore(reparse);
    expect(reparseStore.load().error == WindowsProtectionStateStoreError::RecoveryRequired,
        "reparse read was not fail-closed as recovery required");
}

void matchingLegacyPreparedFloorCompletesAndOverflowIsRejected()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    const auto saved = store.saveRecord(record(7U, 6U), std::nullopt);
    expect(saved.saved(), "unable to seed pending-floor fixture");
    setFloorPrepared(io);
    auto loaded = store.load();
    expect(loaded.loaded() && loaded.stamp == saved.stamp,
        "exact legacy Prepared floor/record did not complete at its retained generation/revision");

    const auto recovered = store.commitRecovery(record(7U, 6U), *saved.stamp);
    expect(recovered.saved(), "unable to recover prepared floor fixture");
    setFloorRevisionMax(io);
    const WindowsProtectionStateStamp maxStamp{.generationFloor = recovered.stamp->generationFloor,
        .revision = (std::numeric_limits<std::uint64_t>::max)(), .recordDigest = recovered.stamp->recordDigest};
    expect(store.saveRecord(record(8U, 7U), maxStamp).error == WindowsProtectionStateStoreError::FloorOverflow,
        "floor revision overflow was not rejected");
}

void interruptedWritesRecoverThroughAdministrativeLifecycle()
{
    for (auto operation : {WindowsProtectionLifecycleOperation::AdministrativeRecovery,
                           WindowsProtectionLifecycleOperation::Uninstall,
                           WindowsProtectionLifecycleOperation::MachineMaintenance}) {
        for (unsigned interruptedStep = 0; interruptedStep < 3; ++interruptedStep) {
            FakeIo io; WindowsProtectionStateStore store(io);
            auto strict = record(7, 7); strict.mode = ProtectionMode::Strict;
            const auto old = store.saveRecord(strict, std::nullopt);
            expect(old.saved(), "seed Strict state failed");
            auto following = strict; following.generation.value = 8; following.generationFloor = 8;
            io.writeFaults.assign(interruptedStep, WindowsProtectionStateFileIoError::None);
            io.writeFaults.push_back(WindowsProtectionStateFileIoError::StorageFailure);
            expect(!store.saveRecord(following, old.stamp).saved(), "fault did not interrupt write");
            const auto torn = store.load();
            const auto retainedFloor = torn.stamp->generationFloor;
            bool ownedGuardActive = true;
            expect(torn.loaded() && torn.record->mode == ProtectionMode::Strict && torn.record->owner == strict.owner,
                "interruption replay lost the authenticated owner's Strict preference");
            const auto recovered = recoverWindowsProtectionLifecycle(operation, store, {true,true,true,true});
            expect(recovered.loaded() && ownedGuardActive && recovered.stamp->generationFloor >= retainedFloor,
                "administrative recovery erased floor or eagerly removed guard");
            const auto reason = operation == WindowsProtectionLifecycleOperation::Uninstall
                ? ProtectionReleaseReason::Uninstall : ProtectionReleaseReason::AdministrativeRecovery;
            auto intent = prepareWindowsProtectionUninstallIntent(*recovered.record, reason);
            expect(intent.has_value(), "recovered cleanup intent refused");
            const auto prepared = store.saveRecord(*intent, recovered.stamp);
            expect(prepared.saved(), "recovered cleanup intent not durable");
            // Same production intent/commit path; native effects are fake here.
            expect(!completeWindowsProtectionUninstallIntent(*intent, false), "unproved removal completed");
            ownedGuardActive = false;
            const auto complete = completeWindowsProtectionUninstallIntent(*intent, !ownedGuardActive);
            expect(complete.has_value() && store.saveRecord(*complete, prepared.stamp).saved(), "cleanup completion failed");
            const auto final = store.load();
            expect(final.loaded() && final.record->phase == ProtectionPhase::IdleOpen && !ownedGuardActive &&
                final.stamp->generationFloor >= retainedFloor && final.stamp->revision > old.stamp->revision,
                "Strict guard survived recovery/uninstall/repair or floor dropped");
        }
    }
}

void preparedTamperingAndDamagedAdministrativeRecoveryRemainSeparate()
{
    FakeIo io; WindowsProtectionStateStore store(io);
    const auto first = store.saveRecord(record(7U, 6U), std::nullopt);
    expect(first.saved(), "tamper fixture seed failed");
    auto next = record(8U, 7U);
    io.writeFaults = {WindowsProtectionStateFileIoError::None, WindowsProtectionStateFileIoError::StorageFailure};
    expect(!store.saveRecord(next, first.stamp).saved(), "tamper fixture did not interrupt");
    floorBytes(io).back() ^= 0xffU; // Digest covers the exact embedded next record.
    expect(store.load().error == WindowsProtectionStateStoreError::RecoveryRequired,
        "changed Prepared replay bytes gained journal authority");
    expect(!recoverWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::AdministrativeRecovery,
        store, {true,true,false,true}).loaded(), "foreign WFP proof promoted damaged authority");
    const auto recovered = recoverWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::AdministrativeRecovery,
        store, {true,true,true,true});
    expect(recovered.loaded() && recovered.record->mode == ProtectionMode::NoBlocking &&
        isZeroDigest(recovered.record->owner.principalDigest) && recovered.record->pendingTransition,
        "administrative release invented an unowned Strict preference");
    const auto complete = completeWindowsProtectionUninstallIntent(*recovered.record, true);
    expect(complete && complete->mode == ProtectionMode::NoBlocking && complete->phase == ProtectionPhase::IdleOpen,
        "proven administrative release left an unclaimable Strict record");
}

void noPlaintextSecretsOrPathsInRecordBytes()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    expect(store.saveRecord(record(7U, 6U), std::nullopt).saved(), "unable to seed privacy fixture");
    const auto& bytes = recordBytes(io);
    expect(!containsAscii(bytes, "secret") && !containsAscii(bytes, "profile") && !containsAscii(bytes, "http") &&
        !containsAscii(bytes, "private") && !containsAscii(bytes, "WireGuard"),
        "protection state stored plaintext secret/path markers");
}

void oneMissingOrOversizeFailsClosed()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    expect(store.saveRecord(record(7U, 6U), std::nullopt).saved(), "unable to seed missing fixture");
    io.files[FakeIo::slot(WindowsProtectionStateFile::Record)].reset();
    const auto missing=store.load();
    expect(missing.error == WindowsProtectionStateStoreError::RecoveryRequired && missing.issue == WindowsProtectionStateLoadIssue::RecordRead,
        "floor without state became NotFound or clean");

    FakeIo oversize;
    oversize.files[FakeIo::slot(WindowsProtectionStateFile::Floor)] = std::vector<std::uint8_t>(9000U, 1U);
    oversize.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::Oversize;
    WindowsProtectionStateStore oversizeStore(oversize);
    expect(oversizeStore.load().error == WindowsProtectionStateStoreError::RecoveryRequired,
        "oversize protected floor did not fail closed");
}

WindowsProtectionStopTombstone ownerStopFixture()
{
    auto released = record(9U, 8U, ProtectionPhase::ReleasePreparing);
    released.pendingTransition = PendingTransition{.command = ProtectionCommandKind::Release,
        .targetPhase = ProtectionPhase::IdleOpen, .waitingFor = StageKind::Cleanup,
        .idempotency = {.keyDigest = digest(50U), .requestDigest = digest(60U)},
        .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
    return {.earliestConnection = {.machineSessionId = released.generation.machineSessionId, .value = 7U},
        .latestConnection = {.machineSessionId = released.generation.machineSessionId, .value = 8U},
        .releasedRecord = released};
}

void ownerStopIsIndependentOfJournalWriterAndMatchesOnlyItsConnection()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    expect(store.saveRecord(record(7U, 6U), std::nullopt).saved(), "owner-Stop journal seed failed");
    const auto journalFiles = io.files;
    const auto journalWrites = io.writes;
    const auto locks = io.locks;
    const auto stopReads = io.ownerStopReads;
    io.lockError = WindowsProtectionStateFileIoError::LockFailure;
    io.writeFaults = {WindowsProtectionStateFileIoError::StorageFailure};
    const auto tombstone = ownerStopFixture();
    expect(store.writeOwnerStop(tombstone) == WindowsProtectionStateStoreError::None,
        "owner-Stop queued behind the journal lease or used journal writer IO");
    WindowsProtectionStateStore restarted(io);
    const auto loaded = restarted.loadOwnerStop();
    expect(loaded.error == WindowsProtectionStateStoreError::None && loaded.tombstone &&
        loaded.tombstone->earliestConnection == tombstone.earliestConnection &&
        loaded.tombstone->latestConnection == tombstone.latestConnection &&
        digestJournalRecord(loaded.tombstone->releasedRecord) == digestJournalRecord(tombstone.releasedRecord),
        "independent Stop publication did not survive store restart with exact release authority");
    expect(loaded.tombstone->matches(record(7U, 6U)) && loaded.tombstone->matches(record(8U, 7U)) &&
        loaded.tombstone->matches(tombstone.releasedRecord),
        "Stop marker did not cover both durable and in-flight generations of its connection");
    expect(!loaded.tombstone->matches(record(6U, 5U)) && !loaded.tombstone->matches(record(10U, 9U)),
        "Stop marker affected an older or newer connection epoch");
    auto other = record(7U, 6U);
    other.generationFloor = 1U;
    expect(!loaded.tombstone->matches(other), "Stop marker accepted an unauthenticated earlier floor for the same generation");
    other = record(7U, 6U);
    other.owner.authorizationEpoch++;
    expect(!loaded.tombstone->matches(other), "Stop marker matched a different owner authorization epoch");
    other = record(7U, 6U); other.owner.logonDigest = digest(90U);
    expect(!loaded.tombstone->matches(other), "Stop marker matched a different owner logon");
    other = record(7U, 6U); other.owner.principalDigest = digest(91U);
    expect(!loaded.tombstone->matches(other), "Stop marker matched a different principal");
    other = record(7U, 6U); other.generation.machineSessionId = session(80U);
    expect(!loaded.tombstone->matches(other), "Stop marker matched another machine session");
    other = record(7U, 6U); other.owner = {};
    expect(loaded.tombstone->matches(other), "Stop marker missed the unowned durable record before first ownership publication");
    other.generation.value = 10U;
    expect(!loaded.tombstone->matches(other), "Stop marker affected a later unowned handoff outside the connection interval");
    expect(store.retireOwnerStop() == WindowsProtectionStateStoreError::None &&
        restarted.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
        "authenticated retirement did not remove owner-Stop authority");
    expect(io.locks == locks && io.files == journalFiles && io.writes == journalWrites && io.writeFaults.size() == 1U &&
        io.ownerStopWrites == 2 && io.ownerStopReads == stopReads + 2,
        "owner-Stop or retirement touched journal locks, journal leaves, or journal fault stream");
    auto completed = tombstone;
    completed.latestConnection = completed.releasedRecord.generation;
    completed.releasedRecord.phase = ProtectionPhase::IdleOpen;
    completed.releasedRecord.pendingTransition.reset();
    expect(store.writeOwnerStop(completed) == WindowsProtectionStateStoreError::CodecInvalid,
        "an arbitrary IdleOpen record was accepted as duplicate Stop authority");
    completed.releasedRecord.idempotencyReceiptCount = 1U;
    completed.releasedRecord.idempotencyReceipts[0] = IdempotencyReceipt{
        .idempotency = tombstone.releasedRecord.pendingTransition->idempotency,
        .generation = completed.releasedRecord.generation, .command = ProtectionCommandKind::Release,
        .result = ProtectionError::None, .completed = true};
    expect(store.writeOwnerStop(completed) == WindowsProtectionStateStoreError::None &&
        store.loadOwnerStop().tombstone->matches(completed.releasedRecord),
        "completed duplicate Stop at its exact release generation was refused");
}

void malformedOwnerStopAndPublicationFailureNeverGainAuthority()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    expect(store.saveRecord(record(7U, 6U), std::nullopt).saved(), "malformed Stop journal seed failed");
    expect(store.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound, "missing owner-Stop was not absent");
    auto tombstone = ownerStopFixture();
    for (unsigned invalid = 0U; invalid < 5U; ++invalid) {
        auto changed = tombstone;
        switch (invalid) {
        case 0U: changed.earliestConnection.value = 0U; break;
        case 1U: changed.earliestConnection.value = 9U; break;
        case 2U: changed.latestConnection.value = 10U; break;
        case 3U: changed.latestConnection.machineSessionId = session(90U); break;
        default: changed.releasedRecord.pendingTransition->releaseReason = ProtectionReleaseReason::NormalDisconnect; break;
        }
        expect(store.writeOwnerStop(changed) == WindowsProtectionStateStoreError::CodecInvalid && !io.ownerStopBytes,
            "invalid owner-Stop scope gained durable authority");
    }
    expect(store.writeOwnerStop(tombstone) == WindowsProtectionStateStoreError::None, "valid owner-Stop seed failed");
    const auto good = *io.ownerStopBytes;
    io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    expect(store.retireOwnerStop() == WindowsProtectionStateStoreError::RecoveryRequired && *io.ownerStopBytes == good &&
        store.loadOwnerStop().tombstone.has_value(), "failed retirement erased a durable owner-Stop");
    io.ownerStopBytes.reset();
    expect(store.writeOwnerStop(tombstone) == WindowsProtectionStateStoreError::RecoveryRequired && !io.ownerStopBytes,
        "failed Stop publication invented crash durability");
    io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
    for (unsigned invalid = 0U; invalid < 5U; ++invalid) {
        io.ownerStopBytes = good;
        switch (invalid) {
        case 0U: io.ownerStopBytes->front() ^= 0xffU; break;
        case 1U: io.ownerStopBytes->resize(12U); break;
        case 2U: io.ownerStopBytes->at(8U) = 2U; break;
        case 3U: io.ownerStopBytes->at(25U) ^= 0xffU; break;
        default: io.ownerStopBytes->push_back(0U); break;
        }
        const auto loaded = store.loadOwnerStop();
        expect(loaded.error == WindowsProtectionStateStoreError::CodecInvalid && !loaded.tombstone,
            "malformed owner-Stop bytes gained release authority");
    }
    io.ownerStopReadError = WindowsProtectionStateFileIoError::StorageFailure;
    expect(store.loadOwnerStop().error == WindowsProtectionStateStoreError::RecoveryRequired,
        "owner-Stop authentication/read failure became an absent marker");
    io.ownerStopReadError = WindowsProtectionStateFileIoError::None;
    expect(store.retireOwnerStop() == WindowsProtectionStateStoreError::None, "retired marker fixture failed");
    io.ownerStopBytes->push_back(0U);
    expect(store.loadOwnerStop().error == WindowsProtectionStateStoreError::CodecInvalid,
        "retired marker with unauthenticated trailing authority was accepted");
}

void exactNormalTerminalCertificateIsIndependentAndPreservesItsOperationEpoch()
{
    for (const bool explicitMode : {false, true}) {
        FakeIo io;
        WindowsProtectionStateStore store(io);
        const auto active = store.saveRecord(record(7U, 6U), std::nullopt);
        expect(active.saved(), "Normal terminal certificate active seed");
        auto terminal = record(7U, 6U, ProtectionPhase::IdleOpen);
        terminal.modeExplicitlyChosen = explicitMode;
        if (explicitMode) terminal.resumeSelection = SelectionReference{
            .stagedSelectionDigest = digest(70U), .profileValidityAnchorDigest = digest(80U),
            .stagedSelectionPresent = true, .profileValidityAnchorPresent = true, .originalValidityProofPreserved = true};
        terminal.idempotencyReceiptCount = 1U;
        terminal.idempotencyReceipts[0] = IdempotencyReceipt{
            .idempotency = {.keyDigest = digest(50U), .requestDigest = digest(60U)},
            .generation = terminal.generation, .command = ProtectionCommandKind::DisconnectProtected,
            .deadlineElapsedMs = ReleasedReconnectDeadline, .completed = true};
        expect(windowsProtectionNormalTerminalRelease(terminal), "exact Normal terminal proof refused");
        const WindowsProtectionStopTombstone certificate{.earliestConnection = terminal.generation,
            .latestConnection = terminal.generation, .releasedRecord = terminal};
        const auto files = io.files;
        const auto writes = io.writes;
        const auto locks = io.locks;
        io.lockError = WindowsProtectionStateFileIoError::LockFailure;
        io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        expect(store.writeOwnerStop(certificate) == WindowsProtectionStateStoreError::None &&
            io.files == files && io.writes == writes && io.locks == locks,
            "Normal terminal publication waited for or mutated the unreadable main journal");
        io.lockError = WindowsProtectionStateFileIoError::None;
        io.readErrors = {};
        WindowsProtectionStateStore restarted(io);
        const auto restored = restarted.loadOwnerStop();
        expect(restored.tombstone && restored.tombstone->matches(record(7U, 6U)) &&
            restored.tombstone->releasedRecord.modeExplicitlyChosen == explicitMode &&
            restored.tombstone->releasedRecord.resumeSelection == terminal.resumeSelection &&
            restored.tombstone->releasedRecord.idempotencyReceipts[0].generation == terminal.generation &&
            restored.tombstone->releasedRecord.idempotencyReceipts[0].idempotency == terminal.idempotencyReceipts[0].idempotency &&
            windowsProtectionNormalTerminalRelease(restored.tombstone->releasedRecord),
            "restart lost the exact terminal command39 epoch or fabricated an explicit preference");
        for (unsigned invalid = 0U; invalid != 8U; ++invalid) {
            auto changed = certificate;
            switch (invalid) {
            case 0U: changed.releasedRecord.mode = ProtectionMode::Strict; break;
            case 1U: changed.releasedRecord.legacyUnmanagedSession = true; break;
            case 2U: changed.releasedRecord.recoveryDeadlineElapsedMs = 50'000U; break;
            case 3U: changed.releasedRecord.idempotencyReceipts[0].deadlineElapsedMs = RetainedReconnectDeadline; break;
            case 4U: changed.releasedRecord.idempotencyReceipts[0].deadlineElapsedMs = 0U; break;
            case 5U: changed.releasedRecord.idempotencyReceipts[0].generation.value--; break;
            case 6U: changed.releasedRecord.owner = {}; break;
            default: changed.pendingJournalBinding = true; break;
            }
            const auto before = io.ownerStopBytes;
            expect(restarted.writeOwnerStop(changed) == WindowsProtectionStateStoreError::CodecInvalid && io.ownerStopBytes == before,
                "nonterminal or wrong-epoch image gained independent Normal release authority");
        }
        const auto newer = restarted.saveRecord(record(9U, 8U), active.stamp);
        expect(newer.saved() && restarted.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
            "old Normal terminal certificate revoked a newer admitted connection");
    }
}

void newerDurableFloorSupersedesUnretiredStopEvenWhenJournalReadFails()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    const auto old = store.saveRecord(record(7U, 6U), std::nullopt);
    expect(old.saved() && store.writeOwnerStop(ownerStopFixture()) == WindowsProtectionStateStoreError::None,
        "floor supersession Stop seed failed");
    const auto marker = io.ownerStopBytes;
    io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    expect(store.retireOwnerStop() == WindowsProtectionStateStoreError::RecoveryRequired,
        "retirement failure fixture did not retain marker");
    const auto newer = store.saveRecord(record(11U, 10U), old.stamp);
    expect(newer.saved() && io.ownerStopBytes == marker && !store.loadOwnerStop().tombstone,
        "new durable generation floor failed to supersede the unretired Stop leaf");
    io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
    expect(!store.load().loaded() && store.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
        "journal read failure reactivated a superseded Stop leaf");
    io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
    const auto unknown = store.loadOwnerStop();
    expect(!unknown.tombstone && unknown.error == WindowsProtectionStateStoreError::RecoveryRequired,
        "floor read failure was treated as proof that an old Stop applies");
}

void stopReplayAuthenticatesFloorOnlyAfterTheJournalReaderLease()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    expect(store.saveRecord(record(7U, 6U), std::nullopt).saved() &&
        store.writeOwnerStop(ownerStopFixture()) == WindowsProtectionStateStoreError::None,
        "reader lease Stop fixture failed");
    FakeIo restarted;
    restarted.requireJournalLease = true;
    restarted.files = io.files;
    restarted.ownerStopBytes = io.ownerStopBytes;
    WindowsProtectionStateStore restartedStore(restarted);
    expect(!restartedStore.loadOwnerStop().tombstone,
        "Stop replay read the floor without the production journal reader lease");
    const auto journal = restartedStore.load();
    const auto marker = restartedStore.loadOwnerStop();
    expect(journal.loaded() && marker.tombstone && marker.tombstone->matches(*journal.record),
        "authenticated Stop became unavailable after establishing the journal reader lease");
}

void pendingStartupStopBindsDurablyBeforeAnyNewerJournalPublication()
{
    for (const auto mode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        FakeIo io;
        WindowsProtectionStateStore store(io);
        auto original = record(17U, 16U);
        original.mode = mode; original.modeExplicitlyChosen = true;
        const auto seeded = store.saveRecord(original, std::nullopt);
        expect(seeded.saved(), "pending Stop journal seed failed");
        auto pending = ownerStopFixture();
        pending.pendingJournalBinding = true;
        pending.pendingBindingFloor = seeded.stamp->generationFloor;
        pending.releasedRecord.generation.machineSessionId = session(90U);
        pending.earliestConnection.machineSessionId = session(90U);
        pending.latestConnection.machineSessionId = session(90U);
        pending.releasedRecord.owner.logonDigest = digest(91U);
        pending.releasedRecord.owner.authorizationEpoch++;
        const auto journal = io.files;
        const auto locks = io.locks;
        io.lockError = WindowsProtectionStateFileIoError::LockFailure;
        io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
        expect(store.writeOwnerStop(pending) == WindowsProtectionStateStoreError::None &&
            io.locks == locks && io.files == journal && !store.loadOwnerStop().tombstone,
            "pending Stop depended on the unreadable journal or gained unauthenticated release authority");
        io.lockError = WindowsProtectionStateFileIoError::None;
        io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::None;
        WindowsProtectionStateStore restarted(io);
        const auto authenticated = restarted.load();
        const auto rebound = restarted.loadOwnerStop();
        expect(authenticated.loaded() && rebound.tombstone && !rebound.tombstone->pendingJournalBinding &&
            rebound.tombstone->matches(*authenticated.record) && rebound.tombstone->releasedRecord.mode == mode &&
            rebound.tombstone->releasedRecord.owner == original.owner,
            "crash lost a successfully published Stop awaiting startup journal binding");
        auto foreign = original; foreign.owner.principalDigest = digest(92U);
        expect(!rebound.tombstone->matches(foreign), "pending Stop gained another principal's connection authority");
        auto newer = original; newer.generation.value += 3U; newer.generationFloor = newer.generation.value - 1U;
        io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        expect(!restarted.saveRecord(newer, authenticated.stamp).saved() && io.files == journal &&
            restarted.loadOwnerStop().tombstone.has_value(),
            "new journal overtook a pending Stop whose exact binding could not be persisted");
        io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
        expect(restarted.saveRecord(newer, authenticated.stamp).saved() && !restarted.loadOwnerStop().tombstone,
            "newer durable Connect failed to supersede the now exact pending Stop");
        const auto boundBytes = io.ownerStopBytes;
        io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        expect(restarted.retireOwnerStop() == WindowsProtectionStateStoreError::RecoveryRequired &&
            io.ownerStopBytes == boundBytes && !restarted.loadOwnerStop().tombstone,
            "failed retirement reactivated the previous pending Stop against a newer connection");
    }
}

void latePendingStartupStopCannotBindToNewDurableStart()
{
    for (const bool evictReleaseReceipt : {false, true}) {
        for (const bool crossInstance : {false, true}) {
            FakeIo io;
            WindowsProtectionStateStore originalStore(io);
            auto original = record(17U, 16U);
            const auto seeded = originalStore.saveRecord(original, std::nullopt);
            expect(seeded.saved(), "late pending Stop original journal seed failed");
            auto pending = ownerStopFixture();
            pending.pendingJournalBinding = true;
            pending.pendingBindingFloor = seeded.stamp->generationFloor;
            pending.releasedRecord.generation.machineSessionId = session(90U);
            pending.earliestConnection.machineSessionId = session(90U);
            pending.latestConnection.machineSessionId = session(90U);
            io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
            expect(originalStore.writeOwnerStop(pending) == WindowsProtectionStateStoreError::None,
                "held pending Stop could not capture its independent publication bytes");
            const auto lateBytes = io.ownerStopBytes;
            io.readErrors = {};
            WindowsProtectionStateStore nextInstance(io);
            auto& store = crossInstance ? nextInstance : originalStore;
            const auto durable = store.load();
            const auto bound = store.loadOwnerStop();
            expect(durable.loaded() && bound.tombstone && bound.tombstone->matches(original),
                "pending Stop failed to bind to its old request before late-publication schedule");
            auto released = bound.tombstone->releasedRecord;
            const auto releaseIdentity = released.pendingTransition->idempotency;
            expect(retainProtectionReceipt(released, IdempotencyReceipt{.idempotency = releaseIdentity,
                    .generation = released.generation, .command = ProtectionCommandKind::Release, .completed = true}),
                "late pending Stop release receipt fixture failed");
            released.phase = ProtectionPhase::IdleOpen;
            released.pendingTransition.reset();
            released.pendingStage.reset();
            const auto stopped = store.saveRecord(released, durable.stamp);
            expect(stopped.saved(), "pending Stop main negative failed before fresh Start");
            auto fresh = released;
            fresh.phase = ProtectionPhase::OnlineProtected;
            fresh.generation.value += 3U;
            fresh.generationFloor = fresh.generation.value - 1U;
            auto saved = store.saveRecord(fresh, stopped.stamp);
            expect(saved.saved(), "fresh durable Start failed after main Stop binding");
            if (evictReleaseReceipt) {
                for (std::uint8_t index = 0U; index < 2U * MaxProtectionReceipts; ++index) {
                    fresh.generation.value++;
                    fresh.generationFloor = fresh.generation.value - 1U;
                    expect(retainProtectionReceipt(fresh, IdempotencyReceipt{
                            .idempotency = {.keyDigest = digest(static_cast<std::uint8_t>(100U + index)),
                                .requestDigest = digest(static_cast<std::uint8_t>(150U + index))},
                            .generation = fresh.generation, .command = ProtectionCommandKind::SetMode, .completed = true}),
                        "receipt pressure could not fill the real bounded receipt cache");
                    saved = store.saveRecord(fresh, saved.stamp);
                    expect(saved.saved(), "receipt pressure journal publication failed");
                }
            }
            const bool retained = std::any_of(fresh.idempotencyReceipts.begin(),
                fresh.idempotencyReceipts.begin() + fresh.idempotencyReceiptCount,
                [&](const auto& receipt) { return receipt.idempotency == releaseIdentity; });
            expect(retained != evictReleaseReceipt && lastExplicitOwnerStopGeneration(fresh).has_value(),
                "late pending Stop fixture did not preserve/evict the original receipt while retaining its Stop watermark");
            io.ownerStopBytes = lateBytes;
            WindowsProtectionStateStore restarted(io);
            const auto afterCrash = restarted.load();
            const auto obsolete = restarted.loadOwnerStop();
            expect(afterCrash.loaded() && digestJournalRecord(*afterCrash.record) == digestJournalRecord(fresh) &&
                !obsolete.tombstone && obsolete.error == WindowsProtectionStateStoreError::NotFound,
                std::string("late unbound Stop gained authority over fresh Start: receipt=") +
                    (evictReleaseReceipt ? "evicted" : "retained") + (crossInstance ? " cross-instance" : " same-instance"));
            io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
            expect(restarted.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
                "journal read outage revived a pending Stop superseded by the higher authenticated floor");
            io.readErrors = {};
            io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
            auto later = fresh;
            later.generation.value++;
            later.generationFloor = later.generation.value - 1U;
            expect(restarted.saveRecord(later, saved.stamp).saved(),
                "save path rebound an obsolete pending Stop instead of checking its durable floor first");
        }
    }
}

void unknownStartupStopFloorNeverInventsDurableScope()
{
    FakeIo io;
    WindowsProtectionStateStore seededStore(io);
    const auto seeded = seededStore.saveRecord(record(17U, 16U), std::nullopt);
    expect(seeded.saved() && seededStore.lastAuthenticatedFloor() == std::optional<std::uint64_t>{16U},
        "a successful journal save did not retain its authenticated floor for outage-only Stop capture");
    WindowsProtectionStateStore newProcess(io);
    io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
    io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
    expect(!newProcess.load().loaded() && !newProcess.lastAuthenticatedFloor(),
        "a brand new process fabricated scope while both journal and floor were unreadable");
    auto pending = ownerStopFixture();
    pending.pendingJournalBinding = true;
    WindowsProtectionStateFileIoError publication = WindowsProtectionStateFileIoError::None;
    expect(newProcess.writeOwnerStop(pending, &publication) == WindowsProtectionStateStoreError::Unavailable &&
        publication == WindowsProtectionStateFileIoError::Unavailable && io.ownerStopBytes &&
        newProcess.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
        "unscoped Stop bytes were mistaken for confirmed applicable negative authority");
    const auto unscopedLateBytes = io.ownerStopBytes;
    io.readErrors = {};
    expect(newProcess.load().loaded() && newProcess.lastAuthenticatedFloor() == std::optional<std::uint64_t>{16U},
        "read recovery failed to retain its first authenticated floor");
    auto newer = record(21U, 20U);
    io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    const auto accepted = newProcess.saveRecord(newer, seeded.stamp);
    expect(accepted.saved(), "inert unscoped debt imposed a leaf-write veto on a later explicit Start");
    io.ownerStopBytes = unscopedLateBytes;
    WindowsProtectionStateStore restarted(io);
    const auto durable = restarted.load();
    expect(durable.loaded() && digestJournalRecord(*durable.record) == digestJournalRecord(newer) &&
        restarted.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
        "late legacy/unscoped leaf revoked or blocked a later durable active request");
    io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
    expect(!restarted.load().loaded() && restarted.lastAuthenticatedFloor() == std::optional<std::uint64_t>{20U},
        "an unreadable floor erased its previously authenticated conservative ceiling");
    io.readErrors = {};
    pending.pendingBindingFloor = seededStore.lastAuthenticatedFloor();
    io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
    expect(seededStore.writeOwnerStop(pending) == WindowsProtectionStateStoreError::None &&
        seededStore.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
        "a stale cached floor acquired authority beyond its captured ceiling");
    auto later = newer;
    later.generation.value++;
    later.generationFloor++;
    io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    expect(restarted.saveRecord(later, accepted.stamp).saved(),
        "obsolete scoped debt required a successful retirement before preserving current active authority");
}

void leasedUnknownStartupStopUsesRetainedLeaseAndBlocksFreshStartsUntilReturn()
{
    for (const bool evictOperation : {false, true}) {
        FakeIo seed;
        WindowsProtectionStateStore seedStore(seed);
        const auto original = record(17U, 16U);
        const auto seeded = seedStore.saveRecord(original, std::nullopt);
        expect(seeded.saved(), "leased unknown seed failed");
        auto ioOwner = std::make_shared<FakeIo>();
        auto& io = *ioOwner;
        io.files = seed.files;
        WindowsProtectionStateStore cold(ioOwner);
        io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Floor)] = WindowsProtectionStateFileIoError::StorageFailure;
        io.readErrors[FakeIo::slot(WindowsProtectionStateFile::Record)] = WindowsProtectionStateFileIoError::StorageFailure;
        expect(!cold.load().loaded() && !cold.lastAuthenticatedFloor() && cold.hasRetainedJournalLease(),
            "cold unreadable floor invented a cache or failed to retain the real writer lease proof");
        auto debt = cold.acquireUnknownPublicationDebt();
        expect(debt && debt->active() && cold.hasUnknownPublicationDebt(),
            "unknown publication did not reserve shared debt before queue admission");
        auto pending = ownerStopFixture();
        pending.pendingJournalBinding = true;
        pending.pendingBindingLeased = true;
        expect(cold.writeOwnerStop(pending) == WindowsProtectionStateStoreError::None &&
            io.ownerStopBytes && io.ownerStopBytes->at(8U) == 7U,
            "retained writer lease did not publish the distinct authenticated unknown-scope format");
        const auto lateBytes = io.ownerStopBytes;
        io.readErrors = {};
        // A fresh byte image models process death: the old writer cannot commit
        // after this cut and the OS has released its retained journal lease.
        FakeIo crashImage;
        crashImage.files = io.files;
        crashImage.ownerStopBytes = io.ownerStopBytes;
        WindowsProtectionStateStore afterCrash(crashImage);
        const auto crashRecord = afterCrash.load();
        const auto crashStop = afterCrash.loadOwnerStop();
        expect(crashRecord.loaded() && crashStop.tombstone && crashStop.tombstone->matches(original),
            "cold floor outage Stop was lost after crash without a fresh Start");
        WindowsProtectionStateStore second(ioOwner);
        const auto beforeWrites = io.writes;
        const auto beforeLocks = io.locks;
        expect(second.hasUnknownPublicationDebt() &&
            second.saveRecord(record(21U, 20U), seeded.stamp).error == WindowsProtectionStateStoreError::Unavailable &&
            io.writes == beforeWrites && io.locks == beforeLocks,
            "another Store over the same IO admitted a fresh positive while an unknown writer could still land");
        const auto durable = cold.load();
        const auto bound = cold.loadOwnerStop();
        expect(durable.loaded() && bound.tombstone, "leased unknown could not bind after read recovery");
        auto negative = bound.tombstone->releasedRecord;
        const auto operation = negative.pendingTransition->idempotency;
        expect(retainProtectionReceipt(negative, IdempotencyReceipt{.idempotency = operation,
                .generation = negative.generation, .command = ProtectionCommandKind::Release, .completed = true}),
            "leased unknown completed receipt fixture failed");
        negative.phase = ProtectionPhase::IdleOpen;
        negative.pendingTransition.reset(); negative.pendingStage.reset();
        auto saved = cold.saveRecord(negative, durable.stamp);
        expect(saved.saved(), "shared unknown writer debt vetoed main negative cleanup");
        if (evictOperation) {
            for (std::uint8_t index = 0U; index < 2U * MaxProtectionReceipts; ++index) {
                negative.generation.value++; negative.generationFloor = negative.generation.value - 1U;
                expect(retainProtectionReceipt(negative, IdempotencyReceipt{
                        .idempotency = {.keyDigest = digest(static_cast<std::uint8_t>(100U + index)),
                            .requestDigest = digest(static_cast<std::uint8_t>(150U + index))},
                        .generation = negative.generation, .command = ProtectionCommandKind::SetMode, .completed = true}),
                    "leased unknown negative receipt pressure failed");
                saved = cold.saveRecord(negative, saved.stamp);
                expect(saved.saved(), "leased unknown debt vetoed negative preference cleanup");
            }
        }
        const bool retained = std::any_of(negative.idempotencyReceipts.begin(),
            negative.idempotencyReceipts.begin() + negative.idempotencyReceiptCount,
            [&](const auto& receipt) { return receipt.idempotency == operation; });
        expect(retained != evictOperation && lastExplicitOwnerStopGeneration(negative).has_value(),
            "leased unknown cache fixture lost its exact pinned Stop marker");
        io.ownerStopBytes = lateBytes;
        expect(cold.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
            "late leased unknown bytes rejected an already completed exact Stop main record");
        auto fresh = negative;
        fresh.phase = ProtectionPhase::OnlineProtected;
        fresh.generation.value += 3U; fresh.generationFloor = fresh.generation.value - 1U;
        expect(second.saveRecord(fresh, saved.stamp).error == WindowsProtectionStateStoreError::Unavailable,
            "main negative binding incorrectly retired unknown writer debt before the callable returned");
        debt->release(); debt->release();
        expect(!debt->active() && !cold.hasUnknownPublicationDebt() && !second.hasUnknownPublicationDebt(),
            "explicit callable return did not release shared debt exactly once");
        io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
        const auto refused = second.saveRecord(fresh, saved.stamp);
        const auto retainedNegative = cold.load();
        expect(!refused.saved() && retainedNegative.loaded() &&
            digestJournalRecord(*retainedNegative.record) == digestJournalRecord(negative),
            "failed leased leaf retirement allowed a new Start to overtake its durable binding");
        io.ownerStopWriteError = WindowsProtectionStateFileIoError::None;
        const auto accepted = second.saveRecord(fresh, saved.stamp);
        expect(accepted.saved() && second.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
            "fresh Start remained blocked after writer return and successful leased-leaf retirement");
    }
}

void leasedUnknownProofCannotBeForgedByMissingOrObservationOnlyLease()
{
    auto io = std::make_shared<FakeIo>();
    WindowsProtectionStateStore store(io);
    auto pending = ownerStopFixture();
    pending.pendingJournalBinding = true; pending.pendingBindingLeased = true;
    expect(!store.hasRetainedJournalLease() && !store.acquireUnknownPublicationDebt() &&
        store.writeOwnerStop(pending) == WindowsProtectionStateStoreError::Unavailable && !io->ownerStopBytes,
        "forged leased unknown flag acquired durable authority without a successful writer lock");
    io->lockError = WindowsProtectionStateFileIoError::LockFailure;
    expect(!store.load().loaded() && !store.hasRetainedJournalLease() && !store.acquireUnknownPublicationDebt(),
        "failed journal lock supplied a retained lease proof");
    io->lockError = WindowsProtectionStateFileIoError::None;
    expect(store.saveRecord(record(17U, 16U), std::nullopt).saved(), "snapshot lease fixture seed failed");
    struct SnapshotSource {
        FakeIo& io;
        WindowsProtectionStateFileRead readOnlySnapshotProtected(WindowsProtectionStateFile file, std::size_t maximum)
        { return io.readProtected(file, maximum); }
        WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximum)
        { return io.readOwnerStopProtected(maximum); }
    } source{*io};
    auto snapshot = std::make_shared<WindowsProtectionStateSnapshotIo<SnapshotSource>>(source);
    WindowsProtectionStateStore reader(snapshot);
    expect(reader.loadReadOnly().loaded() && !snapshot->retainsJournalLease() && !reader.hasRetainedJournalLease() &&
        !reader.acquireUnknownPublicationDebt() && reader.writeOwnerStop(pending) == WindowsProtectionStateStoreError::Unavailable,
        "observation-only snapshot lock minted leased unknown Stop authority");
}

void lateLeasedStopSettlesOldIncompleteOrFailedReceiptAfterNewerStop()
{
    for (const bool failedOriginal : {false, true}) {
        auto ioOwner = std::make_shared<FakeIo>();
        auto& io = *ioOwner;
        WindowsProtectionStateStore store(ioOwner);
        const auto original = record(17U, 16U);
        const auto seeded = store.saveRecord(original, std::nullopt);
        expect(seeded.saved(), "late leased settlement original seed failed");
        auto pending = ownerStopFixture();
        pending.pendingJournalBinding = true; pending.pendingBindingLeased = true;
        auto debt = store.acquireUnknownPublicationDebt();
        expect(debt && debt->tryClaimWriter() && !debt->tryClaimWriter() && debt->active(),
            "a secondary waiter claimed or released the one-shot unknown writer debt");
        expect(store.writeOwnerStop(pending) == WindowsProtectionStateStoreError::None,
            "late leased settlement Stop A leaf seed failed");
        const auto lateBytes = io.ownerStopBytes;
        const auto boundA = store.loadOwnerStop();
        expect(boundA.tombstone.has_value(), "late leased settlement Stop A did not bind");
        auto first = boundA.tombstone->releasedRecord;
        const auto originalOperation = first.pendingTransition->idempotency;
        const auto savedA = store.saveRecord(first, seeded.stamp);
        expect(savedA.saved(), "late leased settlement main Stop A failed");
        const ProtectionCommand stopB{.kind = ProtectionCommandKind::Release,
            .actor = {.identity = first.owner, .processOwnerKey = digest(95U), .authenticated = true},
            .expected = first.generation,
            .idempotency = {.keyDigest = digest(70U), .requestDigest = digest(80U)},
            .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
        auto next = reduceProtection(first, stopB, first.clockAnchor);
        expect(next.error == ProtectionError::None && retainExplicitOwnerStopMarker(next.record),
            "newer Stop B could not interrupt Stop A with its own pinned marker");
        auto negative = next.record;
        const auto newerStopGeneration = negative.generation;
        expect(retainProtectionReceipt(negative, IdempotencyReceipt{.idempotency = stopB.idempotency,
                .generation = negative.generation, .command = ProtectionCommandKind::Release, .completed = true}),
            "late leased settlement Stop B completion fixture failed");
        negative.phase = ProtectionPhase::IdleOpen;
        negative.pendingTransition.reset(); negative.pendingStage.reset();
        const IdempotencyReceipt oldOperation{.idempotency = originalOperation,
            .generation = first.generation, .command = ProtectionCommandKind::Release,
            .result = failedOriginal ? ProtectionError::RecoveryRequired : ProtectionError::None,
            .completed = failedOriginal};
        expect(retainProtectionReceipt(negative, oldOperation), "old Stop A receipt replacement failed");
        auto saved = store.saveRecord(negative, savedA.stamp);
        expect(saved.saved(), "late leased settlement completed Stop B main write failed");
        for (std::uint8_t index = 0U; index < 2U * MaxProtectionReceipts; ++index) {
            negative.generation.value++; negative.generationFloor = negative.generation.value - 1U;
            expect(retainProtectionReceipt(negative, IdempotencyReceipt{
                    .idempotency = {.keyDigest = digest(static_cast<std::uint8_t>(100U + index)),
                        .requestDigest = digest(static_cast<std::uint8_t>(150U + index))},
                    .generation = negative.generation, .command = ProtectionCommandKind::SetMode, .completed = true}) &&
                retainProtectionReceipt(negative, oldOperation),
                "late leased settlement receipt pressure could not preserve the stale operation");
            saved = store.saveRecord(negative, saved.stamp);
            expect(saved.saved(), "late leased settlement idle preference publication failed");
        }
        const ProtectionCommand oldMarker{.kind = ProtectionCommandKind::Release, .expected = first.generation,
            .idempotency = originalOperation, .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
        const auto oldMarkerKey = digestProtectionCommand(oldMarker);
        expect(lastExplicitOwnerStopGeneration(negative) == newerStopGeneration &&
            std::none_of(negative.idempotencyReceipts.begin(),
                negative.idempotencyReceipts.begin() + negative.idempotencyReceiptCount,
                [&](const auto& receipt) { return receipt.idempotency.keyDigest == oldMarkerKey; }),
            "late leased settlement fixture did not evict A marker while pinning B marker");
        io.ownerStopBytes = lateBytes;
        const auto settled = store.loadOwnerStop();
        expect(settled.tombstone && settled.error == WindowsProtectionStateStoreError::None &&
            settled.tombstone->matches(negative) &&
            settled.tombstone->releasedRecord.phase == ProtectionPhase::ReleasePreparing &&
            settled.tombstone->releasedRecord.generation.value > negative.generation.value &&
            lastExplicitOwnerStopGeneration(settled.tombstone->releasedRecord) == settled.tombstone->releasedRecord.generation,
            "late leased A failed to settle an incomplete/error duplicate on already negative B authority");
        const auto repeated = store.loadOwnerStop();
        expect(repeated.tombstone && digestJournalRecord(repeated.tombstone->releasedRecord) ==
            digestJournalRecord(settled.tombstone->releasedRecord),
            "internal negative settlement was not deterministic for the same durable generation");
        debt->release();
        expect(!debt->active() && !debt->tryClaimWriter() && !store.hasUnknownPublicationDebt(),
            "returned one-shot writer debt was re-claimed");
    }
}

void observationOnlySnapshotCannotBindStaleLeasedLeafAcrossNewStart()
{
    for (const bool leased : {false, true}) {
        auto ioOwner = std::make_shared<FakeIo>();
        auto& io = *ioOwner;
        WindowsProtectionStateStore publisher(ioOwner);
        const auto original = record(17U, 16U);
        const auto seeded = publisher.saveRecord(original, std::nullopt);
        expect(seeded.saved(), "snapshot stale leaf original seed failed");
        auto pending = ownerStopFixture();
        pending.pendingJournalBinding = true;
        pending.pendingBindingLeased = leased;
        if (!leased) pending.pendingBindingFloor = seeded.stamp->generationFloor;
        auto debt = leased ? publisher.acquireUnknownPublicationDebt() : nullptr;
        expect((!leased || (debt && debt->tryClaimWriter())) &&
            publisher.writeOwnerStop(pending) == WindowsProtectionStateStoreError::None,
            "snapshot stale leaf independent seed failed");
        if (debt) debt->release();
        auto fresh = original;
        fresh.generation.value += 4U; fresh.generationFloor = fresh.generation.value - 1U;
        struct AdvancingSnapshotSource {
            FakeIo& io;
            WindowsProtectionStateStore& publisher;
            JournalRecord fresh;
            std::optional<WindowsProtectionStateStamp> expected;
            bool advanced{false};
            bool accepted{false};
            WindowsProtectionStateFileRead readOnlySnapshotProtected(WindowsProtectionStateFile file, std::size_t maximum)
            { return io.readProtected(file, maximum); }
            WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximum)
            {
                auto oldLeaf = io.readOwnerStopProtected(maximum);
                if (!advanced) {
                    // Capture old bytes first, then let the real main Store
                    // bind/retire them and publish a higher accepted Start.
                    accepted = publisher.saveRecord(fresh, expected).saved();
                    advanced = true;
                }
                return oldLeaf;
            }
        } source{io, publisher, fresh, seeded.stamp};
        auto snapshot = std::make_shared<WindowsProtectionStateSnapshotIo<AdvancingSnapshotSource>>(source);
        WindowsProtectionStateStore reader(snapshot);
        expect(reader.loadReadOnly().loaded() && !reader.hasRetainedJournalLease(),
            "observation-only reader unexpectedly obtained a retained main writer lease");
        const auto staleStop = reader.loadOwnerStop();
        const auto durable = publisher.load();
        expect(source.advanced && source.accepted && durable.loaded() &&
            digestJournalRecord(*durable.record) == digestJournalRecord(fresh),
            "snapshot race did not actually admit the intervening higher-floor Start");
        expect(!staleStop.tombstone && staleStop.error == (leased
                ? WindowsProtectionStateStoreError::RecoveryRequired : WindowsProtectionStateStoreError::NotFound),
            leased ? "observation-only snapshot rebound stale leased Stop bytes to the newly accepted Start"
                : "known-floor snapshot failed to supersede stale Stop bytes after the intervening Start");
        expect(publisher.hasRetainedJournalLease() && publisher.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
            "snapshot rejection damaged native-owner authority or the later accepted Start");
    }
}


void seedLegacy042(FakeIo& io)
{
    io.files[FakeIo::slot(WindowsProtectionStateFile::Record)] = std::vector<std::uint8_t>(
        legacy042_fixture::ActiveRecord.begin(), legacy042_fixture::ActiveRecord.end());
    io.files[FakeIo::slot(WindowsProtectionStateFile::Floor)] = std::vector<std::uint8_t>(
        legacy042_fixture::ActiveFloor.begin(), legacy042_fixture::ActiveFloor.end());
    io.ownerStopBytes = std::vector<std::uint8_t>(legacy042_fixture::PendingOwnerStop.begin(),
        legacy042_fixture::PendingOwnerStop.end());
}

void r5Legacy042StopMigratesBeforePositivePublication()
{
    FakeIo io; seedLegacy042(io);
    WindowsProtectionStateStore store(io);
    const auto durable = store.load();
    const auto stop = store.loadOwnerStop();
    expect(durable.loaded() && stop.error == WindowsProtectionStateStoreError::None && stop.tombstone &&
        stop.tombstone->matches(*durable.record) && windowsProtectionOwnerStopRequested(stop.tombstone->releasedRecord),
        "R5 exact 0.4.42 confirmed Stop was reported as absence");
    expect(io.ownerStopBytes && (*io.ownerStopBytes)[8U] == 1U && io.ownerStopWrites != 0U,
        "R5 owning retained lease did not durably convert legacy tag3 to exact tag1 before recovery");
    const auto negative = store.saveRecord(stop.tombstone->releasedRecord, durable.stamp);
    expect(negative.saved(), "R5 migrated Stop could not publish negative main authority");
    std::cout << "R5_LEGACY_STORE migratedTag=1 releasedGeneration=" << stop.tombstone->releasedRecord.generation.value << '\n';
}

void r5Legacy042SnapshotNeverMigratesOrAnswersNoStop()
{
    FakeIo io; seedLegacy042(io);
    struct SnapshotSource {
        FakeIo& io;
        WindowsProtectionStateFileRead readOnlySnapshotProtected(WindowsProtectionStateFile file, std::size_t maximum)
        { return io.readProtected(file, maximum); }
        WindowsProtectionStateFileRead readOwnerStopProtected(std::size_t maximum)
        { return io.readOwnerStopProtected(maximum); }
    } source{io};
    WindowsProtectionStateSnapshotIo<SnapshotSource> snapshot(source);
    WindowsProtectionStateStore reader(snapshot);
    const auto files = io.files; const auto leaf = io.ownerStopBytes;
    expect(reader.loadReadOnly().loaded() && !reader.hasRetainedJournalLease(), "R5 snapshot fixture acquired writer authority");
    const auto stop = reader.loadOwnerStop();
    expect(stop.error == WindowsProtectionStateStoreError::RecoveryRequired && !stop.tombstone &&
        io.files == files && io.ownerStopBytes == leaf && io.writes.empty() && io.ownerStopWrites == 0U,
        "R5 observation-only snapshot answered no Stop or migrated confirmed legacy tag3");
}

void r5Legacy042MigrationFailureStillCarriesConfirmedStop()
{
    FakeIo io; seedLegacy042(io);
    WindowsProtectionStateStore store(io);
    const auto durable = store.load();
    io.ownerStopWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    const auto stop = store.loadOwnerStop();
    expect(durable.loaded() && stop.tombstone && stop.tombstone->matches(*durable.record) &&
        windowsProtectionOwnerStopRequested(stop.tombstone->releasedRecord),
        "R5 failed legacy conversion lost confirmed negative authority");
    const auto before = io.files;
    auto positive = *durable.record;
    positive.generation.value += 5U; positive.generationFloor = positive.generation.value - 1U;
    const auto refused = store.saveRecord(positive, durable.stamp);
    expect(!refused.saved() && refused.error != WindowsProtectionStateStoreError::None && io.files == before &&
        (*io.ownerStopBytes)[8U] == 3U,
        "R5 failed migration published a new positive floor over confirmed legacy Stop");
}

void r5NewUnconfirmedBytesNeverReuseLegacyTag3()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    auto pending = ownerStopFixture(); pending.pendingJournalBinding = true;
    expect(store.writeOwnerStop(pending) == WindowsProtectionStateStoreError::Unavailable && io.ownerStopBytes &&
        (*io.ownerStopBytes)[8U] == 9U && store.loadOwnerStop().error == WindowsProtectionStateStoreError::NotFound,
        "R5 unconfirmed RAM debt reused legacy confirmed tag3 bytes");
}


void r5Legacy042GenerationAloneIsAmbiguousButOrderedExplicitStartSupersedes()
{
    for (const bool provenNewer : {false, true}) {
        FakeIo io; seedLegacy042(io);
        if (provenNewer) {
            io.files[0] = std::vector<std::uint8_t>(legacy042_fixture::NewerExplicitStartRecord.begin(), legacy042_fixture::NewerExplicitStartRecord.end());
            io.files[1] = std::vector<std::uint8_t>(legacy042_fixture::NewerExplicitStartFloor.begin(), legacy042_fixture::NewerExplicitStartFloor.end());
        } else {
            io.files[0] = std::vector<std::uint8_t>(legacy042_fixture::AmbiguousHigherRecord.begin(), legacy042_fixture::AmbiguousHigherRecord.end());
            io.files[1] = std::vector<std::uint8_t>(legacy042_fixture::AmbiguousHigherFloor.begin(), legacy042_fixture::AmbiguousHigherFloor.end());
        }
        WindowsProtectionStateStore store(io);
        const auto durable = store.load(); const auto original = io.files;
        const auto stop = store.loadOwnerStop();
        expect(durable.loaded(), "R5 frozen comparison journal failed authentication");
        if (provenNewer) {
            expect(stop.error == WindowsProtectionStateStoreError::NotFound && !stop.tombstone && io.files == original &&
                (*io.ownerStopBytes)[8U] == 0U,
                "R5 legacy Stop revoked a provably later explicit Start or was not retired under its lease");
        } else {
            expect(stop.error == WindowsProtectionStateStoreError::None && stop.tombstone &&
                stop.tombstone->matches(*durable.record) && windowsProtectionOwnerStopRequested(stop.tombstone->releasedRecord) &&
                (*io.ownerStopBytes)[8U] == 1U,
                "R5 synthetic legacy generation/floor was incorrectly treated as proof of newer Start");
        }
        std::cout << "R5_LEGACY_ORDER provenNewer=" << provenNewer << " stopWins=" << !provenNewer << '\n';
    }
}

void r5Legacy042MissingJournalCannotBeRetiredByDirectPositiveSave()
{
    FakeIo io; seedLegacy042(io); io.files = {};
    WindowsProtectionStateStore store(io);
    expect(store.load().error == WindowsProtectionStateStoreError::NotFound,
        "R5 missing-journal fixture unexpectedly retained main authority");
    const auto leaf = io.ownerStopBytes;
    const auto refused = store.saveRecord(record(20U, 19U), std::nullopt);
    expect(refused.error == WindowsProtectionStateStoreError::RecoveryRequired && !refused.saved() &&
        io.ownerStopBytes == leaf && io.writes.empty() && io.ownerStopWrites == 0U,
        "R5 direct positive save retired confirmed legacy Stop without authenticated binding authority");
}

void saveSeparatesAuthorityReadUncertaintyFromStorageWriteDebt()
{
    for (const auto file : {WindowsProtectionStateFile::Record, WindowsProtectionStateFile::Floor}) {
        for (const auto error : {WindowsProtectionStateFileIoError::Unavailable, WindowsProtectionStateFileIoError::ReparseDetected,
                 WindowsProtectionStateFileIoError::StorageFailure, WindowsProtectionStateFileIoError::LockFailure}) {
            FakeIo io;
            WindowsProtectionStateStore store(io);
            const auto seeded = store.saveRecord(record(7U, 6U), std::nullopt);
            expect(seeded.saved() && !seeded.authorityReadFailed, "ordinary seed invented authority read debt");
            io.writes.clear();
            io.readErrors[FakeIo::slot(file)] = error;
            const auto refused = store.saveRecord(record(8U, 7U), seeded.stamp);
            expect(!refused.saved() && refused.authorityReadFailed && io.writes.empty(),
                "authority IO failure during save lost its read classification or published a mutation");
            const auto administrative = store.commitRecovery(record(8U, 7U), *seeded.stamp);
            expect(!administrative.saved() && administrative.authorityReadFailed && io.writes.empty(),
                "administrative repair guessed over physical authority IO failure");
        }
    }
    for (const auto error : {WindowsProtectionStateFileIoError::Unavailable, WindowsProtectionStateFileIoError::StorageFailure}) {
        FakeIo io;
        WindowsProtectionStateStore store(io);
        const auto seeded = store.saveRecord(record(7U, 6U), std::nullopt);
        io.writes.clear(); io.ownerStopReadError = error;
        const auto refused = store.saveRecord(record(8U, 7U), seeded.stamp);
        expect(!refused.saved() && refused.authorityReadFailed && io.writes.empty(),
            "Stop-leaf read error during save masqueraded as writable storage debt");
    }
    {
        FakeIo io;
        WindowsProtectionStateStore store(io);
        const auto seeded = store.saveRecord(record(7U, 6U), std::nullopt);
        io.ownerStopBytes = std::vector<std::uint8_t>{1U, 2U, 3U}; io.writes.clear();
        const auto refused = store.saveRecord(record(8U, 7U), seeded.stamp);
        expect(!refused.saved() && refused.authorityReadFailed && io.writes.empty(),
            "unauthenticated Stop bytes during save were not authority uncertainty");
    }
    {
        FakeIo io;
        WindowsProtectionStateStore store(io);
        const auto seeded = store.saveRecord(record(7U, 6U), std::nullopt);
        recordBytes(io).front() ^= 0xffU; io.writes.clear();
        const auto refused = store.saveRecord(record(8U, 7U), seeded.stamp);
        expect(!refused.saved() && refused.authorityReadFailed && io.writes.empty(),
            "journal decode/auth failure during save lacked authority uncertainty");
        const auto repaired = store.commitRecovery(record(8U, 7U), *seeded.stamp);
        expect(repaired.saved() && !repaired.authorityReadFailed,
            "explicit administrative codec repair lost its authenticated-floor contract");
    }
    {
        FakeIo io;
        WindowsProtectionStateStore store(io);
        io.corruptNextRecordRead = true;
        const auto readback = store.saveRecord(record(7U, 6U), std::nullopt);
        expect(!readback.saved() && readback.authorityReadFailed &&
            readback.error == WindowsProtectionStateStoreError::ReadbackMismatch,
            "readback uncertainty was treated as ordinary write failure");
    }
    {
        FakeIo io;
        WindowsProtectionStateStore store(io);
        const auto seeded = store.saveRecord(record(7U, 6U), std::nullopt);
        io.writeFaults = {WindowsProtectionStateFileIoError::Unavailable};
        const auto writeFailure = store.saveRecord(record(8U, 7U), seeded.stamp);
        expect(!writeFailure.saved() && !writeFailure.authorityReadFailed,
            "storage write failure incorrectly acquired authority-read classification");
        io.lockError = WindowsProtectionStateFileIoError::LockFailure;
        expect(store.saveRecord(record(8U, 7U), seeded.stamp).authorityReadFailed,
            "unreadable writer lease did not preserve authority uncertainty");
    }
}

void replacementCapsuleRejectsMalformedOrUnavailableProtectedInput()
{
    FakeIo io;
    WindowsProtectionStateStore store(io);
    expect(store.loadReplacementSession().error == WindowsProtectionStateStoreError::NotFound,
        "absent replacement capsule acquired intent");
    const auto original = record(7U, 6U);
    expect(store.saveReplacementSession(original) == WindowsProtectionStateStoreError::None,
        "replacement capsule did not publish to its independent boundary");
    const auto encoded = *io.replacementBytes;
    const auto loaded = store.loadReplacementSession();
    expect(loaded.error == WindowsProtectionStateStoreError::None && loaded.record &&
        digestJournalRecord(*loaded.record) == digestJournalRecord(original) && io.locks == 0 && io.writes.empty(),
        "replacement round trip changed the record or entered the old service journal writer");
    expect(encoded.size() > 9U, "capsule codec fixture lacks its typed header");
    std::vector<std::vector<std::uint8_t>> malformed;
    malformed.emplace_back();
    malformed.emplace_back(encoded.begin(), encoded.begin() + 8U);
    malformed.push_back(encoded); malformed.back().front() ^= 0xffU;
    malformed.push_back(encoded); malformed.back()[8U] = 2U;
    malformed.emplace_back(encoded.begin(), encoded.begin() + 9U);
    malformed.push_back(encoded); malformed.back()[8U] = 0U;
    malformed.push_back(encoded); malformed.back().push_back(0U);
    for (const auto& bytes : malformed) {
        io.replacementBytes = bytes;
        const auto refused = store.loadReplacementSession();
        expect(refused.error == WindowsProtectionStateStoreError::CodecInvalid && !refused.record,
            "malformed replacement capsule gained a record");
    }
    io.replacementBytes = std::vector<std::uint8_t>(ProtectionJournalCodecCapacity + 10U, 0U);
    expect(store.loadReplacementSession().error == WindowsProtectionStateStoreError::RecoveryRequired,
        "oversize capsule bypassed protected read bound");
    io.replacementBytes = encoded;
    for (const auto fault : {WindowsProtectionStateFileIoError::Unavailable,
             WindowsProtectionStateFileIoError::ReparseDetected, WindowsProtectionStateFileIoError::StorageFailure}) {
        io.replacementReadError = fault;
        const auto refused = store.loadReplacementSession();
        expect(refused.error != WindowsProtectionStateStoreError::None && !refused.record,
            "unavailable or unauthenticated capsule read acquired a record");
    }
    io.replacementReadError = WindowsProtectionStateFileIoError::None;
    io.replacementWriteError = WindowsProtectionStateFileIoError::StorageFailure;
    expect(store.saveReplacementSession(std::nullopt) == WindowsProtectionStateStoreError::RecoveryRequired &&
        io.replacementBytes == encoded, "failed retirement reported success or changed the previous atomic leaf");
    io.replacementWriteError = WindowsProtectionStateFileIoError::None;
    expect(store.saveReplacementSession(std::nullopt) == WindowsProtectionStateStoreError::None,
        "replacement retirement failed");
    WindowsProtectionStateStore restarted(io);
    const auto retired = restarted.loadReplacementSession();
    expect(retired.error == WindowsProtectionStateStoreError::NotFound && !retired.record &&
        io.replacementBytes->size() == 9U && io.locks == 0 && io.writes.empty(),
        "restarted reader resurrected retired intent or retirement touched the old journal");
}

void nativeIoConstructorAndPathsOnly()
{
#ifdef _WIN32
    const std::filesystem::path root = std::filesystem::path(L"C:\\ProgramData\\Devour\\identity-test");
#else
    const std::filesystem::path root = std::filesystem::path("/tmp/devour/identity-test");
#endif
    WindowsProtectionStateFileIo io(root);
    expect(io.identityDirectory() == root, "native IO identity root changed");
    expect(io.stateDirectory().filename().string() == "protection-v2", "native IO state directory was not fixed");
    expect(io.filePath(WindowsProtectionStateFile::Record).filename().string() == "protection-state-v2.dpapi" &&
        io.filePath(WindowsProtectionStateFile::Floor).filename().string() == "protection-floor-v2.dpapi" &&
        io.filePath(WindowsProtectionStateFile::OwnerStop).filename().string() == "protection-owner-stop-v1.dpapi",
        "native IO file names were not fixed");
    expect(io.filePath(WindowsProtectionStateFile::ReplacementSession).filename().string() ==
        "protection-replacement-session-v1.dpapi" &&
        io.filePath(WindowsProtectionStateFile::ReplacementSession) != io.filePath(WindowsProtectionStateFile::OwnerStop),
        "installer capsule aliased an existing durable authority leaf");
}

} // namespace

int main(int argc, char** argv)
{
    try {
        if (argc == 2 && std::string(argv[1]).starts_with("--r5-legacy-")) {
            const std::string selected(argv[1]);
            if (selected == "--r5-legacy-migrate") r5Legacy042StopMigratesBeforePositivePublication();
            else if (selected == "--r5-legacy-snapshot") r5Legacy042SnapshotNeverMigratesOrAnswersNoStop();
            else if (selected == "--r5-legacy-failure") r5Legacy042MigrationFailureStillCarriesConfirmedStop();
            else if (selected == "--r5-legacy-tag") r5NewUnconfirmedBytesNeverReuseLegacyTag3();
            else if (selected == "--r5-legacy-order") r5Legacy042GenerationAloneIsAmbiguousButOrderedExplicitStartSupersedes();
            else if (selected == "--r5-legacy-missing") r5Legacy042MissingJournalCannotBeRetiredByDirectPositiveSave();
            else throw std::runtime_error("Unknown R5 legacy selector");
            std::cout << "R5 legacy store test passed\n"; return 0;
        }
        r5Legacy042StopMigratesBeforePositivePublication();
        r5Legacy042SnapshotNeverMigratesOrAnswersNoStop();
        r5Legacy042MigrationFailureStillCarriesConfirmedStop();
        r5NewUnconfirmedBytesNeverReuseLegacyTag3();
        r5Legacy042GenerationAloneIsAmbiguousButOrderedExplicitStartSupersedes();
        r5Legacy042MissingJournalCannotBeRetiredByDirectPositiveSave();
        missingRoundTripSameGenerationAndConflict();
        restartedOldStateReplayFailsClosed();
        readOnlySnapshotDoesNotTakeTheServicesWriterLeaseOrRepair();
        partialFailureRetainsFloorAndCompletesAuthenticatedReplay();
        readbackCorruptionCorruptFloorAndUnavailableFailClosed();
        matchingLegacyPreparedFloorCompletesAndOverflowIsRejected();
        interruptedWritesRecoverThroughAdministrativeLifecycle();
        preparedTamperingAndDamagedAdministrativeRecoveryRemainSeparate();
        noPlaintextSecretsOrPathsInRecordBytes();
        oneMissingOrOversizeFailsClosed();
        ownerStopIsIndependentOfJournalWriterAndMatchesOnlyItsConnection();
        malformedOwnerStopAndPublicationFailureNeverGainAuthority();
        exactNormalTerminalCertificateIsIndependentAndPreservesItsOperationEpoch();
        newerDurableFloorSupersedesUnretiredStopEvenWhenJournalReadFails();
        stopReplayAuthenticatesFloorOnlyAfterTheJournalReaderLease();
        latePendingStartupStopCannotBindToNewDurableStart();
        unknownStartupStopFloorNeverInventsDurableScope();
        leasedUnknownStartupStopUsesRetainedLeaseAndBlocksFreshStartsUntilReturn();
        leasedUnknownProofCannotBeForgedByMissingOrObservationOnlyLease();
        lateLeasedStopSettlesOldIncompleteOrFailedReceiptAfterNewerStop();
        observationOnlySnapshotCannotBindStaleLeasedLeafAcrossNewStart();
        pendingStartupStopBindsDurablyBeforeAnyNewerJournalPublication();
        nativeIoConstructorAndPathsOnly();
        replacementCapsuleRejectsMalformedOrUnavailableProtectedInput();
        descriptorAuthorityIsRestrictedToSystemAndAdministratorsInMemory();
        saveSeparatesAuthorityReadUncertaintyFromStorageWriteDebt();
        std::cout << "Windows protection state store tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Windows protection state store tests failed: " << error.what() << '\n';
        return 1;
    }
}




