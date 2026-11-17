#include "agent/WindowsUserReattachReceipt.h"

#include "agent/WindowsClientUserContract.h"

#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;
using namespace devour::agent::protection;

constexpr std::string_view SidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr std::string_view SidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

Digest32 digest(const std::uint8_t seed)
{
    Digest32 out{};
    for (std::size_t i = 0U; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i + 1U);
    return out;
}

SessionId session(const std::uint8_t seed = 50U)
{
    SessionId out{};
    for (std::size_t i = 0U; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i + 1U);
    return out;
}

PrincipalIdentity owner(std::string_view sid, const std::uint8_t logon, const std::uint64_t epoch)
{ return {.principalDigest = windowsUserPrincipalDigest(sid), .logonDigest = digest(logon), .authorizationEpoch = epoch}; }

PrincipalIdentity otherOwner()
{ return {.principalDigest = digest(90U), .logonDigest = digest(91U), .authorizationEpoch = 7U}; }

Generation generation(const std::uint64_t value, SessionId s = session())
{ return {.machineSessionId = s, .value = value}; }

WindowsUserReattachReceipt seal(WindowsUserReattachReceipt r)
{
    r.receiptDigest = digestWindowsUserReattachReceipt(r);
    return r;
}

WindowsUserReattachReceipt receipt(WindowsUserReattachPhase phase = WindowsUserReattachPhase::Intent)
{
    return seal(WindowsUserReattachReceipt{.phase = phase,
        .canonicalSid = std::string(SidA),
        .scopeDigest = windowsUserScopeDigest(SidA),
        .oldOwner = owner(SidA, 10U, 5U),
        .newOwner = owner(SidA, 20U, 6U),
        .processOwnerKey = digest(30U),
        .oldGeneration = generation(7U),
        .newGeneration = generation(8U),
        .issuedClock = WindowsUserReattachClock{.bootIdDigest = digest(40U), .bootElapsedMs = 1000U,
            .wallUnixSeconds = 1800000000ULL, .trusted = true}});
}

JournalRecord mainRecord(const PrincipalIdentity& identity, const Generation& gen)
{
    JournalRecord r;
    r.owner = identity;
    r.generation = gen;
    r.generationFloor = gen.value - 1U;
    r.capabilities.ownerReattach = true;
    return r;
}

class FakeIo final : public IWindowsUpdateAuthorizationFileIo {
public:
    std::optional<std::vector<std::uint8_t>> record;
    std::optional<std::vector<std::uint8_t>> floor;
    WindowsUpdateAuthorizationFileIoError failRead{WindowsUpdateAuthorizationFileIoError::None};
    std::optional<WindowsUpdateAuthorizationFile> failReadFile;
    WindowsUpdateAuthorizationFileIoError failWrite{WindowsUpdateAuthorizationFileIoError::None};
    std::optional<WindowsUpdateAuthorizationFile> failWriteFile;
    bool corruptRecordReadback{false};
    unsigned locks{0U};
    unsigned recordWrites{0U};
    unsigned floorWrites{0U};

    WindowsUpdateAuthorizationFileIoError lock() override
    {
        ++locks;
        return WindowsUpdateAuthorizationFileIoError::None;
    }

    WindowsUpdateAuthorizationFileRead readProtected(WindowsUpdateAuthorizationFile file, std::size_t maximum) override
    {
        if (failRead != WindowsUpdateAuthorizationFileIoError::None && (!failReadFile || *failReadFile == file))
            return {.error = failRead};
        const auto& slot = file == WindowsUpdateAuthorizationFile::Record ? record : floor;
        if (!slot) return {.error = WindowsUpdateAuthorizationFileIoError::NotFound};
        if (slot->size() > maximum) return {.error = WindowsUpdateAuthorizationFileIoError::Oversize};
        auto bytes = *slot;
        if (file == WindowsUpdateAuthorizationFile::Record && corruptRecordReadback && !bytes.empty()) bytes.back() ^= 0x5aU;
        return {.bytes = std::move(bytes), .error = WindowsUpdateAuthorizationFileIoError::None};
    }

    WindowsUpdateAuthorizationFileIoError writeAtomicProtected(WindowsUpdateAuthorizationFile file, std::span<const std::uint8_t> bytes) override
    {
        if (failWriteFile && *failWriteFile == file) return failWrite;
        if (file == WindowsUpdateAuthorizationFile::Record) {
            ++recordWrites;
            record = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        } else if (file == WindowsUpdateAuthorizationFile::Floor) {
            ++floorWrites;
            floor = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        }
        return WindowsUpdateAuthorizationFileIoError::None;
    }
};

void codecRejectsTamperAndInvalidBindings()
{
    const auto r = receipt();
    const auto encoded = encodeWindowsUserReattachReceipt(r);
    expect(!encoded.empty(), "valid receipt did not encode");
    const auto decoded = decodeWindowsUserReattachReceipt(encoded);
    expect(decoded.decoded() && decoded.receipt->receiptDigest == r.receiptDigest, "valid receipt did not decode");

    std::string text(encoded.begin(), encoded.end());
    text.insert(1U, "\"magic\":\"RBUATTACH1\",");
    expect(!decodeWindowsUserReattachReceipt(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size())).decoded(),
           "duplicate/noncanonical field accepted");
    text.assign(encoded.begin(), encoded.end());
    text.insert(text.size() - 1U, ",\"unknown\":true");
    expect(!decodeWindowsUserReattachReceipt(std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(text.data()), text.size())).decoded(),
           "unknown field accepted");

    auto bad = r;
    bad.canonicalSid = "S-1-5-32-544";
    bad.receiptDigest = digestWindowsUserReattachReceipt(bad);
    expect(validateWindowsUserReattachReceipt(bad) == WindowsUserReattachError::InvalidReceipt, "group SID accepted");
    bad = r; bad.scopeDigest = std::string(64U, '0'); bad.receiptDigest = digestWindowsUserReattachReceipt(bad);
    expect(validateWindowsUserReattachReceipt(bad) == WindowsUserReattachError::InvalidReceipt, "wrong scope accepted");
    bad = r; bad.newOwner.principalDigest = windowsUserPrincipalDigest(SidB); bad.receiptDigest = digestWindowsUserReattachReceipt(bad);
    expect(validateWindowsUserReattachReceipt(bad) == WindowsUserReattachError::InvalidReceipt, "wrong principal accepted");
    bad = r; bad.processOwnerKey = {}; bad.receiptDigest = digestWindowsUserReattachReceipt(bad);
    expect(validateWindowsUserReattachReceipt(bad) == WindowsUserReattachError::InvalidReceipt, "zero process proof accepted");
    bad = r; bad.issuedClock.trusted = false; bad.receiptDigest = digestWindowsUserReattachReceipt(bad);
    expect(validateWindowsUserReattachReceipt(bad) == WindowsUserReattachError::InvalidReceipt, "untrusted clock accepted");
    bad = r; bad.newGeneration.value = r.oldGeneration.value + 2U; bad.receiptDigest = digestWindowsUserReattachReceipt(bad);
    expect(validateWindowsUserReattachReceipt(bad) == WindowsUserReattachError::InvalidReceipt, "generation gap accepted");
    bad = r; bad.newOwner.authorizationEpoch = bad.oldOwner.authorizationEpoch - 1U; bad.receiptDigest = digestWindowsUserReattachReceipt(bad);
    expect(validateWindowsUserReattachReceipt(bad) == WindowsUserReattachError::InvalidReceipt, "epoch rollback accepted");
}

void beginIntentAndRecoverRetryThenCommitCompleted()
{
    FakeIo io;
    WindowsUserReattachReceiptStore store(io);
    const auto intent = receipt(WindowsUserReattachPhase::Intent);
    const auto oldMain = mainRecord(intent.oldOwner, intent.oldGeneration);
    const auto newMain = mainRecord(intent.newOwner, intent.newGeneration);
    expect(store.beginIntent(intent).ok(), "begin intent failed");
    expect(io.recordWrites == 1U && io.floorWrites == 0U, "intent wrote floor or skipped record");
    auto recovery = store.recover(oldMain);
    expect(recovery.ok() && recovery.action == WindowsUserReattachRecoveryAction::RetryIntent, "old main did not allow intent retry");
    recovery = store.recover(newMain);
    expect(recovery.ok() && recovery.action == WindowsUserReattachRecoveryAction::CommitCompleted, "new main did not request completion commit");
    const auto completed = receipt(WindowsUserReattachPhase::Completed);
    expect(store.commitCompleted(completed, newMain).ok(), "commit completed failed");
    expect(io.floorWrites == 1U, "completed receipt did not write floor");
    recovery = store.recover(newMain);
    expect(recovery.ok() && recovery.action == WindowsUserReattachRecoveryAction::CompletedHistory, "completed history not accepted");
}

void replaceUnappliedIntentAllowsFreshHeldActorEvidence()
{
    FakeIo io;
    WindowsUserReattachReceiptStore store(io);
    const auto intent = receipt();
    const auto oldMain = mainRecord(intent.oldOwner, intent.oldGeneration);
    expect(store.beginIntent(intent).ok(), "initial intent failed");

    auto replacement = intent;
    replacement.newOwner = owner(SidA, 21U, intent.newOwner.authorizationEpoch + 1U);
    replacement.processOwnerKey = digest(80U);
    replacement.issuedClock.bootElapsedMs = intent.issuedClock.bootElapsedMs + 1U;
    replacement.issuedClock.wallUnixSeconds = intent.issuedClock.wallUnixSeconds + 1U;
    replacement.receiptDigest = digestWindowsUserReattachReceipt(replacement);

    const auto replaced = store.replaceUnappliedIntent(replacement, oldMain);
    expect(replaced.ok() && replaced.receipt->receiptDigest == replacement.receiptDigest, "replacement intent rejected");
    expect(io.recordWrites == 2U && io.floorWrites == 0U, "replacement wrote unexpected files");

    auto newBootReplacement = replacement;
    newBootReplacement.newOwner = owner(SidA, 22U, replacement.newOwner.authorizationEpoch + 1U);
    newBootReplacement.processOwnerKey = digest(90U);
    newBootReplacement.issuedClock.bootIdDigest = digest(91U);
    newBootReplacement.issuedClock.bootElapsedMs = 1U;
    newBootReplacement.issuedClock.wallUnixSeconds = replacement.issuedClock.wallUnixSeconds + 1U;
    newBootReplacement.receiptDigest = digestWindowsUserReattachReceipt(newBootReplacement);
    expect(store.replaceUnappliedIntent(newBootReplacement, oldMain).ok(), "trusted new boot replacement rejected");

    const auto loaded = store.load();
    expect(loaded.ok() && loaded.receipt->processOwnerKey == newBootReplacement.processOwnerKey &&
               loaded.receipt->newOwner.logonDigest == newBootReplacement.newOwner.logonDigest,
           "replacement evidence not durable");
}

void replaceUnappliedIntentDeniesTakeoverAndRollback()
{
    FakeIo io;
    WindowsUserReattachReceiptStore store(io);
    const auto intent = receipt();
    expect(store.beginIntent(intent).ok(), "initial intent failed");

    auto replacement = intent;
    replacement.processOwnerKey = digest(80U);
    replacement.issuedClock.bootElapsedMs = intent.issuedClock.bootElapsedMs + 10U;
    replacement.issuedClock.wallUnixSeconds = intent.issuedClock.wallUnixSeconds + 10U;
    replacement.receiptDigest = digestWindowsUserReattachReceipt(replacement);

    expect(store.replaceUnappliedIntent(replacement, mainRecord(intent.newOwner, intent.newGeneration)).error ==
               WindowsUserReattachError::InvalidMainRecord,
           "main already new accepted for replacement");

    auto pending = mainRecord(intent.oldOwner, intent.oldGeneration);
    pending.pendingTransition = PendingTransition{};
    expect(store.replaceUnappliedIntent(replacement, pending).error == WindowsUserReattachError::InvalidMainRecord,
           "pending main accepted for replacement");

    auto differentPrincipal = replacement;
    differentPrincipal.canonicalSid = std::string(SidB);
    differentPrincipal.scopeDigest = windowsUserScopeDigest(SidB);
    differentPrincipal.oldOwner = owner(SidB, 10U, 5U);
    differentPrincipal.newOwner = owner(SidB, 20U, 6U);
    differentPrincipal.receiptDigest = digestWindowsUserReattachReceipt(differentPrincipal);
    expect(store.replaceUnappliedIntent(differentPrincipal, mainRecord(intent.oldOwner, intent.oldGeneration)).error !=
               WindowsUserReattachError::None,
           "different principal replacement accepted");

    auto lowerEpoch = replacement;
    lowerEpoch.newOwner.authorizationEpoch = intent.newOwner.authorizationEpoch - 1U;
    lowerEpoch.receiptDigest = digestWindowsUserReattachReceipt(lowerEpoch);
    expect(store.replaceUnappliedIntent(lowerEpoch, mainRecord(intent.oldOwner, intent.oldGeneration)).error ==
               WindowsUserReattachError::Conflict,
           "lower replacement epoch accepted");

    auto rollbackClock = replacement;
    rollbackClock.issuedClock.bootElapsedMs = intent.issuedClock.bootElapsedMs - 1U;
    rollbackClock.receiptDigest = digestWindowsUserReattachReceipt(rollbackClock);
    expect(store.replaceUnappliedIntent(rollbackClock, mainRecord(intent.oldOwner, intent.oldGeneration)).error ==
               WindowsUserReattachError::Conflict,
           "same-boot rollback clock accepted");

    FakeIo completedIo;
    WindowsUserReattachReceiptStore completedStore(completedIo);
    expect(completedStore.beginIntent(intent).ok(), "completed setup begin failed");
    expect(completedStore.commitCompleted(receipt(WindowsUserReattachPhase::Completed),
               mainRecord(intent.newOwner, intent.newGeneration)).ok(),
           "completed setup commit failed");
    expect(completedStore.replaceUnappliedIntent(replacement, mainRecord(intent.oldOwner, intent.oldGeneration)).error ==
               WindowsUserReattachError::Conflict,
           "completed receipt allowed intent replacement");

    io.floor = std::vector<std::uint8_t>{'{', '}'};
    expect(store.replaceUnappliedIntent(replacement, mainRecord(intent.oldOwner, intent.oldGeneration)).error !=
               WindowsUserReattachError::None,
           "corrupt floor accepted for replacement");
}

void completedHistoryAllowsFutureGenerationAndOtherOwnerSameSession()
{
    FakeIo io;
    WindowsUserReattachReceiptStore store(io);
    const auto intent = receipt(WindowsUserReattachPhase::Intent);
    const auto completed = receipt(WindowsUserReattachPhase::Completed);
    expect(store.beginIntent(intent).ok(), "begin failed");
    expect(store.commitCompleted(completed, mainRecord(completed.newOwner, completed.newGeneration)).ok(), "commit failed");
    auto future = mainRecord(completed.newOwner, generation(11U));
    expect(store.recover(future).action == WindowsUserReattachRecoveryAction::CompletedHistory, "future same-owner generation blocked");
    future.owner = otherOwner();
    expect(store.recover(future).action == WindowsUserReattachRecoveryAction::CompletedHistory, "non-owner handoff history blocked");
    future.owner = {};
    expect(store.recover(future).action == WindowsUserReattachRecoveryAction::CompletedHistory,
           "unowned rollback generation lost completed reattach history");
    future.generation.machineSessionId = session(99U);
    expect(store.recover(future).error == WindowsUserReattachError::Conflict, "wrong machine session history accepted");
}

void storeFailsClosedOnMismatchedPairsAndBadMainRecord()
{
    FakeIo io;
    WindowsUserReattachReceiptStore store(io);
    const auto intent = receipt();
    io.floor = std::vector<std::uint8_t>{'{', '}'};
    expect(store.load().error != WindowsUserReattachError::None, "floor without record accepted");
    io.floor.reset();
    expect(store.beginIntent(intent).ok(), "begin failed");
    auto wrong = mainRecord(intent.newOwner, intent.newGeneration);
    wrong.pendingTransition = PendingTransition{};
    expect(store.commitCompleted(receipt(WindowsUserReattachPhase::Completed), wrong).error == WindowsUserReattachError::InvalidMainRecord,
           "pending main record accepted for completion");
    wrong = mainRecord(intent.oldOwner, generation(intent.oldGeneration.value + 3U));
    expect(store.recover(wrong).action == WindowsUserReattachRecoveryAction::CompletedHistory,
        "newer authenticated main authority inherited an obsolete unapplied intent");
    wrong.generation.machineSessionId = session(99U);
    expect(store.recover(wrong).error == WindowsUserReattachError::Conflict, "unrelated session superseded intent authority");
}

void newerCompleteMainSupersedesUnappliedMetadataWithoutAdoptingItsOwner()
{
    for (unsigned scenario = 0U; scenario < 3U; ++scenario) {
        FakeIo io;
        WindowsUserReattachReceiptStore store(io);
        const auto intent = receipt();
        expect(store.beginIntent(intent).ok(), "superseded fixture intent publication failed");
        const auto sid = scenario == 2U ? SidB : SidA;
        const auto identity = scenario == 0U ? intent.oldOwner : scenario == 1U ? intent.newOwner : owner(SidB, 70U, 9U);
        auto main = mainRecord(identity, generation(scenario == 0U ? 8U : 10U));
        main.phase = scenario == 0U ? ProtectionPhase::IdleOpen : ProtectionPhase::OnlineProtected;
        const auto originalBytes = io.record;
        const auto writes = io.recordWrites;
        const auto recovered = store.recover(main);
        expect(recovered.ok() && recovered.action == WindowsUserReattachRecoveryAction::CompletedHistory &&
            recovered.receipt == intent && io.record == originalBytes && io.recordWrites == writes,
            "supersession changed current owner or wrote an invented completed reattach");
        auto replacement = intent;
        replacement.canonicalSid = std::string(sid); replacement.scopeDigest = windowsUserScopeDigest(sid);
        replacement.oldOwner = main.owner; replacement.newOwner = owner(sid, 80U, main.owner.authorizationEpoch + 1U);
        replacement.oldGeneration = main.generation; replacement.newGeneration = main.generation;
        ++replacement.newGeneration.value; replacement.processOwnerKey = digest(90U);
        replacement.issuedClock.bootElapsedMs += 10U; replacement.issuedClock.wallUnixSeconds += 10U;
        replacement = seal(replacement);
        expect(store.replaceUnappliedIntent(replacement, main).ok(),
            "fresh held actor could not replace superseded intent against exact current main");
        expect(store.recover(main).action == WindowsUserReattachRecoveryAction::RetryIntent,
            "replacement inherited old metadata completion instead of requiring its own main commit");
        auto completed = replacement; completed.phase = WindowsUserReattachPhase::Completed; completed = seal(completed);
        expect(store.commitCompleted(completed, mainRecord(replacement.newOwner, replacement.newGeneration)).ok(),
            "fresh replacement could not complete its independently authenticated owner binding");
    }
}

void metadataSupersessionRejectsPendingMainAndUnknownReceiptAuthority()
{
    FakeIo io;
    WindowsUserReattachReceiptStore store(io);
    const auto intent = receipt();
    expect(store.beginIntent(intent).ok(), "negative supersession fixture failed");
    const auto exactNew = mainRecord(intent.newOwner, intent.newGeneration);
    expect(store.recover(exactNew).action == WindowsUserReattachRecoveryAction::CommitCompleted,
        "exact new owner bypassed its required external completion");
    for (const auto base : {mainRecord(intent.oldOwner, intent.oldGeneration), exactNew,
            mainRecord(intent.oldOwner, generation(12U))}) {
        auto pending = base; pending.pendingTransition = PendingTransition{};
        expect(store.recover(pending).error == WindowsUserReattachError::Conflict,
            "pending main supplied metadata supersession or RetryIntent authority");
    }
    auto future = mainRecord(intent.oldOwner, generation(12U));
    auto replacement = intent;
    replacement.oldOwner = future.owner; replacement.oldGeneration = future.generation;
    replacement.newGeneration = generation(13U); replacement.issuedClock.bootElapsedMs -= 1U;
    replacement = seal(replacement);
    expect(store.replaceUnappliedIntent(replacement, future).error == WindowsUserReattachError::Conflict,
        "newer main allowed fresh metadata clock rollback");
    io.failRead = WindowsUpdateAuthorizationFileIoError::Unavailable;
    expect(!store.recover(future).ok() && !store.replaceUnappliedIntent(replacement, future).ok(),
        "unreadable external receipt was treated as superseded");
    io.failRead = WindowsUpdateAuthorizationFileIoError::None;
    io.floor = std::vector<std::uint8_t>{'{', '}'};
    expect(!store.recover(future).ok(), "malformed authenticated floor granted supersession");
}

void floorMonotonicityAndFaultStagesFailClosed()
{
    FakeIo io;
    WindowsUserReattachReceiptStore store(io);
    const auto intent = receipt();
    const auto completed = receipt(WindowsUserReattachPhase::Completed);
    expect(store.beginIntent(intent).ok(), "begin failed");
    expect(store.commitCompleted(completed, mainRecord(completed.newOwner, completed.newGeneration)).ok(), "commit failed");
    auto stale = intent;
    stale.oldGeneration.value = 6U;
    stale.newGeneration.value = 7U;
    stale.receiptDigest = digestWindowsUserReattachReceipt(stale);
    expect(store.beginIntent(stale).error == WindowsUserReattachError::StaleGeneration, "old completed floor allowed stale intent");

    FakeIo writeFail;
    writeFail.failWrite = WindowsUpdateAuthorizationFileIoError::StorageFailure;
    writeFail.failWriteFile = WindowsUpdateAuthorizationFile::Record;
    expect(WindowsUserReattachReceiptStore(writeFail).beginIntent(intent).error == WindowsUserReattachError::ProtectedIo,
           "record write failure accepted");

    FakeIo floorFail;
    expect(WindowsUserReattachReceiptStore(floorFail).beginIntent(intent).ok(), "floor fail setup begin");
    floorFail.failWrite = WindowsUpdateAuthorizationFileIoError::StorageFailure;
    floorFail.failWriteFile = WindowsUpdateAuthorizationFile::Floor;
    expect(WindowsUserReattachReceiptStore(floorFail).commitCompleted(completed, mainRecord(completed.newOwner, completed.newGeneration)).error == WindowsUserReattachError::ProtectedIo,
           "floor write failure accepted");

    FakeIo corrupt;
    corrupt.corruptRecordReadback = true;
    expect(WindowsUserReattachReceiptStore(corrupt).beginIntent(intent).error == WindowsUserReattachError::ReadbackMismatch,
           "corrupt readback accepted");
}

void readFailureOfEitherLeafIsNeverAbsenceOfThePair()
{
    for (const auto file : {WindowsUpdateAuthorizationFile::Record, WindowsUpdateAuthorizationFile::Floor}) {
        for (const auto error : {WindowsUpdateAuthorizationFileIoError::Unavailable,
                WindowsUpdateAuthorizationFileIoError::StorageFailure,
                WindowsUpdateAuthorizationFileIoError::ReparseDetected,
                WindowsUpdateAuthorizationFileIoError::Oversize}) {
            FakeIo io;
            io.failReadFile = file; io.failRead = error;
            WindowsUserReattachReceiptStore store(io);
            expect(store.load().error == WindowsUserReattachError::ProtectedIo,
                "unreadable peer plus NotFound became authenticated absence");
            expect(store.recover(mainRecord(receipt().oldOwner, receipt().oldGeneration)).error == WindowsUserReattachError::ProtectedIo,
                "recovery ignored unreadable authority leaf");
            expect(store.beginIntent(receipt()).error == WindowsUserReattachError::ProtectedIo && io.recordWrites == 0U && io.floorWrites == 0U,
                "unreadable authority pair admitted replacement publication");
            io.failRead = WindowsUpdateAuthorizationFileIoError::None;
            expect(store.load().error == WindowsUserReattachError::NotFound,
                "authenticated empty pair was not distinct from read failure");
        }
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"codec", codecRejectsTamperAndInvalidBindings},
        {"intent commit", beginIntentAndRecoverRetryThenCommitCompleted},
        {"replace intent", replaceUnappliedIntentAllowsFreshHeldActorEvidence},
        {"replace deny", replaceUnappliedIntentDeniesTakeoverAndRollback},
        {"history", completedHistoryAllowsFutureGenerationAndOtherOwnerSameSession},
        {"mismatch", storeFailsClosedOnMismatchedPairsAndBadMainRecord},
        {"superseded metadata intent", newerCompleteMainSupersedesUnappliedMetadataWithoutAdoptingItsOwner},
        {"supersession refusal", metadataSupersessionRejectsPendingMainAndUnknownReceiptAuthority},
        {"faults", floorMonotonicityAndFaultStagesFailClosed},
        {"read error versus absent pair", readFailureOfEitherLeafIsNeverAbsenceOfThePair},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        }
    }
    return passed == tests.size() ? 0 : 1;
}
