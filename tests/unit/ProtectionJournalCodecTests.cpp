#include "agent/ProtectionJournalCodec.h"

#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace devour::agent::protection;

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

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
ClockSample clock(const std::uint64_t elapsed, const std::uint8_t boot = 1U)
{ return {.bootIdDigest = digest(boot), .bootElapsedMs = elapsed, .wallUnixSeconds = 2'000'000'000U + elapsed / 1000U, .trusted = true}; }
Generation generation(const std::uint64_t value = 7U)
{ return {.machineSessionId = session(5U), .value = value}; }
SelectionReference selection()
{
    return {.stagedSelectionDigest = digest(40U), .profileValidityAnchorDigest = digest(50U), .lanSelectionDigest = digest(60U),
        .stagedSelectionPresent = true, .profileValidityAnchorPresent = true, .lanSelectionPresent = true,
        .lanRequested = true, .originalValidityProofPreserved = true};
}
IdempotencyKey idem(const std::uint8_t key, const std::uint8_t request)
{ return {.keyDigest = digest(key), .requestDigest = digest(request)}; }
JournalRecord fullRecord()
{
    JournalRecord record;
    record.mode = ProtectionMode::Normal;
    record.modeExplicitlyChosen = true;
    record.phase = ProtectionPhase::PausedOpen;
    record.owner = {.principalDigest = digest(10U), .logonDigest = digest(20U), .authorizationEpoch = 9U};
    record.generation = generation();
    record.generationFloor = 3U;
    record.capabilities = {.status = true, .mode = true, .normalPause = true, .strictPause = false,
        .ownerReattach = true, .guardedEngineAvailable = true};
    record.clockAnchor = clock(100'000U);
    record.recoveryDeadlineElapsedMs = 220'000U;
    record.pause = PauseLease{PauseDurationMediumSeconds, clock(101'000U), 1'001'000U, selection()};
    record.resumeSelection = selection();
    record.crash = {.windowStartElapsedMs = 80'000U, .incompleteRiskyStarts = 2U, .markerOpen = true};
    record.idempotencyReceiptCount = 2U;
    record.idempotencyReceipts[0] = {.idempotency = idem(1U, 2U), .generation = generation(5U),
        .command = ProtectionCommandKind::Pause, .result = ProtectionError::None, .deadlineElapsedMs = 1'001'000U,
        .responseDigest = digest(70U), .completed = true};
    record.idempotencyReceipts[1] = {.idempotency = idem(3U, 4U), .generation = generation(7U),
        .command = ProtectionCommandKind::Resume, .result = ProtectionError::DurableWriteRequired,
        .responseDigest = digest(71U), .completed = false};
    record.stageReceiptCount = 2U;
    record.stageReceipts[0] = {.stage = StageKind::Persist, .generation = generation(7U), .stageDigest = digest(80U),
        .result = ProtectionError::None, .durableCommitted = true, .nativeApplied = false};
    record.stageReceipts[1] = {.stage = StageKind::ReleaseGuard, .generation = generation(7U), .stageDigest = digest(81U),
        .result = ProtectionError::None, .durableCommitted = false, .nativeApplied = true};
    record.pendingStage = StageReceipt{.stage = StageKind::Persist, .generation = generation(7U), .stageDigest = digest(82U)};
    record.pendingTransition = PendingTransition{.command = ProtectionCommandKind::Pause, .targetPhase = ProtectionPhase::PausedOpen,
        .waitingFor = StageKind::Publish, .idempotency = idem(3U, 4U), .requestedPauseSeconds = PauseDurationMediumSeconds,
        .releaseReason = ProtectionReleaseReason::NormalPause};
    record.lastError = ProtectionError::DurableWriteRequired;
    return record;
}

void fullRecordRoundTripsAndDigestsAreStable()
{
    const auto record = fullRecord();
    const auto encoded = encodeProtectionJournal(record);
    expect(encoded.error == ProtectionError::None && encoded.size > 0U && encoded.size <= ProtectionJournalCodecCapacity,
        "full protection journal did not encode within bound");
    const auto parsed = decodeProtectionJournal(std::span<const std::uint8_t>(encoded.bytes.data(), encoded.size));
    expect(parsed.error == ProtectionError::None && parsed.record.owner == record.owner && parsed.record.pause &&
        parsed.record.pause->resumeSelection == record.pause->resumeSelection && parsed.record.pendingTransition &&
        parsed.record.pendingTransition->requestedPauseSeconds == PauseDurationMediumSeconds,
        "full protection journal did not round trip");
    expect(digestJournalRecord(record) == digestJournalRecord(parsed.record) && !isZeroDigest(digestJournalRecord(record)),
        "journal digest was unstable or zero");
    Effect effect{.order = 1U, .kind = EffectKind::ReleaseOwnedGuard, .stage = StageKind::ReleaseGuard,
        .expected = record.generation, .reason = ProtectionReleaseReason::NormalPause};
    const auto first = digestEffect(effect);
    effect.effectDigest = digest(99U);
    expect(first == digestEffect(effect), "effect digest depended on its embedded digest field");
}

void corruptionOldSchemaTrailingEnumAndCountFailClosed()
{
    const auto encoded = encodeProtectionJournal(fullRecord());
    std::vector<std::uint8_t> bytes(encoded.bytes.begin(), encoded.bytes.begin() + static_cast<std::ptrdiff_t>(encoded.size));
    auto trailing = bytes; trailing.push_back(0U);
    auto oldSchema = bytes; oldSchema[8] = 1U;
    auto unknownMode = bytes; unknownMode[12] = 255U;
    auto badLastError = bytes; badLastError.back() = 255U;
    std::vector<std::uint8_t> over(ProtectionJournalCodecCapacity + 1U, 0U);
    expect(decodeProtectionJournal(std::span<const std::uint8_t>(trailing.data(), trailing.size())).error == ProtectionError::CodecInvalid &&
        decodeProtectionJournal(std::span<const std::uint8_t>(oldSchema.data(), oldSchema.size())).error == ProtectionError::CodecInvalid &&
        decodeProtectionJournal(std::span<const std::uint8_t>(unknownMode.data(), unknownMode.size())).error == ProtectionError::CodecInvalid &&
        decodeProtectionJournal(std::span<const std::uint8_t>(badLastError.data(), badLastError.size())).error == ProtectionError::CodecInvalid &&
        decodeProtectionJournal(std::span<const std::uint8_t>(over.data(), over.size())).error == ProtectionError::CodecInvalid,
        "malformed journal bytes were accepted");
    auto badRecord = fullRecord();
    badRecord.idempotencyReceiptCount = static_cast<std::uint8_t>(MaxProtectionReceipts + 1U);
    expect(encodeProtectionJournal(badRecord).error == ProtectionError::CodecInvalid,
        "invalid receipt count encoded");
}

void arithmeticAndProofValidationFailClosed()
{
    auto bad = fullRecord();
    bad.pause->deadlineElapsedMs = bad.pause->issued.bootElapsedMs + 1U;
    expect(encodeProtectionJournal(bad).error == ProtectionError::CodecInvalid, "bad pause deadline encoded");
    bad = fullRecord();
    bad.pause->resumeSelection.originalValidityProofPreserved = false;
    expect(encodeProtectionJournal(bad).error == ProtectionError::CodecInvalid, "missing original selection proof encoded");
    bad = fullRecord();
    bad.capabilities.strictPause = true;
    expect(encodeProtectionJournal(bad).error == ProtectionError::CodecInvalid, "strict pause capability encoded in W1");
    bad = fullRecord();
    bad.generationFloor = bad.generation.value + 1U;
    expect(encodeProtectionJournal(bad).error == ProtectionError::CodecInvalid, "generation floor above current encoded");
}

void legacyRecoveryFlagIsObservableOnlyForLegacyMode()
{
    auto legacy = fullRecord();
    legacy.mode = ProtectionMode::LegacyProtected;
    legacy.phase = ProtectionPhase::RecoveryProtected;
    legacy.pause.reset();
    const auto encoded = encodeProtectionJournal(legacy);
    const auto decoded = decodeProtectionJournal(std::span<const std::uint8_t>(encoded.bytes.data(), encoded.size));
    expect(decoded.error == ProtectionError::None && decoded.recoveredLegacyProtected,
        "legacy protected record did not surface recovery flag");
}

void commandDigestBindsReadinessEvidence()
{
    ProtectionCommand command{.kind = ProtectionCommandKind::ObserveConnection,
        .actor = {.identity = {.principalDigest = digest(10U), .logonDigest = digest(20U), .authorizationEpoch = 9U},
            .processOwnerKey = digest(30U), .authenticated = true},
        .expected = generation(), .idempotency = idem(90U, 91U)};
    command.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = false, .peerRxRequired = true};
    const auto missingRx = digestProtectionCommand(command);
    command.readiness.peerRxObserved = true;
    const auto observedRx = digestProtectionCommand(command);
    expect(missingRx != observedRx && !isZeroDigest(observedRx),
        "command digest did not bind native readiness evidence");
}

void oldDefaultMigratesOnlyAfterItsExactDigestHasBeenVerified()
{
    auto old = fullRecord(); old.schema = LegacyProtectionJournalSchema; old.modeExplicitlyChosen = false;
    const auto before = digestJournalRecord(old);
    const auto encoded = encodeProtectionJournal(old);
    const auto decoded = decodeProtectionJournal(std::span<const std::uint8_t>(encoded.bytes.data(), encoded.size));
    expect(decoded.error == ProtectionError::None && decoded.record.schema == LegacyProtectionJournalSchema &&
        decoded.record.mode == ProtectionMode::Normal && digestJournalRecord(decoded.record) == before,
        "legacy decoding changed authenticated bytes before the floor digest check");
    expect(effectiveProtectionMode(decoded.record) == ProtectionMode::NoBlocking,
        "old implicit Normal mode did not migrate to no blocking");
    auto strict = old; strict.mode = ProtectionMode::Strict;
    expect(effectiveProtectionMode(strict) == ProtectionMode::Strict, "old explicit strict choice was lost");
    auto normal = fullRecord();
    expect(effectiveProtectionMode(normal) == ProtectionMode::Normal, "new explicit Normal choice was lost");
    normal.modeExplicitlyChosen = false;
    expect(effectiveProtectionMode(normal) == ProtectionMode::NoBlocking, "implicit new Normal bypassed migration");
    auto noBlocking = fullRecord(); noBlocking.mode = ProtectionMode::NoBlocking;
    const auto modern = encodeProtectionJournal(noBlocking);
    const auto modernRead = decodeProtectionJournal(std::span<const std::uint8_t>(modern.bytes.data(), modern.size));
    expect(modernRead.error == ProtectionError::None && modernRead.record.mode == ProtectionMode::NoBlocking &&
        modernRead.record.modeExplicitlyChosen && modern.size == encoded.size + 1U,
        "new mode/explicit-choice marker did not round trip compactly");
}

} // namespace

int main()
{
    try {
        fullRecordRoundTripsAndDigestsAreStable();
        corruptionOldSchemaTrailingEnumAndCountFailClosed();
        arithmeticAndProofValidationFailClosed();
        legacyRecoveryFlagIsObservableOnlyForLegacyMode();
        commandDigestBindsReadinessEvidence();
        oldDefaultMigratesOnlyAfterItsExactDigestHasBeenVerified();
        std::cout << "Protection journal codec tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Protection journal codec tests failed: " << error.what() << '\n';
        return 1;
    }
}

