#include "agent/windows/WindowsProtectionStateStore.h"

#include "agent/ProtectionJournalCodec.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "diagnostics/DiagnosticSpan.h"
#include "diagnostics/DiagnosticLog.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8> FloorMagic{'R', 'B', 'P', 'F', 'L', 'R', '0', '2'};
constexpr std::uint8_t FloorPrepared = 1U;
constexpr std::uint8_t FloorCompleted = 2U;
constexpr std::size_t FloorBytes = FloorMagic.size() + 1U + 8U + 8U + 32U;
constexpr std::size_t MaximumRecordBytes = protection::ProtectionJournalCodecCapacity;
constexpr std::size_t MaximumFloorBytes = FloorBytes + MaximumRecordBytes;
constexpr std::array<std::uint8_t, 8> OwnerStopMagic{'R', 'B', 'S', 'T', 'O', 'P', '0', '1'};
constexpr std::size_t OwnerStopHeaderBytes = OwnerStopMagic.size() + 1U + 8U + 8U;
constexpr std::size_t MaximumOwnerStopBytes = OwnerStopHeaderBytes + 8U + MaximumRecordBytes;
constexpr std::array<std::uint8_t, 8> ReplacementMagic{'R', 'B', 'R', 'E', 'P', 'L', '0', '1'};

struct FloorRecord {
    std::uint8_t phase{0U};
    WindowsProtectionStateStamp stamp{};
    std::vector<std::uint8_t> preparedRecord;
};

[[nodiscard]] bool zeroDigest(const protection::Digest32& digest) noexcept
{
    return std::all_of(digest.begin(), digest.end(), [](const auto byte) { return byte == 0U; });
}

void appendU64(std::vector<std::uint8_t>& out, const std::uint64_t value)
{
    for (std::size_t shift = 0U; shift < 8U; ++shift) {
        out.push_back(static_cast<std::uint8_t>((value >> (shift * 8U)) & 0xffU));
    }
}

[[nodiscard]] bool readU64(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint64_t& value) noexcept
{
    if (offset > bytes.size() || bytes.size() - offset < 8U) return false;
    std::uint64_t result = 0U;
    for (std::size_t shift = 0U; shift < 8U; ++shift) {
        result |= static_cast<std::uint64_t>(bytes[offset + shift]) << (shift * 8U);
    }
    offset += 8U;
    value = result;
    return true;
}

[[nodiscard]] bool validOwnerStop(const WindowsProtectionStopTombstone& value) noexcept
{
    const auto& released = value.releasedRecord;
    if (!protection::validProtectionJournalRecord(released) ||
        protection::isZeroDigest(released.owner.principalDigest) ||
        protection::isZeroDigest(released.owner.logonDigest) || released.owner.authorizationEpoch == 0U ||
        protection::isZeroSessionId(released.generation.machineSessionId) ||
        value.earliestConnection.machineSessionId != released.generation.machineSessionId ||
        value.latestConnection.machineSessionId != released.generation.machineSessionId ||
        value.earliestConnection.value == 0U || value.earliestConnection.value > value.latestConnection.value ||
        value.latestConnection.value > released.generation.value) return false;
    if (released.phase != protection::ProtectionPhase::ReleasePreparing &&
        released.phase != protection::ProtectionPhase::IdleOpen) return false;
    if (value.pendingJournalBinding && !released.pendingTransition) return false;
    if (!value.pendingJournalBinding && value.pendingBindingFloor) return false;
    if (value.pendingBindingLeased && (!value.pendingJournalBinding || value.pendingBindingFloor)) return false;
    if (released.pendingTransition)
        return released.pendingTransition->command == protection::ProtectionCommandKind::Release &&
            released.pendingTransition->releaseReason == protection::ProtectionReleaseReason::ExplicitOwnerRelease;
    if (released.phase != protection::ProtectionPhase::IdleOpen || released.pendingStage) return false;
    if (!value.pendingJournalBinding && windowsProtectionNormalTerminalRelease(released)) return true;
    return std::any_of(released.idempotencyReceipts.begin(),
        released.idempotencyReceipts.begin() + released.idempotencyReceiptCount, [&](const auto& receipt) {
            return receipt.command == protection::ProtectionCommandKind::Release && receipt.completed &&
                !protection::protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
                receipt.result == protection::ProtectionError::None && receipt.generation == released.generation;
        });
}

[[nodiscard]] std::vector<std::uint8_t> encodeOwnerStop(const WindowsProtectionStopTombstone& tombstone)
{
    const auto record = protection::encodeProtectionJournal(tombstone.releasedRecord);
    if (!validOwnerStop(tombstone) || record.error != protection::ProtectionError::None ||
        record.size == 0U || record.size > MaximumRecordBytes) return {};
    std::vector<std::uint8_t> bytes(OwnerStopMagic.begin(), OwnerStopMagic.end());
    bytes.reserve(OwnerStopHeaderBytes + record.size);
    bytes.push_back(tombstone.pendingJournalBinding ? (tombstone.pendingBindingFloor ? 5U :
        (tombstone.pendingBindingLeased ? 7U : 9U)) : 1U);
    appendU64(bytes, tombstone.earliestConnection.value);
    appendU64(bytes, tombstone.latestConnection.value);
    if (tombstone.pendingJournalBinding && tombstone.pendingBindingFloor)
        appendU64(bytes, *tombstone.pendingBindingFloor);
    bytes.insert(bytes.end(), record.bytes.begin(), record.bytes.begin() + static_cast<std::ptrdiff_t>(record.size));
    return bytes;
}

[[nodiscard]] WindowsProtectionStopLoadResult decodeOwnerStop(const std::span<const std::uint8_t> bytes)
{
    if (bytes.size() < OwnerStopMagic.size() + 1U || bytes.size() > MaximumOwnerStopBytes ||
        !std::equal(OwnerStopMagic.begin(), OwnerStopMagic.end(), bytes.begin()))
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    std::size_t offset = OwnerStopMagic.size();
    const auto active = bytes[offset++];
    if (active == 0U && bytes.size() == offset)
        return {.error = WindowsProtectionStateStoreError::NotFound};
    WindowsProtectionStopTombstone tombstone;
    if ((active != 1U && active != 3U && active != 5U && active != 7U && active != 9U) || !readU64(bytes, offset, tombstone.earliestConnection.value) ||
        !readU64(bytes, offset, tombstone.latestConnection.value))
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    if (active == 5U) {
        std::uint64_t floor = 0U;
        if (!readU64(bytes, offset, floor)) return {.error = WindowsProtectionStateStoreError::CodecInvalid};
        tombstone.pendingBindingFloor = floor;
    }
    const auto decoded = protection::decodeProtectionJournal(bytes.subspan(offset));
    if (decoded.error != protection::ProtectionError::None)
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    tombstone.releasedRecord = decoded.record;
    tombstone.earliestConnection.machineSessionId = decoded.record.generation.machineSessionId;
    tombstone.latestConnection.machineSessionId = decoded.record.generation.machineSessionId;
    tombstone.pendingJournalBinding = active == 3U || active == 5U || active == 7U || active == 9U;
    tombstone.pendingBindingLeased = active == 7U;
    if (!validOwnerStop(tombstone)) return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    return {.tombstone = tombstone};
}

[[nodiscard]] bool carriesConnectionRequest(const protection::JournalRecord& record) noexcept
{
    using namespace protection;
    if (record.phase == ProtectionPhase::ReleasePreparing && record.pendingTransition &&
        record.pendingTransition->command == ProtectionCommandKind::Release) return false;
    return record.legacyUnmanagedSession || retainsReconnectProtection(record) ||
        record.phase != ProtectionPhase::IdleOpen || (record.pendingStage && !record.pendingTransition) ||
        (record.pendingTransition && record.pendingTransition->command != ProtectionCommandKind::SetMode &&
            record.pendingTransition->command != ProtectionCommandKind::Release);
}

// Legacy startup Stop used a synthetic generation while the journal was
// unreadable. Its numbers cannot order that Stop against the durable request.
// Only the exact successful Stop receipt (or its pinned marker), followed in
// that authenticated session by an explicit Start, proves supersession.
[[nodiscard]] bool legacyStopHasNewerExplicitStart(
    const WindowsProtectionStopTombstone& pending, const protection::JournalRecord& durable)
{
    using namespace protection;
    if (!pending.releasedRecord.pendingTransition || !carriesConnectionRequest(durable)) return false;
    const auto idempotency = pending.releasedRecord.pendingTransition->idempotency;
    for (std::size_t i = 0U; i < durable.idempotencyReceiptCount; ++i) {
        const auto& receipt = durable.idempotencyReceipts[i];
        if (receipt.command != ProtectionCommandKind::Release || !receipt.completed ||
            receipt.result != ProtectionError::None || receipt.generation.machineSessionId != durable.generation.machineSessionId)
            continue;
        const ProtectionCommand marker{.kind = ProtectionCommandKind::Release,
            .expected = receipt.generation, .idempotency = idempotency,
            .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
        const bool exactStop = receipt.idempotency == idempotency ||
            (protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
                receipt.idempotency.requestDigest == idempotency.requestDigest &&
                receipt.idempotency.keyDigest == digestProtectionCommand(marker));
        if (!exactStop) continue;
        // A persisted ConnectIntent is already an accepted explicit Start,
        // even if its native/Persist acknowledgements remain incomplete.
        if (durable.pendingTransition && durable.pendingTransition->command == ProtectionCommandKind::ConnectIntent &&
            durable.generation.value > receipt.generation.value &&
            durable.pendingTransition->idempotency != idempotency) return true;
        for (std::size_t j = 0U; j < durable.idempotencyReceiptCount; ++j) {
            const auto& start = durable.idempotencyReceipts[j];
            if (start.command == ProtectionCommandKind::ConnectIntent && start.completed &&
                start.result == ProtectionError::None && start.idempotency != idempotency &&
                start.generation.machineSessionId == receipt.generation.machineSessionId &&
                start.generation.value > receipt.generation.value && start.generation.value <= durable.generation.value &&
                !isZeroDigest(start.responseDigest)) return true;
        }
    }
    return false;
}

[[nodiscard]] WindowsProtectionStopLoadResult bindOwnerStop(
    const WindowsProtectionStopTombstone& pending, const protection::JournalRecord& durable,
    const WindowsProtectionStateStamp& stamp, const bool legacy = false)
{
    if (!pending.pendingJournalBinding) return {.tombstone = pending};
    if (legacy && legacyStopHasNewerExplicitStart(pending, durable))
        return {.error = WindowsProtectionStateStoreError::NotFound};
    // This check must precede duplicate lookup and the Release reducer. A late
    // unbound writer is not allowed to retarget its old Stop at a fresh Start,
    // whether its original receipt is retained or has left the bounded cache.
    if (!legacy && !pending.pendingBindingLeased &&
        (!pending.pendingBindingFloor || stamp.generationFloor > *pending.pendingBindingFloor))
        return {.error = WindowsProtectionStateStoreError::NotFound};
    const bool unowned = protection::isZeroDigest(durable.owner.principalDigest) &&
        protection::isZeroDigest(durable.owner.logonDigest) && durable.owner.authorizationEpoch == 0U;
    if (!legacy && !unowned && durable.owner.principalDigest != pending.releasedRecord.owner.principalDigest)
        return {.error = WindowsProtectionStateStoreError::NotFound};
    if (!pending.releasedRecord.pendingTransition)
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    auto authority = durable;
    if (unowned) authority.owner = pending.releasedRecord.owner;
    const auto idempotency = pending.releasedRecord.pendingTransition->idempotency;
    if (!carriesConnectionRequest(durable)) {
        const bool alreadyReleased = std::any_of(durable.idempotencyReceipts.begin(),
            durable.idempotencyReceipts.begin() + durable.idempotencyReceiptCount, [&](const auto& receipt) {
                if (!receipt.completed || receipt.result != protection::ProtectionError::None ||
                    receipt.command != protection::ProtectionCommandKind::Release) return false;
                if (receipt.idempotency == idempotency) return true;
                if (!protection::protectionReceiptIsExplicitOwnerStopMarker(receipt)) return false;
                const protection::ProtectionCommand marker{.kind = protection::ProtectionCommandKind::Release,
                    .expected = receipt.generation, .idempotency = idempotency,
                    .releaseReason = protection::ProtectionReleaseReason::ExplicitOwnerRelease};
                return receipt.idempotency.requestDigest == idempotency.requestDigest &&
                    receipt.idempotency.keyDigest == protection::digestProtectionCommand(marker);
            });
        // Main negative authority already carries this exact Stop. Loading it
        // is idempotent even after the operation receipt left its bounded cache.
        // A later positive save must still retire the unscoped leaf first.
        if (alreadyReleased) return {.error = WindowsProtectionStateStoreError::NotFound};
    }
    const protection::ProtectionCommand stop{
        .kind = protection::ProtectionCommandKind::Release,
        // Legacy ambiguity grants negative authority only, never ownership
        // or a connection. Keep the authenticated current owner in the record.
        .actor = {.identity = legacy ? authority.owner : pending.releasedRecord.owner,
            .processOwnerKey = idempotency.keyDigest, .authenticated = true},
        .expected = authority.generation, .idempotency = idempotency,
        .releaseReason = protection::ProtectionReleaseReason::ExplicitOwnerRelease};
    auto decision = protection::reduceProtection(authority, stop, authority.clockAnchor);
    if (decision.duplicateAccepted && (legacy || !carriesConnectionRequest(durable))) {
        // An older Stop may have been interrupted by another Stop; its cached
        // operation can be incomplete or failed even though current authority
        // is already negative. Settle this authenticated leaf with a separate
        // deterministic key, preserving a fresh Stop watermark for MSI/capsule
        // checks. Active requests enter only for confirmed legacy ambiguity;
        // the ordered explicit-Start proof above has already been excluded.
        auto settlement = stop;
        settlement.idempotency.keyDigest = protection::digestProtectionCommand(stop);
        decision = protection::reduceProtection(authority, settlement, authority.clockAnchor);
    }
    if (decision.error != protection::ProtectionError::None ||
        !protection::retainExplicitOwnerStopMarker(decision.record))
        return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    WindowsProtectionStopTombstone bound{.earliestConnection = authority.generation,
        .latestConnection = authority.generation, .releasedRecord = decision.record};
    if (decision.error != protection::ProtectionError::None || !validOwnerStop(bound))
        return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    return {.tombstone = bound};
}

[[nodiscard]] std::vector<std::uint8_t> encodeFloor(
    const std::uint8_t phase,
    const WindowsProtectionStateStamp& stamp)
{
    std::vector<std::uint8_t> bytes;
    bytes.reserve(FloorBytes);
    bytes.insert(bytes.end(), FloorMagic.begin(), FloorMagic.end());
    bytes.push_back(phase);
    appendU64(bytes, stamp.generationFloor);
    appendU64(bytes, stamp.revision);
    bytes.insert(bytes.end(), stamp.recordDigest.begin(), stamp.recordDigest.end());
    return bytes;
}

[[nodiscard]] std::optional<FloorRecord> decodeFloor(
    const std::span<const std::uint8_t> bytes)
{
    if (bytes.size() < FloorBytes || bytes.size() > MaximumFloorBytes ||
        !std::equal(FloorMagic.begin(), FloorMagic.end(), bytes.begin())) {
        return std::nullopt;
    }
    std::size_t offset = FloorMagic.size();
    const auto phase = bytes[offset++];
    if (phase != FloorPrepared && phase != FloorCompleted) return std::nullopt;
    FloorRecord floor{.phase = phase};
    if (!readU64(bytes, offset, floor.stamp.generationFloor) ||
        !readU64(bytes, offset, floor.stamp.revision) ||
        bytes.size() - offset < floor.stamp.recordDigest.size()) {
        return std::nullopt;
    }
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), floor.stamp.recordDigest.size(), floor.stamp.recordDigest.begin());
    offset += floor.stamp.recordDigest.size();
    // Completed floors retain the v2 wire shape. A new Prepared floor also
    // carries its exact next record, protected by the same machine DPAPI/ACL
    // boundary and pinned by the floor digest. No previous generation is reset.
    if (phase == FloorCompleted && bytes.size() != FloorBytes) return std::nullopt;
    if (bytes.size() > FloorBytes) floor.preparedRecord.assign(bytes.begin() + static_cast<std::ptrdiff_t>(offset), bytes.end());
    if (floor.stamp.revision == 0U || zeroDigest(floor.stamp.recordDigest)) return std::nullopt;
    return floor;
}

[[nodiscard]] WindowsProtectionStateStoreError mapIoError(
    const WindowsProtectionStateFileIoError error) noexcept
{
    switch (error) {
    case WindowsProtectionStateFileIoError::None:
        return WindowsProtectionStateStoreError::None;
    case WindowsProtectionStateFileIoError::NotFound:
        return WindowsProtectionStateStoreError::NotFound;
    case WindowsProtectionStateFileIoError::Unavailable:
    case WindowsProtectionStateFileIoError::LockFailure:
        return WindowsProtectionStateStoreError::Unavailable;
    case WindowsProtectionStateFileIoError::ReparseDetected:
    case WindowsProtectionStateFileIoError::Oversize:
    case WindowsProtectionStateFileIoError::StorageFailure:
        return WindowsProtectionStateStoreError::RecoveryRequired;
    }
    return WindowsProtectionStateStoreError::RecoveryRequired;
}

[[nodiscard]] WindowsProtectionStateLoadResult failClosed(
    const WindowsProtectionStateLoadIssue issue,
    const std::optional<WindowsProtectionStateStamp>& stamp = std::nullopt) noexcept
{
    return {.stamp = stamp, .error = WindowsProtectionStateStoreError::RecoveryRequired, .issue = issue};
}

[[nodiscard]] WindowsProtectionStateLoadResult loadUnlocked(
    IWindowsProtectionStateFileIo& io, const bool finishInterruptedWrite = true)
{
    auto floorBytes = io.readProtected(WindowsProtectionStateFile::Floor, MaximumFloorBytes);
    auto recordBytes = io.readProtected(WindowsProtectionStateFile::Record, MaximumRecordBytes);

    if (floorBytes.error == WindowsProtectionStateFileIoError::NotFound &&
        recordBytes.error == WindowsProtectionStateFileIoError::NotFound) {
        return {.error = WindowsProtectionStateStoreError::NotFound};
    }
    if (floorBytes.error != WindowsProtectionStateFileIoError::None) {
        return failClosed(WindowsProtectionStateLoadIssue::FloorRead);
    }
    const auto floor = decodeFloor(std::span<const std::uint8_t>(floorBytes.bytes.data(), floorBytes.bytes.size()));
    if (!floor.has_value()) return failClosed(WindowsProtectionStateLoadIssue::FloorCodec);
    if (recordBytes.error != WindowsProtectionStateFileIoError::None &&
        !(floor->phase == FloorPrepared && recordBytes.error == WindowsProtectionStateFileIoError::NotFound && !floor->preparedRecord.empty())) {
        return failClosed(WindowsProtectionStateLoadIssue::RecordRead,floor->stamp);
    }
    const auto& authorityBytes = floor->phase == FloorPrepared && !floor->preparedRecord.empty()
        ? floor->preparedRecord : recordBytes.bytes;
    const auto decoded = protection::decodeProtectionJournal(std::span<const std::uint8_t>(authorityBytes.data(), authorityBytes.size()));
    if (decoded.error != protection::ProtectionError::None ||
        !protection::validProtectionJournalRecord(decoded.record)) {
        return failClosed(WindowsProtectionStateLoadIssue::RecordCodec,floor->stamp);
    }
    const auto digest = protection::digestJournalRecord(decoded.record);
    if (digest != floor->stamp.recordDigest)
        return failClosed(WindowsProtectionStateLoadIssue::RecordDigest,floor->stamp);
    if (decoded.record.generationFloor != floor->stamp.generationFloor)
        return failClosed(WindowsProtectionStateLoadIssue::GenerationFloor,floor->stamp);
    if (floor->phase == FloorPrepared && finishInterruptedWrite) {
        // Legacy Prepared floors can be completed only when the published
        // record already matches exactly. New floors can also finish a crash
        // before publication using their authenticated replay image.
        if (recordBytes.bytes != authorityBytes &&
            io.writeAtomicProtected(WindowsProtectionStateFile::Record, authorityBytes) != WindowsProtectionStateFileIoError::None)
            return failClosed(WindowsProtectionStateLoadIssue::FloorIncomplete, floor->stamp);
        const auto completed = encodeFloor(FloorCompleted, floor->stamp);
        if (io.writeAtomicProtected(WindowsProtectionStateFile::Floor, completed) != WindowsProtectionStateFileIoError::None)
            return failClosed(WindowsProtectionStateLoadIssue::FloorIncomplete, floor->stamp);
    }
    return {.record = decoded.record, .stamp = floor->stamp, .error = WindowsProtectionStateStoreError::None};
}

[[nodiscard]] std::optional<WindowsProtectionStateStamp> readAnyFloorStamp(
    IWindowsProtectionStateFileIo& io)
{
    auto floorBytes = io.readProtected(WindowsProtectionStateFile::Floor, MaximumFloorBytes);
    if (floorBytes.error != WindowsProtectionStateFileIoError::None) return std::nullopt;
    const auto floor = decodeFloor(std::span<const std::uint8_t>(floorBytes.bytes.data(), floorBytes.bytes.size()));
    return floor ? std::optional<WindowsProtectionStateStamp>{floor->stamp} : std::nullopt;
}

[[nodiscard]] WindowsProtectionStateSaveResult recoveryResult(
    IWindowsProtectionStateFileIo& io,
    const std::optional<WindowsProtectionStateStamp>& preferred = std::nullopt)
{
    if (preferred) return {.stamp = preferred, .error = WindowsProtectionStateStoreError::RecoveryRequired};
    return {.stamp = readAnyFloorStamp(io), .error = WindowsProtectionStateStoreError::RecoveryRequired};
}

[[nodiscard]] WindowsProtectionStateSaveResult saveUnlocked(
    IWindowsProtectionStateFileIo& io,
    const protection::JournalRecord& record,
    const std::optional<WindowsProtectionStateStamp>& expected,
    const bool explicitRecovery)
{
    diagnostics::DiagnosticSpan saveSpan(diagnostics::SpanPhase::ProtectionLogicalSave);
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 780U},
        {diagnostics::Field::Epoch, record.generation.value},
        {diagnostics::Field::ProtectionState, static_cast<std::uint64_t>(record.phase)},
        {diagnostics::Field::Configured, static_cast<std::uint64_t>(record.mode)},
        {diagnostics::Field::Busy, explicitRecovery},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
    });
    if (!protection::validProtectionJournalRecord(record)) {
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    }
    const auto encoded = protection::encodeProtectionJournal(record);
    if (encoded.error != protection::ProtectionError::None || encoded.size == 0U || encoded.size > MaximumRecordBytes) {
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    }

    const auto current = loadUnlocked(io);
    const bool physicalAuthorityReadFailed = current.issue == WindowsProtectionStateLoadIssue::Lock ||
        current.issue == WindowsProtectionStateLoadIssue::FloorRead ||
        current.issue == WindowsProtectionStateLoadIssue::RecordRead;
    const bool currentAuthorityReadFailed = !current.loaded() &&
        current.error != WindowsProtectionStateStoreError::NotFound &&
        current.issue != WindowsProtectionStateLoadIssue::FloorIncomplete;
    // Explicit stopped-service administrative recovery may repair corrupt
    // content against its authenticated expected floor. Physical IO failure
    // still supplies no readable authority and cannot be repaired by guessing.
    if (explicitRecovery && physicalAuthorityReadFailed)
        return {.stamp = current.stamp, .error = current.error, .authorityReadFailed = true};
    std::optional<WindowsProtectionStateStamp> baseStamp;
    if (current.loaded()) {
        baseStamp = current.stamp;
    } else if (current.error == WindowsProtectionStateStoreError::RecoveryRequired) {
        if (!explicitRecovery) {
            auto result = recoveryResult(io, current.stamp);
            result.authorityReadFailed = currentAuthorityReadFailed;
            return result;
        }
        baseStamp = current.stamp ? current.stamp : readAnyFloorStamp(io);
    } else if (current.error == WindowsProtectionStateStoreError::NotFound) {
        if (explicitRecovery || expected.has_value()) return {.error = WindowsProtectionStateStoreError::StampConflict};
    } else {
        return {.error = current.error, .authorityReadFailed = currentAuthorityReadFailed};
    }

    if (expected.has_value()) {
        if (!baseStamp.has_value() || *baseStamp != *expected) {
            return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::StampConflict};
        }
    } else if (baseStamp.has_value()) {
        return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::StampConflict};
    }
    if (explicitRecovery && (!expected.has_value() || expected->revision == 0U)) {
        return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::StampConflict};
    }
    if (baseStamp.has_value() && record.generationFloor < baseStamp->generationFloor) {
        return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::StampConflict};
    }

    const auto baseRevision = baseStamp ? baseStamp->revision : 0U;
    if (baseRevision == (std::numeric_limits<std::uint64_t>::max)()) {
        return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::FloorOverflow};
    }
    WindowsProtectionStateStamp next{
        .generationFloor = record.generationFloor,
        .revision = baseRevision + 1U,
        .recordDigest = protection::digestJournalRecord(record),
    };
    if (zeroDigest(next.recordDigest) || next.revision == 0U) {
        return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::FloorOverflow};
    }

    // A pending startup Stop precedes every later journal publication. Make
    // its authority exact before the new floor can supersede it; otherwise a
    // failed retirement followed by crash could bind the old Stop to a newer
    // Start. A failed binding leaves both the journal and durable Stop intact.
    const auto stopBytes = io.readOwnerStopProtected(MaximumOwnerStopBytes);
    if (stopBytes.loaded()) {
        const auto pending = decodeOwnerStop(stopBytes.bytes);
        const bool legacy = stopBytes.bytes.size() > OwnerStopMagic.size() && stopBytes.bytes[OwnerStopMagic.size()] == 3U;
        if (legacy && (!io.retainsJournalLease() || !current.loaded()))
            return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::RecoveryRequired, .authorityReadFailed = true};
        if (pending.tombstone && pending.tombstone->pendingJournalBinding &&
            (legacy || pending.tombstone->pendingBindingLeased || (pending.tombstone->pendingBindingFloor &&
                (!baseStamp || baseStamp->generationFloor <= *pending.tombstone->pendingBindingFloor)))) {
            if (!current.loaded() && current.error != WindowsProtectionStateStoreError::NotFound)
                return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::RecoveryRequired,
                    .authorityReadFailed = true};
            const auto bound = current.loaded() ? bindOwnerStop(*pending.tombstone, *current.record, *current.stamp, legacy)
                : WindowsProtectionStopLoadResult{.error = WindowsProtectionStateStoreError::NotFound};
            if (!bound.tombstone && bound.error != WindowsProtectionStateStoreError::NotFound)
                return {.stamp = baseStamp, .error = bound.error, .authorityReadFailed = true};
            // Migration must not itself become an implicit Start. First
            // expose/finish the confirmed Stop through negative recovery.
            if (legacy && bound.tombstone && carriesConnectionRequest(record))
                return {.stamp = baseStamp, .error = WindowsProtectionStateStoreError::RecoveryRequired};
            auto exactBytes = bound.tombstone ? encodeOwnerStop(*bound.tombstone)
                : std::vector<std::uint8_t>(OwnerStopMagic.begin(), OwnerStopMagic.end());
            if (!bound.tombstone) exactBytes.push_back(0U);
            const auto bindingWrite = io.writeOwnerStopProtected(exactBytes);
            if (bindingWrite != WindowsProtectionStateFileIoError::None)
                return {.stamp = baseStamp, .error = mapIoError(bindingWrite)};
        } else if (!pending.tombstone && pending.error != WindowsProtectionStateStoreError::NotFound)
            return {.stamp = baseStamp, .error = pending.error, .authorityReadFailed = true};
    } else if (stopBytes.error != WindowsProtectionStateFileIoError::NotFound)
        return {.stamp = baseStamp, .error = mapIoError(stopBytes.error), .authorityReadFailed = true};

    auto prepared = encodeFloor(FloorPrepared, next);
    prepared.insert(prepared.end(), encoded.bytes.begin(), encoded.bytes.begin() + static_cast<std::ptrdiff_t>(encoded.size));
    const auto completed = encodeFloor(FloorCompleted, next);
    const auto preparedWrite = io.writeAtomicProtected(WindowsProtectionStateFile::Floor, std::span<const std::uint8_t>(prepared.data(), prepared.size()));
    if (preparedWrite != WindowsProtectionStateFileIoError::None) return {.stamp = baseStamp, .error = mapIoError(preparedWrite)};

    const auto recordWrite = io.writeAtomicProtected(
        WindowsProtectionStateFile::Record,
        std::span<const std::uint8_t>(encoded.bytes.data(), encoded.size));
    if (recordWrite != WindowsProtectionStateFileIoError::None) return recoveryResult(io, next);

    const auto completedWrite = io.writeAtomicProtected(WindowsProtectionStateFile::Floor, std::span<const std::uint8_t>(completed.data(), completed.size()));
    if (completedWrite != WindowsProtectionStateFileIoError::None) return recoveryResult(io, next);

    const auto readback = loadUnlocked(io);
    if (!readback.loaded() || !readback.stamp || *readback.stamp != next || !readback.record ||
        protection::digestJournalRecord(*readback.record) != next.recordDigest) {
        return {.stamp = next, .error = WindowsProtectionStateStoreError::ReadbackMismatch, .authorityReadFailed = true};
    }
    return {.stamp = next, .error = WindowsProtectionStateStoreError::None};
}

} // namespace

bool windowsProtectionNormalTerminalRelease(const protection::JournalRecord& record) noexcept
{
    using namespace protection;
    if (!validProtectionJournalRecord(record) || record.mode != ProtectionMode::Normal ||
        record.phase != ProtectionPhase::IdleOpen ||
        isZeroDigest(record.owner.principalDigest) || isZeroDigest(record.owner.logonDigest) ||
        record.owner.authorizationEpoch == 0U || record.pendingTransition || record.pendingStage ||
        record.legacyUnmanagedSession || record.pause || record.recoveryDeadlineElapsedMs)
        return false;
    bool exactTerminalReceipt = false;
    for (std::size_t index = 0U; index < record.idempotencyReceiptCount; ++index) {
        const auto& receipt = record.idempotencyReceipts[index];
        if (receipt.deadlineElapsedMs == RetainedReconnectDeadline) return false;
        if (receipt.completed && receipt.generation == record.generation &&
            receipt.deadlineElapsedMs == ReleasedReconnectDeadline) exactTerminalReceipt = true;
    }
    return exactTerminalReceipt;
}

WindowsProtectionStateStore::WindowsProtectionStateStore(IWindowsProtectionStateFileIo& io) noexcept
    : io_(io)
{
}

WindowsProtectionStateStore::WindowsProtectionStateStore(std::shared_ptr<IWindowsProtectionStateFileIo> io) noexcept
    : ioOwner_(std::move(io)), io_(*ioOwner_)
{
}

std::shared_ptr<WindowsProtectionStateStore> WindowsProtectionStateStore::sharedPublicationStore() const
{
    // A borrowed adapter has no lifetime beyond its caller. Only an owning
    // store can safely lease independent IO to a task that outlives it.
    return ioOwner_ ? std::make_shared<WindowsProtectionStateStore>(ioOwner_) : nullptr;
}

void WindowsProtectionStateStore::setOfflineOwnerStopMailbox(
    std::function<std::optional<protection::Generation>(const protection::JournalRecord&)> read,
    std::function<void(const protection::JournalRecord&)> publish)
{
    readOfflineStop_ = std::move(read);
    publishOfflineScope_ = std::move(publish);
}

std::optional<protection::Generation> WindowsProtectionStateStore::offlineOwnerStop(
    const protection::JournalRecord& record) const
{
    return readOfflineStop_ ? readOfflineStop_(record) : std::nullopt;
}

void WindowsProtectionStateStore::publishOfflineOwnerScope(const protection::JournalRecord& record) const noexcept
{
    try { if (publishOfflineScope_) publishOfflineScope_(record); }
    catch (...) { }
}

WindowsProtectionUnknownPublicationDebt::WindowsProtectionUnknownPublicationDebt(
    std::shared_ptr<IWindowsProtectionStateFileIo> io) noexcept : io_(std::move(io))
{
    // Count first: admission that races this acquisition either sees debt or
    // observes the changed epoch at completion and cannot accept a fresh Start.
    io_->publicationControl().unknownPublicationDebt.fetch_add(1U, std::memory_order_acq_rel);
    io_->publicationControl().unknownPublicationEpoch.fetch_add(1U, std::memory_order_acq_rel);
}

WindowsProtectionUnknownPublicationDebt::~WindowsProtectionUnknownPublicationDebt() { release(); }

void WindowsProtectionUnknownPublicationDebt::release() noexcept
{
    if (!released_.exchange(true, std::memory_order_acq_rel))
        io_->publicationControl().unknownPublicationDebt.fetch_sub(1U, std::memory_order_acq_rel);
}

bool WindowsProtectionUnknownPublicationDebt::active() const noexcept
{
    return !released_.load(std::memory_order_acquire);
}

bool WindowsProtectionUnknownPublicationDebt::tryClaimWriter() noexcept
{
    if (!active()) return false;
    bool expected = false;
    return writerClaimed_.compare_exchange_strong(expected, true, std::memory_order_acq_rel);
}

bool WindowsProtectionStateStore::hasRetainedJournalLease() const noexcept
{
    return io_.publicationControl().journalLeaseKnown.load(std::memory_order_acquire);
}

void WindowsProtectionStateStore::rememberJournalLease() noexcept
{
    if (io_.retainsJournalLease())
        io_.publicationControl().journalLeaseKnown.store(true, std::memory_order_release);
}

std::shared_ptr<WindowsProtectionUnknownPublicationDebt> WindowsProtectionStateStore::acquireUnknownPublicationDebt()
{
    return ioOwner_ && hasRetainedJournalLease()
        ? std::make_shared<WindowsProtectionUnknownPublicationDebt>(ioOwner_) : nullptr;
}

bool WindowsProtectionStateStore::hasUnknownPublicationDebt() const noexcept
{
    return io_.publicationControl().unknownPublicationDebt.load(std::memory_order_acquire) != 0U;
}

std::optional<std::uint64_t> WindowsProtectionStateStore::lastAuthenticatedFloor() const noexcept
{
    if (!hasAuthenticatedFloor_.load(std::memory_order_acquire)) return std::nullopt;
    return authenticatedFloor_.load(std::memory_order_acquire);
}

void WindowsProtectionStateStore::rememberAuthenticatedFloor(
    const std::optional<WindowsProtectionStateStamp>& stamp) noexcept
{
    if (!stamp) return;
    auto floor = authenticatedFloor_.load(std::memory_order_relaxed);
    while (floor < stamp->generationFloor && !authenticatedFloor_.compare_exchange_weak(
        floor, stamp->generationFloor, std::memory_order_release, std::memory_order_relaxed)) {}
    hasAuthenticatedFloor_.store(true, std::memory_order_release);
}

bool WindowsProtectionStopTombstone::matches(const protection::JournalRecord& record) const noexcept
{
    const bool connectionInterval = record.generation.value >= earliestConnection.value &&
        record.generation.value <= latestConnection.value;
    // Stop can catch the first ownership write while the durable record is
    // still unowned. Its exact authenticated session/interval remains covered;
    // a different owner or a newer accepted Connect never is.
    const bool unowned = protection::isZeroDigest(record.owner.principalDigest) &&
        protection::isZeroDigest(record.owner.logonDigest) && record.owner.authorizationEpoch == 0U;
    return !pendingJournalBinding && validOwnerStop(*this) && (record.owner == releasedRecord.owner || (unowned && connectionInterval)) &&
        record.generation.machineSessionId == releasedRecord.generation.machineSessionId &&
        record.generationFloor >= earliestConnection.value - 1U &&
        record.generationFloor <= releasedRecord.generationFloor &&
        (connectionInterval || record.generation == releasedRecord.generation);
}

WindowsProtectionStopLoadResult WindowsProtectionStateStore::loadOwnerStop()
{
    const auto bytes = io_.readOwnerStopProtected(MaximumOwnerStopBytes);
    if (!bytes.loaded()) return {.error = mapIoError(bytes.error)};
    auto decoded = decodeOwnerStop(bytes.bytes);
    if (!decoded.tombstone) return decoded;
    // A leased leaf has no captured floor ceiling. Only the retained main
    // writer lease makes this leaf/journal read atomic with accepting a Start.
    // An observation-only snapshot may have captured old tag 7 bytes before
    // the real writer retired them and published a newer active generation.
    if (decoded.tombstone->pendingBindingLeased && !hasRetainedJournalLease())
        return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    if (bytes.bytes[OwnerStopMagic.size()] == 3U) {
        // 0.4.42 published these bytes before opening the network. They are
        // confirmed Stop authority, never authenticated absence. A snapshot
        // must not bind old bytes to a record published after them.
        if (!hasRetainedJournalLease()) return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
        const auto durable = loadUnlocked(io_, false);
        if (!durable.loaded()) return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
        const auto bound = bindOwnerStop(*decoded.tombstone, *durable.record, *durable.stamp, true);
        if (bound.tombstone) {
            // Convert before bootstrap recovery under the retained writer
            // lease. Failure cannot revoke confirmed Stop: bound negative
            // authority still opens. Main negative save retries conversion;
            // until it succeeds Start receives explicit durable/cleanup debt.
            (void)io_.writeOwnerStopProtected(encodeOwnerStop(*bound.tombstone));
        } else if (bound.error == WindowsProtectionStateStoreError::NotFound) {
            (void)retireOwnerStop();
        }
        return bound;
    }
    // New unconfirmed RAM-only debt has distinct tag 9. It cannot impersonate
    // legacy tag 3; the old reader safely rejects tag 9 as CodecInvalid.
    if (decoded.tombstone->pendingJournalBinding && !decoded.tombstone->pendingBindingFloor &&
        !decoded.tombstone->pendingBindingLeased)
        return {.error = WindowsProtectionStateStoreError::NotFound};
    const auto& tombstone = *decoded.tombstone;
    // The authenticated monotonic floor is also the durable supersession
    // record for this independent leaf. A later accepted Connect publishes
    // its higher floor before native protection/engine admission, even when
    // retirement of the old Stop leaf failed. A failed floor read proves no
    // match and may never lend an old marker authority over a newer connection.
    const auto floorBytes = io_.readProtected(WindowsProtectionStateFile::Floor, MaximumFloorBytes);
    if (!floorBytes.loaded()) return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    const auto floor = decodeFloor(floorBytes.bytes);
    if (!floor) return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    const auto ceiling = tombstone.pendingJournalBinding ? tombstone.pendingBindingFloor
        : std::optional<std::uint64_t>{tombstone.releasedRecord.generationFloor};
    if (ceiling && floor->stamp.generationFloor > *ceiling)
        return {.error = WindowsProtectionStateStoreError::NotFound};
    if (tombstone.pendingJournalBinding) {
        // Only after authenticating supersession may the journal lend an exact
        // connection scope. An unreadable record cannot hide a higher floor.
        const auto durable = loadUnlocked(io_, false);
        if (!durable.loaded()) return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
        return bindOwnerStop(tombstone, *durable.record, *durable.stamp);
    }
    return {.tombstone = tombstone};
}

WindowsProtectionStateStoreError WindowsProtectionStateStore::writeOwnerStop(
    const WindowsProtectionStopTombstone& tombstone, WindowsProtectionStateFileIoError* const publicationError)
{
    if (publicationError) *publicationError = WindowsProtectionStateFileIoError::None;
    if (tombstone.pendingBindingLeased && (!hasRetainedJournalLease() || !hasUnknownPublicationDebt())) {
        if (publicationError) *publicationError = WindowsProtectionStateFileIoError::Unavailable;
        return WindowsProtectionStateStoreError::Unavailable;
    }
    const auto bytes = encodeOwnerStop(tombstone);
    if (bytes.empty()) return WindowsProtectionStateStoreError::CodecInvalid;
    const auto published = io_.writeOwnerStopProtected(bytes);
    if (publicationError) *publicationError = published;
    if (published == WindowsProtectionStateFileIoError::None && tombstone.pendingJournalBinding &&
        !tombstone.pendingBindingFloor && !tombstone.pendingBindingLeased) {
        // The bytes record no authenticated scope and do not confirm durable
        // negative authority. The caller retains its open-only debt in RAM.
        if (publicationError) *publicationError = WindowsProtectionStateFileIoError::Unavailable;
        return WindowsProtectionStateStoreError::Unavailable;
    }
    return mapIoError(published);
}

WindowsProtectionStateStoreError WindowsProtectionStateStore::retireOwnerStop()
{
    std::vector<std::uint8_t> bytes(OwnerStopMagic.begin(), OwnerStopMagic.end());
    bytes.push_back(0U);
    return mapIoError(io_.writeOwnerStopProtected(bytes));
}

namespace {
constexpr std::size_t ReplacementProjectionBytes = 32U + 3U * 32U + 1U;
std::uint8_t replacementProofFlags(const protection::SelectionReference& value)
{
    return (value.stagedSelectionPresent ? 1U : 0U) | (value.profileValidityAnchorPresent ? 2U : 0U) |
        (value.lanSelectionPresent ? 4U : 0U) | (value.lanRequested ? 8U : 0U) |
        (value.originalValidityProofPreserved ? 16U : 0U);
}
void appendReplacementProof(std::vector<std::uint8_t>& bytes, const protection::SelectionReference& proof)
{
    for (const auto* digest : {&proof.stagedSelectionDigest, &proof.profileValidityAnchorDigest, &proof.lanSelectionDigest})
        bytes.insert(bytes.end(), digest->begin(), digest->end());
    bytes.push_back(replacementProofFlags(proof));
}
bool validReplacementProjection(const protection::JournalRecord& source,
    const WindowsProtectionReplacementSelection& projection)
{
    const auto& proof = projection.refreshedSelection;
    const bool completeLan = proof.lanRequested ? proof.lanSelectionPresent && !zeroDigest(proof.lanSelectionDigest)
        : !proof.lanSelectionPresent && zeroDigest(proof.lanSelectionDigest);
    return source.phase == protection::ProtectionPhase::OnlineProtected && source.resumeSelection &&
        !source.pendingStage && !source.pendingTransition && !source.pause && !source.legacyUnmanagedSession &&
        !windowsProtectionOwnerStopRequested(source) && !protection::protectionHasOrderlyServiceStop(source) &&
        !protection::protectionHasAutomaticRestoreAttempt(source) && !protection::retainsReconnectProtection(source) &&
        !zeroDigest(projection.originalLocatorDigest) && completeLan &&
        proof.lanRequested == source.resumeSelection->lanRequested &&
        proof.lanSelectionPresent == source.resumeSelection->lanSelectionPresent &&
        proof.lanSelectionDigest == source.resumeSelection->lanSelectionDigest &&
        proof != *source.resumeSelection && proof.stagedSelectionPresent && !zeroDigest(proof.stagedSelectionDigest) &&
        proof.profileValidityAnchorPresent && !zeroDigest(proof.profileValidityAnchorDigest) &&
        proof.originalValidityProofPreserved;
}
}

protection::Digest32 windowsProtectionReplacementProofBinding(const protection::SelectionReference& proof)
{
    constexpr std::string_view domain = "Devour pre-stop accepted stage successor v1";
    std::vector<std::uint8_t> bytes(domain.begin(), domain.end());
    appendReplacementProof(bytes, proof);
    return profile::sha256(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()))
        .value_or(protection::Digest32{});
}

WindowsProtectionStateStoreError WindowsProtectionStateStore::saveReplacementSession(
    const std::optional<protection::JournalRecord>& record,
    const std::optional<WindowsProtectionReplacementSelection>& successor)
{
    if (successor && (!record || !validReplacementProjection(*record, *successor)))
        return WindowsProtectionStateStoreError::CodecInvalid;
    std::vector<std::uint8_t> bytes(ReplacementMagic.begin(), ReplacementMagic.end());
    bytes.push_back(record ? (successor ? 3U : 1U) : 0U);
    if (record) {
        const auto encoded = protection::encodeProtectionJournal(*record);
        if (encoded.error != protection::ProtectionError::None) return WindowsProtectionStateStoreError::CodecInvalid;
        if (successor) appendU64(bytes, encoded.size);
        bytes.insert(bytes.end(), encoded.bytes.begin(), encoded.bytes.begin() + encoded.size);
        if (successor) {
            bytes.insert(bytes.end(), successor->originalLocatorDigest.begin(), successor->originalLocatorDigest.end());
            appendReplacementProof(bytes, successor->refreshedSelection);
        }
    }
    if (bytes.size() > ReplacementMagic.size() + 1U + MaximumRecordBytes)
        return WindowsProtectionStateStoreError::CodecInvalid;
    return mapIoError(io_.writeReplacementSessionProtected(bytes));
}

WindowsProtectionStateLoadResult WindowsProtectionStateStore::loadReplacementSession()
{
    const auto bytes = io_.readReplacementSessionProtected(ReplacementMagic.size() + 1U + MaximumRecordBytes);
    if (!bytes.loaded()) return {.error = mapIoError(bytes.error)};
    if (bytes.bytes.size() < ReplacementMagic.size() + 1U ||
        !std::equal(ReplacementMagic.begin(), ReplacementMagic.end(), bytes.bytes.begin()))
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    const auto active = bytes.bytes[ReplacementMagic.size()];
    std::size_t offset = ReplacementMagic.size() + 1U;
    if (active == 0U && bytes.bytes.size() == offset)
        return {.error = WindowsProtectionStateStoreError::NotFound};
    if (active != 1U && active != 3U) return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    std::uint64_t recordSize = bytes.bytes.size() - offset;
    if (active == 3U && (!readU64(bytes.bytes, offset, recordSize) || recordSize == 0U ||
        recordSize > MaximumRecordBytes || recordSize > bytes.bytes.size() - offset ||
        bytes.bytes.size() - offset - recordSize != ReplacementProjectionBytes))
        return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    const auto decoded = protection::decodeProtectionJournal(std::span(bytes.bytes).subspan(offset, static_cast<std::size_t>(recordSize)));
    if (decoded.error != protection::ProtectionError::None) return {.error = WindowsProtectionStateStoreError::CodecInvalid};
    WindowsProtectionStateLoadResult result{.record = decoded.record};
    if (active == 3U) {
        offset += static_cast<std::size_t>(recordSize);
        WindowsProtectionReplacementSelection projection;
        for (auto* digest : {&projection.originalLocatorDigest, &projection.refreshedSelection.stagedSelectionDigest,
                &projection.refreshedSelection.profileValidityAnchorDigest, &projection.refreshedSelection.lanSelectionDigest}) {
            std::copy_n(bytes.bytes.begin() + static_cast<std::ptrdiff_t>(offset), digest->size(), digest->begin());
            offset += digest->size();
        }
        const auto flags = bytes.bytes[offset];
        if ((flags & ~31U) != 0U) return {.error = WindowsProtectionStateStoreError::CodecInvalid};
        projection.refreshedSelection.stagedSelectionPresent = (flags & 1U) != 0U;
        projection.refreshedSelection.profileValidityAnchorPresent = (flags & 2U) != 0U;
        projection.refreshedSelection.lanSelectionPresent = (flags & 4U) != 0U;
        projection.refreshedSelection.lanRequested = (flags & 8U) != 0U;
        projection.refreshedSelection.originalValidityProofPreserved = (flags & 16U) != 0U;
        if (!validReplacementProjection(decoded.record, projection)) return {.error = WindowsProtectionStateStoreError::CodecInvalid};
        result.replacementSelection = projection;
    }
    return result;
}

WindowsProtectionStateSaveResult WindowsProtectionStateStore::restoreReplacementSession()
{
    using namespace protection;
    const auto current = load();
    // Cleanup may legitimately advance the floor beyond the independent Stop
    // interval. Compare its AUTHENTICATED raw leaf to the capture, not to the
    // post-cleanup floor (the ordinary reader hides superseded leaves).
    const auto stopBytes = io_.readOwnerStopProtected(MaximumOwnerStopBytes);
    const auto stop = stopBytes.loaded() ? decodeOwnerStop(stopBytes.bytes)
        : WindowsProtectionStopLoadResult{.error = mapIoError(stopBytes.error)};
    if (!current.loaded() || (stop.error != WindowsProtectionStateStoreError::None && stop.error != WindowsProtectionStateStoreError::NotFound))
        return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    if (stop.tombstone && stop.tombstone->releasedRecord.owner == current.record->owner &&
        stop.tombstone->latestConnection.machineSessionId == current.record->generation.machineSessionId) {
        bool newerRequest = current.record->pendingTransition && current.record->generation.value > stop.tombstone->latestConnection.value &&
            (current.record->pendingTransition->command == ProtectionCommandKind::ConnectIntent ||
                current.record->pendingTransition->command == ProtectionCommandKind::Acquire || current.record->pendingTransition->command == ProtectionCommandKind::Resume);
        for (std::size_t i = 0U; i < current.record->idempotencyReceiptCount; ++i) {
            const auto& receipt = current.record->idempotencyReceipts[i];
            const bool syntheticLedger = (receipt.deadlineElapsedMs == RetainedReconnectDeadline || receipt.deadlineElapsedMs == ReleasedReconnectDeadline) &&
                isZeroDigest(receipt.responseDigest);
            if (receipt.generation.value > stop.tombstone->latestConnection.value && !syntheticLedger &&
                (receipt.command == ProtectionCommandKind::ConnectIntent || receipt.command == ProtectionCommandKind::Acquire || receipt.command == ProtectionCommandKind::Resume))
                newerRequest = true;
        }
        auto certificate = stop.tombstone->releasedRecord;
        const bool terminalNormal = windowsProtectionNormalTerminalRelease(certificate);
        // A Normal terminal certificate is not owner Stop. An Online capture
        // predating planned maintenance may bridge that old internal release;
        // an already-unready capture keeps its own original finite deadline.
        if (!newerRequest && !terminalNormal && !retainExplicitOwnerStopMarker(certificate))
            return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
        const auto stopGeneration = lastExplicitOwnerStopGeneration(certificate);
        const auto existing = lastExplicitOwnerStopGeneration(*current.record);
        if (!newerRequest && stopGeneration && (!existing || stopGeneration->value > existing->value)) {
            auto revoked = *current.record;
            revoked.generation.value = std::max(revoked.generation.value, certificate.generation.value);
            revoked.generationFloor = std::max(revoked.generationFloor, revoked.generation.value);
            for (std::size_t i = 0U; i < certificate.idempotencyReceiptCount; ++i) {
                const auto& receipt = certificate.idempotencyReceipts[i];
                if (protectionReceiptCarriesLatestOwnerStop(certificate, receipt) && !retainProtectionReceipt(revoked, receipt))
                    return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
            }
            for (std::size_t i = 0U; i < revoked.idempotencyReceiptCount; ++i)
                if (revoked.idempotencyReceipts[i].deadlineElapsedMs == RetainedReconnectDeadline) revoked.idempotencyReceipts[i].deadlineElapsedMs = 0U;
            revoked.phase = ProtectionPhase::IdleOpen; revoked.resumeSelection.reset(); revoked.recoveryDeadlineElapsedMs.reset();
            revoked.pendingTransition.reset(); revoked.pendingStage.reset(); revoked.pause.reset(); revoked.crash = {};
            revoked.legacyUnmanagedSession = false;
            const auto saved = saveRecord(revoked, current.stamp);
            if (!saved.saved()) return saved;
            const auto retired = saveReplacementSession(std::nullopt);
            return {.stamp = saved.stamp, .error = retired};
        }
    }
    const auto captured = loadReplacementSession();
    if (captured.error == WindowsProtectionStateStoreError::NotFound) return {};
    if (captured.error != WindowsProtectionStateStoreError::None || !captured.record)
        return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    const auto& original = *captured.record;
    const auto& durable = *current.record;
    bool superseded = durable.owner != original.owner ||
        durable.generation.machineSessionId != original.generation.machineSessionId ||
        durable.generation.value < original.generation.value ||
        lastExplicitOwnerStopGeneration(durable) != lastExplicitOwnerStopGeneration(original) ||
        (durable.pendingTransition && durable.pendingTransition->command == ProtectionCommandKind::Release &&
            durable.pendingTransition->releaseReason == ProtectionReleaseReason::ExplicitOwnerRelease) ||
        (stop.tombstone && !windowsProtectionNormalTerminalRelease(stop.tombstone->releasedRecord) &&
            stop.tombstone->releasedRecord.owner == original.owner &&
            stop.tombstone->latestConnection.machineSessionId == original.generation.machineSessionId &&
            stop.tombstone->latestConnection.value >= original.generation.value);
    for (std::size_t i = 0U; i < durable.idempotencyReceiptCount; ++i) {
        const auto& receipt = durable.idempotencyReceipts[i];
        if (receipt.completed && receipt.command == ProtectionCommandKind::StartupObserved && receipt.deadlineElapsedMs == ReplacementSessionConsumedDeadline &&
            receipt.generation.value >= original.generation.value) superseded = true;
        const bool syntheticLedger = (receipt.deadlineElapsedMs == RetainedReconnectDeadline || receipt.deadlineElapsedMs == ReleasedReconnectDeadline) &&
            isZeroDigest(receipt.responseDigest);
        if (receipt.generation.value > original.generation.value &&
            (receipt.command == ProtectionCommandKind::Resume || receipt.command == ProtectionCommandKind::Acquire ||
                receipt.command == ProtectionCommandKind::ConnectIntent) && !syntheticLedger)
            superseded = true;
    }
    if (durable.generation.value > original.generation.value && durable.pendingTransition &&
        (durable.pendingTransition->command == ProtectionCommandKind::Resume || durable.pendingTransition->command == ProtectionCommandKind::Acquire ||
            durable.pendingTransition->command == ProtectionCommandKind::ConnectIntent)) superseded = true;
    if (!original.resumeSelection || isZeroDigest(original.owner.principalDigest) ||
        protectionHasOrderlyServiceStop(original) ||
        (original.phase != ProtectionPhase::OnlineProtected && original.phase != ProtectionPhase::ConnectingProtected &&
            original.phase != ProtectionPhase::RecoveryProtected &&
            !(retainsReconnectProtection(original) && (original.phase == ProtectionPhase::IdleOpen ||
                original.phase == ProtectionPhase::DisconnectedProtected || original.phase == ProtectionPhase::ResumePreparing)))) superseded = true;
    if (superseded) {
        const auto retired = saveReplacementSession(std::nullopt);
        return {.error = retired};
    }
    auto restored = durable;
    if (restored.generation.value == (std::numeric_limits<std::uint64_t>::max)())
        return {.error = WindowsProtectionStateStoreError::FloorOverflow};
    // A restored request is a new publication after the completed cleanup.
    // Otherwise NoBlocking recovery's IdleOpen projection has the same epoch
    // as that Cleanup receipt and bootstrap mistakes it for ended maintenance.
    restored.generationFloor = restored.generation.value;
    ++restored.generation.value;
    // Retain CURRENT revocations and consumed history. Only the positively
    // captured selection and request are imported, never its older receipt set.
    restored.resumeSelection = captured.replacementSelection
        ? std::optional{captured.replacementSelection->refreshedSelection} : original.resumeSelection;
    restored.clockAnchor = original.clockAnchor;
    restored.recoveryDeadlineElapsedMs = original.recoveryDeadlineElapsedMs;
    restored.legacyUnmanagedSession = original.legacyUnmanagedSession;
    // The existing startup reducer reserves ordinary Online/Connecting intent
    // and samples its first Normal recovery deadline. A captured already-unready
    // request keeps its original finite budget and current-generation ledger.
    restored.phase = original.phase;
    restored.pause.reset(); restored.pendingStage.reset(); restored.pendingTransition.reset();
    restored.crash = original.crash; restored.crash.markerOpen = false; restored.lastError = ProtectionError::None;
    for (std::size_t i = 0U; i < restored.idempotencyReceiptCount; ++i) {
        auto& receipt = restored.idempotencyReceipts[i];
        if (receipt.command == ProtectionCommandKind::StartupObserved &&
            (receipt.deadlineElapsedMs == AutomaticRestoreAttemptDeadline || receipt.deadlineElapsedMs == OrderlyServiceStopDeadline))
            receipt.deadlineElapsedMs = 0U;
    }
    const auto digest = digestJournalRecord(original);
    const IdempotencyReceipt consumed{.idempotency = {.keyDigest = digest,
            .requestDigest = captured.replacementSelection
                ? windowsProtectionReplacementProofBinding(captured.replacementSelection->refreshedSelection) : digest},
        .generation = original.generation, .command = ProtectionCommandKind::StartupObserved,
        .deadlineElapsedMs = ReplacementSessionConsumedDeadline,
        .responseDigest = captured.replacementSelection ? captured.replacementSelection->originalLocatorDigest : Digest32{},
        .completed = true};
    if (!retainProtectionReceipt(restored, consumed)) return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    if (original.phase == ProtectionPhase::RecoveryProtected || retainsReconnectProtection(original)) {
        auto requestDigest = digest; requestDigest[0] ^= 0x5dU;
        const IdempotencyReceipt requested{.idempotency = {.keyDigest = requestDigest, .requestDigest = digest},
            .generation = restored.generation, .command = ProtectionCommandKind::ConnectIntent,
            .deadlineElapsedMs = RetainedReconnectDeadline, .completed = true};
        if (!retainProtectionReceipt(restored, requested)) return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    }
    const auto saved = saveRecord(restored, current.stamp);
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 94U}, {diagnostics::Field::NativeSubstep, 5U},
        {diagnostics::Field::ProbeStage, captured.replacementSelection ? 2U : 1U},
        {diagnostics::Field::Count, original.generation.value},
        {diagnostics::Field::Epoch, restored.generation.value},
        {diagnostics::Field::Success, saved.saved()}});
    if (!saved.saved()) return saved;
    const auto retired = saveReplacementSession(std::nullopt);
    return {.stamp = saved.stamp, .error = retired};
}

WindowsProtectionStateStoreError WindowsProtectionStateStore::validateReplacementSessionBeforeCleanup(
    const protection::JournalRecord& current)
{
    using namespace protection;
    const auto captured = loadReplacementSession();
    if (captured.error == WindowsProtectionStateStoreError::NotFound) return WindowsProtectionStateStoreError::None;
    if (captured.error != WindowsProtectionStateStoreError::None || !captured.record) return WindowsProtectionStateStoreError::RecoveryRequired;
    const auto& original = *captured.record;
    bool changed = current.owner != original.owner || current.generation.machineSessionId != original.generation.machineSessionId ||
        current.generation.value < original.generation.value || lastExplicitOwnerStopGeneration(current) != lastExplicitOwnerStopGeneration(original) ||
        (current.resumeSelection && current.resumeSelection != original.resumeSelection);
    if (current.generation.value > original.generation.value && current.pendingTransition &&
        (current.pendingTransition->command == ProtectionCommandKind::ConnectIntent || current.pendingTransition->command == ProtectionCommandKind::Acquire ||
            current.pendingTransition->command == ProtectionCommandKind::Resume)) changed = true;
    for (std::size_t i = 0U; i < current.idempotencyReceiptCount; ++i) {
        const auto& receipt = current.idempotencyReceipts[i];
        const bool syntheticLedger = (receipt.deadlineElapsedMs == RetainedReconnectDeadline || receipt.deadlineElapsedMs == ReleasedReconnectDeadline) &&
            isZeroDigest(receipt.responseDigest);
        if (receipt.generation.value > original.generation.value && !syntheticLedger &&
            (receipt.command == ProtectionCommandKind::ConnectIntent || receipt.command == ProtectionCommandKind::Acquire ||
                receipt.command == ProtectionCommandKind::Resume)) changed = true;
    }
    return changed ? saveReplacementSession(std::nullopt) : WindowsProtectionStateStoreError::None;
}

WindowsProtectionStateLoadResult WindowsProtectionStateStore::load()
{
    const auto locked = io_.lock();
    if (locked != WindowsProtectionStateFileIoError::None) return {.error = mapIoError(locked), .issue = WindowsProtectionStateLoadIssue::Lock};
    rememberJournalLease();
    auto loaded = loadUnlocked(io_);
    rememberAuthenticatedFloor(loaded.stamp);
    return loaded;
}

WindowsProtectionStateLoadResult WindowsProtectionStateStore::loadReadOnly()
{
    const auto locked = io_.lock();
    if (locked != WindowsProtectionStateFileIoError::None) return {.error = mapIoError(locked), .issue = WindowsProtectionStateLoadIssue::Lock};
    rememberJournalLease();
    auto loaded = loadUnlocked(io_, false);
    rememberAuthenticatedFloor(loaded.stamp);
    return loaded;
}

WindowsProtectionStateSaveResult WindowsProtectionStateStore::saveRecord(
    const protection::JournalRecord& record,
    const std::optional<WindowsProtectionStateStamp>& expected)
{
    const bool positive = carriesConnectionRequest(record);
    const auto admissionEpoch = io_.publicationControl().unknownPublicationEpoch.load(std::memory_order_acquire);
    if (positive && hasUnknownPublicationDebt()) return {.error = WindowsProtectionStateStoreError::Unavailable};
    diagnostics::DiagnosticSpan lockSpan(diagnostics::SpanPhase::StateStoreLockWait);
    const auto locked = io_.lock();
    lockSpan.finish();
    if (locked != WindowsProtectionStateFileIoError::None) return {.error = mapIoError(locked), .authorityReadFailed = true};
    rememberJournalLease();
    auto saved = saveUnlocked(io_, record, expected, false);
    if (positive && (hasUnknownPublicationDebt() ||
        io_.publicationControl().unknownPublicationEpoch.load(std::memory_order_acquire) != admissionEpoch))
        return {.stamp = saved.stamp, .error = WindowsProtectionStateStoreError::Unavailable,
            .authorityReadFailed = saved.authorityReadFailed};
    if (saved.saved()) {
        rememberAuthenticatedFloor(saved.stamp);
        publishOfflineOwnerScope(record);
    }
    return saved;
}

WindowsProtectionStateSaveResult WindowsProtectionStateStore::commitRecovery(
    const protection::JournalRecord& recoveredRecord,
    const WindowsProtectionStateStamp& existingFloor)
{
    const bool positive = carriesConnectionRequest(recoveredRecord);
    const auto admissionEpoch = io_.publicationControl().unknownPublicationEpoch.load(std::memory_order_acquire);
    if (positive && hasUnknownPublicationDebt()) return {.error = WindowsProtectionStateStoreError::Unavailable};
    diagnostics::DiagnosticSpan lockSpan(diagnostics::SpanPhase::StateStoreLockWait);
    const auto locked = io_.lock();
    lockSpan.finish();
    if (locked != WindowsProtectionStateFileIoError::None) return {.error = mapIoError(locked), .authorityReadFailed = true};
    rememberJournalLease();
    auto saved = saveUnlocked(io_, recoveredRecord, std::optional<WindowsProtectionStateStamp>{existingFloor}, true);
    if (positive && (hasUnknownPublicationDebt() ||
        io_.publicationControl().unknownPublicationEpoch.load(std::memory_order_acquire) != admissionEpoch))
        return {.stamp = saved.stamp, .error = WindowsProtectionStateStoreError::Unavailable,
            .authorityReadFailed = saved.authorityReadFailed};
    if (saved.saved()) {
        rememberAuthenticatedFloor(saved.stamp);
        publishOfflineOwnerScope(recoveredRecord);
    }
    return saved;
}

} // namespace devour::agent


