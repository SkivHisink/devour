#include "agent/ProtectionJournalCodec.h"

#include <string>

#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <cstring>
#include <string_view>
#include <vector>

namespace devour::agent::protection {
namespace {

constexpr std::array<std::uint8_t, 8> Magic{'R','B','P','S','0','0','0','2'};

void appendU8(std::vector<std::uint8_t>& out, const std::uint8_t value) { out.push_back(value); }
void appendBool(std::vector<std::uint8_t>& out, const bool value) { appendU8(out, value ? 1U : 0U); }
void appendU32(std::vector<std::uint8_t>& out, const std::uint32_t value)
{
    for (std::size_t i = 0; i < 4U; ++i) out.push_back(static_cast<std::uint8_t>((value >> (i * 8U)) & 0xffU));
}
void appendU64(std::vector<std::uint8_t>& out, const std::uint64_t value)
{
    for (std::size_t i = 0; i < 8U; ++i) out.push_back(static_cast<std::uint8_t>((value >> (i * 8U)) & 0xffU));
}
template <std::size_t Size>
void appendArray(std::vector<std::uint8_t>& out, const std::array<std::uint8_t, Size>& value)
{ out.insert(out.end(), value.begin(), value.end()); }
void appendDigest(std::vector<std::uint8_t>& out, const Digest32& value) { appendArray(out, value); }
void appendSession(std::vector<std::uint8_t>& out, const SessionId& value) { appendArray(out, value); }

class Reader final {
public:
    explicit Reader(const std::span<const std::uint8_t> bytes) : bytes_(bytes) {}
    [[nodiscard]] std::optional<std::uint8_t> u8() noexcept
    { if (remaining() < 1U) return std::nullopt; return bytes_[offset_++]; }
    [[nodiscard]] std::optional<bool> boolean() noexcept
    { const auto value = u8(); if (!value || *value > 1U) return std::nullopt; return *value != 0U; }
    [[nodiscard]] std::optional<std::uint32_t> u32() noexcept
    {
        if (remaining() < 4U) return std::nullopt;
        std::uint32_t value = 0U;
        for (std::size_t i = 0; i < 4U; ++i) value |= static_cast<std::uint32_t>(bytes_[offset_ + i]) << (i * 8U);
        offset_ += 4U; return value;
    }
    [[nodiscard]] std::optional<std::uint64_t> u64() noexcept
    {
        if (remaining() < 8U) return std::nullopt;
        std::uint64_t value = 0U;
        for (std::size_t i = 0; i < 8U; ++i) value |= static_cast<std::uint64_t>(bytes_[offset_ + i]) << (i * 8U);
        offset_ += 8U; return value;
    }
    template <std::size_t Size>
    [[nodiscard]] std::optional<std::array<std::uint8_t, Size>> array() noexcept
    {
        if (remaining() < Size) return std::nullopt;
        std::array<std::uint8_t, Size> value{};
        std::copy_n(bytes_.begin() + static_cast<std::ptrdiff_t>(offset_), Size, value.begin());
        offset_ += Size; return value;
    }
    [[nodiscard]] bool finished() const noexcept { return offset_ == bytes_.size(); }
private:
    [[nodiscard]] std::size_t remaining() const noexcept { return bytes_.size() - offset_; }
    std::span<const std::uint8_t> bytes_;
    std::size_t offset_{0U};
};

void appendPrincipal(std::vector<std::uint8_t>& out, const PrincipalIdentity& value)
{ appendDigest(out, value.principalDigest); appendDigest(out, value.logonDigest); appendU64(out, value.authorizationEpoch); }
void appendGeneration(std::vector<std::uint8_t>& out, const Generation& value)
{ appendSession(out, value.machineSessionId); appendU64(out, value.value); }
void appendClock(std::vector<std::uint8_t>& out, const ClockSample& value)
{ appendDigest(out, value.bootIdDigest); appendU64(out, value.bootElapsedMs); appendU64(out, value.wallUnixSeconds); appendBool(out, value.trusted); }
void appendIdempotency(std::vector<std::uint8_t>& out, const IdempotencyKey& value)
{ appendDigest(out, value.keyDigest); appendDigest(out, value.requestDigest); }
void appendSelection(std::vector<std::uint8_t>& out, const SelectionReference& value)
{
    appendDigest(out, value.stagedSelectionDigest); appendDigest(out, value.profileValidityAnchorDigest); appendDigest(out, value.lanSelectionDigest);
    appendBool(out, value.stagedSelectionPresent); appendBool(out, value.profileValidityAnchorPresent);
    appendBool(out, value.lanSelectionPresent); appendBool(out, value.lanRequested); appendBool(out, value.originalValidityProofPreserved);
}
void appendReadiness(std::vector<std::uint8_t>& out, const ConnectionReadinessEvidence& value)
{
    appendBool(out, value.engineAccepted); appendBool(out, value.nativeHandshakeFresh);
    appendBool(out, value.peerRxObserved); appendBool(out, value.peerRxRequired);
}
void appendPause(std::vector<std::uint8_t>& out, const PauseLease& value)
{ appendU32(out, value.durationSeconds); appendClock(out, value.issued); appendU64(out, value.deadlineElapsedMs); appendSelection(out, value.resumeSelection); }
void appendCrash(std::vector<std::uint8_t>& out, const CrashWindow& value)
{ appendU64(out, value.windowStartElapsedMs); appendU8(out, value.incompleteRiskyStarts); appendBool(out, value.markerOpen); }
void appendCapabilities(std::vector<std::uint8_t>& out, const ProtectionCapabilities& value)
{
    appendBool(out, value.status); appendBool(out, value.mode); appendBool(out, value.normalPause); appendBool(out, value.strictPause);
    appendBool(out, value.ownerReattach); appendBool(out, value.guardedEngineAvailable);
    for (const auto duration : value.pauseSeconds) appendU32(out, duration);
}
void appendReceipt(std::vector<std::uint8_t>& out, const IdempotencyReceipt& value)
{
    appendIdempotency(out, value.idempotency); appendGeneration(out, value.generation);
    appendU8(out, static_cast<std::uint8_t>(value.command)); appendU8(out, static_cast<std::uint8_t>(value.result));
    appendU64(out, value.deadlineElapsedMs); appendDigest(out, value.responseDigest); appendBool(out, value.completed);
}
void appendStageReceipt(std::vector<std::uint8_t>& out, const StageReceipt& value)
{
    appendU8(out, static_cast<std::uint8_t>(value.stage)); appendGeneration(out, value.generation); appendDigest(out, value.stageDigest);
    appendU8(out, static_cast<std::uint8_t>(value.result)); appendBool(out, value.durableCommitted); appendBool(out, value.nativeApplied);
}
void appendTransition(std::vector<std::uint8_t>& out, const PendingTransition& value)
{
    appendU8(out, static_cast<std::uint8_t>(value.command)); appendU8(out, static_cast<std::uint8_t>(value.targetPhase));
    appendU8(out, static_cast<std::uint8_t>(value.waitingFor)); appendIdempotency(out, value.idempotency);
    appendU32(out, value.requestedPauseSeconds); appendU8(out, static_cast<std::uint8_t>(value.releaseReason));
}

std::optional<PrincipalIdentity> readPrincipal(Reader& in)
{
    auto principal = in.array<32>(); auto logon = in.array<32>(); auto epoch = in.u64();
    if (!principal || !logon || !epoch) return std::nullopt;
    return PrincipalIdentity{*principal, *logon, *epoch};
}
std::optional<Generation> readGeneration(Reader& in)
{
    auto session = in.array<16>(); auto value = in.u64(); if (!session || !value) return std::nullopt; return Generation{*session, *value};
}
std::optional<ClockSample> readClock(Reader& in)
{
    auto boot = in.array<32>(); auto elapsed = in.u64(); auto wall = in.u64(); auto trusted = in.boolean();
    if (!boot || !elapsed || !wall || !trusted) return std::nullopt; return ClockSample{*boot, *elapsed, *wall, *trusted};
}
std::optional<IdempotencyKey> readIdempotency(Reader& in)
{
    auto key = in.array<32>(); auto request = in.array<32>(); if (!key || !request) return std::nullopt; return IdempotencyKey{*key, *request};
}
std::optional<SelectionReference> readSelection(Reader& in)
{
    auto staged = in.array<32>(); auto profile = in.array<32>(); auto lan = in.array<32>();
    auto stagedPresent = in.boolean(); auto profilePresent = in.boolean(); auto lanPresent = in.boolean(); auto lanRequested = in.boolean(); auto original = in.boolean();
    if (!staged || !profile || !lan || !stagedPresent || !profilePresent || !lanPresent || !lanRequested || !original) return std::nullopt;
    return SelectionReference{*staged, *profile, *lan, *stagedPresent, *profilePresent, *lanPresent, *lanRequested, *original};
}
std::optional<PauseLease> readPause(Reader& in)
{
    auto duration = in.u32(); auto clock = readClock(in); auto deadline = in.u64(); auto selection = readSelection(in);
    if (!duration || !clock || !deadline || !selection) return std::nullopt; return PauseLease{*duration, *clock, *deadline, *selection};
}
std::optional<CrashWindow> readCrash(Reader& in)
{
    auto start = in.u64(); auto failures = in.u8(); auto open = in.boolean(); if (!start || !failures || !open) return std::nullopt; return CrashWindow{*start, *failures, *open};
}
std::optional<ProtectionCapabilities> readCapabilities(Reader& in)
{
    ProtectionCapabilities result;
    auto status = in.boolean(); auto mode = in.boolean(); auto normalPause = in.boolean(); auto strictPause = in.boolean();
    auto reattach = in.boolean(); auto guarded = in.boolean();
    if (!status || !mode || !normalPause || !strictPause || !reattach || !guarded) return std::nullopt;
    result.status = *status; result.mode = *mode; result.normalPause = *normalPause; result.strictPause = *strictPause;
    result.ownerReattach = *reattach; result.guardedEngineAvailable = *guarded;
    for (auto& duration : result.pauseSeconds) { auto value = in.u32(); if (!value) return std::nullopt; duration = *value; }
    return result;
}
std::optional<IdempotencyReceipt> readReceipt(Reader& in)
{
    auto id = readIdempotency(in); auto generation = readGeneration(in); auto command = in.u8(); auto result = in.u8(); auto deadline = in.u64(); auto digest = in.array<32>(); auto completed = in.boolean();
    if (!id || !generation || !command || !result || !deadline || !digest || !completed) return std::nullopt;
    return IdempotencyReceipt{*id, *generation, static_cast<ProtectionCommandKind>(*command), static_cast<ProtectionError>(*result), *deadline, *digest, *completed};
}
std::optional<StageReceipt> readStageReceipt(Reader& in)
{
    auto stage = in.u8(); auto generation = readGeneration(in); auto digest = in.array<32>(); auto result = in.u8(); auto durable = in.boolean(); auto native = in.boolean();
    if (!stage || !generation || !digest || !result || !durable || !native) return std::nullopt;
    return StageReceipt{static_cast<StageKind>(*stage), *generation, *digest, static_cast<ProtectionError>(*result), *durable, *native};
}
std::optional<PendingTransition> readTransition(Reader& in)
{
    auto command = in.u8(); auto target = in.u8(); auto waiting = in.u8(); auto id = readIdempotency(in); auto duration = in.u32(); auto reason = in.u8();
    if (!command || !target || !waiting || !id || !duration || !reason) return std::nullopt;
    return PendingTransition{static_cast<ProtectionCommandKind>(*command), static_cast<ProtectionPhase>(*target), static_cast<StageKind>(*waiting), *id, *duration, static_cast<ProtectionReleaseReason>(*reason)};
}

std::vector<std::uint8_t> serializeRecord(const JournalRecord& record)
{
    std::vector<std::uint8_t> out; out.reserve(1024U);
    out.insert(out.end(), Magic.begin(), Magic.end()); appendU32(out, record.schema);
    appendU8(out, static_cast<std::uint8_t>(record.mode)); appendU8(out, static_cast<std::uint8_t>(record.phase));
    appendPrincipal(out, record.owner); appendGeneration(out, record.generation); appendU64(out, record.generationFloor);
    appendCapabilities(out, record.capabilities); appendClock(out, record.clockAnchor);
    appendBool(out, record.recoveryDeadlineElapsedMs.has_value()); if (record.recoveryDeadlineElapsedMs) appendU64(out, *record.recoveryDeadlineElapsedMs);
    appendBool(out, record.pause.has_value()); if (record.pause) appendPause(out, *record.pause);
    appendBool(out, record.resumeSelection.has_value()); if (record.resumeSelection) appendSelection(out, *record.resumeSelection);
    appendCrash(out, record.crash); appendBool(out, record.legacyUnmanagedSession);
    appendU8(out, record.idempotencyReceiptCount); for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) appendReceipt(out, record.idempotencyReceipts[i]);
    appendU8(out, record.stageReceiptCount); for (std::size_t i = 0U; i < record.stageReceiptCount; ++i) appendStageReceipt(out, record.stageReceipts[i]);
    appendBool(out, record.pendingStage.has_value()); if (record.pendingStage) appendStageReceipt(out, *record.pendingStage);
    appendBool(out, record.pendingTransition.has_value()); if (record.pendingTransition) appendTransition(out, *record.pendingTransition);
    appendU8(out, static_cast<std::uint8_t>(record.lastError));
    // Preserve the exact legacy representation until the store has verified its
    // floor digest. Migration is a separate authenticated coordinator write.
    if (record.schema >= ProtectionJournalSchema) appendBool(out, record.modeExplicitlyChosen);
    return out;
}

std::optional<JournalRecord> parseRecord(const std::span<const std::uint8_t> bytes)
{
    if (bytes.size() > ProtectionJournalCodecCapacity || bytes.size() < Magic.size() + 4U || !std::equal(Magic.begin(), Magic.end(), bytes.begin())) return std::nullopt;
    Reader in(bytes.subspan(Magic.size())); JournalRecord record;
    auto schema = in.u32(); auto mode = in.u8(); auto phase = in.u8(); auto owner = readPrincipal(in); auto generation = readGeneration(in); auto floor = in.u64();
    auto capabilities = readCapabilities(in); auto clock = readClock(in); auto hasRecovery = in.boolean();
    if (!schema || !mode || !phase || !owner || !generation || !floor || !capabilities || !clock || !hasRecovery) return std::nullopt;
    record.schema = *schema; record.mode = static_cast<ProtectionMode>(*mode); record.phase = static_cast<ProtectionPhase>(*phase);
    record.owner = *owner; record.generation = *generation; record.generationFloor = *floor; record.capabilities = *capabilities; record.clockAnchor = *clock;
    if (*hasRecovery) { auto value = in.u64(); if (!value) return std::nullopt; record.recoveryDeadlineElapsedMs = *value; }
    auto hasPause = in.boolean(); if (!hasPause) return std::nullopt; if (*hasPause) { auto value = readPause(in); if (!value) return std::nullopt; record.pause = *value; }
    auto hasSelection = in.boolean(); if (!hasSelection) return std::nullopt; if (*hasSelection) { auto value = readSelection(in); if (!value) return std::nullopt; record.resumeSelection = *value; }
    auto crash = readCrash(in); auto unmanaged = in.boolean(); auto receiptCount = in.u8(); if (!crash || !unmanaged || !receiptCount || *receiptCount > MaxProtectionReceipts) return std::nullopt;
    record.legacyUnmanagedSession = *unmanaged;
    record.crash = *crash; record.idempotencyReceiptCount = *receiptCount;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) { auto value = readReceipt(in); if (!value) return std::nullopt; record.idempotencyReceipts[i] = *value; }
    auto stageCount = in.u8(); if (!stageCount || *stageCount > MaxProtectionReceipts) return std::nullopt; record.stageReceiptCount = *stageCount;
    for (std::size_t i = 0U; i < record.stageReceiptCount; ++i) { auto value = readStageReceipt(in); if (!value) return std::nullopt; record.stageReceipts[i] = *value; }
    auto hasPendingStage = in.boolean(); if (!hasPendingStage) return std::nullopt; if (*hasPendingStage) { auto value = readStageReceipt(in); if (!value) return std::nullopt; record.pendingStage = *value; }
    auto hasPendingTransition = in.boolean(); if (!hasPendingTransition) return std::nullopt; if (*hasPendingTransition) { auto value = readTransition(in); if (!value) return std::nullopt; record.pendingTransition = *value; }
    auto last = in.u8(); if (!last) return std::nullopt; record.lastError = static_cast<ProtectionError>(*last);
    if (record.schema >= ProtectionJournalSchema) {
        auto explicitChoice = in.boolean(); if (!explicitChoice) return std::nullopt;
        record.modeExplicitlyChosen = *explicitChoice;
    }
    if (!in.finished()) return std::nullopt;
    if (!validProtectionJournalRecord(record)) return std::nullopt;
    return record;
}

Digest32 shaBytes(const std::vector<std::uint8_t>& bytes, const std::string_view domain) noexcept
{
    std::string payload; payload.reserve(domain.size() + bytes.size());
    payload.append(domain); payload.append(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    const auto digest = profile::sha256(payload);
    return digest.value_or(Digest32{});
}

} // namespace

EncodeResult encodeProtectionJournal(const JournalRecord& record) noexcept
{
    if (!validProtectionJournalRecord(record)) return {.error = ProtectionError::CodecInvalid};
    const auto bytes = serializeRecord(record);
    if (bytes.size() > ProtectionJournalCodecCapacity) return {.error = ProtectionError::Overflow};
    EncodeResult result{.size = bytes.size(), .error = ProtectionError::None};
    std::copy(bytes.begin(), bytes.end(), result.bytes.begin());
    return result;
}

DecodeResult decodeProtectionJournal(const std::span<const std::uint8_t> bytes) noexcept
{
    const auto parsed = parseRecord(bytes);
    if (!parsed) return {.error = ProtectionError::CodecInvalid};
    return {.record = *parsed, .error = ProtectionError::None, .recoveredLegacyProtected = parsed->mode == ProtectionMode::LegacyProtected};
}

Digest32 digestJournalRecord(const JournalRecord& record) noexcept
{ return validProtectionJournalRecord(record) ? shaBytes(serializeRecord(record), "Devour.ProtectionJournal.v2") : Digest32{}; }

Digest32 digestEffect(const Effect& effect) noexcept
{
    std::vector<std::uint8_t> bytes; bytes.reserve(128U);
    appendU8(bytes, effect.order); appendU8(bytes, static_cast<std::uint8_t>(effect.kind)); appendU8(bytes, static_cast<std::uint8_t>(effect.stage));
    appendGeneration(bytes, effect.expected); appendDigest(bytes, Digest32{}); appendU8(bytes, static_cast<std::uint8_t>(effect.reason));
    return shaBytes(bytes, "Devour.ProtectionEffect.v2");
}

Digest32 digestProtectionCommand(const ProtectionCommand& command) noexcept
{
    std::vector<std::uint8_t> bytes; bytes.reserve(256U);
    appendU8(bytes, static_cast<std::uint8_t>(command.kind)); appendPrincipal(bytes, command.actor.identity); appendDigest(bytes, command.actor.processOwnerKey);
    appendBool(bytes, command.actor.authenticated); appendGeneration(bytes, command.expected); appendIdempotency(bytes, command.idempotency);
    appendU8(bytes, static_cast<std::uint8_t>(command.requestedMode)); appendU32(bytes, command.pauseSeconds); appendU8(bytes, static_cast<std::uint8_t>(command.releaseReason)); appendSelection(bytes, command.selection);
    appendReadiness(bytes, command.readiness);
    return shaBytes(bytes, "Devour.ProtectionCommand.v2");
}

} // namespace devour::agent::protection

