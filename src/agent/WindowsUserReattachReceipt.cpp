#include "agent/WindowsUserReattachReceipt.h"

#include "agent/WindowsClientUserContract.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <nlohmann/json.hpp>
#include <set>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {
using Json = nlohmann::json;
using Digest32 = protection::Digest32;
using Generation = protection::Generation;
using Principal = protection::PrincipalIdentity;

struct FloorRecord {
    std::string receiptDigest;
    protection::SessionId session{};
    std::uint64_t completedGeneration{0U};
    std::uint64_t revision{0U};
};

constexpr std::size_t MaxFloorBytes = 1024U;

std::string hex(const Digest32& digest)
{
    constexpr char chars[] = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (const auto byte : digest) {
        out.push_back(chars[(byte >> 4U) & 0xfU]);
        out.push_back(chars[byte & 0xfU]);
    }
    return out;
}

std::optional<Digest32> unhexDigest(const std::string& text)
{
    if (text.size() != 64U) return std::nullopt;
    Digest32 out{};
    for (std::size_t i = 0U; i < out.size(); ++i) {
        const auto decode = [](const char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        };
        const int hi = decode(text[i * 2U]);
        const int lo = decode(text[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return std::nullopt;
        out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return out;
}

std::optional<Json> parseJsonNoDuplicateKeys(const std::string& text)
{
    bool duplicate = false;
    std::vector<std::set<std::string>> objectKeys;
    auto callback = [&duplicate, &objectKeys](int, Json::parse_event_t event, Json& parsed) {
        if (event == Json::parse_event_t::object_start) {
            objectKeys.emplace_back();
        } else if (event == Json::parse_event_t::object_end) {
            if (objectKeys.empty()) {
                duplicate = true;
                return false;
            }
            objectKeys.pop_back();
        } else if (event == Json::parse_event_t::key) {
            if (objectKeys.empty() || !parsed.is_string()) {
                duplicate = true;
                return false;
            }
            auto [_, inserted] = objectKeys.back().insert(parsed.get<std::string>());
            if (!inserted) {
                duplicate = true;
                return false;
            }
        }
        return true;
    };
    auto value = Json::parse(text, callback, true, false);
    if (duplicate || value.is_discarded() || !objectKeys.empty()) return std::nullopt;
    return value;
}

std::string sessionHex(const protection::SessionId& session)
{
    constexpr char chars[] = "0123456789abcdef";
    std::string out;
    out.reserve(32U);
    for (const auto byte : session) {
        out.push_back(chars[(byte >> 4U) & 0xfU]);
        out.push_back(chars[byte & 0xfU]);
    }
    return out;
}

int hexNibble(const char c) noexcept
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

std::optional<protection::SessionId> parseSession(const std::string& text)
{
    if (text.size() != 32U) return std::nullopt;
    protection::SessionId session{};
    for (std::size_t i = 0U; i < session.size(); ++i) {
        const int hi = hexNibble(text[i * 2U]);
        const int lo = hexNibble(text[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return std::nullopt;
        session[i] = static_cast<std::uint8_t>((hi << 4) | lo);
    }
    return session;
}

std::string shaText(const std::string_view text)
{
    const auto digest = profile::sha256(text);
    return digest ? hex(*digest) : std::string{};
}

std::string phaseText(const WindowsUserReattachPhase phase)
{
    switch (phase) {
    case WindowsUserReattachPhase::Intent: return "intent";
    case WindowsUserReattachPhase::Completed: return "completed";
    }
    return {};
}

std::optional<WindowsUserReattachPhase> phaseFromText(const std::string& text)
{
    if (text == "intent") return WindowsUserReattachPhase::Intent;
    if (text == "completed") return WindowsUserReattachPhase::Completed;
    return std::nullopt;
}

Json identityJson(const Principal& value)
{
    return Json{{"epoch", value.authorizationEpoch}, {"logon", hex(value.logonDigest)}, {"principal", hex(value.principalDigest)}};
}

std::optional<Principal> identityFromJson(const Json& value)
{
    if (!value.is_object() || value.size() != 3U || !value.contains("principal") || !value.contains("logon") ||
        !value.contains("epoch") || !value.at("principal").is_string() || !value.at("logon").is_string() ||
        !value.at("epoch").is_number_unsigned()) return std::nullopt;
    auto principal = unhexDigest(value.at("principal").get<std::string>());
    auto logon = unhexDigest(value.at("logon").get<std::string>());
    if (!principal || !logon) return std::nullopt;
    return Principal{.principalDigest = *principal, .logonDigest = *logon,
        .authorizationEpoch = value.at("epoch").get<std::uint64_t>()};
}

Json generationJson(const Generation& value)
{ return Json{{"session", sessionHex(value.machineSessionId)}, {"value", value.value}}; }

std::optional<Generation> generationFromJson(const Json& value)
{
    if (!value.is_object() || value.size() != 2U || !value.contains("session") || !value.contains("value") ||
        !value.at("session").is_string() || !value.at("value").is_number_unsigned()) return std::nullopt;
    auto session = parseSession(value.at("session").get<std::string>());
    if (!session) return std::nullopt;
    return Generation{.machineSessionId = *session, .value = value.at("value").get<std::uint64_t>()};
}

Json clockJson(const WindowsUserReattachClock& value)
{
    return Json{{"boot_elapsed_ms", value.bootElapsedMs}, {"boot_id", hex(value.bootIdDigest)},
        {"trusted", value.trusted}, {"wall_unix_seconds", value.wallUnixSeconds}};
}

std::optional<WindowsUserReattachClock> clockFromJson(const Json& value)
{
    if (!value.is_object() || value.size() != 4U || !value.contains("boot_id") || !value.contains("boot_elapsed_ms") ||
        !value.contains("wall_unix_seconds") || !value.contains("trusted") || !value.at("boot_id").is_string() ||
        !value.at("boot_elapsed_ms").is_number_unsigned() || !value.at("wall_unix_seconds").is_number_unsigned() ||
        !value.at("trusted").is_boolean()) return std::nullopt;
    auto boot = unhexDigest(value.at("boot_id").get<std::string>());
    if (!boot) return std::nullopt;
    return WindowsUserReattachClock{.bootIdDigest = *boot,
        .bootElapsedMs = value.at("boot_elapsed_ms").get<std::uint64_t>(),
        .wallUnixSeconds = value.at("wall_unix_seconds").get<std::uint64_t>(),
        .trusted = value.at("trusted").get<bool>()};
}

Json receiptJson(const WindowsUserReattachReceipt& receipt, const bool includeDigest)
{
    Json value{{"canonical_sid", receipt.canonicalSid}, {"issued_clock", clockJson(receipt.issuedClock)},
        {"magic", std::string(WindowsUserReattachReceiptMagic)}, {"new_generation", generationJson(receipt.newGeneration)},
        {"new_owner", identityJson(receipt.newOwner)}, {"old_generation", generationJson(receipt.oldGeneration)},
        {"old_owner", identityJson(receipt.oldOwner)}, {"phase", phaseText(receipt.phase)},
        {"process_owner_key", hex(receipt.processOwnerKey)}, {"scope_digest", receipt.scopeDigest}};
    if (includeDigest) value["receipt_digest"] = receipt.receiptDigest;
    return value;
}

std::optional<WindowsUserReattachReceipt> receiptFromJson(const Json& value)
{
    if (!value.is_object() || value.size() != 11U) return std::nullopt;
    for (const auto* key : {"canonical_sid", "issued_clock", "magic", "new_generation", "new_owner", "old_generation",
             "old_owner", "phase", "process_owner_key", "scope_digest", "receipt_digest"}) {
        if (!value.contains(key)) return std::nullopt;
    }
    if (!value.at("canonical_sid").is_string() || !value.at("magic").is_string() ||
        !value.at("phase").is_string() || !value.at("process_owner_key").is_string() ||
        !value.at("scope_digest").is_string() || !value.at("receipt_digest").is_string() ||
        value.at("magic").get<std::string>() != std::string(WindowsUserReattachReceiptMagic)) return std::nullopt;
    auto phase = phaseFromText(value.at("phase").get<std::string>());
    auto oldOwner = identityFromJson(value.at("old_owner"));
    auto newOwner = identityFromJson(value.at("new_owner"));
    auto oldGeneration = generationFromJson(value.at("old_generation"));
    auto newGeneration = generationFromJson(value.at("new_generation"));
    auto clock = clockFromJson(value.at("issued_clock"));
    auto process = unhexDigest(value.at("process_owner_key").get<std::string>());
    if (!phase || !oldOwner || !newOwner || !oldGeneration || !newGeneration || !clock || !process) return std::nullopt;
    return WindowsUserReattachReceipt{.phase = *phase,
        .canonicalSid = value.at("canonical_sid").get<std::string>(),
        .scopeDigest = value.at("scope_digest").get<std::string>(),
        .oldOwner = *oldOwner,
        .newOwner = *newOwner,
        .processOwnerKey = *process,
        .oldGeneration = *oldGeneration,
        .newGeneration = *newGeneration,
        .issuedClock = *clock,
        .receiptDigest = value.at("receipt_digest").get<std::string>()};
}

bool sameReceiptExceptPhase(WindowsUserReattachReceipt a, WindowsUserReattachReceipt b)
{
    a.phase = WindowsUserReattachPhase::Intent;
    b.phase = WindowsUserReattachPhase::Intent;
    a.receiptDigest = digestWindowsUserReattachReceipt(a);
    b.receiptDigest = digestWindowsUserReattachReceipt(b);
    return a == b;
}

bool mainMatchesOld(const protection::JournalRecord& main, const WindowsUserReattachReceipt& receipt)
{
    return protection::validProtectionJournalRecord(main) && main.owner == receipt.oldOwner && main.generation == receipt.oldGeneration;
}

bool mainMatchesOldComplete(const protection::JournalRecord& main, const WindowsUserReattachReceipt& receipt)
{
    return mainMatchesOld(main, receipt) && !main.pendingStage && !main.pendingTransition;
}

bool mainMatchesNewComplete(const protection::JournalRecord& main, const WindowsUserReattachReceipt& receipt)
{
    return protection::validProtectionJournalRecord(main) && main.owner == receipt.newOwner && main.generation == receipt.newGeneration &&
        !main.pendingStage && !main.pendingTransition;
}

bool unappliedIntentSupersededByMain(const protection::JournalRecord& main, const WindowsUserReattachReceipt& receipt)
{
    // A newer authenticated complete main record owns its own authority; it
    // never inherits the owner or request of an older unapplied metadata intent.
    // Exact new-owner publication still has to finish its external receipt.
    return receipt.phase == WindowsUserReattachPhase::Intent && protection::validProtectionJournalRecord(main) &&
        !main.pendingStage && !main.pendingTransition &&
        main.generation.machineSessionId == receipt.newGeneration.machineSessionId &&
        main.generation.value >= receipt.newGeneration.value && !mainMatchesNewComplete(main, receipt);
}

bool historyAllows(const protection::JournalRecord& main, const WindowsUserReattachReceipt& receipt)
{
    return protection::validProtectionJournalRecord(main) && main.generation.machineSessionId == receipt.newGeneration.machineSessionId &&
        main.generation.value >= receipt.newGeneration.value;
}

WindowsUserReattachError mapIo(const WindowsUpdateAuthorizationFileIoError error)
{
    return error == WindowsUpdateAuthorizationFileIoError::NotFound ? WindowsUserReattachError::NotFound : WindowsUserReattachError::ProtectedIo;
}

Json floorJson(const FloorRecord& floor)
{
    return Json{{"completed_generation", floor.completedGeneration}, {"magic", "RBUATTACH1F"},
        {"receipt_digest", floor.receiptDigest}, {"revision", floor.revision}, {"session", sessionHex(floor.session)}};
}

std::vector<std::uint8_t> encodeFloor(const FloorRecord& floor)
{
    const auto payload = floorJson(floor).dump(-1, ' ', true);
    return {payload.begin(), payload.end()};
}

std::optional<FloorRecord> decodeFloor(std::span<const std::uint8_t> bytes)
{
    try {
        if (bytes.empty() || bytes.size() > MaxFloorBytes) return std::nullopt;
        const std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const auto value = parseJsonNoDuplicateKeys(text);
        if (!value || !value->is_object() || value->size() != 5U || !value->contains("magic") ||
            !value->contains("session") || !value->contains("completed_generation") || !value->contains("revision") ||
            !value->contains("receipt_digest") || !value->at("magic").is_string() || !value->at("session").is_string() ||
            !value->at("completed_generation").is_number_unsigned() || !value->at("revision").is_number_unsigned() ||
            !value->at("receipt_digest").is_string() || value->at("magic").get<std::string>() != "RBUATTACH1F")
            return std::nullopt;
        auto session = parseSession(value->at("session").get<std::string>());
        if (!session) return std::nullopt;
        FloorRecord floor{.receiptDigest = value->at("receipt_digest").get<std::string>(), .session = *session,
            .completedGeneration = value->at("completed_generation").get<std::uint64_t>(),
            .revision = value->at("revision").get<std::uint64_t>()};
        if (floor.receiptDigest.size() != 64U || floor.completedGeneration == 0U || floor.revision == 0U ||
            protection::isZeroSessionId(floor.session) || encodeFloor(floor) != std::vector<std::uint8_t>(bytes.begin(), bytes.end())) return std::nullopt;
        return floor;
    } catch (...) { return std::nullopt; }
}

struct LoadedPair {
    std::optional<WindowsUserReattachReceipt> receipt;
    std::optional<FloorRecord> floor;
    WindowsUserReattachError error{WindowsUserReattachError::None};
};

LoadedPair loadPair(IWindowsUpdateAuthorizationFileIo& io)
{
    const auto recordBytes = io.readProtected(WindowsUpdateAuthorizationFile::Record, MaximumWindowsUserReattachReceiptBytes);
    const auto floorBytes = io.readProtected(WindowsUpdateAuthorizationFile::Floor, MaxFloorBytes);
    // Absence of one leaf cannot authenticate absence of the pair while the
    // other leaf is unreadable. Preserve every physical read failure before
    // interpreting NotFound or attempting to decode either payload.
    const auto failedRead = [](const WindowsUpdateAuthorizationFileIoError error) {
        return error != WindowsUpdateAuthorizationFileIoError::None &&
            error != WindowsUpdateAuthorizationFileIoError::NotFound;
    };
    if (failedRead(recordBytes.error)) return {.error = mapIo(recordBytes.error)};
    if (failedRead(floorBytes.error)) return {.error = mapIo(floorBytes.error)};
    if (recordBytes.error == WindowsUpdateAuthorizationFileIoError::NotFound && floorBytes.error == WindowsUpdateAuthorizationFileIoError::NotFound)
        return {.error = WindowsUserReattachError::NotFound};
    if (recordBytes.error == WindowsUpdateAuthorizationFileIoError::NotFound || floorBytes.error == WindowsUpdateAuthorizationFileIoError::NotFound) {
        if (recordBytes.error == WindowsUpdateAuthorizationFileIoError::NotFound && floorBytes.error == WindowsUpdateAuthorizationFileIoError::None)
            return {.error = WindowsUserReattachError::Conflict};
    }
    if (recordBytes.error != WindowsUpdateAuthorizationFileIoError::None) return {.error = mapIo(recordBytes.error)};
    const auto decoded = decodeWindowsUserReattachReceipt(recordBytes.bytes);
    if (!decoded.decoded()) return {.error = decoded.error};
    LoadedPair loaded{.receipt = decoded.receipt, .error = WindowsUserReattachError::None};
    if (floorBytes.error == WindowsUpdateAuthorizationFileIoError::None) {
        loaded.floor = decodeFloor(floorBytes.bytes);
        if (!loaded.floor) return {.error = WindowsUserReattachError::InvalidReceipt};
    } else if (floorBytes.error != WindowsUpdateAuthorizationFileIoError::NotFound) {
        return {.error = mapIo(floorBytes.error)};
    }
    if (loaded.receipt->phase == WindowsUserReattachPhase::Completed) {
        if (!loaded.floor || loaded.floor->receiptDigest != loaded.receipt->receiptDigest ||
            loaded.floor->completedGeneration != loaded.receipt->newGeneration.value ||
            loaded.floor->session != loaded.receipt->newGeneration.machineSessionId) return {.error = WindowsUserReattachError::Conflict};
    }
    return loaded;
}

bool monotonicAgainstFloor(const std::optional<FloorRecord>& floor, const WindowsUserReattachReceipt& receipt)
{
    if (!floor) return true;
    if (floor->session != receipt.oldGeneration.machineSessionId) return true;
    return receipt.oldGeneration.value >= floor->completedGeneration;
}

bool trustedReplacementClock(const WindowsUserReattachClock& previous, const WindowsUserReattachClock& replacement)
{
    if (!previous.trusted || !replacement.trusted || protection::isZeroDigest(previous.bootIdDigest) ||
        protection::isZeroDigest(replacement.bootIdDigest) || previous.wallUnixSeconds == 0U || replacement.wallUnixSeconds == 0U)
        return false;
    if (previous.bootIdDigest == replacement.bootIdDigest)
        return replacement.bootElapsedMs >= previous.bootElapsedMs && replacement.wallUnixSeconds >= previous.wallUnixSeconds;
    return replacement.wallUnixSeconds >= previous.wallUnixSeconds;
}

bool replacementIntentMatchesStored(const WindowsUserReattachReceipt& stored, const WindowsUserReattachReceipt& replacement)
{
    return stored.phase == WindowsUserReattachPhase::Intent && replacement.phase == WindowsUserReattachPhase::Intent &&
        stored.canonicalSid == replacement.canonicalSid && stored.scopeDigest == replacement.scopeDigest &&
        stored.oldOwner == replacement.oldOwner && stored.oldGeneration == replacement.oldGeneration &&
        stored.newGeneration == replacement.newGeneration &&
        stored.newOwner.principalDigest == replacement.newOwner.principalDigest &&
        stored.newOwner.authorizationEpoch <= replacement.newOwner.authorizationEpoch &&
        trustedReplacementClock(stored.issuedClock, replacement.issuedClock);
}

WindowsUserReattachStoreResult writeRecord(IWindowsUpdateAuthorizationFileIo& io, const WindowsUserReattachReceipt& receipt,
    const std::optional<FloorRecord>& floor)
{
    const auto bytes = encodeWindowsUserReattachReceipt(receipt);
    if (bytes.empty()) return {.error = WindowsUserReattachError::InvalidReceipt};
    const auto written = io.writeAtomicProtected(WindowsUpdateAuthorizationFile::Record, std::span<const std::uint8_t>(bytes.data(), bytes.size()));
    if (written != WindowsUpdateAuthorizationFileIoError::None) return {.error = mapIo(written)};
    if (floor) {
        const auto floorBytes = encodeFloor(*floor);
        const auto floorWrite = io.writeAtomicProtected(WindowsUpdateAuthorizationFile::Floor, std::span<const std::uint8_t>(floorBytes.data(), floorBytes.size()));
        if (floorWrite != WindowsUpdateAuthorizationFileIoError::None) return {.error = mapIo(floorWrite)};
    }
    const auto readback = loadPair(io);
    if (readback.error != WindowsUserReattachError::None || !readback.receipt || readback.receipt->receiptDigest != receipt.receiptDigest ||
        floor.has_value() != readback.floor.has_value() || (floor && readback.floor->receiptDigest != floor->receiptDigest)) {
        return {.error = WindowsUserReattachError::ReadbackMismatch};
    }
    return {.receipt = receipt, .error = WindowsUserReattachError::None};
}

} // namespace

std::string digestWindowsUserReattachReceipt(const WindowsUserReattachReceipt& receipt)
{ return shaText(receiptJson(receipt, false).dump(-1, ' ', true)); }

WindowsUserReattachError validateWindowsUserReattachReceipt(const WindowsUserReattachReceipt& receipt) noexcept
{
    try {
        if (receipt.phase != WindowsUserReattachPhase::Intent && receipt.phase != WindowsUserReattachPhase::Completed)
            return WindowsUserReattachError::InvalidReceipt;
        if (!isCanonicalWindowsUserSid(receipt.canonicalSid) || receipt.scopeDigest != windowsUserScopeDigest(receipt.canonicalSid))
            return WindowsUserReattachError::InvalidReceipt;
        const auto sidPrincipal = windowsUserPrincipalDigest(receipt.canonicalSid);
        if (receipt.oldOwner.principalDigest != sidPrincipal || receipt.newOwner.principalDigest != sidPrincipal ||
            receipt.oldOwner.principalDigest != receipt.newOwner.principalDigest || protection::isZeroDigest(receipt.oldOwner.logonDigest) ||
            protection::isZeroDigest(receipt.newOwner.logonDigest) || receipt.oldOwner.authorizationEpoch == 0U ||
            receipt.newOwner.authorizationEpoch == 0U || receipt.newOwner.authorizationEpoch < receipt.oldOwner.authorizationEpoch)
            return WindowsUserReattachError::InvalidReceipt;
        if (protection::isZeroDigest(receipt.processOwnerKey) || !receipt.issuedClock.trusted ||
            protection::isZeroDigest(receipt.issuedClock.bootIdDigest) || receipt.issuedClock.wallUnixSeconds == 0U)
            return WindowsUserReattachError::InvalidReceipt;
        if (protection::isZeroSessionId(receipt.oldGeneration.machineSessionId) || receipt.oldGeneration.machineSessionId != receipt.newGeneration.machineSessionId ||
            receipt.oldGeneration.value == 0U || receipt.newGeneration.value != receipt.oldGeneration.value + 1U)
            return WindowsUserReattachError::InvalidReceipt;
        if (receipt.receiptDigest.empty() || receipt.receiptDigest != digestWindowsUserReattachReceipt(receipt))
            return WindowsUserReattachError::InvalidReceipt;
        return WindowsUserReattachError::None;
    } catch (...) { return WindowsUserReattachError::InvalidReceipt; }
}

std::vector<std::uint8_t> encodeWindowsUserReattachReceipt(const WindowsUserReattachReceipt& receipt)
{
    if (validateWindowsUserReattachReceipt(receipt) != WindowsUserReattachError::None) return {};
    const auto payload = receiptJson(receipt, true).dump(-1, ' ', true);
    if (payload.size() > MaximumWindowsUserReattachReceiptBytes) return {};
    return {payload.begin(), payload.end()};
}

WindowsUserReattachDecodeResult decodeWindowsUserReattachReceipt(std::span<const std::uint8_t> bytes) noexcept
{
    try {
        if (bytes.empty() || bytes.size() > MaximumWindowsUserReattachReceiptBytes) return {.error = WindowsUserReattachError::InvalidReceipt};
        const std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const auto value = parseJsonNoDuplicateKeys(text);
        if (!value) return {.error = WindowsUserReattachError::InvalidReceipt};
        auto receipt = receiptFromJson(*value);
        if (!receipt || validateWindowsUserReattachReceipt(*receipt) != WindowsUserReattachError::None) return {.error = WindowsUserReattachError::InvalidReceipt};
        const auto canonical = encodeWindowsUserReattachReceipt(*receipt);
        if (canonical != std::vector<std::uint8_t>(bytes.begin(), bytes.end())) return {.error = WindowsUserReattachError::InvalidReceipt};
        return {.receipt = std::move(receipt), .error = WindowsUserReattachError::None};
    } catch (...) { return {.error = WindowsUserReattachError::InvalidReceipt}; }
}

WindowsUserReattachReceiptStore::WindowsUserReattachReceiptStore(IWindowsUpdateAuthorizationFileIo& io) noexcept
    : io_(io)
{
}

WindowsUserReattachStoreResult WindowsUserReattachReceiptStore::load()
{
    if (io_.lock() != WindowsUpdateAuthorizationFileIoError::None) return {.error = WindowsUserReattachError::ProtectedIo};
    const auto loaded = loadPair(io_);
    if (loaded.error == WindowsUserReattachError::NotFound) return {.error = WindowsUserReattachError::NotFound};
    if (loaded.error != WindowsUserReattachError::None) return {.error = loaded.error};
    return {.receipt = loaded.receipt, .error = WindowsUserReattachError::None};
}

WindowsUserReattachStoreResult WindowsUserReattachReceiptStore::beginIntent(const WindowsUserReattachReceipt& intent)
{
    if (intent.phase != WindowsUserReattachPhase::Intent || validateWindowsUserReattachReceipt(intent) != WindowsUserReattachError::None)
        return {.error = WindowsUserReattachError::InvalidReceipt};
    if (io_.lock() != WindowsUpdateAuthorizationFileIoError::None) return {.error = WindowsUserReattachError::ProtectedIo};
    const auto loaded = loadPair(io_);
    if (loaded.error != WindowsUserReattachError::None && loaded.error != WindowsUserReattachError::NotFound) return {.error = loaded.error};
    if (!monotonicAgainstFloor(loaded.floor, intent)) return {.error = WindowsUserReattachError::StaleGeneration};
    if (loaded.receipt && loaded.receipt->phase == WindowsUserReattachPhase::Intent) {
        if (loaded.receipt->receiptDigest == intent.receiptDigest) return {.receipt = *loaded.receipt, .error = WindowsUserReattachError::None};
        return {.error = WindowsUserReattachError::Conflict};
    }
    return writeRecord(io_, intent, loaded.floor);
}

WindowsUserReattachStoreResult WindowsUserReattachReceiptStore::replaceUnappliedIntent(
    const WindowsUserReattachReceipt& intent,
    const protection::JournalRecord& mainRecord)
{
    if (intent.phase != WindowsUserReattachPhase::Intent || validateWindowsUserReattachReceipt(intent) != WindowsUserReattachError::None)
        return {.error = WindowsUserReattachError::InvalidReceipt};
    if (!mainMatchesOldComplete(mainRecord, intent)) return {.error = WindowsUserReattachError::InvalidMainRecord};
    if (io_.lock() != WindowsUpdateAuthorizationFileIoError::None) return {.error = WindowsUserReattachError::ProtectedIo};
    const auto loaded = loadPair(io_);
    if (loaded.error != WindowsUserReattachError::None) return {.error = loaded.error};
    if (!loaded.receipt || loaded.receipt->phase != WindowsUserReattachPhase::Intent) return {.error = WindowsUserReattachError::Conflict};
    const bool retryOld = mainMatchesOldComplete(mainRecord, *loaded.receipt);
    const bool superseded = unappliedIntentSupersededByMain(mainRecord, *loaded.receipt);
    if (!retryOld && !superseded) return {.error = WindowsUserReattachError::InvalidMainRecord};
    if (loaded.receipt->receiptDigest == intent.receiptDigest) return {.receipt = *loaded.receipt, .error = WindowsUserReattachError::None};
    if (!monotonicAgainstFloor(loaded.floor, intent)) return {.error = WindowsUserReattachError::StaleGeneration};
    if (retryOld ? !replacementIntentMatchesStored(*loaded.receipt, intent)
                 : !trustedReplacementClock(loaded.receipt->issuedClock, intent.issuedClock))
        return {.error = WindowsUserReattachError::Conflict};
    return writeRecord(io_, intent, loaded.floor);
}

WindowsUserReattachStoreResult WindowsUserReattachReceiptStore::commitCompleted(
    const WindowsUserReattachReceipt& completed,
    const protection::JournalRecord& mainRecord)
{
    if (completed.phase != WindowsUserReattachPhase::Completed || validateWindowsUserReattachReceipt(completed) != WindowsUserReattachError::None)
        return {.error = WindowsUserReattachError::InvalidReceipt};
    if (!mainMatchesNewComplete(mainRecord, completed)) return {.error = WindowsUserReattachError::InvalidMainRecord};
    if (io_.lock() != WindowsUpdateAuthorizationFileIoError::None) return {.error = WindowsUserReattachError::ProtectedIo};
    const auto loaded = loadPair(io_);
    if (loaded.error != WindowsUserReattachError::None && loaded.error != WindowsUserReattachError::NotFound) return {.error = loaded.error};
    if (loaded.receipt) {
        if (loaded.receipt->phase == WindowsUserReattachPhase::Completed && loaded.receipt->receiptDigest == completed.receiptDigest)
            return {.receipt = *loaded.receipt, .error = WindowsUserReattachError::None};
        if (loaded.receipt->phase != WindowsUserReattachPhase::Intent || !sameReceiptExceptPhase(*loaded.receipt, completed))
            return {.error = WindowsUserReattachError::Conflict};
    } else {
        return {.error = WindowsUserReattachError::Conflict};
    }
    const FloorRecord floor{.receiptDigest = completed.receiptDigest, .session = completed.newGeneration.machineSessionId,
        .completedGeneration = completed.newGeneration.value,
        .revision = loaded.floor ? loaded.floor->revision + 1U : 1U};
    if (!monotonicAgainstFloor(loaded.floor, completed)) return {.error = WindowsUserReattachError::StaleGeneration};
    return writeRecord(io_, completed, floor);
}

WindowsUserReattachStoreResult WindowsUserReattachReceiptStore::recover(const protection::JournalRecord& mainRecord)
{
    if (io_.lock() != WindowsUpdateAuthorizationFileIoError::None) return {.error = WindowsUserReattachError::ProtectedIo};
    const auto loaded = loadPair(io_);
    if (loaded.error == WindowsUserReattachError::NotFound) return {.action = WindowsUserReattachRecoveryAction::None, .error = WindowsUserReattachError::None};
    if (loaded.error != WindowsUserReattachError::None) return {.error = loaded.error};
    const auto& receipt = *loaded.receipt;
    if (loaded.floor && loaded.floor->session == mainRecord.generation.machineSessionId &&
        mainRecord.generation.value < loaded.floor->completedGeneration)
        return {.receipt = receipt, .error = WindowsUserReattachError::StaleGeneration};
    if (receipt.phase == WindowsUserReattachPhase::Intent) {
        if (mainMatchesOldComplete(mainRecord, receipt)) return {.receipt = receipt, .action = WindowsUserReattachRecoveryAction::RetryIntent, .error = WindowsUserReattachError::None};
        if (mainMatchesNewComplete(mainRecord, receipt)) return {.receipt = receipt, .action = WindowsUserReattachRecoveryAction::CommitCompleted, .error = WindowsUserReattachError::None};
        if (unappliedIntentSupersededByMain(mainRecord, receipt))
            return {.receipt = receipt, .action = WindowsUserReattachRecoveryAction::CompletedHistory, .error = WindowsUserReattachError::None};
        return {.receipt = receipt, .error = WindowsUserReattachError::Conflict};
    }
    if (historyAllows(mainRecord, receipt)) return {.receipt = receipt, .action = WindowsUserReattachRecoveryAction::CompletedHistory, .error = WindowsUserReattachError::None};
    return {.receipt = receipt, .error = WindowsUserReattachError::Conflict};
}

} // namespace devour::agent


