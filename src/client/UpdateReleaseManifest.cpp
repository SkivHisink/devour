#include "client/UpdateReleaseManifest.h"

#include "profile/Encoding.h"
#include "profile/OpenSslCrypto.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <ranges>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace devour::client {
namespace {
using Json = nlohmann::json;
struct DuplicateKey final {};
struct ExcessiveDepth final {};

[[nodiscard]] bool hasExactKeys(const Json& value, const std::initializer_list<std::string_view> keys)
{ return value.is_object() && value.size() == keys.size() && std::ranges::all_of(keys, [&value](const auto key) { return value.contains(std::string(key)); }); }
[[nodiscard]] bool allAsciiString(const std::string& value) noexcept
{ return std::ranges::all_of(value, [](const unsigned char ch) { return ch >= 0x20U && ch <= 0x7eU; }); }
[[nodiscard]] bool allAsciiJson(const Json& value) noexcept
{
    if (value.is_string()) return allAsciiString(value.get<std::string>());
    if (value.is_array()) return std::ranges::all_of(value, allAsciiJson);
    if (value.is_object()) return std::ranges::all_of(value.items(), [](const auto& item) { return allAsciiString(item.key()) && allAsciiJson(item.value()); });
    return true;
}
[[nodiscard]] bool readString(const Json& object, const std::string_view key, std::string& out)
{ const auto it = object.find(std::string(key)); if (it == object.end() || !it->is_string()) return false; out = it->get<std::string>(); return allAsciiString(out); }
[[nodiscard]] bool readBool(const Json& object, const std::string_view key, bool& out)
{ const auto it = object.find(std::string(key)); if (it == object.end() || !it->is_boolean()) return false; out = it->get<bool>(); return true; }
[[nodiscard]] bool readUnsigned(const Json& object, const std::string_view key, const std::uint64_t minimum, const std::uint64_t maximum, std::uint64_t& out)
{ const auto it = object.find(std::string(key)); if (it == object.end() || !it->is_number_unsigned()) return false; const auto value = it->get<std::uint64_t>(); if (value < minimum || value > maximum) return false; out = value; return true; }

[[nodiscard]] bool decimalVersion(const std::string_view value) noexcept
{
    if (value.size() < 5U || value.size() > 32U) return false;
    unsigned dots = 0U; bool previousDot = true;
    const bool ok = std::ranges::all_of(value, [&dots, &previousDot](const char ch) {
        if (ch == '.') { if (previousDot) return false; previousDot = true; ++dots; return dots <= 3U; }
        previousDot = false; return ch >= '0' && ch <= '9';
    });
    return ok && !previousDot && dots >= 2U;
}

[[nodiscard]] std::optional<std::chrono::system_clock::time_point> parseTimestamp(const std::string_view value)
{
    if (value.size() != 20U || value[4] != '-' || value[7] != '-' || value[10] != 'T' || value[13] != ':' || value[16] != ':' || value[19] != 'Z') return std::nullopt;
    const auto part = [&value](const std::size_t offset, const std::size_t size) -> std::optional<unsigned> {
        unsigned result = 0U; const auto parsed = std::from_chars(value.data() + offset, value.data() + offset + size, result);
        if (parsed.ec != std::errc{} || parsed.ptr != value.data() + offset + size) return std::nullopt; return result;
    };
    const auto y = part(0, 4), mo = part(5, 2), d = part(8, 2), h = part(11, 2), mi = part(14, 2), se = part(17, 2);
    if (!y || !mo || !d || !h || !mi || !se || *y == 0U || *h > 23U || *mi > 59U || *se > 59U) return std::nullopt;
    const std::chrono::year_month_day ymd{std::chrono::year(static_cast<int>(*y)), std::chrono::month(*mo), std::chrono::day(*d)};
    if (!ymd.ok()) return std::nullopt;
    return std::chrono::sys_days(ymd) + std::chrono::hours(*h) + std::chrono::minutes(*mi) + std::chrono::seconds(*se);
}

[[nodiscard]] bool token(const std::string_view value, const std::size_t min, const std::size_t max) noexcept
{ return value.size() >= min && value.size() <= max && std::ranges::all_of(value, [](const char ch) { return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_' || ch == '.'; }); }
[[nodiscard]] bool safeFilename(const std::string_view value) noexcept
{ return value.size() >= 5U && value.size() <= 96U && value.ends_with(".msi") && value.find('/') == std::string_view::npos && value.find('\\') == std::string_view::npos && value.find(':') == std::string_view::npos; }
[[nodiscard]] bool httpsUrl(const std::string_view value) noexcept
{
    if (value.size() < 12U || value.size() > 2048U || !value.starts_with("https://") || value.find('#') != std::string_view::npos || value.find('@') != std::string_view::npos || value.find("..") != std::string_view::npos) return false;
    const auto hostStart = std::string_view("https://").size(); const auto slash = value.find('/', hostStart);
    if (slash == std::string_view::npos || slash == hostStart) return false;
    const auto host = value.substr(hostStart, slash - hostStart);
    return host != "localhost" && host.find(':') == std::string_view::npos && host.find('.') != std::string_view::npos && value.substr(slash).find("//") == std::string_view::npos;
}
[[nodiscard]] bool parseSignature(const Json& value, UpdateReleaseManifest& out, UpdateReleaseError& error)
{
    if (!hasExactKeys(value, {"alg", "canonicalization", "key_id", "value"})) { error = UpdateReleaseError::InvalidShape; return false; }
    std::string alg, canonicalization, encoded;
    if (!readString(value, "alg", alg) || !readString(value, "canonicalization", canonicalization) || !readString(value, "key_id", out.signature.keyId) || !readString(value, "value", encoded)) { error = UpdateReleaseError::InvalidShape; return false; }
    if (alg != "ed25519" || canonicalization != "devour-json-v1") { error = UpdateReleaseError::UnsupportedSignature; return false; }
    if (!token(out.signature.keyId, 1U, 64U)) { error = UpdateReleaseError::InvalidShape; return false; }
    const auto decoded = profile::decodeBase64Strict(encoded);
    if (!decoded || decoded->size() != out.signature.signature.size()) { error = UpdateReleaseError::InvalidEncoding; return false; }
    std::ranges::copy(*decoded, out.signature.signature.begin()); return true;
}
} // namespace

bool isCanonicalUpdateUuid(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-') return false;
    for (std::size_t i = 0; i < value.size(); ++i) { if (i == 8U || i == 13U || i == 18U || i == 23U) continue; const char ch = value[i]; if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) return false; }
    return true;
}
bool isCanonicalUpdateSha256(const std::string_view value) noexcept
{ return value.size() == 64U && std::ranges::all_of(value, [](const char ch) { return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'); }); }
bool isSupportedUpdateChannel(const std::string_view value) noexcept
{ return value == UpdateReleaseStableChannel || value == UpdateReleaseCanaryChannel; }

UpdateReleaseParseResult parseUpdateReleaseManifest(const std::string_view document, const std::size_t maxDocumentBytes, const int maxJsonDepth) noexcept
{
    if (document.size() > maxDocumentBytes) return {.error = UpdateReleaseError::DocumentTooLarge};
    if (maxJsonDepth < 0) return {.error = UpdateReleaseError::NestingTooDeep};
    std::unordered_map<int, std::unordered_set<std::string>> keys;
    const auto callback = [&keys, maxJsonDepth](const int depth, const Json::parse_event_t event, Json& parsed) { if (depth > maxJsonDepth) throw ExcessiveDepth{}; if (event == Json::parse_event_t::object_start) keys[depth + 1].clear(); else if (event == Json::parse_event_t::key && !keys[depth].insert(parsed.get<std::string>()).second) throw DuplicateKey{}; else if (event == Json::parse_event_t::object_end) keys.erase(depth + 1); return true; };
    Json value;
    try { value = Json::parse(document.begin(), document.end(), callback, true, false); } catch (const DuplicateKey&) { return {.error = UpdateReleaseError::DuplicateKey}; } catch (const ExcessiveDepth&) { return {.error = UpdateReleaseError::NestingTooDeep}; } catch (...) { return {.error = UpdateReleaseError::InvalidJson}; }
    if (!hasExactKeys(value, {"kind", "schema", "audience", "release_seq", "version", "channel", "platform", "arch", "issued_at", "expires_at", "artifact", "urls", "rollout", "compatibility", "notes", "rollback", "signature"}) || !allAsciiJson(value)) return {.error = UpdateReleaseError::InvalidShape};
    if (value["kind"] != std::string(UpdateReleaseKind)) return {.error = UpdateReleaseError::WrongKind};
    std::uint64_t schema = 0U; if (!readUnsigned(value, "schema", UpdateReleaseSchema, UpdateReleaseSchema, schema)) return {.error = UpdateReleaseError::UnsupportedSchema};
    if (value["audience"] != std::string(UpdateReleaseAudience)) return {.error = UpdateReleaseError::WrongAudience};
    UpdateReleaseManifest out;
    if (!readUnsigned(value, "release_seq", BaselineUpdateReleaseSeq, MaxUpdateReleaseSeq, out.releaseSeq) || !readString(value, "version", out.version) || !decimalVersion(out.version) || !readString(value, "channel", out.channel) || !isSupportedUpdateChannel(out.channel) || !readString(value, "platform", out.platform) || out.platform != UpdateReleasePlatform || !readString(value, "arch", out.arch) || out.arch != UpdateReleaseArch) return {.error = UpdateReleaseError::InvalidShape};
    std::string issued, expires; if (!readString(value, "issued_at", issued) || !readString(value, "expires_at", expires)) return {.error = UpdateReleaseError::InvalidTimestamp};
    const auto issuedAt = parseTimestamp(issued), expiresAt = parseTimestamp(expires); if (!issuedAt || !expiresAt) return {.error = UpdateReleaseError::InvalidTimestamp}; out.issuedAt = *issuedAt; out.expiresAt = *expiresAt;
    const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(out.expiresAt - out.issuedAt); if (seconds <= std::chrono::seconds::zero() || seconds > MaxUpdateReleaseValidity) return {.error = UpdateReleaseError::InvalidValidityWindow};
    const auto& artifact = value["artifact"];
    if (!hasExactKeys(artifact, {"type", "filename", "size", "sha256", "product_code", "upgrade_code", "product_version"}) || !readString(artifact, "type", out.artifact.type) || out.artifact.type != "msi" || !readString(artifact, "filename", out.artifact.filename) || !safeFilename(out.artifact.filename) || !readUnsigned(artifact, "size", 1U, MaxUpdateArtifactBytes, out.artifact.size) || !readString(artifact, "sha256", out.artifact.sha256) || !isCanonicalUpdateSha256(out.artifact.sha256) || !readString(artifact, "product_code", out.artifact.productCode) || !isCanonicalUpdateUuid(out.artifact.productCode) || !readString(artifact, "upgrade_code", out.artifact.upgradeCode) || out.artifact.upgradeCode != DevourWindowsUpgradeCode || !readString(artifact, "product_version", out.artifact.productVersion) || !decimalVersion(out.artifact.productVersion)) return {.error = UpdateReleaseError::InvalidArtifact};
    if (out.version != out.artifact.productVersion) return {.error = UpdateReleaseError::InvalidArtifact};
    const auto& urls = value["urls"]; if (!urls.is_array() || urls.empty() || urls.size() > 8U) return {.error = UpdateReleaseError::UnsafeUrl};
    for (const auto& url : urls) { if (!url.is_string()) return {.error = UpdateReleaseError::UnsafeUrl}; std::string text = url.get<std::string>(); if (!allAsciiString(text) || !httpsUrl(text) || std::ranges::find(out.urls, text) != out.urls.end()) return {.error = UpdateReleaseError::UnsafeUrl}; out.urls.push_back(std::move(text)); }
    const auto& rollout = value["rollout"]; std::uint64_t pct = 0U; if (!hasExactKeys(rollout, {"namespace", "pct"}) || !readString(rollout, "namespace", out.rollout.nameSpace) || !token(out.rollout.nameSpace, 1U, 48U) || !readUnsigned(rollout, "pct", 0U, 100U, pct)) return {.error = UpdateReleaseError::InvalidShape}; out.rollout.pct = static_cast<std::uint32_t>(pct);
    const auto& compat = value["compatibility"]; std::uint64_t ipc = 0, protection = 0, session = 0, awg = 0, sid = 0;
    if (!hasExactKeys(compat, {"min_installed_version", "ipc", "protection_store", "session_journal", "awg_engine", "allowed_sids_store", "strict_pause_required", "strict_protection_release_required", "unsafe_cleanup_required"}) || !readString(compat, "min_installed_version", out.minInstalledVersion) || !decimalVersion(out.minInstalledVersion) || !readUnsigned(compat, "ipc", 6U, 6U, ipc) || !readUnsigned(compat, "protection_store", 2U, 2U, protection) || !readUnsigned(compat, "session_journal", 1U, 1U, session) || !readUnsigned(compat, "awg_engine", 4U, 5U, awg) || !readUnsigned(compat, "allowed_sids_store", 1U, 1U, sid) || !readBool(compat, "strict_pause_required", out.compatibility.strictPauseRequired) || !readBool(compat, "strict_protection_release_required", out.compatibility.strictProtectionReleaseRequired) || !readBool(compat, "unsafe_cleanup_required", out.compatibility.unsafeCleanupRequired) || out.compatibility.strictPauseRequired || out.compatibility.strictProtectionReleaseRequired || out.compatibility.unsafeCleanupRequired) return {.error = UpdateReleaseError::InvalidShape};
    out.compatibility.ipc = static_cast<std::uint32_t>(ipc); out.compatibility.protectionStore = static_cast<std::uint32_t>(protection); out.compatibility.sessionJournal = static_cast<std::uint32_t>(session); out.compatibility.awgEngine = static_cast<std::uint32_t>(awg); out.compatibility.allowedSidsStore = static_cast<std::uint32_t>(sid);
    const auto& notes = value["notes"]; if (!hasExactKeys(notes, {"ru", "en"}) || !readString(notes, "ru", out.notes.ru) || !readString(notes, "en", out.notes.en) || out.notes.ru.size() > 2048U || out.notes.en.size() > 2048U || out.notes.ru.find('<') != std::string::npos || out.notes.en.find('<') != std::string::npos) return {.error = UpdateReleaseError::InvalidShape};
    const auto& rollback = value["rollback"]; if (!hasExactKeys(rollback, {"allowed", "target_version", "reason"}) || !readBool(rollback, "allowed", out.rollback.allowed)) return {.error = UpdateReleaseError::InvalidShape};
    if (!rollback["target_version"].is_null()) { std::string target; if (!readString(rollback, "target_version", target) || !decimalVersion(target)) return {.error = UpdateReleaseError::InvalidShape}; out.rollback.targetVersion = target; }
    if (!rollback["reason"].is_null()) { std::string reason; if (!readString(rollback, "reason", reason) || reason.empty() || reason.size() > 256U) return {.error = UpdateReleaseError::InvalidShape}; out.rollback.reason = reason; }
    if (out.rollback.allowed != (out.rollback.targetVersion.has_value() && out.rollback.reason.has_value())) return {.error = UpdateReleaseError::InvalidShape};
    UpdateReleaseError sigError = UpdateReleaseError::None; if (!parseSignature(value["signature"], out, sigError)) return {.error = sigError};
    value.erase("signature"); try { out.canonicalUnsignedPayload = value.dump(-1, ' ', false, Json::error_handler_t::strict); } catch (...) { return {.error = UpdateReleaseError::InvalidJson}; }
    const auto digest = profile::sha256(out.canonicalUnsignedPayload); if (!digest) return {.error = UpdateReleaseError::CryptoFailure}; out.canonicalUnsignedSha256 = *digest;
    return {.manifest = std::move(out), .error = UpdateReleaseError::None};
}

std::string_view updateReleaseErrorCode(const UpdateReleaseError error) noexcept
{
    switch (error) {
    case UpdateReleaseError::None: return "none"; case UpdateReleaseError::DocumentTooLarge: return "document_too_large"; case UpdateReleaseError::InvalidJson: return "invalid_json"; case UpdateReleaseError::DuplicateKey: return "duplicate_key"; case UpdateReleaseError::NestingTooDeep: return "nesting_too_deep"; case UpdateReleaseError::InvalidShape: return "invalid_shape"; case UpdateReleaseError::UnsupportedSchema: return "unsupported_schema"; case UpdateReleaseError::WrongKind: return "wrong_kind"; case UpdateReleaseError::WrongAudience: return "wrong_audience"; case UpdateReleaseError::WrongChannel: return "wrong_channel"; case UpdateReleaseError::WrongPlatform: return "wrong_platform"; case UpdateReleaseError::WrongArch: return "wrong_arch"; case UpdateReleaseError::InvalidTimestamp: return "invalid_timestamp"; case UpdateReleaseError::InvalidValidityWindow: return "invalid_validity_window"; case UpdateReleaseError::InvalidEncoding: return "invalid_encoding"; case UpdateReleaseError::InvalidArtifact: return "invalid_artifact"; case UpdateReleaseError::UnsafeUrl: return "unsafe_url"; case UpdateReleaseError::UnsupportedSignature: return "unsupported_signature"; case UpdateReleaseError::UnknownSigningKey: return "unknown_signing_key"; case UpdateReleaseError::BadSignature: return "bad_signature"; case UpdateReleaseError::CryptoFailure: return "crypto_failure"; case UpdateReleaseError::IssuedInFuture: return "issued_in_future"; case UpdateReleaseError::Expired: return "expired"; case UpdateReleaseError::RollbackNotNewer: return "rollback_not_newer"; case UpdateReleaseError::RolloutBlocked: return "rollout_blocked"; case UpdateReleaseError::VersionStoreFailure: return "version_store_failure"; case UpdateReleaseError::ReservedConflict: return "reserved_conflict"; case UpdateReleaseError::OperationRejected: return "operation_rejected";
    }
    return "unknown";
}

} // namespace devour::client
