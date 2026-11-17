#include "client/DiagnosticsContract.h"

#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <ranges>
#include <ratio>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace devour::client {
namespace {
using Json = nlohmann::json;
using PackageError = DiagnosticsPackageError;
constexpr std::size_t MaximumBytes = 32768U;
constexpr std::uint64_t MaximumCounter = 9007199254740991ULL;
struct ParseFailure { PackageError error; };
bool letter(const char c) noexcept { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool digit(const char c) noexcept { return c >= '0' && c <= '9'; }
bool canonicalDevice(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[14] < '1' || value[14] > '8' ||
        (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b')) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) { if (value[i] != '-') return false; }
        else if (!digit(value[i]) && !(value[i] >= 'a' && value[i] <= 'f')) return false;
    }
    return true;
}
bool exact(const Json& value, const std::initializer_list<std::string_view> fields)
{
    return value.is_object() && value.size() == fields.size() &&
        std::ranges::all_of(fields, [&value](const auto field) { return value.contains(std::string(field)); });
}
bool bounded(const Json& value, const std::uint64_t maximum, std::uint64_t& out)
{
    if (!value.is_number_unsigned()) return false;
    out = value.get<std::uint64_t>();
    return out <= maximum;
}
template<class Enum, std::size_t Size>
std::optional<Enum> parseEnum(const Json& value, const std::array<std::pair<std::string_view, Enum>, Size>& choices)
{
    if (!value.is_string()) return std::nullopt;
    const auto& text = value.get_ref<const std::string&>();
    for (const auto& [name, code] : choices) if (text == name) return code;
    return std::nullopt;
}
constexpr std::array<std::pair<std::string_view, DiagnosticPlatform>, 6> Platforms{{
    {"windows", DiagnosticPlatform::Windows}, {"android", DiagnosticPlatform::Android},
    {"ios", DiagnosticPlatform::Ios}, {"macos", DiagnosticPlatform::Macos},
    {"linux", DiagnosticPlatform::Linux}, {"unknown", DiagnosticPlatform::Unknown}}};
// Explicit string_view pairs avoid mixed array CTAD and enum conversions.
constexpr std::array<std::pair<std::string_view, DiagnosticUploadProtocol>, 3> Protocols{{
    {"wireguard", DiagnosticUploadProtocol::WireGuard}, {"amneziawg", DiagnosticUploadProtocol::AmneziaWg}, {"none", DiagnosticUploadProtocol::None}}};
constexpr std::array<std::pair<std::string_view, DiagnosticStage>, 5> Stages{{
    {"dns", DiagnosticStage::Dns}, {"entry", DiagnosticStage::Entry}, {"exit", DiagnosticStage::Exit},
    {"connectivity", DiagnosticStage::Connectivity}, {"api", DiagnosticStage::Api}}};
constexpr std::array<std::pair<std::string_view, DiagnosticResult>, 4> Results{{
    {"ok", DiagnosticResult::Ok}, {"failed", DiagnosticResult::Failed}, {"timeout", DiagnosticResult::Timeout}, {"skipped", DiagnosticResult::Skipped}}};
constexpr std::array<std::pair<std::string_view, DiagnosticError>, 7> Errors{{
    {"none", DiagnosticError::None}, {"dns_failed", DiagnosticError::DnsFailed}, {"entry_unreachable", DiagnosticError::EntryUnreachable},
    {"exit_unreachable", DiagnosticError::ExitUnreachable}, {"timeout", DiagnosticError::Timeout},
    {"api_unavailable", DiagnosticError::ApiUnavailable}, {"protocol_error", DiagnosticError::ProtocolError}}};
template<class Enum, class Table>
std::string_view codeOf(const Enum code, const Table& choices) noexcept
{
    for (const auto& [name, value] : choices) if (value == code) return name;
    return {};
}
std::optional<Json> packageJson(const DiagnosticsPackage& package, PackageError& error)
{
    if (diagnosticPlatformCode(package.platform).empty() || diagnosticUploadProtocolCode(package.protocol).empty()) {
        error = PackageError::InvalidEnum; return std::nullopt;
    }
    const auto version = package.appVersion;
    if (version.major > 999999U || version.minor > 999999U || version.patch > 999999U) {
        error = PackageError::InvalidVersion; return std::nullopt;
    }
    if (package.checks.size() > 12U) { error = PackageError::InvalidShape; return std::nullopt; }
    Json checks = Json::array();
    for (const auto& check : package.checks) {
        if (diagnosticStageCode(check.stage).empty() || diagnosticResultCode(check.result).empty() || diagnosticErrorCode(check.error).empty()) {
            error = PackageError::InvalidEnum; return std::nullopt;
        }
        if (check.durationMs > 300000U) { error = PackageError::InvalidDuration; return std::nullopt; }
        if (!diagnosticCheckConsistent(check)) { error = PackageError::InvalidCheckSemantics; return std::nullopt; }
        checks.push_back({{"stage", diagnosticStageCode(check.stage)}, {"result", diagnosticResultCode(check.result)},
            {"error", diagnosticErrorCode(check.error)}, {"duration_ms", check.durationMs}});
    }
    Json value{{"schema", 1U}, {"consent", true}, {"platform", diagnosticPlatformCode(package.platform)},
        {"app_version", std::to_string(version.major) + "." + std::to_string(version.minor) + "." + std::to_string(version.patch)},
        {"protocol", diagnosticUploadProtocolCode(package.protocol)}, {"checks", std::move(checks)}};
    if (package.counters) {
        const auto& counters = *package.counters;
        if ((counters.txBytes && *counters.txBytes > MaximumCounter) || (counters.rxBytes && *counters.rxBytes > MaximumCounter) ||
            (counters.switches && *counters.switches > 1000000U)) { error = PackageError::InvalidCounter; return std::nullopt; }
        Json object = Json::object();
        if (counters.txBytes) object["tx_bytes"] = *counters.txBytes;
        if (counters.rxBytes) object["rx_bytes"] = *counters.rxBytes;
        if (counters.switches) object["switches"] = *counters.switches;
        value["counters"] = std::move(object);
    }
    error = PackageError::None;
    return value;
}
std::optional<std::chrono::system_clock::time_point> timestamp(const Json& value)
{
    if (!value.is_string()) return std::nullopt;
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() != 20U || text[4] != '-' || text[7] != '-' || text[10] != 'T' || text[13] != ':' || text[16] != ':' || text[19] != 'Z') return std::nullopt;
    const auto part = [&text](const std::size_t offset, const std::size_t length) -> std::optional<unsigned> {
        const auto chars = std::string_view(text).substr(offset, length);
        if (!std::ranges::all_of(chars, digit)) return std::nullopt;
        unsigned out = 0;
        const auto parsed = std::from_chars(chars.data(), chars.data() + chars.size(), out);
        return parsed.ec == std::errc{} && parsed.ptr == chars.data() + chars.size() ? std::optional(out) : std::nullopt;
    };
    const auto year = part(0, 4), month = part(5, 2), day = part(8, 2), hour = part(11, 2), minute = part(14, 2), second = part(17, 2);
    if (!year || !month || !day || !hour || !minute || !second || *year == 0U || *hour > 23U || *minute > 59U || *second > 59U) return std::nullopt;
    const std::chrono::year_month_day date{std::chrono::year(static_cast<int>(*year)), std::chrono::month(*month), std::chrono::day(*day)};
    if (!date.ok()) return std::nullopt;
    const auto parsed = std::chrono::sys_seconds(std::chrono::sys_days(date)) + std::chrono::hours(*hour) + std::chrono::minutes(*minute) + std::chrono::seconds(*second);
    using Native = std::chrono::system_clock::duration;
    static_assert(std::ratio_less_equal_v<Native::period, std::chrono::seconds::period>);
    const auto minimum = std::chrono::ceil<std::chrono::seconds>(Native::min()), maximum = std::chrono::floor<std::chrono::seconds>(Native::max());
    if (parsed.time_since_epoch() < minimum || parsed.time_since_epoch() > maximum) return std::nullopt;
    return std::chrono::system_clock::time_point(std::chrono::duration_cast<Native>(parsed.time_since_epoch()));
}
std::optional<DiagnosticsRequestDigest> parseDigest(const Json& value)
{
    if (!value.is_string()) return std::nullopt;
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() != 64U) return std::nullopt;
    DiagnosticsRequestDigest result{};
    const auto nibble = [](const char c) -> int { return digit(c) ? c - '0' : (c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1); };
    for (std::size_t i = 0; i < result.size(); ++i) {
        const auto a = nibble(text[i * 2U]), b = nibble(text[i * 2U + 1U]);
        if (a < 0 || b < 0) return std::nullopt;
        result[i] = static_cast<std::uint8_t>(a * 16 + b);
    }
    return result;
}
bool ticketCode(const std::string_view value) noexcept
{
    return value.size() >= 15U && value.size() <= 35U && value.starts_with("RB-") &&
        std::ranges::all_of(value.substr(3U), [](const char c) { return (c >= 'A' && c <= 'Z') || digit(c); });
}
} // namespace

bool DiagnosticsPackageParse::accepted() const noexcept { return package && error == PackageError::None; }
bool DiagnosticsPackageSerialization::accepted() const noexcept { return canonicalBody && error == PackageError::None; }
bool DiagnosticsRequestPreparation::accepted() const noexcept { return request && error == PackageError::None; }
DiagnosticsIdempotencyKey::DiagnosticsIdempotencyKey(std::string value) : value_(std::move(value)) {}
std::optional<DiagnosticsIdempotencyKey> DiagnosticsIdempotencyKey::parse(const std::string_view value)
{
    if (value.size() < 16U || value.size() > 128U || !std::ranges::all_of(value,
        [](const char c) { return letter(c) || digit(c) || c == '.' || c == '_' || c == ':' || c == '-'; })) return std::nullopt;
    return DiagnosticsIdempotencyKey(std::string(value));
}
std::string_view DiagnosticsIdempotencyKey::value() const noexcept { return value_; }
PreparedDiagnosticsRequest::PreparedDiagnosticsRequest(DiagnosticsPackage package, std::string body,
    DiagnosticsIdempotencyKey key, DiagnosticsRequestDigest digest)
    : package_(std::move(package)), canonicalBody_(std::move(body)), key_(std::move(key)), digest_(digest) {}
const DiagnosticsPackage& PreparedDiagnosticsRequest::package() const noexcept { return package_; }
std::string_view PreparedDiagnosticsRequest::canonicalBody() const noexcept { return canonicalBody_; }
const DiagnosticsIdempotencyKey& PreparedDiagnosticsRequest::idempotencyKey() const noexcept { return key_; }
const DiagnosticsRequestDigest& PreparedDiagnosticsRequest::requestDigest() const noexcept { return digest_; }
std::string PreparedDiagnosticsRequest::requestDigestHex() const
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(64U);
    for (const auto byte : digest_) { result += digits[byte >> 4U]; result += digits[byte & 15U]; }
    return result;
}
DiagnosticsPackageSerialization serializeDiagnosticsPackage(const DiagnosticsPackage& package)
{
    PackageError error = PackageError::None;
    const auto value = packageJson(package, error);
    if (!value) return {.error = error};
    const auto body = value->dump();
    if (body.size() > MaximumBytes) return {.error = PackageError::TooLarge};
    return {.canonicalBody = body};
}
DiagnosticsRequestPreparation prepareDiagnosticsRequest(const DiagnosticsPackage& package, const DiagnosticsIdempotencyKey& key)
{
    if (!DiagnosticsIdempotencyKey::parse(key.value())) return {.error = PackageError::InvalidIdempotencyKey};
    PackageError error = PackageError::None;
    const auto value = packageJson(package, error);
    if (!value) return {.error = error};
    auto body = value->dump();
    if (body.size() > MaximumBytes) return {.error = PackageError::TooLarge};
    const Json binding{{"kind", "devour-diagnostics-request"}, {"version", 1U}, {"package", *value}, {"idempotency_key", key.value()}};
    const auto digest = profile::sha256(binding.dump());
    if (!digest) return {.error = PackageError::CryptoFailure};
    return {.request = PreparedDiagnosticsRequest(package, std::move(body), key, *digest)};
}
DiagnosticsPackageParse parseDiagnosticsPackage(const std::string_view document)
{
    if (document.size() > MaximumBytes) return {.error = PackageError::TooLarge};
    std::unordered_map<int, std::set<std::string>> objectKeys;
    std::size_t nodes = 0;
    const auto callback = [&](const int depth, const Json::parse_event_t event, Json& value) {
        if (depth > 4) throw ParseFailure{PackageError::TooDeep};
        if (event == Json::parse_event_t::object_start || event == Json::parse_event_t::array_start || event == Json::parse_event_t::value)
            if (++nodes > 256U) throw ParseFailure{PackageError::TooManyNodes};
        if (event == Json::parse_event_t::object_start) objectKeys[depth + 1].clear();
        else if (event == Json::parse_event_t::key) {
            const auto key = value.get<std::string>();
            if (key.size() > 64U || objectKeys[depth].size() >= 16U) throw ParseFailure{PackageError::InvalidShape};
            if (!objectKeys[depth].insert(key).second) throw ParseFailure{PackageError::DuplicateKey};
        } else if (event == Json::parse_event_t::object_end) objectKeys.erase(depth + 1);
        if (event == Json::parse_event_t::value && (value.is_number_float() || (value.is_string() && value.get_ref<const std::string&>().size() > 256U)))
            throw ParseFailure{PackageError::InvalidShape};
        return true;
    };
    Json value;
    try { value = Json::parse(document.begin(), document.end(), callback, true, false); }
    catch (const ParseFailure& failure) { return {.error = failure.error}; }
    catch (...) { return {.error = PackageError::InvalidJson}; }
    const bool withCounters = value.is_object() && value.contains("counters");
    if (!(withCounters ? exact(value, {"schema", "consent", "platform", "app_version", "protocol", "checks", "counters"}) :
        exact(value, {"schema", "consent", "platform", "app_version", "protocol", "checks"}))) return {.error = PackageError::InvalidShape};
    std::uint64_t number = 0;
    if (!bounded(value["schema"], 1U, number) || number != 1U) return {.error = PackageError::InvalidShape};
    if (!value["consent"].is_boolean() || !value["consent"].get<bool>()) return {.error = PackageError::MissingConsent};
    // Platforms uses an explicit conversion table here to keep the public enum
    // closed; no arbitrary platform string survives this parser.
    std::optional<DiagnosticPlatform> platform;
    if (value["platform"].is_string()) for (const auto& [name, code] : Platforms)
        if (value["platform"].get_ref<const std::string&>() == name) platform = code;
    const auto protocol = parseEnum(value["protocol"], Protocols);
    if (!platform || !protocol) return {.error = PackageError::InvalidEnum};
    if (!value["app_version"].is_string()) return {.error = PackageError::InvalidVersion};
    const auto version = parsePolicySemanticVersion(value["app_version"].get_ref<const std::string&>());
    if (!version) return {.error = PackageError::InvalidVersion};
    if (!value["checks"].is_array() || value["checks"].size() > 12U) return {.error = PackageError::InvalidShape};
    DiagnosticsPackage package{*platform, *version, *protocol, {}, std::nullopt};
    for (const auto& row : value["checks"]) {
        if (!exact(row, {"stage", "result", "error", "duration_ms"})) return {.error = PackageError::InvalidShape};
        const auto stage = parseEnum(row["stage"], Stages);
        const auto result = parseEnum(row["result"], Results);
        const auto error = parseEnum(row["error"], Errors);
        if (!stage || !result || !error) return {.error = PackageError::InvalidEnum};
        if (!bounded(row["duration_ms"], 300000U, number)) return {.error = PackageError::InvalidDuration};
        package.checks.push_back({*stage, *result, *error, static_cast<std::uint32_t>(number)});
    }
    if (withCounters) {
        const auto& counters = value["counters"];
        if (!counters.is_object() || counters.size() > 3U) return {.error = PackageError::InvalidCounter};
        DiagnosticCounters parsed;
        for (const auto& [key, child] : counters.items()) {
            if (key == "switches") {
                if (!bounded(child, 1000000U, number)) return {.error = PackageError::InvalidCounter};
                parsed.switches = static_cast<std::uint32_t>(number);
            } else if (key == "tx_bytes" || key == "rx_bytes") {
                if (!bounded(child, MaximumCounter, number)) return {.error = PackageError::InvalidCounter};
                (key == "tx_bytes" ? parsed.txBytes : parsed.rxBytes) = number;
            } else return {.error = PackageError::InvalidCounter};
        }
        package.counters = parsed;
    }
    return {.package = std::move(package)};
}
bool diagnosticCheckConsistent(const DiagnosticCheck& check) noexcept
{
    if (diagnosticStageCode(check.stage).empty() || diagnosticResultCode(check.result).empty() || diagnosticErrorCode(check.error).empty()) return false;
    if (check.result == DiagnosticResult::Ok || check.result == DiagnosticResult::Skipped) return check.error == DiagnosticError::None;
    if (check.result == DiagnosticResult::Timeout) return check.error == DiagnosticError::Timeout;
    if (check.error == DiagnosticError::ProtocolError) return true;
    switch (check.stage) {
    case DiagnosticStage::Dns: return check.error == DiagnosticError::DnsFailed;
    case DiagnosticStage::Entry: return check.error == DiagnosticError::EntryUnreachable;
    case DiagnosticStage::Exit: case DiagnosticStage::Connectivity: return check.error == DiagnosticError::ExitUnreachable;
    case DiagnosticStage::Api: return check.error == DiagnosticError::ApiUnavailable;
    }
    return false;
}
std::string_view diagnosticPlatformCode(const DiagnosticPlatform value) noexcept { return codeOf(value, Platforms); }
std::string_view diagnosticUploadProtocolCode(const DiagnosticUploadProtocol value) noexcept { return codeOf(value, Protocols); }
std::string_view diagnosticStageCode(const DiagnosticStage value) noexcept { return codeOf(value, Stages); }
std::string_view diagnosticResultCode(const DiagnosticResult value) noexcept { return codeOf(value, Results); }
std::string_view diagnosticErrorCode(const DiagnosticError value) noexcept { return codeOf(value, Errors); }
bool DiagnosticsTicket::metadataFreshAt(const std::chrono::system_clock::time_point now) const noexcept
{ return version > 0U && issuedAt < metadataExpiresAt && now >= issuedAt && now < metadataExpiresAt && now < retentionExpiresAt; }
bool DiagnosticsReceiptAcceptance::accepted() const noexcept
{ return ticket && error == DiagnosticsReceiptError::None && trustError == SignedPolicyError::None; }
ClientDiagnosticsReceiptTrustService::ClientDiagnosticsReceiptTrustService(SignedPolicyTrustService& trust, DiagnosticsReceiptPolicy policy)
    : trust_(trust), policy_(std::move(policy))
{ if (!canonicalDevice(policy_.expectedDeviceId)) throw std::invalid_argument("invalid diagnostics audience"); }
DiagnosticsReceiptAcceptance ClientDiagnosticsReceiptTrustService::acceptCreatedReceipt(const std::uint16_t status,
    const std::string_view document, const PreparedDiagnosticsRequest& request)
{
    if (status != 201U) return {.error = DiagnosticsReceiptError::InvalidTransportStatus};
    if (document.size() > MaximumBytes) return {.error = DiagnosticsReceiptError::TrustFailure, .trustError = SignedPolicyError::DocumentTooLarge};
    const auto rebuilt = prepareDiagnosticsRequest(request.package(), request.idempotencyKey());
    if (!rebuilt.accepted() || rebuilt.request->canonicalBody() != request.canonicalBody() || rebuilt.request->requestDigest() != request.requestDigest())
        return {.error = DiagnosticsReceiptError::InvalidRequestBinding};
    DiagnosticsTicket ticket;
    bool bindingMismatch = false;
    const SignedEnvelopeContract contract{.kind = "devour-diagnostics-ticket", .schema = 1U,
        .audience = policy_.expectedDeviceId, .locale = std::nullopt, .payloadFields = {"diagnostics"},
        .validatePayload = [&](const Json& value) {
            using Error = SignedPolicyError;
            std::uint64_t zero = 0;
            if (!bounded(value["source_revision"], 0U, zero) || !bounded(value["source_publication_version"], 0U, zero)) return Error::InvalidShape;
            const auto& row = value["diagnostics"];
            if (!exact(row, {"ticket", "expires_at", "as_of", "request_sha256"}) || !row["ticket"].is_string() ||
                !ticketCode(row["ticket"].get_ref<const std::string&>())) return Error::InvalidShape;
            const auto digest = parseDigest(row["request_sha256"]);
            if (!digest) return Error::InvalidShape;
            const auto asOf = timestamp(row["as_of"]), retention = timestamp(row["expires_at"]);
            const auto issued = timestamp(value["issued_at"]), expires = timestamp(value["expires_at"]);
            if (!asOf || !retention || !issued || !expires) return Error::InvalidTimestamp;
            if (*asOf > *issued || *retention <= *asOf || *expires > *retention) return Error::InvalidValidityWindow;
            const auto startSeconds = std::chrono::floor<std::chrono::seconds>(*asOf).time_since_epoch().count();
            const auto endSeconds = std::chrono::floor<std::chrono::seconds>(*retention).time_since_epoch().count();
            if (static_cast<std::uint64_t>(endSeconds) - static_cast<std::uint64_t>(startSeconds) > 7U * 86400U) return Error::InvalidValidityWindow;
            if (*digest != request.requestDigest()) { bindingMismatch = true; return Error::InvalidShape; }
            ticket.ticket = row["ticket"].get<std::string>();
            ticket.asOf = *asOf; ticket.retentionExpiresAt = *retention; ticket.requestDigest = *digest;
            return Error::None;
        }};
    const auto result = trust_.acceptEnvelope(document, contract, SignedEnvelopeMode::FreshOnly);
    if (!result.accepted()) return {.error = bindingMismatch ? DiagnosticsReceiptError::BindingMismatch :
        (result.error == SignedPolicyError::Expired ? DiagnosticsReceiptError::ReceiptExpired : DiagnosticsReceiptError::TrustFailure), .trustError = result.error};
    ticket.version = result.envelope->version; ticket.audience = policy_.expectedDeviceId;
    ticket.issuedAt = result.envelope->issuedAt; ticket.metadataExpiresAt = result.envelope->expiresAt;
    return {.ticket = std::move(ticket), .idempotent = result.idempotent};
}
} // namespace devour::client
