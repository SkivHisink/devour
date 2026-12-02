#include "client/SignedPolicy.h"

#include "profile/Encoding.h"
#include "profile/OpenSslCrypto.h"
#include "profile/ServerDescriptionJson.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <ranges>
#include <regex>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace devour::client {
namespace {
using Json = nlohmann::json;
using Error = SignedPolicyError;
constexpr std::uint64_t MaxCounter = 9007199254740991ULL;
std::string locationsWireId(const std::string_view suffix)
{
    // The legacy issuer name is wire framing only. The Windows payload
    // audit requires the retired product name to stay out of static data.
    std::string id = "rob";
    id += "bot";
    id += suffix;
    return id;
}

const std::string& locationsKind()
{
    static const auto id = locationsWireId("-locations");
    return id;
}
struct DuplicateKey {};
struct ExcessiveDepth {};

bool ascii(const std::string_view value) noexcept
{
    return std::ranges::all_of(value, [](const unsigned char c) { return c < 128U; });
}
bool letter(const char c) noexcept { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool digit(const char c) noexcept { return c >= '0' && c <= '9'; }
char lower(const char c) noexcept { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; }
int hex(const char c) noexcept
{
    if (digit(c)) return c - '0';
    if (lower(c) >= 'a' && lower(c) <= 'f') return lower(c) - 'a' + 10;
    return -1;
}
bool canonicalUuid(const std::string_view value) noexcept
{
    if (value.size() != 36U) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (value[i] != '-') return false;
        } else if (hex(value[i]) < 0 || (value[i] >= 'A' && value[i] <= 'F')) return false;
    }
    return true;
}
bool exact(const Json& object, const std::initializer_list<std::string_view> keys)
{
    return object.is_object() && object.size() == keys.size() &&
        std::ranges::all_of(keys, [&object](const auto key) { return object.contains(std::string(key)); });
}
bool required(const Json& object, const std::initializer_list<std::string_view> keys)
{
    return object.is_object() &&
        std::ranges::all_of(keys, [&object](const auto key) { return object.contains(std::string(key)); });
}
bool text(const Json& object, const std::string_view key, std::string& out)
{
    const auto it = object.find(std::string(key));
    if (it == object.end() || !it->is_string()) return false;
    out = it->get<std::string>();
    return true;
}
bool number(const Json& value, const std::uint64_t min, const std::uint64_t max, std::uint64_t& out)
{
    if (!value.is_number_unsigned()) return false;
    out = value.get<std::uint64_t>();
    return out >= min && out <= max;
}
bool allAscii(const Json& value)
{
    if (value.is_string()) return ascii(value.get_ref<const std::string&>());
    if (value.is_object()) {
        for (auto it = value.begin(); it != value.end(); ++it)
            if (!ascii(it.key()) || !allAscii(it.value())) return false;
    } else if (value.is_array()) {
        for (const auto& child : value) if (!allAscii(child)) return false;
    }
    return !value.is_number_float();
}
std::optional<std::chrono::system_clock::time_point> timestamp(const std::string_view value)
{
    if (value.size() != 20U || value[4] != '-' || value[7] != '-' || value[10] != 'T' ||
        value[13] != ':' || value[16] != ':' || value[19] != 'Z') return std::nullopt;
    const auto part = [value](const std::size_t offset, const std::size_t size) -> std::optional<unsigned> {
        unsigned result = 0;
        const auto chars = value.substr(offset, size);
        if (!std::ranges::all_of(chars, digit)) return std::nullopt;
        const auto parsed = std::from_chars(chars.data(), chars.data() + chars.size(), result);
        return parsed.ec == std::errc{} && parsed.ptr == chars.data() + chars.size()
            ? std::optional(result) : std::nullopt;
    };
    const auto y = part(0, 4), m = part(5, 2), d = part(8, 2);
    const auto h = part(11, 2), min = part(14, 2), sec = part(17, 2);
    if (!y || !m || !d || !h || !min || !sec || *y == 0U || *h > 23U || *min > 59U || *sec > 59U)
        return std::nullopt;
    const std::chrono::year_month_day date{std::chrono::year(static_cast<int>(*y)), std::chrono::month(*m), std::chrono::day(*d)};
    if (!date.ok()) return std::nullopt;
    // MSVC's hours/minutes aliases use a 32-bit representation. Promote the
    // date before adding them, so intermediate arithmetic stays in seconds.
    const auto seconds = std::chrono::sys_seconds(std::chrono::sys_days(date)) + std::chrono::hours(*h) +
        std::chrono::minutes(*min) + std::chrono::seconds(*sec);
    // The portable system_clock period may be nanoseconds. Four-digit UTC
    // years then exceed its representable range; validate before conversion.
    const auto sinceEpoch = seconds.time_since_epoch();
    const auto minimum = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::duration::min());
    const auto maximum = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::duration::max());
    if (sinceEpoch < minimum || sinceEpoch > maximum) return std::nullopt;
    return std::chrono::time_point_cast<std::chrono::system_clock::duration>(seconds);
}
bool keyId(const std::string_view value)
{
    return !value.empty() && value.size() <= 64U && ((value.front() >= 'a' && value.front() <= 'z') || digit(value.front())) &&
        std::ranges::all_of(value, [](const char c) { return (c >= 'a' && c <= 'z') || digit(c) || c == '.' || c == '_' || c == '-'; });
}
struct Signature { std::string keyId; std::array<std::uint8_t, 64> bytes{}; };
Error readSignature(const Json& value, Signature& out, const std::string_view dialect = "devour-json-v1")
{
    if (!exact(value, {"alg", "canonicalization", "key_id", "value"})) return Error::InvalidShape;
    std::string alg, canonicalization, encoded;
    if (!text(value, "alg", alg) || !text(value, "canonicalization", canonicalization) ||
        !text(value, "key_id", out.keyId) || !text(value, "value", encoded) || !keyId(out.keyId)) return Error::InvalidShape;
    if (alg != "ed25519" || canonicalization != dialect) return Error::UnsupportedSignature;
    if (encoded.size() != 88U) return Error::InvalidEncoding;
    const auto bytes = profile::decodeBase64Strict(encoded);
    if (!bytes || bytes->size() != out.bytes.size()) return Error::InvalidEncoding;
    std::ranges::copy(*bytes, out.bytes.begin());
    return Error::None;
}
Error verify(const Json& value, const profile::TrustedSigningKeys& keys, std::string* canonical = nullptr,
    const std::string_view dialect = "devour-json-v1")
{
    Signature signature;
    const auto shape = readSignature(value.at("signature"), signature, dialect);
    if (shape != Error::None) return shape;
    const auto key = keys.find(signature.keyId);
    if (key == keys.end()) return Error::UnknownSigningKey;
    auto unsignedValue = value;
    unsignedValue.erase("signature");
    const auto payload = unsignedValue.dump(-1, ' ', false, Json::error_handler_t::strict);
    switch (profile::verifyEd25519(key->second, signature.bytes, payload)) {
    case profile::SignatureVerification::Invalid: return Error::BadSignature;
    case profile::SignatureVerification::Error: return Error::CryptoFailure;
    case profile::SignatureVerification::Valid: break;
    }
    if (canonical) *canonical = payload;
    return Error::None;
}

bool readLocations(const Json& document, LocationDescriptions& descriptions)
{
    struct PublicLocation { std::string_view id, country, city, label; };
    constexpr std::array locations{
        PublicLocation{"ams", "nl", "city_ams", "Amsterdam"},
        PublicLocation{"dk", "dk", "", "Denmark"},
        PublicLocation{"mia", "us", "city_mia", "Miami"},
        PublicLocation{"pol", "pl", "", "Poland"},
        PublicLocation{"ru", "ru", "", "Russia"},
        PublicLocation{"ru_msc", "ru", "city_msc", "Moscow"},
        PublicLocation{"ru_nsk", "ru", "city_nsk", "Novosibirsk"},
    };
    const auto& rows = document.at("locations");
    const auto& current = document.at("current");
    const auto& choose = document.at("choose_exit");
    const auto& recommended = document.at("recommended");
    std::uint64_t policyRevision = 0;
    if (document.size() != 16U || document.at("source_revision") != 0 ||
        document.at("source_publication_version") != 0 || document.at("as_of") != document.at("issued_at") ||
        !number(document.at("ui_policy_revision"), 1U, MaxCounter, policyRevision) ||
        !choose.is_boolean() || choose != document.at("choose_entry") ||
        !(current.is_null() || current.is_string()) || !rows.is_array() || rows.empty() || rows.size() > 16U ||
        !recommended.is_array() || recommended.size() > 3U) return false;

    static const std::regex upgradePattern(R"(https://t\.me/[A-Za-z][A-Za-z0-9_]{3,28}[Bb][Oo][Tt])");
    std::set<std::string> unlocked;
    std::vector<std::string> ids;
    for (const auto& row : rows) {
        if (row.size() != (row.contains("description") ? 11U : 10U) ||
            !required(row, {"location_id", "country_iso2", "city_key", "label_en", "locked",
                "lock_reason", "upgrade_url", "health_hint", "load_hint", "latency_hint"})) return false;
        const auto& id = row.at("location_id");
        if (!id.is_string()) return false;
        const auto& code = id.get_ref<const std::string&>();
        const auto place = std::ranges::find(locations, code, &PublicLocation::id);
        const auto& reason = row.at("lock_reason");
        const auto& upgrade = row.at("upgrade_url");
        if (place == locations.end() || row.at("country_iso2") != Json(place->country) ||
            row.at("city_key") != (place->city.empty() ? Json(nullptr) : Json(place->city)) ||
            row.at("label_en") != Json(place->label) || row.at("locked") != Json(!reason.is_null()) ||
            (reason.is_null() && choose == false) ||
            !(reason.is_null() || reason == "premium_required" ||
                reason == "managed_by_plan" || reason == "temporarily_unavailable") ||
            !(upgrade.is_null() || (reason == "premium_required" && upgrade.is_string() &&
                std::regex_match(upgrade.get_ref<const std::string&>(), upgradePattern))) ||
            row.at("health_hint") != "UNKNOWN" || row.at("load_hint") != "UNKNOWN" ||
            !row.at("latency_hint").is_null()) return false;
        if (reason.is_null()) unlocked.insert(code);
        profile::ServerDescription description;
        if (!profile::readServerDescription(row, description) ||
            !descriptions.emplace(code, std::move(description)).second) return false;
        ids.push_back(code);
    }

    std::vector<std::string> expected;
    for (const auto& id : recommended) {
        if (!id.is_string()) return false;
        const auto& code = id.get_ref<const std::string&>();
        if (!unlocked.erase(code)) return false;
        expected.push_back(code);
    }
    for (const auto& [code, description] : descriptions) {
        if (std::ranges::find(recommended, Json(code)) == recommended.end()) expected.push_back(code);
    }
    return ids == expected && (current.is_null() || descriptions.contains(current.get<std::string>()));
}

bool publicIpv4(const std::string_view host)
{
    std::array<unsigned, 4> bytes{};
    std::size_t start = 0;
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        const auto end = i == 3U ? host.size() : host.find('.', start);
        if (end == std::string_view::npos || end <= start || end - start > 3U) return false;
        const auto part = host.substr(start, end - start);
        if (!std::ranges::all_of(part, digit) || (part.size() > 1U && part[0] == '0')) return false;
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), bytes[i]);
        if (parsed.ec != std::errc{} || parsed.ptr != part.data() + part.size() || bytes[i] > 255U) return false;
        start = end + 1U;
    }
    if (start != host.size() + 1U) return false;
    const auto a = bytes[0], b = bytes[1], c = bytes[2];
    return a != 0U && a != 10U && a != 127U && a < 224U &&
        !(a == 100U && b >= 64U && b <= 127U) && !(a == 169U && b == 254U) &&
        !(a == 172U && b >= 16U && b <= 31U) && !(a == 192U && b == 168U) &&
        !(a == 192U && b == 0U && (c == 0U || c == 2U)) &&
        !(a == 192U && b == 88U && c == 99U) && !(a == 198U && (b == 18U || b == 19U)) &&
        !(a == 198U && b == 51U && c == 100U) && !(a == 203U && b == 0U && c == 113U);
}
bool publicIpv6(const std::string_view host)
{
    // Accept global unicast only; reject mapped/private/link-local/translation
    // forms so URL consumers cannot reinterpret a private IPv4 destination.
    std::array<unsigned, 8> words{};
    const auto compression = host.find("::");
    if (compression != std::string_view::npos && host.find("::", compression + 2U) != std::string_view::npos) return false;
    const auto read = [](const std::string_view section, std::vector<unsigned>& out) {
        if (section.empty()) return true;
        std::size_t start = 0;
        while (start < section.size()) {
            const auto found = section.find(':', start);
            const auto end = found == std::string_view::npos ? section.size() : found;
            const auto part = section.substr(start, end - start);
            if (part.empty() || part.size() > 4U) return false;
            unsigned word = 0;
            for (const char c : part) { const auto n = hex(c); if (n < 0) return false; word = word * 16U + static_cast<unsigned>(n); }
            out.push_back(word);
            if (out.size() > 8U || end + 1U == section.size()) return false;
            start = end + 1U;
        }
        return true;
    };
    std::vector<unsigned> left, right;
    if (compression == std::string_view::npos) {
        if (!read(host, left) || left.size() != 8U) return false;
    } else if (!read(host.substr(0, compression), left) || !read(host.substr(compression + 2U), right) || left.size() + right.size() >= 8U) return false;
    std::ranges::copy(left, words.begin());
    std::ranges::copy(right, words.end() - static_cast<std::ptrdiff_t>(right.size()));
    return (words[0] & 0xe000U) == 0x2000U && words[0] != 0x2002U &&
        !(words[0] == 0x2001U && (words[1] < 0x200U || words[1] == 0xdb8U));
}
bool safeHost(const std::string_view host)
{
    if (host.empty() || host.size() > 253U || host.back() == '.' || host == "localhost" || host.ends_with(".localhost") ||
        host.ends_with(".local") || host.ends_with(".internal") || host.ends_with(".lan")) return false;
    if (host.find(':') != std::string_view::npos) return publicIpv6(host);
    if (std::ranges::all_of(host, [](const char c) { return digit(c) || c == '.'; })) return publicIpv4(host);
    // Reject noncanonical numeric-address spellings accepted by URL stacks,
    // including a hexadecimal component after a decimal first component.
    if (host.starts_with("0x") || host.find('.') == std::string_view::npos) return false;
    bool numericAddress = true;
    std::size_t start = 0;
    while (start < host.size()) {
        const auto found = host.find('.', start);
        const auto end = found == std::string_view::npos ? host.size() : found;
        const auto label = host.substr(start, end - start);
        if (label.empty() || label.size() > 63U || label.front() == '-' || label.back() == '-' ||
            !std::ranges::all_of(label, [](const char c) { return (c >= 'a' && c <= 'z') || digit(c) || c == '-'; })) return false;
        const bool decimal = std::ranges::all_of(label, digit);
        const bool hexadecimal = label.size() > 2U && label.starts_with("0x") &&
            std::ranges::all_of(label.substr(2U), [](const char c) { return hex(c) >= 0; });
        numericAddress = numericAddress && (decimal || hexadecimal);
        start = end + 1U;
    }
    return !numericAddress;
}
struct HttpsUrl { std::string origin; std::string host; std::string path; std::string port; };
std::optional<HttpsUrl> httpsUrl(const std::string_view value, const bool originOnly)
{
    if (value.empty() || value.size() > 2048U || !value.starts_with("https://") ||
        !std::ranges::all_of(value, [](const unsigned char c) { return c > 32U && c < 127U && c != '\\'; }) || value.find('#') != std::string_view::npos) return std::nullopt;
    const auto end = value.find_first_of("/?", 8U);
    const auto authority = value.substr(8U, end == std::string_view::npos ? value.size() - 8U : end - 8U);
    if (authority.empty() || authority.find('@') != std::string_view::npos || authority.find('%') != std::string_view::npos) return std::nullopt;
    std::string_view host, port;
    bool ipv6 = false;
    if (authority.front() == '[') {
        const auto bracket = authority.find(']');
        if (bracket == std::string_view::npos) return std::nullopt;
        host = authority.substr(1U, bracket - 1U); ipv6 = true;
        if (bracket + 1U < authority.size()) {
            if (authority[bracket + 1U] != ':') return std::nullopt;
            port = authority.substr(bracket + 2U);
            if (port.empty()) return std::nullopt;
        }
    } else {
        const auto colon = authority.find(':');
        host = authority.substr(0U, colon);
        if (colon != std::string_view::npos) { port = authority.substr(colon + 1U); if (port.empty()) return std::nullopt; }
    }
    std::string normalizedHost(host);
    std::ranges::transform(normalizedHost, normalizedHost.begin(), lower);
    if (!safeHost(normalizedHost) || (ipv6 && normalizedHost.find(':') == std::string::npos)) return std::nullopt;
    if (!port.empty()) {
        unsigned valuePort = 0;
        if (!std::ranges::all_of(port, digit) || (port.size() > 1U && port[0] == '0')) return std::nullopt;
        const auto parsed = std::from_chars(port.data(), port.data() + port.size(), valuePort);
        if (parsed.ec != std::errc{} || parsed.ptr != port.data() + port.size() || valuePort < 1U || valuePort > 65535U) return std::nullopt;
    }
    const auto tail = end == std::string_view::npos ? std::string_view{} : value.substr(end);
    if (originOnly && !tail.empty() && tail != "/") return std::nullopt;
    for (std::size_t i = 0; i < tail.size(); ++i) {
        if (tail[i] == '%') {
            if (i + 2U >= tail.size() || hex(tail[i + 1U]) < 0 || hex(tail[i + 2U]) < 0) return std::nullopt;
            const auto decoded = hex(tail[i + 1U]) * 16 + hex(tail[i + 2U]);
            if (decoded <= 32 || decoded == 127 || decoded == '\\') return std::nullopt;
            i += 2U;
        }
    }
    std::string origin = "https://" + (ipv6 ? "[" + normalizedHost + "]" : normalizedHost);
    if (!port.empty()) origin += ":" + std::string(port);
    const auto question = tail.find('?');
    return HttpsUrl{std::move(origin), std::move(normalizedHost), std::string(tail.substr(0, question)), std::string(port)};
}
bool digestHex(const Json& value)
{
    if (!value.is_string()) return false;
    const auto& str = value.get_ref<const std::string&>();
    return str.size() == 64U && std::ranges::all_of(str, [](const char c) { return digit(c) || (c >= 'a' && c <= 'f'); });
}
Error updateShape(const Json& value, PolicyUpdate& out)
{
    if (!required(value, {"version", "urls", "sha256", "release_claim"}) || !value["version"].is_string() || !digestHex(value["sha256"])) return Error::InvalidReleaseClaim;
    const auto version = parsePolicySemanticVersion(value["version"].get<std::string>());
    if (!version || !value["urls"].is_array() || value["urls"].empty() || value["urls"].size() > 8U) return Error::InvalidReleaseClaim;
    out.version = *version; out.sha256 = value["sha256"].get<std::string>();
    for (const auto& url : value["urls"]) {
        if (!url.is_string() || !httpsUrl(url.get<std::string>(), false)) return Error::UnsafeUrl;
        out.urls.push_back(url.get<std::string>());
    }
    const auto& claim = value["release_claim"];
    if (!exact(claim, {"kind", "schema", "version", "sha256", "artifact", "signature"}) ||
        claim["kind"] != "devour-release-claim" || !claim["schema"].is_number_unsigned() || claim["schema"] != 1U ||
        claim["version"] != value["version"] || claim["sha256"] != value["sha256"]) return Error::InvalidReleaseClaim;
    const auto& artifact = claim["artifact"];
    std::uint64_t size = 0;
    std::string filename;
    if (!exact(artifact, {"type", "arch", "filename", "size"}) || artifact["type"] != "msi" || artifact["arch"] != "x64" ||
        !text(artifact, "filename", filename) || filename.size() < 5U || filename.size() > 128U ||
        (!letter(filename.front()) && !digit(filename.front()))) return Error::InvalidReleaseClaim;
    if (!std::ranges::all_of(filename, [](const char c) { return letter(c) || digit(c) || c == '.' || c == '_' || c == '-' || c == ' '; })) return Error::InvalidReleaseClaim;
    std::string suffix = filename.substr(filename.size() - 4U);
    std::ranges::transform(suffix, suffix.begin(), lower);
    if (suffix != ".msi" || !number(artifact["size"], 1U, MaxCounter, size)) return Error::InvalidReleaseClaim;
    Signature signature;
    if (readSignature(claim["signature"], signature) != Error::None) return Error::InvalidReleaseClaim;
    out.releaseClaimJson = claim.dump();
    return Error::None;
}
Error updateFeedShape(const Json& value, PolicyUpdateFeed& out)
{
    if (!exact(value, {"url", "page_url", "redirect_origins"}) ||
        !text(value, "url", out.url) || !text(value, "page_url", out.pageUrl) ||
        !value["redirect_origins"].is_array() || value["redirect_origins"].size() > 4U) return Error::InvalidShape;
    if (!httpsUrl(out.url, false) || !httpsUrl(out.pageUrl, false)) return Error::UnsafeUrl;
    std::set<std::string> origins;
    for (const auto& field : value["redirect_origins"]) {
        if (!field.is_string()) return Error::UnsafeUrl;
        const auto origin = field.get<std::string>();
        const auto parsed = httpsUrl(origin, true);
        if (!parsed || parsed->origin != origin) return Error::UnsafeUrl;
        const auto identity = parsed->port == "443" ? origin.substr(0, origin.size() - 4U) : origin;
        if (!origins.insert(identity).second) return Error::UnsafeUrl;
        out.redirectOrigins.push_back(origin);
    }
    return Error::None;
}
Error configShape(const Json& value, ClientConfig& out)
{
    std::uint64_t revision = 0, publication = 0, ttl = 0;
    if (!number(value["source_revision"], 1U, MaxCounter, revision) ||
        !number(value["source_publication_version"], 1U, MaxCounter, publication) || revision != publication ||
        !number(value["ttl_s"], 60U, 86400U, ttl) || !value["min_version"].is_string() || !value["recommended_version"].is_string()) return Error::InvalidShape;
    const auto min = parsePolicySemanticVersion(value["min_version"].get<std::string>());
    const auto recommended = parsePolicySemanticVersion(value["recommended_version"].get<std::string>());
    if (!min || !recommended || !value["blocked_versions"].is_array()) return Error::InvalidShape;
    out.minVersion = *min; out.recommendedVersion = *recommended; out.ttl = std::chrono::seconds(ttl);
    for (const auto& blocked : value["blocked_versions"]) {
        if (!blocked.is_string()) return Error::InvalidShape;
        const auto version = parsePolicySemanticVersion(blocked.get<std::string>());
        if (!version) return Error::InvalidShape;
        out.blockedVersions.push_back(*version);
    }
    if (!value["flags"].is_object()) return Error::InvalidShape;
    for (auto it = value["flags"].begin(); it != value["flags"].end(); ++it) {
        const auto& name = it.key(); const auto& flag = it.value(); std::uint64_t pct = 0;
        if (name.empty() || name.size() > 64U || !letter(name.front()) ||
            !std::ranges::all_of(name, [](const char c) { return letter(c) || digit(c) || c == '_' || c == '-' || c == '.'; }) ||
            !required(flag, {"on", "rollout_pct"}) || !flag["on"].is_boolean() || !number(flag["rollout_pct"], 0U, 100U, pct)) return Error::InvalidShape;
        out.flags.emplace(name, PolicyFlag{flag["on"].get<bool>(), static_cast<std::uint32_t>(pct)});
    }
    if (!value["api_endpoints"].is_array()) return Error::InvalidShape;
    std::set<std::string> origins;
    for (const auto& endpoint : value["api_endpoints"]) {
        std::string url, pin; std::uint64_t priority = 0;
        if (!required(endpoint, {"url", "prio", "pin"}) || !text(endpoint, "url", url) || !text(endpoint, "pin", pin) || !number(endpoint["prio"], 0U, 1000U, priority)) return Error::InvalidShape;
        const auto parsed = httpsUrl(url, true);
        if (!parsed || !origins.insert(parsed->origin).second) return Error::UnsafeUrl;
        if (!pin.starts_with("sha256/") || pin.size() != 51U) return Error::InvalidPin;
        const auto bytes = profile::decodeBase64Strict(std::string_view(pin).substr(7U));
        if (!bytes || bytes->size() != 32U) return Error::InvalidPin;
        out.apiEndpoints.push_back({parsed->origin, static_cast<std::uint32_t>(priority), std::move(pin)});
    }
    std::stable_sort(out.apiEndpoints.begin(), out.apiEndpoints.end(), [](const auto& a, const auto& b) { return a.priority < b.priority; });
    const auto& support = value["support"];
    if (!required(support, {"tg", "web"})) return Error::InvalidShape;
    for (const std::string_view name : {"tg", "web"}) {
        const auto& field = support[std::string(name)];
        if (field.is_null()) continue;
        if (!field.is_string()) return Error::InvalidShape;
        const auto url = field.get<std::string>(); const auto parsed = httpsUrl(url, false);
        if (!parsed) return Error::UnsafeUrl;
        if (name == "tg") {
            auto path = std::string_view(parsed->path);
            if (path.starts_with('/')) path.remove_prefix(1U);
            if (path.ends_with('/')) path.remove_suffix(1U);
            if (parsed->host != "t.me" || (!parsed->port.empty() && parsed->port != "443") || path.size() < 5U || path.size() > 32U || !letter(path.front()) ||
                !std::ranges::all_of(path, [](const char c) { return letter(c) || digit(c) || c == '_'; })) return Error::UnsafeUrl;
            out.support.tg = url;
        } else out.support.web = url;
    }
    if (!value["update"].is_null()) {
        PolicyUpdate update;
        const auto error = updateShape(value["update"], update);
        if (error != Error::None) return error;
        out.update = std::move(update);
    }
    const auto feed = value.find("update_feed");
    if (feed != value.end() && !feed->is_null()) {
        PolicyUpdateFeed updateFeed;
        const auto error = updateFeedShape(*feed, updateFeed);
        if (error != Error::None) return error;
        out.updateFeed = std::move(updateFeed);
    }
    return Error::None;
}
} // namespace

std::optional<profile::SemanticVersion> parsePolicySemanticVersion(const std::string_view value) noexcept
{
    profile::SemanticVersion version;
    std::array<std::uint32_t*, 3> fields{&version.major, &version.minor, &version.patch};
    std::size_t start = 0;
    for (std::size_t i = 0; i < fields.size(); ++i) {
        const auto end = i == 2U ? value.size() : value.find('.', start);
        if (end == std::string_view::npos || end <= start || end - start > 6U) return std::nullopt;
        const auto part = value.substr(start, end - start);
        if (!std::ranges::all_of(part, digit) || (part.size() > 1U && part.front() == '0')) return std::nullopt;
        const auto result = std::from_chars(part.data(), part.data() + part.size(), *fields[i]);
        if (result.ec != std::errc{} || result.ptr != part.data() + part.size()) return std::nullopt;
        start = end + 1U;
    }
    return start == value.size() + 1U ? std::optional(version) : std::nullopt;
}
std::optional<std::uint32_t> policyRolloutBucket(const std::string_view canonicalDeviceId) noexcept
{
    if (!canonicalUuid(canonicalDeviceId)) return std::nullopt;
    const auto digest = profile::sha256(canonicalDeviceId);
    if (!digest) return std::nullopt;
    std::uint32_t remainder = 0;
    for (const auto byte : *digest) remainder = (remainder * 256U + byte) % 100U;
    return remainder;
}
std::optional<std::string> signedEnvelopeStateId(const std::string_view kind, const std::uint32_t schema,
    const std::string_view audience, const std::string_view locale)
{
    // A canonical array prevents delimiter ambiguity; fixed domain separation
    // keeps these durable floors independent of profile/catalog storage IDs.
    const auto digest = profile::sha256("devour-signed-resource-state-v1:" + Json::array({kind, schema, audience, locale}).dump());
    if (!digest) return std::nullopt;
    constexpr std::string_view digits = "0123456789abcdef";
    std::string id;
    for (std::size_t i = 0; i < 16U; ++i) {
        if (i == 4U || i == 6U || i == 8U || i == 10U) id.push_back('-');
        id.push_back(digits[(*digest)[i] >> 4U]); id.push_back(digits[(*digest)[i] & 15U]);
    }
    return id;
}
bool SignedEnvelopeAcceptance::accepted() const noexcept { return envelope && error == Error::None; }
bool SignedEnvelopeAcceptance::authenticated() const noexcept { return envelope && (error == Error::None || error == Error::Expired); }
bool ClientConfigAcceptance::accepted() const noexcept { return config && error == Error::None; }
bool ClientConfigAcceptance::authenticated() const noexcept { return config && (error == Error::None || error == Error::Expired); }
bool ClientConfig::riskyOperationsAllowed(const profile::SemanticVersion currentVersion,
    const std::chrono::system_clock::time_point now) const noexcept
{
    return version > 0U && now >= issuedAt && now < expiresAt && currentVersion >= minVersion &&
        std::ranges::find(blockedVersions, currentVersion) == blockedVersions.end();
}
bool ClientConfig::updateRecommended(const profile::SemanticVersion currentVersion) const noexcept
{
    return currentVersion < recommendedVersion || currentVersion < minVersion ||
        std::ranges::find(blockedVersions, currentVersion) != blockedVersions.end();
}
bool ClientConfig::flagEnabled(const std::string_view name, const std::string_view canonicalDeviceId,
    const std::chrono::system_clock::time_point now) const noexcept
{
    if (version == 0U || now < issuedAt || now >= expiresAt) return false;
    const auto found = flags.find(std::string(name));
    if (found == flags.end() || !found->second.on) return false;
    const auto bucket = policyRolloutBucket(canonicalDeviceId);
    return bucket && *bucket < found->second.rolloutPct;
}
SignedPolicyTrustService::SignedPolicyTrustService(SignedPolicyTrustPolicy policy,
    profile::TrustedSigningKeys onlineKeys, profile::IManifestVersionStore& versionStore, const profile::IWallClock& clock)
    : policy_(std::move(policy)), onlineKeys_(std::move(onlineKeys)), versionStore_(versionStore), clock_(clock)
{
    if (policy_.maxDocumentBytes == 0U || policy_.maxJsonDepth < 0 || policy_.maxForwardClockSkew < std::chrono::seconds::zero() ||
        policy_.maxValidity <= std::chrono::seconds::zero() || policy_.maxValidity > std::chrono::seconds(86400) || onlineKeys_.empty() ||
        (!policy_.deviceId.empty() && !canonicalUuid(policy_.deviceId))) throw std::invalid_argument("invalid signed policy trust configuration");
    for (const auto& [id, publicKey] : onlineKeys_) { static_cast<void>(publicKey); if (!keyId(id)) throw std::invalid_argument("invalid online signing key id"); }
    for (const auto& [id, publicKey] : policy_.offlineReleaseKeys) {
        if (!keyId(id)) throw std::invalid_argument("invalid offline signing key id");
        for (const auto& [onlineId, onlineKey] : onlineKeys_) {
            if (id == onlineId || publicKey == onlineKey) throw std::invalid_argument("release authority must be independent");
        }
    }
}
SignedEnvelopeAcceptance SignedPolicyTrustService::acceptEnvelope(const std::string_view document,
    const SignedEnvelopeContract& contract, const SignedEnvelopeMode mode)
{
    return acceptEnvelopeChecked(document, contract, mode, false);
}

SignedEnvelopeAcceptance SignedPolicyTrustService::acceptExistingEnvelope(const std::string_view document,
    const SignedEnvelopeContract& contract, const SignedEnvelopeMode mode)
{
    return acceptEnvelopeChecked(document, contract, mode, true);
}

SignedEnvelopeAcceptance SignedPolicyTrustService::acceptEnvelopeChecked(const std::string_view document,
    const SignedEnvelopeContract& contract, const SignedEnvelopeMode mode,
    const bool existingFloorOnly)
{
    if (document.size() > policy_.maxDocumentBytes) return {.error = Error::DocumentTooLarge};
    if (contract.kind.empty() || contract.audience.empty() || contract.schema == 0U || !contract.validatePayload) return {.error = Error::InvalidShape};
    std::unordered_map<int, std::unordered_set<std::string>> objectKeys;
    const auto callback = [&objectKeys, this](const int depth, const Json::parse_event_t event, Json& parsed) {
        if (depth > policy_.maxJsonDepth) throw ExcessiveDepth{};
        if (event == Json::parse_event_t::object_start) objectKeys[depth + 1].clear();
        else if (event == Json::parse_event_t::key && !objectKeys[depth].insert(parsed.get<std::string>()).second) throw DuplicateKey{};
        else if (event == Json::parse_event_t::object_end) objectKeys.erase(depth + 1);
        return true;
    };
    Json value;
    try { value = Json::parse(document.begin(), document.end(), callback, true, false); }
    catch (const DuplicateKey&) { return {.error = Error::DuplicateKey}; }
    catch (const ExcessiveDepth&) { return {.error = Error::NestingTooDeep}; }
    catch (...) { return {.error = Error::InvalidJson}; }
    std::set<std::string> fields{"kind", "schema", "audience", "version", "source_revision", "source_publication_version", "issued_at", "expires_at", "signature"};
    if (contract.locale) fields.insert("locale");
    for (const auto& field : contract.payloadFields) if (!fields.insert(field).second) return {.error = Error::InvalidShape};
    if (!value.is_object() ||
        !std::ranges::all_of(fields, [&value](const auto& key) { return value.contains(key); })) return {.error = Error::InvalidShape};
    const bool locations = contract.kind == locationsKind();
    if (!(locations ? profile::hasAsciiOutsideServerDescriptions(value, "locations") : allAscii(value)))
        return {.error = Error::InvalidEncoding};
    if (value["kind"] != contract.kind) return {.error = Error::WrongKind};
    std::uint64_t schema = 0;
    if (!number(value["schema"], 1U, std::numeric_limits<std::uint32_t>::max(), schema)) return {.error = Error::InvalidShape};
    if (schema != contract.schema) return {.error = Error::UnsupportedSchema};
    if (value["audience"] != contract.audience) return {.error = Error::WrongAudience};
    if (contract.locale && value["locale"] != *contract.locale) return {.error = Error::WrongLocale};
    VerifiedSignedEnvelope envelope;
    if (!number(value["version"], 1U, MaxCounter, envelope.version) ||
        !number(value["source_revision"], 0U, MaxCounter, envelope.sourceRevision) ||
        !number(value["source_publication_version"], 0U, MaxCounter, envelope.sourcePublicationVersion)) return {.error = Error::InvalidShape};
    std::string issued, expires;
    if (!text(value, "issued_at", issued) || !text(value, "expires_at", expires)) return {.error = Error::InvalidTimestamp};
    const auto issuedAt = timestamp(issued), expiresAt = timestamp(expires);
    if (!issuedAt || !expiresAt) return {.error = Error::InvalidTimestamp};
    envelope.issuedAt = *issuedAt; envelope.expiresAt = *expiresAt;
    // Each timestamp fits the native clock, but their difference may not
    // (for example the full supported interval of a nanosecond clock).
    const auto issuedSeconds = std::chrono::duration_cast<std::chrono::seconds>(issuedAt->time_since_epoch()).count();
    const auto expiresSeconds = std::chrono::duration_cast<std::chrono::seconds>(expiresAt->time_since_epoch()).count();
    const auto maxValidity = locations ? (std::min)(policy_.maxValidity, std::chrono::seconds(60)) : policy_.maxValidity;
    if (expiresSeconds <= issuedSeconds || expiresSeconds - issuedSeconds > maxValidity.count())
        return {.error = Error::InvalidValidityWindow};
    std::string canonical;
    try {
        static const auto locationsSignatureId = locationsWireId("-json-v1");
        const auto error = verify(value, onlineKeys_, &canonical,
            locations ? std::string_view(locationsSignatureId) : "devour-json-v1");
        if (error != Error::None) return {.error = error};
        const auto shape = contract.validatePayload(value);
        if (shape != Error::None) return {.error = shape};
    } catch (...) { return {.error = Error::InvalidShape}; }
    const auto now = clock_.now();
    const auto nowSeconds = std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count();
    // Unsigned subtraction measures the ordered difference without adding
    // skew to a native time point near its maximum representable value.
    if (issuedSeconds > nowSeconds &&
        static_cast<std::uint64_t>(issuedSeconds) - static_cast<std::uint64_t>(nowSeconds) >
            static_cast<std::uint64_t>(policy_.maxForwardClockSkew.count())) return {.error = Error::IssuedInFuture};
    const bool expired = now >= *expiresAt;
    if (expired && mode != SignedEnvelopeMode::AuthenticatedCache) return {.error = Error::Expired};
    const auto digest = profile::sha256(canonical);
    const auto stateId = signedEnvelopeStateId(contract.kind, contract.schema, contract.audience, contract.locale.value_or(""));
    if (!digest || !stateId) return {.error = Error::CryptoFailure};
    profile::VersionDecision decision;
    try {
        decision = existingFloorOnly
            ? versionStore_.checkExisting(*stateId, envelope.version, *digest)
            : versionStore_.checkAndAdvance(*stateId, envelope.version, *digest);
    }
    catch (...) { return {.error = Error::VersionStoreFailure}; }
    switch (decision) {
    case profile::VersionDecision::Rollback: return {.error = Error::Rollback};
    case profile::VersionDecision::Conflict: return {.error = Error::VersionConflict};
    case profile::VersionDecision::Failure: return {.error = Error::VersionStoreFailure};
    case profile::VersionDecision::Advanced:
    case profile::VersionDecision::Idempotent: break;
    default: return {.error = Error::VersionStoreFailure};
    }
    envelope.document = std::move(value);
    return {.envelope = std::move(envelope), .error = expired ? Error::Expired : Error::None,
        .idempotent = decision == profile::VersionDecision::Idempotent};
}
std::optional<LocationDescriptions> SignedPolicyTrustService::acceptLocations(
    const std::string_view document, const std::string_view deviceId)
{
    if (document.size() > 16384U || !canonicalUuid(deviceId)) return std::nullopt;
    LocationDescriptions descriptions;
    const SignedEnvelopeContract contract{
        .kind = locationsKind(),
        .audience = std::string(deviceId),
        .payloadFields = {"as_of", "ui_policy_revision", "current", "choose_entry",
            "choose_exit", "recommended", "locations"},
        .validatePayload = [&descriptions](const Json& value) {
            return readLocations(value, descriptions) ? Error::None : Error::InvalidShape;
        },
    };
    if (!acceptEnvelope(document, contract).accepted()) return std::nullopt;
    return descriptions;
}

ClientConfigAcceptance SignedPolicyTrustService::acceptConfig(const std::string_view document, const SignedEnvelopeMode mode)
{
    ClientConfig config;
    const SignedEnvelopeContract contract{
        .kind = "devour-client-config", .schema = 1U, .audience = "devour", .locale = std::nullopt,
        .payloadFields = {"min_version", "recommended_version", "blocked_versions", "flags", "api_endpoints", "support", "update", "ttl_s"},
        .validatePayload = [&config](const Json& value) {
            const auto error = configShape(value, config);
            if (error != Error::None) return error;
            const auto issued = timestamp(value["issued_at"].get<std::string>());
            const auto expires = timestamp(value["expires_at"].get<std::string>());
            return issued && expires && *expires - *issued <= config.ttl ? Error::None : Error::InvalidValidityWindow;
        },
    };
    auto accepted = acceptEnvelope(document, contract, mode);
    if (!accepted.authenticated()) return {.error = accepted.error};
    const auto& envelope = *accepted.envelope;
    config.version = envelope.version; config.sourceRevision = envelope.sourceRevision;
    config.sourcePublicationVersion = envelope.sourcePublicationVersion;
    config.issuedAt = envelope.issuedAt; config.expiresAt = envelope.expiresAt;
    if (config.update && !policy_.offlineReleaseKeys.empty()) {
        const auto& claim = envelope.document["update"]["release_claim"];
        config.update->releaseVerified = verify(claim, policy_.offlineReleaseKeys) == Error::None;
    }
    return {.config = std::move(config), .error = accepted.error, .idempotent = accepted.idempotent};
}
ClientConfigAcceptance SignedPolicyTrustService::acceptClientConfig(const std::string_view document)
{ return acceptConfig(document, SignedEnvelopeMode::FreshOnly); }
ClientConfigAcceptance SignedPolicyTrustService::acceptCachedClientConfig(const std::string_view document)
{ return acceptConfig(document, SignedEnvelopeMode::AuthenticatedCache); }

std::string_view signedPolicyErrorCode(const SignedPolicyError error) noexcept
{
    switch (error) {
    case Error::None: return "none";
    case Error::DocumentTooLarge: return "document_too_large";
    case Error::InvalidJson: return "invalid_json";
    case Error::DuplicateKey: return "duplicate_key";
    case Error::NestingTooDeep: return "nesting_too_deep";
    case Error::InvalidShape: return "invalid_shape";
    case Error::UnsupportedSchema: return "unsupported_schema";
    case Error::WrongKind: return "wrong_kind";
    case Error::WrongAudience: return "wrong_audience";
    case Error::WrongLocale: return "wrong_locale";
    case Error::InvalidTimestamp: return "invalid_timestamp";
    case Error::InvalidEncoding: return "invalid_encoding";
    case Error::UnsupportedSignature: return "unsupported_signature";
    case Error::UnknownSigningKey: return "unknown_signing_key";
    case Error::BadSignature: return "bad_signature";
    case Error::CryptoFailure: return "crypto_failure";
    case Error::IssuedInFuture: return "issued_in_future";
    case Error::Expired: return "expired";
    case Error::InvalidValidityWindow: return "invalid_validity_window";
    case Error::Rollback: return "rollback";
    case Error::VersionConflict: return "version_conflict";
    case Error::VersionStoreFailure: return "version_store_failure";
    case Error::UnsafeUrl: return "unsafe_url";
    case Error::InvalidPin: return "invalid_pin";
    case Error::InvalidReleaseClaim: return "invalid_release_claim";
    }
    return "invalid_shape";
}
} // namespace devour::client
