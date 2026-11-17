#include "client/ClientSubscription.h"

#include "profile/Encoding.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <ranges>
#include <ratio>
#include <stdexcept>
#include <utility>

namespace devour::client {
namespace {
using Json = nlohmann::json;
using Error = SignedPolicyError;
constexpr std::size_t DocumentLimit = 64U * 1024U;
constexpr std::uint64_t MaxCounter = 9007199254740991ULL;

bool letter(const char c) noexcept
{ return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
bool digit(const char c) noexcept { return c >= '0' && c <= '9'; }
bool canonicalDevice(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[14] < '1' || value[14] > '8' ||
        (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b')) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) {
            if (value[i] != '-') return false;
        } else if (!digit(value[i]) && !(value[i] >= 'a' && value[i] <= 'f')) return false;
    }
    return true;
}
bool exact(const Json& value, const std::initializer_list<std::string_view> keys)
{
    return value.is_object() && value.size() == keys.size() &&
        std::ranges::all_of(keys, [&value](const auto key) { return value.contains(std::string(key)); });
}
bool bounded(const Json& value, const std::uint64_t minimum,
    const std::uint64_t maximum, std::uint64_t& out)
{
    if (!value.is_number_unsigned()) return false;
    out = value.get<std::uint64_t>();
    return out >= minimum && out <= maximum;
}
std::optional<std::chrono::system_clock::time_point> timestamp(const Json& value)
{
    if (!value.is_string()) return std::nullopt;
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() != 20U || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':' || text[19] != 'Z') return std::nullopt;
    const auto part = [&text](const std::size_t offset, const std::size_t length) -> std::optional<unsigned> {
        const auto chars = std::string_view(text).substr(offset, length);
        if (!std::ranges::all_of(chars, digit)) return std::nullopt;
        unsigned out = 0;
        const auto read = std::from_chars(chars.data(), chars.data() + chars.size(), out);
        return read.ec == std::errc{} && read.ptr == chars.data() + chars.size() ? std::optional(out) : std::nullopt;
    };
    const auto year = part(0, 4), month = part(5, 2), day = part(8, 2);
    const auto hour = part(11, 2), minute = part(14, 2), second = part(17, 2);
    if (!year || !month || !day || !hour || !minute || !second || *year == 0U ||
        *hour > 23U || *minute > 59U || *second > 59U) return std::nullopt;
    const std::chrono::year_month_day date{std::chrono::year(static_cast<int>(*year)),
        std::chrono::month(*month), std::chrono::day(*day)};
    if (!date.ok()) return std::nullopt;
    // MSVC hours/minutes use int32 reps: promote the day BEFORE arithmetic.
    const auto parsed = std::chrono::sys_seconds(std::chrono::sys_days(date)) +
        std::chrono::hours(*hour) + std::chrono::minutes(*minute) + std::chrono::seconds(*second);
    using Native = std::chrono::system_clock::duration;
    static_assert(std::ratio_less_equal_v<Native::period, std::chrono::seconds::period>);
    const auto minimum = std::chrono::ceil<std::chrono::seconds>(Native::min());
    const auto maximum = std::chrono::floor<std::chrono::seconds>(Native::max());
    const auto seconds = parsed.time_since_epoch();
    if (seconds < minimum || seconds > maximum) return std::nullopt;
    return std::chrono::system_clock::time_point(std::chrono::duration_cast<Native>(seconds));
}
std::optional<std::string> decodeTitle(const Json& encoded)
{
    if (!encoded.is_string()) return std::nullopt;
    const auto& text = encoded.get_ref<const std::string&>();
    if (text.size() < 4U || text.size() > 344U) return std::nullopt;
    const auto bytes = profile::decodeBase64Strict(text);
    if (!bytes || bytes->empty() || bytes->size() > 256U) return std::nullopt;
    std::size_t points = 0;
    for (std::size_t i = 0; i < bytes->size();) {
        const auto first = (*bytes)[i++];
        std::uint32_t point = first, minimum = 0;
        std::size_t trailing = 0;
        if (first < 0x80U) {}
        else if (first >= 0xc2U && first <= 0xdfU) { point = first & 0x1fU; trailing = 1U; minimum = 0x80U; }
        else if (first >= 0xe0U && first <= 0xefU) { point = first & 0x0fU; trailing = 2U; minimum = 0x800U; }
        else if (first >= 0xf0U && first <= 0xf4U) { point = first & 0x07U; trailing = 3U; minimum = 0x10000U; }
        else return std::nullopt;
        if (trailing > bytes->size() - i) return std::nullopt;
        for (std::size_t j = 0; j < trailing; ++j) {
            const auto byte = (*bytes)[i++];
            if ((byte & 0xc0U) != 0x80U) return std::nullopt;
            point = (point << 6U) | (byte & 0x3fU);
        }
        if (point < minimum || point > 0x10ffffU || (point >= 0xd800U && point <= 0xdfffU) ||
            point < 0x20U || point == 0x7fU || ++points > 64U) return std::nullopt;
    }
    // The server title contract permits C1 controls and angle brackets.
    // Consumers must render PlainText; notice HTML rules do not apply here.
    return std::string(bytes->begin(), bytes->end());
}
SubscriptionConsistency consistencyOf(const SignedSubscriptionSnapshot& value) noexcept
{
    if (value.asOf > value.issuedAt) return SubscriptionConsistency::AsOfAfterIssued;
    if (value.asOf < value.issuedAt) return SubscriptionConsistency::AsOfBeforeIssued;
    if (value.graceUntil && *value.graceUntil <= value.paidExpiresAt) return SubscriptionConsistency::GraceNotAfterPaid;
    switch (value.entitlementState) {
    case SubscriptionEntitlementState::Active:
        return value.asOf < value.paidExpiresAt ? SubscriptionConsistency::Consistent : SubscriptionConsistency::SignedStateTimingConflict;
    case SubscriptionEntitlementState::Grace:
        return value.asOf >= value.paidExpiresAt && value.graceUntil && value.asOf < *value.graceUntil ?
            SubscriptionConsistency::Consistent : SubscriptionConsistency::SignedStateTimingConflict;
    case SubscriptionEntitlementState::Suspended:
        // A signed suspension can have an administrative reason before expiry.
        return SubscriptionConsistency::Consistent;
    }
    return SubscriptionConsistency::SignedStateTimingConflict;
}
Error subscriptionShape(const Json& document, SignedSubscriptionSnapshot& out)
{
    std::uint64_t counter = 0;
    if (!bounded(document["source_revision"], 0U, 0U, counter) ||
        !bounded(document["source_publication_version"], 0U, 0U, counter)) return Error::InvalidShape;
    const auto& value = document["subscription"];
    if (!exact(value, {"plan", "expires_at", "grace_until", "entitlement_state", "auto_renew",
        "renew_url", "device_limit", "traffic", "as_of"})) return Error::InvalidShape;
    const auto& plan = value["plan"];
    if (!exact(plan, {"title_b64", "titles_b64"}) || !plan["titles_b64"].is_object() ||
        plan["titles_b64"].empty() || plan["titles_b64"].size() > 5U) return Error::InvalidShape;
    const auto title = decodeTitle(plan["title_b64"]);
    if (!title) return Error::InvalidEncoding;
    out.plan.titleUtf8 = *title;
    constexpr std::array<std::string_view, 5> locales{"ru", "en", "zh", "fr", "de"};
    for (const auto& [locale, encoded] : plan["titles_b64"].items()) {
        if (std::ranges::find(locales, locale) == locales.end()) return Error::InvalidShape;
        const auto decoded = decodeTitle(encoded);
        if (!decoded) return Error::InvalidEncoding;
        out.plan.titlesUtf8.emplace(locale, *decoded);
    }
    const auto paid = timestamp(value["expires_at"]), asOf = timestamp(value["as_of"]);
    if (!paid || !asOf) return Error::InvalidTimestamp;
    out.paidExpiresAt = *paid;
    out.asOf = *asOf;
    if (!value["grace_until"].is_null()) {
        out.graceUntil = timestamp(value["grace_until"]);
        if (!out.graceUntil) return Error::InvalidTimestamp;
    }
    if (value["entitlement_state"] == "active") out.entitlementState = SubscriptionEntitlementState::Active;
    else if (value["entitlement_state"] == "grace") out.entitlementState = SubscriptionEntitlementState::Grace;
    else if (value["entitlement_state"] == "suspended") out.entitlementState = SubscriptionEntitlementState::Suspended;
    else return Error::InvalidShape;
    if (!value["auto_renew"].is_boolean()) return Error::InvalidShape;
    out.autoRenew = value["auto_renew"].get<bool>();
    if (!value["renew_url"].is_null()) {
        if (!value["renew_url"].is_string() || !isSafeSubscriptionRenewUrl(value["renew_url"].get_ref<const std::string&>())) return Error::UnsafeUrl;
        out.renewUrl = value["renew_url"].get<std::string>();
    }
    if (!value["device_limit"].is_null()) {
        if (!bounded(value["device_limit"], 1U, 32U, counter)) return Error::InvalidShape;
        out.deviceLimit = static_cast<std::uint32_t>(counter);
    }
    const auto& traffic = value["traffic"];
    if (!exact(traffic, {"used_bytes", "limit_bytes", "device_used_bytes"}) ||
        !bounded(traffic["used_bytes"], 0U, MaxCounter, out.traffic.usedBytes) ||
        !bounded(traffic["device_used_bytes"], 0U, MaxCounter, out.traffic.deviceUsedBytes)) return Error::InvalidShape;
    if (!traffic["limit_bytes"].is_null()) {
        if (!bounded(traffic["limit_bytes"], 1U, MaxCounter, counter)) return Error::InvalidShape;
        out.traffic.limitBytes = counter;
    }
    return Error::None;
}
} // namespace

bool SignedSubscriptionSnapshot::metadataFreshAt(const std::chrono::system_clock::time_point now) const noexcept
{ return version > 0U && issuedAt < metadataExpiresAt && now >= issuedAt && now < metadataExpiresAt; }
bool SignedSubscriptionSnapshot::dataFreshAt(const std::chrono::system_clock::time_point now) const noexcept
{
    const auto boundary = subscriptionActionExpiresAt(*this);
    return metadataFreshAt(now) && boundary && now < *boundary &&
        (entitlementState != SubscriptionEntitlementState::Grace || now >= paidExpiresAt);
}
bool SubscriptionAcceptance::accepted() const noexcept
{ return snapshot.has_value() && error == Error::None; }
bool SubscriptionAcceptance::authenticated() const noexcept
{ return snapshot.has_value() && (error == Error::None || error == Error::Expired); }
ClientSubscriptionTrustService::ClientSubscriptionTrustService(SignedPolicyTrustService& trust, ClientSubscriptionPolicy policy)
    : trust_(trust), policy_(std::move(policy))
{
    if (!canonicalDevice(policy_.expectedDeviceId)) throw std::invalid_argument("invalid subscription device audience");
}
SubscriptionAcceptance ClientSubscriptionTrustService::acceptImpl(const std::string_view document, const SignedEnvelopeMode mode)
{
    if (document.size() > DocumentLimit) return {.error = Error::DocumentTooLarge};
    SignedSubscriptionSnapshot out;
    const SignedEnvelopeContract contract{.kind = "devour-subscription", .schema = 2U,
        .audience = policy_.expectedDeviceId, .locale = std::nullopt, .payloadFields = {"subscription"},
        .validatePayload = [&out](const Json& value) { return subscriptionShape(value, out); }};
    const auto result = trust_.acceptEnvelope(document, contract, mode);
    if (!result.authenticated()) return {.error = result.error};
    const auto& envelope = *result.envelope;
    out.version = envelope.version;
    out.audience = policy_.expectedDeviceId;
    out.issuedAt = envelope.issuedAt;
    out.metadataExpiresAt = envelope.expiresAt;
    out.consistency = consistencyOf(out);
    return {.snapshot = std::move(out), .error = result.error, .idempotent = result.idempotent};
}
SubscriptionAcceptance ClientSubscriptionTrustService::acceptSubscription(const std::string_view document)
{ return acceptImpl(document, SignedEnvelopeMode::FreshOnly); }
SubscriptionAcceptance ClientSubscriptionTrustService::acceptCachedSubscription(const std::string_view document)
{ return acceptImpl(document, SignedEnvelopeMode::AuthenticatedCache); }
std::optional<std::chrono::system_clock::time_point> subscriptionActionExpiresAt(const SignedSubscriptionSnapshot& value) noexcept
{
    if (value.version == 0U || value.issuedAt >= value.metadataExpiresAt ||
        value.consistency != SubscriptionConsistency::Consistent ||
        consistencyOf(value) != SubscriptionConsistency::Consistent) return std::nullopt;
    switch (value.entitlementState) {
    case SubscriptionEntitlementState::Active: return std::min(value.metadataExpiresAt, value.paidExpiresAt);
    case SubscriptionEntitlementState::Grace:
        if (value.graceUntil) return std::min(value.metadataExpiresAt, *value.graceUntil);
        return std::nullopt;
    case SubscriptionEntitlementState::Suspended: return value.metadataExpiresAt;
    }
    return std::nullopt;
}
bool isSafeSubscriptionRenewUrl(const std::string_view url) noexcept
{
    constexpr std::string_view prefix = "https://t.me/", query = "?start=topup";
    if (url.empty() || url.size() > 512U || !url.starts_with(prefix)) return false;
    const auto marker = url.find('?', prefix.size());
    if (marker == std::string_view::npos) return false;
    const auto bot = url.substr(prefix.size(), marker - prefix.size());
    if (bot.size() < 5U || bot.size() > 32U || !letter(bot.front()) ||
        !std::ranges::all_of(bot, [](const char c) { return letter(c) || digit(c) || c == '_'; }) ||
        !url.substr(marker).starts_with(query)) return false;
    const auto argument = url.substr(marker + query.size());
    return argument.size() <= 59U && std::ranges::all_of(argument,
        [](const char c) { return letter(c) || digit(c) || c == '_' || c == '-'; });
}
bool subscriptionRenewAllowed(const SignedSubscriptionSnapshot& snapshot, const std::string_view expectedAudience,
    const std::chrono::system_clock::time_point wallNow, const bool capturedMonotonicAuthorityFresh) noexcept
{
    return capturedMonotonicAuthorityFresh && canonicalDevice(expectedAudience) && snapshot.audience == expectedAudience &&
        snapshot.dataFreshAt(wallNow) && snapshot.renewUrl && isSafeSubscriptionRenewUrl(*snapshot.renewUrl);
}
std::string_view subscriptionEntitlementStateCode(const SubscriptionEntitlementState state) noexcept
{
    switch (state) {
    case SubscriptionEntitlementState::Active: return "active";
    case SubscriptionEntitlementState::Grace: return "grace";
    case SubscriptionEntitlementState::Suspended: return "suspended";
    }
    return "unknown";
}
} // namespace devour::client
