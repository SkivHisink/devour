#include "app/ClientDevicesContract.h"

#include <QByteArray>
#include <QChar>
#include <QRegularExpression>
#include <QStringDecoder>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <charconv>
#include <limits>
#include <ratio>
#include <set>

namespace devour::app {
namespace {
using Json = nlohmann::json;
using Error = client::SignedPolicyError;
constexpr std::uint64_t MaximumSafeInteger = 9'007'199'254'740'991ULL;

bool exact(const Json& value, std::initializer_list<std::string_view> fields)
{
    return value.is_object() && value.size() == fields.size() &&
        std::ranges::all_of(fields, [&](const auto field) { return value.contains(std::string(field)); });
}

bool integer(const Json& value, const std::uint64_t minimum, const std::uint64_t maximum,
    std::uint64_t& output)
{
    if (!value.is_number_integer() || (!value.is_number_unsigned() && value.get<std::int64_t>() < 0)) return false;
    output = value.get<std::uint64_t>();
    return output >= minimum && output <= maximum;
}

std::optional<std::chrono::system_clock::time_point> timestamp(const Json& value)
{
    if (!value.is_string()) return std::nullopt;
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() != 20U || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':' || text[19] != 'Z') return std::nullopt;
    const auto part = [&](const std::size_t offset, const std::size_t length) -> std::optional<unsigned> {
        const auto chars = std::string_view(text).substr(offset, length);
        if (!std::ranges::all_of(chars, [](char c) { return c >= '0' && c <= '9'; })) return std::nullopt;
        unsigned result = 0U;
        const auto parsed = std::from_chars(chars.data(), chars.data() + chars.size(), result);
        return parsed.ec == std::errc{} ? std::optional(result) : std::nullopt;
    };
    const auto year = part(0, 4), month = part(5, 2), day = part(8, 2), hour = part(11, 2), minute = part(14, 2), second = part(17, 2);
    if (!year || !month || !day || !hour || !minute || !second || *year == 0U || *hour > 23U || *minute > 59U || *second > 59U) return std::nullopt;
    const std::chrono::year_month_day date{std::chrono::year(static_cast<int>(*year)), std::chrono::month(*month), std::chrono::day(*day)};
    if (!date.ok()) return std::nullopt;
    // Promote before adding MSVC's 32-bit hours/minutes representations.
    const auto parsed = std::chrono::sys_seconds(std::chrono::sys_days(date)) +
        std::chrono::hours(*hour) + std::chrono::minutes(*minute) + std::chrono::seconds(*second);
    using Native = std::chrono::system_clock::duration;
    static_assert(std::ratio_less_equal_v<Native::period, std::chrono::seconds::period>);
    const auto seconds = parsed.time_since_epoch();
    if (seconds < std::chrono::ceil<std::chrono::seconds>(Native::min()) ||
        seconds > std::chrono::floor<std::chrono::seconds>(Native::max())) return std::nullopt;
    return std::chrono::system_clock::time_point(std::chrono::duration_cast<Native>(seconds));
}

bool nullableTimestamp(const Json& value, std::optional<std::chrono::system_clock::time_point>& result,
    const std::chrono::system_clock::time_point asOf)
{
    if (value.is_null()) { result.reset(); return true; }
    result = timestamp(value);
    return result && *result <= asOf;
}

bool nullableToken(const Json& value, const QRegularExpression& expression, std::optional<std::string>& result)
{
    if (value.is_null()) { result.reset(); return true; }
    if (!value.is_string()) return false;
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() > 32U || !std::ranges::all_of(text, [](unsigned char c) { return c < 128U; }) ||
        !expression.match(QString::fromLatin1(text.data(), static_cast<qsizetype>(text.size()))).hasMatch()) return false;
    result = text;
    return true;
}

bool shape(const Json& value, ClientDevicesSnapshot& output)
{
    std::uint64_t number = 0U;
    if (!integer(value.at("source_revision"), 0U, 0U, number) ||
        !integer(value.at("source_publication_version"), 0U, 0U, number)) return false;
    const auto& payload = value.at("devices");
    if (!exact(payload, {"as_of", "device_limit", "devices"})) return false;
    const auto issued = timestamp(value.at("issued_at")), asOf = timestamp(payload.at("as_of"));
    if (!issued || !asOf || *asOf > *issued || !integer(payload.at("device_limit"), 1U, 32U, number)) return false;
    output.asOf = *asOf; output.deviceLimit = static_cast<std::uint32_t>(number);
    const auto& rows = payload.at("devices");
    if (!rows.is_array() || rows.size() > 256U) return false;
    std::set<std::string> ids;
    static const QRegularExpression appVersion(QStringLiteral("\\A(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\.(0|[1-9][0-9]{0,5})\\z"));
    static const QRegularExpression osVersion(QStringLiteral("\\A[A-Za-z0-9][A-Za-z0-9._+-]{0,31}\\z"));
    for (const auto& row : rows) {
        if (!exact(row, {"id", "kind", "name_b64", "platform", "app_version", "os_version",
            "last_api_seen_at", "last_connected_at", "traffic", "can_rename", "can_revoke", "state"})) return false;
        ClientDeviceRow device;
        if (!row.at("id").is_string()) return false;
        device.id = row.at("id").get<std::string>();
        if (!canonicalClientDeviceId(device.id) || !ids.insert(device.id).second) return false;
        if (row.at("kind") == "devour") device.kind = ClientDeviceKind::Devour;
        else if (row.at("kind") == "subscription") device.kind = ClientDeviceKind::SubscriptionObservation;
        else return false;
        if (!row.at("name_b64").is_string()) return false;
        const auto& name64 = row.at("name_b64").get_ref<const std::string&>();
        if (name64.empty() || name64.size() > 172U) return false;
        const QByteArray encoded(name64.data(), static_cast<qsizetype>(name64.size()));
        const auto decoded = QByteArray::fromBase64Encoding(encoded, QByteArray::AbortOnBase64DecodingErrors);
        if (!decoded || decoded.decoded.size() > 128 || decoded.decoded.toBase64() != encoded) return false;
        const std::string rawName(decoded.decoded.constData(), static_cast<std::size_t>(decoded.decoded.size()));
        const auto name = normalizeClientDeviceName(std::string_view(rawName));
        if (!name || *name != rawName) return false;
        device.name = *name;
        if (!row.at("platform").is_string()) return false;
        device.platform = row.at("platform").get<std::string>();
        if (device.platform != "windows" && device.platform != "android" && device.platform != "ios" &&
            device.platform != "macos" && device.platform != "linux" && device.platform != "unknown") return false;
        if (!nullableToken(row.at("app_version"), appVersion, device.appVersion) ||
            !nullableToken(row.at("os_version"), osVersion, device.osVersion) ||
            !nullableTimestamp(row.at("last_api_seen_at"), device.lastApiSeenAt, *asOf) ||
            !nullableTimestamp(row.at("last_connected_at"), device.lastConnectedAt, *asOf)) return false;
        const auto& traffic = row.at("traffic");
        if (!traffic.is_null()) {
            ClientDeviceTraffic bytes;
            if (!exact(traffic, {"used", "total"}) || !integer(traffic.at("used"), 0U, MaximumSafeInteger, bytes.used)) return false;
            if (!traffic.at("total").is_null()) {
                if (!integer(traffic.at("total"), 0U, MaximumSafeInteger, number)) return false;
                bytes.total = number;
            }
            device.traffic = bytes;
        }
        if (!row.at("can_rename").is_boolean() || !row.at("can_revoke").is_boolean()) return false;
        device.canRename = row.at("can_rename").get<bool>(); device.canRevoke = row.at("can_revoke").get<bool>();
        if (row.at("state") == "active") device.state = ClientDeviceState::Active;
        else if (row.at("state") == "revoked") device.state = ClientDeviceState::Revoked;
        else if (row.at("state") == "observed") device.state = ClientDeviceState::Observed;
        else return false;
        if (device.kind == ClientDeviceKind::SubscriptionObservation) {
            if (device.state != ClientDeviceState::Observed || device.canRevoke || device.lastConnectedAt || device.traffic) return false;
        } else if (device.state == ClientDeviceState::Observed || (device.state == ClientDeviceState::Revoked && device.canRevoke)) return false;
        output.devices.push_back(std::move(device));
    }
    return true;
}
} // namespace

bool canonicalClientDeviceId(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[14] < '1' || value[14] > '8' ||
        (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b')) return false;
    for (std::size_t i = 0; i < value.size(); ++i) {
        if (i == 8U || i == 13U || i == 18U || i == 23U) { if (value[i] != '-') return false; }
        else if (!((value[i] >= '0' && value[i] <= '9') || (value[i] >= 'a' && value[i] <= 'f'))) return false;
    }
    return true;
}

std::optional<std::string> normalizeClientDeviceName(const QString& input)
{
    if (input.size() > 256) return std::nullopt;
    for (qsizetype i = 0; i < input.size(); ++i) {
        if (input.at(i).isHighSurrogate()) {
            if (++i >= input.size() || !input.at(i).isLowSurrogate()) return std::nullopt;
        } else if (input.at(i).isLowSurrogate()) return std::nullopt;
    }
    if (input.toUcs4().size() > 128) return std::nullopt;
    const auto name = input.normalized(QString::NormalizationForm_C);
    const auto points = name.toUcs4();
    if (points.empty() || points.size() > 32 || name.trimmed().isEmpty()) return std::nullopt;
    for (const auto point : points) {
        const auto category = QChar::category(static_cast<char32_t>(point));
        if (category == QChar::Other_Control || category == QChar::Other_Format || category == QChar::Other_Surrogate ||
            category == QChar::Other_PrivateUse || category == QChar::Other_NotAssigned ||
            category == QChar::Separator_Line || category == QChar::Separator_Paragraph) return std::nullopt;
    }
    const auto bytes = name.toUtf8();
    if (bytes.size() > 128) return std::nullopt;
    return std::string(bytes.constData(), static_cast<std::size_t>(bytes.size()));
}

std::optional<std::string> normalizeClientDeviceName(const std::string_view utf8)
{
    if (utf8.size() > 512U) return std::nullopt;
    // A complete display name is not a streaming chunk. Reject truncated
    // UTF-8 and preserve an initial BOM so the format-character rule rejects it.
    QStringDecoder decoder(QStringDecoder::Utf8,
        QStringConverter::Flag::Stateless | QStringConverter::Flag::ConvertInitialBom);
    const QString input = decoder(QByteArrayView(utf8.data(), static_cast<qsizetype>(utf8.size())));
    if (decoder.hasError()) return std::nullopt;
    return normalizeClientDeviceName(input);
}

std::optional<std::string> canonicalClientDeviceRenameBody(const std::string_view name)
{
    const auto normalized = normalizeClientDeviceName(name);
    if (!normalized) return std::nullopt;
    return Json{{"name", *normalized}}.dump(-1, ' ', true);
}

bool ClientDevicesSnapshot::freshAt(const std::chrono::system_clock::time_point now,
    const std::chrono::seconds maximumAge) const noexcept
{
    if (maximumAge <= std::chrono::seconds::zero() || maximumAge > std::chrono::hours(24) ||
        now < issuedAt || now >= expiresAt || now < asOf) return false;
    const auto current = std::chrono::floor<std::chrono::seconds>(now.time_since_epoch()).count();
    const auto previous = std::chrono::floor<std::chrono::seconds>(asOf.time_since_epoch()).count();
    return static_cast<std::uint64_t>(current) - static_cast<std::uint64_t>(previous) < static_cast<std::uint64_t>(maximumAge.count());
}

bool ClientDevicesAcceptance::accepted() const noexcept { return snapshot && error == Error::None; }
bool ClientDevicesAcceptance::authenticated() const noexcept { return snapshot && (error == Error::None || error == Error::Expired); }
bool ClientDeviceOperationAcceptance::accepted() const noexcept { return operation && error == Error::None; }

ClientDevicesAcceptance acceptClientDevices(const std::string_view document, client::SignedPolicyTrustService& trust,
    const std::string_view actor, const client::SignedEnvelopeMode mode,
    const std::optional<ClientDeviceRenameBinding>& rename)
{
    if (!canonicalClientDeviceId(actor)) return {.error = Error::WrongAudience};
    ClientDevicesSnapshot parsed;
    client::SignedEnvelopeContract contract{.kind = "devour-devices", .schema = 1U, .audience = std::string(actor),
        .payloadFields = {"devices"}, .validatePayload = [&](const Json& value) {
            if (!shape(value, parsed)) return Error::InvalidShape;
            if (rename) {
                const auto row = std::ranges::find(parsed.devices, rename->deviceId, &ClientDeviceRow::id);
                if (row == parsed.devices.end() || row->name != rename->name) return Error::InvalidShape;
            }
            return Error::None;
        }};
    const auto accepted = trust.acceptEnvelope(document, contract, mode);
    if (!accepted.authenticated()) return {.error = accepted.error};
    parsed.audience = std::string(actor); parsed.version = accepted.envelope->version;
    parsed.issuedAt = accepted.envelope->issuedAt; parsed.expiresAt = accepted.envelope->expiresAt;
    return {.snapshot = std::move(parsed), .error = accepted.error};
}

ClientDeviceOperationAcceptance acceptClientDeviceOperation(const std::string_view document,
    client::SignedPolicyTrustService& trust, const std::string_view actor, const std::string_view target,
    const std::string_view expectedOperation)
{
    if (!canonicalClientDeviceId(actor) || !canonicalClientDeviceId(target) ||
        (!expectedOperation.empty() && !canonicalClientDeviceId(expectedOperation))) return {.error = Error::WrongAudience};
    ClientDeviceOperation parsed;
    client::SignedEnvelopeContract contract{.kind = "devour-device-operation", .schema = 1U, .audience = std::string(actor),
        .payloadFields = {"operation"}, .validatePayload = [&](const Json& value) {
            std::uint64_t unused = 0U;
            if (!integer(value.at("source_revision"), 0U, 0U, unused) ||
                !integer(value.at("source_publication_version"), 0U, 0U, unused)) return Error::InvalidShape;
            const auto& operation = value.at("operation");
            if (!exact(operation, {"operation_id", "device_id", "state"}) ||
                !operation.at("operation_id").is_string() || !operation.at("device_id").is_string()) return Error::InvalidShape;
            parsed.operationId = operation.at("operation_id").get<std::string>();
            parsed.deviceId = operation.at("device_id").get<std::string>();
            if (!canonicalClientDeviceId(parsed.operationId) || parsed.deviceId != target ||
                (!expectedOperation.empty() && parsed.operationId != expectedOperation)) return Error::InvalidShape;
            if (operation.at("state") == "accepted") parsed.state = ClientDeviceOperationState::Accepted;
            else if (operation.at("state") == "completed") parsed.state = ClientDeviceOperationState::Completed;
            else return Error::InvalidShape;
            return Error::None;
        }};
    const auto accepted = trust.acceptEnvelope(document, contract);
    if (!accepted.accepted()) return {.error = accepted.error};
    parsed.audience = std::string(actor); parsed.version = accepted.envelope->version;
    parsed.issuedAt = accepted.envelope->issuedAt; parsed.expiresAt = accepted.envelope->expiresAt;
    return {.operation = std::move(parsed)};
}

} // namespace devour::app
