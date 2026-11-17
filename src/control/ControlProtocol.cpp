#include "control/ControlProtocol.h"
#include "control/CommandCatalog.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QSet>
#include <algorithm>
#include <cmath>
#include <limits>
#include <utility>

namespace devour::control {
namespace {

bool strictUtf8(const QByteArray& bytes)
{
    const auto* p = reinterpret_cast<const unsigned char*>(bytes.constData());
    const qsizetype size = bytes.size();
    for (qsizetype i = 0; i < size;) {
        const auto first = p[i++];
        if (first < 0x80) continue;
        unsigned codepoint = 0;
        int remaining = 0;
        unsigned minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) { remaining = 1; codepoint = first & 0x1f; minimum = 0x80; }
        else if (first >= 0xe0 && first <= 0xef) { remaining = 2; codepoint = first & 0x0f; minimum = 0x800; }
        else if (first >= 0xf0 && first <= 0xf4) { remaining = 3; codepoint = first & 0x07; minimum = 0x10000; }
        else return false;
        if (i + remaining > size) return false;
        while (remaining-- > 0) {
            const auto next = p[i++];
            if ((next & 0xc0) != 0x80) return false;
            codepoint = (codepoint << 6) | (next & 0x3f);
        }
        if (codepoint < minimum || codepoint > 0x10ffff || (codepoint >= 0xd800 && codepoint <= 0xdfff)) return false;
    }
    return !bytes.startsWith("\xef\xbb\xbf");
}

// QJsonDocument handles JSON syntax. This second bounded walk rejects duplicate
// keys (including escaped aliases) and pathological nesting before dispatch.
class JsonShape {
public:
    explicit JsonShape(const QByteArray& bytes) : bytes_(bytes) {}
    bool valid() { const bool ok = value(0); space(); return ok && offset_ == bytes_.size(); }
private:
    void space() { while (offset_ < bytes_.size() && (bytes_[offset_] == ' ' || bytes_[offset_] == '\r' || bytes_[offset_] == '\n' || bytes_[offset_] == '\t')) ++offset_; }
    bool take(char c) { space(); if (offset_ == bytes_.size() || bytes_[offset_] != c) return false; ++offset_; return true; }
    QByteArray stringToken()
    {
        space();
        if (offset_ >= bytes_.size() || bytes_[offset_] != '"') return {};
        const auto start = offset_++;
        while (offset_ < bytes_.size()) {
            const char c = bytes_[offset_++];
            if (c == '\\') { if (offset_ == bytes_.size()) return {}; ++offset_; }
            else if (c == '"') return bytes_.mid(start, offset_ - start);
        }
        return {};
    }
    bool value(int depth)
    {
        if (depth > 64) return false;
        space();
        if (offset_ >= bytes_.size()) return false;
        const char c = bytes_[offset_];
        if (c == '"') return !stringToken().isEmpty();
        if (c == '{') {
            ++offset_;
            QSet<QString> keys;
            space();
            if (offset_ < bytes_.size() && bytes_[offset_] == '}') { ++offset_; return true; }
            do {
                const auto token = stringToken();
                if (token.isEmpty()) return false;
                const auto parsed = QJsonDocument::fromJson(QByteArray("[") + token + ']');
                if (!parsed.isArray() || parsed.array().size() != 1) return false;
                const auto key = parsed.array().first().toString();
                if (keys.contains(key)) return false;
                keys.insert(key);
                if (!take(':') || !value(depth + 1)) return false;
                space();
                if (offset_ < bytes_.size() && bytes_[offset_] == '}') { ++offset_; return true; }
            } while (take(','));
            return false;
        }
        if (c == '[') {
            ++offset_;
            space();
            if (offset_ < bytes_.size() && bytes_[offset_] == ']') { ++offset_; return true; }
            do {
                if (!value(depth + 1)) return false;
                space();
                if (offset_ < bytes_.size() && bytes_[offset_] == ']') { ++offset_; return true; }
            } while (take(','));
            return false;
        }
        const auto start = offset_;
        while (offset_ < bytes_.size() && bytes_[offset_] != ',' && bytes_[offset_] != ']' && bytes_[offset_] != '}' &&
            bytes_[offset_] != ' ' && bytes_[offset_] != '\n' && bytes_[offset_] != '\r' && bytes_[offset_] != '\t') ++offset_;
        return offset_ > start;
    }
    const QByteArray& bytes_;
    qsizetype offset_{0};
};

bool onlyFields(const QJsonObject& object, const QStringList& fields)
{
    for (auto it = object.begin(); it != object.end(); ++it) if (!fields.contains(it.key())) return false;
    return true;
}

bool identifier(const QJsonValue& json, QString* value = nullptr)
{
    if (!json.isString()) return false;
    const auto text = json.toString();
    if (text.isEmpty() || text.size() > MaximumControlIdentifierLength) return false;
    for (const QChar c : text) {
        const ushort u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') || (u >= '0' && u <= '9') ||
            u == '-' || u == '_' || u == '.' || u == ':')) return false;
    }
    if (value) *value = text;
    return true;
}

bool unsignedValue(const QJsonValue& value, quint64* number)
{
    if (!value.isString()) return false;
    const auto text = value.toString();
    if (text.isEmpty() || text.size() > 20 || (text.size() > 1 && text.front() == QLatin1Char('0'))) return false;
    for (const QChar c : text) if (c < QLatin1Char('0') || c > QLatin1Char('9')) return false;
    bool ok = false;
    const auto parsed = text.toULongLong(&ok);
    if (ok) *number = parsed;
    return ok;
}

bool safeWorkflowText(const QString& text, qsizetype maximum, bool logText = false)
{
    if (text.size() > maximum || QString::fromUtf8(text.toUtf8()) != text) return false;
    for (const auto character : text) {
        const auto code = character.unicode();
        if ((code < 0x20 && !(logText && (code == '\n' || code == '\r' || code == '\t'))) ||
            (code >= 0x7f && code <= 0x9f)) return false;
    }
    return true;
}

bool safeWorkflowPayload(const QJsonValue& value, int depth, qsizetype& remaining)
{
    if (depth > 8 || --remaining < 0) return false;
    if (value.isObject()) {
        const auto object = value.toObject();
        for (auto it = object.begin(); it != object.end(); ++it) {
            if (!identifier(QJsonValue(it.key()))) return false;
            const auto key = it.key().toCaseFolded();
            const QStringList forbidden{"password", "private_key", "privatekey", "preshared_key", "secret",
                "credential", "invitation", "access_key", "accesskey", "refresh_token", "authorization",
                "transient_secret", "configuration", "config", "connection_url"};
            for (const auto& marker : forbidden) if (key.contains(marker)) return false;
            if (key == "confirmation_token" && !identifier(it.value())) return false;
            if (!safeWorkflowPayload(it.value(), depth + 1, remaining)) return false;
        }
        return true;
    }
    if (value.isArray()) {
        for (const auto& item : value.toArray()) if (!safeWorkflowPayload(item, depth + 1, remaining)) return false;
        return true;
    }
    if (value.isString()) return safeWorkflowText(value.toString(), 256 * 1024, true);
    if (value.isDouble()) return std::isfinite(value.toDouble()) && std::abs(value.toDouble()) <= 9007199254740991.0;
    return value.isNull() || value.isBool();
}

bool validWorkflow(const QJsonObject& workflow)
{
    const QStringList statuses{"completed", "pending", "rejected", "unavailable", "stale_revision", "not_found",
        "busy", "invalid_request", "outcome_unknown", "superseded", "confirmation_required"};
    quint64 revision{};
    if (workflow.size() != 5 || !onlyFields(workflow, {"status", "reason", "source", "revision", "payload"}) ||
        !workflow.value("status").isString() || !statuses.contains(workflow.value("status").toString()) ||
        !workflow.value("reason").isString() || !safeWorkflowText(workflow.value("reason").toString(), 1024) ||
        !workflow.value("source").isString() || !safeWorkflowText(workflow.value("source").toString(), 1024) ||
        !unsignedValue(workflow.value("revision"), &revision) || !workflow.value("payload").isObject()) return false;
    if (workflow.value("status") == QJsonValue("unavailable") &&
        (workflow.value("reason").toString().isEmpty() || workflow.value("source").toString().isEmpty())) return false;
    qsizetype remaining = 4096;
    return safeWorkflowPayload(workflow.value("payload"), 0, remaining);
}

bool version(const QJsonObject& object)
{ return object.value("schema").isDouble() && object.value("schema").toDouble() == ControlSchemaVersion; }

ControlError checkFrameJson(const QByteArray& payload, QJsonObject* object)
{
    if (!strictUtf8(payload)) return ControlError::InvalidUtf8;
    QJsonParseError error;
    const auto document = QJsonDocument::fromJson(payload, &error);
    if (error.error != QJsonParseError::NoError || !document.isObject() || !JsonShape(payload).valid()) return ControlError::InvalidJson;
    *object = document.object();
    return ControlError::None;
}

} // namespace

QString controlErrorCode(ControlError error)
{
    switch (error) {
    case ControlError::None: return "ok";
    case ControlError::MalformedFrame: return "malformed_frame";
    case ControlError::FrameTooLarge: return "frame_too_large";
    case ControlError::InvalidUtf8: return "invalid_utf8";
    case ControlError::InvalidJson: return "invalid_json";
    case ControlError::InvalidEnvelope: return "invalid_envelope";
    case ControlError::VersionMismatch: return "version_mismatch";
    case ControlError::HandshakeRequired: return "handshake_required";
    case ControlError::HandshakeAlreadyComplete: return "handshake_already_complete";
    case ControlError::InvalidRequest: return "invalid_request";
    case ControlError::UnsupportedCommand: return "unsupported_command";
    case ControlError::UnsupportedCapability: return "unsupported_capability";
    case ControlError::RevisionConflict: return "revision_conflict";
    case ControlError::DeadlineExceeded: return "deadline_exceeded";
    case ControlError::ResyncRequired: return "resync_required";
    case ControlError::AuthorizationRequired: return "authorization_required";
    case ControlError::StoreLocked: return "store_locked";
    case ControlError::ActivationUnavailable: return "activation_unavailable";
    case ControlError::OwnerConflict: return "owner_conflict";
    case ControlError::Busy: return "busy";
    case ControlError::PolicyDenied: return "policy_denied";
    case ControlError::NotFound: return "not_found";
    case ControlError::ProvisioningRequired: return "provisioning_required";
    case ControlError::OperationalFailure: return "operational_failure";
    case ControlError::OutcomeUnknown: return "outcome_unknown";
    case ControlError::BatchLimitExceeded: return "batch_limit_exceeded";
    case ControlError::ParameterMismatch: return "parameter_mismatch";
    case ControlError::AdmissionDenied: return "admission_denied";
    case ControlError::ReceiptMismatch: return "receipt_mismatch";
    case ControlError::LedgerFull: return "ledger_full";
    case ControlError::Revoked: return "revoked";
    case ControlError::InvalidTransition: return "invalid_transition";
    case ControlError::InternalError: return "internal_error";
    }
    return "internal_error";
}

int controlErrorExitCode(ControlError error)
{
    switch (error) {
    case ControlError::None: return 0;
    case ControlError::InternalError: return 1;
    case ControlError::MalformedFrame: case ControlError::FrameTooLarge: case ControlError::InvalidUtf8:
    case ControlError::InvalidJson: case ControlError::InvalidEnvelope: case ControlError::InvalidRequest:
    case ControlError::HandshakeRequired: case ControlError::HandshakeAlreadyComplete: return 2;
    case ControlError::BatchLimitExceeded: return 2;
    case ControlError::DeadlineExceeded: case ControlError::OutcomeUnknown: case ControlError::ResyncRequired: return 3;
    case ControlError::AuthorizationRequired: case ControlError::StoreLocked: return 4;
    case ControlError::ActivationUnavailable: return 5;
    case ControlError::OwnerConflict: case ControlError::Busy: case ControlError::RevisionConflict:
    case ControlError::ParameterMismatch: case ControlError::LedgerFull: case ControlError::Revoked:
    case ControlError::InvalidTransition: return 6;
    case ControlError::AdmissionDenied: return 9;
    case ControlError::ReceiptMismatch: return 3;
    case ControlError::UnsupportedCommand: case ControlError::UnsupportedCapability: case ControlError::VersionMismatch: return 7;
    case ControlError::OperationalFailure: return 8;
    case ControlError::PolicyDenied: return 9;
    case ControlError::NotFound: return 10;
    case ControlError::ProvisioningRequired: return 11;
    }
    return 1;
}

QJsonObject errorEnvelope(const QString& requestId, ControlError error, const QString& operationId)
{
    // Never echo malformed input, parameters, exception messages or secret text.
    QJsonObject result{{"schema", ControlSchemaVersion}, {"type", "response"},
        {"request_id", identifier(QJsonValue(requestId)) ? requestId : QString{}},
        {"ok", error == ControlError::None}, {"error_code", controlErrorCode(error)}, {"exit_code", controlErrorExitCode(error)}};
    if (identifier(QJsonValue(operationId))) result.insert("operation_id", operationId);
    return result;
}

QJsonObject snapshotResponseEnvelope(const QString& requestId, const ClientSnapshot& snapshot)
{
    if (!identifier(QJsonValue(requestId))) return {};
    const auto projection = snapshotToJson(snapshot);
    if (projection.isEmpty()) return {};
    auto response = errorEnvelope(requestId, ControlError::None);
    response.insert("snapshot", projection);
    return QJsonDocument(response).toJson(QJsonDocument::Compact).size() <= MaximumControlFrameBytes ? response : QJsonObject{};
}

QJsonObject operationResponseEnvelope(const QString& requestId, const QString& runtimeBootId,
    quint64 sequence, quint64 revision, quint64 ownerEpoch, const PendingOperationSnapshot& operation)
{
    const auto* descriptor = findCommand(operation.command);
    const QStringList states{"queued", "running", "outcome_unknown", "completed", "failed", "cancel_acknowledged"};
    if (!identifier(QJsonValue(requestId)) || !identifier(QJsonValue(runtimeBootId)) ||
        !identifier(QJsonValue(operation.operationId)) || !descriptor || descriptor->effect != CommandEffect::Mutation ||
        !states.contains(operation.state)) return {};
    auto response = errorEnvelope(requestId, ControlError::None, operation.operationId);
    response.insert("runtime_boot_id", runtimeBootId);
    response.insert("sequence", QString::number(sequence));
    response.insert("revision", QString::number(revision));
    response.insert("owner_epoch", QString::number(ownerEpoch));
    response.insert("operation", QJsonObject{{"operation_id", operation.operationId}, {"command", operation.command}, {"state", operation.state}});
    return QJsonDocument(response).toJson(QJsonDocument::Compact).size() <= MaximumControlFrameBytes ? response : QJsonObject{};
}

QJsonObject workflowResponseEnvelope(const QString& requestId, const QString& command,
    const QString& runtimeBootId, quint64 sequence, quint64 revision, quint64 ownerEpoch,
    const QJsonObject& workflow, const QString& operationId)
{
    const auto* descriptor = findCommand(command);
    if (!identifier(QJsonValue(requestId)) || !identifier(QJsonValue(runtimeBootId)) || !descriptor ||
        descriptor->effect == CommandEffect::LocalPresentation || !validWorkflow(workflow) ||
        (!operationId.isEmpty() && !identifier(QJsonValue(operationId))) ||
        (descriptor->effect == CommandEffect::Mutation && operationId.isEmpty()) ||
        (descriptor->effect == CommandEffect::ReadOnly && !operationId.isEmpty())) return {};
    auto response = errorEnvelope(requestId, ControlError::None, operationId);
    response.insert("command", command);
    response.insert("runtime_boot_id", runtimeBootId);
    response.insert("sequence", QString::number(sequence));
    response.insert("revision", QString::number(revision));
    response.insert("owner_epoch", QString::number(ownerEpoch));
    response.insert("workflow", workflow);
    return QJsonDocument(response).toJson(QJsonDocument::Compact).size() <= MaximumControlFrameBytes ? response : QJsonObject{};
}

bool workflowResponseFromJson(const QJsonObject& envelope, QJsonObject* workflow)
{
    if (workflow) *workflow = {};
    quint64 sequence{}, revision{}, ownerEpoch{};
    if (!unsignedValue(envelope.value("sequence"), &sequence) || !unsignedValue(envelope.value("revision"), &revision) ||
        !unsignedValue(envelope.value("owner_epoch"), &ownerEpoch) || !envelope.value("workflow").isObject()) return false;
    const auto canonical = workflowResponseEnvelope(envelope.value("request_id").toString(), envelope.value("command").toString(),
        envelope.value("runtime_boot_id").toString(), sequence, revision, ownerEpoch,
        envelope.value("workflow").toObject(), envelope.value("operation_id").toString());
    if (canonical.isEmpty() || canonical != envelope) return false;
    if (workflow) *workflow = envelope.value("workflow").toObject();
    return true;
}

QByteArray encodeControlFrame(const QJsonObject& envelope, ControlError* error)
{
    if (error) *error = ControlError::None;
    const auto payload = QJsonDocument(envelope).toJson(QJsonDocument::Compact);
    if (payload.size() > MaximumControlFrameBytes) { if (error) *error = ControlError::FrameTooLarge; return {}; }
    QJsonObject checked;
    const auto validation = checkFrameJson(payload, &checked);
    if (validation != ControlError::None) { if (error) *error = validation; return {}; }
    const auto size = static_cast<quint32>(payload.size());
    QByteArray frame(4, '\0');
    for (int i = 0; i < 4; ++i) frame[i] = static_cast<char>((size >> (24 - 8 * i)) & 0xff);
    frame.append(payload);
    return frame;
}

QVector<QJsonObject> ControlFrameDecoder::append(const QByteArray& input)
{
    QVector<QJsonObject> result;
    if (error_ != ControlError::None) return result;
    if (input.size() > static_cast<qsizetype>(MaximumControlFrameBytes) + 4) {
        error_ = ControlError::BatchLimitExceeded;
        buffered_.clear();
        return result;
    }
    qsizetype offset = 0;
    while (offset < input.size()) {
        const qsizetype required = haveHeader_ ? static_cast<qsizetype>(expectedBytes_) : 4;
        const auto count = std::min(required - buffered_.size(), input.size() - offset);
        buffered_.append(input.constData() + offset, count);
        offset += count;
        if (buffered_.size() < required) break;
        if (!haveHeader_) {
            quint32 length = 0;
            for (int i = 0; i < 4; ++i) length = (length << 8) | static_cast<unsigned char>(buffered_[i]);
            buffered_.clear();
            if (length == 0) { error_ = ControlError::MalformedFrame; break; }
            if (length > MaximumControlFrameBytes) { error_ = ControlError::FrameTooLarge; break; }
            expectedBytes_ = length;
            haveHeader_ = true;
        } else {
            QJsonObject object;
            error_ = checkFrameJson(buffered_, &object);
            buffered_.clear();
            haveHeader_ = false;
            expectedBytes_ = 0;
            if (error_ != ControlError::None) break;
            if (result.size() == MaximumControlFramesPerAppend) {
                error_ = ControlError::BatchLimitExceeded;
                result.clear();
                break;
            }
            result.append(object);
        }
    }
    // One supplied transport batch is atomic. A valid command followed by an
    // invalid frame must never escape to enqueue before the peer is rejected.
    if (error_ != ControlError::None) {
        result.clear();
        buffered_.clear();
        expectedBytes_ = 0;
        haveHeader_ = false;
    }
    return result;
}

ControlError ControlFrameDecoder::finish()
{
    if (error_ == ControlError::None && (haveHeader_ || !buffered_.isEmpty())) {
        error_ = ControlError::MalformedFrame;
        buffered_.clear();
    }
    return error_;
}

void ControlFrameDecoder::reset()
{ buffered_.clear(); expectedBytes_ = 0; haveHeader_ = false; error_ = ControlError::None; }

SensitiveInput::SensitiveInput(QByteArray bytes) : bytes_(std::move(bytes)) { bytes_.detach(); }
SensitiveInput::~SensitiveInput() { clear(); }
SensitiveInput::SensitiveInput(SensitiveInput&& other) noexcept : bytes_(std::move(other.bytes_)) { other.bytes_.clear(); }
SensitiveInput& SensitiveInput::operator=(SensitiveInput&& other) noexcept
{
    if (this != &other) { clear(); bytes_ = std::move(other.bytes_); other.bytes_.clear(); }
    return *this;
}
void SensitiveInput::clear()
{
    // Volatile writes avoid optimizing away the overwrite of this owned buffer.
    if (!bytes_.isEmpty()) {
        volatile char* p = bytes_.data();
        for (qsizetype i = 0; i < bytes_.size(); ++i) p[i] = 0;
    }
    bytes_.clear();
}

QJsonObject safeRequestMetadata(const ControlRequest& request)
{
    QJsonObject metadata{{"schema", ControlSchemaVersion}, {"type", "request_metadata"},
        {"request_id", identifier(QJsonValue(request.requestId)) ? request.requestId : QString{}},
        {"command", findCommand(request.command) ? request.command : QString{}},
        {"expected_revision", QString::number(request.expectedRevision)}};
    if (identifier(QJsonValue(request.operationId))) metadata.insert("operation_id", request.operationId);
    return metadata;
}

ControlSession::ControlSession(QVector<Capability> availableCapabilities)
    : availableCapabilities_(std::move(availableCapabilities)) {}

ControlError ControlSession::negotiate(const QJsonObject& hello, QJsonObject* reply)
{
    if (reply) *reply = {};
    if (negotiated_) return ControlError::HandshakeAlreadyComplete;
    if (!version(hello)) return ControlError::VersionMismatch;
    if (!onlyFields(hello, {"schema", "type", "request_id", "versions", "capabilities"}) ||
        hello.value("type") != QJsonValue("hello") || !identifier(hello.value("request_id")) ||
        !hello.value("versions").isArray() || hello.value("versions").toArray().isEmpty() ||
        hello.value("versions").toArray().size() > 16 || !hello.value("capabilities").isArray() ||
        hello.value("capabilities").toArray().size() > MaximumSnapshotListItems) return ControlError::InvalidEnvelope;
    bool offeredV1 = false;
    QSet<int> versions;
    for (const auto& offered : hello.value("versions").toArray()) {
        const auto number = offered.toDouble(-1);
        if (!offered.isDouble() || number < 1 || number > 65535 || number != std::floor(number) || versions.contains(static_cast<int>(number)))
            return ControlError::InvalidEnvelope;
        versions.insert(static_cast<int>(number));
        offeredV1 = offeredV1 || number == ControlSchemaVersion;
    }
    if (!offeredV1) return ControlError::VersionMismatch;
    QSet<QString> seen;
    QVector<Capability> selected;
    QJsonArray capabilities;
    for (const auto& offered : hello.value("capabilities").toArray()) {
        if (!identifier(offered) || seen.contains(offered.toString())) return ControlError::InvalidEnvelope;
        seen.insert(offered.toString());
        Capability capability;
        // Unknown optional capabilities can be offered by a newer frontend;
        // only the known intersection is ever admitted for requests.
        if (parseCapabilityId(offered.toString(), &capability) && availableCapabilities_.contains(capability)) {
            selected.append(capability);
            capabilities.append(capabilityId(capability));
        }
    }
    negotiatedCapabilities_ = std::move(selected);
    negotiated_ = true;
    if (reply) *reply = {{"schema", ControlSchemaVersion}, {"type", "hello_reply"},
        {"request_id", hello.value("request_id")}, {"selected_version", ControlSchemaVersion},
        {"maximum_frame_bytes", static_cast<int>(MaximumControlFrameBytes)},
        {"maximum_secret_input_bytes", static_cast<int>(MaximumSecretInputBytes)}, {"capabilities", capabilities}};
    return ControlError::None;
}

ControlError ControlSession::acceptRequest(const QJsonObject& envelope, quint64 currentRevision,
    qint64 nowUnixMs, ControlRequest* request, RequestRevisionPolicy revisionPolicy) const
{
    if (request) *request = ControlRequest{};
    if (!negotiated_) return ControlError::HandshakeRequired;
    if (!version(envelope)) return ControlError::VersionMismatch;
    if (!onlyFields(envelope, {"schema", "type", "request_id", "operation_id", "expected_revision", "deadline_unix_ms",
            "command", "parameters", "transient_secret", "confirmation_token", "confirmation_review"}) || envelope.value("type") != QJsonValue("request") ||
        !identifier(envelope.value("request_id")) || !identifier(envelope.value("command")) ||
        !envelope.value("parameters").isObject()) return ControlError::InvalidRequest;
    ControlRequest parsed;
    parsed.requestId = envelope.value("request_id").toString();
    parsed.command = envelope.value("command").toString();
    if (!unsignedValue(envelope.value("expected_revision"), &parsed.expectedRevision)) return ControlError::InvalidRequest;
    const auto deadline = envelope.value("deadline_unix_ms");
    const auto number = deadline.toDouble(-1);
    if (!deadline.isDouble() || !std::isfinite(number) || number <= 0 || number > 9007199254740991.0 || number != std::floor(number))
        return ControlError::InvalidRequest;
    parsed.deadlineUnixMs = static_cast<qint64>(number);
    const auto* descriptor = findCommand(parsed.command);
    if (!descriptor || descriptor->effect == CommandEffect::LocalPresentation) return ControlError::UnsupportedCommand;
    if (envelope.contains("operation_id")) {
        if (!identifier(envelope.value("operation_id"), &parsed.operationId)) return ControlError::InvalidRequest;
    }
    if (descriptor->effect == CommandEffect::Mutation && parsed.operationId.isEmpty()) return ControlError::InvalidRequest;
    if (descriptor->effect == CommandEffect::ReadOnly && !parsed.operationId.isEmpty()) return ControlError::InvalidRequest;
    parsed.parameters = envelope.value("parameters").toObject();
    if (!validateCommandParameters(*descriptor, parsed.parameters)) return ControlError::InvalidRequest;
    if (envelope.contains("confirmation_review")) {
        if (envelope.value("confirmation_review") != QJsonValue(true) || !descriptor->confirmationRequired)
            return ControlError::InvalidRequest;
        parsed.confirmationReview = true;
    }
    if (envelope.contains("confirmation_token")) {
        if (!descriptor->confirmationRequired || parsed.confirmationReview ||
            !identifier(envelope.value("confirmation_token"), &parsed.confirmationToken)) return ControlError::InvalidRequest;
    }
    if (envelope.contains("transient_secret")) {
        if (descriptor->secretInput != SecretInputPolicy::PrivateInput || !envelope.value("transient_secret").isString()) return ControlError::InvalidRequest;
        auto bytes = envelope.value("transient_secret").toString().toUtf8();
        if (bytes.isEmpty() || bytes.size() > MaximumSecretInputBytes || bytes.contains('\0')) return ControlError::InvalidRequest;
        parsed.sensitiveInput = SensitiveInput(std::move(bytes));
    }
    // Private prompting/file consumption happens in the frontend BEFORE an RPC;
    // the daemon never reads a terminal or guesses an alternate secret source.
    if (descriptor->secretInput == SecretInputPolicy::PrivateInput && parsed.sensitiveInput.empty() &&
        !(parsed.command == "local-networks.join" && parsed.parameters.contains("network_id"))) return ControlError::InvalidRequest;
    if (!negotiatedCapabilities_.contains(descriptor->capability)) return ControlError::UnsupportedCapability;
    if (parsed.deadlineUnixMs <= nowUnixMs) return ControlError::DeadlineExceeded;
    // A4 compares exact operation identity before revision CAS. The typed adapter
    // must preserve that replay ordering; this syntax layer grants no authority.
    if (revisionPolicy == RequestRevisionPolicy::RequireCurrent &&
        descriptor->effect == CommandEffect::Mutation && parsed.expectedRevision != currentRevision)
        return ControlError::RevisionConflict;
    if (request) *request = std::move(parsed);
    return ControlError::None;
}

void ControlEventCursor::resnapshot(const ClientSnapshot& snapshot)
{
    needsResnapshot_ = snapshotToJson(snapshot).isEmpty() || !snapshot.runtimeRunning;
    if (needsResnapshot_) return;
    bootId_ = snapshot.runtimeBootId;
    sequence_ = snapshot.sequence;
    revision_ = snapshot.revision;
    ownerEpoch_ = snapshot.ownerEpoch;
}

ControlError ControlEventCursor::accept(const QJsonObject& event)
{
    if (needsResnapshot_) return ControlError::ResyncRequired;
    auto requireSnapshot = [&](ControlError error) { needsResnapshot_ = true; return error; };
    if (!version(event)) return requireSnapshot(ControlError::VersionMismatch);
    if (!onlyFields(event, {"schema", "type", "runtime_boot_id", "sequence", "revision", "owner_epoch", "kind", "payload"}) ||
        event.value("type") != QJsonValue("event") || !identifier(event.value("runtime_boot_id")) ||
        !event.value("kind").isString() || !event.value("payload").isObject()) return requireSnapshot(ControlError::InvalidEnvelope);
    quint64 sequence = 0, revision = 0, ownerEpoch = 0;
    if (!unsignedValue(event.value("sequence"), &sequence) || !unsignedValue(event.value("revision"), &revision) ||
        !unsignedValue(event.value("owner_epoch"), &ownerEpoch)) return requireSnapshot(ControlError::InvalidEnvelope);
    if (event.value("runtime_boot_id").toString() != bootId_ || sequence_ == std::numeric_limits<quint64>::max() ||
        sequence != sequence_ + 1 || revision < revision_ || ownerEpoch < ownerEpoch_ || event.value("kind") == QJsonValue("resync_required"))
        return requireSnapshot(ControlError::ResyncRequired);
    const auto kind = event.value("kind").toString();
    if (kind != "snapshot" && kind != "operation") return requireSnapshot(ControlError::InvalidEnvelope);
    if (kind == "snapshot") {
        ClientSnapshot snapshot;
        if (!snapshotFromJson(event.value("payload").toObject(), &snapshot) || snapshot.runtimeBootId != bootId_ ||
            snapshot.sequence != sequence || snapshot.revision != revision || snapshot.ownerEpoch != ownerEpoch ||
            event.value("payload").toObject() != snapshotToJson(snapshot))
            return requireSnapshot(ControlError::InvalidEnvelope);
    } else {
        const auto payload = event.value("payload").toObject();
        const QStringList states{"queued", "running", "outcome_unknown", "completed", "failed", "cancel_acknowledged"};
        const auto* descriptor = findCommand(payload.value("command").toString());
        if (!onlyFields(payload, {"operation_id", "command", "state"}) || !identifier(payload.value("operation_id")) ||
            !identifier(payload.value("command")) || !descriptor || descriptor->effect != CommandEffect::Mutation ||
            !payload.value("state").isString() || !states.contains(payload.value("state").toString()))
            return requireSnapshot(ControlError::InvalidEnvelope);
    }
    sequence_ = sequence;
    revision_ = revision;
    ownerEpoch_ = ownerEpoch;
    return ControlError::None;
}

FrontendShutdownDisposition frontendShutdownDisposition(FrontendExitReason)
{ return FrontendShutdownDisposition::Detach; }

} // namespace devour::control
