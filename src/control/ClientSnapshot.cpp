#include "control/ClientSnapshot.h"
#include "control/CommandCatalog.h"
#include "control/RuntimePresentationSnapshot.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>
#include <QStringList>
#include <iterator>
#include <limits>

namespace devour::control {
namespace {

template<typename T> struct Name { T value; const char* id; };
constexpr Name<Capability> CapabilityNames[] = {
    {Capability::Status, "status"}, {Capability::Events, "events"},
    {Capability::RuntimeStart, "runtime_start"}, {Capability::Accounts, "accounts"},
    {Capability::Activation, "activation"}, {Capability::Recovery, "recovery"},
    {Capability::KeyPool, "key_pool"}, {Capability::KeyImport, "key_import"},
    {Capability::KeyExport, "key_export"}, {Capability::Connect, "connect"},
    {Capability::Disconnect, "disconnect"}, {Capability::Reconnect, "reconnect"},
    {Capability::CancelOperation, "cancel_operation"}, {Capability::RouteSelection, "route_selection"},
    {Capability::ProtocolSelection, "protocol_selection"}, {Capability::Protection, "protection"},
    {Capability::ProtectionPause, "protection_pause"}, {Capability::ProtectionRelease, "protection_release"},
    {Capability::SplitSites, "split_sites"}, {Capability::SplitApplications, "split_applications"},
    {Capability::PhysicalLan, "physical_lan"}, {Capability::LocalNetworks, "local_networks"},
    {Capability::ProfileRenewal, "profile_renewal"}, {Capability::Logs, "logs"},
    {Capability::Diagnostics, "diagnostics"}, {Capability::UpdateDiscovery, "update_discovery"},
    {Capability::SystemMode, "system_mode"}, {Capability::ProxyMode, "proxy_mode"},
    {Capability::DesktopProxy, "desktop_proxy"}, {Capability::ProxyEnvironment, "proxy_environment"},
    {Capability::ServerProvisioning, "server_provisioning"}, {Capability::LanguagePreference, "language_preference"},
    {Capability::ReceiptContinuation, "receipt_continuation"}, {Capability::LogoutPersistence, "logout_persistence"},
    {Capability::BootPersistence, "boot_persistence"}, {Capability::UserProfileRecipient, "user_profile_recipient"},
};
constexpr Name<CapabilityReason> ReasonNames[] = {
    {CapabilityReason::None, "none"}, {CapabilityReason::BackendUnavailable, "backend_unavailable"},
    {CapabilityReason::PlatformUnsupported, "platform_unsupported"}, {CapabilityReason::NotImplemented, "not_implemented"},
    {CapabilityReason::AuthorizationRequired, "authorization_required"}, {CapabilityReason::StoreLocked, "store_locked"},
    {CapabilityReason::AgentUnavailable, "agent_unavailable"}, {CapabilityReason::EngineUnavailable, "engine_unavailable"},
    {CapabilityReason::OwnerConflict, "owner_conflict"}, {CapabilityReason::PolicyDenied, "policy_denied"},
    {CapabilityReason::RecipientRebindRequired, "recipient_rebind_required"},
    {CapabilityReason::SupervisorUnavailable, "supervisor_unavailable"},
    {CapabilityReason::CredentialSourceUnavailable, "credential_source_unavailable"},
    {CapabilityReason::SessionRequired, "session_required"},
};
constexpr Name<ConnectionState> StateNames[] = {
    {ConnectionState::Unknown, "unknown"}, {ConnectionState::Disconnected, "disconnected"},
    {ConnectionState::Selecting, "selecting"}, {ConnectionState::Connecting, "connecting"},
    {ConnectionState::Online, "online"}, {ConnectionState::Switching, "switching"},
    {ConnectionState::Degraded, "degraded"}, {ConnectionState::Cooldown, "cooldown"},
    {ConnectionState::OfflineProtected, "offline_protected"},
};
constexpr Name<ExecutionMode> ModeNames[] = {{ExecutionMode::System, "system"}, {ExecutionMode::Proxy, "proxy"}};
constexpr Name<Coverage> CoverageNames[] = {{Coverage::Unknown, "unknown"},
    {Coverage::FullDevice, "full_device"}, {Coverage::ProxyApplicationsOnly, "proxy_applications_only"}};
constexpr Name<ProtectionMode> ProtectionNames[] = {{ProtectionMode::Unknown, "unknown"},
    {ProtectionMode::Normal, "normal"}, {ProtectionMode::Strict, "strict"}, {ProtectionMode::NoBlocking, "no_blocking"}};
constexpr Name<LatencySource> LatencyNames[] = {{LatencySource::Unknown, "unknown"},
    {LatencySource::RuntimeProbe, "runtime_probe"}, {LatencySource::Engine, "engine"}};
constexpr Name<ProfileHealth> ProfileNames[] = {{ProfileHealth::Unknown, "unknown"}, {ProfileHealth::Valid, "valid"},
    {ProfileHealth::Expired, "expired"}, {ProfileHealth::Unavailable, "unavailable"},
    {ProfileHealth::StoreLocked, "store_locked"}, {ProfileHealth::RenewalRequired, "renewal_required"}};
constexpr Name<RenewalState> RenewalNames[] = {{RenewalState::Unknown, "unknown"}, {RenewalState::Idle, "idle"},
    {RenewalState::Pending, "pending"}, {RenewalState::Renewing, "renewing"},
    {RenewalState::RetryScheduled, "retry_scheduled"}, {RenewalState::Unavailable, "unavailable"}};
constexpr Name<ReserveState> ReserveNames[] = {{ReserveState::Unknown, "unknown"}, {ReserveState::Unavailable, "unavailable"},
    {ReserveState::Empty, "empty"}, {ReserveState::Preparing, "preparing"}, {ReserveState::Ready, "ready"},
    {ReserveState::Promoting, "promoting"}, {ReserveState::Failed, "failed"}};
constexpr Name<RuntimeSupervisor> SupervisorNames[] = {{RuntimeSupervisor::Unknown, "unknown"},
    {RuntimeSupervisor::OnDemand, "on_demand"}, {RuntimeSupervisor::UserManager, "user_manager"},
    {RuntimeSupervisor::ProvisionedSystem, "provisioned_system"}};

template<typename T, size_t N> QString nameOf(T value, const Name<T> (&names)[N])
{
    for (const auto& entry : names) if (entry.value == value) return QString::fromLatin1(entry.id);
    return {};
}
template<typename T, size_t N> bool parseName(const QString& id, const Name<T> (&names)[N], T* value)
{
    for (const auto& entry : names) if (id == QLatin1String(entry.id)) {
        if (value) *value = entry.value;
        return true;
    }
    return false;
}

bool unsignedValue(const QJsonValue& json, quint64* value)
{
    if (!json.isString()) return false;
    const QString text = json.toString();
    if (text.isEmpty() || text.size() > 20 || (text.size() > 1 && text.front() == QLatin1Char('0'))) return false;
    for (const QChar c : text) if (c < QLatin1Char('0') || c > QLatin1Char('9')) return false;
    bool ok = false;
    const auto number = text.toULongLong(&ok);
    if (ok) *value = number;
    return ok;
}

QJsonValue optionalNumber(const std::optional<quint64>& value)
{ return value ? QJsonValue(QString::number(*value)) : QJsonValue(QJsonValue::Null); }
QJsonValue optionalBoolean(const std::optional<bool>& value)
{ return value ? QJsonValue(*value) : QJsonValue(QJsonValue::Null); }
bool parseOptionalNumber(const QJsonValue& json, std::optional<quint64>* value)
{
    if (json.isNull()) { value->reset(); return true; }
    quint64 number = 0;
    if (!unsignedValue(json, &number)) return false;
    *value = number;
    return true;
}
bool parseOptionalBoolean(const QJsonValue& json, std::optional<bool>* value)
{
    if (json.isNull()) { value->reset(); return true; }
    if (!json.isBool()) return false;
    *value = json.toBool();
    return true;
}

bool identifier(const QJsonValue& json, QString* value, bool allowEmpty = false)
{
    if (!json.isString()) return false;
    const auto text = json.toString();
    if ((!allowEmpty && text.isEmpty()) || text.size() > 128) return false;
    for (const QChar c : text) {
        const ushort u = c.unicode();
        if (!((u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z') ||
            (u >= '0' && u <= '9') || u == '-' || u == '_' || u == '.' || u == ':')) return false;
    }
    *value = text;
    return true;
}

QString safeLabel(QString text)
{
    // Metadata is not an import source. Defense in depth for credential-shaped
    // operator labels; arbitrary opaque secrets cannot be detected from text.
    const auto folded = text.toCaseFolded();
    for (const auto& marker : {"://", "-----begin", "password=", "private_key=", "privatekey=", "token="})
        if (folded.contains(QLatin1String(marker))) return QStringLiteral("[redacted]");
    for (auto& c : text) if (c.unicode() < 0x20 || (c.unicode() >= 0x7f && c.unicode() <= 0x9f)) c = QChar(0xfffd);
    return text;
}

QJsonArray metadataJson(const QVector<MetadataItem>& items)
{
    QJsonArray result;
    for (const auto& item : items) result.append(QJsonObject{{"id", item.id}, {"label", safeLabel(item.label)}, {"selected", item.selected}});
    return result;
}

bool parseMetadata(const QJsonValue& value, QVector<MetadataItem>* items)
{
    if (!value.isArray() || value.toArray().size() > MaximumSnapshotListItems) return false;
    QSet<QString> ids;
    for (const auto& entry : value.toArray()) {
        if (!entry.isObject()) return false;
        const auto object = entry.toObject();
        MetadataItem item;
        if (!identifier(object.value("id"), &item.id) || ids.contains(item.id) ||
            !object.value("label").isString() || object.value("label").toString().size() > MaximumMetadataTextLength ||
            !object.value("selected").isBool()) return false;
        ids.insert(item.id);
        item.label = safeLabel(object.value("label").toString());
        item.selected = object.value("selected").toBool();
        items->append(item);
    }
    return true;
}

QJsonArray choicesJson(const QVector<RouteChoiceSnapshot>& choices)
{
    QJsonArray result;
    for (const auto& choice : choices) result.append(QJsonObject{{"id", choice.id}, {"label", safeLabel(choice.label)},
        {"selected", choice.selected}, {"available", choice.available}, {"reason", capabilityReasonId(choice.reason)},
        {"latency_ms", optionalNumber(choice.latencyMilliseconds)}, {"latency_source", nameOf(choice.latencySource, LatencyNames)}});
    return result;
}

bool parseChoices(const QJsonValue& value, QVector<RouteChoiceSnapshot>* choices)
{
    if (!value.isArray() || value.toArray().size() > MaximumSnapshotListItems) return false;
    QSet<QString> ids;
    for (const auto& entry : value.toArray()) {
        if (!entry.isObject()) return false;
        const auto object = entry.toObject();
        RouteChoiceSnapshot choice;
        if (!identifier(object.value("id"), &choice.id) || ids.contains(choice.id) ||
            !object.value("label").isString() || object.value("label").toString().size() > MaximumMetadataTextLength ||
            !object.value("selected").isBool() || !object.value("available").isBool() ||
            !object.value("reason").isString() || !parseCapabilityReasonId(object.value("reason").toString(), &choice.reason) ||
            !parseOptionalNumber(object.value("latency_ms"), &choice.latencyMilliseconds) ||
            !object.value("latency_source").isString() || !parseName(object.value("latency_source").toString(), LatencyNames, &choice.latencySource)) return false;
        choice.selected = object.value("selected").toBool();
        choice.available = object.value("available").toBool();
        if (choice.available != (choice.reason == CapabilityReason::None) ||
            (choice.latencyMilliseconds.has_value() != (choice.latencySource != LatencySource::Unknown))) return false;
        choice.label = safeLabel(object.value("label").toString());
        ids.insert(choice.id);
        choices->append(choice);
    }
    return true;
}

QJsonObject routeJson(const RouteSnapshot& route)
{ return {{"entry_id", route.entryId}, {"exit_id", route.exitId}, {"protocol", route.protocol}}; }
bool parseRoute(const QJsonValue& value, RouteSnapshot* route)
{
    if (!value.isObject()) return false;
    const auto object = value.toObject();
    return identifier(object.value("entry_id"), &route->entryId, true) && identifier(object.value("exit_id"), &route->exitId, true) &&
        identifier(object.value("protocol"), &route->protocol, true);
}

QJsonObject jsonUnchecked(const ClientSnapshot& s)
{
    QJsonArray caps;
    for (const auto& cap : s.capabilities) caps.append(QJsonObject{{"id", capabilityId(cap.capability)},
        {"available", cap.available}, {"reason", capabilityReasonId(cap.reason)}});
    QJsonArray operations;
    for (const auto& operation : s.pendingOperations) operations.append(QJsonObject{{"operation_id", operation.operationId},
        {"command", operation.command}, {"state", operation.state}});
    QJsonObject result{{"schema", ClientSnapshotSchema}, {"runtime_boot_id", s.runtimeBootId},
        {"sequence", QString::number(s.sequence)}, {"revision", QString::number(s.revision)},
        {"owner_epoch", QString::number(s.ownerEpoch)}, {"runtime_running", s.runtimeRunning},
        {"cached_metadata_stale", s.cachedMetadataStale}, {"connection_state", nameOf(s.connectionState, StateNames)},
        {"mode", nameOf(s.mode, ModeNames)}, {"coverage", nameOf(s.coverage, CoverageNames)},
        {"protection", QJsonObject{{"mode", nameOf(s.protectionMode, ProtectionNames)}, {"active", optionalBoolean(s.protectionActive)}}},
        {"desired_connected", s.desiredConnected},
        {"route", routeJson(s.route)},
        {"traffic", QJsonObject{{"received_bytes", optionalNumber(s.receivedBytes)},
            {"sent_bytes", optionalNumber(s.sentBytes)}, {"connected_seconds", optionalNumber(s.connectedSeconds)},
            {"received_bytes_per_second", optionalNumber(s.receivedBytesPerSecond)}, {"sent_bytes_per_second", optionalNumber(s.sentBytesPerSecond)},
            {"last_update_age_ms", optionalNumber(s.lastUpdateAgeMilliseconds)}}},
        {"profile", QJsonObject{{"health", nameOf(s.profile.health, ProfileNames)}, {"renewal", nameOf(s.profile.renewal, RenewalNames)},
            {"valid_until_unix_ms", optionalNumber(s.profile.validUntilUnixMilliseconds)}}},
        {"reserve", QJsonObject{{"state", nameOf(s.reserve.state, ReserveNames)}, {"route", routeJson(s.reserve.route)}}},
        {"lifetime", QJsonObject{{"supervisor", nameOf(s.lifetime.supervisor, SupervisorNames)},
            {"linger_enabled", optionalBoolean(s.lifetime.lingerEnabled)}, {"credential_source_unlocked", optionalBoolean(s.lifetime.credentialSourceUnlocked)},
            {"system_delegation", optionalBoolean(s.lifetime.systemDelegation)}}},
        {"accounts", metadataJson(s.accounts)}, {"keys", metadataJson(s.keys)},
        {"entries", choicesJson(s.entries)}, {"exits", choicesJson(s.exits)}, {"protocols", choicesJson(s.protocols)},
        {"capabilities", caps}, {"pending_operations", operations}};
    if (s.languageAvailable) result.insert("language", QJsonObject{{"available", true},
        {"language", s.language}, {"revision", QString::number(s.languageRevision)}});
    if(!s.presentation.isEmpty()) result.insert("presentation",s.presentation);
    return result;
}

bool parseSnapshot(const QJsonObject& o, ClientSnapshot* result)
{
    ClientSnapshot s;
    if (!o.value("schema").isDouble() || o.value("schema").toDouble() != ClientSnapshotSchema ||
        !identifier(o.value("runtime_boot_id"), &s.runtimeBootId, true) ||
        !unsignedValue(o.value("sequence"), &s.sequence) || !unsignedValue(o.value("revision"), &s.revision) ||
        !unsignedValue(o.value("owner_epoch"), &s.ownerEpoch)) return false;
    for (const auto* field : {"runtime_running", "cached_metadata_stale", "desired_connected"}) if (!o.value(field).isBool()) return false;
    s.runtimeRunning = o.value("runtime_running").toBool();
    s.cachedMetadataStale = o.value("cached_metadata_stale").toBool();
    s.desiredConnected = o.value("desired_connected").toBool();
    if (!o.value("connection_state").isString() || !parseName(o.value("connection_state").toString(), StateNames, &s.connectionState) ||
        !o.value("mode").isString() || !parseName(o.value("mode").toString(), ModeNames, &s.mode) ||
        !o.value("coverage").isString() || !parseName(o.value("coverage").toString(), CoverageNames, &s.coverage)) return false;
    if ((!s.runtimeRunning && s.connectionState != ConnectionState::Unknown) || (s.runtimeRunning && s.runtimeBootId.isEmpty()) ||
        (s.mode == ExecutionMode::Proxy && (s.coverage == Coverage::FullDevice))) return false;
    if (!o.value("protection").isObject() || !o.value("route").isObject() || !o.value("traffic").isObject()) return false;
    const auto protection = o.value("protection").toObject();
    if (!protection.value("mode").isString() || !parseName(protection.value("mode").toString(), ProtectionNames, &s.protectionMode) ||
        !parseOptionalBoolean(protection.value("active"), &s.protectionActive)) return false;
    if (s.mode == ExecutionMode::Proxy && s.protectionActive.value_or(false)) return false;
    if (!parseRoute(o.value("route"), &s.route)) return false;
    const auto traffic = o.value("traffic").toObject();
    if (!parseOptionalNumber(traffic.value("received_bytes"), &s.receivedBytes) || !parseOptionalNumber(traffic.value("sent_bytes"), &s.sentBytes) ||
        !parseOptionalNumber(traffic.value("connected_seconds"), &s.connectedSeconds) ||
        !parseOptionalNumber(traffic.value("received_bytes_per_second"), &s.receivedBytesPerSecond) ||
        !parseOptionalNumber(traffic.value("sent_bytes_per_second"), &s.sentBytesPerSecond) ||
        !parseOptionalNumber(traffic.value("last_update_age_ms"), &s.lastUpdateAgeMilliseconds)) return false;
    if (!o.value("profile").isObject() || !o.value("reserve").isObject() || !o.value("lifetime").isObject()) return false;
    const auto profile = o.value("profile").toObject();
    if (!profile.value("health").isString() || !parseName(profile.value("health").toString(), ProfileNames, &s.profile.health) ||
        !profile.value("renewal").isString() || !parseName(profile.value("renewal").toString(), RenewalNames, &s.profile.renewal) ||
        !parseOptionalNumber(profile.value("valid_until_unix_ms"), &s.profile.validUntilUnixMilliseconds)) return false;
    const auto reserve = o.value("reserve").toObject();
    if (!reserve.value("state").isString() || !parseName(reserve.value("state").toString(), ReserveNames, &s.reserve.state) ||
        !parseRoute(reserve.value("route"), &s.reserve.route)) return false;
    const auto lifetime = o.value("lifetime").toObject();
    if (!lifetime.value("supervisor").isString() || !parseName(lifetime.value("supervisor").toString(), SupervisorNames, &s.lifetime.supervisor) ||
        !parseOptionalBoolean(lifetime.value("linger_enabled"), &s.lifetime.lingerEnabled) ||
        !parseOptionalBoolean(lifetime.value("credential_source_unlocked"), &s.lifetime.credentialSourceUnlocked) ||
        !parseOptionalBoolean(lifetime.value("system_delegation"), &s.lifetime.systemDelegation)) return false;
    if (!parseMetadata(o.value("accounts"), &s.accounts) || !parseMetadata(o.value("keys"), &s.keys)) return false;
    if (!parseChoices(o.value("entries"), &s.entries) || !parseChoices(o.value("exits"), &s.exits) || !parseChoices(o.value("protocols"), &s.protocols)) return false;
    if (!o.value("capabilities").isArray() || o.value("capabilities").toArray().size() > static_cast<qsizetype>(std::size(CapabilityNames))) return false;
    QSet<QString> seenCaps;
    for (const auto& value : o.value("capabilities").toArray()) {
        if (!value.isObject()) return false;
        const auto cap = value.toObject();
        CapabilityStatus status;
        const auto id = cap.value("id").toString();
        if (!cap.value("id").isString() || !parseCapabilityId(id, &status.capability) || seenCaps.contains(id) ||
            !cap.value("available").isBool() || !cap.value("reason").isString() ||
            !parseCapabilityReasonId(cap.value("reason").toString(), &status.reason)) return false;
        status.available = cap.value("available").toBool();
        if (status.available != (status.reason == CapabilityReason::None)) return false;
        seenCaps.insert(id);
        s.capabilities.append(status);
    }
    if (!o.value("pending_operations").isArray() || o.value("pending_operations").toArray().size() > MaximumPendingOperations) return false;
    QSet<QString> operationIds;
    const QStringList states{"queued", "running", "outcome_unknown", "completed", "failed", "cancel_acknowledged"};
    for (const auto& value : o.value("pending_operations").toArray()) {
        if (!value.isObject()) return false;
        const auto object = value.toObject();
        PendingOperationSnapshot operation;
        if (!identifier(object.value("operation_id"), &operation.operationId) || operationIds.contains(operation.operationId) ||
            !identifier(object.value("command"), &operation.command) || !object.value("state").isString()) return false;
        const auto* descriptor = findCommand(operation.command);
        if (!descriptor || descriptor->effect != CommandEffect::Mutation) return false;
        operation.state = object.value("state").toString();
        if (!states.contains(operation.state)) return false;
        operationIds.insert(operation.operationId);
        s.pendingOperations.append(operation);
    }
    if (o.contains("language")) {
        if (!o.value("language").isObject()) return false;
        const auto language = o.value("language").toObject();
        if (!language.value("available").isBool() || !language.value("language").isString() ||
            !unsignedValue(language.value("revision"), &s.languageRevision)) return false;
        s.language = language.value("language").toString();
        if (!QStringList{"", "ru", "en", "de", "fr", "hi", "zh", "es"}.contains(s.language)) return false;
        s.languageAvailable = language.value("available").toBool();
    }
    if(o.contains("presentation") && (!o.value("presentation").isObject() ||
        !redactRuntimePresentation(o.value("presentation").toObject(),&s.presentation))) return false;
    *result = std::move(s);
    return true;
}

} // namespace

QString capabilityId(Capability value) { return nameOf(value, CapabilityNames); }
bool parseCapabilityId(const QString& id, Capability* value) { return parseName(id, CapabilityNames, value); }
QString capabilityReasonId(CapabilityReason value) { return nameOf(value, ReasonNames); }
bool parseCapabilityReasonId(const QString& id, CapabilityReason* value) { return parseName(id, ReasonNames, value); }
QVector<Capability> capabilityVocabulary()
{
    QVector<Capability> result;
    for (const auto& entry : CapabilityNames) result.append(entry.value);
    return result;
}

QJsonObject snapshotToJson(const ClientSnapshot& snapshot)
{
    ClientSnapshot checked;
    const auto candidate = jsonUnchecked(snapshot);
    if (!parseSnapshot(candidate, &checked)) return {};
    const auto redacted = jsonUnchecked(checked);
    return QJsonDocument(redacted).toJson(QJsonDocument::Compact).size() <= MaximumSerializedSnapshotBytes ? redacted : QJsonObject{};
}

bool snapshotFromJson(const QJsonObject& untrusted, ClientSnapshot* snapshot, QString* failureCode)
{
    ClientSnapshot parsed;
    const bool valid = QJsonDocument(untrusted).toJson(QJsonDocument::Compact).size() <= MaximumSerializedSnapshotBytes && parseSnapshot(untrusted, &parsed);
    if (failureCode) *failureCode = valid ? QString{} : QStringLiteral("invalid_snapshot");
    if (snapshot) *snapshot = valid ? std::move(parsed) : ClientSnapshot{};
    return valid;
}

bool redactSnapshot(const QJsonObject& untrusted, QJsonObject* redacted, QString* failureCode)
{
    ClientSnapshot parsed;
    const bool valid = snapshotFromJson(untrusted, &parsed, failureCode);
    if (redacted) *redacted = valid ? jsonUnchecked(parsed) : QJsonObject{};
    return valid;
}

} // namespace devour::control
