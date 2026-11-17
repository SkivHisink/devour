#pragma once

#include <QJsonObject>
#include <QString>
#include <QVector>
#include <QtGlobal>
#include <optional>

namespace devour::control {

inline constexpr int ClientSnapshotSchema = 1;
inline constexpr qsizetype MaximumSnapshotListItems = 512;
inline constexpr qsizetype MaximumMetadataTextLength = 1024;
inline constexpr qsizetype MaximumRedactedLogEvents = 2000;
inline constexpr qsizetype MaximumPendingOperations = 128;
// Reserve 4 KiB inside the 1 MiB control frame for response/event envelopes.
inline constexpr qsizetype MaximumSerializedSnapshotBytes = 1024 * 1024 - 4096;

// These are product capabilities, never arbitrary privileged-agent command IDs.
enum class Capability {
    Status, Events, RuntimeStart, Accounts, Activation, Recovery, KeyPool,
    KeyImport, KeyExport, Connect, Disconnect, Reconnect, CancelOperation,
    RouteSelection, ProtocolSelection, Protection, ProtectionPause,
    ProtectionRelease, SplitSites, SplitApplications, PhysicalLan,
    LocalNetworks, ProfileRenewal, Logs, Diagnostics, UpdateDiscovery,
    SystemMode, ProxyMode, DesktopProxy, ProxyEnvironment, ServerProvisioning,
    LanguagePreference, ReceiptContinuation, LogoutPersistence, BootPersistence,
    UserProfileRecipient,
};

enum class CapabilityReason {
    None, BackendUnavailable, PlatformUnsupported, NotImplemented,
    AuthorizationRequired, StoreLocked, AgentUnavailable, EngineUnavailable,
    OwnerConflict, PolicyDenied, RecipientRebindRequired,
    SupervisorUnavailable, CredentialSourceUnavailable, SessionRequired,
};

QString capabilityId(Capability value);
bool parseCapabilityId(const QString& id, Capability* value);
QString capabilityReasonId(CapabilityReason value);
bool parseCapabilityReasonId(const QString& id, CapabilityReason* value);
QVector<Capability> capabilityVocabulary();

struct CapabilityStatus {
    Capability capability{Capability::Status};
    bool available{false};
    CapabilityReason reason{CapabilityReason::BackendUnavailable};
};

enum class ConnectionState { Unknown, Disconnected, Selecting, Connecting, Online,
    Switching, Degraded, Cooldown, OfflineProtected };
enum class ExecutionMode { System, Proxy };
enum class Coverage { Unknown, FullDevice, ProxyApplicationsOnly };
enum class ProtectionMode { Unknown, Normal, Strict, NoBlocking };

struct MetadataItem {
    QString id;
    QString label;
    bool selected{false};
};

struct RouteSnapshot {
    QString entryId;
    QString exitId;
    QString protocol;
};

enum class LatencySource { Unknown, RuntimeProbe, Engine };
struct RouteChoiceSnapshot {
    QString id;
    QString label;
    bool selected{false};
    bool available{false};
    CapabilityReason reason{CapabilityReason::BackendUnavailable};
    std::optional<quint64> latencyMilliseconds;
    LatencySource latencySource{LatencySource::Unknown};
};

enum class ProfileHealth { Unknown, Valid, Expired, Unavailable, StoreLocked, RenewalRequired };
enum class RenewalState { Unknown, Idle, Pending, Renewing, RetryScheduled, Unavailable };
struct ProfileSnapshot {
    ProfileHealth health{ProfileHealth::Unknown};
    RenewalState renewal{RenewalState::Unknown};
    std::optional<quint64> validUntilUnixMilliseconds;
};

enum class ReserveState { Unknown, Unavailable, Empty, Preparing, Ready, Promoting, Failed };
struct ReserveSnapshot {
    ReserveState state{ReserveState::Unknown};
    RouteSnapshot route;
};

enum class RuntimeSupervisor { Unknown, OnDemand, UserManager, ProvisionedSystem };
struct RuntimeLifetimeSnapshot {
    RuntimeSupervisor supervisor{RuntimeSupervisor::Unknown};
    std::optional<bool> lingerEnabled;
    std::optional<bool> credentialSourceUnlocked;
    std::optional<bool> systemDelegation;
};

struct PendingOperationSnapshot {
    QString operationId;
    QString command;
    QString state; // queued/running/outcome_unknown/completed/failed/cancel_acknowledged
};

// Deliberately no raw profile/configuration/envelope/key/password/connection-URL field.
// A snapshot is a metadata projection, not serialization of runtime/storage objects.
struct ClientSnapshot {
    QString runtimeBootId;
    quint64 sequence{0};
    quint64 revision{0};
    quint64 ownerEpoch{0};
    bool runtimeRunning{false};
    bool cachedMetadataStale{false};
    ConnectionState connectionState{ConnectionState::Unknown};
    ExecutionMode mode{ExecutionMode::System};
    Coverage coverage{Coverage::Unknown};
    ProtectionMode protectionMode{ProtectionMode::Unknown};
    std::optional<bool> protectionActive; // unknown must not imply a cleared guard
    bool desiredConnected{false};
    RouteSnapshot route;
    // null means unmeasured/unknown; measured zero is a different fact. Rate and
    // total scope follows coverage (proxy traffic is never whole-machine data).
    std::optional<quint64> receivedBytes;
    std::optional<quint64> sentBytes;
    std::optional<quint64> receivedBytesPerSecond;
    std::optional<quint64> sentBytesPerSecond;
    std::optional<quint64> connectedSeconds;
    std::optional<quint64> lastUpdateAgeMilliseconds;
    ProfileSnapshot profile;
    ReserveSnapshot reserve;
    RuntimeLifetimeSnapshot lifetime;
    QVector<MetadataItem> accounts;
    QVector<MetadataItem> keys;
    QVector<RouteChoiceSnapshot> entries;
    QVector<RouteChoiceSnapshot> exits;
    QVector<RouteChoiceSnapshot> protocols;
    QVector<CapabilityStatus> capabilities;
    QVector<PendingOperationSnapshot> pendingOperations;
    // Runtime-owned shared preference metadata; absent in older v1 snapshots.
    QString language;
    quint64 languageRevision{0};
    bool languageAvailable{false};
    QJsonObject presentation; // optional strict A7 metadata projection; no storage objects
};

// All uint64 values are canonical decimal strings: JSON doubles lose precision.
// Invalid/oversized projections fail closed with an empty object.
QJsonObject snapshotToJson(const ClientSnapshot& snapshot);

// Reconstructs ONLY the v1 allowlist. Unknown fields at every level are discarded,
// including secrets nested under metadata, capabilities, route and operation data.
// Missing/invalid required fields return false and never a partial projection.
bool redactSnapshot(const QJsonObject& untrusted, QJsonObject* redacted,
    QString* failureCode = nullptr);
bool snapshotFromJson(const QJsonObject& untrusted, ClientSnapshot* snapshot,
    QString* failureCode = nullptr);

} // namespace devour::control

