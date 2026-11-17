#pragma once

#include "control/ClientSnapshot.h"

#include <QByteArray>
#include <QJsonObject>
#include <QVector>
#include <optional>

namespace devour::control {

inline constexpr int ControlSchemaVersion = 1;
inline constexpr quint32 MaximumControlFrameBytes = 1024U * 1024U;
inline constexpr qsizetype MaximumSecretInputBytes = 64 * 1024;
inline constexpr qsizetype MaximumControlIdentifierLength = 128;
inline constexpr qsizetype MaximumControlFramesPerAppend = 64;

enum class ControlError {
    None, MalformedFrame, FrameTooLarge, InvalidUtf8, InvalidJson, InvalidEnvelope,
    VersionMismatch, HandshakeRequired, HandshakeAlreadyComplete, InvalidRequest,
    UnsupportedCommand, UnsupportedCapability, RevisionConflict, DeadlineExceeded,
    ResyncRequired, AuthorizationRequired, StoreLocked, ActivationUnavailable,
    OwnerConflict, Busy, PolicyDenied, NotFound, ProvisioningRequired,
    OperationalFailure, OutcomeUnknown, BatchLimitExceeded,
    ParameterMismatch, AdmissionDenied, ReceiptMismatch, LedgerFull, Revoked, InvalidTransition,
    InternalError,
};

QString controlErrorCode(ControlError error);
int controlErrorExitCode(ControlError error);
QJsonObject errorEnvelope(const QString& requestId, ControlError error,
    const QString& operationId = {});

// Canonical v1 success responses: schema/type=response/request_id/ok=true/
// error_code=ok/exit_code=0 plus exactly one typed snapshot or operation payload.
// Operation responses also carry operation_id and runtime boot/sequence/revision/
// owner_epoch coordinates. Outcome_unknown is a queryable state, never rollback
// or cleanup proof. Invalid IDs, state/catalog, projection or size return empty.
QJsonObject snapshotResponseEnvelope(const QString& requestId, const ClientSnapshot& snapshot);
QJsonObject operationResponseEnvelope(const QString& requestId, const QString& runtimeBootId,
    quint64 sequence, quint64 revision, quint64 ownerEpoch, const PendingOperationSnapshot& operation);

// Typed workflow transport success is not backend success. Consumers inspect
// workflow.status; only completed proves its named backend effect. Payloads are
// bounded metadata, sanitized log text or an opaque confirmation grant, never
// private input, configuration or credentials.
QJsonObject workflowResponseEnvelope(const QString& requestId, const QString& command,
    const QString& runtimeBootId, quint64 sequence, quint64 revision, quint64 ownerEpoch,
    const QJsonObject& workflow, const QString& operationId = {});
bool workflowResponseFromJson(const QJsonObject& envelope, QJsonObject* workflow = nullptr);

// Frame = unsigned 32-bit NETWORK-BYTE-ORDER byte count + exactly that many
// strict UTF-8 JSON bytes. Zero-length, BOM, non-object, trailing JSON and >1 MiB
// frames fail closed. Decoder is terminal after error; reset only for a NEW peer.
// Each append accepts <=1 MiB+4 supplied bytes and <=64 decoded frames. Exceeding
// either bound sets batch_limit_exceeded and discards this batch atomically;
// the transport must close/resync, never silently drop/coalesce command frames.
// Authentication and peer identity are separate from this codec; real OS facts remain A12.
QByteArray encodeControlFrame(const QJsonObject& envelope,
    ControlError* error = nullptr);
class ControlFrameDecoder {
public:
    QVector<QJsonObject> append(const QByteArray& input);
    ControlError finish(); // EOF with partial frame is malformed; EOF itself detaches.
    ControlError error() const { return error_; }
    void reset();
private:
    QByteArray buffered_;
    quint32 expectedBytes_{0};
    bool haveHeader_{false};
    ControlError error_{ControlError::None};
};

// Move-only transient storage. Consumers must clear immediately after consuming;
// no formatter/log/history API exists. Transport/JSON temporaries must also be
// discarded by the consumer. This is not a guarantee about allocator/OS copies.
class SensitiveInput {
public:
    SensitiveInput() = default;
    explicit SensitiveInput(QByteArray bytes);
    ~SensitiveInput();
    SensitiveInput(const SensitiveInput&) = delete;
    SensitiveInput& operator=(const SensitiveInput&) = delete;
    SensitiveInput(SensitiveInput&& other) noexcept;
    SensitiveInput& operator=(SensitiveInput&& other) noexcept;
    const QByteArray& bytes() const { return bytes_; }
    bool empty() const { return bytes_.isEmpty(); }
    void clear();
private:
    QByteArray bytes_;
};

struct ControlRequest {
    QString requestId;
    QString operationId; // mutation idempotency identity; retries MUST reuse it
    quint64 expectedRevision{0};
    qint64 deadlineUnixMs{0};
    QString command;
    QJsonObject parameters;
    SensitiveInput sensitiveInput;
    QString confirmationToken;
    bool confirmationReview{false}; // review grants no backend effect
};

// The sole request projection suitable for diagnostics: no parameters, file
// contents, private input or raw error text. Do not log the wire JSON object.
QJsonObject safeRequestMetadata(const ControlRequest& request);

// Contract validator only: no sockets, network, queues, API calls or agent access.
// hello: type/schema/request_id/versions/capabilities; reply negotiates v1 and
// an intersection of the offered capability IDs. Every request follows hello.
// request: type/schema/request_id/operation_id?/expected_revision/deadline_unix_ms/
// command/parameters/transient_secret?/confirmation_token?/confirmation_review?;
// unknown envelope/parameter fields fail. A review and a token are exclusive.
// Deadline checks precede enqueue. AuthorityOwnsReplay delegates mutation CAS and
// same-ID replay ordering exclusively to A4 OperationAdmission. Timeout means outcome UNKNOWN;
// inspect operation.status using the SAME operation ID, never infer rollback.
enum class RequestRevisionPolicy { RequireCurrent, AuthorityOwnsReplay };

class ControlSession {
public:
    explicit ControlSession(QVector<Capability> availableCapabilities = {});
    ControlError negotiate(const QJsonObject& hello, QJsonObject* reply = nullptr);
    ControlError acceptRequest(const QJsonObject& envelope, quint64 currentRevision,
        qint64 nowUnixMs, ControlRequest* request = nullptr,
        RequestRevisionPolicy revisionPolicy = RequestRevisionPolicy::RequireCurrent) const;
    bool negotiated() const { return negotiated_; }
    const QVector<Capability>& negotiatedCapabilities() const { return negotiatedCapabilities_; }
private:
    QVector<Capability> availableCapabilities_;
    QVector<Capability> negotiatedCapabilities_;
    bool negotiated_{false};
};

// Snapshot/event coordinates use canonical decimal strings. An event carries
// schema/type/runtime_boot_id/sequence/revision/owner_epoch/kind/payload.
// A missing event, boot change or regressed state requires an explicit snapshot.
// A slow consumer receives a bounded resync_required event, never an unbounded
// queue and never backpressure on runtime health/Stop lanes.
class ControlEventCursor {
public:
    void resnapshot(const ClientSnapshot& snapshot);
    ControlError accept(const QJsonObject& event);
    bool needsResnapshot() const { return needsResnapshot_; }
    quint64 sequence() const { return sequence_; }
private:
    QString bootId_;
    quint64 sequence_{0};
    quint64 revision_{0};
    quint64 ownerEpoch_{0};
    bool needsResnapshot_{true};
};

enum class FrontendExitReason { Quit, WindowClosed, CtrlC, EndOfInput,
    SshLoss, StdoutClosed, FrontendCrash, ControlDisconnected };
enum class FrontendShutdownDisposition { Detach };
// No exit reason authorizes disconnect, cancel, protection release, ownership
// release, runtime replacement or a new connection. Those require explicit typed
// commands. A missing runtime/control channel means unknown connection state.
FrontendShutdownDisposition frontendShutdownDisposition(FrontendExitReason reason);

} // namespace devour::control
