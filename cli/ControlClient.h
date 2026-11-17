#pragma once
#include "control/ControlProtocol.h"
#include "control/RuntimeIdentity.h"
#include <functional>
#include <memory>
#include <optional>
namespace devour::cli {
struct ChannelExchange {
    QByteArray framedReply;
    bool requestSent{false};
    control::ControlError error{control::ControlError::None};
};
// A channel transports complete A5 frames. An empty request reads a continuation
// only. Construction and detach grant no runtime mutation or launch authority.
class ControlChannel {
public:
    virtual ~ControlChannel()=default;
    virtual std::shared_ptr<const control::AuthenticatedRuntimePeer> runtimePeer() const=0;
    virtual control::RuntimePrincipal principal() const=0;
    virtual ChannelExchange exchange(const QByteArray&,int timeoutMilliseconds)=0;
    virtual void detach() noexcept {}
};
struct ControlClientOptions {
    std::function<std::unique_ptr<ControlChannel>()> openChannel;
    int timeoutMilliseconds{3000};
    control::ControlError channelUnavailableError{control::ControlError::NotFound};
};
// Lazy native discovery: primary interactive principal and fixed protected public
// receipts only. Never launches a process, opens a secret store or provisions trust.
ControlClientOptions nativeControlClientOptions(int timeoutMilliseconds=3000);
struct CapturedOperation {
    QString operationId,runtimeBootId;
    quint64 ownerEpoch{},revision{};
    bool operator==(const CapturedOperation& other) const
    {
        return operationId==other.operationId && runtimeBootId==other.runtimeBootId &&
            ownerEpoch==other.ownerEpoch && revision==other.revision;
    }
private:
    friend class ControlClient;
    // Process-local, one-use cleanup capability. Never serialized or derived
    // from a response. Identical wire coordinates cannot recreate authority.
    std::shared_ptr<const void> authority_;
};
std::optional<CapturedOperation> captureOperation(const QJsonObject&);
class ControlClient {
public:
    explicit ControlClient(ControlClientOptions options={});
    QJsonObject execute(const QString& command,const QJsonObject& parameters={},
        control::SensitiveInput sensitiveInput={},const QString& operationId={},
        std::optional<quint64> expectedRevision={},bool confirmed=false);
    QJsonObject nextWatchSnapshot();
    QJsonObject nextLogPage();
    QJsonObject awaitExportArtifact(const QJsonObject&);
    // Diagnostic hold only: observe this exact accepted Start to completion on
    // its original held channel, then seal cleanup revision once before hold.
    // No discovery, new Start, peer or owner authority is acquired here.
    QJsonObject awaitDiagnosticStart(const QJsonObject& acceptedStart);
    std::optional<CapturedOperation> captureForCleanup(const QJsonObject& response) const;
    QJsonObject cancelCaptured(const CapturedOperation&);
    // Explicit emergency owner Stop bypasses snapshot preflight. The existing
    // daemon owner captures authority; the frontend creates no owner authority.
    QJsonObject emergencyStop(const QString& operationId={});
private:
    struct State;
    std::shared_ptr<State> state_;
    ControlClientOptions options_;
};
}
