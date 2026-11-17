#pragma once
#include "control/ControlProtocol.h"
#include "control/RuntimeIdentity.h"
#include <map>
#include <memory>

namespace devour::control {
// Transport-independent frontend state. A missing/dead channel is unknown and
// detaches; it grants no cancellation, Stop or runtime launch authority.
class ClientControlClient final {
public:
    ClientControlClient(std::shared_ptr<const AuthenticatedRuntimePeer>,RuntimePrincipal);
    [[nodiscard]] QByteArray hello(const QString& requestId);
    [[nodiscard]] QByteArray request(const QJsonObject&);
    [[nodiscard]] ControlError receive(const QByteArray&);
    [[nodiscard]] bool needsResnapshot() const;
    [[nodiscard]] const ClientSnapshot& snapshot() const;
    [[nodiscard]] const QJsonObject& lastResponse() const;
    void detach();
    [[nodiscard]] const QVector<QJsonObject>& lastReceivedResponses() const { return receivedResponses_; }
private:
    struct PendingRequest { QString command,operationId,queryTarget; bool priorityStop{}; };
    struct RetiredRequest { PendingRequest request; bool observed{}; };
    [[nodiscard]] bool current() const;
    [[nodiscard]] ControlError accept(const QJsonObject&);
    void requireSnapshot();
    std::shared_ptr<const AuthenticatedRuntimePeer> peer_;
    RuntimePrincipal principal_;
    ControlFrameDecoder decoder_;
    ControlEventCursor cursor_;
    ClientSnapshot snapshot_;
    QJsonObject response_;
    QString helloRequest_;
    std::map<QString,PendingRequest> pending_;
    std::map<QString,RetiredRequest> retired_;
    bool negotiated_{};
    QVector<QJsonObject> receivedResponses_;
};
} // namespace devour::control
