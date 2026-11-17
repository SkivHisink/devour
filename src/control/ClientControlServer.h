#pragma once
#include "control/ControlProtocol.h"
#include "control/RuntimeIdentity.h"
#include "control/RuntimeSnapshotBuilder.h"
#include "client_runtime/RuntimeAdmission.h"
#include "client_runtime/RuntimeCommands.h"
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <thread>

namespace devour::app { class ClientOrchestrator; }
namespace devour::control {

// The adapter is deliberately concrete: console verbs cannot become agent verbs.
// A3 supplies the ticket, A4 alone supplies intent, CAS, replay and native proof.
class A4RuntimeControlAdapter final {
public:
    using TicketSource=std::function<client_runtime::RuntimeMutationTicket()>;
    using StartReceiptSource=std::function<std::optional<client_runtime::RuntimeConnectionReceipt>(
        const std::string&, const QJsonObject&)>;
    A4RuntimeControlAdapter(app::ClientOrchestrator&, TicketSource, StartReceiptSource,client_runtime::RuntimeCommandServices={});
    [[nodiscard]] client_runtime::RuntimeCommands& workflows() { return *workflows_; }
    [[nodiscard]] client_runtime::RuntimeStateLoad state();
    [[nodiscard]] client_runtime::RuntimeOperationResult dispatch(const ControlRequest&,std::optional<client_runtime::RuntimeMutationTicket> capturedTicket = {});
    [[nodiscard]] quint64 ownerEpoch() const;
    [[nodiscard]] ConnectionState connection() const;
    [[nodiscard]] QJsonObject presentation() const;
    [[nodiscard]] client_runtime::RuntimeMutationTicket ticket() const;
private:
    app::ClientOrchestrator& runtime_;
    TicketSource tickets_;
    StartReceiptSource receipts_;
    std::unique_ptr<client_runtime::RuntimeCommands> workflows_;
};

struct ControlServerLimits {
    std::size_t peers{16U}, commands{64U}, stopCommands{8U}, outputFrames{32U};
    qsizetype outputBytes{2*1024*1024};
};

// A6 will pump an authenticated local channel into this owner-thread adapter.
// receive never executes a command; dispatchOne checks the held peer again.
// Peer output and command budgets are independent from the explicit Stop lane.
class ClientControlServer final {
public:
    using PeerId=quint64;
    ClientControlServer(A4RuntimeControlAdapter&, RuntimePrincipal, QString bootId,
        ControlServerLimits={});
    [[nodiscard]] std::optional<PeerId> attach(std::shared_ptr<const AuthenticatedRuntimePeer>);
    void detach(PeerId);
    [[nodiscard]] ControlError receive(PeerId,const QByteArray&,qint64 nowUnixMs);
    [[nodiscard]] bool dispatchOne(qint64 nowUnixMs);
    [[nodiscard]] QByteArray takeOutput(PeerId);
    void publishSnapshot();
    [[nodiscard]] std::size_t pendingCommands() const;
    [[nodiscard]] std::size_t outputFrames(PeerId) const;
    [[nodiscard]] qsizetype outputBytes(PeerId) const;
    [[nodiscard]] bool attached(PeerId) const;
    void freezeMutations();
    [[nodiscard]] bool mutationsFrozen() const noexcept { return mutationsFrozen_; }
private:
    struct Peer {
        std::shared_ptr<const AuthenticatedRuntimePeer> identity;
        ControlFrameDecoder decoder;
        ControlSession session{RuntimeSnapshotBuilder::capabilities()};
        struct Output { QByteArray frame; bool event{},resyncMarker{}; };
        std::deque<Output> output;
        qsizetype bytes{};
        bool subscribed{}, resync{};
    };
    struct Queued { PeerId peer; ControlRequest request; client_runtime::RuntimeMutationTicket ticket; };
    [[nodiscard]] bool current(const Peer&) const;
    void enqueueOutput(Peer&,const QJsonObject&,bool event=false);
    [[nodiscard]] ClientSnapshot snapshot();
    void purge(PeerId);
    A4RuntimeControlAdapter& runtime_;
    RuntimePrincipal principal_;
    QString bootId_;
    ControlServerLimits limits_;
    quint64 nextPeer_{1U}, sequence_{};
    const std::thread::id thread_{std::this_thread::get_id()};
    std::map<PeerId,Peer> peers_;
    std::deque<Queued> commands_, stops_;
    bool mutationsFrozen_{};
};
} // namespace devour::control
