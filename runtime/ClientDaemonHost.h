#pragma once

#include "client_runtime/ClientOrchestrator.h"
#include "control/ClientControlServer.h"
#include "runtime/windows/WindowsRuntimeMaintenance.h"

#include <functional>
#include <map>
#include <memory>

namespace devour::runtime {

// Factories are invoked only inside A3 principal admission. The host owns the
// A4 transaction/admission and wires the concrete A5 adapter itself.
struct DaemonRuntimeServices {
    std::unique_ptr<app::ClientOrchestrator> orchestrator;
    std::shared_ptr<client_runtime::IRuntimeStateStorage> storage;
    control::A4RuntimeControlAdapter::StartReceiptSource prepareStartReceipt;
    app::ClientOrchestrator::RuntimeReceiptSource observeReceipt;
    std::function<void()> quiesce;
    std::function<std::size_t()> outstandingWork;
    std::function<bool(const client_runtime::RuntimeStateSnapshot&)> verifyFlushed;
    std::shared_ptr<void> platformLifetime;
    client_runtime::RuntimeCommandServices commands;
};

struct DaemonRead {
    enum class State { Idle, Data, Closed, Error } state{State::Idle};
    QByteArray bytes; // Raw A5 framed bytes, never reparsed/projected JSON.
};
class DaemonChannel {
public:
    virtual ~DaemonChannel()=default;
    [[nodiscard]] virtual std::shared_ptr<const control::AuthenticatedRuntimePeer> peer() const=0;
    [[nodiscard]] virtual DaemonRead read()=0;
    // One complete encoded A5 frame. False detaches; no unbounded retry buffer.
    [[nodiscard]] virtual bool write(const QByteArray&)=0;
    virtual void close() noexcept=0;
};
class DaemonTransport {
public:
    virtual ~DaemonTransport()=default;
    // Nonblocking, at most one accepted channel per call.
    [[nodiscard]] virtual std::unique_ptr<DaemonChannel> accept()=0;
};
struct DaemonPumpLimits {
    std::size_t accepts{4U}, reads{16U}, dispatches{8U}, writes{16U};
};
struct DaemonPumpResult {
    bool admitted{};
    std::size_t accepted{}, read{}, dispatched{}, written{}, detached{};
};
enum class DaemonRecovery { AwaitingProfile, NoRestoreIntent, AwaitingExactReceipt, Adopted, StoreUnavailable };

struct DaemonHostResult;
class ClientDaemonHost final {
public:
    using Factory=std::function<DaemonRuntimeServices(const client_runtime::RuntimeMutationTicket&)>;
    [[nodiscard]] static DaemonHostResult create(client_runtime::RuntimeOwnerLeaseProvider&,
        control::RuntimePrincipal,QString bootId,const Factory&,DaemonPumpLimits={});
    ~ClientDaemonHost();
    ClientDaemonHost(const ClientDaemonHost&)=delete;
    ClientDaemonHost& operator=(const ClientDaemonHost&)=delete;

    [[nodiscard]] client_runtime::RuntimeMutationTicket ticket() const;
    [[nodiscard]] control::ClientControlServer& server();
    [[nodiscard]] app::ClientOrchestrator& controller();
    [[nodiscard]] client_runtime::OperationAdmission& operationAdmission();
    [[nodiscard]] client_runtime::RuntimeStateLoad runtimeState();
    [[nodiscard]] std::optional<control::ClientControlServer::PeerId> attach(
        std::shared_ptr<const control::AuthenticatedRuntimePeer>);
    [[nodiscard]] control::ControlError receive(control::ClientControlServer::PeerId,const QByteArray&,qint64 nowUnixMs);
    [[nodiscard]] QByteArray takeOutput(control::ClientControlServer::PeerId);
    void detach(control::ClientControlServer::PeerId,control::FrontendExitReason=control::FrontendExitReason::ControlDisconnected);
    [[nodiscard]] bool setTransport(std::unique_ptr<DaemonTransport>);
    // The second clock is monotonic in production. Tests may supply one explicit
    // synthetic clock for both; no wall-clock change extends the native drain.
    [[nodiscard]] DaemonPumpResult pump(qint64 nowUnixMs,qint64 monotonicMs=-1);
    [[nodiscard]] DaemonRecovery recovery() const noexcept;
    [[nodiscard]] bool beginDrain(qint64 monotonicMs);
    [[nodiscard]] DrainPhase drainPhase() const noexcept;
    [[nodiscard]] bool flushState();
private:
    struct OwnedComposition;
    explicit ClientDaemonHost(DaemonPumpLimits);
    void discoverExact();
    void closeChannels() noexcept;
    std::unique_ptr<client_runtime::RuntimeFactoryHost> owner_;
    OwnedComposition* composition_{};
    std::unique_ptr<DaemonTransport> transport_;
    std::map<control::ClientControlServer::PeerId,std::unique_ptr<DaemonChannel>> channels_;
    DaemonPumpLimits limits_;
    DaemonRecovery recovery_{DaemonRecovery::AwaitingProfile};
    std::uint64_t observedRevision_{};
    std::string restoredOperationId_;
    bool recoveryPending_{true};
    control::ClientControlServer::PeerId readCursor_{},writeCursor_{};
    qint64 latestMonotonicMs_{-1};
    const std::thread::id thread_{std::this_thread::get_id()};
};
struct DaemonHostResult {
    client_runtime::RuntimeOwnerStatus status{client_runtime::RuntimeOwnerStatus::Unavailable};
    std::unique_ptr<ClientDaemonHost> host;
};
} // namespace devour::runtime
