// Inert A16 terminal driver. This executable is test-only: it injects a fake
// framed control model into the unchanged product plain/TUI entry point. It
// never constructs an owner, platform composition, agent, store or socket.
#include "cli/CommandParser.h"
#include "cli/TuiConsole.h"
#include "control/CommandCatalog.h"
#include "control/ControlProtocol.h"
#include "control/windows/WindowsRuntimePeerVerifier.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QJsonDocument>
#include <QThread>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#ifdef __linux__
#include <unistd.h>
#endif

#if defined(QT_GUI_LIB) || defined(QT_QUICK_LIB) || defined(QT_QML_LIB) || defined(QT_WIDGETS_LIB)
#error "The A16 Linux terminal fixture requires the real headless console graph"
#endif

namespace {
namespace cli = devour::cli;
using namespace devour::control;

// Reuse the existing explicit contract-only peer seam. These synthetic Windows
// identity facts are protocol test inputs, not Linux UID authentication proof.
// Native production discovery rejects contractOnly peers and is never called.
struct HeldPeer final : RuntimePeerLifetime {
    RuntimeIdentity identity;
    std::optional<RuntimeIdentity> observe() const noexcept override { return identity; }
};
struct PeerFacts final : ContractRuntimePeerFactsProvider {
    RuntimePeerEvidence evidence;
    std::optional<RuntimePeerEvidence> capture(std::uintptr_t token, RuntimePeerRole role) const override
    {
        return token == 7U && role == RuntimePeerRole::Runtime ? std::optional(evidence) : std::nullopt;
    }
};
struct Model {
    std::atomic<int> opens{}, detaches{}, active{}, hellos{}, reads{}, mutationAttempts{}, mutations{}, rejected{};
    std::atomic<quint64> sequence{0};
    RuntimeEndpointPolicy policy;
    std::shared_ptr<const AuthenticatedRuntimePeer> peer;

    Model()
    {
        policy.principal = {"S-1-5-21-100-200-300-1001", 1234567U, 2U};
        policy.pipeName = runtimePipeName(policy.principal);
        auto held = std::make_shared<HeldPeer>();
        held->identity = {42U, 999999U, policy.principal.sid, policy.principal.logonId, 2U,
            RuntimePeerRole::Runtime, "C:\\Program Files\\Devour\\devour-clientd.exe", std::string(64U, 'a'), "0.4.43.0"};
        auto facts = std::make_shared<PeerFacts>();
        facts->evidence = {held->identity,
            {RuntimePeerRole::Runtime, held->identity.imagePath, held->identity.imageSha256, held->identity.imageVersion},
            held, policy.pipeName, true, true, true, true, true, false};
        peer = WindowsRuntimePeerVerifier::forContractTests(policy, facts).verify(7U, RuntimePeerRole::Runtime);
        if (!peer || !peer->current() || !peer->contractOnly())
            throw std::runtime_error("A16 contract-only peer unavailable");
    }

    ClientSnapshot snapshot()
    {
        ClientSnapshot s;
        s.runtimeBootId = "a16-fake-boot";
        s.sequence = ++sequence;
        s.revision = 3;
        s.ownerEpoch = 7;
        s.runtimeRunning = true;
        s.connectionState = ConnectionState::Disconnected;
        s.coverage = Coverage::FullDevice;
        s.protectionMode = ProtectionMode::Strict;
        s.protectionActive = true;
        s.route = {"a16-entry", "a16-exit", "a16-protocol"};
        const auto label = QString::fromUtf8("A16-LABEL \x1b]0;A16_OSC\x07 \x1b[31mRED\x1b[0m \x1bPA16_DCS\x1b\\ \xd0\xa0\xd1\x83\xd1\x81 \xe6\x9d\xb1\xe4\xba\xac");
        s.entries = {{"a16-entry", label, true, true, CapabilityReason::None}};
        s.exits = {{"a16-exit", "A16 exit", true, true, CapabilityReason::None}};
        s.protocols = {{"a16-protocol", "A16 protocol", true, true, CapabilityReason::None}};
        // Advertise mutations to expose an accidental auto-submit in the
        // frontend. The fake channel counts and refuses every such request;
        // an unavailable capability must not hide a broken input fence.
        s.capabilities = {{Capability::Status, true, CapabilityReason::None},
            {Capability::RouteSelection, true, CapabilityReason::None},
            {Capability::Connect, true, CapabilityReason::None},
            {Capability::Disconnect, true, CapabilityReason::None}};
        return s;
    }

    QJsonObject summary(int code) const
    {
        return {{"schema", 1}, {"fakeControlOnly", true}, {"productEntry", "cli::runProductConsole"},
            {"contractOnlyPeer", peer && peer->contractOnly()}, {"exit", code},
            {"opens", opens.load()}, {"detaches", detaches.load()}, {"active", active.load()},
            {"hellos", hellos.load()}, {"reads", reads.load()}, {"mutationAttempts", mutationAttempts.load()},
            {"mutations", mutations.load()},
            {"rejected", rejected.load()}};
    }
};

class Channel final : public cli::ControlChannel {
public:
    explicit Channel(std::shared_ptr<Model> model) : model_(std::move(model)) { ++model_->opens; ++model_->active; }
    ~Channel() override { detach(); }
    std::shared_ptr<const AuthenticatedRuntimePeer> runtimePeer() const override { return model_->peer; }
    RuntimePrincipal principal() const override { return model_->policy.principal; }
    cli::ChannelExchange exchange(const QByteArray& frame, int timeout) override
    {
        if (detached_ || timeout < 1 || timeout > 5000) return {{}, false, ControlError::PolicyDenied};
        ControlFrameDecoder decoder;
        const auto requests = decoder.append(frame);
        if (decoder.error() != ControlError::None || decoder.finish() != ControlError::None || requests.size() != 1)
            return {{}, false, ControlError::InvalidEnvelope};
        const auto& value = requests.front();
        // Count an attempted mutating command before envelope, revision or
        // confirmation validation can reject it. A broken frontend input fence
        // must not pass merely because the fake protocol refuses the request.
        const auto* attempted = findCommand(value.value("command").toString());
        if (attempted && attempted->effect == CommandEffect::Mutation) ++model_->mutationAttempts;
        QJsonObject reply;
        if (value.value("type") == QJsonValue("hello")) {
            ++model_->hellos;
            const auto error = protocol_.negotiate(value, &reply);
            if (error != ControlError::None) return {{}, true, error};
        } else {
            ControlRequest request;
            const auto error = protocol_.acceptRequest(value, 3U, QDateTime::currentMSecsSinceEpoch(), &request);
            if (error != ControlError::None) {
                ++model_->rejected;
                reply = errorEnvelope(value.value("request_id").toString(), error, value.value("operation_id").toString());
            } else {
                const auto id = value.value("command").toString();
                const auto* command = findCommand(id);
                if (command && command->effect == CommandEffect::Mutation) {
                    ++model_->mutations;
                    reply = errorEnvelope(request.requestId, ControlError::PolicyDenied, request.operationId);
                } else if (id == "status" || id == "runtime.status") {
                    ++model_->reads;
                    reply = snapshotResponseEnvelope(request.requestId, model_->snapshot());
                } else {
                    ++model_->rejected;
                    reply = errorEnvelope(request.requestId, ControlError::UnsupportedCapability, request.operationId);
                }
            }
        }
        const auto encoded = encodeControlFrame(reply);
        return {encoded, true, encoded.isEmpty() ? ControlError::InvalidEnvelope : ControlError::None};
    }
    void detach() noexcept override
    {
        if (!detached_) { detached_ = true; ++model_->detaches; --model_->active; }
    }
private:
    std::shared_ptr<Model> model_;
    ControlSession protocol_{capabilityVocabulary()};
    bool detached_{};
};

bool writeSummary(const QJsonObject& object)
{
#ifdef __linux__
    bool valid = false;
    const int descriptor = qgetenv("DEVOUR_A16_RESULT_FD").toInt(&valid);
    if (!valid || descriptor <= STDERR_FILENO) return false;
    const auto bytes = QJsonDocument(object).toJson(QJsonDocument::Compact) + '\n';
    qsizetype offset = 0;
    while (offset < bytes.size()) {
        const auto count = ::write(descriptor, bytes.constData() + offset, size_t(bytes.size() - offset));
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) return false;
        offset += count;
    }
    return ::close(descriptor) == 0;
#else
    (void)object;
    return false;
#endif
}
} // namespace

int main(int argc, char** argv)
{
#ifndef __linux__
    (void)argc; (void)argv;
    std::fputs("A16 terminal runtime requires Linux\n", stderr);
    return 1;
#else
    QCoreApplication core(argc, argv);
    QCoreApplication::setApplicationName("devour-a16-terminal-fixture");
    try {
        auto model = std::make_shared<Model>();
        const auto command = cli::parseCommandLine(core.arguments().mid(1));
        if (!command.accepted() || (!command.commandId.isEmpty() && command.commandId != "plain")) return 2;
        const int result = cli::runProductConsole(command, {[model] { return std::make_unique<Channel>(model); }, 100});
        // The production bridge retires its workers asynchronously. Pump only
        // their queued detach/delete deliveries before taking the final receipt.
        for (int i = 0; i < 100 && model->active.load() != 0; ++i) {
            QCoreApplication::processEvents();
            QThread::msleep(5);
        }
        if (!writeSummary(model->summary(result))) return 1;
        return result;
    } catch (...) {
        std::fputs("A16 terminal fixture failed\n", stderr);
        return 1;
    }
#endif
}
