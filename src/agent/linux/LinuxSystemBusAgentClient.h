#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxAgentIpcContract.h"
#include "agent/linux/LinuxAgentIdentity.h"
#include "client/ClientRuntime.h"

#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

namespace devour::agent {

inline constexpr std::string_view LinuxAgentExchangeMethod = "Exchange";
inline constexpr std::string_view LinuxAgentAcknowledgeMethod =
    "Acknowledge";

enum class LinuxSystemBusAgentClientError {
    None,
    BusUnavailable,
    ServiceUnavailable,
    ServerIdentityRejected,
    PeerChanged,
    CallFailure,
    InvalidResponse,
    MismatchedResponse,
    AcknowledgementFailure,
};

struct LinuxSystemBusAgentClientConfiguration {
    std::string serviceName;
    std::string objectPath;
    std::string interfaceName;
    std::string expectedServerExecutableSha256;
    std::chrono::milliseconds requestTimeout{LinuxAgentRequestTimeout};
};

class ILinuxSystemBusAgentTransport {
public:
    [[nodiscard]] virtual bool connected() const noexcept = 0;

    [[nodiscard]] virtual LinuxAgentIdentityResult
    resolvePeer(const std::string& serviceName) = 0;

    virtual void identityRejected(LinuxAgentIdentityFailure) {}

    [[nodiscard]] virtual std::optional<LocalAgentWireBytes> invoke(
        const LinuxSystemBusPeerIdentity& peer,
        const std::string& objectPath,
        const std::string& interfaceName,
        const std::string& method,
        const LocalAgentWireBytes& frame,
        std::chrono::milliseconds timeout) = 0;

    virtual ~ILinuxSystemBusAgentTransport() = default;
};

[[nodiscard]] std::shared_ptr<ILinuxSystemBusAgentTransport>
makeQtLinuxSystemBusAgentTransport(std::string expectedExecutablePath = {});

class LinuxSystemBusAgentClient final : public ILocalAgentClient {
public:
    LinuxSystemBusAgentClient(
        LinuxSystemBusAgentClientConfiguration configuration,
        std::shared_ptr<ILinuxSystemBusAgentTransport> transport);

    [[nodiscard]] LocalAgentCapabilities capabilities() override;

    [[nodiscard]] AgentEncryptionIdentityResult
    encryptionIdentity() override;

    [[nodiscard]] LocalAgentResult stageProfile(
        StageProfileRequest request) override;

    [[nodiscard]] LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection selection,
        std::string idempotencyKey) override;

    // Linux carries only device routing rules (ROADMAP 19); other split
    // modes have no Linux enforcement and are refused before any request.
    [[nodiscard]] LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection selection, std::string idempotencyKey,
        SplitTunnelPolicy policy) override;

    [[nodiscard]] std::optional<TrafficJournalSnapshot> trafficJournal(
        const TrafficJournalQuery& query) override;

    // The Linux agent has no typed protection machine; its authenticated
    // CapabilityUnavailable selects the legacy owner Stop lane (F12).
    [[nodiscard]] ProtectionSnapshot protectionStatusForOwnerRelease() override;
    [[nodiscard]] bool ownerReleaseStatusCapabilityRefused() const noexcept override
    {
        return ownerReleaseStatusCapabilityRefused_;
    }

    [[nodiscard]] LocalAgentSessionResult disconnectSession(
        std::string idempotencyKey) override;

    [[nodiscard]] LocalAgentSessionResult releaseProtection(
        std::string idempotencyKey) override;

    [[nodiscard]] LocalAgentSessionResult sessionStatus() override;

    [[nodiscard]] LocalAgentHealthResult sessionHealth() override;

    [[nodiscard]] LocalAgentTunnelRouteResult tunnelRoute() override;

    [[nodiscard]] LinuxSystemBusAgentClientError
    lastError() const noexcept;

    [[nodiscard]] LinuxAgentIdentityFailure lastIdentityFailure() const noexcept;

private:
    [[nodiscard]] std::optional<LocalAgentWireResponse> call(
        LocalAgentWireBytes frame,
        const std::string& requestId);

    [[nodiscard]] std::optional<LinuxSystemBusPeerIdentity>
    acceptedPeer();

    [[nodiscard]] bool peerStillAccepted(
        const LinuxSystemBusPeerIdentity& expected);

    [[nodiscard]] LocalAgentRequestContext requestContext(
        std::string idempotencyKey);

    LinuxSystemBusAgentClientConfiguration configuration_;
    std::shared_ptr<ILinuxSystemBusAgentTransport> transport_;
    client::OpenSslRequestIdGenerator requestIds_;
    LinuxAgentIdentityFailure lastIdentityFailure_{LinuxAgentIdentityFailure::None};
    LinuxSystemBusAgentClientError lastError_{
        LinuxSystemBusAgentClientError::None};
    bool ownerReleaseStatusCapabilityRefused_{false};
};

} // namespace devour::agent
