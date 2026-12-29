#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxSystemBusAgentClient.h"
#include "agent/linux/LinuxNetworkRestoreReceipt.h"
#include "agent/linux/LinuxOwnerRelease.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::ILinuxSystemBusAgentTransport;
using devour::agent::LinuxSystemBusAgentClient;
using devour::agent::LinuxAgentIdentityFailure;
using devour::agent::LinuxAgentIdentityResult;
using devour::agent::LinuxSystemBusAgentClientConfiguration;
using devour::agent::LinuxSystemBusAgentClientError;
using devour::agent::LinuxSystemBusPeerIdentity;
using devour::agent::LocalAgentCapabilities;
using devour::agent::LocalAgentCommand;
using devour::agent::LocalAgentError;
using devour::agent::LocalAgentProtocolVersion;
using devour::agent::LocalAgentWireBytes;
using devour::agent::LocalAgentWireRequest;
using devour::agent::LocalAgentWireResponse;
using devour::agent::StageProfileRequest;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

constexpr std::string_view ExpectedDigest =
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] LinuxSystemBusAgentClientConfiguration configuration()
{
    return {
        .serviceName = "app.devour.client.Agent1",
        .objectPath = "/app/devour/client/Agent1",
        .interfaceName = "app.devour.client.Agent1",
        .expectedServerExecutableSha256 = std::string(ExpectedDigest),
        .requestTimeout = devour::agent::LinuxAgentRequestTimeout,
    };
}

[[nodiscard]] LinuxSystemBusPeerIdentity acceptedPeer()
{
    return {
        .uniqueOwner = ":1.42",
        .uid = 0U,
        .pid = 4242U,
        .executableSha256 = std::string(ExpectedDigest),
    };
}

class FakeTransport final : public ILinuxSystemBusAgentTransport {
public:
    enum class RecoveryRetry { Denied, Recovered, StillFailed, SlowReply, LostReply, AutomaticExit };

    bool busConnected{true};
    std::optional<LinuxAgentIdentityFailure> resolutionFailure;
    std::vector<LinuxAgentIdentityFailure> diagnostics;
    LinuxSystemBusPeerIdentity peer{acceptedPeer()};
    std::optional<LinuxSystemBusPeerIdentity> replacementPeer;
    std::size_t replaceAtResolve{0U};
    bool failExchange{false};
    bool malformedExchange{false};
    bool omitCapabilities{false};
    bool capabilitiesAvailable{true};
    LocalAgentError capabilitiesError{LocalAgentError::None};
    bool failAcknowledgement{false};
    bool mismatchResponse{false};
    bool omitSessionProof{false};
    bool omitReleaseSession{false};
    LocalAgentError releaseError{LocalAgentError::None};
    bool omitRoute{false};
    bool invalidRoute{false};
    LocalAgentError routeError{LocalAgentError::None};
    LocalAgentError protectionStatusError{LocalAgentError::CapabilityUnavailable};
    std::size_t resolveCount{0U};
    std::vector<std::string> methods;
    std::vector<LocalAgentWireRequest> requests;
    std::vector<std::chrono::milliseconds> timeouts;
    std::function<bool(LocalAgentCommand, std::chrono::milliseconds)> withhold;
    std::function<std::optional<devour::agent::LocalAgentSessionResult>()> ownerAckStatus;
    std::optional<devour::agent::LocalAgentHealthResult> startupRecoveryStatus;
    std::optional<devour::agent::LocalAgentHealthResult> counterHealthReply;
    RecoveryRetry recoveryRetry{RecoveryRetry::Denied};
    bool clearRecoveryAfterPendingReply{false};
    std::vector<devour::agent::LocalAgentRequestContext> recoveryRequests;
    std::string admissionNonce;
    std::vector<std::string> admissionRequests;
    unsigned restoreActivations{0U};
    std::function<std::string()> restoreNetwork;

    [[nodiscard]] bool activateNetworkRestore(std::chrono::milliseconds timeout) override
    {
        expect(timeout == devour::agent::LinuxNetworkRestoreActivationWait, "unbounded restore activation");
        ++restoreActivations;
        return static_cast<bool>(restoreNetwork);
    }

    [[nodiscard]] bool connected() const noexcept override
    {
        return busConnected;
    }

    [[nodiscard]] LinuxAgentIdentityResult
    resolvePeer(const std::string& serviceName) override
    {
        if (serviceName == devour::agent::LinuxNetworkRestoreService)
            return {.peer = peer, .failure = LinuxAgentIdentityFailure::None};
        expect(
            serviceName == "app.devour.client.Agent1",
            "unexpected well-known service name");
        ++resolveCount;
        if (resolutionFailure) {
            return {.failure = *resolutionFailure};
        }
        if (replacementPeer.has_value() &&
            resolveCount >= replaceAtResolve) {
            return {.peer = replacementPeer, .failure = LinuxAgentIdentityFailure::None};
        }
        return {.peer = peer, .failure = LinuxAgentIdentityFailure::None};
    }

    void identityRejected(const LinuxAgentIdentityFailure failure) override
    {
        diagnostics.push_back(failure);
    }

    [[nodiscard]] std::optional<LocalAgentWireBytes> invoke(
        const LinuxSystemBusPeerIdentity& destination,
        const std::string& objectPath,
        const std::string& interfaceName,
        const std::string& method,
        const LocalAgentWireBytes& frame,
        const std::chrono::milliseconds timeout) override
    {
        expect(destination == peer, "call was not bound to resolved owner");
        if (method == devour::agent::LinuxNetworkRestoreMethod) {
            expect(objectPath == devour::agent::LinuxNetworkRestorePath &&
                interfaceName == devour::agent::LinuxNetworkRestoreService && frame.size() == 36U &&
                timeout == devour::agent::LinuxNetworkRestoreCallWait, "incorrect restore RPC");
            const auto reply = restoreNetwork();
            return LocalAgentWireBytes(reply.begin(), reply.end());
        }
        expect(
            objectPath == "/app/devour/client/Agent1" &&
                interfaceName == "app.devour.client.Agent1",
            "unexpected D-Bus endpoint");
        timeouts.push_back(timeout);
        methods.push_back(method);
        if (method == devour::agent::LinuxConnectAdmissionMethod) {
            admissionRequests.emplace_back(frame.begin(), frame.end());
            if (admissionNonce.empty()) return std::nullopt;
            return LocalAgentWireBytes(admissionNonce.begin(), admissionNonce.end());
        }
        if (method == devour::agent::LinuxRetryStartupRecoveryMethod) {
            const auto request = devour::agent::decodeLocalAgentRequest(frame);
            expect(request.decoded() && request.value->command == LocalAgentCommand::DisconnectSession,
                "startup retry did not carry a Disconnect request");
            recoveryRequests.push_back(request.value->context);
            expect(timeout >= std::chrono::seconds(5), "retry RPC may expire before PolicyKit");
            if (recoveryRetry == RecoveryRetry::Denied) return LocalAgentWireBytes{'0'};
            if (recoveryRetry == RecoveryRetry::SlowReply) std::this_thread::sleep_for(std::chrono::milliseconds(2150));
            peer.uniqueOwner = ":1.43";
            ++peer.pid;
            if (recoveryRetry != RecoveryRetry::StillFailed) {
                startupRecoveryStatus->sessionError = devour::agent::LocalAgentSessionError::RecoveryRequired;
                startupRecoveryStatus->adapterErrorCode = devour::agent::LinuxStartupRecoveryPendingCode;
                clearRecoveryAfterPendingReply = true;
            }
            if (recoveryRetry == RecoveryRetry::LostReply) return std::nullopt;
            if (recoveryRetry == RecoveryRetry::AutomaticExit) return LocalAgentWireBytes{'0'};
            return LocalAgentWireBytes{'1'};
        }
        if (method == "Exchange") {
            if (failExchange) {
                return std::nullopt;
            }
            if (malformedExchange) return LocalAgentWireBytes{'x'};
            auto decoded = devour::agent::decodeLocalAgentRequest(frame);
            expect(decoded.decoded(), "request frame was invalid");
            const std::string requestId =
                decoded.value->context.requestId;
            const LocalAgentCommand command = decoded.value->command;
            requests.push_back(std::move(*decoded.value));
            if (withhold && withhold(command, timeout)) return std::nullopt;
            LocalAgentWireResponse response{
                .requestId = mismatchResponse
                    ? "00000000-0000-4000-8000-000000000000"
                    : requestId,
                .error = LocalAgentError::None,
            };
            if (startupRecoveryStatus) {
                response.health = startupRecoveryStatus;
                if (clearRecoveryAfterPendingReply) {
                    startupRecoveryStatus.reset();
                    clearRecoveryAfterPendingReply = false;
                }
                return devour::agent::encodeLocalAgentResponse(response);
            }
            if (command == LocalAgentCommand::Capabilities) {
                response.error = capabilitiesError;
                if (omitCapabilities || capabilitiesError != LocalAgentError::None)
                    return devour::agent::encodeLocalAgentResponse(response);
                response.capabilities = LocalAgentCapabilities{
                    .available = capabilitiesAvailable,
                    .protocolVersion = LocalAgentProtocolVersion,
                    .maximumRequestBytes =
                        devour::agent::MaximumAgentRequestBytes,
                    .supportedProtocols = {"wg_adaptive"},
                    .sessionCommandsAvailable = true,
                    .healthCommandAvailable = true,
                };
            } else if (command == LocalAgentCommand::DisconnectSession || command == LocalAgentCommand::SessionStatus) {
                if (!omitSessionProof) response.session = devour::agent::LocalAgentSessionResult{};
            } else if (command == LocalAgentCommand::ReleaseProtection) {
                response.error = releaseError;
                if (!omitReleaseSession && releaseError == LocalAgentError::None) {
                    response.session = devour::agent::LocalAgentSessionResult{};
                }
            } else if (command == LocalAgentCommand::EgressHealth && counterHealthReply) {
                response.counterHealth = counterHealthReply;
                response.includeEgressProof = true;
            } else if (command == LocalAgentCommand::ProtectionStatus) {
                response.error = protectionStatusError;
            } else if (command == LocalAgentCommand::TrafficJournal) {
                response.trafficJournal = devour::agent::TrafficJournalSnapshot{.enabled = true, .nextSequence = 1U,
                    .state = devour::agent::TrafficJournalState::Recording, .generation = 1U};
            } else if (command == LocalAgentCommand::SetDiagnosticsLogging) {
                response.diagnosticsLogging = requests.back().eraseDiagnosticLog || *requests.back().diagnosticsLogging;
            } else if (command == LocalAgentCommand::GetTunnelRoute) {
                response.error = routeError;
                if (!omitRoute && routeError == LocalAgentError::None) {
                    response.tunnelRoute = devour::agent::LocalAgentTunnelRoute{
                        .selection = {
                            .profileId = "22222222-2222-4222-8222-222222222222",
                            .deviceId = "33333333-3333-4333-8333-333333333333",
                            .manifestVersion = 42U,
                            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                        },
                        .interfaceId = invalidRoute ? 0U : 23U,
                        .sourceAddresses = {"10.70.0.2"},
                        .dnsServers = {"10.70.0.1"},
                    };
                }
            }
            return devour::agent::encodeLocalAgentResponse(response);
        }
        expect(method == "Acknowledge", "unexpected D-Bus method");
        if (failAcknowledgement) {
            return std::nullopt;
        }
        const auto acknowledgement =
            devour::agent::decodeResponseAcknowledgement(frame);
        expect(
            acknowledgement.decoded(),
            "acknowledgement frame was invalid");
        if (ownerAckStatus && !requests.empty() && requests.back().context.idempotencyKey.starts_with(
                devour::agent::LinuxOwnerDisconnectKeyPrefix)) {
            const auto session = ownerAckStatus();
            if (!session) return std::nullopt;
            return devour::agent::encodeLocalAgentResponse({.requestId = *acknowledgement.value, .session = *session});
        }
        return devour::agent::encodeResponseAcknowledgementReceipt(
            *acknowledgement.value);
    }
};

[[nodiscard]] StageProfileRequest stageRequest()
{
    StageProfileRequest request{
        .protocolVersion = LocalAgentProtocolVersion,
        .profileId = "11111111-1111-4111-8111-111111111111",
        .deviceId = "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 7U,
        .expectedExitRegion = "us",
        .connectGraceSeconds = 30U,
    };
    for (std::uint32_t index = 0U; index < 2U; ++index) {
        request.candidates.push_back({
            .id = index == 0U
                ? "33333333-3333-4333-8333-333333333333"
                : "44444444-4444-4444-8444-444444444444",
            .entryCode = index == 0U ? "entry-a" : "entry-b",
            .faultDomain = index == 0U ? "rack-a" : "rack-b",
            .protocol = "wg_adaptive",
            .priority = index,
            .transport = CandidateTransport::Udp,
            .envelopeVersion = 1U,
            .recipientKeyId = "device-key-v1",
            .encryptedConfiguration = SecretBytes(
                std::vector<std::uint8_t>{
                    static_cast<std::uint8_t>(index + 1U), 2U, 3U}),
        });
    }
    return request;
}

void validExchangeUsesPinnedRootPeerAndAcknowledgement()
{
    auto transport = std::make_shared<FakeTransport>();
    LinuxSystemBusAgentClient client(configuration(), transport);
    const auto capabilities = client.capabilities();
    expect(capabilities.available, "valid service was unavailable");
    expect(
        capabilities.protocolVersion == LocalAgentProtocolVersion &&
            capabilities.supportedProtocols ==
                std::vector<std::string>{"wg_adaptive"},
        "capabilities response changed");
    expect(
        transport->methods ==
            std::vector<std::string>{"Exchange"},
        "public capabilities reserved a commit lane");
    expect(
        transport->resolveCount == 2U,
        "peer was not revalidated after public discovery");
    expect(
        client.lastError() == LinuxSystemBusAgentClientError::None,
        "successful exchange retained an error");
}


void capabilitiesPreserveAuthenticatedFailureProvenance()
{
    for (int scenario = 0; scenario < 9; ++scenario) {
        auto transport = std::make_shared<FakeTransport>();
        LocalAgentError expected = LocalAgentError::Unavailable;
        switch (scenario) {
        case 0: transport->busConnected = false; break;
        case 1: transport->resolutionFailure = LinuxAgentIdentityFailure::ServiceAbsent; break;
        case 2: transport->failExchange = true; break;
        case 3: transport->peer.uid = 1000U; expected = LocalAgentError::AuthenticationRequired; break;
        case 4: transport->replacementPeer = acceptedPeer(); transport->replacementPeer->uniqueOwner = ":1.43";
            transport->replaceAtResolve = 2U; expected = LocalAgentError::AuthenticationRequired; break;
        case 5: transport->malformedExchange = true; expected = LocalAgentError::InvalidRequest; break;
        case 6: transport->mismatchResponse = true; expected = LocalAgentError::InvalidRequest; break;
        case 7: transport->capabilitiesAvailable = false; break;
        case 8: transport->omitCapabilities = true; expected = LocalAgentError::InvalidRequest; break;
        }
        LinuxSystemBusAgentClient client(configuration(), transport);
        const auto result = client.capabilities();
        expect(!result.available && result.admissionError == expected,
            "capability discovery lost authenticated failure provenance scenario " + std::to_string(scenario));
    }
    for (auto error : {LocalAgentError::Rejected, LocalAgentError::InvalidRequest, LocalAgentError::AuthenticationRequired}) {
        auto transport = std::make_shared<FakeTransport>();
        transport->capabilitiesError = error;
        LinuxSystemBusAgentClient client(configuration(), transport);
        const auto result = client.capabilities();
        expect(!result.available && result.admissionError == error && transport->methods == std::vector<std::string>{"Exchange"},
            "capability discovery erased a valid server refusal or acknowledged a stateless response");
    }
}

void deviceRoutingRulesRideConnectAndOtherModesStayLocal()
{
    const devour::agent::LocalAgentSessionSelection selected{
        .profileId = "11111111-1111-4111-8111-111111111111",
        .deviceId = "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 7U,
        .candidateId = "33333333-3333-4333-8333-333333333333",
    };
    devour::agent::SplitTunnelPolicy rules;
    rules.routingRulesEnabled = true;
    rules.routingRules.push_back(devour::agent::RoutingRule{
        .action = devour::agent::RoutingRuleAction::Block, .domains = {"domain:example.com"}, .ips = {}});
    {
        auto transport = std::make_shared<FakeTransport>();
        LinuxSystemBusAgentClient client(configuration(), transport);
        static_cast<void>(client.connectSession(selected,
            "connect-session:55555555-5555-4555-8555-555555555555", rules));
        expect(transport->requests.size() == 1U &&
                transport->requests.front().command == LocalAgentCommand::ConnectSession &&
                transport->requests.front().splitTunnelPolicy == rules,
            "device routing rules did not ride the Linux connect");
    }
    {
        auto transport = std::make_shared<FakeTransport>();
        LinuxSystemBusAgentClient client(configuration(), transport);
        static_cast<void>(client.connectSession(selected,
            "connect-session:55555555-5555-4555-8555-555555555555", devour::agent::SplitTunnelPolicy{}));
        // The legacy request decodes as an explicit Off policy.
        expect(transport->requests.size() == 1U &&
                transport->requests.front().splitTunnelPolicy.value_or(rules) == devour::agent::SplitTunnelPolicy{},
            "full-tunnel Linux connect changed its policy");
    }
    {
        auto transport = std::make_shared<FakeTransport>();
        LinuxSystemBusAgentClient client(configuration(), transport);
        devour::agent::SplitTunnelPolicy legacy;
        legacy.mode = devour::agent::SplitTunnelMode::Exclude;
        legacy.prefixes.push_back(devour::agent::SplitTunnelPrefix{.address = 0x08080800U, .length = 24U});
        const auto refused = client.connectSession(selected,
            "connect-session:55555555-5555-4555-8555-555555555555", legacy);
        expect(refused.error == LocalAgentError::CapabilityUnavailable && transport->methods.empty(),
            "an unenforceable Linux split mode reached the agent");
    }
    {
        auto transport = std::make_shared<FakeTransport>();
        LinuxSystemBusAgentClient client(configuration(), transport);
        const auto journal = client.trafficJournal({.since = 3U, .setEnabled = true});
        expect(journal && journal->enabled && journal->nextSequence == 1U && transport->requests.size() == 1U &&
                transport->requests.front().command == LocalAgentCommand::TrafficJournal &&
                transport->requests.front().trafficJournalQuery ==
                    devour::agent::TrafficJournalQuery{.since = 3U, .setEnabled = true},
            "traffic journal read did not use the pinned transport");
    }
    {
        auto transport = std::make_shared<FakeTransport>();
        LinuxSystemBusAgentClient client(configuration(), transport);
        expect(client.setDiagnosticsLogging(false) == LocalAgentError::None && transport->requests.size() == 1U &&
                transport->requests.front().diagnosticsLogging == false &&
                transport->methods == std::vector<std::string>{"Exchange"},
            "log switch did not use one stateless request");
        expect(client.eraseDiagnosticLog() == LocalAgentError::None && transport->requests.size() == 2U &&
                transport->requests.back().eraseDiagnosticLog && !transport->requests.back().diagnosticsLogging,
            "erase did not use one stateless request");
    }
}

void ownerStopUsesLegacyLaneOnlyAfterAuthenticatedRefusal()
{
    {
        auto transport = std::make_shared<FakeTransport>();
        LinuxSystemBusAgentClient client(configuration(), transport);
        const auto protection = client.protectionStatusForOwnerRelease();
        expect(!protection.available && client.ownerReleaseStatusCapabilityRefused() &&
                transport->requests.size() == 1U &&
                transport->requests.front().command == LocalAgentCommand::ProtectionStatus,
            "Linux agent refusal did not select the legacy owner Stop lane");
    }
    for (int scenario = 0; scenario < 3; ++scenario) {
        auto transport = std::make_shared<FakeTransport>();
        if (scenario == 0) transport->failExchange = true;
        if (scenario == 1) transport->protectionStatusError = LocalAgentError::Rejected;
        if (scenario == 2) transport->busConnected = false;
        LinuxSystemBusAgentClient client(configuration(), transport);
        static_cast<void>(client.protectionStatusForOwnerRelease());
        expect(!client.ownerReleaseStatusCapabilityRefused(),
            "a lost or other refusal selected the legacy owner Stop lane " + std::to_string(scenario));
    }
}

void encryptedStageUsesExistingBoundedWireProtocol()
{
    auto transport = std::make_shared<FakeTransport>();
    LinuxSystemBusAgentClient client(configuration(), transport);
    auto request = stageRequest();
    const auto expectedPayload =
        devour::agent::encodeStageProfilePayload(request);
    const auto result = client.stageProfile(std::move(request));
    expect(result.succeeded(), "encrypted stage failed");
    expect(
        transport->requests.size() == 1U &&
            transport->requests.front().command ==
                LocalAgentCommand::StageProfile &&
            transport->requests.front().stageProfile.has_value() &&
            devour::agent::encodeStageProfilePayload(
                *transport->requests.front().stageProfile) ==
                expectedPayload,
        "stage request did not preserve LocalAgentWire payload");
}

void busAndIdentityFailuresStopBeforeMutation()
{
    {
        auto transport = std::make_shared<FakeTransport>();
        transport->busConnected = false;
        LinuxSystemBusAgentClient client(configuration(), transport);
        expect(!client.capabilities().available, "disconnected bus accepted");
        expect(
            client.lastError() ==
                LinuxSystemBusAgentClientError::BusUnavailable &&
                transport->methods.empty(),
            "bus failure reached the service");
    }
    {
        auto transport = std::make_shared<FakeTransport>();
        transport->peer.uid = 1000U;
        LinuxSystemBusAgentClient client(configuration(), transport);
        expect(!client.capabilities().available, "non-root peer accepted");
        expect(
            client.lastError() ==
                LinuxSystemBusAgentClientError::ServerIdentityRejected &&
                transport->methods.empty(),
            "identity rejection reached the service");
    }
    {
        auto transport = std::make_shared<FakeTransport>();
        transport->peer.executableSha256 = std::string(64U, 'b');
        LinuxSystemBusAgentClient client(configuration(), transport);
        expect(!client.capabilities().available, "wrong executable accepted");
        expect(
            client.lastError() ==
                LinuxSystemBusAgentClientError::ServerIdentityRejected &&
                transport->methods.empty(),
            "digest rejection reached the service");
    }
}

void onlyMissingAgentMapsToServiceUnavailable()
{
    for (const auto failure : {LinuxAgentIdentityFailure::ServiceAbsent,
            LinuxAgentIdentityFailure::OwnerUnavailable, LinuxAgentIdentityFailure::SystemdUnavailable,
            LinuxAgentIdentityFailure::UnitPropertiesUnavailable, LinuxAgentIdentityFailure::WrongUnit,
            LinuxAgentIdentityFailure::MainPidMismatch, LinuxAgentIdentityFailure::ExecStartMismatch,
            LinuxAgentIdentityFailure::UnsafeParent, LinuxAgentIdentityFailure::UnsafeFile,
            LinuxAgentIdentityFailure::Symlink, LinuxAgentIdentityFailure::ExecutableReadFailed,
            LinuxAgentIdentityFailure::ExecutableChanged, LinuxAgentIdentityFailure::OwnerChanged,
            LinuxAgentIdentityFailure::UnsupportedPlatform}) {
        auto transport = std::make_shared<FakeTransport>();
        transport->resolutionFailure = failure;
        LinuxSystemBusAgentClient client(configuration(), transport);
        expect(!client.capabilities().available && transport->methods.empty(),
            "untrusted peer reached Exchange");
        expect(client.lastIdentityFailure() == failure && client.lastError() ==
            (failure == LinuxAgentIdentityFailure::ServiceAbsent
                ? LinuxSystemBusAgentClientError::ServiceUnavailable
                : LinuxSystemBusAgentClientError::ServerIdentityRejected),
            "identity failure was disguised as missing service");
    }
    auto transport = std::make_shared<FakeTransport>();
    transport->peer.executableSha256 = std::string(64U, 'b');
    LinuxSystemBusAgentClient client(configuration(), transport);
    expect(!client.capabilities().available && client.lastIdentityFailure() ==
        LinuxAgentIdentityFailure::HashMismatch && transport->diagnostics ==
        std::vector<LinuxAgentIdentityFailure>{LinuxAgentIdentityFailure::HashMismatch},
        "pinned SHA mismatch did not emit bounded identity reason");
}

void ownerReplacementFailsBeforeAcknowledgement()
{
    auto transport = std::make_shared<FakeTransport>();
    transport->replacementPeer = acceptedPeer();
    transport->replacementPeer->uniqueOwner = ":1.43";
    transport->replacementPeer->pid = 4343U;
    transport->replaceAtResolve = 2U;
    LinuxSystemBusAgentClient client(configuration(), transport);
    expect(!client.capabilities().available, "replaced owner accepted");
    expect(
        client.lastError() == LinuxSystemBusAgentClientError::PeerChanged &&
            transport->methods == std::vector<std::string>{"Exchange"},
        "owner replacement reached acknowledgement");
}

void ownerReplacementAfterAcknowledgementIsRefused()
{
    auto transport = std::make_shared<FakeTransport>();
    transport->replacementPeer = acceptedPeer();
    transport->replacementPeer->uniqueOwner = ":1.43";
    transport->replaceAtResolve = 3U;
    LinuxSystemBusAgentClient client(configuration(), transport);
    expect(!client.stageProfile(stageRequest()).succeeded() && client.lastError() ==
        LinuxSystemBusAgentClientError::PeerChanged && client.lastIdentityFailure() ==
        LinuxAgentIdentityFailure::OwnerChanged && transport->methods ==
        std::vector<std::string>{"Exchange", "Acknowledge"},
        "changed owner after acknowledgement was accepted");
}

void responseAndAcknowledgementFailuresStayFailClosed()
{
    {
        auto transport = std::make_shared<FakeTransport>();
        transport->mismatchResponse = true;
        LinuxSystemBusAgentClient client(configuration(), transport);
        expect(!client.capabilities().available, "mismatched reply accepted");
        expect(
            client.lastError() ==
                LinuxSystemBusAgentClientError::MismatchedResponse &&
                transport->methods == std::vector<std::string>{"Exchange"},
            "mismatched reply reached acknowledgement");
    }
    {
        auto transport = std::make_shared<FakeTransport>();
        transport->failAcknowledgement = true;
        LinuxSystemBusAgentClient client(configuration(), transport);
        expect(!client.stageProfile(stageRequest()).succeeded(), "missing receipt accepted");
        expect(
            client.lastError() ==
                LinuxSystemBusAgentClientError::AcknowledgementFailure,
            "missing receipt returned the wrong error");
    }
}

void invalidConfigurationIsRejected()
{
    const auto reject = [](LinuxSystemBusAgentClientConfiguration invalid) {
        bool rejected = false;
        try {
            [[maybe_unused]] LinuxSystemBusAgentClient client(
                std::move(invalid), std::make_shared<FakeTransport>());
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        expect(rejected, "invalid Linux agent configuration was accepted");
    };
    auto invalid = configuration();
    invalid.serviceName = ":1.42";
    reject(std::move(invalid));
    invalid = configuration();
    invalid.objectPath = "/com//Agent1";
    reject(std::move(invalid));
    invalid = configuration();
    invalid.expectedServerExecutableSha256 = "abcd";
    reject(std::move(invalid));
    invalid = configuration();
    invalid.expectedServerExecutableSha256 = std::string(64U, '0');
    reject(std::move(invalid));
    invalid = configuration();
    invalid.requestTimeout =
        devour::agent::LinuxAgentMaximumDeadlineHorizon +
        std::chrono::milliseconds(1);
    reject(std::move(invalid));
}

void explicitProtectionReleaseRequiresAcknowledgedSessionResult()
{
    constexpr auto key = "release-protection:11111111-1111-4111-8111-111111111111";
    auto transport = std::make_shared<FakeTransport>();
    LinuxSystemBusAgentClient client(configuration(), transport);
    const auto result = client.releaseProtection(key);
    expect(result.succeeded() && result.state ==
        devour::agent::LocalAgentConnectionState::Disconnected &&
        transport->methods == std::vector<std::string>{"Exchange", "Acknowledge"} &&
        transport->requests.front().command == LocalAgentCommand::ReleaseProtection &&
        transport->requests.front().context.idempotencyKey == key,
        "physical release lost its authenticated acknowledged mutation");

    transport->omitReleaseSession = true;
    expect(!client.releaseProtection(key).succeeded() && client.lastError() ==
        LinuxSystemBusAgentClientError::InvalidResponse,
        "missing release session result was accepted as success");
    transport->omitReleaseSession = false;
    transport->failAcknowledgement = true;
    expect(client.releaseProtection(key).error == LocalAgentError::Unavailable,
        "lost release receipt was reported as committed");
    transport->failAcknowledgement = false;
    transport->releaseError = LocalAgentError::Rejected;
    expect(client.releaseProtection(key).error == LocalAgentError::Rejected,
        "service release failure was hidden");
}

void tunnelRouteRequiresAuthenticatedCompleteEvidence()
{
    auto transport = std::make_shared<FakeTransport>();
    LinuxSystemBusAgentClient client(configuration(), transport);
    const auto result = client.tunnelRoute();
    expect(result.succeeded() && result.route->interfaceId == 23U &&
        result.route->selection.manifestVersion == 42U &&
        result.route->sourceAddresses == std::vector<std::string>{"10.70.0.2"} &&
        result.route->dnsServers == std::vector<std::string>{"10.70.0.1"} &&
        transport->requests.front().command == LocalAgentCommand::GetTunnelRoute &&
        transport->requests.front().context.idempotencyKey.empty() &&
        transport->methods == std::vector<std::string>{"Exchange", "Acknowledge"},
        "route lost authenticated read-only snapshot semantics");
    transport->omitRoute = true;
    expect(!client.tunnelRoute().succeeded() && client.lastError() ==
        LinuxSystemBusAgentClientError::InvalidResponse,
        "missing successful route payload was accepted");
    transport->omitRoute = false;
    transport->invalidRoute = true;
    expect(!client.tunnelRoute().succeeded() && client.lastError() ==
        LinuxSystemBusAgentClientError::InvalidResponse,
        "malformed route was accepted by client");
    transport->invalidRoute = false;
    transport->routeError = LocalAgentError::CapabilityUnavailable;
    expect(client.tunnelRoute().error == LocalAgentError::CapabilityUnavailable,
        "service route refusal did not survive transport");
    transport->routeError = LocalAgentError::None;
    transport->failAcknowledgement = true;
    expect(!client.tunnelRoute().succeeded(), "route accepted without authenticated receipt");
    transport->failAcknowledgement = false;
    transport->peer.uid = 1000U;
    expect(!client.tunnelRoute().succeeded(), "non-root service supplied route evidence");
}

void ownerLossInterruptsOutstandingCallAndConfirmsRelease()
{
    using namespace std::chrono_literals;
    using namespace devour::agent;
    const LocalAgentSessionSelection selection{
        .profileId = "11111111-1111-4111-8111-111111111111",
        .deviceId = "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 7U,
        .candidateId = "33333333-3333-4333-8333-333333333333",
    };
    struct ResetShutdown {
        ~ResetShutdown() { linuxHeldOwnerStopping.store(false); }
    } reset;
    for (const auto stalled : {LocalAgentCommand::ConnectSession, LocalAgentCommand::SessionHealth}) {
        linuxHeldOwnerStopping.store(false);
        auto ordinary = std::make_shared<FakeTransport>();
        auto control = std::make_shared<FakeTransport>();
        std::promise<void> waiting;
        auto entered = waiting.get_future();
        ordinary->withhold = [&](const auto command, const auto timeout) {
            if (command != stalled) return false;
            waiting.set_value();
            const auto until = LinuxAgentClock::now() + (std::min)(timeout, 2000ms);
            while (!linuxAgentCallCancelled() && LinuxAgentClock::now() < until)
                std::this_thread::sleep_for(2ms);
            return true;
        };
        unsigned disconnects = 0, statuses = 0;
        control->withhold = [&](const auto command, const auto timeout) {
            // Stall one Stop exchange. Its retry still needs the final ACK.
            if (command == LocalAgentCommand::DisconnectSession && ++disconnects == 1) {
                std::this_thread::sleep_for((std::min)(timeout, 75ms));
                return true;
            }
            return false;
        };
        control->ownerAckStatus = [&]() -> std::optional<LocalAgentSessionResult> {
            if (++statuses == 1) return std::nullopt;
            if (statuses == 2) return LocalAgentSessionResult{.sessionError = LocalAgentSessionError::RecoveryRequired};
            return LocalAgentSessionResult{};
        };
        auto outstanding = std::async(std::launch::async, [&] {
            LinuxSystemBusAgentClient client(configuration(), ordinary);
            if (stalled == LocalAgentCommand::ConnectSession)
                return client.connectSession(selection, "connect-session:44444444-4444-4444-8444-444444444444").succeeded();
            return client.sessionHealth().succeeded();
        });
        const bool dispatched = entered.wait_for(1s) == std::future_status::ready;
        const auto start = LinuxAgentClock::now();
        beginLinuxHeldOwnerShutdown();
        const auto deadline = start + 1500ms;
        auto release = std::async(std::launch::async, [&] {
            LinuxSystemBusAgentClient client(configuration(), control);
            return confirmLinuxOwnerRelease(client, "55555555-5555-4555-8555-555555555555", deadline);
        });
        const bool ordinaryUnwound = outstanding.wait_for(250ms) == std::future_status::ready;
        const bool ordinarySucceeded = outstanding.get();
        const bool confirmed = release.get();
        const auto observed = std::to_string(static_cast<int>(stalled));
        expect(dispatched && ordinaryUnwound && !ordinarySucceeded,
            "ordinary exchange did not unwind upon owner loss, command " + observed);
        expect(confirmed && LinuxAgentClock::now() < deadline,
            "owner release lacked a receipt within its budget, command " + observed +
            ", disconnects " + std::to_string(disconnects) + ", statuses " + std::to_string(statuses));
        expect(disconnects == 4 && statuses == 3, "owner release skipped the final snapshot or repeated a retry");
        expect(std::ranges::all_of(control->requests, [](const auto& request) {
            return request.context.requestId == "55555555-5555-4555-8555-555555555555" &&
                request.context.idempotencyKey == "owner-release:55555555-5555-4555-8555-555555555555";
        }), "the release retry generated a fresh receipt identity");
        expect(ordinary->timeouts.front() == LinuxAgentRequestTimeout &&
            std::ranges::all_of(control->timeouts, [](const auto timeout) { return timeout <= LinuxOwnerReleaseExchange; }),
            "owner release extended an ordinary or release exchange budget");
    }
}

void heldClientScopesOrdinaryDisconnectToItsOwnSession()
{
    using namespace devour::agent;
    constexpr auto key = "disconnect-session:55555555-5555-4555-8555-555555555555";
    auto transport = std::make_shared<FakeTransport>();
    LinuxSystemBusAgentClient client(configuration(), transport);
    expect(client.disconnectSession(key).succeeded() && transport->requests.back().context.idempotencyKey == key,
        "an explicit standalone Disconnect lost its ordinary request scope");
    const bool previous = linuxHeldConnectProcess.exchange(true);
    const auto released = client.disconnectSession(key);
    const auto explicitStop = client.disconnectSession(
        std::string(LinuxExplicitRecoveryDisconnectKeyPrefix) + "55555555-5555-4555-8555-555555555555");
    linuxHeldConnectProcess.store(previous);
    constexpr auto heldKey = "disconnect-held-session:55555555-5555-4555-8555-555555555555";
    expect(released.succeeded() && explicitStop.succeeded() && transport->requests.size() == 3U &&
        transport->requests[1].context.idempotencyKey == heldKey &&
        transport->requests[2].context.idempotencyKey == heldKey,
        "a held process issued an unscoped ordinary Disconnect");
}

void ownerReleaseRequiresSessionProofPayload()
{
    auto transport = std::make_shared<FakeTransport>();
    transport->omitSessionProof = true;
    LinuxSystemBusAgentClient client(configuration(), transport);
    expect(!client.disconnectSession("disconnect-session:55555555-5555-4555-8555-555555555555").succeeded() &&
        !client.sessionStatus().succeeded(), "an acknowledged but empty reply confirmed teardown");
}

void egressHealthNegotiatesTheDiagnosticReply()
{
    using namespace devour::agent;
    auto transport = std::make_shared<FakeTransport>();
    LinuxSystemBusAgentClient client(configuration(), transport);
    const LocalAgentHealthSnapshot snapshot{
        .selection = {"22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333", 42U, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .dnsHealthy = true,
    };
    transport->counterHealthReply = LocalAgentHealthResult{
        .adapterErrorCode = "egress_probe_failed", .snapshot = snapshot};
    const auto failed = client.counterHealth();
    expect(failed.succeeded() && failed.snapshot->selection == snapshot.selection &&
        failed.adapterErrorCode == "egress_probe_failed", "Linux client discarded the bound outage reply");

    transport->counterHealthReply->adapterErrorCode.clear();
    transport->counterHealthReply->snapshot->egressProbeHealthy = true;
    transport->counterHealthReply->snapshot->probeFresh = true;
    const auto restored = client.counterHealth();
    expect(restored.succeeded() && restored.snapshot->probeFresh && restored.snapshot->egressProbeHealthy,
        "Linux client discarded the fresh recovery reply");

    transport->counterHealthReply.reset();
    transport->startupRecoveryStatus = LocalAgentHealthResult{.snapshot = snapshot};
    const auto legacy = client.counterHealth();
    expect(legacy.succeeded() && legacy.snapshot->selection == snapshot.selection &&
        transport->requests.size() == 3 && transport->requests.back().command == LocalAgentCommand::EgressHealth,
        "Linux client failed to use a legacy health reply from the same exchange");
}

void startupRecoveryStatusUsesPinnedPeerWithoutAcknowledgement()
{
    using namespace devour::agent;
    auto transport = std::make_shared<FakeTransport>();
    LinuxSystemBusAgentClient client(configuration(), transport);
    transport->startupRecoveryStatus = LocalAgentHealthResult{
        .sessionError = LocalAgentSessionError::RecoveryFailure,
        .adapterErrorCode = std::string(LinuxStartupRecoveryFailedCode),
    };
    const auto failed = client.sessionStatus();
    expect(!failed.succeeded() && failed.sessionError == LocalAgentSessionError::RecoveryFailure &&
        failed.adapterErrorCode == LinuxStartupRecoveryFailedCode &&
        failed.state == LocalAgentConnectionState::CleanupRequired &&
        transport->methods == std::vector<std::string>{"Exchange"} && transport->resolveCount == 2U,
        "startup failure was hidden, unpinned, or sent through the blocked acknowledgement lane");
    const auto automaticDisconnect =
        client.disconnectSession("disconnect-session:55555555-5555-4555-8555-555555555555");
    expect(automaticDisconnect.sessionError == LocalAgentSessionError::RecoveryFailure &&
        transport->recoveryRequests.empty() && transport->methods.size() == 2U,
        "ordinary Disconnect was treated as an explicit request to restart the service");

    transport->startupRecoveryStatus->sessionError = LocalAgentSessionError::RecoveryRequired;
    transport->startupRecoveryStatus->adapterErrorCode = LinuxStartupRecoveryPendingCode;
    const auto pending = client.sessionStatus();
    expect(!pending.succeeded() && pending.sessionError == LocalAgentSessionError::RecoveryRequired &&
        pending.adapterErrorCode == LinuxStartupRecoveryPendingCode &&
        transport->methods == std::vector<std::string>{"Exchange", "Exchange", "Exchange"},
        "pending startup recovery did not remain distinct from failure and clean teardown");
    transport->peer.uid = 1000U;
    expect(client.sessionStatus().error == LocalAgentError::Unavailable && transport->methods.size() == 3U,
        "an unpinned agent supplied startup recovery status");
}

void explicitStartupRecoveryRequiresReplacementAndAcknowledgedCleanup()
{
    using namespace devour::agent;
    using Retry = FakeTransport::RecoveryRetry;
    const auto key = std::string(LinuxExplicitRecoveryDisconnectKeyPrefix) + "55555555-5555-4555-8555-555555555555";
    for (const auto retry : {Retry::Recovered, Retry::Denied, Retry::StillFailed, Retry::SlowReply, Retry::LostReply, Retry::AutomaticExit}) {
        const bool recovered = retry != Retry::Denied && retry != Retry::StillFailed;
        auto transport = std::make_shared<FakeTransport>();
        LinuxSystemBusAgentClient client(configuration(), transport);
        transport->startupRecoveryStatus = LocalAgentHealthResult{
            .sessionError = LocalAgentSessionError::RecoveryFailure,
            .adapterErrorCode = std::string(LinuxStartupRecoveryFailedCode),
        };
        transport->recoveryRetry = retry;
        const auto stopped = client.disconnectSession(key);
        expect(transport->recoveryRequests.size() == 1U &&
            transport->recoveryRequests.front().idempotencyKey == key &&
            transport->recoveryRequests.front().requestId == transport->requests.front().context.requestId,
            "explicit Disconnect did not submit one correlated startup-recovery retry");
        auto methods = std::vector<std::string>{"Exchange", std::string(LinuxRetryStartupRecoveryMethod)};
        if (retry != Retry::Denied) {
            methods.emplace_back("Exchange");
            expect(transport->requests.size() == (recovered ? 3U : 2U) &&
                transport->peer.uniqueOwner == ":1.43" &&
                transport->requests.back().context.idempotencyKey == key &&
                transport->requests.back().context.requestId == transport->recoveryRequests.front().requestId,
                "accepted retry did not wait for the replacement's pinned Disconnect");
        }
        if (recovered) {
            methods.emplace_back("Exchange");
            methods.emplace_back("Acknowledge");
            expect(stopped.succeeded() && stopped.state == LocalAgentConnectionState::Disconnected &&
                !stopped.selection && stopped.adapterErrorCode.empty(),
                "no clean Disconnect proof returned from the replacement");
        } else if (retry == Retry::Denied) {
            expect(stopped.error == LocalAgentError::AuthenticationRequired, "denied retry lost its authorization result");
        } else {
            expect(!stopped.succeeded() && stopped.sessionError == LocalAgentSessionError::RecoveryFailure &&
                stopped.state == LocalAgentConnectionState::CleanupRequired,
                "a denied retry or a failed replacement confirmed recovery");
        }
        expect(transport->methods == methods, "startup retry bypassed or repeated the clean acknowledgement");
    }
}

void explicitStopRestoresPersistentDebtWithoutAnAdmission()
{
    using namespace devour::agent;
    constexpr auto id = "55555555-5555-4555-8555-555555555555";
    enum class Fault { Journal, Adapter, Guard, Nft, BeforeBusName, ReleaseHang, Denied };
    for (const auto fault : {Fault::Journal, Fault::Adapter, Fault::Guard, Fault::Nft,
            Fault::BeforeBusName, Fault::ReleaseHang, Fault::Denied}) {
        auto transport = std::make_shared<FakeTransport>();
        bool guard = true;
        bool tunnel = true;
        bool disconnectAcknowledged = false;
        bool releaseWedged = false;
        if (fault == Fault::BeforeBusName) transport->resolutionFailure = LinuxAgentIdentityFailure::ServiceAbsent;
        transport->withhold = [&](const LocalAgentCommand command, const auto timeout) {
            expect(timeout <= LinuxExplicitStopNativeBudget, "explicit Stop native lane exceeded its budget");
            if (command == LocalAgentCommand::DisconnectSession) {
                if (fault != Fault::ReleaseHang) return true;
                tunnel = false;
            }
            if (command == LocalAgentCommand::ReleaseProtection) {
                disconnectAcknowledged = transport->methods.size() >= 3U && transport->methods[1] == "Acknowledge";
                releaseWedged = true;
                return true;
            }
            return false;
        };
        transport->restoreNetwork = [&] {
            expect(guard && (tunnel || releaseWedged), "ordinary fault was repaired before forced cleanup");
            if (fault == Fault::Denied) return std::string("denied");
            tunnel = false;
            guard = false;
            return std::string("ok");
        };
        LinuxSystemBusAgentClient client(configuration(), transport);
        const auto stopped = client.stopAndRestoreNetwork(id);
        expect(transport->restoreActivations == 1U && stopped.restore.has_value(), "explicit Stop never reached independent restore service");
        expect(std::ranges::none_of(transport->requests, [](const auto& request) {
            return request.context.idempotencyKey.starts_with(LinuxOwnerDisconnectKeyPrefix);
        }), "explicit restore revived retired admission authority");
        if (fault == Fault::Denied) {
            expect(stopped.restore->status == LinuxNetworkRestoreStatus::Denied && !stopped.confirmed && guard && tunnel,
                "denied request mutated the network or lost the typed result");
        } else {
            expect(stopped.restore->status == LinuxNetworkRestoreStatus::Restored && stopped.confirmed && !guard && !tunnel,
                "authorized request did not restore the baseline while the fault persisted");
        }
        if (fault == Fault::ReleaseHang)
            expect(disconnectAcknowledged && releaseWedged, "guard hang did not occur after ordinary Disconnect ACK");
    }
}

void explicitStopReportsExactRestoreDebt()
{
    using namespace devour::agent;
    auto transport = std::make_shared<FakeTransport>();
    transport->resolutionFailure = LinuxAgentIdentityFailure::ServiceAbsent;
    transport->restoreNetwork = [] { return std::string("incomplete\nlink:DevourHy2\ntable:inet/devour_journal"); };
    LinuxSystemBusAgentClient client(configuration(), transport);
    const auto stopped = client.stopAndRestoreNetwork("55555555-5555-4555-8555-555555555555");
    expect(!stopped.confirmed && stopped.restore && stopped.restore->status == LinuxNetworkRestoreStatus::Incomplete &&
        stopped.restore->remaining == std::vector<std::string>{"link:DevourHy2", "table:inet/devour_journal"},
        "the restore receipt lost the exact network debt");
}

void explicitStopPreservesLargeAndBoundedRestoreReceipts()
{
    using namespace devour::agent;
    auto transport = std::make_shared<FakeTransport>();
    transport->resolutionFailure = LinuxAgentIdentityFailure::ServiceAbsent;
    LinuxSystemBusAgentClient client(configuration(), transport);
    LinuxNetworkRestoreResult native{.status = LinuxNetworkRestoreStatus::Incomplete};
    for (std::size_t index = 0; index < 160U; ++index) {
        native.remaining.push_back("route:devour:example-residual-" + std::to_string(index));
    }
    const auto id = "55555555-5555-4555-8555-555555555555";
    const auto completeReceipt = encodeLinuxNetworkRestoreReply(native);
    expect(completeReceipt.size() > 4096U, "fixture did not exceed the old client limit");
    transport->restoreNetwork = [&] { return completeReceipt; };
    const auto large = client.stopAndRestoreNetwork(id);
    expect(large.restore && large.restore->status == LinuxNetworkRestoreStatus::Incomplete &&
        large.restore->remaining == native.remaining && !large.confirmed,
        "a large valid restore receipt became unavailable or lost residuals");

    native.remaining = {"table:inet:ambiguous\nname%\x1b", std::string(MaximumLinuxNetworkRestoreReplyBytes, 'x'),
        "link:DevourHy2", std::string(MaximumLinuxNetworkRestoreReplyBytes, 'y')};
    transport->restoreNetwork = [&] { return encodeLinuxNetworkRestoreReply(native); };
    const auto capped = client.stopAndRestoreNetwork(id);
    expect(transport->restoreNetwork().size() <= MaximumLinuxNetworkRestoreReplyBytes && capped.restore &&
        capped.restore->status == LinuxNetworkRestoreStatus::Incomplete &&
        capped.restore->remaining == std::vector<std::string>{"table:inet:ambiguous%0Aname%25%1B",
            "link:DevourHy2", "residuals:omitted:2"} && !capped.confirmed,
        "the reply cap lost the residual count or let the kernel name alter the receipt");
}

void heldReleaseEchoesAdmissionFromItsInFlightConnect()
{
    using namespace std::chrono_literals;
    using namespace devour::agent;
    struct RestoreHeldClient {
        bool held = linuxHeldConnectProcess.exchange(true);
        ~RestoreHeldClient()
        {
            linuxHeldConnectProcess.store(held);
            linuxHeldOwnerStopping.store(false);
        }
    } restore;
    constexpr auto operationId = "55555555-5555-4555-8555-555555555555";
    auto ordinary = std::make_shared<FakeTransport>();
    auto control = std::make_shared<FakeTransport>();
    control->admissionNonce = "0123456789abcdef0123456789abcdef";
    control->ownerAckStatus = [] { return LocalAgentSessionResult{}; };
    std::promise<std::string> dispatchedConnect;
    auto admitted = dispatchedConnect.get_future();
    ordinary->withhold = [&](const auto command, const auto timeout) {
        if (command != LocalAgentCommand::ConnectSession) return false;
        dispatchedConnect.set_value(ordinary->requests.back().context.requestId);
        const auto until = LinuxAgentClock::now() + (std::min)(timeout, 2000ms);
        while (!linuxAgentCallCancelled() && LinuxAgentClock::now() < until)
            std::this_thread::sleep_for(2ms);
        return true;
    };
    auto outstanding = std::async(std::launch::async, [&] {
        LinuxSystemBusAgentClient client(configuration(), ordinary);
        return client.connectSession({
            .profileId = "11111111-1111-4111-8111-111111111111",
            .deviceId = "22222222-2222-4222-8222-222222222222",
            .manifestVersion = 7U,
            .candidateId = "33333333-3333-4333-8333-333333333333",
        }, "connect-session:44444444-4444-4444-8444-444444444444");
    });
    expect(admitted.wait_for(1s) == std::future_status::ready, "held Connect never reached admission");
    const auto connectRequestId = admitted.get();
    beginLinuxHeldOwnerShutdown();
    LinuxSystemBusAgentClient release(configuration(), control);
    expect(confirmLinuxOwnerRelease(release, operationId, LinuxAgentClock::now() + 1500ms) &&
        !outstanding.get().succeeded(), "the held release required the stalled Connect reply");
    expect(control->admissionRequests == std::vector<std::string>{connectRequestId} &&
        control->requests.size() == 1U && control->requests.front().context.requestId == operationId &&
        control->requests.front().context.idempotencyKey ==
            std::string(LinuxOwnerDisconnectKeyPrefix) + operationId + ':' + control->admissionNonce,
        "owner release did not echo the nonce of the exact stalled Connect");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"pinned root peer and acknowledgement",
         validExchangeUsesPinnedRootPeerAndAcknowledgement},
        {"capability failure provenance", capabilitiesPreserveAuthenticatedFailureProvenance},
        {"device routing rules on connect", deviceRoutingRulesRideConnectAndOtherModesStayLocal},
        {"owner Stop lane after authenticated refusal", ownerStopUsesLegacyLaneOnlyAfterAuthenticatedRefusal},
        {"bounded encrypted stage", encryptedStageUsesExistingBoundedWireProtocol},
        {"bus and identity fail closed", busAndIdentityFailuresStopBeforeMutation},
        {"identity rejection differs from absence", onlyMissingAgentMapsToServiceUnavailable},
        {"owner replacement", ownerReplacementFailsBeforeAcknowledgement},
        {"owner replacement after acknowledgement", ownerReplacementAfterAcknowledgementIsRefused},
        {"response and acknowledgement failures",
         responseAndAcknowledgementFailuresStayFailClosed},
        {"configuration validation", invalidConfigurationIsRejected},
        {"acknowledged protection release", explicitProtectionReleaseRequiresAcknowledgedSessionResult},
        {"authenticated tunnel route", tunnelRouteRequiresAuthenticatedCompleteEvidence},
        {"owner loss bounds Connect, health, Stop and lost reply", ownerLossInterruptsOutstandingCallAndConfirmsRelease},
        {"held process scopes ordinary Disconnect", heldClientScopesOrdinaryDisconnectToItsOwnSession},
        {"owner release requires a session proof payload", ownerReleaseRequiresSessionProofPayload},
        {"egress health preserves failure, recovery and legacy health", egressHealthNegotiatesTheDiagnosticReply},
        {"startup recovery is typed and pinned outside the acknowledgement lane", startupRecoveryStatusUsesPinnedPeerWithoutAcknowledgement},
        {"explicit startup recovery needs replacement and cleanup proof", explicitStartupRecoveryRequiresReplacementAndAcknowledgedCleanup},
        {"explicit Stop restores persistent debt even before the VPN name exists or after admission revocation", explicitStopRestoresPersistentDebtWithoutAnAdmission},
        {"incomplete restore preserves exact remaining network objects", explicitStopReportsExactRestoreDebt},
        {"large restore receipts preserve debt and bound the reported count", explicitStopPreservesLargeAndBoundedRestoreReceipts},
        {"held release echoes the exact in-flight Connect admission", heldReleaseEchoesAdmissionFromItsInFlightConnect},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
