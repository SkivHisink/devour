#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxSystemBusAgentClient.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstdint>
#include <functional>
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
    bool omitReleaseSession{false};
    LocalAgentError releaseError{LocalAgentError::None};
    bool omitRoute{false};
    bool invalidRoute{false};
    LocalAgentError routeError{LocalAgentError::None};
    LocalAgentError protectionStatusError{LocalAgentError::CapabilityUnavailable};
    std::size_t resolveCount{0U};
    std::vector<std::string> methods;
    std::vector<LocalAgentWireRequest> requests;

    [[nodiscard]] bool connected() const noexcept override
    {
        return busConnected;
    }

    [[nodiscard]] LinuxAgentIdentityResult
    resolvePeer(const std::string& serviceName) override
    {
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
        expect(
            objectPath == "/app/devour/client/Agent1" &&
                interfaceName == "app.devour.client.Agent1",
            "unexpected D-Bus endpoint");
        expect(
            timeout == devour::agent::LinuxAgentRequestTimeout,
            "production timeout changed");
        methods.push_back(method);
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
            LocalAgentWireResponse response{
                .requestId = mismatchResponse
                    ? "00000000-0000-4000-8000-000000000000"
                    : requestId,
                .error = LocalAgentError::None,
            };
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
            } else if (command == LocalAgentCommand::ReleaseProtection) {
                response.error = releaseError;
                if (!omitReleaseSession && releaseError == LocalAgentError::None) {
                    response.session = devour::agent::LocalAgentSessionResult{};
                }
            } else if (command == LocalAgentCommand::ProtectionStatus) {
                response.error = protectionStatusError;
            } else if (command == LocalAgentCommand::TrafficJournal) {
                response.trafficJournal = devour::agent::TrafficJournalSnapshot{.enabled = true, .nextSequence = 1U};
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
            std::vector<std::string>{"Exchange", "Acknowledge"},
        "two-phase method order changed");
    expect(
        transport->resolveCount == 3U,
        "peer was not revalidated after both calls");
    expect(
        client.lastError() == LinuxSystemBusAgentClientError::None,
        "successful exchange retained an error");
}


void capabilitiesPreserveAuthenticatedFailureProvenance()
{
    for (int scenario = 0; scenario < 10; ++scenario) {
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
        case 7: transport->failAcknowledgement = true; expected = LocalAgentError::Rejected; break;
        case 8: transport->capabilitiesAvailable = false; break;
        case 9: transport->omitCapabilities = true; expected = LocalAgentError::InvalidRequest; break;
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
        expect(!result.available && result.admissionError == error, "capability discovery erased a valid server refusal");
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
    expect(!client.capabilities().available && client.lastError() ==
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
        expect(!client.capabilities().available, "missing receipt accepted");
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
