#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxPrivilegedAgentService.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
#include <map>
#include <stdexcept>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::ILinuxAgentAuthorizer;
using devour::agent::ILinuxPrivilegedAgentBackend;
using devour::agent::LinuxAgentAuthorizationAction;
using devour::agent::LinuxAgentAuthorizationResult;
using devour::agent::LinuxPrivilegedAgentService;
using devour::agent::LinuxPrivilegedAgentServiceConfiguration;
using devour::agent::LinuxPrivilegedAgentServiceError;
using devour::agent::LocalAgentCapabilities;
using devour::agent::LocalAgentCommand;
using devour::agent::LocalAgentError;
using devour::agent::LocalAgentProtocolVersion;
using devour::agent::LocalAgentRequestContext;
using devour::agent::LocalAgentWireBytes;
using devour::agent::LocalAgentWireRequest;
using devour::agent::LocalAgentWireResponse;
using devour::agent::StageProfileRequest;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class FakeAuthorizer final : public ILinuxAgentAuthorizer {
public:
    std::deque<LinuxAgentAuthorizationResult> results;
    std::map<std::string, std::optional<std::uint32_t>> senderUids;
    std::vector<std::tuple<
        std::string,
        LinuxAgentAuthorizationAction,
        bool>> calls;

    [[nodiscard]] std::optional<std::uint32_t> senderUid(const std::string& sender) override
    {
        const auto found = senderUids.find(sender);
        if (found != senderUids.end()) return found->second;
        return sender == ":1.101" ? 1001U : 1000U;
    }

    [[nodiscard]] LinuxAgentAuthorizationResult authorize(
        const std::string& uniqueSender,
        const LinuxAgentAuthorizationAction action,
        const bool allowUserInteraction) override
    {
        calls.emplace_back(
            uniqueSender, action, allowUserInteraction);
        if (results.empty()) {
            if ((uniqueSender == ":1.101" || uniqueSender == ":1.103") &&
                devour::agent::linuxAgentPolkitActionId(action).ends_with(".manage-other-owner")) {
                return LinuxAgentAuthorizationResult::Denied;
            }
            return LinuxAgentAuthorizationResult::Authorized;
        }
        const auto result = results.front();
        results.pop_front();
        return result;
    }
};

class FakeBackend final : public ILinuxPrivilegedAgentBackend {
public:
    std::size_t handleCount{0U};
    std::size_t acknowledgeCount{0U};
    std::vector<std::pair<std::string, std::string>> abandoned;
    bool acknowledgeResult{true};
    bool routeAvailable{true};
    devour::agent::TrafficJournal journal;
    unsigned journalToggles{0U};
    unsigned releaseReads{0U};
    std::optional<std::string> activeSender;

    [[nodiscard]] LocalAgentWireResponse connect(
        const std::string& sender, LocalAgentWireRequest request, const AdmitConnect& admit) override
    {
        if (!admit()) return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
        activeSender = sender;
        return handle(sender, std::move(request));
    }

    [[nodiscard]] devour::agent::LocalAgentSessionResult releaseOwnerResources(const bool begin) override
    {
        ++releaseReads;
        if (begin) activeSender.reset();
        return {.state = activeSender ? devour::agent::LocalAgentConnectionState::Connected
                                      : devour::agent::LocalAgentConnectionState::Disconnected};
    }

    [[nodiscard]] LocalAgentWireResponse handle(
        const std::string& uniqueSender,
        LocalAgentWireRequest request) override
    {
        expect(!uniqueSender.empty(), "backend lost sender identity");
        ++handleCount;
        LocalAgentWireResponse response{
            .requestId = request.context.requestId,
            .error = LocalAgentError::None,
        };
        if (request.command == LocalAgentCommand::Capabilities) {
            response.capabilities = LocalAgentCapabilities{
                .available = true,
                .protocolVersion = LocalAgentProtocolVersion,
                .maximumRequestBytes =
                    devour::agent::MaximumAgentRequestBytes,
                .supportedProtocols = {"wg_adaptive"},
                .sessionCommandsAvailable = true,
                .healthCommandAvailable = true,
            };
        } else if (request.command == LocalAgentCommand::DisconnectSession) {
            activeSender.reset();
            response.session = devour::agent::LocalAgentSessionResult{};
        } else if (request.command == LocalAgentCommand::ReleaseProtection) {
            response.session = devour::agent::LocalAgentSessionResult{};
        } else if (request.command == LocalAgentCommand::GetTunnelRoute) {
            if (routeAvailable) {
                response.tunnelRoute = devour::agent::LocalAgentTunnelRoute{
                    {"11111111-1111-4111-8111-111111111111",
                     "22222222-2222-4222-8222-222222222222", 9U,
                     "33333333-3333-4333-8333-333333333333"},
                    42U, {"10.66.0.2"}, {"1.1.1.1"}};
            } else {
                response.error = LocalAgentError::Unavailable;
            }
        } else if (request.command == LocalAgentCommand::TrafficJournal && request.trafficJournalQuery) {
            const auto now = devour::agent::trafficJournalNowMilliseconds();
            if (const auto enabled = request.trafficJournalQuery->setEnabled) {
                ++journalToggles;
                journal.setEnabled(*enabled);
                if (*enabled) {
                    journal.setState(devour::agent::TrafficJournalState::Recording);
                    journal.record({.unixMilliseconds = now, .network = "udp", .destination = "203.0.113.2:443",
                        .rule = "tunnel", .outbound = "proxy", .engine = "wireguard"});
                }
            }
            response.trafficJournal = journal.snapshot(request.trafficJournalQuery->since, now);
        } else if (request.command == LocalAgentCommand::SetDiagnosticsLogging) {
            response.diagnosticsLogging = request.diagnosticsLogging;
        } else if (request.command == LocalAgentCommand::ConnectOpenVpnLan ||
                   request.command == LocalAgentCommand::DisconnectOpenVpnLan ||
                   request.command == LocalAgentCommand::OpenVpnLanStatus ||
                   request.command == LocalAgentCommand::ReleaseOpenVpnLanProtection) {
            response.error = LocalAgentError::CapabilityUnavailable;
        }
        return response;
    }

    [[nodiscard]] bool acknowledge(
        const std::string& uniqueSender,
        const std::string& requestId) override
    {
        expect(
            !uniqueSender.empty() && !requestId.empty(),
            "backend acknowledgement lost identity");
        ++acknowledgeCount;
        return acknowledgeResult;
    }

    void abandon(
        const std::string& uniqueSender,
        const std::string& requestId) noexcept override
    {
        abandoned.emplace_back(uniqueSender, requestId);
    }
};

struct Fixture {
    std::int64_t now{1000000};
    std::shared_ptr<FakeAuthorizer> authorizer{
        std::make_shared<FakeAuthorizer>()};
    std::shared_ptr<FakeBackend> backend{
        std::make_shared<FakeBackend>()};
    std::unique_ptr<LinuxPrivilegedAgentService> service;

    explicit Fixture(const std::size_t maximumPending = 64U)
        : service(std::make_unique<LinuxPrivilegedAgentService>(
              LinuxPrivilegedAgentServiceConfiguration{
                  .maximumDeadlineHorizon = std::chrono::seconds(30),
                  .maximumPendingCallers = maximumPending,
                  .nowUnixMilliseconds = [this] { return now; },
              },
              authorizer,
              backend))
    {
    }
};

[[nodiscard]] LocalAgentRequestContext context(
    const std::string& requestId,
    const std::int64_t deadline,
    std::string idempotencyKey = {})
{
    return {
        .requestId = requestId,
        .deadlineUnixMilliseconds = deadline,
        .idempotencyKey = std::move(idempotencyKey),
    };
}

[[nodiscard]] LocalAgentWireBytes capabilitiesFrame(
    const std::string& requestId,
    const std::int64_t deadline)
{
    return devour::agent::encodeCapabilitiesRequest(
        context(requestId, deadline));
}

[[nodiscard]] LocalAgentWireBytes stageFrame(
    const std::string& requestId,
    const std::int64_t deadline)
{
    StageProfileRequest request{
        .protocolVersion = LocalAgentProtocolVersion,
        .profileId = "11111111-1111-4111-8111-111111111111",
        .deviceId = "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 9U,
        .expectedExitRegion = "us",
        .connectGraceSeconds = 30U,
    };
    for (std::uint32_t index = 0U; index < 2U; ++index) {
        request.candidates.push_back(AgentProfileCandidate{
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
    return devour::agent::encodeStageProfileRequest(
        context(
            requestId,
            deadline,
            "stage-profile:11111111-1111-4111-8111-111111111111:9"),
        request);
}

[[nodiscard]] LocalAgentWireBytes acknowledgement(
    const std::string& requestId)
{
    return devour::agent::encodeResponseAcknowledgement(requestId);
}

void capabilitiesAreStatelessWithoutAuthorization()
{
    Fixture fixture;
    const std::string requestId =
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    auto response = fixture.service->exchange(
        ":1.42", capabilitiesFrame(requestId, fixture.now + 10000));
    expect(response.succeeded(), "capabilities exchange failed");
    const auto decoded = devour::agent::decodeLocalAgentResponse(
        *response.frame);
    expect(
        decoded.decoded() && decoded.value->capabilities.has_value() &&
            decoded.value->capabilities->available,
        "capabilities response was invalid");
    expect(
        fixture.authorizer->calls.empty() &&
            fixture.backend->handleCount == 1U &&
            fixture.service->pendingCallerCount() == 0U,
        "capabilities crossed an unexpected boundary");
    const auto receipt = fixture.service->acknowledge(
        ":1.42", acknowledgement(requestId));
    expect(receipt.error == LinuxPrivilegedAgentServiceError::AcknowledgementRejected,
        "public read was given a stateful acknowledgement");
    expect(
        fixture.backend->acknowledgeCount == 0U &&
            fixture.service->pendingCallerCount() == 0U,
        "public read reached commit");
}

void mutationAuthorizesSenderBeforeHandleAndCommit()
{
    Fixture fixture;
    const std::string requestId =
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    auto response = fixture.service->exchange(
        ":1.77", stageFrame(requestId, fixture.now + 10000));
    expect(response.succeeded(), "authorized stage failed");
    expect(
        fixture.backend->handleCount == 1U &&
            fixture.authorizer->calls.size() == 1U,
        "stage authorization order changed");
    const auto [sender, action, interactive] =
        fixture.authorizer->calls.front();
    expect(
        sender == ":1.77" &&
            action == LinuxAgentAuthorizationAction::StageProfile &&
            !interactive,
        "stage authorization was not sender-bound/non-interactive");
    const auto receipt = fixture.service->acknowledge(
        ":1.77", acknowledgement(requestId));
    expect(receipt.succeeded(), "authorized stage commit failed");
    expect(
        fixture.authorizer->calls.size() == 2U &&
            fixture.backend->acknowledgeCount == 1U,
        "stage commit was not reauthorized exactly once");
    expect(
        devour::agent::linuxAgentPolkitActionId(action) ==
            "app.devour.client.agent.stage-profile",
        "stage polkit action changed");
}

void authorizationChallengeReturnsNormalFailClosedResponse()
{
    Fixture fixture;
    fixture.authorizer->results.push_back(
        LinuxAgentAuthorizationResult::AuthenticationRequired);
    const std::string requestId =
        "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    auto response = fixture.service->exchange(
        ":1.88", stageFrame(requestId, fixture.now + 10000));
    expect(response.succeeded(), "challenge response was not returned");
    const auto decoded = devour::agent::decodeLocalAgentResponse(
        *response.frame);
    expect(
        decoded.decoded() &&
            decoded.value->error ==
                LocalAgentError::AuthenticationRequired &&
            fixture.backend->handleCount == 0U,
        "challenge reached privileged backend");
    expect(
        fixture.service->acknowledge(":1.88", acknowledgement(requestId)).error ==
            LinuxPrivilegedAgentServiceError::AcknowledgementRejected && fixture.backend->acknowledgeCount == 0U,
        "challenge response acknowledgement mutated backend");
}

void invalidSenderFrameAndDeadlineStopBeforeAuthorization()
{
    Fixture fixture;
    const std::string requestId =
        "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
    expect(
        fixture.service->exchange(
            "app.devour.client.Client",
            capabilitiesFrame(requestId, fixture.now + 10000)).error ==
            LinuxPrivilegedAgentServiceError::InvalidSender,
        "well-known sender was accepted");
    expect(
        fixture.service->exchange(
            ":1.90", LocalAgentWireBytes{1U, 2U, 3U}).error ==
            LinuxPrivilegedAgentServiceError::InvalidFrame,
        "malformed frame was accepted");
    fixture.authorizer->senderUids[":1.100"] = std::nullopt;
    expect(fixture.service->exchange(":1.100", LocalAgentWireBytes{1U, 2U, 3U}).error ==
        LinuxPrivilegedAgentServiceError::InvalidSender, "departed sender reached frame decoding");
    expect(
        fixture.service->exchange(
            ":1.90",
            capabilitiesFrame(requestId, fixture.now)).error ==
            LinuxPrivilegedAgentServiceError::DeadlineRejected,
        "expired deadline was accepted");
    expect(
        fixture.service->exchange(
            ":1.90",
            capabilitiesFrame(
                requestId, fixture.now + 30001)).error ==
            LinuxPrivilegedAgentServiceError::DeadlineRejected,
        "unbounded deadline was accepted");
    expect(
        fixture.authorizer->calls.empty() &&
            fixture.backend->handleCount == 0U,
        "invalid input reached authorization/backend");
}

void exactReplayIsStableAndConflictingRequestIsRejected()
{
    Fixture fixture;
    const std::string requestId =
        "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
    const auto request =
        stageFrame(requestId, fixture.now + 10000);
    const auto first = fixture.service->exchange(":1.91", request);
    const auto replay = fixture.service->exchange(":1.91", request);
    expect(
        first.succeeded() && replay.succeeded() &&
            first.frame == replay.frame &&
            fixture.backend->handleCount == 1U,
        "exact replay re-executed or changed response");
    const auto conflict = fixture.service->exchange(
        ":1.91",
        stageFrame(
            "ffffffff-ffff-4fff-8fff-ffffffffffff",
            fixture.now + 10000));
    expect(
        conflict.error == LinuxPrivilegedAgentServiceError::Conflict &&
            fixture.backend->handleCount == 1U,
        "conflicting in-flight request reached backend");
}

void authorizedDisconnectFencesUnacknowledgedConnectAndLostStop()
{
    using namespace devour::agent;
    Fixture fixture;
    const std::string sender = ":1.91";
    const std::string connectId = "11111111-1111-4111-8111-111111111111";
    const std::string stopId = "22222222-2222-4222-8222-222222222222";
    const std::string retryId = "33333333-3333-4333-8333-333333333333";
    const auto expires = fixture.now + 10000;
    const LocalAgentSessionSelection selection{
        "44444444-4444-4444-8444-444444444444",
        "55555555-5555-4555-8555-555555555555", 7U,
        "66666666-6666-4666-8666-666666666666"};
    expect(fixture.service->exchange(sender, encodeConnectSessionRequest(
        context(connectId, expires, "connect-session:" + connectId), selection)).succeeded(),
        "Connect fixture failed to produce a pending reply");
    const auto stop = encodeDisconnectSessionRequest(context(stopId, expires, "disconnect-session:" + stopId));
    fixture.authorizer->results.push_back(LinuxAgentAuthorizationResult::Denied);
    expect(fixture.service->exchange(sender, stop).error == LinuxPrivilegedAgentServiceError::AuthorizationFailure &&
        fixture.backend->abandoned.empty(), "unauthorized Stop fenced the outstanding Connect");
    expect(fixture.service->exchange(sender, stop).succeeded() &&
        fixture.backend->abandoned == decltype(fixture.backend->abandoned){{sender, connectId}},
        "authorized Stop did not abandon the lost Connect response");
    expect(fixture.service->acknowledge(sender, acknowledgement(connectId)).error ==
        LinuxPrivilegedAgentServiceError::AcknowledgementRejected, "late Connect acknowledgement survived the Stop fence");
    expect(fixture.service->exchange(sender, encodeDisconnectSessionRequest(
        context(retryId, expires, "disconnect-session:" + stopId))).succeeded() &&
        fixture.backend->abandoned.back() == std::pair{sender, stopId},
        "retry after a lost Stop response did not reach the service");
    expect(fixture.service->acknowledge(sender, acknowledgement(retryId)).succeeded(),
        "Stop retry did not produce a receipt");
}

void revokedCommitStaysPendingThenExpiresToRecovery()
{
    Fixture fixture;
    fixture.authorizer->results = {
        LinuxAgentAuthorizationResult::Authorized,
        LinuxAgentAuthorizationResult::Denied,
    };
    const std::string requestId =
        "12121212-1212-4212-8212-121212121212";
    expect(
        fixture.service->exchange(
            ":1.92", stageFrame(requestId, fixture.now + 1000)).succeeded(),
        "pre-commit stage failed");
    expect(
        fixture.service->acknowledge(
            ":1.92", acknowledgement(requestId)).error ==
            LinuxPrivilegedAgentServiceError::AuthorizationFailure,
        "revoked commit authorization was ignored");
    expect(
        fixture.backend->acknowledgeCount == 0U &&
            fixture.service->pendingCallerCount() == 1U,
        "revoked commit mutated or lost pending recovery");
    fixture.now += 1001;
    const auto trigger = fixture.service->exchange(
        ":1.93",
        capabilitiesFrame(
            "13131313-1313-4313-8313-131313131313",
            fixture.now + 10000));
    expect(trigger.succeeded(), "expiry trigger failed");
    expect(
        fixture.backend->abandoned ==
            std::vector<std::pair<std::string, std::string>>{
                {":1.92", requestId}},
        "expired authorized mutation did not enter recovery");
}

void capacityAndAcknowledgementMismatchFailClosed()
{
    Fixture fixture(1U);
    const std::string requestId =
        "14141414-1414-4414-8414-141414141414";
    expect(
        fixture.service->exchange(
            ":1.94",
            stageFrame(requestId, fixture.now + 10000)).succeeded(),
        "first bounded caller failed");
    expect(
        fixture.service->exchange(
            ":1.95",
            stageFrame(
                "15151515-1515-4515-8515-151515151515",
                fixture.now + 10000)).error ==
            LinuxPrivilegedAgentServiceError::CapacityExceeded,
        "pending caller bound was ignored");
    expect(
        fixture.service->acknowledge(
            ":1.95", acknowledgement(requestId)).error ==
            LinuxPrivilegedAgentServiceError::AcknowledgementRejected,
        "wrong sender acknowledgement was accepted");
    expect(
        fixture.service->acknowledge(
            ":1.94",
            acknowledgement(
                "16161616-1616-4616-8616-161616161616")).error ==
            LinuxPrivilegedAgentServiceError::AcknowledgementRejected,
        "wrong request acknowledgement was accepted");
}

void disconnectedSenderReleasesPendingOperations()
{
    Fixture fixture;
    const std::string id = "15151515-1515-4515-8515-151515151515";
    const auto request = stageFrame(id, fixture.now + 10000);
    for (unsigned sender = 1U; sender <= 4U; ++sender)
        expect(fixture.service->exchange(":1." + std::to_string(sender), request).succeeded(), "UID slot denied");
    expect(fixture.service->exchange(":1.5", request).error == LinuxPrivilegedAgentServiceError::CapacityExceeded,
        "an account reserved more than its UID quota");
    expect(!fixture.service->markSenderDisconnected(":1.37") && fixture.service->markSenderDisconnected(":1.1") &&
        !fixture.service->markSenderDisconnected(":1.1"), "unknown or duplicate departure scheduled cleanup");
    fixture.service->pruneDisconnectedSenders();
    expect(fixture.service->pendingCallerCount() == 3U && fixture.backend->abandoned ==
        decltype(fixture.backend->abandoned){{":1.1", id}}, "departure retained prepared work");
    expect(fixture.service->acknowledge(":1.1", acknowledgement(id)).error ==
        LinuxPrivilegedAgentServiceError::AcknowledgementRejected && fixture.service->exchange(":1.5", request).succeeded(),
        "departure permitted commit or withheld the freed slot");
}

void refusedAndPublicRequestsCannotReserveSlots()
{
    Fixture fixture(1U);
    const std::string id = "15151515-1515-4515-8515-151515151515";
    const auto request = stageFrame(id, fixture.now + 10000);
    for (unsigned sender = 1U; sender <= 64U; ++sender) {
        fixture.authorizer->results.push_back(LinuxAgentAuthorizationResult::Denied);
        const auto result = fixture.service->exchange(":1." + std::to_string(sender), request);
        expect(result.succeeded() && fixture.service->pendingCallerCount() == 0U,
            "authorization refusal reserved a pending slot");
    }
    expect(fixture.service->exchange(":1.99", capabilitiesFrame(id, fixture.now + 10000)).succeeded() &&
        fixture.service->pendingCallerCount() == 0U, "public capabilities reserved a pending slot");
    expect(fixture.service->exchange(":1.100", request).succeeded() && fixture.service->pendingCallerCount() == 1U,
        "unauthorized senders blocked an authorized request");
    expect(fixture.service->exchange(":1.100", stageFrame("16161616-1616-4616-8616-161616161616",
        fixture.now + 10000)).error == LinuxPrivilegedAgentServiceError::Conflict,
        "a sender reserved a second pending slot");
}

void explicitProtectionReleaseUsesDisconnectAuthorization()
{
    Fixture fixture;
    const std::string requestId = "17171717-1717-4717-8717-171717171717";
    const auto frame = devour::agent::encodeReleaseProtectionRequest(context(
        requestId, fixture.now + 10000,
        "release-protection:18181818-1818-4818-8818-181818181818"));
    fixture.authorizer->results.push_back(LinuxAgentAuthorizationResult::Denied);
    const auto denied = fixture.service->exchange(":1.98", frame);
    expect(denied.succeeded() && fixture.backend->handleCount == 0U &&
               std::get<1>(fixture.authorizer->calls.front()) ==
                   LinuxAgentAuthorizationAction::Disconnect,
           "protection release bypassed disconnect authorization");
    expect(fixture.service->acknowledge(":1.98", acknowledgement(requestId)).error ==
        LinuxPrivilegedAgentServiceError::AcknowledgementRejected, "denied release response was stateful");
    const auto allowed = fixture.service->exchange(":1.98", frame);
    expect(allowed.succeeded() && fixture.backend->handleCount == 1U &&
               fixture.service->acknowledge(":1.98", acknowledgement(requestId)).succeeded() &&
               fixture.authorizer->calls.size() == 3U,
           "protection release did not reauthorize its receipt");
}

void unsupportedLanCommandsPreserveAuthorizationAndFreshness()
{
    for (const auto [command, expectedAction] : {
             std::pair{LocalAgentCommand::ConnectOpenVpnLan, LinuxAgentAuthorizationAction::Connect},
             std::pair{LocalAgentCommand::DisconnectOpenVpnLan, LinuxAgentAuthorizationAction::Disconnect},
             std::pair{LocalAgentCommand::OpenVpnLanStatus, LinuxAgentAuthorizationAction::Connect},
             std::pair{LocalAgentCommand::ReleaseOpenVpnLanProtection, LinuxAgentAuthorizationAction::Disconnect}}) {
        Fixture fixture;
        const std::string requestId = "20202020-2020-4020-8020-202020202020";
        const auto frame = [&](const std::int64_t deadline) {
            const std::string suffix = "21212121-2121-4121-8121-212121212121";
            switch (command) {
            case LocalAgentCommand::ConnectOpenVpnLan:
                return devour::agent::encodeConnectOpenVpnLanRequest(
                    context(requestId, deadline, "openvpn-lan-connect:" + suffix),
                    {SecretBytes(std::vector<std::uint8_t>{'x'}), "10.77.0.0/24", {}});
            case LocalAgentCommand::DisconnectOpenVpnLan:
                return devour::agent::encodeDisconnectOpenVpnLanRequest(
                    context(requestId, deadline, "openvpn-lan-disconnect:" + suffix));
            case LocalAgentCommand::OpenVpnLanStatus:
                return devour::agent::encodeOpenVpnLanStatusRequest(context(requestId, deadline));
            case LocalAgentCommand::ReleaseOpenVpnLanProtection:
                return devour::agent::encodeReleaseOpenVpnLanProtectionRequest(
                    context(requestId, deadline, "openvpn-lan-release-protection:" + suffix));
            default:
                throw std::runtime_error("invalid LAN authorization test command");
            }
        };
        expect(fixture.service->exchange(":1.100", frame(fixture.now)).error ==
                   LinuxPrivilegedAgentServiceError::DeadlineRejected &&
                   fixture.authorizer->calls.empty() && fixture.backend->handleCount == 0U,
               "unsupported LAN command bypassed request freshness checks");
        fixture.authorizer->results.push_back(LinuxAgentAuthorizationResult::Denied);
        const auto denied = fixture.service->exchange(":1.100", frame(fixture.now + 10000));
        expect(denied.succeeded() && fixture.backend->handleCount == 0U &&
                   std::get<1>(fixture.authorizer->calls.front()) == expectedAction,
               "unsupported LAN command bypassed its sender authorization action");
        const auto deniedResponse = devour::agent::decodeLocalAgentResponse(*denied.frame);
        expect(deniedResponse.decoded() && deniedResponse.value->error == LocalAgentError::Rejected &&
                   fixture.service->acknowledge(":1.100", acknowledgement(requestId)).error ==
                       LinuxPrivilegedAgentServiceError::AcknowledgementRejected,
               "denied LAN command retained a stateful receipt");
        const auto allowed = fixture.service->exchange(":1.100", frame(fixture.now + 10000));
        expect(allowed.succeeded(), "authorized unsupported LAN exchange failed");
        const auto response = devour::agent::decodeLocalAgentResponse(*allowed.frame);
        expect(response.decoded() && response.value->error == LocalAgentError::CapabilityUnavailable &&
                   !response.value->openVpnLanStatus && !response.value->session &&
                   fixture.backend->handleCount == 1U &&
                   fixture.service->acknowledge(":1.100", acknowledgement(requestId)).error ==
                       LinuxPrivilegedAgentServiceError::AcknowledgementRejected &&
                   fixture.authorizer->calls.size() == 2U &&
                   std::get<1>(fixture.authorizer->calls.back()) == expectedAction,
               "unsupported LAN refusal lost wire shape or acknowledgement reauthorization");
    }
}

void tunnelRouteReauthorizesAndDoesNotReplayStaleEvidence()
{
    Fixture fixture;
    const std::string requestId = "19191919-1919-4919-8919-191919191919";
    const auto frame = devour::agent::encodeGetTunnelRouteRequest(context(requestId, fixture.now + 10000));
    fixture.authorizer->results.push_back(LinuxAgentAuthorizationResult::Denied);
    const auto denied = fixture.service->exchange(":1.99", frame);
    expect(denied.succeeded() && fixture.backend->handleCount == 0U &&
               std::get<1>(fixture.authorizer->calls.front()) == LinuxAgentAuthorizationAction::Connect &&
               fixture.service->acknowledge(":1.99", acknowledgement(requestId)).error ==
                   LinuxPrivilegedAgentServiceError::AcknowledgementRejected,
           "tunnel route bypassed sender connection authorization");
    const auto allowed = fixture.service->exchange(":1.99", frame);
    expect(allowed.succeeded(), "authorized exact tunnel route exchange failed");
    const auto allowedDecoded = devour::agent::decodeLocalAgentResponse(*allowed.frame);
    expect(allowedDecoded.decoded() && allowedDecoded.value->tunnelRoute,
           "authorized exact tunnel route was not serialized");
    fixture.backend->routeAvailable = false;
    const auto replay = fixture.service->exchange(":1.99", frame);
    expect(replay.succeeded(), "tunnel route replay exchange failed");
    const auto decoded = devour::agent::decodeLocalAgentResponse(*replay.frame);
    expect(replay.succeeded() && decoded.decoded() && decoded.value->error == LocalAgentError::Unavailable &&
               !decoded.value->tunnelRoute && fixture.backend->handleCount == 2U &&
               fixture.authorizer->calls.size() == 3U &&
               fixture.service->acknowledge(":1.99", acknowledgement(requestId)).error ==
                   LinuxPrivilegedAgentServiceError::AcknowledgementRejected,
           "readonly replay returned stale tunnel evidence or skipped current authorization");
}

void diagnosticsSwitchLeavesThePendingOperationAlone()
{
    Fixture fixture;
    const std::string journalId = "29292929-2929-4929-8929-292929292929";
    const std::string switchId = "30303030-3030-4030-8030-303030303030";
    expect(fixture.service->exchange(":1.99", devour::agent::encodeTrafficJournalRequest(
        context(journalId, fixture.now + 10000), {.setEnabled = true})).succeeded(), "pending operation was not admitted");
    const auto reply = fixture.service->exchange(":1.99", devour::agent::encodeSetDiagnosticsLoggingRequest(
        context(switchId, fixture.now + 10000), false));
    expect(reply.succeeded(), "the log switch conflicted with the caller's pending operation");
    const auto decoded = devour::agent::decodeLocalAgentResponse(*reply.frame);
    expect(decoded.decoded() && decoded.value->diagnosticsLogging == false &&
        fixture.authorizer->calls.size() == 2U, "the log switch skipped authorization or lost its choice");
    expect(fixture.service->acknowledge(":1.99", acknowledgement(journalId)).succeeded(),
        "the log switch retired the caller's pending operation");
}

void journalReplayCannotRestoreDisabledRows()
{
    Fixture fixture;
    const std::string enableId = "29292929-2929-4929-8929-292929292929";
    const std::string disableId = "30303030-3030-4030-8030-303030303030";
    const auto enable = devour::agent::encodeTrafficJournalRequest(
        context(enableId, fixture.now + 10000), {.setEnabled = true});
    const auto disable = devour::agent::encodeTrafficJournalRequest(
        context(disableId, fixture.now + 10000), {.setEnabled = false});
    const auto before = fixture.service->exchange(":1.99", enable);
    expect(before.succeeded(), "journal enable exchange");
    const auto rows = devour::agent::decodeLocalAgentResponse(*before.frame);
    expect(rows.decoded() && rows.value->trafficJournal && rows.value->trafficJournal->entries.size() == 1U,
        "journal row did not survive v2 serialization");
    expect(fixture.service->exchange(":1.98", disable).succeeded() &&
        fixture.service->acknowledge(":1.98", acknowledgement(disableId)).succeeded(), "other caller disabled journal");
    const auto again = fixture.service->exchange(":1.99", enable);
    expect(again.succeeded(), "fresh journal retry failed");
    const auto empty = devour::agent::decodeLocalAgentResponse(*again.frame);
    expect(empty.decoded() && empty.value->trafficJournal && !empty.value->trafficJournal->enabled &&
        empty.value->trafficJournal->entries.empty() && fixture.backend->journalToggles == 2U &&
        fixture.service->acknowledge(":1.99", acknowledgement(enableId)).succeeded(),
        "journal replay re-enabled capture or returned stale rows");
}

[[nodiscard]] std::string admitForOwnerRelease(Fixture& fixture, const std::string& sender,
    const std::string& connectId)
{
    using namespace devour::agent;
    const auto frame = encodeConnectSessionRequest(context(connectId, fixture.now + 10000, "connect-session:" + connectId),
        {"11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", 9U,
            "33333333-3333-4333-8333-333333333333"});
    expect(fixture.service->exchange(sender, frame).succeeded(), "fixture could not admit the requested sender");
    const auto nonce = fixture.service->connectAdmission(sender, connectId);
    expect(nonce.size() == LinuxAdmissionNonceBytes &&
        fixture.service->acknowledge(sender, acknowledgement(connectId)).succeeded() &&
        fixture.backend->activeSender == sender, "admission nonce was unavailable before Connect ACK");
    return nonce;
}

void otherSenderCannotReadOrToggleOwnerJournal()
{
    using namespace devour::agent;
    Fixture fixture;
    const std::string owner = ":1.100";
    const std::string outsider = ":1.101";
    const std::string connectId = "16161616-1616-4616-8616-161616161616";
    const std::string queryId = "17171717-1717-4717-8717-171717171717";
    static_cast<void>(admitForOwnerRelease(fixture, owner, connectId));
    const auto enable = encodeTrafficJournalRequest(context(queryId, fixture.now + 10000), {.setEnabled = true});
    const auto enabled = fixture.service->exchange(owner, enable);
    expect(enabled.succeeded() && fixture.backend->journalToggles == 1U, "owner journal enable failed");
    const auto query = encodeTrafficJournalRequest(context(queryId, fixture.now + 10000), {.setEnabled = false});
    const auto foreign = fixture.service->exchange(outsider, query);
    const auto decoded = foreign.frame ? decodeLocalAgentResponse(*foreign.frame) : LocalAgentDecodeResult<LocalAgentWireResponse>{};
    expect(decoded.decoded() && decoded.value->error == LocalAgentError::Rejected &&
        !decoded.value->trafficJournal && fixture.backend->journalToggles == 1U,
        "foreign sender disclosed or changed the owner's traffic journal");
}

void anotherSenderNeedsAdminToStopOrRelease()
{
    using namespace devour::agent;
    Fixture fixture;
    const std::string owner = ":1.100";
    const std::string outsider = ":1.101";
    const std::string admin = ":1.102";
    const std::string connectId = "16161616-1616-4616-8616-161616161616";
    const std::string stopId = "17171717-1717-4717-8717-171717171717";
    static_cast<void>(admitForOwnerRelease(fixture, owner, connectId));
    const auto stop = encodeDisconnectSessionRequest(context(stopId, fixture.now + 10000, "disconnect-session:" + stopId));
    const auto release = encodeReleaseProtectionRequest(context(stopId, fixture.now + 10000, "release-protection:" + stopId));
    const auto before = fixture.backend->handleCount;
    for (const auto* frame : {&release, &stop}) {
        const auto denied = fixture.service->exchange(outsider, *frame);
        const auto response = denied.frame ? decodeLocalAgentResponse(*denied.frame) : LocalAgentDecodeResult<LocalAgentWireResponse>{};
        expect(response.decoded() && response.value->error == LocalAgentError::Rejected &&
            fixture.backend->handleCount == before && fixture.backend->activeSender == owner,
            "another sender reached owner teardown without admin authorization");
    }
    expect(fixture.service->exchange(admin, stop).succeeded() && !fixture.backend->activeSender,
        "administrator was unable to disconnect another sender's tunnel");
    expect(fixture.service->acknowledge(admin, acknowledgement(stopId)).succeeded(), "administrator Stop receipt");
    const auto deniedRelease = fixture.service->exchange(outsider, release);
    expect(deniedRelease.succeeded() && decodeLocalAgentResponse(*deniedRelease.frame).value->error == LocalAgentError::Rejected,
        "ordinary Disconnect exposed the retained guard to a foreign sender");
    expect(fixture.service->exchange(owner, release).succeeded() &&
        fixture.service->acknowledge(owner, acknowledgement(stopId)).succeeded(), "owner could not release its retained guard");
}

void sameUidCanAdoptOnlyAfterOwnerSenderDeparts()
{
    using namespace devour::agent;
    Fixture fixture;
    const std::string owner = ":1.100";
    const std::string foreign = ":1.101";
    const std::string replacement = ":1.103";
    const std::string connectId = "16161616-1616-4616-8616-161616161616";
    const std::string stopId = "17171717-1717-4717-8717-171717171717";
    const auto stop = encodeDisconnectSessionRequest(context(stopId, fixture.now + 10000, "disconnect-session:" + stopId));
    static_cast<void>(admitForOwnerRelease(fixture, owner, connectId));
    const auto errorFor = [&](const std::string& sender) {
        const auto result = fixture.service->exchange(sender, stop);
        expect(result.succeeded(), "Stop reply missing");
        return decodeLocalAgentResponse(*result.frame).value->error;
    };
    expect(errorFor(replacement) == LocalAgentError::Rejected, "living sender lost ownership to a different connection");
    expect(fixture.service->markSenderDisconnected(owner), "admitted owner departure was not recognized");
    fixture.service->pruneDisconnectedSenders();
    expect(fixture.backend->activeSender == owner && errorFor(foreign) == LocalAgentError::Rejected,
        "owner departure destroyed the tunnel or transferred it to another UID");
    expect(errorFor(replacement) == LocalAgentError::None && !fixture.backend->activeSender &&
        fixture.service->acknowledge(replacement, acknowledgement(stopId)).succeeded(),
        "same UID replacement could not stop the adopted connection");
}

void ownerStopWorksAtCapacity()
{
    using namespace devour::agent;
    Fixture fixture(1U);
    const std::string owner = ":1.100";
    const std::string observer = ":1.101";
    const std::string connectId = "16161616-1616-4616-8616-161616161616";
    const std::string stopId = "17171717-1717-4717-8717-171717171717";
    const std::string stageId = "18181818-1818-4818-8818-181818181818";
    static_cast<void>(admitForOwnerRelease(fixture, owner, connectId));
    expect(fixture.service->exchange(observer, stageFrame(stageId, fixture.now + 10000)).succeeded() &&
        fixture.service->pendingCallerCount() == 1U, "foreign authorized request did not occupy the last slot");
    const auto stop = encodeDisconnectSessionRequest(context(stopId, fixture.now + 10000, "disconnect-session:" + stopId));
    expect(fixture.service->exchange(owner, stop).succeeded() && !fixture.backend->activeSender &&
        fixture.backend->abandoned == decltype(fixture.backend->abandoned){{observer, stageId}} &&
        fixture.service->acknowledge(owner, acknowledgement(stopId)).succeeded(),
        "pending work prevented owner Stop");
}

[[nodiscard]] LocalAgentWireBytes ownerReleaseFrame(const Fixture& fixture, const std::string& operationId,
    const std::string& admission = {})
{
    using namespace devour::agent;
    auto key = std::string(LinuxOwnerDisconnectKeyPrefix) + operationId;
    if (!admission.empty()) key += ":" + admission;
    return encodeDisconnectSessionRequest(context(operationId, fixture.now + 10000, std::move(key)));
}

void completedOwnerReleaseSurvivesCompetingAdmission()
{
    using namespace devour::agent;
    Fixture fixture;
    constexpr auto owner = ":1.101";
    constexpr auto competitor = ":1.102";
    constexpr auto third = ":1.103";
    const std::string connectId = "44444444-4444-4444-8444-444444444444";
    const std::string firstNonce = "55555555-5555-4555-8555-555555555555";
    const std::string secondNonce = "66666666-6666-4666-8666-666666666666";
    const std::string idleNonce = "77777777-7777-4777-8777-777777777777";
    const auto firstAdmission = admitForOwnerRelease(fixture, owner, connectId);
    const auto firstRelease = [&] { return ownerReleaseFrame(fixture, firstNonce, firstAdmission); };
    expect(fixture.service->exchange(owner, firstRelease()).succeeded(), "owner release exchange failed");
    const auto lost = fixture.service->acknowledge(owner, acknowledgement(firstNonce));
    expect(lost.succeeded() && !fixture.backend->activeSender, "owner release ACK did not complete");
    expect(fixture.service->exchange(third, ownerReleaseFrame(fixture, idleNonce)).succeeded() &&
        fixture.service->acknowledge(third, acknowledgement(idleNonce)).succeeded(),
        "clean release did not clear ownership for another sender's authorized idle release");

    const auto competingAdmission = admitForOwnerRelease(fixture, competitor, connectId);
    fixture.now += 2000;
    const auto readsBeforeReplay = fixture.backend->releaseReads;
    expect(fixture.service->exchange(owner, firstRelease()).frame == lost.frame &&
        fixture.service->acknowledge(owner, acknowledgement(firstNonce)).frame == lost.frame,
        "original sender could not replay its completed receipt after competing admission");
    const auto fastExchange = fixture.service->replayOwnerRelease(owner, firstRelease(), false);
    const auto fastAck = fixture.service->replayOwnerRelease(owner, acknowledgement(firstNonce), true);
    expect(fastExchange && fastAck && fastExchange->frame == lost.frame && fastAck->frame == lost.frame,
        "completed receipt needed the mutation worker");
    expect(!fixture.service->replayOwnerRelease(third, firstRelease(), false) &&
        !fixture.service->replayOwnerRelease(third, acknowledgement(firstNonce), true) &&
        fixture.service->exchange(third, firstRelease()).error == LinuxPrivilegedAgentServiceError::AuthorizationFailure &&
        fixture.backend->releaseReads == readsBeforeReplay && fixture.backend->activeSender == competitor,
        "receipt replay exposed another sender's proof or queried or modified the live session");

    expect(fixture.service->exchange(competitor, ownerReleaseFrame(fixture, secondNonce, competingAdmission)).succeeded(),
        "second owner could not release");
    const auto second = fixture.service->acknowledge(competitor, acknowledgement(secondNonce));
    static_cast<void>(admitForOwnerRelease(fixture, owner, connectId));
    LinuxPrivilegedAgentCall newerCall;
    expect(second.succeeded() && !fixture.service->retireForOwnerRelease(owner, firstRelease(), newerCall) &&
        newerCall.busy() && fixture.service->acknowledge(owner, acknowledgement(firstNonce)).frame == lost.frame &&
        fixture.service->acknowledge(competitor, acknowledgement(secondNonce)).frame == second.frame &&
        fixture.backend->activeSender == owner, "a later release displaced old proof or an old nonce retired newer work");
}

void disconnectRevokesAdmissionAndFreshStaleReleaseCannotFollowIt()
{
    using namespace devour::agent;
    Fixture fixture;
    constexpr auto owner = ":1.106";
    constexpr auto foreign = ":1.107";
    const std::string connectId = "88888888-8888-4888-8888-888888888888";
    const std::string nextConnectId = "99999999-9999-4999-8999-999999999999";
    const std::string disconnectId = "10101010-1010-4010-8010-101010101010";
    const std::string releaseId = "11112222-1111-4111-8111-111111111111";
    const auto oldAdmission = admitForOwnerRelease(fixture, owner, connectId);
    const auto oldRelease = ownerReleaseFrame(fixture, releaseId, oldAdmission);
    expect(fixture.service->connectAdmission(foreign, connectId).empty() &&
        fixture.service->connectAdmission(owner, nextConnectId).empty(),
        "nonce lookup ignored the exact Connect request or its sender");
    const auto stop = encodeDisconnectSessionRequest(context(disconnectId, fixture.now + 10000,
        std::string(LinuxDisconnectKeyPrefix) + disconnectId));
    expect(fixture.service->exchange(foreign, stop).succeeded() &&
        fixture.service->acknowledge(foreign, acknowledgement(disconnectId)).succeeded() &&
        !fixture.backend->activeSender && fixture.service->connectAdmission(owner, connectId).empty(),
        "ordinary authorized Disconnect left its former Connect admission live");
    LinuxPrivilegedAgentCall foreignCall;
    const auto authorizationCount = fixture.authorizer->calls.size();
    expect(!fixture.service->retireForOwnerRelease(owner, oldRelease, foreignCall) &&
        foreignCall.busy() && fixture.authorizer->calls.size() == authorizationCount,
        "previous owner could retire a foreign call before its next Connect admission");

    const auto newAdmission = admitForOwnerRelease(fixture, owner, nextConnectId);
    expect(newAdmission != oldAdmission && fixture.service->connectAdmission(owner, connectId).empty(),
        "a new Connect on the same sender reused the previous admission");
    LinuxPrivilegedAgentCall newerCall;
    const auto reads = fixture.backend->releaseReads;
    expect(fixture.service->exchange(owner, oldRelease).error == LinuxPrivilegedAgentServiceError::AuthorizationFailure &&
        !fixture.service->retireForOwnerRelease(owner, oldRelease, newerCall) && newerCall.busy() &&
        fixture.backend->releaseReads == reads && fixture.backend->activeSender == owner,
        "a still-fresh release with no completed receipt affected a newer admission on the same sender");
    expect(fixture.service->exchange(owner, ownerReleaseFrame(fixture, releaseId, newAdmission)).succeeded() &&
        fixture.service->acknowledge(owner, acknowledgement(releaseId)).succeeded() && !fixture.backend->activeSender,
        "fresh release scoped to the current admission could not obtain a clean receipt");
}

void startupRecoveryRetryRequiresExplicitFreshDisconnectAuthorization()
{
    using namespace devour::agent;
    Fixture fixture;
    constexpr auto sender = ":1.108";
    const std::string requestId = "11223344-1122-4122-8122-112233441122";
    const auto makeRetry = [&](const std::string_view prefix, const std::int64_t deadline) {
        return encodeDisconnectSessionRequest(context(requestId, deadline, std::string(prefix) + requestId));
    };
    const auto retry = makeRetry(LinuxExplicitRecoveryDisconnectKeyPrefix, fixture.now + 10000);
    expect(!fixture.service->authorizeStartupRecoveryRetry(sender, makeRetry(LinuxDisconnectKeyPrefix, fixture.now + 10000)) &&
        !fixture.service->authorizeStartupRecoveryRetry(sender, makeRetry(LinuxExplicitRecoveryDisconnectKeyPrefix, fixture.now)) &&
        fixture.authorizer->calls.empty(), "ordinary or expired Stop triggered a startup retry");
    fixture.authorizer->results.push_back(LinuxAgentAuthorizationResult::Denied);
    expect(!fixture.service->authorizeStartupRecoveryRetry(sender, retry) &&
        fixture.service->authorizeStartupRecoveryRetry(sender, retry) &&
        fixture.authorizer->calls.size() == 2U &&
        fixture.authorizer->calls.back() == std::tuple{std::string(sender), LinuxAgentAuthorizationAction::Disconnect, false} &&
        fixture.backend->handleCount == 0U, "startup retry bypassed Disconnect authorization or reached blocked native work");
}

void replacementKeepsPreviousFailureVisibleWhileItsRecoveryIsPending()
{
    using namespace devour::agent;
    Fixture fixture;
    const std::string id = "11223344-1122-4122-8122-112233441122";
    const auto status = context(id, fixture.now + 10000);
    const auto observed = fixture.service->startupRecoveryStatus(":1.108", encodeSessionStatusRequest(status),
        LinuxStartupRecoveryPhase::Pending, true);
    expect(observed.succeeded(), "replacement lost the predecessor's notice before discovery");
    const auto read = decodeLocalAgentResponse(*observed.frame);
    expect(read.decoded() && read.value->health && read.value->health->adapterErrorCode == LinuxStartupRecoveryFailedCode,
        "predecessor failure was superseded before the replacement settled");
    auto explicitStop = status;
    explicitStop.idempotencyKey = std::string(LinuxExplicitRecoveryDisconnectKeyPrefix) + id;
    const auto pending = fixture.service->startupRecoveryStatus(":1.108", encodeDisconnectSessionRequest(explicitStop),
        LinuxStartupRecoveryPhase::Pending, true);
    expect(pending.succeeded(), "replacement did not return its own phase to explicit Stop");
    const auto mutation = decodeLocalAgentResponse(*pending.frame);
    expect(mutation.decoded() && mutation.value->health && mutation.value->health->adapterErrorCode == LinuxStartupRecoveryPendingCode &&
        fixture.backend->handleCount == 0U, "historical notice granted the replacement retry or native authority");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"capabilities are stateless", capabilitiesAreStatelessWithoutAuthorization},
        {"sender authorization before handle and commit",
         mutationAuthorizesSenderBeforeHandleAndCommit},
        {"authorization challenge", authorizationChallengeReturnsNormalFailClosedResponse},
        {"invalid sender frame deadline",
         invalidSenderFrameAndDeadlineStopBeforeAuthorization},
        {"stable replay and conflict", exactReplayIsStableAndConflictingRequestIsRejected},
        {"authorized Disconnect fences a lost Connect or Stop reply", authorizedDisconnectFencesUnacknowledgedConnectAndLostStop},
        {"revoked commit recovery", revokedCommitStaysPendingThenExpiresToRecovery},
        {"capacity and acknowledgement mismatch",
         capacityAndAcknowledgementMismatchFailClosed},
        {"refusals and public reads do not reserve slots", refusedAndPublicRequestsCannotReserveSlots},
        {"departures retire pending work and free account slots", disconnectedSenderReleasesPendingOperations},
        {"explicit release disconnect authorization",
         explicitProtectionReleaseUsesDisconnectAuthorization},
        {"unsupported LAN authorization and freshness", unsupportedLanCommandsPreserveAuthorizationAndFreshness},
        {"tunnel route authorization and fresh replay", tunnelRouteReauthorizesAndDoesNotReplayStaleEvidence},
        {"journal replay after disable", journalReplayCannotRestoreDisabledRows},
        {"log switch beside a pending operation", diagnosticsSwitchLeavesThePendingOperationAlone},
        {"traffic journal rejects non-owners", otherSenderCannotReadOrToggleOwnerJournal},
        {"foreign teardown requires administrative authorization", anotherSenderNeedsAdminToStopOrRelease},
        {"owner GUI restart adoption is sender and UID bound", sameUidCanAdoptOnlyAfterOwnerSenderDeparts},
        {"owner Stop retires pending work at capacity", ownerStopWorksAtCapacity},
        {"completed owner receipt replay after competing admission", completedOwnerReleaseSurvivesCompetingAdmission},
        {"ordinary Disconnect revokes admission and rejects fresh stale release", disconnectRevokesAdmissionAndFreshStaleReleaseCannotFollowIt},
        {"startup retry requires explicit fresh Disconnect authorization", startupRecoveryRetryRequiresExplicitFreshDisconnectAuthorization},
        {"replacement preserves predecessor failure for read-only discovery", replacementKeepsPreviousFailureVisibleWhileItsRecoveryIsPending},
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
