#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxPrivilegedAgentService.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <iostream>
#include <memory>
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
    std::vector<std::tuple<
        std::string,
        LinuxAgentAuthorizationAction,
        bool>> calls;

    [[nodiscard]] LinuxAgentAuthorizationResult authorize(
        const std::string& uniqueSender,
        const LinuxAgentAuthorizationAction action,
        const bool allowUserInteraction) override
    {
        calls.emplace_back(
            uniqueSender, action, allowUserInteraction);
        if (results.empty()) {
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

void capabilitiesCompleteTwoPhaseWithoutAuthorization()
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
            fixture.service->pendingCallerCount() == 1U,
        "capabilities crossed an unexpected boundary");
    const auto receipt = fixture.service->acknowledge(
        ":1.42", acknowledgement(requestId));
    expect(receipt.succeeded(), "capabilities acknowledgement failed");
    expect(
        fixture.backend->acknowledgeCount == 1U &&
            fixture.service->pendingCallerCount() == 0U,
        "capabilities response did not commit exactly once");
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
        fixture.service->acknowledge(
            ":1.88", acknowledgement(requestId)).succeeded() &&
            fixture.backend->acknowledgeCount == 0U,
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
        capabilitiesFrame(requestId, fixture.now + 10000);
    const auto first = fixture.service->exchange(":1.91", request);
    const auto replay = fixture.service->exchange(":1.91", request);
    expect(
        first.succeeded() && replay.succeeded() &&
            first.frame == replay.frame &&
            fixture.backend->handleCount == 1U,
        "exact replay re-executed or changed response");
    const auto conflict = fixture.service->exchange(
        ":1.91",
        capabilitiesFrame(
            "ffffffff-ffff-4fff-8fff-ffffffffffff",
            fixture.now + 10000));
    expect(
        conflict.error == LinuxPrivilegedAgentServiceError::Conflict &&
            fixture.backend->handleCount == 1U,
        "conflicting in-flight request reached backend");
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
            capabilitiesFrame(requestId, fixture.now + 10000)).succeeded(),
        "first bounded caller failed");
    expect(
        fixture.service->exchange(
            ":1.95",
            capabilitiesFrame(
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
    expect(fixture.service->acknowledge(":1.98", acknowledgement(requestId)).succeeded(),
           "denied release response acknowledgement failed");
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
                   fixture.service->acknowledge(":1.100", acknowledgement(requestId)).succeeded(),
               "denied LAN command did not retain its fail-closed response receipt");
        const auto allowed = fixture.service->exchange(":1.100", frame(fixture.now + 10000));
        expect(allowed.succeeded(), "authorized unsupported LAN exchange failed");
        const auto response = devour::agent::decodeLocalAgentResponse(*allowed.frame);
        expect(response.decoded() && response.value->error == LocalAgentError::CapabilityUnavailable &&
                   !response.value->openVpnLanStatus && !response.value->session &&
                   fixture.backend->handleCount == 1U &&
                   fixture.service->acknowledge(":1.100", acknowledgement(requestId)).succeeded() &&
                   fixture.authorizer->calls.size() == 3U &&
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
               fixture.service->acknowledge(":1.99", acknowledgement(requestId)).succeeded(),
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
               fixture.service->acknowledge(":1.99", acknowledgement(requestId)).succeeded(),
           "readonly replay returned stale tunnel evidence or skipped current authorization");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"capabilities two phase", capabilitiesCompleteTwoPhaseWithoutAuthorization},
        {"sender authorization before handle and commit",
         mutationAuthorizesSenderBeforeHandleAndCommit},
        {"authorization challenge", authorizationChallengeReturnsNormalFailClosedResponse},
        {"invalid sender frame deadline",
         invalidSenderFrameAndDeadlineStopBeforeAuthorization},
        {"stable replay and conflict", exactReplayIsStableAndConflictingRequestIsRejected},
        {"revoked commit recovery", revokedCommitStaysPendingThenExpiresToRecovery},
        {"capacity and acknowledgement mismatch",
         capacityAndAcknowledgementMismatchFailClosed},
        {"explicit release disconnect authorization",
         explicitProtectionReleaseUsesDisconnectAuthorization},
        {"unsupported LAN authorization and freshness", unsupportedLanCommandsPreserveAuthorizationAndFreshness},
        {"tunnel route authorization and fresh replay", tunnelRouteReauthorizesAndDoesNotReplayStaleEvidence},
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
