#include "agent/mobile/MobileVpnAgent.h"
#include "agent/android/AndroidVpnServiceProtocol.h"
#include "profile/OpenSslCrypto.h"

#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace mobile = devour::agent::mobile;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class EmptyCredentialStore final
    : public devour::client::IDeviceCredentialStore {
public:
    devour::client::DeviceCredentialStoreError save(
        const devour::client::EnrolledDeviceCredentials&) override
    {
        return devour::client::DeviceCredentialStoreError::StorageFailure;
    }

    devour::client::DeviceCredentialLoad load() override
    {
        return {
            .error = devour::client::DeviceCredentialStoreError::NotFound,
        };
    }

    devour::client::DeviceCredentialClearDecision clearAuthorized(
        const devour::client::AuthorizedDeviceCredentialClear&) override
    {
        return devour::client::DeviceCredentialClearDecision::NotFound;
    }
};

class EmptyStageBackend final
    : public mobile::IMobileStageProfileRecordBackend {
public:
    mobile::MobileStageProfileBackendLoad load() override { return {}; }

    mobile::MobileStageProfileBackendError addIfAbsent(
        std::span<const std::uint8_t>,
        std::span<const std::uint8_t>) override
    {
        return mobile::MobileStageProfileBackendError::StorageFailure;
    }

    mobile::MobileStageProfileBackendError replaceIfBindingMatches(
        std::span<const std::uint8_t>,
        std::span<const std::uint8_t>,
        std::span<const std::uint8_t>) override
    {
        return mobile::MobileStageProfileBackendError::StorageFailure;
    }
};

class EmptyEndpointPreparer final : public mobile::IMobileEndpointPreparer {
public:
    std::optional<mobile::MobileEndpointPreparation> prepare(
        const devour::agent::WireGuardEndpoint&,
        std::optional<std::string_view>) noexcept override
    {
        return std::nullopt;
    }
};

struct PlatformObservation {
    mobile::MobileVpnPlatformSnapshot current{
        .state = mobile::MobileVpnPlatformState::ConsentRequired,
        .error = mobile::MobileVpnPlatformError::ConsentRequired,
        .generation = 1U,
    };
    int consentCalls{0};
    int startCalls{0};
    int stopCalls{0};
    int ownedStopCalls{0};
    std::optional<mobile::MobileVpnOwnedSession> lastOwnedStop;
};

class FakePlatform final : public mobile::IMobileVpnPlatformRuntime {
public:
    explicit FakePlatform(std::shared_ptr<PlatformObservation> observation)
        : observation_(std::move(observation))
    {
    }

    mobile::MobileVpnPlatformSnapshot snapshot() noexcept override
    {
        return observation_->current;
    }

    mobile::MobileVpnPlatformSnapshot requestConsent() noexcept override
    {
        ++observation_->consentCalls;
        observation_->current = {
            .state = mobile::MobileVpnPlatformState::ConsentPending,
            .error = mobile::MobileVpnPlatformError::ConsentPending,
            .generation = observation_->current.generation + 1U,
        };
        return observation_->current;
    }

    mobile::MobileVpnPlatformSnapshot startPreparedOwned(
        devour::profile::SecretBytes,
        devour::profile::SecretBytes) noexcept override
    {
        ++observation_->startCalls;
        return observation_->current;
    }

    mobile::MobileVpnPlatformSnapshot stop() noexcept override
    {
        ++observation_->stopCalls;
        observation_->current = {
            .state = mobile::MobileVpnPlatformState::Ready,
            .error = mobile::MobileVpnPlatformError::None,
            .generation = observation_->current.generation + 1U,
        };
        return observation_->current;
    }

    mobile::MobileVpnPlatformSnapshot stopOwned(const mobile::MobileVpnOwnedSession& expected) noexcept override
    {
        ++observation_->ownedStopCalls;
        observation_->lastOwnedStop = expected;
        const auto& current = observation_->current.ownedSession;
        if (!current || current->epoch != expected.epoch ||
            current->candidateDigest != expected.candidateDigest ||
            current->manifestVersion != expected.manifestVersion ||
            current->profileBinding != expected.profileBinding) return observation_->current;
        observation_->current = {.state = mobile::MobileVpnPlatformState::Ready,
            .error = mobile::MobileVpnPlatformError::None,
            .generation = observation_->current.generation + 1U};
        return observation_->current;
    }

private:
    std::shared_ptr<PlatformObservation> observation_;
};

[[nodiscard]] std::unique_ptr<mobile::MobileInProcessAgentClient>
client(const bool runtimeAvailable)
{
    return std::make_unique<mobile::MobileInProcessAgentClient>(
        std::make_unique<EmptyCredentialStore>(),
        std::make_unique<EmptyStageBackend>(),
        std::vector<std::string>{"wg_adaptive", "openvpn"},
        runtimeAvailable);
}

void capabilitiesRequireRealSessionComposition()
{
    const auto stagingOnly = client(false)->capabilities();
    const auto composed = client(true)->capabilities();
    expect(
        !stagingOnly.sessionCommandsAvailable &&
            !stagingOnly.healthCommandAvailable &&
            composed.sessionCommandsAvailable &&
            composed.healthCommandAvailable &&
            composed.supportedProtocols ==
                std::vector<std::string>{"wg_adaptive", "openvpn"},
        "mobile capabilities escaped their platform-runtime gate");
}

void consentIsRequestedWithoutConsumingAStagedProfile()
{
    auto observation = std::make_shared<PlatformObservation>();
    mobile::MobileVpnAgent agent(
        {
            .profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333",
            .manifestVersion = 7U,
        },
        client(true),
        std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    agent.enableKillSwitch();
    const auto result = agent.connect({
        .id = "candidate-a",
        .entryCode = "ENX-01",
        .protocol = "wg_adaptive",
        .priority = 10,
    });
    expect(
        result.connected && result.errorCode.empty() &&
            observation->consentCalls == 1 &&
            observation->startCalls == 0 &&
            !agent.isKillSwitchEnabled(),
        "consent path consumed stage data or claimed containment");
    agent.disconnect();
    expect(
        observation->stopCalls == 1,
        "disconnect retained an unwanted pending consent request");
    observation->current.state = mobile::MobileVpnPlatformState::Ready;
    observation->current.error = mobile::MobileVpnPlatformError::None;
    static_cast<void>(agent.health());
    expect(observation->startCalls == 0,
        "late consent result restarted a cancelled Connect");
}

void grantedConsentResumesTheOriginalConnectWithoutAnotherTap()
{
    auto observation = std::make_shared<PlatformObservation>();
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    agent.enableKillSwitch();
    expect(agent.connect({.id = "candidate-a", .entryCode = "ENX-01",
        .protocol = "wg_adaptive", .priority = 10}).connected,
        "pending consent was rejected as a failed candidate");
    for (unsigned sample = 0U; sample < 200U; ++sample) {
        const auto pending = agent.health();
        expect(!pending.telemetryAvailable && !pending.hardFailure &&
            observation->consentCalls == 1,
            "consent observation re-requested permission or consumed engine grace");
    }
    observation->current.state = mobile::MobileVpnPlatformState::Ready;
    observation->current.error = mobile::MobileVpnPlatformError::None;
    const auto resumed = agent.health();
    expect(resumed.hardFailure &&
        resumed.errorCode == "mobile_activation_profile_unavailable" &&
        observation->startCalls == 0 && observation->consentCalls == 1,
        "consent grant did not resume ciphertext activation automatically");
}

void denialEndsThePendingRequestWithoutOpeningAnotherPrompt()
{
    auto observation = std::make_shared<PlatformObservation>();
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    agent.enableKillSwitch();
    expect(agent.connect({.id = "candidate-a", .entryCode = "ENX-01",
        .protocol = "wg_adaptive", .priority = 10}).connected,
        "pending consent request was not retained");
    observation->current.state = mobile::MobileVpnPlatformState::ConsentRequired;
    observation->current.error = mobile::MobileVpnPlatformError::ConsentDenied;
    const auto denied = agent.health();
    expect(denied.hardFailure && denied.errorCode == "mobile_consent_denied" &&
        observation->consentCalls == 1 && observation->stopCalls == 1 &&
        observation->startCalls == 0,
        "denied pending Connect restarted consent or was not cancelled");
}

void missingStageFailsBeforePlatformStart()
{
    auto observation = std::make_shared<PlatformObservation>();
    observation->current = {
        .state = mobile::MobileVpnPlatformState::Ready,
        .error = mobile::MobileVpnPlatformError::None,
        .generation = 4U,
    };
    mobile::MobileVpnAgent agent(
        {
            .profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333",
            .manifestVersion = 7U,
        },
        client(true),
        std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    agent.enableKillSwitch();
    const auto result = agent.connect({
        .id = "candidate-a",
        .entryCode = "ENX-01",
        .protocol = "wg_adaptive",
        .priority = 10,
    });
    expect(
        !result.connected &&
            result.errorCode == "mobile_activation_profile_unavailable" &&
            observation->startCalls == 0,
        "missing ciphertext stage reached the privileged platform start");
}

void consentDenialDoesNotReopenTheSystemPrompt()
{
    auto observation = std::make_shared<PlatformObservation>();
    observation->current.error = mobile::MobileVpnPlatformError::ConsentDenied;
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    agent.enableKillSwitch();
    const auto result = agent.connect({.id = "candidate-a", .entryCode = "ENX-01",
        .protocol = "wg_adaptive", .priority = 10});
    expect(!result.connected && result.errorCode == "mobile_consent_denied" &&
        observation->consentCalls == 0 && observation->startCalls == 0 &&
        observation->stopCalls == 1,
        "consent denial launched a prompt again or was not reset for explicit retry");
}

void terminalHealthPreservesFixedPlatformReason()
{
    auto observation = std::make_shared<PlatformObservation>();
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    observation->current.state = mobile::MobileVpnPlatformState::Revoked;
    observation->current.error = mobile::MobileVpnPlatformError::ConsentRequired;
    const auto revoked = agent.health();
    expect(revoked.hardFailure && revoked.errorCode == "mobile_consent_revoked",
        "health converted withdrawn OS consent into an anonymous candidate failure");
    observation->current.state = mobile::MobileVpnPlatformState::Failed;
    observation->current.error = mobile::MobileVpnPlatformError::ProfileValidityRejected;
    const auto expired = agent.health();
    expect(expired.hardFailure && expired.errorCode == "mobile_profile_validity_rejected",
        "health hid the native profile-validity gate");
}

mobile::MobileVpnOwnedSession exactOwner()
{
    const auto binding = devour::profile::sha256("Devour.MobileProfileLease.v1:"
        "22222222-2222-4222-8222-222222222222:33333333-3333-4333-8333-333333333333");
    expect(binding.has_value(), "binding digest unavailable");
    std::string hex;
    constexpr std::string_view digits{"0123456789abcdef"};
    for (const auto byte : *binding) { hex.push_back(digits[byte >> 4U]); hex.push_back(digits[byte & 15U]); }
    return {.profileBinding = hex, .manifestVersion = 7U,
        .candidateDigest = *devour::profile::sha256("candidate-a"),
        .epoch = 123U, .rxBytes = 1500U, .txBytes = 350U,
        .statisticsAvailable = true, .counterProvenance = 1U};
}

void exactServiceAdoptionReadsCountersAndStopsOnlyItsOwner()
{
    auto observation = std::make_shared<PlatformObservation>();
    observation->current = {.state = mobile::MobileVpnPlatformState::Active,
        .error = mobile::MobileVpnPlatformError::None, .trafficContained = true,
        .engineRunning = true, .generation = 10U, .ownedSession = exactOwner()};
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    const std::vector<devour::failover::Candidate> candidates{
        {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"},
        {.id = "candidate-b", .entryCode = "ENX-02", .protocol = "amneziawg"}};
    const auto first = agent.serviceOwnedCandidate(candidates);
    expect(first && first->id == "candidate-a" && observation->startCalls == 0 &&
        observation->stopCalls == 0 && agent.isKillSwitchEnabled(),
        "reattach changed native lifecycle or missed exact active owner");
    const auto sample = agent.health();
    expect(sample.isOnline() && sample.rxBytes == 1500U && sample.txBytes == 350U &&
        sample.counterIdentity.isPeer() && sample.peerStatisticsAvailable,
        "reattach failed to expose actual native peer counters");
    observation->current.ownedSession->candidateDigest = *devour::profile::sha256("candidate-b");
    ++observation->current.generation;
    expect(agent.serviceOwnedCandidate(candidates)->id == "candidate-b",
        "service cold switch did not select its actual signed candidate");
    observation->current.state = mobile::MobileVpnPlatformState::Starting;
    observation->current.trafficContained = false;
    observation->current.engineRunning = false;
    expect(!agent.health().telemetryAvailable && observation->stopCalls == 0,
        "UI competed with service-owned bounded recovery");
    agent.disconnect();
    expect(observation->ownedStopCalls == 1 && observation->stopCalls == 0 &&
        !agent.ownedServiceSessionPresent(), "Stop escaped exact service ownership");
}

void explicitEntrySelectionsRemainRestrictedWhenTheyCoverTheRoster()
{
    using SessionControl = mobile::IMobileVpnSessionControl;
    expect(SessionControl::serviceFailoverRestricted(true, 1U, 1U),
        "explicit single-entry selection would be lost on profile renewal");
    expect(SessionControl::serviceFailoverRestricted(true, 2U, 2U),
        "explicit full entry pool would be lost on profile renewal");
    expect(!SessionControl::serviceFailoverRestricted(false, 2U, 2U) &&
        SessionControl::serviceFailoverRestricted(false, 1U, 2U),
        "unselected routes ignored actual candidate filtering");
}

void notificationStopRetiresOnlyItsOwnerWithoutCallingPlatformStop()
{
    auto observation = std::make_shared<PlatformObservation>();
    const auto owner = exactOwner();
    observation->current = {.state = mobile::MobileVpnPlatformState::Active,
        .error = mobile::MobileVpnPlatformError::None, .trafficContained = true,
        .engineRunning = true, .generation = 10U, .ownedSession = owner};
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    const std::vector<devour::failover::Candidate> candidates{
        {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"}};
    expect(agent.serviceOwnedCandidate(candidates).has_value(), "notification Stop fixture lost its owner");
    observation->current = {.state = mobile::MobileVpnPlatformState::Ready,
        .error = mobile::MobileVpnPlatformError::None, .generation = 11U, .userStopEpoch = owner.epoch + 1U};
    expect(agent.health().hardFailure && !agent.adoptServiceOwnedCleanup(false, false),
        "a different Stop epoch retired the GUI owner");
    observation->current.userStopEpoch = owner.epoch;
    expect(!agent.health().hardFailure && agent.adoptServiceOwnedCleanup(false, false) &&
        !agent.ownedServiceSessionPresent(), "matching Stop became a recoverable failure");
    expect(agent.connect(candidates.front()).errorCode == "mobile_user_stopped" &&
        observation->startCalls == 0 && observation->stopCalls == 0 && observation->ownedStopCalls == 0,
        "observation of Stop started or stopped a platform tunnel");
}

void foreignVersionCandidateAndSuccessorCannotBeAdoptedOrStopped()
{
    auto observation = std::make_shared<PlatformObservation>();
    observation->current = {.state = mobile::MobileVpnPlatformState::Active,
        .error = mobile::MobileVpnPlatformError::None, .trafficContained = true,
        .engineRunning = true, .generation = 10U, .ownedSession = exactOwner()};
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    const std::vector<devour::failover::Candidate> candidates{
        {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"}};
    ++observation->current.ownedSession->manifestVersion;
    expect(!agent.serviceOwnedCandidate(candidates), "different signed profile version adopted");
    observation->current.ownedSession = exactOwner();
    observation->current.ownedSession->profileBinding[0] ^= 1;
    expect(!agent.serviceOwnedCandidate(candidates), "different profile/device adopted");
    observation->current.ownedSession = exactOwner();
    observation->current.ownedSession->candidateDigest = *devour::profile::sha256("unknown");
    expect(!agent.serviceOwnedCandidate(candidates), "candidate outside signed plan adopted");
    observation->current.ownedSession = exactOwner();
    expect(agent.serviceOwnedCandidate(candidates).has_value(), "exact owner failed adoption");
    ++observation->current.ownedSession->epoch;
    expect(!agent.serviceOwnedCandidate(candidates), "successor epoch adopted by stale UI");
    agent.disconnect();
    expect(observation->current.state == mobile::MobileVpnPlatformState::Active &&
        observation->stopCalls == 0 && observation->current.ownedSession->epoch == 124U,
        "stale Stop disconnected successor epoch");
}

void reopenedAppKeepsControlOfAnOlderVersionOfItsOwnTunnel()
{
    auto observation = std::make_shared<PlatformObservation>();
    observation->current = {.state = mobile::MobileVpnPlatformState::Active,
        .error = mobile::MobileVpnPlatformError::None, .trafficContained = true,
        .engineRunning = true, .generation = 10U, .ownedSession = exactOwner()};
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 8U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    const std::vector<devour::failover::Candidate> candidates{
        {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"}};
    const auto adopted = agent.serviceOwnedCandidate(candidates);
    expect(adopted && adopted->id == "candidate-a" && agent.health().isOnline() &&
        observation->startCalls == 0 && observation->ownedStopCalls == 0 && observation->stopCalls == 0,
        "reopened app lost the running tunnel of the previous profile version");
    agent.disconnect();
    expect(observation->ownedStopCalls == 1 && observation->stopCalls == 0 &&
        observation->lastOwnedStop->manifestVersion == 7U && !agent.ownedServiceSessionPresent() &&
        observation->current.state == mobile::MobileVpnPlatformState::Ready,
        "Stop did not end the tunnel of the previous profile version");
}

void standbyRequiresCurrentSignedDifferentEntryAndBothNativeProofs()
{
    auto observation = std::make_shared<PlatformObservation>();
    auto owner = exactOwner();
    owner.standbyState = 2U;
    owner.standbyHandshakeReady = true;
    owner.standbyEgressVerified = true;
    owner.standbyCandidateDigest = *devour::profile::sha256("candidate-b");
    observation->current = {.state = mobile::MobileVpnPlatformState::Active,
        .error = mobile::MobileVpnPlatformError::None, .trafficContained = true,
        .engineRunning = true, .generation = 10U, .ownedSession = owner};
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(), std::make_unique<FakePlatform>(observation));
    std::vector<devour::failover::Candidate> candidates{
        {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"},
        {.id = "candidate-b", .entryCode = "ENX-02", .protocol = "amneziawg"}};
    expect(agent.serviceStandby(candidates).state == 0U, "unadopted service claimed reserve");
    expect(agent.serviceOwnedCandidate(candidates).has_value(), "test owner adoption failed");
    const auto ready = agent.serviceStandby(candidates);
    expect(ready.state == 2U && ready.candidate && ready.candidate->id == "candidate-b",
        "exact authenticated and probed signed WG/AWG reserve unavailable");
    candidates[1].entryCode = "ENX-01";
    expect(agent.serviceStandby(candidates).state == 0U, "same entry candidate claimed reserve");
    candidates[1].entryCode = "ENX-02";
    candidates[1].protocol = "openvpn";
    expect(agent.serviceStandby(candidates).state == 0U, "cold-only OpenVPN claimed reserve");
    candidates[1].protocol = "amneziawg";
    expect(agent.serviceStandby({candidates[0]}).state == 0U, "filtered-out reserve remained visible");
    observation->current.ownedSession->standbyEgressVerified = false;
    static_cast<void>(agent.serviceOwnedCandidate(candidates));
    expect(agent.serviceStandby(candidates).state == 0U, "handshake without egress claimed ready");
    observation->current.ownedSession->standbyState = 1U;
    static_cast<void>(agent.serviceOwnedCandidate(candidates));
    expect(agent.serviceStandby(candidates).state == 1U, "preparing state was hidden or promoted");
    observation->current.state = mobile::MobileVpnPlatformState::Starting;
    observation->current.engineRunning = false;
    static_cast<void>(agent.serviceOwnedCandidate(candidates));
    expect(agent.serviceSessionStarting() && agent.isKillSwitchEnabled() &&
        !agent.health().telemetryAvailable && agent.serviceStandby(candidates).state == 1U &&
        observation->startCalls == 0 && observation->stopCalls == 0,
        "blocked TUN recovery lost protection or competed with the independent service");
    observation->current.ownedSession.reset();
    observation->current.state = mobile::MobileVpnPlatformState::Failed;
    observation->current.error = mobile::MobileVpnPlatformError::ProfileValidityRejected;
    const auto failure = agent.health();
    expect(failure.hardFailure && failure.errorCode == "mobile_profile_validity_rejected" &&
        agent.serviceStandby(candidates).state == 0U,
        "retired validity plan lost renewal reason behind missing owner snapshot");
}

void renewedSessionKeepsResidentOwnership(const bool observeProtectionFirst, const bool stopImmediately = false)
{
    auto observation = std::make_shared<PlatformObservation>();
    observation->current = {.state = mobile::MobileVpnPlatformState::Active,
        .error = mobile::MobileVpnPlatformError::None, .trafficContained = true,
        .engineRunning = true, .generation = 10U, .ownedSession = exactOwner()};
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    const std::vector<devour::failover::Candidate> candidates{
        {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"}};
    expect(agent.serviceOwnedCandidate(candidates).has_value(), "revision 7 was not adopted");
    const auto initial = agent.health();
    observation->current.ownedSession->manifestVersion = 8U;
    if (!stopImmediately) {
        if (observeProtectionFirst)
            expect(agent.isKillSwitchEnabled(), "renewal lost Protected before health observation");
        const auto renewed = agent.health();
        expect(renewed.isOnline() && agent.isKillSwitchEnabled() &&
            renewed.counterIdentity == initial.counterIdentity &&
            renewed.rxBytes == initial.rxBytes && renewed.txBytes == initial.txBytes &&
            agent.serviceOwnedCandidate(candidates).has_value(),
            "same-epoch renewal changed health, counters, protection or foreground adoption");
        observation->current.ownedSession->manifestVersion = 7U;
        expect(agent.health().hardFailure && !agent.isKillSwitchEnabled() &&
            !agent.serviceOwnedCandidate(candidates), "renewed receipt permitted rollback");
        observation->current.ownedSession->manifestVersion = 8U;
    }
    agent.disconnect();
    expect(observation->current.state == mobile::MobileVpnPlatformState::Ready &&
        observation->ownedStopCalls == 1 && observation->lastOwnedStop->manifestVersion == 8U &&
        observation->stopCalls == 0 && observation->startCalls == 0 &&
        !agent.ownedServiceSessionPresent(), "owned Stop did not use the renewed receipt");
}

void renewedForeignBindingAndEpochRemainFenced()
{
    for (const bool foreignBinding : {false, true}) {
        auto observation = std::make_shared<PlatformObservation>();
        observation->current = {.state = mobile::MobileVpnPlatformState::Active,
            .error = mobile::MobileVpnPlatformError::None, .trafficContained = true,
            .engineRunning = true, .generation = 10U, .ownedSession = exactOwner()};
        mobile::MobileVpnAgent agent(
            {.profileId = "22222222-2222-4222-8222-222222222222",
             .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
            client(true), std::make_unique<EmptyEndpointPreparer>(),
            std::make_unique<FakePlatform>(observation));
        const std::vector<devour::failover::Candidate> candidates{
            {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"}};
        expect(agent.serviceOwnedCandidate(candidates).has_value(), "fence fixture adoption failed");
        observation->current.ownedSession->manifestVersion = 8U;
        if (foreignBinding) observation->current.ownedSession->profileBinding[0] ^= 1;
        else ++observation->current.ownedSession->epoch;
        expect(agent.health().hardFailure && !agent.isKillSwitchEnabled() &&
            !agent.serviceOwnedCandidate(candidates), "renewal admitted a foreign session");
        agent.disconnect();
        expect(observation->current.state == mobile::MobileVpnPlatformState::Active &&
            observation->stopCalls == 0, "renewal stopped a different binding or epoch");
    }
}

void javaServiceRenewalCrossesResidentCppBoundary(const std::filesystem::path& directory)
{
    namespace protocol = devour::agent::android_vpn::protocol;
    const auto read = [&directory](const char* name) {
        std::ifstream input(directory / name, std::ios::binary);
        const std::vector<std::uint8_t> bytes{std::istreambuf_iterator<char>(input), {}};
        const auto decoded = protocol::decodeOwnedResponse(bytes);
        expect(decoded.has_value(), "actual Java owned receipt failed C++ decoding");
        expect(decoded->snapshot.status == protocol::Status::None,
            "actual Java owned receipt reported a platform error");
        return *decoded;
    };
    const auto before = read("revision-7.bin");
    const auto after = read("revision-8.bin");
    expect(before.manifestVersion == 7U && after.manifestVersion == 8U &&
        before.epoch == after.epoch && before.candidateDigest == after.candidateDigest &&
        before.rxBytes == after.rxBytes && before.txBytes == after.txBytes,
        "actual Java replacement changed native ownership or counters");
    const auto snapshot = [](const protocol::OwnedSnapshot& wire) {
        return mobile::MobileVpnPlatformSnapshot{
            .state = static_cast<mobile::MobileVpnPlatformState>(wire.snapshot.state),
            .error = mobile::MobileVpnPlatformError::None,
            .trafficContained = wire.snapshot.tunOwned,
            .engineRunning = wire.snapshot.packetEngineRunning,
            .generation = wire.snapshot.generation,
            .ownedSession = mobile::MobileVpnOwnedSession{
                .profileBinding = wire.profileBinding, .manifestVersion = wire.manifestVersion,
                .candidateDigest = wire.candidateDigest, .epoch = wire.epoch,
                .rxBytes = wire.rxBytes, .txBytes = wire.txBytes,
                .statisticsAvailable = wire.statisticsAvailable,
                .counterProvenance = wire.counterProvenance}};
    };
    auto observation = std::make_shared<PlatformObservation>();
    observation->current = snapshot(before);
    mobile::MobileVpnAgent agent(
        {.profileId = "22222222-2222-4222-8222-222222222222",
         .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 7U},
        client(true), std::make_unique<EmptyEndpointPreparer>(),
        std::make_unique<FakePlatform>(observation));
    const std::vector<devour::failover::Candidate> candidates{
        {.id = "candidate-a", .entryCode = "ENX-01", .protocol = "wg_adaptive"}};
    expect(agent.serviceOwnedCandidate(candidates).has_value(), "Java revision 7 adoption failed");
    const auto initial = agent.health();
    observation->current = snapshot(after);
    const auto renewed = agent.health();
    expect(initial.isOnline() && renewed.isOnline() && agent.isKillSwitchEnabled() &&
        renewed.counterIdentity == initial.counterIdentity &&
        renewed.rxBytes == initial.rxBytes && renewed.txBytes == initial.txBytes &&
        agent.serviceOwnedCandidate(candidates).has_value(), "Java renewal lost resident UI ownership");
    agent.disconnect();
    expect(observation->current.state == mobile::MobileVpnPlatformState::Ready &&
        observation->lastOwnedStop && observation->lastOwnedStop->manifestVersion == 8U,
        "resident UI did not Stop its Java revision 8 owner");
    const auto write = [&directory](const char* name, const protocol::OwnedSnapshot& wire) {
        const auto bytes = protocol::encodeOwnedResponse(wire);
        expect(!bytes.empty(), "C++ Stop receipt encoding failed");
        std::ofstream output(directory / name, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        expect(output.good(), "C++ Stop receipt export failed");
    };
    auto stop = after;
    stop.profileBinding = observation->lastOwnedStop->profileBinding;
    stop.manifestVersion = observation->lastOwnedStop->manifestVersion;
    stop.candidateDigest = observation->lastOwnedStop->candidateDigest;
    stop.epoch = observation->lastOwnedStop->epoch;
    write("stop-revision-8.bin", stop);
    stop.profileBinding[0] = stop.profileBinding[0] == 'a' ? 'b' : 'a';
    write("foreign-binding-stop.bin", stop);
    stop = after;
    ++stop.epoch;
    write("foreign-epoch-stop.bin", stop);
}

} // namespace

int main(int argc, char** argv)
{
    try {
        capabilitiesRequireRealSessionComposition();
        consentIsRequestedWithoutConsumingAStagedProfile();
        grantedConsentResumesTheOriginalConnectWithoutAnotherTap();
        denialEndsThePendingRequestWithoutOpeningAnotherPrompt();
        missingStageFailsBeforePlatformStart();
        consentDenialDoesNotReopenTheSystemPrompt();
        terminalHealthPreservesFixedPlatformReason();
        exactServiceAdoptionReadsCountersAndStopsOnlyItsOwner();
        notificationStopRetiresOnlyItsOwnerWithoutCallingPlatformStop();
        explicitEntrySelectionsRemainRestrictedWhenTheyCoverTheRoster();
        foreignVersionCandidateAndSuccessorCannotBeAdoptedOrStopped();
        reopenedAppKeepsControlOfAnOlderVersionOfItsOwnTunnel();
        standbyRequiresCurrentSignedDifferentEntryAndBothNativeProofs();
        renewedSessionKeepsResidentOwnership(false);
        renewedSessionKeepsResidentOwnership(true);
        renewedSessionKeepsResidentOwnership(false, true);
        renewedForeignBindingAndEpochRemainFenced();
        if (argc == 2) javaServiceRenewalCrossesResidentCppBoundary(argv[1]);
        std::cout << (argc == 2 ? "17/17" : "16/16") << " mobile VPN agent tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "mobile VPN agent test failed: " << error.what()
                  << '\n';
        return 1;
    }
}
