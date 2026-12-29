#include "agent/CredentialEnvelope.h"
#include "agent/LocalAgentWire.h"
#include "agent/TypedProtocolConfigurations.h"
#include "agent/mobile/MobileInProcessAgentClient.h"
#include "agent/mobile/MobileProtocolHandoff.h"
#include "agent/mobile/MobileStageProfileStore.h"
#include "agent/mobile/MobileWireGuardHandoff.h"
#include "agent/mobile/MobileVpnAgent.h"
#include "client/DeviceCredentialRecordCodec.h"
#include "client/DeviceIdentity.h"
#include "profile/OpenSslCrypto.h"
#include "profile/SecretBytes.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

namespace mobile = devour::agent::mobile;
using devour::agent::AgentEncryptionIdentity;
using devour::agent::AgentHealthProbePolicy;
using devour::agent::AgentProfileCandidate;
using devour::agent::LocalAgentError;
using devour::agent::StageProfileRequest;
using devour::client::DeviceCredentialClearDecision;
using devour::client::DeviceCredentialLoad;
using devour::client::DeviceCredentialStoreError;
using devour::client::EnrolledDeviceCredentials;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

constexpr std::string_view ProfileId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view DeviceId =
    "33333333-3333-4333-8333-333333333333";
constexpr std::string_view RefreshFamilyId =
    "44444444-4444-4444-8444-444444444444";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void appendHead(
    std::vector<std::uint8_t>& output,
    const std::uint8_t major,
    const std::uint64_t value)
{
    if (value < 24U) {
        output.push_back(static_cast<std::uint8_t>(
            static_cast<std::uint8_t>(major << 5U) |
            static_cast<std::uint8_t>(value)));
        return;
    }
    if (value <= 0xffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 24U));
        output.push_back(static_cast<std::uint8_t>(value));
        return;
    }
    output.push_back(static_cast<std::uint8_t>((major << 5U) | 25U));
    output.push_back(static_cast<std::uint8_t>(value >> 8U));
    output.push_back(static_cast<std::uint8_t>(value));
}

void appendArray(std::vector<std::uint8_t>& output, const std::size_t size)
{
    appendHead(output, 4U, size);
}

void appendUnsigned(
    std::vector<std::uint8_t>& output, const std::uint64_t value)
{
    appendHead(output, 0U, value);
}

void appendBytes(
    std::vector<std::uint8_t>& output,
    const std::span<const std::uint8_t> value)
{
    appendHead(output, 2U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendText(
    std::vector<std::uint8_t>& output,
    const std::string_view value)
{
    appendHead(output, 3U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendPrefix(
    std::vector<std::uint8_t>& output,
    const std::uint64_t family,
    const std::span<const std::uint8_t> address,
    const std::uint64_t prefix)
{
    appendArray(output, 3U);
    appendUnsigned(output, family);
    appendBytes(output, address);
    appendUnsigned(output, prefix);
}

[[nodiscard]] std::vector<std::uint8_t> wireGuardConfiguration(
    const bool valid = true,
    const bool withHostname = false)
{
    const std::array<std::uint8_t, 32> privateKey = [] {
        std::array<std::uint8_t, 32> value{};
        value.fill(0x11U);
        return value;
    }();
    const std::array<std::uint8_t, 32> publicKey = [] {
        std::array<std::uint8_t, 32> value{};
        value.fill(0x22U);
        return value;
    }();
    const std::array<std::uint8_t, 4> interfaceAddress{10U, 66U, 0U, 2U};
    const std::array<std::uint8_t, 4> dns{1U, 1U, 1U, 1U};
    const std::array<std::uint8_t, 4> endpoint{198U, 51U, 100U, 9U};
    const std::array<std::uint8_t, 4> ipv4Default{};
    const std::array<std::uint8_t, 16> ipv6Default{};

    std::vector<std::uint8_t> output;
    appendArray(output, 3U);
    appendUnsigned(output, withHostname ? 2U : 1U);

    appendArray(output, 5U);
    appendBytes(output, privateKey);
    appendUnsigned(output, 0U);
    appendArray(output, 1U);
    appendPrefix(output, 4U, interfaceAddress, 32U);
    appendArray(output, 1U);
    appendArray(output, 2U);
    appendUnsigned(output, 4U);
    appendBytes(output, dns);
    appendUnsigned(output, valid ? 1280U : 1200U);

    appendArray(output, 5U);
    appendBytes(output, publicKey);
    output.push_back(0xf6U);
    if (withHostname) {
        appendArray(output, 2U);
        appendText(output, "wg-enx-01.example.net");
        appendUnsigned(output, 51820U);
    } else {
        appendArray(output, 3U);
        appendUnsigned(output, 4U);
        appendBytes(output, endpoint);
        appendUnsigned(output, 51820U);
    }
    appendArray(output, 2U);
    appendPrefix(output, 4U, ipv4Default, 0U);
    appendPrefix(output, 6U, ipv6Default, 0U);
    appendUnsigned(output, 25U);
    return output;
}

struct CredentialState {
    std::vector<std::uint8_t> record;

    ~CredentialState()
    {
        devour::profile::secureWipe(record);
    }
};

class SharedCredentialStore final
    : public devour::client::IDeviceCredentialStore {
public:
    explicit SharedCredentialStore(
        std::shared_ptr<CredentialState> state)
        : state_(std::move(state))
    {
    }

    [[nodiscard]] DeviceCredentialStoreError save(
        const EnrolledDeviceCredentials& credentials) override
    {
        if (!devour::client::credential_record::isValid(credentials)) {
            return DeviceCredentialStoreError::InvalidRecord;
        }
        devour::profile::secureWipe(state_->record);
        state_->record =
            devour::client::credential_record::serialize(credentials);
        return DeviceCredentialStoreError::None;
    }

    [[nodiscard]] DeviceCredentialLoad load() override
    {
        if (state_->record.empty()) {
            return {.error = DeviceCredentialStoreError::NotFound};
        }
        auto credentials = devour::client::credential_record::parse(
            state_->record);
        if (!credentials) {
            return {.error = DeviceCredentialStoreError::InvalidRecord};
        }
        return {
            .credentials = std::move(credentials),
            .error = DeviceCredentialStoreError::None,
        };
    }

    [[nodiscard]] DeviceCredentialClearDecision clearAuthorized(
        const devour::client::AuthorizedDeviceCredentialClear&) override
    {
        devour::profile::secureWipe(state_->record);
        state_->record.clear();
        return DeviceCredentialClearDecision::Cleared;
    }

private:
    std::shared_ptr<CredentialState> state_;
};

struct BackendState {
    std::vector<std::uint8_t> record;
    std::vector<std::uint8_t> binding;
    std::size_t addConflictsRemaining{0U};
    std::size_t replaceConflictsRemaining{0U};
};

class SharedStageBackend final
    : public mobile::IMobileStageProfileRecordBackend {
public:
    explicit SharedStageBackend(std::shared_ptr<BackendState> state)
        : state_(std::move(state))
    {
    }

    [[nodiscard]] mobile::MobileStageProfileBackendLoad load() override
    {
        if (state_->record.empty()) {
            return {
                .error = mobile::MobileStageProfileBackendError::NotFound,
            };
        }
        return {
            .record = SecretBytes(state_->record),
            .error = mobile::MobileStageProfileBackendError::None,
        };
    }

    [[nodiscard]] mobile::MobileStageProfileBackendError addIfAbsent(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) override
    {
        if (state_->addConflictsRemaining > 0U) {
            --state_->addConflictsRemaining;
            return mobile::MobileStageProfileBackendError::Conflict;
        }
        if (!state_->record.empty()) {
            return mobile::MobileStageProfileBackendError::Conflict;
        }
        state_->record.assign(record.begin(), record.end());
        state_->binding.assign(binding.begin(), binding.end());
        return mobile::MobileStageProfileBackendError::None;
    }

    [[nodiscard]] mobile::MobileStageProfileBackendError
    replaceIfBindingMatches(
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        if (state_->replaceConflictsRemaining > 0U) {
            --state_->replaceConflictsRemaining;
            return mobile::MobileStageProfileBackendError::Conflict;
        }
        if (!std::ranges::equal(state_->binding, expectedBinding)) {
            return mobile::MobileStageProfileBackendError::Conflict;
        }
        state_->record.assign(record.begin(), record.end());
        state_->binding.assign(
            replacementBinding.begin(), replacementBinding.end());
        return mobile::MobileStageProfileBackendError::None;
    }

private:
    std::shared_ptr<BackendState> state_;
};

struct Environment {
    std::shared_ptr<CredentialState> credentials =
        std::make_shared<CredentialState>();
    std::shared_ptr<BackendState> stage =
        std::make_shared<BackendState>();
    AgentEncryptionIdentity recipient;

    Environment()
    {
        installCredentials(ProfileId, DeviceId);
    }

    void installCredentials(
        const std::string_view profileId,
        const std::string_view deviceId)
    {
        auto generated = devour::client::generateDeviceIdentity();
        expect(generated.generated(), "test device identity was not generated");
        recipient = {
            .publicKey = generated.identity->encryptionPublicKey,
            .keyId = generated.identity->encryptionKeyId,
        };
        EnrolledDeviceCredentials enrolled{
            .identity = std::move(*generated.identity),
            .deviceId = std::string(deviceId),
            .profileId = std::string(profileId),
            .refreshFamilyId = std::string(RefreshFamilyId),
            .refreshCredential =
                SecretBytes(std::vector<std::uint8_t>(32U, 0x55U)),
        };
        SharedCredentialStore store(credentials);
        expect(store.save(enrolled) == DeviceCredentialStoreError::None,
               "test credentials were not stored");
    }

    [[nodiscard]] std::unique_ptr<mobile::MobileInProcessAgentClient>
    client(std::shared_ptr<devour::agent::IProfileValidityClock> clock = {}) const
    {
        return std::make_unique<mobile::MobileInProcessAgentClient>(
            std::make_unique<SharedCredentialStore>(credentials),
            std::make_unique<SharedStageBackend>(stage),
            std::vector<std::string>{"wg_adaptive"}, false, std::move(clock));
    }

    [[nodiscard]] StageProfileRequest request(
        const std::uint64_t version = 7U,
        const bool validConfiguration = true,
        const std::string_view protocol = "wg_adaptive",
        const bool withHostname = false,
        std::optional<devour::agent::AgentProfileValidity> validity = std::nullopt) const
    {
        StageProfileRequest value{
            .profileId = std::string(ProfileId),
            .deviceId = std::string(DeviceId),
            .manifestVersion = version,
            .expectedExitRegion = "de",
            .connectGraceSeconds = 30U,
            .validity = validity,
        };
        const std::array<std::string_view, 2> ids{
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        };
        for (std::size_t index = 0U; index < ids.size(); ++index) {
            AgentProfileCandidate candidate{
                .id = std::string(ids[index]),
                .entryCode = index == 0U ? "enx_01" : "eax_01",
                .faultDomain = index == 0U ? "enx/rack-a" : "eax/rack-b",
                .protocol = std::string(protocol),
                .priority = static_cast<std::uint32_t>(100U + index),
                .transport = CandidateTransport::Udp,
                .probePolicy =
                    AgentHealthProbePolicy::TunnelNativeHttps204,
                .envelopeVersion = 1U,
                .recipientKeyId = recipient.keyId,
            };
            const auto plaintextBytes = wireGuardConfiguration(
                validConfiguration, withHostname);
            const SecretBytes plaintext(plaintextBytes);
            auto sealed = devour::agent::sealCredentialEnvelope(
                recipient,
                devour::agent::credentialEnvelopeContext(value, candidate),
                plaintext);
            expect(sealed.sealed(), "test credential envelope was not sealed");
            candidate.encryptedConfiguration =
                std::move(*sealed.ciphertext);
            value.candidates.push_back(std::move(candidate));
        }
        return value;
    }
};

class FakeEndpointPreparer final
    : public mobile::IMobileWireGuardEndpointPreparer {
public:
    std::optional<devour::agent::WireGuardIpAddress> answer;
    std::size_t calls{0U};
    bool expectedInput{true};
    bool expectHostname{false};
    bool validToken{true};
    std::function<void()> onPrepare;

    [[nodiscard]] std::optional<
        mobile::MobileWireGuardEndpointPreparation>
    prepare(
        const devour::agent::WireGuardEndpoint& signedEndpoint,
        const std::optional<std::string_view> hostname) noexcept override
    {
        ++calls;
        if (onPrepare) onPrepare();
        expectedInput = expectedInput && signedEndpoint.port == 51820U &&
            (expectHostname
                 ? hostname == std::optional<std::string_view>(
                       "wg-enx-01.example.net")
                 : !hostname.has_value());
        if (!answer) {
            return std::nullopt;
        }
        return mobile::MobileWireGuardEndpointPreparation{
            .address = *answer,
            .routeToken = SecretBytes(std::vector<std::uint8_t>(
                mobile::MobileRouteTokenBytes,
                validToken ? 0x5aU : 0U)),
        };
    }
};

[[nodiscard]] devour::agent::WireGuardIpAddress ipv4Endpoint(
    const std::array<std::uint8_t, 4> bytes)
{
    devour::agent::WireGuardIpAddress address;
    address.family = devour::agent::WireGuardAddressFamily::Ipv4;
    std::ranges::copy(bytes, address.bytes.begin());
    return address;
}

[[nodiscard]] devour::agent::LocalAgentSessionSelection selectionFor(
    const StageProfileRequest& request,
    const std::size_t candidateIndex = 0U)
{
    return {
        .profileId = request.profileId,
        .deviceId = request.deviceId,
        .manifestVersion = request.manifestVersion,
        .candidateId = request.candidates.at(candidateIndex).id,
    };
}

[[nodiscard]] StageProfileRequest cloneRequest(
    const StageProfileRequest& request)
{
    auto encoded = devour::agent::encodeStageProfilePayload(request);
    auto decoded = devour::agent::decodeStageProfilePayload(encoded);
    expect(decoded.decoded(), "test stage request clone failed");
    return std::move(*decoded.value);
}

void capabilitiesRemainControlPlaneOnly()
{
    Environment environment;
    auto client = environment.client();
    const auto capabilities = client->capabilities();
    expect(
        capabilities.available &&
            capabilities.protocolVersion ==
                devour::agent::LocalAgentProtocolVersion &&
            capabilities.maximumRequestBytes ==
                mobile::MobileStageProfileCapabilityRequestBytes &&
            capabilities.supportedProtocols ==
                std::vector<std::string>{"wg_adaptive"} &&
            !capabilities.sessionCommandsAvailable &&
            !capabilities.healthCommandAvailable,
        "mobile agent advertised a tunnel capability");
    expect(
        client->encryptionIdentity().error == LocalAgentError::Unavailable &&
            client->sessionStatus().error == LocalAgentError::Unavailable &&
            client->sessionHealth().error == LocalAgentError::Unavailable,
        "mobile agent exposed an unimplemented command");
}

void stagePersistsCiphertextAndRecoversAcrossInstances()
{
    Environment environment;
    const auto original = environment.request();
    auto first = environment.client();
    expect(first->stageProfile(cloneRequest(original)).succeeded(),
           "valid encrypted profile was not staged");
    expect(
        environment.stage->record.size() >=
                mobile::MobileStageProfileRecordHeaderSize &&
            std::ranges::equal(
                std::string_view("RBMS0001"),
                std::string_view(
                    reinterpret_cast<const char*>(
                        environment.stage->record.data()),
                    8U)),
        "RBMS0001 record was not persisted");
    const auto plaintext = wireGuardConfiguration();
    expect(
        std::ranges::search(environment.stage->record, plaintext).empty(),
        "plaintext WireGuard configuration reached durable state");

    auto second = environment.client();
    auto recovered = second->recoverStagedProfile();
    expect(recovered.recovered(), "staged profile was not recovered");
    expect(
        devour::agent::encodeStageProfilePayload(*recovered.request) ==
            devour::agent::encodeStageProfilePayload(original),
        "recovered encrypted request changed");
    expect(second->stageProfile(std::move(*recovered.request)).succeeded(),
           "exact retry was not idempotent");
}

void rollbackEquivocationAndCasConflictsFailClosed()
{
    Environment environment;
    environment.stage->addConflictsRemaining = 1U;
    auto client = environment.client();
    expect(client->stageProfile(environment.request(7U)).succeeded(),
           "bounded add CAS retry did not converge");
    expect(
        client->stageProfile(environment.request(7U)).error ==
                LocalAgentError::Rejected &&
            client->stageProfile(environment.request(6U)).error ==
                LocalAgentError::Rejected,
        "equivocation or rollback was accepted");
    environment.stage->replaceConflictsRemaining = 1U;
    expect(client->stageProfile(environment.request(8U)).succeeded(),
           "bounded replacement CAS retry did not converge");
    auto recovered = client->recoverStagedProfile();
    expect(recovered.recovered() &&
               recovered.request->manifestVersion == 8U,
           "newest staged version was not durable");
}

void credentialsCiphertextAndPolicyAreRevalidated()
{
    Environment environment;
    auto client = environment.client();

    auto tampered = environment.request();
    std::vector<std::uint8_t> tamperedCiphertext(
        tampered.candidates.front().encryptedConfiguration.bytes().begin(),
        tampered.candidates.front().encryptedConfiguration.bytes().end());
    tamperedCiphertext.back() ^= 0x80U;
    tampered.candidates.front().encryptedConfiguration =
        SecretBytes(std::move(tamperedCiphertext));
    expect(client->stageProfile(std::move(tampered)).error ==
               LocalAgentError::Rejected,
           "tampered HPKE ciphertext was staged");
    expect(client->stageProfile(environment.request(7U, false)).error ==
               LocalAgentError::Rejected,
           "policy-invalid WireGuard configuration was staged");
    expect(client->stageProfile(
               environment.request(7U, true, "hysteria2")).error ==
               LocalAgentError::CapabilityUnavailable,
           "unsupported protocol was staged");

    auto wrongVersion = environment.request();
    wrongVersion.protocolVersion =
        devour::agent::LocalAgentProtocolVersion - 1U;
    expect(client->stageProfile(std::move(wrongVersion)).error ==
               LocalAgentError::InvalidRequest,
           "wrong local-agent protocol version was staged");

    devour::profile::secureWipe(environment.credentials->record);
    environment.credentials->record.clear();
    expect(client->stageProfile(environment.request()).error ==
               LocalAgentError::AuthenticationRequired,
           "profile without enrolled credentials was staged");
}

void corruptedRecordFailsRecoveryAndCannotEraseRollbackEvidence()
{
    Environment environment;
    auto client = environment.client();
    expect(client->stageProfile(environment.request(7U)).succeeded(),
           "repair fixture was not staged");
    const auto validRecord = environment.stage->record;
    const auto expectMalformed = [&](const auto& mutate,
                                     const std::string& message) {
        environment.stage->record = validRecord;
        mutate(environment.stage->record);
        const auto binding = devour::profile::sha256(std::string_view(
            reinterpret_cast<const char*>(
                environment.stage->record.data()),
            environment.stage->record.size()));
        expect(binding.has_value(),
               "malformed-record test binding could not be calculated");
        environment.stage->binding.assign(
            binding->begin(), binding->end());
        expect(client->recoverStagedProfile().error ==
                   LocalAgentError::Rejected,
               message);
    };
    expectMalformed(
        [](auto& record) { record[0] ^= 0xffU; },
        "bad RBMS magic was recovered");
    expectMalformed(
        [](auto& record) { record[8] ^= 1U; },
        "wrong RBMS payload length was recovered");
    expectMalformed(
        [](auto& record) { record[12] ^= 0x80U; },
        "wrong RBMS payload digest was recovered");
    expectMalformed(
        [](auto& record) { record.pop_back(); },
        "truncated RBMS record was recovered");
    expectMalformed(
        [](auto& record) { record.push_back(0U); },
        "RBMS record with trailing data was recovered");
    expect(client->stageProfile(environment.request(8U)).error == LocalAgentError::Rejected,
           "corrupt record erased unknown epoch/rollback evidence");
    environment.stage->record = validRecord;

    environment.installCredentials(ProfileId, DeviceId);
    expect(client->recoverStagedProfile().error ==
               LocalAgentError::AuthenticationRequired,
           "record encrypted to an obsolete enrollment key recovered");
}

class FakeValidityClock final : public devour::agent::IProfileValidityClock {
public:
    devour::agent::ProfileValidityClockSample current{
        .wallUnixSeconds = 1000U,
        .elapsedMilliseconds = 5000U,
        .bootId = std::string(64U, 'a'),
    };
    std::optional<devour::agent::ProfileValidityClockSample> sample() const noexcept override
    {
        return current;
    }
    std::optional<std::string> issuanceProof(std::uint64_t elapsed) const noexcept override
    {
        return elapsed <= current.elapsedMilliseconds ? std::optional<std::string>(current.bootId) : std::nullopt;
    }
};

devour::agent::AgentProfileValidity signedValidity(std::uint64_t epoch = 7U, char boot = 'a')
{
    return {.issuedAtUnixSeconds = 900U, .refreshAfterUnixSeconds = 950U,
        .notBeforeUnixSeconds = 900U, .offlineUsableUntilUnixSeconds = 1100U,
        .continueExistingUntilUnixSeconds = 1200U, .notAfterUnixSeconds = 1300U,
        .epoch = epoch, .bootSessionId = std::string(64U, boot), .bootElapsedMilliseconds = 5000U};
}

void schema2PersistenceReplayAndEpochAreBounded()
{
    Environment environment;
    auto clock = std::make_shared<FakeValidityClock>();
    auto client = environment.client(clock);
    auto capabilities = client->capabilities();
    expect(capabilities.profileBootId == clock->current.bootId &&
        capabilities.profileBootElapsedMilliseconds == clock->current.elapsedMilliseconds,
        "mobile capabilities omitted atomic boot/elapsed challenge");
    const auto original = environment.request(7U, true, "wg_adaptive", false, signedValidity());
    expect(client->stageProfile(cloneRequest(original)).succeeded(), "schema2 staging failed");
    expect(environment.stage->record[7U] == '2', "schema2 did not use anchored record v2");
    const auto originalRecord = environment.stage->record;
    clock->current.wallUnixSeconds += 10U;
    clock->current.elapsedMilliseconds += 10000U;
    capabilities = client->capabilities();
    expect(capabilities.profileBootElapsedMilliseconds == clock->current.elapsedMilliseconds,
        "mobile capabilities reused stale boot elapsed time");
    expect(client->stageProfile(cloneRequest(original)).succeeded(), "exact replay failed");
    expect(environment.stage->record == originalRecord, "exact replay reset durable clock anchor");
    auto reopened = environment.client(clock);
    expect(reopened->recoverStagedProfile().recovered(), "same-boot recovery failed");
    expect(reopened->stageProfile(environment.request(8U, true, "wg_adaptive", false,
        signedValidity(6U))).error == LocalAgentError::Rejected, "epoch regression accepted");
    expect(reopened->stageProfile(environment.request(8U)).error == LocalAgentError::Rejected,
        "schema downgrade accepted");
    clock->current.bootId = std::string(64U, 'b');
    expect(reopened->recoverStagedProfile().error == LocalAgentError::ClockUntrusted,
        "old-boot profile recovered");
    expect(reopened->stageProfile(cloneRequest(original)).error == LocalAgentError::ClockUntrusted,
        "exact replay laundered old-boot anchor");
    clock->current.bootId = std::string(64U, 'a');
    expect(environment.client(clock)->recoverStagedProfile().error == LocalAgentError::ClockUntrusted,
        "return to prior clock revived durable clock rejection");
    clock->current.bootId = std::string(64U, 'b');
    expect(reopened->stageProfile(environment.request(8U, true, "wg_adaptive", false,
        signedValidity(8U))).error == LocalAgentError::ClockUntrusted,
        "never-staged cached higher version crossed signed boot challenge");
    expect(reopened->stageProfile(environment.request(8U, true, "wg_adaptive", false,
        signedValidity(8U, 'b'))).succeeded(), "fresh higher version did not recover after reboot");
    SharedStageBackend backend(environment.stage);
    mobile::MobileStageProfileAtomicStore atomic(backend);
    expect(atomic.invalidateValidity(original, devour::agent::LocalAgentSessionError::ProfileExpired) ==
            mobile::MobileStageProfileStoreError::None &&
        atomic.load().validityFailure == devour::agent::LocalAgentSessionError::None,
        "old active candidate poisoned accepted successor");
    const auto successor = environment.request(8U, true, "wg_adaptive", false, signedValidity(8U, 'b'));
    expect(reopened->invalidateStagedProfile(selectionFor(successor),
        devour::agent::LocalAgentSessionError::ClockUntrusted) == LocalAgentError::None,
        "native terminal observation was not mirrored into protected stage");
    expect(environment.client(clock)->recoverStagedProfile().error == LocalAgentError::ClockUntrusted,
        "native terminal mirror did not survive client restart");
}

void schema2ChecksBeforeAndAfterEndpointPreparation()
{
    Environment environment;
    auto clock = std::make_shared<FakeValidityClock>();
    auto client = environment.client(clock);
    const auto request = environment.request(7U, true, "wg_adaptive", false, signedValidity());
    expect(client->stageProfile(cloneRequest(request)).succeeded(), "deadline fixture failed");
    FakeEndpointPreparer preparer;
    preparer.answer = ipv4Endpoint({198U, 51U, 100U, 9U});
    auto activated = client->activateStagedProfile(selectionFor(request), preparer);
    expect(activated.activated(), "valid schema2 activation failed");
    auto decoded = mobile::decodeMobileProtocolHandoff(activated.handoff->bytes());
    expect(decoded.decoded() && decoded.handoff->validity == request.validity &&
        decoded.handoff->validityAnchor == clock->current, "native handoff lost signed lease/anchor");
    clock->current.wallUnixSeconds += 10U;
    clock->current.elapsedMilliseconds += 10000U;
    auto renewedHandoff = client->activateStagedProfile(selectionFor(request), preparer);
    expect(renewedHandoff.activated(), "still-valid handoff checkpoint failed");
    const auto checkpoint = mobile::decodeMobileProtocolHandoff(renewedHandoff.handoff->bytes());
    expect(checkpoint.decoded() && checkpoint.handoff->validityAnchor == clock->current,
        "native handoff reused original stage anchor instead of latest verified clock checkpoint");
    preparer.onPrepare = [&] { clock->current.elapsedMilliseconds += 100000U; };
    const auto expired = client->activateStagedProfile(selectionFor(request), preparer);
    expect(expired.error == mobile::MobileStageProfileActivationError::ProfileExpired &&
        !expired.handoff, "slow endpoint preparation escaped expiry");
    const auto calls = preparer.calls;
    expect(!client->activateStagedProfile(selectionFor(request), preparer).activated() &&
        preparer.calls == calls, "expired activation performed endpoint side effect");
    clock->current = {.wallUnixSeconds = 1000U, .elapsedMilliseconds = 5000U, .bootId = std::string(64U, 'a')};
    auto restarted = environment.client(clock);
    expect(restarted->recoverStagedProfile().error == LocalAgentError::ProfileExpired,
        "restart and wall rollback revived terminal expired profile");
    expect(restarted->stageProfile(cloneRequest(request)).error == LocalAgentError::ProfileExpired,
        "exact replay cleared terminal expiry");
}

void firstEnrollmentUsesPersistedAgentIdentityAndAuthenticatedProof()
{
    Environment environment;
    environment.credentials->record.clear();
    auto identityState = std::make_shared<BackendState>();
    auto clock = std::make_shared<FakeValidityClock>();
    const auto makeClient = [&] {
        return std::make_unique<mobile::MobileInProcessAgentClient>(
            std::make_unique<SharedCredentialStore>(environment.credentials),
            std::make_unique<SharedStageBackend>(environment.stage),
            std::vector<std::string>{"wg_adaptive"}, true, clock,
            std::make_unique<SharedStageBackend>(identityState));
    };
    identityState->addConflictsRemaining = 1U;
    auto agent = makeClient();
    const auto initial = agent->encryptionIdentity();
    const auto caps = agent->capabilities();
    expect(initial.succeeded() && caps.profileBootId && caps.profileBootElapsedMilliseconds &&
        *caps.profileBootId != clock->current.bootId && environment.credentials->record.empty(),
        "first enrollment did not receive agent-owned key and opaque authenticated time proof");
    expect(identityState->record.size() == 135U, "agent key was not persisted in bounded protected record");
    auto reopened = makeClient();
    expect(reopened->encryptionIdentity().identity->keyId == initial.identity->keyId &&
        reopened->capabilities().profileBootId == caps.profileBootId,
        "first enrollment restart rotated key or time proof");

    auto device = devour::client::generateDeviceIdentityForAgent(*initial.identity);
    expect(device.generated() && device.identity->encryptionPrivateKey.size() == 0U,
        "enrollment copied agent private key into client credentials");
    EnrolledDeviceCredentials enrolled{
        .identity = std::move(*device.identity), .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId), .refreshFamilyId = std::string(RefreshFamilyId),
        .refreshCredential = SecretBytes(std::vector<std::uint8_t>(32U, 0x55U)),
    };
    SharedCredentialStore credentials(environment.credentials);
    expect(credentials.save(enrolled) == DeviceCredentialStoreError::None, "initial enrollment save failed");
    environment.recipient = *initial.identity;
    auto validity = signedValidity();
    validity.bootSessionId = *caps.profileBootId;
    validity.bootElapsedMilliseconds = *caps.profileBootElapsedMilliseconds;
    const auto request = environment.request(7U, true, "wg_adaptive", false, validity);
    expect(reopened->stageProfile(cloneRequest(request)).succeeded(),
        "first schema2 enrollment could not decrypt using protected agent key");
    FakeEndpointPreparer preparer;
    preparer.answer = ipv4Endpoint({198U, 51U, 100U, 9U});
    const auto activated = reopened->activateStagedProfile(selectionFor(request), preparer);
    expect(activated.activated(), "agent-owned schema2 key did not activate native handoff");
    const auto decoded = mobile::decodeMobileProtocolHandoff(activated.handoff->bytes());
    expect(decoded.decoded() && decoded.handoff->validityAnchor->bootId == clock->current.bootId,
        "opaque issuer proof replaced native raw boot anchor");
    validity.bootSessionId = clock->current.bootId;
    expect(reopened->stageProfile(environment.request(8U, true, "wg_adaptive", false, validity)).error ==
        LocalAgentError::ClockUntrusted, "raw boot ID bypassed agent-owned issuance proof");
    clock->current.elapsedMilliseconds += 1000U;
    expect(reopened->capabilities().profileBootId != caps.profileBootId,
        "issuance proof was not bound to fresh elapsed sample");
    identityState->record[0] ^= 1U;
    expect(!makeClient()->encryptionIdentity().succeeded() && !makeClient()->capabilities().profileBootId,
        "malformed protected identity was silently replaced or exposed unsigned proof");
}

void existingClientKeyMigratesWithoutKeyRotation()
{
    Environment environment;
    auto identityState = std::make_shared<BackendState>();
    mobile::MobileInProcessAgentClient agent(
        std::make_unique<SharedCredentialStore>(environment.credentials),
        std::make_unique<SharedStageBackend>(environment.stage),
        std::vector<std::string>{"wg_adaptive"}, true, std::make_shared<FakeValidityClock>(),
        std::make_unique<SharedStageBackend>(identityState));
    const auto identity = agent.encryptionIdentity();
    expect(identity.succeeded() && identity.identity->keyId == environment.recipient.keyId,
        "migration rotated existing enrolled recipient key");
    SharedCredentialStore credentials(environment.credentials);
    const auto migrated = credentials.load();
    expect(migrated.loaded() && migrated.credentials->identity.encryptionKeyOwner ==
        devour::client::DeviceEncryptionKeyOwner::LocalAgent &&
        migrated.credentials->identity.encryptionPrivateKey.size() == 0U,
        "migration retained client private key ownership");
    expect(agent.stageProfile(environment.request()).succeeded(), "migrated profile no longer decrypts");
    identityState->record.clear();
    expect(!agent.encryptionIdentity().succeeded(), "missing agent key was regenerated after enrollment");
}

void selectedCandidateIsReopenedOnlyAtActivation()
{
    Environment numericEnvironment;
    const auto numericRequest = numericEnvironment.request();
    const auto numericSelection = selectionFor(numericRequest, 1U);
    auto numericClient = numericEnvironment.client();
    expect(numericClient->stageProfile(
               cloneRequest(numericRequest)).succeeded(),
           "numeric activation fixture was not staged");
    FakeEndpointPreparer numericPreparer;
    numericPreparer.answer = ipv4Endpoint({198U, 51U, 100U, 9U});
    auto numericActivation = numericClient->activateStagedProfile(
        numericSelection, numericPreparer);
    expect(numericActivation.activated() && numericPreparer.calls == 1U &&
               numericPreparer.expectedInput,
           "numeric endpoint was not bound to a platform underlay");
    auto numericProtocolHandoff = mobile::decodeMobileProtocolHandoff(
        numericActivation.handoff->bytes());
    auto numericHandoff = mobile::decodeMobileWireGuardHandoff(
        numericProtocolHandoff.handoff
            ? numericProtocolHandoff.handoff->engineConfiguration.bytes()
            : std::span<const std::uint8_t>{});
    expect(numericHandoff.decoded() &&
               numericHandoff.configuration->peer.endpoint.address ==
                   ipv4Endpoint({198U, 51U, 100U, 9U}),
           "numeric selected candidate did not produce RBMH0001");

    Environment hostnameEnvironment;
    const auto hostnameRequest = hostnameEnvironment.request(
        7U, true, "wg_adaptive", true);
    const auto hostnameSelection = selectionFor(hostnameRequest);
    auto hostnameClient = hostnameEnvironment.client();
    expect(hostnameClient->stageProfile(
               cloneRequest(hostnameRequest)).succeeded(),
           "hostname activation fixture was not staged");
    FakeEndpointPreparer preparer;
    preparer.expectHostname = true;
    preparer.answer = ipv4Endpoint({203U, 0U, 113U, 77U});
    auto hostnameActivation = hostnameClient->activateStagedProfile(
        hostnameSelection, preparer);
    expect(hostnameActivation.activated() && preparer.calls == 1U &&
               preparer.expectedInput,
           "signed endpoint was not prepared exactly once");
    auto hostnameProtocolHandoff = mobile::decodeMobileProtocolHandoff(
        hostnameActivation.handoff->bytes());
    auto hostnameHandoff = mobile::decodeMobileWireGuardHandoff(
        hostnameProtocolHandoff.handoff
            ? hostnameProtocolHandoff.handoff->engineConfiguration.bytes()
            : std::span<const std::uint8_t>{});
    expect(hostnameHandoff.decoded() &&
               hostnameHandoff.configuration->peer.endpoint.address ==
                   *preparer.answer &&
               !hostnameHandoff.configuration->peer.endpointHostname
                    .has_value(),
           "resolved endpoint did not replace hostname in RBMH0001");

    auto wrongSelection = hostnameSelection;
    wrongSelection.manifestVersion += 1U;
    expect(hostnameClient->activateStagedProfile(
               wrongSelection, preparer).error ==
               mobile::MobileStageProfileActivationError::InvalidSelection,
           "selection outside the staged binding was activated");

    FakeEndpointPreparer unavailable;
    unavailable.expectHostname = true;
    expect(hostnameClient->activateStagedProfile(
               hostnameSelection, unavailable).error ==
               mobile::MobileStageProfileActivationError::
                   EndpointPreparationUnavailable,
           "missing endpoint preparation was activated");
    FakeEndpointPreparer nonCanonical;
    nonCanonical.expectHostname = true;
    auto padded = ipv4Endpoint({203U, 0U, 113U, 77U});
    padded.bytes[4] = 1U;
    nonCanonical.answer = padded;
    expect(hostnameClient->activateStagedProfile(
               hostnameSelection, nonCanonical).error ==
               mobile::MobileStageProfileActivationError::
                   EndpointPreparationUnavailable,
           "non-canonical resolver address crossed the handoff");
    FakeEndpointPreparer substitutedNumeric;
    substitutedNumeric.answer = ipv4Endpoint({203U, 0U, 113U, 77U});
    expect(numericClient->activateStagedProfile(
               numericSelection, substitutedNumeric).error ==
               mobile::MobileStageProfileActivationError::
                   EndpointPreparationUnavailable,
           "signed numeric endpoint was substituted by the platform");
    FakeEndpointPreparer zeroToken;
    zeroToken.expectHostname = true;
    zeroToken.answer = ipv4Endpoint({203U, 0U, 113U, 77U});
    zeroToken.validToken = false;
    expect(hostnameClient->activateStagedProfile(
               hostnameSelection, zeroToken).error ==
               mobile::MobileStageProfileActivationError::
                   EndpointPreparationUnavailable,
           "empty route capability crossed the activation boundary");
}

struct ConsentFlowState {
    mobile::MobileVpnPlatformSnapshot snapshot{
        .state = mobile::MobileVpnPlatformState::ConsentRequired,
        .error = mobile::MobileVpnPlatformError::ConsentRequired,
        .generation = 1U,
    };
    unsigned consentRequests{0U};
    unsigned starts{0U};
    unsigned stops{0U};
    bool validHandoff{false};
    std::uint64_t manifestVersion{0U};
};

class ConsentFlowPlatform final : public mobile::IMobileVpnPlatformRuntime {
public:
    explicit ConsentFlowPlatform(std::shared_ptr<ConsentFlowState> state)
        : state_(std::move(state)) {}
    mobile::MobileVpnPlatformSnapshot snapshot() noexcept override
    {
        return state_->snapshot;
    }
    mobile::MobileVpnPlatformSnapshot requestConsent() noexcept override
    {
        ++state_->consentRequests;
        state_->snapshot.state = mobile::MobileVpnPlatformState::ConsentPending;
        state_->snapshot.error = mobile::MobileVpnPlatformError::ConsentPending;
        ++state_->snapshot.generation;
        return state_->snapshot;
    }
    mobile::MobileVpnPlatformSnapshot startPreparedOwned(
        SecretBytes handoff, SecretBytes token) noexcept override
    {
        ++state_->starts;
        const auto decoded = mobile::decodeMobileProtocolHandoff(handoff.bytes());
        if (decoded.decoded()) state_->manifestVersion = decoded.handoff->manifestVersion;
        state_->validHandoff = decoded.decoded() &&
            decoded.handoff->engine == devour::agent::ProtocolEngineKind::WireGuard &&
            token.size() == mobile::MobileRouteTokenBytes;
        state_->snapshot.state = mobile::MobileVpnPlatformState::Starting;
        state_->snapshot.error = mobile::MobileVpnPlatformError::None;
        ++state_->snapshot.generation;
        return state_->snapshot;
    }
    mobile::MobileVpnPlatformSnapshot stop() noexcept override
    {
        ++state_->stops;
        state_->snapshot = {.state = mobile::MobileVpnPlatformState::Ready,
            .error = mobile::MobileVpnPlatformError::None,
            .generation = state_->snapshot.generation + 1U};
        return state_->snapshot;
    }
private:
    std::shared_ptr<ConsentFlowState> state_;
};

void consentGrantContinuesRealCiphertextActivationExactlyOnce()
{
    Environment environment;
    const auto request = environment.request();
    auto client = environment.client();
    expect(client->stageProfile(cloneRequest(request)).succeeded(),
        "consent continuation fixture did not stage ciphertext");
    auto endpoint = std::make_unique<FakeEndpointPreparer>();
    endpoint->answer = ipv4Endpoint({198U, 51U, 100U, 9U});
    auto* endpointObservation = endpoint.get();
    auto state = std::make_shared<ConsentFlowState>();
    mobile::MobileVpnAgent vpn({.profileId = std::string(ProfileId),
        .deviceId = std::string(DeviceId), .manifestVersion = 7U},
        std::move(client), std::move(endpoint),
        std::make_unique<ConsentFlowPlatform>(state));
    vpn.enableKillSwitch();
    expect(vpn.connect({.id = request.candidates.front().id,
        .entryCode = request.candidates.front().entryCode,
        .protocol = "wg_adaptive", .priority = 100}).connected,
        "system consent was reported as a failed connection");
    expect(state->starts == 0U && endpointObservation->calls == 0U &&
        !vpn.health().telemetryAvailable,
        "pending consent decrypted/prepared a route or claimed readiness");
    state->snapshot.state = mobile::MobileVpnPlatformState::Ready;
    state->snapshot.error = mobile::MobileVpnPlatformError::None;
    ++state->snapshot.generation;
    const auto starting = vpn.health();
    expect(!starting.telemetryAvailable && !starting.hardFailure &&
        state->starts == 1U && state->validHandoff &&
        endpointObservation->calls == 1U && state->consentRequests == 1U,
        "consent grant did not reopen the signed selection and start exactly once");
    state->snapshot.state = mobile::MobileVpnPlatformState::Active;
    state->snapshot.trafficContained = true;
    state->snapshot.engineRunning = true;
    expect(vpn.health().isOnline() && vpn.isKillSwitchEnabled() &&
        state->starts == 1U,
        "native Active was not observed or duplicated the original Start");
    state->snapshot.error = mobile::MobileVpnPlatformError::SystemFailure;
    const auto failedRefresh = vpn.health();
    expect(failedRefresh.hardFailure &&
        failedRefresh.errorCode == "mobile_platform_failure",
        "Active platform permission/ownership error was masked as healthy");
    vpn.disconnect();
    expect(state->stops == 1U && !vpn.isKillSwitchEnabled(),
        "Stop did not release the consent-continued tunnel");
}

void consentWaitDoesNotConsumeTheBoundedNativeStartupDeadline()
{
    Environment environment;
    const auto request = environment.request();
    auto client = environment.client();
    expect(client->stageProfile(cloneRequest(request)).succeeded(),
        "startup deadline fixture did not stage ciphertext");
    auto endpoint = std::make_unique<FakeEndpointPreparer>();
    endpoint->answer = ipv4Endpoint({198U, 51U, 100U, 9U});
    auto state = std::make_shared<ConsentFlowState>();
    auto now = std::chrono::steady_clock::time_point{};
    mobile::MobileVpnAgent vpn({.profileId = std::string(ProfileId),
        .deviceId = std::string(DeviceId), .manifestVersion = 7U},
        std::move(client), std::move(endpoint),
        std::make_unique<ConsentFlowPlatform>(state), [&now] { return now; });
    vpn.enableKillSwitch();
    expect(vpn.connect({.id = request.candidates.front().id,
        .entryCode = request.candidates.front().entryCode,
        .protocol = "wg_adaptive", .priority = 100}).connected,
        "deadline fixture did not retain the pending Connect");
    now += std::chrono::seconds(90);
    expect(!vpn.health().telemetryAvailable && state->starts == 0U,
        "time spent awaiting the user exhausted engine-start grace");
    state->snapshot.state = mobile::MobileVpnPlatformState::Ready;
    state->snapshot.error = mobile::MobileVpnPlatformError::None;
    expect(!vpn.health().telemetryAvailable && state->starts == 1U,
        "consent grant did not begin a fresh native-start interval");
    now += std::chrono::seconds(54);
    expect(!vpn.health().hardFailure,
        "native-start deadline expired before its 55 second budget");
    now += std::chrono::seconds(1);
    const auto timedOut = vpn.health();
    expect(timedOut.hardFailure &&
        timedOut.errorCode == "mobile_connect_deadline_exceeded",
        "stalled native setup bypassed the bounded post-consent start deadline");
    vpn.disconnect();
    expect(state->stops == 1U,
        "startup timeout did not leave the owned setup stoppable");
}

void residentAgentReconcilesAuthenticatedStageBeforeNextActivation()
{
    Environment environment;
    auto clock = std::make_shared<FakeValidityClock>();
    auto staging = environment.client(clock);
    expect(staging->stageProfile(environment.request()).succeeded(), "revision 7 fixture failed");
    auto endpoint = std::make_unique<FakeEndpointPreparer>();
    endpoint->answer = ipv4Endpoint({198U, 51U, 100U, 9U});
    auto state = std::make_shared<ConsentFlowState>();
    state->snapshot.state = mobile::MobileVpnPlatformState::Ready;
    state->snapshot.error = mobile::MobileVpnPlatformError::None;
    mobile::MobileVpnAgent vpn({.profileId = std::string(ProfileId),
        .deviceId = std::string(DeviceId), .manifestVersion = 7U},
        environment.client(clock), std::move(endpoint), std::make_unique<ConsentFlowPlatform>(state));
    const auto renewed = environment.request(8U, true, "wg_adaptive", false, signedValidity(8U));
    expect(staging->stageProfile(cloneRequest(renewed)).succeeded(), "authenticated revision 8 stage failed");
    vpn.enableKillSwitch();
    expect(vpn.connect({.id = renewed.candidates.front().id,
        .entryCode = renewed.candidates.front().entryCode, .protocol = "wg_adaptive"}).connected &&
        state->starts == 1U && state->validHandoff && state->manifestVersion == 8U,
        "resident revision 7 selection did not reopen authenticated revision 8");
    vpn.disconnect();
    expect(staging->stageProfile(environment.request(7U)).error == LocalAgentError::Rejected,
        "stage reconciliation weakened rollback rejection");
}

struct ServicePlanObservation {
    std::uint32_t count{0U};
    unsigned starts{0U};
    bool exactFraming{false};
};

class ServicePlanPlatform final : public mobile::IMobileVpnPlatformRuntime {
public:
    explicit ServicePlanPlatform(std::shared_ptr<ServicePlanObservation> observed)
        : observed_(std::move(observed)) {}
    mobile::MobileVpnPlatformSnapshot snapshot() noexcept override { return current_; }
    mobile::MobileVpnPlatformSnapshot requestConsent() noexcept override { return current_; }
    mobile::MobileVpnPlatformSnapshot stop() noexcept override { return current_; }
    bool supportsServiceFailover() const noexcept override { return true; }
    mobile::MobileVpnPlatformSnapshot startPreparedOwned(SecretBytes, SecretBytes) noexcept override { return {}; }
    mobile::MobileVpnPlatformSnapshot startPreparedPlanOwned(SecretBytes plan) noexcept override
    {
        ++observed_->starts;
        const auto bytes = plan.bytes();
        const auto u32 = [&bytes](const std::size_t offset) {
            std::uint32_t value = 0U;
            for (unsigned index = 0U; index < 4U; ++index)
                value |= static_cast<std::uint32_t>(bytes[offset + index]) << (index * 8U);
            return value;
        };
        if (bytes.size() >= 100U) {
            observed_->count = u32(8U);
            observed_->exactFraming = observed_->count == 1U &&
                std::ranges::equal(std::string_view("RBPL0002"), bytes.first(8U)) &&
                static_cast<std::size_t>(u32(80U)) + 100U == bytes.size();
        }
        current_.state = mobile::MobileVpnPlatformState::Starting;
        ++current_.generation;
        return current_;
    }
private:
    std::shared_ptr<ServicePlanObservation> observed_;
    mobile::MobileVpnPlatformSnapshot current_{
        .state = mobile::MobileVpnPlatformState::Ready,
        .error = mobile::MobileVpnPlatformError::None, .generation = 1U};
};

void backupEndpointFailureKeepsValidatedPrimaryButClockFailureAbortsPlan()
{
    for (const bool rollbackDuringBackup : {false, true}) {
        Environment environment;
        auto clock = std::make_shared<FakeValidityClock>();
        const auto request = environment.request(7U, true, "wg_adaptive", false, signedValidity());
        auto client = environment.client(clock);
        expect(client->stageProfile(cloneRequest(request)).succeeded(), "service plan fixture did not stage");
        auto endpoint = std::make_unique<FakeEndpointPreparer>();
        endpoint->answer = ipv4Endpoint({198U, 51U, 100U, 9U});
        auto* preparation = endpoint.get();
        endpoint->onPrepare = [preparation, clock, rollbackDuringBackup] {
            if (preparation->calls != 2U) return;
            if (rollbackDuringBackup) --clock->current.elapsedMilliseconds;
            else preparation->answer.reset();
        };
        auto observed = std::make_shared<ServicePlanObservation>();
        mobile::MobileVpnAgent vpn({.profileId = std::string(ProfileId),
            .deviceId = std::string(DeviceId), .manifestVersion = 7U},
            std::move(client), std::move(endpoint), std::make_unique<ServicePlanPlatform>(observed));
        std::vector<devour::failover::Candidate> candidates;
        for (const auto& value : request.candidates) candidates.push_back({.id = value.id,
            .entryCode = value.entryCode, .protocol = value.protocol,
            .priority = static_cast<int>(value.priority)});
        vpn.setServiceFailoverCandidates(candidates);
        vpn.enableKillSwitch();
        const auto result = vpn.connect(candidates.front());
        if (rollbackDuringBackup) {
            expect(!result.connected && result.errorCode == "mobile_activation_clock_untrusted" &&
                observed->starts == 0U, "backup clock rollback reached service start or became an optional drop");
            expect(environment.client(clock)->recoverStagedProfile().error == LocalAgentError::ClockUntrusted,
                "global validity refusal lost profile-refresh requirement");
        } else {
            expect(result.connected && observed->starts == 1U && observed->count == 1U &&
                observed->exactFraming, "optional backup endpoint failure cancelled primary or kept stale plan count");
        }
    }
}

void slowOptionalBackupPreservesFreshPrimary()
{
    for (const auto delay : {std::chrono::seconds(21), std::chrono::seconds(31)}) {
        Environment environment;
        auto clock = std::make_shared<FakeValidityClock>();
        const auto request = environment.request(7U, true, "wg_adaptive", false, signedValidity());
        auto client = environment.client(clock);
        expect(client->stageProfile(cloneRequest(request)).succeeded(), "slow backup fixture did not stage");
        auto endpoint = std::make_unique<FakeEndpointPreparer>();
        endpoint->answer = ipv4Endpoint({198U, 51U, 100U, 9U});
        auto* preparation = endpoint.get();
        std::chrono::steady_clock::time_point now{};
        endpoint->onPrepare = [&] {
            if (preparation->calls == 2U) now += delay;
        };
        auto observed = std::make_shared<ServicePlanObservation>();
        mobile::MobileVpnAgent vpn({.profileId = std::string(ProfileId),
            .deviceId = std::string(DeviceId), .manifestVersion = 7U},
            std::move(client), std::move(endpoint), std::make_unique<ServicePlanPlatform>(observed),
            [&] { return now; });
        std::vector<devour::failover::Candidate> candidates;
        for (const auto& value : request.candidates) candidates.push_back({.id = value.id,
            .entryCode = value.entryCode, .protocol = value.protocol,
            .priority = static_cast<int>(value.priority)});
        vpn.setServiceFailoverCandidates(candidates);
        vpn.enableKillSwitch();
        const auto result = vpn.connect(candidates.front());
        expect(result.connected && observed->starts == 1U && observed->exactFraming,
            "slow optional lookup prevented a primary-only submission");
        expect(preparation->calls == (delay == std::chrono::seconds(31) ? 3U : 2U),
            "old primary was reused or a fresh primary was unnecessarily refreshed");
    }
}

void a1CapabilityExpansionReplaysOnlyTheExactPreviouslyStagedSubset()
{
    const auto addHy2 = [](const Environment& environment, StageProfileRequest& request) {
        AgentProfileCandidate candidate{
            .id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc", .entryCode = "enx",
            .faultDomain = "enx/rack-c", .protocol = "hy2_client", .priority = 102U,
            .transport = CandidateTransport::UdpQuic,
            .probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204,
            .envelopeVersion = 1U, .recipientKeyId = environment.recipient.keyId};
        std::vector<std::uint8_t> plaintext;
        appendArray(plaintext, 9U);
        appendUnsigned(plaintext, 1U);
        appendArray(plaintext, 3U);
        appendUnsigned(plaintext, 4U);
        const std::array<std::uint8_t, 4U> endpoint{198U, 51U, 100U, 9U};
        appendBytes(plaintext, endpoint);
        appendUnsigned(plaintext, 443U);
        appendText(plaintext, "u123456@hy2");
        const std::array<std::uint8_t, 8U> fixtureCredential{'a', '1', '-', 't', 'e', 's', 't', '0'};
        appendBytes(plaintext, fixtureCredential);
        appendText(plaintext, "www.microsoft.com");
        appendUnsigned(plaintext, 2U);
        std::array<std::uint8_t, 32U> pin{};
        pin.fill(0x44U);
        appendBytes(plaintext, pin);
        appendUnsigned(plaintext, 1500U);
        plaintext.push_back(0xf4U);
        expect(devour::agent::parseHysteria2Configuration(SecretBytes(plaintext)).parsed(),
            "HY2 migration fixture violates the typed configuration contract");
        auto sealed = devour::agent::sealCredentialEnvelope(environment.recipient,
            devour::agent::credentialEnvelopeContext(request, candidate), SecretBytes(std::move(plaintext)));
        expect(sealed.sealed(), "HY2 migration fixture could not be sealed");
        candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
        request.candidates.push_back(std::move(candidate));
    };
    const auto makeExpandedClient = [](const Environment& environment) {
        return std::make_unique<mobile::MobileInProcessAgentClient>(
            std::make_unique<SharedCredentialStore>(environment.credentials),
            std::make_unique<SharedStageBackend>(environment.stage),
            std::vector<std::string>{"wg_adaptive", "hy2_client"});
    };
    Environment environment;
    auto a1 = environment.client();
    const auto previous = environment.request();
    expect(a1->stageProfile(cloneRequest(previous)).succeeded(), "A1 migration baseline did not stage");
    const auto oldRecord = environment.stage->record;
    auto expanded = cloneRequest(previous);
    addHy2(environment, expanded);
    auto a2 = makeExpandedClient(environment);
    const auto replayed = a2->stageProfile(cloneRequest(expanded));
    expect(replayed.succeeded() && replayed.effectiveStagedCandidateIds ==
            std::vector<std::string>{previous.candidates[0].id, previous.candidates[1].id} &&
            environment.stage->record == oldRecord,
        "same signed version did not retain exactly the old candidates and protected bytes");
    auto changed = cloneRequest(expanded);
    auto changedEnvelope = devour::agent::sealCredentialEnvelope(environment.recipient,
        devour::agent::credentialEnvelopeContext(changed, changed.candidates[0]),
        SecretBytes(wireGuardConfiguration()));
    expect(changedEnvelope.sealed(), "changed old envelope fixture could not be sealed");
    changed.candidates[0].encryptedConfiguration = std::move(*changedEnvelope.ciphertext);
    expect(a2->stageProfile(std::move(changed)).error == LocalAgentError::Rejected &&
            environment.stage->record == oldRecord,
        "A1 fallback accepted changed ciphertext for a preexisting candidate");
    auto newer = environment.request(8U);
    addHy2(environment, newer);
    const auto full = a2->stageProfile(std::move(newer));
    expect(full.succeeded() && full.effectiveStagedCandidateIds.empty() &&
            a2->recoverStagedProfile().request->candidates.size() == 3U,
        "higher signed version did not admit all expanded runtime candidates");
    Environment freshEnvironment;
    auto freshClient = makeExpandedClient(freshEnvironment);
    auto fresh = freshEnvironment.request();
    addHy2(freshEnvironment, fresh);
    expect(freshClient->stageProfile(std::move(fresh)).succeeded() &&
            freshClient->recoverStagedProfile().request->candidates.size() == 3U,
        "fresh enrollment unnecessarily fell back to the A1 capability subset");
}

} // namespace

int main(int argc, char** argv)
{
    std::cout << std::unitbuf;
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"control-plane capabilities", capabilitiesRemainControlPlaneOnly},
        {"ciphertext staging and recovery",
         stagePersistsCiphertextAndRecoversAcrossInstances},
        {"anti-rollback and CAS", rollbackEquivocationAndCasConflictsFailClosed},
        {"credential and policy validation",
         credentialsCiphertextAndPolicyAreRevalidated},
        {"corruption recovery boundary",
         corruptedRecordFailsRecoveryAndCannotEraseRollbackEvidence},
        {"schema2 persistent epoch and clock replay", schema2PersistenceReplayAndEpochAreBounded},
        {"schema2 native handoff and slow endpoint expiry", schema2ChecksBeforeAndAfterEndpointPreparation},
        {"first enrollment protected agent key and authenticated proof", firstEnrollmentUsesPersistedAgentIdentityAndAuthenticatedProof},
        {"enrolled client key migration without rotation", existingClientKeyMigratesWithoutKeyRotation},
        {"selected activation handoff",
         selectedCandidateIsReopenedOnlyAtActivation},
        {"consent continues real staged activation exactly once",
         consentGrantContinuesRealCiphertextActivationExactlyOnce},
        {"native startup deadline begins after consent",
         consentWaitDoesNotConsumeTheBoundedNativeStartupDeadline},
        {"resident agent reconciles authenticated revision before activation",
         residentAgentReconcilesAuthenticatedStageBeforeNextActivation},
        {"service plan keeps primary on backup endpoint failure and rejects clock rollback",
         backupEndpointFailureKeepsValidatedPrimaryButClockFailureAbortsPlan},
        {"slow optional backup preserves fresh primary", slowOptionalBackupPreservesFreshPrimary},
        {"A1 expansion retains exact old stage until a new signed version",
         a1CapabilityExpansionReplaysOnlyTheExactPreviouslyStagedSubset},
    };
    std::size_t passed = 0U;
    std::size_t selected = 0U;
    for (const auto& [name, test] : tests) {
        if (argc > 1 && name.find(argv[1]) == std::string::npos) continue;
        ++selected;
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << selected << " tests passed\n";
    return selected > 0U && passed == selected ? 0 : 1;
}
