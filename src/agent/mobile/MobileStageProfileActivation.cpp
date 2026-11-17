#include "agent/mobile/MobileStageProfileActivation.h"

#include "agent/AgentEncryptionIdentity.h"
#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/mobile/MobileAmneziaWireGuardHandoff.h"
#include "agent/mobile/MobileProtocolHandoff.h"
#include "agent/mobile/MobileStageProfileStore.h"
#include "agent/mobile/MobileWireGuardHandoff.h"
#include "client/DeviceIdentity.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <cstdint>
#include <ranges>
#include <span>
#include <utility>
#include <vector>

namespace devour::agent::mobile {
namespace {

[[nodiscard]] bool canonicalEndpointAddress(
    const WireGuardIpAddress& address) noexcept
{
    if (address.family != WireGuardAddressFamily::Ipv4 &&
        address.family != WireGuardAddressFamily::Ipv6) {
        return false;
    }
    if (address.family == WireGuardAddressFamily::Ipv4 &&
        !std::ranges::all_of(
            std::span(address.bytes).subspan(4U),
            [](const std::uint8_t byte) { return byte == 0U; })) {
        return false;
    }
    return isValidWireGuardEndpointAddress(address);
}

[[nodiscard]] bool validRouteToken(
    const profile::SecretBytes& token) noexcept
{
    return token.size() == MobileRouteTokenBytes &&
        std::ranges::any_of(
            token.bytes(),
            [](const std::uint8_t byte) { return byte != 0U; });
}

struct MobileConfigurationEndpoint {
    WireGuardEndpoint endpoint;
    std::optional<std::string_view> hostname;
};

[[nodiscard]] std::optional<MobileConfigurationEndpoint>
configurationEndpoint(
    const ProtocolConfigurationResult& configuration) noexcept
{
    if (configuration.wireGuard) {
        return MobileConfigurationEndpoint{
            .endpoint = configuration.wireGuard->peer.endpoint,
            .hostname = configuration.wireGuard->peer.endpointHostname
                ? std::optional<std::string_view>(
                      *configuration.wireGuard->peer.endpointHostname)
                : std::nullopt,
        };
    }
    if (configuration.amneziaWireGuard) {
        const auto& wireGuard = configuration.amneziaWireGuard->wireGuard;
        return MobileConfigurationEndpoint{
            .endpoint = wireGuard.peer.endpoint,
            .hostname = wireGuard.peer.endpointHostname
                ? std::optional<std::string_view>(
                      *wireGuard.peer.endpointHostname)
                : std::nullopt,
        };
    }
    const auto endpoint = [](const ProtocolEndpoint& value) {
        return MobileConfigurationEndpoint{
            .endpoint = value.address,
            .hostname = value.hostname
                ? std::optional<std::string_view>(*value.hostname)
                : std::nullopt,
        };
    };
    if (configuration.xrayReality) {
        return endpoint(configuration.xrayReality->endpoint);
    }
    if (configuration.hysteria2) {
        return endpoint(configuration.hysteria2->endpoint);
    }
    if (configuration.openVpn) {
        return endpoint(configuration.openVpn->endpoint);
    }
    return std::nullopt;
}

} // namespace

MobileStageProfileActivationResult activateMobileStageProfile(
    const StageProfileRequest& request,
    const LocalAgentSessionSelection& selection,
    client::IDeviceCredentialStore& credentialStore,
    IMobileWireGuardEndpointPreparer& endpointPreparer,
    ProfileValidityLease* validityLease,
    const AgentEncryptionIdentityMaterial* agentIdentity) noexcept
{
    try {
        ProfileValidityLease localLease;
        if (validityLease == nullptr) {
            validityLease = &localLease;
            const auto error = validityLease->begin(request.validity);
            if (error != LocalAgentSessionError::None) {
                return {.error = error == LocalAgentSessionError::ProfileExpired
                    ? MobileStageProfileActivationError::ProfileExpired
                    : error == LocalAgentSessionError::ProfileNotYetValid
                        ? MobileStageProfileActivationError::ProfileNotYetValid
                        : MobileStageProfileActivationError::ClockUntrusted};
            }
        }
        const auto deadlineError = [&]() {
            switch (validityLease->checkNewConnection()) {
            case LocalAgentSessionError::None:
                return MobileStageProfileActivationError::None;
            case LocalAgentSessionError::ProfileNotYetValid:
                return MobileStageProfileActivationError::ProfileNotYetValid;
            case LocalAgentSessionError::ProfileExpired:
                return MobileStageProfileActivationError::ProfileExpired;
            default:
                return MobileStageProfileActivationError::ClockUntrusted;
            }
        };
        if (const auto error = deadlineError(); error != MobileStageProfileActivationError::None) {
            return {.error = error};
        }
        if (!isCanonicalMobileStageProfileRequest(request) ||
            selection.profileId != request.profileId ||
            selection.deviceId != request.deviceId ||
            selection.manifestVersion != request.manifestVersion ||
            selection.candidateId.empty()) {
            return {
                .error =
                    MobileStageProfileActivationError::InvalidSelection,
            };
        }
        const auto candidate = std::ranges::find(
            request.candidates,
            selection.candidateId,
            &AgentProfileCandidate::id);
        if (candidate == request.candidates.end()) {
            return {
                .error =
                    MobileStageProfileActivationError::InvalidSelection,
            };
        }
        auto loaded = credentialStore.load();
        if (!loaded.loaded()) {
            return {
                .error = MobileStageProfileActivationError::
                    CredentialUnavailable,
            };
        }
        auto& credentials = *loaded.credentials;
        if (credentials.profileId != request.profileId ||
            credentials.deviceId != request.deviceId ||
            !client::isValidDeviceIdentityMaterial(credentials.identity) ||
            (!agentIdentity && (credentials.identity.encryptionKeyOwner !=
                client::DeviceEncryptionKeyOwner::Client ||
                credentials.identity.encryptionPrivateKey.size() != AgentEncryptionKeyBytes)) ||
            (agentIdentity && (credentials.identity.encryptionPublicKey != agentIdentity->identity.publicKey ||
                credentials.identity.encryptionKeyId != agentIdentity->identity.keyId)) ||
            candidate->recipientKeyId !=
                credentials.identity.encryptionKeyId) {
            return {
                .error = MobileStageProfileActivationError::
                    CredentialMismatch,
            };
        }

        std::vector<std::uint8_t> privateKey(
            credentials.identity.encryptionPrivateKey.bytes().begin(),
            credentials.identity.encryptionPrivateKey.bytes().end());
        AgentEncryptionIdentityMaterial recipient{
            .identity =
                {
                    .publicKey = credentials.identity.encryptionPublicKey,
                    .keyId = credentials.identity.encryptionKeyId,
                },
            .privateKey = profile::SecretBytes(std::move(privateKey)),
        };
        const auto& decryptionIdentity = agentIdentity ? *agentIdentity : recipient;
        if (!isValidAgentEncryptionIdentityMaterial(decryptionIdentity)) {
            return {
                .error = MobileStageProfileActivationError::
                    CredentialMismatch,
            };
        }

        if (const auto error = deadlineError(); error != MobileStageProfileActivationError::None) {
            return {.error = error};
        }
        auto opened = openCredentialEnvelope(
            decryptionIdentity,
            credentialEnvelopeContext(request, *candidate),
            candidate->encryptedConfiguration);
        if (!opened.opened()) {
            return {
                .error = MobileStageProfileActivationError::
                    CiphertextRejected,
            };
        }
        auto validated = validateProtocolConfiguration(
            *candidate, *opened.plaintext);
        if (!validated.validated()) {
            return {
                .error = validated.error ==
                        ProtocolConfigurationError::UnsupportedProtocol
                    ? MobileStageProfileActivationError::UnsupportedProtocol
                    : MobileStageProfileActivationError::
                          ConfigurationRejected,
            };
        }

        const auto endpoint = configurationEndpoint(validated);
        if (!endpoint.has_value()) {
            return {
                .error = MobileStageProfileActivationError::
                    ConfigurationRejected,
            };
        }
        const auto signedAddress = endpoint->endpoint.address;
        const auto hostname = endpoint->hostname;
        if (const auto error = deadlineError(); error != MobileStageProfileActivationError::None) {
            return {.error = error};
        }
        auto prepared = endpointPreparer.prepare(
            endpoint->endpoint, hostname);
        if (!prepared || !canonicalEndpointAddress(prepared->address) ||
            !validRouteToken(prepared->routeToken) ||
            (!hostname.has_value() &&
             prepared->address != signedAddress)) {
            return {
                .error = MobileStageProfileActivationError::
                    EndpointPreparationUnavailable,
            };
        }
        const WireGuardEndpoint resolvedEndpoint{
            .address = prepared->address,
            .port = endpoint->endpoint.port,
        };
        if (const auto error = deadlineError(); error != MobileStageProfileActivationError::None) {
            return {.error = error};
        }
        MobileProtocolPayloadKind payloadKind =
            MobileProtocolPayloadKind::TypedCbor;
        profile::SecretBytes engineConfiguration;
        if (validated.wireGuard) {
            validated.wireGuard->peer.endpoint = resolvedEndpoint;
            validated.wireGuard->peer.endpointHostname.reset();
            auto wireGuardHandoff =
                encodeMobileWireGuardHandoff(*validated.wireGuard);
            if (!wireGuardHandoff.encoded()) {
                return {
                    .error =
                        MobileStageProfileActivationError::HandoffRejected,
                };
            }
            payloadKind = MobileProtocolPayloadKind::WireGuardBinary;
            engineConfiguration = std::move(*wireGuardHandoff.payload);
        } else if (validated.amneziaWireGuard) {
            validated.amneziaWireGuard->wireGuard.peer.endpoint =
                resolvedEndpoint;
            validated.amneziaWireGuard->wireGuard.peer.endpointHostname
                .reset();
            auto amneziaWireGuardHandoff =
                encodeMobileAmneziaWireGuardHandoff(
                    *validated.amneziaWireGuard);
            if (!amneziaWireGuardHandoff.encoded()) {
                return {
                    .error =
                        MobileStageProfileActivationError::HandoffRejected,
                };
            }
            payloadKind =
                MobileProtocolPayloadKind::AmneziaWireGuardBinary;
            engineConfiguration =
                std::move(*amneziaWireGuardHandoff.payload);
        } else {
            engineConfiguration = std::move(*opened.plaintext);
        }

        std::string profileBinding;
        if (request.validity) {
            const auto digest = profile::sha256("Devour.MobileProfileLease.v1:" + request.profileId + ":" + request.deviceId);
            if (!digest) return {.error = MobileStageProfileActivationError::HandoffRejected};
            constexpr std::string_view hex = "0123456789abcdef";
            for (auto byte : *digest) {
                profileBinding.push_back(hex[byte >> 4U]);
                profileBinding.push_back(hex[byte & 15U]);
            }
        }
        auto handoff = encodeMobileProtocolHandoff(
            *candidate, payloadKind, resolvedEndpoint,
            // Carry the latest checked effective time, including forward wall
            // observations, across the process boundary. Reusing only the
            // original stage anchor would forget a clock advance in this gap.
            std::move(engineConfiguration), request.validity, validityLease->checkpoint(),
            profileBinding, request.manifestVersion);
        if (!handoff.encoded()) {
            return {
                .error =
                    MobileStageProfileActivationError::HandoffRejected,
            };
        }
        if (const auto error = deadlineError(); error != MobileStageProfileActivationError::None) {
            return {.error = error};
        }
        return {
            .handoff = std::move(handoff.payload),
            .routeToken = std::move(prepared->routeToken),
            .error = MobileStageProfileActivationError::None,
        };
    } catch (...) {
        return {
            .error = MobileStageProfileActivationError::RecoveryRejected,
        };
    }
}

std::string_view mobileStageProfileActivationErrorCode(
    const MobileStageProfileActivationError error) noexcept
{
    switch (error) {
    case MobileStageProfileActivationError::None:
        return "none";
    case MobileStageProfileActivationError::ProfileUnavailable:
        return "profile_unavailable";
    case MobileStageProfileActivationError::RecoveryRejected:
        return "recovery_rejected";
    case MobileStageProfileActivationError::InvalidSelection:
        return "invalid_selection";
    case MobileStageProfileActivationError::CredentialUnavailable:
        return "credential_unavailable";
    case MobileStageProfileActivationError::CredentialMismatch:
        return "credential_mismatch";
    case MobileStageProfileActivationError::CiphertextRejected:
        return "ciphertext_rejected";
    case MobileStageProfileActivationError::UnsupportedProtocol:
        return "unsupported_protocol";
    case MobileStageProfileActivationError::ConfigurationRejected:
        return "configuration_rejected";
    case MobileStageProfileActivationError::EndpointPreparationUnavailable:
        return "endpoint_preparation_unavailable";
    case MobileStageProfileActivationError::HandoffRejected:
        return "handoff_rejected";
    case MobileStageProfileActivationError::ProfileNotYetValid:
        return "profile_not_yet_valid";
    case MobileStageProfileActivationError::ProfileExpired:
        return "profile_expired";
    case MobileStageProfileActivationError::ClockUntrusted:
        return "clock_untrusted";
    }
    return "unknown";
}

} // namespace devour::agent::mobile
