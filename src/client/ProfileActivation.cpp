#include "client/ProfileActivation.h"

#include <algorithm>
#include <limits>
#include <string>
#include <unordered_set>
#include <utility>

namespace devour::client {
namespace {

[[nodiscard]] bool checkedAdd(
    std::size_t& total,
    const std::size_t increment) noexcept
{
    if (increment >
        std::numeric_limits<std::size_t>::max() - total) {
        return false;
    }
    total += increment;
    return true;
}

[[nodiscard]] bool supportsProtocol(
    const agent::LocalAgentCapabilities& capabilities,
    const std::string& protocol)
{
    return std::ranges::find(
               capabilities.supportedProtocols, protocol) !=
        capabilities.supportedProtocols.end();
}

[[nodiscard]] bool validExitRegion(
    const std::string_view value) noexcept
{
    if (value.size() < 2U ||
        value.size() > agent::MaximumExitRegionBytes ||
        !((value.front() >= 'a' && value.front() <= 'z') ||
          (value.front() >= '0' && value.front() <= '9'))) {
        return false;
    }
    return std::ranges::all_of(
        value,
        [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '-';
        });
}

[[nodiscard]] bool mapValidity(
    const profile::ProfileManifest& manifest,
    std::optional<agent::AgentProfileValidity>& validity) noexcept
{
    if (manifest.schema == 1U) {
        return !manifest.validityV2.has_value() &&
            manifest.expiresAt > manifest.issuedAt;
    }
    if (manifest.schema != 2U || !manifest.validityV2.has_value() ||
        manifest.expiresAt != std::chrono::system_clock::time_point{}) {
        return false;
    }
    const auto seconds = [](const auto value) -> std::uint64_t {
        const auto count = std::chrono::duration_cast<std::chrono::seconds>(
            value.time_since_epoch()).count();
        if (count <= 0 || value.time_since_epoch() !=
                std::chrono::seconds(count)) {
            return 0U;
        }
        return static_cast<std::uint64_t>(count);
    };
    const auto& signedValidity = *manifest.validityV2;
    try {
        validity = agent::AgentProfileValidity{
            .issuedAtUnixSeconds = seconds(manifest.issuedAt),
            .refreshAfterUnixSeconds = seconds(signedValidity.refreshAfter),
            .notBeforeUnixSeconds = seconds(signedValidity.notBefore),
            .offlineUsableUntilUnixSeconds =
                seconds(signedValidity.offlineUsableUntil),
            .continueExistingUntilUnixSeconds =
                seconds(signedValidity.continueExistingUntil),
            .notAfterUnixSeconds = seconds(signedValidity.notAfter),
            .epoch = signedValidity.epoch,
            .bootSessionId = signedValidity.bootSessionId,
            .bootElapsedMilliseconds = signedValidity.bootElapsedMilliseconds,
        };
        return agent::isValidAgentProfileValidity(*validity);
    } catch (...) {
        return false;
    }
}

[[nodiscard]] agent::AgentHealthProbePolicy
mapProbePolicy(
    const profile::CandidateProbePolicy policy) noexcept
{
    switch (policy) {
    case profile::CandidateProbePolicy::TunnelNativeHttps204:
        return agent::AgentHealthProbePolicy::
            TunnelNativeHttps204;
    case profile::CandidateProbePolicy::
        TunnelNativeHttps204ConnectivityOnly:
        return agent::AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly;
    }
    return static_cast<agent::AgentHealthProbePolicy>(0xffU);
}

[[nodiscard]] ProfileActivationResult mapAgentFailure(
    const agent::LocalAgentError error)
{
    switch (error) {
    case agent::LocalAgentError::None:
        return {};
    case agent::LocalAgentError::Unavailable:
        return {
            .error = ProfileActivationError::AgentUnavailable,
            .agentError = error,
        };
    case agent::LocalAgentError::ProtocolVersionMismatch:
        return {
            .error =
                ProfileActivationError::AgentProtocolMismatch,
            .agentError = error,
        };
    case agent::LocalAgentError::CapabilityUnavailable:
        return {
            .error =
                ProfileActivationError::UnsupportedProtocol,
            .agentError = error,
        };
    case agent::LocalAgentError::AuthenticationRequired:
    case agent::LocalAgentError::InvalidRequest:
    case agent::LocalAgentError::Rejected:
    case agent::LocalAgentError::ProfileExpired:
    case agent::LocalAgentError::ClockUntrusted:
    case agent::LocalAgentError::ProfileNotYetValid:
        return {
            .error = ProfileActivationError::AgentRejected,
            .agentError = error,
        };
    }
    return {
        .error = ProfileActivationError::AgentRejected,
        .agentError = error,
    };
}

[[nodiscard]] ProfileActivationResult mapAgentResult(agent::LocalAgentResult result)
{
    auto mapped = mapAgentFailure(result.error);
    if (mapped.activated()) {
        mapped.effectiveStagedCandidateIds = std::move(result.effectiveStagedCandidateIds);
    }
    return mapped;
}

} // namespace

ProfileActivationBridge::ProfileActivationBridge(
    agent::ILocalAgentClient& agent)
    : agent_(agent)
{
}

void ProfileActivationBridge::setOperatorEgressProbe(std::optional<agent::OperatorEgressProbe> probe)
{
    operatorEgressProbe_ = probe && agent::isValidOperatorEgressProbe(*probe) ? std::move(probe) : std::nullopt;
}

ProfileActivationResult ProfileActivationBridge::stage(
    profile::ProfileManifest manifest)
{
    agent::LocalAgentCapabilities capabilities;
    try {
        capabilities = agent_.capabilities();
    } catch (...) {
        return {
            .error = ProfileActivationError::AgentUnavailable,
            .agentError = agent::LocalAgentError::Unavailable,
        };
    }

    return stageWithCapabilities(std::move(manifest), capabilities);
}

ProfileActivationResult ProfileActivationBridge::stage(
    profile::ProfileManifest manifest,
    const agent::LocalAgentCapabilities& capabilities,
    const std::chrono::steady_clock::time_point capturedAt)
{
    const auto now = std::chrono::steady_clock::now();
    if (capturedAt > now || now - capturedAt > std::chrono::seconds(5)) {
        return stage(std::move(manifest));
    }
    return stageWithCapabilities(std::move(manifest), capabilities);
}

ProfileActivationResult ProfileActivationBridge::stageWithCapabilities(
    profile::ProfileManifest manifest,
    const agent::LocalAgentCapabilities& capabilities)
{
    if (!capabilities.available) {
        return {
            .error = ProfileActivationError::AgentUnavailable,
            .agentError = agent::LocalAgentError::Unavailable,
        };
    }
    if (capabilities.protocolVersion !=
        agent::LocalAgentProtocolVersion) {
        return {
            .error =
                ProfileActivationError::AgentProtocolMismatch,
            .agentError =
                agent::LocalAgentError::ProtocolVersionMismatch,
        };
    }
    if (capabilities.maximumRequestBytes == 0U) {
        return {
            .error = ProfileActivationError::AgentRejected,
            .agentError = agent::LocalAgentError::InvalidRequest,
        };
    }
    const std::size_t requestLimit = std::min(
        capabilities.maximumRequestBytes,
        agent::MaximumAgentRequestBytes);
    std::optional<agent::AgentProfileValidity> validity;
    if (!mapValidity(manifest, validity) || manifest.profileId.empty() ||
        manifest.deviceId.empty() || manifest.version == 0U ||
        !validExitRegion(manifest.exitPolicy.region) ||
        !manifest.exitPolicy.serverManagedFailover ||
        manifest.failover.connectGrace.count() <
            static_cast<std::int64_t>(
                agent::MinimumConnectGraceSeconds) ||
        manifest.failover.connectGrace.count() >
            static_cast<std::int64_t>(
                agent::MaximumConnectGraceSeconds) ||
        manifest.candidates.size() < 2U ||
        manifest.candidates.size() >
            agent::MaximumAgentCandidates) {
        return {
            .error = ProfileActivationError::InvalidManifest,
            .agentError = agent::LocalAgentError::InvalidRequest,
        };
    }

    if (validity.has_value()) {
        if (!capabilities.profileBootId.has_value() ||
            !capabilities.profileBootElapsedMilliseconds.has_value() ||
            !agent::isValidProfileBootSessionId(*capabilities.profileBootId)) {
            return {
                .error = ProfileActivationError::AgentProtocolMismatch,
                .agentError = agent::LocalAgentError::ProtocolVersionMismatch,
            };
        }
        // This elapsed challenge belongs to the document's issuance boot.
        // An already accepted cached document can legitimately have a larger
        // elapsed value after a reboot. Only the privileged agent possesses
        // the authenticated acceptance journal needed to distinguish that
        // cache from an unseen future challenge; never reject it locally.
    }

    agent::StageProfileRequest request{
        .profileId = std::move(manifest.profileId),
        .deviceId = std::move(manifest.deviceId),
        .manifestVersion = manifest.version,
        .expectedExitRegion =
            std::move(manifest.exitPolicy.region),
        .connectGraceSeconds =
            static_cast<std::uint32_t>(
                manifest.failover.connectGrace.count()),
        .validity = validity,
    };
    request.candidates.reserve(manifest.candidates.size());
    if (capabilities.egressProofAvailable) request.operatorEgressProbe = operatorEgressProbe_;

    std::unordered_set<std::string> candidateIds;
    std::string recipientKeyId;
    std::size_t estimatedBytes =
        request.profileId.size() + request.deviceId.size() +
        request.expectedExitRegion.size() +
        (request.operatorEgressProbe ? request.operatorEgressProbe->origin.size() +
            request.operatorEgressProbe->leafSha256.size() + request.operatorEgressProbe->spkiSha256.size() : 0U) +
        (request.validity.has_value()
            ? 8U * sizeof(std::uint64_t) + request.validity->bootSessionId.size()
            : 0U);

    for (profile::ProfileCandidate& candidate :
         manifest.candidates) {
        const std::size_t envelopeBytes =
            candidate.configEnvelope.ciphertext.size();
        const auto probePolicy =
            mapProbePolicy(candidate.probePolicy);
        if (candidate.id.empty() || candidate.entryCode.empty() ||
            candidate.faultDomain.empty() ||
            candidate.protocol.empty() ||
            candidate.priority > 1000U ||
            !agent::isKnownAgentHealthProbePolicy(
                static_cast<std::uint8_t>(probePolicy)) ||
            candidate.configEnvelope.version != 1U ||
            candidate.configEnvelope.recipientKeyId.empty() ||
            envelopeBytes == 0U ||
            envelopeBytes > agent::MaximumEnvelopeBytes ||
            !candidateIds.insert(candidate.id).second) {
            return {
                .error =
                    ProfileActivationError::InvalidManifest,
                .agentError =
                    agent::LocalAgentError::InvalidRequest,
            };
        }
        if (recipientKeyId.empty()) {
            recipientKeyId =
                candidate.configEnvelope.recipientKeyId;
        } else if (recipientKeyId !=
            candidate.configEnvelope.recipientKeyId) {
            return {
                .error =
                    ProfileActivationError::InvalidManifest,
                .agentError =
                    agent::LocalAgentError::InvalidRequest,
            };
        }
        if (!supportsProtocol(
                capabilities, candidate.protocol)) {
            return {
                .error =
                    ProfileActivationError::UnsupportedProtocol,
                .agentError =
                    agent::LocalAgentError::
                        CapabilityUnavailable,
            };
        }

        const std::size_t metadataBytes =
            candidate.id.size() + candidate.entryCode.size() +
            candidate.faultDomain.size() +
            candidate.protocol.size() +
            candidate.configEnvelope.recipientKeyId.size();
        if (!checkedAdd(estimatedBytes, metadataBytes) ||
            !checkedAdd(estimatedBytes, envelopeBytes) ||
            estimatedBytes > requestLimit) {
            return {
                .error =
                    ProfileActivationError::InvalidManifest,
                .agentError =
                    agent::LocalAgentError::InvalidRequest,
            };
        }

        request.candidates.push_back({
            .id = std::move(candidate.id),
            .entryCode = std::move(candidate.entryCode),
            .faultDomain = std::move(candidate.faultDomain),
            .protocol = std::move(candidate.protocol),
            .priority = candidate.priority,
            .transport = candidate.transport,
            .probePolicy = probePolicy,
            .envelopeVersion =
                candidate.configEnvelope.version,
            .recipientKeyId = std::move(
                candidate.configEnvelope.recipientKeyId),
            .encryptedConfiguration = std::move(
                candidate.configEnvelope.ciphertext),
        });
    }

    try {
        // A pre-upgrade journal may already hold this same signed manifest
        // without the optional presentation endpoint. Never weaken its digest
        // comparison: retry the exact legacy payload and await a new manifest.
        std::optional<agent::StageProfileRequest> legacy;
        if (request.operatorEgressProbe) {
            legacy.emplace(agent::StageProfileRequest{.protocolVersion = request.protocolVersion,
                .profileId = request.profileId, .deviceId = request.deviceId, .manifestVersion = request.manifestVersion,
                .expectedExitRegion = request.expectedExitRegion, .connectGraceSeconds = request.connectGraceSeconds,
                .validity = request.validity});
            legacy->candidates.reserve(request.candidates.size());
            for (const auto& candidate : request.candidates) {
                const auto bytes = candidate.encryptedConfiguration.bytes();
                legacy->candidates.push_back({.id = candidate.id, .entryCode = candidate.entryCode,
                    .faultDomain = candidate.faultDomain, .protocol = candidate.protocol, .priority = candidate.priority,
                    .transport = candidate.transport, .probePolicy = candidate.probePolicy,
                    .envelopeVersion = candidate.envelopeVersion, .recipientKeyId = candidate.recipientKeyId,
                    .encryptedConfiguration = profile::SecretBytes(std::vector<std::uint8_t>(bytes.begin(), bytes.end()))});
            }
        }
        auto result = agent_.stageProfile(std::move(request));
        if (legacy && (result.error == agent::LocalAgentError::InvalidRequest || result.error == agent::LocalAgentError::Rejected))
            return mapAgentResult(agent_.stageProfile(std::move(*legacy)));
        return mapAgentResult(std::move(result));
    } catch (...) {
        return {
            .error = ProfileActivationError::AgentUnavailable,
            .agentError = agent::LocalAgentError::Unavailable,
        };
    }
}

std::string_view profileActivationErrorCode(
    const ProfileActivationError error) noexcept
{
    switch (error) {
    case ProfileActivationError::None:
        return "none";
    case ProfileActivationError::InvalidManifest:
        return "invalid_manifest";
    case ProfileActivationError::AgentUnavailable:
        return "agent_unavailable";
    case ProfileActivationError::AgentProtocolMismatch:
        return "agent_protocol_mismatch";
    case ProfileActivationError::UnsupportedProtocol:
        return "unsupported_protocol";
    case ProfileActivationError::AgentRejected:
        return "agent_rejected";
    }
    return "unknown";
}

} // namespace devour::client
