#include "profile/ManifestTrust.h"

#include "profile/ManifestParser.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <stdexcept>
#include <unordered_set>
#include <utility>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace devour::profile {

ManifestTrustService::ManifestTrustService(
    ManifestTrustPolicy policy,
    TrustedSigningKeys trustedKeys,
    IManifestVersionStore& versionStore,
    const IWallClock& clock)
    : policy_(std::move(policy))
    , trustedKeys_(std::move(trustedKeys))
    , versionStore_(versionStore)
    , clock_(clock)
{
    if (policy_.maxDocumentBytes == 0U || policy_.maxJsonDepth < 0 ||
        policy_.maxForwardClockSkew < std::chrono::seconds::zero() ||
        policy_.maxValidity <= std::chrono::hours::zero() ||
        policy_.maxContinueExistingGrace < std::chrono::hours::zero() ||
        policy_.expectedDeviceId.empty() ||
        policy_.expectedRecipientKeyId.empty() ||
        policy_.supportedProtocols.empty() ||
        policy_.supportedSchemas.empty() ||
        !std::ranges::all_of(
            policy_.supportedSchemas,
            [](const std::uint32_t schema) {
                return schema == 1U || schema == 2U;
            }) ||
        trustedKeys_.empty()) {
        throw std::invalid_argument("invalid manifest trust configuration");
    }
}

ManifestAcceptance ManifestTrustService::accept(
    const std::string_view document)
{
    return acceptImpl(document, std::nullopt);
}

ManifestAcceptance ManifestTrustService::acceptForProfile(
    const std::string_view expectedProfileId,
    const std::string_view document)
{
    if (expectedProfileId.empty()) {
        return {.error = ManifestError::WrongProfile};
    }
    return acceptImpl(document, expectedProfileId);
}

ManifestAcceptance ManifestTrustService::acceptImpl(
    const std::string_view document,
    const std::optional<std::string_view> expectedProfileId)
{
    auto parseResult = ManifestParser::parse(
        document, policy_.maxDocumentBytes, policy_.maxJsonDepth);
    if (!parseResult.parsed) {
        return {.error = parseResult.error};
    }

    auto parsed = std::move(*parseResult.parsed);
    if (!policy_.supportedSchemas.contains(parsed.manifest.schema)) {
        return {.error = ManifestError::UnsupportedSchema};
    }
    const auto signingKey = trustedKeys_.find(parsed.signingKeyId);
    if (signingKey == trustedKeys_.end()) {
        return {.error = ManifestError::UnknownSigningKey};
    }

    const auto verification = verifyEd25519(
        signingKey->second,
        parsed.signature,
        parsed.canonicalUnsignedPayload);
    if (verification == SignatureVerification::Invalid) {
        return {.error = ManifestError::BadSignature};
    }
    if (verification == SignatureVerification::Error) {
        return {.error = ManifestError::CryptoFailure};
    }

    if (expectedProfileId &&
        parsed.manifest.profileId != *expectedProfileId) {
        return {.error = ManifestError::WrongProfile};
    }

    if (parsed.manifest.deviceId != policy_.expectedDeviceId) {
        return {.error = ManifestError::WrongDevice};
    }

    for (const auto& candidate : parsed.manifest.candidates) {
        if (candidate.configEnvelope.recipientKeyId !=
            policy_.expectedRecipientKeyId) {
            return {.error = ManifestError::WrongRecipientKey};
        }
    }
    // A candidate of a protocol this device's service cannot run is left
    // out, not a reason to refuse the whole profile: the operator can add
    // protocols without breaking devices that do not have them yet. The
    // signature covers every candidate and was checked above; the device just
    // never stages the ones it cannot use.
    [[maybe_unused]] const auto sourceCandidateCount = parsed.manifest.candidates.size();
    [[maybe_unused]] std::size_t candidateOrdinal = 0U;
    std::erase_if(parsed.manifest.candidates, [this, &candidateOrdinal](const auto& candidate) {
        const bool supported = policy_.supportedProtocols.contains(candidate.protocol);
#if defined(__ANDROID__)
        // These are bounded, parsed metadata tokens, never ciphertext, IDs,
        // endpoints, access keys, or decrypted protocol configuration.
        __android_log_print(supported ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
            "DevourProfile",
            "code=%u event=%s candidate=%zu entry=%s protocol=%s reason_code=%u reason=%s",
            supported ? 132U : 131U, supported ? "candidate_keep" : "candidate_drop",
            candidateOrdinal, candidate.entryCode.c_str(), candidate.protocol.c_str(),
            supported ? 0U : 1U, supported ? "runtime_supported" : "unsupported_protocol");
#endif
        ++candidateOrdinal;
        return !supported;
    });
#if defined(__ANDROID__)
    __android_log_print(ANDROID_LOG_INFO, "DevourProfile",
        "code=133 event=candidate_filter source_count=%zu kept=%zu dropped=%zu supported_protocols=%zu",
        sourceCandidateCount, parsed.manifest.candidates.size(),
        sourceCandidateCount - parsed.manifest.candidates.size(), policy_.supportedProtocols.size());
#endif
    if (parsed.manifest.candidates.empty()) {
        return {.error = ManifestError::UnsupportedProtocol};
    }
    std::unordered_set<std::string> faultDomains;
    for (const auto& candidate : parsed.manifest.candidates) {
        faultDomains.insert(candidate.faultDomain);
    }
    if (faultDomains.size() < 2U) {
        return {.error = ManifestError::InsufficientFaultDiversity};
    }

    if (policy_.currentClientVersion <
        parsed.manifest.minimumClientVersion) {
        return {.error = ManifestError::ClientTooOld};
    }

    const auto now = clock_.now();
    if (parsed.manifest.issuedAt >
        now + policy_.maxForwardClockSkew) {
        return {.error = ManifestError::IssuedInFuture};
    }

    if (parsed.manifest.schema == 1U) {
        if (parsed.manifest.validityV2.has_value() ||
            parsed.manifest.expiresAt <= parsed.manifest.issuedAt ||
            parsed.manifest.expiresAt - parsed.manifest.issuedAt >
                policy_.maxValidity) {
            return {.error = ManifestError::InvalidValidityWindow};
        }
        if (now >= parsed.manifest.expiresAt) {
            return {.error = ManifestError::Expired};
        }
    } else if (parsed.manifest.schema == 2U &&
               parsed.manifest.validityV2.has_value()) {
        const auto& validity = *parsed.manifest.validityV2;
        if (!isValidManifestBootSessionId(validity.bootSessionId)) {
            return {.error = ManifestError::InvalidShape};
        }
        if (validity.epoch == 0U ||
            validity.notBefore < parsed.manifest.issuedAt ||
            validity.refreshAfter < validity.notBefore ||
            validity.offlineUsableUntil <= validity.refreshAfter ||
            validity.continueExistingUntil <
                validity.offlineUsableUntil ||
            validity.notAfter < validity.continueExistingUntil ||
            validity.offlineUsableUntil - parsed.manifest.issuedAt >
                policy_.maxValidity ||
            validity.continueExistingUntil -
                    validity.offlineUsableUntil >
                policy_.maxContinueExistingGrace) {
            return {.error = ManifestError::InvalidValidityWindow};
        }
        if (now < validity.notBefore) {
            return {.error = ManifestError::NotYetValid};
        }
        if (now >= validity.offlineUsableUntil) {
            return {.error = ManifestError::Expired};
        }
    } else {
        return {.error = ManifestError::UnsupportedSchema};
    }

    const auto digest = sha256(parsed.canonicalUnsignedPayload);
    if (!digest) {
        return {.error = ManifestError::CryptoFailure};
    }

    VersionDecision versionDecision = VersionDecision::Failure;
    try {
        if (parsed.manifest.schema == 2U) {
            versionDecision = versionStore_.checkAndAdvanceEpoch(
                parsed.manifest.profileId,
                parsed.manifest.version,
                parsed.manifest.validityV2->epoch,
                *digest);
        } else {
            versionDecision = versionStore_.checkAndAdvance(
                parsed.manifest.profileId,
                parsed.manifest.version,
                *digest);
        }
    } catch (...) {
        return {.error = ManifestError::VersionStoreFailure};
    }
    switch (versionDecision) {
    case VersionDecision::Advanced:
        return {
            .manifest = std::move(parsed.manifest),
            .error = ManifestError::None,
            .idempotent = false,
        };
    case VersionDecision::Idempotent:
        return {
            .manifest = std::move(parsed.manifest),
            .error = ManifestError::None,
            .idempotent = true,
        };
    case VersionDecision::Rollback:
        return {.error = ManifestError::Rollback};
    case VersionDecision::Conflict:
        return {.error = ManifestError::VersionConflict};
    case VersionDecision::Failure:
        return {.error = ManifestError::VersionStoreFailure};
    }
    return {.error = ManifestError::VersionStoreFailure};
}

std::string_view manifestErrorCode(const ManifestError error) noexcept
{
    switch (error) {
    case ManifestError::None:
        return "none";
    case ManifestError::DocumentTooLarge:
        return "document_too_large";
    case ManifestError::InvalidJson:
        return "invalid_json";
    case ManifestError::DuplicateKey:
        return "duplicate_key";
    case ManifestError::NestingTooDeep:
        return "nesting_too_deep";
    case ManifestError::InvalidShape:
        return "invalid_shape";
    case ManifestError::UnsupportedSchema:
        return "unsupported_schema";
    case ManifestError::InvalidTimestamp:
        return "invalid_timestamp";
    case ManifestError::InvalidEncoding:
        return "invalid_encoding";
    case ManifestError::InvalidCandidateCount:
        return "invalid_candidate_count";
    case ManifestError::DuplicateCandidate:
        return "duplicate_candidate";
    case ManifestError::UnsupportedSignature:
        return "unsupported_signature";
    case ManifestError::UnknownSigningKey:
        return "unknown_signing_key";
    case ManifestError::BadSignature:
        return "bad_signature";
    case ManifestError::CryptoFailure:
        return "crypto_failure";
    case ManifestError::WrongProfile:
        return "wrong_profile";
    case ManifestError::WrongDevice:
        return "wrong_device";
    case ManifestError::WrongRecipientKey:
        return "wrong_recipient_key";
    case ManifestError::ClientTooOld:
        return "client_too_old";
    case ManifestError::UnsupportedProtocol:
        return "unsupported_protocol";
    case ManifestError::InsufficientFaultDiversity:
        return "insufficient_fault_diversity";
    case ManifestError::IssuedInFuture:
        return "issued_in_future";
    case ManifestError::NotYetValid:
        return "not_yet_valid";
    case ManifestError::Expired:
        return "expired";
    case ManifestError::InvalidValidityWindow:
        return "invalid_validity_window";
    case ManifestError::Rollback:
        return "rollback";
    case ManifestError::VersionConflict:
        return "version_conflict";
    case ManifestError::VersionStoreFailure:
        return "version_store_failure";
    }
    return "unknown";
}

std::string_view versionResetDecisionCode(
    const VersionResetDecision decision) noexcept
{
    switch (decision) {
    case VersionResetDecision::Reset:
        return "reset";
    case VersionResetDecision::NotFound:
        return "not_found";
    case VersionResetDecision::InvalidRequest:
        return "invalid_request";
    case VersionResetDecision::Failure:
        return "failure";
    }
    return "unknown";
}

std::string redactedManifestSummary(const ProfileManifest& manifest)
{
    std::string strategy;
    switch (manifest.strategy) {
    case ProfileStrategy::Auto:
        strategy = "auto";
        break;
    case ProfileStrategy::Stable:
        strategy = "stable";
        break;
    case ProfileStrategy::Manual:
        strategy = "manual";
        break;
    }

    std::string summary = "schema=" + std::to_string(manifest.schema) +
        ";version=" + std::to_string(manifest.version) +
        ";candidates=" + std::to_string(manifest.candidates.size()) +
        ";strategy=" + strategy;
    if (manifest.schema == 2U && manifest.validityV2.has_value()) {
        summary += ";epoch=" +
            std::to_string(manifest.validityV2->epoch);
    }
    return summary;
}

} // namespace devour::profile
