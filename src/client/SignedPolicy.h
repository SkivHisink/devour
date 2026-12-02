#pragma once

#include "profile/ManifestTrust.h"

#include <nlohmann/json.hpp>

#include <chrono>
#include <functional>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

enum class SignedPolicyError {
    None, DocumentTooLarge, InvalidJson, DuplicateKey, NestingTooDeep,
    InvalidShape, UnsupportedSchema, WrongKind, WrongAudience, WrongLocale,
    InvalidTimestamp, InvalidEncoding, UnsupportedSignature, UnknownSigningKey,
    BadSignature, CryptoFailure, IssuedInFuture, Expired,
    InvalidValidityWindow, Rollback, VersionConflict, VersionStoreFailure,
    UnsafeUrl, InvalidPin, InvalidReleaseClaim,
};

enum class SignedEnvelopeMode { FreshOnly, AuthenticatedCache };
using LocationDescriptions = std::map<std::string, profile::ServerDescription, std::less<>>;

// Each caller supplies its own exact payload fields and validator. A generic
// envelope never silently admits fields belonging to a different API resource.
struct SignedEnvelopeContract {
    std::string kind;
    std::uint32_t schema{1};
    std::string audience;
    std::optional<std::string> locale;
    std::vector<std::string> payloadFields;
    std::function<SignedPolicyError(const nlohmann::json&)> validatePayload;
};

struct VerifiedSignedEnvelope {
    nlohmann::json document;
    std::uint64_t version{0};
    std::uint64_t sourceRevision{0};
    std::uint64_t sourcePublicationVersion{0};
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
};

struct SignedEnvelopeAcceptance {
    std::optional<VerifiedSignedEnvelope> envelope;
    SignedPolicyError error{SignedPolicyError::None};
    bool idempotent{false};
    [[nodiscard]] bool accepted() const noexcept;
    [[nodiscard]] bool authenticated() const noexcept;
};

struct PolicyFlag { bool on{false}; std::uint32_t rolloutPct{0}; };
struct PolicyApiEndpoint {
    std::string url;
    std::uint32_t priority{0};
    std::string pin;
};
struct PolicySupport { std::optional<std::string> tg; std::optional<std::string> web; };
struct PolicyUpdate {
    profile::SemanticVersion version;
    std::vector<std::string> urls;
    std::string sha256;
    std::string releaseClaimJson;
    // A policy signature cannot authorize installation. Even a verified
    // independent claim still needs the C12 privileged-boundary checks.
    bool releaseVerified{false};
};
// Discovery authority only; release verification remains independent.
struct PolicyUpdateFeed {
    std::string url;
    std::string pageUrl;
    std::vector<std::string> redirectOrigins;
    bool operator==(const PolicyUpdateFeed&) const = default;
};
struct ClientConfig {
    std::uint64_t version{0};
    std::uint64_t sourceRevision{0};
    std::uint64_t sourcePublicationVersion{0};
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
    profile::SemanticVersion minVersion;
    profile::SemanticVersion recommendedVersion;
    std::vector<profile::SemanticVersion> blockedVersions;
    std::map<std::string, PolicyFlag> flags;
    std::vector<PolicyApiEndpoint> apiEndpoints;
    PolicySupport support;
    std::optional<PolicyUpdate> update;
    std::optional<PolicyUpdateFeed> updateFeed;
    std::chrono::seconds ttl{0};

    [[nodiscard]] bool riskyOperationsAllowed(
        profile::SemanticVersion currentVersion,
        std::chrono::system_clock::time_point now) const noexcept;
    [[nodiscard]] bool updateRecommended(profile::SemanticVersion currentVersion) const noexcept;
    [[nodiscard]] bool flagEnabled(std::string_view name, std::string_view canonicalDeviceId,
        std::chrono::system_clock::time_point now) const noexcept;
};

struct ClientConfigAcceptance {
    std::optional<ClientConfig> config;
    SignedPolicyError error{SignedPolicyError::None};
    bool idempotent{false};
    [[nodiscard]] bool accepted() const noexcept;
    // Explicit cache mode may return authenticated expired restrictions, never
    // a fresh authorization. Invalid signatures and replay return no config.
    [[nodiscard]] bool authenticated() const noexcept;
};

struct SignedPolicyTrustPolicy {
    std::size_t maxDocumentBytes{64U * 1024U};
    int maxJsonDepth{8};
    std::chrono::seconds maxForwardClockSkew{300};
    std::chrono::seconds maxValidity{86400};
    profile::SemanticVersion currentClientVersion;
    std::string deviceId;
    profile::TrustedSigningKeys offlineReleaseKeys;
};

class SignedPolicyTrustService {
public:
    SignedPolicyTrustService(SignedPolicyTrustPolicy policy,
        profile::TrustedSigningKeys onlineKeys,
        profile::IManifestVersionStore& versionStore, const profile::IWallClock& clock);
    [[nodiscard]] ClientConfigAcceptance acceptClientConfig(std::string_view document);
    [[nodiscard]] ClientConfigAcceptance acceptCachedClientConfig(std::string_view document);
    [[nodiscard]] std::optional<LocationDescriptions> acceptLocations(
        std::string_view document, std::string_view deviceId);
    [[nodiscard]] SignedEnvelopeAcceptance acceptEnvelope(std::string_view document,
        const SignedEnvelopeContract& contract,
        SignedEnvelopeMode mode = SignedEnvelopeMode::FreshOnly);
    [[nodiscard]] SignedEnvelopeAcceptance acceptExistingEnvelope(std::string_view document,
        const SignedEnvelopeContract& contract,
        SignedEnvelopeMode mode = SignedEnvelopeMode::AuthenticatedCache);
private:
    [[nodiscard]] ClientConfigAcceptance acceptConfig(std::string_view document, SignedEnvelopeMode mode);
    [[nodiscard]] SignedEnvelopeAcceptance acceptEnvelopeChecked(std::string_view document,
        const SignedEnvelopeContract& contract, SignedEnvelopeMode mode, bool existingFloorOnly);
    SignedPolicyTrustPolicy policy_;
    profile::TrustedSigningKeys onlineKeys_;
    profile::IManifestVersionStore& versionStore_;
    const profile::IWallClock& clock_;
};

[[nodiscard]] std::optional<profile::SemanticVersion> parsePolicySemanticVersion(std::string_view value) noexcept;
[[nodiscard]] std::optional<std::uint32_t> policyRolloutBucket(std::string_view canonicalDeviceId) noexcept;
[[nodiscard]] std::optional<std::string> signedEnvelopeStateId(
    std::string_view kind, std::uint32_t schema, std::string_view audience,
    std::string_view locale = {});
[[nodiscard]] std::string_view signedPolicyErrorCode(SignedPolicyError error) noexcept;

} // namespace devour::client
