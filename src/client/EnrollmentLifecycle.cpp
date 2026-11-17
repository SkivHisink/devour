#include "client/EnrollmentLifecycle.h"

#include "client/DeviceIdentity.h"
#include "client/DeviceCredentialRecordCodec.h"
#include "client/DeviceProof.h"
#include "client/EnrollmentCompletionAdoption.h"
#include "profile/StorageSupport.h"

#include <algorithm>
#include <cctype>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

bool isValidEnrollmentCode(
    const std::span<const std::uint8_t> code) noexcept
{
    return code.size() >= 8U && code.size() <= 64U &&
        std::ranges::all_of(code, [](const std::uint8_t character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') ||
                character == '-';
        });
}

bool isValidPlatform(const std::string_view platform) noexcept
{
    return platform == "windows" || platform == "macos" ||
        platform == "linux" || platform == "android";
}

bool isValidSemanticVersion(const std::string_view value) noexcept
{
    if (value.empty() || value.size() > 32U) {
        return false;
    }
    std::size_t dots = 0;
    bool previousWasDot = true;
    for (const char character : value) {
        if (character == '.') {
            if (previousWasDot || dots == 2U) {
                return false;
            }
            ++dots;
            previousWasDot = true;
        } else if (character >= '0' && character <= '9') {
            previousWasDot = false;
        } else {
            return false;
        }
    }
    return dots == 2U && !previousWasDot;
}

bool isValidApiBaseUrl(const std::string_view value) noexcept
{
    return value.size() >= 9U && value.size() <= 1024U &&
        value.starts_with("https://") && !value.ends_with('/') &&
        value.find('?') == std::string_view::npos &&
        value.find('#') == std::string_view::npos &&
        std::ranges::all_of(value, [](const unsigned char character) {
            return character >= 0x21U && character <= 0x7eU;
        });
}

bool isValidKeyId(const std::string_view value) noexcept
{
    return !value.empty() && value.size() <= 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '-' || character == '_' ||
                character == '.';
        });
}

bool isValidOpaqueSecret(
    const profile::SecretBytes& secret,
    const std::size_t maximumSize) noexcept
{
    return secret.size() >= 32U && secret.size() <= maximumSize;
}

bool isValidLifecycleOperationId(
    const std::string_view value) noexcept
{
    return profile::storage::isCanonicalUuid(value);
}

bool invalidatesSession(const ClientApiError error) noexcept
{
    return error == ClientApiError::Unauthorized ||
        error == ClientApiError::ReplayRejected ||
        error == ClientApiError::Revoked;
}

EnrollmentLifecycleResult withRetryAfter(EnrollmentLifecycleResult result,
    const std::optional<std::chrono::milliseconds> retryAfter)
{
    result.retryAfter = retryAfter;
    return result;
}

bool isValidEntityTag(const std::string_view value) noexcept
{
    if (value.size() < 2U || value.size() > 256U) {
        return false;
    }

    std::size_t openingQuote = 0U;
    if (value.starts_with("W/")) {
        openingQuote = 2U;
    }
    if (openingQuote >= value.size() ||
        value[openingQuote] != '"' || value.back() != '"' ||
        openingQuote + 1U >= value.size()) {
        return false;
    }

    const auto opaqueTag = value.substr(
        openingQuote + 1U, value.size() - openingQuote - 2U);
    return std::ranges::all_of(
        opaqueTag, [](const unsigned char character) {
            return character == 0x21U ||
                (character >= 0x23U && character <= 0x7eU);
        });
}

bool isFutureWithin(
    const std::int64_t now,
    const std::int64_t future,
    const std::int64_t maximumDelta) noexcept
{
    return now > 0 && future > now &&
        future - now <= maximumDelta;
}

bool isPastWithin(
    const std::int64_t now,
    const std::int64_t past,
    const std::int64_t maximumDelta) noexcept
{
    return now > 0 && past > 0 && past <= now &&
        now - past <= maximumDelta;
}

bool isWithinClockSkew(
    const std::int64_t local,
    const std::int64_t remote,
    const std::int64_t maximumSkew) noexcept
{
    if (local <= 0 || remote <= 0) {
        return false;
    }
    const std::int64_t difference =
        local >= remote ? local - remote : remote - local;
    return difference <= maximumSkew;
}

profile::SecretBytes copySecret(
    const std::span<const std::uint8_t> value)
{
    return profile::SecretBytes(
        std::vector<std::uint8_t>(value.begin(), value.end()));
}

bool matchesControlOperationBinding(
    const ClientControlOperationRecord& record,
    const EnrolledDeviceCredentials& credentials) noexcept
{
    return record.deviceId == credentials.deviceId &&
        record.profileId == credentials.profileId &&
        record.refreshFamilyId == credentials.refreshFamilyId &&
        record.signingPublicKey ==
            credentials.identity.signingPublicKey &&
        record.encryptionKeyId ==
            credentials.identity.encryptionKeyId;
}

bool journalClearSucceeded(
    const ClientControlOperationJournalError error) noexcept
{
    return error == ClientControlOperationJournalError::None ||
        error == ClientControlOperationJournalError::NotFound;
}

bool pendingRevoke(const ClientControlOperationRecord& record) noexcept
{
    return (record.operation == ClientControlOperation::RevokeDevice &&
            record.phase == ClientControlOperationPhase::Prepared) ||
        (record.continuation && record.continuation->operation == ClientControlOperation::RevokeDevice);
}

ClientControlOperationRecord copyControlRecord(const ClientControlOperationRecord& source)
{
    return {.operation = source.operation, .phase = source.phase,
        .idempotencyKey = source.idempotencyKey, .deviceId = source.deviceId,
        .profileId = source.profileId, .refreshFamilyId = source.refreshFamilyId,
        .signingPublicKey = source.signingPublicKey, .encryptionKeyId = source.encryptionKeyId,
        .reconcileReason = source.reconcileReason, .lastAcceptedVersion = source.lastAcceptedVersion,
        .retryUntilUnixSeconds = source.retryUntilUnixSeconds,
        .requestCredential = copySecret(source.requestCredential.bytes()),
        .requestCredentialExpiresAtUnixSeconds = source.requestCredentialExpiresAtUnixSeconds,
        .responseAccessToken = copySecret(source.responseAccessToken.bytes()),
        .responseAccessExpiresAtUnixSeconds = source.responseAccessExpiresAtUnixSeconds,
        .responseRefreshCredential = copySecret(source.responseRefreshCredential.bytes()),
        .responseRefreshFamilyId = source.responseRefreshFamilyId,
        .lifecycleOperationId = source.lifecycleOperationId, .continuation = source.continuation};
}

} // namespace

EnrollmentLifecycle::EnrollmentLifecycle(
    EnrollmentLifecycleConfiguration configuration,
    IClientApi& api,
    IDeviceCredentialStore& credentialStore,
    IPendingEnrollmentStore& pendingEnrollmentStore,
    IClientControlOperationJournal& controlOperationJournal,
    IProfileLifecycle& profileLifecycle,
    const IClientClock& clock,
    IRequestIdGenerator& requestIds)
    : configuration_(std::move(configuration))
    , api_(api)
    , credentialStore_(credentialStore)
    , pendingEnrollmentStore_(pendingEnrollmentStore)
    , controlOperationJournal_(controlOperationJournal)
    , profileLifecycle_(profileLifecycle)
    , clock_(clock)
    , requestIds_(requestIds)
{
    if ((!configuration_.apiBaseUrl.empty() &&
            !isValidApiBaseUrl(configuration_.apiBaseUrl)) ||
        !isValidPlatform(configuration_.platform) ||
        !isValidSemanticVersion(configuration_.appVersion) ||
        configuration_.maximumChallengeLifetimeSeconds <= 0 ||
        configuration_.maximumChallengeLifetimeSeconds > 3600 ||
        configuration_.maximumServerClockSkewSeconds < 0 ||
        configuration_.maximumServerClockSkewSeconds > 3600 ||
        configuration_.maximumAccessTokenLifetimeSeconds <= 0 ||
        configuration_.maximumAccessTokenLifetimeSeconds >
            7 * 24 * 60 * 60 ||
        configuration_.maximumPendingEnrollmentRetrySeconds <= 0 ||
        configuration_.maximumPendingEnrollmentRetrySeconds >
            7 * 24 * 60 * 60 ||
        configuration_.maximumControlOperationRetrySeconds <= 0 ||
        configuration_.maximumControlOperationRetrySeconds >
            7 * 24 * 60 * 60 ||
        (configuration_.agentEncryptionIdentity.has_value() &&
            !agent::isValidAgentEncryptionIdentity(
                *configuration_.agentEncryptionIdentity))) {
        throw std::invalid_argument(
            "invalid enrollment lifecycle configuration");
    }
}

bool EnrollmentLifecycle::setApiOrigin(const std::string_view origin)
{
    if (!origin.empty() && !isValidApiBaseUrl(origin)) {
        return false;
    }
    configuration_.apiBaseUrl = std::string(origin);
    return true;
}

EnrollmentLifecycleResult EnrollmentLifecycle::enroll(
    profile::SecretBytes enrollmentCode)
{
    return beginEnrollment({
        .enrollmentCode = std::move(enrollmentCode),
    });
}

EnrollmentLifecycleResult EnrollmentLifecycle::enrollWithAccessKey(
    AccessKeyMaterial accessKey)
{
    return beginEnrollment({
        .accessKey = std::move(accessKey),
    });
}

EnrollmentLifecycleResult EnrollmentLifecycle::reenrollWithAccessKey(
    AccessKeyMaterial accessKey)
{
    const auto loaded = credentialStore_.load();
    if (state_ != EnrollmentState::RecoveryRequired ||
        !loaded.loaded() ||
        !canReactivateStoredIdentity(*loaded.credentials)) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }

    auto result = beginEnrollment({.accessKey = std::move(accessKey)});
    // A refused challenge has not replaced or deleted the old credentials.
    // Keep the explicit reactivation form available for another owner key.
    if (!result.succeeded()) {
        const auto retained = credentialStore_.load();
        if (retained.loaded() &&
            canReactivateStoredIdentity(*retained.credentials)) {
            enterRecovery();
            result.state = state_;
            result.identityReactivationRequired = true;
        }
    }
    return result;
}

EnrollmentLifecycleResult EnrollmentLifecycle::abandonPendingEnrollment()
{
    const auto retired = pendingEnrollmentStore_.load();
    if (retired.loaded() && retired.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds)
        return forgetRevokedDevice();
    // This runs after the cancelled request on the same worker. Never call the
    // recovery barrier here: it can replay a control mutation over the network.
    const auto operation = controlOperationJournal_.load();
    if (operation.loaded() || operation.error != ClientControlOperationJournalError::NotFound) {
        enterRecovery();
        return failure(operation.loaded() ? EnrollmentLifecycleError::ControlOperationConflict
            : EnrollmentLifecycleError::ControlOperationJournalFailure,
            ClientApiError::None, DeviceCredentialStoreError::None, ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None, operation.error);
    }
    auto pending = pendingEnrollmentStore_.load();
    if (!pending.loaded() && pending.error != PendingEnrollmentStoreError::NotFound) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure, ClientApiError::None,
            DeviceCredentialStoreError::None, ProfileLifecycleError::None, pending.error);
    }
    if (pending.loaded()) {
        if (!isValidDeviceIdentityMaterial(pending.pending->identity)) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::IdentityFailure);
        }
        if (pending.pending->retryUntilUnixSeconds != AbandonedEnrollmentRetryUntilUnixSeconds) {
            // Commit retirement before removing any partial credential/profile.
            // Restart observes this protected marker and can only finish local
            // cleanup; it must never resume the old enrollment on the server.
            pending.pending->retryUntilUnixSeconds = AbandonedEnrollmentRetryUntilUnixSeconds;
            const auto saved = pendingEnrollmentStore_.save(*pending.pending);
            if (saved != PendingEnrollmentStoreError::None) {
                enterRecovery();
                return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure, ClientApiError::None,
                    DeviceCredentialStoreError::None, ProfileLifecycleError::None, saved);
            }
        }
        auto credentials = credentialStore_.load();
        if (!credentials.loaded() && credentials.error != DeviceCredentialStoreError::NotFound) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::CredentialStoreFailure, ClientApiError::None, credentials.error);
        }
        const bool partialMatches = credentials.loaded() &&
            credentials.credentials->identity.signingPublicKey == pending.pending->identity.signingPublicKey &&
            credentials.credentials->identity.encryptionPublicKey == pending.pending->identity.encryptionPublicKey &&
            credentials.credentials->identity.encryptionKeyId == pending.pending->identity.encryptionKeyId;
        if (partialMatches) {
            std::string cleanupId;
            try { cleanupId = requestIds_.nextUuid(); }
            catch (...) { enterRecovery(); return failure(EnrollmentLifecycleError::RequestIdentityFailure); }
            const auto profileClear = profileLifecycle_.clearAuthorized(credentials.credentials->profileId, cleanupId);
            if (profileClear != ProfileLifecycleError::None) {
                enterRecovery();
                return failure(EnrollmentLifecycleError::LocalCleanupFailure, ClientApiError::None,
                    DeviceCredentialStoreError::None, profileClear);
            }
            const auto cleared = credentialStore_.clearAuthorized({
                .expectedDeviceId = credentials.credentials->deviceId, .lifecycleOperationId = cleanupId});
            if (cleared != DeviceCredentialClearDecision::Cleared && cleared != DeviceCredentialClearDecision::NotFound) {
                enterRecovery();
                return failure(EnrollmentLifecycleError::LocalCleanupFailure);
            }
        }
        if (auto failed = resetPendingEnrollmentFor(*pending.pending)) return std::move(*failed);
        // A legitimate older agent's encrypted journal is still ours to retire.
        // It must not impose that old agent's encryption key on the new key.
        if (acceptsConfiguredEncryptionIdentity(pending.pending->identity))
            retiredEnrollmentIdentity_ = std::move(pending.pending->identity);
        else retiredEnrollmentIdentity_.reset();
    }
    clearInMemorySession();
    state_ = EnrollmentState::Unenrolled;
    return {.state = state_};
}

EnrollmentLifecycleResult EnrollmentLifecycle::replacePendingAccessKey(
    AccessKeyMaterial accessKey)
{
    const auto pending = pendingEnrollmentStore_.load();
    if (pending.loaded() &&
        pending.pending->retryUntilUnixSeconds != AbandonedEnrollmentRetryUntilUnixSeconds &&
        pending.pending->retryUntilUnixSeconds != RevokedEnrollmentRetryUntilUnixSeconds) {
        // A draft is not authority to destroy an ambiguous server operation.
        // Different known keys need separate account stores; legacy records
        // have no key identity and must retain their original completion.
        if (!pending.pending->accessKeyId.empty() && pending.pending->accessKeyId != accessKey.keyId) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::ControlOperationConflict);
        }
        return beginEnrollment({.accessKey = std::move(accessKey)});
    }
    auto retired = abandonPendingEnrollment();
    if (!retired.succeeded()) return retired;
    return beginEnrollment({.accessKey = std::move(accessKey)});
}

EnrollmentLifecycleResult EnrollmentLifecycle::beginEnrollment(
    EnrollmentAuthorization authorization)
{
    if (!isValidApiBaseUrl(configuration_.apiBaseUrl)) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }
    clearInMemorySession();
    state_ = EnrollmentState::Enrolling;
    const auto retired = pendingEnrollmentStore_.load();
    if (retired.loaded() && retired.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds) {
        auto cleanup = forgetRevokedDevice();
        if (!cleanup.succeeded()) return cleanup;
        state_ = EnrollmentState::Enrolling;
    }
    if (auto blocked = pendingControlOperationBarrier()) {
        return std::move(*blocked);
    }

    auto existingPending = pendingEnrollmentStore_.load();
    if (existingPending.loaded()) {
        if (authorization.accessKey && !existingPending.pending->accessKeyId.empty() &&
            existingPending.pending->accessKeyId != authorization.accessKey->keyId) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::ControlOperationConflict);
        }
        return completePendingEnrollment(
            std::move(*existingPending.pending));
    }
    if (!existingPending.loaded() && existingPending.error !=
        PendingEnrollmentStoreError::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            existingPending.error);
    }

    const bool presentsAccessKey = authorization.accessKey.has_value();
    if (presentsAccessKey) {
        if (!isValidAccessKeyId(authorization.accessKey->keyId) ||
            authorization.accessKey->signingPrivateKey.size() != 32U ||
            !authorization.enrollmentCode.bytes().empty()) {
            return failure(EnrollmentLifecycleError::InvalidInput);
        }
    } else if (!isValidEnrollmentCode(
                   authorization.enrollmentCode.bytes())) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }

    DeviceIdentityGeneration generated;
    if (retiredEnrollmentIdentity_ &&
        acceptsConfiguredEncryptionIdentity(*retiredEnrollmentIdentity_)) {
        const auto& saved = *retiredEnrollmentIdentity_;
        generated.identity = DeviceIdentityMaterial{.signingPublicKey = saved.signingPublicKey,
            .signingPrivateKey = copySecret(saved.signingPrivateKey.bytes()),
            .encryptionPublicKey = saved.encryptionPublicKey,
            .encryptionPrivateKey = copySecret(saved.encryptionPrivateKey.bytes()),
            .encryptionKeyOwner = saved.encryptionKeyOwner, .encryptionKeyId = saved.encryptionKeyId};
    } else if (configuration_.requireAgentEncryptionIdentity) {
        if (!configuration_.agentEncryptionIdentity.has_value()) {
            return failure(
                EnrollmentLifecycleError::IdentityFailure);
        }
        generated = generateDeviceIdentityForAgent(
            *configuration_.agentEncryptionIdentity);
    } else {
        generated = generateDeviceIdentity();
    }
    if (!generated.generated()) {
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }
    auto identity = std::move(*generated.identity);

    ClientRequestContext challengeContext;
    try {
        challengeContext = mutationContext();
    } catch (...) {
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    std::string accessKeyProof;
    if (presentsAccessKey) {
        std::string proofId;
        try {
            proofId = requestIds_.nextUuid();
        } catch (...) {
            return failure(
                EnrollmentLifecycleError::RequestIdentityFailure);
        }
        // Bind the proof to this request, so a proof observed on the wire
        // cannot be attached to somebody else's device keys or to a body with
        // altered platform and version claims.
        const auto binding = accessKeyProofNonce(
            identity.signingPublicKey,
            identity.encryptionKeyId,
            configuration_.platform,
            configuration_.appVersion);
        if (!binding) {
            return failure(EnrollmentLifecycleError::ProofFailure);
        }
        const auto proof = createEd25519Proof(
            authorization.accessKey->signingPublicKey,
            authorization.accessKey->signingPrivateKey,
            {
                .httpMethod = "POST",
                .targetUri = target("/v1/enrollment/challenge"),
                .proofId = std::move(proofId),
                .issuedAtUnixSeconds = clock_.unixSeconds(),
                .nonce = *binding,
            });
        if (!proof.created()) {
            return failure(EnrollmentLifecycleError::ProofFailure);
        }
        accessKeyProof = proof.compactJwt;
        // This callback lives only for the synchronous challenge operation.
        // Keep the original owner key/body binding while refreshing iat/jti
        // for a same-operation 5xx/in-progress retry or safe TCP fallback.
        challengeContext.freshDpopProof = [this, &authorization,
            uri = target("/v1/enrollment/challenge"), nonce = *binding](const std::string_view token)
            -> std::optional<std::string> {
            if (!token.empty() || !authorization.accessKey) return std::nullopt;
            try {
                const auto fresh = createEd25519Proof(authorization.accessKey->signingPublicKey,
                    authorization.accessKey->signingPrivateKey, {
                        .httpMethod = "POST", .targetUri = uri,
                        .proofId = requestIds_.nextUuid(), .issuedAtUnixSeconds = clock_.unixSeconds(), .nonce = nonce,
                    });
                return fresh.created() ? std::optional<std::string>{fresh.compactJwt} : std::nullopt;
            } catch (...) { return std::nullopt; }
        };
    }

    auto challengeResult = api_.createEnrollmentChallenge(
        challengeContext,
        {
            .enrollmentCode = authorization.enrollmentCode.bytes(),
            .accessKeyId = presentsAccessKey
                ? authorization.accessKey->keyId
                : std::string{},
            .accessKeyProof = std::move(accessKeyProof),
            .signingPublicKey = identity.signingPublicKey,
            .encryptionPublicKey = identity.encryptionPublicKey,
            .encryptionKeyId = identity.encryptionKeyId,
            .platform = configuration_.platform,
            .appVersion = configuration_.appVersion,
        });
    if (!challengeResult.succeeded()) {
        return withRetryAfter(failure(
            EnrollmentLifecycleError::ApiFailure,
            challengeResult.error), challengeResult.retryAfter);
    }

    const auto now = clock_.unixSeconds();
    const auto& challenge = *challengeResult.value;
    if (!profile::storage::isCanonicalUuid(
        challenge.challengeId) ||
        challenge.nonce.empty() || challenge.nonce.size() > 256U) {
        return failure(EnrollmentLifecycleError::InvalidApiResponse, ClientApiError::InvalidResponse);
    }
    if (!isWithinClockSkew(now, challenge.serverTimeUnixSeconds,
            configuration_.maximumServerClockSkewSeconds)) {
        return failure(EnrollmentLifecycleError::ClockSkew, ClientApiError::ClockSkew);
    }
    if (!isFutureWithin(
            now,
            challenge.expiresAtUnixSeconds,
            configuration_.maximumChallengeLifetimeSeconds)) {
        return failure(
            EnrollmentLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse);
    }

    std::string completionIdempotencyKey;
    try {
        completionIdempotencyKey = requestIds_.nextUuid();
    } catch (...) {
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    if (now >
        (std::numeric_limits<std::int64_t>::max)() -
            configuration_.maximumPendingEnrollmentRetrySeconds) {
        return failure(
            EnrollmentLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse);
    }

    PendingEnrollmentCompletion pending{
        .identity = std::move(identity),
        .idempotencyKey = std::move(completionIdempotencyKey),
        .challengeId = challenge.challengeId,
        .challengeNonce = challenge.nonce,
        .retryUntilUnixSeconds =
            now + configuration_.maximumPendingEnrollmentRetrySeconds,
        .apiOrigin = configuration_.apiBaseUrl,
        .accessKeyId = presentsAccessKey ? authorization.accessKey->keyId : std::string{},
    };
    const auto pendingStoreError =
        pendingEnrollmentStore_.save(pending);
    if (pendingStoreError != PendingEnrollmentStoreError::None) {
        return failure(
            EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            pendingStoreError);
    }
    retiredEnrollmentIdentity_.reset();
    return completePendingEnrollment(std::move(pending));
}

EnrollmentLifecycleResult
EnrollmentLifecycle::resumePendingEnrollment()
{
    clearInMemorySession();
    state_ = EnrollmentState::Enrolling;
    auto loaded = pendingEnrollmentStore_.load();
    if (!loaded.loaded() && loaded.error != PendingEnrollmentStoreError::NotFound) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure, ClientApiError::None,
            DeviceCredentialStoreError::None, ProfileLifecycleError::None, loaded.error);
    }
    if (loaded.loaded() && loaded.pending->retryUntilUnixSeconds == AbandonedEnrollmentRetryUntilUnixSeconds)
        return abandonPendingEnrollment();
    if (loaded.loaded() && loaded.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds)
        return forgetRevokedDevice();
    if (auto blocked = pendingControlOperationBarrier()) {
        return std::move(*blocked);
    }
    if (!loaded.loaded()) return failure(EnrollmentLifecycleError::NoPendingEnrollment);
    return completePendingEnrollment(std::move(*loaded.pending));
}

EnrollmentLifecycleResult
EnrollmentLifecycle::recoverCommittedEnrollment()
{
    auto pending = pendingEnrollmentStore_.load();
    if (!pending.loaded()) {
        if (pending.error == PendingEnrollmentStoreError::NotFound)
            return failure(EnrollmentLifecycleError::NoPendingEnrollment);
        return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure, ClientApiError::None,
            DeviceCredentialStoreError::None, ProfileLifecycleError::None, pending.error);
    }
    if (pending.pending->retryUntilUnixSeconds == AbandonedEnrollmentRetryUntilUnixSeconds ||
        pending.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds)
        return failure(EnrollmentLifecycleError::NoPendingEnrollment);
    auto saved = credentialStore_.load();
    if (!saved.loaded()) {
        if (saved.error == DeviceCredentialStoreError::NotFound)
            return failure(EnrollmentLifecycleError::NoPendingEnrollment);
        return failure(EnrollmentLifecycleError::CredentialStoreFailure, ClientApiError::None, saved.error);
    }
    const auto& current = saved.credentials->identity;
    const auto& attempted = pending.pending->identity;
    if (!credential_record::isValid(*saved.credentials) || !isValidDeviceIdentityMaterial(attempted) ||
        !acceptsConfiguredEncryptionIdentity(current) ||
        current.signingPublicKey != attempted.signingPublicKey ||
        current.encryptionPublicKey != attempted.encryptionPublicKey ||
        current.encryptionKeyOwner != attempted.encryptionKeyOwner ||
        current.encryptionKeyId != attempted.encryptionKeyId) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }
    if (hasPendingDeactivation()) {
        state_ = EnrollmentState::EnrolledOffline;
        return failure(EnrollmentLifecycleError::PendingDeactivation);
    }
    // Credentials were committed before profile acceptance failed. The old
    // completion is now only a stale delivery, never fresh profile authority.
    if (auto failed = resetPendingEnrollmentFor(*pending.pending)) return std::move(*failed);
    auto refreshed = refreshSession();
    if (!refreshed.succeeded()) {
        // The device remains activated while the provider is unavailable.
        // Its credentials and any ambiguous rotation remain journalled.
        state_ = EnrollmentState::EnrolledOffline;
        refreshed.state = state_;
        return refreshed;
    }
    return updateProfile();
}

EnrollmentLifecycleResult
EnrollmentLifecycle::discardExpiredPendingEnrollment()
{
    // A wall-clock deadline is never evidence that the server did not commit.
    // Only authenticated committed local state or a terminal server answer may
    // retire the journal. Reconcile the original operation even after its
    // locally recorded retry window has elapsed.
    auto committed = loadCommittedOfflineProfile();
    if (committed.succeeded()) return committed;
    return resumePendingEnrollment();
}

std::optional<EnrollmentLifecycleResult>
EnrollmentLifecycle::resetPendingEnrollmentFor(
    const PendingEnrollmentCompletion& pending)
{
    AuthorizedPendingEnrollmentReset request{
        .expectedIdempotencyKey = pending.idempotencyKey,
        .expectedChallengeId = pending.challengeId,
    };
    try {
        request.lifecycleOperationId = requestIds_.nextUuid();
    } catch (...) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    auto reset = resetPendingEnrollmentAuthorized(request);
    if (!reset.succeeded()) {
        return reset;
    }
    return std::nullopt;
}

EnrollmentLifecycleResult
EnrollmentLifecycle::resumePendingControlOperation()
{
    clearInMemorySession();
    const auto retired = pendingEnrollmentStore_.load();
    if (retired.loaded() && retired.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds)
        return forgetRevokedDevice();
    auto loaded = controlOperationJournal_.load();
    if (!loaded.loaded()) {
        if (loaded.error ==
            ClientControlOperationJournalError::NotFound) {
            return failure(
                EnrollmentLifecycleError::NoPendingControlOperation);
        }
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            loaded.error);
    }
    if (hasPendingDeactivation()) {
        clearInMemorySession();
        state_ = EnrollmentState::EnrolledOffline;
        return failure(EnrollmentLifecycleError::PendingDeactivation);
    }
    const bool refreshing = loaded.record->operation == ClientControlOperation::RefreshSession;
    auto result = executeControlOperation(std::move(*loaded.record));
    if (refreshing && result.succeeded() && result.state == EnrollmentState::EnrolledOffline)
        return refreshSession();
    return result;
}

EnrollmentLifecycleResult EnrollmentLifecycle::recoverAtStartup()
{
    const auto pending = pendingEnrollmentStore_.load();
    if (pending.loaded() && pending.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds)
        return forgetRevokedDevice();
    if (pending.loaded() && pending.pending->retryUntilUnixSeconds == AbandonedEnrollmentRetryUntilUnixSeconds)
        return abandonPendingEnrollment();
    auto result = resumePendingControlOperation();
    if (result.error !=
        EnrollmentLifecycleError::NoPendingControlOperation) {
        if (!result.succeeded() ||
            result.state == EnrollmentState::Revoked) {
            return result;
        }
        if (result.state == EnrollmentState::EnrolledOnline) {
            return updateProfile();
        }
    }

    result = resumePendingEnrollment();
    if (result.error !=
        EnrollmentLifecycleError::NoPendingEnrollment) {
        return result;
    }
    return loadOfflineProfile();
}

EnrollmentLifecycleResult
EnrollmentLifecycle::resetPendingEnrollmentAuthorized(
    const AuthorizedPendingEnrollmentReset& request)
{
    clearInMemorySession();
    const auto decision =
        pendingEnrollmentStore_.resetAuthorized(request);
    if (decision != PendingEnrollmentResetDecision::Reset &&
        decision != PendingEnrollmentResetDecision::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::AuthorizedResetFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            ClientControlOperationJournalError::None,
            decision);
    }
    state_ = EnrollmentState::Unenrolled;
    return {
        .pendingEnrollmentResetDecision = decision,
        .state = state_,
    };
}

EnrollmentLifecycleResult
EnrollmentLifecycle::resetControlOperationAuthorized(
    const AuthorizedClientControlOperationReset& request)
{
    clearInMemorySession();
    const auto decision =
        controlOperationJournal_.resetAuthorized(request);
    if (decision != ClientControlOperationResetDecision::Reset &&
        decision !=
            ClientControlOperationResetDecision::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::AuthorizedResetFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            ClientControlOperationJournalError::None,
            std::nullopt,
            decision);
    }
    state_ = EnrollmentState::RecoveryRequired;
    return {
        .controlOperationResetDecision = decision,
        .state = state_,
    };
}

EnrollmentLifecycleResult
EnrollmentLifecycle::completePendingEnrollment(
    PendingEnrollmentCompletion pending)
{
    if (!acceptsConfiguredEncryptionIdentity(pending.identity)) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }
    const auto now = clock_.unixSeconds();
    // Local age cannot distinguish an expired challenge from a committed
    // completion whose response was lost. Ask about the same operation with a
    // fresh proof; only the authenticated server result can settle its fate.
    if (now <= 0) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::ClockSkew, ClientApiError::ClockSkew);
    }

    // Rotation changes only the authenticated public door. Persist that exact
    // proof target before transmission, preserving challenge, identity and
    // idempotency key even when this delivery also loses its response.
    if (!isValidApiBaseUrl(configuration_.apiBaseUrl))
        return failure(EnrollmentLifecycleError::InvalidInput);
    if (pending.apiOrigin != configuration_.apiBaseUrl) {
        pending.apiOrigin = configuration_.apiBaseUrl;
        const auto saved = pendingEnrollmentStore_.save(pending);
        if (saved != PendingEnrollmentStoreError::None)
            return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure, ClientApiError::None,
                DeviceCredentialStoreError::None, ProfileLifecycleError::None, saved);
    }

    ClientRequestContext completeContext;
    std::string proofId;
    try {
        completeContext = {
            .requestId = requestIds_.nextUuid(),
            .idempotencyKey = pending.idempotencyKey,
        };
        proofId = requestIds_.nextUuid();
    } catch (...) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    const auto proof = createDeviceProof(
        pending.identity,
        {
            .httpMethod = "POST",
            .targetUri = target("/v1/enrollment/complete"),
            .proofId = std::move(proofId),
            .issuedAtUnixSeconds = now,
            .nonce = pending.challengeNonce,
        });
    if (!proof.created()) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::ProofFailure);
    }

    try {
        completeContext.freshDpopProof = [this,
            uri = target("/v1/enrollment/complete"), key = pending.idempotencyKey,
            challenge = pending.challengeId, nonce = pending.challengeNonce,
            origin = pending.apiOrigin,
            retryUntil = pending.retryUntilUnixSeconds,
            signingKey = pending.identity.signingPublicKey,
            encryptionKey = pending.identity.encryptionPublicKey,
            encryptionKeyId = pending.identity.encryptionKeyId,
            encryptionOwner = pending.identity.encryptionKeyOwner](const std::string_view originalToken)
            -> std::optional<std::string> {
            try {
                if (!originalToken.empty()) return std::nullopt;
                auto loaded = pendingEnrollmentStore_.load();
                const auto now = clock_.unixSeconds();
                if (!loaded.loaded() || now <= 0 ||
                    loaded.pending->idempotencyKey != key || loaded.pending->challengeId != challenge ||
                    loaded.pending->challengeNonce != nonce || loaded.pending->retryUntilUnixSeconds != retryUntil ||
                    loaded.pending->apiOrigin != origin ||
                    loaded.pending->identity.signingPublicKey != signingKey ||
                    loaded.pending->identity.encryptionPublicKey != encryptionKey ||
                    loaded.pending->identity.encryptionKeyId != encryptionKeyId ||
                    loaded.pending->identity.encryptionKeyOwner != encryptionOwner ||
                    !isValidDeviceIdentityMaterial(loaded.pending->identity) ||
                    !acceptsConfiguredEncryptionIdentity(loaded.pending->identity)) return std::nullopt;
                const auto fresh = createDeviceProof(loaded.pending->identity, {
                    .httpMethod = "POST", .targetUri = uri,
                    .proofId = requestIds_.nextUuid(), .issuedAtUnixSeconds = now, .nonce = nonce,
                });
                return fresh.created() ? std::optional<std::string>{fresh.compactJwt} : std::nullopt;
            } catch (...) { return std::nullopt; }
        };
    } catch (...) { completeContext.freshDpopProof = {}; }

    auto completionResult = api_.completeEnrollment(
        completeContext,
        pending.challengeId,
        proof.compactJwt);
    if (!completionResult.succeeded()) {
        // A discarded challenge is a final answer, not a slow one. The service
        // has thrown away the record this proof answers, so every retry from
        // here earns the same refusal - and because the completion never ran,
        // there is no device on the other side to strand by letting go.
        //
        // Waiting out the retry window instead would keep the device wedged
        // for a day to reach the conclusion the service already stated, which
        // is the difference between "try again" and "come back tomorrow".
        if (completionResult.error == ClientApiError::EnrollmentExpired) {
            if (auto failed = resetPendingEnrollmentFor(pending)) {
                return std::move(*failed);
            }
            state_ = EnrollmentState::Unenrolled;
            return failure(
                EnrollmentLifecycleError::PendingEnrollmentExpired,
                ClientApiError::EnrollmentExpired);
        }
        // StaleOperation means this exact operation already committed but its
        // response is no longer current. Keep the same journal: a new identity
        // or idempotency key cannot safely recover an unknown refresh result.
        enterRecovery();
        return withRetryAfter(failure(
            EnrollmentLifecycleError::ApiFailure,
            completionResult.error), completionResult.retryAfter);
    }
    auto adopted = adoptEnrollmentCompletion(
        std::move(pending.identity),
        std::move(*completionResult.value),
        clock_.unixSeconds(),
        configuration_.maximumAccessTokenLifetimeSeconds,
        configuration_.maximumPendingEnrollmentRetrySeconds,
        credentialStore_,
        profileLifecycle_);
    if (!adopted.adopted()) {
        enterRecovery();
        if (adopted.error ==
            EnrollmentCompletionAdoptionError::CredentialStoreFailure) {
            return failure(
                EnrollmentLifecycleError::CredentialStoreFailure,
                ClientApiError::None,
                adopted.credentialStoreError);
        }
        if (adopted.error ==
            EnrollmentCompletionAdoptionError::ProfileFailure) {
            return failure(
                EnrollmentLifecycleError::ProfileFailure,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                adopted.profileError);
        }
        return failure(
            EnrollmentLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse);
    }

    const auto pendingClear = pendingEnrollmentStore_.clear();
    if (pendingClear != PendingEnrollmentClearDecision::Cleared &&
        pendingClear != PendingEnrollmentClearDecision::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::StorageFailure);
    }

    if (adopted.accessTokenUsable) {
        accessToken_ = std::move(adopted.accessToken);
        accessExpiresAtUnixSeconds_ =
            adopted.accessExpiresAtUnixSeconds;
        state_ = EnrollmentState::EnrolledOnline;
    } else {
        clearInMemorySession();
        state_ = EnrollmentState::EnrolledOffline;
    }
    profileEtag_.clear();
    return {
        .manifest = std::move(adopted.manifest),
        .state = state_,
    };
}

EnrollmentLifecycleResult
EnrollmentLifecycle::loadCommittedOfflineProfile()
{
    clearInMemorySession();
    auto credentials = credentialStore_.load();
    if (!credentials.loaded()) {
        return failure(EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None, credentials.error);
    }
    if (!credential_record::isValid(*credentials.credentials) ||
        !acceptsConfiguredEncryptionIdentity(credentials.credentials->identity)) {
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }
    const auto control = controlOperationJournal_.load();
    if (control.loaded()) {
        if (!isValidClientControlOperationRecord(*control.record) ||
            !matchesControlOperationBinding(*control.record, *credentials.credentials) ||
            (control.record->operation != ClientControlOperation::RefreshSession &&
             control.record->operation != ClientControlOperation::ReconcileProfile &&
             !pendingRevoke(*control.record))) {
            return failure(EnrollmentLifecycleError::ControlOperationConflict,
                ClientApiError::None, DeviceCredentialStoreError::None,
                ProfileLifecycleError::None, PendingEnrollmentStoreError::None,
                ClientControlOperationJournalError::Conflict);
        }
    } else if (control.error != ClientControlOperationJournalError::NotFound) {
        return failure(EnrollmentLifecycleError::ControlOperationJournalFailure,
            ClientApiError::None, DeviceCredentialStoreError::None,
            ProfileLifecycleError::None, PendingEnrollmentStoreError::None, control.error);
    }
    const auto pending = pendingEnrollmentStore_.load();
    if (pending.loaded()) {
        const auto& identity = credentials.credentials->identity;
        if (pending.pending->retryUntilUnixSeconds == AbandonedEnrollmentRetryUntilUnixSeconds ||
            pending.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds ||
            !isValidDeviceIdentityMaterial(pending.pending->identity) ||
            pending.pending->identity.signingPublicKey != identity.signingPublicKey ||
            pending.pending->identity.encryptionPublicKey != identity.encryptionPublicKey ||
            pending.pending->identity.encryptionKeyId != identity.encryptionKeyId) {
            return failure(EnrollmentLifecycleError::IdentityFailure);
        }
    } else if (pending.error != PendingEnrollmentStoreError::NotFound) {
        return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            ClientApiError::None, DeviceCredentialStoreError::None,
            ProfileLifecycleError::None, pending.error);
    }
    auto cached = profileLifecycle_.load(credentials.credentials->deviceId,
        credentials.credentials->profileId, credentials.credentials->identity.encryptionKeyId);
    if (!cached.accepted()) {
        return failure(EnrollmentLifecycleError::ProfileFailure,
            ClientApiError::None, DeviceCredentialStoreError::None, cached.error);
    }
    // Credential and trusted profile are already committed. An interrupted
    // final pending-record clear must not replay completion or spend a new key.
    // Failed best-effort cleanup leaves the same authenticated record for retry.
    if (pending.loaded()) {
        try {
            (void)pendingEnrollmentStore_.resetAuthorized({
                .expectedIdempotencyKey = pending.pending->idempotencyKey,
                .expectedChallengeId = pending.pending->challengeId,
                .lifecycleOperationId = requestIds_.nextUuid()});
        } catch (...) { /* Trusted cached access does not depend on journal cleanup. */ }
    }
    state_ = EnrollmentState::EnrolledOffline;
    return {.manifest = std::move(cached.manifest), .state = state_,
        .pendingDeactivation = control.loaded() && pendingRevoke(*control.record)};
}

EnrollmentLifecycleResult
EnrollmentLifecycle::loadOfflineProfile()
{
    clearInMemorySession();
    const auto retired = pendingEnrollmentStore_.load();
    if (retired.loaded() && retired.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds)
        return forgetRevokedDevice();
    if (auto blocked = pendingControlOperationBarrier()) {
        return std::move(*blocked);
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        if (loaded.error != DeviceCredentialStoreError::NotFound ||
            state_ != EnrollmentState::Unenrolled) {
            enterRecovery();
        }
        return failure(
            EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None,
            loaded.error);
    }
    if (!acceptsConfiguredEncryptionIdentity(
            loaded.credentials->identity)) {
        enterRecovery();
        auto result = failure(EnrollmentLifecycleError::IdentityFailure);
        result.identityReactivationRequired =
            canReactivateStoredIdentity(*loaded.credentials);
        return result;
    }
    auto profileResult = profileLifecycle_.load(
        loaded.credentials->deviceId,
        loaded.credentials->profileId,
        loaded.credentials->identity.encryptionKeyId);
    if (!profileResult.accepted()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::ProfileFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            profileResult.error);
    }
    state_ = EnrollmentState::EnrolledOffline;
    return {
        .manifest = std::move(profileResult.manifest),
        .state = state_,
    };
}

EnrollmentLifecycleResult EnrollmentLifecycle::importSignedProfile(
    const std::string_view signedManifest)
{
    if (signedManifest.empty() || signedManifest.size() > 5U * 1024U * 1024U ||
        state_ == EnrollmentState::Revoked || state_ == EnrollmentState::Enrolling) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }
    if (auto blocked = pendingControlOperationBarrier()) {
        return std::move(*blocked);
    }
    const auto pending = pendingEnrollmentStore_.load();
    if (pending.loaded()) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }
    if (pending.error != PendingEnrollmentStoreError::NotFound) {
        return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure,
            ClientApiError::None, DeviceCredentialStoreError::None,
            ProfileLifecycleError::None, pending.error);
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        return failure(EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None, loaded.error);
    }
    if (!acceptsConfiguredEncryptionIdentity(loaded.credentials->identity)) {
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }
    auto installed = profileLifecycle_.install(
        loaded.credentials->deviceId, loaded.credentials->profileId,
        loaded.credentials->identity.encryptionKeyId, signedManifest);
    if (!installed.accepted()) {
        return failure(EnrollmentLifecycleError::ProfileFailure, ClientApiError::None,
            DeviceCredentialStoreError::None, installed.error);
    }
    // HTTP validators refer to the prior response, not to the imported bytes.
    // Preserve a usable session, but force the next fetch to validate a body.
    profileEtag_.clear();
    state_ = hasUsableAccessToken() ? EnrollmentState::EnrolledOnline
                                  : EnrollmentState::EnrolledOffline;
    return {.manifest = std::move(installed.manifest), .state = state_};
}

EnrollmentLifecycleResult EnrollmentLifecycle::refreshSession()
{
    const auto retired = pendingEnrollmentStore_.load();
    if (retired.loaded() && retired.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds) {
        auto cleanup = forgetRevokedDevice();
        cleanup.apiError = ClientApiError::Revoked;
        if (!cleanup.succeeded()) return cleanup;
        return failure(EnrollmentLifecycleError::ApiFailure, ClientApiError::Revoked);
    }
    auto pending = controlOperationJournal_.load();
    if (pending.loaded()) {
        // Optional policy/catalog/session work is never consent to finish a
        // sign-out left by an earlier ambiguous request, including one whose
        // authorization refresh is already journalled. Only Finish executes it.
        if (pendingRevoke(*pending.record)) {
            clearInMemorySession();
            state_ = EnrollmentState::EnrolledOffline;
            return failure(EnrollmentLifecycleError::PendingDeactivation);
        }
        if (pending.record->operation !=
            ClientControlOperation::RefreshSession) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::ControlOperationConflict,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                ClientControlOperationJournalError::Conflict);
        }
        auto result = executeControlOperation(std::move(*pending.record));
        // An old idempotent reply can legitimately carry an already expired
        // access lease. Its rotated refresh secret has now been adopted, so
        // one fresh operation can obtain a usable session. The fresh branch
        // below never loops on another expired server response.
        if (result.succeeded() && result.state == EnrollmentState::EnrolledOffline)
            return refreshSession();
        return result;
    }
    if (pending.error !=
        ClientControlOperationJournalError::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            pending.error);
    }

    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None,
            loaded.error);
    }
    // Refresh/revoke authenticate with the saved signing key. A replaced
    // agent encryption identity only prevents decrypting that old profile;
    // it must not prevent an explicit authenticated sign-out of our device.
    if (!credential_record::isValid(*loaded.credentials)) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }

    std::string idempotencyKey;
    try {
        idempotencyKey = requestIds_.nextUuid();
    } catch (...) {
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    const auto now = clock_.unixSeconds();
    if (now <= 0 ||
        now > (std::numeric_limits<std::int64_t>::max)() -
            configuration_.maximumControlOperationRetrySeconds) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }

    ClientControlOperationRecord record{
        .operation = ClientControlOperation::RefreshSession,
        .phase = ClientControlOperationPhase::Prepared,
        .idempotencyKey = std::move(idempotencyKey),
        .deviceId = loaded.credentials->deviceId,
        .profileId = loaded.credentials->profileId,
        .refreshFamilyId =
            loaded.credentials->refreshFamilyId,
        .signingPublicKey =
            loaded.credentials->identity.signingPublicKey,
        .encryptionKeyId =
            loaded.credentials->identity.encryptionKeyId,
        .retryUntilUnixSeconds =
            now +
            configuration_.maximumControlOperationRetrySeconds,
        .requestCredential = copySecret(
            loaded.credentials->refreshCredential.bytes()),
    };
    const auto prepared =
        controlOperationJournal_.prepare(record);
    if (prepared != ClientControlOperationJournalError::None) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            prepared);
    }
    return executeControlOperation(std::move(record));
}

EnrollmentLifecycleResult EnrollmentLifecycle::updateProfile(
    const std::optional<std::uint64_t> requiredProfileVersion)
{
    if (requiredProfileVersion == 0U) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }
    if (requiredProfileVersion.has_value() && profileEtag_.empty()) {
        // A restarted client may know the rejected signed version but have
        // no HTTP validator. Establish one without mutating issuance first.
        // One ordinary read plus at most one fenced renewal bounds this call.
        auto current = fetchProfileOnce(std::nullopt);
        if (!current.succeeded() || !current.manifest.has_value() ||
            current.manifest->version > *requiredProfileVersion) {
            return current;
        }
    }
    return fetchProfileOnce(requiredProfileVersion);
}

ClientApiResult<SubscriptionStatus> EnrollmentLifecycle::fetchSubscription()
{
    if (pendingControlOperationBarrier().has_value() ||
        !hasUsableAccessToken()) {
        return {.error = ClientApiError::InvalidRequest};
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded() ||
        !acceptsConfiguredEncryptionIdentity(
            loaded.credentials->identity)) {
        return {.error = ClientApiError::InvalidRequest};
    }

    ClientRequestContext context;
    std::string proofId;
    try {
        context = readContext();
        proofId = requestIds_.nextUuid();
    } catch (...) {
        return {.error = ClientApiError::InvalidRequest};
    }
    const auto proof = createDeviceProof(
        loaded.credentials->identity,
        {
            .httpMethod = "GET",
            .targetUri = target("/v1/subscription"),
            .proofId = std::move(proofId),
            .issuedAtUnixSeconds = clock_.unixSeconds(),
            .accessToken = std::string_view(
                reinterpret_cast<const char*>(
                    accessToken_.bytes().data()),
                accessToken_.size()),
        });
    if (!proof.created()) {
        return {.error = ClientApiError::InvalidRequest};
    }
    enableFreshDeviceProof(context, "GET", "/v1/subscription", *loaded.credentials);
    return api_.fetchSubscription(
        context,
        loaded.credentials->deviceId,
        accessToken_.bytes(),
        proof.compactJwt);
}

void EnrollmentLifecycle::enableFreshDeviceProof(
    ClientRequestContext& context, const std::string_view method,
    const std::string_view path, const EnrolledDeviceCredentials& credentials,
    const DeviceProofIdentityRequirement identityRequirement) noexcept
{
    // Capture public binding metadata only. Private keys and bearer/refresh
    // credentials remain in the protected store and are loaded for one proof.
    try {
    context.freshDpopProof = [this, method = std::string(method), uri = target(path),
        deviceId = credentials.deviceId, signingKey = credentials.identity.signingPublicKey,
        encryptionKey = credentials.identity.encryptionPublicKey,
        encryptionKeyId = credentials.identity.encryptionKeyId,
        encryptionOwner = credentials.identity.encryptionKeyOwner,
        identityRequirement](const std::string_view originalToken)
        -> std::optional<std::string> {
        try {
            auto loaded = credentialStore_.load();
            if (!loaded.loaded() || loaded.credentials->deviceId != deviceId ||
                loaded.credentials->identity.signingPublicKey != signingKey ||
                loaded.credentials->identity.encryptionPublicKey != encryptionKey ||
                loaded.credentials->identity.encryptionKeyId != encryptionKeyId ||
                loaded.credentials->identity.encryptionKeyOwner != encryptionOwner ||
                !credential_record::isValid(*loaded.credentials) ||
                (identityRequirement == DeviceProofIdentityRequirement::CurrentAgentEncryption &&
                 !acceptsConfiguredEncryptionIdentity(loaded.credentials->identity))) return std::nullopt;
            const auto proof = createDeviceProof(loaded.credentials->identity, {
                .httpMethod = method, .targetUri = uri,
                .proofId = requestIds_.nextUuid(), .issuedAtUnixSeconds = clock_.unixSeconds(),
                .accessToken = originalToken,
            });
            return proof.created() ? std::optional<std::string>{proof.compactJwt} : std::nullopt;
        } catch (...) { return std::nullopt; }
    };
    } catch (...) {
        // Optional TCP retry support cannot break the original UDP request.
        // Without an issuer, a later ambiguous fallback refuses safely.
        context.freshDpopProof = {};
    }
}

std::optional<EnrollmentLifecycle::DeviceRequest>
EnrollmentLifecycle::prepareDeviceRequest(
    const std::string_view method,
    const std::string_view path,
    const bool mutation,
    const std::string_view callerIdempotencyKey)
{
    if (!callerIdempotencyKey.empty() &&
        (!mutation || callerIdempotencyKey.size() < 16U || callerIdempotencyKey.size() > 128U ||
            !std::ranges::all_of(callerIdempotencyKey, [](const unsigned char character) {
                return (character >= 'A' && character <= 'Z') ||
                    (character >= 'a' && character <= 'z') ||
                    (character >= '0' && character <= '9') || character == '.' ||
                    character == '_' || character == ':' || character == '-';
            }))) {
        return std::nullopt;
    }
    if (pendingControlOperationBarrier().has_value() ||
        !hasUsableAccessToken()) {
        return std::nullopt;
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded() ||
        !acceptsConfiguredEncryptionIdentity(
            loaded.credentials->identity)) {
        return std::nullopt;
    }
    DeviceRequest request;
    std::string proofId;
    try {
        request.context = !callerIdempotencyKey.empty()
            ? ClientRequestContext{.requestId = requestIds_.nextUuid(),
                  .idempotencyKey = std::string(callerIdempotencyKey)}
            : mutation ? mutationContext() : readContext();
        proofId = requestIds_.nextUuid();
    } catch (...) {
        return std::nullopt;
    }
    const auto proof = createDeviceProof(
        loaded.credentials->identity,
        {
            .httpMethod = std::string(method),
            .targetUri = target(path),
            .proofId = std::move(proofId),
            .issuedAtUnixSeconds = clock_.unixSeconds(),
            .accessToken = std::string_view(
                reinterpret_cast<const char*>(
                    accessToken_.bytes().data()),
                accessToken_.size()),
        });
    if (!proof.created()) {
        return std::nullopt;
    }
    request.deviceId = loaded.credentials->deviceId;
    request.proof = proof.compactJwt;
    enableFreshDeviceProof(request.context, method, path, *loaded.credentials);
    return request;
}

ClientApiResult<SignedResourceResponse> EnrollmentLifecycle::fetchSignedResource(
    const ClientSignedResource resource, const std::string_view etag,
    const std::string_view locale)
{
    const auto path = clientSignedResourcePath(resource);
    if (path.empty()) {
        return {.error = ClientApiError::InvalidRequest};
    }
    // DPoP htu excludes the query. The transport alone adds the validated
    // notices locale, so it cannot alter the authenticated resource path.
    auto request = prepareDeviceRequest("GET", path, false);
    if (!request) {
        return {.error = ClientApiError::InvalidRequest};
    }
    return api_.fetchSignedResource(request->context, resource,
        request->deviceId, accessToken_.bytes(), request->proof, etag, locale);
}

ClientApiResult<DiagnosticsSubmitResponse> EnrollmentLifecycle::submitDiagnostics(
    const std::string_view canonicalPackage, const std::string_view idempotencyKey,
    const ClientApiRequestControl& control)
{
    if (control.stopToken.stop_requested()) {
        return {.error = ClientApiError::Cancelled};
    }
    if (control.deadline && std::chrono::steady_clock::now() >= *control.deadline) {
        return {.error = ClientApiError::TransportFailure};
    }
    // Validate immutable preview bytes and key before loading credentials or
    // signing a proof. Neither an API retry nor token refresh changes them.
    if (!isValidDiagnosticsSubmission(canonicalPackage, idempotencyKey)) {
        return {.error = ClientApiError::InvalidRequest};
    }
    auto request = prepareDeviceRequest("POST", "/v1/diagnostics", true, idempotencyKey);
    if (!request) {
        return {.error = ClientApiError::InvalidRequest};
    }
    if (control.stopToken.stop_requested()) {
        return {.error = ClientApiError::Cancelled};
    }
    if (control.deadline && std::chrono::steady_clock::now() >= *control.deadline) {
        return {.error = ClientApiError::TransportFailure};
    }
    auto result = api_.submitDiagnostics(request->context, request->deviceId,
        accessToken_.bytes(), request->proof, canonicalPackage, control);
    // The caller retains pending bytes/key after cancellation or timeout: the
    // server may already have accepted the POST. No implicit resend occurs.
    if (control.stopToken.stop_requested()) {
        return {.error = ClientApiError::Cancelled};
    }
    if (control.deadline && std::chrono::steady_clock::now() >= *control.deadline) {
        return {.error = ClientApiError::TransportFailure};
    }
    return result;
}

ClientApiResult<SignedResourceResponse> EnrollmentLifecycle::renameAccountDevice(
    const std::string_view targetId,
    const std::string_view canonicalNameJson,
    const std::string_view idempotencyKey)
{
    if (!profile::storage::isCanonicalUuid(targetId) ||
        idempotencyKey.empty()) {
        return {.error = ClientApiError::InvalidRequest};
    }
    const std::string path = "/v1/devices/" + std::string(targetId);
    auto request = prepareDeviceRequest(
        "PATCH", path, true, idempotencyKey);
    if (!request) {
        return {.error = ClientApiError::InvalidRequest};
    }
    return api_.renameAccountDevice(
        request->context, targetId, accessToken_.bytes(), request->proof,
        canonicalNameJson);
}

ClientApiResult<SignedResourceResponse> EnrollmentLifecycle::revokeAccountDevice(
    const std::string_view targetId,
    const std::string_view idempotencyKey)
{
    if (!profile::storage::isCanonicalUuid(targetId) ||
        idempotencyKey.empty()) {
        return {.error = ClientApiError::InvalidRequest};
    }
    const std::string path =
        "/v1/devices/" + std::string(targetId) + "/revoke";
    auto request = prepareDeviceRequest(
        "POST", path, true, idempotencyKey);
    if (!request) {
        return {.error = ClientApiError::InvalidRequest};
    }
    return api_.revokeAccountDevice(
        request->context, targetId, accessToken_.bytes(), request->proof);
}

ClientApiResult<DeviceExits> EnrollmentLifecycle::fetchExits()
{
    auto request = prepareDeviceRequest("GET", "/v1/exits", false);
    if (!request) {
        return {.error = ClientApiError::InvalidRequest};
    }
    return api_.fetchExits(
        request->context, request->deviceId, accessToken_.bytes(),
        request->proof);
}

ClientApiResult<LocalNetworks> EnrollmentLifecycle::localNetworks(const LocalNetworkCommand& command)
{
    const auto path = localNetworkRequestPath(command);
    if (!path) return {.error = ClientApiError::InvalidRequest};
    const bool mutation = command.action != LocalNetworkAction::Refresh;
    auto request = prepareDeviceRequest(mutation ? "POST" : "GET", *path, mutation,
        mutation ? command.idempotencyKey : std::string_view{});
    if (!request || (!command.audience.empty() && request->deviceId != command.audience))
        return {.error = ClientApiError::InvalidRequest};
    return api_.localNetworks(request->context, request->deviceId,
        accessToken_.bytes(), request->proof, command);
}

ClientApiResult<DeviceExits> EnrollmentLifecycle::selectExit(
    const std::string_view exitCode)
{
    auto request = prepareDeviceRequest("POST", "/v1/exits", true);
    if (!request) {
        return {.error = ClientApiError::InvalidRequest};
    }
    return api_.selectExit(
        request->context, request->deviceId, accessToken_.bytes(),
        request->proof, exitCode);
}

ClientApiResult<EntryControlDiscovery> EnrollmentLifecycle::fetchEntryControl()
{
    auto request = prepareDeviceRequest("GET", "/v1/entry-control", false);
    if (!request) {
        return {.error = ClientApiError::InvalidRequest};
    }
    return api_.fetchEntryControl(
        request->context, request->deviceId, accessToken_.bytes(),
        request->proof);
}

EnrollmentLifecycleResult EnrollmentLifecycle::fetchProfileOnce(
    const std::optional<std::uint64_t> requiredProfileVersion)
{
    if (auto blocked = pendingControlOperationBarrier()) {
        return std::move(*blocked);
    }
    if (!hasUsableAccessToken()) {
        return failure(
            EnrollmentLifecycleError::SessionUnavailable);
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None,
            loaded.error);
    }
    if (!acceptsConfiguredEncryptionIdentity(
            loaded.credentials->identity)) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }

    ClientRequestContext context;
    std::string proofId;
    try {
        context = readContext();
        context.requiredProfileVersion = requiredProfileVersion;
        proofId = requestIds_.nextUuid();
    } catch (...) {
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    const auto proof = createDeviceProof(
        loaded.credentials->identity,
        {
            .httpMethod = "GET",
            .targetUri = target("/v1/profile"),
            .proofId = std::move(proofId),
            .issuedAtUnixSeconds = clock_.unixSeconds(),
            .accessToken = std::string_view(
                reinterpret_cast<const char*>(
                    accessToken_.bytes().data()),
                accessToken_.size()),
        });
    if (!proof.created()) {
        return failure(EnrollmentLifecycleError::ProofFailure);
    }

    enableFreshDeviceProof(context, "GET", "/v1/profile", *loaded.credentials);
    auto fetchResult = api_.fetchProfile(
        context,
        loaded.credentials->deviceId,
        accessToken_.bytes(),
        proof.compactJwt,
        profileEtag_);
    if (!fetchResult.succeeded()) {
        if (fetchResult.error == ClientApiError::Revoked) {
            auto cleanup = forgetRevokedDevice();
            cleanup.apiError = ClientApiError::Revoked;
            if (!cleanup.succeeded()) return cleanup;
            return failure(EnrollmentLifecycleError::ApiFailure, ClientApiError::Revoked);
        }
        if (invalidatesSession(fetchResult.error)) {
            // Refusal of this access lease is not device revocation. Preserve
            // the accepted profile and renewal ETag, and obtain a new session
            // before the next same-fence background refresh.
            accessToken_ = {};
            accessExpiresAtUnixSeconds_ = 0;
            state_ = EnrollmentState::EnrolledOffline;
        }
        return withRetryAfter(failure(
            EnrollmentLifecycleError::ApiFailure,
            fetchResult.error), fetchResult.retryAfter);
    }
    auto response = std::move(*fetchResult.value);
    ProfileLifecycleResult profileResult;
    if (response.status == ProfileFetchStatus::NotModified) {
        if (requiredProfileVersion.has_value() || profileEtag_.empty() ||
            !response.signedManifest.empty() ||
            (!response.etag.empty() &&
                !isValidEntityTag(response.etag))) {
            return failure(
                EnrollmentLifecycleError::InvalidApiResponse,
                ClientApiError::InvalidResponse);
        }
        profileResult = profileLifecycle_.load(
            loaded.credentials->deviceId,
            loaded.credentials->profileId,
            loaded.credentials->identity.encryptionKeyId);
    } else {
        if (response.signedManifest.empty() ||
            !isValidEntityTag(response.etag)) {
            return failure(
                EnrollmentLifecycleError::InvalidApiResponse,
                ClientApiError::InvalidResponse);
        }
        profileResult = profileLifecycle_.install(
            loaded.credentials->deviceId,
            loaded.credentials->profileId,
            loaded.credentials->identity.encryptionKeyId,
            response.signedManifest);
    }
    if (!profileResult.accepted()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::ProfileFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            profileResult.error);
    }

    if (requiredProfileVersion.has_value() &&
        profileResult.manifest->version <= *requiredProfileVersion) {
        // Retain the old validator for an idempotent retry. A 200 alone is
        // not evidence of newly issued, signed temporal authority.
        return failure(
            EnrollmentLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse);
    }

    if (!response.etag.empty()) {
        profileEtag_ = std::move(response.etag);
    }
    state_ = EnrollmentState::EnrolledOnline;
    return {
        .manifest = std::move(profileResult.manifest),
        .state = state_,
    };
}

EnrollmentLifecycleResult EnrollmentLifecycle::reconcileProfile(
    const std::uint64_t lastAcceptedVersion,
    const ReconcileReason reason)
{
    auto pending = controlOperationJournal_.load();
    if (pending.loaded()) {
        if (pending.record->operation !=
                ClientControlOperation::ReconcileProfile ||
            pending.record->lastAcceptedVersion !=
                lastAcceptedVersion ||
            pending.record->reconcileReason != reason) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::ControlOperationConflict,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                ClientControlOperationJournalError::Conflict);
        }
        return executeControlOperation(std::move(*pending.record));
    }
    if (pending.error !=
        ClientControlOperationJournalError::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            pending.error);
    }

    if (!hasUsableAccessToken()) {
        return failure(
            EnrollmentLifecycleError::SessionUnavailable);
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None,
            loaded.error);
    }
    if (!acceptsConfiguredEncryptionIdentity(
            loaded.credentials->identity)) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }

    std::string idempotencyKey;
    try {
        idempotencyKey = requestIds_.nextUuid();
    } catch (...) {
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    const auto now = clock_.unixSeconds();
    if (now <= 0 ||
        now > (std::numeric_limits<std::int64_t>::max)() -
            configuration_.maximumControlOperationRetrySeconds) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }

    ClientControlOperationRecord record{
        .operation = ClientControlOperation::ReconcileProfile,
        .phase = ClientControlOperationPhase::Prepared,
        .idempotencyKey = std::move(idempotencyKey),
        .deviceId = loaded.credentials->deviceId,
        .profileId = loaded.credentials->profileId,
        .refreshFamilyId =
            loaded.credentials->refreshFamilyId,
        .signingPublicKey =
            loaded.credentials->identity.signingPublicKey,
        .encryptionKeyId =
            loaded.credentials->identity.encryptionKeyId,
        .reconcileReason = reason,
        .lastAcceptedVersion = lastAcceptedVersion,
        .retryUntilUnixSeconds =
            now +
            configuration_.maximumControlOperationRetrySeconds,
        .requestCredential = copySecret(accessToken_.bytes()),
        .requestCredentialExpiresAtUnixSeconds =
            accessExpiresAtUnixSeconds_,
    };
    const auto prepared =
        controlOperationJournal_.prepare(record);
    if (prepared != ClientControlOperationJournalError::None) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            prepared);
    }
    return executeControlOperation(std::move(record));
}

EnrollmentLifecycleResult EnrollmentLifecycle::revokeDevice()
{
    auto pending = controlOperationJournal_.load();
    if (pending.loaded()) {
        if (pending.record->operation !=
            ClientControlOperation::RevokeDevice) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::ControlOperationConflict,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                ClientControlOperationJournalError::Conflict);
        }
        return executeControlOperation(std::move(*pending.record));
    }
    if (pending.error !=
        ClientControlOperationJournalError::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            pending.error);
    }

    if (!hasUsableAccessToken()) {
        return failure(
            EnrollmentLifecycleError::SessionUnavailable);
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None,
            loaded.error);
    }
    if (!credential_record::isValid(*loaded.credentials)) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }

    std::string idempotencyKey;
    try {
        idempotencyKey = requestIds_.nextUuid();
    } catch (...) {
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }
    const auto now = clock_.unixSeconds();
    if (now <= 0 ||
        now > (std::numeric_limits<std::int64_t>::max)() -
            configuration_.maximumControlOperationRetrySeconds) {
        return failure(EnrollmentLifecycleError::InvalidInput);
    }

    ClientControlOperationRecord record{
        .operation = ClientControlOperation::RevokeDevice,
        .phase = ClientControlOperationPhase::Prepared,
        .idempotencyKey = std::move(idempotencyKey),
        .deviceId = loaded.credentials->deviceId,
        .profileId = loaded.credentials->profileId,
        .refreshFamilyId =
            loaded.credentials->refreshFamilyId,
        .signingPublicKey =
            loaded.credentials->identity.signingPublicKey,
        .encryptionKeyId =
            loaded.credentials->identity.encryptionKeyId,
        .retryUntilUnixSeconds =
            now +
            configuration_.maximumControlOperationRetrySeconds,
        .requestCredential = copySecret(accessToken_.bytes()),
        .requestCredentialExpiresAtUnixSeconds =
            accessExpiresAtUnixSeconds_,
    };
    const auto prepared =
        controlOperationJournal_.prepare(record);
    if (prepared != ClientControlOperationJournalError::None) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            prepared);
    }
    return executeControlOperation(std::move(record));
}

bool EnrollmentLifecycle::hasPendingDeactivation() const
{
    const auto pending = controlOperationJournal_.load();
    const auto credentials = credentialStore_.load();
    return pending.loaded() && credentials.loaded() &&
        credential_record::isValid(*credentials.credentials) &&
        isValidClientControlOperationRecord(*pending.record) &&
        matchesControlOperationBinding(*pending.record, *credentials.credentials) &&
        pendingRevoke(*pending.record);
}

EnrollmentLifecycleResult EnrollmentLifecycle::finishPendingDeactivation()
{
    auto pending = controlOperationJournal_.load();
    if (!pending.loaded())
        return failure(EnrollmentLifecycleError::NoPendingControlOperation);
    if (!pendingRevoke(*pending.record) && pending.record->operation != ClientControlOperation::RevokeDevice)
        return failure(EnrollmentLifecycleError::ControlOperationConflict);
    return executeControlOperation(std::move(*pending.record));
}

EnrollmentLifecycleResult EnrollmentLifecycle::cancelPendingDeactivation()
{
    auto pending = controlOperationJournal_.load();
    auto credentials = credentialStore_.load();
    if (!pending.loaded() || !credentials.loaded() ||
        !credential_record::isValid(*credentials.credentials) ||
        !isValidClientControlOperationRecord(*pending.record) ||
        !matchesControlOperationBinding(*pending.record, *credentials.credentials))
        return failure(EnrollmentLifecycleError::ControlOperationConflict);
    if (!pendingRevoke(*pending.record)) {
        // An Applied revoke is a known server result, not a cancellable retry.
        if (pending.record->operation == ClientControlOperation::RevokeDevice &&
            pending.record->phase == ClientControlOperationPhase::Applied)
            return finalizeControlOperation(std::move(*pending.record));
        return failure(EnrollmentLifecycleError::ControlOperationConflict);
    }
    if (pending.record->continuation) {
        auto detached = copyControlRecord(*pending.record);
        detached.continuation.reset();
        const auto replaced = controlOperationJournal_.replaceForContinuation(*pending.record, detached);
        if (replaced != ClientControlOperationJournalError::None)
            return failure(EnrollmentLifecycleError::ControlOperationJournalFailure, ClientApiError::None,
                DeviceCredentialStoreError::None, ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None, replaced);
        // A received rotation is adopted locally, never repeated by Cancel.
        if (detached.phase == ClientControlOperationPhase::Applied) {
            auto finalized = finalizeControlOperation(std::move(detached));
            if (!finalized.succeeded()) return finalized;
        }
    } else {
        std::string resetId;
        try { resetId = requestIds_.nextUuid(); }
        catch (...) { return failure(EnrollmentLifecycleError::RequestIdentityFailure); }
        auto reset = resetControlOperationAuthorized({
            .expectedIdempotencyKey = pending.record->idempotencyKey,
            .expectedDeviceId = pending.record->deviceId, .lifecycleOperationId = std::move(resetId)});
        if (!reset.succeeded()) return reset;
    }
    return loadCommittedOfflineProfile();
}

EnrollmentLifecycleResult EnrollmentLifecycle::forgetRevokedDevice()
{
    clearInMemorySession();
    auto retirement = pendingEnrollmentStore_.load();
    if (!retirement.loaded() && retirement.error != PendingEnrollmentStoreError::NotFound) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure, ClientApiError::Revoked,
            DeviceCredentialStoreError::None, ProfileLifecycleError::None, retirement.error);
    }
    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        if (loaded.error == DeviceCredentialStoreError::NotFound) {
            if (retirement.loaded() &&
                retirement.pending->retryUntilUnixSeconds == RevokedEnrollmentRetryUntilUnixSeconds) {
                if (auto failed = resetPendingEnrollmentFor(*retirement.pending)) return std::move(*failed);
            }
            state_ = EnrollmentState::Unenrolled;
            return {.state = state_};
        }
        return failure(
            EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None,
            loaded.error);
    }
    if (!credential_record::isValid(*loaded.credentials))
        return failure(EnrollmentLifecycleError::IdentityFailure, ClientApiError::Revoked);
    // Persist the definitive server outcome before any cleanup. A refresh
    // journal alone is ambiguous; this authenticated local-only marker prevents
    // offline cache admission after a failed clear or a process restart.
    std::string operationId;
    try {
        operationId = requestIds_.nextUuid();
        if (!retirement.loaded()) {
            const auto& identity = loaded.credentials->identity;
            retirement.pending = PendingEnrollmentCompletion{
                .identity = {.signingPublicKey = identity.signingPublicKey,
                    .signingPrivateKey = copySecret(identity.signingPrivateKey.bytes()),
                    .encryptionPublicKey = identity.encryptionPublicKey,
                    .encryptionPrivateKey = copySecret(identity.encryptionPrivateKey.bytes()),
                    .encryptionKeyOwner = identity.encryptionKeyOwner,
                    .encryptionKeyId = identity.encryptionKeyId},
                .idempotencyKey = operationId,
                .challengeId = requestIds_.nextUuid(),
                .challengeNonce = "revoked-device",
                .retryUntilUnixSeconds = RevokedEnrollmentRetryUntilUnixSeconds};
        }
    } catch (...) {
        return failure(EnrollmentLifecycleError::RequestIdentityFailure);
    }
    const auto& identity = loaded.credentials->identity;
    if (!isValidDeviceIdentityMaterial(retirement.pending->identity) ||
        retirement.pending->identity.signingPublicKey != identity.signingPublicKey ||
        retirement.pending->identity.encryptionPublicKey != identity.encryptionPublicKey ||
        retirement.pending->identity.encryptionKeyId != identity.encryptionKeyId)
        return failure(EnrollmentLifecycleError::IdentityFailure, ClientApiError::Revoked);
    retirement.pending->retryUntilUnixSeconds = RevokedEnrollmentRetryUntilUnixSeconds;
    const auto saved = pendingEnrollmentStore_.save(*retirement.pending);
    if (saved != PendingEnrollmentStoreError::None) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::PendingEnrollmentStoreFailure, ClientApiError::Revoked,
            DeviceCredentialStoreError::None, ProfileLifecycleError::None, saved);
    }
    // A revoke or refresh the device could not finish is moot now.
    auto pending = controlOperationJournal_.load();
    if (pending.loaded()) {
        if (!isValidClientControlOperationRecord(*pending.record) ||
            !matchesControlOperationBinding(*pending.record, *loaded.credentials)) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::ControlOperationConflict, ClientApiError::Revoked,
                DeviceCredentialStoreError::None, ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None, ClientControlOperationJournalError::Conflict);
        }
        const auto cleared = pending.record->continuation
            ? ([&] {
                const auto reset = controlOperationJournal_.resetAuthorized({
                    .expectedIdempotencyKey = pending.record->idempotencyKey,
                    .expectedDeviceId = pending.record->deviceId, .lifecycleOperationId = operationId});
                return reset == ClientControlOperationResetDecision::Reset ||
                    reset == ClientControlOperationResetDecision::NotFound
                    ? ClientControlOperationJournalError::None : ClientControlOperationJournalError::StorageFailure;
            })()
            : controlOperationJournal_.clear(pending.record->idempotencyKey);
        if (!journalClearSucceeded(cleared)) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::ControlOperationJournalFailure,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                cleared);
        }
    } else if (pending.error != ClientControlOperationJournalError::NotFound) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::ControlOperationJournalFailure, ClientApiError::Revoked,
            DeviceCredentialStoreError::None, ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None, pending.error);
    }
    const auto profileClear = profileLifecycle_.clearAuthorized(
        loaded.credentials->profileId, operationId);
    if (profileClear != ProfileLifecycleError::None) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::LocalCleanupFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            profileClear);
    }
    const auto credentialClear = credentialStore_.clearAuthorized({
        .expectedDeviceId = loaded.credentials->deviceId,
        .lifecycleOperationId = operationId,
    });
    if (credentialClear != DeviceCredentialClearDecision::Cleared &&
        credentialClear != DeviceCredentialClearDecision::NotFound) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::LocalCleanupFailure);
    }
    if (auto failed = resetPendingEnrollmentFor(*retirement.pending)) return std::move(*failed);
    state_ = EnrollmentState::Revoked;
    return {.state = state_};
}

EnrollmentLifecycleResult
EnrollmentLifecycle::executeControlOperation(
    ClientControlOperationRecord record)
{
    if (!isValidClientControlOperationRecord(record)) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            ClientControlOperationJournalError::InvalidRecord);
    }
    if (record.phase == ClientControlOperationPhase::Applied) {
        return finalizeControlOperation(std::move(record));
    }

    const auto now = clock_.unixSeconds();
    if (now <= 0) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::InvalidInput);
    }

    auto loaded = credentialStore_.load();
    if (!loaded.loaded()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::CredentialStoreFailure,
            ClientApiError::None,
            loaded.error);
    }
    if (!credential_record::isValid(*loaded.credentials) ||
        (record.operation == ClientControlOperation::ReconcileProfile &&
         !acceptsConfiguredEncryptionIdentity(loaded.credentials->identity))) {
        enterRecovery();
        return failure(EnrollmentLifecycleError::IdentityFailure);
    }
    if (!matchesControlOperationBinding(
            record, *loaded.credentials)) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::ControlOperationConflict,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            ClientControlOperationJournalError::Conflict);
    }

    // The original mutation and the credential rotation are one durable
    // continuation. Every replacement compares the complete authenticated
    // record; no reset/clear window can forget an unfinished operation.
    if (record.operation != ClientControlOperation::RefreshSession &&
        now >= record.requestCredentialExpiresAtUnixSeconds) {
        if (now > (std::numeric_limits<std::int64_t>::max)() -
            configuration_.maximumControlOperationRetrySeconds)
            return failure(EnrollmentLifecycleError::InvalidInput);
        std::string refreshId;
        try { refreshId = requestIds_.nextUuid(); }
        catch (...) { return failure(EnrollmentLifecycleError::RequestIdentityFailure); }
        ClientControlOperationRecord refresh{
            .operation = ClientControlOperation::RefreshSession,
            .phase = ClientControlOperationPhase::Prepared,
            .idempotencyKey = std::move(refreshId), .deviceId = record.deviceId,
            .profileId = record.profileId, .refreshFamilyId = record.refreshFamilyId,
            .signingPublicKey = record.signingPublicKey, .encryptionKeyId = record.encryptionKeyId,
            .retryUntilUnixSeconds = now + configuration_.maximumControlOperationRetrySeconds,
            .requestCredential = copySecret(loaded.credentials->refreshCredential.bytes()),
            .continuation = ClientControlOperationContinuation{
                .operation = record.operation, .idempotencyKey = record.idempotencyKey,
                .reconcileReason = record.reconcileReason, .lastAcceptedVersion = record.lastAcceptedVersion,
                .retryUntilUnixSeconds = record.retryUntilUnixSeconds}};
        const auto replaced = controlOperationJournal_.replaceForContinuation(record, refresh);
        if (replaced != ClientControlOperationJournalError::None) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::ControlOperationJournalFailure,
                ClientApiError::None, DeviceCredentialStoreError::None,
                ProfileLifecycleError::None, PendingEnrollmentStoreError::None, replaced);
        }
        return executeControlOperation(std::move(refresh));
    }

    ClientRequestContext context;
    std::string proofId;
    try {
        context = {
            .requestId = requestIds_.nextUuid(),
            .idempotencyKey = record.idempotencyKey,
        };
        proofId = requestIds_.nextUuid();
    } catch (...) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::RequestIdentityFailure);
    }

    if (record.operation ==
        ClientControlOperation::RefreshSession) {
        const auto proof = createDeviceProof(
            loaded.credentials->identity,
            {
                .httpMethod = "POST",
                .targetUri = target("/v1/session/refresh"),
                .proofId = std::move(proofId),
                .issuedAtUnixSeconds = now,
            });
        if (!proof.created()) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::ProofFailure);
        }
        enableFreshDeviceProof(context, "POST", "/v1/session/refresh", *loaded.credentials,
            DeviceProofIdentityRequirement::StoredSigningIdentity);
        auto refreshResult = api_.refreshSession(
            context,
            record.deviceId,
            record.requestCredential.bytes(),
            proof.compactJwt);
        if (!refreshResult.succeeded()) {
            if (refreshResult.error == ClientApiError::Revoked) {
                auto cleanup = forgetRevokedDevice();
                cleanup.apiError = ClientApiError::Revoked;
                if (!cleanup.succeeded()) return cleanup;
                return failure(EnrollmentLifecycleError::ApiFailure, ClientApiError::Revoked);
            }
            // In particular, StaleOperation is not permission to reuse the old
            // refresh credential under a new idempotency key. Preserve the
            // exact rotation until the server can reconcile its result.
            enterRecovery();
            return withRetryAfter(failure(
                EnrollmentLifecycleError::ApiFailure,
                refreshResult.error), refreshResult.retryAfter);
        }
        auto response = std::move(*refreshResult.value);
        const auto responseNow = clock_.unixSeconds();
        const auto localExpiry = localSessionAccessExpiry(response, responseNow,
            configuration_.maximumAccessTokenLifetimeSeconds);
        if (localExpiry) response.accessExpiresAtUnixSeconds = *localExpiry;
        if (response.refreshFamilyId !=
                record.refreshFamilyId ||
            !isValidOpaqueSecret(response.accessToken, 4096U) ||
            !isValidOpaqueSecret(
                response.refreshCredential, 2048U) ||
            !localExpiry || response.accessExpiresAtUnixSeconds <= 0 ||
            (response.accessExpiresAtUnixSeconds > responseNow &&
             !isFutureWithin(responseNow, response.accessExpiresAtUnixSeconds,
                configuration_.maximumAccessTokenLifetimeSeconds))) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::InvalidApiResponse,
                ClientApiError::InvalidResponse);
        }
        const auto checkpoint =
            controlOperationJournal_.markRefreshApplied(
                record.idempotencyKey, response);
        if (checkpoint !=
            ClientControlOperationJournalError::None) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::
                    ControlOperationJournalFailure,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                checkpoint);
        }
        record.phase = ClientControlOperationPhase::Applied;
        record.responseAccessToken =
            std::move(response.accessToken);
        record.responseAccessExpiresAtUnixSeconds =
            response.accessExpiresAtUnixSeconds;
        record.responseRefreshCredential =
            std::move(response.refreshCredential);
        record.responseRefreshFamilyId =
            std::move(response.refreshFamilyId);
        return finalizeControlOperation(std::move(record));
    }

    const std::string_view accessToken(
        reinterpret_cast<const char*>(
            record.requestCredential.bytes().data()),
        record.requestCredential.size());
    ClientApiResult<ReconcileResponse> reconcileResult;
    ClientApiResult<RevokeResponse> revokeResult;
    if (record.operation ==
        ClientControlOperation::ReconcileProfile) {
        const auto proof = createDeviceProof(
            loaded.credentials->identity,
            {
                .httpMethod = "POST",
                .targetUri = target("/v1/profile/reconcile"),
                .proofId = std::move(proofId),
                .issuedAtUnixSeconds = now,
                .accessToken = accessToken,
            });
        if (!proof.created()) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::ProofFailure);
        }
        enableFreshDeviceProof(context, "POST", "/v1/profile/reconcile", *loaded.credentials);
        reconcileResult = api_.reconcileProfile(
            context,
            record.deviceId,
            record.profileId,
            record.reconcileReason,
            record.lastAcceptedVersion,
            record.requestCredential.bytes(),
            proof.compactJwt);
        if (!reconcileResult.succeeded()) {
            if (reconcileResult.error == ClientApiError::Revoked) {
                auto cleanup = forgetRevokedDevice();
                cleanup.apiError = ClientApiError::Revoked;
                if (!cleanup.succeeded()) return cleanup;
                return failure(EnrollmentLifecycleError::ApiFailure, ClientApiError::Revoked);
            }
            enterRecovery();
            return withRetryAfter(failure(
                EnrollmentLifecycleError::ApiFailure,
                reconcileResult.error), reconcileResult.retryAfter);
        }
        record.lifecycleOperationId =
            reconcileResult.value->operationId;
    } else {
        const std::string revokePath =
            "/v1/devices/" + record.deviceId;
        const auto proof = createDeviceProof(
            loaded.credentials->identity,
            {
                .httpMethod = "DELETE",
                .targetUri = target(revokePath),
                .proofId = std::move(proofId),
                .issuedAtUnixSeconds = now,
                .accessToken = accessToken,
            });
        if (!proof.created()) {
            enterRecovery();
            return failure(EnrollmentLifecycleError::ProofFailure);
        }
        enableFreshDeviceProof(context, "DELETE", revokePath, *loaded.credentials,
            DeviceProofIdentityRequirement::StoredSigningIdentity);
        revokeResult = api_.revokeDevice(
            context,
            record.deviceId,
            record.requestCredential.bytes(),
            proof.compactJwt);
        if (!revokeResult.succeeded()) {
            if (revokeResult.error == ClientApiError::Revoked) {
                auto cleanup = forgetRevokedDevice();
                cleanup.apiError = ClientApiError::Revoked;
                if (!cleanup.succeeded()) return cleanup;
                return failure(EnrollmentLifecycleError::ApiFailure, ClientApiError::Revoked);
            }
            enterRecovery();
            return withRetryAfter(failure(
                EnrollmentLifecycleError::ApiFailure,
                revokeResult.error), revokeResult.retryAfter);
        }
        record.lifecycleOperationId =
            revokeResult.value->operationId;
    }
    if (!isValidLifecycleOperationId(
            record.lifecycleOperationId)) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse);
    }
    const auto checkpoint =
        controlOperationJournal_.markMutationApplied(
            record.idempotencyKey,
            record.lifecycleOperationId);
    if (checkpoint !=
        ClientControlOperationJournalError::None) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            checkpoint);
    }
    record.phase = ClientControlOperationPhase::Applied;
    return finalizeControlOperation(std::move(record));
}

EnrollmentLifecycleResult
EnrollmentLifecycle::finalizeControlOperation(
    ClientControlOperationRecord record)
{
    if (!isValidClientControlOperationRecord(record) ||
        record.phase != ClientControlOperationPhase::Applied) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            ClientControlOperationJournalError::InvalidRecord);
    }

    if (record.operation ==
        ClientControlOperation::RefreshSession) {
        auto loaded = credentialStore_.load();
        if (!loaded.loaded()) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::CredentialStoreFailure,
                ClientApiError::None,
                loaded.error);
        }
        if (!credential_record::isValid(*loaded.credentials)) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::IdentityFailure);
        }
        if (!matchesControlOperationBinding(
                record, *loaded.credentials)) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::ControlOperationConflict,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                ClientControlOperationJournalError::Conflict);
        }
        loaded.credentials->refreshCredential = copySecret(
            record.responseRefreshCredential.bytes());
        const auto storeError =
            credentialStore_.save(*loaded.credentials);
        if (storeError != DeviceCredentialStoreError::None) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::CredentialStoreFailure,
                ClientApiError::None,
                storeError);
        }
        if (record.continuation) {
            const bool usable = clock_.unixSeconds() < record.responseAccessExpiresAtUnixSeconds;
            if (!usable && continuationRefreshDepth_ != 0U)
                return failure(EnrollmentLifecycleError::ClockSkew, ClientApiError::ClockSkew);
            const auto& original = *record.continuation;
            ClientControlOperationRecord resumed{
                .operation = usable ? original.operation : ClientControlOperation::RefreshSession,
                .phase = ClientControlOperationPhase::Prepared,
                .deviceId = record.deviceId, .profileId = record.profileId,
                .refreshFamilyId = record.refreshFamilyId, .signingPublicKey = record.signingPublicKey,
                .encryptionKeyId = record.encryptionKeyId};
            if (usable) {
                resumed.idempotencyKey = original.idempotencyKey;
                resumed.reconcileReason = original.reconcileReason;
                resumed.lastAcceptedVersion = original.lastAcceptedVersion;
                resumed.retryUntilUnixSeconds = original.retryUntilUnixSeconds;
                resumed.requestCredential = copySecret(record.responseAccessToken.bytes());
                resumed.requestCredentialExpiresAtUnixSeconds = record.responseAccessExpiresAtUnixSeconds;
            } else {
                try { resumed.idempotencyKey = requestIds_.nextUuid(); }
                catch (...) { return failure(EnrollmentLifecycleError::RequestIdentityFailure); }
                const auto now = clock_.unixSeconds();
                if (now <= 0 || now > (std::numeric_limits<std::int64_t>::max)() -
                    configuration_.maximumControlOperationRetrySeconds)
                    return failure(EnrollmentLifecycleError::InvalidInput);
                resumed.retryUntilUnixSeconds = now + configuration_.maximumControlOperationRetrySeconds;
                resumed.requestCredential = copySecret(record.responseRefreshCredential.bytes());
                resumed.continuation = original;
            }
            const auto replaced = controlOperationJournal_.replaceForContinuation(record, resumed);
            if (replaced != ClientControlOperationJournalError::None) {
                enterRecovery();
                return failure(EnrollmentLifecycleError::ControlOperationJournalFailure,
                    ClientApiError::None, DeviceCredentialStoreError::None,
                    ProfileLifecycleError::None, PendingEnrollmentStoreError::None, replaced);
            }
            struct RefreshDepth final {
                unsigned& depth;
                explicit RefreshDepth(unsigned& value) : depth(value) { ++depth; }
                ~RefreshDepth() { --depth; }
            } depth(continuationRefreshDepth_);
            return executeControlOperation(std::move(resumed));
        }
        const auto cleared =
            controlOperationJournal_.clear(
                record.idempotencyKey);
        if (!journalClearSucceeded(cleared)) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::
                    ControlOperationJournalFailure,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                cleared);
        }

        // A rotated access lease does not change the accepted profile or its
        // HTTP validator. Keeping the fence also resumes a pending renewal
        // after an expired-token 401 without another issuance/read cycle.
        accessToken_ = {};
        accessExpiresAtUnixSeconds_ = 0;
        if (clock_.unixSeconds() <
            record.responseAccessExpiresAtUnixSeconds) {
            accessToken_ =
                std::move(record.responseAccessToken);
            accessExpiresAtUnixSeconds_ =
                record.responseAccessExpiresAtUnixSeconds;
            state_ = EnrollmentState::EnrolledOnline;
        } else {
            state_ = EnrollmentState::EnrolledOffline;
        }
        return {.state = state_};
    }

    if (record.operation ==
        ClientControlOperation::ReconcileProfile) {
        auto loaded = credentialStore_.load();
        if (!loaded.loaded()) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::CredentialStoreFailure,
                ClientApiError::None,
                loaded.error);
        }
        if (!acceptsConfiguredEncryptionIdentity(
                loaded.credentials->identity)) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::IdentityFailure);
        }
        if (!matchesControlOperationBinding(
                record, *loaded.credentials)) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::ControlOperationConflict,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                ClientControlOperationJournalError::Conflict);
        }
        const auto cleared =
            controlOperationJournal_.clear(
                record.idempotencyKey);
        if (!journalClearSucceeded(cleared)) {
            enterRecovery();
            return failure(
                EnrollmentLifecycleError::
                    ControlOperationJournalFailure,
                ClientApiError::None,
                DeviceCredentialStoreError::None,
                ProfileLifecycleError::None,
                PendingEnrollmentStoreError::None,
                cleared);
        }
        clearInMemorySession();
        if (clock_.unixSeconds() <
            record.requestCredentialExpiresAtUnixSeconds) {
            accessToken_ = std::move(record.requestCredential);
            accessExpiresAtUnixSeconds_ =
                record.requestCredentialExpiresAtUnixSeconds;
            state_ = EnrollmentState::EnrolledOnline;
        } else {
            state_ = EnrollmentState::EnrolledOffline;
        }
        return {.state = state_};
    }

    clearInMemorySession();
    const auto profileClear =
        profileLifecycle_.clearAuthorized(
            record.profileId, record.lifecycleOperationId);
    if (profileClear != ProfileLifecycleError::None) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::LocalCleanupFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            profileClear);
    }
    const auto credentialClear =
        credentialStore_.clearAuthorized(
            {
                .expectedDeviceId = record.deviceId,
                .lifecycleOperationId =
                    record.lifecycleOperationId,
            });
    if (credentialClear !=
            DeviceCredentialClearDecision::Cleared &&
        credentialClear !=
            DeviceCredentialClearDecision::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::LocalCleanupFailure);
    }
    const auto cleared =
        controlOperationJournal_.clear(record.idempotencyKey);
    if (!journalClearSucceeded(cleared)) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            cleared);
    }
    state_ = EnrollmentState::Revoked;
    return {.state = state_};
}

std::optional<EnrollmentLifecycleResult>
EnrollmentLifecycle::pendingControlOperationBarrier()
{
    auto pending = controlOperationJournal_.load();
    if (pending.loaded()) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::ControlOperationConflict,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            ClientControlOperationJournalError::Conflict);
    }
    if (pending.error !=
        ClientControlOperationJournalError::NotFound) {
        enterRecovery();
        return failure(
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
            ClientApiError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            PendingEnrollmentStoreError::None,
            pending.error);
    }
    return std::nullopt;
}

EnrollmentState EnrollmentLifecycle::state() const noexcept
{
    return state_;
}

bool EnrollmentLifecycle::hasUsableAccessToken() const noexcept
{
    const auto now = clock_.unixSeconds();
    return !accessToken_.bytes().empty() &&
        now > 0 && accessExpiresAtUnixSeconds_ > now &&
        accessExpiresAtUnixSeconds_ - now >= 30;
}

ClientRequestContext EnrollmentLifecycle::mutationContext()
{
    return {
        .requestId = requestIds_.nextUuid(),
        .idempotencyKey = requestIds_.nextUuid(),
    };
}

ClientRequestContext EnrollmentLifecycle::readContext()
{
    return {.requestId = requestIds_.nextUuid()};
}

std::string EnrollmentLifecycle::target(
    const std::string_view path) const
{
    // No relative proof URI is ever signed while discovery is incomplete.
    // Proof builders reject the empty URI and return their normal failure.
    if (!isValidApiBaseUrl(configuration_.apiBaseUrl)) {
        return {};
    }
    return configuration_.apiBaseUrl + std::string(path);
}

bool EnrollmentLifecycle::acceptsConfiguredEncryptionIdentity(
    const DeviceIdentityMaterial& identity) const noexcept
{
    if (!configuration_.requireAgentEncryptionIdentity) {
        return true;
    }
    if (!configuration_.agentEncryptionIdentity.has_value()) {
        return false;
    }
    const auto& expected =
        *configuration_.agentEncryptionIdentity;
    return isValidDeviceIdentityMaterial(identity) &&
        identity.encryptionKeyOwner ==
            DeviceEncryptionKeyOwner::LocalAgent &&
        identity.encryptionPrivateKey.size() == 0U &&
        identity.encryptionPublicKey == expected.publicKey &&
        identity.encryptionKeyId == expected.keyId;
}

bool EnrollmentLifecycle::canReactivateStoredIdentity(
    const EnrolledDeviceCredentials& credentials) const
{
    if (!configuration_.requireAgentEncryptionIdentity ||
        !configuration_.agentEncryptionIdentity.has_value() ||
        !agent::isValidAgentEncryptionIdentity(
            *configuration_.agentEncryptionIdentity) ||
        !credential_record::isValid(credentials) ||
        acceptsConfiguredEncryptionIdentity(credentials.identity)) {
        return false;
    }
    const auto pending = pendingEnrollmentStore_.load();
    if (pending.error != PendingEnrollmentStoreError::NotFound ||
        pending.pending.has_value()) {
        return false;
    }
    const auto control = controlOperationJournal_.load();
    return control.error == ClientControlOperationJournalError::NotFound &&
        !control.record.has_value();
}

void EnrollmentLifecycle::clearInMemorySession() noexcept
{
    accessToken_ = {};
    accessExpiresAtUnixSeconds_ = 0;
    profileEtag_.clear();
}

void EnrollmentLifecycle::enterRecovery() noexcept
{
    clearInMemorySession();
    state_ = EnrollmentState::RecoveryRequired;
}

EnrollmentLifecycleResult EnrollmentLifecycle::failure(
    const EnrollmentLifecycleError error,
    const ClientApiError apiError,
    const DeviceCredentialStoreError storeError,
    const ProfileLifecycleError profileError,
    const PendingEnrollmentStoreError pendingStoreError,
    const ClientControlOperationJournalError controlJournalError,
    const std::optional<PendingEnrollmentResetDecision>
        pendingResetDecision,
    const std::optional<ClientControlOperationResetDecision>
        controlResetDecision)
{
    if (state_ == EnrollmentState::Enrolling) {
        state_ = EnrollmentState::Unenrolled;
    }
    return {
        .error = error,
        .apiError = apiError,
        .credentialStoreError = storeError,
        .pendingEnrollmentStoreError = pendingStoreError,
        .controlOperationJournalError = controlJournalError,
        .pendingEnrollmentResetDecision =
            pendingResetDecision,
        .controlOperationResetDecision =
            controlResetDecision,
        .profileError = profileError,
        .state = state_,
        .pendingDeactivation = hasPendingDeactivation(),
    };
}

std::string_view enrollmentStateCode(
    const EnrollmentState state) noexcept
{
    switch (state) {
    case EnrollmentState::Unenrolled:
        return "unenrolled";
    case EnrollmentState::Enrolling:
        return "enrolling";
    case EnrollmentState::EnrolledOnline:
        return "enrolled_online";
    case EnrollmentState::EnrolledOffline:
        return "enrolled_offline";
    case EnrollmentState::RecoveryRequired:
        return "recovery_required";
    case EnrollmentState::Revoked:
        return "revoked";
    }
    return "unknown";
}

std::string_view enrollmentLifecycleErrorCode(
    const EnrollmentLifecycleError error) noexcept
{
    switch (error) {
    case EnrollmentLifecycleError::None:
        return "none";
    case EnrollmentLifecycleError::InvalidInput:
        return "invalid_input";
    case EnrollmentLifecycleError::IdentityFailure:
        return "identity_failure";
    case EnrollmentLifecycleError::RequestIdentityFailure:
        return "request_identity_failure";
    case EnrollmentLifecycleError::ApiFailure:
        return "api_failure";
    case EnrollmentLifecycleError::InvalidApiResponse:
        return "invalid_api_response";
    case EnrollmentLifecycleError::ProofFailure:
        return "proof_failure";
    case EnrollmentLifecycleError::CredentialStoreFailure:
        return "credential_store_failure";
    case EnrollmentLifecycleError::PendingEnrollmentStoreFailure:
        return "pending_enrollment_store_failure";
    case EnrollmentLifecycleError::NoPendingEnrollment:
        return "no_pending_enrollment";
    case EnrollmentLifecycleError::PendingEnrollmentExpired:
        return "pending_enrollment_expired";
    case EnrollmentLifecycleError::ControlOperationJournalFailure:
        return "control_operation_journal_failure";
    case EnrollmentLifecycleError::NoPendingControlOperation:
        return "no_pending_control_operation";
    case EnrollmentLifecycleError::PendingControlOperationExpired:
        return "pending_control_operation_expired";
    case EnrollmentLifecycleError::ControlOperationConflict:
        return "control_operation_conflict";
    case EnrollmentLifecycleError::AuthorizedResetFailure:
        return "authorized_reset_failure";
    case EnrollmentLifecycleError::ProfileFailure:
        return "profile_failure";
    case EnrollmentLifecycleError::SessionUnavailable:
        return "session_unavailable";
    case EnrollmentLifecycleError::LocalCleanupFailure:
        return "local_cleanup_failure";
    case EnrollmentLifecycleError::ClockSkew:
        return "clock_skew";
    case EnrollmentLifecycleError::PendingDeactivation:
        return "pending_deactivation";
    }
    return "unknown";
}

} // namespace devour::client
