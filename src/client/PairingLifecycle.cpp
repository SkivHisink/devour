#include "client/PairingLifecycle.h"

#include "client/DeviceIdentity.h"
#include "client/DeviceProof.h"
#include "client/EnrollmentCompletionAdoption.h"
#include "client/PairingContract.h"
#include "profile/StorageSupport.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>

namespace devour::client {
namespace {

[[nodiscard]] bool isValidApiBaseUrl(
    const std::string_view value) noexcept
{
    return value.size() >= 9U && value.size() <= 1024U &&
        value.starts_with("https://") && !value.ends_with('/') &&
        value.find('?') == std::string_view::npos &&
        value.find('#') == std::string_view::npos &&
        std::ranges::all_of(value, [](const unsigned char character) {
            return character >= 0x21U && character <= 0x7eU;
        });
}

[[nodiscard]] bool isPairingCode(
    const profile::SecretBytes& code) noexcept
{
    return code.size() == 40U &&
        std::ranges::all_of(code.bytes(), [](const std::uint8_t character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9');
        });
}

[[nodiscard]] PairingSnapshot snapshotOf(
    const PendingPairingRecord& pending,
    const PairingLifecycleState state)
{
    return {
        .state = state,
        .pairingId = pending.pairingId,
        .challengeId = pending.challengeId,
        .fingerprint = pending.fingerprint,
        .expiresAtUnixSeconds = pending.pairingExpiresAtUnixSeconds,
    };
}

[[nodiscard]] PairingLifecycleState stateFromPairing(
    const std::string_view state) noexcept
{
    if (state == "approved") {
        return PairingLifecycleState::Approved;
    }
    if (state == "consumed") {
        return PairingLifecycleState::CompletionPending;
    }
    if (state == "rejected" || state == "blocked") {
        return PairingLifecycleState::Blocked;
    }
    return PairingLifecycleState::Claimed;
}

[[nodiscard]] bool pendingExpired(
    const PendingPairingRecord& pending,
    const std::int64_t now) noexcept
{
    return pending.retryUntilUnixSeconds <= now ||
        (pending.pairingExpiresAtUnixSeconds > 0 &&
            pending.pairingExpiresAtUnixSeconds <= now);
}

[[nodiscard]] std::int64_t receiptDeadlineCeiling(
    const PendingPairingRecord& pending) noexcept
{
    if (pending.pairingExpiresAtUnixSeconds > 0 &&
        pending.pairingExpiresAtUnixSeconds < pending.retryUntilUnixSeconds) {
        return pending.pairingExpiresAtUnixSeconds;
    }
    return pending.retryUntilUnixSeconds;
}

[[nodiscard]] bool sameIdentity(
    const DeviceIdentityMaterial& left,
    const DeviceIdentityMaterial& right) noexcept
{
    return left.signingPublicKey == right.signingPublicKey &&
        left.encryptionPublicKey == right.encryptionPublicKey &&
        left.encryptionKeyOwner == right.encryptionKeyOwner &&
        left.encryptionKeyId == right.encryptionKeyId;
}

[[nodiscard]] bool sameRecoveredCredentials(
    const EnrolledDeviceCredentials& credentials,
    const PendingPairingRecord& pending) noexcept
{
    return pending.verifiedCompletion.has_value() &&
        credentials.deviceId == pending.verifiedCompletion->enrollment.deviceId &&
        credentials.profileId == pending.verifiedCompletion->enrollment.profileId &&
        credentials.refreshFamilyId ==
            pending.verifiedCompletion->enrollment.session.refreshFamilyId &&
        sameIdentity(credentials.identity, pending.identity);
}

} // namespace

PairingLifecycle::PairingLifecycle(
    PairingLifecycleConfiguration configuration,
    IClientApi& api,
    IDeviceCredentialStore& credentialStore,
    IPendingPairingStore& pendingPairingStore,
    IProfileLifecycle& profileLifecycle,
    SignedPolicyTrustService& trust,
    const IClientClock& clock,
    IRequestIdGenerator& requestIds)
    : configuration_(std::move(configuration))
    , api_(api)
    , credentialStore_(credentialStore)
    , pendingPairingStore_(pendingPairingStore)
    , profileLifecycle_(profileLifecycle)
    , trust_(trust)
    , clock_(clock)
    , requestIds_(requestIds)
{
    if (!isValidApiBaseUrl(configuration_.apiBaseUrl) ||
        configuration_.maximumPendingPairingRetrySeconds <= 0 ||
        configuration_.maximumAccessTokenLifetimeSeconds <= 0) {
        throw std::invalid_argument(
            "invalid pairing lifecycle configuration");
    }
}

bool PairingLifecycle::setApiOrigin(const std::string_view origin)
{
    if (!isValidApiBaseUrl(origin)) {
        return false;
    }
    configuration_.apiBaseUrl = origin;
    return true;
}

PairingLifecycleResult PairingLifecycle::beginPairing(
    profile::SecretBytes code)
{
    if (!isPairingCode(code)) {
        return failure(PairingLifecycleError::InvalidInput);
    }
    auto credentials = credentialStore_.load();
    if (credentials.loaded()) {
        return failure(PairingLifecycleError::ExistingCredentials);
    }
    if (credentials.error != DeviceCredentialStoreError::NotFound) {
        return failure(PairingLifecycleError::CredentialStoreFailure,
            ClientApiError::None, PendingPairingStoreError::None,
            credentials.error);
    }
    auto existing = pendingPairingStore_.load();
    if (existing.loaded()) {
        return resumePendingPairing();
    }
    if (existing.error != PendingPairingStoreError::NotFound) {
        return failure(PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, existing.error);
    }

    DeviceIdentityGeneration generated;
    if (configuration_.requireAgentEncryptionIdentity) {
        if (!configuration_.agentEncryptionIdentity) {
            return failure(PairingLifecycleError::IdentityFailure);
        }
        generated = generateDeviceIdentityForAgent(
            *configuration_.agentEncryptionIdentity);
    } else {
        generated = generateDeviceIdentity();
    }
    if (!generated.generated()) {
        return failure(PairingLifecycleError::IdentityFailure);
    }
    auto identity = std::move(*generated.identity);
    const auto claim = pairingClaimBody(
        code.bytes(), identity, configuration_.platform,
        configuration_.appVersion);
    if (!claim) {
        return failure(PairingLifecycleError::InvalidInput);
    }
    const auto now = clock_.unixSeconds();
    if (now > (std::numeric_limits<std::int64_t>::max)() -
            configuration_.maximumPendingPairingRetrySeconds) {
        return failure(PairingLifecycleError::InvalidInput);
    }
    PendingPairingRecord pending{
        .identity = std::move(identity),
        .code = std::move(code),
        .claimBody = claim->canonicalJson,
        .claimBodySha256 = claim->sha256,
        .retryUntilUnixSeconds =
            now + configuration_.maximumPendingPairingRetrySeconds,
    };
    try {
        pending.claimIdempotencyKey = requestIds_.nextUuid();
        pending.completionIdempotencyKey = requestIds_.nextUuid();
    } catch (...) {
        return failure(PairingLifecycleError::RequestIdentityFailure);
    }
    const auto saved = pendingPairingStore_.save(pending);
    if (saved != PendingPairingStoreError::None) {
        return failure(PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, saved);
    }
    return claimPrepared(std::move(pending));
}

PairingLifecycleResult PairingLifecycle::resumePendingPairing()
{
    auto loaded = pendingPairingStore_.load();
    if (!loaded.loaded()) {
        if (loaded.error == PendingPairingStoreError::NotFound) {
            return failure(PairingLifecycleError::NoPendingPairing);
        }
        return failure(PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, loaded.error);
    }
    if (pendingExpired(*loaded.pending, clock_.unixSeconds())) {
        return failure(PairingLifecycleError::PendingPairingExpired);
    }
    if (loaded.pending->stage == PendingPairingStage::ClaimPrepared) {
        return claimPrepared(std::move(*loaded.pending));
    }
    if (loaded.pending->stage ==
        PendingPairingStage::CompletionReceived) {
        return adoptVerifiedCompletion(std::move(*loaded.pending));
    }
    return {
        .snapshot = snapshotOf(
            *loaded.pending,
            stateFromPairing(loaded.pending->pairingState)),
    };
}

PairingLifecycleResult PairingLifecycle::pollPairing()
{
    auto loaded = pendingPairingStore_.load();
    if (!loaded.loaded()) {
        return failure(
            loaded.error == PendingPairingStoreError::NotFound
                ? PairingLifecycleError::NoPendingPairing
                : PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, loaded.error);
    }
    auto pending = std::move(*loaded.pending);
    if (pendingExpired(pending, clock_.unixSeconds())) {
        return failure(PairingLifecycleError::PendingPairingExpired);
    }
    if (pending.stage == PendingPairingStage::ClaimPrepared) {
        return claimPrepared(std::move(pending));
    }
    if (pending.stage == PendingPairingStage::CompletionReceived) {
        return adoptVerifiedCompletion(std::move(pending));
    }
    std::string proofId;
    ClientRequestContext context;
    try {
        context = readContext();
        proofId = requestIds_.nextUuid();
    } catch (...) {
        return failure(PairingLifecycleError::RequestIdentityFailure);
    }
    const auto proof = createDeviceProof(pending.identity, {
        .httpMethod = "GET",
        .targetUri = target("/v1/pairing/" + pending.pairingId),
        .proofId = std::move(proofId),
        .issuedAtUnixSeconds = clock_.unixSeconds(),
        .nonce = pending.serverNonce,
    });
    if (!proof.created()) {
        return failure(PairingLifecycleError::ProofFailure);
    }
    enableFreshProof(context, pending, "GET", "/v1/pairing/" + pending.pairingId, pending.serverNonce);
    auto response = api_.fetchPairingStatus(
        context, pending.pairingId, proof.compactJwt, pending.pairingEtag);
    if (!response.succeeded()) {
        return failure(PairingLifecycleError::ApiFailure,
            response.error);
    }
    if (response.value->status == ProfileFetchStatus::NotModified) {
        return {
            .snapshot = snapshotOf(
                pending, stateFromPairing(pending.pairingState)),
        };
    }
    auto accepted = acceptPairingReceipt(trust_,
        response.value->signedReceipt, pending.identity, pending.pairingId,
        receiptDeadlineCeiling(pending));
    if (!accepted.accepted()) {
        return failure(PairingLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse,
            PendingPairingStoreError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            accepted.trustError);
    }
    pending.challengeId = accepted.receipt->challengeId;
    pending.serverNonce = accepted.receipt->nonce;
    pending.fingerprint = accepted.receipt->fingerprint;
    pending.pairingState = accepted.receipt->state;
    pending.pairingExpiresAtUnixSeconds =
        pending.pairingExpiresAtUnixSeconds > 0
        ? (std::min)(pending.pairingExpiresAtUnixSeconds,
              accepted.receipt->expiresAtUnixSeconds)
        : accepted.receipt->expiresAtUnixSeconds;
    pending.pairingEtag = response.value->etag;
    pending.claimReceipt = response.value->signedReceipt;
    const auto saved = pendingPairingStore_.save(pending);
    if (saved != PendingPairingStoreError::None) {
        return failure(PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, saved);
    }
    return {
        .snapshot = snapshotOf(
            pending, stateFromPairing(pending.pairingState)),
    };
}

PairingLifecycleResult PairingLifecycle::completePairing()
{
    auto loaded = pendingPairingStore_.load();
    if (!loaded.loaded()) {
        return failure(
            loaded.error == PendingPairingStoreError::NotFound
                ? PairingLifecycleError::NoPendingPairing
                : PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, loaded.error);
    }
    auto pending = std::move(*loaded.pending);
    if (pendingExpired(pending, clock_.unixSeconds())) {
        return failure(PairingLifecycleError::PendingPairingExpired);
    }
    if (pending.stage == PendingPairingStage::ClaimPrepared) {
        return claimPrepared(std::move(pending));
    }
    if (pending.stage == PendingPairingStage::CompletionReceived) {
        return adoptVerifiedCompletion(std::move(pending));
    }
    if (pending.pairingState != "approved" &&
        pending.pairingState != "consumed") {
        return {
            .snapshot = snapshotOf(
                pending, stateFromPairing(pending.pairingState)),
        };
    }
    ClientRequestContext context;
    std::string proofId;
    try {
        context = {
            .requestId = requestIds_.nextUuid(),
            .idempotencyKey = pending.completionIdempotencyKey,
        };
        proofId = requestIds_.nextUuid();
    } catch (...) {
        return failure(PairingLifecycleError::RequestIdentityFailure);
    }
    const auto proof = createDeviceProof(pending.identity, {
        .httpMethod = "POST",
        .targetUri = target(
            "/v1/pairing/" + pending.pairingId + "/complete"),
        .proofId = std::move(proofId),
        .issuedAtUnixSeconds = clock_.unixSeconds(),
        .nonce = pending.serverNonce,
    });
    if (!proof.created()) {
        return failure(PairingLifecycleError::ProofFailure);
    }
    enableFreshProof(context, pending, "POST", "/v1/pairing/" + pending.pairingId + "/complete", pending.serverNonce);
    auto completion = api_.completePairing(
        context, pending.pairingId, proof.compactJwt);
    if (!completion.succeeded()) {
        return failure(PairingLifecycleError::ApiFailure,
            completion.error);
    }
    auto accepted = acceptPairingCompletionReceipt(trust_,
        completion.value->pairingReceipt, pending.identity,
        pending.pairingId, pending.challengeId,
        pending.completionIdempotencyKey, completion.value->enrollment);
    if (!accepted.accepted()) {
        return failure(PairingLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse,
            PendingPairingStoreError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            accepted.trustError);
    }
    const auto localExpiry = localSessionAccessExpiry(completion.value->enrollment.session,
        clock_.unixSeconds(), configuration_.maximumAccessTokenLifetimeSeconds);
    if (!localExpiry) return failure(PairingLifecycleError::InvalidApiResponse, ClientApiError::InvalidResponse);
    completion.value->enrollment.session.accessExpiresAtUnixSeconds = *localExpiry;
    completion.value->enrollment.session.serverTimeUnixSeconds = 0;
    completion.value->enrollment.session.localAccessLeaseSeconds.reset();
    pending.stage = PendingPairingStage::CompletionReceived;
    pending.verifiedCompletion = std::move(*completion.value);
    const auto saved = pendingPairingStore_.save(pending);
    if (saved != PendingPairingStoreError::None) {
        return failure(PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, saved);
    }
    return adoptVerifiedCompletion(std::move(pending));
}

PairingLifecycleResult PairingLifecycle::discardExpiredPendingPairing()
{
    auto loaded = pendingPairingStore_.load();
    if (!loaded.loaded()) {
        return failure(
            loaded.error == PendingPairingStoreError::NotFound
                ? PairingLifecycleError::NoPendingPairing
                : PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, loaded.error);
    }
    const auto now = clock_.unixSeconds();
    if (loaded.pending->retryUntilUnixSeconds > now &&
        (loaded.pending->pairingExpiresAtUnixSeconds == 0 ||
            loaded.pending->pairingExpiresAtUnixSeconds > now)) {
        return resumePendingPairing();
    }
    const auto cleared = pendingPairingStore_.clear(
        loaded.pending->claimIdempotencyKey,
        loaded.pending->completionIdempotencyKey);
    if (cleared != PendingPairingClearDecision::Cleared &&
        cleared != PendingPairingClearDecision::NotFound) {
        return {
            .error = PairingLifecycleError::PendingPairingStoreFailure,
            .pendingClearDecision = cleared,
        };
    }
    return failure(PairingLifecycleError::PendingPairingExpired);
}

PairingLifecycleResult PairingLifecycle::claimPrepared(
    PendingPairingRecord pending)
{
    const auto claim = pairingClaimBody(
        pending.code.bytes(), pending.identity, configuration_.platform,
        configuration_.appVersion);
    if (!claim || claim->canonicalJson != pending.claimBody ||
        claim->sha256 != pending.claimBodySha256) {
        return failure(PairingLifecycleError::InvalidInput);
    }
    ClientRequestContext context;
    std::string proofId;
    try {
        context = {
            .requestId = requestIds_.nextUuid(),
            .idempotencyKey = pending.claimIdempotencyKey,
        };
        proofId = requestIds_.nextUuid();
    } catch (...) {
        return failure(PairingLifecycleError::RequestIdentityFailure);
    }
    const auto proof = createDeviceProof(pending.identity, {
        .httpMethod = "POST",
        .targetUri = target("/v1/pairing/claim"),
        .proofId = std::move(proofId),
        .issuedAtUnixSeconds = clock_.unixSeconds(),
        .nonce = claim->dpopNonce,
    });
    if (!proof.created()) {
        return failure(PairingLifecycleError::ProofFailure);
    }
    PairingClaimRequest request{
        .code = pending.code.bytes(),
        .signingPublicKey = pending.identity.signingPublicKey,
        .encryptionPublicKey = pending.identity.encryptionPublicKey,
        .encryptionKeyId = pending.identity.encryptionKeyId,
        .platform = configuration_.platform,
        .appVersion = configuration_.appVersion,
    };
    enableFreshProof(context, pending, "POST", "/v1/pairing/claim", claim->dpopNonce);
    auto response = api_.claimPairing(context, request, proof.compactJwt);
    if (!response.succeeded()) {
        return failure(PairingLifecycleError::ApiFailure,
            response.error);
    }
    auto accepted = acceptPairingReceipt(trust_,
        response.value->signedReceipt, pending.identity, {},
        pending.retryUntilUnixSeconds);
    if (!accepted.accepted()) {
        return failure(PairingLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse,
            PendingPairingStoreError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            accepted.trustError);
    }
    pending.stage = PendingPairingStage::Claimed;
    pending.code = profile::SecretBytes{};
    pending.pairingId = accepted.receipt->pairingId;
    pending.challengeId = accepted.receipt->challengeId;
    pending.serverNonce = accepted.receipt->nonce;
    pending.fingerprint = accepted.receipt->fingerprint;
    pending.pairingState = accepted.receipt->state;
    pending.pairingExpiresAtUnixSeconds =
        accepted.receipt->expiresAtUnixSeconds;
    pending.claimReceipt = response.value->signedReceipt;
    const auto saved = pendingPairingStore_.save(pending);
    if (saved != PendingPairingStoreError::None) {
        return failure(PairingLifecycleError::PendingPairingStoreFailure,
            ClientApiError::None, saved);
    }
    return {
        .snapshot = snapshotOf(
            pending, stateFromPairing(pending.pairingState)),
    };
}

void PairingLifecycle::enableFreshProof(ClientRequestContext& context, const PendingPairingRecord& pending,
    std::string method, std::string path, std::string nonce)
{
    // Only used synchronously by this exact transport operation. Reload the
    // same durable identity, never create a replacement or rotate its body.
    context.freshDpopProof = [this, &pending, uri = target(path), method = std::move(method),
        nonce = std::move(nonce)](const std::string_view token) -> std::optional<std::string> {
        try {
            if (!token.empty()) return std::nullopt;
            auto loaded = pendingPairingStore_.load();
            if (!loaded.loaded() || pendingExpired(*loaded.pending, clock_.unixSeconds()) ||
                loaded.pending->stage != pending.stage ||
                loaded.pending->claimIdempotencyKey != pending.claimIdempotencyKey ||
                loaded.pending->completionIdempotencyKey != pending.completionIdempotencyKey ||
                loaded.pending->claimBody != pending.claimBody ||
                loaded.pending->pairingId != pending.pairingId ||
                loaded.pending->serverNonce != pending.serverNonce ||
                !sameIdentity(loaded.pending->identity, pending.identity) ||
                !isValidDeviceIdentityMaterial(loaded.pending->identity)) return std::nullopt;
            const auto fresh = createDeviceProof(loaded.pending->identity, {
                .httpMethod = method, .targetUri = uri, .proofId = requestIds_.nextUuid(),
                .issuedAtUnixSeconds = clock_.unixSeconds(), .nonce = nonce,
            });
            return fresh.created() ? std::optional<std::string>{fresh.compactJwt} : std::nullopt;
        } catch (...) { return std::nullopt; }
    };
}

PairingLifecycleResult PairingLifecycle::adoptVerifiedCompletion(
    PendingPairingRecord pending)
{
    if (pendingExpired(pending, clock_.unixSeconds())) {
        return failure(PairingLifecycleError::PendingPairingExpired);
    }
    if (!pending.verifiedCompletion) {
        return failure(PairingLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse);
    }
    auto accepted = acceptPairingCompletionReceipt(trust_,
        pending.verifiedCompletion->pairingReceipt, pending.identity,
        pending.pairingId, pending.challengeId,
        pending.completionIdempotencyKey,
        pending.verifiedCompletion->enrollment,
        SignedEnvelopeMode::AuthenticatedCache, true);
    if (!accepted.accepted()) {
        return failure(PairingLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse,
            PendingPairingStoreError::None,
            DeviceCredentialStoreError::None,
            ProfileLifecycleError::None,
            accepted.trustError);
    }
    auto existingCredentials = credentialStore_.load();
    if (existingCredentials.loaded() &&
        !sameRecoveredCredentials(*existingCredentials.credentials,
            pending)) {
        return failure(PairingLifecycleError::ExistingCredentials);
    }
    if (!existingCredentials.loaded() &&
        existingCredentials.error != DeviceCredentialStoreError::NotFound) {
        return failure(PairingLifecycleError::CredentialStoreFailure,
            ClientApiError::None, PendingPairingStoreError::None,
            existingCredentials.error);
    }
    auto adopted = adoptEnrollmentCompletion(
        std::move(pending.identity),
        std::move(pending.verifiedCompletion->enrollment),
        clock_.unixSeconds(),
        configuration_.maximumAccessTokenLifetimeSeconds,
        configuration_.maximumPendingPairingRetrySeconds,
        credentialStore_,
        profileLifecycle_);
    if (!adopted.adopted()) {
        if (adopted.error ==
            EnrollmentCompletionAdoptionError::CredentialStoreFailure) {
            return failure(PairingLifecycleError::CredentialStoreFailure,
                ClientApiError::None, PendingPairingStoreError::None,
                adopted.credentialStoreError);
        }
        if (adopted.error ==
            EnrollmentCompletionAdoptionError::ProfileFailure) {
            return failure(PairingLifecycleError::ProfileFailure,
                ClientApiError::None, PendingPairingStoreError::None,
                DeviceCredentialStoreError::None,
                adopted.profileError);
        }
        return failure(PairingLifecycleError::InvalidApiResponse,
            ClientApiError::InvalidResponse);
    }
    const auto cleared = pendingPairingStore_.clear(
        pending.claimIdempotencyKey, pending.completionIdempotencyKey);
    if (cleared != PendingPairingClearDecision::Cleared &&
        cleared != PendingPairingClearDecision::NotFound) {
        return {
            .error = PairingLifecycleError::PendingPairingStoreFailure,
            .pendingClearDecision = cleared,
        };
    }
    return {
        .manifest = std::move(adopted.manifest),
        .snapshot = PairingSnapshot{
            .state = adopted.accessTokenUsable
                ? PairingLifecycleState::PairedOnline
                : PairingLifecycleState::PairedOffline,
            .pairingId = pending.pairingId,
            .challengeId = pending.challengeId,
            .fingerprint = pending.fingerprint,
            .expiresAtUnixSeconds = pending.pairingExpiresAtUnixSeconds,
        },
    };
}

ClientRequestContext PairingLifecycle::mutationContext()
{
    return {
        .requestId = requestIds_.nextUuid(),
        .idempotencyKey = requestIds_.nextUuid(),
    };
}

ClientRequestContext PairingLifecycle::readContext()
{
    return {.requestId = requestIds_.nextUuid()};
}

std::string PairingLifecycle::target(const std::string_view path) const
{
    return configuration_.apiBaseUrl + std::string(path);
}

PairingLifecycleResult PairingLifecycle::failure(
    const PairingLifecycleError error,
    const ClientApiError apiError,
    const PendingPairingStoreError pendingStoreError,
    const DeviceCredentialStoreError credentialStoreError,
    const ProfileLifecycleError profileError,
    const SignedPolicyError trustError)
{
    return {
        .error = error,
        .apiError = apiError,
        .pendingStoreError = pendingStoreError,
        .credentialStoreError = credentialStoreError,
        .profileError = profileError,
        .trustError = trustError,
    };
}

std::string_view pairingLifecycleStateCode(
    const PairingLifecycleState state) noexcept
{
    switch (state) {
    case PairingLifecycleState::Unpaired:
        return "unpaired";
    case PairingLifecycleState::ClaimPrepared:
        return "claim_prepared";
    case PairingLifecycleState::Claimed:
        return "claimed";
    case PairingLifecycleState::Approved:
        return "approved";
    case PairingLifecycleState::CompletionPending:
        return "completion_pending";
    case PairingLifecycleState::Blocked:
        return "blocked";
    case PairingLifecycleState::PairedOnline:
        return "paired_online";
    case PairingLifecycleState::PairedOffline:
        return "paired_offline";
    case PairingLifecycleState::RecoveryRequired:
        return "recovery_required";
    }
    return "unknown";
}

std::string_view pairingLifecycleErrorCode(
    const PairingLifecycleError error) noexcept
{
    switch (error) {
    case PairingLifecycleError::None:
        return "none";
    case PairingLifecycleError::InvalidInput:
        return "invalid_input";
    case PairingLifecycleError::ExistingCredentials:
        return "existing_credentials";
    case PairingLifecycleError::IdentityFailure:
        return "identity_failure";
    case PairingLifecycleError::RequestIdentityFailure:
        return "request_identity_failure";
    case PairingLifecycleError::ProofFailure:
        return "proof_failure";
    case PairingLifecycleError::ApiFailure:
        return "api_failure";
    case PairingLifecycleError::InvalidApiResponse:
        return "invalid_api_response";
    case PairingLifecycleError::PendingPairingStoreFailure:
        return "pending_pairing_store_failure";
    case PairingLifecycleError::NoPendingPairing:
        return "no_pending_pairing";
    case PairingLifecycleError::PendingPairingExpired:
        return "pending_pairing_expired";
    case PairingLifecycleError::CredentialStoreFailure:
        return "credential_store_failure";
    case PairingLifecycleError::ProfileFailure:
        return "profile_failure";
    }
    return "unknown";
}

} // namespace devour::client
