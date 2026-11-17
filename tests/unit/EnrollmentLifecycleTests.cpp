#include "client/ClientApi.h"
#include "client/ClientEncoding.h"
#include "client/ClientControlOperationJournal.h"
#include "client/ClientControlOperationRecordCodec.h"
#include "client/ClientRuntime.h"
#include "client/DeviceCredentialStore.h"
#include "client/EnrollmentLifecycle.h"
#include "client/PendingEnrollmentRecordCodec.h"
#include "client/PendingEnrollmentStore.h"
#include "client/ProfileLifecycle.h"
#include "profile/ProfileManifest.h"
#include "profile/SecretBytes.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::client::AuthorizedDeviceCredentialClear;
using devour::client::CatalogFetchResponse;
using devour::client::ClientApiError;
using devour::client::ClientApiResult;
using devour::client::ClientControlOperation;
using devour::client::ClientControlOperationJournalError;
using devour::client::ClientControlOperationLoad;
using devour::client::ClientControlOperationPhase;
using devour::client::ClientControlOperationRecord;
using devour::client::ClientControlOperationResetDecision;
using devour::client::ClientRequestContext;
using devour::client::ClientApiRequestControl;
using devour::client::DiagnosticsSubmitResponse;
using devour::client::ClientSignedResource;
using devour::client::SignedResourceResponse;
using devour::client::DeviceCredentialClearDecision;
using devour::client::DeviceCredentialLoad;
using devour::client::DeviceCredentialStoreError;
using devour::client::EnrollmentChallenge;
using devour::client::EnrollmentChallengeRequest;
using devour::client::EnrollmentCompletion;
using devour::client::EnrollmentLifecycle;
using devour::client::EnrollmentLifecycleConfiguration;
using devour::client::EnrollmentLifecycleError;
using devour::client::EnrollmentLifecycleResult;
using devour::client::EnrollmentState;
using devour::client::EnrolledDeviceCredentials;
using devour::client::IClientApi;
using devour::client::IClientControlOperationJournal;
using devour::client::IClientClock;
using devour::client::IDeviceCredentialStore;
using devour::client::IProfileLifecycle;
using devour::client::IRequestIdGenerator;
using devour::client::IPendingEnrollmentStore;
using devour::client::PendingEnrollmentClearDecision;
using devour::client::PendingEnrollmentCompletion;
using devour::client::PendingEnrollmentLoad;
using devour::client::PendingEnrollmentResetDecision;
using devour::client::PendingEnrollmentStoreError;
using devour::client::ProfileFetchResponse;
using devour::client::ProfileFetchStatus;
using devour::client::ProfileLifecycleError;
using devour::client::ProfileLifecycleResult;
using devour::client::ReconcileResponse;
using devour::client::RevokeResponse;
using devour::client::SessionTokens;

constexpr std::string_view DeviceId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view OtherDeviceId =
    "99999999-9999-4999-8999-999999999999";
constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view RefreshFamilyId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view ChallengeId =
    "33333333-3333-4333-8333-333333333333";
constexpr std::string_view RevokeOperationId =
    "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::int64_t Now = 1785134400;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::uint8_t> bytes(
    const std::string_view value)
{
    return std::vector<std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(value.data()),
        reinterpret_cast<const std::uint8_t*>(
            value.data() + value.size()));
}

devour::profile::SecretBytes secret(const std::string_view value)
{
    return devour::profile::SecretBytes(bytes(value));
}

devour::client::DeviceIdentityMaterial cloneIdentity(
    const devour::client::DeviceIdentityMaterial& source)
{
    return {
        .signingPublicKey = source.signingPublicKey,
        .signingPrivateKey = devour::profile::SecretBytes(
            std::vector<std::uint8_t>(
                source.signingPrivateKey.bytes().begin(),
                source.signingPrivateKey.bytes().end())),
        .encryptionPublicKey = source.encryptionPublicKey,
        .encryptionPrivateKey = devour::profile::SecretBytes(
            std::vector<std::uint8_t>(
                source.encryptionPrivateKey.bytes().begin(),
                source.encryptionPrivateKey.bytes().end())),
        .encryptionKeyOwner = source.encryptionKeyOwner,
        .encryptionKeyId = source.encryptionKeyId,
    };
}

EnrolledDeviceCredentials cloneCredentials(
    const EnrolledDeviceCredentials& source)
{
    return {
        .identity = cloneIdentity(source.identity),
        .deviceId = source.deviceId,
        .profileId = source.profileId,
        .refreshFamilyId = source.refreshFamilyId,
        .refreshCredential = devour::profile::SecretBytes(
            std::vector<std::uint8_t>(
                source.refreshCredential.bytes().begin(),
                source.refreshCredential.bytes().end())),
    };
}

PendingEnrollmentCompletion clonePendingEnrollment(
    const PendingEnrollmentCompletion& source)
{
    return {
        .identity = cloneIdentity(source.identity),
        .idempotencyKey = source.idempotencyKey,
        .challengeId = source.challengeId,
        .challengeNonce = source.challengeNonce,
        .retryUntilUnixSeconds = source.retryUntilUnixSeconds,
        .apiOrigin = source.apiOrigin,
        .accessKeyId = source.accessKeyId,
    };
}

devour::profile::SecretBytes cloneSecret(
    const devour::profile::SecretBytes& source)
{
    return devour::profile::SecretBytes(
        std::vector<std::uint8_t>(
            source.bytes().begin(), source.bytes().end()));
}

ClientControlOperationRecord cloneControlOperation(
    const ClientControlOperationRecord& source)
{
    return {
        .operation = source.operation,
        .phase = source.phase,
        .idempotencyKey = source.idempotencyKey,
        .deviceId = source.deviceId,
        .profileId = source.profileId,
        .refreshFamilyId = source.refreshFamilyId,
        .signingPublicKey = source.signingPublicKey,
        .encryptionKeyId = source.encryptionKeyId,
        .reconcileReason = source.reconcileReason,
        .lastAcceptedVersion = source.lastAcceptedVersion,
        .retryUntilUnixSeconds = source.retryUntilUnixSeconds,
        .requestCredential = cloneSecret(
            source.requestCredential),
        .requestCredentialExpiresAtUnixSeconds =
            source.requestCredentialExpiresAtUnixSeconds,
        .responseAccessToken = cloneSecret(
            source.responseAccessToken),
        .responseAccessExpiresAtUnixSeconds =
            source.responseAccessExpiresAtUnixSeconds,
        .responseRefreshCredential = cloneSecret(
            source.responseRefreshCredential),
        .responseRefreshFamilyId =
            source.responseRefreshFamilyId,
        .lifecycleOperationId =
            source.lifecycleOperationId,
        .continuation = source.continuation,
    };
}

class FixedClock final : public IClientClock {
public:
    [[nodiscard]] std::int64_t unixSeconds() const noexcept override
    {
        return current;
    }

    std::int64_t current{Now};
};

class DeterministicIds final : public IRequestIdGenerator {
public:
    [[nodiscard]] std::string nextUuid() override
    {
        ++counter;
        std::array<char, 37> value{
            '0', '0', '0', '0', '0', '0', '0', '0', '-',
            '0', '0', '0', '0', '-',
            '4', '0', '0', '0', '-',
            '8', '0', '0', '0', '-',
            '0', '0', '0', '0', '0', '0', '0', '0', '0', '0',
            '0', '0', '\0',
        };
        constexpr std::array<char, 16> hex{
            '0', '1', '2', '3', '4', '5', '6', '7',
            '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
        };
        value[35] = hex[counter & 0x0fU];
        value[34] = hex[(counter >> 4U) & 0x0fU];
        return value.data();
    }

    std::size_t counter{0};
};

class InMemoryCredentialStore final
    : public IDeviceCredentialStore {
public:
    [[nodiscard]] DeviceCredentialStoreError save(
        const EnrolledDeviceCredentials& credentials) override
    {
        ++saveCalls;
        if (failSave) {
            return DeviceCredentialStoreError::StorageFailure;
        }
        record = cloneCredentials(credentials);
        return DeviceCredentialStoreError::None;
    }

    [[nodiscard]] DeviceCredentialLoad load() override
    {
        ++loadCalls;
        if (loadError != DeviceCredentialStoreError::None) {
            return {.error = loadError};
        }
        if (failLoad) {
            return {.error =
                        DeviceCredentialStoreError::StorageFailure};
        }
        if (!record) {
            return {.error = DeviceCredentialStoreError::NotFound};
        }
        return {
            .credentials = cloneCredentials(*record),
            .error = DeviceCredentialStoreError::None,
        };
    }

    [[nodiscard]] DeviceCredentialClearDecision clearAuthorized(
        const AuthorizedDeviceCredentialClear& request) override
    {
        ++clearCalls;
        lastClearOperation = request.lifecycleOperationId;
        if (failClear) {
            return DeviceCredentialClearDecision::Failure;
        }
        if (!record) {
            return DeviceCredentialClearDecision::NotFound;
        }
        if (record->deviceId != request.expectedDeviceId) {
            return DeviceCredentialClearDecision::DeviceMismatch;
        }
        record.reset();
        return DeviceCredentialClearDecision::Cleared;
    }

    bool failSave{false};
    bool failLoad{false};
    bool failClear{false};
    DeviceCredentialStoreError loadError{DeviceCredentialStoreError::None};
    std::size_t saveCalls{0};
    std::size_t loadCalls{0};
    std::size_t clearCalls{0};
    std::string lastClearOperation;
    std::optional<EnrolledDeviceCredentials> record;
};

class InMemoryPendingEnrollmentStore final
    : public IPendingEnrollmentStore {
public:
    [[nodiscard]] PendingEnrollmentStoreError save(
        const PendingEnrollmentCompletion& pending) override
    {
        ++saveCalls;
        if (failSave) {
            return PendingEnrollmentStoreError::StorageFailure;
        }
        record = clonePendingEnrollment(pending);
        return PendingEnrollmentStoreError::None;
    }

    [[nodiscard]] PendingEnrollmentLoad load() override
    {
        ++loadCalls;
        if (failLoad) {
            return {
                .error = PendingEnrollmentStoreError::StorageFailure,
            };
        }
        if (!record) {
            return {.error = PendingEnrollmentStoreError::NotFound};
        }
        return {
            .pending = clonePendingEnrollment(*record),
            .error = PendingEnrollmentStoreError::None,
        };
    }

    [[nodiscard]] PendingEnrollmentClearDecision clear() override
    {
        ++clearCalls;
        if (failClear) {
            return PendingEnrollmentClearDecision::Failure;
        }
        if (!record) {
            return PendingEnrollmentClearDecision::NotFound;
        }
        record.reset();
        return PendingEnrollmentClearDecision::Cleared;
    }

    [[nodiscard]] PendingEnrollmentResetDecision resetAuthorized(
        const devour::client::AuthorizedPendingEnrollmentReset&
            request) override
    {
        ++resetCalls;
        if (failReset) {
            return PendingEnrollmentResetDecision::Failure;
        }
        if (!devour::profile::storage::isCanonicalUuid(
                request.expectedIdempotencyKey) ||
            !devour::profile::storage::isCanonicalUuid(
                request.expectedChallengeId) ||
            !devour::profile::storage::isCanonicalUuid(
                request.lifecycleOperationId)) {
            return PendingEnrollmentResetDecision::InvalidRequest;
        }
        if (!record.has_value()) {
            return PendingEnrollmentResetDecision::NotFound;
        }
        if (record->idempotencyKey !=
                request.expectedIdempotencyKey ||
            record->challengeId != request.expectedChallengeId) {
            return PendingEnrollmentResetDecision::PendingMismatch;
        }
        record.reset();
        return PendingEnrollmentResetDecision::Reset;
    }

    bool failSave{false};
    bool failLoad{false};
    bool failClear{false};
    bool failReset{false};
    std::size_t saveCalls{0};
    std::size_t loadCalls{0};
    std::size_t clearCalls{0};
    std::size_t resetCalls{0};
    std::optional<PendingEnrollmentCompletion> record;
};

class InMemoryControlOperationJournal final
    : public IClientControlOperationJournal {
public:
    [[nodiscard]] ClientControlOperationJournalError replaceForContinuation(
        const ClientControlOperationRecord& expected,
        const ClientControlOperationRecord& replacement) override
    {
        ++replaceCalls;
        if (failReplace || (failReplaceAt != 0U && replaceCalls == failReplaceAt))
            return ClientControlOperationJournalError::StorageFailure;
        if (!devour::client::client_control_record::isValidContinuationTransition(expected, replacement))
            return ClientControlOperationJournalError::InvalidTransition;
        if (!record) return ClientControlOperationJournalError::NotFound;
        if (devour::client::client_control_record::sameRecord(*record, replacement))
            return ClientControlOperationJournalError::None;
        if (!devour::client::client_control_record::sameRecord(*record, expected))
            return ClientControlOperationJournalError::Conflict;
        record = cloneControlOperation(replacement);
        return ClientControlOperationJournalError::None;
    }

    [[nodiscard]] ClientControlOperationJournalError prepare(
        const ClientControlOperationRecord& pending) override
    {
        ++prepareCalls;
        if (failPrepare) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        if (!devour::client::
                isValidClientControlOperationRecord(pending) ||
            pending.phase !=
                ClientControlOperationPhase::Prepared) {
            return ClientControlOperationJournalError::InvalidRecord;
        }
        if (record.has_value()) {
            return record->idempotencyKey ==
                        pending.idempotencyKey &&
                    record->operation == pending.operation
                ? ClientControlOperationJournalError::None
                : ClientControlOperationJournalError::Conflict;
        }
        record = cloneControlOperation(pending);
        return ClientControlOperationJournalError::None;
    }

    [[nodiscard]] ClientControlOperationJournalError
    markRefreshApplied(
        const std::string_view idempotencyKey,
        const devour::client::SessionTokens& response) override
    {
        ++markCalls;
        if (failMark) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        if (!record.has_value()) {
            return ClientControlOperationJournalError::NotFound;
        }
        if (record->idempotencyKey != idempotencyKey ||
            record->operation !=
                ClientControlOperation::RefreshSession) {
            return ClientControlOperationJournalError::
                OperationMismatch;
        }
        record->phase = ClientControlOperationPhase::Applied;
        record->responseAccessToken =
            cloneSecret(response.accessToken);
        record->responseAccessExpiresAtUnixSeconds =
            response.accessExpiresAtUnixSeconds;
        record->responseRefreshCredential =
            cloneSecret(response.refreshCredential);
        record->responseRefreshFamilyId =
            response.refreshFamilyId;
        return ClientControlOperationJournalError::None;
    }

    [[nodiscard]] ClientControlOperationJournalError
    markMutationApplied(
        const std::string_view idempotencyKey,
        const std::string_view lifecycleOperationId) override
    {
        ++markCalls;
        if (failMark) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        if (!record.has_value()) {
            return ClientControlOperationJournalError::NotFound;
        }
        if (record->idempotencyKey != idempotencyKey ||
            record->operation ==
                ClientControlOperation::RefreshSession) {
            return ClientControlOperationJournalError::
                OperationMismatch;
        }
        record->phase = ClientControlOperationPhase::Applied;
        record->lifecycleOperationId =
            std::string(lifecycleOperationId);
        return ClientControlOperationJournalError::None;
    }

    [[nodiscard]] ClientControlOperationLoad load() override
    {
        ++loadCalls;
        if (failLoad) {
            return {
                .error =
                    ClientControlOperationJournalError::StorageFailure,
            };
        }
        if (!record.has_value()) {
            return {
                .error =
                    ClientControlOperationJournalError::NotFound,
            };
        }
        return {
            .record = cloneControlOperation(*record),
            .error = ClientControlOperationJournalError::None,
        };
    }

    [[nodiscard]] ClientControlOperationJournalError clear(
        const std::string_view idempotencyKey) override
    {
        ++clearCalls;
        if (failClear) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        if (!record.has_value()) {
            return ClientControlOperationJournalError::NotFound;
        }
        if (record->idempotencyKey != idempotencyKey) {
            return ClientControlOperationJournalError::
                OperationMismatch;
        }
        if (record->continuation)
            return ClientControlOperationJournalError::InvalidTransition;
        record.reset();
        return ClientControlOperationJournalError::None;
    }

    [[nodiscard]] ClientControlOperationResetDecision
    resetAuthorized(
        const devour::client::
            AuthorizedClientControlOperationReset& request) override
    {
        ++resetCalls;
        if (failReset) {
            return ClientControlOperationResetDecision::Failure;
        }
        if (!devour::profile::storage::isCanonicalUuid(
                request.expectedIdempotencyKey) ||
            !devour::profile::storage::isCanonicalUuid(
                request.expectedDeviceId) ||
            !devour::profile::storage::isCanonicalUuid(
                request.lifecycleOperationId)) {
            return ClientControlOperationResetDecision::InvalidRequest;
        }
        if (!record.has_value()) {
            return ClientControlOperationResetDecision::NotFound;
        }
        if (record->idempotencyKey !=
                request.expectedIdempotencyKey ||
            record->deviceId != request.expectedDeviceId) {
            return ClientControlOperationResetDecision::
                OperationMismatch;
        }
        record.reset();
        return ClientControlOperationResetDecision::Reset;
    }

    bool failPrepare{false};
    bool failLoad{false};
    bool failMark{false};
    bool failClear{false};
    bool failReset{false};
    bool failReplace{false};
    std::size_t failReplaceAt{0U};
    std::size_t replaceCalls{0U};
    std::size_t prepareCalls{0};
    std::size_t loadCalls{0};
    std::size_t markCalls{0};
    std::size_t clearCalls{0};
    std::size_t resetCalls{0};
    std::optional<ClientControlOperationRecord> record;
};

class FakeProfileLifecycle final : public IProfileLifecycle {
public:
    [[nodiscard]] ProfileLifecycleResult install(
        const std::string_view deviceId,
        const std::string_view profileId,
        const std::string_view encryptionKeyId,
        const std::string_view signedManifest) override
    {
        ++installCalls;
        lastDeviceId = deviceId;
        lastProfileId = profileId;
        lastEncryptionKeyId = encryptionKeyId;
        if (failInstall || (signedManifest != "signed-manifest-v1" &&
                            signedManifest != "signed-manifest-v2")) {
            return {.error = ProfileLifecycleError::TrustRejected};
        }
        cachedManifest = true;
        cachedVersion = signedManifest == "signed-manifest-v2" ? 43U : 42U;
        return acceptedManifest(deviceId, profileId, cachedVersion);
    }

    [[nodiscard]] ProfileLifecycleResult load(
        const std::string_view deviceId,
        const std::string_view profileId,
        const std::string_view encryptionKeyId) override
    {
        ++loadCalls;
        lastDeviceId = deviceId;
        lastProfileId = profileId;
        lastEncryptionKeyId = encryptionKeyId;
        if (failLoad || !cachedManifest) {
            return {.error = ProfileLifecycleError::CacheFailure};
        }
        return acceptedManifest(deviceId, profileId, cachedVersion);
    }

    [[nodiscard]] ProfileLifecycleError clearAuthorized(
        const std::string_view profileId,
        const std::string_view lifecycleOperationId) override
    {
        ++clearCalls;
        lastProfileId = profileId;
        lastClearOperation = lifecycleOperationId;
        if (failClear) {
            return ProfileLifecycleError::ResetFailure;
        }
        cachedManifest = false;
        return ProfileLifecycleError::None;
    }

    static ProfileLifecycleResult acceptedManifest(
        const std::string_view deviceId,
        const std::string_view profileId,
        const std::uint64_t version = 42U)
    {
        devour::profile::ProfileManifest manifest;
        manifest.deviceId = deviceId;
        manifest.profileId = profileId;
        manifest.version = version;
        return {.manifest = std::move(manifest)};
    }

    bool failInstall{false};
    bool failLoad{false};
    bool failClear{false};
    bool cachedManifest{false};
    std::uint64_t cachedVersion{42U};
    std::size_t installCalls{0};
    std::size_t loadCalls{0};
    std::size_t clearCalls{0};
    std::string lastDeviceId;
    std::string lastProfileId;
    std::string lastEncryptionKeyId;
    std::string lastClearOperation;
};

class FakeClientApi final : public IClientApi {
public:
    [[nodiscard]] ClientApiResult<CatalogFetchResponse>
    fetchCatalog(const ClientRequestContext& context) override
    {
        if (!validReadContext(context)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        return {
            .value =
                CatalogFetchResponse{
                    .signedCatalog = "{\"schema\":1}",
                },
        };
    }

    [[nodiscard]] ClientApiResult<EnrollmentChallenge>
    createEnrollmentChallenge(
        const ClientRequestContext& context,
        const EnrollmentChallengeRequest& request) override
    {
        ++challengeCalls;
        const bool codeAuthorization = !request.enrollmentCode.empty() &&
            request.accessKeyId.empty() && request.accessKeyProof.empty();
        const bool accessKeyAuthorization = request.enrollmentCode.empty() &&
            devour::client::isValidAccessKeyId(request.accessKeyId) &&
            std::count(request.accessKeyProof.begin(),
                request.accessKeyProof.end(), '.') == 2;
        if (!validMutationContext(context) ||
            (!codeAuthorization && !accessKeyAuthorization)) {
            return {.error = ClientApiError::InvalidRequest};
        }
        if (inspectChallenge) inspectChallenge(context, request);
        if (challengeError != ClientApiError::None) {
            return {.error = challengeError, .retryAfter = retryAfter};
        }
        signingPublicKey = request.signingPublicKey;
        encryptionPublicKey = request.encryptionPublicKey;
        encryptionKeyId = request.encryptionKeyId;
        return {
            .value =
                EnrollmentChallenge{
                    .challengeId = invalidChallengeId
                        ? "not-a-uuid"
                        : std::string(ChallengeId),
                    .nonce = "server_nonce_1234567890",
                    .expiresAtUnixSeconds =
                        expiredChallenge ? Now - 1 : Now + 300,
                    .serverTimeUnixSeconds = skewedServerTime
                        ? Now + 3600
                        : Now,
                },
        };
    }

    [[nodiscard]] ClientApiResult<EnrollmentCompletion>
    completeEnrollment(
        const ClientRequestContext& context,
        const std::string_view challengeId,
        const std::string_view dpopProof) override
    {
        ++completeCalls;
        completeContexts.push_back(context);
        if (completionCommitted) {
            if (validMutationContext(context) &&
                context.idempotencyKey == completionIdempotencyKey &&
                challengeId == ChallengeId &&
                dpopProof != completionProof &&
                acceptProof(dpopProof)) {
                ++completionReplays;
                replayRequestId = context.requestId;
                replayProof = dpopProof;
                if (completionReplayError != ClientApiError::None)
                    return {.error = completionReplayError, .retryAfter = retryAfter};
                return completionResponse();
            }
            return {.error = ClientApiError::Conflict};
        }
        if (!validMutationContext(context) ||
            challengeId != ChallengeId ||
            !acceptProof(dpopProof)) {
            return {.error = ClientApiError::ReplayRejected};
        }
        if (completeError != ClientApiError::None) {
            if (completeCommitsBeforeError) {
                commitCompletion(context, dpopProof);
            }
            return {.error = completeError, .retryAfter = retryAfter};
        }
        commitCompletion(context, dpopProof);
        return completionResponse();
    }

    void commitCompletion(
        const ClientRequestContext& context,
        const std::string_view dpopProof)
    {
        completionCommitted = true;
        completionRequestId = context.requestId;
        completionIdempotencyKey = context.idempotencyKey;
        completionProof = dpopProof;
        currentRefresh = bytes(
            "refresh-credential-generation-one-000000000000");
        currentAccess =
            bytes("access-token-generation-one-000000000000000");
    }

    [[nodiscard]] ClientApiResult<EnrollmentCompletion>
    completionResponse() const
    {
        return {
            .value =
                EnrollmentCompletion{
                    .deviceId = wrongDeviceId
                        ? std::string(OtherDeviceId)
                        : std::string(DeviceId),
                    .profileId = std::string(ProfileId),
                    .encryptionKeyId = wrongEncryptionKeyId
                        ? "x25519-wrong-key-id"
                        : encryptionKeyId,
                    .session =
                        SessionTokens{
                            .accessToken =
                                devour::profile::SecretBytes(
                                    currentAccess),
                            .accessExpiresAtUnixSeconds = completionAccessExpiresAtUnixSeconds,
                            .refreshCredential =
                                devour::profile::SecretBytes(
                                    currentRefresh),
                            .refreshFamilyId =
                                std::string(RefreshFamilyId),
                            .serverTimeUnixSeconds = sessionServerTimeUnixSeconds,
                            .localAccessLeaseSeconds = sessionLocalAccessLeaseSeconds,
                        },
                    .signedManifest = "signed-manifest-v1",
                },
        };
    }

    [[nodiscard]] ClientApiResult<SessionTokens> refreshSession(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> refreshCredential,
        std::string_view dpopProof) override
    {
        ++refreshCalls;
        refreshContexts.push_back(context);
        std::optional<std::string> retryProof;
        if (retryControlOverHttps) {
            retryProof = retryControlProof(context, {}, dpopProof);
            if (!retryProof) return {.error = ClientApiError::TransportFailure};
            dpopProof = *retryProof;
        }
        if (revoked) {
            return {.error = ClientApiError::Revoked};
        }
        if (refreshCommitted) {
            if (validMutationContext(context) &&
                context.idempotencyKey ==
                    refreshIdempotencyKey &&
                deviceId == DeviceId &&
                std::ranges::equal(
                    refreshCredential, originalRefresh) &&
                dpopProof != refreshProof &&
                acceptProof(dpopProof)) {
                ++refreshReplays;
                refreshReplayRequestId = context.requestId;
                refreshReplayProof = dpopProof;
                if (refreshReplayError != ClientApiError::None)
                    return {.error = refreshReplayError, .retryAfter = retryAfter};
                return refreshResponse();
            }
            if (!std::ranges::equal(
                    refreshCredential, currentRefresh)) {
                ++refreshReuseRejections;
                return {.error = ClientApiError::ReplayRejected};
            }
            refreshCommitted = false;
        }
        if (!validMutationContext(context) ||
            deviceId != DeviceId || !acceptProof(dpopProof)) {
            return {.error = ClientApiError::ReplayRejected};
        }
        if (refreshError != ClientApiError::None) {
            if (refreshCommitsBeforeError) {
                commitRefresh(context, dpopProof);
            }
            return {.error = refreshError, .retryAfter = retryAfter};
        }
        if (!std::ranges::equal(
                refreshCredential, currentRefresh)) {
            ++refreshReuseRejections;
            return {.error = ClientApiError::ReplayRejected};
        }
        commitRefresh(context, dpopProof);
        return refreshResponse();
    }

    void commitRefresh(
        const ClientRequestContext& context,
        const std::string_view dpopProof)
    {
        refreshCommitted = true;
        currentAccessExpiresAtUnixSeconds = responseNow + 1200;
        refreshRequestId = context.requestId;
        refreshIdempotencyKey = context.idempotencyKey;
        refreshProof = dpopProof;
        originalRefresh = currentRefresh;
        currentRefresh = bytes(
            "refresh-credential-generation-two-000000000000");
        currentAccess =
            bytes("access-token-generation-two-000000000000000");
    }

    [[nodiscard]] ClientApiResult<SessionTokens>
    refreshResponse() const
    {
        return {
            .value =
                SessionTokens{
                    .accessToken =
                        devour::profile::SecretBytes(currentAccess),
                    .accessExpiresAtUnixSeconds = currentAccessExpiresAtUnixSeconds,
                    .refreshCredential =
                        devour::profile::SecretBytes(currentRefresh),
                    .refreshFamilyId =
                        wrongRefreshFamily
                        ? "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
                        : std::string(RefreshFamilyId),
                    .serverTimeUnixSeconds = sessionServerTimeUnixSeconds,
                    .localAccessLeaseSeconds = sessionLocalAccessLeaseSeconds,
                },
        };
    }

    [[nodiscard]] ClientApiResult<ProfileFetchResponse>
    fetchProfile(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof,
        const std::string_view etag) override
    {
        ++fetchCalls;
        fetchContexts.push_back(context);
        fetchEtags.emplace_back(etag);
        if (!validReadContext(context) || revoked ||
            deviceId != DeviceId ||
            !std::ranges::equal(accessToken, currentAccess) ||
            !acceptProof(dpopProof)) {
            return {.error = ClientApiError::Unauthorized};
        }
        if (context.requiredProfileVersion.has_value()) {
            if (etag.empty()) {
                return {.error = ClientApiError::InvalidRequest};
            }
            if (!returnStaleRenewal && !forceNotModified &&
                (renewalError == ClientApiError::None ||
                 renewalCommitsBeforeError)) {
                if (!profileRenewed) {
                    ++renewalIssuances;
                    profileRenewed = true;
                }
            }
            if (renewalError != ClientApiError::None) {
                return {.error = renewalError, .retryAfter = retryAfter};
            }
            if (!forceNotModified) {
                return {
                    .value = ProfileFetchResponse{
                        .status = ProfileFetchStatus::Modified,
                        .etag = profileRenewed ? "\"profile-v2\"" : "\"profile-v1\"",
                        .signedManifest = profileRenewed
                            ? "signed-manifest-v2" : "signed-manifest-v1",
                    },
                };
            }
        } else if (profileRenewed) {
            return {
                .value = ProfileFetchResponse{
                    .status = ProfileFetchStatus::Modified,
                    .etag = "\"profile-v2\"",
                    .signedManifest = "signed-manifest-v2",
                },
            };
        }
        if (forceNotModified || etag == "\"profile-v1\"") {
            return {
                .value =
                    ProfileFetchResponse{
                        .status = ProfileFetchStatus::NotModified,
                        .etag = omitNotModifiedEtag
                            ? ""
                            : "\"profile-v1\"",
                        .signedManifest = bodyOnNotModified
                            ? "signed-manifest-v1"
                            : "",
                    },
            };
        }
        return {
            .value =
                ProfileFetchResponse{
                    .status = ProfileFetchStatus::Modified,
                    .etag = invalidProfileEtag
                        ? "\"profile\r\ninjected\""
                        : "\"profile-v1\"",
                    .signedManifest = invalidProfileResponse
                        ? ""
                        : "signed-manifest-v1",
                },
        };
    }

    [[nodiscard]] ClientApiResult<SignedResourceResponse> fetchSignedResource(
        const ClientRequestContext& context, const ClientSignedResource resource,
        const std::string_view deviceId, const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof, const std::string_view etag,
        const std::string_view locale) override
    {
        ++signedResourceCalls;
        signedResourceContexts.push_back(context);
        signedResourceProofs.emplace_back(dpopProof);
        signedResourceKinds.push_back(resource);
        signedResourceEtags.emplace_back(etag);
        signedResourceLocales.emplace_back(locale);
        if (!validReadContext(context) || revoked || deviceId != DeviceId ||
            !std::ranges::equal(accessToken, currentAccess) || !acceptProof(dpopProof)) {
            return {.error = ClientApiError::Unauthorized};
        }
        if (signedResourceError != ClientApiError::None) {
            return {.error = signedResourceError};
        }
        return {.value = SignedResourceResponse{.available = true,
            .status = ProfileFetchStatus::Modified,
            .etag = "\"" + std::string(64U, 'a') + "\"", .document = "unverified-signed-metadata"}};
    }

    [[nodiscard]] ClientApiResult<DiagnosticsSubmitResponse> submitDiagnostics(
        const ClientRequestContext& context, const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken, const std::string_view dpopProof,
        const std::string_view canonicalPackage, const ClientApiRequestControl& control) override
    {
        ++diagnosticsCalls;
        diagnosticsContexts.push_back(context);
        diagnosticsProofs.emplace_back(dpopProof);
        diagnosticsBodies.emplace_back(canonicalPackage);
        diagnosticsTokens.emplace_back(accessToken.begin(), accessToken.end());
        diagnosticsControls.push_back(control);
        if (!devour::profile::storage::isCanonicalUuid(context.requestId) ||
            !devour::client::isValidDiagnosticsSubmission(canonicalPackage, context.idempotencyKey) ||
            context.requiredProfileVersion.has_value() || revoked || deviceId != DeviceId ||
            !std::ranges::equal(accessToken, currentAccess) || !acceptProof(dpopProof)) {
            return {.error = ClientApiError::Unauthorized};
        }
        if (beforeDiagnosticsResponse) beforeDiagnosticsResponse();
        if (diagnosticsError != ClientApiError::None) return {.error = diagnosticsError};
        return {.value = DiagnosticsSubmitResponse{.available = true,
            .signedReceipt = "unverified-diagnostics-receipt"}};
    }

    [[nodiscard]] ClientApiResult<ReconcileResponse>
    reconcileProfile(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::string_view profileId,
        const devour::client::ReconcileReason reason,
        const std::uint64_t lastAcceptedVersion,
        const std::span<const std::uint8_t> accessToken,
        const std::string_view dpopProof) override
    {
        ++reconcileCalls;
        if (reconcileCommitted) {
            if (validMutationContext(context) &&
                context.idempotencyKey ==
                    reconcileIdempotencyKey &&
                deviceId == DeviceId &&
                profileId == ProfileId &&
                reason == reconcileReason &&
                lastAcceptedVersion ==
                    reconcileLastAcceptedVersion &&
                std::ranges::equal(
                    accessToken, currentAccess) &&
                dpopProof != reconcileProof &&
                acceptProof(dpopProof)) {
                ++reconcileReplays;
                reconcileReplayRequestId = context.requestId;
                reconcileReplayProof = dpopProof;
                return {
                    .value =
                        ReconcileResponse{
                            .operationId =
                                "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                        },
                };
            }
            return {.error = ClientApiError::Conflict};
        }
        if (!validMutationContext(context) ||
            deviceId != DeviceId || profileId != ProfileId ||
            reason != devour::client::ReconcileReason::CacheRecovery ||
            !std::ranges::equal(accessToken, currentAccess) ||
            !acceptProof(dpopProof)) {
            return {.error = ClientApiError::Unauthorized};
        }
        if (reconcileError != ClientApiError::None) {
            if (reconcileCommitsBeforeError) {
                commitReconcile(
                    context,
                    reason,
                    lastAcceptedVersion,
                    dpopProof);
            }
            return {.error = reconcileError, .retryAfter = retryAfter};
        }
        commitReconcile(
            context, reason, lastAcceptedVersion, dpopProof);
        return {
            .value =
                ReconcileResponse{
                    .operationId =
                        "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
                },
        };
    }

    void commitReconcile(
        const ClientRequestContext& context,
        const devour::client::ReconcileReason reason,
        const std::uint64_t lastAcceptedVersion,
        const std::string_view dpopProof)
    {
        reconcileCommitted = true;
        reconcileIdempotencyKey = context.idempotencyKey;
        reconcileRequestId = context.requestId;
        reconcileReason = reason;
        reconcileLastAcceptedVersion = lastAcceptedVersion;
        reconcileProof = dpopProof;
    }

    [[nodiscard]] ClientApiResult<RevokeResponse> revokeDevice(
        const ClientRequestContext& context,
        const std::string_view deviceId,
        const std::span<const std::uint8_t> accessToken,
        std::string_view dpopProof) override
    {
        ++revokeCalls;
        std::optional<std::string> retryProof;
        if (retryControlOverHttps) {
            retryProof = retryControlProof(context, accessToken, dpopProof);
            if (!retryProof) return {.error = ClientApiError::TransportFailure};
            dpopProof = *retryProof;
        }
        if (revokeCommitted) {
            if (validMutationContext(context) &&
                context.idempotencyKey ==
                    revokeIdempotencyKey &&
                deviceId == DeviceId &&
                std::ranges::equal(
                    accessToken, currentAccess) &&
                dpopProof != revokeProof &&
                acceptProof(dpopProof)) {
                ++revokeReplays;
                revokeReplayRequestId = context.requestId;
                revokeReplayProof = dpopProof;
                return revokeResponse();
            }
            return {.error = ClientApiError::Revoked};
        }
        if (!validMutationContext(context) ||
            deviceId != DeviceId ||
            !std::ranges::equal(accessToken, currentAccess) ||
            !acceptProof(dpopProof)) {
            return {.error = ClientApiError::Unauthorized};
        }
        if (revokeError != ClientApiError::None) {
            if (revokeCommitsBeforeError) {
                commitRevoke(context, dpopProof);
            }
            return {.error = revokeError, .retryAfter = retryAfter};
        }
        commitRevoke(context, dpopProof);
        return revokeResponse();
    }

    void commitRevoke(
        const ClientRequestContext& context,
        const std::string_view dpopProof)
    {
        revokeCommitted = true;
        revoked = true;
        revokeIdempotencyKey = context.idempotencyKey;
        revokeRequestId = context.requestId;
        revokeProof = dpopProof;
    }

    [[nodiscard]] ClientApiResult<RevokeResponse>
    revokeResponse() const
    {
        return {
            .value =
                RevokeResponse{
                    .operationId = invalidRevokeOperation
                        ? "not-a-uuid"
                        : std::string(RevokeOperationId),
                },
        };
    }

    static bool validMutationContext(
        const ClientRequestContext& context)
    {
        return devour::profile::storage::isCanonicalUuid(
                   context.requestId) &&
            devour::profile::storage::isCanonicalUuid(
                   context.idempotencyKey);
    }

    static bool validReadContext(
        const ClientRequestContext& context)
    {
        return devour::profile::storage::isCanonicalUuid(
                   context.requestId) &&
            context.idempotencyKey.empty();
    }

    bool acceptProof(const std::string_view proof)
    {
        if (proof.empty() ||
            std::count(proof.begin(), proof.end(), '.') != 2) {
            return false;
        }
        return acceptedProofs.emplace(proof).second;
    }

    struct TransportProofPair {
        std::string original;
        std::string retry;
        std::string idempotencyKey;
        std::vector<std::uint8_t> token;
    };

    std::optional<std::string> retryControlProof(const ClientRequestContext& context,
        const std::span<const std::uint8_t> token, const std::string_view originalProof)
    {
        if (beforeControlTransportRetry) beforeControlTransportRetry();
        if (!context.freshDpopProof) return std::nullopt;
        const auto fresh = context.freshDpopProof(token.empty() ? std::string_view{} :
            std::string_view(reinterpret_cast<const char*>(token.data()), token.size()));
        if (!fresh) return std::nullopt;
        transportProofs.push_back({std::string(originalProof), *fresh, context.idempotencyKey,
            {token.begin(), token.end()}});
        return fresh;
    }

    std::int64_t responseNow{Now};
    std::int64_t completionAccessExpiresAtUnixSeconds{Now + 900};
    std::int64_t sessionServerTimeUnixSeconds{0};
    std::optional<std::int64_t> sessionLocalAccessLeaseSeconds;
    std::optional<std::chrono::milliseconds> retryAfter;
    std::int64_t currentAccessExpiresAtUnixSeconds{Now + 1200};
    std::vector<ClientRequestContext> refreshContexts;
    ClientApiError challengeError{ClientApiError::None};
    std::function<void(const ClientRequestContext&, const EnrollmentChallengeRequest&)> inspectChallenge;
    ClientApiError completeError{ClientApiError::None};
    ClientApiError completionReplayError{ClientApiError::None};
    std::vector<ClientRequestContext> completeContexts;
    ClientApiError refreshError{ClientApiError::None};
    ClientApiError refreshReplayError{ClientApiError::None};
    bool retryControlOverHttps{false};
    std::vector<TransportProofPair> transportProofs;
    std::function<void()> beforeControlTransportRetry;
    ClientApiError reconcileError{ClientApiError::None};
    ClientApiError revokeError{ClientApiError::None};
    ClientApiError renewalError{ClientApiError::None};
    ClientApiError signedResourceError{ClientApiError::None};
    std::size_t signedResourceCalls{0};
    std::vector<ClientRequestContext> signedResourceContexts;
    std::vector<std::string> signedResourceProofs;
    std::vector<ClientSignedResource> signedResourceKinds;
    std::vector<std::string> signedResourceEtags;
    std::vector<std::string> signedResourceLocales;
    ClientApiError diagnosticsError{ClientApiError::None};
    std::size_t diagnosticsCalls{0};
    std::vector<ClientRequestContext> diagnosticsContexts;
    std::vector<std::string> diagnosticsProofs;
    std::vector<std::string> diagnosticsBodies;
    std::vector<std::vector<std::uint8_t>> diagnosticsTokens;
    std::vector<ClientApiRequestControl> diagnosticsControls;
    std::function<void()> beforeDiagnosticsResponse;
    bool renewalCommitsBeforeError{false};
    bool returnStaleRenewal{false};
    bool profileRenewed{false};
    std::size_t renewalIssuances{0U};
    std::vector<ClientRequestContext> fetchContexts;
    std::vector<std::string> fetchEtags;
    bool invalidChallengeId{false};
    bool expiredChallenge{false};
    bool skewedServerTime{false};
    bool completeCommitsBeforeError{false};
    bool refreshCommitsBeforeError{false};
    bool reconcileCommitsBeforeError{false};
    bool revokeCommitsBeforeError{false};
    bool completionCommitted{false};
    bool wrongDeviceId{false};
    bool wrongEncryptionKeyId{false};
    bool wrongRefreshFamily{false};
    bool invalidProfileResponse{false};
    bool invalidProfileEtag{false};
    bool forceNotModified{false};
    bool omitNotModifiedEtag{false};
    bool bodyOnNotModified{false};
    bool invalidRevokeOperation{false};
    bool revoked{false};
    bool refreshCommitted{false};
    bool reconcileCommitted{false};
    bool revokeCommitted{false};
    std::size_t challengeCalls{0};
    std::size_t completeCalls{0};
    std::size_t completionReplays{0};
    std::size_t refreshCalls{0};
    std::size_t refreshReplays{0};
    std::size_t refreshReuseRejections{0};
    std::size_t fetchCalls{0};
    std::size_t reconcileCalls{0};
    std::size_t reconcileReplays{0};
    std::size_t revokeCalls{0};
    std::size_t revokeReplays{0};
    devour::client::DevicePublicKey signingPublicKey{};
    devour::client::DevicePublicKey encryptionPublicKey{};
    std::string encryptionKeyId;
    std::string completionRequestId;
    std::string completionIdempotencyKey;
    std::string completionProof;
    std::string replayRequestId;
    std::string replayProof;
    std::string refreshRequestId;
    std::string refreshReplayRequestId;
    std::string refreshIdempotencyKey;
    std::string refreshProof;
    std::string refreshReplayProof;
    std::string reconcileIdempotencyKey;
    std::string reconcileRequestId;
    std::string reconcileReplayRequestId;
    std::string reconcileProof;
    std::string reconcileReplayProof;
    devour::client::ReconcileReason reconcileReason{
        devour::client::ReconcileReason::CacheRecovery};
    std::uint64_t reconcileLastAcceptedVersion{0};
    std::string revokeIdempotencyKey;
    std::string revokeRequestId;
    std::string revokeReplayRequestId;
    std::string revokeProof;
    std::string revokeReplayProof;
    std::vector<std::uint8_t> currentRefresh;
    std::vector<std::uint8_t> originalRefresh;
    std::vector<std::uint8_t> currentAccess;
    std::set<std::string, std::less<>> acceptedProofs;
};

EnrollmentLifecycleConfiguration configuration()
{
    return {
        .apiBaseUrl = "https://api.devour.invalid",
        .platform = "windows",
        .appVersion = "0.1.0",
    };
}

struct Context {
    FakeClientApi api;
    InMemoryCredentialStore store;
    InMemoryPendingEnrollmentStore pending;
    InMemoryControlOperationJournal control;
    FakeProfileLifecycle profiles;
    FixedClock clock;
    DeterministicIds ids;
    EnrollmentLifecycle lifecycle;

    explicit Context(EnrollmentLifecycleConfiguration configured = configuration())
        : lifecycle(std::move(configured), api, store, pending, control,
              profiles, clock, ids)
    {
    }

    EnrollmentLifecycleResult enroll()
    {
        return lifecycle.enroll(
            secret("ABCD-EFGH-1234-5678"));
    }
};

EnrollmentLifecycleConfiguration agentIdentityConfiguration()
{
    auto identity = devour::agent::generateAgentEncryptionIdentity();
    expect(identity.loaded(), "test agent identity generation failed");
    auto configured = configuration();
    configured.agentEncryptionIdentity = identity.material->identity;
    configured.requireAgentEncryptionIdentity = true;
    return configured;
}

EnrolledDeviceCredentials savedCredentials(
    devour::client::DeviceIdentityMaterial identity)
{
    return {
        .identity = std::move(identity),
        .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId),
        .refreshFamilyId = std::string(RefreshFamilyId),
        .refreshCredential = secret("saved-device-refresh-00000000000000000000"),
    };
}

devour::client::AccessKeyMaterial ownerActionTestKey()
{
    std::array<std::uint8_t, devour::client::AccessKeySecretBytes> material{};
    for (std::size_t index = 0; index < material.size(); ++index) {
        material[index] = static_cast<std::uint8_t>(index + 1U);
    }
    const std::array endpoints{
        devour::client::AccessKeyEndpoint{{203U, 0U, 113U, 7U}, 8443U}};
    auto parsed = devour::client::parseAccessKey(
        devour::client::formatAccessKey(material, endpoints));
    expect(parsed.parsed(), "test owner action key did not parse");
    return std::move(*parsed.material);
}

[[nodiscard]] nlohmann::json verifiedProofClaims(const std::string& proof,
    const devour::client::DevicePublicKey& signingPublicKey);

void noBootstrapOriginCannotSendAnEnrollment()
{
    auto unconfigured = configuration();
    unconfigured.apiBaseUrl.clear();
    Context context(unconfigured);
    const auto result = context.enroll();
    expect(result.error == EnrollmentLifecycleError::InvalidInput &&
            context.api.challengeCalls == 0U && context.api.completeCalls == 0U &&
            context.store.saveCalls == 0U && context.pending.saveCalls == 0U,
        "an unconfigured bootstrap origin sent enrollment or changed credentials");
}

void androidAccessKeyEnrollmentRetainsProtectedIdentityAfterRestart()
{
    auto configured = agentIdentityConfiguration();
    configured.platform = "android";
    configured.appVersion = "0.4.4";
    Context context(configured);
    bool observedAndroid = false;
    context.api.inspectChallenge = [&](const ClientRequestContext&,
                                       const EnrollmentChallengeRequest& request) {
        observedAndroid = request.platform == "android" &&
            request.appVersion == "0.4.4" && request.enrollmentCode.empty() &&
            !request.accessKeyId.empty() && !request.accessKeyProof.empty();
    };
    const auto enrolled = context.lifecycle.enrollWithAccessKey(ownerActionTestKey());
    expect(enrolled.succeeded() && observedAndroid &&
            enrolled.state == EnrollmentState::EnrolledOnline &&
            context.store.record.has_value(),
        "Android access key enrollment did not reach the protected profile lifecycle");
    expect(context.store.record->identity.encryptionKeyOwner ==
                devour::client::DeviceEncryptionKeyOwner::LocalAgent &&
            context.store.record->identity.encryptionPrivateKey.size() == 0U,
        "Android enrollment bypassed its in-process agent encryption identity");
    const auto signingKey = context.store.record->identity.signingPublicKey;
    const auto challengeCalls = context.api.challengeCalls;
    const auto completeCalls = context.api.completeCalls;
    EnrollmentLifecycle restarted(configured, context.api, context.store,
        context.pending, context.control, context.profiles, context.clock, context.ids);
    const auto offline = restarted.loadOfflineProfile();
    expect(offline.succeeded() && offline.state == EnrollmentState::EnrolledOffline &&
            context.store.record->identity.signingPublicKey == signingKey &&
            context.api.challengeCalls == challengeCalls &&
            context.api.completeCalls == completeCalls,
        "Android restart lost the enrolled identity or attempted another enrollment");

    for (const std::string_view unsupported : {"Android", "android ", "ios", "unknown"}) {
        auto invalid = configured;
        invalid.platform = unsupported;
        bool rejected = false;
        try { Context rejectedContext(invalid); }
        catch (const std::invalid_argument&) { rejected = true; }
        expect(rejected, "unsupported platform bypassed lifecycle validation");
    }
}

void authenticatedOldIdentityOffersExplicitReactivationOnly()
{
    for (const bool legacyClientOwned : {true, false}) {
        const auto configured = agentIdentityConfiguration();
        Context context(configured);
        auto oldIdentity = legacyClientOwned
            ? devour::client::generateDeviceIdentity()
            : devour::client::generateDeviceIdentityForAgent(
                  *agentIdentityConfiguration().agentEncryptionIdentity);
        expect(oldIdentity.generated(), "old identity generation failed");
        context.store.record = savedCredentials(std::move(*oldIdentity.identity));
        const auto oldSigning = context.store.record->identity.signingPublicKey;
        const auto oldEncryption = context.store.record->identity.encryptionPublicKey;
        const auto result = context.lifecycle.loadOfflineProfile();
        expect(result.error == EnrollmentLifecycleError::IdentityFailure &&
                result.state == EnrollmentState::RecoveryRequired &&
                result.identityReactivationRequired,
            "authenticated incompatible saved identity did not offer owner reactivation");
        expect(context.profiles.loadCalls == 0U &&
                context.api.challengeCalls == 0U && context.api.fetchCalls == 0U &&
                context.store.saveCalls == 0U && context.store.clearCalls == 0U &&
                context.pending.saveCalls == 0U && context.control.prepareCalls == 0U &&
                context.store.record->identity.signingPublicKey == oldSigning &&
                context.store.record->identity.encryptionPublicKey == oldEncryption,
            "reactivation offer changed credentials, contacted the API or admitted an old profile");
    }
}

void readOnlyReactivationEligibilityMatchesStartupWithoutSideEffects()
{
    for (const bool legacyClientOwned : {true, false}) {
        const auto configured = agentIdentityConfiguration();
        Context context(configured);
        auto generated = legacyClientOwned ? devour::client::generateDeviceIdentity()
            : devour::client::generateDeviceIdentityForAgent(*agentIdentityConfiguration().agentEncryptionIdentity);
        expect(generated.generated(), "read-only legacy identity fixture failed");
        context.store.record = savedCredentials(std::move(*generated.identity));
        const auto beforeState = context.lifecycle.state();
        const auto signing = context.store.record->identity.signingPublicKey;
        const EnrollmentLifecycle& observed = context.lifecycle;
        expect(observed.canReactivateStoredIdentity(*context.store.record) &&
            context.lifecycle.state() == beforeState,
            "read-only status disagreed with startup about authenticated legacy reactivation");

        context.pending.record = PendingEnrollmentCompletion{};
        expect(!observed.canReactivateStoredIdentity(*context.store.record), "observation bypassed pending enrollment");
        context.pending.record.reset();
        context.pending.failLoad = true;
        expect(!observed.canReactivateStoredIdentity(*context.store.record), "observation ignored unreadable pending state");
        context.pending.failLoad = false;
        context.control.record = ClientControlOperationRecord{};
        expect(!observed.canReactivateStoredIdentity(*context.store.record), "observation bypassed pending control operation");
        context.control.record.reset();
        context.control.failLoad = true;
        expect(!observed.canReactivateStoredIdentity(*context.store.record), "observation ignored unreadable control state");
        context.control.failLoad = false;
        auto malformed = cloneCredentials(*context.store.record);
        malformed.identity.signingPublicKey.fill(0U);
        expect(!observed.canReactivateStoredIdentity(malformed), "observation accepted tampered identity");
        auto compatible = devour::client::generateDeviceIdentityForAgent(*configured.agentEncryptionIdentity);
        expect(compatible.generated(), "read-only current identity fixture failed");
        const auto current = savedCredentials(std::move(*compatible.identity));
        expect(!observed.canReactivateStoredIdentity(current), "observation replaced a current agent identity");

        expect(context.lifecycle.state() == beforeState && context.store.record->identity.signingPublicKey == signing &&
            context.api.challengeCalls == 0U && context.api.completeCalls == 0U && context.api.fetchCalls == 0U &&
            context.api.refreshCalls == 0U && context.api.revokeCalls == 0U && context.store.saveCalls == 0U &&
            context.store.clearCalls == 0U && context.pending.saveCalls == 0U && context.pending.clearCalls == 0U &&
            context.pending.resetCalls == 0U && context.control.prepareCalls == 0U && context.control.resetCalls == 0U &&
            context.profiles.installCalls == 0U && context.profiles.loadCalls == 0U && context.profiles.clearCalls == 0U,
            "read-only reactivation eligibility performed replay, profile work, writes or identity replacement");
    }
}

void reactivationRefusesMissingAgentTamperingAndPendingState()
{
    auto oldIdentity = devour::client::generateDeviceIdentity();
    expect(oldIdentity.generated(), "old identity generation failed");
    const auto oldCredentials = savedCredentials(std::move(*oldIdentity.identity));

    auto missingConfiguration = configuration();
    missingConfiguration.requireAgentEncryptionIdentity = true;
    Context missing(missingConfiguration);
    missing.store.record = cloneCredentials(oldCredentials);
    expect(!missing.lifecycle.loadOfflineProfile().identityReactivationRequired &&
            !missing.lifecycle.reenrollWithAccessKey(ownerActionTestKey())
                 .identityReactivationRequired && missing.api.challengeCalls == 0U,
        "missing current agent identity offered reactivation");

    for (const auto error : {DeviceCredentialStoreError::InvalidRecord,
             DeviceCredentialStoreError::UnprotectFailure,
             DeviceCredentialStoreError::StorageFailure}) {
        Context unreadable(agentIdentityConfiguration());
        unreadable.store.loadError = error;
        const auto result = unreadable.lifecycle.loadOfflineProfile();
        expect(result.error == EnrollmentLifecycleError::CredentialStoreFailure &&
                !result.identityReactivationRequired &&
                unreadable.lifecycle.reenrollWithAccessKey(ownerActionTestKey()).error ==
                    EnrollmentLifecycleError::IdentityFailure &&
                unreadable.api.challengeCalls == 0U && unreadable.store.saveCalls == 0U,
            "untrusted or unreadable credentials offered reactivation");
    }

    Context malformed(agentIdentityConfiguration());
    malformed.store.record = cloneCredentials(oldCredentials);
    malformed.store.record->identity.signingPublicKey.fill(0U);
    expect(!malformed.lifecycle.loadOfflineProfile().identityReactivationRequired,
        "malformed loaded identity offered reactivation");

    Context pending(agentIdentityConfiguration());
    pending.store.record = cloneCredentials(oldCredentials);
    pending.pending.record = PendingEnrollmentCompletion{};
    expect(!pending.lifecycle.loadOfflineProfile().identityReactivationRequired &&
            pending.lifecycle.reenrollWithAccessKey(ownerActionTestKey()).error ==
                EnrollmentLifecycleError::IdentityFailure &&
            pending.api.challengeCalls == 0U && pending.pending.resetCalls == 0U,
        "pending enrolment was bypassed by reactivation");
    pending.pending.record.reset();
    pending.pending.failLoad = true;
    expect(!pending.lifecycle.loadOfflineProfile().identityReactivationRequired,
        "unreadable pending enrolment offered reactivation");

    Context control(agentIdentityConfiguration());
    control.store.record = cloneCredentials(oldCredentials);
    control.control.record = ClientControlOperationRecord{};
    expect(!control.lifecycle.loadOfflineProfile().identityReactivationRequired &&
            control.lifecycle.reenrollWithAccessKey(ownerActionTestKey()).error ==
                EnrollmentLifecycleError::IdentityFailure &&
            control.api.challengeCalls == 0U && control.control.resetCalls == 0U,
        "pending control operation was bypassed by reactivation");
    control.control.record.reset();
    control.control.failLoad = true;
    expect(!control.lifecycle.loadOfflineProfile().identityReactivationRequired,
        "unreadable control operation offered reactivation");
}

void ownerReactivationPreservesOldIdentityUntilAcceptedCompletion()
{
    const auto configured = agentIdentityConfiguration();
    Context context(configured);
    auto oldIdentity = devour::client::generateDeviceIdentity();
    expect(oldIdentity.generated(), "old identity generation failed");
    context.store.record = savedCredentials(std::move(*oldIdentity.identity));
    const auto oldSigning = context.store.record->identity.signingPublicKey;
    const auto oldEncryptionId = context.store.record->identity.encryptionKeyId;
    const auto oldRefresh = bytes("saved-device-refresh-00000000000000000000");
    expect(context.lifecycle.loadOfflineProfile().identityReactivationRequired,
        "old identity did not offer owner action");

    context.api.challengeError = ClientApiError::Conflict;
    const auto refused = context.lifecycle.reenrollWithAccessKey(ownerActionTestKey());
    expect(refused.error == EnrollmentLifecycleError::ApiFailure &&
            refused.apiError == ClientApiError::Conflict &&
            refused.state == EnrollmentState::RecoveryRequired &&
            refused.identityReactivationRequired &&
            context.store.record->identity.signingPublicKey == oldSigning &&
            context.store.record->identity.encryptionKeyId == oldEncryptionId &&
            std::ranges::equal(context.store.record->refreshCredential.bytes(), oldRefresh) &&
            context.store.saveCalls == 0U && context.store.clearCalls == 0U &&
            context.pending.saveCalls == 0U && context.api.completeCalls == 0U,
        "refused owner key replaced old credentials or lost guarded retry eligibility");

    context.api.challengeError = ClientApiError::None;
    context.api.invalidChallengeId = true;
    const auto invalidChallenge = context.lifecycle.reenrollWithAccessKey(ownerActionTestKey());
    expect(invalidChallenge.error == EnrollmentLifecycleError::InvalidApiResponse &&
            invalidChallenge.apiError == ClientApiError::InvalidResponse &&
            invalidChallenge.state == EnrollmentState::RecoveryRequired &&
            invalidChallenge.identityReactivationRequired &&
            context.store.record->identity.signingPublicKey == oldSigning &&
            context.store.saveCalls == 0U && !context.pending.record.has_value(),
        "invalid challenge hid explicit retry or replaced old credentials");
    context.api.invalidChallengeId = false;
    context.api.completeError = ClientApiError::TransportFailure;
    const auto interrupted = context.lifecycle.reenrollWithAccessKey(ownerActionTestKey());
    expect(interrupted.error == EnrollmentLifecycleError::ApiFailure &&
            !interrupted.identityReactivationRequired && context.pending.record.has_value() &&
            context.store.record->identity.signingPublicKey == oldSigning &&
            context.store.saveCalls == 0U && context.store.clearCalls == 0U,
        "ambiguous completion deleted old credentials or bypassed its pending journal");

    context.api.completeError = ClientApiError::None;
    const auto completed = context.lifecycle.resumePendingEnrollment();
    expect(completed.succeeded() && completed.state == EnrollmentState::EnrolledOnline &&
            !completed.identityReactivationRequired && context.store.saveCalls == 1U &&
            context.store.clearCalls == 0U && !context.pending.record.has_value() &&
            context.store.record->identity.encryptionKeyOwner ==
                devour::client::DeviceEncryptionKeyOwner::LocalAgent &&
            context.store.record->identity.encryptionPublicKey ==
                configured.agentEncryptionIdentity->publicKey &&
            context.store.record->identity.encryptionKeyId ==
                configured.agentEncryptionIdentity->keyId,
        "accepted completion did not use normal agent-bound enrolment publication");
}

void oldEncryptionIdentityCanExplicitlySignOutUsingItsSigningProof()
{
    const auto configured = agentIdentityConfiguration();
    Context context(configured);
    auto oldIdentity = devour::client::generateDeviceIdentity();
    expect(oldIdentity.generated(), "old signing identity fixture failed");
    context.store.record = savedCredentials(std::move(*oldIdentity.identity));
    context.api.currentRefresh.assign(context.store.record->refreshCredential.bytes().begin(),
        context.store.record->refreshCredential.bytes().end());
    expect(context.lifecycle.loadOfflineProfile().identityReactivationRequired,
        "old profile unexpectedly matched the current decryption identity");
    expect(context.lifecycle.refreshSession().succeeded() && context.api.refreshCalls == 1U &&
        context.profiles.loadCalls == 0U, "old signing proof could not refresh for an explicit sign-out");
    expect(context.lifecycle.revokeDevice().succeeded() && context.api.revokeCalls == 1U &&
        !context.store.record && !context.control.record && context.profiles.clearCalls == 1U,
        "explicit sign-out could not release our old device after agent identity replacement");
}

void agedRefreshIntentReplaysItsOriginalRotationContext()
{
    for (const bool alreadyCommitted : {false, true}) {
        Context context;
        expect(context.enroll().succeeded(), "aged refresh enrollment fixture failed");
        context.api.refreshError = ClientApiError::TransportFailure;
        context.api.refreshCommitsBeforeError = alreadyCommitted;
        expect(context.lifecycle.refreshSession().error == EnrollmentLifecycleError::ApiFailure &&
            context.control.record, "ambiguous refresh intent was not retained");
        const auto idempotency = context.control.record->idempotencyKey;
        context.clock.current = Now + 86401;
        context.api.responseNow = context.clock.current;
        context.api.refreshError = ClientApiError::None;
        EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
            context.control, context.profiles, context.clock, context.ids);
        const auto recovered = restarted.resumePendingControlOperation();
        expect(recovered.succeeded() && recovered.state == EnrollmentState::EnrolledOnline &&
            !context.control.record && context.control.resetCalls == 0U &&
            context.api.refreshContexts.size() == (alreadyCommitted ? 3U : 2U) &&
            context.api.refreshContexts[1].idempotencyKey == idempotency &&
            (!alreadyCommitted || context.api.refreshReplays == 1U),
            "24-hour local age discarded rotated credentials or changed the retry identity");
        expect(std::ranges::equal(context.store.record->refreshCredential.bytes(), context.api.currentRefresh),
            "recovered rotation did not adopt the authenticated returned credential");
    }
}

void expiredMutationAuthorizationKeepsTheOriginalOperationIdentity()
{
    for (const auto operation : {ClientControlOperation::ReconcileProfile, ClientControlOperation::RevokeDevice}) {
        Context context;
        expect(context.enroll().succeeded(), "expired mutation fixture did not enroll");
        if (operation == ClientControlOperation::ReconcileProfile) {
            context.api.reconcileError = ClientApiError::TransportFailure;
            expect(!context.lifecycle.reconcileProfile(7U, devour::client::ReconcileReason::CacheRecovery).succeeded(),
                "reconcile fixture did not retain its journal");
        } else {
            context.api.revokeError = ClientApiError::TransportFailure;
            expect(!context.lifecycle.revokeDevice().succeeded(), "revoke fixture did not retain its journal");
        }
        expect(context.control.record.has_value(), "ambiguous mutation lost its intent");
        const auto idempotency = context.control.record->idempotencyKey;
        context.clock.current = Now + 86401;
        context.api.responseNow = context.clock.current;
        context.api.reconcileError = ClientApiError::None;
        context.api.revokeError = ClientApiError::None;
        EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
            context.control, context.profiles, context.clock, context.ids);
        const auto recovered = operation == ClientControlOperation::RevokeDevice
            ? restarted.finishPendingDeactivation() : restarted.resumePendingControlOperation();
        expect(recovered.succeeded() && !context.control.record && context.api.refreshCalls == 1U &&
            context.control.resetCalls == 0U && context.control.replaceCalls == 2U &&
            (operation == ClientControlOperation::ReconcileProfile
                ? context.api.reconcileIdempotencyKey == idempotency && context.api.reconcileLastAcceptedVersion == 7U
                : context.api.revokeIdempotencyKey == idempotency && !context.store.record),
            "expired bearer changed the authenticated mutation or remained a permanent local veto");
    }
}

void preparedRevokeNeedsExplicitDecisionAndCancelsLocally()
{
    Context context;
    expect(context.enroll().succeeded(), "pending deactivation fixture failed");
    const auto signing = context.store.record->identity.signingPublicKey;
    const auto credential = cloneSecret(context.store.record->refreshCredential);
    context.api.revokeError = ClientApiError::TransportFailure;
    expect(!context.lifecycle.revokeDevice().succeeded() && context.control.record,
        "failed revoke did not retain explicit intent");
    const auto revokeCalls = context.api.revokeCalls;
    const auto refreshCalls = context.api.refreshCalls;
    const auto fetchCalls = context.api.fetchCalls;
    EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
        context.control, context.profiles, context.clock, context.ids);
    const auto waiting = restarted.recoverAtStartup();
    expect(waiting.error == EnrollmentLifecycleError::PendingDeactivation &&
        waiting.pendingDeactivation && waiting.state == EnrollmentState::EnrolledOffline &&
        context.api.revokeCalls == revokeCalls && context.api.refreshCalls == refreshCalls &&
        context.api.fetchCalls == fetchCalls && context.control.record,
        "startup sent a prepared DELETE or concealed the unfinished decision");
    const auto cached = restarted.loadCommittedOfflineProfile();
    expect(cached.succeeded() && cached.manifest && cached.pendingDeactivation,
        "pending deactivation hid a valid committed offline profile");
    const auto cancelled = restarted.cancelPendingDeactivation();
    expect(cancelled.succeeded() && !cancelled.pendingDeactivation && cancelled.manifest &&
        !context.control.record && context.store.record && context.store.clearCalls == 0U &&
        context.profiles.clearCalls == 0U && context.api.revokeCalls == revokeCalls &&
        context.api.refreshCalls == refreshCalls && context.api.fetchCalls == fetchCalls &&
        context.store.record->identity.signingPublicKey == signing &&
        std::ranges::equal(context.store.record->refreshCredential.bytes(), credential.bytes()),
        "cancel deactivation contacted server, deleted credentials or lost cached profile");
}

void revokeCancellationPreservesPreparedAndAppliedSessionRotation()
{
    for (const bool appliedRefresh : {false, true}) {
        Context context;
        expect(context.enroll().succeeded(), "revoke rotation fixture failed");
        context.api.revokeError = ClientApiError::TransportFailure;
        expect(!context.lifecycle.revokeDevice().succeeded(), "revoke did not become pending");
        context.clock.current = Now + 901;
        context.api.responseNow = context.clock.current;
        if (appliedRefresh) context.store.failSave = true;
        else context.api.refreshError = ClientApiError::TransportFailure;
        const auto interrupted = context.lifecycle.finishPendingDeactivation();
        expect(!interrupted.succeeded() && context.control.record &&
            context.control.record->operation == ClientControlOperation::RefreshSession &&
            context.control.record->continuation &&
            context.control.record->continuation->operation == ClientControlOperation::RevokeDevice &&
            context.control.record->phase == (appliedRefresh
                ? ClientControlOperationPhase::Applied : ClientControlOperationPhase::Prepared),
            "interrupted renewal lost the revoke continuation");
        const auto refreshKey = context.control.record->idempotencyKey;
        const auto refreshCalls = context.api.refreshCalls;
        const auto revokeCalls = context.api.revokeCalls;
        const auto backgroundRefresh = context.lifecycle.refreshSession();
        expect(backgroundRefresh.error == EnrollmentLifecycleError::PendingDeactivation &&
            backgroundRefresh.pendingDeactivation && context.api.refreshCalls == refreshCalls &&
            context.api.revokeCalls == revokeCalls && context.control.record->continuation,
            "optional session refresh silently finished a pending revoke continuation");
        context.store.failSave = false;
        context.api.refreshError = ClientApiError::None;
        EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
            context.control, context.profiles, context.clock, context.ids);
        const auto cancelled = restarted.cancelPendingDeactivation();
        expect(cancelled.succeeded() && !cancelled.pendingDeactivation && cancelled.manifest &&
            context.api.refreshCalls == refreshCalls && context.api.revokeCalls == revokeCalls &&
            context.store.record && context.store.clearCalls == 0U,
            "cancel performed network work or destroyed an unfinished credential rotation");
        if (appliedRefresh) {
            expect(!context.control.record &&
                std::ranges::equal(context.store.record->refreshCredential.bytes(), context.api.currentRefresh),
                "cancel did not locally adopt the already-rotated refresh credential");
        } else {
            expect(context.control.record && !context.control.record->continuation &&
                context.control.record->idempotencyKey == refreshKey &&
                restarted.resumePendingControlOperation().succeeded() && !context.control.record &&
                context.api.refreshContexts.back().idempotencyKey == refreshKey &&
                context.api.revokeCalls == revokeCalls,
                "cancel discarded the original refresh request or later repeated DELETE");
        }
    }
}

void mutationContinuationRecoversCredentialCommitAndReplacementFailures()
{
    for (const auto operation : {ClientControlOperation::ReconcileProfile, ClientControlOperation::RevokeDevice}) {
        for (const bool failCredentialCommit : {false, true}) {
            Context context;
            expect(context.enroll().succeeded(), "continuation failure fixture failed");
            context.api.reconcileError = ClientApiError::TransportFailure;
            context.api.revokeError = ClientApiError::TransportFailure;
            const auto interrupted = operation == ClientControlOperation::ReconcileProfile
                ? context.lifecycle.reconcileProfile(7U, devour::client::ReconcileReason::CacheRecovery)
                : context.lifecycle.revokeDevice();
            expect(!interrupted.succeeded() && context.control.record,
                "unable to prepare continuation failure fixture");
            const auto originalKey = context.control.record->idempotencyKey;
            const auto originalDeadline = context.control.record->retryUntilUnixSeconds;
            context.clock.current = Now + 901;
            context.api.responseNow = context.clock.current;
            context.api.reconcileError = ClientApiError::None;
            context.api.revokeError = ClientApiError::None;
            context.store.failSave = failCredentialCommit;
            context.control.failReplaceAt = failCredentialCommit ? 0U : 2U;
            const auto failed = operation == ClientControlOperation::RevokeDevice
                ? context.lifecycle.finishPendingDeactivation()
                : context.lifecycle.resumePendingControlOperation();
            expect(failed.error == (failCredentialCommit
                    ? EnrollmentLifecycleError::CredentialStoreFailure
                    : EnrollmentLifecycleError::ControlOperationJournalFailure) &&
                context.control.record && context.control.record->continuation &&
                context.control.record->phase == ClientControlOperationPhase::Applied &&
                context.control.record->continuation->idempotencyKey == originalKey &&
                context.control.record->continuation->retryUntilUnixSeconds == originalDeadline &&
                context.control.resetCalls == 0U,
                "failed credential commit or CAS lost authenticated original intent");
            const auto refreshKey = context.control.record->idempotencyKey;
            context.store.failSave = false;
            context.control.failReplaceAt = 0U;
            EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
                context.control, context.profiles, context.clock, context.ids);
            const auto recovered = operation == ClientControlOperation::RevokeDevice
                ? restarted.finishPendingDeactivation() : restarted.resumePendingControlOperation();
            expect(recovered.succeeded() && !context.control.record &&
                context.api.refreshCalls == 1U && context.api.refreshContexts.front().idempotencyKey == refreshKey &&
                context.control.resetCalls == 0U &&
                (operation == ClientControlOperation::ReconcileProfile
                    ? context.api.reconcileIdempotencyKey == originalKey &&
                        context.api.reconcileLastAcceptedVersion == 7U &&
                        context.api.reconcileReason == devour::client::ReconcileReason::CacheRecovery &&
                        context.store.record.has_value()
                    : context.api.revokeIdempotencyKey == originalKey && !context.store.record),
                "restart repeated rotation, forgot mutation arguments or changed idempotency");
        }
    }
}

void committedCompletionRecoveryRefusesMismatchedPendingIdentity()
{
    Context context;
    context.profiles.failInstall = true;
    expect(context.enroll().error == EnrollmentLifecycleError::ProfileFailure &&
        context.store.record && context.pending.record,
        "committed completion identity fixture failed");
    auto unrelated = devour::client::generateDeviceIdentity();
    expect(unrelated.generated(), "mismatched completion identity generation failed");
    context.pending.record->identity = std::move(*unrelated.identity);
    const auto pendingKey = context.pending.record->idempotencyKey;
    const auto completed = context.api.completeCalls;
    context.profiles.failInstall = false;
    EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
        context.control, context.profiles, context.clock, context.ids);
    const auto refused = restarted.recoverCommittedEnrollment();
    expect(refused.error == EnrollmentLifecycleError::IdentityFailure &&
        context.pending.record && context.pending.record->idempotencyKey == pendingKey &&
        context.pending.resetCalls == 0U && context.store.record &&
        context.api.completeCalls == completed && context.api.refreshCalls == 0U && context.api.fetchCalls == 0U,
        "committed completion adopted a different pending identity or contacted the service");
}

void challengeClockSkewHasSpecificErrorBeforePersistence()
{
    for (const auto offset : {-600, 600}) {
        Context context;
        context.clock.current = Now + offset;
        const auto result = context.enroll();
        expect(result.error == EnrollmentLifecycleError::ClockSkew &&
            result.apiError == ClientApiError::ClockSkew &&
            context.api.challengeCalls == 1U && context.api.completeCalls == 0U &&
            context.pending.saveCalls == 0U && context.store.saveCalls == 0U,
            "ten-minute clock skew was misreported or committed enrollment state");
    }
}

void staleReactivationFormCannotReplaceNowCompatibleIdentity()
{
    const auto configured = agentIdentityConfiguration();
    Context context(configured);
    auto oldIdentity = devour::client::generateDeviceIdentity();
    expect(oldIdentity.generated(), "old identity generation failed");
    context.store.record = savedCredentials(std::move(*oldIdentity.identity));
    expect(context.lifecycle.loadOfflineProfile().identityReactivationRequired,
        "old identity did not offer owner action");
    auto nowCompatible = devour::client::generateDeviceIdentityForAgent(
        *configured.agentEncryptionIdentity);
    expect(nowCompatible.generated(), "current identity generation failed");
    context.store.record = savedCredentials(std::move(*nowCompatible.identity));
    const auto signing = context.store.record->identity.signingPublicKey;
    const auto refused = context.lifecycle.reenrollWithAccessKey(ownerActionTestKey());
    expect(refused.error == EnrollmentLifecycleError::IdentityFailure &&
            !refused.identityReactivationRequired && context.api.challengeCalls == 0U &&
            context.store.saveCalls == 0U && context.store.clearCalls == 0U &&
            context.store.record->identity.signingPublicKey == signing,
        "stale reactivation UI replaced a now-compatible saved identity");
}

void enrollmentPersistsAndInstallsBeforeUse()
{
    Context context;
    const auto result = context.enroll();
    expect(result.succeeded(), "valid enrollment failed");
    expect(
        result.state == EnrollmentState::EnrolledOnline &&
            result.manifest.has_value(),
        "enrollment did not become online with a manifest");
    expect(
        context.store.saveCalls == 1U &&
            context.store.record.has_value(),
        "device credentials were not persisted");
    expect(
        context.pending.saveCalls == 1U &&
            context.pending.clearCalls == 1U &&
            !context.pending.record.has_value(),
        "successful enrollment did not journal then clear completion");
    expect(
        context.profiles.installCalls == 1U &&
            context.profiles.lastDeviceId == DeviceId &&
            context.profiles.lastProfileId == ProfileId &&
            context.profiles.lastEncryptionKeyId ==
                context.store.record->identity.encryptionKeyId,
        "manifest install was not bound to enrolled identifiers");
    expect(
        context.lifecycle.hasUsableAccessToken(),
        "short-lived access token was not held in memory");
}

void enrollmentUsesRequiredAgentEncryptionIdentity()
{
    auto agentIdentity =
        devour::agent::generateAgentEncryptionIdentity();
    expect(agentIdentity.loaded(), "agent identity generation failed");

    FakeClientApi api;
    InMemoryCredentialStore store;
    InMemoryPendingEnrollmentStore pending;
    InMemoryControlOperationJournal control;
    FakeProfileLifecycle profiles;
    FixedClock clock;
    DeterministicIds ids;
    auto configured = configuration();
    configured.agentEncryptionIdentity =
        agentIdentity.material->identity;
    configured.requireAgentEncryptionIdentity = true;
    EnrollmentLifecycle lifecycle(
        configured,
        api,
        store,
        pending,
        control,
        profiles,
        clock,
        ids);

    const auto result = lifecycle.enroll(
        secret("ABCD-EFGH-1234-5678"));
    expect(result.succeeded(), "agent-bound enrollment failed");
    expect(
        store.record.has_value() &&
            store.record->identity.encryptionKeyOwner ==
                devour::client::DeviceEncryptionKeyOwner::
                    LocalAgent &&
            store.record->identity.encryptionPrivateKey.size() == 0U,
        "GUI persisted an agent encryption private key");
    expect(
        api.encryptionPublicKey ==
                agentIdentity.material->identity.publicKey &&
            api.encryptionKeyId ==
                agentIdentity.material->identity.keyId,
        "enrollment API did not receive agent public identity");

    FakeClientApi missingApi;
    InMemoryCredentialStore missingStore;
    InMemoryPendingEnrollmentStore missingPending;
    InMemoryControlOperationJournal missingControl;
    FakeProfileLifecycle missingProfiles;
    FixedClock missingClock;
    DeterministicIds missingIds;
    auto missingConfiguration = configuration();
    missingConfiguration.requireAgentEncryptionIdentity = true;
    EnrollmentLifecycle missingLifecycle(
        missingConfiguration,
        missingApi,
        missingStore,
        missingPending,
        missingControl,
        missingProfiles,
        missingClock,
        missingIds);
    const auto missing = missingLifecycle.enroll(
        secret("ABCD-EFGH-1234-5678"));
    expect(
        missing.error ==
                EnrollmentLifecycleError::IdentityFailure &&
            missingApi.challengeCalls == 0U,
        "required missing agent identity did not fail closed");

    auto legacyPendingIdentity =
        devour::client::generateDeviceIdentity();
    expect(
        legacyPendingIdentity.generated(),
        "legacy pending identity generation failed");
    FakeClientApi legacyPendingApi;
    InMemoryCredentialStore legacyPendingCredentials;
    InMemoryPendingEnrollmentStore legacyPending;
    InMemoryControlOperationJournal legacyPendingControl;
    legacyPending.record = PendingEnrollmentCompletion{
        .identity = std::move(*legacyPendingIdentity.identity),
        .idempotencyKey =
            "99999999-9999-4999-8999-999999999999",
        .challengeId = std::string(ChallengeId),
        .challengeNonce = "legacy_pending_nonce",
        .retryUntilUnixSeconds = Now + 300,
    };
    FakeProfileLifecycle legacyPendingProfiles;
    FixedClock legacyPendingClock;
    DeterministicIds legacyPendingIds;
    EnrollmentLifecycle legacyPendingLifecycle(
        configured,
        legacyPendingApi,
        legacyPendingCredentials,
        legacyPending,
        legacyPendingControl,
        legacyPendingProfiles,
        legacyPendingClock,
        legacyPendingIds);
    const auto legacyPendingResult =
        legacyPendingLifecycle.resumePendingEnrollment();
    expect(
        legacyPendingResult.error ==
                EnrollmentLifecycleError::IdentityFailure &&
            legacyPendingResult.state ==
                EnrollmentState::RecoveryRequired &&
            legacyPendingApi.completeCalls == 0U,
        "legacy pending identity crossed required agent boundary");

    auto legacyStoredIdentity =
        devour::client::generateDeviceIdentity();
    expect(
        legacyStoredIdentity.generated(),
        "legacy stored identity generation failed");
    FakeClientApi legacyStoredApi;
    InMemoryCredentialStore legacyStoredCredentials;
    legacyStoredCredentials.record = EnrolledDeviceCredentials{
        .identity = std::move(*legacyStoredIdentity.identity),
        .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId),
        .refreshFamilyId = std::string(RefreshFamilyId),
        .refreshCredential =
            secret("legacy-refresh-credential-000000000000000000"),
    };
    InMemoryPendingEnrollmentStore legacyStoredPending;
    InMemoryControlOperationJournal legacyStoredControl;
    FakeProfileLifecycle legacyStoredProfiles;
    legacyStoredProfiles.cachedManifest = true;
    FixedClock legacyStoredClock;
    DeterministicIds legacyStoredIds;
    EnrollmentLifecycle legacyStoredLifecycle(
        configured,
        legacyStoredApi,
        legacyStoredCredentials,
        legacyStoredPending,
        legacyStoredControl,
        legacyStoredProfiles,
        legacyStoredClock,
        legacyStoredIds);
    const auto legacyStoredResult =
        legacyStoredLifecycle.loadOfflineProfile();
    expect(
        legacyStoredResult.error ==
                EnrollmentLifecycleError::IdentityFailure &&
            legacyStoredResult.state ==
                EnrollmentState::RecoveryRequired &&
            legacyStoredProfiles.loadCalls == 0U,
        "legacy stored identity crossed required agent boundary");
}

void invalidInputAndChallengeFailBeforePersistence()
{
    Context invalidCode;
    const auto invalid = invalidCode.lifecycle.enroll(secret("short"));
    expect(
        invalid.error == EnrollmentLifecycleError::InvalidInput,
        "invalid enrollment code was not rejected");
    expect(
        invalidCode.api.challengeCalls == 0U &&
            invalidCode.store.saveCalls == 0U,
        "invalid enrollment code reached API or storage");

    Context expired;
    expired.api.expiredChallenge = true;
    const auto expiredResult = expired.enroll();
    expect(
        expiredResult.error ==
            EnrollmentLifecycleError::InvalidApiResponse,
        "expired challenge was accepted");
    expect(
        expired.api.completeCalls == 0U &&
            expired.store.saveCalls == 0U,
        "expired challenge reached completion or storage");

    Context skewed;
    skewed.api.skewedServerTime = true;
    const auto skewedResult = skewed.enroll();
    expect(
        skewedResult.error == EnrollmentLifecycleError::ClockSkew &&
            skewedResult.apiError == ClientApiError::ClockSkew &&
            skewed.api.completeCalls == 0U && skewed.pending.saveCalls == 0U,
        "server clock skew was ignored");
}

void mismatchedResponseAndStorageFailureFailClosed()
{
    Context mismatch;
    mismatch.api.wrongEncryptionKeyId = true;
    const auto mismatchResult = mismatch.enroll();
    expect(
        mismatchResult.error ==
            EnrollmentLifecycleError::InvalidApiResponse,
        "mismatched encryption key ID was accepted");
    expect(
        mismatch.store.saveCalls == 0U &&
            mismatch.profiles.installCalls == 0U &&
            !mismatch.lifecycle.hasUsableAccessToken(),
        "mismatched response reached storage/profile/session");

    Context storage;
    storage.store.failSave = true;
    const auto storageResult = storage.enroll();
    expect(
        storageResult.error ==
                EnrollmentLifecycleError::CredentialStoreFailure &&
            storageResult.state == EnrollmentState::RecoveryRequired,
        "credential storage failure was ignored");
    expect(
        storage.profiles.installCalls == 0U &&
            storage.pending.record.has_value() &&
            !storage.lifecycle.hasUsableAccessToken(),
        "storage failure lost retry journal or exposed profile/session");

    storage.store.failSave = false;
    EnrollmentLifecycle resumed(
        configuration(),
        storage.api,
        storage.store,
        storage.pending,
        storage.control,
        storage.profiles,
        storage.clock,
        storage.ids);
    const auto recovered = resumed.resumePendingEnrollment();
    expect(
        recovered.succeeded() &&
            storage.api.completionReplays == 1U &&
            !storage.pending.record.has_value(),
        "credential-store failure could not replay exact completion");
}

void pendingJournalStopsCompletionAndDetectsCorruption()
{
    Context unavailable;
    unavailable.pending.failSave = true;
    const auto failed = unavailable.enroll();
    expect(
        failed.error ==
                EnrollmentLifecycleError::
                    PendingEnrollmentStoreFailure &&
            failed.pendingEnrollmentStoreError ==
                PendingEnrollmentStoreError::StorageFailure &&
            failed.state == EnrollmentState::Unenrolled,
        "pending journal failure was not surfaced");
    expect(
        unavailable.api.completeCalls == 0U &&
            unavailable.store.saveCalls == 0U,
        "completion ran before durable journal persistence");

    Context corrupt;
    corrupt.pending.failLoad = true;
    const auto corruptResult = corrupt.enroll();
    expect(
        corruptResult.error ==
                EnrollmentLifecycleError::
                    PendingEnrollmentStoreFailure &&
            corruptResult.state == EnrollmentState::RecoveryRequired &&
            corrupt.api.challengeCalls == 0U,
        "unreadable pending journal degraded to fresh enrollment");

    Context empty;
    const auto absent = empty.lifecycle.resumePendingEnrollment();
    expect(
        absent.error ==
                EnrollmentLifecycleError::NoPendingEnrollment &&
            absent.state == EnrollmentState::Unenrolled,
        "missing pending enrollment was not distinguished");
}

void exactCompletionReplaySurvivesAmbiguousResponseAndRestart()
{
    Context context;
    context.api.completeCommitsBeforeError = true;
    context.api.completeError = ClientApiError::TransportFailure;
    const auto ambiguous = context.enroll();
    expect(
        ambiguous.error == EnrollmentLifecycleError::ApiFailure &&
            ambiguous.state == EnrollmentState::RecoveryRequired &&
            context.pending.record.has_value() &&
            !context.store.record.has_value(),
        "ambiguous completion did not retain durable retry state");
    const auto generatedIds = context.ids.counter;
    const auto originalRequestId = context.api.completionRequestId;
    const auto originalProof = context.api.completionProof;
    const auto originalIdempotencyKey =
        context.api.completionIdempotencyKey;

    EnrollmentLifecycle resumed(
        configuration(),
        context.api,
        context.store,
        context.pending,
        context.control,
        context.profiles,
        context.clock,
        context.ids);
    const auto recovered = resumed.resumePendingEnrollment();
    expect(
        recovered.succeeded() &&
            recovered.state == EnrollmentState::EnrolledOnline &&
            context.api.completionReplays == 1U &&
            context.ids.counter == generatedIds + 2U &&
            context.api.completionIdempotencyKey ==
                originalIdempotencyKey &&
            context.api.replayRequestId != originalRequestId &&
            context.api.replayProof != originalProof,
        "restart did not preserve idempotency with a fresh proof");
    expect(
        context.store.record.has_value() &&
            !context.pending.record.has_value() &&
            resumed.hasUsableAccessToken(),
        "completion replay did not commit local state atomically");
}

void pendingKeySubmissionResumesCommittedOperationAcrossRestart()
{
    for (const bool legacy : {false, true}) {
        Context context;
        context.api.completeCommitsBeforeError = true;
        context.api.completeError = ClientApiError::TransportFailure;
        const auto keyId = ownerActionTestKey().keyId;
        expect(context.lifecycle.enrollWithAccessKey(ownerActionTestKey()).apiError == ClientApiError::TransportFailure &&
            context.pending.record && context.api.completionCommitted && !context.store.record,
            "committed/lost-response key fixture did not retain protected recovery");
        const auto original = clonePendingEnrollment(*context.pending.record);
        expect(original.accessKeyId == keyId, "pending operation did not bind its originating key");
        if (legacy) context.pending.record->accessKeyId.clear();
        auto persisted = devour::client::pending_enrollment_record::serialize(*context.pending.record);
        context.pending.record = devour::client::pending_enrollment_record::parse(persisted);
        devour::profile::secureWipe(persisted);
        expect(context.pending.record.has_value(), "protected-format restart fixture failed");
        context.clock.current = Now + 86401;
        EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
            context.control, context.profiles, context.clock, context.ids);
        const auto recovered = restarted.replacePendingAccessKey(ownerActionTestKey());
        expect(recovered.succeeded() && context.api.challengeCalls == 1U && context.api.completionReplays == 1U &&
            context.api.completionIdempotencyKey == original.idempotencyKey && context.pending.resetCalls == 0U &&
            context.api.completeContexts.back().idempotencyKey == original.idempotencyKey &&
            context.store.record && context.store.record->identity.signingPublicKey == original.identity.signingPublicKey &&
            context.store.record->identity.encryptionPublicKey == original.identity.encryptionPublicKey,
            "aged same/legacy key submission replaced a committed operation instead of resuming exact challenge/identity/idempotency");
        const auto claims = verifiedProofClaims(context.api.replayProof, original.identity.signingPublicKey);
        expect(claims.at("nonce") == original.challengeNonce && claims.at("iat") == context.clock.current &&
            claims.at("htu") == "https://api.devour.invalid/v1/enrollment/complete" && claims.at("htm") == "POST",
            "aged same-key completion did not sign a fresh proof for its exact original challenge");
    }
    Context different;
    different.api.completeError = ClientApiError::ProvisioningFailed;
    expect(different.lifecycle.enrollWithAccessKey(ownerActionTestKey()).apiError == ClientApiError::ProvisioningFailed &&
        different.pending.record, "different-key fixture failed");
    const auto original = clonePendingEnrollment(*different.pending.record);
    auto otherKey = ownerActionTestKey();
    otherKey.keyId = std::string(32U, 'f');
    expect(otherKey.keyId != original.accessKeyId, "different-key fixture accidentally reused the original key id");
    const auto blocked = different.lifecycle.replacePendingAccessKey(std::move(otherKey));
    expect(blocked.error == EnrollmentLifecycleError::ControlOperationConflict && different.pending.record &&
        different.pending.record->idempotencyKey == original.idempotencyKey && different.api.challengeCalls == 1U &&
        different.pending.resetCalls == 0U,
        "a different key overwrote ambiguous recovery in the same account stores");
    Context corrupt;
    corrupt.pending.failLoad = true;
    expect(corrupt.lifecycle.replacePendingAccessKey(ownerActionTestKey()).error == EnrollmentLifecycleError::PendingEnrollmentStoreFailure &&
        corrupt.api.challengeCalls == 0U && corrupt.pending.resetCalls == 0U,
        "replacement accepted an unreadable pending journal");
}

void staleAuthenticatedPendingRetiresOfflineAndFreshKeyUsesCurrentAgent()
{
    Context old(agentIdentityConfiguration());
    old.api.completeError = ClientApiError::ProvisioningFailed;
    expect(old.lifecycle.enrollWithAccessKey(ownerActionTestKey()).apiError == ClientApiError::ProvisioningFailed && old.pending.record,
        "stale-agent pending fixture failed");
    const auto oldSigning = old.pending.record->identity.signingPublicKey;
    const auto current = agentIdentityConfiguration();
    Context next(current);
    next.pending.record = clonePendingEnrollment(*old.pending.record);
    auto legacy = devour::client::generateDeviceIdentity();
    expect(legacy.generated(), "legacy backup fixture failed");
    next.store.record = savedCredentials(std::move(*legacy.identity));
    const auto backup = next.store.record->identity.signingPublicKey;
    next.api.challengeError = ClientApiError::TransportFailure;
    const auto retired = next.lifecycle.abandonPendingEnrollment();
    expect(retired.succeeded() && retired.state == EnrollmentState::Unenrolled && !next.pending.record &&
        next.pending.resetCalls == 1U && next.api.challengeCalls == 0U && next.api.completeCalls == 0U &&
        next.store.record->identity.signingPublicKey == backup && next.store.clearCalls == 0U && next.profiles.clearCalls == 0U,
        "local retirement required old service/current-agent matching or deleted unrelated legacy credentials");
    next.api.challengeError = ClientApiError::None;
    next.api.completeError = ClientApiError::ProvisioningFailed;
    const auto fresh = next.lifecycle.enrollWithAccessKey(ownerActionTestKey());
    expect(fresh.apiError == ClientApiError::ProvisioningFailed && next.api.challengeCalls == 1U && next.api.completeCalls == 1U &&
        next.pending.record && next.pending.record->identity.encryptionKeyId == current.agentEncryptionIdentity->keyId &&
        next.pending.record->identity.encryptionPublicKey == current.agentEncryptionIdentity->publicKey &&
        next.pending.record->identity.signingPublicKey != oldSigning && next.store.record->identity.signingPublicKey == backup,
        "fresh key reused stale agent encryption or fell back to loading old credentials");
}

void interruptedLocalRetirementCannotReplayOldEnrollmentAfterRestart()
{
    Context context;
    context.api.completeError = ClientApiError::ProvisioningFailed;
    expect(context.enroll().apiError == ClientApiError::ProvisioningFailed && context.pending.record,
        "interrupted retirement fixture failed");
    context.store.record = savedCredentials(cloneIdentity(context.pending.record->identity));
    context.profiles.cachedManifest = true;
    context.store.failClear = true;
    const auto calls = context.api.completeCalls;
    const auto retired = context.lifecycle.abandonPendingEnrollment();
    expect(retired.error == EnrollmentLifecycleError::LocalCleanupFailure && context.pending.record &&
        context.pending.record->retryUntilUnixSeconds == devour::client::AbandonedEnrollmentRetryUntilUnixSeconds &&
        context.store.record && context.api.completeCalls == calls,
        "failed local cleanup lost its durable no-replay marker");
    context.store.failClear = false;
    EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
        context.control, context.profiles, context.clock, context.ids);
    const auto recovered = restarted.recoverAtStartup();
    expect(recovered.succeeded() && recovered.state == EnrollmentState::Unenrolled && !context.pending.record &&
        !context.store.record && !context.profiles.cachedManifest && context.api.completeCalls == calls &&
        context.api.challengeCalls == 1U && context.api.refreshCalls == 0U && context.api.fetchCalls == 0U,
        "restart replayed old activation or resurrected its partial credentials/profile");
}

void unreadablePendingWithStoredControlNeverEntersOldRecovery()
{
    Context context;
    expect(context.enroll().succeeded(), "unreadable pending/control fixture enrollment failed");
    context.api.refreshError = ClientApiError::TransportFailure;
    expect(context.lifecycle.refreshSession().error == EnrollmentLifecycleError::ApiFailure && context.control.record,
        "unreadable pending/control fixture did not retain a prepared operation");
    context.pending.failLoad = true;
    const auto challenges = context.api.challengeCalls;
    const auto completions = context.api.completeCalls;
    const auto refreshes = context.api.refreshCalls;
    const auto saves = context.store.saveCalls;
    const auto pendingSaves = context.pending.saveCalls;
    const auto pendingClears = context.pending.clearCalls;
    const auto result = context.lifecycle.resumePendingEnrollment();
    expect(result.error == EnrollmentLifecycleError::PendingEnrollmentStoreFailure &&
        result.pendingEnrollmentStoreError == PendingEnrollmentStoreError::StorageFailure &&
        context.api.challengeCalls == challenges && context.api.completeCalls == completions &&
        context.api.refreshCalls == refreshes && context.api.fetchCalls == 0U && context.api.revokeCalls == 0U &&
        context.pending.saveCalls == pendingSaves && context.pending.clearCalls == pendingClears && context.pending.resetCalls == 0U &&
        context.control.clearCalls == 0U && context.control.resetCalls == 0U && context.store.saveCalls == saves &&
        context.store.clearCalls == 0U && context.profiles.clearCalls == 0U && context.control.record,
        "unreadable pending entered old control recovery, hid its actual failure, or changed local state");
}

void committedActivationWinsOverAnUnclearedCompletionRetry()
{
    Context context;
    context.pending.failClear = true;
    expect(context.enroll().error == EnrollmentLifecycleError::PendingEnrollmentStoreFailure &&
        context.pending.record && context.store.record && context.profiles.cachedManifest,
        "completed activation fixture was not persisted before its journal clear failed");
    const auto completions = context.api.completeCalls;
    const auto saves = context.store.saveCalls;
    context.api.completeError = ClientApiError::ProvisioningFailed;
    context.pending.failReset = true;
    auto offline = context.lifecycle.loadCommittedOfflineProfile();
    expect(offline.succeeded() && offline.state == EnrollmentState::EnrolledOffline &&
        offline.manifest && context.pending.record && !context.lifecycle.hasUsableAccessToken(),
        "a completed trusted activation depended on successful retry-journal cleanup");
    context.pending.failReset = false;
    offline = context.lifecycle.loadCommittedOfflineProfile();
    expect(offline.succeeded() && offline.manifest && !context.pending.record &&
        context.api.completeCalls == completions && context.api.challengeCalls == 1U &&
        context.api.refreshCalls == 0U && context.api.fetchCalls == 0U &&
        context.store.saveCalls == saves && context.store.clearCalls == 0U &&
        context.profiles.clearCalls == 0U,
        "committed local activation replayed the unavailable service or destroyed its identity/profile");
}

void committedOfflineProofCannotPromotePartialRetiredOrMismatchedState()
{
    Context partial;
    partial.profiles.failInstall = true;
    expect(!partial.enroll().succeeded() && partial.store.record && partial.pending.record,
        "partial activation fixture did not retain its recovery material");
    expect(!partial.lifecycle.loadCommittedOfflineProfile().succeeded() &&
        partial.pending.resetCalls == 0U && partial.pending.record,
        "credentials without a trusted matching profile became a completed activation");

    Context retired;
    retired.pending.failClear = true;
    (void)retired.enroll();
    retired.pending.record->retryUntilUnixSeconds =
        devour::client::AbandonedEnrollmentRetryUntilUnixSeconds;
    expect(!retired.lifecycle.loadCommittedOfflineProfile().succeeded() &&
        retired.pending.resetCalls == 0U,
        "explicitly retired local activation was resurrected from its cache");

    Context mismatched;
    mismatched.pending.failClear = true;
    (void)mismatched.enroll();
    auto foreign = devour::client::generateDeviceIdentity();
    expect(foreign.generated(), "mismatched identity fixture generation failed");
    mismatched.pending.record->identity = std::move(*foreign.identity);
    expect(!mismatched.lifecycle.loadCommittedOfflineProfile().succeeded() &&
        mismatched.pending.resetCalls == 0U && mismatched.profiles.loadCalls == 0U,
        "unrelated pending identity was replaced by a cached activation");

    Context changed(agentIdentityConfiguration());
    expect(changed.enroll().succeeded(), "agent-bound completed activation fixture failed");
    EnrollmentLifecycle next(agentIdentityConfiguration(), changed.api, changed.store,
        changed.pending, changed.control, changed.profiles, changed.clock, changed.ids);
    expect(next.loadCommittedOfflineProfile().error == EnrollmentLifecycleError::IdentityFailure &&
        changed.profiles.loadCalls == 0U,
        "cached activation bypassed the current agent encryption identity");
}

void committedOfflineProofPreservesRefreshAndShowsPendingRevoke()
{
    Context refresh;
    expect(refresh.enroll().succeeded(), "completed refresh fixture failed");
    refresh.api.refreshError = ClientApiError::ProvisioningFailed;
    expect(!refresh.lifecycle.refreshSession().succeeded() && refresh.control.record,
        "failed refresh did not retain its bound operation");
    const auto refreshes = refresh.api.refreshCalls;
    expect(refresh.lifecycle.loadCommittedOfflineProfile().succeeded() &&
        refresh.control.record && refresh.control.clearCalls == 0U &&
        refresh.api.refreshCalls == refreshes && refresh.api.fetchCalls == 0U,
        "valid cached activation was lost or replayed a pending refresh");

    Context revoke;
    expect(revoke.enroll().succeeded(), "completed revoke fixture failed");
    revoke.api.revokeError = ClientApiError::TransportFailure;
    expect(!revoke.lifecycle.revokeDevice().succeeded() && revoke.control.record,
        "failed revoke did not retain its bound operation");
    const auto revokes = revoke.api.revokeCalls;
    const auto cachedPending = revoke.lifecycle.loadCommittedOfflineProfile();
    expect(cachedPending.succeeded() && cachedPending.pendingDeactivation &&
        cachedPending.manifest.has_value() && cachedPending.state == EnrollmentState::EnrolledOffline &&
        revoke.api.revokeCalls == revokes && revoke.profiles.loadCalls == 1U &&
        revoke.control.record,
        "offline cache was lost or pending revoke was silently replayed");
}

void definitiveRevocationCannotResurrectCachedActivationAfterRestart()
{
    for (const bool failCleanup : {false, true}) {
        Context context;
        expect(context.enroll().succeeded(), "revocation cached-profile fixture failed");
        context.api.refreshError = ClientApiError::Revoked;
        context.profiles.failClear = failCleanup;
        const auto revoked = context.lifecycle.refreshSession();
        expect(revoked.apiError == ClientApiError::Revoked &&
            !context.lifecycle.hasUsableAccessToken(),
            "definitive refresh revocation lost its category or retained session authority");
        if (failCleanup) {
            expect(revoked.error == EnrollmentLifecycleError::LocalCleanupFailure &&
                context.pending.record && context.pending.record->retryUntilUnixSeconds ==
                    devour::client::RevokedEnrollmentRetryUntilUnixSeconds &&
                context.store.record && context.profiles.cachedManifest,
                "failed revoked-profile cleanup did not durably retire cached activation first");
        } else {
            expect(revoked.state == EnrollmentState::Revoked &&
                !context.pending.record && !context.control.record && !context.store.record &&
                !context.profiles.cachedManifest,
                "definitively revoked identity retained a usable committed profile");
        }
        expect(!context.lifecycle.loadCommittedOfflineProfile().succeeded(),
            "committed-cache shortcut resurrected a definitively revoked device");
        const auto refreshes = context.api.refreshCalls;
        const auto completions = context.api.completeCalls;
        EnrollmentLifecycle restarted(configuration(), context.api, context.store,
            context.pending, context.control, context.profiles, context.clock, context.ids);
        const auto recovered = restarted.recoverAtStartup();
        expect(!recovered.manifest && context.api.refreshCalls == refreshes &&
            context.api.completeCalls == completions &&
            !restarted.loadCommittedOfflineProfile().succeeded(),
            "restart replayed revoked enrollment or restored its old trusted profile");
        context.profiles.failClear = false;
        context.api.challengeError = ClientApiError::AccessKeyBound;
        const auto replacement = restarted.replacePendingAccessKey(ownerActionTestKey());
        expect(replacement.error == EnrollmentLifecycleError::ApiFailure &&
            replacement.apiError == ClientApiError::AccessKeyBound &&
            context.api.challengeCalls == 2U && context.api.refreshCalls == refreshes &&
            context.api.completeCalls == completions && !context.store.record &&
            !context.profiles.cachedManifest && !context.pending.record && !context.control.record,
            "new owner key was ignored for the revoked cache or replayed the old pending operation");
    }
}

void expiredOrUnclearedPendingCompletionFailsClosed()
{
    Context expired;
    expired.api.completeError = ClientApiError::TransportFailure;
    const auto ambiguous = expired.enroll();
    expect(
        ambiguous.error == EnrollmentLifecycleError::ApiFailure &&
            expired.pending.record.has_value(),
        "failed completion did not retain pending record");
    const auto completeCalls = expired.api.completeCalls;
    const auto original = clonePendingEnrollment(*expired.pending.record);
    expired.clock.current = Now + 86401;
    EnrollmentLifecycle expiredResume(
        configuration(),
        expired.api,
        expired.store,
        expired.pending,
        expired.control,
        expired.profiles,
        expired.clock,
        expired.ids);
    const auto expiredResult =
        expiredResume.resumePendingEnrollment();
    expect(
        expiredResult.error ==
                EnrollmentLifecycleError::ApiFailure &&
            expiredResult.apiError == ClientApiError::TransportFailure &&
            expiredResult.state == EnrollmentState::RecoveryRequired &&
            expired.api.completeCalls == completeCalls + 1U &&
            expired.pending.record && expired.pending.resetCalls == 0U &&
            expired.pending.record->idempotencyKey == original.idempotencyKey &&
            expired.pending.record->challengeId == original.challengeId &&
            expired.pending.record->challengeNonce == original.challengeNonce &&
            expired.pending.record->identity.signingPublicKey == original.identity.signingPublicKey,
        "aged pending completion was locally vetoed or lost its exact recovery binding");

    Context extended;
    extended.api.completeError = ClientApiError::TransportFailure;
    expect(
        extended.enroll().error ==
                EnrollmentLifecycleError::ApiFailure &&
            extended.pending.record.has_value(),
        "failed completion did not create a bounded pending record");
    extended.clock.current = Now - 120;
    const auto futureRetryUntil = extended.pending.record->retryUntilUnixSeconds;
    const auto extendedCompleteCalls = extended.api.completeCalls;
    EnrollmentLifecycle extendedResume(
        configuration(),
        extended.api,
        extended.store,
        extended.pending,
        extended.control,
        extended.profiles,
        extended.clock,
        extended.ids);
    const auto extendedResult =
        extendedResume.discardExpiredPendingEnrollment();
    expect(
        extendedResult.error == EnrollmentLifecycleError::ApiFailure &&
            extendedResult.apiError == ClientApiError::TransportFailure &&
            extended.api.completeCalls == extendedCompleteCalls + 1U &&
            extended.pending.record &&
            extended.pending.record->retryUntilUnixSeconds == futureRetryUntil &&
            extended.pending.resetCalls == 0U,
        "backward clock correction expired or discarded still-future pending enrollment");
    extended.api.completeError = ClientApiError::None;
    expect(extendedResume.resumePendingEnrollment().succeeded() && !extended.pending.record,
        "future pending enrollment could not complete after backward clock correction");

    Context delayed;
    delayed.api.completeCommitsBeforeError = true;
    delayed.api.completeError = ClientApiError::TransportFailure;
    const auto delayedAmbiguous = delayed.enroll();
    expect(
        delayedAmbiguous.error == EnrollmentLifecycleError::ApiFailure &&
            delayed.pending.record.has_value(),
        "delayed completion did not retain pending recovery state");
    delayed.clock.current = Now + 1000;
    EnrollmentLifecycle delayedResume(
        configuration(),
        delayed.api,
        delayed.store,
        delayed.pending,
        delayed.control,
        delayed.profiles,
        delayed.clock,
        delayed.ids);
    const auto delayedRecovery =
        delayedResume.resumePendingEnrollment();
    expect(
        delayedRecovery.succeeded() &&
            delayedRecovery.state ==
                EnrollmentState::EnrolledOffline &&
            delayed.store.record.has_value() &&
            !delayed.pending.record.has_value() &&
            !delayedResume.hasUsableAccessToken(),
        "expired replay access token was exposed or blocked recovery");
    const auto refreshed = delayedResume.refreshSession();
    expect(
        refreshed.succeeded() &&
            refreshed.state == EnrollmentState::EnrolledOnline &&
            delayedResume.hasUsableAccessToken(),
        "stored refresh credential could not replace stale replay token");

    Context uncleared;
    uncleared.pending.failClear = true;
    const auto clearFailure = uncleared.enroll();
    expect(
        clearFailure.error ==
                EnrollmentLifecycleError::
                    PendingEnrollmentStoreFailure &&
            clearFailure.state == EnrollmentState::RecoveryRequired &&
            uncleared.store.record.has_value() &&
            uncleared.pending.record.has_value() &&
            !uncleared.lifecycle.hasUsableAccessToken(),
        "journal clear failure exposed session or lost recovery state");
    uncleared.pending.failClear = false;
    EnrollmentLifecycle clearResume(
        configuration(),
        uncleared.api,
        uncleared.store,
        uncleared.pending,
        uncleared.control,
        uncleared.profiles,
        uncleared.clock,
        uncleared.ids);
    expect(
        clearResume.resumePendingEnrollment().succeeded() &&
            uncleared.api.completionReplays == 1U &&
            !uncleared.pending.record.has_value(),
        "journal clear failure was not recoverable by exact replay");
}

// Local wall-clock expiry cannot prove that a completion was not committed.
void localExpiryReconcilesCommittedRecoveryWithoutClockCorrection()
{
    Context context;
    context.api.completeCommitsBeforeError = true;
    context.api.completeError = ClientApiError::TransportFailure;
    expect(context.lifecycle.enrollWithAccessKey(ownerActionTestKey()).apiError == ClientApiError::TransportFailure &&
        context.pending.record && context.api.completionCommitted && !context.store.record,
        "committed expiry fixture did not preserve an ambiguous operation");
    const auto original = clonePendingEnrollment(*context.pending.record);
    context.clock.current = Now + 86401;
    const auto completions = context.api.completeCalls;
    EnrollmentLifecycle restarted(configuration(), context.api, context.store, context.pending,
        context.control, context.profiles, context.clock, context.ids);
    const auto recovered = restarted.discardExpiredPendingEnrollment();
    expect(recovered.succeeded() && recovered.state == EnrollmentState::EnrolledOffline &&
        context.store.record && !context.pending.record &&
        context.api.challengeCalls == 1U && context.api.completionReplays == 1U &&
        context.api.completionIdempotencyKey == original.idempotencyKey &&
        context.store.record->identity.signingPublicKey == original.identity.signingPublicKey &&
        context.store.record->identity.encryptionPublicKey == original.identity.encryptionPublicKey &&
        context.pending.resetCalls == 0U && context.api.completeCalls == completions + 1U &&
        !restarted.hasUsableAccessToken(),
        "aged committed completion required clock correction, changed identity or exposed its expired token");
}

void staleOperationsPreserveExactEnrollmentAndRefreshJournals()
{
    Context enrollment;
    enrollment.api.completeCommitsBeforeError = true;
    enrollment.api.completeError = ClientApiError::TransportFailure;
    expect(enrollment.lifecycle.enrollWithAccessKey(ownerActionTestKey()).apiError == ClientApiError::TransportFailure &&
        enrollment.pending.record && enrollment.api.completionCommitted && !enrollment.store.record,
        "stale completion fixture did not lose a committed response");
    const auto original = clonePendingEnrollment(*enrollment.pending.record);
    enrollment.api.completionReplayError = ClientApiError::StaleOperation;
    EnrollmentLifecycle restarted(configuration(), enrollment.api, enrollment.store, enrollment.pending,
        enrollment.control, enrollment.profiles, enrollment.clock, enrollment.ids);
    for (const auto age : {601, 86401}) {
        enrollment.clock.current = Now + age;
        const auto stale = restarted.replacePendingAccessKey(ownerActionTestKey());
        expect(stale.error == EnrollmentLifecycleError::ApiFailure && stale.apiError == ClientApiError::StaleOperation &&
            stale.state == EnrollmentState::RecoveryRequired && enrollment.pending.record && !enrollment.store.record &&
            enrollment.pending.record->idempotencyKey == original.idempotencyKey &&
            enrollment.pending.record->challengeId == original.challengeId &&
            enrollment.pending.record->challengeNonce == original.challengeNonce &&
            enrollment.pending.record->identity.signingPublicKey == original.identity.signingPublicKey &&
            enrollment.pending.record->identity.encryptionPublicKey == original.identity.encryptionPublicKey &&
            enrollment.api.challengeCalls == 1U && enrollment.pending.resetCalls == 0U &&
            enrollment.pending.clearCalls == 0U && enrollment.api.completeContexts.back().idempotencyKey == original.idempotencyKey,
            "typed stale completion was treated as expiry or replaced its unknown committed identity");
    }
    expect(enrollment.api.completeCalls == 3U && enrollment.api.completionReplays == 2U,
        "stale completion triggered an unbounded synchronous retry loop");

    Context refresh;
    expect(refresh.enroll().succeeded(), "stale refresh enrollment failed");
    const auto oldRefresh = std::vector<std::uint8_t>(refresh.store.record->refreshCredential.bytes().begin(),
        refresh.store.record->refreshCredential.bytes().end());
    refresh.api.refreshCommitsBeforeError = true;
    refresh.api.refreshError = ClientApiError::TransportFailure;
    expect(refresh.lifecycle.refreshSession().apiError == ClientApiError::TransportFailure && refresh.control.record &&
        refresh.api.refreshCommitted && !std::ranges::equal(oldRefresh, refresh.api.currentRefresh),
        "stale refresh fixture did not rotate the server credential before losing its response");
    const auto key = refresh.control.record->idempotencyKey;
    const auto signing = refresh.control.record->signingPublicKey;
    refresh.api.refreshReplayError = ClientApiError::StaleOperation;
    EnrollmentLifecycle resumed(configuration(), refresh.api, refresh.store, refresh.pending,
        refresh.control, refresh.profiles, refresh.clock, refresh.ids);
    for (const auto age : {601, 86401}) {
        refresh.clock.current = Now + age;
        const auto stale = resumed.resumePendingControlOperation();
        expect(stale.error == EnrollmentLifecycleError::ApiFailure && stale.apiError == ClientApiError::StaleOperation &&
            stale.state == EnrollmentState::RecoveryRequired && refresh.control.record && refresh.store.record &&
            refresh.control.record->idempotencyKey == key && refresh.control.record->signingPublicKey == signing &&
            refresh.control.record->phase == ClientControlOperationPhase::Prepared &&
            std::ranges::equal(refresh.control.record->requestCredential.bytes(), oldRefresh) &&
            std::ranges::equal(refresh.store.record->refreshCredential.bytes(), oldRefresh) &&
            refresh.api.refreshContexts.back().idempotencyKey == key && refresh.control.resetCalls == 0U &&
            refresh.api.refreshReuseRejections == 0U && !resumed.hasUsableAccessToken(),
            "typed stale refresh reused its consumed credential as a new operation or lost rotation recovery");
    }
    expect(refresh.api.refreshCalls == 3U && refresh.api.refreshReplays == 2U,
        "stale refresh triggered an unbounded synchronous retry loop");
}

void serverRetryDelaySurvivesEnrollmentAndControlFailures()
{
    const auto minimumDelay = std::chrono::seconds{60};
    Context challenge;
    challenge.api.retryAfter = minimumDelay;
    challenge.api.challengeError = ClientApiError::RequestInProgress;
    const auto deferredChallenge = challenge.enroll();
    expect(deferredChallenge.apiError == ClientApiError::RequestInProgress &&
        deferredChallenge.retryAfter == minimumDelay && !challenge.pending.record,
        "challenge refusal lost its server retry delay");

    Context completion;
    completion.api.retryAfter = minimumDelay;
    completion.api.completeError = ClientApiError::ProvisioningFailed;
    const auto deferredCompletion = completion.enroll();
    expect(deferredCompletion.apiError == ClientApiError::ProvisioningFailed &&
        deferredCompletion.retryAfter == minimumDelay && completion.pending.record,
        "pending completion refusal lost its server retry delay");

    for (const auto operation : {ClientControlOperation::RefreshSession,
        ClientControlOperation::ReconcileProfile, ClientControlOperation::RevokeDevice}) {
        Context control;
        expect(control.enroll().succeeded(), "retry delay control fixture did not enroll");
        control.api.retryAfter = minimumDelay;
        control.api.refreshError = ClientApiError::RequestInProgress;
        control.api.reconcileError = ClientApiError::RequestInProgress;
        control.api.revokeError = ClientApiError::RequestInProgress;
        const auto deferred = operation == ClientControlOperation::RefreshSession ? control.lifecycle.refreshSession() :
            operation == ClientControlOperation::ReconcileProfile ? control.lifecycle.reconcileProfile(42U) :
            control.lifecycle.revokeDevice();
        expect(deferred.apiError == ClientApiError::RequestInProgress && deferred.retryAfter == minimumDelay &&
            control.control.record && control.control.record->operation == operation,
            "control refusal lost its server retry delay or original operation");
    }

    Context profile;
    expect(profile.enroll().succeeded(), "retry delay profile fixture did not enroll");
    profile.api.retryAfter = minimumDelay;
    profile.api.renewalError = ClientApiError::ProvisioningFailed;
    const auto deferredProfile = profile.lifecycle.updateProfile(42U);
    expect(deferredProfile.apiError == ClientApiError::ProvisioningFailed &&
        deferredProfile.retryAfter == minimumDelay && profile.store.record,
        "profile refusal lost its server retry delay or accepted device identity");
}

// A challenge the service has discarded is a dead end the moment it says so.
//
// Holding the record for its full retry window would be right for a dropped
// connection and wrong here: the answer will not change, and the device would
// sit unusable for a day before a timer reached the conclusion the service
// already stated in the reply.
void aDiscardedChallengeFreesTheDeviceImmediately()
{
    Context context;
    context.api.completeError = ClientApiError::EnrollmentExpired;
    const auto refused = context.enroll();
    expect(
        refused.error ==
                EnrollmentLifecycleError::PendingEnrollmentExpired &&
            refused.apiError == ClientApiError::EnrollmentExpired &&
            refused.state == EnrollmentState::Unenrolled,
        "a discarded challenge did not free the device");
    expect(
        !context.pending.record.has_value() &&
            context.pending.resetCalls == 1U &&
            !context.store.record.has_value(),
        "a discarded challenge left an enrolment on file");

    Context aged;
    aged.api.completeError = ClientApiError::TransportFailure;
    expect(aged.lifecycle.enrollWithAccessKey(ownerActionTestKey()).apiError == ClientApiError::TransportFailure &&
        aged.pending.record, "aged discarded challenge fixture failed");
    const auto original = clonePendingEnrollment(*aged.pending.record);
    aged.clock.current = Now + 86401;
    aged.api.completeError = ClientApiError::EnrollmentExpired;
    EnrollmentLifecycle restarted(configuration(), aged.api, aged.store, aged.pending,
        aged.control, aged.profiles, aged.clock, aged.ids);
    const auto terminal = restarted.replacePendingAccessKey(ownerActionTestKey());
    expect(terminal.error == EnrollmentLifecycleError::PendingEnrollmentExpired &&
        terminal.apiError == ClientApiError::EnrollmentExpired && terminal.state == EnrollmentState::Unenrolled &&
        !aged.pending.record && !aged.store.record && aged.pending.resetCalls == 1U &&
        aged.api.challengeCalls == 1U && aged.api.completeCalls == 2U &&
        aged.api.completeContexts.back().idempotencyKey == original.idempotencyKey,
        "local expiry blocked terminal server cleanup or same-key submission created a different challenge");

    // Any other refusal still keeps the record: a dropped connection says
    // nothing about whether the service acted on the request, and throwing the
    // record away would strand a device it may have already created.
    Context dropped;
    dropped.api.completeError = ClientApiError::TransportFailure;
    const auto interrupted = dropped.enroll();
    expect(
        interrupted.error == EnrollmentLifecycleError::ApiFailure &&
            interrupted.state == EnrollmentState::RecoveryRequired &&
            dropped.pending.record.has_value() &&
            dropped.pending.resetCalls == 0U,
        "an interrupted completion was discarded as if it were refused");
}

// Credentials outlive the record that produced them. An attempt that stored
// them and died before clearing its own journal entry leaves a device that is
// enrolled and only looks stuck; reporting it as unenrolled would invite the
// user to spend a second device slot reaching the state they are already in.
void discardingKeepsAnAlreadyEnrolledDeviceEnrolled()
{
    Context context;
    context.pending.failClear = true;
    expect(
        context.enroll().error ==
                EnrollmentLifecycleError::
                    PendingEnrollmentStoreFailure &&
            context.store.record.has_value() &&
            context.pending.record.has_value(),
        "stored-credentials-with-stale-record fixture was not created");

    context.pending.failClear = false;
    context.clock.current = Now + 86400;
    const auto discarded =
        context.lifecycle.discardExpiredPendingEnrollment();
    expect(
        discarded.succeeded() &&
            discarded.state == EnrollmentState::EnrolledOffline &&
            !context.pending.record.has_value() &&
            context.store.record.has_value(),
        "discarding a stale record disowned an enrolled device");
}

// A record that cannot be removed must not be reported as removed: saying the
// device is free while the record is still on disk sends the next activation
// straight back into the same block.
void discardFailureStaysInRecovery()
{
    Context context;
    context.api.completeError = ClientApiError::TransportFailure;
    expect(
        context.enroll().error == EnrollmentLifecycleError::ApiFailure,
        "discard failure fixture was not created");
    context.clock.current = Now + 86400;
    context.pending.failReset = true;

    const auto failed =
        context.lifecycle.discardExpiredPendingEnrollment();
    expect(
        failed.error ==
                EnrollmentLifecycleError::ApiFailure &&
            failed.apiError == ClientApiError::TransportFailure &&
            failed.state == EnrollmentState::RecoveryRequired &&
            context.pending.resetCalls == 0U && context.pending.record.has_value(),
        "local expiry removed an unresolved record instead of asking the server");
}

void profileFailureRecoversCommittedIdentityWithFreshProfile()
{
    Context context;
    context.profiles.failInstall = true;
    const auto failed = context.enroll();
    expect(
        failed.error == EnrollmentLifecycleError::ProfileFailure &&
            failed.state == EnrollmentState::RecoveryRequired,
        "manifest rejection did not require recovery");
    expect(
        context.store.record.has_value() &&
            !context.lifecycle.hasUsableAccessToken(),
        "profile failure lost recovery credentials or exposed session");

    context.profiles.failInstall = false;
    EnrollmentLifecycle resumed(
        configuration(),
        context.api,
        context.store,
        context.pending,
        context.control,
        context.profiles,
        context.clock,
        context.ids);
    const auto completeCalls = context.api.completeCalls;
    const auto recovered = resumed.recoverCommittedEnrollment();
    expect(
        recovered.succeeded() && recovered.manifest.has_value() &&
            context.api.completeCalls == completeCalls && context.api.completionReplays == 0U &&
            context.api.refreshCalls == 1U && context.api.fetchCalls == 1U &&
            !context.pending.record.has_value(),
        "committed identity replayed completion instead of fetching a fresh profile");
    expect(
        resumed.hasUsableAccessToken(),
        "committed-identity recovery discarded the refreshed access token");
}

void refreshRotatesCredentialAndRejectsReuse()
{
    Context context;
    expect(context.enroll().succeeded(), "enrollment failed");
    const std::vector<std::uint8_t> oldRefresh(
        context.store.record->refreshCredential.bytes().begin(),
        context.store.record->refreshCredential.bytes().end());
    const auto refreshed = context.lifecycle.refreshSession();
    expect(refreshed.succeeded(), "session refresh failed");
    expect(
        context.store.saveCalls == 2U &&
            !std::ranges::equal(
                context.store.record->refreshCredential.bytes(),
                oldRefresh),
        "refresh credential was not rotated atomically");

    const auto replay = context.api.refreshSession(
        {
            .requestId =
                "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
            .idempotencyKey =
                "ffffffff-ffff-4fff-8fff-ffffffffffff",
        },
        DeviceId,
        oldRefresh,
        "header.payload.signature");
    expect(
        replay.error == ClientApiError::ReplayRejected &&
            context.api.refreshReuseRejections == 1U,
        "old refresh credential was reusable");

    const std::vector<std::uint8_t> currentRefresh =
        context.api.currentRefresh;
    const ClientRequestContext firstProofContext{
        .requestId =
            "12121212-1212-4212-8212-121212121212",
        .idempotencyKey =
            "13131313-1313-4313-8313-131313131313",
    };
    const auto firstProofUse = context.api.refreshSession(
        firstProofContext,
        DeviceId,
        currentRefresh,
        "replay.header.signature");
    expect(firstProofUse.succeeded(), "fresh proof was rejected");
    const auto repeatedProof = context.api.refreshSession(
        {
            .requestId =
                "14141414-1414-4414-8414-141414141414",
            .idempotencyKey =
                "15151515-1515-4515-8515-151515151515",
        },
        DeviceId,
        context.api.currentRefresh,
        "replay.header.signature");
    expect(
        repeatedProof.error == ClientApiError::ReplayRejected,
        "reused DPoP proof was accepted");
}

void profileUpdateHandlesModifiedAndNotModifiedThroughLifecycle()
{
    Context context;
    expect(context.enroll().succeeded(), "enrollment failed");
    const auto modified = context.lifecycle.updateProfile();
    expect(
        modified.succeeded() &&
            context.profiles.installCalls == 2U,
        "modified profile did not re-enter install boundary");
    const auto notModified = context.lifecycle.updateProfile();
    expect(
        notModified.succeeded() &&
            context.profiles.loadCalls == 1U,
        "304 path did not revalidate cached manifest");
    const auto reconciled = context.lifecycle.reconcileProfile(42U);
    expect(
        reconciled.succeeded() &&
            context.api.reconcileCalls == 1U,
        "profile reconcile did not use authenticated API boundary");
}

void forcedRenewalEstablishesEtagAndPreservesEnrollment()
{
    Context context;
    expect(context.enroll().succeeded(), "enrollment failed");
    const auto renewed = context.lifecycle.updateProfile(42U);
    expect(renewed.succeeded() && renewed.manifest->version == 43U &&
               context.api.fetchCalls == 2U &&
               !context.api.fetchContexts[0].requiredProfileVersion &&
               context.api.fetchEtags[0].empty() &&
               context.api.fetchContexts[1].requiredProfileVersion == 42U &&
               context.api.fetchEtags[1] == "\"profile-v1\"" &&
               context.api.renewalIssuances == 1U,
           "restart recovery did not establish then fence exactly one renewal");
    expect(context.api.challengeCalls == 1U && context.api.completeCalls == 1U &&
               context.api.reconcileCalls == 0U && context.store.saveCalls == 1U &&
               context.profiles.clearCalls == 0U && !context.control.record &&
               context.lifecycle.hasUsableAccessToken(),
           "temporal recovery changed enrollment or erased durable profile state");

    Context latest;
    expect(latest.enroll().succeeded(), "enrollment failed");
    latest.api.profileRenewed = true;
    const auto alreadyRenewed = latest.lifecycle.updateProfile(42U);
    expect(alreadyRenewed.succeeded() && alreadyRenewed.manifest->version == 43U &&
               latest.api.fetchCalls == 1U && latest.api.renewalIssuances == 0U,
           "an already newer signed profile caused unnecessary issuance");
    expect(latest.lifecycle.updateProfile(0U).error ==
               EnrollmentLifecycleError::InvalidInput && latest.api.fetchCalls == 1U,
           "zero renewal fence reached the network");
}

void forcedRenewalRetriesSameFenceAfterLostResponse()
{
    Context context;
    expect(context.enroll().succeeded() &&
               context.lifecycle.updateProfile().succeeded(), "setup failed");
    context.api.renewalCommitsBeforeError = true;
    context.api.renewalError = ClientApiError::TransportFailure;
    const auto lost = context.lifecycle.updateProfile(42U);
    expect(lost.apiError == ClientApiError::TransportFailure &&
               context.api.renewalIssuances == 1U &&
               context.lifecycle.hasUsableAccessToken(),
           "ambiguous renewal destroyed the session or did not model issuance");
    context.api.renewalError = ClientApiError::None;
    const auto replayed = context.lifecycle.updateProfile(42U);
    expect(replayed.succeeded() && replayed.manifest->version == 43U &&
               context.api.renewalIssuances == 1U && context.api.fetchCalls == 3U &&
               context.api.fetchEtags[1] == context.api.fetchEtags[2] &&
               context.api.fetchContexts[1].requiredProfileVersion ==
                   context.api.fetchContexts[2].requiredProfileVersion &&
               context.api.fetchContexts[1].requestId !=
                   context.api.fetchContexts[2].requestId,
           "renewal retry changed its issuance fence or reused request identity");
}

void forcedRenewalRejectsUnchangedSignedVersionAndNotModified()
{
    Context context;
    expect(context.enroll().succeeded() &&
               context.lifecycle.updateProfile().succeeded(), "setup failed");
    context.api.returnStaleRenewal = true;
    const auto stale = context.lifecycle.updateProfile(42U);
    expect(stale.error == EnrollmentLifecycleError::InvalidApiResponse &&
               stale.apiError == ClientApiError::InvalidResponse &&
               !stale.manifest.has_value() && context.lifecycle.hasUsableAccessToken(),
           "same signed version satisfied temporal renewal");
    context.api.forceNotModified = true;
    const auto loadsBefore = context.profiles.loadCalls;
    const auto unchanged = context.lifecycle.updateProfile(42U);
    expect(unchanged.error == EnrollmentLifecycleError::InvalidApiResponse &&
               context.profiles.loadCalls == loadsBefore,
           "forced renewal accepted 304 and reloaded rejected cached authority");
    context.api.forceNotModified = false;
    context.api.returnStaleRenewal = false;
    const auto fresh = context.lifecycle.updateProfile(42U);
    expect(fresh.succeeded() && fresh.manifest->version == 43U &&
               context.api.fetchEtags.back() == "\"profile-v1\"",
           "invalid renewal responses discarded the retry validator");
}

void profileResponseValidatorsProtectTheHttpBoundary()
{
    Context invalidTag;
    expect(invalidTag.enroll().succeeded(), "enrollment failed");
    invalidTag.api.invalidProfileEtag = true;
    const auto badTag = invalidTag.lifecycle.updateProfile();
    expect(
        badTag.error == EnrollmentLifecycleError::InvalidApiResponse &&
            invalidTag.profiles.installCalls == 1U,
        "invalid ETag reached the manifest install boundary");

    Context unsolicitedNotModified;
    expect(
        unsolicitedNotModified.enroll().succeeded(),
        "enrollment failed");
    unsolicitedNotModified.api.forceNotModified = true;
    const auto unsolicited =
        unsolicitedNotModified.lifecycle.updateProfile();
    expect(
        unsolicited.error ==
                EnrollmentLifecycleError::InvalidApiResponse &&
            unsolicitedNotModified.profiles.loadCalls == 0U,
        "304 without an If-None-Match validator was accepted");

    Context retainedTag;
    expect(retainedTag.enroll().succeeded(), "enrollment failed");
    expect(
        retainedTag.lifecycle.updateProfile().succeeded(),
        "modified profile response failed");
    retainedTag.api.omitNotModifiedEtag = true;
    expect(
        retainedTag.lifecycle.updateProfile().succeeded() &&
            retainedTag.lifecycle.updateProfile().succeeded(),
        "304 without a repeated ETag erased the stored validator");
    retainedTag.api.bodyOnNotModified = true;
    const auto unexpectedBody = retainedTag.lifecycle.updateProfile();
    expect(
        unexpectedBody.error ==
            EnrollmentLifecycleError::InvalidApiResponse,
        "304 response body was accepted");
}

void partialServerOperationsEnterRecovery()
{
    Context refreshTransport;
    expect(refreshTransport.enroll().succeeded(), "enrollment failed");
    refreshTransport.api.refreshError =
        ClientApiError::TransportFailure;
    const auto ambiguousRefresh =
        refreshTransport.lifecycle.refreshSession();
    expect(
        ambiguousRefresh.error == EnrollmentLifecycleError::ApiFailure &&
            ambiguousRefresh.state ==
                EnrollmentState::RecoveryRequired &&
            !refreshTransport.lifecycle.hasUsableAccessToken(),
        "ambiguous refresh response left the old session usable");

    Context refreshStorage;
    expect(refreshStorage.enroll().succeeded(), "enrollment failed");
    refreshStorage.store.failSave = true;
    const auto failedRefresh =
        refreshStorage.lifecycle.refreshSession();
    expect(
        failedRefresh.error ==
                EnrollmentLifecycleError::CredentialStoreFailure &&
            failedRefresh.state == EnrollmentState::RecoveryRequired &&
            !refreshStorage.lifecycle.hasUsableAccessToken(),
        "rotated server session left stale local session usable");

    Context revokeTransport;
    expect(revokeTransport.enroll().succeeded(), "enrollment failed");
    revokeTransport.api.revokeError =
        ClientApiError::TransportFailure;
    const auto ambiguousRevoke =
        revokeTransport.lifecycle.revokeDevice();
    expect(
        ambiguousRevoke.error == EnrollmentLifecycleError::ApiFailure &&
            ambiguousRevoke.state ==
                EnrollmentState::RecoveryRequired &&
            !revokeTransport.lifecycle.hasUsableAccessToken() &&
            revokeTransport.store.record.has_value(),
        "ambiguous revoke response discarded recovery or kept session");

    Context invalidRevoke;
    expect(invalidRevoke.enroll().succeeded(), "enrollment failed");
    invalidRevoke.api.invalidRevokeOperation = true;
    const auto failedRevoke =
        invalidRevoke.lifecycle.revokeDevice();
    expect(
        failedRevoke.error ==
                EnrollmentLifecycleError::InvalidApiResponse &&
            failedRevoke.state == EnrollmentState::RecoveryRequired &&
            !invalidRevoke.lifecycle.hasUsableAccessToken(),
        "server-side revoke with invalid receipt remained online");
}

void revokeClearsProfileThenCredentials()
{
    Context context;
    expect(context.enroll().succeeded(), "enrollment failed");
    const auto revoked = context.lifecycle.revokeDevice();
    expect(
        revoked.succeeded() &&
            revoked.state == EnrollmentState::Revoked,
        "device revoke did not reach revoked state");
    expect(
        context.profiles.clearCalls == 1U &&
            context.store.clearCalls == 1U &&
            !context.store.record.has_value(),
        "revoke did not clear profile and credentials");
    expect(
        context.profiles.lastClearOperation == RevokeOperationId &&
            context.store.lastClearOperation == RevokeOperationId,
        "local cleanup was not bound to server operation");
    expect(
        !context.lifecycle.hasUsableAccessToken(),
        "revoked lifecycle retained access token");
    expect(
        context.lifecycle.loadOfflineProfile().error ==
            EnrollmentLifecycleError::CredentialStoreFailure,
        "revoked identity remained usable offline");
}

void cleanupFailureKeepsIdentityForExplicitRecovery()
{
    Context context;
    expect(context.enroll().succeeded(), "enrollment failed");
    context.profiles.failClear = true;
    const auto result = context.lifecycle.revokeDevice();
    expect(
        result.error ==
                EnrollmentLifecycleError::LocalCleanupFailure &&
            result.state == EnrollmentState::RecoveryRequired,
        "local cleanup failure was hidden");
    expect(
        context.store.record.has_value() &&
            context.store.clearCalls == 0U,
        "credentials were deleted before profile cleanup succeeded");
    expect(
        !context.lifecycle.hasUsableAccessToken(),
        "server-revoked session remained usable");
}

void controlOperationLostResponsesReplayAfterRestart()
{
    Context refresh;
    expect(refresh.enroll().succeeded(), "refresh enrollment failed");
    refresh.api.refreshCommitsBeforeError = true;
    refresh.api.refreshError = ClientApiError::TransportFailure;
    const auto lostRefresh = refresh.lifecycle.refreshSession();
    expect(
        lostRefresh.error == EnrollmentLifecycleError::ApiFailure &&
            lostRefresh.state == EnrollmentState::RecoveryRequired &&
            refresh.control.record.has_value() &&
            refresh.control.record->phase ==
                ClientControlOperationPhase::Prepared,
        "lost refresh response did not retain prepared operation");
    const auto refreshKey = refresh.api.refreshIdempotencyKey;
    const auto refreshProof = refresh.api.refreshProof;
    const auto refreshRequest = refresh.api.refreshRequestId;
    EnrollmentLifecycle resumedRefresh(
        configuration(),
        refresh.api,
        refresh.store,
        refresh.pending,
        refresh.control,
        refresh.profiles,
        refresh.clock,
        refresh.ids);
    const auto recoveredRefresh =
        resumedRefresh.resumePendingControlOperation();
    expect(
        recoveredRefresh.succeeded() &&
            recoveredRefresh.state ==
                EnrollmentState::EnrolledOnline &&
            refresh.api.refreshReplays == 1U &&
            refresh.api.refreshIdempotencyKey == refreshKey &&
            refresh.api.refreshReplayRequestId != refreshRequest &&
            refresh.api.refreshReplayProof != refreshProof &&
            !refresh.control.record.has_value() &&
            resumedRefresh.hasUsableAccessToken(),
        "lost refresh response was not exactly replayed after restart");

    Context reconcile;
    expect(
        reconcile.enroll().succeeded(),
        "reconcile enrollment failed");
    reconcile.api.reconcileCommitsBeforeError = true;
    reconcile.api.reconcileError =
        ClientApiError::TransportFailure;
    const auto lostReconcile =
        reconcile.lifecycle.reconcileProfile(42U);
    expect(
        lostReconcile.error ==
                EnrollmentLifecycleError::ApiFailure &&
            reconcile.control.record.has_value() &&
            reconcile.control.record->operation ==
                ClientControlOperation::ReconcileProfile,
        "lost reconcile response did not retain exact operation");
    const auto reconcileKey =
        reconcile.api.reconcileIdempotencyKey;
    const auto reconcileProof = reconcile.api.reconcileProof;
    EnrollmentLifecycle resumedReconcile(
        configuration(),
        reconcile.api,
        reconcile.store,
        reconcile.pending,
        reconcile.control,
        reconcile.profiles,
        reconcile.clock,
        reconcile.ids);
    const auto recoveredReconcile =
        resumedReconcile.resumePendingControlOperation();
    expect(
        recoveredReconcile.succeeded() &&
            reconcile.api.reconcileReplays == 1U &&
            reconcile.api.reconcileIdempotencyKey ==
                reconcileKey &&
            reconcile.api.reconcileReplayRequestId !=
                reconcile.api.reconcileRequestId &&
            reconcile.api.reconcileReplayProof != reconcileProof &&
            !reconcile.control.record.has_value(),
        "lost reconcile response was not replayed after restart");

    Context revoke;
    expect(revoke.enroll().succeeded(), "revoke enrollment failed");
    revoke.api.revokeCommitsBeforeError = true;
    revoke.api.revokeError = ClientApiError::TransportFailure;
    const auto lostRevoke = revoke.lifecycle.revokeDevice();
    expect(
        lostRevoke.error == EnrollmentLifecycleError::ApiFailure &&
            revoke.store.record.has_value() &&
            revoke.control.record.has_value() &&
            revoke.control.record->operation ==
                ClientControlOperation::RevokeDevice,
        "lost revoke response discarded recovery material");
    const auto revokeKey = revoke.api.revokeIdempotencyKey;
    EnrollmentLifecycle resumedRevoke(
        configuration(),
        revoke.api,
        revoke.store,
        revoke.pending,
        revoke.control,
        revoke.profiles,
        revoke.clock,
        revoke.ids);
    const auto revokeCalls = revoke.api.revokeCalls;
    const auto waitingRevoke = resumedRevoke.resumePendingControlOperation();
    expect(waitingRevoke.error == EnrollmentLifecycleError::PendingDeactivation &&
        waitingRevoke.pendingDeactivation && revoke.api.revokeCalls == revokeCalls &&
        revoke.store.record && revoke.control.record,
        "restart replayed a prepared revoke without the user's decision");
    const auto recoveredRevoke = resumedRevoke.finishPendingDeactivation();
    expect(
        recoveredRevoke.succeeded() &&
            recoveredRevoke.state == EnrollmentState::Revoked &&
            revoke.api.revokeReplays == 1U &&
            revoke.api.revokeIdempotencyKey == revokeKey &&
            revoke.api.revokeReplayRequestId !=
                revoke.api.revokeRequestId &&
            revoke.api.revokeReplayProof !=
                revoke.api.revokeProof &&
            !revoke.store.record.has_value() &&
            !revoke.control.record.has_value(),
        "lost revoke response was not replayed and cleaned after restart");
}

void appliedControlOutcomesRecoverWithoutNetworkReplay()
{
    Context refresh;
    expect(refresh.enroll().succeeded(), "refresh enrollment failed");
    refresh.store.failSave = true;
    const auto failedCommit = refresh.lifecycle.refreshSession();
    expect(
        failedCommit.error ==
                EnrollmentLifecycleError::CredentialStoreFailure &&
            refresh.control.record.has_value() &&
            refresh.control.record->phase ==
                ClientControlOperationPhase::Applied &&
            refresh.api.refreshCalls == 1U,
        "refresh outcome was not durable before credential commit");
    refresh.store.failSave = false;
    EnrollmentLifecycle resumedRefresh(
        configuration(),
        refresh.api,
        refresh.store,
        refresh.pending,
        refresh.control,
        refresh.profiles,
        refresh.clock,
        refresh.ids);
    expect(
        resumedRefresh.resumePendingControlOperation().succeeded() &&
            refresh.api.refreshCalls == 1U &&
            !refresh.control.record.has_value() &&
            resumedRefresh.hasUsableAccessToken(),
        "applied refresh used network instead of local outcome recovery");

    Context refreshClear;
    expect(
        refreshClear.enroll().succeeded(),
        "refresh clear-retry enrollment failed");
    refreshClear.control.failClear = true;
    const auto refreshClearFailure =
        refreshClear.lifecycle.refreshSession();
    expect(
        refreshClearFailure.error ==
                EnrollmentLifecycleError::
                    ControlOperationJournalFailure &&
            refreshClear.control.record.has_value() &&
            refreshClear.control.record->phase ==
                ClientControlOperationPhase::Applied &&
            refreshClear.api.refreshCalls == 1U,
        "refresh journal-clear failure lost the applied outcome");
    refreshClear.control.failClear = false;
    EnrollmentLifecycle resumedRefreshClear(
        configuration(),
        refreshClear.api,
        refreshClear.store,
        refreshClear.pending,
        refreshClear.control,
        refreshClear.profiles,
        refreshClear.clock,
        refreshClear.ids);
    expect(
        resumedRefreshClear.resumePendingControlOperation().succeeded() &&
            refreshClear.api.refreshCalls == 1U &&
            !refreshClear.control.record.has_value() &&
            resumedRefreshClear.hasUsableAccessToken(),
        "applied refresh journal-clear retry repeated the server mutation");

    Context reconcile;
    expect(
        reconcile.enroll().succeeded(),
        "reconcile enrollment failed");
    reconcile.control.failClear = true;
    const auto reconcileClearFailure =
        reconcile.lifecycle.reconcileProfile(42U);
    expect(
        reconcileClearFailure.error ==
                EnrollmentLifecycleError::
                    ControlOperationJournalFailure &&
            reconcile.control.record.has_value() &&
            reconcile.control.record->phase ==
                ClientControlOperationPhase::Applied,
        "reconcile outcome did not survive journal-clear failure");
    reconcile.control.failClear = false;
    EnrollmentLifecycle resumedReconcile(
        configuration(),
        reconcile.api,
        reconcile.store,
        reconcile.pending,
        reconcile.control,
        reconcile.profiles,
        reconcile.clock,
        reconcile.ids);
    expect(
        resumedReconcile.resumePendingControlOperation().succeeded() &&
            reconcile.api.reconcileCalls == 1U &&
            !reconcile.control.record.has_value(),
        "applied reconcile repeated the server mutation");

    Context missingReconcileIdentity;
    expect(
        missingReconcileIdentity.enroll().succeeded(),
        "reconcile enrollment failed");
    missingReconcileIdentity.control.failClear = true;
    expect(
        missingReconcileIdentity.lifecycle.reconcileProfile(42U).error ==
            EnrollmentLifecycleError::
                ControlOperationJournalFailure,
        "applied reconcile fixture was not retained");
    missingReconcileIdentity.control.failClear = false;
    missingReconcileIdentity.store.record.reset();
    EnrollmentLifecycle missingIdentityResume(
        configuration(),
        missingReconcileIdentity.api,
        missingReconcileIdentity.store,
        missingReconcileIdentity.pending,
        missingReconcileIdentity.control,
        missingReconcileIdentity.profiles,
        missingReconcileIdentity.clock,
        missingReconcileIdentity.ids);
    const auto missingIdentity =
        missingIdentityResume.resumePendingControlOperation();
    expect(
        missingIdentity.error ==
                EnrollmentLifecycleError::CredentialStoreFailure &&
            missingReconcileIdentity.control.record.has_value() &&
            !missingIdentityResume.hasUsableAccessToken(),
        "applied reconcile restored access without device identity");

    Context revoke;
    expect(revoke.enroll().succeeded(), "revoke enrollment failed");
    revoke.profiles.failClear = true;
    const auto cleanupFailure = revoke.lifecycle.revokeDevice();
    expect(
        cleanupFailure.error ==
                EnrollmentLifecycleError::LocalCleanupFailure &&
            revoke.control.record.has_value() &&
            revoke.control.record->phase ==
                ClientControlOperationPhase::Applied,
        "revoke outcome was lost before local cleanup");
    revoke.profiles.failClear = false;
    EnrollmentLifecycle resumedRevoke(
        configuration(),
        revoke.api,
        revoke.store,
        revoke.pending,
        revoke.control,
        revoke.profiles,
        revoke.clock,
        revoke.ids);
    expect(
        resumedRevoke.resumePendingControlOperation().succeeded() &&
            revoke.api.revokeCalls == 1U &&
            !revoke.store.record.has_value() &&
            !revoke.control.record.has_value(),
        "applied revoke repeated network or failed local recovery");
}

void controlJournalFailureConflictAndExpiryFailClosed()
{
    Context unavailable;
    expect(unavailable.enroll().succeeded(), "enrollment failed");
    unavailable.control.failPrepare = true;
    const auto prepareFailure =
        unavailable.lifecycle.refreshSession();
    expect(
        prepareFailure.error ==
                EnrollmentLifecycleError::
                    ControlOperationJournalFailure &&
            prepareFailure.controlOperationJournalError ==
                ClientControlOperationJournalError::StorageFailure &&
            unavailable.api.refreshCalls == 0U &&
            !unavailable.lifecycle.hasUsableAccessToken(),
        "control mutation crossed a failed durable prepare");

    Context conflict;
    expect(conflict.enroll().succeeded(), "enrollment failed");
    conflict.api.refreshError = ClientApiError::TransportFailure;
    expect(
        conflict.lifecycle.refreshSession().error ==
            EnrollmentLifecycleError::ApiFailure,
        "pending refresh was not created");
    const auto conflicting = conflict.lifecycle.revokeDevice();
    expect(
        conflicting.error ==
                EnrollmentLifecycleError::ControlOperationConflict &&
            conflict.api.revokeCalls == 0U &&
            conflict.control.record.has_value(),
        "conflicting mutation replaced or bypassed pending refresh");
    const auto profileLoads = conflict.profiles.loadCalls;
    const auto challengeCalls = conflict.api.challengeCalls;
    const auto offlineBypass =
        conflict.lifecycle.loadOfflineProfile();
    const auto enrollmentBypass = conflict.lifecycle.enroll(
        secret("ABCD-EFGH-1234-5678"));
    expect(
        offlineBypass.error ==
                EnrollmentLifecycleError::ControlOperationConflict &&
            enrollmentBypass.error ==
                EnrollmentLifecycleError::ControlOperationConflict &&
            conflict.profiles.loadCalls == profileLoads &&
            conflict.api.challengeCalls == challengeCalls &&
            conflict.control.record.has_value(),
        "pending control operation was bypassed by offline/enroll path");

    Context expired;
    expect(expired.enroll().succeeded(), "enrollment failed");
    expired.api.refreshError = ClientApiError::TransportFailure;
    expect(
        expired.lifecycle.refreshSession().error ==
            EnrollmentLifecycleError::ApiFailure,
        "pending refresh was not created");
    const auto calls = expired.api.refreshCalls;
    expired.clock.current = Now + 86400;
    EnrollmentLifecycle resumed(
        configuration(),
        expired.api,
        expired.store,
        expired.pending,
        expired.control,
        expired.profiles,
        expired.clock,
        expired.ids);
    const auto expiredResult =
        resumed.resumePendingControlOperation();
    expect(
        expiredResult.error == EnrollmentLifecycleError::ApiFailure &&
            expiredResult.apiError == ClientApiError::TransportFailure &&
            expiredResult.state == EnrollmentState::RecoveryRequired &&
            expired.api.refreshCalls == calls + 1U &&
            expired.control.record.has_value(),
        "old authenticated control intent was locally vetoed or discarded");

    const auto controlKey =
        expired.control.record->idempotencyKey;
    const auto wrongControlReset =
        resumed.resetControlOperationAuthorized(
            {
                .expectedIdempotencyKey =
                    "99999999-9999-4999-8999-999999999999",
                .expectedDeviceId = std::string(DeviceId),
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            });
    expect(
        wrongControlReset.error ==
                EnrollmentLifecycleError::AuthorizedResetFailure &&
            wrongControlReset.controlOperationResetDecision ==
                ClientControlOperationResetDecision::
                    OperationMismatch &&
            expired.control.record.has_value(),
        "mismatched authorization cleared control operation");
    const auto controlReset =
        resumed.resetControlOperationAuthorized(
            {
                .expectedIdempotencyKey = controlKey,
                .expectedDeviceId = std::string(DeviceId),
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            });
    expect(
        controlReset.succeeded() &&
            controlReset.state ==
                EnrollmentState::RecoveryRequired &&
            controlReset.controlOperationResetDecision ==
                ClientControlOperationResetDecision::Reset &&
            !expired.control.record.has_value(),
        "exact authorized control reset failed");

    Context pendingReset;
    pendingReset.api.completeError =
        ClientApiError::TransportFailure;
    expect(
        pendingReset.enroll().error ==
                EnrollmentLifecycleError::ApiFailure &&
            pendingReset.pending.record.has_value(),
        "pending enrollment reset fixture was not created");
    const auto originalPending = clonePendingEnrollment(*pendingReset.pending.record);
    const auto completionCalls = pendingReset.api.completeCalls;
    pendingReset.clock.current = Now + 86400;
    const auto localExpiry = pendingReset.lifecycle.resumePendingEnrollment();
    expect(
        localExpiry.error == EnrollmentLifecycleError::ApiFailure &&
            localExpiry.apiError == ClientApiError::TransportFailure &&
            localExpiry.state == EnrollmentState::RecoveryRequired && pendingReset.pending.record &&
            pendingReset.pending.record->idempotencyKey == originalPending.idempotencyKey &&
            pendingReset.pending.record->challengeId == originalPending.challengeId &&
            pendingReset.pending.record->challengeNonce == originalPending.challengeNonce &&
            pendingReset.pending.record->identity.signingPublicKey == originalPending.identity.signingPublicKey &&
            pendingReset.api.completeCalls == completionCalls + 1U && pendingReset.pending.resetCalls == 0U &&
            pendingReset.pending.clearCalls == 0U,
        "local clock expiry changed or discarded the operation before explicit reset authorization");
    const auto pendingKey =
        pendingReset.pending.record->idempotencyKey;
    const auto challengeId =
        pendingReset.pending.record->challengeId;
    const auto wrongPendingReset =
        pendingReset.lifecycle.resetPendingEnrollmentAuthorized(
            {
                .expectedIdempotencyKey =
                    "99999999-9999-4999-8999-999999999999",
                .expectedChallengeId = challengeId,
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            });
    expect(
        wrongPendingReset.error ==
                EnrollmentLifecycleError::AuthorizedResetFailure &&
            wrongPendingReset.pendingEnrollmentResetDecision ==
                PendingEnrollmentResetDecision::PendingMismatch &&
            pendingReset.pending.record.has_value() &&
            pendingReset.pending.record->idempotencyKey == originalPending.idempotencyKey &&
            pendingReset.pending.record->challengeId == originalPending.challengeId,
        "mismatched authorization cleared pending enrollment");
    const auto authorizedPendingReset =
        pendingReset.lifecycle.resetPendingEnrollmentAuthorized(
            {
                .expectedIdempotencyKey = pendingKey,
                .expectedChallengeId = challengeId,
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            });
    expect(
        authorizedPendingReset.succeeded() &&
            authorizedPendingReset.state ==
                EnrollmentState::Unenrolled &&
            authorizedPendingReset.pendingEnrollmentResetDecision ==
                PendingEnrollmentResetDecision::Reset &&
            !pendingReset.pending.record.has_value(),
        "exact authorized pending-enrollment reset failed");
}

void startupRecoveryOrdersControlBeforeOfflineProfile()
{
    Context refresh;
    expect(refresh.enroll().succeeded(), "enrollment failed");
    refresh.api.refreshCommitsBeforeError = true;
    refresh.api.refreshError = ClientApiError::TransportFailure;
    expect(
        refresh.lifecycle.refreshSession().error ==
                EnrollmentLifecycleError::ApiFailure &&
            refresh.control.record.has_value(),
        "pending startup refresh was not created");
    const auto profileLoads = refresh.profiles.loadCalls;
    EnrollmentLifecycle restarted(
        configuration(),
        refresh.api,
        refresh.store,
        refresh.pending,
        refresh.control,
        refresh.profiles,
        refresh.clock,
        refresh.ids);
    const auto recovered = restarted.recoverAtStartup();
    expect(
        recovered.succeeded() &&
            recovered.state == EnrollmentState::EnrolledOnline &&
            recovered.manifest.has_value() &&
            refresh.api.refreshReplays == 1U &&
            refresh.api.fetchCalls == 1U &&
            refresh.profiles.loadCalls == profileLoads &&
            !refresh.control.record.has_value(),
        "startup loaded offline state before control recovery");

    Context offline;
    expect(offline.enroll().succeeded(), "enrollment failed");
    EnrollmentLifecycle offlineRestart(
        configuration(),
        offline.api,
        offline.store,
        offline.pending,
        offline.control,
        offline.profiles,
        offline.clock,
        offline.ids);
    const auto loaded = offlineRestart.recoverAtStartup();
    expect(
        loaded.succeeded() &&
            loaded.state == EnrollmentState::EnrolledOffline &&
            loaded.manifest.has_value(),
        "startup without pending state did not load offline profile");
}

void diagnosticCodesRemainSecretFree()
{
    for (const std::string code :
         {
             std::string(devour::client::clientApiErrorCode(
                 ClientApiError::ReplayRejected)),
             std::string(
                  devour::client::enrollmentLifecycleErrorCode(
                      EnrollmentLifecycleError::ProfileFailure)),
              std::string(
                  devour::client::pendingEnrollmentStoreErrorCode(
                      PendingEnrollmentStoreError::StorageFailure)),
              std::string(
                  devour::client::
                      clientControlOperationJournalErrorCode(
                          ClientControlOperationJournalError::
                              StorageFailure)),
             std::string(devour::client::enrollmentStateCode(
                 EnrollmentState::RecoveryRequired)),
         }) {
        const std::array<std::string_view, 5> sensitiveValues{
            "ABCD-EFGH-1234-5678",
            "refresh-credential",
            "access-token",
            DeviceId,
            ProfileId,
        };
        for (const std::string_view sensitive : sensitiveValues) {
            expect(
                code.find(sensitive) == std::string::npos,
                "lifecycle diagnostic exposed sensitive value");
        }
    }
}

void signedImportUsesEnrolledIdentityWithoutNetworkOrReset()
{
    Context context;
    expect(context.enroll().succeeded(), "import fixture enrollment failed");
    expect(context.lifecycle.updateProfile().succeeded(), "ETag fixture update failed");
    const auto fetchCalls = context.api.fetchCalls;
    const auto result = context.lifecycle.importSignedProfile("signed-manifest-v2");
    expect(result.succeeded() && result.manifest && result.manifest->version == 43U &&
           result.state == EnrollmentState::EnrolledOnline && context.lifecycle.hasUsableAccessToken(),
           "signed import failed or replaced usable session");
    expect(context.profiles.lastDeviceId == DeviceId && context.profiles.lastProfileId == ProfileId &&
           context.profiles.lastEncryptionKeyId == context.store.record->identity.encryptionKeyId,
           "signed import was not checked against enrolled identity");
    expect(context.api.fetchCalls == fetchCalls && context.api.refreshCalls == 0U &&
           context.api.challengeCalls == 1U && context.api.completeCalls == 1U &&
           context.api.reconcileCalls == 0U && context.api.revokeCalls == 0U,
           "offline import performed a network operation");
    expect(context.store.saveCalls == 1U && context.store.clearCalls == 0U &&
           context.profiles.clearCalls == 0U && context.control.resetCalls == 0U &&
           context.pending.resetCalls == 0U, "import rewrote credentials or reset authority");
    context.api.profileRenewed = true;
    expect(context.lifecycle.updateProfile().succeeded() && context.api.fetchEtags.back().empty(),
           "import retained stale HTTP validator");
}

void signedImportWorksWithoutAnAccessToken()
{
    Context context;
    expect(context.enroll().succeeded(), "offline import fixture failed");
    expect(context.lifecycle.loadOfflineProfile().succeeded(), "cannot enter offline state");
    const auto result = context.lifecycle.importSignedProfile("signed-manifest-v2");
    expect(result.succeeded() && result.manifest && result.manifest->version == 43U &&
           result.state == EnrollmentState::EnrolledOffline && !context.lifecycle.hasUsableAccessToken(),
           "offline import required or invented a token");
    expect(context.api.fetchCalls == 0U && context.api.refreshCalls == 0U,
           "offline import attempted HTTP");
}

void signedImportRejectionPreservesEnrollmentAndSession()
{
    Context context;
    expect(context.enroll().succeeded(), "import rejection fixture failed");
    context.profiles.failInstall = true;
    const auto result = context.lifecycle.importSignedProfile("unsigned-or-invalid-document");
    expect(result.error == EnrollmentLifecycleError::ProfileFailure &&
           result.profileError == ProfileLifecycleError::TrustRejected && !result.manifest &&
           context.lifecycle.state() == EnrollmentState::EnrolledOnline &&
           context.lifecycle.hasUsableAccessToken(), "rejected import lost previous enrollment/session");
    expect(context.profiles.cachedVersion == 42U && context.profiles.clearCalls == 0U &&
           context.store.clearCalls == 0U && context.api.fetchCalls == 0U,
           "rejected import cleared the old cache or credentials");
    const auto installs = context.profiles.installCalls;
    expect(context.lifecycle.importSignedProfile("").error == EnrollmentLifecycleError::InvalidInput &&
           context.lifecycle.importSignedProfile(std::string(5U * 1024U * 1024U + 1U, 'x')).error ==
               EnrollmentLifecycleError::InvalidInput && context.profiles.installCalls == installs,
           "unbounded or empty import reached the trust installer");
}

void signedImportCannotBypassEnrollmentAndControlBarriers()
{
    Context missing;
    expect(missing.lifecycle.importSignedProfile("signed-manifest-v2").error ==
               EnrollmentLifecycleError::CredentialStoreFailure && missing.profiles.installCalls == 0U,
           "unenrolled import reached profile trust");
    Context pending;
    pending.api.completeError = ClientApiError::TransportFailure;
    expect(!pending.enroll().succeeded() && pending.pending.record.has_value(), "pending fixture failed");
    expect(!pending.lifecycle.importSignedProfile("signed-manifest-v2").succeeded() &&
           pending.profiles.installCalls == 0U && pending.pending.resetCalls == 0U,
           "signed import bypassed or reset pending enrollment");
    Context control;
    expect(control.enroll().succeeded(), "control import fixture failed");
    control.api.refreshError = ClientApiError::TransportFailure;
    expect(!control.lifecycle.refreshSession().succeeded() && control.control.record.has_value(),
           "pending control fixture failed");
    const auto installs = control.profiles.installCalls;
    expect(control.lifecycle.importSignedProfile("signed-manifest-v2").error ==
               EnrollmentLifecycleError::ControlOperationConflict &&
           control.profiles.installCalls == installs && control.control.resetCalls == 0U,
           "signed import bypassed durable control operation");
}

[[nodiscard]] std::vector<std::uint8_t> decodeProofSegment(std::string encoded)
{
    std::ranges::replace(encoded, '-', '+');
    std::ranges::replace(encoded, '_', '/');
    while (encoded.size() % 4U != 0U) encoded.push_back('=');
    std::vector<std::uint8_t> decoded((encoded.size() / 4U) * 3U);
    const int length = EVP_DecodeBlock(decoded.data(),
        reinterpret_cast<const unsigned char*>(encoded.data()), static_cast<int>(encoded.size()));
    expect(length >= 0, "metadata proof segment decode failed");
    const auto padding = encoded.ends_with("==") ? 2U : encoded.ends_with("=") ? 1U : 0U;
    decoded.resize(static_cast<std::size_t>(length) - padding);
    return decoded;
}

[[nodiscard]] nlohmann::json verifiedProofClaims(const std::string& proof,
    const devour::client::DevicePublicKey& signingPublicKey)
{
    const auto first = proof.find('.');
    const auto last = proof.rfind('.');
    expect(first != std::string::npos && first != last &&
        std::count(proof.begin(), proof.end(), '.') == 2, "transport proof is not a compact JWT");
    const auto header = nlohmann::json::parse(decodeProofSegment(proof.substr(0, first)));
    expect(header.at("alg") == "EdDSA" && header.at("typ") == "dpop+jwt" &&
        header.at("jwk").at("crv") == "Ed25519" && header.at("jwk").at("kty") == "OKP" &&
        header.at("jwk").at("x") == devour::client::base64UrlEncode(signingPublicKey),
        "transport proof changed its enrolled signing identity");
    const auto signature = decodeProofSegment(proof.substr(last + 1U));
    const std::string_view message(proof.data(), last);
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(
        EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, signingPublicKey.data(), signingPublicKey.size()),
        EVP_PKEY_free);
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> verify(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    expect(key && verify && EVP_DigestVerifyInit(verify.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
        EVP_DigestVerify(verify.get(), signature.data(), signature.size(),
            reinterpret_cast<const unsigned char*>(message.data()), message.size()) == 1,
        "transport proof did not verify with the preserved enrolled signing key");
    return nlohmann::json::parse(decodeProofSegment(proof.substr(first + 1U, last - first - 1U)));
}

void replacedAgentEncryptionIdentitySignsFreshRefreshAndRevokeProofs()
{
    Context context(agentIdentityConfiguration());
    expect(context.enroll().succeeded() && context.store.record &&
        context.store.record->identity.encryptionKeyOwner == devour::client::DeviceEncryptionKeyOwner::LocalAgent,
        "agent replacement fixture did not enroll with agent-owned encryption");
    const auto signing = context.store.record->identity.signingPublicKey;
    const auto encryption = context.store.record->identity.encryptionPublicKey;
    auto repairedConfiguration = agentIdentityConfiguration();
    expect(repairedConfiguration.agentEncryptionIdentity->publicKey != encryption,
        "repair fixture did not replace the agent encryption identity");
    EnrollmentLifecycle repaired(std::move(repairedConfiguration), context.api, context.store, context.pending,
        context.control, context.profiles, context.clock, context.ids);
    expect(repaired.loadOfflineProfile().identityReactivationRequired,
        "repaired agent accepted a profile encrypted to the prior agent");
    context.api.retryControlOverHttps = true;
    context.api.beforeControlTransportRetry = [&] { ++context.clock.current; };
    expect(repaired.refreshSession().succeeded() && context.api.transportProofs.size() == 1U &&
        context.store.record->identity.signingPublicKey == signing &&
        context.store.record->identity.encryptionPublicKey == encryption && context.api.refreshReuseRejections == 0U,
        "fresh fallback refresh refused or replaced the old device signing/encryption binding");
    expect(repaired.revokeDevice().succeeded() && context.api.transportProofs.size() == 2U &&
        !context.store.record && !context.control.record && context.api.revokeCalls == 1U &&
        context.profiles.clearCalls == 1U,
        "fresh fallback sign-out did not release the preserved old device");
    for (std::size_t index = 0U; index < context.api.transportProofs.size(); ++index) {
        const auto& pair = context.api.transportProofs[index];
        const auto original = verifiedProofClaims(pair.original, signing);
        const auto fresh = verifiedProofClaims(pair.retry, signing);
        const bool refresh = index == 0U;
        expect(pair.original != pair.retry && original.at("jti") != fresh.at("jti") &&
            fresh.at("iat").get<std::int64_t>() == original.at("iat").get<std::int64_t>() + 1 &&
            fresh.at("htu") == original.at("htu") && fresh.at("htm") == original.at("htm") &&
            fresh.at("htu") == (refresh ? "https://api.devour.invalid/v1/session/refresh" :
                "https://api.devour.invalid/v1/devices/" + std::string(DeviceId)) &&
            fresh.at("htm") == (refresh ? "POST" : "DELETE") &&
            pair.idempotencyKey == (refresh ? context.api.refreshIdempotencyKey : context.api.revokeIdempotencyKey),
            "fallback proof changed request target/method/idempotency or reused its original proof");
        if (refresh) {
            expect(pair.token.empty() && !original.contains("ath") && !fresh.contains("ath"),
                "refresh fallback unexpectedly bound a bearer token");
        } else {
            std::array<std::uint8_t, 32U> digest{};
            unsigned size = 0U;
            expect(!pair.token.empty() && EVP_Digest(pair.token.data(), pair.token.size(), digest.data(), &size,
                EVP_sha256(), nullptr) == 1 && size == digest.size() &&
                original.at("ath") == devour::client::base64UrlEncode(digest) &&
                fresh.at("ath") == original.at("ath"),
                "revoke fallback proof lost its original access-token binding");
        }
    }
}

void oldIdentityFreshProofStillRejectsChangedStoredBindings()
{
    for (const auto changedField : {0, 1, 2, 3, 4, 5, 6}) {
        Context context(agentIdentityConfiguration());
        expect(context.enroll().succeeded(), "changed binding fixture did not enroll");
        EnrollmentLifecycle repaired(agentIdentityConfiguration(), context.api, context.store, context.pending,
            context.control, context.profiles, context.clock, context.ids);
        context.api.retryControlOverHttps = true;
        context.api.beforeControlTransportRetry = [&] {
            switch (changedField) {
            case 0: context.store.record->deviceId = std::string(OtherDeviceId); break;
            case 1: context.store.record->identity.signingPublicKey[0] ^= 1U; break;
            case 2: context.store.record->identity.encryptionKeyId = "replaced-encryption-id"; break;
            case 3: context.store.record->identity.encryptionPublicKey[0] ^= 1U; break;
            case 4: context.store.record->identity.encryptionKeyOwner = devour::client::DeviceEncryptionKeyOwner::Client; break;
            case 5: context.store.failLoad = true; break;
            case 6: context.store.record->refreshCredential = secret("invalid-short-credential"); break;
            }
        };
        const auto refused = repaired.refreshSession();
        expect(refused.error == EnrollmentLifecycleError::ApiFailure && refused.apiError == ClientApiError::TransportFailure &&
            context.api.transportProofs.empty() && context.control.record && !repaired.hasUsableAccessToken(),
            "old encryption allowance signed for changed or unreadable enrolled identity");
    }
}

[[nodiscard]] std::string lifecycleDiagnosticsBody()
{
    return nlohmann::json{{"schema", 1}, {"consent", true}, {"platform", "windows"},
        {"app_version", "0.3.47"}, {"protocol", "wireguard"}, {"checks", nlohmann::json::array({
            {{"stage", "dns"}, {"result", "ok"}, {"error", "none"}, {"duration_ms", 3}}})}}.dump();
}

void transportRetryReloadsBoundIdentityAndOriginalToken()
{
    Context context;
    expect(context.enroll().succeeded() && context.lifecycle.updateProfile().succeeded(),
        "transport proof fixture enrollment/profile failed");
    expect(!context.api.fetchContexts.empty() && context.api.fetchContexts.back().freshDpopProof,
        "stored profile request has no fresh transport proof issuer");
    const auto factory = context.api.fetchContexts.back().freshDpopProof;
    const auto oldToken = context.api.currentAccess;
    const std::string_view token(reinterpret_cast<const char*>(oldToken.data()), oldToken.size());
    const auto signing = context.store.record->identity.signingPublicKey;
    expect(context.lifecycle.refreshSession().succeeded() &&
        context.api.refreshContexts.back().freshDpopProof &&
        context.lifecycle.setApiOrigin("https://next-door.invalid"),
        "transport proof fixture refresh/origin change failed");
    ++context.clock.current;
    const auto first = factory(token);
    const auto second = factory(token);
    expect(first && second && *first != *second && !context.api.acceptedProofs.contains(*first),
        "transport retry reused the original or previous DPoP proof");
    const auto claims = [](const std::string& value) {
        const auto a = value.find('.'); const auto b = value.rfind('.');
        return nlohmann::json::parse(decodeProofSegment(value.substr(a + 1U, b - a - 1U)));
    };
    const auto one = claims(*first); const auto two = claims(*second);
    std::array<std::uint8_t, 32U> digest{}; unsigned size = 0U;
    expect(EVP_Digest(oldToken.data(), oldToken.size(), digest.data(), &size, EVP_sha256(), nullptr) == 1 &&
        size == digest.size() && one.at("ath") == devour::client::base64UrlEncode(digest) &&
        one.at("htu") == "https://api.devour.invalid/v1/profile" && one.at("htm") == "GET" &&
        one.at("iat") == context.clock.current && one.at("jti") != two.at("jti"),
        "fresh transport proof changed its original door/token or reused jti");
    const auto saves = context.store.saveCalls;
    context.store.failLoad = true;
    expect(!factory(token), "transport retry replaced unreadable stored credentials");
    context.store.failLoad = false;
    context.store.record->deviceId = std::string(OtherDeviceId);
    expect(!factory(token), "transport retry signed as a replacement device");
    context.store.record->deviceId = std::string(DeviceId);
    context.store.record->identity.signingPublicKey[0] ^= 1U;
    expect(!factory(token) && context.store.saveCalls == saves,
        "transport retry generated/saved an identity instead of refusing changed binding");
    context.store.record->identity.signingPublicKey = signing;
}

void challengeRetrySignsFreshOwnerProofWithinSynchronousOperation()
{
    Context context;
    bool observed = false;
    context.api.inspectChallenge = [&](const ClientRequestContext& request, const EnrollmentChallengeRequest& body) {
        expect(static_cast<bool>(request.freshDpopProof), "owner challenge has no retry proof issuer");
        const auto first = request.freshDpopProof({}); const auto second = request.freshDpopProof({});
        expect(first && second && *first != *second && *first != body.accessKeyProof &&
            !request.freshDpopProof("unexpected-token"), "owner challenge reused proof or accepted token binding");
        const auto claims = [](const std::string& value) {
            const auto a = value.find('.'); const auto b = value.rfind('.');
            return nlohmann::json::parse(decodeProofSegment(value.substr(a + 1U, b - a - 1U)));
        };
        const auto original = claims(body.accessKeyProof); const auto fresh = claims(*first);
        expect(fresh.at("htu") == "https://api.devour.invalid/v1/enrollment/challenge" &&
            fresh.at("htm") == "POST" && fresh.at("nonce") == original.at("nonce") &&
            fresh.at("jti") != original.at("jti") && !fresh.contains("ath"),
            "owner challenge retry changed its exact target/body binding");
        observed = true;
    };
    expect(context.lifecycle.enrollWithAccessKey(ownerActionTestKey()).succeeded() && observed,
        "owner challenge callback was not exercised synchronously");
}

void pendingOriginRotationPersistsPublicProofBindingWithoutChangingOperation()
{
    Context context;
    context.api.completeError = ClientApiError::RequestTimeout;
    expect(!context.enroll().succeeded() && context.pending.record, "pending rotation fixture failed");
    const auto key = context.pending.record->idempotencyKey;
    const auto challenge = context.pending.record->challengeId;
    const auto signing = context.pending.record->identity.signingPublicKey;
    const auto originalFactory = context.api.completeContexts.back().freshDpopProof;
    expect(context.lifecycle.setApiOrigin("https://198.51.100.2:8443") &&
        context.lifecycle.resumePendingEnrollment().apiError == ClientApiError::RequestTimeout &&
        context.pending.record->apiOrigin == "https://198.51.100.2:8443" &&
        context.pending.record->idempotencyKey == key && context.pending.record->challengeId == challenge &&
        context.pending.record->identity.signingPublicKey == signing && !originalFactory({}),
        "rotation lost durable origin/challenge/idempotency binding or retained old proof issuer");
    const auto fresh = context.api.completeContexts.back().freshDpopProof({});
    expect(fresh.has_value(), "rotated pending proof could not load its bound journal");
    const auto a = fresh->find('.'); const auto b = fresh->rfind('.');
    const auto claims = nlohmann::json::parse(decodeProofSegment(fresh->substr(a + 1U, b - a - 1U)));
    expect(claims.at("htu") == "https://198.51.100.2:8443/v1/enrollment/complete" &&
        context.api.completeContexts.back().idempotencyKey == key && context.api.challengeCalls == 1U,
        "rotation created another challenge or signed for another door");
}

void profileRefreshRequiresThirtySecondsOfTokenHeadroom()
{
    Context context;
    expect(context.enroll().succeeded(), "headroom fixture enrollment failed");
    context.clock.current = Now + 900 - 30;
    expect(context.lifecycle.hasUsableAccessToken(), "thirty-second headroom was rejected");
    ++context.clock.current;
    const auto calls = context.api.fetchCalls;
    expect(!context.lifecycle.hasUsableAccessToken() &&
        context.lifecycle.updateProfile().error == EnrollmentLifecycleError::SessionUnavailable &&
        context.api.fetchCalls == calls && context.store.record,
        "profile refresh spent a nearly expired token or discarded activated identity");
}

void backgroundProfileUnauthorizedPreservesActivationAndRenewalFence()
{
    Context context;
    expect(context.enroll().succeeded() && context.lifecycle.updateProfile().succeeded(), "background auth fixture failed");
    context.api.renewalError = ClientApiError::Unauthorized;
    const auto rejected = context.lifecycle.updateProfile(1U);
    expect(rejected.apiError == ClientApiError::Unauthorized && rejected.state == EnrollmentState::EnrolledOffline &&
        context.store.record && context.profiles.clearCalls == 0U && !context.lifecycle.hasUsableAccessToken(),
        "background lease refusal revoked a valid profile or retained rejected token");
    const auto calls = context.api.fetchCalls;
    context.api.renewalError = ClientApiError::None;
    expect(context.lifecycle.refreshSession().succeeded() && context.lifecycle.updateProfile(1U).succeeded() &&
        context.api.fetchCalls == calls + 1U && context.api.fetchEtags.back() == "\"profile-v1\"",
        "background auth refresh lost the original renewal fence or created an extra profile read");
}

void pendingTransportRetryReloadsExactChallengeWithoutNewIdentity()
{
    Context context;
    context.api.completeError = ClientApiError::TransportFailure;
    expect(!context.enroll().succeeded() && context.pending.record && !context.store.record &&
        context.api.completeContexts.size() == 1U && context.api.completeContexts.back().freshDpopProof,
        "pending completion has no bound transport proof issuer");
    const auto factory = context.api.completeContexts.back().freshDpopProof;
    const auto nonce = context.pending.record->challengeNonce;
    const auto signing = context.pending.record->identity.signingPublicKey;
    const auto saves = context.pending.saveCalls;
    expect(context.lifecycle.setApiOrigin("https://another-door.invalid"), "pending retry origin fixture failed");
    context.clock.current = Now + 86401;
    const auto one = factory({}); const auto two = factory({});
    expect(one && two && *one != *two && !context.api.acceptedProofs.contains(*one),
        "pending transport retry reused a DPoP proof");
    const auto claims = [](const std::string& value) {
        const auto a = value.find('.'); const auto b = value.rfind('.');
        return nlohmann::json::parse(decodeProofSegment(value.substr(a + 1U, b - a - 1U)));
    };
    const auto first = claims(*one); const auto second = claims(*two);
    expect(first.at("htm") == "POST" && first.at("htu") == "https://api.devour.invalid/v1/enrollment/complete" &&
        first.at("nonce") == nonce && !first.contains("ath") && first.at("jti") != second.at("jti") &&
        first.at("iat") == context.clock.current &&
        context.api.completeContexts.back().idempotencyKey == context.pending.record->idempotencyKey,
        "pending retry lost its original nonce/target/idempotency binding or added an access token");
    expect(!factory("unexpected-access-token"), "pending retry accepted a bearer-token binding");
    context.pending.failLoad = true;
    expect(!factory({}), "pending retry replaced unreadable pending identity");
    context.pending.failLoad = false;
    context.pending.record->challengeNonce = "replacement-public-nonce";
    expect(!factory({}), "pending retry signed a replaced challenge");
    context.pending.record->challengeNonce = nonce;
    context.pending.record->identity.signingPublicKey[0] ^= 1U;
    expect(!factory({}) && !context.store.record && context.store.saveCalls == 0U && context.pending.saveCalls == saves,
        "pending retry generated or saved a replacement identity");
    context.pending.record->identity.signingPublicKey = signing;
}

void diagnosticsRetryRetainsCallerKeyAndRefreshesDeviceProof()
{
    Context context;
    const auto body = lifecycleDiagnosticsBody();
    const std::string key = "diagnostic-lifecycle-c5-0001";
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes(2);
    std::stop_source cancellation;
    const ClientApiRequestControl control{.stopToken = cancellation.get_token(), .deadline = deadline};
    expect(context.lifecycle.submitDiagnostics(body, key, control).error == ClientApiError::InvalidRequest &&
        context.api.diagnosticsCalls == 0U, "unenrolled diagnostics request reached API");
    expect(context.enroll().succeeded(), "diagnostics test enrollment failed");
    context.api.diagnosticsError = ClientApiError::TransportFailure;
    expect(context.lifecycle.submitDiagnostics(body, key, control).error == ClientApiError::TransportFailure &&
        context.lifecycle.hasUsableAccessToken(), "ambiguous diagnostics response destroyed session");
    context.api.diagnosticsError = ClientApiError::None;
    context.clock.current = Now + 1;
    expect(context.lifecycle.refreshSession().succeeded(), "diagnostics retry token refresh failed");
    expect(context.lifecycle.setApiOrigin("https://approved-origin.invalid"), "diagnostics approved origin failed");
    const auto retried = context.lifecycle.submitDiagnostics(body, key, control);
    expect(retried.succeeded() && retried.value->signedReceipt == "unverified-diagnostics-receipt" &&
        context.api.diagnosticsCalls == 2U, "diagnostics explicit retry failed or auto-retried");
    expect(context.api.diagnosticsContexts[0].idempotencyKey == key &&
        context.api.diagnosticsContexts[1].idempotencyKey == key &&
        context.api.diagnosticsContexts[0].requestId != context.api.diagnosticsContexts[1].requestId &&
        context.api.diagnosticsBodies == std::vector<std::string>{body, body} &&
        context.api.diagnosticsTokens[0] != context.api.diagnosticsTokens[1],
        "diagnostics retry changed immutable body/key or reused request/token");
    std::vector<std::string> proofIds;
    for (std::size_t index = 0U; index < context.api.diagnosticsProofs.size(); ++index) {
        const auto& proof = context.api.diagnosticsProofs[index];
        const auto firstDot = proof.find('.');
        const auto lastDot = proof.rfind('.');
        const auto payload = nlohmann::json::parse(decodeProofSegment(
            proof.substr(firstDot + 1U, lastDot - firstDot - 1U)));
        expect(payload.at("htm") == "POST" && payload.at("htu") ==
            (index == 0U ? "https://api.devour.invalid/v1/diagnostics" :
                "https://approved-origin.invalid/v1/diagnostics") &&
            payload.at("iat") == Now + static_cast<std::int64_t>(index) && !payload.contains("nonce"),
            "diagnostics proof target/method/time/bootstrap semantics changed");
        proofIds.push_back(payload.at("jti").get<std::string>());
        std::array<std::uint8_t, 32> tokenDigest{};
        unsigned int digestLength = 0;
        const auto& token = context.api.diagnosticsTokens[index];
        expect(EVP_Digest(token.data(), token.size(), tokenDigest.data(), &digestLength,
            EVP_sha256(), nullptr) == 1 && digestLength == tokenDigest.size() &&
            payload.at("ath") == devour::client::base64UrlEncode(tokenDigest),
            "diagnostics proof did not bind refreshed access token");
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> publicKey(EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519, nullptr, context.api.signingPublicKey.data(), context.api.signingPublicKey.size()), EVP_PKEY_free);
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> verifier(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        const auto signature = decodeProofSegment(proof.substr(lastDot + 1U));
        expect(publicKey && verifier && EVP_DigestVerifyInit(verifier.get(), nullptr, nullptr, nullptr, publicKey.get()) == 1 &&
            EVP_DigestVerify(verifier.get(), signature.data(), signature.size(),
                reinterpret_cast<const unsigned char*>(proof.data()), lastDot) == 1,
            "diagnostics DPoP signature does not match enrolled device");
        expect(context.api.diagnosticsControls[index].deadline == deadline &&
            context.api.diagnosticsControls[index].stopToken == cancellation.get_token(),
            "diagnostics lifecycle reanchored deadline or replaced cancellation scope");
    }
    expect(proofIds[0] != proofIds[1] && context.api.diagnosticsProofs[0] != context.api.diagnosticsProofs[1],
        "diagnostics retry reused proof JTI");
    const auto beforeCancelled = context.api.diagnosticsCalls;
    context.api.beforeDiagnosticsResponse = [&] { cancellation.request_stop(); };
    expect(context.lifecycle.submitDiagnostics(body, key, control).error == ClientApiError::Cancelled &&
        context.api.diagnosticsCalls == beforeCancelled + 1U && context.lifecycle.hasUsableAccessToken(),
        "late diagnostics receipt survived cancellation or destroyed auth");
}

void sessionLeaseUsesLocalReceiptDespiteAcceptedClockSkew()
{
    for (const auto skew : {299LL, -299LL}) {
        Context context;
        context.clock.current = Now + skew;
        context.api.sessionServerTimeUnixSeconds = Now;
        context.api.completionAccessExpiresAtUnixSeconds = Now + 300;
        expect(context.enroll().succeeded() && context.lifecycle.hasUsableAccessToken(),
            "accepted clock skew shortened the received token lease");
        context.clock.current += 271;
        expect(!context.lifecycle.hasUsableAccessToken(),
            "receipt-relative session did not enforce thirty-second refresh headroom");
        context.api.responseNow = Now;
        context.api.sessionServerTimeUnixSeconds = Now;
        expect(context.lifecycle.refreshSession().succeeded() && context.lifecycle.hasUsableAccessToken(),
            "refresh persisted the server-clock expiry instead of the local lease");
    }
    devour::client::SessionTokens replay;
    replay.accessExpiresAtUnixSeconds = Now - 1;
    replay.serverTimeUnixSeconds = Now;
    expect(devour::client::localSessionAccessExpiry(replay, Now + 299, 86400) == Now + 298,
        "receipt of an expired idempotent token renewed its lease");
    replay.accessExpiresAtUnixSeconds = Now + 86401;
    expect(!devour::client::localSessionAccessExpiry(replay, Now, 86400),
        "unbounded server lease was accepted");
}

void missingDateUsesBoundedLocalLeaseWithoutClockSkewFailure()
{
    for (const auto skew : {299LL, -299LL}) {
        Context context;
        context.clock.current = Now + skew;
        context.api.completionAccessExpiresAtUnixSeconds = Now + 300;
        context.api.sessionLocalAccessLeaseSeconds = devour::client::ClientApiUncertainAccessLeaseSeconds;
        expect(context.enroll().succeeded() && context.lifecycle.hasUsableAccessToken(),
            "missing Date made a freshly received token immediately expire at accepted skew");
        context.clock.current += 91;
        expect(!context.lifecycle.hasUsableAccessToken(),
            "missing-Date advisory lease exceeded its bounded local headroom");
        expect(context.lifecycle.refreshSession().succeeded() && context.lifecycle.hasUsableAccessToken(),
            "missing-Date refresh did not retain a local advisory lease");
    }
    devour::client::SessionTokens ancient;
    ancient.accessExpiresAtUnixSeconds = Now - 301;
    ancient.localAccessLeaseSeconds = devour::client::ClientApiUncertainAccessLeaseSeconds;
    expect(devour::client::localSessionAccessExpiry(ancient, Now, 86400) == Now - 301,
        "missing-Date fallback revived an obviously ancient token");
    ancient.accessExpiresAtUnixSeconds = Now + 86400 + 301;
    expect(!devour::client::localSessionAccessExpiry(ancient, Now, 86400),
        "missing-Date fallback accepted an unbounded future lifetime");
}

void diagnosticsValidationCancellationAndControlBarrierPrecedeCredentials()
{
    static_assert(static_cast<int>(ClientApiError::InvalidResponse) == 10);
    static_assert(static_cast<int>(ClientApiError::Cancelled) == 11);
    static_assert(static_cast<int>(ClientApiError::RequestInProgress) == 12);
    expect(devour::client::clientApiErrorCode(ClientApiError::Cancelled) == "cancelled" &&
        devour::client::clientApiErrorCode(ClientApiError::RequestInProgress) == "request_in_progress" &&
        devour::client::clientApiErrorCode(ClientApiError::ServerUnavailable) == "server_unavailable" &&
        devour::client::clientApiErrorCode(ClientApiError::RequestTimeout) == "request_timeout",
        "diagnostics errors lost stable numeric or secret-free code mappings");
    Context context;
    expect(context.enroll().succeeded(), "diagnostics validation enrollment failed");
    const auto body = lifecycleDiagnosticsBody();
    const std::string key = "diagnostic-lifecycle-c5-0001";
    const auto beforeLoads = context.store.loadCalls;
    const auto beforeIds = context.ids.counter;
    auto unsafe = nlohmann::json::parse(body);
    unsafe["ip"] = "fixture-private-sentinel";
    expect(context.lifecycle.submitDiagnostics(unsafe.dump(), key).error == ClientApiError::InvalidRequest &&
        context.lifecycle.submitDiagnostics(body, "invalid key with spaces").error == ClientApiError::InvalidRequest &&
        context.lifecycle.submitDiagnostics(nlohmann::json::parse(body).dump(2), key).error == ClientApiError::InvalidRequest,
        "unsafe package/key/noncanonical preview reached signing");
    std::stop_source stopped;
    stopped.request_stop();
    expect(context.lifecycle.submitDiagnostics(body, key, {.stopToken = stopped.get_token()}).error ==
        ClientApiError::Cancelled, "pre-cancelled diagnostics request was signed");
    expect(context.lifecycle.submitDiagnostics(body, key,
        {.deadline = std::chrono::steady_clock::now() - std::chrono::seconds(1)}).error ==
        ClientApiError::TransportFailure, "expired diagnostics deadline was reanchored");
    expect(context.store.loadCalls == beforeLoads && context.ids.counter == beforeIds &&
        context.api.diagnosticsCalls == 0U, "diagnostics validation/cancel read credentials or generated proof IDs");
    context.clock.current = Now + 901;
    expect(context.lifecycle.submitDiagnostics(body, key).error == ClientApiError::InvalidRequest &&
        context.api.diagnosticsCalls == 0U, "expired access session sent diagnostics");
    Context blocked;
    expect(blocked.enroll().succeeded(), "diagnostics barrier enrollment failed");
    blocked.control.failLoad = true;
    expect(blocked.lifecycle.submitDiagnostics(body, key).error == ClientApiError::InvalidRequest &&
        blocked.api.diagnosticsCalls == 0U && blocked.lifecycle.state() == EnrollmentState::RecoveryRequired,
        "diagnostics bypassed unreadable lifecycle control barrier");
}

void signedMetadataUsesDeviceProofAndSessionBarrier()
{
    Context context;
    expect(context.lifecycle.fetchSignedResource(ClientSignedResource::ClientConfig).error ==
        ClientApiError::InvalidRequest && context.api.signedResourceCalls == 0,
        "unenrolled device fetched signed metadata");
    expect(context.enroll().succeeded(), "metadata test enrollment failed");
    const std::string tag = "\"" + std::string(64U, 'a') + "\"";
    for (const auto resource : {ClientSignedResource::ClientConfig, ClientSignedResource::Notices,
            ClientSignedResource::Status, ClientSignedResource::Devices, ClientSignedResource::Subscription}) {
        const auto result = context.lifecycle.fetchSignedResource(resource, tag, "de");
        expect(result.succeeded() && result.value->document == "unverified-signed-metadata" &&
            context.lifecycle.state() == EnrollmentState::EnrolledOnline,
            "metadata read changed enrollment or discarded unverified bytes");
        expect(context.api.signedResourceKinds.back() == resource &&
            context.api.signedResourceEtags.back() == tag && context.api.signedResourceLocales.back() == "de" &&
            context.api.signedResourceContexts.back().idempotencyKey.empty() &&
            !context.api.signedResourceContexts.back().requiredProfileVersion.has_value(),
            "metadata resource/context was not forwarded exactly");
        const auto& proof = context.api.signedResourceProofs.back();
        const auto firstDot = proof.find('.');
        const auto lastDot = proof.rfind('.');
        const auto payloadBytes = decodeProofSegment(proof.substr(firstDot + 1U, lastDot - firstDot - 1U));
        const auto payload = nlohmann::json::parse(payloadBytes);
        expect(payload.at("htu") == "https://api.devour.invalid" +
                std::string(devour::client::clientSignedResourcePath(resource)) &&
            payload.at("htm") == "GET" && payload.at("iat") == Now,
            "metadata DPoP target includes query or signs the wrong resource");
        std::array<std::uint8_t, 32> tokenDigest{};
        unsigned int digestLength = 0;
        expect(EVP_Digest(context.api.currentAccess.data(), context.api.currentAccess.size(),
            tokenDigest.data(), &digestLength, EVP_sha256(), nullptr) == 1 && digestLength == tokenDigest.size() &&
            payload.at("ath") == devour::client::base64UrlEncode(tokenDigest),
            "metadata proof does not bind current access token");
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key(EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519, nullptr, context.api.signingPublicKey.data(), context.api.signingPublicKey.size()), EVP_PKEY_free);
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> verify(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        const auto signature = decodeProofSegment(proof.substr(lastDot + 1U));
        expect(key && verify && EVP_DigestVerifyInit(verify.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
            EVP_DigestVerify(verify.get(), signature.data(), signature.size(),
                reinterpret_cast<const unsigned char*>(proof.data()), lastDot) == 1,
            "metadata proof signature does not match enrolled device");
    }
    expect(context.api.signedResourceCalls == 5U && context.api.acceptedProofs.size() >= 6U,
        "metadata proofs were reused");
    context.api.signedResourceError = ClientApiError::TransportFailure;
    expect(context.lifecycle.fetchSignedResource(ClientSignedResource::Notices).error ==
        ClientApiError::TransportFailure && context.lifecycle.hasUsableAccessToken() &&
        context.lifecycle.state() == EnrollmentState::EnrolledOnline,
        "optional metadata transport failure destroyed device session");
    const auto beforeInvalid = context.api.signedResourceCalls;
    expect(context.lifecycle.fetchSignedResource(static_cast<ClientSignedResource>(999)).error ==
        ClientApiError::InvalidRequest && context.api.signedResourceCalls == beforeInvalid,
        "invalid resource reached API");
    context.clock.current = Now + 901;
    expect(context.lifecycle.fetchSignedResource(ClientSignedResource::ClientConfig).error ==
        ClientApiError::InvalidRequest && context.api.signedResourceCalls == beforeInvalid,
        "expired session fetched signed metadata");

    Context pending;
    expect(pending.enroll().succeeded(), "barrier metadata enrollment failed");
    pending.control.failLoad = true;
    expect(pending.lifecycle.fetchSignedResource(ClientSignedResource::ClientConfig).error ==
        ClientApiError::InvalidRequest && pending.api.signedResourceCalls == 0 &&
        pending.lifecycle.state() == EnrollmentState::RecoveryRequired,
        "metadata bypassed unreadable control journal");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"missing Date has bounded local lease across skew", missingDateUsesBoundedLocalLeaseWithoutClockSkewFailure},
        {"session lease uses local receive time across skew", sessionLeaseUsesLocalReceiptDespiteAcceptedClockSkew},
        {"no bootstrap origin cannot send enrollment", noBootstrapOriginCannotSendAnEnrollment},
        {"Android access key enrollment and protected restart", androidAccessKeyEnrollmentRetainsProtectedIdentityAfterRestart},
        {"transport retry reloads identity and original token", transportRetryReloadsBoundIdentityAndOriginalToken},
        {"owner challenge retry proof stays synchronous and fresh", challengeRetrySignsFreshOwnerProofWithinSynchronousOperation},
        {"pending rotation persists public origin binding", pendingOriginRotationPersistsPublicProofBindingWithoutChangingOperation},
        {"profile refresh requires thirty-second token headroom", profileRefreshRequiresThirtySecondsOfTokenHeadroom},
        {"background profile auth retains activation and fence", backgroundProfileUnauthorizedPreservesActivationAndRenewalFence},
        {"pending transport retry preserves exact challenge", pendingTransportRetryReloadsExactChallengeWithoutNewIdentity},
        {"diagnostics stable key and refreshed device proof", diagnosticsRetryRetainsCallerKeyAndRefreshesDeviceProof},
        {"diagnostics pre-credential validation cancellation and barrier", diagnosticsValidationCancellationAndControlBarrierPrecedeCredentials},
        {"signed metadata device proof and session barrier", signedMetadataUsesDeviceProofAndSessionBarrier},
        {"enrollment persists and installs", enrollmentPersistsAndInstallsBeforeUse},
        {
            "enrollment uses agent encryption identity",
            enrollmentUsesRequiredAgentEncryptionIdentity,
        },
        {"authenticated old identity offers explicit reactivation",
            authenticatedOldIdentityOffersExplicitReactivationOnly},
        {"read-only legacy reactivation eligibility has no side effects",
            readOnlyReactivationEligibilityMatchesStartupWithoutSideEffects},
        {"reactivation refuses untrusted and pending state",
            reactivationRefusesMissingAgentTamperingAndPendingState},
        {"owner reactivation preserves identity until completion",
            ownerReactivationPreservesOldIdentityUntilAcceptedCompletion},
        {"stale reactivation form cannot replace compatible identity",
            staleReactivationFormCannotReplaceNowCompatibleIdentity},
        {"invalid input and challenge fail early", invalidInputAndChallengeFailBeforePersistence},
        {"mismatch and storage fail closed", mismatchedResponseAndStorageFailureFailClosed},
        {"pending journal fail closed", pendingJournalStopsCompletionAndDetectsCorruption},
        {"completion replay survives restart", exactCompletionReplaySurvivesAmbiguousResponseAndRestart},
        {"same key preserves committed operation across restart", pendingKeySubmissionResumesCommittedOperationAcrossRestart},
        {"stale owned pending retires offline with legacy backup", staleAuthenticatedPendingRetiresOfflineAndFreshKeyUsesCurrentAgent},
        {"interrupted local retirement cannot replay after restart", interruptedLocalRetirementCannotReplayOldEnrollmentAfterRestart},
        {"unreadable pending and stored control never enter recovery", unreadablePendingWithStoredControlNeverEntersOldRecovery},
        {"pending expiry and clear recovery", expiredOrUnclearedPendingCompletionFailsClosed},
        {"aged refresh replays original rotation", agedRefreshIntentReplaysItsOriginalRotationContext},
        {"expired mutation renews original intent", expiredMutationAuthorizationKeepsTheOriginalOperationIdentity},
        {"prepared revoke waits for explicit decision and cancels locally", preparedRevokeNeedsExplicitDecisionAndCancelsLocally},
        {"cancel revoke preserves pending session rotation", revokeCancellationPreservesPreparedAndAppliedSessionRotation},
        {"mutation continuation survives credential commit and CAS failures", mutationContinuationRecoversCredentialCommitAndReplacementFailures},
        {"committed completion recovery refuses mismatched pending identity", committedCompletionRecoveryRefusesMismatchedPendingIdentity},
        {"challenge clock skew is specific before persistence", challengeClockSkewHasSpecificErrorBeforePersistence},
        {"old encryption identity can explicitly sign out", oldEncryptionIdentityCanExplicitlySignOutUsingItsSigningProof},
        {"replaced agent signs fresh refresh and revoke proofs", replacedAgentEncryptionIdentitySignsFreshRefreshAndRevokeProofs},
        {"old identity fresh proof rejects changed stored bindings", oldIdentityFreshProofStillRejectsChangedStoredBindings},
        {"stale operations preserve exact enrollment and refresh journals", staleOperationsPreserveExactEnrollmentAndRefreshJournals},
        {"server retry delay survives enrollment and control failures", serverRetryDelaySurvivesEnrollmentAndControlFailures},
        {"committed activation wins over uncleared completion", committedActivationWinsOverAnUnclearedCompletionRetry},
        {"committed activation refuses partial retired and mismatched state", committedOfflineProofCannotPromotePartialRetiredOrMismatchedState},
        {"committed cache preserves refresh and pending revoke", committedOfflineProofPreservesRefreshAndShowsPendingRevoke},
        {"definitive revocation cannot restore cached activation after restart", definitiveRevocationCannotResurrectCachedActivationAfterRestart},
        {
            "local expiry reconciles committed recovery",
            localExpiryReconcilesCommittedRecoveryWithoutClockCorrection,
        },
        {
            "discarded challenge frees the device now",
            aDiscardedChallengeFreesTheDeviceImmediately,
        },
        {
            "discard keeps an enrolled device enrolled",
            discardingKeepsAnAlreadyEnrolledDeviceEnrolled,
        },
        {"discard failure stays in recovery", discardFailureStaysInRecovery},
        {"profile failure recovers committed identity with fresh GET", profileFailureRecoversCommittedIdentityWithFreshProfile},
        {"refresh rotates and rejects reuse", refreshRotatesCredentialAndRejectsReuse},
        {"profile update revalidates", profileUpdateHandlesModifiedAndNotModifiedThroughLifecycle},
        {"profile response validation", profileResponseValidatorsProtectTheHttpBoundary},
        {"forced renewal establishes validator", forcedRenewalEstablishesEtagAndPreservesEnrollment},
        {"forced renewal lost-response retry", forcedRenewalRetriesSameFenceAfterLostResponse},
        {"forced renewal rejects unchanged authority", forcedRenewalRejectsUnchangedSignedVersionAndNotModified},
        {"partial server operations recover", partialServerOperationsEnterRecovery},
        {"revoke clears local state", revokeClearsProfileThenCredentials},
        {"cleanup failure recoverable", cleanupFailureKeepsIdentityForExplicitRecovery},
        {"control lost responses survive restart",
            controlOperationLostResponsesReplayAfterRestart},
        {"applied control outcomes recover locally",
            appliedControlOutcomesRecoverWithoutNetworkReplay},
        {"control journal failures fail closed",
            controlJournalFailureConflictAndExpiryFailClosed},
        {"startup recovery ordering",
            startupRecoveryOrdersControlBeforeOfflineProfile},
        {"diagnostics secret-free", diagnosticCodesRemainSecretFree},
        {"signed import uses enrolled identity without HTTP", signedImportUsesEnrolledIdentityWithoutNetworkOrReset},
        {"signed import works offline", signedImportWorksWithoutAnAccessToken},
        {"signed import rejection preserves session", signedImportRejectionPreservesEnrollmentAndSession},
        {"signed import respects lifecycle barriers", signedImportCannotBypassEnrollmentAndControlBarriers},
    };

    std::size_t passed = 0;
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
