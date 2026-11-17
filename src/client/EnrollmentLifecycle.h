#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "client/AccessKey.h"
#include "client/ClientApi.h"
#include "client/ClientControlOperationJournal.h"
#include "client/ClientRuntime.h"
#include "client/DeviceCredentialStore.h"
#include "client/PendingEnrollmentStore.h"
#include "client/ProfileLifecycle.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

// Authenticated local-only retirement marker in the existing protected pending
// format. Ordinary server challenges always store now + the retry window.
// This reserved ancient timestamp is never eligible for network replay.
inline constexpr std::int64_t AbandonedEnrollmentRetryUntilUnixSeconds = 1;
// Definitive server revocation: finish local cleanup, never replay enrollment.
inline constexpr std::int64_t RevokedEnrollmentRetryUntilUnixSeconds = 2;

enum class EnrollmentState {
    Unenrolled,
    Enrolling,
    EnrolledOnline,
    EnrolledOffline,
    RecoveryRequired,
    Revoked,
};

enum class EnrollmentLifecycleError {
    None,
    InvalidInput,
    IdentityFailure,
    RequestIdentityFailure,
    ApiFailure,
    InvalidApiResponse,
    ProofFailure,
    CredentialStoreFailure,
    PendingEnrollmentStoreFailure,
    NoPendingEnrollment,
    PendingEnrollmentExpired,
    ControlOperationJournalFailure,
    NoPendingControlOperation,
    PendingControlOperationExpired,
    ControlOperationConflict,
    AuthorizedResetFailure,
    ProfileFailure,
    SessionUnavailable,
    LocalCleanupFailure,
    ClockSkew,
    PendingDeactivation,
};

struct EnrollmentLifecycleResult {
    std::optional<profile::ProfileManifest> manifest;
    EnrollmentLifecycleError error{EnrollmentLifecycleError::None};
    ClientApiError apiError{ClientApiError::None};
    DeviceCredentialStoreError credentialStoreError{
        DeviceCredentialStoreError::None};
    PendingEnrollmentStoreError pendingEnrollmentStoreError{
        PendingEnrollmentStoreError::None};
    ClientControlOperationJournalError controlOperationJournalError{
        ClientControlOperationJournalError::None};
    std::optional<PendingEnrollmentResetDecision>
        pendingEnrollmentResetDecision;
    std::optional<ClientControlOperationResetDecision>
        controlOperationResetDecision;
    ProfileLifecycleError profileError{ProfileLifecycleError::None};
    EnrollmentState state{EnrollmentState::Unenrolled};
    // A valid, authenticated old record cannot be used by this agent, but no
    // operation is pending. The owner may explicitly present a key again;
    // this grants no profile authority and never discards the saved record.
    bool identityReactivationRequired{false};
    bool pendingDeactivation{false};
    std::optional<std::chrono::milliseconds> retryAfter;

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == EnrollmentLifecycleError::None;
    }
};

struct EnrollmentLifecycleConfiguration {
    std::string apiBaseUrl;
    std::string platform;
    std::string appVersion;
    std::int64_t maximumChallengeLifetimeSeconds{600};
    std::int64_t maximumServerClockSkewSeconds{300};
    std::int64_t maximumAccessTokenLifetimeSeconds{86400};
    std::int64_t maximumPendingEnrollmentRetrySeconds{86400};
    std::int64_t maximumControlOperationRetrySeconds{86400};
    std::optional<agent::AgentEncryptionIdentity>
        agentEncryptionIdentity;
    bool requireAgentEncryptionIdentity{false};
};

class EnrollmentLifecycle final {
public:
    EnrollmentLifecycle(
        EnrollmentLifecycleConfiguration configuration,
        IClientApi& api,
        IDeviceCredentialStore& credentialStore,
        IPendingEnrollmentStore& pendingEnrollmentStore,
        IClientControlOperationJournal& controlOperationJournal,
        IProfileLifecycle& profileLifecycle,
        const IClientClock& clock,
        IRequestIdGenerator& requestIds);

    // Repoints the lifecycle at another entry origin. Returns false and changes
    // nothing if a non-empty origin is not a valid HTTPS origin. Empty clears
    // discovery; proof builders and transport then refuse network operations.
    //
    // Must be kept in step with the transport's own origin: proofs carry the
    // URL they authorise, so a lifecycle still signing for the previous origin
    // produces proofs the service rejects with no clue as to why.
    [[nodiscard]] bool setApiOrigin(std::string_view origin);

    [[nodiscard]] EnrollmentLifecycleResult enroll(
        profile::SecretBytes enrollmentCode);
    // Enrolment authorised by the account-wide access key. The key itself is
    // never sent: only its id travels, and possession is proven by a signature.
    [[nodiscard]] EnrollmentLifecycleResult enrollWithAccessKey(
        AccessKeyMaterial accessKey);
    // Explicit local retirement: never replays or contacts the old service.
    // Authenticated pending state is removed through its exact reset contract;
    // compatible identity material alone may be reused by a fresh challenge.
    [[nodiscard]] EnrollmentLifecycleResult abandonPendingEnrollment();
    // Resumes the same key (or an unidentified legacy attempt). A different
    // known key requires separate account stores and leaves this one intact.
    [[nodiscard]] EnrollmentLifecycleResult replacePendingAccessKey(
        AccessKeyMaterial accessKey);
    // Explicit user action for an authenticated old identity. Rechecks the
    // current agent, saved record and both journals before normal enrolment.
    // The saved credentials survive a refused challenge unchanged.
    [[nodiscard]] EnrollmentLifecycleResult reenrollWithAccessKey(
        AccessKeyMaterial accessKey);
    // Local observation of credentials already authenticated by their secure
    // store. Shares the normal startup decision: valid old identity, valid
    // current agent and no pending journals. Reads journals only; never sends
    // an API request, changes session state or installs a profile.
    [[nodiscard]] bool canReactivateStoredIdentity(
        const EnrolledDeviceCredentials& credentials) const;
    [[nodiscard]] EnrollmentLifecycleResult resumePendingEnrollment();
    // Reuse credentials already committed by completion even if the bundled
    // profile was rejected. Matching identities are proved before retirement.
    [[nodiscard]] EnrollmentLifecycleResult recoverCommittedEnrollment();
    // Compatibility entry point: recover authenticated committed local state
    // or resume the exact pending attempt. Local wall-clock expiry preserves
    // the journal, because it cannot establish the server's terminal outcome.
    [[nodiscard]] EnrollmentLifecycleResult
    discardExpiredPendingEnrollment();
    [[nodiscard]] EnrollmentLifecycleResult
    resumePendingControlOperation();
    [[nodiscard]] EnrollmentLifecycleResult recoverAtStartup();
    [[nodiscard]] EnrollmentLifecycleResult
    resetPendingEnrollmentAuthorized(
        const AuthorizedPendingEnrollmentReset& request);
    [[nodiscard]] EnrollmentLifecycleResult
    resetControlOperationAuthorized(
        const AuthorizedClientControlOperationReset& request);

    [[nodiscard]] EnrollmentLifecycleResult loadOfflineProfile();
    // Prefer a completed, authenticated local activation over a stale retry.
    // Verifies the bound signed cache; never replays a pending API operation.
    // A pending revoke is surfaced for an explicit decision while preserving
    // a valid cached lease. Applied revoke/retirement/mismatched state is not
    // authority to restore a profile.
    [[nodiscard]] EnrollmentLifecycleResult loadCommittedOfflineProfile();
    // Explicit offline delivery for an already enrolled identity. Uses the
    // same signed-profile installer as HTTP and never grants reset authority.
    [[nodiscard]] EnrollmentLifecycleResult importSignedProfile(
        std::string_view signedManifest);
    [[nodiscard]] EnrollmentLifecycleResult refreshSession();
    [[nodiscard]] EnrollmentLifecycleResult updateProfile(
        std::optional<std::uint64_t> requiredProfileVersion = std::nullopt);
    [[nodiscard]] EnrollmentLifecycleResult reconcileProfile(
        std::uint64_t lastAcceptedVersion,
        ReconcileReason reason = ReconcileReason::CacheRecovery);
    [[nodiscard]] EnrollmentLifecycleResult revokeDevice();
    [[nodiscard]] bool hasPendingDeactivation() const;
    [[nodiscard]] EnrollmentLifecycleResult finishPendingDeactivation();
    [[nodiscard]] EnrollmentLifecycleResult cancelPendingDeactivation();
    // Drops this device's local credentials and profile after the service has
    // answered that the device is already revoked (removed by the operator,
    // superseded, or its key deleted). revokeDevice() cannot help then - the
    // service no longer accepts the device's session to acknowledge it - and
    // without this the device keeps a dead profile and never takes a key
    // again. Callers pass only a definitive Revoked answer, never a transport
    // failure.
    [[nodiscard]] EnrollmentLifecycleResult forgetRevokedDevice();
    // Plan and traffic status, an optional operator capability. Read-only and
    // side-effect free: a failure here never moves the device into recovery,
    // that stays the job of the profile and session paths.
    [[nodiscard]] ClientApiResult<SubscriptionStatus> fetchSubscription();
    [[nodiscard]] ClientApiResult<SignedResourceResponse> fetchSignedResource(
        ClientSignedResource resource, std::string_view etag = {},
        std::string_view locale = "ru");
    // Caller retains the immutable package/key across an ambiguous response.
    // Each attempt signs a new proof and request ID on the same session worker.
    [[nodiscard]] ClientApiResult<DiagnosticsSubmitResponse> submitDiagnostics(
        std::string_view canonicalPackage, std::string_view idempotencyKey,
        const ClientApiRequestControl& control = {});
    // Authenticated account-device mutations. The caller freezes the exact
    // normalized body and idempotency key across ambiguous retries; this
    // lifecycle supplies only the current device session and DPoP proof.
    [[nodiscard]] ClientApiResult<SignedResourceResponse> renameAccountDevice(
        std::string_view targetId,
        std::string_view canonicalNameJson,
        std::string_view idempotencyKey);
    [[nodiscard]] ClientApiResult<SignedResourceResponse> revokeAccountDevice(
        std::string_view targetId,
        std::string_view idempotencyKey);
    // Exit choice, an optional operator capability. Same rules: no recovery
    // side effects; selecting moves the device's peers server-side.
    [[nodiscard]] ClientApiResult<DeviceExits> fetchExits();
    [[nodiscard]] ClientApiResult<DeviceExits> selectExit(std::string_view exitCode);
    [[nodiscard]] ClientApiResult<EntryControlDiscovery> fetchEntryControl();
    [[nodiscard]] ClientApiResult<LocalNetworks> localNetworks(const LocalNetworkCommand& command);

    [[nodiscard]] EnrollmentState state() const noexcept;
    // A control-plane request may wait for provisioning/renewal. Refresh the
    // lease first unless at least 30 seconds remain when starting that work.
    [[nodiscard]] bool hasUsableAccessToken() const noexcept;

private:
    // Exactly one of the two carries the authorisation; which one it is decides
    // only how the challenge request is addressed, never what happens after it.
    struct EnrollmentAuthorization {
        profile::SecretBytes enrollmentCode;
        std::optional<AccessKeyMaterial> accessKey;
    };

    [[nodiscard]] EnrollmentLifecycleResult beginEnrollment(
        EnrollmentAuthorization authorization);
    [[nodiscard]] ClientRequestContext mutationContext();
    [[nodiscard]] ClientRequestContext readContext();
    enum class DeviceProofIdentityRequirement {
        CurrentAgentEncryption,
        // Refresh and explicit sign-out use the preserved signing identity
        // even if repair replaced the agent's separate decryption key.
        StoredSigningIdentity,
    };
    void enableFreshDeviceProof(ClientRequestContext& context,
        std::string_view method, std::string_view path,
        const EnrolledDeviceCredentials& credentials,
        DeviceProofIdentityRequirement identityRequirement =
            DeviceProofIdentityRequirement::CurrentAgentEncryption) noexcept;
    [[nodiscard]] EnrollmentLifecycleResult fetchProfileOnce(
        std::optional<std::uint64_t> requiredProfileVersion);
    // Context, device id and DPoP proof for one authenticated device request
    // to an optional capability; empty when the device cannot sign one now.
    struct DeviceRequest {
        ClientRequestContext context;
        std::string deviceId;
        std::string proof;
    };
    [[nodiscard]] std::optional<DeviceRequest> prepareDeviceRequest(
        std::string_view method, std::string_view path, bool mutation,
        std::string_view callerIdempotencyKey = {});
    [[nodiscard]] std::string target(std::string_view path) const;
    [[nodiscard]] EnrollmentLifecycleResult completePendingEnrollment(
        PendingEnrollmentCompletion pending);
    // Removes the saved enrolment, checking that the record removed is the one
    // that was read. Returns a failure result when the removal did not happen,
    // in which case the lifecycle has entered recovery and the caller must
    // stop: reporting a device as free while its record is still on disk sends
    // the next activation straight back into the same block.
    [[nodiscard]] std::optional<EnrollmentLifecycleResult>
    resetPendingEnrollmentFor(
        const PendingEnrollmentCompletion& pending);
    [[nodiscard]] EnrollmentLifecycleResult executeControlOperation(
        ClientControlOperationRecord record);
    [[nodiscard]] EnrollmentLifecycleResult finalizeControlOperation(
        ClientControlOperationRecord record);
    [[nodiscard]] std::optional<EnrollmentLifecycleResult>
    pendingControlOperationBarrier();
    [[nodiscard]] bool acceptsConfiguredEncryptionIdentity(
        const DeviceIdentityMaterial& identity) const noexcept;
    void clearInMemorySession() noexcept;
    void enterRecovery() noexcept;
    [[nodiscard]] EnrollmentLifecycleResult failure(
        EnrollmentLifecycleError error,
        ClientApiError apiError = ClientApiError::None,
        DeviceCredentialStoreError storeError =
            DeviceCredentialStoreError::None,
        ProfileLifecycleError profileError =
            ProfileLifecycleError::None,
        PendingEnrollmentStoreError pendingStoreError =
            PendingEnrollmentStoreError::None,
        ClientControlOperationJournalError controlJournalError =
            ClientControlOperationJournalError::None,
        std::optional<PendingEnrollmentResetDecision>
            pendingResetDecision = std::nullopt,
        std::optional<ClientControlOperationResetDecision>
            controlResetDecision = std::nullopt);

    EnrollmentLifecycleConfiguration configuration_;
    IClientApi& api_;
    IDeviceCredentialStore& credentialStore_;
    IPendingEnrollmentStore& pendingEnrollmentStore_;
    std::optional<DeviceIdentityMaterial> retiredEnrollmentIdentity_;
    IClientControlOperationJournal& controlOperationJournal_;
    unsigned continuationRefreshDepth_{0U};
    IProfileLifecycle& profileLifecycle_;
    const IClientClock& clock_;
    IRequestIdGenerator& requestIds_;
    profile::SecretBytes accessToken_;
    std::int64_t accessExpiresAtUnixSeconds_{0};
    std::string profileEtag_;
    EnrollmentState state_{EnrollmentState::Unenrolled};
};

[[nodiscard]] std::string_view enrollmentStateCode(
    EnrollmentState state) noexcept;

[[nodiscard]] std::string_view enrollmentLifecycleErrorCode(
    EnrollmentLifecycleError error) noexcept;

} // namespace devour::client
