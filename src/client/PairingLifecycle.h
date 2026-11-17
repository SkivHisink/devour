#pragma once

#include "agent/AgentEncryptionIdentity.h"
#include "client/ClientApi.h"
#include "client/ClientRuntime.h"
#include "client/DeviceCredentialStore.h"
#include "client/PendingPairingStore.h"
#include "client/ProfileLifecycle.h"
#include "client/SignedPolicy.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

enum class PairingLifecycleState {
    Unpaired,
    ClaimPrepared,
    Claimed,
    Approved,
    CompletionPending,
    Blocked,
    PairedOnline,
    PairedOffline,
    RecoveryRequired,
};

enum class PairingLifecycleError {
    None,
    InvalidInput,
    ExistingCredentials,
    IdentityFailure,
    RequestIdentityFailure,
    ProofFailure,
    ApiFailure,
    InvalidApiResponse,
    PendingPairingStoreFailure,
    NoPendingPairing,
    PendingPairingExpired,
    CredentialStoreFailure,
    ProfileFailure,
};

struct PairingSnapshot {
    PairingLifecycleState state{PairingLifecycleState::Unpaired};
    std::string pairingId;
    std::string challengeId;
    std::string fingerprint;
    std::int64_t expiresAtUnixSeconds{0};
};

struct PairingLifecycleResult {
    std::optional<profile::ProfileManifest> manifest;
    std::optional<PairingSnapshot> snapshot;
    PairingLifecycleError error{PairingLifecycleError::None};
    ClientApiError apiError{ClientApiError::None};
    PendingPairingStoreError pendingStoreError{
        PendingPairingStoreError::None};
    PendingPairingClearDecision pendingClearDecision{
        PendingPairingClearDecision::Cleared};
    DeviceCredentialStoreError credentialStoreError{
        DeviceCredentialStoreError::None};
    ProfileLifecycleError profileError{ProfileLifecycleError::None};
    SignedPolicyError trustError{SignedPolicyError::None};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == PairingLifecycleError::None;
    }
};

struct PairingLifecycleConfiguration {
    std::string apiBaseUrl;
    std::string platform;
    std::string appVersion;
    std::int64_t maximumPendingPairingRetrySeconds{86400};
    std::int64_t maximumAccessTokenLifetimeSeconds{86400};
    std::optional<agent::AgentEncryptionIdentity> agentEncryptionIdentity;
    bool requireAgentEncryptionIdentity{true};
};

class PairingLifecycle final {
public:
    PairingLifecycle(
        PairingLifecycleConfiguration configuration,
        IClientApi& api,
        IDeviceCredentialStore& credentialStore,
        IPendingPairingStore& pendingPairingStore,
        IProfileLifecycle& profileLifecycle,
        SignedPolicyTrustService& trust,
        const IClientClock& clock,
        IRequestIdGenerator& requestIds);

    [[nodiscard]] bool setApiOrigin(std::string_view origin);

    [[nodiscard]] PairingLifecycleResult beginPairing(
        profile::SecretBytes code);
    [[nodiscard]] PairingLifecycleResult resumePendingPairing();
    [[nodiscard]] PairingLifecycleResult pollPairing();
    [[nodiscard]] PairingLifecycleResult completePairing();
    [[nodiscard]] PairingLifecycleResult discardExpiredPendingPairing();

private:
    [[nodiscard]] ClientRequestContext mutationContext();
    [[nodiscard]] ClientRequestContext readContext();
    [[nodiscard]] std::string target(std::string_view path) const;
    void enableFreshProof(ClientRequestContext& context, const PendingPairingRecord& pending,
        std::string method, std::string path, std::string nonce);
    [[nodiscard]] PairingLifecycleResult claimPrepared(
        PendingPairingRecord pending);
    [[nodiscard]] PairingLifecycleResult adoptVerifiedCompletion(
        PendingPairingRecord pending);
    [[nodiscard]] PairingLifecycleResult failure(
        PairingLifecycleError error,
        ClientApiError apiError = ClientApiError::None,
        PendingPairingStoreError pendingStoreError =
            PendingPairingStoreError::None,
        DeviceCredentialStoreError credentialStoreError =
            DeviceCredentialStoreError::None,
        ProfileLifecycleError profileError = ProfileLifecycleError::None,
        SignedPolicyError trustError = SignedPolicyError::None);

    PairingLifecycleConfiguration configuration_;
    IClientApi& api_;
    IDeviceCredentialStore& credentialStore_;
    IPendingPairingStore& pendingPairingStore_;
    IProfileLifecycle& profileLifecycle_;
    SignedPolicyTrustService& trust_;
    const IClientClock& clock_;
    IRequestIdGenerator& requestIds_;
};

[[nodiscard]] std::string_view pairingLifecycleStateCode(
    PairingLifecycleState state) noexcept;

[[nodiscard]] std::string_view pairingLifecycleErrorCode(
    PairingLifecycleError error) noexcept;

} // namespace devour::client
