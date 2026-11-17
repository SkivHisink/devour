#pragma once

#include "client/ClientApi.h"
#include "client/DeviceIdentity.h"
#include "profile/SecretBytes.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

enum class ClientControlOperation : std::uint8_t {
    RefreshSession = 1,
    ReconcileProfile = 2,
    RevokeDevice = 3,
};

enum class ClientControlOperationPhase : std::uint8_t {
    Prepared = 1,
    Applied = 2,
};

// The mutation being resumed after renewing its authorization. Its identity
// binding is the enclosing refresh record's binding, never a second identity.
struct ClientControlOperationContinuation {
    ClientControlOperation operation{ClientControlOperation::ReconcileProfile};
    std::string idempotencyKey;
    ReconcileReason reconcileReason{ReconcileReason::CacheRecovery};
    std::uint64_t lastAcceptedVersion{0};
    std::int64_t retryUntilUnixSeconds{0};

    bool operator==(const ClientControlOperationContinuation&) const = default;
};

struct ClientControlOperationRecord {
    ClientControlOperation operation{
        ClientControlOperation::RefreshSession};
    ClientControlOperationPhase phase{
        ClientControlOperationPhase::Prepared};
    std::string idempotencyKey;
    std::string deviceId;
    std::string profileId;
    std::string refreshFamilyId;
    DevicePublicKey signingPublicKey{};
    std::string encryptionKeyId;
    ReconcileReason reconcileReason{ReconcileReason::CacheRecovery};
    std::uint64_t lastAcceptedVersion{0};
    std::int64_t retryUntilUnixSeconds{0};

    // RefreshSession: the pre-rotation refresh credential.
    // ReconcileProfile/RevokeDevice: the access token that authenticated
    // the prepared request.
    profile::SecretBytes requestCredential;
    std::int64_t requestCredentialExpiresAtUnixSeconds{0};

    // Present only for an applied RefreshSession operation.
    profile::SecretBytes responseAccessToken;
    std::int64_t responseAccessExpiresAtUnixSeconds{0};
    profile::SecretBytes responseRefreshCredential;
    std::string responseRefreshFamilyId;

    // Present only for an applied reconcile/revoke operation.
    std::string lifecycleOperationId;

    // Present only while a journalled refresh is renewing a prepared mutation.
    std::optional<ClientControlOperationContinuation> continuation;
};

enum class ClientControlOperationJournalError {
    None,
    NotFound,
    InvalidRecord,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
    Conflict,
    InvalidTransition,
    OperationMismatch,
};

struct ClientControlOperationLoad {
    std::optional<ClientControlOperationRecord> record;
    ClientControlOperationJournalError error{
        ClientControlOperationJournalError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.has_value() &&
            error == ClientControlOperationJournalError::None;
    }
};

struct AuthorizedClientControlOperationReset {
    std::string expectedIdempotencyKey;
    std::string expectedDeviceId;
    std::string lifecycleOperationId;
};

enum class ClientControlOperationResetDecision {
    Reset,
    NotFound,
    InvalidRequest,
    OperationMismatch,
    Failure,
};

class IClientControlOperationJournal {
public:
    // Atomically replace exactly expected by a valid authorization-renewal
    // continuation. Older adapters fail closed until they implement this CAS.
    [[nodiscard]] virtual ClientControlOperationJournalError
    replaceForContinuation(
        const ClientControlOperationRecord&,
        const ClientControlOperationRecord&)
    {
        return ClientControlOperationJournalError::InvalidTransition;
    }

    [[nodiscard]] virtual ClientControlOperationJournalError prepare(
        const ClientControlOperationRecord& record) = 0;

    [[nodiscard]] virtual ClientControlOperationJournalError
    markRefreshApplied(
        std::string_view idempotencyKey,
        const SessionTokens& response) = 0;

    [[nodiscard]] virtual ClientControlOperationJournalError
    markMutationApplied(
        std::string_view idempotencyKey,
        std::string_view lifecycleOperationId) = 0;

    [[nodiscard]] virtual ClientControlOperationLoad load() = 0;

    [[nodiscard]] virtual ClientControlOperationJournalError clear(
        std::string_view idempotencyKey) = 0;

    [[nodiscard]] virtual ClientControlOperationResetDecision
    resetAuthorized(
        const AuthorizedClientControlOperationReset& request) = 0;

    virtual ~IClientControlOperationJournal() = default;
};

[[nodiscard]] bool isValidClientControlOperationRecord(
    const ClientControlOperationRecord& record) noexcept;

[[nodiscard]] std::string_view clientControlOperationCode(
    ClientControlOperation operation) noexcept;

[[nodiscard]] std::string_view clientControlOperationPhaseCode(
    ClientControlOperationPhase phase) noexcept;

[[nodiscard]] std::string_view clientControlOperationJournalErrorCode(
    ClientControlOperationJournalError error) noexcept;

[[nodiscard]] std::string_view clientControlOperationResetDecisionCode(
    ClientControlOperationResetDecision decision) noexcept;

} // namespace devour::client
