#pragma once

#include "client/DeviceIdentity.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

struct PendingEnrollmentCompletion {
    DeviceIdentityMaterial identity;
    std::string idempotencyKey;
    std::string challengeId;
    std::string challengeNonce;
    std::int64_t retryUntilUnixSeconds{0};
    // Public HTTPS door used for the last completion proof. Legacy protected
    // records omit it; the selected trusted door is bound before next send.
    std::string apiOrigin;
    // Non-secret key identity, protected together with this exact operation.
    // Empty in legacy records: presenting a key must conservatively resume it.
    std::string accessKeyId;
};

enum class PendingEnrollmentStoreError {
    None,
    NotFound,
    InvalidRecord,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct PendingEnrollmentLoad {
    std::optional<PendingEnrollmentCompletion> pending;
    PendingEnrollmentStoreError error{
        PendingEnrollmentStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return pending.has_value() &&
            error == PendingEnrollmentStoreError::None;
    }
};

enum class PendingEnrollmentClearDecision {
    Cleared,
    NotFound,
    Failure,
};

struct AuthorizedPendingEnrollmentReset {
    std::string expectedIdempotencyKey;
    std::string expectedChallengeId;
    std::string lifecycleOperationId;
};

enum class PendingEnrollmentResetDecision {
    Reset,
    NotFound,
    InvalidRequest,
    PendingMismatch,
    Failure,
};

class IPendingEnrollmentStore {
public:
    [[nodiscard]] virtual PendingEnrollmentStoreError save(
        const PendingEnrollmentCompletion& pending) = 0;
    [[nodiscard]] virtual PendingEnrollmentLoad load() = 0;
    [[nodiscard]] virtual PendingEnrollmentClearDecision clear() = 0;
    [[nodiscard]] virtual PendingEnrollmentResetDecision
    resetAuthorized(
        const AuthorizedPendingEnrollmentReset& request) = 0;
    virtual ~IPendingEnrollmentStore() = default;
};

[[nodiscard]] std::string_view pendingEnrollmentStoreErrorCode(
    PendingEnrollmentStoreError error) noexcept;

[[nodiscard]] std::string_view pendingEnrollmentClearDecisionCode(
    PendingEnrollmentClearDecision decision) noexcept;

[[nodiscard]] std::string_view pendingEnrollmentResetDecisionCode(
    PendingEnrollmentResetDecision decision) noexcept;

} // namespace devour::client
