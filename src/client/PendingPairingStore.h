#pragma once

#include "client/ClientApi.h"
#include "client/DeviceIdentity.h"
#include "profile/SecretBytes.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

enum class PendingPairingStage {
    ClaimPrepared,
    Claimed,
    CompletionReceived,
};

struct PendingPairingRecord {
    PendingPairingStage stage{PendingPairingStage::ClaimPrepared};
    DeviceIdentityMaterial identity;
    profile::SecretBytes code;
    std::string claimBody;
    std::string claimBodySha256;
    std::string claimIdempotencyKey;
    std::string completionIdempotencyKey;
    std::string pairingId;
    std::string challengeId;
    std::string serverNonce;
    std::string fingerprint;
    std::string pairingState;
    std::string pairingEtag;
    std::string claimReceipt;
    std::int64_t pairingExpiresAtUnixSeconds{0};
    std::int64_t retryUntilUnixSeconds{0};
    std::optional<PairingCompletion> verifiedCompletion;
};

enum class PendingPairingStoreError {
    None,
    NotFound,
    InvalidRecord,
    ProtectFailure,
    UnprotectFailure,
    StorageFailure,
};

struct PendingPairingLoad {
    std::optional<PendingPairingRecord> pending;
    PendingPairingStoreError error{PendingPairingStoreError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return pending.has_value() &&
            error == PendingPairingStoreError::None;
    }
};

enum class PendingPairingClearDecision {
    Cleared,
    NotFound,
    PendingMismatch,
    Failure,
};

class IPendingPairingStore {
public:
    [[nodiscard]] virtual PendingPairingStoreError save(
        const PendingPairingRecord& pending) = 0;
    [[nodiscard]] virtual PendingPairingLoad load() = 0;
    [[nodiscard]] virtual PendingPairingClearDecision clear(
        std::string_view expectedClaimIdempotencyKey,
        std::string_view expectedCompletionIdempotencyKey) = 0;
    virtual ~IPendingPairingStore() = default;
};

[[nodiscard]] std::string_view pendingPairingStoreErrorCode(
    PendingPairingStoreError error) noexcept;

[[nodiscard]] std::string_view pendingPairingClearDecisionCode(
    PendingPairingClearDecision decision) noexcept;

} // namespace devour::client
