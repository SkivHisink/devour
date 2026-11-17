#pragma once

#include "client/ClientApi.h"
#include "client/DeviceIdentity.h"
#include "client/SignedPolicy.h"
#include "profile/SecretBytes.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace devour::client {

struct PairingClaimBody {
    std::string canonicalJson;
    std::string sha256;
    std::string dpopNonce;
    std::string fingerprint;
};

struct PairingReceiptContext {
    std::string pairingId;
    std::string challengeId;
    std::string state;
    std::string nonce;
    std::string fingerprint;
    std::int64_t expiresAtUnixSeconds{0};
};

struct PairingCompletionReceiptContext {
    std::string pairingId;
    std::string challengeId;
    std::string operationId;
    std::string deviceId;
    std::string profileId;
    std::string requestSha256;
    std::string fingerprint;
    std::string grantSha256;
    std::string manifestSha256;
};

enum class PairingContractError {
    None,
    InvalidInput,
    CryptoFailure,
    InvalidReceipt,
    TrustRejected,
};

struct PairingReceiptAcceptance {
    std::optional<PairingReceiptContext> receipt;
    PairingContractError error{PairingContractError::None};
    SignedPolicyError trustError{SignedPolicyError::None};

    [[nodiscard]] bool accepted() const noexcept
    {
        return receipt.has_value() && error == PairingContractError::None;
    }
};

struct PairingCompletionReceiptAcceptance {
    std::optional<PairingCompletionReceiptContext> receipt;
    PairingContractError error{PairingContractError::None};
    SignedPolicyError trustError{SignedPolicyError::None};

    [[nodiscard]] bool accepted() const noexcept
    {
        return receipt.has_value() && error == PairingContractError::None;
    }
};

[[nodiscard]] std::optional<PairingClaimBody> pairingClaimBody(
    std::span<const std::uint8_t> code,
    const DeviceIdentityMaterial& identity,
    std::string_view platform,
    std::string_view appVersion);

[[nodiscard]] std::string pairingCompletionRequestSha256(
    std::string_view idempotencyKey,
    std::string_view pairingId,
    std::string_view fingerprint,
    std::string_view grantSha256);

[[nodiscard]] std::string signedManifestSha256(
    std::string_view signedManifest);

[[nodiscard]] PairingReceiptAcceptance acceptPairingReceipt(
    SignedPolicyTrustService& trust,
    std::string_view signedReceipt,
    const DeviceIdentityMaterial& identity,
    std::string_view expectedPairingId = {},
    std::int64_t maximumExpiresAtUnixSeconds = 0);

[[nodiscard]] PairingCompletionReceiptAcceptance
acceptPairingCompletionReceipt(
    SignedPolicyTrustService& trust,
    std::string_view signedReceipt,
    const DeviceIdentityMaterial& identity,
    std::string_view expectedPairingId,
    std::string_view expectedChallengeId,
    std::string_view expectedCompletionIdempotencyKey,
    const EnrollmentCompletion& completion,
    SignedEnvelopeMode mode = SignedEnvelopeMode::FreshOnly,
    bool existingFloorOnly = false);

[[nodiscard]] std::string_view pairingContractErrorCode(
    PairingContractError error) noexcept;

} // namespace devour::client
