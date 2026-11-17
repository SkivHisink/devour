#pragma once

#include "client/DeviceIdentity.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

enum class DeviceProofError {
    None,
    InvalidInput,
    InvalidPrivateKey,
    DigestFailure,
    SigningFailure,
    EncodingFailure,
};

struct DeviceProofInput {
    std::string httpMethod;
    std::string targetUri;
    std::string proofId;
    std::int64_t issuedAtUnixSeconds{0};
    std::string nonce;
    std::string_view accessToken;
};

struct DeviceProofResult {
    std::string compactJwt;
    DeviceProofError error{DeviceProofError::None};

    [[nodiscard]] bool created() const noexcept
    {
        return !compactJwt.empty() && error == DeviceProofError::None;
    }
};

[[nodiscard]] DeviceProofResult createDeviceProof(
    const DeviceIdentityMaterial& identity,
    const DeviceProofInput& input) noexcept;

// Same proof, signed by a key that is not the device identity — used by the
// account access key, which proves possession before a device identity exists.
// Kept as one implementation so the two can never drift into two dialects the
// service would have to accept separately.
[[nodiscard]] DeviceProofResult createEd25519Proof(
    const DevicePublicKey& publicKey,
    const profile::SecretBytes& privateKey,
    const DeviceProofInput& input) noexcept;

[[nodiscard]] std::string_view deviceProofErrorCode(
    DeviceProofError error) noexcept;

} // namespace devour::client
