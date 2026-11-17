#include "client/DeviceProof.h"

#include "client/ClientEncoding.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace devour::client {
namespace {

using Json = nlohmann::json;
using KeyPointer =
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using ContextPointer =
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

bool isValidHttpMethod(const std::string_view method) noexcept
{
    return !method.empty() && method.size() <= 16U &&
        std::ranges::all_of(method, [](const unsigned char character) {
            return character >= 'A' && character <= 'Z';
        });
}

bool isValidTargetUri(const std::string_view uri) noexcept
{
    return uri.size() >= 9U && uri.size() <= 2048U &&
        uri.starts_with("https://") &&
        uri.find('?') == std::string_view::npos &&
        uri.find('#') == std::string_view::npos &&
        std::ranges::all_of(uri, [](const unsigned char character) {
            return character >= 0x21U && character <= 0x7eU;
        });
}

bool isValidNonce(const std::string_view nonce) noexcept
{
    return nonce.empty() ||
        (nonce.size() <= 256U &&
            std::ranges::all_of(
                nonce, [](const unsigned char character) {
                    return (character >= 'A' && character <= 'Z') ||
                        (character >= 'a' && character <= 'z') ||
                        (character >= '0' && character <= '9') ||
                        character == '-' || character == '_';
                }));
}

std::optional<std::array<std::uint8_t, 64>> sign(
    const profile::SecretBytes& privateKey,
    const std::string_view message)
{
    if (privateKey.size() != 32U) {
        return std::nullopt;
    }
    KeyPointer key(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519,
            nullptr,
            privateKey.bytes().data(),
            privateKey.size()),
        EVP_PKEY_free);
    ContextPointer context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !context ||
        EVP_DigestSignInit(
            context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        return std::nullopt;
    }

    std::array<std::uint8_t, 64> signature{};
    std::size_t signatureSize = signature.size();
    if (EVP_DigestSign(
            context.get(),
            signature.data(),
            &signatureSize,
            reinterpret_cast<const unsigned char*>(message.data()),
            message.size()) != 1 ||
        signatureSize != signature.size()) {
        return std::nullopt;
    }
    return signature;
}

} // namespace

DeviceProofResult createEd25519Proof(
    const DevicePublicKey& publicKey,
    const profile::SecretBytes& privateKey,
    const DeviceProofInput& input) noexcept
{
    try {
        if (!isValidHttpMethod(input.httpMethod) ||
            !isValidTargetUri(input.targetUri) ||
            !profile::storage::isCanonicalUuid(input.proofId) ||
            input.issuedAtUnixSeconds <= 0 ||
            !isValidNonce(input.nonce)) {
            return {.error = DeviceProofError::InvalidInput};
        }
        if (privateKey.size() != 32U) {
            return {.error = DeviceProofError::InvalidPrivateKey};
        }

        const Json header{
            {"alg", "EdDSA"},
            {"jwk",
             {
                 {"crv", "Ed25519"},
                 {"kty", "OKP"},
                 {"x", base64UrlEncode(publicKey)},
             }},
            {"typ", "dpop+jwt"},
        };
        Json payload{
            {"htm", input.httpMethod},
            {"htu", input.targetUri},
            {"iat", input.issuedAtUnixSeconds},
            {"jti", input.proofId},
        };
        if (!input.nonce.empty()) {
            payload["nonce"] = input.nonce;
        }
        if (!input.accessToken.empty()) {
            const auto digest = profile::sha256(input.accessToken);
            if (!digest) {
                return {.error = DeviceProofError::DigestFailure};
            }
            payload["ath"] = base64UrlEncode(*digest);
        }

        const std::string headerJson = header.dump();
        const std::string encodedHeader =
            base64UrlEncode(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(
                    headerJson.data()),
                headerJson.size()));
        const std::string payloadJson = payload.dump();
        const std::string encodedPayload =
            base64UrlEncode(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(
                    payloadJson.data()),
                payloadJson.size()));
        const std::string completeSigningInput =
            encodedHeader + "." + encodedPayload;
        const auto signature = sign(privateKey, completeSigningInput);
        if (!signature) {
            return {.error = DeviceProofError::SigningFailure};
        }
        return {
            .compactJwt = completeSigningInput + "." +
                base64UrlEncode(*signature),
            .error = DeviceProofError::None,
        };
    } catch (...) {
        return {.error = DeviceProofError::EncodingFailure};
    }
}

DeviceProofResult createDeviceProof(
    const DeviceIdentityMaterial& identity,
    const DeviceProofInput& input) noexcept
{
    return createEd25519Proof(
        identity.signingPublicKey, identity.signingPrivateKey, input);
}

std::string_view deviceProofErrorCode(
    const DeviceProofError error) noexcept
{
    switch (error) {
    case DeviceProofError::None:
        return "none";
    case DeviceProofError::InvalidInput:
        return "invalid_input";
    case DeviceProofError::InvalidPrivateKey:
        return "invalid_private_key";
    case DeviceProofError::DigestFailure:
        return "digest_failure";
    case DeviceProofError::SigningFailure:
        return "signing_failure";
    case DeviceProofError::EncodingFailure:
        return "encoding_failure";
    }
    return "unknown";
}

} // namespace devour::client
