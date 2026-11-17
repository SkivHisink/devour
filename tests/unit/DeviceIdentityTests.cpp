#include "client/ClientEncoding.h"
#include "client/ClientRuntime.h"
#include "client/DeviceIdentity.h"
#include "client/DeviceProof.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using devour::client::DeviceProofError;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::uint8_t> decodeBase64Url(std::string encoded)
{
    std::ranges::replace(encoded, '-', '+');
    std::ranges::replace(encoded, '_', '/');
    while (encoded.size() % 4U != 0U) {
        encoded.push_back('=');
    }
    std::vector<std::uint8_t> decoded(
        (encoded.size() / 4U) * 3U, 0U);
    const int size = EVP_DecodeBlock(
        decoded.data(),
        reinterpret_cast<const unsigned char*>(encoded.data()),
        static_cast<int>(encoded.size()));
    if (size < 0) {
        throw std::runtime_error("unable to decode proof segment");
    }
    std::size_t padding = 0;
    if (!encoded.empty() && encoded.back() == '=') {
        ++padding;
    }
    if (encoded.size() > 1U &&
        encoded[encoded.size() - 2U] == '=') {
        ++padding;
    }
    decoded.resize(static_cast<std::size_t>(size) - padding);
    return decoded;
}

std::vector<std::string> splitProof(const std::string& proof)
{
    std::vector<std::string> segments;
    std::size_t start = 0;
    while (true) {
        const auto dot = proof.find('.', start);
        if (dot == std::string::npos) {
            segments.push_back(proof.substr(start));
            break;
        }
        segments.push_back(proof.substr(start, dot - start));
        start = dot + 1U;
    }
    return segments;
}

void generatedIdentityHasIndependentKeyPairs()
{
    auto generated = devour::client::generateDeviceIdentity();
    expect(generated.generated(), "device identity generation failed");
    const auto& identity = *generated.identity;
    expect(
        identity.signingPrivateKey.size() == 32U &&
            identity.encryptionPrivateKey.size() == 32U,
        "private key size is not 32 bytes");
    expect(
        std::ranges::any_of(
            identity.signingPublicKey,
            [](const std::uint8_t byte) { return byte != 0U; }),
        "signing public key is all zero");
    expect(
        std::ranges::any_of(
            identity.encryptionPublicKey,
            [](const std::uint8_t byte) { return byte != 0U; }),
        "encryption public key is all zero");
    expect(
        !std::ranges::equal(
            identity.signingPublicKey,
            identity.encryptionPublicKey),
        "signing and encryption public keys are identical");
    expect(
        identity.encryptionKeyId.size() == 63U &&
            identity.encryptionKeyId.starts_with("x25519-"),
        "encryption key ID shape drifted");
    expect(
        std::ranges::all_of(
            identity.encryptionKeyId,
            [](const char character) {
                return (character >= 'a' && character <= 'z') ||
                    (character >= '0' && character <= '9') ||
                    character == '-';
            }),
        "encryption key ID is not a manifest-safe token");
}

void agentOwnedEncryptionKeyNeverEntersClientMaterial()
{
    auto agentIdentity =
        devour::agent::generateAgentEncryptionIdentity();
    expect(agentIdentity.loaded(), "agent identity generation failed");
    const auto generated =
        devour::client::generateDeviceIdentityForAgent(
            agentIdentity.material->identity);
    expect(generated.generated(), "agent-bound identity failed");
    expect(
        generated.identity->encryptionKeyOwner ==
                devour::client::DeviceEncryptionKeyOwner::
                    LocalAgent &&
            generated.identity->encryptionPrivateKey.size() == 0U &&
            generated.identity->encryptionPublicKey ==
                agentIdentity.material->identity.publicKey &&
            generated.identity->encryptionKeyId ==
                agentIdentity.material->identity.keyId,
        "client material acquired or changed agent key");
    expect(
        devour::client::isValidDeviceIdentityMaterial(
            *generated.identity),
        "agent-bound device identity is invalid");
}

void proofContainsAndSignsRequiredClaims()
{
    auto generated = devour::client::generateDeviceIdentity();
    expect(generated.generated(), "device identity generation failed");
    const std::string accessToken =
        "access-token-material-with-at-least-32-bytes";
    const auto proof = devour::client::createDeviceProof(
        *generated.identity,
        {
            .httpMethod = "GET",
            .targetUri = "https://api.devour.invalid/v1/profile",
            .proofId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            .issuedAtUnixSeconds = 1785134400,
            .nonce = "server_nonce_1234567890",
            .accessToken = accessToken,
        });
    expect(proof.created(), "valid proof was not created");

    const auto segments = splitProof(proof.compactJwt);
    expect(segments.size() == 3U, "proof is not a compact JWT");
    const auto headerBytes = decodeBase64Url(segments[0]);
    const auto payloadBytes = decodeBase64Url(segments[1]);
    const auto signatureBytes = decodeBase64Url(segments[2]);
    expect(signatureBytes.size() == 64U, "proof signature size drifted");

    const Json header = Json::parse(
        std::string(headerBytes.begin(), headerBytes.end()));
    const Json payload = Json::parse(
        std::string(payloadBytes.begin(), payloadBytes.end()));
    expect(
        header.at("typ") == "dpop+jwt" &&
            header.at("alg") == "EdDSA",
        "proof JOSE metadata drifted");
    expect(
        header.at("jwk").at("kty") == "OKP" &&
            header.at("jwk").at("crv") == "Ed25519" &&
            header.at("jwk").at("x") ==
                devour::client::base64UrlEncode(
                    generated.identity->signingPublicKey),
        "proof did not carry the signing public key");
    expect(
        payload.at("htm") == "GET" &&
            payload.at("htu") ==
                "https://api.devour.invalid/v1/profile" &&
            payload.at("jti") ==
                "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa" &&
            payload.at("iat") == 1785134400 &&
            payload.at("nonce") == "server_nonce_1234567890",
        "proof required claims drifted");

    const auto accessDigest = devour::profile::sha256(accessToken);
    expect(accessDigest.has_value(), "access-token hash failed");
    expect(
        payload.at("ath") ==
            devour::client::base64UrlEncode(*accessDigest),
        "proof ath does not bind the access token");

    std::array<std::uint8_t, 64> signature{};
    std::ranges::copy(signatureBytes, signature.begin());
    expect(
        devour::profile::verifyEd25519(
            generated.identity->signingPublicKey,
            signature,
            segments[0] + "." + segments[1]) ==
            devour::profile::SignatureVerification::Valid,
        "proof signature does not verify");
}

void invalidProofInputsFailClosed()
{
    auto generated = devour::client::generateDeviceIdentity();
    expect(generated.generated(), "device identity generation failed");
    for (const auto& input :
         {
             devour::client::DeviceProofInput{
                 .httpMethod = "get",
                 .targetUri =
                     "https://api.devour.invalid/v1/profile",
                 .proofId =
                     "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                 .issuedAtUnixSeconds = 1,
             },
             devour::client::DeviceProofInput{
                 .httpMethod = "GET",
                 .targetUri =
                     "http://api.devour.invalid/v1/profile",
                 .proofId =
                     "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                 .issuedAtUnixSeconds = 1,
             },
             devour::client::DeviceProofInput{
                 .httpMethod = "GET",
                 .targetUri =
                     "https://api.devour.invalid/v1/profile?secret=x",
                 .proofId =
                     "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                 .issuedAtUnixSeconds = 1,
             },
             devour::client::DeviceProofInput{
                 .httpMethod = "GET",
                 .targetUri =
                     "https://api.devour.invalid/v1/profile",
                 .proofId = "../not-a-uuid",
                 .issuedAtUnixSeconds = 1,
             },
         }) {
        const auto result = devour::client::createDeviceProof(
            *generated.identity, input);
        expect(
            !result.created() &&
                result.error == DeviceProofError::InvalidInput,
            "invalid proof input was accepted");
    }
}

void requestIdsAreCanonicalAndUnique()
{
    devour::client::OpenSslRequestIdGenerator generator;
    const std::string first = generator.nextUuid();
    const std::string second = generator.nextUuid();
    expect(
        devour::profile::storage::isCanonicalUuid(first) &&
            devour::profile::storage::isCanonicalUuid(second),
        "generated request ID is not a canonical UUID");
    expect(first != second, "request ID generator repeated a UUID");
    expect(
        first[14] == '4' &&
            (first[19] == '8' || first[19] == '9' ||
             first[19] == 'a' || first[19] == 'b'),
        "request ID is not RFC 4122 version 4/variant 1");
}

void diagnosticCodesContainNoKeyMaterial()
{
    const std::string proofCode(
        devour::client::deviceProofErrorCode(
            DeviceProofError::SigningFailure));
    const std::string identityCode(
        devour::client::deviceIdentityErrorCode(
            devour::client::DeviceIdentityError::KeyGenerationFailure));
    expect(
        proofCode == "signing_failure" &&
            identityCode == "key_generation_failure",
        "device diagnostic codes drifted");
    expect(
        proofCode.find("private") == std::string::npos &&
            identityCode.find("private") == std::string::npos,
        "diagnostic code describes private material");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"independent device key pairs", generatedIdentityHasIndependentKeyPairs},
        {
            "agent-owned encryption key",
            agentOwnedEncryptionKeyNeverEntersClientMaterial,
        },
        {"proof claims and signature", proofContainsAndSignsRequiredClaims},
        {"invalid proof inputs fail closed", invalidProofInputsFailClosed},
        {"request IDs canonical and unique", requestIdsAreCanonicalAndUnique},
        {"diagnostics contain no key material", diagnosticCodesContainNoKeyMaterial},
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
