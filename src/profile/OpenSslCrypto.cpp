#include "profile/OpenSslCrypto.h"

#include <openssl/evp.h>

#include <memory>

namespace devour::profile {
namespace {

using PublicKeyPointer =
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using DigestContextPointer =
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

} // namespace

SignatureVerification verifyEd25519(
    const std::span<const std::uint8_t, 32> publicKey,
    const std::span<const std::uint8_t, 64> signature,
    const std::string_view message) noexcept
{
    PublicKeyPointer key(
        EVP_PKEY_new_raw_public_key(
            EVP_PKEY_ED25519,
            nullptr,
            publicKey.data(),
            publicKey.size()),
        EVP_PKEY_free);
    if (!key) {
        return SignatureVerification::Error;
    }

    DigestContextPointer context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!context) {
        return SignatureVerification::Error;
    }

    if (EVP_DigestVerifyInit(
            context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        return SignatureVerification::Error;
    }

    const int result = EVP_DigestVerify(
        context.get(),
        signature.data(),
        signature.size(),
        reinterpret_cast<const unsigned char*>(message.data()),
        message.size());
    if (result == 1) {
        return SignatureVerification::Valid;
    }
    if (result == 0) {
        return SignatureVerification::Invalid;
    }
    return SignatureVerification::Error;
}

std::optional<std::array<std::uint8_t, 32>> sha256(
    const std::string_view message) noexcept
{
    std::array<std::uint8_t, 32> digest{};
    unsigned int digestSize = 0;
    if (EVP_Digest(
            message.data(),
            message.size(),
            digest.data(),
            &digestSize,
            EVP_sha256(),
            nullptr) != 1 ||
        digestSize != digest.size()) {
        return std::nullopt;
    }
    return digest;
}

} // namespace devour::profile
