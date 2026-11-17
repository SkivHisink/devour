#include "client/SecretServiceSessionCrypto.h"

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

#include <array>
#include <climits>
#include <limits>
#include <memory>
#include <utility>

namespace devour::client::secret_service {

namespace {

// RFC 2409 Second Oakley Group, required verbatim by Secret Service 0.2.
constexpr char OakleyGroup2PrimeHex[] =
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381"
    "FFFFFFFFFFFFFFFF";

using PublicBn = std::unique_ptr<BIGNUM, decltype(&BN_free)>;
using SecretBn = std::unique_ptr<BIGNUM, decltype(&BN_clear_free)>;
using BnContext = std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)>;
using CipherContext =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using PkeyContext =
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

[[nodiscard]] PublicBn groupPrime()
{
    BIGNUM* value = nullptr;
    if (BN_hex2bn(&value, OakleyGroup2PrimeHex) == 0) {
        BN_free(value);
        return {nullptr, BN_free};
    }
    return {value, BN_free};
}

[[nodiscard]] SecretBn secretBnFrom(
    const std::span<const std::uint8_t> bytes)
{
    if (bytes.empty() || bytes.size() > 128U) {
        return {nullptr, BN_clear_free};
    }
    return {
        BN_bin2bn(
            bytes.data(), static_cast<int>(bytes.size()), nullptr),
        BN_clear_free,
    };
}

[[nodiscard]] PublicBn publicBnFrom(
    const std::span<const std::uint8_t> bytes)
{
    if (bytes.empty() || bytes.size() > 128U) {
        return {nullptr, BN_free};
    }
    return {
        BN_bin2bn(
            bytes.data(), static_cast<int>(bytes.size()), nullptr),
        BN_free,
    };
}

[[nodiscard]] std::vector<std::uint8_t> serializeBn(
    const BIGNUM& value)
{
    const int size = BN_num_bytes(&value);
    if (size <= 0 || size > 128) {
        return {};
    }
    std::vector<std::uint8_t> output(
        static_cast<std::size_t>(size));
    if (BN_bn2bin(&value, output.data()) != size) {
        return {};
    }
    return output;
}

[[nodiscard]] bool privateKeyInRange(
    const BIGNUM& value,
    const BIGNUM& prime)
{
    PublicBn lower(BN_new(), BN_free);
    PublicBn upper(BN_dup(&prime), BN_free);
    return lower && upper && BN_set_word(lower.get(), 2U) == 1 &&
        BN_sub_word(upper.get(), 2U) == 1 &&
        BN_cmp(&value, lower.get()) >= 0 &&
        BN_cmp(&value, upper.get()) <= 0;
}

[[nodiscard]] std::optional<profile::SecretBytes> hkdfAesKey(
    const std::span<const std::uint8_t> sharedSecret)
{
    if (sharedSecret.empty() || sharedSecret.size() > INT_MAX) {
        return std::nullopt;
    }
    PkeyContext context(
        EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr),
        EVP_PKEY_CTX_free);
    const std::uint8_t emptySalt = 0U;
    if (!context || EVP_PKEY_derive_init(context.get()) <= 0 ||
        EVP_PKEY_CTX_hkdf_mode(
            context.get(), EVP_PKEY_HKDEF_MODE_EXTRACT_AND_EXPAND) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(context.get(), EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_salt(
            context.get(), &emptySalt, 0) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(
            context.get(),
            sharedSecret.data(),
            static_cast<int>(sharedSecret.size())) <= 0) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> key(SessionAesKeySize);
    std::size_t keySize = key.size();
    if (EVP_PKEY_derive(context.get(), key.data(), &keySize) <= 0 ||
        keySize != key.size()) {
        profile::secureWipe(key);
        return std::nullopt;
    }
    return profile::SecretBytes(std::move(key));
}

} // namespace

std::optional<std::vector<std::uint8_t>> dhPublicKeyForPrivate(
    const std::span<const std::uint8_t> privateKey)
{
    auto prime = groupPrime();
    auto secret = secretBnFrom(privateKey);
    PublicBn generator(BN_new(), BN_free);
    PublicBn publicKey(BN_new(), BN_free);
    BnContext context(BN_CTX_new(), BN_CTX_free);
    if (!prime || !secret || !generator || !publicKey || !context ||
        !privateKeyInRange(*secret, *prime) ||
        BN_set_word(generator.get(), 2U) != 1 ||
        BN_mod_exp(
            publicKey.get(),
            generator.get(),
            secret.get(),
            prime.get(),
            context.get()) != 1) {
        return std::nullopt;
    }
    auto serialized = serializeBn(*publicKey);
    if (serialized.empty()) {
        return std::nullopt;
    }
    return serialized;
}

std::optional<DhKeyPair> generateDhKeyPair()
{
    auto prime = groupPrime();
    SecretBn privateKey(BN_secure_new(), BN_clear_free);
    PublicBn range(prime ? BN_dup(prime.get()) : nullptr, BN_free);
    if (!prime || !privateKey || !range ||
        BN_sub_word(range.get(), 3U) != 1 ||
        BN_priv_rand_range_ex(privateKey.get(), range.get(), 0U, nullptr) !=
            1 ||
        BN_add_word(privateKey.get(), 2U) != 1) {
        return std::nullopt;
    }

    auto serializedPrivate = serializeBn(*privateKey);
    auto publicKey = dhPublicKeyForPrivate(serializedPrivate);
    if (serializedPrivate.empty() || !publicKey) {
        profile::secureWipe(serializedPrivate);
        return std::nullopt;
    }
    return DhKeyPair{
        .privateKey = profile::SecretBytes(
            std::move(serializedPrivate)),
        .publicKey = std::move(*publicKey),
    };
}

std::optional<profile::SecretBytes> deriveSessionAesKey(
    const std::span<const std::uint8_t> privateKey,
    const std::span<const std::uint8_t> peerPublicKey)
{
    auto prime = groupPrime();
    auto secret = secretBnFrom(privateKey);
    auto peer = publicBnFrom(peerPublicKey);
    SecretBn shared(BN_secure_new(), BN_clear_free);
    BnContext context(BN_CTX_new(), BN_CTX_free);
    if (!prime || !secret || !peer || !shared || !context ||
        !privateKeyInRange(*secret, *prime) ||
        !privateKeyInRange(*peer, *prime) ||
        BN_mod_exp(
            shared.get(),
            peer.get(),
            secret.get(),
            prime.get(),
            context.get()) != 1 ||
        BN_is_zero(shared.get()) == 1) {
        return std::nullopt;
    }
    auto serializedShared = serializeBn(*shared);
    if (serializedShared.empty()) {
        return std::nullopt;
    }
    auto key = hkdfAesKey(serializedShared);
    profile::secureWipe(serializedShared);
    return key;
}

std::optional<EncryptedSecret> encryptSessionSecret(
    const std::span<const std::uint8_t> aesKey,
    const std::span<const std::uint8_t> plaintext,
    const std::size_t maximumPlaintextSize)
{
    if (aesKey.size() != SessionAesKeySize || plaintext.empty() ||
        plaintext.size() > maximumPlaintextSize ||
        plaintext.size() > static_cast<std::size_t>(INT_MAX) ||
        plaintext.size() >
            std::numeric_limits<std::size_t>::max() -
                SessionAesIvSize) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> iv(SessionAesIvSize);
    std::vector<std::uint8_t> ciphertext(
        plaintext.size() + SessionAesIvSize);
    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int written = 0;
    int finalWritten = 0;
    if (!context ||
        RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1 ||
        EVP_EncryptInit_ex(
            context.get(),
            EVP_aes_128_cbc(),
            nullptr,
            aesKey.data(),
            iv.data()) != 1 ||
        EVP_EncryptUpdate(
            context.get(),
            ciphertext.data(),
            &written,
            plaintext.data(),
            static_cast<int>(plaintext.size())) != 1 ||
        EVP_EncryptFinal_ex(
            context.get(),
            ciphertext.data() + written,
            &finalWritten) != 1) {
        profile::secureWipe(ciphertext);
        return std::nullopt;
    }
    ciphertext.resize(static_cast<std::size_t>(written + finalWritten));
    return EncryptedSecret{
        .initializationVector = std::move(iv),
        .ciphertext = profile::SecretBytes(std::move(ciphertext)),
    };
}

std::optional<profile::SecretBytes> decryptSessionSecret(
    const std::span<const std::uint8_t> aesKey,
    const std::span<const std::uint8_t> initializationVector,
    const std::span<const std::uint8_t> ciphertext,
    const std::size_t maximumPlaintextSize)
{
    if (aesKey.size() != SessionAesKeySize ||
        initializationVector.size() != SessionAesIvSize ||
        ciphertext.empty() ||
        ciphertext.size() % SessionAesIvSize != 0U ||
        maximumPlaintextSize >
            std::numeric_limits<std::size_t>::max() -
                SessionAesIvSize ||
        ciphertext.size() > maximumPlaintextSize + SessionAesIvSize ||
        ciphertext.size() > static_cast<std::size_t>(INT_MAX)) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> plaintext(ciphertext.size());
    CipherContext context(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int written = 0;
    int finalWritten = 0;
    if (!context ||
        EVP_DecryptInit_ex(
            context.get(),
            EVP_aes_128_cbc(),
            nullptr,
            aesKey.data(),
            initializationVector.data()) != 1 ||
        EVP_DecryptUpdate(
            context.get(),
            plaintext.data(),
            &written,
            ciphertext.data(),
            static_cast<int>(ciphertext.size())) != 1 ||
        EVP_DecryptFinal_ex(
            context.get(),
            plaintext.data() + written,
            &finalWritten) != 1) {
        profile::secureWipe(plaintext);
        return std::nullopt;
    }
    plaintext.resize(static_cast<std::size_t>(written + finalWritten));
    if (plaintext.empty() || plaintext.size() > maximumPlaintextSize) {
        profile::secureWipe(plaintext);
        return std::nullopt;
    }
    return profile::SecretBytes(std::move(plaintext));
}

} // namespace devour::client::secret_service
