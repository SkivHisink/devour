#include "agent/CredentialEnvelope.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <algorithm>
#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <memory>
#include <span>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 5> HpkeVersion{
    'H', 'P', 'K', 'E', '-',};
constexpr std::array<std::uint8_t, 2> HpkeVersionSuffix{'v', '1'};
constexpr std::array<std::uint8_t, 5> KemSuiteId{
    'K', 'E', 'M', 0x00U, 0x20U};
constexpr std::array<std::uint8_t, 10> HpkeSuiteId{
    'H', 'P', 'K', 'E', 0x00U, 0x20U, 0x00U, 0x01U, 0x00U, 0x01U};
constexpr std::string_view EnvelopeInfo =
    "Devour credential envelope v1";
constexpr std::string_view AadDomain =
    "Devour.CredentialEnvelope.AAD.v1";
constexpr std::size_t HashBytes = 32U;
constexpr std::size_t Aes128KeyBytes = 16U;
constexpr std::size_t GcmNonceBytes = 12U;

using KeyPointer =
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using KeyContextPointer =
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using CipherContextPointer =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

template <std::size_t Size>
class CleansedArray final {
public:
    CleansedArray() = default;
    CleansedArray(const CleansedArray&) = delete;
    CleansedArray& operator=(const CleansedArray&) = delete;

    ~CleansedArray()
    {
        OPENSSL_cleanse(bytes_.data(), bytes_.size());
    }

    [[nodiscard]] std::array<std::uint8_t, Size>& value() noexcept
    {
        return bytes_;
    }

    [[nodiscard]] const std::array<std::uint8_t, Size>&
    value() const noexcept
    {
        return bytes_;
    }

private:
    std::array<std::uint8_t, Size> bytes_{};
};

class CleansedVector final {
public:
    explicit CleansedVector(const std::size_t size)
        : bytes_(size, 0U)
    {
    }

    CleansedVector(const CleansedVector&) = delete;
    CleansedVector& operator=(const CleansedVector&) = delete;

    ~CleansedVector()
    {
        if (!bytes_.empty()) {
            OPENSSL_cleanse(bytes_.data(), bytes_.size());
        }
    }

    [[nodiscard]] std::vector<std::uint8_t>& value() noexcept
    {
        return bytes_;
    }

    [[nodiscard]] std::vector<std::uint8_t> release() noexcept
    {
        return std::move(bytes_);
    }

private:
    std::vector<std::uint8_t> bytes_;
};

template <typename Container>
void append(
    std::vector<std::uint8_t>& destination,
    const Container& source)
{
    destination.insert(
        destination.end(), source.begin(), source.end());
}

void appendString(
    std::vector<std::uint8_t>& destination,
    const std::string_view value)
{
    destination.insert(
        destination.end(),
        reinterpret_cast<const std::uint8_t*>(value.data()),
        reinterpret_cast<const std::uint8_t*>(
            value.data() + value.size()));
}

void appendU16(
    std::vector<std::uint8_t>& destination,
    const std::uint16_t value)
{
    destination.push_back(
        static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    destination.push_back(
        static_cast<std::uint8_t>(value & 0xffU));
}

void appendU32(
    std::vector<std::uint8_t>& destination,
    const std::uint32_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> static_cast<unsigned int>(shift)) &
            0xffU));
    }
}

void appendU64(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> static_cast<unsigned int>(shift)) &
            0xffU));
    }
}

[[nodiscard]] bool appendBoundedString(
    std::vector<std::uint8_t>& destination,
    const std::string_view value,
    const std::size_t minimum,
    const std::size_t maximum)
{
    if (value.size() < minimum || value.size() > maximum ||
        value.size() >
            (std::numeric_limits<std::uint16_t>::max)()) {
        return false;
    }
    appendU16(
        destination, static_cast<std::uint16_t>(value.size()));
    appendString(destination, value);
    return true;
}

[[nodiscard]] std::uint8_t encodeTransport(
    const profile::CandidateTransport transport)
{
    switch (transport) {
    case profile::CandidateTransport::Udp:
        return 0U;
    case profile::CandidateTransport::UdpQuic:
        return 1U;
    case profile::CandidateTransport::Tcp:
        return 2U;
    case profile::CandidateTransport::TcpTls:
        return 3U;
    }
    return 0xffU;
}

[[nodiscard]] bool hmacSha256(
    const std::span<const std::uint8_t> key,
    const std::span<const std::uint8_t> data,
    std::array<std::uint8_t, HashBytes>& output)
{
    if (key.size() > static_cast<std::size_t>(INT_MAX)) {
        return false;
    }
    unsigned int outputSize = 0U;
    return HMAC(
               EVP_sha256(),
               key.data(),
               static_cast<int>(key.size()),
               data.data(),
               data.size(),
               output.data(),
               &outputSize) != nullptr &&
        outputSize == output.size();
}

[[nodiscard]] bool hkdfExtract(
    const std::span<const std::uint8_t> salt,
    const std::span<const std::uint8_t> inputKeyMaterial,
    std::array<std::uint8_t, HashBytes>& output)
{
    if (!salt.empty()) {
        return hmacSha256(salt, inputKeyMaterial, output);
    }
    constexpr std::array<std::uint8_t, HashBytes> ZeroSalt{};
    return hmacSha256(
        ZeroSalt, inputKeyMaterial, output);
}

template <std::size_t OutputBytes>
[[nodiscard]] bool hkdfExpandOneBlock(
    const std::span<const std::uint8_t, HashBytes> pseudorandomKey,
    const std::span<const std::uint8_t> info,
    std::array<std::uint8_t, OutputBytes>& output)
{
    static_assert(OutputBytes <= HashBytes);
    std::vector<std::uint8_t> input;
    input.reserve(info.size() + 1U);
    append(input, info);
    input.push_back(0x01U);
    CleansedArray<HashBytes> block;
    if (!hmacSha256(
            pseudorandomKey, input, block.value())) {
        return false;
    }
    std::copy_n(
        block.value().begin(), OutputBytes, output.begin());
    return true;
}

template <std::size_t SuiteBytes>
[[nodiscard]] bool labeledExtract(
    const std::span<const std::uint8_t> salt,
    const std::array<std::uint8_t, SuiteBytes>& suite,
    const std::string_view label,
    const std::span<const std::uint8_t> inputKeyMaterial,
    std::array<std::uint8_t, HashBytes>& output)
{
    std::vector<std::uint8_t> labeled;
    labeled.reserve(
        HpkeVersion.size() + HpkeVersionSuffix.size() +
        suite.size() + label.size() + inputKeyMaterial.size());
    append(labeled, HpkeVersion);
    append(labeled, HpkeVersionSuffix);
    append(labeled, suite);
    appendString(labeled, label);
    append(labeled, inputKeyMaterial);
    return hkdfExtract(salt, labeled, output);
}

template <std::size_t OutputBytes, std::size_t SuiteBytes>
[[nodiscard]] bool labeledExpand(
    const std::span<const std::uint8_t, HashBytes> pseudorandomKey,
    const std::array<std::uint8_t, SuiteBytes>& suite,
    const std::string_view label,
    const std::span<const std::uint8_t> info,
    std::array<std::uint8_t, OutputBytes>& output)
{
    std::vector<std::uint8_t> labeled;
    labeled.reserve(
        2U + HpkeVersion.size() + HpkeVersionSuffix.size() +
        suite.size() + label.size() + info.size());
    appendU16(
        labeled, static_cast<std::uint16_t>(OutputBytes));
    append(labeled, HpkeVersion);
    append(labeled, HpkeVersionSuffix);
    append(labeled, suite);
    appendString(labeled, label);
    append(labeled, info);
    return hkdfExpandOneBlock(
        pseudorandomKey,
        std::span<const std::uint8_t>(labeled),
        output);
}

[[nodiscard]] std::optional<AgentEncryptionPublicKey>
publicKeyFromPrivate(
    const std::span<const std::uint8_t, AgentEncryptionKeyBytes>
        privateKey)
{
    KeyPointer key(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_X25519,
            nullptr,
            privateKey.data(),
            privateKey.size()),
        EVP_PKEY_free);
    if (!key) {
        return std::nullopt;
    }
    AgentEncryptionPublicKey publicKey{};
    std::size_t size = publicKey.size();
    if (EVP_PKEY_get_raw_public_key(
            key.get(), publicKey.data(), &size) != 1 ||
        size != publicKey.size()) {
        return std::nullopt;
    }
    return publicKey;
}

[[nodiscard]] bool deriveX25519(
    const std::span<const std::uint8_t, AgentEncryptionKeyBytes>
        privateKey,
    const AgentEncryptionPublicKey& peerPublicKey,
    std::array<std::uint8_t, AgentEncryptionKeyBytes>& output)
{
    KeyPointer local(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_X25519,
            nullptr,
            privateKey.data(),
            privateKey.size()),
        EVP_PKEY_free);
    KeyPointer peer(
        EVP_PKEY_new_raw_public_key(
            EVP_PKEY_X25519,
            nullptr,
            peerPublicKey.data(),
            peerPublicKey.size()),
        EVP_PKEY_free);
    if (!local || !peer) {
        return false;
    }
    KeyContextPointer context(
        EVP_PKEY_CTX_new(local.get(), nullptr),
        EVP_PKEY_CTX_free);
    std::size_t size = output.size();
    if (!context ||
        EVP_PKEY_derive_init(context.get()) != 1 ||
        EVP_PKEY_derive_set_peer(
            context.get(), peer.get()) != 1 ||
        EVP_PKEY_derive(
            context.get(), output.data(), &size) != 1 ||
        size != output.size()) {
        return false;
    }
    constexpr std::array<
        std::uint8_t, AgentEncryptionKeyBytes> Zeros{};
    return CRYPTO_memcmp(
               output.data(), Zeros.data(), output.size()) != 0;
}

struct HpkeContext {
    std::array<std::uint8_t, Aes128KeyBytes> key{};
    std::array<std::uint8_t, GcmNonceBytes> nonce{};
};

[[nodiscard]] bool deriveHpkeContext(
    const std::span<const std::uint8_t, AgentEncryptionKeyBytes>
        localPrivateKey,
    const AgentEncryptionPublicKey& peerPublicKey,
    const AgentEncryptionPublicKey& encapsulatedPublicKey,
    const AgentEncryptionPublicKey& recipientPublicKey,
    const std::span<const std::uint8_t> info,
    HpkeContext& output)
{
    CleansedArray<AgentEncryptionKeyBytes> dh;
    if (!deriveX25519(
            localPrivateKey,
            peerPublicKey,
            dh.value())) {
        return false;
    }

    std::array<std::uint8_t, AgentEncryptionKeyBytes * 2U>
        kemContext{};
    std::copy(
        encapsulatedPublicKey.begin(),
        encapsulatedPublicKey.end(),
        kemContext.begin());
    std::copy(
        recipientPublicKey.begin(),
        recipientPublicKey.end(),
        kemContext.begin() +
            static_cast<std::ptrdiff_t>(
                AgentEncryptionKeyBytes));

    CleansedArray<HashBytes> eaePrk;
    CleansedArray<HashBytes> sharedSecret;
    if (!labeledExtract(
            {},
            KemSuiteId,
            "eae_prk",
            dh.value(),
            eaePrk.value()) ||
        !labeledExpand(
            eaePrk.value(),
            KemSuiteId,
            "shared_secret",
            kemContext,
            sharedSecret.value())) {
        return false;
    }

    CleansedArray<HashBytes> pskIdHash;
    CleansedArray<HashBytes> infoHash;
    CleansedArray<HashBytes> secret;
    if (!labeledExtract(
            {},
            HpkeSuiteId,
            "psk_id_hash",
            {},
            pskIdHash.value()) ||
        !labeledExtract(
            {},
            HpkeSuiteId,
            "info_hash",
            info,
            infoHash.value())) {
        return false;
    }

    std::array<std::uint8_t, 1U + HashBytes * 2U>
        keyScheduleContext{};
    keyScheduleContext[0] = 0U;
    std::copy(
        pskIdHash.value().begin(),
        pskIdHash.value().end(),
        keyScheduleContext.begin() + 1);
    std::copy(
        infoHash.value().begin(),
        infoHash.value().end(),
        keyScheduleContext.begin() +
            static_cast<std::ptrdiff_t>(1U + HashBytes));

    if (!labeledExtract(
            sharedSecret.value(),
            HpkeSuiteId,
            "secret",
            {},
            secret.value()) ||
        !labeledExpand(
            secret.value(),
            HpkeSuiteId,
            "key",
            keyScheduleContext,
            output.key) ||
        !labeledExpand(
            secret.value(),
            HpkeSuiteId,
            "base_nonce",
            keyScheduleContext,
            output.nonce)) {
        return false;
    }
    return true;
}

[[nodiscard]] CredentialEnvelopeOpenResult aesGcmOpen(
    const HpkeContext& hpke,
    const std::span<const std::uint8_t> ciphertextAndTag,
    const std::span<const std::uint8_t> associatedData)
{
    if (ciphertextAndTag.size() <=
            CredentialEnvelopeAuthenticationTagBytes ||
        ciphertextAndTag.size() >
            static_cast<std::size_t>(INT_MAX) ||
        associatedData.size() >
            static_cast<std::size_t>(INT_MAX)) {
        return {
            .error =
                CredentialEnvelopeError::MalformedCiphertext,
        };
    }
    const std::size_t ciphertextBytes =
        ciphertextAndTag.size() -
        CredentialEnvelopeAuthenticationTagBytes;
    CleansedVector plaintext(ciphertextBytes);
    CipherContextPointer context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_DecryptInit_ex(
            context.get(),
            EVP_aes_128_gcm(),
            nullptr,
            nullptr,
            nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_SET_IVLEN,
            static_cast<int>(hpke.nonce.size()),
            nullptr) != 1 ||
        EVP_DecryptInit_ex(
            context.get(),
            nullptr,
            nullptr,
            hpke.key.data(),
            hpke.nonce.data()) != 1) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }

    int produced = 0;
    if (!associatedData.empty() &&
        EVP_DecryptUpdate(
            context.get(),
            nullptr,
            &produced,
            associatedData.data(),
            static_cast<int>(associatedData.size())) != 1) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
    if (EVP_DecryptUpdate(
            context.get(),
            plaintext.value().data(),
            &produced,
            ciphertextAndTag.data(),
            static_cast<int>(ciphertextBytes)) != 1 ||
        produced < 0 ||
        static_cast<std::size_t>(produced) !=
            ciphertextBytes) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
    std::array<std::uint8_t,
        CredentialEnvelopeAuthenticationTagBytes> tag{};
    std::copy(
        ciphertextAndTag.end() -
            static_cast<std::ptrdiff_t>(tag.size()),
        ciphertextAndTag.end(),
        tag.begin());
    if (EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_SET_TAG,
            static_cast<int>(tag.size()),
            tag.data()) != 1) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
    int finalBytes = 0;
    if (EVP_DecryptFinal_ex(
            context.get(),
            plaintext.value().data() + produced,
            &finalBytes) != 1) {
        return {
            .error =
                CredentialEnvelopeError::AuthenticationFailure,
        };
    }
    if (finalBytes != 0) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
    return {
        .plaintext =
            profile::SecretBytes(plaintext.release()),
        .error = CredentialEnvelopeError::None,
    };
}

[[nodiscard]] std::optional<profile::SecretBytes> aesGcmSeal(
    const HpkeContext& hpke,
    const std::span<const std::uint8_t> plaintext,
    const std::span<const std::uint8_t> associatedData)
{
    if (plaintext.empty() ||
        plaintext.size() >
            static_cast<std::size_t>(INT_MAX) ||
        associatedData.size() >
            static_cast<std::size_t>(INT_MAX)) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> ciphertext(
        plaintext.size() +
            CredentialEnvelopeAuthenticationTagBytes,
        0U);
    CipherContextPointer context(
        EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    if (!context ||
        EVP_EncryptInit_ex(
            context.get(),
            EVP_aes_128_gcm(),
            nullptr,
            nullptr,
            nullptr) != 1 ||
        EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_SET_IVLEN,
            static_cast<int>(hpke.nonce.size()),
            nullptr) != 1 ||
        EVP_EncryptInit_ex(
            context.get(),
            nullptr,
            nullptr,
            hpke.key.data(),
            hpke.nonce.data()) != 1) {
        return std::nullopt;
    }
    int produced = 0;
    if (!associatedData.empty() &&
        EVP_EncryptUpdate(
            context.get(),
            nullptr,
            &produced,
            associatedData.data(),
            static_cast<int>(associatedData.size())) != 1) {
        return std::nullopt;
    }
    if (EVP_EncryptUpdate(
            context.get(),
            ciphertext.data(),
            &produced,
            plaintext.data(),
            static_cast<int>(plaintext.size())) != 1 ||
        produced < 0 ||
        static_cast<std::size_t>(produced) !=
            plaintext.size()) {
        return std::nullopt;
    }
    int finalBytes = 0;
    if (EVP_EncryptFinal_ex(
            context.get(),
            ciphertext.data() + produced,
            &finalBytes) != 1 ||
        finalBytes != 0) {
        return std::nullopt;
    }
    if (EVP_CIPHER_CTX_ctrl(
            context.get(),
            EVP_CTRL_GCM_GET_TAG,
            static_cast<int>(
                CredentialEnvelopeAuthenticationTagBytes),
            ciphertext.data() +
                static_cast<std::ptrdiff_t>(plaintext.size())) != 1) {
        return std::nullopt;
    }
    return profile::SecretBytes(std::move(ciphertext));
}

[[nodiscard]] CredentialEnvelopeSealResult sealHpke(
    const AgentEncryptionPublicKey& recipientPublicKey,
    const std::span<const std::uint8_t> plaintext,
    const std::span<const std::uint8_t> info,
    const std::span<const std::uint8_t> associatedData)
{
    KeyContextPointer generationContext(
        EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr),
        EVP_PKEY_CTX_free);
    if (!generationContext ||
        EVP_PKEY_keygen_init(generationContext.get()) != 1) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
    EVP_PKEY* rawEphemeral = nullptr;
    if (EVP_PKEY_keygen(
            generationContext.get(), &rawEphemeral) != 1 ||
        rawEphemeral == nullptr) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
    KeyPointer ephemeral(rawEphemeral, EVP_PKEY_free);

    AgentEncryptionPublicKey encapsulatedPublicKey{};
    CleansedArray<AgentEncryptionKeyBytes> ephemeralPrivateKey;
    std::size_t publicSize = encapsulatedPublicKey.size();
    std::size_t privateSize = ephemeralPrivateKey.value().size();
    if (EVP_PKEY_get_raw_public_key(
            ephemeral.get(),
            encapsulatedPublicKey.data(),
            &publicSize) != 1 ||
        EVP_PKEY_get_raw_private_key(
            ephemeral.get(),
            ephemeralPrivateKey.value().data(),
            &privateSize) != 1 ||
        publicSize != encapsulatedPublicKey.size() ||
        privateSize != ephemeralPrivateKey.value().size()) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }

    HpkeContext hpke;
    if (!deriveHpkeContext(
            ephemeralPrivateKey.value(),
            recipientPublicKey,
            encapsulatedPublicKey,
            recipientPublicKey,
            info,
            hpke)) {
        OPENSSL_cleanse(&hpke, sizeof(hpke));
        return {
            .error =
                CredentialEnvelopeError::KeyAgreementFailure,
        };
    }
    auto ciphertext = aesGcmSeal(
        hpke, plaintext, associatedData);
    OPENSSL_cleanse(&hpke, sizeof(hpke));
    if (!ciphertext.has_value()) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }

    std::vector<std::uint8_t> envelope;
    envelope.reserve(
        encapsulatedPublicKey.size() + ciphertext->size());
    append(envelope, encapsulatedPublicKey);
    append(envelope, ciphertext->bytes());
    return {
        .ciphertext =
            profile::SecretBytes(std::move(envelope)),
        .error = CredentialEnvelopeError::None,
    };
}

[[nodiscard]] std::span<const std::uint8_t> envelopeInfoBytes()
{
    return {
        reinterpret_cast<const std::uint8_t*>(
            EnvelopeInfo.data()),
        EnvelopeInfo.size()};
}

} // namespace

CredentialEnvelopeContext credentialEnvelopeContext(
    const StageProfileRequest& request,
    const AgentProfileCandidate& candidate)
{
    return {
        .protocolVersion = request.protocolVersion,
        .envelopeVersion = candidate.envelopeVersion,
        .profileId = request.profileId,
        .deviceId = request.deviceId,
        .manifestVersion = request.manifestVersion,
        .connectGraceSeconds = request.connectGraceSeconds,
        .validity = request.validity,
        .candidateId = candidate.id,
        .entryCode = candidate.entryCode,
        .faultDomain = candidate.faultDomain,
        .protocol = candidate.protocol,
        .priority = candidate.priority,
        .transport = candidate.transport,
        .probePolicy = candidate.probePolicy,
        .expectedExitRegion = request.expectedExitRegion,
        .recipientKeyId = candidate.recipientKeyId,
        .localSourceServerId = request.localKeySource ? std::string_view(request.localKeySource->serverId) : std::string_view{},
    };
}

std::optional<std::vector<std::uint8_t>>
credentialEnvelopeAssociatedData(
    const CredentialEnvelopeContext& context) noexcept
{
    try {
        if (context.protocolVersion != LocalAgentProtocolVersion ||
            context.envelopeVersion != 1U ||
            context.manifestVersion == 0U ||
            context.connectGraceSeconds <
                MinimumConnectGraceSeconds ||
            context.connectGraceSeconds >
                MaximumConnectGraceSeconds ||
            context.priority > 1000U ||
            (context.validity.has_value() &&
             !isValidAgentProfileValidity(*context.validity))) {
            return std::nullopt;
        }
        const std::uint8_t transport =
            encodeTransport(context.transport);
        const auto probePolicy =
            static_cast<std::uint8_t>(
                context.probePolicy);
        if (transport == 0xffU ||
            !isKnownAgentHealthProbePolicy(probePolicy)) {
            return std::nullopt;
        }

        std::vector<std::uint8_t> result;
        result.reserve(512U);
        appendString(result, AadDomain);
        appendU32(result, context.protocolVersion);
        appendU32(result, context.envelopeVersion);
        if (!appendBoundedString(
                result, context.profileId, 36U, 36U) ||
            !appendBoundedString(
                result, context.deviceId, 36U, 36U)) {
            return std::nullopt;
        }
        appendU64(result, context.manifestVersion);
        appendU32(result, context.connectGraceSeconds);
        result.push_back(context.validity.has_value() ? 1U : 0U);
        if (context.validity.has_value()) {
            const auto& validity = *context.validity;
            appendU64(result, validity.issuedAtUnixSeconds);
            appendU64(result, validity.refreshAfterUnixSeconds);
            appendU64(result, validity.notBeforeUnixSeconds);
            appendU64(result, validity.offlineUsableUntilUnixSeconds);
            appendU64(result, validity.continueExistingUntilUnixSeconds);
            appendU64(result, validity.notAfterUnixSeconds);
            appendU64(result, validity.epoch);
            if (!appendBoundedString(result, validity.bootSessionId, 64U, 64U)) {
                return std::nullopt;
            }
            appendU64(result, validity.bootElapsedMilliseconds);
        }
        if (!appendBoundedString(
                result, context.candidateId, 36U, 36U) ||
            !appendBoundedString(
                result, context.entryCode, 2U, 32U) ||
            !appendBoundedString(
                result, context.faultDomain, 1U, 64U) ||
            !appendBoundedString(
                result, context.protocol, 2U, 64U)) {
            return std::nullopt;
        }
        appendU32(result, context.priority);
        result.push_back(transport);
        result.push_back(probePolicy);
        if (!appendBoundedString(
                result,
                context.expectedExitRegion,
                2U,
                MaximumExitRegionBytes)) {
            return std::nullopt;
        }
        if (!appendBoundedString(
                result, context.recipientKeyId, 1U, 64U)) {
            return std::nullopt;
        }
        // Managed envelopes retain their deployed AAD exactly. An explicit
        // local source has its own domain and stable server binding.
        if (!context.localSourceServerId.empty()) {
            if (context.localSourceServerId != context.profileId || context.validity ||
                context.expectedExitRegion != "local" || context.entryCode != "local" ||
                context.faultDomain != context.localSourceServerId ||
                context.probePolicy != AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly)
                return std::nullopt;
            appendString(result, "Devour.LocalKeySource.v1");
            if (!appendBoundedString(result, context.localSourceServerId, 36U, 36U)) return std::nullopt;
        }
        return result;
    } catch (...) {
        return std::nullopt;
    }
}

CredentialEnvelopeOpenResult
openHpkeBaseX25519HkdfSha256Aes128Gcm(
    const std::span<
        const std::uint8_t, AgentEncryptionKeyBytes>
        recipientPrivateKey,
    const std::span<const std::uint8_t>
        encapsulationAndCiphertext,
    const std::span<const std::uint8_t> info,
    const std::span<const std::uint8_t>
        associatedData) noexcept
{
    try {
        if (encapsulationAndCiphertext.size() <
            CredentialEnvelopeMinimumCiphertextBytes) {
            return {
                .error =
                    CredentialEnvelopeError::
                        MalformedCiphertext,
            };
        }
        AgentEncryptionPublicKey encapsulatedPublicKey{};
        std::copy_n(
            encapsulationAndCiphertext.begin(),
            encapsulatedPublicKey.size(),
            encapsulatedPublicKey.begin());
        HpkeContext hpke;
        const auto recipientPublicKey =
            publicKeyFromPrivate(recipientPrivateKey);
        if (!recipientPublicKey.has_value()) {
            return {
                .error =
                    CredentialEnvelopeError::CryptoFailure,
            };
        }
        if (!deriveHpkeContext(
                recipientPrivateKey,
                encapsulatedPublicKey,
                encapsulatedPublicKey,
                *recipientPublicKey,
                info,
                hpke)) {
            OPENSSL_cleanse(&hpke, sizeof(hpke));
            return {
                .error =
                    CredentialEnvelopeError::
                        KeyAgreementFailure,
            };
        }
        const auto ciphertextAndTag =
            encapsulationAndCiphertext.subspan(
                CredentialEnvelopeEncapsulationBytes);
        auto result = aesGcmOpen(
            hpke, ciphertextAndTag, associatedData);
        OPENSSL_cleanse(&hpke, sizeof(hpke));
        return result;
    } catch (...) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
}

CredentialEnvelopeOpenResult openCredentialEnvelope(
    const AgentEncryptionIdentityMaterial& recipient,
    const CredentialEnvelopeContext& context,
    const profile::SecretBytes& ciphertext) noexcept
{
    try {
        if (!isValidAgentEncryptionIdentityMaterial(recipient)) {
            return {
                .error =
                    CredentialEnvelopeError::CryptoFailure,
            };
        }
        const auto associatedData =
            credentialEnvelopeAssociatedData(context);
        if (!associatedData.has_value()) {
            return {
                .error =
                    CredentialEnvelopeError::InvalidContext,
            };
        }
        if (context.recipientKeyId !=
            recipient.identity.keyId) {
            return {
                .error =
                    CredentialEnvelopeError::RecipientMismatch,
            };
        }
        if (ciphertext.size() <
                CredentialEnvelopeMinimumCiphertextBytes ||
            ciphertext.size() > MaximumEnvelopeBytes) {
            return {
                .error =
                    CredentialEnvelopeError::
                        MalformedCiphertext,
            };
        }
        const auto privateBytes = recipient.privateKey.bytes();
        if (privateBytes.size() != AgentEncryptionKeyBytes) {
            return {
                .error =
                    CredentialEnvelopeError::CryptoFailure,
            };
        }
        return openHpkeBaseX25519HkdfSha256Aes128Gcm(
            std::span<
                const std::uint8_t,
                AgentEncryptionKeyBytes>(
                privateBytes.data(),
                AgentEncryptionKeyBytes),
            ciphertext.bytes(),
            envelopeInfoBytes(),
            *associatedData);
    } catch (...) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
}

CredentialEnvelopeSealResult sealCredentialEnvelope(
    const AgentEncryptionIdentity& recipient,
    const CredentialEnvelopeContext& context,
    const profile::SecretBytes& plaintext) noexcept
{
    try {
        if (!isValidAgentEncryptionIdentity(recipient)) {
            return {
                .error =
                    CredentialEnvelopeError::CryptoFailure,
            };
        }
        const auto associatedData =
            credentialEnvelopeAssociatedData(context);
        if (!associatedData.has_value()) {
            return {
                .error =
                    CredentialEnvelopeError::InvalidContext,
            };
        }
        if (context.recipientKeyId != recipient.keyId) {
            return {
                .error =
                    CredentialEnvelopeError::RecipientMismatch,
            };
        }
        constexpr std::size_t EnvelopeOverhead =
            CredentialEnvelopeEncapsulationBytes +
            CredentialEnvelopeAuthenticationTagBytes;
        if (plaintext.size() == 0U ||
            plaintext.size() >
                MaximumEnvelopeBytes - EnvelopeOverhead) {
            return {
                .error =
                    CredentialEnvelopeError::
                        MalformedCiphertext,
            };
        }
        return sealHpke(
            recipient.publicKey,
            plaintext.bytes(),
            envelopeInfoBytes(),
            *associatedData);
    } catch (...) {
        return {.error = CredentialEnvelopeError::CryptoFailure};
    }
}

std::string_view credentialEnvelopeErrorCode(
    const CredentialEnvelopeError error) noexcept
{
    switch (error) {
    case CredentialEnvelopeError::None:
        return "none";
    case CredentialEnvelopeError::InvalidContext:
        return "invalid_context";
    case CredentialEnvelopeError::RecipientMismatch:
        return "recipient_mismatch";
    case CredentialEnvelopeError::MalformedCiphertext:
        return "malformed_ciphertext";
    case CredentialEnvelopeError::KeyAgreementFailure:
        return "key_agreement_failure";
    case CredentialEnvelopeError::AuthenticationFailure:
        return "authentication_failure";
    case CredentialEnvelopeError::CryptoFailure:
        return "crypto_failure";
    }
    return "unknown";
}

} // namespace devour::agent
