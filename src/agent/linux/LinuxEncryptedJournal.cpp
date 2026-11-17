#include "agent/linux/LinuxEncryptedJournal.h"

#include <openssl/evp.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <climits>
#include <limits>
#include <memory>
#include <string_view>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8U> Magic{
    'R', 'B', 'L', 'J', '0', '0', '0', '1'};
constexpr std::size_t LengthBytes = 4U;
constexpr std::size_t HeaderBytes =
    Magic.size() + LinuxJournalNonceBytes + LengthBytes;
constexpr std::size_t MinimumRecordBytes =
    HeaderBytes + 1U + LinuxJournalTagBytes;
constexpr std::size_t MaximumRecordBytes =
    HeaderBytes + MaximumLinuxJournalPlaintextBytes +
    LinuxJournalTagBytes;

using CipherContext =
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

[[nodiscard]] bool validBinding(const std::string_view value) noexcept
{
    return !value.empty() &&
        value.size() <= MaximumLinuxJournalBindingBytes &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '.' || character == '-' ||
                character == '_' || character == '/';
        });
}

void writeU32(
    std::span<std::uint8_t, LengthBytes> destination,
    const std::uint32_t value) noexcept
{
    destination[0] = static_cast<std::uint8_t>(value >> 24U);
    destination[1] = static_cast<std::uint8_t>(value >> 16U);
    destination[2] = static_cast<std::uint8_t>(value >> 8U);
    destination[3] = static_cast<std::uint8_t>(value);
}

[[nodiscard]] std::uint32_t readU32(
    const std::span<const std::uint8_t, LengthBytes> source) noexcept
{
    return (static_cast<std::uint32_t>(source[0]) << 24U) |
        (static_cast<std::uint32_t>(source[1]) << 16U) |
        (static_cast<std::uint32_t>(source[2]) << 8U) |
        static_cast<std::uint32_t>(source[3]);
}

[[nodiscard]] std::vector<std::uint8_t> makeAad(
    const std::span<const std::uint8_t> header,
    const std::string_view binding)
{
    std::vector<std::uint8_t> aad;
    aad.reserve(header.size() + binding.size());
    aad.insert(aad.end(), header.begin(), header.end());
    aad.insert(
        aad.end(),
        reinterpret_cast<const std::uint8_t*>(binding.data()),
        reinterpret_cast<const std::uint8_t*>(binding.data()) +
            binding.size());
    return aad;
}

} // namespace

LinuxEncryptedJournalSealResult sealLinuxJournalRecord(
    const profile::SecretBytes& key,
    const std::string_view binding,
    const profile::SecretBytes& plaintext) noexcept
{
    try {
        if (key.size() != LinuxJournalKeyBytes ||
            !validBinding(binding) || plaintext.size() == 0U ||
            plaintext.size() > MaximumLinuxJournalPlaintextBytes ||
            plaintext.size() > static_cast<std::size_t>(INT_MAX)) {
            return {.error = LinuxEncryptedJournalError::InvalidInput};
        }

        std::vector<std::uint8_t> record(
            HeaderBytes + plaintext.size() + LinuxJournalTagBytes);
        std::ranges::copy(Magic, record.begin());
        auto nonce = std::span(record).subspan(
            Magic.size(), LinuxJournalNonceBytes);
        if (RAND_bytes(
                nonce.data(), static_cast<int>(nonce.size())) != 1) {
            profile::secureWipe(record);
            return {.error = LinuxEncryptedJournalError::RandomFailure};
        }
        writeU32(
            std::span<std::uint8_t, LengthBytes>(
                record.data() + Magic.size() + LinuxJournalNonceBytes,
                LengthBytes),
            static_cast<std::uint32_t>(plaintext.size()));

        const auto header =
            std::span<const std::uint8_t>(record).first(HeaderBytes);
        const auto aad = makeAad(header, binding);
        auto ciphertext = std::span(record).subspan(
            HeaderBytes, plaintext.size());
        auto tag = std::span(record).last(LinuxJournalTagBytes);
        CipherContext context(
            EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int written = 0;
        int finalWritten = 0;
        if (!context ||
            EVP_EncryptInit_ex(
                context.get(), EVP_aes_256_gcm(), nullptr,
                nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(
                context.get(), EVP_CTRL_GCM_SET_IVLEN,
                static_cast<int>(nonce.size()), nullptr) != 1 ||
            EVP_EncryptInit_ex(
                context.get(), nullptr, nullptr,
                key.bytes().data(), nonce.data()) != 1 ||
            EVP_EncryptUpdate(
                context.get(), nullptr, &written,
                aad.data(), static_cast<int>(aad.size())) != 1 ||
            EVP_EncryptUpdate(
                context.get(), ciphertext.data(), &written,
                plaintext.bytes().data(),
                static_cast<int>(plaintext.size())) != 1 ||
            written != static_cast<int>(plaintext.size()) ||
            EVP_EncryptFinal_ex(
                context.get(), ciphertext.data() + written,
                &finalWritten) != 1 || finalWritten != 0 ||
            EVP_CIPHER_CTX_ctrl(
                context.get(), EVP_CTRL_GCM_GET_TAG,
                static_cast<int>(tag.size()), tag.data()) != 1) {
            profile::secureWipe(record);
            return {.error = LinuxEncryptedJournalError::CryptoFailure};
        }
        return {
            .record = std::move(record),
            .error = LinuxEncryptedJournalError::None,
        };
    } catch (...) {
        return {.error = LinuxEncryptedJournalError::CryptoFailure};
    }
}

LinuxEncryptedJournalOpenResult openLinuxJournalRecord(
    const profile::SecretBytes& key,
    const std::string_view binding,
    const std::span<const std::uint8_t> record) noexcept
{
    try {
        if (key.size() != LinuxJournalKeyBytes || !validBinding(binding)) {
            return {.error = LinuxEncryptedJournalError::InvalidInput};
        }
        if (record.size() < MinimumRecordBytes ||
            record.size() > MaximumRecordBytes ||
            !std::ranges::equal(
                Magic, record.first(Magic.size()))) {
            return {.error = LinuxEncryptedJournalError::InvalidRecord};
        }
        const std::uint32_t ciphertextSize = readU32(
            std::span<const std::uint8_t, LengthBytes>(
                record.data() + Magic.size() + LinuxJournalNonceBytes,
                LengthBytes));
        if (ciphertextSize == 0U ||
            ciphertextSize > MaximumLinuxJournalPlaintextBytes ||
            record.size() != HeaderBytes + ciphertextSize +
                LinuxJournalTagBytes) {
            return {.error = LinuxEncryptedJournalError::InvalidRecord};
        }

        const auto header = record.first(HeaderBytes);
        const auto nonce = record.subspan(
            Magic.size(), LinuxJournalNonceBytes);
        const auto ciphertext = record.subspan(
            HeaderBytes, ciphertextSize);
        const auto tag = record.last(LinuxJournalTagBytes);
        const auto aad = makeAad(header, binding);
        std::vector<std::uint8_t> plaintext(ciphertextSize);
        CipherContext context(
            EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int written = 0;
        int finalWritten = 0;
        if (!context ||
            EVP_DecryptInit_ex(
                context.get(), EVP_aes_256_gcm(), nullptr,
                nullptr, nullptr) != 1 ||
            EVP_CIPHER_CTX_ctrl(
                context.get(), EVP_CTRL_GCM_SET_IVLEN,
                static_cast<int>(nonce.size()), nullptr) != 1 ||
            EVP_DecryptInit_ex(
                context.get(), nullptr, nullptr,
                key.bytes().data(), nonce.data()) != 1 ||
            EVP_DecryptUpdate(
                context.get(), nullptr, &written,
                aad.data(), static_cast<int>(aad.size())) != 1 ||
            EVP_DecryptUpdate(
                context.get(), plaintext.data(), &written,
                ciphertext.data(),
                static_cast<int>(ciphertext.size())) != 1 ||
            written != static_cast<int>(ciphertext.size()) ||
            EVP_CIPHER_CTX_ctrl(
                context.get(), EVP_CTRL_GCM_SET_TAG,
                static_cast<int>(tag.size()),
                const_cast<std::uint8_t*>(tag.data())) != 1) {
            profile::secureWipe(plaintext);
            return {.error = LinuxEncryptedJournalError::CryptoFailure};
        }
        if (EVP_DecryptFinal_ex(
                context.get(), plaintext.data() + written,
                &finalWritten) != 1 || finalWritten != 0) {
            profile::secureWipe(plaintext);
            return {
                .error =
                    LinuxEncryptedJournalError::AuthenticationFailure};
        }
        return {
            .plaintext = profile::SecretBytes(std::move(plaintext)),
            .error = LinuxEncryptedJournalError::None,
        };
    } catch (...) {
        return {.error = LinuxEncryptedJournalError::CryptoFailure};
    }
}

std::string_view linuxEncryptedJournalErrorCode(
    const LinuxEncryptedJournalError error) noexcept
{
    switch (error) {
    case LinuxEncryptedJournalError::None:
        return "none";
    case LinuxEncryptedJournalError::InvalidInput:
        return "invalid-input";
    case LinuxEncryptedJournalError::RandomFailure:
        return "random-failure";
    case LinuxEncryptedJournalError::CryptoFailure:
        return "crypto-failure";
    case LinuxEncryptedJournalError::InvalidRecord:
        return "invalid-record";
    case LinuxEncryptedJournalError::AuthenticationFailure:
        return "authentication-failure";
    }
    return "crypto-failure";
}

} // namespace devour::agent
