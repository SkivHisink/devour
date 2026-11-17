#include "client/PendingEnrollmentRecordCodec.h"
#include "client/AccessKey.h"

#include "profile/SecretBytes.h"
#include "profile/StorageSupport.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client::pending_enrollment_record {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'P', 'E', '0', '0', '0', '1',
};

[[nodiscard]] bool isValidNonce(const std::string_view nonce) noexcept
{
    return !nonce.empty() && nonce.size() <= MaximumNonceSize &&
        std::ranges::all_of(
            nonce, [](const unsigned char character) {
                return (character >= 'A' && character <= 'Z') ||
                    (character >= 'a' && character <= 'z') ||
                    (character >= '0' && character <= '9') ||
                    character == '-' || character == '_';
            });
}

void appendUnsigned64(
    std::vector<std::uint8_t>& output,
    const std::uint64_t value)
{
    for (std::size_t index = 0; index < 8U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

void appendString(
    std::vector<std::uint8_t>& output,
    const std::string_view value)
{
    output.push_back(
        static_cast<std::uint8_t>(value.size() & 0xffU));
    output.push_back(
        static_cast<std::uint8_t>((value.size() >> 8U) & 0xffU));
    output.insert(output.end(), value.begin(), value.end());
}

void appendBytes(
    std::vector<std::uint8_t>& output,
    const std::span<const std::uint8_t> value)
{
    output.insert(output.end(), value.begin(), value.end());
}

class RecordReader final {
public:
    explicit RecordReader(const std::span<const std::uint8_t> bytes)
        : bytes_(bytes)
    {
    }

    [[nodiscard]] std::optional<std::uint64_t> readUnsigned64()
    {
        if (remaining() < 8U) {
            return std::nullopt;
        }
        std::uint64_t value = 0;
        for (std::size_t index = 0; index < 8U; ++index) {
            value |= static_cast<std::uint64_t>(
                         bytes_[offset_ + index])
                << (index * 8U);
        }
        offset_ += 8U;
        return value;
    }

    [[nodiscard]] std::optional<std::string> readString(
        const std::size_t maximumSize)
    {
        if (remaining() < 2U) {
            return std::nullopt;
        }
        const std::size_t size =
            static_cast<std::size_t>(bytes_[offset_]) |
            (static_cast<std::size_t>(bytes_[offset_ + 1U]) << 8U);
        offset_ += 2U;
        if (size > maximumSize || remaining() < size) {
            return std::nullopt;
        }
        std::string value(
            reinterpret_cast<const char*>(bytes_.data() + offset_),
            size);
        offset_ += size;
        return value;
    }

    [[nodiscard]] std::optional<std::vector<std::uint8_t>> readBytes(
        const std::size_t size)
    {
        if (remaining() < size) {
            return std::nullopt;
        }
        std::vector<std::uint8_t> value(
            bytes_.begin() + static_cast<std::ptrdiff_t>(offset_),
            bytes_.begin() +
                static_cast<std::ptrdiff_t>(offset_ + size));
        offset_ += size;
        return value;
    }

    [[nodiscard]] std::optional<profile::SecretBytes> readSecretBytes(
        const std::size_t size)
    {
        auto value = readBytes(size);
        if (!value) {
            return std::nullopt;
        }
        return profile::SecretBytes(std::move(*value));
    }

    [[nodiscard]] bool finished() const noexcept
    {
        return offset_ == bytes_.size();
    }

private:
    [[nodiscard]] std::size_t remaining() const noexcept
    {
        return bytes_.size() - offset_;
    }

    std::span<const std::uint8_t> bytes_;
    std::size_t offset_{0};
};

} // namespace

bool isValid(const PendingEnrollmentCompletion& pending) noexcept
{
    const bool validOrigin = pending.apiOrigin.empty() ||
        (pending.apiOrigin.size() >= 9U && pending.apiOrigin.size() <= 1024U && pending.apiOrigin.starts_with("https://") &&
            pending.apiOrigin.find_first_of("/?#@\\", 8U) == std::string::npos &&
            std::ranges::all_of(pending.apiOrigin, [](unsigned char c) { return c >= 0x21U && c <= 0x7eU; }));
    return profile::storage::isCanonicalUuid(pending.idempotencyKey) &&
        validOrigin &&
        (pending.accessKeyId.empty() || isValidAccessKeyId(pending.accessKeyId)) &&
        profile::storage::isCanonicalUuid(pending.challengeId) &&
        pending.retryUntilUnixSeconds > 0 &&
        isValidNonce(pending.challengeNonce) &&
        isValidDeviceIdentityMaterial(pending.identity);
}

bool isValidResetRequest(
    const AuthorizedPendingEnrollmentReset& request) noexcept
{
    return profile::storage::isCanonicalUuid(
               request.expectedIdempotencyKey) &&
        profile::storage::isCanonicalUuid(request.expectedChallengeId) &&
        profile::storage::isCanonicalUuid(request.lifecycleOperationId);
}

std::vector<std::uint8_t> serialize(
    const PendingEnrollmentCompletion& pending)
{
    std::vector<std::uint8_t> plaintext;
    try {
        plaintext.reserve(512U + pending.challengeNonce.size());
        plaintext.insert(
            plaintext.end(), RecordMagic.begin(), RecordMagic.end());
        appendUnsigned64(
            plaintext,
            static_cast<std::uint64_t>(pending.retryUntilUnixSeconds));
        appendString(plaintext, pending.idempotencyKey);
        appendString(plaintext, pending.challengeId);
        appendString(plaintext, pending.identity.encryptionKeyId);
        appendBytes(plaintext, pending.identity.signingPublicKey);
        appendBytes(
            plaintext, pending.identity.signingPrivateKey.bytes());
        appendBytes(plaintext, pending.identity.encryptionPublicKey);
        if (pending.identity.encryptionKeyOwner ==
            DeviceEncryptionKeyOwner::LocalAgent) {
            plaintext.insert(plaintext.end(), 32U, 0U);
        } else {
            appendBytes(
                plaintext,
                pending.identity.encryptionPrivateKey.bytes());
        }
        appendString(plaintext, pending.challengeNonce);
        if (!pending.apiOrigin.empty() || !pending.accessKeyId.empty()) appendString(plaintext, pending.apiOrigin);
        if (!pending.accessKeyId.empty()) appendString(plaintext, pending.accessKeyId);
    } catch (...) {
        profile::secureWipe(plaintext);
        throw;
    }
    return plaintext;
}

std::optional<PendingEnrollmentCompletion> parse(
    const std::span<const std::uint8_t> plaintext)
{
    if (plaintext.size() < RecordMagic.size() ||
        !std::ranges::equal(
            RecordMagic, plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }

    RecordReader reader(plaintext.subspan(RecordMagic.size()));
    auto retryUntil = reader.readUnsigned64();
    auto idempotencyKey = reader.readString(36U);
    auto challengeId = reader.readString(36U);
    auto encryptionKeyId = reader.readString(64U);
    auto signingPublicKey = reader.readBytes(32U);
    auto signingPrivateKey = reader.readSecretBytes(32U);
    auto encryptionPublicKey = reader.readBytes(32U);
    auto encryptionPrivateKey = reader.readSecretBytes(32U);
    auto challengeNonce = reader.readString(MaximumNonceSize);
    // Optional bounded extensions preserve both original v1 records and the
    // origin-only records written before key-aware recovery.
    auto apiOrigin = reader.finished() ? std::optional<std::string>{std::string{}} : reader.readString(1024U);
    auto accessKeyId = reader.finished() ? std::optional<std::string>{std::string{}} : reader.readString(AccessKeyIdCharacters);
    if (!retryUntil ||
        *retryUntil >
            static_cast<std::uint64_t>(
                (std::numeric_limits<std::int64_t>::max)()) ||
        !idempotencyKey || !challengeId || !encryptionKeyId ||
        !signingPublicKey || !signingPrivateKey ||
        !encryptionPublicKey || !encryptionPrivateKey ||
        !challengeNonce || !apiOrigin || !accessKeyId || !reader.finished()) {
        return std::nullopt;
    }

    const bool agentOwnedEncryption = std::ranges::all_of(
        encryptionPrivateKey->bytes(),
        [](const std::uint8_t byte) { return byte == 0U; });
    PendingEnrollmentCompletion pending{
        .identity =
            DeviceIdentityMaterial{
                .signingPrivateKey = std::move(*signingPrivateKey),
                .encryptionPrivateKey =
                    agentOwnedEncryption
                    ? profile::SecretBytes{}
                    : std::move(*encryptionPrivateKey),
                .encryptionKeyOwner =
                    agentOwnedEncryption
                    ? DeviceEncryptionKeyOwner::LocalAgent
                    : DeviceEncryptionKeyOwner::Client,
                .encryptionKeyId = std::move(*encryptionKeyId),
            },
        .idempotencyKey = std::move(*idempotencyKey),
        .challengeId = std::move(*challengeId),
        .challengeNonce = std::move(*challengeNonce),
        .retryUntilUnixSeconds = static_cast<std::int64_t>(*retryUntil),
        .apiOrigin = std::move(*apiOrigin),
        .accessKeyId = std::move(*accessKeyId),
    };
    std::ranges::copy(
        *signingPublicKey, pending.identity.signingPublicKey.begin());
    std::ranges::copy(
        *encryptionPublicKey,
        pending.identity.encryptionPublicKey.begin());
    if (!isValid(pending)) {
        return std::nullopt;
    }
    return pending;
}

} // namespace devour::client::pending_enrollment_record
