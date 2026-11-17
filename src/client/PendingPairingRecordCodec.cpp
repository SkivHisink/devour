#include "client/PendingPairingRecordCodec.h"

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

namespace devour::client::pending_pairing_record {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'P', 'P', '0', '0', '0', '1',
};

[[nodiscard]] bool isHexSha256(const std::string_view value) noexcept
{
    return value.size() == 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

[[nodiscard]] bool isToken(
    const std::string_view value,
    const std::size_t minimum,
    const std::size_t maximum,
    const std::string_view punctuation) noexcept
{
    return value.size() >= minimum && value.size() <= maximum &&
        std::ranges::all_of(value, [punctuation](const char character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                punctuation.find(character) != std::string_view::npos;
        });
}

[[nodiscard]] bool isPairingCode(
    const profile::SecretBytes& code) noexcept
{
    return code.size() == MaximumCodeSize &&
        std::ranges::all_of(code.bytes(), [](const std::uint8_t character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9');
        });
}

[[nodiscard]] bool isAsciiJson(const std::string_view value,
    const std::size_t maximum) noexcept
{
    return !value.empty() && value.size() <= maximum &&
        std::ranges::all_of(value, [](const unsigned char character) {
            return character >= 0x20U && character <= 0x7eU;
        });
}

[[nodiscard]] bool isValidSecret(const profile::SecretBytes& value,
    const std::size_t maximum) noexcept
{
    return value.size() >= 32U && value.size() <= maximum &&
        std::ranges::all_of(value.bytes(), [](const std::uint8_t byte) {
            return byte >= 0x23U && byte <= 0x7eU;
        });
}

[[nodiscard]] bool isValidCompletion(
    const PairingCompletion& completion) noexcept
{
    return profile::storage::isCanonicalUuid(
            completion.enrollment.deviceId) &&
        profile::storage::isCanonicalUuid(
            completion.enrollment.profileId) &&
        profile::storage::isCanonicalUuid(
            completion.enrollment.session.refreshFamilyId) &&
        isToken(completion.enrollment.encryptionKeyId, 16U, 64U, "._-") &&
        isValidSecret(completion.enrollment.session.accessToken, 4096U) &&
        isValidSecret(
            completion.enrollment.session.refreshCredential, 2048U) &&
        completion.enrollment.session.accessExpiresAtUnixSeconds > 0 &&
        isAsciiJson(completion.enrollment.signedManifest,
            MaximumManifestSize) &&
        isAsciiJson(completion.pairingReceipt, MaximumReceiptSize);
}

void appendUnsigned64(std::vector<std::uint8_t>& output,
    const std::uint64_t value)
{
    for (std::size_t index = 0; index < 8U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

void appendString(std::vector<std::uint8_t>& output,
    const std::string_view value)
{
    output.push_back(static_cast<std::uint8_t>(value.size() & 0xffU));
    output.push_back(static_cast<std::uint8_t>((value.size() >> 8U) & 0xffU));
    output.push_back(static_cast<std::uint8_t>((value.size() >> 16U) & 0xffU));
    output.push_back(static_cast<std::uint8_t>((value.size() >> 24U) & 0xffU));
    output.insert(output.end(), value.begin(), value.end());
}

void appendBytes(std::vector<std::uint8_t>& output,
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
            value |= static_cast<std::uint64_t>(bytes_[offset_ + index])
                << (index * 8U);
        }
        offset_ += 8U;
        return value;
    }

    [[nodiscard]] std::optional<std::string> readString(
        const std::size_t maximumSize)
    {
        if (remaining() < 4U) {
            return std::nullopt;
        }
        const std::size_t size =
            static_cast<std::size_t>(bytes_[offset_]) |
            (static_cast<std::size_t>(bytes_[offset_ + 1U]) << 8U) |
            (static_cast<std::size_t>(bytes_[offset_ + 2U]) << 16U) |
            (static_cast<std::size_t>(bytes_[offset_ + 3U]) << 24U);
        offset_ += 4U;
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

void appendCompletion(std::vector<std::uint8_t>& output,
    const std::optional<PairingCompletion>& completion)
{
    output.push_back(completion.has_value() ? 1U : 0U);
    if (!completion) {
        return;
    }
    appendString(output, completion->enrollment.deviceId);
    appendString(output, completion->enrollment.profileId);
    appendString(output, completion->enrollment.encryptionKeyId);
    appendString(output, completion->enrollment.session.refreshFamilyId);
    appendUnsigned64(output, static_cast<std::uint64_t>(
        completion->enrollment.session.accessExpiresAtUnixSeconds));
    appendString(output, completion->enrollment.signedManifest);
    appendString(output, completion->pairingReceipt);
    appendString(output, std::string_view(
        reinterpret_cast<const char*>(
            completion->enrollment.session.accessToken.bytes().data()),
        completion->enrollment.session.accessToken.size()));
    appendString(output, std::string_view(
        reinterpret_cast<const char*>(
            completion->enrollment.session.refreshCredential.bytes().data()),
        completion->enrollment.session.refreshCredential.size()));
}

std::optional<PairingCompletion> readCompletion(RecordReader& reader)
{
    auto present = reader.readBytes(1U);
    if (!present || present->empty()) {
        return std::nullopt;
    }
    if ((*present)[0] == 0U) {
        return PairingCompletion{};
    }
    if ((*present)[0] != 1U) {
        return std::nullopt;
    }
    auto deviceId = reader.readString(36U);
    auto profileId = reader.readString(36U);
    auto encryptionKeyId = reader.readString(64U);
    auto refreshFamilyId = reader.readString(36U);
    auto accessExpires = reader.readUnsigned64();
    auto manifest = reader.readString(MaximumManifestSize);
    auto receipt = reader.readString(MaximumReceiptSize);
    auto accessToken = reader.readString(4096U);
    auto refreshCredential = reader.readString(2048U);
    if (!deviceId || !profileId || !encryptionKeyId ||
        !refreshFamilyId || !accessExpires || !manifest || !receipt ||
        !accessToken || !refreshCredential ||
        *accessExpires > static_cast<std::uint64_t>(
            (std::numeric_limits<std::int64_t>::max)())) {
        return std::nullopt;
    }
    return PairingCompletion{
        .enrollment = EnrollmentCompletion{
            .deviceId = std::move(*deviceId),
            .profileId = std::move(*profileId),
            .encryptionKeyId = std::move(*encryptionKeyId),
            .session = SessionTokens{
                .accessToken = profile::SecretBytes(
                    std::vector<std::uint8_t>(
                        accessToken->begin(), accessToken->end())),
                .accessExpiresAtUnixSeconds =
                    static_cast<std::int64_t>(*accessExpires),
                .refreshCredential = profile::SecretBytes(
                    std::vector<std::uint8_t>(
                        refreshCredential->begin(),
                        refreshCredential->end())),
                .refreshFamilyId = std::move(*refreshFamilyId),
            },
            .signedManifest = std::move(*manifest),
        },
        .pairingReceipt = std::move(*receipt),
    };
}

} // namespace

bool isValid(const PendingPairingRecord& pending) noexcept
{
    if (!isValidDeviceIdentityMaterial(pending.identity) ||
        !profile::storage::isCanonicalUuid(pending.claimIdempotencyKey) ||
        !profile::storage::isCanonicalUuid(pending.completionIdempotencyKey) ||
        pending.retryUntilUnixSeconds <= 0 ||
        !isHexSha256(pending.claimBodySha256) ||
        !isAsciiJson(pending.claimBody, MaximumCanonicalBodySize)) {
        return false;
    }
    if (pending.stage == PendingPairingStage::ClaimPrepared) {
        return isPairingCode(pending.code) &&
            pending.pairingId.empty() && pending.claimReceipt.empty() &&
            !pending.verifiedCompletion.has_value();
    }
    if (!pending.code.bytes().empty() ||
        !profile::storage::isCanonicalUuid(pending.pairingId) ||
        !profile::storage::isCanonicalUuid(pending.challengeId) ||
        !isToken(pending.serverNonce, 32U, 128U, "_-") ||
        !isToken(pending.fingerprint, 43U, 43U, "_-") ||
        !isToken(pending.pairingState, 6U, 16U, "_-") ||
        !isAsciiJson(pending.claimReceipt, MaximumReceiptSize) ||
        pending.pairingExpiresAtUnixSeconds <= 0) {
        return false;
    }
    if (pending.stage == PendingPairingStage::Claimed) {
        return !pending.verifiedCompletion.has_value();
    }
    return pending.stage == PendingPairingStage::CompletionReceived &&
        pending.verifiedCompletion.has_value() &&
        isValidCompletion(*pending.verifiedCompletion);
}

std::vector<std::uint8_t> serialize(
    const PendingPairingRecord& pending)
{
    std::vector<std::uint8_t> plaintext;
    try {
        plaintext.reserve(2048U + pending.claimReceipt.size());
        plaintext.insert(
            plaintext.end(), RecordMagic.begin(), RecordMagic.end());
        plaintext.push_back(static_cast<std::uint8_t>(pending.stage));
        appendUnsigned64(plaintext,
            static_cast<std::uint64_t>(pending.retryUntilUnixSeconds));
        appendUnsigned64(plaintext,
            static_cast<std::uint64_t>(pending.pairingExpiresAtUnixSeconds));
        appendString(plaintext, pending.claimIdempotencyKey);
        appendString(plaintext, pending.completionIdempotencyKey);
        appendString(plaintext, pending.identity.encryptionKeyId);
        appendBytes(plaintext, pending.identity.signingPublicKey);
        appendBytes(plaintext, pending.identity.signingPrivateKey.bytes());
        appendBytes(plaintext, pending.identity.encryptionPublicKey);
        if (pending.identity.encryptionKeyOwner ==
            DeviceEncryptionKeyOwner::LocalAgent) {
            plaintext.insert(plaintext.end(), 32U, 0U);
        } else {
            appendBytes(plaintext,
                pending.identity.encryptionPrivateKey.bytes());
        }
        appendString(plaintext, std::string_view(
            reinterpret_cast<const char*>(pending.code.bytes().data()),
            pending.code.size()));
        appendString(plaintext, pending.claimBody);
        appendString(plaintext, pending.claimBodySha256);
        appendString(plaintext, pending.pairingId);
        appendString(plaintext, pending.challengeId);
        appendString(plaintext, pending.serverNonce);
        appendString(plaintext, pending.fingerprint);
        appendString(plaintext, pending.pairingState);
        appendString(plaintext, pending.pairingEtag);
        appendString(plaintext, pending.claimReceipt);
        appendCompletion(plaintext, pending.verifiedCompletion);
    } catch (...) {
        profile::secureWipe(plaintext);
        throw;
    }
    return plaintext;
}

std::optional<PendingPairingRecord> parse(
    const std::span<const std::uint8_t> plaintext)
{
    if (plaintext.size() < RecordMagic.size() + 1U ||
        !std::ranges::equal(RecordMagic,
            plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }
    RecordReader reader(plaintext.subspan(RecordMagic.size()));
    auto stageBytes = reader.readBytes(1U);
    auto retryUntil = reader.readUnsigned64();
    auto pairingExpires = reader.readUnsigned64();
    auto claimIdem = reader.readString(36U);
    auto completeIdem = reader.readString(36U);
    auto encryptionKeyId = reader.readString(64U);
    auto signingPublicKey = reader.readBytes(32U);
    auto signingPrivateKey = reader.readSecretBytes(32U);
    auto encryptionPublicKey = reader.readBytes(32U);
    auto encryptionPrivateKey = reader.readSecretBytes(32U);
    auto code = reader.readString(MaximumCodeSize);
    auto claimBody = reader.readString(MaximumCanonicalBodySize);
    auto claimBodySha256 = reader.readString(64U);
    auto pairingId = reader.readString(36U);
    auto challengeId = reader.readString(36U);
    auto serverNonce = reader.readString(128U);
    auto fingerprint = reader.readString(43U);
    auto pairingState = reader.readString(16U);
    auto pairingEtag = reader.readString(256U);
    auto claimReceipt = reader.readString(MaximumReceiptSize);
    auto completion = readCompletion(reader);
    if (!stageBytes || stageBytes->empty() || (*stageBytes)[0] > 2U ||
        !retryUntil || !pairingExpires || !claimIdem || !completeIdem ||
        !encryptionKeyId || !signingPublicKey || !signingPrivateKey ||
        !encryptionPublicKey || !encryptionPrivateKey || !code ||
        !claimBody || !claimBodySha256 || !pairingId || !challengeId ||
        !serverNonce || !fingerprint || !pairingState || !pairingEtag ||
        !claimReceipt || !completion || !reader.finished() ||
        *retryUntil > static_cast<std::uint64_t>(
            (std::numeric_limits<std::int64_t>::max)()) ||
        *pairingExpires > static_cast<std::uint64_t>(
            (std::numeric_limits<std::int64_t>::max)())) {
        return std::nullopt;
    }
    const bool agentOwnedEncryption = std::ranges::all_of(
        encryptionPrivateKey->bytes(),
        [](const std::uint8_t byte) { return byte == 0U; });
    PendingPairingRecord pending{
        .stage = static_cast<PendingPairingStage>((*stageBytes)[0]),
        .identity = DeviceIdentityMaterial{
            .signingPrivateKey = std::move(*signingPrivateKey),
            .encryptionPrivateKey =
                agentOwnedEncryption ? profile::SecretBytes{}
                : std::move(*encryptionPrivateKey),
            .encryptionKeyOwner =
                agentOwnedEncryption ? DeviceEncryptionKeyOwner::LocalAgent
                : DeviceEncryptionKeyOwner::Client,
            .encryptionKeyId = std::move(*encryptionKeyId),
        },
        .code = profile::SecretBytes(std::vector<std::uint8_t>(
            code->begin(), code->end())),
        .claimBody = std::move(*claimBody),
        .claimBodySha256 = std::move(*claimBodySha256),
        .claimIdempotencyKey = std::move(*claimIdem),
        .completionIdempotencyKey = std::move(*completeIdem),
        .pairingId = std::move(*pairingId),
        .challengeId = std::move(*challengeId),
        .serverNonce = std::move(*serverNonce),
        .fingerprint = std::move(*fingerprint),
        .pairingState = std::move(*pairingState),
        .pairingEtag = std::move(*pairingEtag),
        .claimReceipt = std::move(*claimReceipt),
        .pairingExpiresAtUnixSeconds =
            static_cast<std::int64_t>(*pairingExpires),
        .retryUntilUnixSeconds =
            static_cast<std::int64_t>(*retryUntil),
    };
    std::ranges::copy(*signingPublicKey,
        pending.identity.signingPublicKey.begin());
    std::ranges::copy(*encryptionPublicKey,
        pending.identity.encryptionPublicKey.begin());
    if ((*stageBytes)[0] == 2U) {
        pending.verifiedCompletion = std::move(*completion);
    }
    if (!isValid(pending)) {
        return std::nullopt;
    }
    return pending;
}

} // namespace devour::client::pending_pairing_record
