#include "client/DeviceCredentialRecordCodec.h"

#include "profile/StorageSupport.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::client::credential_record {
namespace {

// This magic is the persisted Windows v1 format. Keeping it platform-neutral
// lets native stores migrate the same typed record without silently changing
// the on-disk/keychain schema.
constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'D', 'C', '0', '0', '0', '1',
};

bool isValidKeyId(const std::string_view value) noexcept
{
    if (value.empty() || value.size() > 64U) {
        return false;
    }
    return std::ranges::all_of(value, [](const char character) {
        return (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') ||
            character == '-' || character == '_' || character == '.';
    });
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
            reinterpret_cast<const char*>(bytes_.data() + offset_), size);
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

    [[nodiscard]] std::optional<std::vector<std::uint8_t>>
    readSizedBytes(const std::size_t maximumSize)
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
        return readBytes(size);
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

bool isValidLifecycleOperationId(const std::string_view value) noexcept
{
    if (value.empty() || value.size() > 128U) {
        return false;
    }
    return std::ranges::all_of(value, [](const char character) {
        return (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '-' || character == '_' || character == '.' ||
            character == ':';
    });
}

bool isValid(const EnrolledDeviceCredentials& credentials) noexcept
{
    return profile::storage::isCanonicalUuid(credentials.deviceId) &&
        profile::storage::isCanonicalUuid(credentials.profileId) &&
        profile::storage::isCanonicalUuid(credentials.refreshFamilyId) &&
        isValidKeyId(credentials.identity.encryptionKeyId) &&
        isValidDeviceIdentityMaterial(credentials.identity) &&
        credentials.refreshCredential.size() >= 32U &&
        credentials.refreshCredential.size() <=
            MaximumRefreshCredentialSize;
}

std::vector<std::uint8_t> serialize(
    const EnrolledDeviceCredentials& credentials)
{
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(512U + credentials.refreshCredential.size());
    plaintext.insert(
        plaintext.end(), RecordMagic.begin(), RecordMagic.end());
    appendString(plaintext, credentials.deviceId);
    appendString(plaintext, credentials.profileId);
    appendString(plaintext, credentials.refreshFamilyId);
    appendString(plaintext, credentials.identity.encryptionKeyId);
    appendBytes(plaintext, credentials.identity.signingPublicKey);
    appendBytes(plaintext, credentials.identity.signingPrivateKey.bytes());
    appendBytes(plaintext, credentials.identity.encryptionPublicKey);
    if (credentials.identity.encryptionKeyOwner ==
        DeviceEncryptionKeyOwner::LocalAgent) {
        plaintext.insert(plaintext.end(), 32U, 0U);
    } else {
        appendBytes(
            plaintext,
            credentials.identity.encryptionPrivateKey.bytes());
    }
    appendString(
        plaintext,
        std::string_view(
            reinterpret_cast<const char*>(
                credentials.refreshCredential.bytes().data()),
            credentials.refreshCredential.size()));
    return plaintext;
}

std::optional<EnrolledDeviceCredentials> parse(
    const std::span<const std::uint8_t> plaintext)
{
    if (plaintext.size() < RecordMagic.size() ||
        !std::ranges::equal(
            RecordMagic, plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }
    RecordReader reader(plaintext.subspan(RecordMagic.size()));
    auto deviceId = reader.readString(36U);
    auto profileId = reader.readString(36U);
    auto refreshFamilyId = reader.readString(36U);
    auto encryptionKeyId = reader.readString(64U);
    auto signingPublicKey = reader.readBytes(32U);
    auto signingPrivateKey = reader.readBytes(32U);
    auto encryptionPublicKey = reader.readBytes(32U);
    auto encryptionPrivateKey = reader.readBytes(32U);
    auto refreshCredential =
        reader.readSizedBytes(MaximumRefreshCredentialSize);
    if (!deviceId || !profileId || !refreshFamilyId ||
        !encryptionKeyId || !signingPublicKey ||
        !signingPrivateKey || !encryptionPublicKey ||
        !encryptionPrivateKey || !refreshCredential ||
        !reader.finished()) {
        return std::nullopt;
    }

    const bool agentOwnedEncryption =
        std::ranges::all_of(
            *encryptionPrivateKey,
            [](const std::uint8_t byte) {
                return byte == 0U;
            });
    EnrolledDeviceCredentials credentials{
        .identity =
            DeviceIdentityMaterial{
                .signingPrivateKey =
                    profile::SecretBytes(std::move(*signingPrivateKey)),
                .encryptionPrivateKey =
                    agentOwnedEncryption
                    ? profile::SecretBytes{}
                    : profile::SecretBytes(
                          std::move(*encryptionPrivateKey)),
                .encryptionKeyOwner =
                    agentOwnedEncryption
                    ? DeviceEncryptionKeyOwner::LocalAgent
                    : DeviceEncryptionKeyOwner::Client,
                .encryptionKeyId = std::move(*encryptionKeyId),
            },
        .deviceId = std::move(*deviceId),
        .profileId = std::move(*profileId),
        .refreshFamilyId = std::move(*refreshFamilyId),
        .refreshCredential =
            profile::SecretBytes(std::move(*refreshCredential)),
    };
    std::ranges::copy(
        *signingPublicKey,
        credentials.identity.signingPublicKey.begin());
    std::ranges::copy(
        *encryptionPublicKey,
        credentials.identity.encryptionPublicKey.begin());
    if (!isValid(credentials)) {
        return std::nullopt;
    }
    return credentials;
}

} // namespace devour::client::credential_record
