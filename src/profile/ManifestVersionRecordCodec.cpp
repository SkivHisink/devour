#include "profile/ManifestVersionRecordCodec.h"

#include "profile/StorageSupport.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <string_view>
#include <vector>

namespace devour::profile::manifest_version_record {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagicV1{
    'R', 'B', 'M', 'V', '0', '0', '0', '1',
};
constexpr std::array<std::uint8_t, 8> RecordMagicV2{
    'R', 'B', 'M', 'V', '0', '0', '0', '2',
};
constexpr std::size_t ProfileIdSize = 36U;
constexpr std::size_t VersionSize = 8U;
constexpr std::size_t EpochSize = 8U;
constexpr std::size_t DigestSize = 32U;
constexpr std::size_t PlaintextRecordSizeV1 =
    RecordMagicV1.size() + ProfileIdSize + VersionSize + DigestSize;
constexpr std::size_t PlaintextRecordSizeV2 =
    RecordMagicV2.size() + ProfileIdSize + VersionSize + EpochSize +
    DigestSize;

void appendLittleEndian(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value)
{
    for (std::size_t index = 0; index < VersionSize; ++index) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::uint64_t readLittleEndian(
    const std::span<const std::uint8_t, VersionSize> bytes) noexcept
{
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        value |= static_cast<std::uint64_t>(bytes[index])
            << (index * 8U);
    }
    return value;
}

} // namespace

bool isValidProfileId(const std::string_view profileId) noexcept
{
    return storage::isCanonicalUuid(profileId);
}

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

std::vector<std::uint8_t> serialize(
    const std::string_view profileId,
    const Record& record)
{
    const bool hasEpoch = record.epoch > 0U;
    const auto& magic = hasEpoch ? RecordMagicV2 : RecordMagicV1;
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(
        hasEpoch ? PlaintextRecordSizeV2 : PlaintextRecordSizeV1);
    plaintext.insert(plaintext.end(), magic.begin(), magic.end());
    plaintext.insert(plaintext.end(), profileId.begin(), profileId.end());
    appendLittleEndian(plaintext, record.version);
    if (hasEpoch) {
        appendLittleEndian(plaintext, record.epoch);
    }
    plaintext.insert(
        plaintext.end(), record.digest.begin(), record.digest.end());
    return plaintext;
}

std::optional<Record> parse(
    const std::string_view expectedProfileId,
    const std::span<const std::uint8_t> plaintext)
{
    if (!isValidProfileId(expectedProfileId) ||
        plaintext.size() < RecordMagicV1.size()) {
        return std::nullopt;
    }

    const bool isV1 = plaintext.size() == PlaintextRecordSizeV1 &&
        std::ranges::equal(
            RecordMagicV1, plaintext.first(RecordMagicV1.size()));
    const bool isV2 = plaintext.size() == PlaintextRecordSizeV2 &&
        std::ranges::equal(
            RecordMagicV2, plaintext.first(RecordMagicV2.size()));
    if (!isV1 && !isV2) {
        return std::nullopt;
    }

    std::size_t offset = RecordMagicV1.size();
    const std::string_view storedProfileId(
        reinterpret_cast<const char*>(plaintext.data() + offset),
        ProfileIdSize);
    if (storedProfileId != expectedProfileId) {
        return std::nullopt;
    }
    offset += ProfileIdSize;

    Record record;
    record.version = readLittleEndian(
        std::span<const std::uint8_t, VersionSize>(
            plaintext.data() + offset, VersionSize));
    offset += VersionSize;
    if (isV2) {
        record.epoch = readLittleEndian(
            std::span<const std::uint8_t, EpochSize>(
                plaintext.data() + offset, EpochSize));
        offset += EpochSize;
    }
    std::ranges::copy(
        plaintext.subspan(offset, DigestSize), record.digest.begin());
    return record.version > 0U && (!isV2 || record.epoch > 0U)
        ? std::optional<Record>(record)
        : std::nullopt;
}

VersionDecision evaluateAdvance(
    const Record& existing,
    const std::uint64_t candidateVersion,
    const std::uint64_t candidateEpoch,
    const std::span<const std::uint8_t, 32> candidateDigest) noexcept
{
    if (candidateVersion == 0U || existing.version == 0U) {
        return VersionDecision::Failure;
    }
    if (candidateVersion < existing.version) {
        return VersionDecision::Rollback;
    }
    if (candidateVersion == existing.version) {
        return candidateEpoch == existing.epoch &&
                std::ranges::equal(candidateDigest, existing.digest)
            ? VersionDecision::Idempotent
            : VersionDecision::Conflict;
    }
    if (candidateEpoch < existing.epoch) {
        return VersionDecision::Rollback;
    }
    return VersionDecision::Advanced;
}

VersionDecision evaluateAdvance(
    const Record& existing,
    const std::uint64_t candidateVersion,
    const std::span<const std::uint8_t, 32> candidateDigest) noexcept
{
    return evaluateAdvance(
        existing, candidateVersion, 0U, candidateDigest);
}

} // namespace devour::profile::manifest_version_record
