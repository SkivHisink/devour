#include "client/CatalogRefreshStateRecordCodec.h"

#include "profile/StorageSupport.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <ranges>
#include <span>
#include <string_view>
#include <vector>

namespace devour::client::catalog_refresh_record {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'C', 'R', '0', '0', '0', '1',
};
constexpr std::size_t StateIdSize = 36U;
constexpr std::size_t DeadlineSize = 8U;
constexpr std::size_t RetryAttemptSize = 4U;
constexpr std::size_t PlaintextRecordSize =
    RecordMagic.size() + StateIdSize + DeadlineSize + RetryAttemptSize;

void appendLittleEndian(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value,
    const std::size_t size)
{
    for (std::size_t index = 0; index < size; ++index) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::uint64_t readLittleEndian(
    const std::span<const std::uint8_t> bytes) noexcept
{
    std::uint64_t value = 0;
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        value |= static_cast<std::uint64_t>(bytes[index])
            << (index * 8U);
    }
    return value;
}

} // namespace

bool isValidStateId(const std::string_view stateId) noexcept
{
    return profile::storage::isCanonicalUuid(stateId);
}

std::vector<std::uint8_t> serialize(
    const std::string_view stateId,
    const CatalogRefreshState& state)
{
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(PlaintextRecordSize);
    plaintext.insert(
        plaintext.end(), RecordMagic.begin(), RecordMagic.end());
    plaintext.insert(plaintext.end(), stateId.begin(), stateId.end());
    appendLittleEndian(
        plaintext,
        static_cast<std::uint64_t>(state.nextAttemptUnixMilliseconds),
        DeadlineSize);
    appendLittleEndian(
        plaintext,
        static_cast<std::uint64_t>(state.retryAttempt),
        RetryAttemptSize);
    return plaintext;
}

std::optional<CatalogRefreshState> parse(
    const std::string_view expectedStateId,
    const std::span<const std::uint8_t> plaintext)
{
    if (!isValidStateId(expectedStateId) ||
        plaintext.size() != PlaintextRecordSize ||
        !std::ranges::equal(
            RecordMagic, plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }

    std::size_t offset = RecordMagic.size();
    const std::string_view storedStateId(
        reinterpret_cast<const char*>(plaintext.data() + offset),
        StateIdSize);
    if (storedStateId != expectedStateId) {
        return std::nullopt;
    }
    offset += StateIdSize;

    const auto deadline = readLittleEndian(
        plaintext.subspan(offset, DeadlineSize));
    offset += DeadlineSize;
    const auto retryAttempt = readLittleEndian(
        plaintext.subspan(offset, RetryAttemptSize));
    if (deadline >
            static_cast<std::uint64_t>(
                (std::numeric_limits<std::int64_t>::max)()) ||
        retryAttempt >
            static_cast<std::uint64_t>(
                (std::numeric_limits<std::uint32_t>::max)())) {
        return std::nullopt;
    }

    CatalogRefreshState state{
        .nextAttemptUnixMilliseconds =
            static_cast<std::int64_t>(deadline),
        .retryAttempt = static_cast<std::uint32_t>(retryAttempt),
    };
    return isValidCatalogRefreshState(state)
        ? std::optional<CatalogRefreshState>(state)
        : std::nullopt;
}

} // namespace devour::client::catalog_refresh_record
