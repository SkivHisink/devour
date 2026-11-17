#include "client/SecretServiceRecordEnvelope.h"

#include <algorithm>
#include <array>
#include <limits>

namespace devour::client::secret_service {

namespace {

// Wire marker: RBSS0001. Keep this textual marker stable for recovery tools.
constexpr std::array<std::uint8_t, 8> Magic{
    'R', 'B', 'S', 'S', '0', '0', '0', '1'};
constexpr std::size_t HeaderSize = Magic.size() + 8U;

void appendU32(
    std::vector<std::uint8_t>& output,
    const std::uint32_t value)
{
    output.push_back(static_cast<std::uint8_t>(value >> 24U));
    output.push_back(static_cast<std::uint8_t>(value >> 16U));
    output.push_back(static_cast<std::uint8_t>(value >> 8U));
    output.push_back(static_cast<std::uint8_t>(value));
}

[[nodiscard]] bool readU32(
    const std::span<const std::uint8_t> input,
    std::size_t& offset,
    std::uint32_t& value) noexcept
{
    if (offset > input.size() || input.size() - offset < 4U) {
        return false;
    }
    value =
        (static_cast<std::uint32_t>(input[offset]) << 24U) |
        (static_cast<std::uint32_t>(input[offset + 1U]) << 16U) |
        (static_cast<std::uint32_t>(input[offset + 2U]) << 8U) |
        static_cast<std::uint32_t>(input[offset + 3U]);
    offset += 4U;
    return true;
}

} // namespace

std::optional<profile::SecretBytes> serializeRecordEnvelope(
    const std::span<const std::uint8_t> record,
    const std::span<const std::uint8_t> binding,
    const std::size_t maximumRecordSize)
{
    if (record.empty() || record.size() > maximumRecordSize ||
        binding.empty() || binding.size() > MaximumBindingSize ||
        record.size() >
            static_cast<std::size_t>(
                std::numeric_limits<std::uint32_t>::max()) ||
        binding.size() >
            static_cast<std::size_t>(
                std::numeric_limits<std::uint32_t>::max()) ||
        record.size() >
            std::numeric_limits<std::size_t>::max() - HeaderSize -
                binding.size()) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> output;
    output.reserve(HeaderSize + binding.size() + record.size());
    output.insert(output.end(), Magic.begin(), Magic.end());
    appendU32(output, static_cast<std::uint32_t>(binding.size()));
    appendU32(output, static_cast<std::uint32_t>(record.size()));
    output.insert(output.end(), binding.begin(), binding.end());
    output.insert(output.end(), record.begin(), record.end());
    return profile::SecretBytes(std::move(output));
}

std::optional<RecordEnvelope> parseRecordEnvelope(
    const std::span<const std::uint8_t> envelope,
    const std::size_t maximumRecordSize)
{
    if (envelope.size() < HeaderSize ||
        !std::equal(Magic.begin(), Magic.end(), envelope.begin())) {
        return std::nullopt;
    }

    std::size_t offset = Magic.size();
    std::uint32_t bindingSize = 0U;
    std::uint32_t recordSize = 0U;
    if (!readU32(envelope, offset, bindingSize) ||
        !readU32(envelope, offset, recordSize) ||
        bindingSize == 0U ||
        static_cast<std::size_t>(bindingSize) > MaximumBindingSize ||
        recordSize == 0U ||
        static_cast<std::size_t>(recordSize) > maximumRecordSize) {
        return std::nullopt;
    }

    const std::size_t payloadSize =
        static_cast<std::size_t>(bindingSize) +
        static_cast<std::size_t>(recordSize);
    if (offset > envelope.size() ||
        payloadSize != envelope.size() - offset) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> binding(
        envelope.begin() + static_cast<std::ptrdiff_t>(offset),
        envelope.begin() + static_cast<std::ptrdiff_t>(
            offset + bindingSize));
    offset += bindingSize;
    std::vector<std::uint8_t> record(
        envelope.begin() + static_cast<std::ptrdiff_t>(offset),
        envelope.end());
    return RecordEnvelope{
        .record = profile::SecretBytes(std::move(record)),
        .binding = profile::SecretBytes(std::move(binding)),
    };
}

} // namespace devour::client::secret_service
