#include "client/android/AndroidKeystoreJniProtocol.h"

#include <algorithm>
#include <limits>
#include <string_view>

namespace devour::client::android_secure::jni_protocol {
namespace {

constexpr std::string_view Magic{"RBAR0001"};
constexpr std::size_t HeaderSize = Magic.size() + 1U + 4U;
static_assert(HeaderSize == ResultEnvelopeHeaderSize);

void appendU32(
    std::vector<std::uint8_t>& output,
    const std::uint32_t value)
{
    for (std::size_t index = 0; index < 4U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::uint32_t readU32(
    const std::span<const std::uint8_t> bytes,
    const std::size_t offset) noexcept
{
    std::uint32_t value = 0U;
    for (std::size_t index = 0; index < 4U; ++index) {
        value |= static_cast<std::uint32_t>(bytes[offset + index])
            << (index * 8U);
    }
    return value;
}

[[nodiscard]] bool isKnownStatus(const std::uint8_t value) noexcept
{
    return value <= static_cast<std::uint8_t>(Status::StorageFailure);
}

} // namespace

std::vector<std::uint8_t> encodeResult(
    const Status status,
    const std::span<const std::uint8_t> payload)
{
    if (payload.size() >
        static_cast<std::size_t>(
            (std::numeric_limits<std::uint32_t>::max)())) {
        return {};
    }
    if (status != Status::None && !payload.empty()) {
        return {};
    }

    std::vector<std::uint8_t> encoded;
    encoded.reserve(HeaderSize + payload.size());
    for (const char byte : Magic) {
        encoded.push_back(static_cast<std::uint8_t>(byte));
    }
    encoded.push_back(static_cast<std::uint8_t>(status));
    appendU32(encoded, static_cast<std::uint32_t>(payload.size()));
    encoded.insert(encoded.end(), payload.begin(), payload.end());
    return encoded;
}

std::optional<Result> decodeResult(
    const std::span<const std::uint8_t> encoded,
    const std::size_t maximumPayloadSize)
{
    if (encoded.size() < HeaderSize ||
        !std::ranges::equal(Magic, encoded.first(Magic.size()))) {
        return std::nullopt;
    }

    const std::uint8_t rawStatus = encoded[Magic.size()];
    if (!isKnownStatus(rawStatus)) {
        return std::nullopt;
    }
    const auto status = static_cast<Status>(rawStatus);
    const std::size_t payloadSize = readU32(
        encoded, Magic.size() + 1U);
    if (payloadSize > maximumPayloadSize ||
        payloadSize != encoded.size() - HeaderSize ||
        (status != Status::None && payloadSize != 0U)) {
        return std::nullopt;
    }

    return Result{
        .status = status,
        .payload = std::vector<std::uint8_t>(
            encoded.begin() + static_cast<std::ptrdiff_t>(HeaderSize),
            encoded.end()),
    };
}

} // namespace devour::client::android_secure::jni_protocol
