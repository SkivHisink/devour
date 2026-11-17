#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devour::client::android_secure::jni_protocol {

inline constexpr std::size_t ResultEnvelopeHeaderSize = 13U;

enum class Status : std::uint8_t {
    None = 0U,
    NotFound = 1U,
    AccessDenied = 2U,
    DecodeFailure = 3U,
    InvalidRecord = 4U,
    Conflict = 5U,
    StorageFailure = 6U,
};

struct Result {
    Status status{Status::StorageFailure};
    std::vector<std::uint8_t> payload;
};

// JNI responses use an explicit versioned envelope instead of overloading null
// or Java exceptions. Integer fields are little-endian and every decoder
// requires exact completion, so a trailing or truncated response fails closed.
[[nodiscard]] std::vector<std::uint8_t> encodeResult(
    Status status,
    std::span<const std::uint8_t> payload);

[[nodiscard]] std::optional<Result> decodeResult(
    std::span<const std::uint8_t> encoded,
    std::size_t maximumPayloadSize);

} // namespace devour::client::android_secure::jni_protocol
