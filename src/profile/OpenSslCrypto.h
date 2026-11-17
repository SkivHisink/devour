#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace devour::profile {

enum class SignatureVerification {
    Valid,
    Invalid,
    Error,
};

[[nodiscard]] SignatureVerification verifyEd25519(
    std::span<const std::uint8_t, 32> publicKey,
    std::span<const std::uint8_t, 64> signature,
    std::string_view message) noexcept;

[[nodiscard]] std::optional<std::array<std::uint8_t, 32>> sha256(
    std::string_view message) noexcept;

} // namespace devour::profile

