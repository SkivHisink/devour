#pragma once

#include "client/PendingPairingStore.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devour::client::pending_pairing_record {

inline constexpr std::size_t MaximumCodeSize = 40U;
inline constexpr std::size_t MaximumCanonicalBodySize = 1024U;
inline constexpr std::size_t MaximumReceiptSize = 32U * 1024U;
inline constexpr std::size_t MaximumManifestSize = 1024U * 1024U;

[[nodiscard]] bool isValid(
    const PendingPairingRecord& pending) noexcept;

// The returned bytes contain plaintext private material and the protected
// pairing code. The platform store must protect and wipe them immediately.
[[nodiscard]] std::vector<std::uint8_t> serialize(
    const PendingPairingRecord& pending);

[[nodiscard]] std::optional<PendingPairingRecord> parse(
    std::span<const std::uint8_t> plaintext);

} // namespace devour::client::pending_pairing_record
