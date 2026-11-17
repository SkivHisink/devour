#pragma once

#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devour::client::secret_service {

inline constexpr std::size_t MaximumBindingSize = 1024U;

struct RecordEnvelope {
    profile::SecretBytes record;
    profile::SecretBytes binding;
};

[[nodiscard]] std::optional<profile::SecretBytes> serializeRecordEnvelope(
    std::span<const std::uint8_t> record,
    std::span<const std::uint8_t> binding,
    std::size_t maximumRecordSize);

[[nodiscard]] std::optional<RecordEnvelope> parseRecordEnvelope(
    std::span<const std::uint8_t> envelope,
    std::size_t maximumRecordSize);

} // namespace devour::client::secret_service
