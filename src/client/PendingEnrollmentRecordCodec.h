#pragma once

#include "client/PendingEnrollmentStore.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devour::client::pending_enrollment_record {

inline constexpr std::size_t MaximumNonceSize = 256U;

[[nodiscard]] bool isValid(
    const PendingEnrollmentCompletion& pending) noexcept;

[[nodiscard]] bool isValidResetRequest(
    const AuthorizedPendingEnrollmentReset& request) noexcept;

// The returned bytes contain plaintext private material. The platform store
// must protect them immediately and wipe the vector on every exit path.
[[nodiscard]] std::vector<std::uint8_t> serialize(
    const PendingEnrollmentCompletion& pending);

[[nodiscard]] std::optional<PendingEnrollmentCompletion> parse(
    std::span<const std::uint8_t> plaintext);

} // namespace devour::client::pending_enrollment_record
