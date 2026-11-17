#pragma once

#include "client/DeviceCredentialStore.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::client::credential_record {

inline constexpr std::size_t MaximumRefreshCredentialSize = 2048U;

[[nodiscard]] bool isValidLifecycleOperationId(
    std::string_view value) noexcept;

[[nodiscard]] bool isValid(
    const EnrolledDeviceCredentials& credentials) noexcept;

// The returned bytes contain plaintext private material. The platform store
// must protect them immediately and wipe the vector on every exit path.
[[nodiscard]] std::vector<std::uint8_t> serialize(
    const EnrolledDeviceCredentials& credentials);

[[nodiscard]] std::optional<EnrolledDeviceCredentials> parse(
    std::span<const std::uint8_t> plaintext);

} // namespace devour::client::credential_record
