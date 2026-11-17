#pragma once

#include "profile/ManifestTrust.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::profile::manifest_version_record {

struct Record {
    std::uint64_t version{0};
    // Zero identifies the legacy schema-1 record. A non-zero epoch is encoded
    // in RBMV0002 and is monotonic independently of manifest version.
    std::uint64_t epoch{0};
    std::array<std::uint8_t, 32> digest{};
};

[[nodiscard]] bool isValidProfileId(std::string_view profileId) noexcept;
[[nodiscard]] bool isValidLifecycleOperationId(
    std::string_view value) noexcept;

// Preserves the existing RBMV0001 fixed-width schema when epoch is zero and
// writes RBMV0002 when epoch is non-zero. parse() accepts both formats.
[[nodiscard]] std::vector<std::uint8_t> serialize(
    std::string_view profileId,
    const Record& record);

[[nodiscard]] std::optional<Record> parse(
    std::string_view expectedProfileId,
    std::span<const std::uint8_t> plaintext);

[[nodiscard]] VersionDecision evaluateAdvance(
    const Record& existing,
    std::uint64_t candidateVersion,
    std::uint64_t candidateEpoch,
    std::span<const std::uint8_t, 32> candidateDigest) noexcept;

[[nodiscard]] VersionDecision evaluateAdvance(
    const Record& existing,
    std::uint64_t candidateVersion,
    std::span<const std::uint8_t, 32> candidateDigest) noexcept;

} // namespace devour::profile::manifest_version_record
