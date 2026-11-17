#pragma once

#include "agent/ProtectionState.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace devour::agent::protection {

inline constexpr std::size_t ProtectionJournalCodecCapacity = 4096U;

struct EncodeResult {
    std::array<std::uint8_t, ProtectionJournalCodecCapacity> bytes{};
    std::size_t size{0U};
    ProtectionError error{ProtectionError::None};
};

struct DecodeResult {
    JournalRecord record{};
    ProtectionError error{ProtectionError::None};
    bool recoveredLegacyProtected{false};
};

[[nodiscard]] EncodeResult encodeProtectionJournal(const JournalRecord&) noexcept;
[[nodiscard]] DecodeResult decodeProtectionJournal(
    std::span<const std::uint8_t> bytes) noexcept;
[[nodiscard]] Digest32 digestProtectionCommand(
    const ProtectionCommand&) noexcept;
[[nodiscard]] Digest32 digestJournalRecord(const JournalRecord&) noexcept;
[[nodiscard]] Digest32 digestEffect(const Effect&) noexcept;

} // namespace devour::agent::protection
