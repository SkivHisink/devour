#pragma once

#include "failover/FailoverStateStore.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace devour::failover::failover_state_record {

struct Record {
    std::uint64_t revision{0U};
    PersistedFailoverState state;
};

// RBFS0002 records without the optional failed-entry trailer remain readable.
[[nodiscard]] std::vector<std::uint8_t> serialize(
    const FailoverStateContext& context,
    const Record& record);

[[nodiscard]] std::optional<Record> parse(
    const FailoverStateContext& expectedContext,
    std::span<const std::uint8_t> plaintext);

// Lowercase SHA-256 of the exact versioned context serialization used by the
// existing Windows filename scheme.
[[nodiscard]] std::optional<std::string> storageKey(
    const FailoverStateContext& context) noexcept;

[[nodiscard]] bool sameState(
    const PersistedFailoverState& first,
    const PersistedFailoverState& second) noexcept;

} // namespace devour::failover::failover_state_record
