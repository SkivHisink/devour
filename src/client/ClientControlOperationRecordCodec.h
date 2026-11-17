#pragma once

#include "client/ClientControlOperationJournal.h"

#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::client::client_control_record {

// Writes RBCO0002 and reads both RBCO0001 and RBCO0002. The returned bytes
// contain credentials and must be protected immediately and wiped on every
// exit path.
[[nodiscard]] std::vector<std::uint8_t> serialize(
    const ClientControlOperationRecord& record);

[[nodiscard]] std::optional<ClientControlOperationRecord> parse(
    std::span<const std::uint8_t> plaintext);

[[nodiscard]] bool sameRecord(
    const ClientControlOperationRecord& first,
    const ClientControlOperationRecord& second) noexcept;

[[nodiscard]] bool samePreparedRecord(
    const ClientControlOperationRecord& first,
    const ClientControlOperationRecord& second) noexcept;

[[nodiscard]] bool isValidContinuationTransition(
    const ClientControlOperationRecord& expected,
    const ClientControlOperationRecord& replacement) noexcept;

[[nodiscard]] ClientControlOperationJournalError applyRefreshOutcome(
    ClientControlOperationRecord& record,
    std::string_view idempotencyKey,
    const SessionTokens& response);

[[nodiscard]] ClientControlOperationJournalError applyMutationOutcome(
    ClientControlOperationRecord& record,
    std::string_view idempotencyKey,
    std::string_view lifecycleOperationId);

[[nodiscard]] bool isValidResetRequest(
    const AuthorizedClientControlOperationReset& request) noexcept;

} // namespace devour::client::client_control_record
