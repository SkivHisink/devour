#pragma once

#include "agent/TrafficJournal.h"

#include <nlohmann/json_fwd.hpp>

namespace devour::agent {

inline constexpr std::string_view TrafficJournalV1Tag = "traffic_journal_v1";
inline constexpr std::string_view TrafficJournalV2Tag = "traffic_journal_v2";
// One payload array, seven fields and nine fields plus one array per row.
inline constexpr std::size_t MaximumTrafficJournalPayloadItems =
    8U + 10U * MaximumTrafficJournalResponseEntries;

[[nodiscard]] nlohmann::json encodeTrafficJournalPayload(const TrafficJournalSnapshot& snapshot);
[[nodiscard]] std::optional<TrafficJournalSnapshot> decodeTrafficJournalPayload(const nlohmann::json& payload);

} // namespace devour::agent
