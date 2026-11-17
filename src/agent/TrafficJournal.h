#pragma once

#include <cstdint>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace devour::agent {

// "Where does my traffic go" (ROADMAP 18): the engine's own routing decisions,
// one entry per connection. RAM only, owner-requested, short retention; it is
// never written to disk or sent anywhere by the agent.
struct TrafficJournalEntry {
    std::uint64_t sequence{0U};
    std::int64_t unixMilliseconds{0};
    std::string network;     // "tcp" | "udp"
    std::string destination; // "1.2.3.4:443" | "[2001:db8::1]:443"
    std::string domain;      // sniffed name, may be empty
    std::string rule;        // "u<N>" (user rule N), "final", "dns"
    std::string outbound;    // "proxy" | "direct" | "block"

    [[nodiscard]] bool operator==(const TrafficJournalEntry&) const noexcept = default;
};

struct TrafficJournalSnapshot {
    bool enabled{false};
    std::uint64_t nextSequence{0U};
    std::vector<TrafficJournalEntry> entries;

    [[nodiscard]] bool operator==(const TrafficJournalSnapshot&) const noexcept = default;
};

struct TrafficJournalQuery {
    std::uint64_t since{0U};
    std::optional<bool> setEnabled;

    [[nodiscard]] bool operator==(const TrafficJournalQuery&) const noexcept = default;
};

inline constexpr std::size_t MaximumTrafficJournalEntries = 5000U;
inline constexpr std::size_t MaximumTrafficJournalResponseEntries = 1000U;
inline constexpr std::int64_t TrafficJournalRetentionMilliseconds = 15LL * 60LL * 1000LL;
inline constexpr std::size_t MaximumTrafficJournalFieldBytes = 260U;

[[nodiscard]] bool isValidTrafficJournalEntry(const TrafficJournalEntry& entry) noexcept;

// One parsed Xray dispatcher line. Xray prefixes every message with the
// connection's session id; "sniffed domain" precedes "Hit route rule".
struct XrayRouteLogLine {
    enum class Kind { SniffedDomain, RouteHit };
    Kind kind{Kind::RouteHit};
    std::uint64_t session{0U};
    std::string domain;
    std::string rule;
    std::string outbound;
    std::string network;
    std::string destination;
};

[[nodiscard]] std::optional<XrayRouteLogLine> parseXrayRouteLogLine(std::string_view line);

class TrafficJournal final {
public:
    // The agent process owns one journal shared by its engine log readers and
    // the IPC handler.
    [[nodiscard]] static TrafficJournal& instance();

    void setEnabled(bool enabled);
    [[nodiscard]] bool enabled() const;
    void clear();
    void observeXrayLine(std::string_view line, std::int64_t unixMilliseconds);
    [[nodiscard]] TrafficJournalSnapshot snapshot(std::uint64_t since, std::int64_t unixMilliseconds);

private:
    void pruneLocked(std::int64_t unixMilliseconds);

    mutable std::mutex mutex_;
    bool enabled_{false};
    std::uint64_t nextSequence_{1U};
    std::deque<TrafficJournalEntry> entries_;
    std::unordered_map<std::uint64_t, std::string> pendingDomains_;
    std::deque<std::uint64_t> pendingOrder_;
};

[[nodiscard]] std::int64_t trafficJournalNowMilliseconds() noexcept;

// The Android packet engine's snapshot, CBOR ["traffic_journal_v1", enabled,
// nextSequence, [[seq, ms, network, destination, domain, rule, outbound]...]]
// (the wire response payload shape). Anything else is refused.
[[nodiscard]] std::optional<TrafficJournalSnapshot> decodeTrafficJournalCbor(
    const std::vector<std::uint8_t>& bytes);

} // namespace devour::agent
