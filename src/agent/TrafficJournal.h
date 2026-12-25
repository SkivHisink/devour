#pragma once

#include <chrono>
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
    std::string rule;        // Xray: "u<N>", "final", "dns", "default"; otherwise: "tunnel", "split", "killswitch"
    std::string outbound;    // "proxy" | "direct" | "block"
    std::string app;         // process image basename, may be empty
    std::string engine;      // "xray" | "wireguard" | "amneziawg" | "hysteria2" | "openvpn"

    [[nodiscard]] bool operator==(const TrafficJournalEntry&) const noexcept = default;
};

// Recording lasts this long after the last request, so it ends with the app.
inline constexpr std::chrono::milliseconds TrafficJournalConsumerGrace{60'000};

enum class TrafficJournalState { Off, NotConnected, Recording, Unavailable };

[[nodiscard]] std::string_view trafficJournalStateName(TrafficJournalState state) noexcept;

struct TrafficJournalSnapshot {
    bool enabled{false};
    std::uint64_t nextSequence{0U};
    std::vector<TrafficJournalEntry> entries;
    TrafficJournalState state{TrafficJournalState::Off};
    std::string error;
    std::uint64_t generation{0U}; // Zero identifies snapshots decoded from v1.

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
[[nodiscard]] bool isValidTrafficJournalApp(std::string_view app) noexcept;

// One parsed Xray dispatcher line. Xray prefixes every message with the
// connection's session id; "sniffed domain" precedes the routing decision.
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
    TrafficJournal();

    // The agent process owns one journal shared by its engine log readers and
    // the IPC handler.
    [[nodiscard]] static TrafficJournal& instance();

    void setEnabled(bool enabled);
    [[nodiscard]] bool enabled() const;
    [[nodiscard]] bool recording() const;
    // Each platform sets the source state while the owner has enabled recording.
    void setState(TrafficJournalState state, std::string error = {});
    void clear();
    void clearPendingXray();
    void prune(std::int64_t unixMilliseconds);
    // Observer entry point. Assigns the journal sequence to a validated decision.
    void record(TrafficJournalEntry entry);
    void observeXrayLine(std::string_view line, std::int64_t unixMilliseconds, bool requireRecording = false);
    [[nodiscard]] TrafficJournalSnapshot snapshot(std::uint64_t since, std::int64_t unixMilliseconds);

private:
    struct PendingDomain {
        std::string name;
        std::int64_t unixMilliseconds;
    };

    void recordLocked(TrafficJournalEntry entry);
    void pruneLocked(std::int64_t unixMilliseconds);
    void pruneExpiredLocked(std::int64_t unixMilliseconds);

    mutable std::mutex mutex_;
    bool enabled_{false};
    const std::uint64_t generation_;
    TrafficJournalState state_{TrafficJournalState::Off};
    std::string error_;
    std::uint64_t nextSequence_{1U};
    std::deque<TrafficJournalEntry> entries_;
    std::unordered_map<std::uint64_t, PendingDomain> pendingDomains_;
};

[[nodiscard]] std::int64_t trafficJournalNowMilliseconds() noexcept;

// Standalone CBOR snapshot, also used as the local-agent response payload.
// v2: [tag, enabled, nextSequence, rows, state, error, generation].
// Each row is [sequence, time, network, destination, domain, rule, outbound, app, engine].
// The legacy v1 decoder supplies empty app/engine and a zero generation.
[[nodiscard]] std::vector<std::uint8_t> encodeTrafficJournalCbor(const TrafficJournalSnapshot& snapshot);
[[nodiscard]] std::optional<TrafficJournalSnapshot> decodeTrafficJournalCbor(
    const std::vector<std::uint8_t>& bytes);

} // namespace devour::agent
