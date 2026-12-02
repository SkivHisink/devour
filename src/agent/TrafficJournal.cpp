#include "agent/TrafficJournal.h"
#include "agent/BoundedCborArray.h"
#include "agent/TrafficJournalWirePayload.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <limits>
#include <random>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumPendingSniffs = 2048U;
constexpr std::int64_t PendingSniffMilliseconds = 15000;
constexpr std::string_view DispatcherMarker = "] app/dispatcher: ";
constexpr std::size_t MaximumJournalCborBytes = 2U * 1024U * 1024U;

bool printableField(const std::string_view value, const bool allowEmpty) noexcept
{
    if ((!allowEmpty && value.empty()) || value.size() > MaximumTrafficJournalFieldBytes) return false;
    return std::ranges::all_of(value, [](const char c) {
        return static_cast<unsigned char>(c) > 0x20U && static_cast<unsigned char>(c) < 0x7fU;
    });
}

bool journalText(const std::string_view value) noexcept
{
    if (value.size() > MaximumTrafficJournalFieldBytes) return false;
    for (std::size_t index = 0U; index < value.size();) {
        auto codePoint = static_cast<std::uint32_t>(static_cast<unsigned char>(value[index++]));
        if (codePoint < 0x80U) {
            if (codePoint < 0x20U || codePoint == 0x7fU) return false;
            continue;
        }
        if (codePoint < 0xc2U || codePoint > 0xf4U) return false;
        const std::size_t remaining = codePoint < 0xe0U ? 1U : codePoint < 0xf0U ? 2U : 3U;
        codePoint &= 0x7fU >> (remaining + 1U);
        if (value.size() - index < remaining) return false;
        for (std::size_t offset = 0U; offset < remaining; ++offset) {
            const auto next = static_cast<unsigned char>(value[index++]);
            if ((next & 0xc0U) != 0x80U) return false;
            codePoint = (codePoint << 6U) | (next & 0x3fU);
        }
        if (codePoint < 0xa0U || (remaining == 2U && codePoint < 0x800U) ||
            (remaining == 3U && codePoint < 0x10000U) ||
            (codePoint >= 0xd800U && codePoint <= 0xdfffU) || codePoint > 0x10ffffU) return false;
    }
    return true;
}

bool validEntryCommonFields(const TrafficJournalEntry& entry) noexcept
{
    return entry.sequence != 0U && entry.unixMilliseconds > 0 &&
        (entry.network == "tcp" || entry.network == "udp") &&
        printableField(entry.destination, false) && printableField(entry.domain, true) &&
        printableField(entry.rule, false) &&
        (entry.outbound == "proxy" || entry.outbound == "direct" || entry.outbound == "block" ||
            (entry.engine == "xray" && entry.rule == "engine-managed" && entry.outbound == "tunnel-ingress"));
}

bool validSnapshotHeader(const TrafficJournalSnapshot& snapshot) noexcept
{
    return snapshot.nextSequence != 0U && !trafficJournalStateName(snapshot.state).empty() &&
        snapshot.enabled == (snapshot.state != TrafficJournalState::Off) &&
        (snapshot.enabled || snapshot.entries.empty()) &&
        (snapshot.state == TrafficJournalState::Unavailable ?
            !snapshot.error.empty() && journalText(snapshot.error) : snapshot.error.empty());
}

std::uint64_t journalGeneration() noexcept
{
    try {
        std::random_device random;
        const auto high = static_cast<std::uint64_t>(random()) << 32U;
        if (const auto generation = high | random(); generation != 0U) return generation;
    } catch (...) {
        // A process-local fallback keeps collection available without entropy.
    }
    static std::atomic<std::uint64_t> fallback{
        static_cast<std::uint64_t>(std::chrono::system_clock::now().time_since_epoch().count())};
    const auto generation = fallback.fetch_add(1U, std::memory_order_relaxed);
    return generation == 0U ? fallback.fetch_add(1U, std::memory_order_relaxed) : generation;
}

std::optional<std::string_view> between(const std::string_view text, const std::string_view open,
                                        const std::string_view close, std::size_t& cursor)
{
    if (!text.substr(cursor).starts_with(open)) return std::nullopt;
    const auto start = cursor + open.size();
    const auto end = text.find(close, start);
    if (end == std::string_view::npos) return std::nullopt;
    cursor = end + close.size();
    return text.substr(start, end - start);
}

std::string_view journalOutbound(const std::string_view tag) noexcept
{
    if (tag == "devour-reality") return "proxy";
    if (tag == "devour-direct") return "direct";
    if (tag == "devour-block") return "block";
    return {};
}

std::int64_t retentionCutoff(const std::int64_t unixMilliseconds) noexcept
{
    return unixMilliseconds > TrafficJournalRetentionMilliseconds ?
        unixMilliseconds - TrafficJournalRetentionMilliseconds : 0;
}

} // namespace

bool isValidTrafficJournalEntry(const TrafficJournalEntry& entry) noexcept
{
    if (!validEntryCommonFields(entry) || !isValidTrafficJournalApp(entry.app)) return false;
    if (entry.engine == "xray") return true;
    return (entry.engine == "wireguard" || entry.engine == "amneziawg" ||
        entry.engine == "hysteria2" || entry.engine == "openvpn") &&
        ((entry.rule == "tunnel" && entry.outbound == "proxy") ||
         (entry.rule == "split" && entry.outbound == "direct") ||
         (entry.rule == "killswitch" && entry.outbound == "block"));
}

bool isValidTrafficJournalApp(const std::string_view app) noexcept
{
    return journalText(app) && app.find_first_of("/\\") == std::string_view::npos;
}

std::string_view trafficJournalStateName(const TrafficJournalState state) noexcept
{
    switch (state) {
    case TrafficJournalState::Off: return "off";
    case TrafficJournalState::NotConnected: return "not-connected";
    case TrafficJournalState::Recording: return "recording";
    case TrafficJournalState::Unavailable: return "unavailable";
    }
    return {};
}

std::optional<XrayRouteLogLine> parseXrayRouteLogLine(const std::string_view line)
{
    const auto marker = line.find(DispatcherMarker);
    if (marker == std::string_view::npos) return std::nullopt;
    const auto open = line.rfind('[', marker);
    if (open == std::string_view::npos || open + 1U >= marker) return std::nullopt;
    std::uint32_t session = 0U;
    const auto context = line.substr(open + 1U, marker - open - 1U);
    if (context != "Info") {
        const auto end = context.data() + context.size();
        const auto parsedId = std::from_chars(context.data(), end, session);
        if (parsedId.ec != std::errc{} || parsedId.ptr != end || session == 0U) return std::nullopt;
    }
    auto body = line.substr(marker + DispatcherMarker.size());
    while (!body.empty() && (body.back() == '\r' || body.back() == ' ')) body.remove_suffix(1U);
    XrayRouteLogLine parsed{.session = session};
    if (body.starts_with("sniffed domain: ")) {
        const auto domain = body.substr(16U);
        if (session == 0U || !printableField(domain, false)) return std::nullopt;
        parsed.kind = XrayRouteLogLine::Kind::SniffedDomain;
        parsed.domain.assign(domain);
        std::ranges::transform(parsed.domain, parsed.domain.begin(), [](const char c) {
            return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
        });
        return parsed;
    }
    constexpr std::string_view DefaultRoute = "default route for ";
    constexpr std::string_view ForDestination = " for [";
    std::string_view rule = "default";
    // Devour's renderer installs devour-reality as the first (default) outbound.
    std::string_view outbound = "devour-reality";
    std::string_view target;
    if (body.starts_with(DefaultRoute)) {
        target = body.substr(DefaultRoute.size());
    } else {
        std::size_t cursor = 0U;
        std::string_view detour = "taking detour [";
        if (const auto tag = between(body, "Hit route rule: [", "]", cursor)) {
            rule = *tag;
            detour = " so taking detour [";
        } else if (body.starts_with("taking platform initialized detour [")) {
            detour = "taking platform initialized detour [";
        }
        const auto tag = between(body, detour, "]", cursor);
        if (!tag || !body.ends_with(']') || !body.substr(cursor).starts_with(ForDestination) ||
            body.size() <= cursor + ForDestination.size()) return std::nullopt;
        outbound = *tag;
        const auto start = cursor + ForDestination.size();
        // IPv6 addresses contain their own brackets inside the destination.
        target = body.substr(start, body.size() - start - 1U);
    }
    const auto colon = target.find(':');
    if (colon == std::string_view::npos) return std::nullopt;
    const auto network = target.substr(0U, colon);
    const auto destination = target.substr(colon + 1U);
    const auto mapped = journalOutbound(outbound);
    if ((network != "tcp" && network != "udp") || mapped.empty() || !printableField(rule, false) ||
        !printableField(destination, false)) return std::nullopt;
    parsed.kind = XrayRouteLogLine::Kind::RouteHit;
    parsed.rule.assign(rule);
    parsed.outbound.assign(mapped);
    parsed.network.assign(network);
    parsed.destination.assign(destination);
    return parsed;
}

TrafficJournal::TrafficJournal() : generation_(journalGeneration()) {}

TrafficJournal& TrafficJournal::instance()
{
    static TrafficJournal journal;
    return journal;
}

void TrafficJournal::setEnabled(const bool enabled)
{
    const std::scoped_lock lock(mutex_);
    if (enabled_ == enabled) return;
    enabled_ = enabled;
    state_ = enabled ? TrafficJournalState::NotConnected : TrafficJournalState::Off;
    error_.clear();
    entries_.clear();
    pendingDomains_.clear();
}

bool TrafficJournal::enabled() const
{
    const std::scoped_lock lock(mutex_);
    return enabled_;
}

bool TrafficJournal::recording() const
{
    const std::scoped_lock lock(mutex_);
    return enabled_ && state_ == TrafficJournalState::Recording;
}

void TrafficJournal::setState(const TrafficJournalState state, std::string error)
{
    const std::scoped_lock lock(mutex_);
    if (!enabled_ || state == TrafficJournalState::Off) return;
    if (state == TrafficJournalState::Unavailable) {
        if (error.empty() || !journalText(error)) error = "Traffic journal source unavailable";
    } else {
        error.clear();
    }
    state_ = state;
    error_ = std::move(error);
}

void TrafficJournal::clear()
{
    const std::scoped_lock lock(mutex_);
    entries_.clear();
    pendingDomains_.clear();
}

void TrafficJournal::clearPendingXray()
{
    const std::scoped_lock lock(mutex_);
    pendingDomains_.clear();
}

void TrafficJournal::prune(const std::int64_t unixMilliseconds)
{
    const std::scoped_lock lock(mutex_);
    pruneExpiredLocked(unixMilliseconds);
}

void TrafficJournal::record(TrafficJournalEntry entry)
{
    const std::scoped_lock lock(mutex_);
    if (enabled_) recordLocked(std::move(entry));
}

void TrafficJournal::recordLocked(TrafficJournalEntry entry)
{
    entry.sequence = nextSequence_;
    if (!isValidTrafficJournalEntry(entry)) return;
    const auto timestamp = entry.unixMilliseconds;
    entries_.push_back(std::move(entry));
    ++nextSequence_;
    pruneLocked(timestamp);
}

void TrafficJournal::observeXrayLine(const std::string_view line, const std::int64_t unixMilliseconds,
    const bool requireRecording)
{
    if (line.find(DispatcherMarker) == std::string_view::npos) return;
    const std::scoped_lock lock(mutex_);
    if (!enabled_ || unixMilliseconds <= 0 || (requireRecording && state_ != TrafficJournalState::Recording)) return;
    std::optional<XrayRouteLogLine> parsed;
    try {
        parsed = parseXrayRouteLogLine(line);
    } catch (...) {
        return;
    }
    if (!parsed) return;
    if (parsed->kind == XrayRouteLogLine::Kind::SniffedDomain) {
        if (pendingDomains_.size() == MaximumPendingSniffs && !pendingDomains_.contains(parsed->session))
            pendingDomains_.erase(pendingDomains_.begin());
        pendingDomains_.insert_or_assign(parsed->session,
            PendingDomain{std::move(parsed->domain), unixMilliseconds});
        return;
    }
    TrafficJournalEntry entry{
        .unixMilliseconds = unixMilliseconds,
        .network = std::move(parsed->network),
        .destination = std::move(parsed->destination),
        .rule = std::move(parsed->rule),
        .outbound = std::move(parsed->outbound),
        .engine = "xray",
    };
    if (const auto domain = pendingDomains_.find(parsed->session); domain != pendingDomains_.end()) {
        if (domain->second.unixMilliseconds >= unixMilliseconds - PendingSniffMilliseconds &&
            domain->second.unixMilliseconds <= unixMilliseconds) entry.domain = std::move(domain->second.name);
        pendingDomains_.erase(domain);
    }
    recordLocked(std::move(entry));
}

TrafficJournalSnapshot TrafficJournal::snapshot(const std::uint64_t since, const std::int64_t unixMilliseconds)
{
    const std::scoped_lock lock(mutex_);
    pruneExpiredLocked(unixMilliseconds);
    TrafficJournalSnapshot result{.enabled = enabled_, .nextSequence = nextSequence_,
        .state = state_, .error = error_, .generation = generation_};
    for (const auto& entry : entries_) {
        if (entry.sequence <= since) continue;
        if (result.entries.size() == MaximumTrafficJournalResponseEntries) break;
        result.entries.push_back(entry);
    }
    return result;
}

void TrafficJournal::pruneExpiredLocked(const std::int64_t unixMilliseconds)
{
    const auto cutoff = retentionCutoff(unixMilliseconds);
    // Events from different CPU buffers can arrive with out-of-order timestamps.
    std::erase_if(entries_, [cutoff](const auto& entry) { return entry.unixMilliseconds < cutoff; });
    std::erase_if(pendingDomains_, [unixMilliseconds](const auto& pending) {
        return unixMilliseconds > PendingSniffMilliseconds &&
            pending.second.unixMilliseconds < unixMilliseconds - PendingSniffMilliseconds;
    });
}

void TrafficJournal::pruneLocked(const std::int64_t unixMilliseconds)
{
    const auto cutoff = retentionCutoff(unixMilliseconds);
    while (!entries_.empty() && (entries_.size() > MaximumTrafficJournalEntries ||
           entries_.front().unixMilliseconds < cutoff)) {
        entries_.pop_front();
    }
}

nlohmann::json encodeTrafficJournalPayload(const TrafficJournalSnapshot& snapshot)
{
    using Json = nlohmann::json;
    if (snapshot.generation == 0U || !validSnapshotHeader(snapshot) ||
        snapshot.entries.size() > MaximumTrafficJournalResponseEntries)
        throw std::invalid_argument("invalid traffic journal snapshot");

    Json rows = Json::array();
    std::uint64_t previous = 0U;
    for (const auto& entry : snapshot.entries) {
        if (!isValidTrafficJournalEntry(entry) || entry.sequence <= previous || entry.sequence >= snapshot.nextSequence)
            throw std::invalid_argument("invalid traffic journal entry");
        rows.push_back(Json::array({entry.sequence, static_cast<std::uint64_t>(entry.unixMilliseconds), entry.network,
            entry.destination, entry.domain, entry.rule, entry.outbound, entry.app, entry.engine}));
        previous = entry.sequence;
    }
    return Json::array({TrafficJournalV2Tag, snapshot.enabled, snapshot.nextSequence, std::move(rows),
        trafficJournalStateName(snapshot.state), snapshot.error, snapshot.generation});
}

std::optional<TrafficJournalSnapshot> decodeTrafficJournalPayload(const nlohmann::json& payload)
{
    if (!payload.is_array() || payload.empty() || !payload[0].is_string()) return std::nullopt;
    const auto& tag = payload[0].get_ref<const std::string&>();
    const bool v2 = tag == TrafficJournalV2Tag;
    if ((!v2 && tag != TrafficJournalV1Tag) || payload.size() != (v2 ? 7U : 4U) ||
        !payload[1].is_boolean() || !payload[2].is_number_unsigned() || !payload[3].is_array() ||
        payload[3].size() > MaximumTrafficJournalResponseEntries) return std::nullopt;

    TrafficJournalSnapshot snapshot{.enabled = payload[1].get<bool>(), .nextSequence = payload[2].get<std::uint64_t>()};
    snapshot.state = snapshot.enabled ? TrafficJournalState::Recording : TrafficJournalState::Off;
    if (v2) {
        if (!payload[4].is_string() || !payload[5].is_string() || !payload[6].is_number_unsigned()) return std::nullopt;
        const auto& state = payload[4].get_ref<const std::string&>();
        if (state == "not-connected") snapshot.state = TrafficJournalState::NotConnected;
        else if (state == "recording") snapshot.state = TrafficJournalState::Recording;
        else if (state == "unavailable") snapshot.state = TrafficJournalState::Unavailable;
        else if (state == "off") snapshot.state = TrafficJournalState::Off;
        else return std::nullopt;
        snapshot.error = payload[5].get<std::string>();
        snapshot.generation = payload[6].get<std::uint64_t>();
        if (snapshot.generation == 0U || !validSnapshotHeader(snapshot) ||
            (!snapshot.enabled && !payload[3].empty())) return std::nullopt;
    }

    std::uint64_t previous = 0U;
    snapshot.entries.reserve(payload[3].size());
    for (const auto& row : payload[3]) {
        if (!row.is_array() || row.size() != (v2 ? 9U : 7U) || !row[0].is_number_unsigned() ||
            !row[1].is_number_unsigned() ||
            row[1].get<std::uint64_t>() > static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)()) ||
            !std::all_of(row.begin() + 2, row.end(), [](const auto& field) { return field.is_string(); }))
            return std::nullopt;
        TrafficJournalEntry entry{
            .sequence = row[0].get<std::uint64_t>(),
            .unixMilliseconds = static_cast<std::int64_t>(row[1].get<std::uint64_t>()),
            .network = row[2].get<std::string>(),
            .destination = row[3].get<std::string>(),
            .domain = row[4].get<std::string>(),
            .rule = row[5].get<std::string>(),
            .outbound = row[6].get<std::string>(),
        };
        if (v2) {
            entry.app = row[7].get<std::string>();
            entry.engine = row[8].get<std::string>();
        }
        if (!(v2 ? isValidTrafficJournalEntry(entry) : validEntryCommonFields(entry)) ||
            entry.sequence <= previous || entry.sequence >= snapshot.nextSequence) return std::nullopt;
        previous = entry.sequence;
        snapshot.entries.push_back(std::move(entry));
    }
    return snapshot;
}

std::vector<std::uint8_t> encodeTrafficJournalCbor(const TrafficJournalSnapshot& snapshot)
{
    return nlohmann::json::to_cbor(encodeTrafficJournalPayload(snapshot));
}

std::optional<TrafficJournalSnapshot> decodeTrafficJournalCbor(const std::vector<std::uint8_t>& bytes)
{
    // The standalone mobile payload has the outer payload, rows and entry arrays.
    if (bytes.size() > MaximumJournalCborBytes ||
        !hasBoundedCborArray<3U>(bytes, MaximumTrafficJournalPayloadItems)) return std::nullopt;
    return decodeTrafficJournalPayload(nlohmann::json::from_cbor(bytes, true, false));
}

std::int64_t trafficJournalNowMilliseconds() noexcept
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace devour::agent
