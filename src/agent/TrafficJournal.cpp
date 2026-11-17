#include "agent/TrafficJournal.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumPendingSniffs = 2048U;
constexpr std::string_view DispatcherMarker = "] app/dispatcher: ";

bool printableField(const std::string_view value, const bool allowEmpty) noexcept
{
    if ((!allowEmpty && value.empty()) || value.size() > MaximumTrafficJournalFieldBytes) return false;
    return std::ranges::all_of(value, [](const char c) {
        return static_cast<unsigned char>(c) > 0x20U && static_cast<unsigned char>(c) < 0x7fU;
    });
}

std::optional<std::string_view> between(const std::string_view text, const std::string_view open,
                                        const std::string_view close, std::size_t& cursor)
{
    if (text.substr(cursor, open.size()) != open) return std::nullopt;
    const auto start = cursor + open.size();
    const auto end = text.find(close, start);
    if (end == std::string_view::npos) return std::nullopt;
    cursor = end + close.size();
    return text.substr(start, end - start);
}

std::optional<std::string> journalOutbound(const std::string_view tag)
{
    if (tag == "devour-reality") return std::string("proxy");
    if (tag == "devour-direct") return std::string("direct");
    if (tag == "devour-block") return std::string("block");
    return std::nullopt;
}

} // namespace

bool isValidTrafficJournalEntry(const TrafficJournalEntry& entry) noexcept
{
    return entry.sequence != 0U && entry.unixMilliseconds > 0 &&
        (entry.network == "tcp" || entry.network == "udp") &&
        printableField(entry.destination, false) && printableField(entry.domain, true) &&
        printableField(entry.rule, false) &&
        (entry.outbound == "proxy" || entry.outbound == "direct" || entry.outbound == "block");
}

std::optional<XrayRouteLogLine> parseXrayRouteLogLine(const std::string_view line)
{
    const auto marker = line.find(DispatcherMarker);
    if (marker == std::string_view::npos) return std::nullopt;
    const auto open = line.rfind('[', marker);
    if (open == std::string_view::npos || open + 1U >= marker) return std::nullopt;
    std::uint64_t session = 0U;
    for (const auto c : line.substr(open + 1U, marker - open - 1U)) {
        if (c < '0' || c > '9' || session > (UINT64_MAX - 9U) / 10U) return std::nullopt;
        session = session * 10U + static_cast<std::uint64_t>(c - '0');
    }
    const auto body = line.substr(marker + DispatcherMarker.size());
    XrayRouteLogLine parsed{.session = session};
    if (body.starts_with("sniffed domain: ")) {
        auto domain = body.substr(16U);
        while (!domain.empty() && (domain.back() == '\r' || domain.back() == ' ')) domain.remove_suffix(1U);
        if (!printableField(domain, false)) return std::nullopt;
        parsed.kind = XrayRouteLogLine::Kind::SniffedDomain;
        parsed.domain.assign(domain);
        std::ranges::transform(parsed.domain, parsed.domain.begin(), [](const char c) {
            return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
        });
        return parsed;
    }
    std::size_t cursor = 0U;
    const auto rule = between(body, "Hit route rule: [", "]", cursor);
    const auto outbound = rule ? between(body, " so taking detour [", "]", cursor) : std::nullopt;
    if (!outbound || body.substr(cursor, 6U) != " for [") return std::nullopt;
    // The destination may itself be bracketed ("[2001:db8::1]:443"): it runs
    // to the last bracket of the message.
    auto trimmed = body;
    while (!trimmed.empty() && (trimmed.back() == '\r' || trimmed.back() == ' ')) trimmed.remove_suffix(1U);
    const auto close = trimmed.rfind(']');
    if (close == std::string_view::npos || close < cursor + 6U) return std::nullopt;
    const std::optional<std::string_view> target = trimmed.substr(cursor + 6U, close - cursor - 6U);
    const auto colon = target->find(':');
    if (colon == std::string_view::npos) return std::nullopt;
    const auto network = target->substr(0U, colon);
    const auto destination = target->substr(colon + 1U);
    const auto mapped = journalOutbound(*outbound);
    if ((network != "tcp" && network != "udp") || !mapped || !printableField(*rule, false) ||
        !printableField(destination, false)) return std::nullopt;
    parsed.kind = XrayRouteLogLine::Kind::RouteHit;
    parsed.rule.assign(*rule);
    parsed.outbound = *mapped;
    parsed.network.assign(network);
    parsed.destination.assign(destination);
    return parsed;
}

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
    entries_.clear();
    pendingDomains_.clear();
    pendingOrder_.clear();
}

bool TrafficJournal::enabled() const
{
    const std::scoped_lock lock(mutex_);
    return enabled_;
}

void TrafficJournal::clear()
{
    const std::scoped_lock lock(mutex_);
    entries_.clear();
    pendingDomains_.clear();
    pendingOrder_.clear();
}

void TrafficJournal::observeXrayLine(const std::string_view line, const std::int64_t unixMilliseconds)
{
    if (line.find(DispatcherMarker) == std::string_view::npos) return;
    const std::scoped_lock lock(mutex_);
    if (!enabled_) return;
    std::optional<XrayRouteLogLine> parsed;
    try {
        parsed = parseXrayRouteLogLine(line);
    } catch (...) {
        return;
    }
    if (!parsed) return;
    if (parsed->kind == XrayRouteLogLine::Kind::SniffedDomain) {
        if (!pendingDomains_.contains(parsed->session)) {
            pendingOrder_.push_back(parsed->session);
            while (pendingOrder_.size() > MaximumPendingSniffs) {
                pendingDomains_.erase(pendingOrder_.front());
                pendingOrder_.pop_front();
            }
        }
        pendingDomains_[parsed->session] = std::move(parsed->domain);
        return;
    }
    TrafficJournalEntry entry{
        .sequence = nextSequence_++,
        .unixMilliseconds = unixMilliseconds,
        .network = std::move(parsed->network),
        .destination = std::move(parsed->destination),
        .rule = std::move(parsed->rule),
        .outbound = std::move(parsed->outbound),
    };
    if (const auto domain = pendingDomains_.find(parsed->session); domain != pendingDomains_.end()) {
        entry.domain = std::move(domain->second);
        pendingDomains_.erase(domain);
    }
    entries_.push_back(std::move(entry));
    pruneLocked(unixMilliseconds);
}

TrafficJournalSnapshot TrafficJournal::snapshot(const std::uint64_t since, const std::int64_t unixMilliseconds)
{
    const std::scoped_lock lock(mutex_);
    pruneLocked(unixMilliseconds);
    TrafficJournalSnapshot result{.enabled = enabled_, .nextSequence = nextSequence_};
    for (const auto& entry : entries_) {
        if (entry.sequence <= since) continue;
        if (result.entries.size() == MaximumTrafficJournalResponseEntries) break;
        result.entries.push_back(entry);
    }
    return result;
}

void TrafficJournal::pruneLocked(const std::int64_t unixMilliseconds)
{
    while (!entries_.empty() && (entries_.size() > MaximumTrafficJournalEntries ||
           entries_.front().unixMilliseconds + TrafficJournalRetentionMilliseconds < unixMilliseconds)) {
        entries_.pop_front();
    }
}

std::optional<TrafficJournalSnapshot> decodeTrafficJournalCbor(const std::vector<std::uint8_t>& bytes)
{
    if (bytes.empty() || bytes.size() > 1024U * 1024U) return std::nullopt;
    const auto value = nlohmann::json::from_cbor(bytes, true, false);
    if (!value.is_array() || value.size() != 4U || !value[0].is_string() ||
        value[0].get<std::string>() != "traffic_journal_v1" || !value[1].is_boolean() ||
        !value[2].is_number_unsigned() || !value[3].is_array() ||
        value[3].size() > MaximumTrafficJournalResponseEntries) return std::nullopt;
    TrafficJournalSnapshot snapshot{.enabled = value[1].get<bool>(), .nextSequence = value[2].get<std::uint64_t>()};
    std::uint64_t previous = 0U;
    for (const auto& row : value[3]) {
        if (!row.is_array() || row.size() != 7U || !row[0].is_number_unsigned() || !row[1].is_number_unsigned() ||
            !row[2].is_string() || !row[3].is_string() || !row[4].is_string() || !row[5].is_string() ||
            !row[6].is_string()) return std::nullopt;
        TrafficJournalEntry entry{
            .sequence = row[0].get<std::uint64_t>(),
            .unixMilliseconds = static_cast<std::int64_t>(row[1].get<std::uint64_t>()),
            .network = row[2].get<std::string>(),
            .destination = row[3].get<std::string>(),
            .domain = row[4].get<std::string>(),
            .rule = row[5].get<std::string>(),
            .outbound = row[6].get<std::string>(),
        };
        if (!isValidTrafficJournalEntry(entry) || entry.unixMilliseconds < 0 || entry.sequence <= previous ||
            entry.sequence >= snapshot.nextSequence) return std::nullopt;
        previous = entry.sequence;
        snapshot.entries.push_back(std::move(entry));
    }
    return snapshot;
}

std::int64_t trafficJournalNowMilliseconds() noexcept
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
}

} // namespace devour::agent
