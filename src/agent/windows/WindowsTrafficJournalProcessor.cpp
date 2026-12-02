#include "agent/windows/WindowsTrafficJournalProcessor.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <cstring>
#include <list>
#include <string_view>
#include <unordered_map>
#include <utility>

namespace devour::agent {
namespace {

constexpr std::uint32_t SystemProcessId = 4U;
constexpr std::uint64_t FiletimeUnixEpochMilliseconds = 11'644'473'600'000ULL;
constexpr std::size_t MaximumDnsResultBytes = 4096U;
constexpr std::size_t MaximumDnsRecordsPerEvent = 64U;

[[nodiscard]] WireGuardIpAddress normalizedAddress(WireGuardIpAddress address) noexcept
{
    constexpr std::array<std::uint8_t, 12U> V4MappedPrefix{
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xffU, 0xffU};
    if (address.family == WireGuardAddressFamily::Ipv6 &&
        std::ranges::equal(V4MappedPrefix, std::span(address.bytes).first<12>())) {
        WireGuardIpAddress ipv4;
        std::copy_n(address.bytes.begin() + 12, 4, ipv4.bytes.begin());
        return ipv4;
    }
    if (address.family == WireGuardAddressFamily::Ipv4) {
        std::fill(address.bytes.begin() + 4, address.bytes.end(), std::uint8_t{0});
    }
    return address;
}

[[nodiscard]] bool unusableAddress(const WireGuardIpAddress& address) noexcept
{
    if (address.family == WireGuardAddressFamily::Ipv4 && address.bytes.front() == 127U) {
        return true;
    }
    if (std::any_of(address.bytes.begin(), address.bytes.end() - 1, [](auto byte) { return byte != 0U; })) {
        return false;
    }
    return address.bytes.back() == 0U ||
        (address.family == WireGuardAddressFamily::Ipv6 && address.bytes.back() == 1U);
}

[[nodiscard]] std::string formatDestination(const WireGuardIpAddress& address, const std::uint16_t port)
{
    auto bytes = address.bytes;
    std::array<char, INET6_ADDRSTRLEN> text{};
    const bool ipv6 = address.family == WireGuardAddressFamily::Ipv6;
    if (!InetNtopA(ipv6 ? AF_INET6 : AF_INET, bytes.data(), text.data(), text.size())) {
        return {};
    }
    const std::string socketAddress = text.data();
    return (ipv6 ? "[" + socketAddress + "]" : socketAddress) + ":" + std::to_string(port);
}

[[nodiscard]] std::optional<WireGuardIpAddress> parseAnswerAddress(const std::string_view value) noexcept
{
    std::array<char, INET6_ADDRSTRLEN> text{};
    if (value.empty() || value.size() >= text.size() || value.find('\0') != std::string_view::npos) {
        return std::nullopt;
    }
    std::copy(value.begin(), value.end(), text.begin());
    WireGuardIpAddress address;
    if (value.find(':') != std::string_view::npos) {
        address.family = WireGuardAddressFamily::Ipv6;
    }
    if (InetPtonA(address.family == WireGuardAddressFamily::Ipv6 ? AF_INET6 : AF_INET,
            text.data(), address.bytes.data()) != 1) {
        return std::nullopt;
    }
    address = normalizedAddress(address);
    return unusableAddress(address) ? std::nullopt : std::optional{address};
}

[[nodiscard]] std::string_view trimAnswer(const std::string_view value) noexcept
{
    const auto first = value.find_first_not_of(" \t");
    if (first == std::string_view::npos) return {};
    const auto last = value.find_last_not_of(" \t");
    return value.substr(first, last - first + 1U);
}

[[nodiscard]] std::string normalizedQueryName(std::string_view value)
{
    if (value.ends_with('.')) value.remove_suffix(1U);
    if (value.empty() || value.size() > MaximumTrafficJournalFieldBytes ||
        !std::ranges::all_of(value, [](const char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        })) return {};
    std::string name(value);
    std::ranges::transform(name, name.begin(), [](const char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return name;
}

[[nodiscard]] std::optional<WindowsTrafficJournalProcess> queryProcess(
    const std::uint32_t pid, const std::uint64_t cachedCreationTime)
{
    const std::unique_ptr<void, decltype(&CloseHandle)> process(
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid), &CloseHandle);
    if (!process) return std::nullopt;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process.get(), &created, &exited, &kernel, &user)) return std::nullopt;
    const auto creation = (std::uint64_t{created.dwHighDateTime} << 32U) | created.dwLowDateTime;
    WindowsTrafficJournalProcess result{.creationTime100ns = creation};
    if (creation == cachedCreationTime) return result;

    std::array<wchar_t, 32768U> image;
    auto length = static_cast<DWORD>(image.size());
    if (!QueryFullProcessImageNameW(process.get(), 0U, image.data(), &length) || length >= image.size()) {
        return result;
    }
    auto name = std::wstring_view(image.data(), length);
    const auto lastSeparator = name.find_last_of(L"\\/");
    if (lastSeparator != std::wstring_view::npos) name.remove_prefix(lastSeparator + 1U);
    if (name.empty() || name.size() > MaximumTrafficJournalFieldBytes) return result;

    std::array<char, MaximumTrafficJournalFieldBytes> utf8;
    const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, name.data(),
        static_cast<int>(name.size()), utf8.data(), static_cast<int>(utf8.size()), nullptr, nullptr);
    if (bytes > 0) result.imageName.assign(utf8.data(), static_cast<std::size_t>(bytes));
    return result;
}

[[nodiscard]] std::string_view engineName(const ProtocolEngineKind engine) noexcept
{
    switch (engine) {
    case ProtocolEngineKind::WireGuard: return "wireguard";
    case ProtocolEngineKind::AmneziaWireGuard: return "amneziawg";
    case ProtocolEngineKind::Hysteria2: return "hysteria2";
    case ProtocolEngineKind::OpenVpn: return "openvpn";
    case ProtocolEngineKind::XrayReality: return {};
    }
    return {};
}

[[nodiscard]] bool isOwnedPid(const WindowsTrafficJournalSession& session, const std::uint32_t pid) noexcept
{
    return pid != 0U && std::ranges::find(session.ownProcessIds, pid) != session.ownProcessIds.end();
}

[[nodiscard]] bool expired(const std::int64_t recorded, const std::int64_t now, const std::int64_t ttl) noexcept
{
    return now >= recorded && now - recorded >= ttl;
}

[[nodiscard]] std::size_t combineHash(const std::size_t previous, const std::size_t next) noexcept
{
    return previous ^ (next + 0x9e3779b9U + (previous << 6U) + (previous >> 2U));
}

[[nodiscard]] std::size_t hashAddress(const WireGuardIpAddress& address) noexcept
{
    std::array<std::uint64_t, 2U> words;
    std::memcpy(words.data(), address.bytes.data(), address.bytes.size());
    return combineHash(combineHash(static_cast<std::size_t>(address.family),
        std::hash<std::uint64_t>{}(words[0])), std::hash<std::uint64_t>{}(words[1]));
}

struct UdpTuple {
    WireGuardIpAddress source;
    WireGuardIpAddress destination;
    std::uint16_t sourcePort;
    std::uint16_t destinationPort;

    [[nodiscard]] bool operator==(const UdpTuple&) const noexcept = default;
};

struct UdpTupleHash {
    [[nodiscard]] std::size_t operator()(const UdpTuple& tuple) const noexcept
    {
        const auto addresses = combineHash(hashAddress(tuple.source), hashAddress(tuple.destination));
        return combineHash(combineHash(addresses, tuple.sourcePort), tuple.destinationPort);
    }
};

struct DnsAddress {
    std::uint32_t pid;
    WireGuardIpAddress address;

    [[nodiscard]] bool operator==(const DnsAddress&) const noexcept = default;
};

struct DnsAddressHash {
    [[nodiscard]] std::size_t operator()(const DnsAddress& key) const noexcept
    {
        return combineHash(hashAddress(key.address), key.pid);
    }
};

template <typename Key, typename Value, typename Hash = std::hash<Key>>
class RecentValues {
public:
    struct Entry {
        Value value;
        std::int64_t time;
        typename std::list<Key>::iterator position;
    };

    explicit RecentValues(const std::size_t capacity) : capacity_(capacity)
    {
        entries_.reserve(capacity_);
    }

    [[nodiscard]] Entry* find(const Key& key) noexcept
    {
        const auto item = entries_.find(key);
        return item == entries_.end() ? nullptr : &item->second;
    }

    void touch(Entry& entry, const std::int64_t time) noexcept
    {
        entry.time = (std::max)(entry.time, time);
        order_.splice(order_.begin(), order_, entry.position);
    }

    void put(const Key& key, Value value, const std::int64_t time)
    {
        if (auto* previous = find(key)) {
            if (time < previous->time) return;
            previous->value = std::move(value);
            touch(*previous, time);
            return;
        }
        if (entries_.size() == capacity_) {
            erase(order_.back());
            ++evictions;
        }
        order_.push_front(key);
        try {
            entries_.try_emplace(key, Entry{std::move(value), time, order_.begin()});
        } catch (...) {
            order_.pop_front();
            throw;
        }
    }

    void erase(const Key& key) noexcept
    {
        const auto item = entries_.find(key);
        if (item == entries_.end()) return;
        order_.erase(item->second.position);
        entries_.erase(item);
    }

    void expire(const std::int64_t now, const std::int64_t ttl) noexcept
    {
        for (auto item = entries_.begin(); item != entries_.end();) {
            if (expired(item->second.time, now, ttl)) {
                order_.erase(item->second.position);
                item = entries_.erase(item);
            } else {
                ++item;
            }
        }
    }

    [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
    std::uint64_t evictions{0U};

private:
    std::size_t capacity_;
    std::list<Key> order_;
    std::unordered_map<Key, Entry, Hash> entries_;
};

} // namespace

struct WindowsTrafficJournalProcessor::State {
    WindowsTrafficJournalProcessLookup lookup;
    RecentValues<UdpTuple, bool, UdpTupleHash> udp{MaximumWindowsJournalUdpFlows};
    RecentValues<DnsAddress, std::string, DnsAddressHash> dns{MaximumWindowsJournalDnsAnswers};
    RecentValues<std::uint32_t, WindowsTrafficJournalProcess> apps{MaximumWindowsJournalApps};
    std::uint64_t suppressedUdpDatagrams{0U};

    [[nodiscard]] WindowsTrafficJournalProcess processFor(const std::uint32_t pid, const std::int64_t time)
    {
        if (pid == 0U) return {};
        auto* cached = apps.find(pid);
        if (cached && expired(cached->time, time, WindowsJournalAppCacheMilliseconds)) {
            apps.erase(pid);
            cached = nullptr;
        }
        const auto process = lookup(pid, cached ? cached->value.creationTime100ns : 0U);
        if (!process || process->creationTime100ns / 10'000U < FiletimeUnixEpochMilliseconds ||
            process->creationTime100ns / 10'000U - FiletimeUnixEpochMilliseconds > static_cast<std::uint64_t>(time)) {
            // The process can exit or the PID can be reused before the worker
            // reads it. No name can be reliably attached to that old event.
            return {};
        }
        if (cached && cached->value.creationTime100ns == process->creationTime100ns) {
            apps.touch(*cached, time);
            return cached->value;
        }
        if (cached) apps.erase(pid);
        WindowsTrafficJournalProcess identified{process->creationTime100ns,
            isValidTrafficJournalApp(process->imageName) ? process->imageName : std::string{}};
        apps.put(pid, identified, time);
        return identified;
    }

    void observeDns(const WindowsTrafficJournalDns& event, const WindowsTrafficJournalSession& session)
    {
        if (event.pid == 0U || isOwnedPid(session, event.pid) || event.unixMilliseconds <= 0 ||
            event.results.size() > MaximumDnsResultBytes) return;
        const auto name = normalizedQueryName(event.queryName);
        if (name.empty()) return;
        // QueryResults carries bare A/AAAA answers and can include typed
        // records, including each CNAME in the chain. Every address from
        // this completion is associated with the original QueryName.
        std::string_view results(event.results);
        for (std::size_t record = 0U; !results.empty() && record < MaximumDnsRecordsPerEvent; ++record) {
            const auto delimiter = results.find(';');
            if (const auto address = parseAnswerAddress(trimAnswer(results.substr(0U, delimiter))); address) {
                dns.put(DnsAddress{event.pid, *address}, name, event.unixMilliseconds);
            }
            if (delimiter == std::string_view::npos) break;
            results.remove_prefix(delimiter + 1U);
        }
    }

    [[nodiscard]] std::string domainFor(const WindowsTrafficJournalFlow& flow, const std::uint64_t creationTime)
    {
        const DnsAddress key{flow.pid, flow.destination};
        if (const auto* answer = dns.find(key); answer && answer->time <= flow.unixMilliseconds) {
            const bool beforeProcessStart = creationTime != 0U &&
                static_cast<std::uint64_t>(answer->time) + FiletimeUnixEpochMilliseconds < creationTime / 10'000U;
            if (!beforeProcessStart && !expired(answer->time, flow.unixMilliseconds, WindowsJournalDnsCacheMilliseconds)) {
                return answer->value;
            }
            dns.erase(key);
        }
        return {};
    }
};

WindowsTrafficJournalProcessor::WindowsTrafficJournalProcessor(WindowsTrafficJournalProcessLookup processLookup)
    : state_(std::make_unique<State>())
{
    state_->lookup = processLookup ? std::move(processLookup) : queryProcess;
}

WindowsTrafficJournalProcessor::~WindowsTrafficJournalProcessor() = default;

std::optional<TrafficJournalEntry> WindowsTrafficJournalProcessor::observe(
    const WindowsTrafficJournalEvent& event, const WindowsTrafficJournalSession& session)
{
    const auto engine = engineName(session.engine);
    if (engine.empty() || session.interfaceLuid == 0U || session.tunnelAddresses.empty()) return std::nullopt;
    if (const auto* dns = std::get_if<WindowsTrafficJournalDns>(&event)) {
        state_->observeDns(*dns, session);
        return std::nullopt;
    }

    auto flow = std::get<WindowsTrafficJournalFlow>(event);
    flow.source = normalizedAddress(flow.source);
    flow.destination = normalizedAddress(flow.destination);
    if (flow.unixMilliseconds <= 0 || flow.destinationPort == 0U ||
        unusableAddress(flow.source) || unusableAddress(flow.destination) ||
        isOwnedPid(session, flow.pid)) return std::nullopt;

    const auto tunnel = std::ranges::any_of(session.tunnelAddresses, [&](const auto& address) {
        return normalizedAddress(address) == flow.source;
    });
    if (!tunnel && (flow.pid == 0U || flow.pid == SystemProcessId) &&
        std::ranges::any_of(session.underlayEndpoints, [&](const auto& endpoint) {
            return endpoint.port == flow.destinationPort && normalizedAddress(endpoint.address) == flow.destination;
        })) return std::nullopt;

    if (flow.udp) {
        const UdpTuple tuple{flow.source, flow.destination, flow.sourcePort, flow.destinationPort};
        if (auto* previous = state_->udp.find(tuple); previous &&
            !expired(previous->time, flow.unixMilliseconds, WindowsJournalUdpIdleMilliseconds)) {
            state_->udp.touch(*previous, flow.unixMilliseconds);
            ++state_->suppressedUdpDatagrams;
            return std::nullopt;
        }
        state_->udp.put(tuple, true, flow.unixMilliseconds);
    }

    auto destination = formatDestination(flow.destination, flow.destinationPort);
    if (destination.empty()) return std::nullopt;
    auto process = state_->processFor(flow.pid, flow.unixMilliseconds);
    return TrafficJournalEntry{
        .unixMilliseconds = flow.unixMilliseconds,
        .network = flow.udp ? "udp" : "tcp",
        .destination = std::move(destination),
        .domain = state_->domainFor(flow, process.creationTime100ns),
        .rule = tunnel ? "tunnel" : "split",
        .outbound = tunnel ? "proxy" : "direct",
        .app = std::move(process.imageName),
        .engine = std::string(engine),
    };
}

void WindowsTrafficJournalProcessor::expire(const std::int64_t unixMilliseconds)
{
    state_->udp.expire(unixMilliseconds, WindowsJournalUdpIdleMilliseconds);
    state_->dns.expire(unixMilliseconds, WindowsJournalDnsCacheMilliseconds);
    state_->apps.expire(unixMilliseconds, WindowsJournalAppCacheMilliseconds);
}

WindowsTrafficJournalProcessorStats WindowsTrafficJournalProcessor::stats() const noexcept
{
    return {state_->udp.size(), state_->dns.size(), state_->apps.size(), state_->suppressedUdpDatagrams,
        state_->udp.evictions, state_->dns.evictions, state_->apps.evictions};
}

} // namespace devour::agent

#endif
