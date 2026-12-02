#include "agent/linux/LinuxTrafficJournal.h"
#include "agent/linux/LinuxNftablesGuardHandover.h"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include <algorithm>
#include <list>
#include <map>
#include <tuple>

namespace devour::agent {
namespace {

using AddressKey = std::pair<WireGuardAddressFamily, std::array<std::uint8_t, 16U>>;
using FlowKey = std::tuple<AddressKey, AddressKey, std::uint16_t, std::uint16_t,
    std::uint32_t, std::uint32_t, bool>;
using DnsStreamKey = std::tuple<AddressKey, AddressKey, std::uint16_t, std::uint16_t>;

AddressKey key(const WireGuardIpAddress& address) { return {address.family, address.bytes}; }

bool loopback(const WireGuardIpAddress& address) noexcept
{
    const auto& bytes = address.bytes;
    if (address.family == WireGuardAddressFamily::Ipv4) return bytes[0] == 127U;
    return bytes.back() == 1U && std::all_of(bytes.begin(), bytes.end() - 1, [](auto value) {
        return value == 0U;
    });
}

std::string destinationText(const LinuxJournalPacket& packet)
{
    std::array<char, INET6_ADDRSTRLEN> text{};
    const bool ipv6 = packet.destination.family == WireGuardAddressFamily::Ipv6;
    auto bytes = packet.destination.bytes;
#ifdef _WIN32
    const auto* result = InetNtopA(ipv6 ? AF_INET6 : AF_INET, bytes.data(), text.data(), text.size());
#else
    const auto* result = inet_ntop(ipv6 ? AF_INET6 : AF_INET, bytes.data(), text.data(), text.size());
#endif
    if (!result) return {};
    return (ipv6 ? "[" + std::string(result) + "]" : std::string(result)) +
        ":" + std::to_string(packet.destinationPort);
}

std::string engineName(const ProtocolEngineKind engine)
{
    switch (engine) {
    case ProtocolEngineKind::WireGuard: return "wireguard";
    case ProtocolEngineKind::AmneziaWireGuard: return "amneziawg";
    case ProtocolEngineKind::Hysteria2: return "hysteria2";
    case ProtocolEngineKind::OpenVpn: return "openvpn";
    case ProtocolEngineKind::XrayReality: return "xray";
    }
    return {};
}

template<class Key, class Value, std::size_t Capacity>
class Cache {
    using Node = std::pair<Key, Value>;
    using Iterator = typename std::list<Node>::iterator;
public:
    Value* find(const Key& key)
    {
        const auto found = index_.find(key);
        if (found == index_.end()) return nullptr;
        order_.splice(order_.begin(), order_, found->second);
        return &found->second->second;
    }

    void put(const Key& key, Value value)
    {
        if (auto* previous = find(key)) {
            *previous = std::move(value);
            return;
        }
        if (order_.size() == Capacity) {
            index_.erase(order_.back().first);
            order_.pop_back();
        }
        order_.emplace_front(key, std::move(value));
        index_.emplace(key, order_.begin());
    }

    template<class Predicate>
    void expire(Predicate expired)
    {
        for (auto it = order_.begin(); it != order_.end();) {
            if (expired(it->second)) {
                index_.erase(it->first);
                it = order_.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::size_t size() const noexcept { return order_.size(); }

    void erase(const Key& key)
    {
        const auto found = index_.find(key);
        if (found == index_.end()) return;
        order_.erase(found->second);
        index_.erase(found);
    }

private:
    std::list<Node> order_;
    std::map<Key, Iterator> index_;
};

struct TimedName {
    std::string name;
    std::int64_t expires;
};

struct TimedProcess {
    LinuxJournalProcess process;
    std::int64_t expires;
};

struct PartialTcpDns {
    std::array<std::uint8_t, LinuxJournalDnsSnaplen> bytes;
    std::size_t size{0U};
    std::uint32_t nextSequence{0U};
    std::int64_t expires{0};
};

constexpr std::int64_t IdentityCacheMilliseconds = 120'000;

} // namespace

LinuxJournalRoute classifyLinuxJournalFlow(const LinuxJournalPacket& packet,
    const LinuxJournalSession& session, const std::uint32_t pid) noexcept
{
    const auto& underlay = session.underlay;
    if (!packet.uid ||
        packet.outputIndex == 0U || packet.outputIndex == session.loopbackIndex ||
        loopback(packet.source) || loopback(packet.destination) ||
        (pid != 0U && *packet.uid == session.agentUid &&
            (pid == session.agentPid || (underlay && pid == underlay->enginePid)))) {
        return LinuxJournalRoute::Skip;
    }
    if (packet.outputIndex == session.tunnelIndex) return LinuxJournalRoute::Tunnel;
    if (underlay && ((underlay->mark != 0U && packet.mark == underlay->mark) ||
        (packet.tcp == underlay->tcp && packet.destination == underlay->endpoint.address &&
            packet.destinationPort == underlay->endpoint.port))) return LinuxJournalRoute::Skip;
    return LinuxJournalRoute::Split;
}

std::string linuxJournalInstallScript(const LinuxJournalCapture capture)
{
    if (capture.tunnelIndex == 0U || capture.ownerUid == UINT32_MAX) return {};
    const std::string index = std::to_string(capture.tunnelIndex);
    const std::string scopedUid = "meta skuid " + std::to_string(capture.ownerUid) + ' ';
    const std::string marker(LinuxNftablesJournalMarker);
    return "create table inet devour_journal { comment \"" + marker + "\"; }\n"
           "add chain inet devour_journal output { type filter hook output priority 100; policy accept; }\n"
           "add chain inet devour_journal input { type filter hook input priority 100; policy accept; }\n"
           "add rule inet devour_journal output ct state new oifname != \"lo\" " + scopedUid +
           "meta l4proto { tcp, udp } meta oif " + index +
           " counter limit rate 200/second burst 100 packets log prefix \"devour-journal-flow\" group 42760 snaplen 256 queue-threshold 4"
           " comment \"" + marker + ":tunnel\"\n"
           "add rule inet devour_journal output ct state new oifname != \"lo\" " + scopedUid +
           "meta l4proto { tcp, udp } meta oif != " + index +
           " counter limit rate 100/second burst 50 packets log prefix \"devour-journal-flow\" group 42760 snaplen 256 queue-threshold 4"
           " comment \"" + marker + ":split\"\n"
           "add rule inet devour_journal input ct state established " + scopedUid + "meta l4proto { tcp, udp } th sport 53 "
           "counter limit rate 100/second burst 50 packets log prefix \"devour-journal-dns\" group 42761 snaplen 2048 queue-threshold 4"
           " comment \"" + marker + ":dns\"\n";
}

struct LinuxJournalProcessor::State {
    LinuxJournalSession session;
    ILinuxJournalApps* appsApi;
    Cache<FlowKey, std::int64_t, LinuxJournalFlowCapacity> flows;
    Cache<AddressKey, TimedName, LinuxJournalDnsCapacity> names;
    Cache<DnsStreamKey, PartialTcpDns, LinuxJournalTcpDnsCapacity> dnsStreams;
    Cache<std::uint32_t, TimedProcess, LinuxJournalAppCapacity> apps;
    Cache<std::uint32_t, TimedName, LinuxJournalAppCapacity> users;
    std::array<std::optional<std::uint32_t>, 2U> sequence;
    std::int64_t nextSocketLookup{0};
    std::int64_t nextUserLookup{0};
    std::int64_t nextExpiry{0};
    std::uint64_t duplicates{0U};
    std::uint64_t sequenceGaps{0U};

    State(LinuxJournalSession value, ILinuxJournalApps* api) : session(std::move(value)), appsApi(api) {}

    void trackSequence(const LinuxJournalRecord& record)
    {
        if (!record.sequence) return;
        auto& previous = sequence[record.dns ? 1U : 0U];
        if (previous) {
            const auto difference = *record.sequence - *previous;
            if (difference == 0U || difference > 0x7fffffffU) return;
            sequenceGaps += difference - 1U;
        } else if (*record.sequence < 0x80000000U) {
            sequenceGaps += *record.sequence;
        }
        previous = record.sequence;
    }

    void expire(const std::int64_t now)
    {
        if (now < nextExpiry) return;
        nextExpiry = now + 1000;
        flows.expire([now](const auto expires) { return expires <= now; });
        names.expire([now](const auto& value) { return value.expires <= now; });
        dnsStreams.expire([now](const auto& value) { return value.expires <= now; });
        apps.expire([now](const auto& value) { return value.expires <= now; });
        users.expire([now](const auto& value) { return value.expires <= now; });
    }

    void dns(const LinuxJournalRecord& record, const std::int64_t now)
    {
        const auto add = [&](const auto bytes) {
            for (auto& answer : decodeLinuxJournalDns(bytes)) {
                names.put(key(answer.address), {std::move(answer.name), now + 1000LL * answer.ttlSeconds});
            }
        };
        auto bytes = record.payload;
        if (bytes.size() > LinuxJournalDnsSnaplen) return;
        if (!record.packet.tcp) {
            add(bytes);
            return;
        }
        const auto& packet = record.packet;
        const DnsStreamKey stream{key(packet.source), key(packet.destination),
            packet.sourcePort, packet.destinationPort};
        const bool terminal = (packet.tcpFlags & 0x05U) != 0U; // FIN or RST.
        if (bytes.empty()) {
            if (terminal) dnsStreams.erase(stream);
            return;
        }
        const auto firstSequence = packet.tcpSequence + ((packet.tcpFlags & 0x02U) != 0U ? 1U : 0U);
        const auto nextSequence = firstSequence + static_cast<std::uint32_t>(bytes.size());
        std::array<std::uint8_t, 2U * LinuxJournalDnsSnaplen> joined;
        if (const auto* partial = dnsStreams.find(stream); partial && partial->expires > now) {
            const auto overlap = partial->nextSequence - firstSequence;
            if (overlap <= LinuxJournalDnsSnaplen && overlap >= bytes.size()) return;
            if (overlap > LinuxJournalDnsSnaplen) {
                dnsStreams.erase(stream);
                return; // A missing segment leaves the next frame boundary unknown.
            }
            const auto novel = bytes.subspan(overlap);
            if (partial->size + novel.size() > joined.size()) return;
            std::copy_n(partial->bytes.begin(), partial->size, joined.begin());
            std::ranges::copy(novel, joined.begin() + static_cast<std::ptrdiff_t>(partial->size));
            bytes = std::span(joined).first(partial->size + novel.size());
        }
        dnsStreams.erase(stream);
        // The length excludes the two-byte prefix. Process complete replies
        // and retain a bounded in-order tail for the next segment.
        while (bytes.size() >= 2U) {
            const auto length = (static_cast<std::size_t>(bytes[0]) << 8U) | bytes[1];
            if (length < 12U || length > LinuxJournalDnsSnaplen - 2U) return;
            if (bytes.size() < length + 2U) break;
            add(bytes.subspan(2U, length));
            bytes = bytes.subspan(length + 2U);
        }
        if (!bytes.empty() && !terminal && !record.payloadTruncated) {
            PartialTcpDns partial{};
            std::ranges::copy(bytes, partial.bytes.begin());
            partial.size = bytes.size();
            partial.nextSequence = nextSequence;
            partial.expires = now + 5000;
            dnsStreams.put(stream, std::move(partial));
        }
    }

    std::string app(const LinuxJournalSocketOwner owner, const std::uint32_t uid, const std::int64_t now)
    {
        if (!appsApi) return {};
        if (owner.pid != 0U && owner.startTime != 0U) {
            const auto* cached = apps.find(owner.pid);
            const auto cachedStart = cached && cached->expires > now ? cached->process.startTime : 0U;
            if (auto process = appsApi->process(owner.pid, cachedStart);
                process && process->startTime == owner.startTime) {
                if (cachedStart == process->startTime) return cached->process.basename;
                if (isValidTrafficJournalApp(process->basename) && !process->basename.empty()) {
                    auto basename = process->basename;
                    apps.put(owner.pid, {std::move(*process), now + IdentityCacheMilliseconds});
                    return basename;
                }
            }
        }
        if (const auto* user = users.find(uid); user && user->expires > now) return user->name;
        if (now < nextUserLookup) return {};
        nextUserLookup = now + 125;
        auto name = appsApi->user(uid);
        if (!isValidTrafficJournalApp(name)) name.clear();
        users.put(uid, {name, now + IdentityCacheMilliseconds});
        return name;
    }
};

LinuxJournalProcessor::LinuxJournalProcessor(LinuxJournalSession session, ILinuxJournalApps* apps)
    : state_(std::make_unique<State>(std::move(session), apps)) {}
LinuxJournalProcessor::~LinuxJournalProcessor() = default;

std::optional<TrafficJournalEntry> LinuxJournalProcessor::observe(const LinuxJournalRecord& record,
    const std::int64_t unixMs, const std::int64_t now)
{
    auto& state = *state_;
    state.trackSequence(record);
    state.expire(now);
    // Unknown UID includes DNS replies handled by a shared system resolver.
    // Do not let their names or destination tuples enter the owner's caches.
    if (!state.session.ownerUid || record.packet.uid != state.session.ownerUid) return std::nullopt;
    if (record.dns) {
        state.dns(record, now);
        return std::nullopt;
    }
    const auto& packet = record.packet;
    const auto route = classifyLinuxJournalFlow(packet, state.session);
    if (route == LinuxJournalRoute::Skip) return std::nullopt;
    const FlowKey flow{key(packet.source), key(packet.destination), packet.sourcePort,
        packet.destinationPort, packet.outputIndex, packet.tcpSequence, packet.tcp};
    const auto* previous = state.flows.find(flow);
    const bool duplicate = previous && *previous > now;
    state.flows.put(flow, now + (packet.tcp ? 120'000 : 30'000));
    if (duplicate) {
        ++state.duplicates;
        return std::nullopt;
    }
    LinuxJournalSocketOwner owner;
    if (state.appsApi && now >= state.nextSocketLookup) {
        state.nextSocketLookup = now + 125;
        owner = state.appsApi->socketOwner(packet, state.session);
    }
    if (classifyLinuxJournalFlow(packet, state.session, owner.pid) == LinuxJournalRoute::Skip) return std::nullopt;
    const auto* domain = state.names.find(key(packet.destination));
    // A packet delivered to Xray's TUN can later be proxied, sent direct, or
    // blocked by an in-engine selector. Its socket UID proves ingress only.
    const bool engineManaged = route == LinuxJournalRoute::Tunnel && state.session.engine == ProtocolEngineKind::XrayReality;
    return TrafficJournalEntry{
        .unixMilliseconds = unixMs,
        .network = packet.tcp ? "tcp" : "udp",
        .destination = destinationText(packet),
        .domain = domain && domain->expires > now ? domain->name : std::string{},
        .rule = engineManaged ? "engine-managed" : route == LinuxJournalRoute::Tunnel ? "tunnel" : "split",
        .outbound = engineManaged ? "tunnel-ingress" : route == LinuxJournalRoute::Tunnel ? "proxy" : "direct",
        .app = state.app(owner, *packet.uid, now),
        .engine = engineName(state.session.engine),
    };
}

LinuxJournalProcessorStats LinuxJournalProcessor::stats() const noexcept
{
    const auto& state = *state_;
    return {state.flows.size(), state.names.size(), state.apps.size(), state.users.size(),
        state.duplicates, state.sequenceGaps};
}

void LinuxJournalProcessor::expire(const std::int64_t monotonicMs)
{
    state_->expire(monotonicMs);
}

} // namespace devour::agent
