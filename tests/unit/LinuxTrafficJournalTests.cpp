#include "agent/linux/LinuxTrafficJournal.h"

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#else
#include <sys/resource.h>
#include <time.h>
#endif

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <stdexcept>
#include <thread>

namespace {

using namespace devour::agent;
using namespace std::chrono_literals;
using Bytes = std::vector<std::uint8_t>;

void check(bool condition, const char* detail)
{
    if (!condition) throw std::runtime_error(detail);
}

template<class T>
void host(Bytes& bytes, const std::size_t offset, const T value)
{
    std::memcpy(bytes.data() + offset, &value, sizeof(value));
}

void write16(Bytes& bytes, const std::size_t offset, const std::uint16_t value)
{
    bytes[offset] = static_cast<std::uint8_t>(value >> 8U);
    bytes[offset + 1U] = static_cast<std::uint8_t>(value);
}

void push16(Bytes& bytes, const std::uint16_t word)
{
    bytes.resize(bytes.size() + 2U);
    write16(bytes, bytes.size() - 2U, word);
}

Bytes word32(const std::uint32_t value)
{
    Bytes result;
    push16(result, static_cast<std::uint16_t>(value >> 16U));
    push16(result, static_cast<std::uint16_t>(value));
    return result;
}

void attribute(Bytes& bytes, const std::uint16_t type, const Bytes& payload)
{
    const auto pos = bytes.size();
    bytes.resize(pos + ((payload.size() + 7U) & ~std::size_t{3U}));
    host(bytes, pos, static_cast<std::uint16_t>(payload.size() + 4U));
    host(bytes, pos + 2U, type);
    std::ranges::copy(payload, bytes.begin() + static_cast<std::ptrdiff_t>(pos + 4U));
}

Bytes packet(const bool ipv6, const bool tcp, const bool dns, const Bytes& content)
{
    const std::size_t ip = ipv6 ? 48U : 20U; // v6 destination-options header.
    Bytes bytes(ip + (tcp ? 20U : 8U));
    bytes[0] = ipv6 ? 0x60U : 0x45U;
    const auto protocol = static_cast<std::uint8_t>(tcp ? 6U : 17U);
    if (ipv6) {
        bytes[6] = 60U;
        bytes[8] = bytes[24] = 0x20U;
        bytes[9] = bytes[25] = 0x01U;
        bytes[10] = bytes[26] = 0x0dU;
        bytes[11] = bytes[27] = 0xb8U;
        bytes[23] = 1U;
        bytes[39] = 2U;
        bytes[40] = protocol;
    } else {
        bytes[9] = protocol;
        bytes[12] = 192U;
        bytes[13] = 0U;
        bytes[14] = 2U;
        bytes[15] = 4U;
        bytes[16] = 203U;
        bytes[17] = 0U;
        bytes[18] = 113U;
        bytes[19] = 9U;
    }
    write16(bytes, ip, dns ? 53U : 44444U);
    write16(bytes, ip + 2U, dns ? 53000U : 443U);
    if (tcp) {
        bytes[ip + 7U] = 23U;
        bytes[ip + 12U] = 0x50U;
        bytes[ip + 13U] = dns ? 0x18U : 0x02U;
    } else {
        write16(bytes, ip + 4U, static_cast<std::uint16_t>(8U + content.size()));
    }
    bytes.insert(bytes.end(), content.begin(), content.end());
    write16(bytes, ipv6 ? 4U : 2U, static_cast<std::uint16_t>(bytes.size() - (ipv6 ? 40U : 0U)));
    return bytes;
}

Bytes datagram(const bool ipv6 = false, const bool tcp = false, const bool dns = false,
    const Bytes& content = {}, const std::uint32_t sequence = 0U,
    const std::string_view customPrefix = {})
{
    Bytes bytes(20U);
    host(bytes, 4U, std::uint16_t{0x400U});
    bytes[16] = ipv6 ? 10U : 2U;
    write16(bytes, 18U, dns ? LinuxJournalDnsGroup : LinuxJournalFlowGroup);
    attribute(bytes, 1U, {0U, 0U, static_cast<std::uint8_t>(dns ? 1U : 3U), 0U});
    attribute(bytes, 2U, word32(0x1264U));
    attribute(bytes, 5U, word32(7U));
    attribute(bytes, 11U, word32(1001U));
    attribute(bytes, 12U, word32(sequence));
    const auto prefix = customPrefix.empty() ? (dns ? "devour-journal-dns" : "devour-journal-flow") : customPrefix;
    Bytes name(prefix.begin(), prefix.end());
    name.push_back(0);
    attribute(bytes, 10U, name);
    attribute(bytes, 9U, packet(ipv6, tcp, dns, content));
    host(bytes, 0U, static_cast<std::uint32_t>(bytes.size()));
    return bytes;
}

WireGuardIpAddress ip4(const std::uint8_t a, const std::uint8_t b, const std::uint8_t c, const std::uint8_t d)
{
    return {WireGuardAddressFamily::Ipv4, {a, b, c, d}};
}

LinuxJournalSession session(const ProtocolEngineKind engine = ProtocolEngineKind::WireGuard)
{
    return {engine, 1U, 7U, 1U, 80U, 0U,
        LinuxJournalUnderlay{{ip4(198U, 51U, 100U, 10U), 51820U}, 0xd101U, 81U, false}, 1001U};
}

void append(Bytes& data, const Bytes& more) { data.insert(data.end(), more.begin(), more.end()); }

Bytes dnsFixture(const std::uint8_t third = 113U, const std::uint8_t fourth = 9U)
{
    Bytes data{
        0x41U, 0x21U, 0x81U, 0x80U, 0U, 1U, 0U, 4U, 0U, 0U, 0U, 0U,
        3U, 'W', 'w', 'w', 7U, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0U, 0U, 255U, 0U, 1U,
    };
    const auto record = [&](const std::uint8_t owner, const std::uint16_t type,
                            const std::uint32_t ttl, const Bytes& payload) {
        append(data, {0xc0U, owner});
        push16(data, type);
        push16(data, 1U);
        append(data, word32(ttl));
        push16(data, static_cast<std::uint16_t>(payload.size()));
        append(data, payload);
    };
    auto target = static_cast<std::uint8_t>(data.size() + 12U);
    record(12U, 5U, 37U, {4U, 'e', 'd', 'g', 'e', 0xc0U, 16U});
    const auto final = static_cast<std::uint8_t>(data.size() + 12U);
    record(target, 5U, 990U, {3U, 'c', 'd', 'n', 0xc0U, 16U});
    record(final, 1U, 90U, {203U, 0U, third, fourth});
    record(final, 28U, 11U, {0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 2U});
    return data;
}

void decoding()
{
    auto batch = datagram();
    append(batch, datagram(true, true, false, {}, 1U));
    append(batch, datagram(false, false, true, dnsFixture()));
    append(batch, datagram(false, false, false, {}, 2U, "another-app"));
    unsigned count = 0U;
    const auto rejected = decodeLinuxJournalDatagram(batch, [&](const auto& row) {
        ++count;
        check(row.packet.uid == 1001U && row.packet.outputIndex == 7U && row.packet.mark == 0x1264U,
            "NFLOG scalar byte order");
        if (count == 1U) {
            check(!row.dns && !row.packet.tcp && row.packet.sourcePort == 44444U &&
                row.packet.destination == ip4(203U, 0U, 113U, 9U) && row.sequence == 0U,
                "IPv4 UDP and sequence");
        } else if (count == 2U) {
            check(row.packet.tcp && row.packet.destination.family == WireGuardAddressFamily::Ipv6 &&
                row.packet.destination.bytes.back() == 2U && row.packet.tcpSequence == 23U && row.sequence == 1U,
                "IPv6 TCP with extension header");
        } else {
            check(row.dns && row.prefix == "devour-journal-dns" && row.packet.sourcePort == 53U &&
                !row.payload.empty(), "DNS group and prefix");
        }
    });
    check(count == 3U && rejected == 0U, "NFLOG batch and foreign prefix");
    for (std::size_t length = 1; length < batch.size(); ++length) {
        static_cast<void>(decodeLinuxJournalDatagram(std::span(batch).first(length), [](const auto&) {}));
    }
    auto corrupt = datagram();
    host(corrupt, 20U, std::uint16_t{3U});
    check(decodeLinuxJournalDatagram(corrupt, [](const auto&) { check(false, "invalid attr accepted"); }) == 1U,
        "malformed attr rejected");
    const auto answers = decodeLinuxJournalDns(dnsFixture());
    check(answers.size() == 2U && answers.front().name == "www.example" &&
        answers.front().address == ip4(203U, 0U, 113U, 9U) && answers.front().ttlSeconds == 37U &&
        answers.back().address.family == WireGuardAddressFamily::Ipv6 && answers.back().ttlSeconds == 11U,
        "compressed multi-hop CNAME, A, AAAA and TTL minima");
    auto loop = dnsFixture();
    loop[12] = 0xc0U;
    loop[13] = 12U;
    check(decodeLinuxJournalDns(loop).empty(), "compression loop rejected");
    auto truncated = dnsFixture();
    truncated.pop_back();
    check(decodeLinuxJournalDns(truncated).empty(), "truncated answer rejected");
    auto zeroTtl = dnsFixture();
    zeroTtl[38U] = 0U;
    check(decodeLinuxJournalDns(zeroTtl).empty(), "zero TTL CNAME ignored");
}

LinuxJournalRecord flow()
{
    LinuxJournalRecord record{};
    record.packet.source = ip4(192U, 0U, 2U, 4U);
    record.packet.destination = ip4(203U, 0U, 113U, 9U);
    record.packet.sourcePort = 43321U;
    record.packet.destinationPort = 443U;
    record.packet.outputIndex = 7U;
    record.packet.uid = 1001U;
    return record;
}

void ownerUidControlsFlowsAndDnsHints()
{
    LinuxJournalProcessor processor(session());
    const auto dns = datagram(false, false, true, dnsFixture());
    static_cast<void>(decodeLinuxJournalDatagram(dns, [&](auto record) {
        record.packet.uid = 1002U;
        static_cast<void>(processor.observe(record, 5000, 1000));
        record.packet.uid.reset();
        static_cast<void>(processor.observe(record, 5000, 1000));
    }));
    auto foreign = flow();
    foreign.packet.uid = 1002U;
    check(!processor.observe(foreign, 5000, 1000), "foreign UID flow reached capture");
    const auto row = processor.observe(flow(), 5001, 1001);
    check(row && row->domain.empty(), "foreign or unknown UID DNS enriched an owner's flow");
}

class Apps final : public ILinuxJournalApps {
public:
    LinuxJournalSocketOwner owner{19U, 23U};
    LinuxJournalProcess image{23U, "browser"};
    std::uint64_t requestedStart{0U};
    unsigned socketCalls{0U};
    unsigned userCalls{0U};
    LinuxJournalSocketOwner socketOwner(const LinuxJournalPacket&, const LinuxJournalSession&) override
    {
        ++socketCalls;
        return owner;
    }
    std::optional<LinuxJournalProcess> process(std::uint32_t, const std::uint64_t cached) override
    {
        requestedStart = cached;
        return cached == image.startTime ? LinuxJournalProcess{cached, {}} : image;
    }
    std::string user(const std::uint32_t uid) override
    {
        ++userCalls;
        return uid == 1001U ? "alice" : "";
    }
};

void classificationAndEnrichment()
{
    auto record = flow();
    const auto binding = session();
    const auto route = [&] { return classifyLinuxJournalFlow(record.packet, binding); };
    check(route() == LinuxJournalRoute::Tunnel, "tunnel index");
    record.packet.outputIndex = 8U;
    check(route() == LinuxJournalRoute::Split, "other index");
    record.packet.outputIndex = 1U;
    check(route() == LinuxJournalRoute::Skip, "loopback index");
    record.packet.outputIndex = 0U;
    check(route() == LinuxJournalRoute::Skip, "missing output evidence");
    record.packet.outputIndex = 8U;
    record.packet.mark = binding.underlay->mark;
    check(route() == LinuxJournalRoute::Skip, "underlay mark");
    record.packet.mark = 0U;
    record.packet.destination = binding.underlay->endpoint.address;
    record.packet.destinationPort = binding.underlay->endpoint.port;
    check(route() == LinuxJournalRoute::Skip, "exact endpoint");
    record.packet.tcp = true;
    check(route() == LinuxJournalRoute::Split, "endpoint transport participates");
    record.packet.outputIndex = 7U;
    record.packet.tcp = false;
    check(route() == LinuxJournalRoute::Tunnel, "same destination through tunnel is user traffic");
    record.packet.uid = 0U;
    check(classifyLinuxJournalFlow(record.packet, binding, 81U) == LinuxJournalRoute::Skip &&
        classifyLinuxJournalFlow(record.packet, binding, 80U) == LinuxJournalRoute::Skip &&
        classifyLinuxJournalFlow(record.packet, binding, 82U) == LinuxJournalRoute::Tunnel,
        "engine and agent identity, independent root apps");
    record.packet.uid = 19U;
    check(classifyLinuxJournalFlow(record.packet, binding, 81U) == LinuxJournalRoute::Tunnel,
        "UID must agree with the owner evidence");
    record.packet.uid.reset();
    check(route() == LinuxJournalRoute::Skip, "only socket-originated output");
    for (const auto& [kind, label] : {
             std::pair{ProtocolEngineKind::WireGuard, "wireguard"},
             std::pair{ProtocolEngineKind::AmneziaWireGuard, "amneziawg"},
             std::pair{ProtocolEngineKind::Hysteria2, "hysteria2"},
             std::pair{ProtocolEngineKind::OpenVpn, "openvpn"}}) {
        LinuxJournalProcessor processor(session(kind));
        auto row = processor.observe(flow(), 5000, 1000);
        check(row && row->engine == label && row->outbound == "proxy" && row->rule == "tunnel", "engine vocabulary");
    }
    LinuxJournalProcessor xray(session(ProtocolEngineKind::XrayReality));
    auto ingress = xray.observe(flow(), 5000, 1000);
    check(ingress && ingress->engine == "xray" && ingress->rule == "engine-managed" &&
        ingress->outbound == "tunnel-ingress", "Xray needs UID-scoped tunnel ingress evidence without an outbound claim");
    TrafficJournal ingressJournal;
    ingressJournal.setEnabled(true);
    ingressJournal.setState(TrafficJournalState::Recording);
    ingressJournal.record(*ingress);
    const auto ingressSnapshot = decodeTrafficJournalCbor(encodeTrafficJournalCbor(ingressJournal.snapshot(0U, 5000)));
    check(ingressSnapshot && ingressSnapshot->entries.size() == 1U &&
        ingressSnapshot->entries.front().outbound == "tunnel-ingress", "Xray ingress evidence was lost on the wire");
    auto bypass = flow();
    bypass.packet.outputIndex = 8U;
    const auto direct = xray.observe(bypass, 5000, 1000);
    check(direct && direct->engine == "xray" && direct->rule == "split" && direct->outbound == "direct",
        "Xray bypass must reflect the actual non-tunnel interface");

    Apps apps;
    LinuxJournalProcessor processor(binding, &apps);
    Bytes framed;
    const auto dns = dnsFixture();
    push16(framed, static_cast<std::uint16_t>(dns.size()));
    append(framed, dns);
    const auto dnsBatch = datagram(true, true, true, framed);
    check(decodeLinuxJournalDatagram(dnsBatch, [&](const auto& dnsRecord) {
        check(!processor.observe(dnsRecord, 5000, 1000), "TCP DNS input is a hint only");
    }) == 0U, "TCP DNS decoding");
    LinuxJournalProcessor segmented(binding);
    const auto dnsStart = datagram(true, true, true, Bytes(framed.begin(), framed.begin() + 1));
    const auto dnsEnd = datagram(true, true, true, Bytes(framed.begin() + 1, framed.end()));
    check(decodeLinuxJournalDatagram(dnsStart, [&](const auto& part) {
        static_cast<void>(segmented.observe(part, 5000, 1000));
    }) == 0U && decodeLinuxJournalDatagram(dnsEnd, [&](auto part) {
        ++part.packet.tcpSequence;
        static_cast<void>(segmented.observe(part, 5001, 1001));
    }) == 0U, "split length-prefixed TCP DNS message decodes");
    const auto reconstructed = segmented.observe(flow(), 5002, 1002);
    check(reconstructed && reconstructed->domain == "www.example", "TCP reassembly across segments");
    record = flow();
    record.sequence = 10U;
    auto row = processor.observe(record, 5000, 1000);
    check(row && row->domain == "www.example" && row->app == "browser" && row->destination == "203.0.113.9:443",
        "DNS cache and app enrichment");
    record.sequence = 12U;
    check(!processor.observe(record, 5001, 1001) && processor.stats().duplicates == 1U &&
        processor.stats().sequenceGaps == 11U, "UDP dedup and sequence gaps");
    ++record.packet.sourcePort;
    row = processor.observe(record, 5200, 1200);
    check(row && row->app == "browser" && apps.requestedStart == 23U, "PID/start cache hit");
    apps.image = {77U, "other"};
    apps.owner.startTime = 77U;
    ++record.packet.sourcePort;
    row = processor.observe(record, 5400, 1400);
    check(row && row->app == "other" && apps.requestedStart == 23U, "PID reuse refreshes name");
    apps.owner.startTime = 78U;
    ++record.packet.sourcePort;
    row = processor.observe(record, 5401, 1401);
    check(row && row->app == "alice" && apps.socketCalls == 3U, "lookup budget and UID fallback");
    ++record.packet.sourcePort;
    row = processor.observe(record, 5600, 1600);
    check(row && row->app == "alice" && apps.userCalls == 1U, "racing PID reuse falls back to cached user");
    ++record.packet.sourcePort;
    row = processor.observe(record, 45000, 41000);
    check(row && row->domain.empty() && processor.stats().names == 0U, "DNS TTL expiry");
}

class Source final : public ILinuxJournalSource {
public:
    Bytes bytes = datagram();
    std::atomic_uint remaining{0U};
    std::atomic_int fatal{0};
    std::atomic_bool loss{false};
    int openError{0};
    unsigned opens{0U};
    unsigned closes{0U};

    int open() noexcept override { ++opens; return openError; }
    LinuxJournalRead read(std::span<std::uint8_t> target) noexcept override
    {
        if (const auto error = fatal.load(); error) return {.error = error};
        if (loss.exchange(false)) return {.loss = true};
        if (!remaining.load()) return {};
        --remaining;
        std::ranges::copy(bytes, target.begin());
        return {.bytes = bytes.size()};
    }
    void close() noexcept override { ++closes; }
};

template<class Predicate>
void eventually(const Predicate& predicate, const char* detail)
{
    const auto end = std::chrono::steady_clock::now() + 3s;
    while (!predicate() && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(5ms);
    check(predicate(), detail);
}

void lifecycle()
{
    constexpr std::string_view install =
        "create table inet devour_journal { comment \"devour-journal:v1\"; }\n"
        "add chain inet devour_journal output { type filter hook output priority 100; policy accept; }\n"
        "add chain inet devour_journal input { type filter hook input priority 100; policy accept; }\n"
        "add rule inet devour_journal output ct state new oifname != \"lo\" meta skuid 1001 "
        "meta l4proto { tcp, udp } meta oif 7 counter limit rate 200/second burst 100 packets "
        "log prefix \"devour-journal-flow\" group 42760 snaplen 256 queue-threshold 4 comment \"devour-journal:v1:tunnel\"\n"
        "add rule inet devour_journal output ct state new oifname != \"lo\" meta skuid 1001 "
        "meta l4proto { tcp, udp } meta oif != 7 counter limit rate 100/second burst 50 packets "
        "log prefix \"devour-journal-flow\" group 42760 snaplen 256 queue-threshold 4 comment \"devour-journal:v1:split\"\n"
        "add rule inet devour_journal input ct state established meta skuid 1001 meta l4proto { tcp, udp } th sport 53 "
        "counter limit rate 100/second burst 50 packets log prefix \"devour-journal-dns\" group 42761 snaplen 2048 queue-threshold 4"
        " comment \"devour-journal:v1:dns\"\n";
    check(linuxJournalInstallScript({7U, 1001U}) == install &&
        linuxJournalInstallScript({0U, 1001U}).empty() && linuxJournalInstallScript({7U, UINT32_MAX}).empty(),
        "exact tunnel and UID scoped nft script");
    bool exists = true;
    bool failCleanup = false;
    bool failInstall = false;
    unsigned installs = 0U;
    unsigned removes = 0U;
    TrafficJournal journal;
    auto native = std::make_unique<Source>();
    auto* source = native.get();
    LinuxJournalObserver observer(journal, [&](const std::optional<LinuxJournalCapture> capture) -> std::string {
        if (!capture) {
            ++removes;
            if (failCleanup) return "nftables unavailable";
            exists = false;
        } else {
            check(capture->tunnelIndex == 7U && capture->ownerUid == 1001U && !exists && source->opens > source->closes,
                "bind tunnel and owner UID before one atomic install");
            ++installs;
            if (failInstall) return "nftables journal transaction failed";
            exists = true;
        }
        return {};
    }, std::move(native));
    const auto snapshot = [&] { return journal.snapshot(0U, trafficJournalNowMilliseconds()); };
    const auto binding = session();
    check(observer.retire() && !exists && removes == 1U, "stale startup cleanup");
    observer.refresh(binding);
    check(snapshot().state == TrafficJournalState::Off && installs == 0U, "off leaves no table");
    journal.setEnabled(true);
    check(observer.retire(), "idle journal cleanup did not prove absence");
    check(snapshot().state == TrafficJournalState::NotConnected && installs == 0U, "idle opt-in");
    source->remaining.store(1U);
    observer.refresh(binding);
    observer.refresh(binding);
    check(snapshot().state == TrafficJournalState::Recording && exists && installs == 1U, "idempotent active refresh");
    eventually([&] { return snapshot().entries.size() == 1U; }, "reader to journal delivery");
    journal.setEnabled(false);
    observer.refresh(binding);
    check(!exists && source->closes == 1U && snapshot().entries.empty() &&
        snapshot().state == TrafficJournalState::Off, "disable closes, removes and clears");

    journal.setEnabled(true);
    source->openError = 16;
    observer.refresh(binding);
    check(!exists && snapshot().state == TrafficJournalState::Unavailable &&
        snapshot().error == "NFLOG netlink errno 16", "group bind failure in IPC");
    auto xray = session(ProtocolEngineKind::XrayReality);
    source->openError = 0;
    observer.refresh(xray);
    check(exists && snapshot().state == TrafficJournalState::Recording && source->opens == 3U,
        "Xray did not use the owner-scoped NFLOG source");
    failInstall = true;
    observer.refresh(binding);
    check(!exists && source->closes == 3U && snapshot().state == TrafficJournalState::Unavailable &&
        snapshot().error == "nftables journal transaction failed", "failed install closes source");
    failInstall = false;
    check(observer.retire(), "failed install left an unproven table");
    source->remaining.store(1400U);
    source->loss.store(true);
    observer.refresh(binding);
    eventually([&] { return observer.stats().queueDrops > 0U; }, "backpressure counts ring overflow");
    check(observer.stats().readerLossNotices == 1U, "native loss notice counted");
    source->fatal.store(5);
    eventually([&] {
        observer.refresh(binding);
        return snapshot().state == TrafficJournalState::Unavailable;
    }, "fatal receive tears down source");
    check(!exists && snapshot().error == "NFLOG netlink errno 5", "read failure cleanup and detail");
    source->fatal.store(0);
    check(observer.retire(), "fatal-read cleanup left an unproven table");
    check(snapshot().state == TrafficJournalState::NotConnected && snapshot().entries.empty(), "disconnect retires buffer");
    observer.refresh(binding);
    failCleanup = true;
    check(!observer.shutdown() && snapshot().state == TrafficJournalState::Off, "stop reports cleanup failure");
    failCleanup = false;
    check(observer.shutdown() && !exists && snapshot().entries.empty(), "stop retries remaining table cleanup");
    std::cout << "Burst overflow datagrams " << observer.stats().queueDrops << '\n';
}

double threadCpuMs()
{
#ifdef _WIN32
    FILETIME creation{}, exit{}, kernel{}, user{};
    if (!GetThreadTimes(GetCurrentThread(), &creation, &exit, &kernel, &user)) return 0;
    const auto ticks = [](const FILETIME& time) {
        return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32U) | time.dwLowDateTime;
    };
    return static_cast<double>(ticks(kernel) + ticks(user)) / 10000.0;
#else
    timespec used{};
    if (clock_gettime(CLOCK_THREAD_CPUTIME_ID, &used) != 0) return 0;
    return static_cast<double>(used.tv_sec) * 1000.0 + static_cast<double>(used.tv_nsec) / 1'000'000.0;
#endif
}

std::size_t peakWorkingSetKiB()
{
#ifdef _WIN32
    PROCESS_MEMORY_COUNTERS counters{};
    if (!K32GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters))) return 0U;
    return counters.PeakWorkingSetSize / 1024U;
#else
    rusage usage{};
    return getrusage(RUSAGE_SELF, &usage) == 0 ? static_cast<std::size_t>(usage.ru_maxrss) : 0U;
#endif
}

void pressure()
{
    LinuxJournalProcessor processor(session());
    auto bytes = datagram();
    auto dnsRecord = LinuxJournalRecord{.dns = true};
    dnsRecord.packet.uid = 1001U;
    for (unsigned i = 0U; i < 2300U; ++i) {
        const auto payload = dnsFixture(static_cast<std::uint8_t>(i >> 8U), static_cast<std::uint8_t>(i));
        dnsRecord.payload = payload;
        static_cast<void>(processor.observe(dnsRecord, 1000, 1000));
    }
    check(processor.stats().names == LinuxJournalDnsCapacity, "DNS cache hard bound");
    const auto begin = std::chrono::steady_clock::now();
    const auto cpuStart = threadCpuMs();
    unsigned entries = 0U;
    for (unsigned i = 0U; i < 100000U; ++i) {
        const auto rejected = decodeLinuxJournalDatagram(bytes, [&](LinuxJournalRecord record) {
            record.packet.sourcePort = static_cast<std::uint16_t>(1U + i % 65000U);
            if (processor.observe(record, 1001, 1001)) ++entries;
        });
        check(rejected == 0U, "pressure record decodes");
    }
    const auto wallMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - begin);
    check(processor.stats().flows == LinuxJournalFlowCapacity && entries == 100000U, "flow cache and evictions");
    processor.expire(40'001);
    check(processor.stats().flows == 0U, "idle flow metadata expires without a new packet");
    std::cout << "100000 NFLOG decode + classify iterations, wall ms " << wallMs.count()
              << ", thread CPU ms " << threadCpuMs() - cpuStart
              << ", peak working set KiB " << peakWorkingSetKiB() << '\n';

    Apps apps;
    LinuxJournalProcessor identities(session(), &apps);
    auto record = flow();
    for (unsigned i = 0U; i < 300U; ++i) {
        record.packet.sourcePort = static_cast<std::uint16_t>(10000U + i);
        apps.owner.pid = 100000U + i;
        static_cast<void>(identities.observe(record, 1000, 1000 + 125LL * i));
    }
    check(identities.stats().apps == LinuxJournalAppCapacity && apps.userCalls == 0U, "process cache hard bound");
    apps.owner = {};
    for (unsigned i = 0U; i < 300U; ++i) {
        record.packet.sourcePort = static_cast<std::uint16_t>(20000U + i);
        static_cast<void>(identities.observe(record, 1000, 40'000 + 125LL * i));
    }
    check(identities.stats().users == 1U && apps.userCalls == 1U, "UID fallback caches only the owner");
    identities.expire(200'000);
    check(identities.stats().apps == 0U && identities.stats().users == 0U, "identity cache expiry");
}

} // namespace

int main()
{
    try {
        decoding();
        classificationAndEnrichment();
        ownerUidControlsFlowsAndDnsHints();
        lifecycle();
        pressure();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
