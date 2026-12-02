#include "agent/windows/WindowsTrafficJournalProcessor.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string_view>

namespace {

using namespace devour::agent;

constexpr std::int64_t EventTime = 1'000'000;
constexpr std::uint32_t AppPid = 201U;

void expect(const bool passed, const std::string_view message)
{
    if (!passed) throw std::runtime_error(std::string(message));
}

[[nodiscard]] WireGuardIpAddress ip(const char* text)
{
    WireGuardIpAddress address;
    if (InetPtonA(AF_INET, text, address.bytes.data()) == 1) return address;
    address.family = WireGuardAddressFamily::Ipv6;
    expect(InetPtonA(AF_INET6, text, address.bytes.data()) == 1, "bad fixture address");
    return address;
}

[[nodiscard]] std::uint64_t processTime(const std::int64_t milliseconds)
{
    return (11'644'473'600'000ULL + static_cast<std::uint64_t>(milliseconds)) * 10'000ULL;
}

[[nodiscard]] WindowsTrafficJournalSession session()
{
    return {
        .engine = ProtocolEngineKind::WireGuard,
        .interfaceLuid = 42U,
        .tunnelAddresses = {ip("10.5.6.7"), ip("2001:db8:1::3")},
        .underlayEndpoints = {{ip("192.0.2.45"), 51820U}},
        .ownProcessIds = {441U, 442U},
    };
}

[[nodiscard]] WindowsTrafficJournalFlow flow()
{
    return {
        .source = ip("10.5.6.7"), .destination = ip("203.0.113.5"),
        .sourcePort = 44009U, .destinationPort = 443U, .pid = AppPid,
        .udp = false, .unixMilliseconds = EventTime,
    };
}

[[nodiscard]] std::optional<WindowsTrafficJournalProcess> noProcess(std::uint32_t, std::uint64_t)
{
    return std::nullopt;
}

void flowClassification()
{
    WindowsTrafficJournalProcessor processor(noProcess);
    auto active = session();
    auto packet = flow();
    const auto tunneled = processor.observe(packet, active);
    expect(tunneled && tunneled->outbound == "proxy" && tunneled->rule == "tunnel" &&
        tunneled->network == "tcp" && tunneled->destination == "203.0.113.5:443" &&
        tunneled->engine == "wireguard", "tunnel source did not produce a WireGuard proxy row");

    active.engine = ProtocolEngineKind::AmneziaWireGuard;
    packet.source = ip("192.0.2.6");
    const auto split = processor.observe(packet, active);
    expect(split && split->outbound == "direct" && split->rule == "split" &&
        split->engine == "amneziawg", "non-tunnel source did not produce an AWG split row");

    active.engine = ProtocolEngineKind::Hysteria2;
    packet.source = ip("2001:db8:1::3");
    packet.destination = ip("2001:db8:2::4");
    packet.udp = true;
    const auto v6 = processor.observe(packet, active);
    expect(v6 && v6->outbound == "proxy" && v6->destination == "[2001:db8:2::4]:443" &&
        v6->engine == "hysteria2" && v6->network == "udp", "IPv6 UDP tunnel row did not round trip");

    active.engine = ProtocolEngineKind::OpenVpn;
    packet.source = ip("::ffff:10.5.6.7");
    packet.destination = ip("::ffff:203.0.113.5");
    const auto mapped = processor.observe(packet, active);
    expect(mapped && mapped->outbound == "proxy" && mapped->destination == "203.0.113.5:443" &&
        mapped->engine == "openvpn", "IPv4-mapped IPv6 was not normalized");

    packet = flow();
    packet.source = ip("127.12.3.4");
    expect(!processor.observe(packet, active), "IPv4 loopback source was recorded");
    packet.source = ip("2001:db8:1::3");
    packet.destination = ip("::1");
    expect(!processor.observe(packet, active), "IPv6 loopback destination was recorded");
    packet.destination = ip("::ffff:127.0.0.1");
    expect(!processor.observe(packet, active), "IPv4-mapped loopback destination was recorded");
    packet = flow();
    packet.pid = active.ownProcessIds.front();
    expect(!processor.observe(packet, active), "agent-owned flow was recorded");

    active.engine = ProtocolEngineKind::WireGuard;
    packet.pid = 4U;
    packet.source = ip("192.0.2.6");
    packet.destination = active.underlayEndpoints.front().address;
    packet.destinationPort = active.underlayEndpoints.front().port;
    packet.udp = true;
    expect(!processor.observe(packet, active), "kernel traffic to the VPN endpoint was recorded");
    packet.pid = AppPid;
    expect(processor.observe(packet, active).has_value(), "other app was hidden by matching destination alone");
    packet = flow();
    active.engine = ProtocolEngineKind::XrayReality;
    expect(!processor.observe(packet, active), "ETW duplicated Xray source");
    active.engine = ProtocolEngineKind::WireGuard;
    active.tunnelAddresses.clear();
    expect(!processor.observe(packet, active), "missing adapter evidence was classified as split");
}

void udpIdleAndCapacity()
{
    WindowsTrafficJournalProcessor processor(noProcess);
    const auto active = session();
    auto packet = flow();
    packet.udp = true;
    expect(processor.observe(packet, active).has_value(), "first UDP datagram missing");
    packet.unixMilliseconds += WindowsJournalUdpIdleMilliseconds - 1;
    expect(!processor.observe(packet, active), "second UDP datagram made a duplicate row");
    packet.unixMilliseconds += WindowsJournalUdpIdleMilliseconds - 1;
    expect(!processor.observe(packet, active), "active UDP flow expired while in use");
    packet.unixMilliseconds += WindowsJournalUdpIdleMilliseconds;
    expect(processor.observe(packet, active).has_value(), "UDP flow did not expire after the idle interval");
    processor.expire(packet.unixMilliseconds + WindowsJournalUdpIdleMilliseconds);
    expect(processor.stats().udpFlows == 0U && processor.stats().suppressedUdpDatagrams == 2U,
        "UDP expiration or dedupe statistics failed");

    for (std::size_t index = 0; index < MaximumWindowsJournalUdpFlows; ++index) {
        packet.sourcePort = static_cast<std::uint16_t>(1000U + index);
        expect(processor.observe(packet, active).has_value(), "distinct source port was deduplicated");
    }
    packet.sourcePort = 1000U;
    expect(!processor.observe(packet, active), "touch of the oldest tuple missed");
    packet.sourcePort = 6000U;
    expect(processor.observe(packet, active).has_value(), "UDP capacity did not permit LRU replacement");
    packet.sourcePort = 1000U;
    expect(!processor.observe(packet, active), "recently accessed UDP tuple was evicted");
    const auto stats = processor.stats();
    expect(stats.udpFlows == MaximumWindowsJournalUdpFlows && stats.udpEvictions == 1U,
        "UDP bounds or eviction count incorrect");
    packet.sourcePort = 1001U;
    expect(processor.observe(packet, active).has_value(), "least recently used UDP tuple survived capacity eviction");
}

void dnsAnswersAndExpiry()
{
    WindowsTrafficJournalProcessor processor(noProcess);
    const auto active = session();
    const WindowsTrafficJournalDns answers{
        .queryName = "Example.Test.",
        .results = "type: 5 first.test; type: 5 final.test; 203.0.113.5; ::ffff:203.0.113.6; 2001:db8:2::4; ",
        .pid = AppPid,
        .unixMilliseconds = EventTime,
    };
    expect(!processor.observe(answers, active), "DNS completion generated a connection row");
    auto packet = flow();
    for (const auto* answer : {"203.0.113.5", "203.0.113.6", "2001:db8:2::4"}) {
        packet.destination = ip(answer);
        const auto row = processor.observe(packet, active);
        expect(row && row->domain == "example.test", "DNS address did not inherit the initial CNAME query name");
    }
    packet.pid = AppPid + 1U;
    expect(processor.observe(packet, active)->domain.empty(), "unrelated PID inherited a DNS result");
    packet.pid = AppPid;
    --packet.unixMilliseconds;
    expect(processor.observe(packet, active)->domain.empty(), "an earlier connection received a later DNS answer");
    packet.unixMilliseconds = EventTime + WindowsJournalDnsCacheMilliseconds - 1;
    expect(processor.observe(packet, active)->domain == "example.test", "unexpired DNS answer was lost");
    packet.unixMilliseconds++;
    expect(processor.observe(packet, active)->domain.empty(), "DNS association survived TTL");
    processor.expire(packet.unixMilliseconds);
    expect(processor.stats().dnsAnswers == 0U, "idle DNS cache did not physically expire");

    auto unique = answers;
    unique.results = "203.0.113.5;";
    for (std::size_t index = 0; index <= MaximumWindowsJournalDnsAnswers; ++index) {
        unique.pid = AppPid + static_cast<std::uint32_t>(index) + 2000U;
        expect(!processor.observe(unique, active), "DNS completion generated a row at capacity");
    }
    expect(processor.stats().dnsAnswers == MaximumWindowsJournalDnsAnswers &&
        processor.stats().dnsEvictions == 1U, "DNS capacity or eviction count incorrect");
    packet.destination = ip("203.0.113.5");
    packet.unixMilliseconds = EventTime;
    packet.pid = AppPid + 2000U;
    expect(processor.observe(packet, active)->domain.empty(), "first DNS answer survived capacity eviction");
    packet.pid = unique.pid;
    expect(processor.observe(packet, active)->domain == "example.test", "new DNS answer missing at capacity");
}

void pidCacheIdentity()
{
    auto creation = processTime(EventTime - 1000);
    std::string image = "Example App.exe";
    std::uint32_t nameReads = 0U;
    WindowsTrafficJournalProcessor processor([&](const auto, const auto cached) {
        if (cached == creation) return WindowsTrafficJournalProcess{creation, {}};
        ++nameReads;
        return WindowsTrafficJournalProcess{creation, image};
    });
    const auto active = session();
    auto packet = flow();
    expect(processor.observe(packet, active)->app == "Example App.exe", "first PID lookup lost basename");
    expect(processor.observe(packet, active)->app == "Example App.exe" && nameReads == 1U,
        "matching PID and start time missed app cache");
    const WindowsTrafficJournalDns answer{
        .queryName = "old.example", .results = "203.0.113.5;", .pid = AppPid, .unixMilliseconds = EventTime,
    };
    (void)processor.observe(answer, active);
    creation = processTime(EventTime + 1);
    image = "New.exe";
    expect(processor.observe(packet, active)->app.empty(), "reused PID labelled an event before its start");
    packet.unixMilliseconds += 2;
    const auto newProcess = processor.observe(packet, active);
    expect(newProcess && newProcess->app == "New.exe" && newProcess->domain.empty() && nameReads == 3U,
        "reused PID kept a previous app name or DNS association");
    image = "bad\nname";
    ++packet.pid;
    expect(processor.observe(packet, active)->app.empty(), "control character in app name was accepted");

    processor.expire(packet.unixMilliseconds + WindowsJournalAppCacheMilliseconds);
    expect(processor.stats().apps == 0U, "idle PID cache did not expire");
    for (std::size_t index = 0; index <= MaximumWindowsJournalApps; ++index) {
        packet.pid = AppPid + static_cast<std::uint32_t>(index) + 2000U;
        expect(processor.observe(packet, active).has_value(), "invalid name suppressed a valid flow");
    }
    expect(processor.stats().apps == MaximumWindowsJournalApps && processor.stats().appEvictions == 1U,
        "PID cache capacity or eviction count incorrect");

    WindowsTrafficJournalProcessor native;
    packet.pid = GetCurrentProcessId();
    packet.unixMilliseconds = trafficJournalNowMilliseconds();
    const auto row = native.observe(packet, active);
    expect(row && !row->app.empty() && row->app.ends_with(".exe") && row->app.find_first_of("\\/") == std::string::npos,
        "native process identity did not return an executable basename");
}

[[nodiscard]] double threadCpuSeconds()
{
    FILETIME created{}, exited{}, kernel{}, user{};
    expect(GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user) != FALSE,
        "could not measure processor benchmark CPU");
    const auto ticks = [](const FILETIME time) {
        return (std::uint64_t{time.dwHighDateTime} << 32U) | time.dwLowDateTime;
    };
    return static_cast<double>(ticks(kernel) + ticks(user)) / 10'000'000.0;
}

void syntheticLoad()
{
    constexpr std::size_t EventCount = 200'000;
    const WindowsTrafficJournalDns answers{
        .queryName = "example.test", .results = "203.0.113.5; 2001:db8:2::4;",
        .pid = GetCurrentProcessId(), .unixMilliseconds = trafficJournalNowMilliseconds(),
    };
    WindowsTrafficJournalProcessor processor;
    const auto active = session();
    auto packet = flow();
    packet.pid = answers.pid;
    packet.unixMilliseconds = answers.unixMilliseconds;

    std::size_t rows = 0;
    const auto cpuStart = threadCpuSeconds();
    const auto wallStart = std::chrono::steady_clock::now();
    for (std::size_t event = 0; event < EventCount; ++event) {
        if (event % 20U == 0U) {
            (void)processor.observe(answers, active);
        } else {
            packet.udp = event % 20U > 2U;
            packet.sourcePort = static_cast<std::uint16_t>(40000U + event % 256U);
            rows += processor.observe(packet, active).has_value();
        }
    }
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - wallStart).count();
    const auto cpuSeconds = threadCpuSeconds() - cpuStart;
    const auto stats = processor.stats();
    expect(rows == 20'256U && stats.suppressedUdpDatagrams == 169'744U && stats.dnsAnswers == 2U &&
        stats.udpFlows == 256U && stats.apps == 1U, "mixed synthetic load produced unexpected counts");
    std::cout << "processor mixed load: " << EventCount << " events in " << seconds << " s wall and "
              << cpuSeconds << " s CPU, " << static_cast<std::uint64_t>(EventCount / seconds)
              << " events/s, " << rows << " rows, " << stats.suppressedUdpDatagrams << " UDP duplicates\n";
}

void syntheticUniqueUdpLoad()
{
    constexpr std::size_t EventCount = 100'000U;
    WindowsTrafficJournalProcessor processor;
    const auto active = session();
    auto packet = flow();
    packet.udp = true;
    packet.pid = GetCurrentProcessId();
    packet.unixMilliseconds = trafficJournalNowMilliseconds();

    std::size_t rows = 0U;
    const auto cpuStart = threadCpuSeconds();
    const auto wallStart = std::chrono::steady_clock::now();
    for (std::size_t event = 0U; event < EventCount; ++event) {
        packet.sourcePort = static_cast<std::uint16_t>(1024U + event % 64'000U);
        packet.destination.bytes[3] = static_cast<std::uint8_t>(5U + event / 64'000U);
        rows += processor.observe(packet, active).has_value();
    }
    const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - wallStart).count();
    const auto cpuSeconds = threadCpuSeconds() - cpuStart;
    const auto stats = processor.stats();
    expect(rows == EventCount && stats.udpFlows == MaximumWindowsJournalUdpFlows &&
        stats.udpEvictions == EventCount - MaximumWindowsJournalUdpFlows && stats.apps == 1U,
        "unique UDP load did not exercise bounded eviction");
    std::cout << "processor unique UDP load: " << EventCount << " events in " << seconds << " s wall and "
              << cpuSeconds << " s CPU, " << static_cast<std::uint64_t>(EventCount / seconds)
              << " events/s, " << stats.udpEvictions << " LRU evictions\n";
}

} // namespace

int main()
{
    try {
        flowClassification();
        udpIdleAndCapacity();
        dnsAnswersAndExpiry();
        pidCacheIdentity();
        syntheticLoad();
        syntheticUniqueUdpLoad();
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
