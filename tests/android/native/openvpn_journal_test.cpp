#include "android/openvpn3-fork/OpenVpnJournal.h"

#include <array>
#include <chrono>
#include <cstdlib>
#include <iostream>

namespace {

using devour::openvpnjournal::observe;

void check(bool condition, const char* failure)
{
    if (!condition) {
        std::cerr << failure << '\n';
        std::exit(1);
    }
}

template <class Work>
void measure(const char* name, Work work)
{
    constexpr int iterations = 2'000'000;
    const auto start = std::chrono::steady_clock::now();
    for (int n = 0; n < iterations; ++n) work();
    const std::chrono::duration<double, std::nano> cost = std::chrono::steady_clock::now() - start;
    std::cout << name << ' ' << cost.count() / iterations << " ns/packet\n";
}

} // namespace

int main()
{
    const std::array<std::uint8_t, 33> flow{0x45, 0, 0, 33, 0, 0, 0, 0, 64, 17, 0, 0,
        192, 0, 2, 1, 192, 0, 2, 10, 0x12, 0x34, 1, 0xbb, 0, 13, 0, 0,
        'a', 'b', 'c', 'd', 'e'};
    auto dns = flow;
    dns[20] = 0;
    dns[21] = 53;
    std::array<std::uint8_t, 2306> buffer{};
    std::size_t size = 0;
    int fromApp = -1;
    const auto read = [&] { return devourOpenVpnJournalReadV2(buffer.data(), buffer.size(), &size, &fromApp); };
    const auto publish = [&] { observe(flow.data(), flow.size(), true); };
    measure("off", publish);
    check(read() == 0, "disabled packet reached the ring");
    devourOpenVpnJournalSelectV2(1);
    publish();
    check(read() == 28 && size == flow.size() && fromApp == 1 && buffer[28] == 0,
        "outbound UDP data was retained");
    observe(flow.data(), flow.size(), false);
    check(read() == 0, "unrelated inbound traffic reached the ring");
    observe(dns.data(), dns.size(), false);
    check(read() == dns.size() && size == dns.size() && fromApp == 0 && buffer[32] == 'e',
        "bounded DNS segment was lost");
    for (int n = 0; n < 131; ++n) publish();
    check(devourOpenVpnJournalDropsV2() == 3, "ring overflow count");
    for (int n = 0; n < 128; ++n) check(read() == 28, "bounded ring slot missing");
    check(read() == 0, "ring exceeded 128 slots");
    measure("observe and read", [&] { publish(); check(read() == 28, "single packet round trip"); });
    measure("saturated", publish);
    devourOpenVpnJournalSelectV2(0);
    check(read() == 0 && devourOpenVpnJournalDropsV2() == 0, "disable did not clear the ring");
    devourOpenVpnJournalSelectV2(2);
    check(read() == 0, "retired capture reached the new epoch");
    std::cout << "PASS OpenVPN native TUN ring, metadata boundary, drop count and disable\n";
}
