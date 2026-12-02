#include "OpenVpnJournal.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <thread>

#ifdef __ANDROID__
#define DEVOUR_JOURNAL_EXPORT __attribute__((visibility("default")))
#else
#define DEVOUR_JOURNAL_EXPORT
#endif

namespace {

constexpr std::size_t QueueSize = 128;
constexpr std::size_t MaxHeaders = 256;
constexpr std::size_t MaxDns = 2048;

struct Slot {
    std::array<std::uint8_t, MaxHeaders + MaxDns + 2> bytes;
    std::size_t length;
    std::size_t packetSize;
    bool fromApp;
};

std::atomic<std::uint64_t> epoch{0};
std::atomic_flag producer;
std::atomic<std::uint64_t> writeIndex{0}, readIndex{0}, drops{0};
std::array<Slot, QueueSize> ring;

std::size_t word(const std::uint8_t* p) noexcept
{
    return (std::size_t{p[0]} << 8) | p[1];
}

// Retain only the fixed metadata headers for app traffic. For replies,
// retain a bounded DNS segment from port 53. Go validates the full grammar.
std::size_t observedLength(const std::uint8_t* p, std::size_t size, bool fromApp) noexcept
{
    if (size < 20) return 0;
    std::size_t offset, total;
    std::uint8_t protocol;
    switch (p[0] >> 4) {
    case 4:
        offset = (p[0] & 15) * 4;
        total = word(p + 2);
        if (offset < 20 || offset > total || total > size || (word(p + 6) & 0x3fff)) return 0;
        protocol = p[9];
        break;
    case 6:
        if (size < 40) return 0;
        offset = 40;
        total = 40 + word(p + 4);
        if (total > size) return 0;
        protocol = p[6];
        for (int extensions = 0; protocol != 6 && protocol != 17; ++extensions) {
            if (extensions == 8 || offset + 2 > total || offset + 2 > MaxHeaders) return 0;
            const auto length = p[offset + 1];
            switch (protocol) {
            case 0: case 43: case 60: protocol = p[offset]; offset += (length + 1) * 8; break;
            case 51: protocol = p[offset]; offset += (length + 2) * 4; break;
            default: return 0;
            }
        }
        break;
    default: return 0;
    }

    if (protocol != 6 && protocol != 17) return 0;
    const auto metadataEnd = offset + (protocol == 6 ? 20 : 8);
    if (metadataEnd > total || metadataEnd > MaxHeaders) return 0;
    if (fromApp) return protocol == 17 || (p[offset + 13] & 0x17) == 2 ? metadataEnd : 0;
    if (word(p + offset) != 53) return 0;
    if (protocol == 17) {
        const auto udpLength = word(p + offset + 4);
        if (udpLength <= 8 || udpLength - 8 > MaxDns || offset + udpLength > total) return 0;
        return offset + udpLength;
    }
    const auto tcpLength = static_cast<std::size_t>(p[offset + 12] >> 4U) * 4;
    const auto start = offset + tcpLength;
    if (tcpLength < 20 || start >= total || start > MaxHeaders || total - start > MaxDns + 2) return 0;
    return total;
}

} // namespace

void devour::openvpnjournal::observe(const std::uint8_t* bytes, std::size_t size, bool fromApp) noexcept
{
    const auto current = epoch.load(std::memory_order_acquire);
    if (current == 0) return;
    const auto length = observedLength(bytes, size, fromApp);
    if (length == 0) return;
    if (producer.test_and_set(std::memory_order_acquire)) {
        if (epoch.load(std::memory_order_relaxed) == current) drops.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (epoch.load(std::memory_order_relaxed) == current) {
        const auto index = writeIndex.load(std::memory_order_relaxed);
        if (index - readIndex.load(std::memory_order_acquire) == QueueSize) {
            drops.fetch_add(1, std::memory_order_relaxed);
        } else {
            auto& slot = ring[index % QueueSize];
            std::memcpy(slot.bytes.data(), bytes, length);
            slot.length = length;
            slot.packetSize = size;
            slot.fromApp = fromApp;
            writeIndex.store(index + 1, std::memory_order_release);
        }
    }
    producer.clear(std::memory_order_release);
}

// Called only by the journal consumer. An epoch change excludes any producer
// that passed the enabled check just before retirement.
extern "C" DEVOUR_JOURNAL_EXPORT void devourOpenVpnJournalSelectV2(std::uint64_t next) noexcept
{
    epoch.store(0, std::memory_order_release);
    while (producer.test_and_set(std::memory_order_acquire)) std::this_thread::yield();
    for (auto index = readIndex.load(); index != writeIndex.load(); ++index) {
        auto& slot = ring[index % QueueSize];
        std::fill_n(slot.bytes.begin(), slot.length, std::uint8_t{});
    }
    readIndex.store(0);
    writeIndex.store(0);
    drops.store(0);
    epoch.store(next, std::memory_order_release);
    producer.clear(std::memory_order_release);
}

extern "C" DEVOUR_JOURNAL_EXPORT std::size_t devourOpenVpnJournalReadV2(
    std::uint8_t* output, std::size_t capacity, std::size_t* packetSize, int* fromApp) noexcept
{
    const auto index = readIndex.load(std::memory_order_relaxed);
    if (index == writeIndex.load(std::memory_order_acquire)) return 0;
    auto& slot = ring[index % QueueSize];
    const auto length = slot.length;
    if (length > capacity) return 0;
    std::memcpy(output, slot.bytes.data(), length);
    std::fill_n(slot.bytes.begin(), length, std::uint8_t{});
    *packetSize = slot.packetSize;
    *fromApp = slot.fromApp;
    readIndex.store(index + 1, std::memory_order_release);
    return length;
}

extern "C" DEVOUR_JOURNAL_EXPORT std::uint64_t devourOpenVpnJournalDropsV2() noexcept
{
    return drops.load(std::memory_order_relaxed);
}
