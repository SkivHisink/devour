#pragma once

#include <cstddef>
#include <cstdint>

namespace devour::openvpnjournal {

void observe(const std::uint8_t* bytes, std::size_t size, bool fromApp) noexcept;

} // namespace devour::openvpnjournal

extern "C" void devourOpenVpnJournalSelectV2(std::uint64_t epoch) noexcept;
extern "C" std::size_t devourOpenVpnJournalReadV2(
    std::uint8_t* output, std::size_t capacity, std::size_t* packetSize, int* fromApp) noexcept;
extern "C" std::uint64_t devourOpenVpnJournalDropsV2() noexcept;
