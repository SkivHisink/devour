#include "client/ClientRuntime.h"

#include <openssl/rand.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace devour::client {
namespace {

constexpr std::array<char, 16> Hex{
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
};

} // namespace

std::int64_t SystemClientClock::unixSeconds() const noexcept
{
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string OpenSslRequestIdGenerator::nextUuid()
{
    std::array<std::uint8_t, 16> bytes{};
    if (RAND_bytes(bytes.data(), static_cast<int>(bytes.size())) != 1) {
        throw std::runtime_error("request ID generation failed");
    }
    bytes[6] = static_cast<std::uint8_t>(
        (bytes[6] & 0x0fU) | 0x40U);
    bytes[8] = static_cast<std::uint8_t>(
        (bytes[8] & 0x3fU) | 0x80U);

    std::string uuid;
    uuid.reserve(36U);
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        if (index == 4U || index == 6U || index == 8U ||
            index == 10U) {
            uuid.push_back('-');
        }
        uuid.push_back(Hex[(bytes[index] >> 4U) & 0x0fU]);
        uuid.push_back(Hex[bytes[index] & 0x0fU]);
    }
    return uuid;
}

} // namespace devour::client
