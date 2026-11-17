#pragma once

#include "client/NativeWireGuardImport.h"

#include <array>
#include <string>
#include <string_view>

namespace devour::tests {

// Public synthetic fixtures. These bytes are deliberately shared with tests
// and must never be used as credentials for a real tunnel.
inline std::string ownWireGuardBase64(const unsigned char value)
{
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    unsigned accumulator = 0U, bits = 0U;
    for (unsigned index = 0U; index < 32U; ++index) {
        accumulator = (accumulator << 8U) | value; bits += 8U;
        while (bits >= 6U) { bits -= 6U; result.push_back(alphabet[(accumulator >> bits) & 63U]); }
        accumulator &= (1U << bits) - 1U;
    }
    if (bits != 0U) result.push_back(alphabet[accumulator << (6U - bits)]);
    while (result.size() % 4U != 0U) result.push_back('=');
    return result;
}

inline client::SelfHostedLocalNetworkMetadata ownWireGuardMetadata(const std::string_view deployment)
{
    client::SelfHostedLocalNetworkMetadata metadata{
        .deploymentId = std::string(deployment), .entryCode = "own", .controlIpv4 = "10.77.0.1",
        .endpointIpv4 = "203.0.113.25", .endpointPort = 51820U,
    };
    metadata.serverPublicKey.fill(3U);
    return metadata;
}

inline std::string ownWireGuardText(const unsigned char privateByte = 1U,
    const std::string_view source = "10.77.0.2")
{
    return "[Interface]\nPrivateKey = " + ownWireGuardBase64(privateByte) +
        "\nAddress = " + std::string(source) + "/32\nDNS = 9.9.9.9\nMTU = 1420\n[Peer]\nPublicKey = " +
        ownWireGuardBase64(3U) + "\nEndpoint = 203.0.113.25:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n";
}

} // namespace devour::tests
