#include "agent/AmneziaWireGuardQuickConfig.h"

#include <algorithm>
#include <array>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::AmneziaWireGuardConfiguration;
using devour::agent::AmneziaWireGuardConfigurationVersionV1;
using devour::agent::AmneziaWireGuardConfigurationVersionV2;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardIpPrefix;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] bool contains(const std::string& value,
                            const std::string_view fragment)
{
    return value.find(fragment) != std::string::npos;
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4U> bytes)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv4;
    std::copy(bytes.begin(), bytes.end(), address.bytes.begin());
    return address;
}

[[nodiscard]] WireGuardIpAddress ipv6()
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv6;
    address.bytes = {
        0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x09U,
    };
    return address;
}

[[nodiscard]] AmneziaWireGuardConfiguration configuration(
    const std::uint32_t version)
{
    AmneziaWireGuardConfiguration value;
    value.wireGuard.interfaceConfiguration.privateKey =
        SecretBytes(std::vector<std::uint8_t>(32U, 1U));
    value.wireGuard.interfaceConfiguration.addresses = {
        WireGuardIpPrefix{ipv4({10U, 8U, 0U, 2U}), 32U},
        WireGuardIpPrefix{ipv6(), 128U},
    };
    value.wireGuard.interfaceConfiguration.dnsServers = {
        ipv4({1U, 1U, 1U, 1U}),
    };
    value.wireGuard.interfaceConfiguration.mtu = 1380U;
    value.wireGuard.peer.publicKey.fill(2U);
    value.wireGuard.peer.presharedKey.emplace(
        SecretBytes(std::vector<std::uint8_t>(32U, 3U)));
    value.wireGuard.peer.endpointHostname = "vpn.example.com";
    value.wireGuard.peer.endpoint.address =
        ipv4({198U, 51U, 100U, 4U});
    value.wireGuard.peer.endpoint.port = 51820U;
    value.wireGuard.peer.allowedNetworks = {
        WireGuardIpPrefix{ipv4({0U, 0U, 0U, 0U}), 0U},
        WireGuardIpPrefix{WireGuardIpAddress{
                              .family = WireGuardAddressFamily::Ipv6},
                          0U},
    };
    value.wireGuard.peer.persistentKeepaliveSeconds = 25U;
    value.obfuscation = {
        .version = version,
        .junkPacketCount = 5U,
        .junkPacketMinimumSize = 50U,
        .junkPacketMaximumSize = 1000U,
        .initiationPadding = 128U,
        .responsePadding = 128U,
        .cookiePadding = 64U,
        .dataPadding = 32U,
        .messageHeaders = {11U, 22U, 33U, 44U},
    };
    return value;
}

[[nodiscard]] std::string render(
    const AmneziaWireGuardConfiguration& value)
{
    const SecretBytes rendered =
        devour::agent::renderAmneziaWireGuardQuickConfig(value);
    return std::string(rendered.bytes().begin(), rendered.bytes().end());
}

void versionedFieldsAndSecretsAreRenderedExactly()
{
    auto v1 = configuration(AmneziaWireGuardConfigurationVersionV1);
    const std::string first = render(v1);
    expect(contains(first, "PrivateKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\n") &&
               contains(first, "Address = 10.8.0.2/32, 2001:db8:0:0:0:0:0:9/128\n") &&
               contains(first, "DNS = 1.1.1.1\n") &&
               contains(first, "Jc = 5\nJmin = 50\nJmax = 1000\n") &&
               contains(first, "S1 = 128\nS2 = 128\n") &&
               !contains(first, "S3 =") && !contains(first, "S4 =") &&
               contains(first, "H1 = 11\nH2 = 22\nH3 = 33\nH4 = 44\n") &&
               contains(first, "Endpoint = vpn.example.com:51820\n") &&
               contains(first, "AllowedIPs = 0.0.0.0/0, 0:0:0:0:0:0:0:0/0\n"),
           "AWG1 quick configuration drifted");

    auto v2 = configuration(AmneziaWireGuardConfigurationVersionV2);
    const std::string second = render(v2);
    expect(contains(second, "S3 = 64\nS4 = 32\n") &&
               contains(second, "PresharedKey = AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=\n") &&
               second.ends_with("PersistentKeepalive = 25\n"),
           "AWG2 fields or credentials were not rendered exactly");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"versioned quick config", versionedFieldsAndSecretsAreRenderedExactly},
    };
    std::size_t failures = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "PASS " << name << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL " << name << ": " << error.what() << '\n';
        }
    }
    return failures == 0U ? 0 : 1;
}
