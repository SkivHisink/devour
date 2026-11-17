#include "agent/linux/LinuxAmneziaWireGuardUapi.h"

#include <algorithm>
#include <array>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4U> bytes)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv4;
    std::copy(bytes.begin(), bytes.end(), address.bytes.begin());
    return address;
}

[[nodiscard]] AmneziaWireGuardConfiguration configuration(
    const std::uint32_t version)
{
    AmneziaWireGuardConfiguration value;
    value.wireGuard.interfaceConfiguration.privateKey =
        SecretBytes(std::vector<std::uint8_t>(32U, 0x11U));
    value.wireGuard.interfaceConfiguration.listenPort = 18443U;
    value.wireGuard.interfaceConfiguration.addresses = {
        WireGuardIpPrefix{ipv4({10U, 8U, 0U, 2U}), 32U},
    };
    value.wireGuard.interfaceConfiguration.dnsServers = {
        ipv4({1U, 1U, 1U, 1U}),
    };
    value.wireGuard.interfaceConfiguration.mtu = 1380U;
    value.wireGuard.peer.publicKey.fill(0x22U);
    value.wireGuard.peer.presharedKey.emplace(
        SecretBytes(std::vector<std::uint8_t>(32U, 0x33U)));
    value.wireGuard.peer.endpointHostname = "vpn.example.com";
    value.wireGuard.peer.endpoint = {
        .address = ipv4({192U, 0U, 2U, 9U}),
        .port = 51820U,
    };
    value.wireGuard.peer.allowedNetworks = {
        WireGuardIpPrefix{ipv4({0U, 0U, 0U, 0U}), 0U},
        WireGuardIpPrefix{ipv4({10U, 0U, 0U, 0U}), 8U},
    };
    value.wireGuard.peer.persistentKeepaliveSeconds = 25U;
    value.obfuscation = {
        .version = version,
        .junkPacketCount = 5U,
        .junkPacketMinimumSize = 40U,
        .junkPacketMaximumSize = 1000U,
        .initiationPadding = 128U,
        .responsePadding = 192U,
        .cookiePadding = 64U,
        .dataPadding = 32U,
        .messageHeaders = {11U, 22U, 33U, 44U},
    };
    return value;
}

[[nodiscard]] std::string text(const SecretBytes& bytes)
{
    return std::string(bytes.bytes().begin(), bytes.bytes().end());
}

void rendersExactSecretOwnedTransaction()
{
    auto value = configuration(AmneziaWireGuardConfigurationVersionV2);
    const WireGuardEndpoint resolved{
        .address = ipv4({198U, 51U, 100U, 77U}),
        .port = 51820U,
    };
    const std::string rendered = text(
        renderLinuxAmneziaWireGuardUapiSet(value, resolved, 51802U));
    const std::string expected =
        "set=1\n"
        "private_key=1111111111111111111111111111111111111111111111111111111111111111\n"
        "listen_port=18443\n"
        "fwmark=51802\n"
        "replace_peers=true\n"
        "jc=5\n"
        "jmin=40\n"
        "jmax=1000\n"
        "s1=128\n"
        "s2=192\n"
        "s3=64\n"
        "s4=32\n"
        "h1=11\n"
        "h2=22\n"
        "h3=33\n"
        "h4=44\n"
        "public_key=2222222222222222222222222222222222222222222222222222222222222222\n"
        "preshared_key=3333333333333333333333333333333333333333333333333333333333333333\n"
        "endpoint=198.51.100.77:51820\n"
        "persistent_keepalive_interval=25\n"
        "replace_allowed_ips=true\n"
        "allowed_ip=0.0.0.0/0\n"
        "allowed_ip=10.0.0.0/8\n\n";
    expect(rendered == expected,
           "AmneziaWG UAPI transaction is not exact");
    expect(rendered.find("vpn.example.com") == std::string::npos &&
               rendered.find("10.8.0.2") == std::string::npos &&
               rendered.find("1.1.1.1") == std::string::npos &&
               rendered.find("MTU") == std::string::npos,
           "host network or unresolved endpoint leaked into device UAPI");
}

void versionsAndTeardownAreFailClosed()
{
    auto v1 = configuration(AmneziaWireGuardConfigurationVersionV1);
    const WireGuardEndpoint endpoint{
        .address = ipv4({198U, 51U, 100U, 77U}),
        .port = 51820U,
    };
    const std::string first = text(
        renderLinuxAmneziaWireGuardUapiSet(v1, endpoint, 51802U));
    expect(first.find("s3=") == std::string::npos &&
               first.find("s4=") == std::string::npos,
           "AWG v1 UAPI contains AWG v2 padding fields");

    bool rejected = false;
    try {
        auto unknown = configuration(99U);
        (void)renderLinuxAmneziaWireGuardUapiSet(
            unknown, endpoint, 51802U);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(rejected, "unknown AWG UAPI version was accepted");
    expect(text(renderLinuxAmneziaWireGuardUapiClear()) ==
               "set=1\nprivate_key=" + std::string(64U, '0') +
                   "\nreplace_peers=true\n\n",
           "AWG UAPI teardown does not clear key and peers exactly");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"exact transaction", rendersExactSecretOwnedTransaction},
        {"fail-closed versions and teardown",
         versionsAndTeardownAreFailClosed},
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
