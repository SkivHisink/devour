#include "agent/mobile/MobileWireGuardHandoff.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace mobile = devour::agent::mobile;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardConfiguration;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardIpPrefix;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4> bytes)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv4;
    std::ranges::copy(bytes, address.bytes.begin());
    return address;
}

[[nodiscard]] WireGuardIpAddress ipv6(
    const std::uint8_t suffix)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv6;
    address.bytes[0] = 0x20U;
    address.bytes[1] = 0x01U;
    address.bytes[2] = 0x0dU;
    address.bytes[3] = 0xb8U;
    address.bytes[15] = suffix;
    return address;
}

[[nodiscard]] WireGuardConfiguration configuration(
    const bool withPresharedKey)
{
    WireGuardConfiguration value;
    value.version = devour::agent::WireGuardConfigurationVersionV2;
    std::vector<std::uint8_t> privateKey(32U, 0U);
    for (std::size_t index = 0U; index < privateKey.size(); ++index) {
        privateKey[index] = static_cast<std::uint8_t>(index + 1U);
        value.peer.publicKey[index] =
            static_cast<std::uint8_t>(0xa0U + index);
    }
    value.interfaceConfiguration.privateKey =
        SecretBytes(std::move(privateKey));
    value.interfaceConfiguration.listenPort = 51820U;
    value.interfaceConfiguration.addresses = {
        {ipv4({10U, 20U, 30U, 40U}), 24U},
        {ipv6(7U), 64U},
    };
    value.interfaceConfiguration.dnsServers = {
        ipv4({1U, 1U, 1U, 1U}),
        ipv6(53U),
    };
    value.interfaceConfiguration.mtu = 1380U;
    if (withPresharedKey) {
        std::vector<std::uint8_t> psk(32U, 0U);
        for (std::size_t index = 0U; index < psk.size(); ++index) {
            psk[index] = static_cast<std::uint8_t>(0x40U + index);
        }
        value.peer.presharedKey.emplace(std::move(psk));
    }
    value.peer.endpoint.address = ipv4({203U, 0U, 113U, 20U});
    value.peer.endpoint.port = 51820U;
    value.peer.allowedNetworks = {
        {ipv4({0U, 0U, 0U, 0U}), 0U},
        {WireGuardIpAddress{
             .family = WireGuardAddressFamily::Ipv6,
         },
         0U},
        {ipv4({192U, 0U, 2U, 0U}), 24U},
    };
    value.peer.persistentKeepaliveSeconds = 25U;
    return value;
}

void expectEqual(
    const WireGuardConfiguration& expected,
    const WireGuardConfiguration& actual)
{
    expect(actual.version == expected.version,
           "configuration version changed");
    expect(std::ranges::equal(
               actual.interfaceConfiguration.privateKey.bytes(),
               expected.interfaceConfiguration.privateKey.bytes()),
           "private key changed");
    expect(actual.interfaceConfiguration.listenPort ==
               expected.interfaceConfiguration.listenPort &&
               actual.interfaceConfiguration.addresses ==
                   expected.interfaceConfiguration.addresses &&
               actual.interfaceConfiguration.dnsServers ==
                   expected.interfaceConfiguration.dnsServers &&
               actual.interfaceConfiguration.mtu ==
                   expected.interfaceConfiguration.mtu,
           "interface configuration changed");
    expect(actual.peer.publicKey == expected.peer.publicKey &&
               actual.peer.endpoint == expected.peer.endpoint &&
               actual.peer.allowedNetworks == expected.peer.allowedNetworks &&
               actual.peer.persistentKeepaliveSeconds ==
                   expected.peer.persistentKeepaliveSeconds &&
               !actual.peer.endpointHostname.has_value(),
           "peer configuration changed");
    expect(actual.peer.presharedKey.has_value() ==
               expected.peer.presharedKey.has_value(),
           "preshared-key presence changed");
    if (expected.peer.presharedKey.has_value()) {
        expect(std::ranges::equal(
                   actual.peer.presharedKey->bytes(),
                   expected.peer.presharedKey->bytes()),
               "preshared key changed");
    }
}

void validConfigurationsRoundTripExactly()
{
    for (const bool withPresharedKey : {false, true}) {
        const auto source = configuration(withPresharedKey);
        auto encoded = mobile::encodeMobileWireGuardHandoff(source);
        expect(encoded.encoded(), "valid configuration was not encoded");
        expect(encoded.payload->size() <=
                   mobile::MaximumMobileWireGuardHandoffBytes &&
                   encoded.payload->size() >=
                       mobile::MobileWireGuardHandoffHeaderSize,
               "encoded handoff has an invalid size");
        const std::array<std::uint8_t, 8> magic{
            'R', 'B', 'M', 'H', '0', '0', '0', '1'};
        expect(std::ranges::equal(
                   magic,
                   encoded.payload->bytes().first(magic.size())),
               "RBMH0001 magic changed");
        auto decoded = mobile::decodeMobileWireGuardHandoff(
            encoded.payload->bytes());
        expect(decoded.decoded(), "valid handoff was not decoded");
        expectEqual(source, *decoded.configuration);
    }
}

void unresolvedEndpointsAndPolicyViolationsFailClosed()
{
    auto unresolved = configuration(false);
    unresolved.peer.endpointHostname = "vpn.example.test";
    expect(mobile::encodeMobileWireGuardHandoff(unresolved).error ==
               mobile::MobileWireGuardHandoffError::UnresolvedEndpoint,
           "unresolved endpoint crossed the handoff");

    auto lowMtu = configuration(false);
    lowMtu.interfaceConfiguration.mtu = 1279U;
    expect(mobile::encodeMobileWireGuardHandoff(lowMtu).error ==
               mobile::MobileWireGuardHandoffError::InvalidConfiguration,
           "sub-policy MTU crossed the handoff");

    auto noIpv6Default = configuration(false);
    noIpv6Default.peer.allowedNetworks.erase(
        noIpv6Default.peer.allowedNetworks.begin() + 1);
    expect(mobile::encodeMobileWireGuardHandoff(noIpv6Default).error ==
               mobile::MobileWireGuardHandoffError::InvalidConfiguration,
           "configuration without IPv6 default route crossed the handoff");

    auto duplicateDns = configuration(false);
    duplicateDns.interfaceConfiguration.dnsServers.push_back(
        duplicateDns.interfaceConfiguration.dnsServers.front());
    expect(mobile::encodeMobileWireGuardHandoff(duplicateDns).error ==
               mobile::MobileWireGuardHandoffError::InvalidConfiguration,
           "duplicate DNS server crossed the handoff");

    auto mobileRouteLimit = configuration(false);
    while (mobileRouteLimit.peer.allowedNetworks.size() < 32U) {
        const auto suffix = static_cast<std::uint8_t>(mobileRouteLimit.peer.allowedNetworks.size());
        mobileRouteLimit.peer.allowedNetworks.push_back({ipv4({198U, 51U, 100U, suffix}), 32U});
    }
    expect(mobile::encodeMobileWireGuardHandoff(mobileRouteLimit).encoded(),
           "reviewed 32-route mobile handoff was rejected");
    mobileRouteLimit.peer.allowedNetworks.push_back({ipv4({198U, 51U, 100U, 99U}), 32U});
    expect(mobile::encodeMobileWireGuardHandoff(mobileRouteLimit).error ==
               mobile::MobileWireGuardHandoffError::InvalidConfiguration,
           "desktop route limit crossed the pinned 32-route Java/JNI/Go contract");
}

[[nodiscard]] std::vector<std::uint8_t> validPayload()
{
    auto source = configuration(true);
    auto encoded = mobile::encodeMobileWireGuardHandoff(source);
    expect(encoded.encoded(), "test payload could not be encoded");
    return std::vector<std::uint8_t>(
        encoded.payload->bytes().begin(), encoded.payload->bytes().end());
}

void malformedEnvelopesFailClosed()
{
    auto valid = validPayload();
    auto badMagic = valid;
    badMagic[0] ^= 0xffU;
    auto badLength = valid;
    badLength[8] ^= 1U;
    auto badVersion = valid;
    badVersion[10] = 0xffU;
    auto reservedFlag = valid;
    reservedFlag[11] |= 0x80U;
    auto reservedByte = valid;
    reservedByte[24] = 1U;
    auto badCount = valid;
    badCount[20] = 0U;
    auto badFamily = valid;
    badFamily[23] = 5U;
    auto nonCanonicalIpv4 = valid;
    nonCanonicalIpv4[126] = 1U;
    auto missingPskFlag = valid;
    missingPskFlag[11] = 0U;
    auto truncated = valid;
    truncated.pop_back();
    auto trailing = valid;
    trailing.push_back(0U);

    expect(!mobile::decodeMobileWireGuardHandoff({}).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(badMagic).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(badLength).decoded() &&
               mobile::decodeMobileWireGuardHandoff(badVersion).error ==
                   mobile::MobileWireGuardHandoffError::UnsupportedVersion &&
               !mobile::decodeMobileWireGuardHandoff(reservedFlag).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(reservedByte).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(badCount).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(badFamily).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(
                    nonCanonicalIpv4).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(
                    missingPskFlag).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(truncated).decoded() &&
               !mobile::decodeMobileWireGuardHandoff(trailing).decoded(),
           "malformed RBMH0001 payload was accepted");
}

void secretAndBoundContractsRemainExact()
{
    expect(mobile::MaximumMobileWireGuardHandoffBytes == 926U,
           "RBMH0001 maximum size drifted");
    expect(mobile::MobileWireGuardHandoffHeaderSize == 138U,
           "RBMH0001 header size drifted");
    expect(mobile::mobileWireGuardHandoffErrorCode(
               mobile::MobileWireGuardHandoffError::UnresolvedEndpoint) ==
               "unresolved_endpoint" &&
               mobile::mobileWireGuardHandoffErrorCode(
                   mobile::MobileWireGuardHandoffError::InvalidConfiguration) ==
                   "invalid_configuration" &&
               mobile::mobileWireGuardHandoffErrorCode(
                   static_cast<mobile::MobileWireGuardHandoffError>(0xffU)) ==
                   "unknown",
           "stable handoff error code drifted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"valid round trips", validConfigurationsRoundTripExactly},
        {"policy gates", unresolvedEndpointsAndPolicyViolationsFailClosed},
        {"malformed envelopes", malformedEnvelopesFailClosed},
        {"secret and size contracts", secretAndBoundContractsRemainExact},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
