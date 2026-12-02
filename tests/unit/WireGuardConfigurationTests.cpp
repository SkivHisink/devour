#include "agent/ProtocolConfiguration.h"
#include "agent/WireGuardConfiguration.h"

#include <array>
#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardConfigurationError;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

struct EncodedConfiguration {
    std::uint64_t version{1U};
    std::vector<std::uint8_t> privateKey =
        std::vector<std::uint8_t>(32U, 0x11U);
    std::uint64_t listenPort{0U};
    std::vector<std::pair<std::uint64_t, std::vector<std::uint8_t>>>
        interfaceAddresses{
            {4U, {10U, 66U, 0U, 2U}},
        };
    std::vector<std::uint64_t> interfacePrefixes{32U};
    std::vector<std::pair<std::uint64_t, std::vector<std::uint8_t>>> dnsServers{
        {4U, {1U, 1U, 1U, 1U}},
        {4U, {8U, 8U, 8U, 8U}},
    };
    std::uint64_t mtu{1280U};
    std::vector<std::uint8_t> publicKey = std::vector<std::uint8_t>(32U, 0x22U);
    bool hasPresharedKey{false};
    std::vector<std::uint8_t> presharedKey =
        std::vector<std::uint8_t>(32U, 0x33U);
    std::uint64_t endpointFamily{4U};
    std::vector<std::uint8_t> endpoint{198U, 51U, 100U, 9U};
    std::optional<std::string> endpointHostname;
    std::uint64_t endpointPort{51820U};
    std::vector<std::pair<std::uint64_t, std::vector<std::uint8_t>>>
        allowedNetworks{
            {4U, {0U, 0U, 0U, 0U}},
            {6U, std::vector<std::uint8_t>(16U, 0U)},
        };
    std::vector<std::uint64_t> allowedPrefixes{0U, 0U};
    std::uint64_t keepalive{25U};
    std::optional<std::vector<std::uint8_t>> reserved;
    std::optional<std::vector<std::pair<std::uint64_t, std::vector<std::uint8_t>>>> localNetworkMembers;
};

void expect(
    const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void appendHead(
    std::vector<std::uint8_t>& output,
    const std::uint8_t major,
    const std::uint64_t value)
{
    if (value < 24U) {
        output.push_back(
            static_cast<std::uint8_t>(static_cast<std::uint8_t>(major << 5U) |
                                      static_cast<std::uint8_t>(value)));
        return;
    }
    if (value <= 0xffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 24U));
        output.push_back(static_cast<std::uint8_t>(value));
        return;
    }
    if (value <= 0xffffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 25U));
        output.push_back(static_cast<std::uint8_t>(value >> 8U));
        output.push_back(static_cast<std::uint8_t>(value));
        return;
    }
    output.push_back(static_cast<std::uint8_t>((major << 5U) | 26U));
    for (int shift = 24; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}

void appendArray(
    std::vector<std::uint8_t>& output, const std::size_t size)
{
    appendHead(output, 4U, size);
}

void appendUnsigned(
    std::vector<std::uint8_t>& output, const std::uint64_t value)
{
    appendHead(output, 0U, value);
}

void appendBytes(
    std::vector<std::uint8_t>& output, const std::vector<std::uint8_t>& value)
{
    appendHead(output, 2U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendText(
    std::vector<std::uint8_t>& output, const std::string_view value)
{
    appendHead(output, 3U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendPrefix(
    std::vector<std::uint8_t>& output,
    const std::pair<std::uint64_t, std::vector<std::uint8_t>>& address,
    const std::uint64_t prefix)
{
    appendArray(output, 3U);
    appendUnsigned(output, address.first);
    appendBytes(output, address.second);
    appendUnsigned(output, prefix);
}

[[nodiscard]] std::vector<std::uint8_t> encode(
    const EncodedConfiguration& configuration)
{
    std::vector<std::uint8_t> output;
    appendArray(output, configuration.localNetworkMembers ? 4U : 3U);
    appendUnsigned(output, configuration.version);

    appendArray(output, 5U);
    appendBytes(output, configuration.privateKey);
    appendUnsigned(output, configuration.listenPort);
    appendArray(output, configuration.interfaceAddresses.size());
    for (std::size_t index = 0U;
         index < configuration.interfaceAddresses.size();
         ++index) {
        appendPrefix(output,
                     configuration.interfaceAddresses[index],
                     configuration.interfacePrefixes.at(index));
    }
    appendArray(output, configuration.dnsServers.size());
    for (const auto& server : configuration.dnsServers) {
        appendArray(output, 2U);
        appendUnsigned(output, server.first);
        appendBytes(output, server.second);
    }
    appendUnsigned(output, configuration.mtu);

    appendArray(output, configuration.reserved ? 6U : 5U);
    appendBytes(output, configuration.publicKey);
    if (configuration.hasPresharedKey) {
        appendBytes(output, configuration.presharedKey);
    } else {
        output.push_back(0xf6U);
    }
    if (configuration.version == 2U) {
        appendArray(output, 2U);
        appendText(
            output,
            configuration.endpointHostname.value_or("wg-enx-01.example.net"));
        appendUnsigned(output, configuration.endpointPort);
    } else {
        appendArray(output, 3U);
        appendUnsigned(output, configuration.endpointFamily);
        appendBytes(output, configuration.endpoint);
        appendUnsigned(output, configuration.endpointPort);
    }
    appendArray(output, configuration.allowedNetworks.size());
    for (std::size_t index = 0U; index < configuration.allowedNetworks.size();
         ++index) {
        appendPrefix(output,
                     configuration.allowedNetworks[index],
                     configuration.allowedPrefixes.at(index));
    }
    appendUnsigned(output, configuration.keepalive);
    if (configuration.reserved) appendBytes(output, *configuration.reserved);
    if (configuration.localNetworkMembers) {
        appendArray(output, configuration.localNetworkMembers->size());
        for (const auto& address : *configuration.localNetworkMembers) {
            appendArray(output, 2U);
            appendUnsigned(output, address.first);
            appendBytes(output, address.second);
        }
    }
    return output;
}

[[nodiscard]] auto parse(
    const EncodedConfiguration& configuration)
{
    return devour::agent::parseWireGuardConfigurationV1(
        SecretBytes(encode(configuration)));
}

[[nodiscard]] auto parseAny(
    const EncodedConfiguration& configuration)
{
    return devour::agent::parseWireGuardConfiguration(
        SecretBytes(encode(configuration)));
}

[[nodiscard]] std::string hex(
    const std::vector<std::uint8_t>& value)
{
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    result.reserve(value.size() * 2U);
    for (const std::uint8_t byte : value) {
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 0x0fU]);
    }
    return result;
}

void validConfigurationParses()
{
    auto result = parse(EncodedConfiguration{});
    expect(result.parsed(), "valid configuration was rejected");
    auto& configuration = *result.configuration;
    expect(configuration.interfaceConfiguration.privateKey.size() == 32U &&
               configuration.interfaceConfiguration.listenPort == 0U &&
               configuration.interfaceConfiguration.addresses.size() == 1U &&
               configuration.interfaceConfiguration.dnsServers.size() == 2U &&
               configuration.interfaceConfiguration.mtu == 1280U,
           "interface fields changed");
    expect(configuration.peer.publicKey.front() == 0x22U &&
               !configuration.peer.presharedKey.has_value() &&
               configuration.peer.endpoint.port == 51820U &&
               configuration.peer.allowedNetworks.size() == 2U &&
               configuration.peer.persistentKeepaliveSeconds == 25U,
           "peer fields changed");
    expect(devour::agent::wireGuardConfigurationHasDefaultRoute(
               configuration, WireGuardAddressFamily::Ipv4) &&
               devour::agent::wireGuardConfigurationHasDefaultRoute(
                   configuration, WireGuardAddressFamily::Ipv6),
           "full-tunnel routes were not recognized");
}

void presharedKeyParses()
{
    EncodedConfiguration configuration;
    configuration.hasPresharedKey = true;
    auto result = parse(configuration);
    expect(result.parsed() &&
               result.configuration->peer.presharedKey.has_value() &&
               result.configuration->peer.presharedKey->size() == 32U,
           "valid preshared key was rejected");
}

void hostnameConfigurationV2Parses()
{
    EncodedConfiguration encoded;
    encoded.version = 2U;
    encoded.endpointHostname = "wg-enx-01.example.net";
    auto result = parseAny(encoded);
    expect(result.parsed(), "valid v2 configuration was rejected");
    const auto& configuration = *result.configuration;
    expect(configuration.version == 2U &&
               configuration.peer.endpointHostname ==
                   std::optional<std::string>{"wg-enx-01.example.net"} &&
               configuration.peer.endpoint.port == 51820U &&
               !devour::agent::isValidWireGuardUnicastAddress(
                   configuration.peer.endpoint.address),
           "v2 hostname target was not retained as unresolved");

    auto strict = devour::agent::parseWireGuardConfigurationV2(
        SecretBytes(encode(encoded)));
    expect(strict.parsed(), "strict v2 parser rejected the current contract");
    expect(devour::agent::parseWireGuardConfigurationV1(
               SecretBytes(encode(encoded)))
                   .error == WireGuardConfigurationError::UnsupportedVersion,
           "v1 parser accepted a v2 configuration");
}

void configurationV2MatchesIssuerVector()
{
    EncodedConfiguration configuration;
    configuration.version = 2U;
    configuration.endpointHostname = "wg-enx-01.example.net";
    const auto encoded = encode(configuration);
    constexpr std::string_view expected =
        "830285582011111111111111111111111111111111111111111111111111111111"
        "1111111100818304440a4200021820828204440101010182044408080808190500"
        "8558202222222222222222222222222222222222222222222222222222222222"
        "222222f6827577672d656e782d30312e6578616d706c652e6e657419ca6c8283"
        "0444000000000083065000000000000000000000000000000000001819";
    expect(encoded.size() == 159U && hex(encoded) == expected,
           "C++ fixture diverged from the Python v2 issuer vector");
    expect(devour::agent::parseWireGuardConfigurationV2(SecretBytes(encoded))
               .parsed(),
           "issuer interoperability vector did not parse");
}

void malformedCborFailsClosed()
{
    auto encoded = encode(EncodedConfiguration{});
    encoded.pop_back();
    auto truncated = devour::agent::parseWireGuardConfigurationV1(
        SecretBytes(std::move(encoded)));
    expect(!truncated.parsed(), "truncated CBOR was accepted");

    encoded = encode(EncodedConfiguration{});
    encoded.push_back(0U);
    auto trailing = devour::agent::parseWireGuardConfigurationV1(
        SecretBytes(std::move(encoded)));
    expect(!trailing.parsed(), "trailing CBOR was accepted");

    encoded = encode(EncodedConfiguration{});
    encoded[1] = 0x18U;
    encoded.insert(encoded.begin() + 2, 0x01U);
    auto nonCanonical = devour::agent::parseWireGuardConfigurationV1(
        SecretBytes(std::move(encoded)));
    expect(!nonCanonical.parsed(), "non-canonical integer was accepted");
}

void versionAndBoundsAreEnforced()
{
    EncodedConfiguration configuration;
    configuration.version = 2U;
    auto version = parse(configuration);
    expect(version.error == WireGuardConfigurationError::UnsupportedVersion,
           "unsupported version was not classified");

    configuration.version = 3U;
    version = parseAny(configuration);
    expect(version.error == WireGuardConfigurationError::UnsupportedVersion,
           "unknown version was accepted by the versioned parser");

    auto empty = devour::agent::parseWireGuardConfigurationV1(SecretBytes{});
    expect(empty.error == WireGuardConfigurationError::Empty,
           "empty configuration was not classified");

    auto oversized = devour::agent::parseWireGuardConfigurationV1(
        SecretBytes(std::vector<std::uint8_t>(
            devour::agent::MaximumWireGuardConfigurationBytes + 1U, 0U)));
    expect(oversized.error == WireGuardConfigurationError::TooLarge,
           "oversized configuration was not classified");
}

void endpointHostnameIsCanonicalAndBounded()
{
    for (const std::string& hostname : {std::string{},
                                        std::string{"198.51.100.9"},
                                        std::string{"WG.example.net"},
                                        std::string{"wg.example.net."},
                                        std::string{"-wg.example.net"},
                                        std::string{"wg..example.net"},
                                        std::string(64U, 'a') + ".example"}) {
        EncodedConfiguration configuration;
        configuration.version = 2U;
        configuration.endpointHostname = hostname;
        expect(parseAny(configuration).error ==
                   WireGuardConfigurationError::InvalidEndpoint,
               "invalid v2 endpoint hostname was accepted");
    }

    EncodedConfiguration maximum;
    maximum.version = 2U;
    maximum.endpointHostname =
        std::string(63U, 'a') + "." + std::string(63U, 'b') + "." +
        std::string(63U, 'c') + "." + std::string(61U, 'd');
    expect(maximum.endpointHostname->size() == 253U &&
               parseAny(maximum).parsed(),
           "maximum canonical endpoint hostname was rejected");

    EncodedConfiguration oversized = maximum;
    oversized.endpointHostname =
        std::string(63U, 'a') + "." + std::string(63U, 'b') + "." +
        std::string(63U, 'c') + "." + std::string(62U, 'd');
    expect(oversized.endpointHostname->size() == 254U &&
               parseAny(oversized).error ==
                   WireGuardConfigurationError::InvalidEndpoint,
           "oversized endpoint hostname was accepted");
}

void privateAndPublicKeysAreValidated()
{
    EncodedConfiguration configuration;
    configuration.privateKey.assign(32U, 0U);
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidPrivateKey,
           "zero private key was accepted");

    configuration = EncodedConfiguration{};
    configuration.privateKey.resize(31U);
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidPrivateKey,
           "wrong-size private key was accepted");

    configuration = EncodedConfiguration{};
    configuration.publicKey.assign(32U, 0U);
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidPublicKey,
           "zero public key was accepted");

    configuration = EncodedConfiguration{};
    configuration.hasPresharedKey = true;
    configuration.presharedKey.assign(32U, 0U);
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidPresharedKey,
           "zero preshared key was accepted");
}

void interfaceAddressesAreValidated()
{
    EncodedConfiguration configuration;
    configuration.interfaceAddresses = {
        {4U, {10U, 66U, 0U, 2U}},
        {4U, {10U, 66U, 0U, 2U}},
    };
    configuration.interfacePrefixes = {32U, 32U};
    expect(parse(configuration).error ==
               WireGuardConfigurationError::DuplicateValue,
           "duplicate interface address was accepted");

    configuration = EncodedConfiguration{};
    configuration.interfaceAddresses = {
        {4U, {127U, 0U, 0U, 1U}},
    };
    configuration.interfacePrefixes = {32U};
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidInterfaceAddress,
           "loopback interface address was accepted");

    configuration = EncodedConfiguration{};
    configuration.interfaceAddresses.clear();
    configuration.interfacePrefixes.clear();
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidInterfaceAddress,
           "empty interface address list was accepted");
}

void dnsServersAreValidated()
{
    EncodedConfiguration configuration;
    configuration.dnsServers = {
        {4U, {1U, 1U, 1U, 1U}},
        {4U, {1U, 1U, 1U, 1U}},
    };
    expect(parse(configuration).error ==
               WireGuardConfigurationError::DuplicateValue,
           "duplicate DNS server was accepted");

    configuration = EncodedConfiguration{};
    configuration.dnsServers = {
        {6U, std::vector<std::uint8_t>(16U, 0U)},
    };
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidDnsServer,
           "unspecified DNS server was accepted");
}

void endpointAndScalarBoundsAreValidated()
{
    EncodedConfiguration configuration;
    configuration.endpointPort = 0U;
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidEndpoint,
           "zero endpoint port was accepted");

    configuration = EncodedConfiguration{};
    configuration.endpoint = {224U, 0U, 0U, 1U};
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidEndpoint,
        "multicast endpoint was accepted");

    configuration = EncodedConfiguration{};
    configuration.endpoint = {169U, 254U, 1U, 2U};
    expect(
        parse(configuration).error ==
            WireGuardConfigurationError::InvalidEndpoint,
        "scope-less link-local endpoint was accepted");

    configuration = EncodedConfiguration{};
    configuration.endpointFamily = 6U;
    configuration.endpoint =
        std::vector<std::uint8_t>(16U, 0U);
    configuration.endpoint[10] = 0xffU;
    configuration.endpoint[11] = 0xffU;
    configuration.endpoint[12] = 198U;
    configuration.endpoint[13] = 51U;
    configuration.endpoint[14] = 100U;
    configuration.endpoint[15] = 9U;
    expect(
        parse(configuration).error ==
            WireGuardConfigurationError::InvalidEndpoint,
        "IPv4-mapped IPv6 endpoint was accepted");

    configuration = EncodedConfiguration{};
    configuration.mtu = 575U;
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidMtu,
           "undersized MTU was accepted");

    configuration = EncodedConfiguration{};
    configuration.keepalive = 65536U;
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidKeepalive,
           "oversized keepalive was accepted");
}

void allowedNetworksAreCanonicalAndUnique()
{
    EncodedConfiguration configuration;
    configuration.allowedNetworks = {
        {4U, {10U, 0U, 0U, 1U}},
    };
    configuration.allowedPrefixes = {24U};
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidAllowedNetwork,
           "network with host bits was accepted");

    configuration = EncodedConfiguration{};
    configuration.allowedNetworks = {
        {4U, {0U, 0U, 0U, 0U}},
        {4U, {0U, 0U, 0U, 0U}},
    };
    configuration.allowedPrefixes = {0U, 0U};
    expect(parse(configuration).error ==
               WireGuardConfigurationError::DuplicateValue,
           "duplicate allowed network was accepted");

    configuration = EncodedConfiguration{};
    configuration.allowedNetworks.clear();
    configuration.allowedPrefixes.clear();
    expect(parse(configuration).error ==
               WireGuardConfigurationError::InvalidAllowedNetwork,
           "empty allowed-network list was accepted");
}

void plaintextAndIndefiniteCborAreRejected()
{
    const std::string plaintext = "[Interface]\nPrivateKey = secret\n";
    auto ini = devour::agent::parseWireGuardConfigurationV1(SecretBytes(
        std::vector<std::uint8_t>(plaintext.begin(), plaintext.end())));
    expect(!ini.parsed(), "plaintext INI was accepted");

    auto indefinite = encode(EncodedConfiguration{});
    indefinite[0] = 0x9fU;
    auto result = devour::agent::parseWireGuardConfigurationV1(
        SecretBytes(std::move(indefinite)));
    expect(!result.parsed(), "indefinite CBOR was accepted");
}

[[nodiscard]] devour::agent::AgentProfileCandidate wireGuardCandidate(
    std::string protocol = "wg_adaptive",
    const CandidateTransport transport = CandidateTransport::Udp)
{
    return {
        .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = std::move(protocol),
        .priority = 100U,
        .transport = transport,
        .envelopeVersion = 1U,
        .recipientKeyId = "x25519-test",
    };
}

void protocolPolicyAcceptsFullTunnelUdp()
{
    const auto candidate = wireGuardCandidate();
    auto result = devour::agent::validateProtocolConfiguration(
        candidate, SecretBytes(encode(EncodedConfiguration{})));
    expect(result.validated(), "full-tunnel UDP configuration was rejected");
}

// The service issues ordinary managed WireGuard as connectivity-only. That
// policy alone is not an own network: 0.4.7 rejected every managed profile.
void protocolPolicyAcceptsManagedConnectivityOnly()
{
    auto candidate = wireGuardCandidate();
    candidate.probePolicy =
        devour::agent::AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    const auto result = devour::agent::validateProtocolConfiguration(
        candidate, SecretBytes(encode(EncodedConfiguration{})));
    expect(result.validated() && !result.wireGuard->ownLocalNetwork,
           "managed connectivity-only WireGuard configuration was rejected");
}

void protocolPolicyAcceptsHostnameV2()
{
    EncodedConfiguration configuration;
    configuration.version = 2U;
    configuration.endpointHostname = "wg-enx-01.example.net";
    auto result = devour::agent::validateProtocolConfiguration(
        wireGuardCandidate(), SecretBytes(encode(configuration)));
    expect(result.validated() && result.wireGuard->peer.endpointHostname ==
                                     configuration.endpointHostname,
           "policy rejected an authenticated v2 hostname target");
}

void reservedWireGuardBytesRequireExplicitEngineAdmission()
{
    using namespace devour::agent;
    for (const std::uint64_t version : {1U, 2U}) {
        EncodedConfiguration configuration;
        configuration.version = version;
        configuration.reserved = std::vector<std::uint8_t>{0U, 125U, 255U};
        const SecretBytes encoded(encode(configuration));
        const auto xray = validateProtocolConfiguration(wireGuardCandidate(), encoded, WireGuardReservedPolicy::Allow);
        expect(xray.validated() && xray.wireGuard->peer.reserved == std::array<std::uint8_t, 3U>{0U, 125U, 255U},
               "Xray admission discarded authenticated reserved bytes");
        expect(!validateProtocolConfiguration(wireGuardCandidate(), encoded).validated() &&
               parseWireGuardConfiguration(encoded).error == WireGuardConfigurationError::InvalidReserved &&
               !isValidSavedWireGuardConfiguration(*xray.wireGuard),
               "native or saved WireGuard admitted reserved bytes without a supporting engine");

        auto malformed = encode(configuration);
        expect(malformed[malformed.size() - 4U] == 0x43U, "invalid reserved fixture");
        malformed[malformed.size() - 4U] = 0x83U;
        expect(parseWireGuardConfiguration(SecretBytes(std::move(malformed)), WireGuardReservedPolicy::Allow).error ==
                   WireGuardConfigurationError::InvalidReserved,
               "reserved accepted an array instead of a canonical byte string");
        configuration.reserved->pop_back();
        expect(parseWireGuardConfiguration(SecretBytes(encode(configuration)), WireGuardReservedPolicy::Allow).error ==
                   WireGuardConfigurationError::InvalidReserved,
               "reserved accepted the wrong length");
    }
}

void protocolPolicyRejectsUnsupportedInputs()
{
    auto unsupported = devour::agent::validateProtocolConfiguration(
        wireGuardCandidate("internal_future_protocol"),
        SecretBytes(encode(EncodedConfiguration{})));
    expect(unsupported.error ==
               devour::agent::ProtocolConfigurationError::UnsupportedProtocol,
           "unsupported protocol was not classified");

    auto transport = devour::agent::validateProtocolConfiguration(
        wireGuardCandidate("wg_adaptive", CandidateTransport::TcpTls),
        SecretBytes(encode(EncodedConfiguration{})));
    expect(transport.error ==
               devour::agent::ProtocolConfigurationError::UnsupportedTransport,
           "non-UDP WireGuard transport was accepted");
}

void protocolPolicyRequiresDualStackLeakBoundary()
{
    EncodedConfiguration configuration;
    configuration.allowedNetworks = {
        {4U, {0U, 0U, 0U, 0U}},
    };
    configuration.allowedPrefixes = {0U};
    auto result = devour::agent::validateProtocolConfiguration(
        wireGuardCandidate(), SecretBytes(encode(configuration)));
    expect(result.error ==
               devour::agent::ProtocolConfigurationError::PolicyRejected,
           "missing IPv6 default leak boundary was accepted");

    configuration = EncodedConfiguration{};
    configuration.mtu = 1279U;
    result = devour::agent::validateProtocolConfiguration(
        wireGuardCandidate(), SecretBytes(encode(configuration)));
    expect(result.error ==
               devour::agent::ProtocolConfigurationError::PolicyRejected,
           "dual-stack configuration accepted MTU below IPv6 minimum");
}

void lanPolicyRequiresExactInternetComplementAndDerivedDnsOnly()
{
    using namespace devour::agent;
    EncodedConfiguration configuration;
    configuration.allowedNetworks.clear(); configuration.allowedPrefixes.clear();
    for (const auto& prefix : wireGuardLanAllowedNetworks()) {
        const auto count = prefix.address.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
        configuration.allowedNetworks.emplace_back(static_cast<std::uint64_t>(prefix.address.family),
            std::vector<std::uint8_t>(prefix.address.bytes.begin(),prefix.address.bytes.begin() + count));
        configuration.allowedPrefixes.push_back(prefix.prefixLength);
    }
    expect(configuration.allowedNetworks.size() == 40U, "LAN complement size changed");
    const auto validate = [&](const EncodedConfiguration& value) {
        return validateProtocolConfiguration(wireGuardCandidate(), SecretBytes(encode(value))).validated();
    };
    expect(validate(configuration), "exact signed dual-stack LAN complement rejected");
    auto parsed = parseAny(configuration);
    const auto covers = [&](const std::uint64_t family, const std::vector<std::uint8_t>& address) {
        return std::ranges::any_of(parsed.configuration->peer.allowedNetworks,[&](const auto& network) {
            if (static_cast<std::uint64_t>(network.address.family) != family) return false;
            for (unsigned bit = 0U; bit < network.prefixLength; ++bit)
                if ((network.address.bytes[bit / 8U] & (0x80U >> (bit % 8U))) !=
                    (address[bit / 8U] & (0x80U >> (bit % 8U)))) return false;
            return true;
        });
    };
    for (const auto& address : std::vector<std::vector<std::uint8_t>>{
            {10U,0U,0U,0U},{10U,255U,255U,255U},{172U,16U,0U,0U},{172U,31U,255U,255U},
            {192U,168U,0U,0U},{192U,168U,255U,255U}})
        expect(!covers(4U,address), "private IPv4 still enters LAN tunnel");
    for (const auto& address : std::vector<std::vector<std::uint8_t>>{
            {9U,255U,255U,255U},{11U,0U,0U,0U},{172U,15U,255U,255U},{172U,32U,0U,0U},
            {192U,167U,255U,255U},{192U,169U,0U,0U},{8U,8U,8U,8U}})
        expect(covers(4U,address), "public IPv4 escaped LAN tunnel");
    for (const auto first : {0xfcU,0xfdU}) {
        std::vector<std::uint8_t> address(16U,0U); address.front() = static_cast<std::uint8_t>(first);
        expect(!covers(6U,address), "IPv6 ULA still enters LAN tunnel");
    }
    std::vector<std::uint8_t> internet6(16U,0U); internet6[0] = 0x20U; internet6[1] = 1U;
    expect(covers(6U,internet6), "IPv6 Internet escaped LAN tunnel");
    std::vector<std::uint8_t> link6(16U,0U); link6[0] = 0xfeU; link6[1] = 0x80U;
    expect(!covers(6U,link6), "IPv6 link-local still enters LAN tunnel");
    for (const std::uint64_t version : {1U,2U}) {
        configuration.version = version;
        expect(validate(configuration), "LAN rejected an existing endpoint encoding");
    }
    auto missing = configuration; missing.allowedNetworks.erase(missing.allowedNetworks.begin());
    missing.allowedPrefixes.erase(missing.allowedPrefixes.begin());
    expect(!validate(missing), "missing Internet prefix accepted as LAN");
    auto extra = configuration; extra.allowedNetworks.emplace_back(4U,std::vector<std::uint8_t>{10U,1U,2U,3U});
    extra.allowedPrefixes.push_back(32U);
    expect(!validate(extra), "arbitrary private host accepted as LAN");
    extra.dnsServers = {{4U,{10U,1U,2U,3U}}};
    expect(validate(extra), "configured private DNS host route rejected");
    expect(!validate([&] { auto value = configuration; value.dnsServers = extra.dnsServers; return value; }()),
        "private DNS missing its exact tunnel host route accepted");
    extra.allowedPrefixes.back() = 24U; extra.allowedNetworks.back().second.back() = 0U;
    expect(!validate(extra), "private DNS authorized a broad LAN subnet route");

    std::vector<std::uint8_t> awg;
    appendArray(awg,3U); appendUnsigned(awg,2U); appendBytes(awg,encode(configuration));
    appendArray(awg,11U);
    for (const std::uint64_t value : {4U,40U,70U,0U,0U,0U,0U,101U,102U,103U,104U}) appendUnsigned(awg,value);
    auto awgResult = validateProtocolConfiguration(wireGuardCandidate("amneziawg"),SecretBytes(std::move(awg)));
    expect(awgResult.validated(), "AWG nested signed LAN complement rejected");
}

void localNetworkRoutesAreAuthenticatedExactAndBounded()
{
    using namespace devour::agent;
    EncodedConfiguration configuration;
    configuration.allowedNetworks.clear(); configuration.allowedPrefixes.clear();
    for (const auto& prefix : wireGuardLanAllowedNetworks()) {
        const auto count = prefix.address.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
        configuration.allowedNetworks.emplace_back(static_cast<std::uint64_t>(prefix.address.family),
            std::vector<std::uint8_t>(prefix.address.bytes.begin(), prefix.address.bytes.begin() + count));
        configuration.allowedPrefixes.push_back(prefix.prefixLength);
    }
    const auto addMember = [](auto& value, const std::uint8_t subnet, const std::uint8_t host) {
        const auto address = std::pair<std::uint64_t, std::vector<std::uint8_t>>{4U, {10U, subnet, 0U, host}};
        if (!value.localNetworkMembers) value.localNetworkMembers.emplace();
        value.localNetworkMembers->push_back(address);
        value.allowedNetworks.push_back(address);
        value.allowedPrefixes.push_back(32U);
    };
    addMember(configuration, 9U, 3U); addMember(configuration, 9U, 4U);
    const auto validate = [](const auto& value) {
        return validateProtocolConfiguration(wireGuardCandidate(), SecretBytes(encode(value)));
    };
    auto result = validate(configuration);
    expect(result.validated() && result.wireGuard->localNetworkMemberAddresses.size() == 2U &&
        wireGuardAllowedNetworksExcludeLan(result.wireGuard->peer.allowedNetworks,
            result.wireGuard->interfaceConfiguration.dnsServers, result.wireGuard->localNetworkMemberAddresses) &&
        wireGuardValidatedRoutesExcludeLan(result.wireGuard->peer.allowedNetworks,
            result.wireGuard->interfaceConfiguration.dnsServers),
        "authenticated entry members did not gain exact tunnel routes in LAN mode");
    auto malformed = configuration; malformed.localNetworkMembers.reset();
    expect(!validate(malformed).validated(), "private host route without signed roster was accepted");
    malformed = configuration; malformed.allowedNetworks.pop_back(); malformed.allowedPrefixes.pop_back();
    expect(!validate(malformed).validated(), "member without an exact /32 was accepted");
    malformed = configuration; malformed.allowedPrefixes.back() = 24U;
    malformed.allowedNetworks.back().second.back() = 0U;
    expect(!validate(malformed).validated(), "member authorized an entire private subnet");
    malformed = configuration; malformed.localNetworkMembers->pop_back();
    expect(!validate(malformed).validated(), "stale route survived member removal from the signed roster");
    malformed = configuration; malformed.localNetworkMembers->push_back(malformed.localNetworkMembers->front());
    expect(!parseAny(malformed).parsed(), "duplicate member route authority was accepted");
    malformed = configuration; malformed.localNetworkMembers->front().second = {8U, 8U, 8U, 8U};
    expect(!parseAny(malformed).parsed(), "public destination gained local-network authority");
    malformed = configuration; malformed.localNetworkMembers->clear();
    expect(!parseAny(malformed).parsed(), "empty extended roster was accepted instead of the legacy layout");
    for (std::uint8_t host = 5U; host < 35U; ++host) addMember(configuration, 9U, host);
    expect(configuration.localNetworkMembers->size() == 32U && validate(configuration).validated(),
        "sixteen dual-protocol members exceeded the old 64-route bound");
    addMember(configuration, 9U, 35U);
    expect(!parseAny(configuration).parsed(), "unbounded member list was accepted");
    configuration.localNetworkMembers->pop_back(); configuration.allowedNetworks.pop_back();
    configuration.allowedPrefixes.pop_back(); configuration.version = 2U;
    expect(validate(configuration).validated(), "hostname encoding lost signed member routes");
    std::vector<std::uint8_t> awg;
    appendArray(awg,3U); appendUnsigned(awg,2U); appendBytes(awg,encode(configuration)); appendArray(awg,11U);
    for (const std::uint64_t value : {4U,40U,70U,0U,0U,0U,0U,101U,102U,103U,104U}) appendUnsigned(awg,value);
    expect(validateProtocolConfiguration(wireGuardCandidate("amneziawg"),SecretBytes(std::move(awg))).validated(),
        "AmneziaWG discarded its entry-local route authority");
}

void savedWireGuardAdmissionSeparatesFullTunnelFromRosterAuthority()
{
    using namespace devour::agent;
    for (const auto version : {1U, 2U}) {
        EncodedConfiguration configuration;
        configuration.version = version;
        auto parsed = parseAny(configuration);
        expect(parsed.parsed() && isValidSavedWireGuardConfiguration(*parsed.configuration),
            "saved full-tunnel WireGuard literal/hostname was refused");
        expect(!isValidLocalWireGuardConfiguration(*parsed.configuration),
            "saved full tunnel acquired own-network authority");
        for (unsigned mutation = 0U; mutation < 7U; ++mutation) {
            auto changed = parseAny(configuration);
            expect(changed.parsed(), "saved predicate mutation fixture failed");
            auto& value = *changed.configuration;
            if (mutation == 0U) value.peer.allowedNetworks.pop_back();
            if (mutation == 1U) value.peer.allowedNetworks.push_back({
                .address = {.bytes = {10U, 77U, 0U, 3U}}, .prefixLength = 32U});
            if (mutation == 2U) value.localNetworkMemberAddresses.push_back({.bytes = {10U, 77U, 0U, 3U}});
            if (mutation == 3U) value.ownLocalNetwork = OwnWireGuardLocalNetwork{
                .controlAddress = {.bytes = {10U, 77U, 0U, 1U}}};
            if (mutation == 4U) value.interfaceConfiguration.listenPort = 51820U;
            if (mutation == 5U) value.interfaceConfiguration.mtu = 1279U;
            if (mutation == 6U) value.version = 3U;
            expect(!isValidSavedWireGuardConfiguration(value),
                "saved WireGuard admitted split routes, LAN authority or unsupported interface policy");
        }
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"valid configuration", validConfigurationParses},
        {"preshared key", presharedKeyParses},
        {"hostname configuration v2", hostnameConfigurationV2Parses},
        {
            "configuration v2 issuer vector",
            configurationV2MatchesIssuerVector,
        },
        {"malformed CBOR", malformedCborFailsClosed},
        {"version and bounds", versionAndBoundsAreEnforced},
        {"private and public keys", privateAndPublicKeysAreValidated},
        {"interface addresses", interfaceAddressesAreValidated},
        {"DNS servers", dnsServersAreValidated},
        {"endpoint and scalar bounds", endpointAndScalarBoundsAreValidated},
        {"endpoint hostname", endpointHostnameIsCanonicalAndBounded},
        {"allowed networks", allowedNetworksAreCanonicalAndUnique},
        {"plaintext and indefinite CBOR",
         plaintextAndIndefiniteCborAreRejected},
        {"protocol full-tunnel policy", protocolPolicyAcceptsFullTunnelUdp},
        {"managed connectivity-only policy", protocolPolicyAcceptsManagedConnectivityOnly},
        {"exact dual-stack LAN and tunnel DNS policy", lanPolicyRequiresExactInternetComplementAndDerivedDnsOnly},
        {"authenticated exact local-network routes", localNetworkRoutesAreAuthenticatedExactAndBounded},
        {"protocol hostname policy", protocolPolicyAcceptsHostnameV2},
        {"Xray-only authenticated reserved bytes", reservedWireGuardBytesRequireExplicitEngineAdmission},
        {"protocol allowlist", protocolPolicyRejectsUnsupportedInputs},
        {"protocol dual-stack policy",
         protocolPolicyRequiresDualStackLeakBoundary},
        {"saved full tunnels have no roster authority", savedWireGuardAdmissionSeparatesFullTunnelFromRosterAuthority},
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
