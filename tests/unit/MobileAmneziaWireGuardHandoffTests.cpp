#include "agent/TypedProtocolConfigurations.h"
#include "agent/WireGuardConfiguration.h"
#include "agent/mobile/MobileAmneziaWireGuardHandoff.h"
#include "agent/mobile/MobileWireGuardHandoff.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::AmneziaWireGuardConfiguration;
using devour::agent::AmneziaWireGuardConfigurationVersionV2;
using devour::agent::WireGuardAddressFamily;
using devour::agent::mobile::MobileAmneziaWireGuardHandoffError;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] std::vector<std::uint8_t> hexBytes(
    const std::string_view value)
{
    const auto nibble = [](const char character) -> std::uint8_t {
        if (character >= '0' && character <= '9') {
            return static_cast<std::uint8_t>(character - '0');
        }
        if (character >= 'a' && character <= 'f') {
            return static_cast<std::uint8_t>(character - 'a' + 10);
        }
        throw std::runtime_error("invalid test hex");
    };
    std::vector<std::uint8_t> output;
    output.reserve(value.size() / 2U);
    for (std::size_t index = 0U; index < value.size(); index += 2U) {
        output.push_back(static_cast<std::uint8_t>(
            (nibble(value[index]) << 4U) | nibble(value[index + 1U])));
    }
    return output;
}

[[nodiscard]] AmneziaWireGuardConfiguration configuration()
{
    auto parsed = devour::agent::parseWireGuardConfiguration(SecretBytes(
        hexBytes(
            "8302855820111111111111111111111111111111111111111111111111111111111111111100818304440a42000218208282044401010101820444080808081905008558202222222222222222222222222222222222222222222222222222222222222222f6827577672d656e782d30312e6578616d706c652e6e657419ca6c82830444000000000083065000000000000000000000000000000000001819")));
    expect(parsed.parsed(), "WireGuard fixture rejected");
    parsed.configuration->peer.endpoint.address.family =
        WireGuardAddressFamily::Ipv4;
    parsed.configuration->peer.endpoint.address.bytes.fill(0U);
    parsed.configuration->peer.endpoint.address.bytes[0] = 203U;
    parsed.configuration->peer.endpoint.address.bytes[1] = 0U;
    parsed.configuration->peer.endpoint.address.bytes[2] = 113U;
    parsed.configuration->peer.endpoint.address.bytes[3] = 10U;
    parsed.configuration->peer.endpoint.port = 51820U;
    parsed.configuration->peer.endpointHostname.reset();
    return {
        .wireGuard = std::move(*parsed.configuration),
        .obfuscation = {
            .version = AmneziaWireGuardConfigurationVersionV2,
            .junkPacketCount = 5U,
            .junkPacketMinimumSize = 40U,
            .junkPacketMaximumSize = 1000U,
            .initiationPadding = 128U,
            .responsePadding = 256U,
            .cookiePadding = 64U,
            .dataPadding = 96U,
            .messageHeaders = {
                4136342092U,
                1554590791U,
                384387082U,
                3318813352U,
            },
        },
    };
}

[[nodiscard]] std::vector<std::uint8_t> encodedBytes()
{
    const auto source = configuration();
    const auto encoded =
        devour::agent::mobile::encodeMobileAmneziaWireGuardHandoff(source);
    expect(encoded.encoded(), "valid RBMA0001 payload rejected");
    return {
        encoded.payload->bytes().begin(), encoded.payload->bytes().end()};
}

void roundTripPreservesAllObfuscationFields()
{
    const auto source = configuration();
    const auto encoded =
        devour::agent::mobile::encodeMobileAmneziaWireGuardHandoff(source);
    expect(encoded.encoded(), "valid AmneziaWG handoff was not encoded");
    const auto decoded =
        devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(
            encoded.payload->bytes());
    expect(decoded.decoded(), "valid AmneziaWG handoff was not decoded");
    const auto& actual = decoded.configuration->obfuscation;
    const auto& expected = source.obfuscation;
    expect(actual.version == expected.version &&
               actual.junkPacketCount == expected.junkPacketCount &&
               actual.junkPacketMinimumSize ==
                   expected.junkPacketMinimumSize &&
               actual.junkPacketMaximumSize ==
                   expected.junkPacketMaximumSize &&
               actual.initiationPadding == expected.initiationPadding &&
               actual.responsePadding == expected.responsePadding &&
               actual.cookiePadding == expected.cookiePadding &&
               actual.dataPadding == expected.dataPadding &&
               actual.messageHeaders == expected.messageHeaders,
           "RBMA0001 changed an AmneziaWG obfuscation field");
    expect(decoded.configuration->wireGuard.peer.endpoint ==
                   source.wireGuard.peer.endpoint &&
               !decoded.configuration->wireGuard.peer.endpointHostname
                    .has_value(),
           "RBMA0001 changed the prepared endpoint");
}

void malformedAndUnsupportedPayloadsFailClosed()
{
    auto bytes = encodedBytes();
    bytes[0] ^= 1U;
    expect(
        devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(bytes)
                .error ==
            MobileAmneziaWireGuardHandoffError::UnsupportedVersion,
        "unknown RBMA version accepted");

    bytes = encodedBytes();
    bytes[8] ^= 1U;
    expect(
        devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(bytes)
                .error == MobileAmneziaWireGuardHandoffError::Malformed,
        "tampered RBMA total size accepted");

    bytes = encodedBytes();
    bytes[10] ^= 1U;
    expect(
        devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(bytes)
                .error == MobileAmneziaWireGuardHandoffError::Malformed,
        "tampered nested RBMH size accepted");

    bytes = encodedBytes();
    bytes[60] = 1U;
    expect(
        devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(bytes)
                .error == MobileAmneziaWireGuardHandoffError::Malformed,
        "non-zero RBMA reserved bytes accepted");
}

void invalidObfuscationAndEngineConfusionFailClosed()
{
    auto bytes = encodedBytes();
    bytes[12] = 3U;
    expect(
        devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(bytes)
                .error ==
            MobileAmneziaWireGuardHandoffError::UnsupportedVersion,
        "unknown AmneziaWG configuration version accepted");

    bytes = encodedBytes();
    for (std::size_t index = 0U; index < 4U; ++index) {
        bytes[48U + index] = bytes[44U + index];
    }
    expect(
        devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(bytes)
                .error ==
            MobileAmneziaWireGuardHandoffError::InvalidObfuscation,
        "duplicate AmneziaWG message headers accepted");

    auto source = configuration();
    source.obfuscation.junkPacketMinimumSize = 1001U;
    source.obfuscation.junkPacketMaximumSize = 1000U;
    expect(!devour::agent::mobile::encodeMobileAmneziaWireGuardHandoff(source)
                .encoded(),
           "invalid AmneziaWG padding bounds encoded");

    source = configuration();
    auto wireGuard = devour::agent::mobile::encodeMobileWireGuardHandoff(
        source.wireGuard);
    expect(wireGuard.encoded(), "ordinary WireGuard fixture rejected");
    expect(
        !devour::agent::mobile::decodeMobileAmneziaWireGuardHandoff(
             wireGuard.payload->bytes())
             .decoded(),
        "ordinary WireGuard payload accepted as AmneziaWG");
    const auto amnezia =
        devour::agent::mobile::encodeMobileAmneziaWireGuardHandoff(source);
    expect(amnezia.encoded(), "AmneziaWG fixture rejected");
    expect(!devour::agent::mobile::decodeMobileWireGuardHandoff(
                amnezia.payload->bytes())
                .decoded(),
           "AmneziaWG payload accepted as ordinary WireGuard");
}

void unresolvedEndpointsAreRejected()
{
    auto source = configuration();
    source.wireGuard.peer.endpointHostname = "vpn.example.net";
    const auto encoded =
        devour::agent::mobile::encodeMobileAmneziaWireGuardHandoff(source);
    expect(!encoded.encoded() &&
               encoded.error ==
                   MobileAmneziaWireGuardHandoffError::UnresolvedEndpoint,
           "unresolved AmneziaWG endpoint encoded");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"round trip", roundTripPreservesAllObfuscationFields},
        {"malformed payloads", malformedAndUnsupportedPayloadsFailClosed},
        {"obfuscation and engine confusion",
         invalidObfuscationAndEngineConfusionFailClosed},
        {"resolved endpoints", unresolvedEndpointsAreRejected},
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
