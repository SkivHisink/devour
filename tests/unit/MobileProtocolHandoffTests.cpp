#include "agent/ProtocolConfiguration.h"
#include "agent/mobile/MobileAmneziaWireGuardHandoff.h"
#include "agent/mobile/MobileProtocolHandoff.h"
#include "agent/mobile/MobileWireGuardHandoff.h"

#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardEndpoint;
using devour::agent::mobile::MobileProtocolHandoffError;
using devour::agent::mobile::MobileProtocolPayloadKind;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void mobileCapabilitiesRetainEveryRunnableCanonicalProtocol()
{
    const auto protocols = devour::agent::mobile::mobileRuntimeProtocolCodes();
    const std::set<std::string> actual(protocols.begin(), protocols.end());
    const std::set<std::string> expected{
        "wg_adaptive", "amneziawg", "xray_client", "hysteria2", "hy2_client",
        "hy2_adaptive", "hy2_adaptive_lan", "hy2_xray", "hy2_xray_lan", "openvpn"};
    expect(actual == expected && protocols.size() == actual.size(),
        "mobile capabilities dropped a runnable protocol or advertised an unsupported typed codec");
}

void appendHead(
    std::vector<std::uint8_t>& output,
    const std::uint8_t major,
    const std::uint64_t value)
{
    if (value < 24U) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | value));
    } else if (value <= 0xffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 24U));
        output.push_back(static_cast<std::uint8_t>(value));
    } else if (value <= 0xffffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 25U));
        output.push_back(static_cast<std::uint8_t>(value >> 8U));
        output.push_back(static_cast<std::uint8_t>(value));
    } else {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 26U));
        for (int shift = 24; shift >= 0; shift -= 8) {
            output.push_back(static_cast<std::uint8_t>(value >> shift));
        }
    }
}

void appendArray(std::vector<std::uint8_t>& output, const std::size_t size)
{
    appendHead(output, 4U, size);
}

void appendUnsigned(
    std::vector<std::uint8_t>& output, const std::uint64_t value)
{
    appendHead(output, 0U, value);
}

void appendBytes(
    std::vector<std::uint8_t>& output,
    const std::span<const std::uint8_t> value)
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

[[nodiscard]] WireGuardEndpoint endpoint()
{
    WireGuardEndpoint result;
    result.address.family = WireGuardAddressFamily::Ipv4;
    result.address.bytes[0] = 203U;
    result.address.bytes[1] = 0U;
    result.address.bytes[2] = 113U;
    result.address.bytes[3] = 10U;
    result.port = 443U;
    return result;
}

[[nodiscard]] WireGuardEndpoint wireGuardEndpoint()
{
    auto result = endpoint();
    result.port = 51820U;
    return result;
}

void appendEndpoint(std::vector<std::uint8_t>& output)
{
    appendArray(output, 3U);
    appendUnsigned(output, 4U);
    const std::array<std::uint8_t, 4U> bytes{203U, 0U, 113U, 10U};
    appendBytes(output, bytes);
    appendUnsigned(output, 443U);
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

[[nodiscard]] std::vector<std::uint8_t> wireGuardConfiguration()
{
    return hexBytes(
        "8302855820111111111111111111111111111111111111111111111111111111111111111100818304440a42000218208282044401010101820444080808081905008558202222222222222222222222222222222222222222222222222222222222222222f6827577672d656e782d30312e6578616d706c652e6e657419ca6c82830444000000000083065000000000000000000000000000000000001819");
}

[[nodiscard]] std::vector<std::uint8_t> amneziaConfiguration()
{
    std::vector<std::uint8_t> output;
    appendArray(output, 3U);
    appendUnsigned(output, 2U);
    const auto wireGuard = wireGuardConfiguration();
    appendBytes(output, wireGuard);
    appendArray(output, 11U);
    for (const auto value : std::array<std::uint64_t, 11U>{
             5U, 40U, 1000U, 128U, 128U, 0U, 0U,
             4136342092U, 1554590791U, 384387082U, 3318813352U}) {
        appendUnsigned(output, value);
    }
    return output;
}

[[nodiscard]] std::vector<std::uint8_t> xrayConfiguration()
{
    std::vector<std::uint8_t> output;
    appendArray(output, 9U);
    appendUnsigned(output, 1U);
    appendEndpoint(output);
    std::array<std::uint8_t, 16U> uuid{};
    uuid.fill(0x11U);
    uuid[6] = 0x41U;
    uuid[8] = 0x81U;
    appendBytes(output, uuid);
    std::array<std::uint8_t, 32U> publicKey{};
    publicKey.fill(0x22U);
    appendBytes(output, publicKey);
    appendText(output, "www.microsoft.com");
    const std::array<std::uint8_t, 4U> shortId{0x33U, 0x33U, 0x33U, 0x33U};
    appendBytes(output, shortId);
    appendUnsigned(output, 1U);
    appendUnsigned(output, 1U);
    appendUnsigned(output, 1500U);
    return output;
}

[[nodiscard]] std::vector<std::uint8_t> hysteriaConfiguration()
{
    std::vector<std::uint8_t> output;
    appendArray(output, 9U);
    appendUnsigned(output, 1U);
    appendEndpoint(output);
    appendText(output, "u123456@hy2");
    constexpr std::string_view password = "secret-token";
    appendBytes(output, std::span(
        reinterpret_cast<const std::uint8_t*>(password.data()),
        password.size()));
    appendText(output, "www.microsoft.com");
    appendUnsigned(output, 2U);
    std::array<std::uint8_t, 32U> pin{};
    pin.fill(0x44U);
    appendBytes(output, pin);
    appendUnsigned(output, 1500U);
    output.push_back(0xf4U);
    return output;
}

[[nodiscard]] std::vector<std::uint8_t> openVpnConfiguration()
{
    std::vector<std::uint8_t> output;
    appendArray(output, 10U);
    appendUnsigned(output, 1U);
    appendEndpoint(output);
    appendUnsigned(output, 1U);
    const std::string certificate =
        "-----BEGIN CERTIFICATE-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END CERTIFICATE-----\n";
    const std::string privateKey =
        "-----BEGIN PRIVATE KEY-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END PRIVATE KEY-----\n";
    const auto bytes = [](const std::string& value) {
        return std::span(
            reinterpret_cast<const std::uint8_t*>(value.data()),
            value.size());
    };
    appendBytes(output, bytes(certificate));
    appendBytes(output, bytes(certificate));
    appendBytes(output, bytes(privateKey));
    output.push_back(0xf6U);
    output.push_back(0xf6U);
    appendText(output, "vpn.example.net");
    appendUnsigned(output, 1500U);
    return output;
}

[[nodiscard]] AgentProfileCandidate candidate(
    std::string protocol,
    const CandidateTransport transport)
{
    return {
        .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = std::move(protocol),
        .transport = transport,
        .envelopeVersion = 1U,
        .recipientKeyId = "x25519-test",
    };
}

void everyEngineRoundTrips()
{
    auto parsedWireGuard = devour::agent::parseWireGuardConfiguration(
        SecretBytes(wireGuardConfiguration()));
    expect(parsedWireGuard.parsed(), "WireGuard fixture rejected");
    parsedWireGuard.configuration->peer.endpoint = endpoint();
    parsedWireGuard.configuration->peer.endpointHostname.reset();
    auto wireGuardBinary =
        devour::agent::mobile::encodeMobileWireGuardHandoff(
            *parsedWireGuard.configuration);
    expect(wireGuardBinary.encoded(), "WireGuard binary handoff rejected");
    auto wireGuardEnvelope =
        devour::agent::mobile::encodeMobileProtocolHandoff(
            candidate("wg_adaptive", CandidateTransport::Udp),
            MobileProtocolPayloadKind::WireGuardBinary,
            endpoint(), std::move(*wireGuardBinary.payload));
    auto decodedWireGuard =
        devour::agent::mobile::decodeMobileProtocolHandoff(
            wireGuardEnvelope.payload->bytes());
    expect(decodedWireGuard.decoded() &&
               decodedWireGuard.handoff->protocol == "wg_adaptive" &&
               decodedWireGuard.handoff->resolvedEndpoint == endpoint(),
           "WireGuard RBPH0001 round trip failed");

    auto parsedAmnezia = devour::agent::parseAmneziaWireGuardConfiguration(
        SecretBytes(amneziaConfiguration()));
    expect(parsedAmnezia.parsed(), "AmneziaWG fixture rejected");
    parsedAmnezia.configuration->wireGuard.peer.endpoint =
        wireGuardEndpoint();
    parsedAmnezia.configuration->wireGuard.peer.endpointHostname.reset();
    auto amneziaBinary =
        devour::agent::mobile::encodeMobileAmneziaWireGuardHandoff(
            *parsedAmnezia.configuration);
    expect(amneziaBinary.encoded(), "AmneziaWG binary handoff rejected");
    auto amneziaEnvelope =
        devour::agent::mobile::encodeMobileProtocolHandoff(
            candidate("amneziawg", CandidateTransport::Udp),
            MobileProtocolPayloadKind::AmneziaWireGuardBinary,
            wireGuardEndpoint(), std::move(*amneziaBinary.payload));
    expect(amneziaEnvelope.encoded(), "AmneziaWG envelope rejected");
    auto decodedAmnezia =
        devour::agent::mobile::decodeMobileProtocolHandoff(
            amneziaEnvelope.payload->bytes());
    expect(decodedAmnezia.decoded() &&
               decodedAmnezia.handoff->protocol == "amneziawg" &&
               decodedAmnezia.handoff->payloadKind ==
                   MobileProtocolPayloadKind::AmneziaWireGuardBinary &&
               decodedAmnezia.handoff->resolvedEndpoint ==
                   wireGuardEndpoint(),
           "AmneziaWG RBPH0001 round trip failed");

    struct Fixture {
        std::string protocol;
        CandidateTransport transport;
        WireGuardEndpoint preparedEndpoint;
        std::vector<std::uint8_t> configuration;
    };
    std::vector<Fixture> fixtures;
    fixtures.push_back({
        "xray_client", CandidateTransport::TcpTls, endpoint(),
        xrayConfiguration()});
    fixtures.push_back({
        "hysteria2", CandidateTransport::UdpQuic, endpoint(),
        hysteriaConfiguration()});
    fixtures.push_back({
        "hy2_client", CandidateTransport::UdpQuic, endpoint(),
        hysteriaConfiguration()});
    fixtures.push_back({
        "openvpn", CandidateTransport::Udp, endpoint(),
        openVpnConfiguration()});
    for (auto& fixture : fixtures) {
        const auto encoded =
            devour::agent::mobile::encodeMobileProtocolHandoff(
                candidate(fixture.protocol, fixture.transport),
                MobileProtocolPayloadKind::TypedCbor,
                fixture.preparedEndpoint,
                SecretBytes(std::move(fixture.configuration)));
        expect(encoded.encoded(), fixture.protocol + " handoff rejected");
        const auto decoded =
            devour::agent::mobile::decodeMobileProtocolHandoff(
                encoded.payload->bytes());
        expect(decoded.decoded() &&
                   decoded.handoff->protocol == fixture.protocol &&
                   decoded.handoff->transport == fixture.transport &&
                   decoded.handoff->resolvedEndpoint ==
                       fixture.preparedEndpoint,
               fixture.protocol + " handoff round trip failed");
    }
}

void tamperAndCrossEngineConfusionFailClosed()
{
    auto encoded = devour::agent::mobile::encodeMobileProtocolHandoff(
        candidate("xray_client", CandidateTransport::TcpTls),
        MobileProtocolPayloadKind::TypedCbor, endpoint(),
        SecretBytes(xrayConfiguration()));
    expect(encoded.encoded(), "tamper fixture rejected");
    std::vector<std::uint8_t> tampered(
        encoded.payload->bytes().begin(), encoded.payload->bytes().end());
    tampered[12] = 4U;
    expect(devour::agent::mobile::decodeMobileProtocolHandoff(tampered).error ==
               MobileProtocolHandoffError::UnsupportedProtocol,
           "engine/protocol mismatch accepted");
    tampered.assign(
        encoded.payload->bytes().begin(), encoded.payload->bytes().end());
    tampered[20] ^= 1U;
    expect(!devour::agent::mobile::decodeMobileProtocolHandoff(tampered)
                .decoded(),
           "resolved literal endpoint tamper accepted");
    expect(!devour::agent::mobile::encodeMobileProtocolHandoff(
                candidate("xray_client", CandidateTransport::Udp),
                MobileProtocolPayloadKind::TypedCbor, endpoint(),
                SecretBytes(xrayConfiguration())).encoded(),
           "cross-protocol transport accepted");
    expect(!devour::agent::mobile::encodeMobileProtocolHandoff(
                candidate("openvpn", CandidateTransport::Udp),
                MobileProtocolPayloadKind::WireGuardBinary, endpoint(),
                SecretBytes(openVpnConfiguration())).encoded(),
           "OpenVPN accepted a WireGuard payload kind");
    expect(!devour::agent::mobile::encodeMobileProtocolHandoff(
                candidate("amneziawg", CandidateTransport::Udp),
                MobileProtocolPayloadKind::TypedCbor, wireGuardEndpoint(),
                SecretBytes(amneziaConfiguration())).encoded(),
           "AmneziaWG accepted a typed-CBOR engine payload");
    expect(!devour::agent::mobile::encodeMobileProtocolHandoff(
                candidate("wg_adaptive", CandidateTransport::Udp),
                MobileProtocolPayloadKind::AmneziaWireGuardBinary,
                wireGuardEndpoint(), SecretBytes(amneziaConfiguration()))
                .encoded(),
           "WireGuard accepted an AmneziaWG payload kind");
}

void signedValidityRoundTripsAndRejectsMalformedMetadata()
{
    const devour::agent::AgentProfileValidity validity{
        .issuedAtUnixSeconds = 900U, .refreshAfterUnixSeconds = 950U,
        .notBeforeUnixSeconds = 900U, .offlineUsableUntilUnixSeconds = 1100U,
        .continueExistingUntilUnixSeconds = 1200U, .notAfterUnixSeconds = 1300U,
        .epoch = 8U, .bootSessionId = std::string(64U, 'a'), .bootElapsedMilliseconds = 5000U};
    const devour::agent::ProfileValidityClockSample anchor{
        .wallUnixSeconds = 1000U, .elapsedMilliseconds = 5000U,
        .bootId = std::string(64U, 'a')};
    const auto encoded = devour::agent::mobile::encodeMobileProtocolHandoff(
        candidate("xray_client", CandidateTransport::TcpTls),
        MobileProtocolPayloadKind::TypedCbor, endpoint(),
        SecretBytes(xrayConfiguration()), validity, anchor, std::string(64U, 'b'), 7U);
    expect(encoded.encoded(), "schema2 handoff rejected");
    const auto decoded = devour::agent::mobile::decodeMobileProtocolHandoff(encoded.payload->bytes());
    expect(decoded.decoded() && decoded.handoff->validity == validity &&
        decoded.handoff->validityAnchor == anchor, "signed deadline or anchor changed in transit");
    for (const std::size_t offset : {48U, 64U, 88U, 112U}) {
        std::vector<std::uint8_t> changed(encoded.payload->bytes().begin(), encoded.payload->bytes().end());
        if (offset == 112U) {
            changed[offset] = 'Z';
        } else {
            for (std::size_t index = 0U; index < 8U; ++index) changed[offset + index] = 0U;
        }
        expect(!devour::agent::mobile::decodeMobileProtocolHandoff(changed).decoded(),
            "malformed schema2 validity accepted");
    }
    expect(!devour::agent::mobile::encodeMobileProtocolHandoff(
        candidate("xray_client", CandidateTransport::TcpTls),
        MobileProtocolPayloadKind::TypedCbor, endpoint(), SecretBytes(xrayConfiguration()),
        validity).encoded(), "schema2 native handoff omitted durable clock anchor");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"mobile exact executable capabilities", mobileCapabilitiesRetainEveryRunnableCanonicalProtocol},
        {"five engine handoffs", everyEngineRoundTrips},
        {"tamper and confusion", tamperAndCrossEngineConfusionFailClosed},
        {"schema2 signed validity and protected anchor", signedValidityRoundTripsAndRejectsMalformedMetadata},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
