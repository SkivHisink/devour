#include "agent/android/AndroidEndpointPreparationProtocol.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

namespace protocol = devour::agent::android_endpoint::protocol;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardIpAddress;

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

[[nodiscard]] WireGuardIpAddress ipv6(const std::uint8_t suffix)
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

[[nodiscard]] protocol::Response successResponse(
    const WireGuardIpAddress& address)
{
    protocol::Response response{
        .status = protocol::Status::Success,
        .address = address,
    };
    response.routeToken.fill(0x5aU);
    return response;
}

void requestsRoundTripExactly()
{
    const protocol::Request numeric{
        .signedEndpoint = {
            .address = ipv4({198U, 51U, 100U, 9U}),
            .port = 51820U,
        },
    };
    const auto numericEncoded = protocol::encodeRequest(numeric);
    expect(numericEncoded.size() == protocol::RequestHeaderSize &&
               std::ranges::equal(
                   std::string_view("RBEP0001"),
                   std::string_view(
                       reinterpret_cast<const char*>(
                           numericEncoded.data()),
                       8U)),
           "numeric RBEP0001 request has the wrong shape");
    const auto numericDecoded = protocol::decodeRequest(numericEncoded);
    expect(numericDecoded.has_value() &&
               !numericDecoded->hostname.has_value() &&
               numericDecoded->signedEndpoint == numeric.signedEndpoint,
           "numeric RBEP0001 request did not round trip");

    const protocol::Request hostname{
        .signedEndpoint = {.port = 443U},
        .hostname = "wg-enx-01.example.net",
    };
    const auto hostnameEncoded = protocol::encodeRequest(hostname);
    expect(hostnameEncoded.size() ==
               protocol::RequestHeaderSize + hostname.hostname->size(),
           "hostname RBEP0001 request has the wrong size");
    const auto hostnameDecoded = protocol::decodeRequest(hostnameEncoded);
    expect(hostnameDecoded.has_value() &&
               hostnameDecoded->hostname == hostname.hostname &&
               hostnameDecoded->signedEndpoint.port == 443U &&
               protocol::encodeRequest(*hostnameDecoded) == hostnameEncoded,
           "hostname RBEP0001 request did not round trip");
}

void responsesRoundTripExactly()
{
    for (const auto& response : {
             successResponse(ipv4({203U, 0U, 113U, 77U})),
             successResponse(ipv6(77U)),
             protocol::Response{.status = protocol::Status::Unavailable},
             protocol::failureResponse(),
         }) {
        const auto encoded = protocol::encodeResponse(response);
        expect(std::ranges::equal(
                   std::string_view("RBEQ0001"),
                   std::string_view(
                       reinterpret_cast<const char*>(encoded.data()), 8U)),
               "RBEQ0001 response magic changed");
        const auto decoded = protocol::decodeResponse(encoded);
        expect(decoded.has_value() && decoded->status == response.status,
               "RBEQ0001 response did not round trip");
        if (response.status == protocol::Status::Success) {
            expect(decoded->address == response.address &&
                       decoded->routeToken == response.routeToken,
                   "successful endpoint response changed");
        }
    }
}

void malformedRequestsFailClosed()
{
    const protocol::Request numeric{
        .signedEndpoint = {
            .address = ipv4({198U, 51U, 100U, 9U}),
            .port = 51820U,
        },
    };
    const auto valid = protocol::encodeRequest(numeric);
    auto badMagic = valid;
    badMagic[0] ^= 0xffU;
    auto badMode = valid;
    badMode[8] = 0xffU;
    auto badFamily = valid;
    badFamily[9] = 5U;
    auto badLength = valid;
    badLength[10] = 1U;
    auto zeroPort = valid;
    zeroPort[12] = 0U;
    zeroPort[13] = 0U;
    auto reserved = valid;
    reserved[14] = 1U;
    auto paddedIpv4 = valid;
    paddedIpv4[20] = 1U;
    auto truncated = valid;
    truncated.pop_back();
    auto trailing = valid;
    trailing.push_back(0U);
    for (const auto& malformed : {
             badMagic,
             badMode,
             badFamily,
             badLength,
             zeroPort,
             reserved,
             paddedIpv4,
             truncated,
             trailing,
         }) {
        expect(!protocol::decodeRequest(malformed).has_value(),
               "malformed RBEP0001 request decoded");
    }

    auto hostname = protocol::Request{
        .signedEndpoint = {.port = 51820U},
        .hostname = "UPPER.example.net",
    };
    expect(protocol::encodeRequest(hostname).empty(),
           "non-canonical endpoint hostname encoded");
    hostname.hostname = "wg.example.net";
    hostname.signedEndpoint.address.bytes[0] = 1U;
    expect(protocol::encodeRequest(hostname).empty(),
           "hostname request carried an ambiguous numeric address");
}

void malformedResponsesFailClosed()
{
    const auto valid = protocol::encodeResponse(
        successResponse(ipv4({203U, 0U, 113U, 77U})));
    auto badMagic = valid;
    badMagic[0] ^= 0xffU;
    auto badStatus = valid;
    badStatus[8] = 0xffU;
    auto badFamily = valid;
    badFamily[9] = 5U;
    auto reserved = valid;
    reserved[10] = 1U;
    auto paddedIpv4 = valid;
    paddedIpv4[16] = 1U;
    auto zeroToken = valid;
    std::ranges::fill(
        std::span(zeroToken).subspan(28U),
        static_cast<std::uint8_t>(0U));
    std::vector<std::vector<std::uint8_t>> malformed{
        {badMagic.begin(), badMagic.end()},
        {badStatus.begin(), badStatus.end()},
        {badFamily.begin(), badFamily.end()},
        {reserved.begin(), reserved.end()},
        {paddedIpv4.begin(), paddedIpv4.end()},
        {zeroToken.begin(), zeroToken.end()},
    };
    malformed.emplace_back(valid.begin(), valid.end() - 1);
    malformed.emplace_back(valid.begin(), valid.end());
    malformed.back().push_back(0U);
    auto errorPayload = protocol::encodeResponse(
        protocol::Response{.status = protocol::Status::Unavailable});
    errorPayload[12] = 1U;
    malformed.emplace_back(errorPayload.begin(), errorPayload.end());
    for (const auto& encoded : malformed) {
        expect(!protocol::decodeResponse(encoded).has_value(),
               "malformed RBEQ0001 response decoded");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"request round trips", requestsRoundTripExactly},
        {"response round trips", responsesRoundTripExactly},
        {"request rejection", malformedRequestsFailClosed},
        {"response rejection", malformedResponsesFailClosed},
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
