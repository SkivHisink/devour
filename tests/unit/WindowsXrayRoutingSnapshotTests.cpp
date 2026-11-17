#include "agent/windows/WindowsXrayRoutingSnapshot.h"

#include <nlohmann/json.hpp>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
using namespace devour::agent;
void expect(const bool condition, const char* message)
{
    if (!condition) { std::cerr << "FAIL: " << message << '\n'; std::exit(EXIT_FAILURE); }
}
WireGuardIpPrefix v4(const std::uint8_t last = 7U)
{
    return {.address = {.family = WireGuardAddressFamily::Ipv4,
        .bytes = {203U, 0U, 113U, last}}, .prefixLength = 32U};
}
}

int main()
{
    using Json = nlohmann::json;
    const auto empty = encodeWindowsXrayRoutingSnapshot({});
    expect(empty && Json::parse(*empty).at("prefixes").empty(), "explicit empty snapshot");
    WireGuardIpPrefix ula{.address = {.family = WireGuardAddressFamily::Ipv6,
        .bytes = {0xfdU, 0x12U}}, .prefixLength = 64U};
    const std::vector<WireGuardIpPrefix> selections{v4(), ula, v4()};
    const auto encoded = encodeWindowsXrayRoutingSnapshot(selections);
    expect(encoded.has_value(), "dual-stack selected projection");
    const auto json = Json::parse(*encoded);
    expect(json.size() == 2U && json.at("schema") == 1U && json.at("prefixes").size() == 2U,
        "bounded deduplicated schema");
    expect(json.at("prefixes")[0] == "203.0.113.7/32" &&
        json.at("prefixes")[1] == "fd12:0:0:0:0:0:0:0/64", "numeric selectors only");
    auto invalid = v4(); invalid.prefixLength = 24U;
    expect(!encodeWindowsXrayRoutingSnapshot(std::span(&invalid, 1)), "host bits refused");
    invalid = v4(); invalid.address.bytes[5] = 1U;
    expect(!encodeWindowsXrayRoutingSnapshot(std::span(&invalid, 1)), "IPv4 tail refused");
    invalid = v4(); invalid.address.family = static_cast<WireGuardAddressFamily>(9);
    expect(!encodeWindowsXrayRoutingSnapshot(std::span(&invalid, 1)), "unknown family refused");
    for (const auto bytes : {std::array<std::uint8_t, 16>{},
            std::array<std::uint8_t, 16>{128U}}) {
        const WireGuardIpPrefix capture{.address = {.family = WireGuardAddressFamily::Ipv4,
            .bytes = bytes}, .prefixLength = 1U};
        expect(!encodeWindowsXrayRoutingSnapshot(std::span(&capture, 1)), "capture halves never select sites");
    }
    std::vector<WireGuardIpPrefix> boundary(MaximumWindowsXrayRoutingPrefixes, v4());
    expect(encodeWindowsXrayRoutingSnapshot(boundary).has_value(), "input count boundary");
    boundary.push_back(v4());
    int writes = 0;
    expect(!publishWindowsXrayRoutingSnapshot(boundary, [&](auto) { ++writes; return true; }) && writes == 0,
        "invalid input never reaches writer");
    expect(!publishWindowsXrayRoutingSnapshot(selections, [&](auto) { ++writes; return false; }),
        "failed atomic publication refuses acknowledgement");
    expect(!publishWindowsXrayRoutingSnapshot(selections, [](auto) -> bool { throw std::runtime_error("fixture"); }),
        "writer exception fails closed");
    expect(publishWindowsXrayRoutingSnapshot(selections, [&](auto text) { return text == *encoded; }),
        "exact encoded projection published");
    std::cout << "PASS: routing snapshot validation, bounds, publication and failure controls\n";
}
