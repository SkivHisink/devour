#pragma once
#include "agent/ForeignVpnClassifier.h"
#include <nlohmann/json.hpp>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>

namespace devour::test {
[[nodiscard]] inline std::uint32_t fixtureIpv4(const std::string& text)
{
    std::istringstream stream(text);
    std::uint32_t result = 0U;
    for (unsigned i = 0U; i < 4U; ++i) {
        unsigned octet = 0U;
        if (!(stream >> octet) || octet > 255U) throw std::runtime_error("invalid CorpVpn IPv4 fixture");
        result = (result << 8U) | octet;
        if (i < 3U && stream.get() != '.') throw std::runtime_error("invalid CorpVpn IPv4 separator");
    }
    return result;
}
// Exact read-only capture supplied for CL4, including all 63 maintenance
// rows. Never reconstruct the missing part of an example route listing.
[[nodiscard]] inline std::vector<agent::foreignvpn::Ipv4RouteClaim> corpVpnRouteClaims(const std::uint64_t luid = 16U)
{
#ifdef DEVOUR_TEST_CORPVPN_ROUTES_PATH
    const auto path = std::filesystem::path(DEVOUR_TEST_CORPVPN_ROUTES_PATH);
#else
    const auto path = std::filesystem::path(__FILE__).parent_path().parent_path() /
        "fixtures" / "bughunt-20261020" / "corpvpn-routes.json";
#endif
    std::ifstream stream(path);
    if (!stream) throw std::runtime_error("CorpVpn route fixture missing");
    nlohmann::json fixture; stream >> fixture;
    if (fixture.at("routeCount") != 63U || fixture.at("routes").size() != 63U)
        throw std::runtime_error("CorpVpn fixture must contain the exact 63 captured rows");
    std::vector<agent::foreignvpn::Ipv4RouteClaim> result;
    for (const auto& row : fixture.at("routes")) {
        const auto prefix = row.at("DestinationPrefix").get<std::string>();
        const auto slash = prefix.find('/');
        if (slash == std::string::npos || row.at("AddressFamily") != 2U)
            throw std::runtime_error("invalid CorpVpn captured route family/prefix");
        result.push_back({.network = fixtureIpv4(prefix.substr(0U, slash)),
            .prefixLength = static_cast<std::uint8_t>(std::stoul(prefix.substr(slash + 1U))),
            .interfaceId = luid,
            .metric = row.at("RouteMetric").get<std::uint64_t>() + row.at("InterfaceMetric").get<std::uint64_t>(),
            .foreignVpn = true});
    }
    return result;
}
} // namespace devour::test
