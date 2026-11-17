#include "failover/NetworkScope.h"

#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <optional>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::failover {
namespace {

constexpr std::string_view ScopeDomain =
    "Devour.UnderlayNetworkScope.v1";

[[nodiscard]] std::optional<std::uint8_t> hexNibble(
    const char value) noexcept
{
    if (value >= '0' && value <= '9') {
        return static_cast<std::uint8_t>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<std::uint8_t>(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return static_cast<std::uint8_t>(value - 'A' + 10);
    }
    return std::nullopt;
}

[[nodiscard]] std::string hexDigest(
    const std::span<const std::uint8_t, 32> digest)
{
    constexpr std::array<char, 16> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
    };
    std::string result;
    result.reserve(64U);
    for (const std::uint8_t byte : digest) {
        result.push_back(Hex[(byte >> 4U) & 0x0fU]);
        result.push_back(Hex[byte & 0x0fU]);
    }
    return result;
}

} // namespace

NetworkScopeProvider::NetworkScopeProvider(
    std::unique_ptr<INetworkSnapshotSource> source,
    std::vector<NetworkGuid> excludedAdapterIds)
    : source_(std::move(source))
{
    if (!source_ || excludedAdapterIds.empty() ||
        !std::ranges::all_of(excludedAdapterIds, isValidNetworkGuid)) {
        throw std::invalid_argument(
            "invalid network-scope provider configuration");
    }
    excludedAdapterIds_ = [ids = std::move(excludedAdapterIds)] { return ids; };
}

NetworkScopeProvider::NetworkScopeProvider(
    std::unique_ptr<INetworkSnapshotSource> source,
    ExcludedAdapterIdsSource excludedAdapterIds)
    : source_(std::move(source))
    , excludedAdapterIds_(std::move(excludedAdapterIds))
{
    if (!source_ || !excludedAdapterIds_) {
        throw std::invalid_argument(
            "invalid network-scope provider configuration");
    }
}

NetworkScopeResult NetworkScopeProvider::currentScope()
{
    return scopeFor({});
}

NetworkScopeResult NetworkScopeProvider::currentScopeForEndpoint(const std::string_view numericAddress)
{
    if (numericAddress.empty() || numericAddress.size() > 45U) return {};
    return scopeFor(numericAddress);
}

NetworkScopeResult NetworkScopeProvider::scopeFor(const std::string_view numericAddress)
{
    try {
        const std::vector<NetworkGuid> excludedAdapterIds =
            excludedAdapterIds_();
        if (excludedAdapterIds.empty() ||
            !std::ranges::all_of(excludedAdapterIds, isValidNetworkGuid)) {
            return {};
        }
        NetworkSnapshot observed = numericAddress.empty()
            ? source_->underlaySnapshot(excludedAdapterIds)
            : source_->snapshotForEndpoint(numericAddress, excludedAdapterIds);
        if (observed.status == NetworkSnapshotStatus::Unavailable) {
            return {
                .status = NetworkScopeStatus::Unavailable,
            };
        }
        if (observed.status != NetworkSnapshotStatus::Available ||
            observed.networks.empty() ||
            observed.networks.size() > MaximumObservedNetworks) {
            return {};
        }

        std::vector<NetworkGuid> eligibleNetworkIds;
        eligibleNetworkIds.reserve(observed.networks.size());
        for (const auto& network : observed.networks) {
            if (!isValidNetworkGuid(network.networkId) ||
                network.adapterIds.empty() ||
                network.adapterIds.size() >
                    MaximumObservedConnectionsPerNetwork) {
                return {};
            }

            bool hasEligibleAdapter = false;
            for (const auto& adapterId : network.adapterIds) {
                if (!isValidNetworkGuid(adapterId)) {
                    return {};
                }
                if (std::ranges::find(excludedAdapterIds, adapterId) ==
                    excludedAdapterIds.end()) {
                    hasEligibleAdapter = true;
                }
            }
            if (network.connected && hasEligibleAdapter) {
                eligibleNetworkIds.push_back(network.networkId);
            }
        }

        std::ranges::sort(eligibleNetworkIds);
        const auto duplicate = std::ranges::adjacent_find(
            eligibleNetworkIds);
        if (duplicate != eligibleNetworkIds.end()) {
            return {};
        }
        if (eligibleNetworkIds.empty()) {
            return {
                .status = NetworkScopeStatus::Unavailable,
            };
        }

        std::string canonical;
        canonical.reserve(
            ScopeDomain.size() + 3U +
            (eligibleNetworkIds.size() * NetworkGuid{}.size()));
        canonical.append(ScopeDomain);
        canonical.push_back('\0');
        canonical.push_back(static_cast<char>(
            (eligibleNetworkIds.size() >> 8U) & 0xffU));
        canonical.push_back(static_cast<char>(
            eligibleNetworkIds.size() & 0xffU));
        for (const auto& networkId : eligibleNetworkIds) {
            canonical.append(
                reinterpret_cast<const char*>(networkId.data()),
                networkId.size());
        }

        const auto digest = profile::sha256(canonical);
        if (!digest.has_value()) {
            return {};
        }
        return {
            .status = NetworkScopeStatus::Available,
            .scopeId = hexDigest(*digest),
        };
    } catch (...) {
        return {};
    }
}

bool isValidNetworkGuid(const NetworkGuid& guid) noexcept
{
    return std::ranges::any_of(
        guid, [](const std::uint8_t byte) { return byte != 0U; });
}

std::optional<NetworkGuid> parseCanonicalNetworkGuid(
    const std::string_view value) noexcept
{
    if (value.size() != 36U ||
        value[8] != '-' || value[13] != '-' ||
        value[18] != '-' || value[23] != '-') {
        return std::nullopt;
    }

    NetworkGuid result{};
    std::size_t output = 0U;
    for (std::size_t input = 0U; input < value.size();) {
        if (value[input] == '-') {
            ++input;
            continue;
        }
        if (input + 1U >= value.size() ||
            output >= result.size()) {
            return std::nullopt;
        }
        const auto high = hexNibble(value[input]);
        const auto low = hexNibble(value[input + 1U]);
        if (!high.has_value() || !low.has_value()) {
            return std::nullopt;
        }
        result[output++] = static_cast<std::uint8_t>(
            (*high << 4U) | *low);
        input += 2U;
    }
    if (output != result.size() || !isValidNetworkGuid(result)) {
        return std::nullopt;
    }
    return result;
}

} // namespace devour::failover
