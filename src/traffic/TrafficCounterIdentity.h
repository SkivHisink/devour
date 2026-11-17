#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace devour::traffic {

inline constexpr std::size_t TrafficCounterEpochBytes = 32U;
using TrafficCounterEpoch =
    std::array<std::uint8_t, TrafficCounterEpochBytes>;

enum class TrafficCounterProvenance : std::uint8_t {
    Unavailable = 0U,
    WireGuardPeer = 1U,
    AmneziaWireGuardPeer = 2U,
    InterfaceProcess = 3U,
};

[[nodiscard]] constexpr std::uint8_t trafficCounterProvenanceCode(
    const TrafficCounterProvenance provenance) noexcept
{
    return static_cast<std::uint8_t>(provenance);
}

[[nodiscard]] constexpr std::optional<TrafficCounterProvenance>
trafficCounterProvenanceFromCode(const std::uint8_t code) noexcept
{
    switch (code) {
    case trafficCounterProvenanceCode(
        TrafficCounterProvenance::Unavailable):
        return TrafficCounterProvenance::Unavailable;
    case trafficCounterProvenanceCode(
        TrafficCounterProvenance::WireGuardPeer):
        return TrafficCounterProvenance::WireGuardPeer;
    case trafficCounterProvenanceCode(
        TrafficCounterProvenance::AmneziaWireGuardPeer):
        return TrafficCounterProvenance::AmneziaWireGuardPeer;
    case trafficCounterProvenanceCode(
        TrafficCounterProvenance::InterfaceProcess):
        return TrafficCounterProvenance::InterfaceProcess;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] constexpr bool isPeerTrafficCounterProvenance(
    const TrafficCounterProvenance provenance) noexcept
{
    return provenance == TrafficCounterProvenance::WireGuardPeer ||
        provenance == TrafficCounterProvenance::AmneziaWireGuardPeer;
}

[[nodiscard]] constexpr bool isZeroTrafficCounterEpoch(
    const TrafficCounterEpoch& epoch) noexcept
{
    for (const std::uint8_t byte : epoch) {
        if (byte != 0U) return false;
    }
    return true;
}

struct TrafficCounterIdentity {
    TrafficCounterProvenance provenance{
        TrafficCounterProvenance::Unavailable};
    TrafficCounterEpoch epoch{};

    [[nodiscard]] constexpr bool isPeer() const noexcept
    {
        return isPeerTrafficCounterProvenance(provenance) &&
            !isZeroTrafficCounterEpoch(epoch);
    }

    [[nodiscard]] constexpr bool operator==(
        const TrafficCounterIdentity&) const noexcept = default;
};

[[nodiscard]] constexpr bool hasTrafficCounterEpoch(
    const TrafficCounterIdentity& identity) noexcept
{
    return !isZeroTrafficCounterEpoch(identity.epoch);
}

[[nodiscard]] constexpr bool hasUsableTrafficCounterIdentity(
    const TrafficCounterIdentity& identity) noexcept
{
    return identity.provenance != TrafficCounterProvenance::Unavailable &&
        hasTrafficCounterEpoch(identity);
}

} // namespace devour::traffic
