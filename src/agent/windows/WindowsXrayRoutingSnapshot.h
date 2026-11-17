#pragma once

#include "agent/WireGuardConfiguration.h"

#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsXrayRoutingPrefixes = 1024U;
inline constexpr std::size_t MaximumWindowsXrayRoutingSnapshotBytes = 131072U;

// Internal selected-site / DNS / authorized probe projection. It never contains
// full-capture routes, executable paths, credentials or observed traffic.
[[nodiscard]] std::optional<std::string> encodeWindowsXrayRoutingSnapshot(
    std::span<const WireGuardIpPrefix>) noexcept;
[[nodiscard]] bool publishWindowsXrayRoutingSnapshot(
    std::span<const WireGuardIpPrefix>,
    const std::function<bool(std::string_view)>& writer) noexcept;
[[nodiscard]] std::filesystem::path windowsXrayRoutingSnapshotPath(
    const std::filesystem::path& identityDirectory);

#ifdef _WIN32
// Called under the network policy's serialization, before any DNS/probe ACK.
// Uses the existing machine-private no-reparse atomic state writer.
[[nodiscard]] bool writeWindowsXrayRoutingSnapshot(
    const std::filesystem::path& identityDirectory,
    std::span<const WireGuardIpPrefix>) noexcept;
#endif

} // namespace devour::agent
