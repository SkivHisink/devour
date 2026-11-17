#pragma once

#include "client/SelfHostedKeyCatalog.h"
#include "agent/WireGuardConfiguration.h"

namespace devour::client {

struct NativeWireGuardImportResult {
    std::optional<agent::WireGuardConfiguration> configuration;
    std::optional<SelfHostedLocalNetworkMetadata> localNetwork;
    [[nodiscard]] bool parsed() const noexcept
    { return configuration.has_value() && localNetwork.has_value(); }
};

// Restricted data parser only. Never runs wg-quick, a shell or configuration
// directives. The input must describe one IPv4 /32 device and one numeric peer.
[[nodiscard]] NativeWireGuardImportResult parseNativeWireGuardImport(
    std::string_view text, SelfHostedLocalNetworkMetadata metadata) noexcept;
[[nodiscard]] std::optional<SelfHostedLocalNetworkMetadata>
parseSelfHostedLocalNetworkMetadataJson(std::string_view text) noexcept;
[[nodiscard]] bool isValidSelfHostedLocalNetworkMetadata(
    const SelfHostedLocalNetworkMetadata& metadata,
    bool requireDeviceBinding = true) noexcept;
[[nodiscard]] bool selfHostedWireGuardMetadataMatches(
    const SelfHostedLocalNetworkMetadata& metadata,
    const agent::WireGuardConfiguration& configuration) noexcept;
[[nodiscard]] std::optional<agent::WireGuardIpAddress>
parseSelfHostedIpv4(std::string_view text) noexcept;
[[nodiscard]] std::string selfHostedIpv4Text(const agent::WireGuardIpAddress& address);
[[nodiscard]] profile::SecretBytes encodeNativeWireGuardConfiguration(
    const agent::WireGuardConfiguration& configuration);

} // namespace devour::client
