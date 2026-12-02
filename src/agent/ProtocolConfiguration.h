#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/TypedProtocolConfigurations.h"
#include "agent/WireGuardConfiguration.h"

#include <optional>
#include <string_view>

namespace devour::agent {

enum class ProtocolConfigurationError {
    None,
    UnsupportedProtocol,
    UnsupportedTransport,
    InvalidConfiguration,
    PolicyRejected,
};

struct ProtocolConfigurationResult {
    std::optional<WireGuardConfiguration> wireGuard;
    std::optional<AmneziaWireGuardConfiguration> amneziaWireGuard;
    std::optional<XrayRealityConfiguration> xrayReality;
    std::optional<Hysteria2Configuration> hysteria2;
    std::optional<OpenVpnConfiguration> openVpn;
    ProtocolConfigurationError error{
        ProtocolConfigurationError::None};

    [[nodiscard]] bool validated() const noexcept
    {
        const std::size_t configurations =
            static_cast<std::size_t>(wireGuard.has_value()) +
            static_cast<std::size_t>(amneziaWireGuard.has_value()) +
            static_cast<std::size_t>(xrayReality.has_value()) +
            static_cast<std::size_t>(hysteria2.has_value()) +
            static_cast<std::size_t>(openVpn.has_value());
        return configurations == 1U &&
            error == ProtocolConfigurationError::None;
    }
};

[[nodiscard]] bool isSupportedProtocolConfiguration(
    std::string_view protocol) noexcept;

[[nodiscard]] ProtocolConfigurationResult
validateProtocolConfiguration(
    const AgentProfileCandidate& candidate,
    const profile::SecretBytes& plaintext) noexcept;

[[nodiscard]] ProtocolConfigurationResult
validateProtocolConfiguration(
    const AgentProfileCandidate& candidate,
    const profile::SecretBytes& plaintext,
    WireGuardReservedPolicy reservedPolicy) noexcept;

[[nodiscard]] std::string_view protocolConfigurationErrorCode(
    ProtocolConfigurationError error) noexcept;

} // namespace devour::agent
