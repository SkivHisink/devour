#include "agent/ProtocolConfiguration.h"

#include <algorithm>
#include <utility>

namespace devour::agent {

bool isSupportedProtocolConfiguration(
    const std::string_view protocol) noexcept
{
    return findProtocolDescriptor(protocol) != nullptr;
}

ProtocolConfigurationResult validateProtocolConfiguration(
    const AgentProfileCandidate& candidate,
    const profile::SecretBytes& plaintext) noexcept
{
    return validateProtocolConfiguration(candidate, plaintext, WireGuardReservedPolicy::Refuse);
}

ProtocolConfigurationResult validateProtocolConfiguration(
    const AgentProfileCandidate& candidate,
    const profile::SecretBytes& plaintext,
    const WireGuardReservedPolicy reservedPolicy) noexcept
{
    const ProtocolDescriptor* const descriptor =
        findProtocolDescriptor(candidate.protocol);
    if (!descriptor) {
        return {.error = ProtocolConfigurationError::UnsupportedProtocol};
    }
    if (!protocolSupportsTransport(*descriptor, candidate.transport)) {
        return {.error = ProtocolConfigurationError::UnsupportedTransport};
    }

    const auto fullTunnelWireGuard = [](const WireGuardConfiguration& value) {
        const bool fullTunnel = wireGuardConfigurationHasDefaultRoute(
                   value, WireGuardAddressFamily::Ipv4) &&
            wireGuardConfigurationHasDefaultRoute(
                   value, WireGuardAddressFamily::Ipv6);
        const bool lan = wireGuardAllowedNetworksExcludeLan(value.peer.allowedNetworks,
            value.interfaceConfiguration.dnsServers, value.localNetworkMemberAddresses);
        const bool exactMembers = std::ranges::all_of(value.localNetworkMemberAddresses, [&](const auto& address) {
            return std::ranges::count(value.peer.allowedNetworks,
                WireGuardIpPrefix{.address = address, .prefixLength = 32U}) == 1;
        });
        return (fullTunnel || lan) && exactMembers &&
            value.interfaceConfiguration.mtu >= 1280U;
    };
    const auto mappedTypedError = [](
        const TypedProtocolConfigurationError error) {
        return error == TypedProtocolConfigurationError::InvalidPolicy ||
                error ==
                    TypedProtocolConfigurationError::InvalidObfuscation
            ? ProtocolConfigurationError::PolicyRejected
            : ProtocolConfigurationError::InvalidConfiguration;
    };

    switch (descriptor->engine) {
    case ProtocolEngineKind::WireGuard: {
        auto parsed = parseWireGuardConfiguration(plaintext, reservedPolicy);
        if (!parsed.parsed()) {
            return {
                .error = ProtocolConfigurationError::InvalidConfiguration,
            };
        }
        if (!fullTunnelWireGuard(*parsed.configuration)) {
            return {.error = ProtocolConfigurationError::PolicyRejected};
        }
        if (parsed.configuration->ownLocalNetwork &&
            candidate.probePolicy != AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly) {
            return {.error = ProtocolConfigurationError::PolicyRejected};
        }
        // Connectivity-only is also the service's ordinary managed WireGuard
        // policy, so it is not evidence of an own network. Only a configuration
        // that carries own-network metadata must satisfy the local rules; the
        // stage path enforces them for every local key source.
        if (parsed.configuration->ownLocalNetwork &&
            !isValidLocalWireGuardConfiguration(*parsed.configuration)) {
            return {.error = ProtocolConfigurationError::PolicyRejected};
        }
        return {
            .wireGuard = std::move(parsed.configuration),
            .error = ProtocolConfigurationError::None,
        };
    }
    case ProtocolEngineKind::AmneziaWireGuard: {
        auto parsed = parseAmneziaWireGuardConfiguration(plaintext);
        if (!parsed.parsed()) {
            return {.error = mappedTypedError(parsed.error)};
        }
        if (parsed.configuration->wireGuard.ownLocalNetwork)
            return {.error = ProtocolConfigurationError::PolicyRejected};
        if (!fullTunnelWireGuard(parsed.configuration->wireGuard)) {
            return {.error = ProtocolConfigurationError::PolicyRejected};
        }
        return {
            .amneziaWireGuard = std::move(parsed.configuration),
            .error = ProtocolConfigurationError::None,
        };
    }
    case ProtocolEngineKind::XrayReality: {
        auto parsed = parseXrayRealityConfiguration(plaintext);
        if (!parsed.parsed()) {
            return {.error = mappedTypedError(parsed.error)};
        }
        const auto& configuration = *parsed.configuration;
        const bool protocolMatches =
            (candidate.protocol == "xray_client" &&
             configuration.entryProtocol == XrayEntryProtocol::VlessReality) ||
            (candidate.protocol == "vmess" &&
             configuration.entryProtocol == XrayEntryProtocol::Vmess) ||
            (candidate.protocol == "trojan" &&
             configuration.entryProtocol == XrayEntryProtocol::Trojan) ||
            (candidate.protocol == "shadowsocks" &&
             configuration.entryProtocol == XrayEntryProtocol::Shadowsocks) ||
            (candidate.protocol == "vless_tls" &&
             configuration.entryProtocol == XrayEntryProtocol::VlessTls);
        const auto expectedTransport = configuration.tls
            ? profile::CandidateTransport::TcpTls
            : profile::CandidateTransport::Tcp;
        const bool transportMatches = configuration.entryProtocol == XrayEntryProtocol::Shadowsocks
            ? (candidate.transport == profile::CandidateTransport::Tcp ||
               candidate.transport == profile::CandidateTransport::Udp)
            : candidate.transport == expectedTransport;
        if (!protocolMatches || !transportMatches) {
            return {.error = ProtocolConfigurationError::PolicyRejected};
        }
        return {
            .xrayReality = std::move(parsed.configuration),
            .error = ProtocolConfigurationError::None,
        };
    }
    case ProtocolEngineKind::Hysteria2: {
        auto parsed = parseHysteria2Configuration(plaintext);
        if (!parsed.parsed()) {
            return {.error = mappedTypedError(parsed.error)};
        }
        const bool lanMode = candidate.protocol.ends_with("_lan");
        if (lanMode && !parsed.configuration->excludeLan) {
            return {.error = ProtocolConfigurationError::PolicyRejected};
        }
        return {
            .hysteria2 = std::move(parsed.configuration),
            .error = ProtocolConfigurationError::None,
        };
    }
    case ProtocolEngineKind::OpenVpn: {
        auto parsed = parseOpenVpnConfiguration(plaintext);
        if (!parsed.parsed()) {
            return {.error = mappedTypedError(parsed.error)};
        }
        const bool transportMatches =
            (candidate.transport == profile::CandidateTransport::Udp &&
             parsed.configuration->transport == OpenVpnTransport::Udp) ||
            (candidate.transport == profile::CandidateTransport::TcpTls &&
             parsed.configuration->transport == OpenVpnTransport::TcpTls);
        if (!transportMatches) {
            return {.error = ProtocolConfigurationError::PolicyRejected};
        }
        return {
            .openVpn = std::move(parsed.configuration),
            .error = ProtocolConfigurationError::None,
        };
    }
    }
    return {.error = ProtocolConfigurationError::UnsupportedProtocol};
}

std::string_view protocolConfigurationErrorCode(
    const ProtocolConfigurationError error) noexcept
{
    switch (error) {
    case ProtocolConfigurationError::None:
        return "none";
    case ProtocolConfigurationError::UnsupportedProtocol:
        return "unsupported_protocol";
    case ProtocolConfigurationError::UnsupportedTransport:
        return "unsupported_transport";
    case ProtocolConfigurationError::InvalidConfiguration:
        return "invalid_configuration";
    case ProtocolConfigurationError::PolicyRejected:
        return "policy_rejected";
    }
    return "unknown";
}

} // namespace devour::agent
