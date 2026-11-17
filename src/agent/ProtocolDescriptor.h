#pragma once

#include "profile/ProfileManifest.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace devour::agent {

enum class ProtocolEngineKind : std::uint8_t {
    WireGuard,
    AmneziaWireGuard,
    XrayReality,
    Hysteria2,
    OpenVpn,
};

enum class ProtocolTransportMask : std::uint8_t {
    None = 0U,
    Udp = 1U << 0U,
    UdpQuic = 1U << 1U,
    Tcp = 1U << 2U,
    TcpTls = 1U << 3U,
};

struct ProtocolDescriptor {
    std::string_view code;
    std::string_view publicCatalogCode;
    ProtocolEngineKind engine{ProtocolEngineKind::WireGuard};
    ProtocolTransportMask transports{ProtocolTransportMask::None};
};

[[nodiscard]] std::span<const ProtocolDescriptor>
protocolDescriptors() noexcept;

[[nodiscard]] const ProtocolDescriptor* findProtocolDescriptor(
    std::string_view protocol) noexcept;

[[nodiscard]] bool protocolSupportsTransport(
    const ProtocolDescriptor& descriptor,
    profile::CandidateTransport transport) noexcept;

[[nodiscard]] bool isCanonicalExecutableProtocolCode(
    std::string_view protocol) noexcept;

} // namespace devour::agent
