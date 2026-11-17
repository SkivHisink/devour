#include "agent/ProtocolDescriptor.h"

#include <array>
#include <ranges>

namespace devour::agent {
namespace {

constexpr ProtocolTransportMask operator|(
    const ProtocolTransportMask left,
    const ProtocolTransportMask right) noexcept
{
    return static_cast<ProtocolTransportMask>(
        static_cast<std::uint8_t>(left) |
        static_cast<std::uint8_t>(right));
}

constexpr std::array<ProtocolDescriptor, 14U> Descriptors{{
    {
        .code = "wg_adaptive",
        .publicCatalogCode = "wireguard",
        .engine = ProtocolEngineKind::WireGuard,
        .transports = ProtocolTransportMask::Udp,
    },
    {
        .code = "amneziawg",
        .publicCatalogCode = "amneziawg",
        .engine = ProtocolEngineKind::AmneziaWireGuard,
        .transports = ProtocolTransportMask::Udp,
    },
    {
        .code = "xray_client",
        .publicCatalogCode = "xray",
        .engine = ProtocolEngineKind::XrayReality,
        .transports = ProtocolTransportMask::TcpTls,
    },
    {
        .code = "vmess",
        .publicCatalogCode = "vmess",
        .engine = ProtocolEngineKind::XrayReality,
        .transports = ProtocolTransportMask::Tcp | ProtocolTransportMask::TcpTls,
    },
    {
        .code = "trojan",
        .publicCatalogCode = "trojan",
        .engine = ProtocolEngineKind::XrayReality,
        .transports = ProtocolTransportMask::TcpTls,
    },
    {
        .code = "shadowsocks",
        .publicCatalogCode = "shadowsocks",
        .engine = ProtocolEngineKind::XrayReality,
        .transports = ProtocolTransportMask::Tcp | ProtocolTransportMask::Udp,
    },
    {
        .code = "vless_tls",
        .publicCatalogCode = "vless_tls",
        .engine = ProtocolEngineKind::XrayReality,
        .transports = ProtocolTransportMask::TcpTls,
    },
    {
        .code = "hysteria2",
        .publicCatalogCode = "hysteria2",
        .engine = ProtocolEngineKind::Hysteria2,
        .transports = ProtocolTransportMask::UdpQuic,
    },
    {
        .code = "hy2_client",
        .publicCatalogCode = "hysteria2",
        .engine = ProtocolEngineKind::Hysteria2,
        .transports = ProtocolTransportMask::UdpQuic,
    },
    {
        .code = "hy2_adaptive",
        .publicCatalogCode = "hysteria2",
        .engine = ProtocolEngineKind::Hysteria2,
        .transports = ProtocolTransportMask::UdpQuic,
    },
    {
        .code = "hy2_adaptive_lan",
        .publicCatalogCode = "hysteria2",
        .engine = ProtocolEngineKind::Hysteria2,
        .transports = ProtocolTransportMask::UdpQuic,
    },
    {
        .code = "hy2_xray",
        .publicCatalogCode = "hysteria2",
        .engine = ProtocolEngineKind::Hysteria2,
        .transports = ProtocolTransportMask::UdpQuic,
    },
    {
        .code = "hy2_xray_lan",
        .publicCatalogCode = "hysteria2",
        .engine = ProtocolEngineKind::Hysteria2,
        .transports = ProtocolTransportMask::UdpQuic,
    },
    {
        .code = "openvpn",
        .publicCatalogCode = "openvpn",
        .engine = ProtocolEngineKind::OpenVpn,
        .transports =
            ProtocolTransportMask::Udp |
            ProtocolTransportMask::TcpTls,
    },
}};

[[nodiscard]] constexpr ProtocolTransportMask transportMask(
    const profile::CandidateTransport transport) noexcept
{
    switch (transport) {
    case profile::CandidateTransport::Udp:
        return ProtocolTransportMask::Udp;
    case profile::CandidateTransport::UdpQuic:
        return ProtocolTransportMask::UdpQuic;
    case profile::CandidateTransport::Tcp:
        return ProtocolTransportMask::Tcp;
    case profile::CandidateTransport::TcpTls:
        return ProtocolTransportMask::TcpTls;
    }
    return ProtocolTransportMask::None;
}

} // namespace

std::span<const ProtocolDescriptor> protocolDescriptors() noexcept
{
    return Descriptors;
}

const ProtocolDescriptor* findProtocolDescriptor(
    const std::string_view protocol) noexcept
{
    const auto descriptor = std::ranges::find(
        Descriptors, protocol, &ProtocolDescriptor::code);
    return descriptor == Descriptors.end() ? nullptr : &*descriptor;
}

bool protocolSupportsTransport(
    const ProtocolDescriptor& descriptor,
    const profile::CandidateTransport transport) noexcept
{
    return (static_cast<std::uint8_t>(descriptor.transports) &
            static_cast<std::uint8_t>(transportMask(transport))) != 0U;
}

bool isCanonicalExecutableProtocolCode(
    const std::string_view protocol) noexcept
{
    return findProtocolDescriptor(protocol) != nullptr;
}

} // namespace devour::agent
