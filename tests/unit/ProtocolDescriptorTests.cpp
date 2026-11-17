#include "agent/ProtocolDescriptor.h"

#include <functional>
#include <iostream>
#include <set>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::ProtocolEngineKind;
using devour::profile::CandidateTransport;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void registryContainsEveryProductProtocol()
{
    const auto descriptors = devour::agent::protocolDescriptors();
    std::set<std::string> codes;
    for (const auto& descriptor : descriptors) {
        expect(!descriptor.code.empty() &&
                   !descriptor.publicCatalogCode.empty(),
               "descriptor contains an empty code");
        expect(codes.emplace(descriptor.code).second,
               "descriptor code is duplicated");
    }

    for (const std::string code : {
             "wg_adaptive",
             "amneziawg",
             "xray_client",
             "vmess",
             "trojan",
             "shadowsocks",
             "vless_tls",
             "hysteria2",
             "hy2_client",
             "openvpn",
         }) {
        expect(codes.contains(code), "product protocol is absent: " + code);
    }
}

void publicCodesStaySeparateFromExecutableCodes()
{
    const auto* wireGuard =
        devour::agent::findProtocolDescriptor("wg_adaptive");
    const auto* xray =
        devour::agent::findProtocolDescriptor("xray_client");
    expect(wireGuard && wireGuard->publicCatalogCode == "wireguard",
           "WireGuard public mapping changed");
    expect(xray && xray->publicCatalogCode == "xray" &&
               xray->engine == ProtocolEngineKind::XrayReality,
           "Xray/Reality mapping changed");
    expect(devour::agent::findProtocolDescriptor("wireguard") == nullptr,
           "public catalog code became an executable protocol code");
    expect(devour::agent::findProtocolDescriptor("xray") == nullptr,
           "public Xray code became an executable protocol code");
}

void transportMatrixIsFailClosed()
{
    const auto* wireGuard =
        devour::agent::findProtocolDescriptor("wg_adaptive");
    const auto* amnezia =
        devour::agent::findProtocolDescriptor("amneziawg");
    const auto* xray =
        devour::agent::findProtocolDescriptor("xray_client");
    const auto* hysteria =
        devour::agent::findProtocolDescriptor("hy2_xray_lan");
    const auto* openVpn =
        devour::agent::findProtocolDescriptor("openvpn");
    expect(wireGuard && amnezia && xray && hysteria && openVpn,
           "transport test descriptor is absent");

    expect(devour::agent::protocolSupportsTransport(
               *wireGuard, CandidateTransport::Udp) &&
               !devour::agent::protocolSupportsTransport(
                   *wireGuard, CandidateTransport::TcpTls),
           "WireGuard transport matrix widened");
    expect(devour::agent::protocolSupportsTransport(
               *amnezia, CandidateTransport::Udp) &&
               !devour::agent::protocolSupportsTransport(
                   *amnezia, CandidateTransport::UdpQuic),
           "AmneziaWG transport matrix widened");
    expect(devour::agent::protocolSupportsTransport(
               *xray, CandidateTransport::TcpTls) &&
               !devour::agent::protocolSupportsTransport(
                   *xray, CandidateTransport::Tcp),
           "Xray/Reality transport matrix widened");
    expect(devour::agent::protocolSupportsTransport(
               *hysteria, CandidateTransport::UdpQuic) &&
               !devour::agent::protocolSupportsTransport(
                   *hysteria, CandidateTransport::Udp),
           "Hysteria2 transport matrix widened");
    expect(devour::agent::protocolSupportsTransport(
               *openVpn, CandidateTransport::Udp) &&
               devour::agent::protocolSupportsTransport(
                   *openVpn, CandidateTransport::TcpTls) &&
               !devour::agent::protocolSupportsTransport(
                   *openVpn, CandidateTransport::UdpQuic),
           "OpenVPN transport matrix changed");
}

void hysteriaModesShareOneEngineAndPublicCode()
{
    for (const std::string code : {
             "hysteria2",
             "hy2_client",
             "hy2_adaptive",
             "hy2_adaptive_lan",
             "hy2_xray",
             "hy2_xray_lan",
         }) {
        const auto* descriptor =
            devour::agent::findProtocolDescriptor(code);
        expect(descriptor &&
                   descriptor->engine == ProtocolEngineKind::Hysteria2 &&
                   descriptor->publicCatalogCode == "hysteria2",
               "Hysteria2 mode mapping changed: " + code);
    }
}

void xrayEntriesShareOneEngineWithDistinctCapabilities()
{
    const auto* vmess = devour::agent::findProtocolDescriptor("vmess");
    const auto* trojan = devour::agent::findProtocolDescriptor("trojan");
    const auto* shadowsocks = devour::agent::findProtocolDescriptor("shadowsocks");
    const auto* vlessTls = devour::agent::findProtocolDescriptor("vless_tls");
    expect(vmess && trojan && shadowsocks && vlessTls &&
               vmess->publicCatalogCode == "vmess" &&
               trojan->publicCatalogCode == "trojan" &&
               shadowsocks->publicCatalogCode == "shadowsocks" &&
               vlessTls->publicCatalogCode == "vless_tls" &&
               vmess->engine == ProtocolEngineKind::XrayReality &&
               trojan->engine == ProtocolEngineKind::XrayReality &&
               shadowsocks->engine == ProtocolEngineKind::XrayReality &&
               vlessTls->engine == ProtocolEngineKind::XrayReality,
           "Xray entries do not map to distinct codes and the shared engine");
    expect(devour::agent::protocolSupportsTransport(*vmess, CandidateTransport::Tcp) &&
               devour::agent::protocolSupportsTransport(*vmess, CandidateTransport::TcpTls) &&
               !devour::agent::protocolSupportsTransport(*trojan, CandidateTransport::Tcp) &&
               devour::agent::protocolSupportsTransport(*trojan, CandidateTransport::TcpTls),
           "VMess/Trojan TLS capability contract changed");
    for (const auto transport : {CandidateTransport::Udp, CandidateTransport::UdpQuic}) {
        expect(!devour::agent::protocolSupportsTransport(*vmess, transport) &&
                   !devour::agent::protocolSupportsTransport(*trojan, transport),
               "Xray entry accepted an uncontained datagram transport");
    }
    expect(devour::agent::protocolSupportsTransport(*shadowsocks, CandidateTransport::Tcp) &&
               devour::agent::protocolSupportsTransport(*shadowsocks, CandidateTransport::Udp) &&
               !devour::agent::protocolSupportsTransport(*shadowsocks, CandidateTransport::TcpTls) &&
               !devour::agent::protocolSupportsTransport(*shadowsocks, CandidateTransport::UdpQuic),
           "Shadowsocks TCP/UDP capability contract changed");
    expect(devour::agent::protocolSupportsTransport(*vlessTls, CandidateTransport::TcpTls) &&
               !devour::agent::protocolSupportsTransport(*vlessTls, CandidateTransport::Tcp) &&
               !devour::agent::protocolSupportsTransport(*vlessTls, CandidateTransport::Udp) &&
               !devour::agent::protocolSupportsTransport(*vlessTls, CandidateTransport::UdpQuic),
           "VLESS TLS capability contract changed");
    expect(!devour::agent::isCanonicalExecutableProtocolCode("VMESS") &&
               !devour::agent::isCanonicalExecutableProtocolCode("ss") &&
               !devour::agent::isCanonicalExecutableProtocolCode("vless"),
           "unsupported protocol alias became executable");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"complete product registry", registryContainsEveryProductProtocol},
        {"public/executable namespaces", publicCodesStaySeparateFromExecutableCodes},
        {"transport matrix", transportMatrixIsFailClosed},
        {"Hysteria2 modes", hysteriaModesShareOneEngineAndPublicCode},
        {"Xray entry capabilities", xrayEntriesShareOneEngineWithDistinctCapabilities},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
