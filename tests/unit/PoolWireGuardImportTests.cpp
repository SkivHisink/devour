#include "client/PoolWireGuardImport.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/TypedProtocolConfigurations.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour::client;
using namespace devour::agent;
using Error = PoolWireGuardImportError;

void expect(const bool condition, const std::string_view message)
{ if (!condition) throw std::runtime_error(std::string(message)); }

std::string syntheticKey(const std::uint8_t byte)
{
    std::array<std::uint8_t, 32U> bytes{}; bytes.fill(byte);
    std::array<unsigned char, 45U> encoded{};
    expect(EVP_EncodeBlock(encoded.data(), bytes.data(), static_cast<int>(bytes.size())) == 44, "synthetic key encoding failed");
    return {reinterpret_cast<const char*>(encoded.data()), 44U};
}
std::string wireGuard()
{
    return "[Interface]\nPrivateKey = " + syntheticKey(8U) +
        "\nAddress = 10.93.0.2/32, fd00:93::2/128\nDNS = 1.1.1.1, 2606:4700:4700::1111\nMTU = 1380\nListenPort = 0\n"
        "[Peer]\nPublicKey = " + syntheticKey(7U) + "\nPresharedKey = " + syntheticKey(9U) +
        "\nEndpoint = 203.0.113.25:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n";
}
std::string changed(std::string text, const std::string_view before, const std::string_view after)
{
    const auto at = text.find(before); expect(at != std::string::npos, "invalid test mutation");
    text.replace(at, before.size(), after); return text;
}
std::string interfaceOption(std::string text, const std::string_view option)
{ text.insert(text.find("[Peer]"), std::string(option) + "\n"); return text; }
std::string amnezia(const bool versionTwo = false)
{
    auto text = interfaceOption(wireGuard(),
        "Jc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nS2 = 20\nH1 = 100\nH2 = 200\nH3 = 300\nH4 = 400");
    if (versionTwo) text = interfaceOption(std::move(text), "S3 = 30\nS4 = 40");
    return text;
}
std::string base64Url(const std::vector<std::uint8_t>& bytes)
{
    constexpr std::string_view alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string result; std::uint32_t accumulator = 0U; unsigned bits = 0U;
    for (const auto byte : bytes) {
        accumulator = (accumulator << 8U) | byte; bits += 8U;
        while (bits >= 6U) { bits -= 6U; result += alphabet[(accumulator >> bits) & 63U]; }
        accumulator &= (1U << bits) - 1U;
    }
    if (bits != 0U) result += alphabet[(accumulator << (6U - bits)) & 63U];
    return result;
}
std::vector<std::uint8_t> qCompressed(const std::string_view text)
{
    uLongf bytes = compressBound(static_cast<uLong>(text.size()));
    std::vector<std::uint8_t> result(4U + bytes);
    const auto length = static_cast<std::uint32_t>(text.size());
    result[0] = static_cast<std::uint8_t>(length >> 24U); result[1] = static_cast<std::uint8_t>(length >> 16U);
    result[2] = static_cast<std::uint8_t>(length >> 8U); result[3] = static_cast<std::uint8_t>(length);
    expect(compress2(result.data() + 4U, &bytes, reinterpret_cast<const Bytef*>(text.data()), static_cast<uLong>(text.size()), 8) == Z_OK,
        "synthetic Qt qCompress fixture failed");
    result.resize(4U + bytes); return result;
}
std::string vpnJson(const std::string_view json)
{ return "vpn://" + base64Url(qCompressed(json)); }
nlohmann::json vpnObject(const bool awg = false)
{
    return {{"containers", nlohmann::json::array({{
        {"container", awg ? "amnezia-awg" : "amnezia-wireguard"},
        {awg ? "awg" : "wireguard", {{"last_config", nlohmann::json{{"config", awg ? amnezia() : wireGuard()}}.dump()}}}
    }})}, {"defaultContainer", awg ? "amnezia-awg" : "amnezia-wireguard"}, {"description", "Synthetic fixture"}};
}
void refused(const std::string_view text, const Error error)
{
    const auto result = parsePoolWireGuardImport(text);
    expect(!result.parsed() && !result.key, "refused import retained private output");
    expect(result.error == error, std::string("unexpected fixed error: ") + std::string(poolWireGuardImportErrorCode(result.error)));
}
WireGuardConfiguration parsedWireGuard(const std::string_view text)
{
    auto imported = parsePoolWireGuardImport(text); expect(imported.parsed(), "valid WG rejected");
    expect(imported.key->protocol == "wg_adaptive" && imported.key->label == "WireGuard", "WG public metadata incorrect");
    auto parsed = parseWireGuardConfiguration(imported.key->configuration); expect(parsed.parsed(), "WG typed data invalid");
    return std::move(*parsed.configuration);
}
void wgRoundTrip()
{
    auto configuration = parsedWireGuard(wireGuard());
    const auto& interface = configuration.interfaceConfiguration; const auto& peer = configuration.peer;
    expect(interface.privateKey.size() == 32U && std::ranges::all_of(interface.privateKey.bytes(), [](auto b) { return b == 8U; }), "private key lost");
    expect(peer.presharedKey && std::ranges::all_of(peer.presharedKey->bytes(), [](auto b) { return b == 9U; }), "PSK lost");
    expect(std::ranges::all_of(peer.publicKey, [](auto b) { return b == 7U; }), "public key lost");
    expect(interface.addresses.size() == 2U && interface.dnsServers.size() == 2U && interface.mtu == 1380U && interface.listenPort == 0U, "interface fields lost");
    expect(interface.addresses[0].address.bytes[0] == 10U && interface.addresses[0].prefixLength == 32U &&
        interface.addresses[1].address.family == WireGuardAddressFamily::Ipv6 && interface.addresses[1].prefixLength == 128U, "address families lost");
    expect(peer.endpoint.address.bytes[0] == 203U && peer.endpoint.port == 51820U && peer.persistentKeepaliveSeconds == 25U && peer.allowedNetworks.size() == 2U, "peer fields lost");
    expect(!configuration.ownLocalNetwork && configuration.localNetworkMemberAddresses.empty(), "installer authority invented");
}
void endpointHostnames()
{
    auto value = parsedWireGuard(changed(wireGuard(), "203.0.113.25:51820", "ENTRY.EXAMPLE:51820"));
    expect(value.version == WireGuardConfigurationVersionV2 && value.peer.endpointHostname == "entry.example" && value.peer.endpoint.port == 51820U, "hostname was resolved or discarded");
}
void endpointIpv6()
{
    const auto value = parsedWireGuard(changed(wireGuard(), "203.0.113.25:51820", "[2001:db8::25]:51820"));
    expect(value.peer.endpoint.address.family == WireGuardAddressFamily::Ipv6 && !value.peer.endpointHostname, "IPv6 endpoint lost");
}
void awgRoundTrip(const bool versionTwo)
{
    auto result = parsePoolWireGuardImport(amnezia(versionTwo)); expect(result.parsed(), "valid AWG rejected");
    expect(result.key->protocol == "amneziawg" && result.key->label == "AmneziaWG", "AWG metadata incorrect");
    auto parsed = parseAmneziaWireGuardConfiguration(result.key->configuration); expect(parsed.parsed(), "typed AWG invalid");
    const auto& p = parsed.configuration->obfuscation;
    expect(p.version == (versionTwo ? 2U : 1U) && p.junkPacketCount == 4U && p.junkPacketMinimumSize == 40U && p.junkPacketMaximumSize == 70U &&
        p.initiationPadding == 10U && p.responsePadding == 20U && p.messageHeaders == std::array<std::uint32_t, 4U>{100U,200U,300U,400U}, "AWG 1.x fields lost");
    expect(p.cookiePadding == (versionTwo ? 30U : 0U) && p.dataPadding == (versionTwo ? 40U : 0U), "AWG v2 fields lost");
}
void vpnRoundTrip(const bool awg)
{
    auto result = parsePoolWireGuardImport(vpnJson(vpnObject(awg).dump())); expect(result.parsed(), "official vpn last_config shape rejected");
    expect(result.key->protocol == (awg ? "amneziawg" : "wg_adaptive"), "vpn protocol lost");
    auto original = parsePoolWireGuardImport(awg ? amnezia() : wireGuard());
    expect(original.parsed() && std::ranges::equal(original.key->configuration.bytes(), result.key->configuration.bytes()), "vpn decoded fields changed");
}
void vpnConfigShapes()
{
    for (unsigned variant = 0U; variant < 3U; ++variant) {
        auto object = vpnObject(); auto& p = object["containers"][0]["wireguard"];
        p.clear();
        if (variant == 0U) p["config"] = wireGuard();
        if (variant == 1U) p["last_config"] = {{"config", wireGuard()}};
        if (variant == 2U) p["last_config"] = wireGuard();
        expect(parsePoolWireGuardImport(vpnJson(object.dump())).parsed(), "supported config shape rejected");
    }
}
void optionalDefaults()
{
    auto text = changed(wireGuard(), "MTU = 1380\nListenPort = 0\n", "");
    text = changed(text, "PersistentKeepalive = 25\n", "");
    text = changed(text, "PresharedKey = " + syntheticKey(9U) + "\n", "");
    auto value = parsedWireGuard(text);
    expect(value.interfaceConfiguration.mtu == 1420U && value.interfaceConfiguration.listenPort == 0U && !value.peer.presharedKey && value.peer.persistentKeepaliveSeconds == 0U, "safe optional defaults incorrect");
}
void whitespaceComments()
{
    auto text = wireGuard(); std::string crlf;
    for (const auto c : text) { if (c == '\n') crlf += '\r'; crlf += c; }
    text = " \n\xef\xbb\xbf# synthetic\r\n" + crlf;
    text = changed(text, "MTU = 1380", "MTU = 1380 # comment");
    expect(parsePoolWireGuardImport(text).parsed(), "BOM CRLF comments rejected");
}
void malformedConfigurations()
{
    for (const auto& text : {std::string{}, std::string("x"), changed(wireGuard(), "PrivateKey = ", "PrivateKey "),
        changed(wireGuard(), syntheticKey(8U), "not-base64"), changed(wireGuard(), syntheticKey(8U), syntheticKey(0U)),
        changed(wireGuard(), syntheticKey(7U), "invalid"), changed(wireGuard(), syntheticKey(9U), "invalid"),
        changed(wireGuard(), "10.93.0.2/32", "10.93.0.2/33"), changed(wireGuard(), "10.93.0.2/32", "0.0.0.0/32"),
        changed(wireGuard(), "1.1.1.1, 2606:4700:4700::1111", "dns.example"), changed(wireGuard(), "MTU = 1380", "MTU = 1279"),
        changed(wireGuard(), "MTU = 1380", "MTU = 9001"), changed(wireGuard(), "ListenPort = 0", "ListenPort = 65536"),
        changed(wireGuard(), "PersistentKeepalive = 25", "PersistentKeepalive = 65536"),
        changed(wireGuard(), "PersistentKeepalive = 25", "PersistentKeepalive = -1"), changed(wireGuard(), "203.0.113.25:51820", "entry.example:0"),
        changed(wireGuard(), "203.0.113.25:51820", "entry.example:65536"), changed(wireGuard(), "203.0.113.25:51820", "localhost:51820"),
        changed(wireGuard(), "203.0.113.25:51820", "[::1]:51820"), changed(wireGuard(), "203.0.113.25:51820", "2001:db8::25:51820"),
        changed(wireGuard(), "Address = ", "Address = ,"), changed(wireGuard(), "1.1.1.1, 2606:4700:4700::1111", "1.1.1.1,"),
        changed(wireGuard(), "0.0.0.0/0, ::/0", "10.0.0.1/0, ::/0")}) refused(text, Error::InvalidConfiguration);
    auto nul = wireGuard(); nul.insert(10U, 1U, '\0'); refused(nul, Error::InvalidConfiguration);
}
void sectionRefusals()
{
    for (const auto& text : {changed(wireGuard(), "[Interface]", "[Unknown]"), changed(wireGuard(), "[Peer]", "[Interface]"),
        std::string("[Interface]\n"), std::string("[Peer]\n") + wireGuard()}) refused(text, Error::InvalidSections);
}
void commandRefusals()
{
    for (const auto* field : {"PreUp", "PostUp", "PreDown", "PostDown"})
        refused(interfaceOption(wireGuard(), std::string(field) + " = ignored-test-command"), Error::CommandsForbidden);
}
void unknownFieldRefusals()
{
    refused(interfaceOption(wireGuard(), "Unknown = value"), Error::UnknownField);
    refused(interfaceOption(wireGuard(), "Endpoint = entry.example:51820"), Error::UnknownField);
    refused(wireGuard() + "PrivateKey = " + syntheticKey(8U), Error::DuplicateField);
}
void duplicateRefusals()
{
    refused(interfaceOption(wireGuard(), "DNS = 9.9.9.9"), Error::DuplicateField);
    refused(changed(wireGuard(), "10.93.0.2/32, fd00:93::2/128", "10.93.0.2/32, 10.93.0.2/32"), Error::DuplicateField);
    refused(changed(wireGuard(), "1.1.1.1, 2606:4700:4700::1111", "1.1.1.1, 1.1.1.1"), Error::DuplicateField);
    refused(changed(wireGuard(), "0.0.0.0/0, ::/0", "0.0.0.0/0, 0.0.0.0/0"), Error::DuplicateField);
}
void splitRefusals()
{
    for (const auto* routes : {"::/0", "10.0.0.0/8, ::/0", "0.0.0.0/0, ::/0, 10.0.0.0/8"})
        refused(changed(wireGuard(), "0.0.0.0/0, ::/0", routes), Error::SplitRoutesUnsupported);
}
void commonExportsAccepted()
{
    // IPv4-only exports gain ::/0 so IPv6 cannot bypass the tunnel.
    const auto ipv4Only = parsedWireGuard(changed(wireGuard(), "0.0.0.0/0, ::/0", "0.0.0.0/0"));
    expect(ipv4Only.peer.allowedNetworks.size() == 2U &&
        wireGuardConfigurationHasDefaultRoute(ipv4Only, WireGuardAddressFamily::Ipv6), "IPv4-only full tunnel was not completed");
    // A client's fixed local port from the export is dropped, not refused.
    const auto port = parsedWireGuard(changed(wireGuard(), "ListenPort = 0", "ListenPort = 12345"));
    expect(port.interfaceConfiguration.listenPort == 0U, "exported client ListenPort was kept");
}
void unsupportedAmneziaRefusals()
{
    for (const auto* field : {"I1", "I2", "I3", "I4", "I5", "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout", "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"})
        refused(interfaceOption(amnezia(), std::string(field) + " = synthetic"), Error::UnsupportedAmneziaField);
    refused(changed(amnezia(), "H1 = 100", "H1 = 100-110"), Error::UnsupportedAmneziaField);
}
void invalidAmneziaRefusals()
{
    for (const auto& text : {interfaceOption(wireGuard(), "Jc = 4"), changed(amnezia(), "Jc = 4", "Jc = 129"),
        changed(amnezia(), "Jmin = 40", "Jmin = 71"), changed(amnezia(), "Jmax = 70", "Jmax = 1281"),
        changed(amnezia(), "S1 = 10", "S1 = 1133"), changed(amnezia(), "S2 = 20", "S2 = 1189"),
        changed(amnezia(true), "S3 = 30", "S3 = 1217"), changed(amnezia(true), "S4 = 40", "S4 = 1281"),
        changed(amnezia(), "H1 = 100", "H1 = 0"), changed(amnezia(), "H1 = 100", "H1 = 200"),
        changed(amnezia(), "H1 = 100", "H1 = 4294967296"), changed(amnezia(), "Jc = 4", "Jc = invalid")})
        refused(text, Error::InvalidAmneziaParameters);
}
void vpnEncodingRefusals()
{
    for (const auto* text : {"vpn://", "vpn://a", "vpn://!!!!", "vpn://AAAAAA", "vpn://AA+AAA", "vpn://AA/AAA", "vpn://AA_A==", "vpn://AA=A"})
        refused(text, Error::InvalidVpnPayload);
    auto bytes = qCompressed(vpnObject().dump()); bytes.push_back(0U); refused("vpn://" + base64Url(bytes), Error::InvalidVpnPayload);
    bytes = qCompressed(vpnObject().dump()); bytes.pop_back(); refused("vpn://" + base64Url(bytes), Error::InvalidVpnPayload);
    bytes = qCompressed(vpnObject().dump()); bytes[0] = 1U; refused("vpn://" + base64Url(bytes), Error::InvalidVpnPayload);
    bytes = qCompressed(vpnObject().dump()); bytes[3] ^= 1U; refused("vpn://" + base64Url(bytes), Error::InvalidVpnPayload);
    refused(vpnJson("{invalid}"), Error::InvalidVpnPayload);
}
void vpnContainerRefusals()
{
    refused(vpnJson("{}"), Error::UnsupportedVpnContainer);
    auto object = vpnObject(); object["containers"][0]["container"] = "amnezia-openvpn";
    refused(vpnJson(object.dump()), Error::UnsupportedVpnContainer);
    object = vpnObject(); object["containers"][0]["container"] = "amnezia-xray";
    refused(vpnJson(object.dump()), Error::UnsupportedVpnContainer);
    object = vpnObject(); object["containers"].push_back(object["containers"][0]);
    refused(vpnJson(object.dump()), Error::MultipleVpnConfigurations);
}
void vpnSchemaRefusals()
{
    auto object = vpnObject(); object["containers"][0]["wireguard"]["last_config"] = "{invalid}";
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    object = vpnObject(); object["containers"][0]["wireguard"]["config"] = wireGuard();
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    object = vpnObject(); object["containers"][0]["wireguard"]["last_config"] = "{}";
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    object = vpnObject(); object["containers"][0]["wireguard"]["last_config"] = nlohmann::json{{"config", amnezia()}}.dump();
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    auto duplicate = vpnObject().dump(); duplicate.insert(1U, "\"containers\":[],");
    refused(vpnJson(duplicate), Error::InvalidVpnPayload);
    object = vpnObject(); object["containers"][0]["wireguard"]["last_config"] = "{\"config\":\"x\",\"config\":\"y\"}";
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    std::string nested = "{}"; for (unsigned i = 0U; i < 18U; ++i) nested = "{\"nested\":" + nested + "}";
    refused(vpnJson(nested), Error::InvalidVpnPayload);
}
void fixedDiagnostics()
{
    for (const auto error : {Error::InvalidConfiguration, Error::TooLarge, Error::InvalidSections, Error::MultiplePeers, Error::CommandsForbidden,
        Error::TableForbidden, Error::SaveConfigForbidden, Error::FwMarkForbidden, Error::UnknownField, Error::DuplicateField,
        Error::SplitRoutesUnsupported, Error::DnsRequired, Error::UnsupportedAmneziaField, Error::InvalidAmneziaParameters,
        Error::InvalidVpnPayload, Error::UnsupportedVpnContainer, Error::MultipleVpnConfigurations}) {
        const auto code = poolWireGuardImportErrorCode(error);
        expect(!code.empty() && code.size() < 64U && code.find(syntheticKey(8U)) == std::string_view::npos &&
            std::ranges::all_of(code, [](char c) { return (c >= 'a' && c <= 'z') || c == '_'; }), "diagnostic contains input data");
    }
}
void actualAmneziaExport()
{
    auto object = vpnObject();
    object["dns1"] = "9.9.9.9"; object["dns2"] = "2620:fe::fe";
    auto text = changed(wireGuard(), "DNS = 1.1.1.1, 2606:4700:4700::1111", "DNS = $PRIMARY_DNS, $SECONDARY_DNS");
    text = changed(text, "MTU = 1380\n", "");
    text = changed(text, "PersistentKeepalive = 25\n", "");
    object["containers"][0]["wireguard"]["last_config"] = nlohmann::json{{"config", text}, {"mtu", "1360"},
        {"allowed_ips", nlohmann::json::array({"::/0", "0.0.0.0/0"})}, {"persistent_keep_alive", "31"}}.dump();
    auto result = parsePoolWireGuardImport(vpnJson(object.dump())); expect(result.parsed(), "official export DNS and MTU not resolved");
    auto parsed = parseWireGuardConfiguration(result.key->configuration); expect(parsed.parsed(), "materialized official export invalid");
    expect(parsed.configuration->interfaceConfiguration.mtu == 1360U && parsed.configuration->interfaceConfiguration.dnsServers[0].bytes[0] == 9U &&
        parsed.configuration->interfaceConfiguration.dnsServers[1].family == WireGuardAddressFamily::Ipv6 &&
        parsed.configuration->peer.persistentKeepaliveSeconds == 31U && parsed.configuration->peer.allowedNetworks.size() == 2U, "export DNS/MTU/routes/keepalive metadata lost");
    // Both explicit zero and matching structured keepalive remain exact.
    object = vpnObject();
    for (const auto seconds : {0U, 25U}) {
        auto source = wireGuard();
        if (seconds == 0U) source = changed(source, "PersistentKeepalive = 25\n", "");
        object["containers"][0]["wireguard"]["last_config"] = nlohmann::json{{"config", source}, {"persistent_keep_alive", seconds}}.dump();
        result = parsePoolWireGuardImport(vpnJson(object.dump())); expect(result.parsed(), "valid structured keepalive rejected");
        parsed = parseWireGuardConfiguration(result.key->configuration);
        expect(parsed.parsed() && parsed.configuration->peer.persistentKeepaliveSeconds == seconds, "structured zero/matching keepalive changed");
    }
}
void exportMetadataRefusals()
{
    auto object = vpnObject();
    object["containers"][0]["wireguard"]["last_config"] = nlohmann::json{{"config", wireGuard()}, {"mtu", "1360"}}.dump();
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    object = vpnObject(); auto& direct = object["containers"][0]["wireguard"];
    direct.clear(); direct["config"] = wireGuard(); direct["mtu"] = "1360";
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    object = vpnObject();
    auto text = changed(wireGuard(), "DNS = 1.1.1.1, 2606:4700:4700::1111", "DNS = $PRIMARY_DNS, $SECONDARY_DNS");
    object["containers"][0]["wireguard"]["last_config"] = nlohmann::json{{"config", text}}.dump();
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    object["dns1"] = "dns.example"; object["dns2"] = "1.1.1.1";
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    object = vpnObject(true); object["containers"][0]["awg"]["last_config"] = nlohmann::json{{"config", amnezia()}, {"Jc", "5"}}.dump();
    refused(vpnJson(object.dump()), Error::InvalidAmneziaParameters);
    object = vpnObject(true); object["containers"][0]["awg"]["last_config"] = nlohmann::json{{"config", amnezia()}, {"I1", "synthetic"}}.dump();
    refused(vpnJson(object.dump()), Error::UnsupportedAmneziaField);
    object = vpnObject(true); object["containers"][0]["awg"]["HeaderProtectionKey"] = "synthetic";
    refused(vpnJson(object.dump()), Error::UnsupportedAmneziaField);
    object = vpnObject(true); object["containers"][0]["awg"]["last_config"] = nlohmann::json{{"config", amnezia()}, {"S5", "30"}}.dump();
    refused(vpnJson(object.dump()), Error::UnknownField);
    object = vpnObject(true); object["containers"][0]["awg"]["UnknownFutureSetting"] = "synthetic";
    refused(vpnJson(object.dump()), Error::UnknownField);
    object = vpnObject(true); object["containers"][0]["awg"]["protocol_version"] = "3";
    refused(vpnJson(object.dump()), Error::UnsupportedAmneziaField);
    object = vpnObject(); object["containers"][0]["wireguard"]["transport_proto"] = "tcp";
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    for (const auto& routes : {nlohmann::json::array({"::/0"}), nlohmann::json::array({"10.0.0.0/8", "::/0"}),
        nlohmann::json::array({"::/0", "::/0"}), nlohmann::json::array({"0.0.0.0/0", 6U})}) {
        object = vpnObject();
        object["containers"][0]["wireguard"]["last_config"] = nlohmann::json{{"config", wireGuard()}, {"allowed_ips", routes}}.dump();
        refused(vpnJson(object.dump()), Error::SplitRoutesUnsupported);
    }
    object = vpnObject(); object["containers"][0]["wireguard"]["allowed_ips"] = nlohmann::json::array({"10.0.0.0/8", "::/0"});
    refused(vpnJson(object.dump()), Error::SplitRoutesUnsupported);
    for (const auto seconds : {26U, 65536U}) {
        object = vpnObject();
        object["containers"][0]["wireguard"]["last_config"] = nlohmann::json{{"config", wireGuard()}, {"persistent_keep_alive", seconds}}.dump();
        refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
    }
    object = vpnObject(); object["containers"][0]["wireguard"]["persistent_keep_alive"] = 26U;
    refused(vpnJson(object.dump()), Error::InvalidVpnPayload);
}
void awg2ContainerAndStructuredParameters()
{
    auto object = vpnObject(true); object["containers"][0]["container"] = "amnezia-awg2";
    object["containers"][0]["awg"]["last_config"] = nlohmann::json{{"config", amnezia(true)}, {"S3", "30"}, {"S4", 40U}}.dump();
    auto result = parsePoolWireGuardImport(vpnJson(object.dump())); expect(result.parsed(), "official AWG2 container rejected");
    auto parsed = parseAmneziaWireGuardConfiguration(result.key->configuration); expect(parsed.parsed() && parsed.configuration->obfuscation.version == 2U, "AWG2 container version lost");
    auto text = changed(amnezia(true), "S3 = 30\nS4 = 40\n", "");
    object["containers"][0]["awg"]["last_config"] = nlohmann::json{{"config", text}, {"S3", 30U}, {"S4", "40"}}.dump();
    result = parsePoolWireGuardImport(vpnJson(object.dump())); expect(result.parsed(), "structured supported AWG2 parameters not preserved");
    parsed = parseAmneziaWireGuardConfiguration(result.key->configuration);
    expect(parsed.parsed() && parsed.configuration->obfuscation.cookiePadding == 30U && parsed.configuration->obfuscation.dataPadding == 40U, "structured AWG2 values lost");
}
void jsonUnicodeAndGrammar()
{
    auto object = vpnObject(); object["description"] = "Пример \xf0\x9f\x98\x80";
    expect(parsePoolWireGuardImport(vpnJson(object.dump())).parsed(), "valid UTF8 rejected");
    expect(parsePoolWireGuardImport(vpnJson(object.dump(-1, ' ', true))).parsed(), "valid Unicode surrogate escapes rejected");
    expect(parsePoolWireGuardImport(vpnJson(changed(vpnObject().dump(), "containers", "cont\\u0061iners"))).parsed(), "escaped JSON key rejected");
    for (const auto* text : {"{\"x\":\"\\uD800\"}", "{\"x\":\"\\uDC00\"}", "{\"x\":\"\\uD800\\u0041\"}",
        "{\"x\":\"\\q\"}", "{\"x\":01}", "{\"x\":1.}", "{\"x\":1e}", "{\"x\":true,}", "{\"x\":[1,]}", "{} trailing"})
        refused(vpnJson(text), Error::InvalidVpnPayload);
    refused(vpnJson(std::string("{\"x\":\"") + "\xc0\x80" + "\"}"), Error::InvalidVpnPayload);
    refused(vpnJson(std::string("{\"x\":\"") + "\xed\xa0\x80" + "\"}"), Error::InvalidVpnPayload);
    refused(vpnJson("{\"x\":1,\"\\u0078\":2}"), Error::InvalidVpnPayload);
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"WG all supported fields typed round trip", wgRoundTrip},
        {"WG hostname stays unresolved and canonical", endpointHostnames},
        {"WG bracketed IPv6 endpoint", endpointIpv6},
        {"AWG 1.x all parameters retained", [] { awgRoundTrip(false); }},
        {"AWG 2.0 S3 and S4 retained", [] { awgRoundTrip(true); }},
        {"Amnezia vpn WireGuard last_config round trip", [] { vpnRoundTrip(false); }},
        {"Amnezia vpn AWG last_config round trip", [] { vpnRoundTrip(true); }},
        {"Amnezia vpn supported config object shapes", vpnConfigShapes},
        {"Amnezia export DNS placeholders and separate MTU", actualAmneziaExport},
        {"Amnezia metadata conflicts and unsupported fields rejected", exportMetadataRefusals},
        {"Amnezia AWG2 container and structured parameters preserved", awg2ContainerAndStructuredParameters},
        {"Bounded JSON Unicode grammar and escaped duplicates", jsonUnicodeAndGrammar},
        {"WG optional fields use safe defaults", optionalDefaults},
        {"WG BOM CRLF and comments", whitespaceComments},
        {"WG invalid scalar and key mutation corpus", malformedConfigurations},
        {"WG section count ordering and names", sectionRefusals},
        {"WG multiple peers refused", [] { refused(wireGuard() + "[Peer]\nPublicKey = " + syntheticKey(7U), Error::MultiplePeers); }},
        {"WG all command hooks refused", commandRefusals},
        {"WG Table refused", [] { refused(interfaceOption(wireGuard(), "Table = auto"), Error::TableForbidden); }},
        {"WG SaveConfig refused", [] { refused(interfaceOption(wireGuard(), "SaveConfig = true"), Error::SaveConfigForbidden); }},
        {"WG FwMark refused", [] { refused(interfaceOption(wireGuard(), "FwMark = 123"), Error::FwMarkForbidden); }},
        {"WG unknown and wrong-section fields refused", unknownFieldRefusals},
        {"WG duplicate fields and list values refused", duplicateRefusals},
        {"WG split routes never widened", splitRefusals},
        {"WG IPv4-only exports and client ListenPort accepted", commonExportsAccepted},
        {"WG missing DNS refused without invented resolver", [] { refused(changed(wireGuard(), "DNS = 1.1.1.1, 2606:4700:4700::1111\n", ""), Error::DnsRequired); }},
        {"AWG unsupported 1.5 and 3.x fields and ranges refused", unsupportedAmneziaRefusals},
        {"AWG incomplete and invalid parameters refused", invalidAmneziaRefusals},
        {"Import plain and envelope size bounds", [] {
            refused(std::string(MaximumPoolWireGuardImportBytes + 1U, 'x'), Error::TooLarge);
            refused(std::string(MaximumWireGuardConfigurationBytes + 1U, 'x'), Error::TooLarge);
        }},
        {"Amnezia vpn strict base64 and bounded exact zlib", vpnEncodingRefusals},
        {"Amnezia vpn unsupported and multiple containers refused", vpnContainerRefusals},
        {"Amnezia vpn malformed duplicate nested and mismatch rejected", vpnSchemaRefusals},
        {"Diagnostics are fixed public codes", fixedDiagnostics},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
