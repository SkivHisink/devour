#include "agent/XrayRealityClientConfig.h"
#include "agent/LocalAgentContract.h"

#include <nlohmann/json.hpp>

#include <array>
#include <optional>
#include <algorithm>
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;
using Json = nlohmann::json;

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

SecretBytes fixturePassword(const std::string_view text)
{
    return SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end()));
}

XrayRealityConfiguration entry(const XrayEntryProtocol protocol)
{
    XrayRealityConfiguration result;
    result.entryProtocol = protocol;
    result.endpoint.address.address.family = WireGuardAddressFamily::Ipv4;
    result.endpoint.address.address.bytes[0] = 203U;
    result.endpoint.address.address.bytes[1] = 0U;
    result.endpoint.address.address.bytes[2] = 113U;
    result.endpoint.address.address.bytes[3] = 9U;
    result.endpoint.address.port = 443U;
    result.serverName = "entry.example";
    result.mtu = 1500U;
    if (protocol == XrayEntryProtocol::Trojan) {
        result.password = fixturePassword("test-only-\"password\\value");
    } else if (protocol == XrayEntryProtocol::Shadowsocks) {
        result.password = fixturePassword("test-only-\"password\\value");
        result.tls = false;
        result.serverName.clear();
    } else {
        result.userId.fill(0x11U);
        result.userId[6] = 0x41U;
        result.userId[8] = 0x81U;
    }
    if (protocol == XrayEntryProtocol::VlessTls) {
        result.flow = XrayRealityFlow::None;
    }
    if (protocol == XrayEntryProtocol::VlessReality) {
        result.realityPublicKey.fill(0x22U);
        result.shortId = {0x33U, 0x44U, 0x55U, 0x66U};
        result.shortIdBytes = 4U;
    }
    return result;
}

Json render(const XrayRealityConfiguration& configuration)
{
    const auto rendered = renderXrayRealityClientJson(configuration, "Ethernet 2");
    return Json::parse(rendered.bytes().begin(), rendered.bytes().end());
}

void expectFixedBoundary(const Json& json, const bool privateProxy = false)
{
    expect(json.size() == (privateProxy ? 5U : 4U) && json.contains("log") && json.contains("inbounds") &&
               json.contains("outbounds") && json.contains("routing"),
           "entry renderer added an unapproved top-level feature");
    expect(json.at("outbounds").size() == 1U &&
               json.at("outbounds")[0].at("tag") == "devour-reality" &&
               json.at("outbounds")[0].at("mux") == Json{{"enabled", false}},
           "entry renderer changed outbound identity, multiplexing or routing destinations");
    const Json inboundTags = privateProxy
        ? Json::array({"devour-tun", "devour-reserve-probe"})
        : Json::array({"devour-tun"});
    Json expectedRouting{
        {"domainStrategy", privateProxy ? "AsIs" : "IPIfNonMatch"},
        {"rules", Json::array({{
            {"type", "field"}, {"inboundTag", inboundTags},
            {"outboundTag", "devour-reality"},
        }})},
    };
    if (privateProxy) {
        expect(json.at("dns") == Json{{"servers", Json::array({{{"address", "1.1.1.1"},
                    {"domains", Json::array({"regexp:.*"})}}})},
                   {"tag", "devour-dns"}, {"disableFallback", true}},
            "managed DNS gained Windows/local resolver fallback");
        expectedRouting["rules"].push_back(Json{{"type", "field"},
            {"inboundTag", Json::array({"devour-dns"})}, {"outboundTag", "devour-reality"}});
    }
    expect(json.at("routing") == expectedRouting,
           "entry renderer changed fixed routing or introduced an exit choice");
    const auto& tun = json.at("inbounds")[0];
    expect(json.at("inbounds").size() == (privateProxy ? 2U : 1U) &&
               tun.size() == 3U && tun.at("tag") == "devour-tun" &&
               tun.at("protocol") == "tun" && tun.at("settings").size() == 2U &&
               tun.at("settings").at("MTU") == 1500U,
           "entry renderer added a local listener or changed the fixed TUN contract");
    expect(json.at("outbounds")[0].at("streamSettings").at("sockopt") ==
               Json{{"interface", "Ethernet 2"}},
           "entry renderer omitted its physical outbound binding");
}

void vmessRendersOnlyAeadEntrySettings()
{
    const std::array choices{
        std::pair{XrayVmessSecurity::Auto, std::string_view("auto")},
        std::pair{XrayVmessSecurity::Aes128Gcm, std::string_view("aes-128-gcm")},
        std::pair{XrayVmessSecurity::Chacha20Poly1305,
                  std::string_view("chacha20-poly1305")},
    };
    for (const auto& [cipher, cipherName] : choices) {
        auto configuration = entry(XrayEntryProtocol::Vmess);
        configuration.vmessSecurity = cipher;
        const auto json = render(configuration);
        expectFixedBoundary(json);
        const auto& outbound = json.at("outbounds")[0];
        const Json expectedSettings{{"vnext", Json::array({{
            {"address", "203.0.113.9"}, {"port", 443U},
            {"users", Json::array({{
                {"id", "11111111-1111-4111-8111-111111111111"},
                {"security", cipherName},
            }})},
        }})}};
        expect(outbound.at("protocol") == "vmess" &&
                   outbound.at("settings") == expectedSettings,
               "VMess AEAD settings lost the chosen cipher or gained legacy/foreign fields");
        expect(outbound.at("streamSettings") == Json{
                   {"network", "tcp"}, {"security", "tls"},
                   {"tlsSettings", {{"serverName", "entry.example"}, {"allowInsecure", false}}},
                   {"sockopt", {{"interface", "Ethernet 2"}}},
               }, "VMess TLS did not use strict verification and fixed socket policy");
    }
}

void websocketAndPlainVmessKeepIndependentHostAndTlsIdentity()
{
    for (const auto protocol : {XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan}) {
        auto configuration = entry(protocol);
        configuration.network = XrayStreamNetwork::WebSocket;
        configuration.websocketHost = "cdn.example";
        configuration.websocketPath = "/vpn/socket";
        const auto json = render(configuration);
        expectFixedBoundary(json);
        const auto& stream = json.at("outbounds")[0].at("streamSettings");
        expect(stream.at("network") == "ws" && stream.at("security") == "tls" &&
                   stream.at("tlsSettings") == Json{
                       {"serverName", "entry.example"}, {"allowInsecure", false}} &&
                   stream.at("wsSettings") == Json{
                       {"host", "cdn.example"}, {"path", "/vpn/socket"}},
               "WebSocket Host/path replaced the independently verified TLS server name");
    }

    for (const auto network : {XrayStreamNetwork::Tcp, XrayStreamNetwork::WebSocket}) {
        auto configuration = entry(XrayEntryProtocol::Vmess);
        configuration.tls = false;
        configuration.serverName.clear();
        configuration.network = network;
        if (network == XrayStreamNetwork::WebSocket) {
            configuration.websocketPath = "/vpn";
        }
        const auto json = render(configuration);
        expectFixedBoundary(json);
        const auto& stream = json.at("outbounds")[0].at("streamSettings");
        expect(stream.at("security") == "none" && !stream.contains("tlsSettings") &&
                   !stream.contains("realitySettings"),
               "VMess without outer TLS retained TLS or Reality settings");
        if (network == XrayStreamNetwork::WebSocket) {
            expect(stream.at("wsSettings") == Json{{"path", "/vpn"}},
                   "WebSocket without a Host override added unrelated headers");
        }
    }
}

void trojanEscapesPasswordAndNeverRendersVmessOrRealityFields()
{
    auto configuration = entry(XrayEntryProtocol::Trojan);
    const auto json = render(configuration);
    expectFixedBoundary(json);
    const auto& outbound = json.at("outbounds")[0];
    expect(outbound.at("protocol") == "trojan" &&
               outbound.at("settings") == Json{{"servers", Json::array({{
                   {"address", "203.0.113.9"}, {"port", 443U},
                   {"password", "test-only-\"password\\value"},
               }})}}, "Trojan password was altered or its outbound gained foreign protocol fields");
    expect(outbound.at("streamSettings") == Json{
               {"network", "tcp"}, {"security", "tls"},
               {"tlsSettings", {{"serverName", "entry.example"}, {"allowInsecure", false}}},
               {"sockopt", {{"interface", "Ethernet 2"}}},
           }, "Trojan lost required verified TLS");
}

void shadowsocksRendersAllMethodsAndBothNativeTransportsWithinTheFixedBoundary()
{
    const std::array choices{
        std::pair{XrayShadowsocksMethod::Aes128Gcm, "aes-128-gcm"},
        std::pair{XrayShadowsocksMethod::Aes256Gcm, "aes-256-gcm"},
        std::pair{XrayShadowsocksMethod::Chacha20IetfPoly1305, "chacha20-ietf-poly1305"},
        std::pair{XrayShadowsocksMethod::Blake3Aes128Gcm2022, "2022-blake3-aes-128-gcm"},
        std::pair{XrayShadowsocksMethod::Blake3Aes256Gcm2022, "2022-blake3-aes-256-gcm"},
        std::pair{XrayShadowsocksMethod::Blake3Chacha20Poly13052022, "2022-blake3-chacha20-poly1305"},
    };
    for (const auto& [method, name] : choices) {
        auto configuration = entry(XrayEntryProtocol::Shadowsocks);
        configuration.shadowsocksMethod = method;
        const std::string password = method <= XrayShadowsocksMethod::Chacha20IetfPoly1305
            ? "test-\"\\: " "\xc3\xa9\xf0\x9f\x94\x92"
            : method == XrayShadowsocksMethod::Blake3Aes128Gcm2022
                ? "AAAAAAAAAAAAAAAAAAAAAA==" : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        configuration.password = fixturePassword(password);
        const auto json = render(configuration);
        expectFixedBoundary(json);
        const auto& outbound = json.at("outbounds")[0];
        expect(outbound.at("protocol") == "shadowsocks" &&
                   outbound.at("settings") == Json{{"servers", Json::array({{
                       {"address", "203.0.113.9"}, {"port", 443U},
                       {"method", name}, {"password", password}, {"uot", false},
                   }})}},
               "Shadowsocks changed its method/password, enabled UDP over TCP or added foreign settings");
        expect(outbound.at("streamSettings") == Json{
                   {"network", "tcp"}, {"security", "none"},
                   {"sockopt", {{"interface", "Ethernet 2"}}},
               }, "native Shadowsocks TCP/UDP entry lost its physical socket binding or gained outer TLS/WS");
        // Xray's Shadowsocks outbound carries TCP and UDP natively. One fixed
        // TUN route must forward both to it, with no freedom/direct fallback.
        expect(!json.at("routing").at("rules")[0].contains("network") &&
                   json.at("outbounds").size() == 1U,
               "Shadowsocks routing restricted UDP or introduced a bypass outbound");
    }
    for (const auto method : {XrayShadowsocksMethod::Blake3Aes128Gcm2022,
                             XrayShadowsocksMethod::Blake3Aes256Gcm2022}) {
        auto configuration = entry(XrayEntryProtocol::Shadowsocks);
        configuration.shadowsocksMethod = method;
        const std::string key = method == XrayShadowsocksMethod::Blake3Aes128Gcm2022
            ? "AAAAAAAAAAAAAAAAAAAAAA==" : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        configuration.password = fixturePassword(key + ":" + key);
        expect(render(configuration).at("outbounds")[0].at("settings").at("servers")[0]
                   .at("password") == key + ":" + key,
               "Shadowsocks 2022 AES identity chain was split, altered or truncated");
    }
}

void vlessTlsAndModernRealityKeepVerifiedSecurityAndOptionalFlow()
{
    for (const auto network : {XrayStreamNetwork::Tcp, XrayStreamNetwork::WebSocket}) {
        auto configuration = entry(XrayEntryProtocol::VlessTls);
        configuration.network = network;
        if (network == XrayStreamNetwork::WebSocket) {
            configuration.websocketHost = "front.example";
            configuration.websocketPath = "/vpn%20socket";
        }
        const auto json = render(configuration);
        expectFixedBoundary(json);
        const auto& outbound = json.at("outbounds")[0];
        expect(outbound.at("protocol") == "vless" &&
                   outbound.at("settings") == Json{{"vnext", Json::array({{
                       {"address", "203.0.113.9"}, {"port", 443U},
                       {"users", Json::array({{
                           {"id", "11111111-1111-4111-8111-111111111111"},
                           {"encryption", "none"}, {"flow", ""},
                       }})},
                   }})}}, "VLESS TLS changed its identity, default flow or added a VMess cipher");
        const auto& stream = outbound.at("streamSettings");
        expect(stream.at("security") == "tls" &&
                   stream.at("tlsSettings") == Json{
                       {"serverName", "entry.example"}, {"allowInsecure", false}} &&
                   !stream.contains("realitySettings"),
               "VLESS TLS lost verified TLS or inherited Reality identity");
        if (network == XrayStreamNetwork::WebSocket) {
            expect(stream.at("network") == "ws" && stream.at("wsSettings") == Json{
                       {"host", "front.example"}, {"path", "/vpn%20socket"}},
                   "VLESS WebSocket Host/path changed the independent verified TLS identity");
        } else {
            expect(stream.at("network") == "tcp" && !stream.contains("wsSettings"),
                   "VLESS TCP gained dormant WebSocket settings");
        }
    }
    for (const auto protocol : {XrayEntryProtocol::VlessReality, XrayEntryProtocol::VlessTls}) {
        for (const auto& [flow, name] : std::array{
                 std::pair{XrayRealityFlow::None, ""},
                 std::pair{XrayRealityFlow::Vision, "xtls-rprx-vision"},
                 std::pair{XrayRealityFlow::VisionUdp443, "xtls-rprx-vision-udp443"}}) {
            auto configuration = entry(protocol);
            configuration.flow = flow;
            if (protocol == XrayEntryProtocol::VlessReality) {
                configuration.shortId.fill(0U);
                configuration.shortIdBytes = 0U;
            }
            const auto json = render(configuration);
            expectFixedBoundary(json);
            expect(json.at("outbounds")[0].at("settings").at("vnext")[0].at("users")[0]
                       .at("flow") == name,
                   "VLESS optional flow did not reach the Xray user unchanged");
            if (protocol == XrayEntryProtocol::VlessReality) {
                expect(json.at("outbounds")[0].at("streamSettings").at("realitySettings")
                           .at("shortId") == "",
                       "modern Reality empty short ID was invented or rejected");
            }
        }
    }
}

void legacyRealityShapeAndPlatformBindingRemainStable()
{
    const auto configuration = entry(XrayEntryProtocol::VlessReality);
    const auto json = render(configuration);
    expectFixedBoundary(json);
    expect(json.at("inbounds")[0].at("settings").at("name") == "DevourXray",
           "legacy TUN name changed");
    const auto& outbound = json.at("outbounds")[0];
    expect(outbound.at("protocol") == "vless" &&
               outbound.at("settings") == Json{{"vnext", Json::array({{
                   {"address", "203.0.113.9"}, {"port", 443U},
                   {"users", Json::array({{
                       {"id", "11111111-1111-4111-8111-111111111111"},
                       {"encryption", "none"}, {"flow", "xtls-rprx-vision"},
                   }})},
               }})}} &&
               outbound.at("streamSettings") == Json{
                   {"network", "tcp"}, {"security", "reality"},
                   {"realitySettings", {
                       {"show", false}, {"fingerprint", "chrome"},
                       {"serverName", "entry.example"},
                       {"publicKey", "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI"},
                       {"shortId", "33445566"},
                   }},
                   {"sockopt", {{"interface", "Ethernet 2"}}},
               }, "legacy VLESS/Reality JSON changed while adding new entries");

    for (const auto protocol : {XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan,
                               XrayEntryProtocol::Shadowsocks, XrayEntryProtocol::VlessTls}) {
        const auto next = entry(protocol);
        const auto rendered = renderXrayRealityClientJsonForPlatform(
            next, "rbxr0", "eth0", 5390337U);
        const auto platformJson = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
        expect(platformJson.at("inbounds")[0].at("settings").at("name") == "rbxr0" &&
                   platformJson.at("outbounds")[0].at("streamSettings").at("sockopt") ==
                       Json{{"interface", "eth0"}, {"mark", 5390337U}},
               "new entry lost the platform TUN name or policy-routing mark");
    }
}

void deviceRoutingRulesRenderOrderedFirstMatchWithJournalTags()
{
    const SplitTunnelPolicy rules{.routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Direct,
        .routingRules = {
            {.action = RoutingRuleAction::Proxy, .domains = {"geosite:ru-blocked", "regexp:^x\\\"y$"},
             .ips = {"geoip:ru-blocked"}, .network = RoutingRuleNetwork::Tcp},
            {.action = RoutingRuleAction::Block, .domains = {"domain:creatives.afp.ai"}, .network = RoutingRuleNetwork::Udp},
            {.action = RoutingRuleAction::Direct, .ips = {"10.0.0.0/8"}}}};
    const auto rendered = renderXrayRealityClientJsonForPlatform(
        entry(XrayEntryProtocol::VlessReality), "rbxr0", "eth0", 5390337U, &rules);
    const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
    const auto& inbound = json.at("inbounds")[0];
    expect(inbound.at("sniffing").at("enabled") == true && inbound.at("sniffing").at("routeOnly") == true,
           "rules mode did not sniff domains for routing");
    const auto& outbounds = json.at("outbounds");
    expect(outbounds.size() == 3U && outbounds[1].at("tag") == "devour-direct" &&
               outbounds[1].at("streamSettings").at("sockopt") == Json{{"interface", "eth0"}, {"mark", 5390337U}} &&
               outbounds[2].at("tag") == "devour-block" && outbounds[2].at("protocol") == "blackhole",
           "rules mode lacks the marked direct or the block outbound");
    const auto& routing = json.at("routing");
    expect(routing.at("domainStrategy") == "AsIs", "rules mode resolves domains in the engine");
    expect(routing.at("devourBounded") == true, "device rules lost the engine geo expansion budget");
    const auto& list = routing.at("rules");
    // dns, u1 domain, u1 ip, u2 domain, u3 ip, final.
    expect(list.size() == 6U, "unexpected rules-mode rule count");
    expect(list[0].at("ruleTag") == "dns" && list[0].at("port") == "53" && list[0].at("outboundTag") == "devour-reality",
           "DNS is not pinned to the entry first");
    expect(list[1].at("ruleTag") == "u1" && list[1].at("domain") == Json{"geosite:ru-blocked", "regexp:^x\\\"y$"} &&
               list[1].at("outboundTag") == "devour-reality" && list[1].at("network") == "tcp" &&
               list[2].at("ruleTag") == "u1" && list[2].at("ip") == Json{"geoip:ru-blocked"} &&
               list[2].at("network") == "tcp",
           "first rule lost its matchers, escaping or OR semantics");
    expect(list[3].at("ruleTag") == "u2" && list[3].at("outboundTag") == "devour-block" && list[3].at("network") == "udp" &&
               list[4].at("ruleTag") == "u3" && list[4].at("outboundTag") == "devour-direct" && !list[4].contains("network"),
           "rule order or actions changed");
    expect(list[5].at("ruleTag") == "final" && list[5].at("outboundTag") == "devour-direct" &&
               !list[5].contains("domain") && !list[5].contains("ip") && !list[5].contains("network"),
           "final action is not the last catch-all");
    for (const auto& rule : list)
        expect(rule.at("inboundTag") == Json{"devour-tun"}, "a rules-mode rule escaped the TUN inbound");

    // A rules policy needs the direct outbound pinned; legacy selectors are
    // refused on the platform path.
    try {
        static_cast<void>(renderXrayRealityClientJsonForPlatform(
            entry(XrayEntryProtocol::VlessReality), "rbxr0", "eth0", std::nullopt, &rules));
        expect(false, "rules mode rendered an unpinned direct outbound");
    } catch (const std::invalid_argument&) {}
    const SplitTunnelPolicy legacy{.mode = SplitTunnelMode::Include, .domains = {"example.org"}};
    try {
        static_cast<void>(renderXrayRealityClientJsonForPlatform(
            entry(XrayEntryProtocol::VlessReality), "rbxr0", "eth0", 5390337U, &legacy));
        expect(false, "platform path accepted a legacy split policy");
    } catch (const std::invalid_argument&) {}
}

void entryProbeAddsOnlyAnEntryObservatory()
{
    const std::string_view url = "https://www.gstatic.com/generate_204";
    const Json expectedObservatory{
        {"subjectSelector", Json::array({"devour-reality"})},
        {"probeURL", std::string(url)}, {"probeInterval", std::string(XrayEntryProbeInterval)},
        {"enableConcurrency", false}};
    for (const auto protocol : {XrayEntryProtocol::VlessReality, XrayEntryProtocol::Vmess,
                               XrayEntryProtocol::Trojan, XrayEntryProtocol::VlessTls}) {
        const auto plain = renderXrayRealityClientJsonForPlatform(entry(protocol), "rbxr0", "eth0", 5390337U);
        const auto probed = renderXrayRealityClientJsonForPlatform(
            entry(protocol), "rbxr0", "eth0", 5390337U, nullptr, url);
        auto json = Json::parse(probed.bytes().begin(), probed.bytes().end());
        expect(json.size() == 5U && json.at("observatory") == expectedObservatory,
               "entry probe is not exactly an entry-only observatory");
        json.erase("observatory");
        expect(json == Json::parse(plain.bytes().begin(), plain.bytes().end()),
               "entry probe changed inbounds, outbounds or routing");
    }
    const SplitTunnelPolicy rules{.routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Direct,
        .routingRules = {{.action = RoutingRuleAction::Proxy, .domains = {"geosite:ru-blocked"}}}};
    const auto rendered = renderXrayRealityClientJsonForPlatform(
        entry(XrayEntryProtocol::VlessReality), "rbxr0", "eth0", 5390337U, &rules, url);
    const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
    expect(json.at("observatory") == expectedObservatory && json.at("routing").at("rules").size() == 3U,
           "rules mode lost its rules or the entry probe");
    for (const std::string_view invalid : {std::string_view("http://www.gstatic.com/generate_204"),
                                           std::string_view("https://"),
                                           std::string_view("https://a\"b"),
                                           std::string_view("https://a b")}) {
        try {
            static_cast<void>(renderXrayRealityClientJsonForPlatform(
                entry(XrayEntryProtocol::VlessReality), "rbxr0", "eth0", 5390337U, nullptr, invalid));
            expect(false, "an invalid entry probe URL was rendered");
        } catch (const std::invalid_argument&) {}
    }
}

template <typename Mutate>
void expectRejected(const XrayEntryProtocol protocol, Mutate mutate,
                    const std::string_view reason)
{
    auto configuration = entry(protocol);
    mutate(configuration);
    try {
        static_cast<void>(render(configuration));
    } catch (const std::invalid_argument&) {
        return;
    }
    expect(false, reason);
}

void directInvalidConfigurationsNeverReachJson()
{
    for (const auto protocol : {XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan}) {
        expectRejected(protocol, [](auto& value) { value.endpoint.hostname = "entry.example"; },
                       "renderer accepted an unresolved entry hostname");
        expectRejected(protocol, [](auto& value) { value.endpoint.address.port = 0U; },
                       "renderer accepted a zero endpoint port");
        expectRejected(protocol, [](auto& value) { value.serverName.clear(); },
                       "renderer accepted TLS without a server identity");
        expectRejected(protocol, [](auto& value) { value.serverName = "entry.example\n"; },
                       "renderer accepted an injected TLS identity");
        expectRejected(protocol, [](auto& value) { value.mtu = 1279U; },
                       "renderer accepted an invalid MTU");
        expectRejected(protocol, [](auto& value) { value.network = static_cast<XrayStreamNetwork>(99U); },
                       "renderer silently mapped an unknown stream network to TCP");
        expectRejected(protocol, [](auto& value) { value.websocketPath = "/ignored"; },
                       "TCP renderer silently ignored WebSocket settings");
        expectRejected(protocol, [](auto& value) {
            value.network = XrayStreamNetwork::WebSocket;
            value.websocketPath = "relative/path";
        }, "renderer accepted a relative WebSocket path");
        expectRejected(protocol, [](auto& value) {
            value.network = XrayStreamNetwork::WebSocket;
            value.websocketPath = "/vpn\r\nInjected: true";
        }, "renderer accepted WebSocket header injection");
        expectRejected(protocol, [](auto& value) { value.realityPublicKey[0] = 1U; },
                       "renderer silently discarded Reality credentials on a new entry");
    }
    expectRejected(XrayEntryProtocol::Vmess,
                   [](auto& value) { value.entryProtocol = static_cast<XrayEntryProtocol>(99U); },
                   "renderer silently mapped an unknown entry protocol to VLESS");
    expectRejected(XrayEntryProtocol::Vmess,
                   [](auto& value) { value.vmessSecurity = static_cast<XrayVmessSecurity>(0U); },
                   "renderer accepted an unapproved VMess payload cipher");
    expectRejected(XrayEntryProtocol::Vmess, [](auto& value) { value.userId.fill(0U); },
                   "renderer accepted an empty VMess identity");
    expectRejected(XrayEntryProtocol::Vmess, [](auto& value) { value.tls = false; },
                   "renderer silently discarded TLS identity on an unencrypted outer stream");
    expectRejected(XrayEntryProtocol::Vmess,
                   [](auto& value) { value.password = fixturePassword("test-only"); },
                   "VMess renderer silently discarded a Trojan password");
    expectRejected(XrayEntryProtocol::Trojan, [](auto& value) {
        value.tls = false;
        value.serverName.clear();
    }, "renderer accepted Trojan without verified TLS");
    expectRejected(XrayEntryProtocol::Trojan,
                   [](auto& value) { value.password = SecretBytes{}; },
                   "renderer accepted an empty Trojan password");
    expectRejected(XrayEntryProtocol::Trojan,
                   [](auto& value) { value.password = fixturePassword("test\npassword"); },
                   "renderer accepted a control byte in the Trojan password");
    expectRejected(XrayEntryProtocol::VlessReality,
                   [](auto& value) { value.network = XrayStreamNetwork::WebSocket; },
                   "legacy Reality renderer silently ignored a non-TCP network");
    expectRejected(XrayEntryProtocol::VlessReality, [](auto& value) { value.tls = false; },
                   "legacy Reality renderer silently ignored a changed security policy");
    expectRejected(XrayEntryProtocol::VlessReality,
                   [](auto& value) { value.password = fixturePassword("test-only"); },
                   "legacy Reality renderer silently discarded a Trojan password");
    expectRejected(XrayEntryProtocol::VlessReality,
                   [](auto& value) { value.vmessSecurity = XrayVmessSecurity::Aes128Gcm; },
                   "legacy Reality renderer silently discarded a VMess cipher");
    expectRejected(XrayEntryProtocol::VlessReality,
                   [](auto& value) { value.websocketHost = "cdn.example"; },
                   "legacy Reality renderer silently discarded a WebSocket Host");
    expectRejected(XrayEntryProtocol::VlessReality,
                   [](auto& value) { value.websocketPath = "/vpn"; },
                   "legacy Reality renderer silently discarded a WebSocket path");
}

void shadowsocksAndVlessRejectAmbiguousDirectConfigurations()
{
    for (const auto protocol : {XrayEntryProtocol::Shadowsocks, XrayEntryProtocol::VlessTls}) {
        expectRejected(protocol, [](auto& value) { value.endpoint.hostname = "entry.example"; },
                       "new entry renderer accepted an unresolved hostname");
        expectRejected(protocol, [](auto& value) { value.endpoint.address.port = 0U; },
                       "new entry renderer accepted a zero port");
        expectRejected(protocol, [](auto& value) { value.realityPublicKey[0] = 1U; },
                       "new entry renderer discarded a dormant Reality public key");
        expectRejected(protocol, [](auto& value) { value.shortId[7] = 1U; },
                       "new entry renderer discarded hidden short ID data");
        expectRejected(protocol, [](auto& value) { value.fingerprint = XrayRealityFingerprint::Firefox; },
                       "new entry renderer discarded a dormant Reality fingerprint");
        expectRejected(protocol, [](auto& value) { value.vmessSecurity = XrayVmessSecurity::Aes128Gcm; },
                       "new entry renderer discarded a foreign VMess cipher");
        expectRejected(protocol, [](auto& value) { value.websocketHost = "front.example"; },
                       "new TCP entry silently discarded a WebSocket Host");
        expectRejected(protocol, [](auto& value) { value.websocketPath = "/ignored"; },
                       "new TCP entry silently discarded a WebSocket path");
        expectRejected(protocol, [](auto& value) { value.network = static_cast<XrayStreamNetwork>(99U); },
                       "new entry renderer mapped an unknown network to TCP");
    }
    expectRejected(XrayEntryProtocol::Shadowsocks, [](auto& value) {
        value.tls = true; value.serverName = "entry.example";
    }, "Shadowsocks accepted outer TLS");
    expectRejected(XrayEntryProtocol::Shadowsocks,
                   [](auto& value) { value.serverName = "entry.example"; },
                   "Shadowsocks discarded a dormant TLS identity");
    expectRejected(XrayEntryProtocol::Shadowsocks, [](auto& value) {
        value.network = XrayStreamNetwork::WebSocket; value.websocketPath = "/vpn";
    }, "Shadowsocks accepted a WebSocket/plugin transport");
    expectRejected(XrayEntryProtocol::Shadowsocks, [](auto& value) { value.userId[0] = 1U; },
                   "Shadowsocks discarded a foreign UUID");
    expectRejected(XrayEntryProtocol::Shadowsocks,
                   [](auto& value) { value.password = SecretBytes{}; },
                   "Shadowsocks accepted an empty password");
    expectRejected(XrayEntryProtocol::Shadowsocks,
                   [](auto& value) { value.password = fixturePassword("\xed\xa0\x80"); },
                   "Shadowsocks accepted invalid UTF-8 before emitting JSON");
    expectRejected(XrayEntryProtocol::Shadowsocks,
                   [](auto& value) { value.password = fixturePassword("\xe2\x80\xae"); },
                   "Shadowsocks accepted a bidi control in a password");
    for (const auto method : {0U, 7U, 255U}) {
        expectRejected(XrayEntryProtocol::Shadowsocks, [method](auto& value) {
            value.shadowsocksMethod = static_cast<XrayShadowsocksMethod>(method);
        }, "Shadowsocks renderer accepted an unknown method enum");
    }
    expectRejected(XrayEntryProtocol::Shadowsocks, [](auto& value) {
        value.shadowsocksMethod = XrayShadowsocksMethod::Blake3Aes128Gcm2022;
        value.password = fixturePassword("AAAAAAAAAAAAAAAAAAAAAB==");
    }, "Shadowsocks 2022 renderer accepted noncanonical Base64 pad bits");
    expectRejected(XrayEntryProtocol::Shadowsocks, [](auto& value) {
        value.shadowsocksMethod = XrayShadowsocksMethod::Blake3Aes128Gcm2022;
        value.password = fixturePassword("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    }, "Shadowsocks 2022 AES-128 renderer accepted a 32-byte key");
    expectRejected(XrayEntryProtocol::Shadowsocks, [](auto& value) {
        value.shadowsocksMethod = XrayShadowsocksMethod::Blake3Chacha20Poly13052022;
        value.password = fixturePassword("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=:"
                                         "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    }, "Shadowsocks 2022 ChaCha renderer accepted an AES identity chain");
    expectRejected(XrayEntryProtocol::VlessTls, [](auto& value) {
        value.tls = false; value.serverName.clear();
    }, "VLESS TLS renderer accepted plaintext");
    expectRejected(XrayEntryProtocol::VlessTls, [](auto& value) { value.serverName.clear(); },
                   "VLESS TLS renderer accepted a missing verified identity");
    expectRejected(XrayEntryProtocol::VlessTls, [](auto& value) { value.userId.fill(0U); },
                   "VLESS TLS renderer accepted an empty UUID");
    expectRejected(XrayEntryProtocol::VlessTls,
                   [](auto& value) { value.password = fixturePassword("foreign-password"); },
                   "VLESS TLS renderer discarded a foreign password");
    expectRejected(XrayEntryProtocol::VlessTls,
                   [](auto& value) { value.shadowsocksMethod = XrayShadowsocksMethod::Aes256Gcm; },
                   "VLESS TLS renderer discarded a foreign Shadowsocks method");
    for (const auto flow : {XrayRealityFlow::Vision, XrayRealityFlow::VisionUdp443}) {
        expectRejected(XrayEntryProtocol::VlessTls, [flow](auto& value) {
            value.network = XrayStreamNetwork::WebSocket;
            value.websocketPath = "/vpn"; value.flow = flow;
        }, "VLESS WebSocket renderer accepted a TCP-only Vision flow");
    }
}

void credentialRenderingHandlesBoundsAndKeepsErrorsPrivate()
{
    auto configuration = entry(XrayEntryProtocol::Trojan);
    const std::string password(1024U, '\\');
    const std::string path = "/" + std::string(2047U, 'x');
    const std::string outboundInterface(512U, '"');
    configuration.password = fixturePassword(password);
    configuration.network = XrayStreamNetwork::WebSocket;
    configuration.websocketPath = path;
    const auto rendered = renderXrayRealityClientJson(configuration, outboundInterface);
    const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
    const auto& outbound = json.at("outbounds")[0];
    expect(outbound.at("settings").at("servers")[0].at("password") == password &&
               outbound.at("streamSettings").at("wsSettings").at("path") == path &&
               outbound.at("streamSettings").at("sockopt").at("interface") == outboundInterface,
           "maximum bounded credential and transport fields were truncated or escaped incorrectly");

    // The interface is rendered after the entry password. A late failure may
    // report its category, but must never include the partially rendered JSON.
    try {
        static_cast<void>(renderXrayRealityClientJson(configuration, "Ethernet\n2"));
    } catch (const std::invalid_argument& error) {
        const std::string_view message(error.what());
        expect(message.find(password) == std::string_view::npos &&
                   message.find("password") == std::string_view::npos &&
                   message.find("outbounds") == std::string_view::npos,
               "late render failure exposed credential-bearing output");
        return;
    }
    expect(false, "renderer accepted a control byte in the outbound interface");
}

#ifdef _WIN32
void inverseDomainRoutingNeverFallsBackToDirectForCapturedTraffic()
{
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    const WindowsUserspaceProxyRenderView proxy{32123U, username, password};
    const auto& slot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    SplitTunnelPolicy policy;
    policy.mode = SplitTunnelMode::Include;
    policy.domains = {"example.com", "xn--e1afmkfd.xn--p1ai"};
    policy.prefixes = {{0x08080800U, 24U}};
    SplitTunnelIpv6Prefix ipv6;
    ipv6.address = {0x26U, 0x06U, 0x47U, 0x00U, 0x47U};
    ipv6.length = 64U;
    policy.ipv6Prefixes = {ipv6};
    for (const auto protocol : {XrayEntryProtocol::VlessReality, XrayEntryProtocol::Vmess,
                               XrayEntryProtocol::Trojan, XrayEntryProtocol::Shadowsocks,
                               XrayEntryProtocol::VlessTls}) {
        const auto rendered = renderWindowsManagedXrayRealityClientJson(
            entry(protocol), slot, "Ethernet 2", proxy, &policy);
        const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
        const auto& rules = json.at("routing").at("rules");
        expect(json.at("outbounds").size() == 1U &&
                   json.at("outbounds")[0].at("tag") == "devour-reality" &&
                   json.at("routing").at("domainStrategy") == "AsIs" &&
                   rules.size() == 4U,
               "inverse mode added a direct outbound or implicit DNS resolution");
        expect(rules[0] == Json{
                   {"type", "field"}, {"inboundTag", Json::array({"devour-tun"})},
                   {"domain", Json::array({"domain:example.com", "domain:xn--e1afmkfd.xn--p1ai"})},
                   {"outboundTag", "devour-reality"}},
               "inverse domain selectors lost exact-and-subdomain Xray semantics");
        expect(rules[1] == Json{
                   {"type", "field"}, {"inboundTag", Json::array({"devour-tun"})},
                   {"ip", Json::array({"8.8.8.0/24", "2606:4700:4700:0:0:0:0:0/64"})},
                   {"outboundTag", "devour-reality"}},
               "inverse IP selectors changed address family or prefix length");
        expect(rules[2] == Json{
                   {"type", "field"},
                   {"inboundTag", Json::array({"devour-tun", "devour-reserve-probe"})},
                   {"outboundTag", "devour-reality"}} &&
                   json.at("inbounds")[0].at("sniffing") == Json{
                       {"enabled", true}, {"destOverride", Json::array({"http", "tls", "quic"})},
                       {"routeOnly", true}},
               "uninspectable captured traffic or private probe could escape the entry");
    }

    // An empty inverse list still has a safe TUN fallback: the native policy
    // installs only its tunnel-DNS host routes, never a default payload route.
    policy.domains.clear(); policy.prefixes.clear(); policy.ipv6Prefixes.clear();
    const auto empty = renderWindowsManagedXrayRealityClientJson(
        entry(XrayEntryProtocol::VlessReality), slot, "Ethernet 2", proxy, &policy);
    const auto emptyJson = Json::parse(empty.bytes().begin(), empty.bytes().end());
    expect(emptyJson.at("routing").at("rules").size() == 2U &&
               emptyJson.at("outbounds").size() == 1U,
           "empty inverse policy changed the private tunnel-only fallback");

    policy.domains = {"example.com\"}]}"};
    bool rejected = false;
    try {
        static_cast<void>(renderWindowsManagedXrayRealityClientJson(
            entry(XrayEntryProtocol::VlessReality), slot, "Ethernet 2", proxy, &policy));
    } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "managed inverse renderer accepted an invalid selector policy");
}

void maximumInversePolicyFitsTheProtectedEnginePipe()
{
    SplitTunnelPolicy policy;
    policy.mode = SplitTunnelMode::Include;
    for (unsigned index = 0U; index < MaximumSplitTunnelDomains; ++index) {
        std::string label = "d" + std::to_string(index);
        label.append(4U - label.size(), 'x');
        policy.domains.push_back(label + "." + std::string(63U, 'a') + "." +
            std::string(63U, 'b') + "." + std::string(63U, 'c') + "." + std::string(56U, 'd'));
        SplitTunnelIpv6Prefix prefix;
        prefix.address = {0x26U, 0x06U, 0x47U, 0x00U, 0x47U, 0U, 0U,
                          static_cast<std::uint8_t>(index)};
        prefix.length = 64U;
        policy.ipv6Prefixes.push_back(prefix);
    }
    expect(isValidSplitTunnelPolicy(policy), "maximum inverse renderer fixture is invalid");
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    auto configuration = entry(XrayEntryProtocol::Trojan);
    configuration.password = fixturePassword(std::string(1024U, '\\'));
    configuration.network = XrayStreamNetwork::WebSocket;
    configuration.websocketPath = "/" + std::string(2047U, 'x');
    const auto& slot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    const auto rendered = renderWindowsManagedXrayRealityClientJson(configuration, slot,
        std::string(512U, '"'), {32123U, username, password}, &policy);
    const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
    expect(rendered.bytes().size() < 128U * 1024U &&
               json.at("routing").at("rules")[0].at("domain").size() == MaximumSplitTunnelDomains &&
               json.at("routing").at("rules")[1].at("ip").size() == MaximumSplitTunnelDomains,
           "maximum inverse policy exceeded the protected pipe or truncated selectors");
}

void applicationRulesUseExactPathsAndKeepSiteOrProgramSelection()
{
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    const WindowsUserspaceProxyRenderView proxy{32123U, username, password};
    const auto& slot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    for (const auto protocol : {XrayEntryProtocol::VlessReality, XrayEntryProtocol::VlessTls,
                               XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan,
                               XrayEntryProtocol::Shadowsocks}) {
        for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            SplitTunnelPolicy policy;
            policy.mode = mode;
            policy.applicationsMode = mode;
            policy.executables = {"C:\\Programs\\Selected.exe", "D:\\Other\\Selected.exe"};
            if (mode == SplitTunnelMode::Include) {
                policy.domains = {"example.com"};
                policy.prefixes = {{0x08080808U, 32U}};
            }
            expect(isValidSplitTunnelPolicy(policy), "application renderer fixture is invalid");
            const auto rendered = renderWindowsManagedXrayRealityClientJson(
                entry(protocol), slot, "Ethernet 2", proxy, &policy,
                "C:/AgentState/inverse-sites/xray-routing-v1.json", 17U);
            const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
            const auto& outbounds = json.at("outbounds");
            expect(outbounds.size() == 3U && outbounds[1] == Json{
                       {"tag", "devour-direct"}, {"protocol", "freedom"},
                       {"settings", {{"domainStrategy", "ForceIP"}}},
                       {"streamSettings", {{"sockopt", {{"interface", "devour-luid/17/Ethernet 2"}}}}}},
                   "application direct sockets did not bind the verified physical interface");
            expect(outbounds[2] == Json{{"tag", "devour-block"}, {"protocol", "blackhole"}, {"settings", Json::object()}},
                   "managed application capture did not prepare the outbound required for live Block rules");
            expect(outbounds[0].at("streamSettings").at("sockopt").at("interface") ==
                       "devour-luid/17/Ethernet 2",
                   "application entry sockets lost the same anchored physical identity as direct sockets");
            const auto& rules = json.at("routing").at("rules");
            const bool inverse = mode == SplitTunnelMode::Include;
            const auto& processRule = rules[inverse ? 2U : 0U];
            Json processes = policy.executables;
            if (inverse) {
                processes.push_back("unresolved/");
                processes.push_back("devour-policy/C:/AgentState/inverse-sites/xray-routing-v1.json");
            }
            expect(processRule == Json{
                       {"type", "field"}, {"inboundTag", Json::array({"devour-tun"})},
                       {"process", processes},
                       {"outboundTag", inverse ? "devour-reality" : "devour-direct"}},
                   "application selector broadened an executable or combined site and process with AND");
            if (inverse) {
                expect(rules.size() == 6U && rules[0].contains("domain") &&
                           !rules[0].contains("process") && rules[1].contains("ip") &&
                           !rules[1].contains("process") &&
                           rules[3] == Json{{"type", "field"},
                               {"inboundTag", Json::array({"devour-reserve-probe"})},
                               {"outboundTag", "devour-reality"}} &&
                           rules[4] == Json{{"type", "field"},
                               {"inboundTag", Json::array({"devour-tun"})},
                               {"outboundTag", "devour-direct"}},
                       "inverse sites/programs/probes lost their independent proxy path or direct fallback");
            } else {
                expect(rules.size() == 3U && rules[1].at("outboundTag") == "devour-reality" &&
                           rules[1].at("inboundTag") == Json::array({"devour-tun", "devour-reserve-probe"}),
                       "bypass mode changed ordinary programs or probe protection");
            }
        }
    }
}

#ifdef _WIN32
void combinedApplicationRoutingPreservesOrderedRulesAndSystemExceptions()
{
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    const WindowsUserspaceProxyRenderView proxy{32123U, username, password};
    const auto& slot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        SplitTunnelPolicy policy{.mode = mode};
        policy.applicationsMode = mode;
        policy.executables = {"C:\\Programs\\Selected.exe"};
        policy.routingRulesEnabled = true;
        policy.routingRules = {{.action = RoutingRuleAction::Block,
            .domains = {"full:example.test"}, .ips = {"203.0.113.8"}}};
        for (const bool empty : {false, true}) {
            if (empty) policy.executables.clear();
            const auto startup = renderWindowsManagedXrayRealityClientJson(
                entry(XrayEntryProtocol::VlessReality), slot, "Ethernet 2", proxy, &policy, {}, 17U);
            const auto live = renderWindowsManagedXrayRoutingJson(policy, {});
            const auto routing = Json::parse(live);
            expect(Json::parse(startup.bytes().begin(), startup.bytes().end()).at("routing") == routing,
                   "startup and managed combined routing differed");
            auto rules = routing.at("rules");
            expect(rules[0].at("inboundTag") == Json{"devour-reserve-probe"} &&
                   rules[1].at("inboundTag") == Json{"devour-dns"} &&
                   rules[2].at("ruleTag") == "dns" && rules[2].at("port") == "53",
                   "application precedence displaced DNS or the reserve probe");
            const bool include = mode == SplitTunnelMode::Include;
            if (include || !empty) {
                Json processes = policy.executables;
                if (include) processes.push_back("devour-unlisted/");
                expect(rules[3].at("process") == processes && rules[3].at("ruleTag") == "split" &&
                       rules[3].at("outboundTag") == "devour-direct", "wrong application bypass rule");
                rules.erase(3U);
            }
            expect(rules.size() == 7U && rules[3].at("ruleTag") == "u1" && rules[3].contains("domain") &&
                   rules[4].at("ruleTag") == "u1" && rules[4].contains("ip") &&
                   rules[5].at("ruleTag") == "lan" && rules[6].at("ruleTag") == "final",
                   "combined routing changed journal indices or LAN/final precedence");
        }
    }
}
#endif

void inverseApplicationsRequireSnapshotAndMaximumPathsFitTheEngineFrame()
{
    SplitTunnelPolicy policy;
    policy.mode = policy.applicationsMode = SplitTunnelMode::Include;
    for (unsigned index = 0U; index < MaximumSplitTunnelExecutables; ++index) {
        std::string path = "C:\\Programs\\p" + std::to_string(index) + "\\";
        auto units = path.size();
        while (units + 101U + 12U <= MaximumSplitTunnelExecutableUtf16Units) {
            for (unsigned character = 0U; character < 100U; ++character) path += "\xe4\xb8\xad";
            path.push_back('\\');
            units += 101U;
        }
        path += "Selected.exe";
        policy.executables.push_back(std::move(path));
    }
    expect(isValidSplitTunnelPolicy(policy), "maximum executable-path fixture is invalid");
    const auto& slot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    const WindowsUserspaceProxyRenderView proxy{32123U, username, password};
    bool rejected = false;
    try {
        static_cast<void>(renderWindowsManagedXrayRealityClientJson(
            entry(XrayEntryProtocol::Trojan), slot, "Ethernet 2", proxy, &policy, {}, 17U));
    } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "inverse applications emitted a direct fallback without the live routing snapshot");
    rejected = false;
    try {
        static_cast<void>(renderWindowsManagedXrayRealityClientJson(
            entry(XrayEntryProtocol::Trojan), slot, "Ethernet 2", proxy, &policy,
            "C:/AgentState/inverse-sites/xray-routing-v1.json"));
    } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "application routing accepted an alias without anchored physical LUID identity");
    const auto rendered = renderWindowsManagedXrayRealityClientJson(
        entry(XrayEntryProtocol::Trojan), slot, "Ethernet 2", proxy, &policy,
        "C:/AgentState/inverse-sites/xray-routing-v1.json", 17U);
    const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
    expect(rendered.bytes().size() > 128U * 1024U && rendered.bytes().size() < 1024U * 1024U &&
               json.at("routing").at("rules")[0].at("process").size() == MaximumSplitTunnelExecutables + 2U,
           "maximum executable policy exceeded the private frame or truncated exact paths");
}

void privateProbeListenerAndSlotIdentityRemainFixed()
{
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    const WindowsUserspaceProxyRenderView proxy{32123U, username, password};
    for (const auto protocol : {XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan,
                               XrayEntryProtocol::Shadowsocks, XrayEntryProtocol::VlessTls}) {
        const auto configuration = entry(protocol);
        for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
            const auto& identity = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, slot);
            const auto rendered = renderWindowsManagedXrayRealityClientJson(
                configuration, identity, "Ethernet 2", proxy);
            const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
            expectFixedBoundary(json, true);
            expect(json.at("inbounds")[0].at("settings").at("name").get<std::string>() == identity.tunName &&
                       json.at("inbounds")[1] == Json{
                           {"tag", "devour-reserve-probe"}, {"listen", "127.0.0.1"},
                           {"port", 32123U}, {"protocol", "http"},
                           {"settings", {
                               {"accounts", Json::array({{{"user", username},
                                                          {"pass", std::string(64U, 'b')}}})},
                               {"allowTransparent", false},
                           }},
                       } && json.at("log") == Json{
                           {"loglevel", "info"}, {"access", "none"}, {"dnsLog", false}},
                   "new entry changed the private loopback authentication or probe logging");
        }
    }
}

void managedEngineDnsAlwaysUsesNumericResolverThroughProxyInEverySplitMode()
{
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    for (const auto protocol : {XrayEntryProtocol::VlessReality, XrayEntryProtocol::VlessTls,
            XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan, XrayEntryProtocol::Shadowsocks}) {
        for (const auto mode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            SplitTunnelPolicy policy; policy.mode = mode;
            if (mode != SplitTunnelMode::Off) {
                policy.applicationsMode = mode; policy.executables = {"C:\\Programs\\Selected.exe"};
            }
            const auto rendered = renderWindowsManagedXrayRealityClientJson(entry(protocol), slot,
                "Ethernet 2", {32123U, username, password}, &policy, "C:/AgentState/routing.json", 17U);
            const auto json = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
            expect(json.at("dns") == Json{{"servers", Json::array({{{"address", "1.1.1.1"},
                        {"domains", Json::array({"regexp:.*"})}}})},
                    {"tag", "devour-dns"}, {"disableFallback", true}} &&
                json.at("routing").at("domainStrategy") == "AsIs",
                "managed engine can use the Windows resolver or bootstrap a DNS hostname");
            const auto& rules = json.at("routing").at("rules");
            expect(rules.back() == Json{{"type", "field"}, {"inboundTag", Json::array({"devour-dns"})},
                    {"outboundTag", "devour-reality"}}, "engine DNS lost its unconditional proxy route");
            for (std::size_t index = 0U; index + 1U < rules.size(); ++index) {
                const auto tags = rules[index].at("inboundTag").get<std::vector<std::string>>();
                expect(std::find(tags.begin(), tags.end(), "devour-dns") == tags.end(),
                    "a site/application rule intercepted the engine DNS proxy route");
            }
            if (mode != SplitTunnelMode::Off) expect(json.at("outbounds")[1].at("settings") ==
                    Json{{"domainStrategy", "ForceIP"}}, "Freedom destination lookup bypassed the built-in proxied DNS");
        }
    }
}

void wireGuardUsesTheFixedWindowsRoutingPipeline()
{
    WireGuardConfiguration configuration;
    configuration.interfaceConfiguration.privateKey = SecretBytes(std::vector<std::uint8_t>(32U, 0x11U));
    configuration.interfaceConfiguration.addresses = {
        {.address = {.bytes = {10U, 66U, 0U, 2U}}, .prefixLength = 24U},
        {.address = {.family = WireGuardAddressFamily::Ipv6, .bytes = {0xfdU, 0x66U, 0U, 0U,
            0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 2U}}, .prefixLength = 64U},
    };
    configuration.interfaceConfiguration.dnsServers = {{.bytes = {10U, 66U, 0U, 53U}}};
    configuration.interfaceConfiguration.mtu = 1380U;
    configuration.peer.publicKey.fill(0x22U);
    configuration.peer.presharedKey.emplace(std::vector<std::uint8_t>(32U, 0x33U));
    configuration.peer.endpoint = {
        .address = {.family = WireGuardAddressFamily::Ipv6, .bytes = {0x20U, 1U, 0x0dU, 0xb8U,
            0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 9U}}, .port = 51820U};
    configuration.peer.allowedNetworks = {
        {.address = {.bytes = {10U, 66U, 0U, 0U}}, .prefixLength = 24U},
        {},
        {.address = {.family = WireGuardAddressFamily::Ipv6}, .prefixLength = 0U},
    };
    configuration.peer.persistentKeepaliveSeconds = 25U;
    configuration.peer.reserved = std::array<std::uint8_t, 3U>{0U, 125U, 255U};
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    const WindowsUserspaceProxyRenderView proxy{32123U, username, password};
    constexpr std::string_view Snapshot = "C:/AgentState/inverse-sites/xray-routing-v1.json";
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve);
    const Json goldenOutbound = Json::parse(R"({
        "tag": "devour-reality",
        "protocol": "wireguard",
        "settings": {
            "noKernelTun": true,
            "secretKey": "ERERERERERERERERERERERERERERERERERERERERERE",
            "address": ["10.66.0.2", "fd66:0:0:0:0:0:0:2"],
            "mtu": 1380,
            "reserved": [0,125,255],
            "peers": [{
                "publicKey": "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI",
                "preSharedKey": "MzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzM",
                "endpoint": "[2001:db8:0:0:0:0:0:9]:51820",
                "keepAlive": 25,
                "allowedIPs": ["10.66.0.0/24", "0.0.0.0/0", "0:0:0:0:0:0:0:0/0"]
            }]
        },
        "streamSettings": {"sockopt": {"interface": "devour-luid/17/Ethernet 2"}},
        "mux": {"enabled": false}
    })");
    const auto renderWireGuard = [&](const SplitTunnelPolicy& policy, const std::uint64_t luid = 17U) {
        const auto rendered = renderWindowsManagedXrayRealityClientJson(
            configuration, slot, "Ethernet 2", proxy, &policy, Snapshot, luid);
        return Json::parse(rendered.bytes().begin(), rendered.bytes().end());
    };
    const auto legacyRouting = [&](const SplitTunnelPolicy& policy) {
        const auto rendered = renderWindowsManagedXrayRealityClientJson(
            entry(XrayEntryProtocol::VlessReality), slot, "Ethernet 2", proxy, &policy, Snapshot, 17U);
        return Json::parse(rendered.bytes().begin(), rendered.bytes().end());
    };
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        const SplitTunnelPolicy policy{
            .mode = mode, .applicationsMode = mode, .executables = {"C:\\Programs\\Selected.exe"},
        };
        const auto json = renderWireGuard(policy);
        const auto baseline = legacyRouting(policy);
        expect(json.at("outbounds").at(0) == goldenOutbound, "signed WireGuard outbound differs from golden JSON");
        expect(json.at("outbounds").at(1) == baseline.at("outbounds").at(1) &&
               json.at("routing") == baseline.at("routing") &&
               json.at("inbounds").at(0).at("settings").at("name").get<std::string_view>() == slot.tunName &&
               json.at("inbounds").at(0).at("settings").at("MTU") == 1380U,
               "WireGuard changed the exact executable, proxy, Freedom or private probe routing");
        expect(json.at("dns").at("servers").at(0).at("address") == "10.66.0.53",
               "WireGuard did not use the signed tunnel resolver");
        try {
            static_cast<void>(renderWireGuard(policy, 0U));
            expect(false, "WireGuard rendered with an unpinned physical interface");
        } catch (const std::invalid_argument&) {}
    }

    const SplitTunnelPolicy emptyExclusions{.mode = SplitTunnelMode::Exclude,
        .applicationsMode = SplitTunnelMode::Exclude};
    const auto emptyRules = renderWireGuard(emptyExclusions).at("routing").at("rules");
    expect(emptyRules.size() == 2U && emptyRules.at(0).at("outboundTag") == "devour-reality",
           "an empty executable exclusion set emitted a catch-all Freedom rule");

    configuration.peer.reserved.reset();
    configuration.peer.presharedKey.reset();
    configuration.peer.endpoint.address = {.bytes = {198U, 51U, 100U, 9U}};
    const SplitTunnelPolicy rules{
        .routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Direct,
        .routingRules = {
            {.action = RoutingRuleAction::Block, .domains = {"domain:blocked.example"}},
            {.action = RoutingRuleAction::Proxy, .ips = {"10.66.0.0/24"}},
        },
    };
    const auto json = renderWireGuard(rules);
    const auto& settings = json.at("outbounds").at(0).at("settings");
    expect(!settings.contains("reserved") && !settings.at("peers").at(0).contains("preSharedKey") &&
           settings.at("peers").at(0).at("endpoint") == "198.51.100.9:51820" &&
           json.at("routing") == legacyRouting(rules).at("routing") &&
           json.at("outbounds").at(2).at("protocol") == "blackhole",
           "ordinary WireGuard introduced absent optional fields or changed device Routing rules");

    AmneziaWireGuardConfiguration amnezia{.wireGuard = std::move(configuration), .obfuscation = {
        .version = AmneziaWireGuardConfigurationVersionV2, .junkPacketCount = 4U,
        .junkPacketMinimumSize = 64U, .junkPacketMaximumSize = 100U, .initiationPadding = 16U,
        .responsePadding = 24U, .cookiePadding = 8U, .dataPadding = 12U,
        .messageHeaders = {101U, 102U, 103U, 104U}}};
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        const SplitTunnelPolicy apps{.mode = mode, .applicationsMode = mode, .executables = {"C:\\Programs\\Selected.exe"}};
        const auto rendered = renderWindowsManagedXrayRealityClientJson(amnezia, slot, "Ethernet 2", proxy, &apps, Snapshot, 17U);
        const auto config = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
        auto expected = json.at("outbounds").at(0);
        expected["settings"]["amneziaObfuscation"] = {4, 64, 100, 16, 24, 8, 12, 101, 102, 103, 104};
        expect(config.at("outbounds").at(0) == expected && config.at("routing") == legacyRouting(apps).at("routing"),
            "AmneziaWG capture lost signed fields or changed process routing");
    }
}

void hysteria2UsesOrderedRulesAndProcessRouting()
{
    Hysteria2Configuration configuration{.endpoint = {.address = {.address = {.bytes = {192, 0, 2, 8}}, .port = 443U}},
        .user = "fixture", .password = fixturePassword(R"(auth"\value)"), .serverName = "example.test",
        .tlsMode = Hysteria2TlsMode::PinnedSelfSigned, .certificateSha256 = std::array<std::uint8_t, 32U>{},
        .mtu = 1500U, .serviceIssued = true};
    configuration.certificateSha256->fill(0xabU);
    const auto& slot = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    const std::string user(32U, 'a');
    const std::vector<std::uint8_t> pass(64U, 'b');
    const WindowsUserspaceProxyRenderView proxy{32123U, user, pass};
    constexpr auto Snapshot = "C:/AgentState/inverse-sites/xray-routing-v1.json";
    const auto render = [&](const auto& entry, const SplitTunnelPolicy& policy) {
        const auto bytes = renderWindowsManagedXrayRealityClientJson(entry, slot, "Ethernet", proxy, &policy, Snapshot, 42U);
        return Json::parse(bytes.bytes().begin(), bytes.bytes().end());
    };
    auto golden = Json::parse(R"({
        "tag":"devour-reality", "protocol":"hysteria", "settings":{"version":2,"address":"192.0.2.8","port":443},
        "streamSettings":{"network":"hysteria", "security":"tls", "tlsSettings":{"serverName":"example.test"},
            "hysteriaSettings":{"version":2,"auth":"fixture:auth\"\\value","devourDeferSni":true,
                "devourLeafPinSha256":"abababababababababababababababababababababababababababababababab"},
            "finalmask":{"quicParams":{"keepAlivePeriod":10}}, "sockopt":{"interface":"devour-luid/42/Ethernet"}},
        "mux":{"enabled":false}
    })");
    const SplitTunnelPolicy rules{.routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Direct,
        .routingRules = {{.action = RoutingRuleAction::Block, .domains = {"domain:blocked.example"}},
            {.action = RoutingRuleAction::Direct, .domains = {"geosite:cn"}, .network = RoutingRuleNetwork::Tcp},
            {.action = RoutingRuleAction::Proxy, .ips = {"geoip:us"}, .network = RoutingRuleNetwork::Udp}}};
    for (const auto& policy : {rules, SplitTunnelPolicy{.mode = SplitTunnelMode::Exclude,
            .applicationsMode = SplitTunnelMode::Exclude, .executables = {"C:\\Programs\\Selected.exe"}},
        SplitTunnelPolicy{.mode = SplitTunnelMode::Include, .applicationsMode = SplitTunnelMode::Include,
            .executables = {"C:\\Programs\\Selected.exe"}}}) {
        const auto config = render(configuration, policy);
        expect(config.at("outbounds").at(0) == golden &&
            config.at("routing") == render(entry(XrayEntryProtocol::VlessReality), policy).at("routing"),
            "Hysteria 2 changed the signed outbound or capture routing semantics");
        expect(config.at("inbounds").at(0).at("settings").at("MTU") == 1500U, "Hysteria 2 signed MTU changed");
    }
    configuration.serviceIssued = false;
    configuration.rawAuth = true;
    configuration.user.clear();
    golden["streamSettings"]["hysteriaSettings"].erase("devourDeferSni");
    golden["streamSettings"]["hysteriaSettings"]["auth"] = R"(auth"\value)";
    expect(render(configuration, rules).at("outbounds").at(0) == golden,
        "imported Hysteria 2 auth or SNI changed");
}
#endif

} // namespace

int main()
{
    vmessRendersOnlyAeadEntrySettings();
    websocketAndPlainVmessKeepIndependentHostAndTlsIdentity();
    trojanEscapesPasswordAndNeverRendersVmessOrRealityFields();
    shadowsocksRendersAllMethodsAndBothNativeTransportsWithinTheFixedBoundary();
    vlessTlsAndModernRealityKeepVerifiedSecurityAndOptionalFlow();
    legacyRealityShapeAndPlatformBindingRemainStable();
    directInvalidConfigurationsNeverReachJson();
    shadowsocksAndVlessRejectAmbiguousDirectConfigurations();
    credentialRenderingHandlesBoundsAndKeepsErrorsPrivate();
    deviceRoutingRulesRenderOrderedFirstMatchWithJournalTags();
    entryProbeAddsOnlyAnEntryObservatory();
#ifdef _WIN32
    inverseDomainRoutingNeverFallsBackToDirectForCapturedTraffic();
    maximumInversePolicyFitsTheProtectedEnginePipe();
    applicationRulesUseExactPathsAndKeepSiteOrProgramSelection();
#ifdef _WIN32
    combinedApplicationRoutingPreservesOrderedRulesAndSystemExceptions();
#endif
    inverseApplicationsRequireSnapshotAndMaximumPathsFitTheEngineFrame();
    privateProbeListenerAndSlotIdentityRemainFixed();
    managedEngineDnsAlwaysUsesNumericResolverThroughProxyInEverySplitMode();
    try {
        wireGuardUsesTheFixedWindowsRoutingPipeline();
    } catch (const std::exception& error) {
        std::cerr << "FAIL: WireGuard/AmneziaWG client JSON: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
    try {
        hysteria2UsesOrderedRulesAndProcessRouting();
    } catch (const std::exception& error) {
        std::cerr << "FAIL: Hysteria 2 client JSON: " << error.what() << '\n';
        return EXIT_FAILURE;
    }
#endif
    std::cout << "PASS: fixed Xray entry rendering, Shadowsocks and verified VLESS boundaries\n";
    return EXIT_SUCCESS;
}
