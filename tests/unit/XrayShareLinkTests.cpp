#include "client/XrayShareLink.h"

#include "agent/ProtocolConfiguration.h"
#include "agent/XrayRealityClientConfig.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using devour::client::XrayShareLinkError;
using devour::client::parseXrayShareLink;
using devour::agent::XrayEntryProtocol;
using devour::agent::XrayStreamNetwork;
using devour::agent::XrayVmessSecurity;

constexpr std::string_view PublicUuid = "7b7dfcf4-3874-4efe-9af5-776a9abef622";

void expect(const bool condition, const std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

std::string base64(const std::string_view bytes, const bool url = false, const bool padded = true)
{
    const std::string_view alphabet = url
        ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string result;
    std::uint32_t accumulator = 0U;
    unsigned int bits = 0U;
    for (const unsigned char byte : bytes) {
        accumulator = (accumulator << 8U) | byte;
        bits += 8U;
        while (bits >= 6U) {
            bits -= 6U;
            result.push_back(alphabet[(accumulator >> bits) & 63U]);
        }
        accumulator &= (1U << bits) - 1U;
    }
    if (bits != 0U) result.push_back(alphabet[accumulator << (6U - bits)]);
    if (padded) while (result.size() % 4U != 0U) result.push_back('=');
    return result;
}

Json vmessObject()
{
    return {{"v", "2"}, {"ps", "VMess example"}, {"add", "entry.example"},
        {"port", "443"}, {"id", PublicUuid}, {"aid", "0"}, {"scy", "auto"},
        {"net", "tcp"}, {"type", "none"}, {"host", ""}, {"path", ""},
        {"tls", "tls"}, {"sni", "tls.example"}};
}

std::string vmessLink(const Json& object)
{
    return "vmess://" + base64(object.dump());
}

void expectRejected(const std::string_view text, const std::string_view message)
{
    const auto parsed = parseXrayShareLink(text);
    expect(!parsed.parsed() && !parsed.configuration && parsed.label.empty() &&
        parsed.error != XrayShareLinkError::None, message);
}

void vmessFormsAndDefaults()
{
    for (const bool url : {false, true}) {
        for (const bool padded : {false, true}) {
            const auto parsed = parseXrayShareLink("vmess://" + base64(vmessObject().dump(), url, padded));
            expect(parsed.parsed(), "VMess standard and URL base64 forms must parse");
            const auto& configuration = *parsed.configuration;
            expect(configuration.entryProtocol == XrayEntryProtocol::Vmess && configuration.tls &&
                configuration.network == XrayStreamNetwork::Tcp && configuration.mtu == 1500U,
                "VMess protocol and transport defaults changed");
            expect(configuration.endpoint.hostname == "entry.example" && configuration.endpoint.address.port == 443U &&
                configuration.serverName == "tls.example" && configuration.vmessSecurity == XrayVmessSecurity::Auto &&
                configuration.password.size() == 0U && parsed.label == "VMess example",
                "VMess fields changed");
        }
    }
    auto object = vmessObject();
    object["add"] = "ENTRY.EXAMPLE";
    object["port"] = 8443;
    object["aid"] = 0;
    object["v"] = 2;
    object.erase("sni");
    object.erase("scy");
    object.erase("ps");
    const auto defaults = parseXrayShareLink(vmessLink(object));
    expect(defaults.parsed() && defaults.configuration->serverName == "entry.example" &&
        defaults.configuration->endpoint.hostname == "entry.example" && defaults.label.empty(),
        "DNS endpoint must supply the default TLS identity");

    object["tls"] = "";
    object["add"] = "192.0.2.10";
    object["net"] = "ws";
    object["host"] = "WS.EXAMPLE";
    object["path"] = "/vpn";
    object["scy"] = "aes-128-gcm";
    const auto plain = parseXrayShareLink(vmessLink(object));
    expect(plain.parsed() && !plain.configuration->tls && plain.configuration->serverName.empty() &&
        !plain.configuration->endpoint.hostname && plain.configuration->network == XrayStreamNetwork::WebSocket &&
        plain.configuration->websocketHost == "ws.example" && plain.configuration->websocketPath == "/vpn" &&
        plain.configuration->vmessSecurity == XrayVmessSecurity::Aes128Gcm,
        "VMess AEAD over WebSocket without outer TLS must retain its fields");
    object.erase("path");
    object.erase("host");
    object["scy"] = "chacha20-poly1305";
    const auto wsDefault = parseXrayShareLink(vmessLink(object));
    expect(wsDefault.parsed() && wsDefault.configuration->websocketPath == "/" &&
        wsDefault.configuration->websocketHost.empty() &&
        wsDefault.configuration->vmessSecurity == XrayVmessSecurity::Chacha20Poly1305,
        "WebSocket default path and ChaCha20 cipher must be explicit");
}

void trojanPreservesPasswordAndVerifiedTls()
{
    const auto parsed = parseXrayShareLink(
        "trojan://synthetic%3Apassword%40part%2B%25@ENTRY.EXAMPLE:443#%D0%A2%D0%B5%D1%81%D1%82");
    expect(parsed.parsed(), "Trojan encoded password and Russian label must parse");
    const auto& configuration = *parsed.configuration;
    const auto password = configuration.password.bytes();
    expect(std::string_view(reinterpret_cast<const char*>(password.data()), password.size()) ==
        "synthetic:password@part+%", "Trojan password must be decoded once without username splitting");
    expect(configuration.entryProtocol == XrayEntryProtocol::Trojan && configuration.tls &&
        configuration.network == XrayStreamNetwork::Tcp && configuration.endpoint.hostname == "entry.example" &&
        configuration.serverName == "entry.example" && parsed.label == "\xd0\xa2\xd0\xb5\xd1\x81\xd1\x82",
        "Trojan TLS default and UTF-8 label changed");
    const auto websocket = parseXrayShareLink(
        "trojan://synthetic:password@[2001:db8::10]:8443/?type=ws&security=tls&sni=TLS.EXAMPLE&host=WS.EXAMPLE&path=%2Fvpn#two+words");
    expect(websocket.parsed() && websocket.configuration->network == XrayStreamNetwork::WebSocket &&
        websocket.configuration->serverName == "tls.example" && websocket.configuration->websocketHost == "ws.example" &&
        websocket.configuration->websocketPath == "/vpn" && websocket.label == "two+words" &&
        websocket.configuration->endpoint.address.address.family == devour::agent::WireGuardAddressFamily::Ipv6,
        "Trojan WebSocket IPv6 link must retain transport fields and literal plus signs");
}

void vmessUnknownAndUnsafeFieldsFailClosed()
{
    const std::vector<std::pair<std::string, Json>> refused{
        {"aid", "1"}, {"aid", 1}, {"scy", "none"}, {"scy", "zero"},
        {"scy", "aes-128-cfb"}, {"net", "grpc"}, {"net", "kcp"},
        {"type", "http"}, {"tls", "reality"}, {"v", "1"},
        {"fp", "chrome"}, {"fp", ""}, {"alpn", "h2"}, {"allowInsecure", true},
        {"insecure", "1"}, {"routing", "direct"}, {"exit", "example"},
        {"pinSHA256", "example"}, {"add", "0.0.0.0"}, {"add", "999.2.3.4"},
        {"add", "192.0.2.01"}, {"port", "0"}, {"port", 65536},
        {"port", 443.5}, {"port", "0443"}, {"port", true},
        {"id", "00000000-0000-0000-0000-000000000000"},
        {"id", "7b7dfcf438744efe9af5776a9abef622"},
        {"id", "7b7dfcf4-3874-4efe-0af5-776a9abef622"},
        {"sni", "192.0.2.10"}, {"host", "unused.example"}, {"path", "/unused"},
        {"ps", std::string(devour::client::MaximumXrayShareLabelBytes + 1U, 'x')},
        {"ps", "line\nlabel"}, {"ps", "\xc2\x85"}, {"ps", "\xe2\x80\xae"}};
    for (const auto& [field, value] : refused) {
        auto object = vmessObject();
        object[field] = value;
        expectRejected(vmessLink(object), "VMess unsupported or invalid option must fail closed");
    }
    for (const char* field : {"add", "port", "id"}) {
        auto object = vmessObject();
        object.erase(field);
        expectRejected(vmessLink(object), "VMess endpoint and identity are mandatory");
    }
    auto object = vmessObject();
    object["tls"] = "";
    expectRejected(vmessLink(object), "SNI without TLS must not be silently discarded");
    object = vmessObject();
    object["add"] = "192.0.2.10";
    object.erase("sni");
    expectRejected(vmessLink(object), "numeric TLS endpoint needs an explicit DNS identity");
    object = vmessObject();
    object["net"] = "ws";
    for (const std::string& path : {std::string("relative"), std::string("/path#fragment"),
        std::string("/path\n"), std::string("/vpn?ed=2048"), std::string("/\xc3\xa9"), "/" + std::string(2048U, 'x')}) {
        object["path"] = path;
        expectRejected(vmessLink(object), "invalid WebSocket paths must fail closed");
    }
}

void strictJsonAndBase64Boundaries()
{
    const auto duplicate = parseXrayShareLink("vmess://" + base64(
        "{\"v\":\"2\",\"v\":\"2\"}"));
    expect(duplicate.error == XrayShareLinkError::DuplicateField, "duplicate JSON key must be rejected before overwrite");
    const auto escapedDuplicate = parseXrayShareLink("vmess://" + base64(
        "{\"v\":\"2\",\"\\u0076\":\"2\"}"));
    expect(escapedDuplicate.error == XrayShareLinkError::DuplicateField, "escaped JSON keys must not evade duplicate checking");
    for (const std::string& payload : {std::string("[]"), std::string("null"), std::string("{}{}"),
        std::string("{\"v\":2,}"), std::string("{\"ps\":{\"nested\":true}}"),
        std::string("{\"ps\":[[[[[0]]]]]}"), std::string(2000U, '[') + "0" + std::string(2000U, ']'),
        std::string("{\"ps\":\"\xc0\xaf\"}"), std::string("{\"ps\":\"\\ud800\"}")}) {
        expectRejected("vmess://" + base64(payload), "malformed or nested VMess JSON must be refused");
    }
    for (const std::string_view payload : {"", "A", "AA=", "A===", "AA=A", "====", "AB==", "AAB=",
        "AA===", "+_AA", "QQ%3D%3D", "e30=garbage", "e30=#label"}) {
        expectRejected("vmess://" + std::string(payload), "noncanonical base64 must be rejected");
    }
    expect(parseXrayShareLink("vmess://user@entry.example:443?security=tls").error == XrayShareLinkError::UnsupportedFormat,
        "URI-style VMess must be an explicit unsupported format");
}

void trojanUnknownAndUnsafeOptionsFailClosed()
{
    constexpr std::string_view prefix = "trojan://synthetic@entry.example:443";
    for (const std::string_view suffix : {"?security=none", "?security=reality", "?allowInsecure=1", "?insecure=0",
        "?fp=chrome", "?alpn=h2", "?pinSHA256=example", "?flow=xtls-rprx-vision", "?type=grpc", "?type=kcp",
        "?host=unused.example", "?path=%2Funused", "?sni=192.0.2.10", "?sni=bad%0A.example",
        "?unknown=", "?type=", "?type=tcp&type=ws", "?type=tcp&%74ype=tcp", "?type", "?=tcp",
        "?type=tcp&", "?", "?type=%GG", "?sni=%C0%AF", "?type=ws&path=relative",
        "?type=ws&path=%2Fpath%23fragment", "?type=ws&path=%2Fvpn%3Fed%3D2048", "?type=ws&path=%2Fbad%25QQ",
        "?type=ws&host=192.0.2.10", "/extra", "#%00", "#%7F", "#%C2%85"}) {
        expectRejected(std::string(prefix) + std::string(suffix), "Trojan unsafe, duplicate or malformed option must fail closed");
    }
    expect(parseXrayShareLink(std::string(prefix) + "?sni=tls.example&sni=tls.example").error == XrayShareLinkError::DuplicateField,
        "identical duplicate query values must still be refused");
    for (const std::string_view link : {"trojan://@entry.example:443", "trojan://synthetic@entry.example",
        "trojan://synthetic@entry.example:0", "trojan://synthetic@entry.example:65536",
        "trojan://synthetic@entry.example:00443", "trojan://synthetic@192.0.2.10:443",
        "trojan://synthetic@2001:db8::10:443?sni=tls.example", "trojan://synthetic@[2001:::10]:443?sni=tls.example",
        "trojan://synthetic@[entry.example]:443", "trojan://one@two@entry.example:443",
        "trojan://synthetic%00@entry.example:443", "trojan://synthetic%0A@entry.example:443",
        "trojan://synthetic%7F@entry.example:443", "trojan://%C3%A9@entry.example:443",
        "trojan://synthetic%@entry.example:443", "trojan://synthetic%0X@entry.example:443",
        "trojan://synthetic/password@entry.example:443", "trojan://synthetic\\password@entry.example:443"}) {
        expectRejected(link, "Trojan malformed authority or password must fail closed");
    }
    expectRejected("trojan://" + std::string(1025U, 'x') + "@entry.example:443", "Trojan password must remain bounded");
    expect(parseXrayShareLink("trojan://" + std::string(1024U, 'x') + "@entry.example:443").parsed(),
        "maximum-length Trojan password must remain supported");
}

void inputAndDiagnosticBoundaries()
{
    expect(parseXrayShareLink("").error == XrayShareLinkError::Empty, "empty input must have a coarse diagnosis");
    expect(parseXrayShareLink(std::string(devour::client::MaximumXrayShareLinkBytes + 1U, 'x')).error ==
        XrayShareLinkError::TooLarge, "oversized input must be rejected before parsing");
    for (const std::string_view link : {"https://entry.example", "VMESS://e30=", "hysteria2://example"}) {
        expect(parseXrayShareLink(link).error == XrayShareLinkError::UnsupportedScheme,
            "unsupported schemes must remain explicit");
    }
    for (const std::string_view link : {"trojan://synthetic@entry.example:443\n", "trojan://synthetic @entry.example:443",
        "trojan://synthetic@entry.example:443#\xc0\xaf", "trojan://synthetic@entry.example:443#%ED%A0%80",
        "trojan://synthetic@entry.example:443#%F4%90%80%80"}) expectRejected(link, "controls and invalid UTF-8 must be rejected");
    for (const auto error : {XrayShareLinkError::None, XrayShareLinkError::Empty, XrayShareLinkError::TooLarge,
        XrayShareLinkError::UnsupportedScheme, XrayShareLinkError::UnsupportedFormat, XrayShareLinkError::InvalidEncoding,
        XrayShareLinkError::Malformed, XrayShareLinkError::DuplicateField, XrayShareLinkError::UnsupportedOption,
        XrayShareLinkError::InvalidConfiguration}) {
        const auto code = devour::client::xrayShareLinkErrorCode(error);
        expect(!code.empty() && code != "unknown" && code.size() < 32U && std::ranges::all_of(code,
            [](const char value) { return (value >= 'a' && value <= 'z') || value == '_'; }),
            "diagnostics must contain bounded public identifiers only");
    }
}

std::string percentEncoded(const std::string_view value)
{
    constexpr std::string_view hex = "0123456789ABCDEF";
    std::string result;
    for (const unsigned char byte : value) {
        if ((byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z') ||
            (byte >= '0' && byte <= '9') || byte == '-' || byte == '_' || byte == '.' || byte == '~') {
            result.push_back(static_cast<char>(byte));
        } else {
            result.push_back('%');
            result.push_back(hex[byte >> 4U]);
            result.push_back(hex[byte & 15U]);
        }
    }
    return result;
}

std::string_view secretText(const devour::profile::SecretBytes& secret)
{
    return {reinterpret_cast<const char*>(secret.bytes().data()), secret.size()};
}

void shadowsocksSip002FormsAndMethods()
{
    using Method = devour::agent::XrayShadowsocksMethod;
    const std::vector<std::pair<std::string, Method>> methods{
        {"aes-128-gcm", Method::Aes128Gcm},
        {"aes-256-gcm", Method::Aes256Gcm},
        {"chacha20-ietf-poly1305", Method::Chacha20IetfPoly1305},
        {"2022-blake3-aes-128-gcm", Method::Blake3Aes128Gcm2022},
        {"2022-blake3-aes-256-gcm", Method::Blake3Aes256Gcm2022},
        {"2022-blake3-chacha20-poly1305", Method::Blake3Chacha20Poly13052022}};
    for (const auto& [method, expected] : methods) {
        const bool aead2022 = method.starts_with("2022-");
        const auto password = aead2022
            ? base64(std::string(expected == Method::Blake3Aes128Gcm2022 ? 16U : 32U, '\x41'))
            : std::string("synthetic:password@part+%");
        const auto plain = parseXrayShareLink("ss://" + method + ":" + percentEncoded(password) +
            "@[2001:db8::10]:8388/#two%20words");
        expect(plain.parsed(), "SIP002 plain userinfo must support each approved AEAD cipher");
        expect(plain.configuration->entryProtocol == XrayEntryProtocol::Shadowsocks &&
            plain.configuration->shadowsocksMethod == expected && !plain.configuration->tls &&
            plain.configuration->network == XrayStreamNetwork::Tcp &&
            plain.configuration->endpoint.address.port == 8388U &&
            plain.configuration->serverName.empty() && plain.label == "two words" &&
            secretText(plain.configuration->password) == password,
            "SIP002 fields and exactly-once decoded password must survive parsing");
        for (const bool url : {false, true}) {
            for (const bool padded : {false, true}) {
                const auto encoded = parseXrayShareLink("ss://" + base64(method + ":" + password, url, padded) +
                    "@ENTRY.EXAMPLE:8388#literal+plus");
                if (aead2022) {
                    expect(!encoded.parsed() && encoded.error == XrayShareLinkError::UnsupportedFormat,
                        "SIP002 forbids whole-base64 AEAD2022 userinfo");
                } else {
                    expect(encoded.parsed() && encoded.configuration->endpoint.hostname == "entry.example" &&
                        encoded.configuration->shadowsocksMethod == expected &&
                        secretText(encoded.configuration->password) == password && encoded.label == "literal+plus",
                        "SIP002 base64 userinfo must support standard/url and padded/unpadded forms");
                }
            }
        }
    }
    const auto maximum = parseXrayShareLink("ss://aes-128-gcm:" + std::string(1024U, 'x') + "@192.0.2.10:8388");
    expect(maximum.parsed(), "maximum AEAD password must remain supported");
    const std::string utf8Password = "synthetic-\xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c";
    for (const auto& userinfo : {std::string("aes-128-gcm:") + percentEncoded(utf8Password),
        base64("aes-128-gcm:" + utf8Password, true, false)}) {
        const auto utf8 = parseXrayShareLink("ss://" + userinfo + "@192.0.2.10:8388");
        expect(utf8.parsed() && secretText(utf8.configuration->password) == utf8Password,
            "SIP002 printable UTF8 password must survive plain and base64 import");
    }
}

void shadowsocksUnsafeOrAmbiguousLinksFailClosed()
{
    constexpr std::string_view prefix = "ss://aes-128-gcm:synthetic@entry.example:8388";
    for (const std::string_view suffix : {"?plugin=", "?plugin=obfs-local", "?%70lugin=", "?plugin",
        "/?plugin=", "?Plugin=", "?plugin=&plugin=", "?type=tcp", "?udp=1", "?security=none", "?",
        "?sni=tls.example", "/extra", "#%00", "#%C0%AF"}) {
        expectRejected(std::string(prefix) + std::string(suffix),
            "SIP003 plugins and unknown/unsafe options must always fail closed");
    }
    for (const std::string_view link : {"ss://aes-128-cfb:synthetic@entry.example:8388",
        "ss://none:synthetic@entry.example:8388", "ss://rc4-md5:synthetic@entry.example:8388",
        "ss://2022-blake3-aes-128-gcm:synthetic@entry.example:8388",
        "ss://2022-blake3-aes-256-gcm:QUFBQQ%3D%3D@entry.example:8388",
        "ss://2022-blake3-chacha20-poly1305:AAAA@entry.example:8388",
        "ss://aes-128-gcm:@entry.example:8388", "ss://aes-128-gcm:synthetic@entry.example",
        "ss://aes-128-gcm:synthetic@entry.example:0", "ss://aes-128-gcm:synthetic@entry.example:08388",
        "ss://aes-128-gcm:synthetic@entry.example:65536", "ss://aes-128-gcm:synthetic@0.0.0.0:8388",
        "ss://aes-128-gcm:synthetic@2001:db8::10:8388", "ss://aes-128-gcm:synthetic@[entry.example]:8388",
        "ss://aes-128-gcm:synthetic%00@entry.example:8388", "ss://aes-128-gcm:synthetic%GG@entry.example:8388",
        "ss://aes-128-gcm:one@two@entry.example:8388", "ss://aes-128-gcm:pass/word@entry.example:8388",
        "ss://AB==@entry.example:8388", "ss://A@entry.example:8388"}) {
        expectRejected(link, "unsafe Shadowsocks credentials, endpoint or base64 must fail closed");
    }
    expectRejected("ss://aes-128-gcm:" + std::string(1025U, 'x') + "@entry.example:8388",
        "Shadowsocks password must remain bounded");
    expectRejected("ss://" + base64("aes-128-gcm:synthetic@entry.example:8388"),
        "legacy whole-link base64 must not be confused with SIP002");
}

std::string vlessRealityLink()
{
    return "vless://" + std::string(PublicUuid) + "@192.0.2.10:443?security=reality&encryption=none&"
        "fp=chrome&pbk=" + base64(std::string(32U, '\x41'), true, false) + "&sid=1234abcd&flow=xtls-rprx-vision&sni=tls.example";
}

void vlessRealityAndVerifiedTlsForms()
{
    const auto reality = parseXrayShareLink(vlessRealityLink() + "#Reality");
    expect(reality.parsed() && reality.configuration->entryProtocol == XrayEntryProtocol::VlessReality &&
        reality.configuration->shortIdBytes == 4U && reality.configuration->shortId[0U] == 0x12U &&
        reality.configuration->flow == devour::agent::XrayRealityFlow::Vision &&
        reality.configuration->fingerprint == devour::agent::XrayRealityFingerprint::Chrome &&
        reality.configuration->serverName == "tls.example" && reality.label == "Reality",
        "VLESS Reality credentials and security fields must be preserved");
    const auto defaults = parseXrayShareLink("vless://" + std::string(PublicUuid) +
        "@ENTRY.EXAMPLE:443?security=reality&pbk=" + base64(std::string(32U, '\x41'), true, false));
    expect(defaults.parsed() && defaults.configuration->flow == devour::agent::XrayRealityFlow::None &&
        defaults.configuration->shortIdBytes == 0U && defaults.configuration->serverName == "entry.example",
        "VLESS Reality no-flow and empty short ID are valid upstream defaults");
    const auto tls = parseXrayShareLink("vless://" + percentEncoded(PublicUuid) +
        "@ENTRY.EXAMPLE:443?security=tls#TLS");
    expect(tls.parsed() && tls.configuration->entryProtocol == XrayEntryProtocol::VlessTls &&
        tls.configuration->tls && tls.configuration->flow == devour::agent::XrayRealityFlow::None &&
        tls.configuration->serverName == "entry.example" && tls.configuration->password.size() == 0U,
        "VLESS TLS must retain UUID and verified DNS identity");
    for (const std::string_view flow : {"xtls-rprx-vision", "xtls-rprx-vision-udp443"}) {
        const auto vision = parseXrayShareLink("vless://" + std::string(PublicUuid) +
            "@entry.example:443?security=tls&flow=" + std::string(flow));
        const auto expectedFlow = flow == "xtls-rprx-vision"
            ? devour::agent::XrayRealityFlow::Vision : devour::agent::XrayRealityFlow::VisionUdp443;
        expect(vision.parsed() && vision.configuration->flow == expectedFlow,
            "VLESS TLS TCP must retain either supported Vision flow");
    }
    const auto ws = parseXrayShareLink("vless://" + std::string(PublicUuid) +
        "@[2001:db8::10]:8443/?type=ws&security=tls&sni=tls.example&host=ws.example&path=%2Fvpn#WS");
    expect(ws.parsed() && ws.configuration->network == XrayStreamNetwork::WebSocket &&
        ws.configuration->websocketHost == "ws.example" && ws.configuration->websocketPath == "/vpn" &&
        ws.configuration->serverName == "tls.example", "VLESS verified TLS WebSocket transport must parse");
    for (const std::string_view fingerprint : {"chrome", "firefox", "safari", "edge", "android", "randomized"}) {
        auto link = vlessRealityLink();
        link.replace(link.find("fp=chrome"), 9U, "fp=" + std::string(fingerprint));
        expect(parseXrayShareLink(link).parsed(), "approved Reality fingerprints must be preserved");
    }
}

void vlessUnsafeOptionsFailClosed()
{
    const auto prefix = "vless://" + std::string(PublicUuid) + "@entry.example:443";
    for (const std::string_view suffix : {"", "?security=none", "?security=", "?security=xtls",
        "?security=tls&allowInsecure=1", "?security=tls&insecure=0", "?security=tls&fp=chrome",
        "?security=tls&pbk=", "?security=tls&sid=", "?security=tls&alpn=h2", "?security=tls&pinSHA256=",
        "?security=tls&encryption=aes-128-gcm", "?security=tls&encryption=", "?security=tls&type=grpc",
        "?security=tls&type=ws&path=relative", "?security=tls&type=ws&path=%2Fvpn%3Fed%3D2048",
        "?security=tls&type=ws&flow=xtls-rprx-vision", "?security=tls&flow=unknown",
        "?security=tls&sni=192.0.2.10", "?security=tls&host=unused.example", "?security=tls&path=%2Funused",
        "?security=tls&security=tls", "?security=tls&%73ecurity=tls", "?security=tls&unknown=",
        "?security=reality&pbk=AAAA&sid=1234abcd", "?security=reality&fp=unknown",
        "?security=reality&flow=unknown"}) {
        expectRejected(prefix + std::string(suffix), "VLESS security, transport and duplicate options must fail closed");
    }
    for (const std::string_view suffix : {"&sid=1234abcd", "&spx=%2F", "&headerType=none", "&type=ws", "&alpn=h2"}) {
        expectRejected(vlessRealityLink() + std::string(suffix), "Reality unsupported options must never be discarded");
    }
    for (const std::string_view shortId : {"1", "gg", "123456789012345678"}) {
        auto link = vlessRealityLink();
        link.replace(link.find("sid=1234abcd"), 12U, "sid=" + std::string(shortId));
        expectRejected(link, "Reality short ID must be even hexadecimal no longer than eight bytes");
    }
}

void hysteria2AliasesAuthAndCertificateModes()
{
    using devour::agent::Hysteria2TlsMode;
    using devour::client::parseHysteria2ShareLink;
    for (const std::string_view scheme : {"hysteria2://", "hy2://"}) {
        const auto raw = parseHysteria2ShareLink(std::string(scheme) +
            "synthetic%2Bpassword%40part@ENTRY.EXAMPLE/#HY2");
        expect(raw.parsed() && raw.configuration->rawAuth && raw.configuration->user.empty() &&
            secretText(raw.configuration->password) == "synthetic+password@part" &&
            raw.configuration->endpoint.hostname == "entry.example" && raw.configuration->endpoint.address.port == 443U &&
            raw.configuration->serverName == "entry.example" && raw.configuration->tlsMode == Hysteria2TlsMode::SystemTrust &&
            !raw.configuration->certificateSha256 && raw.label == "HY2",
            "Hysteria aliases, opaque auth, TLS identity and default port must be preserved");
        const auto userpass = parseHysteria2ShareLink(std::string(scheme) +
            "synthetic_user:synthetic%3Apassword%2B%25@[2001:db8::10]:8443?sni=tls.example&insecure=0");
        expect(userpass.parsed() && !userpass.configuration->rawAuth &&
            userpass.configuration->user == "synthetic_user" &&
            secretText(userpass.configuration->password) == "synthetic:password+%" &&
            userpass.configuration->endpoint.address.port == 8443U && userpass.configuration->serverName == "tls.example",
            "Hysteria userpass auth must be split once without changing the password");
        const auto opaqueColon = parseHysteria2ShareLink(std::string(scheme) +
            "synthetic%2Fprefix%3Apassword@entry.example");
        expect(opaqueColon.parsed() && opaqueColon.configuration->rawAuth &&
            secretText(opaqueColon.configuration->password) == "synthetic/prefix:password",
            "Hysteria opaque auth must preserve colons and nonidentifier prefixes");
        const auto pinned = parseHysteria2ShareLink(std::string(scheme) +
            "synthetic@192.0.2.10:443?sni=tls.example&insecure=1&pinSHA256=" + std::string(64U, '4'));
        expect(pinned.parsed() && pinned.configuration->tlsMode == Hysteria2TlsMode::PinnedSelfSigned &&
            pinned.configuration->certificateSha256 && pinned.configuration->certificateSha256->at(0U) == 0x44U,
            "Hysteria self-signed mode requires and preserves a complete SHA256 pin");
    }
}

void hysteria2UnsupportedOptionsAndInvalidIdentityFailClosed()
{
    using devour::client::parseHysteria2ShareLink;
    const auto rejected = [](const std::string_view link) {
        const auto parsed = parseHysteria2ShareLink(link);
        expect(!parsed.parsed() && !parsed.configuration && parsed.label.empty() &&
            parsed.error != XrayShareLinkError::None, "Hysteria unsafe input must fail without returning partial credentials");
    };
    constexpr std::string_view prefix = "hy2://synthetic@entry.example:443";
    for (const std::string_view suffix : {"?obfs=salamander", "?obfs=", "?obfs-password=synthetic", "?ech=",
        "?insecure=1", "?insecure=true", "?insecure=", "?insecure=1&pinSHA256=deadbeef",
        "?pinSHA256=", "?insecure=0&pinSHA256=", "?sni=192.0.2.10", "?sni=bad%0A.example",
        "?sni=tls.example&sni=tls.example", "?sni=tls.example&%73ni=tls.example", "?unknown=", "?", "?sni",
        "/extra", "#%00", "#%ED%A0%80"}) rejected(std::string(prefix) + std::string(suffix));
    for (const std::string_view link : {"hy2://@entry.example:443",
        "hy2://synthetic@entry.example:", "hy2://synthetic@entry.example:0", "hy2://synthetic@entry.example:0443",
        "hy2://synthetic@entry.example:443,8443", "hy2://synthetic@entry.example:443-8443",
        "hy2://synthetic@192.0.2.10:443", "hy2://synthetic@0.0.0.0:443",
        "hy2://synthetic%00@entry.example:443", "hy2://synthetic%GG@entry.example:443",
        "hy2://synthetic@2001:db8::10:443", "hy2://synthetic@[2001:::10]:443"}) rejected(link);
    rejected("hy2://synthetic@entry.example:443?insecure=1&pinSHA256=" + std::string(64U, '0'));
    rejected("hy2://" + std::string(257U, 'x') + "@entry.example:443");
    rejected("hy2://" + std::string(257U, 'x') + ":synthetic@entry.example:443");
    expect(parseHysteria2ShareLink("").error == XrayShareLinkError::Empty,
        "empty Hysteria input must have a fixed public error");
    expect(parseHysteria2ShareLink(std::string(devour::client::MaximumXrayShareLinkBytes + 1U, 'x')).error ==
        XrayShareLinkError::TooLarge, "oversized Hysteria input must fail before parsing");
    for (const std::string_view scheme : {"hysteria://synthetic@entry.example", "HY2://synthetic@entry.example",
        "vless://example", "https://example"}) {
        expect(parseHysteria2ShareLink(scheme).error == XrayShareLinkError::UnsupportedScheme,
            "Hysteria parser must keep protocol schemes explicit");
    }
}

void newShareConfigurationsCrossTypedBoundary()
{
    const std::vector<std::pair<std::string, std::string>> links{
        {"shadowsocks", "ss://aes-256-gcm:synthetic%3A%22%5Cpassword@192.0.2.10:8388"},
        {"vless_tls", "vless://" + std::string(PublicUuid) +
            "@192.0.2.10:443?security=tls&type=ws&sni=tls.example&host=ws.example&path=%2Fvpn"},
        {"xray_client", vlessRealityLink()}};
    for (const auto& [protocol, link] : links) {
        const auto parsed = parseXrayShareLink(link);
        expect(parsed.parsed(), "new protocol pipeline fixture must parse");
        const auto encoded = devour::agent::encodeXrayEntryConfiguration(*parsed.configuration);
        expect(encoded.size() > 0U, "new share protocol must encode into a typed agent payload");
        devour::agent::AgentProfileCandidate candidate;
        candidate.protocol = protocol;
        candidate.transport = protocol == "shadowsocks"
            ? devour::profile::CandidateTransport::Tcp : devour::profile::CandidateTransport::TcpTls;
        const auto validated = devour::agent::validateProtocolConfiguration(candidate, encoded);
        expect(validated.validated() && validated.xrayReality,
            "new share protocol must pass privileged typed validation");
        const auto rendered = devour::agent::renderXrayRealityClientJsonForPlatform(
            *validated.xrayReality, "devour-tun", "eth0", 42U);
        const auto document = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
        const auto& outbound = document.at("outbounds").at(0U);
        expect(outbound.at("protocol") == (protocol == "shadowsocks" ? "shadowsocks" : "vless") &&
            document.at("inbounds").size() == 1U && document.at("outbounds").size() == 1U,
            "renderer must retain one fixed inbound and one imported entry outbound");
        if (protocol == "shadowsocks") {
            const auto& server = outbound.at("settings").at("servers").at(0U);
            expect(server.at("method") == "aes-256-gcm" && server.at("password") == "synthetic:\"\\password",
                "Shadowsocks method and escaped password must survive parser to engine configuration");
        } else if (protocol == "vless_tls") {
            const auto& stream = outbound.at("streamSettings");
            expect(stream.at("security") == "tls" && stream.at("tlsSettings").at("allowInsecure") == false &&
                stream.at("tlsSettings").at("serverName") == "tls.example" &&
                stream.at("wsSettings").at("path") == "/vpn",
                "VLESS TLS renderer must keep certificate verification and WebSocket fields");
        }
        candidate.protocol = "trojan";
        expect(!devour::agent::validateProtocolConfiguration(candidate, encoded).validated(),
            "new protocol payload cannot be relabeled at the privileged boundary");
    }
    for (const std::string_view auth : {"synthetic", "synthetic_user:synthetic%3Apassword"}) {
        const auto parsed = devour::client::parseHysteria2ShareLink("hy2://" + std::string(auth) +
            "@192.0.2.10:443?sni=tls.example");
        expect(parsed.parsed(), "Hysteria typed fixture must parse");
        expect(devour::agent::isValidHysteria2Configuration(*parsed.configuration),
            "imported Hysteria profile must satisfy the shared typed validator");
        const auto encoded = devour::agent::encodeHysteria2Configuration(*parsed.configuration);
        expect(encoded.size() > 0U, "Hysteria imported auth must encode into typed CBOR");
        const auto decoded = devour::agent::parseHysteria2Configuration(encoded);
        expect(decoded.configuration && decoded.configuration->rawAuth == parsed.configuration->rawAuth &&
            decoded.configuration->user == parsed.configuration->user &&
            secretText(decoded.configuration->password) == secretText(parsed.configuration->password),
            "Hysteria typed roundtrip must preserve opaque and userpass authentication");
    }
}

void parsedConfigurationsCrossPrivilegedBoundaryAndRender()
{
    auto vmess = vmessObject();
    vmess["add"] = "192.0.2.10";
    vmess["net"] = "ws";
    vmess["host"] = "ws.example";
    vmess["path"] = "/vpn";
    const std::vector<std::pair<std::string, std::string>> links{
        {"vmess", vmessLink(vmess)},
        {"trojan", "trojan://synthetic%3A%22%5Cpassword@192.0.2.20:443?type=ws&sni=tls.example&host=ws.example&path=%2Fvpn"}};
    for (const auto& [protocol, link] : links) {
        const auto parsed = parseXrayShareLink(link);
        expect(parsed.parsed(), "pipeline share link must parse");
        const auto encoded = devour::agent::encodeXrayEntryConfiguration(*parsed.configuration);
        expect(encoded.size() > 0U, "parsed share link must encode as typed CBOR");
        devour::agent::AgentProfileCandidate candidate;
        candidate.protocol = protocol;
        candidate.transport = devour::profile::CandidateTransport::TcpTls;
        const auto validated = devour::agent::validateProtocolConfiguration(candidate, encoded);
        expect(validated.validated() && validated.xrayReality,
            "typed share-link configuration must pass the privileged validation boundary");
        const auto rendered = devour::agent::renderXrayRealityClientJsonForPlatform(
            *validated.xrayReality, "devour-tun", "eth0", 42U);
        const auto document = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
        const auto& outbound = document.at("outbounds").at(0U);
        expect(outbound.at("protocol") == protocol && document.at("inbounds").size() == 1U &&
            document.at("outbounds").size() == 1U, "renderer must produce exactly one entry outbound and fixed inbound");
        const auto& stream = outbound.at("streamSettings");
        expect(stream.at("network") == "ws" && stream.at("security") == "tls" &&
            stream.at("tlsSettings").at("serverName") == "tls.example" &&
            stream.at("tlsSettings").at("allowInsecure") == false &&
            stream.at("wsSettings").at("path") == "/vpn",
            "TLS and WebSocket settings must survive the privileged boundary");
        if (protocol == "trojan") {
            expect(outbound.at("settings").at("servers").at(0U).at("password") == "synthetic:\"\\password",
                "JSON rendering must escape the complete Trojan password without changing it");
        }
        candidate.protocol = protocol == "vmess" ? "trojan" : "vmess";
        expect(!devour::agent::validateProtocolConfiguration(candidate, encoded).validated(),
            "candidate cannot relabel the parsed entry protocol");
    }
}

void websocketDnsHostSurvivesEndpointResolution()
{
    for (const std::string_view overrideHost : {"", "front.example"}) {
        auto object = vmessObject();
        object["tls"] = "";
        object["sni"] = "";
        object["net"] = "ws";
        object["path"] = "/vpn";
        object.erase("host");
        if (!overrideHost.empty()) object["host"] = overrideHost;
        const auto parsed = parseXrayShareLink(vmessLink(object));
        const std::string expectedHost = overrideHost.empty() ? "entry.example" : std::string(overrideHost);
        expect(parsed.parsed() && parsed.configuration->websocketHost == expectedHost,
            "VMess WS without TLS must preserve its DNS endpoint as the default HTTP Host");
        const auto encoded = devour::agent::encodeXrayEntryConfiguration(*parsed.configuration);
        devour::agent::AgentProfileCandidate candidate;
        candidate.protocol = "vmess";
        candidate.transport = devour::profile::CandidateTransport::Tcp;
        auto validated = devour::agent::validateProtocolConfiguration(candidate, encoded);
        expect(validated.validated() && validated.xrayReality &&
            validated.xrayReality->websocketHost == expectedHost,
            "VMess HTTP Host must survive typed CBOR and privileged validation");

        // Model the runtime's offline result of DNS resolution; no resolver or
        // connection is invoked by this test.
        auto& configuration = *validated.xrayReality;
        configuration.endpoint.hostname.reset();
        configuration.endpoint.address.address.bytes = {192U, 0U, 2U, 10U};
        const auto rendered = devour::agent::renderXrayRealityClientJsonForPlatform(
            configuration, "devour-tun", "eth0", 42U);
        const auto document = Json::parse(rendered.bytes().begin(), rendered.bytes().end());
        const auto& outbound = document.at("outbounds").at(0U);
        const auto& stream = outbound.at("streamSettings");
        expect(outbound.at("settings").at("vnext").at(0U).at("address") == "192.0.2.10" &&
            stream.at("security") == "none" && !stream.contains("tlsSettings") &&
            stream.at("wsSettings").at("host") == expectedHost,
            "resolved numeric uplink must retain the imported default or explicit HTTP Host");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"VMess forms and defaults", vmessFormsAndDefaults},
        {"Trojan password and verified TLS", trojanPreservesPasswordAndVerifiedTls},
        {"VMess unsupported options", vmessUnknownAndUnsafeFieldsFailClosed},
        {"strict JSON and base64", strictJsonAndBase64Boundaries},
        {"Trojan unsupported options", trojanUnknownAndUnsafeOptionsFailClosed},
        {"input and diagnostic bounds", inputAndDiagnosticBoundaries},
        {"Shadowsocks SIP002 forms and methods", shadowsocksSip002FormsAndMethods},
        {"Shadowsocks strict rejection", shadowsocksUnsafeOrAmbiguousLinksFailClosed},
        {"VLESS Reality and verified TLS", vlessRealityAndVerifiedTlsForms},
        {"VLESS strict rejection", vlessUnsafeOptionsFailClosed},
        {"Hysteria2 aliases, auth and TLS", hysteria2AliasesAuthAndCertificateModes},
        {"Hysteria2 strict rejection", hysteria2UnsupportedOptionsAndInvalidIdentityFailClosed},
        {"new share protocols to typed boundary", newShareConfigurationsCrossTypedBoundary},
        {"share link to privileged renderer", parsedConfigurationsCrossPrivilegedBoundaryAndRender},
        {"WebSocket DNS Host after resolution", websocketDnsHostSurvivesEndpointResolution},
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
