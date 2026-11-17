#include "client/XrayShareLink.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <map>
#include <set>
#include <span>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

using Error = XrayShareLinkError;
using Json = nlohmann::json;

struct ParseFailure {
    Error error;
};

struct StringWiper {
    std::string& value;
    bool active{true};

    ~StringWiper()
    {
        if (active) {
            profile::secureWipe(std::span(
                reinterpret_cast<std::uint8_t*>(value.data()), value.size()));
        }
    }
};

struct ByteVectorWiper {
    std::vector<std::uint8_t>& value;

    ~ByteVectorWiper()
    {
        profile::secureWipe(value);
    }
};

struct JsonIdentityWiper {
    Json& value;

    ~JsonIdentityWiper()
    {
        if (value.is_object()) {
            const auto identity = value.find("id");
            if (identity != value.end() && identity->is_string()) {
                auto& text = identity->get_ref<std::string&>();
                const StringWiper wipe{text};
            }
        }
    }
};

[[noreturn]] void fail(const Error error)
{
    throw ParseFailure{error};
}

[[nodiscard]] int hexDigit(const char character) noexcept
{
    if (character >= '0' && character <= '9') return character - '0';
    if (character >= 'a' && character <= 'f') return character - 'a' + 10;
    if (character >= 'A' && character <= 'F') return character - 'A' + 10;
    return -1;
}

[[nodiscard]] bool validText(const std::string_view value) noexcept
{
    for (std::size_t index = 0U; index < value.size();) {
        const auto first = static_cast<std::uint8_t>(value[index++]);
        std::uint32_t point = first;
        std::uint32_t minimum = 0U;
        std::size_t remaining = 0U;
        if (first >= 0xc2U && first <= 0xdfU) {
            point = first & 0x1fU;
            minimum = 0x80U;
            remaining = 1U;
        } else if (first >= 0xe0U && first <= 0xefU) {
            point = first & 0x0fU;
            minimum = 0x800U;
            remaining = 2U;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            point = first & 0x07U;
            minimum = 0x10000U;
            remaining = 3U;
        } else if (first >= 0x80U) {
            return false;
        }
        if (remaining > value.size() - index) return false;
        for (std::size_t count = 0U; count < remaining; ++count) {
            const auto next = static_cast<std::uint8_t>(value[index++]);
            if ((next & 0xc0U) != 0x80U) return false;
            point = (point << 6U) | (next & 0x3fU);
        }
        if (point < minimum || point > 0x10ffffU ||
            (point >= 0xd800U && point <= 0xdfffU) || point < 0x20U ||
            (point >= 0x7fU && point <= 0x9fU) ||
            point == 0x200eU || point == 0x200fU ||
            (point >= 0x2028U && point <= 0x202eU) ||
            (point >= 0x2066U && point <= 0x2069U) || point == 0xfeffU) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::string percentDecode(const std::string_view value)
{
    std::string output;
    StringWiper wipe{output};
    output.reserve(value.size());
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (value[index] != '%') {
            output.push_back(value[index]);
            continue;
        }
        if (value.size() - index < 3U) fail(Error::InvalidEncoding);
        const int high = hexDigit(value[index + 1U]);
        const int low = hexDigit(value[index + 2U]);
        if (high < 0 || low < 0) fail(Error::InvalidEncoding);
        output.push_back(static_cast<char>((high << 4U) | low));
        index += 2U;
    }
    if (!validText(output)) fail(Error::InvalidEncoding);
    wipe.active = false;
    return output;
}

[[nodiscard]] profile::SecretBytes decodeBase64(std::string_view value)
{
    if (value.empty()) fail(Error::InvalidEncoding);
    const auto padding = value.find('=');
    const std::size_t padCount = padding == std::string_view::npos
        ? 0U : value.size() - padding;
    if (padCount > 2U || (padCount > 0U && value.size() % 4U != 0U) ||
        (padCount > 0U && value.substr(padding).find_first_not_of('=') != std::string_view::npos)) {
        fail(Error::InvalidEncoding);
    }
    if (padCount > 0U) value = value.substr(0U, padding);
    if (value.size() % 4U == 1U ||
        (padCount > 0U && padCount != (4U - value.size() % 4U) % 4U)) {
        fail(Error::InvalidEncoding);
    }
    std::vector<std::uint8_t> bytes;
    const ByteVectorWiper wipe{bytes};
    bytes.reserve(value.size() * 3U / 4U);
    std::uint32_t accumulator = 0U;
    unsigned int bits = 0U;
    bool standardAlphabet = false;
    bool urlAlphabet = false;
    for (const char character : value) {
        std::uint32_t digit = 0U;
        if (character >= 'A' && character <= 'Z') digit = static_cast<std::uint32_t>(character - 'A');
        else if (character >= 'a' && character <= 'z') digit = static_cast<std::uint32_t>(character - 'a') + 26U;
        else if (character >= '0' && character <= '9') digit = static_cast<std::uint32_t>(character - '0') + 52U;
        else if (character == '+' || character == '/') {
            standardAlphabet = true;
            digit = character == '+' ? 62U : 63U;
        } else if (character == '-' || character == '_') {
            urlAlphabet = true;
            digit = character == '-' ? 62U : 63U;
        } else fail(Error::InvalidEncoding);
        if (standardAlphabet && urlAlphabet) fail(Error::InvalidEncoding);
        accumulator = (accumulator << 6U) | digit;
        bits += 6U;
        if (bits >= 8U) {
            bits -= 8U;
            bytes.push_back(static_cast<std::uint8_t>(accumulator >> bits));
        }
        accumulator &= (1U << bits) - 1U;
    }
    if (accumulator != 0U) fail(Error::InvalidEncoding);
    return profile::SecretBytes(std::move(bytes));
}

[[nodiscard]] std::uint32_t decimal(
    const std::string_view value, const std::uint32_t maximum)
{
    std::uint32_t number = 0U;
    const auto converted = std::from_chars(value.data(), value.data() + value.size(), number);
    if (value.empty() || (value.size() > 1U && value.front() == '0') ||
        converted.ec != std::errc{} || converted.ptr != value.data() + value.size() || number > maximum) {
        fail(Error::InvalidConfiguration);
    }
    return number;
}

[[nodiscard]] std::string canonicalHostname(std::string value)
{
    for (char& character : value) {
        if (character >= 'A' && character <= 'Z') character = static_cast<char>(character - 'A' + 'a');
    }
    if (!agent::isCanonicalWireGuardEndpointHostname(value)) fail(Error::InvalidConfiguration);
    return value;
}

[[nodiscard]] bool ipv4(const std::string_view value, std::span<std::uint8_t, 4U> bytes)
{
    std::size_t start = 0U;
    for (std::size_t index = 0U; index < bytes.size(); ++index) {
        const auto end = value.find('.', start);
        if ((index == 3U) != (end == std::string_view::npos)) return false;
        const auto token = value.substr(start, end == std::string_view::npos ? end : end - start);
        if (token.empty() || token.size() > 3U || (token.size() > 1U && token.front() == '0')) return false;
        unsigned int byte = 0U;
        const auto converted = std::from_chars(token.data(), token.data() + token.size(), byte);
        if (converted.ec != std::errc{} || converted.ptr != token.data() + token.size() || byte > 255U) return false;
        bytes[index] = static_cast<std::uint8_t>(byte);
        if (end != std::string_view::npos) start = end + 1U;
    }
    return true;
}

[[nodiscard]] bool ipv6Part(const std::string_view value,
    std::vector<std::uint16_t>& words, const bool allowIpv4)
{
    if (value.empty()) return true;
    std::size_t start = 0U;
    while (start < value.size()) {
        const auto end = value.find(':', start);
        const auto token = value.substr(start, end == std::string_view::npos ? end : end - start);
        if (token.empty() || words.size() >= 8U) return false;
        if (token.find('.') != std::string_view::npos) {
            std::array<std::uint8_t, 4U> bytes{};
            if (!allowIpv4 || end != std::string_view::npos || !ipv4(token, bytes)) return false;
            words.push_back(static_cast<std::uint16_t>((bytes[0] << 8U) | bytes[1]));
            words.push_back(static_cast<std::uint16_t>((bytes[2] << 8U) | bytes[3]));
        } else {
            if (token.size() > 4U) return false;
            std::uint16_t word = 0U;
            for (const char character : token) {
                const int digit = hexDigit(character);
                if (digit < 0) return false;
                word = static_cast<std::uint16_t>((word << 4U) | digit);
            }
            words.push_back(word);
        }
        if (end == std::string_view::npos) break;
        start = end + 1U;
        if (start == value.size()) return false;
    }
    return true;
}

[[nodiscard]] bool ipv6(const std::string_view value, std::array<std::uint8_t, 16U>& bytes)
{
    const auto compression = value.find("::");
    std::vector<std::uint16_t> left;
    std::vector<std::uint16_t> right;
    if (compression == std::string_view::npos) {
        if (!ipv6Part(value, left, true) || left.size() != 8U) return false;
    } else {
        if (value.find("::", compression + 2U) != std::string_view::npos ||
            !ipv6Part(value.substr(0U, compression), left, false) ||
            !ipv6Part(value.substr(compression + 2U), right, true) || left.size() + right.size() >= 8U) return false;
        left.resize(8U - right.size(), 0U);
        left.insert(left.end(), right.begin(), right.end());
    }
    for (std::size_t index = 0U; index < left.size(); ++index) {
        bytes[index * 2U] = static_cast<std::uint8_t>(left[index] >> 8U);
        bytes[index * 2U + 1U] = static_cast<std::uint8_t>(left[index]);
    }
    return true;
}

[[nodiscard]] agent::ProtocolEndpoint endpoint(const std::string_view host, const std::uint32_t port)
{
    if (host.empty() || port == 0U || port > 65535U) fail(Error::InvalidConfiguration);
    agent::ProtocolEndpoint result;
    result.address.port = static_cast<std::uint16_t>(port);
    if (host.find(':') != std::string_view::npos) {
        result.address.address.family = agent::WireGuardAddressFamily::Ipv6;
        if (!ipv6(host, result.address.address.bytes)) fail(Error::InvalidConfiguration);
    } else if (!ipv4(host, std::span(result.address.address.bytes).first<4U>())) {
        result.address.address.bytes = {};
        result.hostname = canonicalHostname(std::string(host));
        return result;
    }
    if (!agent::isValidWireGuardEndpointAddress(result.address.address)) fail(Error::InvalidConfiguration);
    return result;
}

[[nodiscard]] std::string jsonText(const Json& object, const char* key, const std::string_view fallback = {})
{
    const auto found = object.find(key);
    if (found == object.end()) return std::string(fallback);
    if (!found->is_string()) fail(Error::Malformed);
    auto result = found->get<std::string>();
    if (!validText(result)) fail(Error::InvalidEncoding);
    return result;
}

[[nodiscard]] std::uint32_t jsonNumber(const Json& object, const char* key,
    const std::uint32_t fallback, const std::uint32_t maximum)
{
    const auto found = object.find(key);
    if (found == object.end()) return fallback;
    if (found->is_string()) return decimal(found->get_ref<const std::string&>(), maximum);
    if (!found->is_number_integer() || *found < 0 || *found > maximum) fail(Error::Malformed);
    return found->get<std::uint32_t>();
}

void setTlsIdentity(agent::XrayRealityConfiguration& configuration, std::string serverName)
{
    if (!configuration.tls) {
        if (!serverName.empty()) fail(Error::UnsupportedOption);
        return;
    }
    if (serverName.empty() && configuration.endpoint.hostname) serverName = *configuration.endpoint.hostname;
    configuration.serverName = canonicalHostname(std::move(serverName));
}

void setStream(agent::XrayRealityConfiguration& configuration,
    const std::string_view network, std::string host, std::string path)
{
    if (network == "tcp") {
        if (!host.empty() || !path.empty()) fail(Error::UnsupportedOption);
        configuration.network = agent::XrayStreamNetwork::Tcp;
    } else if (network == "ws") {
        configuration.network = agent::XrayStreamNetwork::WebSocket;
        // Runtime resolution clears endpoint.hostname before rendering. Keep
        // the original HTTP Host when neither an override nor TLS SNI supplies
        // it, rather than letting Xray fall back to the resolved numeric IP.
        if (host.empty() && !configuration.tls && configuration.endpoint.hostname) {
            host = *configuration.endpoint.hostname;
        }
        configuration.websocketHost = host.empty() ? std::string{} : canonicalHostname(std::move(host));
        configuration.websocketPath = path.empty() ? "/" : std::move(path);
    } else fail(Error::UnsupportedOption);
}

[[nodiscard]] XrayShareLinkParse completed(agent::XrayRealityConfiguration configuration, std::string label)
{
    if (label.size() > MaximumXrayShareLabelBytes || !validText(label) ||
        !agent::isValidXrayEntryConfiguration(configuration)) fail(Error::InvalidConfiguration);
    XrayShareLinkParse result;
    result.configuration = std::move(configuration);
    result.label = std::move(label);
    return result;
}

struct UriParts {
    std::string_view authority;
    std::string label;
    std::map<std::string, std::string> options;

    ~UriParts()
    {
        // Even rejected options can contain credentials (for example an
        // unsupported obfuscation password). Wipe the owned query copies.
        for (auto& [key, value] : options) {
            (void)key;
            const StringWiper wipe{value};
        }
    }

    [[nodiscard]] std::string option(const char* key, const std::string_view fallback = {}) const
    {
        const auto found = options.find(key);
        return found == options.end() ? std::string(fallback) : found->second;
    }
};

void parseUriParts(std::string_view body, UriParts& result)
{
    const auto fragment = body.find('#');
    if (fragment != std::string_view::npos) {
        result.label = percentDecode(body.substr(fragment + 1U));
        if (result.label.size() > MaximumXrayShareLabelBytes) fail(Error::InvalidConfiguration);
        body = body.substr(0U, fragment);
    }
    const auto queryStart = body.find('?');
    if (queryStart != std::string_view::npos) {
        auto query = body.substr(queryStart + 1U);
        body = body.substr(0U, queryStart);
        if (query.empty()) fail(Error::Malformed);
        while (!query.empty()) {
            const auto separator = query.find('&');
            const auto pair = query.substr(0U, separator);
            const auto equals = pair.find('=');
            if (equals == std::string_view::npos || equals == 0U) fail(Error::Malformed);
            auto key = percentDecode(pair.substr(0U, equals));
            auto value = percentDecode(pair.substr(equals + 1U));
            const StringWiper wipeValue{value};
            if (result.options.contains(key)) fail(Error::DuplicateField);
            result.options.emplace(std::move(key), std::move(value));
            if (separator == std::string_view::npos) break;
            query.remove_prefix(separator + 1U);
            if (query.empty()) fail(Error::Malformed);
        }
    }
    result.authority = body;
}

template<std::size_t Size>
void allowOptions(const UriParts& uri, const std::array<std::string_view, Size>& allowed)
{
    for (const auto& [key, value] : uri.options) {
        (void)value;
        if (std::ranges::find(allowed, key) == allowed.end()) fail(Error::UnsupportedOption);
    }
}

[[nodiscard]] std::pair<std::string_view, std::string_view> splitUserinfo(const std::string_view authority)
{
    const auto at = authority.find('@');
    if (at == std::string_view::npos || at == 0U ||
        authority.find('@', at + 1U) != std::string_view::npos) fail(Error::Malformed);
    return {authority.substr(0U, at), authority.substr(at + 1U)};
}

[[nodiscard]] agent::ProtocolEndpoint authorityEndpoint(std::string_view authority,
    const std::uint16_t defaultPort = 0U)
{
    if (authority.ends_with('/')) authority.remove_suffix(1U);
    std::string_view host;
    std::string_view port;
    if (authority.starts_with('[')) {
        const auto close = authority.find(']');
        if (close == std::string_view::npos ||
            authority.substr(1U, close - 1U).find(':') == std::string_view::npos) fail(Error::Malformed);
        host = authority.substr(1U, close - 1U);
        if (close + 1U < authority.size()) {
            if (authority[close + 1U] != ':') fail(Error::Malformed);
            port = authority.substr(close + 2U);
        } else if (defaultPort == 0U) fail(Error::Malformed);
    } else {
        const auto colon = authority.find(':');
        if (colon == std::string_view::npos) {
            if (defaultPort == 0U) fail(Error::Malformed);
            host = authority;
        } else {
            if (authority.find(':', colon + 1U) != std::string_view::npos) fail(Error::Malformed);
            host = authority.substr(0U, colon);
            port = authority.substr(colon + 1U);
        }
    }
    // An explicitly empty port is invalid even when a default exists.
    if (port.empty() && authority.ends_with(':')) fail(Error::Malformed);
    return endpoint(host, port.empty() ? defaultPort : decimal(port, 65535U));
}

void validateEncodedUserinfo(const std::string_view value)
{
    for (const char character : value) {
        if (!((character >= 'a' && character <= 'z') ||
              (character >= 'A' && character <= 'Z') ||
              (character >= '0' && character <= '9') ||
              std::string_view("-._~!$&'()*+,;=:%").find(character) != std::string_view::npos)) {
            fail(Error::InvalidEncoding);
        }
    }
}

void parseUuid(const std::string_view id, std::array<std::uint8_t, 16U>& output)
{
    if (id.size() != 36U) fail(Error::InvalidConfiguration);
    std::size_t byte = 0U;
    for (std::size_t index = 0U; index < id.size();) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (id[index++] != '-') fail(Error::InvalidConfiguration);
            continue;
        }
        const int high = hexDigit(id[index]);
        const int low = hexDigit(id[index + 1U]);
        if (high < 0 || low < 0 || byte >= output.size()) fail(Error::InvalidConfiguration);
        output[byte++] = static_cast<std::uint8_t>((high << 4U) | low);
        index += 2U;
    }
}

[[nodiscard]] XrayShareLinkParse parseShadowsocks(const std::string_view body)
{
    UriParts uri;
    parseUriParts(body, uri);
    // SIP003 plugins are intentionally unsupported, including empty plugin
    // parameters. No URI option can introduce another executable or transport.
    allowOptions(uri, std::array<std::string_view, 0U>{});
    const auto [userinfo, authority] = splitUserinfo(uri.authority);
    std::string identity;
    const StringWiper wipeIdentity{identity};
    const bool encoded = userinfo.find(':') == std::string_view::npos;
    if (encoded) {
        const auto decoded = decodeBase64(userinfo);
        identity.assign(reinterpret_cast<const char*>(decoded.bytes().data()), decoded.size());
        if (!validText(identity)) fail(Error::InvalidEncoding);
    } else {
        validateEncodedUserinfo(userinfo);
        identity = percentDecode(userinfo);
    }
    const auto colon = identity.find(':');
    if (colon == std::string::npos || colon == 0U || colon + 1U == identity.size()) fail(Error::Malformed);
    const std::string_view method(identity.data(), colon);
    agent::XrayRealityConfiguration configuration;
    configuration.entryProtocol = agent::XrayEntryProtocol::Shadowsocks;
    configuration.tls = false;
    configuration.mtu = 1500U;
    using Method = agent::XrayShadowsocksMethod;
    if (method == "aes-128-gcm") configuration.shadowsocksMethod = Method::Aes128Gcm;
    else if (method == "aes-256-gcm") configuration.shadowsocksMethod = Method::Aes256Gcm;
    else if (method == "chacha20-ietf-poly1305") configuration.shadowsocksMethod = Method::Chacha20IetfPoly1305;
    else if (method == "2022-blake3-aes-128-gcm") configuration.shadowsocksMethod = Method::Blake3Aes128Gcm2022;
    else if (method == "2022-blake3-aes-256-gcm") configuration.shadowsocksMethod = Method::Blake3Aes256Gcm2022;
    else if (method == "2022-blake3-chacha20-poly1305") configuration.shadowsocksMethod = Method::Blake3Chacha20Poly13052022;
    else fail(Error::UnsupportedOption);
    if (encoded && method.starts_with("2022-")) fail(Error::UnsupportedFormat);
    configuration.endpoint = authorityEndpoint(authority);
    configuration.password = profile::SecretBytes(std::vector<std::uint8_t>(
        identity.begin() + static_cast<std::ptrdiff_t>(colon + 1U), identity.end()));
    return completed(std::move(configuration), std::move(uri.label));
}

[[nodiscard]] XrayShareLinkParse parseVless(const std::string_view body)
{
    UriParts uri;
    parseUriParts(body, uri);
    constexpr std::array<std::string_view, 12U> allowed{
        "type", "security", "encryption", "flow", "sni", "host", "path", "fp", "pbk", "sid", "spx", "headerType"};
    allowOptions(uri, allowed);
    if (uri.option("encryption", "none") != "none") fail(Error::UnsupportedOption);
    if (uri.options.contains("spx") || uri.options.contains("headerType")) fail(Error::UnsupportedOption);
    const auto [userinfo, authority] = splitUserinfo(uri.authority);
    validateEncodedUserinfo(userinfo);
    auto id = percentDecode(userinfo);
    const StringWiper wipeId{id};
    agent::XrayRealityConfiguration configuration;
    parseUuid(id, configuration.userId);
    configuration.endpoint = authorityEndpoint(authority);
    configuration.mtu = 1500U;
    configuration.tls = true;
    const auto security = uri.option("security");
    if (security == "reality") {
        configuration.entryProtocol = agent::XrayEntryProtocol::VlessReality;
        const auto publicKey = decodeBase64(uri.option("pbk"));
        if (publicKey.size() != configuration.realityPublicKey.size()) fail(Error::InvalidConfiguration);
        std::ranges::copy(publicKey.bytes(), configuration.realityPublicKey.begin());
        const auto shortId = uri.option("sid");
        if (shortId.size() > 16U || shortId.size() % 2U != 0U) fail(Error::InvalidConfiguration);
        configuration.shortIdBytes = shortId.size() / 2U;
        for (std::size_t index = 0U; index < configuration.shortIdBytes; ++index) {
            const int high = hexDigit(shortId[index * 2U]);
            const int low = hexDigit(shortId[index * 2U + 1U]);
            if (high < 0 || low < 0) fail(Error::InvalidConfiguration);
            configuration.shortId[index] = static_cast<std::uint8_t>((high << 4U) | low);
        }
        const auto fingerprint = uri.option("fp", "chrome");
        using Fingerprint = agent::XrayRealityFingerprint;
        if (fingerprint == "chrome") configuration.fingerprint = Fingerprint::Chrome;
        else if (fingerprint == "firefox") configuration.fingerprint = Fingerprint::Firefox;
        else if (fingerprint == "safari") configuration.fingerprint = Fingerprint::Safari;
        else if (fingerprint == "edge") configuration.fingerprint = Fingerprint::Edge;
        else if (fingerprint == "android") configuration.fingerprint = Fingerprint::Android;
        else if (fingerprint == "randomized") configuration.fingerprint = Fingerprint::Randomized;
        else fail(Error::UnsupportedOption);
        const auto flow = uri.option("flow");
        if (flow.empty()) configuration.flow = agent::XrayRealityFlow::None;
        else if (flow == "xtls-rprx-vision") configuration.flow = agent::XrayRealityFlow::Vision;
        else if (flow == "xtls-rprx-vision-udp443") configuration.flow = agent::XrayRealityFlow::VisionUdp443;
        else fail(Error::UnsupportedOption);
    } else if (security == "tls") {
        configuration.entryProtocol = agent::XrayEntryProtocol::VlessTls;
        if (uri.options.contains("fp") || uri.options.contains("pbk") || uri.options.contains("sid")) fail(Error::UnsupportedOption);
        const auto flow = uri.option("flow");
        if (flow.empty()) configuration.flow = agent::XrayRealityFlow::None;
        else if (flow == "xtls-rprx-vision") configuration.flow = agent::XrayRealityFlow::Vision;
        else if (flow == "xtls-rprx-vision-udp443") configuration.flow = agent::XrayRealityFlow::VisionUdp443;
        else fail(Error::UnsupportedOption);
    } else fail(Error::UnsupportedOption);
    setTlsIdentity(configuration, uri.option("sni"));
    setStream(configuration, uri.option("type", "tcp"), uri.option("host"), uri.option("path"));
    return completed(std::move(configuration), std::move(uri.label));
}

[[nodiscard]] Hysteria2ShareLinkParse parseHysteria2(const std::string_view body)
{
    UriParts uri;
    parseUriParts(body, uri);
    constexpr std::array<std::string_view, 3U> allowed{"sni", "insecure", "pinSHA256"};
    allowOptions(uri, allowed);
    const auto [userinfo, authority] = splitUserinfo(uri.authority);
    validateEncodedUserinfo(userinfo);
    auto auth = percentDecode(userinfo);
    const StringWiper wipeAuth{auth};
    const auto colon = auth.find(':');
    agent::Hysteria2Configuration configuration;
    const auto canonicalUser = [](const std::string_view user) {
        return !user.empty() && user.size() <= 128U && std::ranges::all_of(user, [](const char value) {
            return (value >= 'a' && value <= 'z') || (value >= 'A' && value <= 'Z') ||
                (value >= '0' && value <= '9') || value == '_' || value == '-' || value == '.' || value == '@';
        });
    };
    // Hysteria's auth is one opaque string. A representable userpass value
    // retains the legacy typed shape; every other printable auth keeps its
    // complete bytes in rawAuth, including any colon in the opaque password.
    configuration.rawAuth = colon == std::string::npos || colon + 1U == auth.size() ||
        !canonicalUser(std::string_view(auth).substr(0U, colon));
    if (!configuration.rawAuth) configuration.user = auth.substr(0U, colon);
    const auto passwordStart = configuration.rawAuth ? 0U : colon + 1U;
    const std::string_view password(auth.data() + passwordStart, auth.size() - passwordStart);
    if (password.empty() || password.size() > 256U || !std::ranges::all_of(password,
        [](const char value) { return value >= 0x20 && value <= 0x7e; })) fail(Error::InvalidConfiguration);
    configuration.password = profile::SecretBytes(std::vector<std::uint8_t>(password.begin(), password.end()));
    configuration.endpoint = authorityEndpoint(authority, 443U);
    auto serverName = uri.option("sni");
    if (serverName.empty() && configuration.endpoint.hostname) serverName = *configuration.endpoint.hostname;
    configuration.serverName = canonicalHostname(std::move(serverName));
    configuration.mtu = 1500U;
    const auto insecure = uri.option("insecure", "0");
    if (insecure != "0" && insecure != "1") fail(Error::UnsupportedOption);
    if (insecure == "1") {
        // A self-signed certificate is permitted only when its complete SHA256
        // pin is supplied. This never enables unverified TLS.
        const auto pin = uri.option("pinSHA256");
        if (pin.size() != 64U) fail(Error::InvalidConfiguration);
        std::array<std::uint8_t, 32U> bytes{};
        for (std::size_t index = 0U; index < bytes.size(); ++index) {
            const int high = hexDigit(pin[index * 2U]);
            const int low = hexDigit(pin[index * 2U + 1U]);
            if (high < 0 || low < 0) fail(Error::InvalidConfiguration);
            bytes[index] = static_cast<std::uint8_t>((high << 4U) | low);
        }
        if (std::ranges::all_of(bytes, [](const std::uint8_t value) { return value == 0U; })) fail(Error::InvalidConfiguration);
        configuration.certificateSha256 = bytes;
        configuration.tlsMode = agent::Hysteria2TlsMode::PinnedSelfSigned;
    } else if (uri.options.contains("pinSHA256")) fail(Error::UnsupportedOption);
    if (!agent::isValidHysteria2Configuration(configuration)) fail(Error::InvalidConfiguration);
    Hysteria2ShareLinkParse result;
    result.configuration = std::move(configuration);
    result.label = std::move(uri.label);
    return result;
}

[[nodiscard]] XrayShareLinkParse parseVmess(const std::string_view body)
{
    if (body.find('@') != std::string_view::npos || body.find('?') != std::string_view::npos) fail(Error::UnsupportedFormat);
    const auto decoded = decodeBase64(body);
    std::set<std::string> keys;
    const auto callback = [&keys](const int depth, const Json::parse_event_t event, Json& value) {
        if (event == Json::parse_event_t::array_start ||
            (event == Json::parse_event_t::object_start && depth != 0)) fail(Error::Malformed);
        if (event == Json::parse_event_t::key && !keys.insert(value.get<std::string>()).second) fail(Error::DuplicateField);
        return true;
    };
    // The JSON library can hold transient UUID copies while parsing; neither
    // parser input nor exceptions are persisted or exposed as diagnostics.
    // Wipe the decoded bytes and the final object/copy identity we own.
    auto object = Json::parse(decoded.bytes().begin(), decoded.bytes().end(), callback);
    const JsonIdentityWiper wipeIdentity{object};
    if (!object.is_object()) fail(Error::Malformed);
    constexpr std::array<std::string_view, 13U> allowed{
        "v", "ps", "add", "port", "id", "aid", "scy", "net", "type", "host", "path", "tls", "sni"};
    for (const auto& [key, value] : object.items()) {
        (void)value;
        if (std::ranges::find(allowed, key) == allowed.end()) fail(Error::UnsupportedOption);
    }
    if (jsonNumber(object, "v", 2U, 2U) != 2U) fail(Error::UnsupportedFormat);
    if (jsonNumber(object, "aid", 0U, 65535U) != 0U) fail(Error::UnsupportedOption);
    const auto headerType = jsonText(object, "type");
    if (!headerType.empty() && headerType != "none") fail(Error::UnsupportedOption);
    agent::XrayRealityConfiguration configuration;
    configuration.entryProtocol = agent::XrayEntryProtocol::Vmess;
    configuration.endpoint = endpoint(jsonText(object, "add"), jsonNumber(object, "port", 0U, 65535U));
    configuration.mtu = 1500U;
    auto id = jsonText(object, "id");
    const StringWiper wipeId{id};
    if (id.size() != 36U) fail(Error::InvalidConfiguration);
    std::size_t byte = 0U;
    for (std::size_t index = 0U; index < id.size();) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (id[index++] != '-') fail(Error::InvalidConfiguration);
            continue;
        }
        const int high = hexDigit(id[index]);
        const int low = hexDigit(id[index + 1U]);
        if (high < 0 || low < 0 || byte >= configuration.userId.size()) fail(Error::InvalidConfiguration);
        configuration.userId[byte++] = static_cast<std::uint8_t>((high << 4U) | low);
        index += 2U;
    }
    const auto cipher = jsonText(object, "scy", "auto");
    if (cipher == "auto") configuration.vmessSecurity = agent::XrayVmessSecurity::Auto;
    else if (cipher == "aes-128-gcm") configuration.vmessSecurity = agent::XrayVmessSecurity::Aes128Gcm;
    else if (cipher == "chacha20-poly1305") configuration.vmessSecurity = agent::XrayVmessSecurity::Chacha20Poly1305;
    else fail(Error::UnsupportedOption);
    const auto tls = jsonText(object, "tls");
    if (tls != "" && tls != "none" && tls != "tls") fail(Error::UnsupportedOption);
    configuration.tls = tls == "tls";
    setTlsIdentity(configuration, jsonText(object, "sni"));
    setStream(configuration, jsonText(object, "net", "tcp"), jsonText(object, "host"), jsonText(object, "path"));
    return completed(std::move(configuration), jsonText(object, "ps"));
}

[[nodiscard]] XrayShareLinkParse parseTrojan(std::string_view body)
{
    std::string label;
    const auto fragment = body.find('#');
    if (fragment != std::string_view::npos) {
        label = percentDecode(body.substr(fragment + 1U));
        body = body.substr(0U, fragment);
    }
    std::map<std::string, std::string> options;
    const auto queryStart = body.find('?');
    if (queryStart != std::string_view::npos) {
        auto query = body.substr(queryStart + 1U);
        body = body.substr(0U, queryStart);
        if (query.empty()) fail(Error::Malformed);
        while (!query.empty()) {
            const auto separator = query.find('&');
            const auto pair = query.substr(0U, separator);
            const auto equals = pair.find('=');
            if (equals == std::string_view::npos || equals == 0U) fail(Error::Malformed);
            auto key = percentDecode(pair.substr(0U, equals));
            auto value = percentDecode(pair.substr(equals + 1U));
            if (!options.emplace(std::move(key), std::move(value)).second) fail(Error::DuplicateField);
            if (separator == std::string_view::npos) break;
            query.remove_prefix(separator + 1U);
            if (query.empty()) fail(Error::Malformed);
        }
    }
    constexpr std::array<std::string_view, 5U> allowed{"type", "security", "sni", "host", "path"};
    for (const auto& [key, value] : options) {
        (void)value;
        if (std::ranges::find(allowed, key) == allowed.end()) fail(Error::UnsupportedOption);
    }
    const auto option = [&options](const char* key, const std::string_view fallback = {}) {
        const auto found = options.find(key);
        return found == options.end() ? std::string(fallback) : found->second;
    };
    if (option("security", "tls") != "tls") fail(Error::UnsupportedOption);
    const auto at = body.find('@');
    if (at == std::string_view::npos || at == 0U || body.find('@', at + 1U) != std::string_view::npos) fail(Error::Malformed);
    agent::XrayRealityConfiguration configuration;
    configuration.entryProtocol = agent::XrayEntryProtocol::Trojan;
    configuration.tls = true;
    configuration.mtu = 1500U;
    {
        const auto encodedPassword = body.substr(0U, at);
        for (const char character : encodedPassword) {
            if (!((character >= 'a' && character <= 'z') ||
                  (character >= 'A' && character <= 'Z') ||
                  (character >= '0' && character <= '9') ||
                  std::string_view("-._~!$&'()*+,;=:%").find(character) != std::string_view::npos)) {
                fail(Error::InvalidEncoding);
            }
        }
        auto password = percentDecode(encodedPassword);
        const StringWiper wipePassword{password};
        configuration.password = profile::SecretBytes(std::vector<std::uint8_t>(password.begin(), password.end()));
    }
    auto authority = body.substr(at + 1U);
    if (authority.ends_with('/')) authority.remove_suffix(1U);
    std::string_view host;
    std::string_view port;
    if (authority.starts_with('[')) {
        const auto close = authority.find(']');
        if (close == std::string_view::npos || close + 1U >= authority.size() || authority[close + 1U] != ':' ||
            authority.substr(1U, close - 1U).find(':') == std::string_view::npos) fail(Error::Malformed);
        host = authority.substr(1U, close - 1U);
        port = authority.substr(close + 2U);
    } else {
        const auto colon = authority.find(':');
        if (colon == std::string_view::npos || authority.find(':', colon + 1U) != std::string_view::npos) fail(Error::Malformed);
        host = authority.substr(0U, colon);
        port = authority.substr(colon + 1U);
    }
    configuration.endpoint = endpoint(host, decimal(port, 65535U));
    setTlsIdentity(configuration, option("sni"));
    setStream(configuration, option("type", "tcp"), option("host"), option("path"));
    return completed(std::move(configuration), std::move(label));
}

} // namespace

XrayShareLinkParse parseXrayShareLink(const std::string_view text) noexcept
{
    try {
        if (text.empty()) return {.error = Error::Empty};
        if (text.size() > MaximumXrayShareLinkBytes) return {.error = Error::TooLarge};
        if (!validText(text) || text.find(' ') != std::string_view::npos) return {.error = Error::InvalidEncoding};
        if (text.starts_with("vmess://")) return parseVmess(text.substr(8U));
        if (text.starts_with("trojan://")) return parseTrojan(text.substr(9U));
        if (text.starts_with("ss://")) return parseShadowsocks(text.substr(5U));
        if (text.starts_with("vless://")) return parseVless(text.substr(8U));
        return {.error = Error::UnsupportedScheme};
    } catch (const ParseFailure& failure) {
        return {.error = failure.error};
    } catch (...) {
        return {.error = Error::Malformed};
    }
}

Hysteria2ShareLinkParse parseHysteria2ShareLink(const std::string_view text) noexcept
{
    try {
        if (text.empty()) return {.error = Error::Empty};
        if (text.size() > MaximumXrayShareLinkBytes) return {.error = Error::TooLarge};
        if (!validText(text) || text.find(' ') != std::string_view::npos) return {.error = Error::InvalidEncoding};
        if (text.starts_with("hysteria2://")) return parseHysteria2(text.substr(12U));
        if (text.starts_with("hy2://")) return parseHysteria2(text.substr(6U));
        return {.error = Error::UnsupportedScheme};
    } catch (const ParseFailure& failure) {
        return {.error = failure.error};
    } catch (...) {
        return {.error = Error::Malformed};
    }
}

std::string_view xrayShareLinkErrorCode(const XrayShareLinkError error) noexcept
{
    switch (error) {
    case Error::None: return "none";
    case Error::Empty: return "empty";
    case Error::TooLarge: return "too_large";
    case Error::UnsupportedScheme: return "unsupported_scheme";
    case Error::UnsupportedFormat: return "unsupported_format";
    case Error::InvalidEncoding: return "invalid_encoding";
    case Error::Malformed: return "malformed";
    case Error::DuplicateField: return "duplicate_field";
    case Error::UnsupportedOption: return "unsupported_option";
    case Error::InvalidConfiguration: return "invalid_configuration";
    }
    return "unknown";
}

} // namespace devour::client
