#include "client/NativeWireGuardImport.h"

#include "agent/ProtocolConfiguration.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <charconv>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>

namespace devour::client {
namespace {
using namespace agent;

struct KeyArrayWiper {
    std::array<std::uint8_t, 32U>& bytes;
    ~KeyArrayWiper() { profile::secureWipe(bytes); }
};

[[nodiscard]] std::string_view trim(std::string_view text) noexcept
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\r')) text.remove_prefix(1U);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r')) text.remove_suffix(1U);
    return text;
}

[[nodiscard]] bool number(const std::string_view text, const unsigned maximum, unsigned& value) noexcept
{
    if (text.empty() || (text.size() > 1U && text.front() == '0')) return false;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() && value <= maximum;
}

[[nodiscard]] bool key(const std::string_view text, std::array<std::uint8_t, 32U>& bytes) noexcept
{
    if (text.size() != 44U || text.back() != '=' || text[42U] == '=') return false;
    if (!std::ranges::all_of(text.substr(0U, 43U), [](const char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '+' || c == '/';
    })) return false;
    std::array<unsigned char, 33U> decoded{};
    const int count = EVP_DecodeBlock(decoded.data(), reinterpret_cast<const unsigned char*>(text.data()), 44);
    std::array<unsigned char, 45U> canonical{};
    const bool valid = count == 33 && EVP_EncodeBlock(canonical.data(), decoded.data(), 32) == 44 &&
        std::equal(text.begin(), text.end(), canonical.begin()) &&
        std::ranges::any_of(std::span(decoded).first(32U), [](const auto value) { return value != 0U; });
    if (valid) std::copy_n(decoded.begin(), bytes.size(), bytes.begin());
    profile::secureWipe(decoded);
    profile::secureWipe(canonical);
    return valid;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 32U>> publicKey(const profile::SecretBytes& secret) noexcept
{
    if (secret.size() != 32U) return std::nullopt;
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> material(
        EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, secret.bytes().data(), secret.size()), EVP_PKEY_free);
    std::array<std::uint8_t, 32U> result{};
    auto length = result.size();
    if (!material || EVP_PKEY_get_raw_public_key(material.get(), result.data(), &length) != 1 || length != result.size())
        return std::nullopt;
    return result;
}

[[nodiscard]] std::optional<WireGuardIpAddress> address(const std::string_view text)
{
    if (text.find(':') == std::string_view::npos) return parseSelfHostedIpv4(text);
    if (text.size() > 39U || !std::ranges::all_of(text, [](const char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':';
    })) return std::nullopt;
    const std::string copy(text);
    std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> parsed(a2i_IPADDRESS(copy.c_str()), ASN1_OCTET_STRING_free);
    if (!parsed || ASN1_STRING_length(parsed.get()) != 16) return std::nullopt;
    WireGuardIpAddress result{.family = WireGuardAddressFamily::Ipv6};
    std::copy_n(ASN1_STRING_get0_data(parsed.get()), 16U, result.bytes.begin());
    return result;
}

[[nodiscard]] std::optional<WireGuardIpPrefix> prefix(const std::string_view text)
{
    const auto slash = text.find('/');
    if (slash == std::string_view::npos) return std::nullopt;
    auto ip = address(text.substr(0U, slash));
    unsigned length = 0U;
    if (!ip || !number(text.substr(slash + 1U), ip->family == WireGuardAddressFamily::Ipv4 ? 32U : 128U, length)) return std::nullopt;
    return WireGuardIpPrefix{.address = *ip, .prefixLength = static_cast<std::uint8_t>(length)};
}

template<typename Function>
[[nodiscard]] bool commaList(std::string_view text, const std::size_t maximum, Function function)
{
    std::size_t count = 0U;
    while (!text.empty()) {
        const auto comma = text.find(',');
        const auto item = trim(text.substr(0U, comma));
        if (++count > maximum || item.empty() || !function(item)) return false;
        if (comma == std::string_view::npos) return true;
        text.remove_prefix(comma + 1U);
        if (text.empty()) return false;
    }
    return false;
}

void head(std::vector<std::uint8_t>& bytes, const std::uint8_t major, const std::uint64_t value)
{
    const auto initial = static_cast<std::uint8_t>(major << 5U);
    if (value < 24U) bytes.push_back(static_cast<std::uint8_t>(initial | value));
    else if (value <= 255U) { bytes.push_back(initial | 24U); bytes.push_back(static_cast<std::uint8_t>(value)); }
    else if (value <= 65535U) { bytes.push_back(initial | 25U); bytes.push_back(static_cast<std::uint8_t>(value >> 8U)); bytes.push_back(static_cast<std::uint8_t>(value)); }
    else {
        const unsigned width = value <= 4294967295ULL ? 32U : 64U;
        bytes.push_back(static_cast<std::uint8_t>(initial | (width == 32U ? 26U : 27U)));
        for (unsigned shift = width; shift != 0U; shift -= 8U)
            bytes.push_back(static_cast<std::uint8_t>(value >> (shift - 8U)));
    }
}
void binary(std::vector<std::uint8_t>& bytes, const std::span<const std::uint8_t> value)
{ head(bytes, 2U, value.size()); bytes.insert(bytes.end(), value.begin(), value.end()); }
void writeAddress(std::vector<std::uint8_t>& bytes, const WireGuardIpAddress& value)
{
    head(bytes, 0U, static_cast<unsigned>(value.family));
    binary(bytes, std::span(value.bytes).first(value.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U));
}
void writePrefix(std::vector<std::uint8_t>& bytes, const WireGuardIpPrefix& value)
{ head(bytes, 4U, 3U); writeAddress(bytes, value.address); head(bytes, 0U, value.prefixLength); }

[[nodiscard]] bool privateIpv4(const WireGuardIpAddress& value) noexcept
{
    return value.family == WireGuardAddressFamily::Ipv4 && isValidWireGuardUnicastAddress(value) &&
        wireGuardIpPrefixIsLocalLan({.address = value, .prefixLength = 32U});
}
} // namespace

std::optional<agent::WireGuardIpAddress> parseSelfHostedIpv4(const std::string_view text) noexcept
{
    agent::WireGuardIpAddress result;
    auto remaining = text;
    for (std::size_t index = 0U; index < 4U; ++index) {
        const auto dot = remaining.find('.');
        if ((index == 3U) != (dot == std::string_view::npos)) return std::nullopt;
        unsigned value = 0U;
        if (!number(remaining.substr(0U, dot), 255U, value)) return std::nullopt;
        result.bytes[index] = static_cast<std::uint8_t>(value);
        if (index != 3U) remaining.remove_prefix(dot + 1U);
    }
    return result;
}

std::string selfHostedIpv4Text(const agent::WireGuardIpAddress& value)
{
    if (value.family != agent::WireGuardAddressFamily::Ipv4) return {};
    return std::to_string(value.bytes[0]) + "." + std::to_string(value.bytes[1]) + "." +
        std::to_string(value.bytes[2]) + "." + std::to_string(value.bytes[3]);
}

bool isValidSelfHostedLocalNetworkMetadata(const SelfHostedLocalNetworkMetadata& value,
    const bool requireDeviceBinding) noexcept
{
    const auto control = parseSelfHostedIpv4(value.controlIpv4);
    const auto endpoint = parseSelfHostedIpv4(value.endpointIpv4);
    if (value.version != 1U || !isCanonicalSelfHostedId(value.deploymentId) || value.deploymentId[14U] != '4' ||
        (value.deploymentId[19U] != '8' && value.deploymentId[19U] != '9' &&
         value.deploymentId[19U] != 'a' && value.deploymentId[19U] != 'b') ||
        value.entryCode.empty() || value.entryCode.size() > 32U ||
        !((value.entryCode.front() >= 'a' && value.entryCode.front() <= 'z') ||
          (value.entryCode.front() >= '0' && value.entryCode.front() <= '9')) ||
        !std::ranges::all_of(value.entryCode, [](const char c) {
            return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        }) || value.controlPort != SelfHostedLocalNetworkControlPort || !control || !privateIpv4(*control) ||
        !endpoint || !agent::isValidWireGuardEndpointAddress(*endpoint) ||
        privateIpv4(*endpoint) || endpoint->bytes[0] == 0U ||
        (endpoint->bytes[0] == 100U && (endpoint->bytes[1] & 0xc0U) == 64U) ||
        value.endpointPort == 0U || std::ranges::all_of(value.serverPublicKey, [](const auto b) { return b == 0U; })) return false;
    if (!requireDeviceBinding) return true;
    const auto source = parseSelfHostedIpv4(value.sourceIpv4);
    return source && privateIpv4(*source) && *source != *control &&
        std::ranges::any_of(value.peerPublicKey, [](const auto b) { return b != 0U; });
}

bool selfHostedWireGuardMetadataMatches(const SelfHostedLocalNetworkMetadata& metadata,
    const agent::WireGuardConfiguration& configuration) noexcept
{
    if (!isValidSelfHostedLocalNetworkMetadata(metadata) || !agent::isValidLocalWireGuardConfiguration(configuration) ||
        !configuration.ownLocalNetwork ||
        configuration.ownLocalNetwork->controlAddress != *parseSelfHostedIpv4(metadata.controlIpv4) ||
        configuration.peer.publicKey != metadata.serverPublicKey ||
        configuration.peer.endpoint.port != metadata.endpointPort ||
        configuration.peer.endpoint.address != *parseSelfHostedIpv4(metadata.endpointIpv4) ||
        configuration.interfaceConfiguration.addresses.front().address != *parseSelfHostedIpv4(metadata.sourceIpv4)) return false;
    const auto derived = publicKey(configuration.interfaceConfiguration.privateKey);
    const auto control = *parseSelfHostedIpv4(metadata.controlIpv4);
    return derived && *derived == metadata.peerPublicKey &&
        std::ranges::count(configuration.localNetworkMemberAddresses, control) == 1 &&
        std::ranges::count(configuration.peer.allowedNetworks, WireGuardIpPrefix{.address = control, .prefixLength = 32U}) == 1;
}

std::optional<SelfHostedLocalNetworkMetadata> parseSelfHostedLocalNetworkMetadataJson(const std::string_view text) noexcept
{
    try {
        if (text.empty() || text.size() > 2048U) return std::nullopt;
        std::set<std::string> keys;
        bool duplicate = false;
        const auto object = nlohmann::json::parse(text, [&](const int, const nlohmann::json::parse_event_t event, nlohmann::json& value) {
            if (event == nlohmann::json::parse_event_t::key && !keys.insert(value.get<std::string>()).second) duplicate = true;
            return true;
        });
        if (duplicate || !object.is_object() || object.size() != 8U) return std::nullopt;
        const std::array fields{"version", "deploymentId", "entryCode", "controlIpv4", "controlPort", "serverPublicKey", "endpointIpv4", "endpointPort"};
        for (const auto* field : fields) if (!object.contains(field)) return std::nullopt;
        if (!object.at("version").is_number_unsigned() || object.at("version") != 1U ||
            !object.at("controlPort").is_number_unsigned() || object.at("controlPort") != SelfHostedLocalNetworkControlPort ||
            !object.at("endpointPort").is_number_unsigned() || object.at("endpointPort").get<std::uint64_t>() > 65535U) return std::nullopt;
        SelfHostedLocalNetworkMetadata result{
            .deploymentId = object.at("deploymentId").get<std::string>(),
            .entryCode = object.at("entryCode").get<std::string>(),
            .controlIpv4 = object.at("controlIpv4").get<std::string>(),
            .endpointIpv4 = object.at("endpointIpv4").get<std::string>(),
            .endpointPort = object.at("endpointPort").get<std::uint16_t>(),
        };
        if (!key(object.at("serverPublicKey").get<std::string>(), result.serverPublicKey) ||
            !isValidSelfHostedLocalNetworkMetadata(result, false)) return std::nullopt;
        return result;
    } catch (...) { return std::nullopt; }
}

NativeWireGuardImportResult parseNativeWireGuardImport(const std::string_view text,
    SelfHostedLocalNetworkMetadata metadata) noexcept
{
    try {
        if (text.empty() || text.size() > 16384U || text.find('\0') != std::string_view::npos ||
            !isValidSelfHostedLocalNetworkMetadata(metadata, false)) return {};
        WireGuardConfiguration configuration;
        configuration.interfaceConfiguration.mtu = 1420U;
        enum class Section { None, Interface, Peer } section{Section::None};
        bool interfaceSeen = false, peerSeen = false;
        std::set<std::string_view> fields;
        auto remaining = text;
        while (!remaining.empty()) {
            const auto newline = remaining.find('\n');
            const auto line = trim(remaining.substr(0U, newline));
            if (newline == std::string_view::npos) remaining = {};
            else remaining.remove_prefix(newline + 1U);
            if (line.empty() || line.front() == '#') continue;
            if (line == "[Interface]") {
                if (interfaceSeen || peerSeen) return {};
                interfaceSeen = true; section = Section::Interface; continue;
            }
            if (line == "[Peer]") {
                if (!interfaceSeen || peerSeen) return {};
                peerSeen = true; section = Section::Peer; continue;
            }
            const auto equal = line.find('=');
            if (section == Section::None || equal == std::string_view::npos) return {};
            const auto name = trim(line.substr(0U, equal));
            const auto value = trim(line.substr(equal + 1U));
            if (value.empty() || !fields.insert(name).second) return {};
            if (section == Section::Interface && name == "PrivateKey") {
                std::array<std::uint8_t, 32U> decoded{};
                const KeyArrayWiper wipe{decoded};
                if (!key(value, decoded)) return {};
                configuration.interfaceConfiguration.privateKey = profile::SecretBytes(std::vector<std::uint8_t>(decoded.begin(), decoded.end()));
                profile::secureWipe(decoded);
            } else if (section == Section::Interface && name == "Address") {
                const auto ip = prefix(value);
                if (!ip || ip->prefixLength != 32U || !privateIpv4(ip->address)) return {};
                configuration.interfaceConfiguration.addresses.push_back(*ip);
            } else if (section == Section::Interface && name == "DNS") {
                if (!commaList(value, MaximumWireGuardDnsServers, [&](const auto item) {
                    const auto ip = address(item);
                    if (!ip || !isValidWireGuardUnicastAddress(*ip)) return false;
                    configuration.interfaceConfiguration.dnsServers.push_back(*ip); return true;
                })) return {};
            } else if (section == Section::Interface && name == "MTU") {
                unsigned mtu = 0U;
                if (!number(value, 9000U, mtu) || mtu < 1280U) return {};
                configuration.interfaceConfiguration.mtu = static_cast<std::uint16_t>(mtu);
            } else if (section == Section::Peer && name == "PublicKey") {
                if (!key(value, configuration.peer.publicKey)) return {};
            } else if (section == Section::Peer && name == "PresharedKey") {
                std::array<std::uint8_t, 32U> decoded{};
                const KeyArrayWiper wipe{decoded};
                if (!key(value, decoded)) return {};
                configuration.peer.presharedKey.emplace(std::vector<std::uint8_t>(decoded.begin(), decoded.end()));
                profile::secureWipe(decoded);
            } else if (section == Section::Peer && name == "Endpoint") {
                const auto colon = value.find(':'); unsigned port = 0U;
                const auto ip = parseSelfHostedIpv4(value.substr(0U, colon));
                if (!ip || colon == std::string_view::npos || !number(value.substr(colon + 1U), 65535U, port) || port == 0U) return {};
                configuration.peer.endpoint = {.address = *ip, .port = static_cast<std::uint16_t>(port)};
            } else if (section == Section::Peer && name == "AllowedIPs") {
                if (!commaList(value, MaximumWireGuardAllowedNetworks, [&](const auto item) {
                    const auto ip = prefix(item); if (!ip) return false;
                    configuration.peer.allowedNetworks.push_back(*ip); return true;
                })) return {};
            } else if (section == Section::Peer && name == "PersistentKeepalive") {
                unsigned seconds = 0U;
                if (!number(value, 65535U, seconds)) return {};
                configuration.peer.persistentKeepaliveSeconds = static_cast<std::uint16_t>(seconds);
            } else return {};
        }
        if (!interfaceSeen || !peerSeen || !fields.contains("PrivateKey") || !fields.contains("Address") ||
            !fields.contains("DNS") || !fields.contains("PublicKey") || !fields.contains("Endpoint") || !fields.contains("AllowedIPs")) return {};
        const auto source = selfHostedIpv4Text(configuration.interfaceConfiguration.addresses.front().address);
        const auto derived = publicKey(configuration.interfaceConfiguration.privateKey);
        if (!derived || (!metadata.sourceIpv4.empty() && metadata.sourceIpv4 != source) ||
            (std::ranges::any_of(metadata.peerPublicKey, [](const auto b) { return b != 0U; }) && metadata.peerPublicKey != *derived)) return {};
        metadata.sourceIpv4 = source; metadata.peerPublicKey = *derived;
        const auto control = *parseSelfHostedIpv4(metadata.controlIpv4);
        configuration.ownLocalNetwork = OwnWireGuardLocalNetwork{.controlAddress = control};
        configuration.localNetworkMemberAddresses.push_back(control);
        const WireGuardIpPrefix controlRoute{.address = control, .prefixLength = 32U};
        if (std::ranges::find(configuration.peer.allowedNetworks, controlRoute) == configuration.peer.allowedNetworks.end())
            configuration.peer.allowedNetworks.push_back(controlRoute);
        if (!selfHostedWireGuardMetadataMatches(metadata, configuration)) return {};
        auto encoded = encodeNativeWireGuardConfiguration(configuration);
        AgentProfileCandidate candidate; candidate.protocol = "wg_adaptive";
        candidate.probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
        if (!validateProtocolConfiguration(candidate, encoded).validated()) return {};
        return {.configuration = std::move(configuration), .localNetwork = std::move(metadata)};
    } catch (...) { return {}; }
}

profile::SecretBytes encodeNativeWireGuardConfiguration(const agent::WireGuardConfiguration& value)
{
    if (!isValidLocalWireGuardConfiguration(value)) throw std::invalid_argument("invalid native WireGuard data");
    std::vector<std::uint8_t> bytes;
    struct Wiper { std::vector<std::uint8_t>& value; ~Wiper() { profile::secureWipe(value); } } wipe{bytes};
    bytes.reserve(MaximumWireGuardConfigurationBytes);
    head(bytes, 4U, value.ownLocalNetwork ? 5U : (value.localNetworkMemberAddresses.empty() ? 3U : 4U));
    head(bytes, 0U, WireGuardConfigurationVersionV1);
    const auto& interface = value.interfaceConfiguration;
    head(bytes, 4U, 5U); binary(bytes, interface.privateKey.bytes()); head(bytes, 0U, interface.listenPort);
    head(bytes, 4U, interface.addresses.size()); for (const auto& ip : interface.addresses) writePrefix(bytes, ip);
    head(bytes, 4U, interface.dnsServers.size()); for (const auto& ip : interface.dnsServers) { head(bytes, 4U, 2U); writeAddress(bytes, ip); }
    head(bytes, 0U, interface.mtu);
    const auto& peer = value.peer;
    head(bytes, 4U, 5U); binary(bytes, peer.publicKey);
    if (peer.presharedKey) binary(bytes, peer.presharedKey->bytes()); else bytes.push_back(0xf6U);
    head(bytes, 4U, 3U); writeAddress(bytes, peer.endpoint.address); head(bytes, 0U, peer.endpoint.port);
    head(bytes, 4U, peer.allowedNetworks.size()); for (const auto& ip : peer.allowedNetworks) writePrefix(bytes, ip);
    head(bytes, 0U, peer.persistentKeepaliveSeconds);
    if (!value.localNetworkMemberAddresses.empty()) {
        head(bytes, 4U, value.localNetworkMemberAddresses.size());
        for (const auto& ip : value.localNetworkMemberAddresses) { head(bytes, 4U, 2U); writeAddress(bytes, ip); }
    }
    if (value.ownLocalNetwork) {
        head(bytes, 4U, 2U);
        head(bytes, 4U, 2U); writeAddress(bytes, value.ownLocalNetwork->controlAddress);
        if (value.ownLocalNetwork->rosterExpiresAtUnixSeconds) {
            head(bytes, 0U, *value.ownLocalNetwork->rosterExpiresAtUnixSeconds);
        } else bytes.push_back(0xf6U);
    }
    return profile::SecretBytes(std::move(bytes));
}

} // namespace devour::client
