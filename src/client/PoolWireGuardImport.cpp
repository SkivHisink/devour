#include "client/PoolWireGuardImport.h"

#include "client/NativeWireGuardImport.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/TypedProtocolConfigurations.h"

#include <openssl/evp.h>
#include <openssl/x509v3.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdlib>
#include <limits>
#include <memory>
#include <set>
#include <span>
#include <utility>
#include <vector>

namespace devour::client {
namespace {
using namespace agent;
using Error = PoolWireGuardImportError;
struct Failure { Error error; };
[[noreturn]] void fail(const Error error) { throw Failure{error}; }

struct BytesWiper {
    std::vector<std::uint8_t>& bytes;
    ~BytesWiper() { profile::secureWipe(bytes); }
};
template<typename String>
struct StringWiper {
    String& text;
    ~StringWiper() { profile::secureWipe({reinterpret_cast<std::uint8_t*>(text.data()), text.size()}); }
};
struct KeyWiper {
    std::array<std::uint8_t, 32U>& bytes;
    ~KeyWiper() { profile::secureWipe(bytes); }
};

std::string_view trim(std::string_view text) noexcept
{
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t' || text.front() == '\r' || text.front() == '\n')) text.remove_prefix(1U);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r' || text.back() == '\n')) text.remove_suffix(1U);
    return text;
}
std::string lower(const std::string_view text)
{
    std::string result(text);
    for (auto& c : result) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
    return result;
}
std::uint32_t number(const std::string_view text, const std::uint32_t maximum, const Error error = Error::InvalidConfiguration)
{
    if (text.empty()) fail(error);
    std::uint32_t result = 0U;
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || result > maximum) fail(error);
    return result;
}
bool decodeKey(const std::string_view text, std::array<std::uint8_t, 32U>& bytes)
{
    if (text.size() != 44U || text.back() != '=' || text[42U] == '=') return false;
    if (!std::ranges::all_of(text.substr(0U, 43U), [](const char c) {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/';
    })) return false;
    std::array<std::uint8_t, 33U> decoded{};
    std::array<std::uint8_t, 45U> canonical{};
    const int count = EVP_DecodeBlock(decoded.data(), reinterpret_cast<const unsigned char*>(text.data()), 44);
    const bool valid = count == 33 && EVP_EncodeBlock(canonical.data(), decoded.data(), 32) == 44 &&
        std::equal(text.begin(), text.end(), canonical.begin()) &&
        std::ranges::any_of(std::span(decoded).first(32U), [](auto b) { return b != 0U; });
    if (valid) std::copy_n(decoded.begin(), bytes.size(), bytes.begin());
    profile::secureWipe(decoded); profile::secureWipe(canonical);
    return valid;
}
std::optional<WireGuardIpAddress> ipAddress(const std::string_view text)
{
    if (text.find(':') == std::string_view::npos) return parseSelfHostedIpv4(text);
    if (text.size() > 45U) return {};
    const std::string copy(text);
    std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> ip(a2i_IPADDRESS(copy.c_str()), ASN1_OCTET_STRING_free);
    if (!ip || ASN1_STRING_length(ip.get()) != 16) return {};
    WireGuardIpAddress result{.family = WireGuardAddressFamily::Ipv6};
    std::copy_n(ASN1_STRING_get0_data(ip.get()), 16U, result.bytes.begin());
    return result;
}
WireGuardIpPrefix prefix(const std::string_view text)
{
    const auto slash = text.find('/');
    if (slash == std::string_view::npos) fail(Error::InvalidConfiguration);
    const auto address = ipAddress(text.substr(0U, slash));
    if (!address) fail(Error::InvalidConfiguration);
    return {.address = *address, .prefixLength = static_cast<std::uint8_t>(number(text.substr(slash + 1U),
        address->family == WireGuardAddressFamily::Ipv4 ? 32U : 128U))};
}
template<typename Callback>
void commaList(std::string_view text, const std::size_t maximum, Callback callback)
{
    std::size_t count = 0U;
    for (;;) {
        const auto comma = text.find(',');
        const auto item = trim(text.substr(0U, comma));
        if (item.empty() || ++count > maximum) fail(Error::InvalidConfiguration);
        callback(item);
        if (comma == std::string_view::npos) break;
        text.remove_prefix(comma + 1U);
    }
}
template<typename Value>
void uniqueAdd(std::vector<Value>& values, Value value)
{
    if (std::ranges::find(values, value) != values.end()) fail(Error::DuplicateField);
    values.push_back(std::move(value));
}
void parseEndpoint(WireGuardConfiguration& configuration, const std::string_view value)
{
    std::string_view host, port;
    if (value.starts_with('[')) {
        const auto closing = value.find(']');
        if (closing == std::string_view::npos || closing + 1U >= value.size() || value[closing + 1U] != ':') fail(Error::InvalidConfiguration);
        host = value.substr(1U, closing - 1U); port = value.substr(closing + 2U);
        const auto ip = ipAddress(host);
        if (!ip || ip->family != WireGuardAddressFamily::Ipv6 || !isValidWireGuardEndpointAddress(*ip)) fail(Error::InvalidConfiguration);
        configuration.peer.endpoint.address = *ip;
    } else {
        const auto colon = value.find(':');
        if (colon == std::string_view::npos || value.find(':', colon + 1U) != std::string_view::npos) fail(Error::InvalidConfiguration);
        host = value.substr(0U, colon); port = value.substr(colon + 1U);
        if (const auto ip = ipAddress(host)) {
            if (!isValidWireGuardEndpointAddress(*ip)) fail(Error::InvalidConfiguration);
            configuration.peer.endpoint.address = *ip;
        } else {
            auto canonical = lower(host);
            if (!isCanonicalWireGuardEndpointHostname(canonical)) fail(Error::InvalidConfiguration);
            configuration.version = WireGuardConfigurationVersionV2;
            configuration.peer.endpointHostname = std::move(canonical);
        }
    }
    const auto parsedPort = number(port, 65535U);
    if (parsedPort == 0U) fail(Error::InvalidConfiguration);
    configuration.peer.endpoint.port = static_cast<std::uint16_t>(parsedPort);
}
void head(std::vector<std::uint8_t>& bytes, const std::uint8_t major, const std::uint64_t value)
{
    const auto initial = static_cast<std::uint8_t>(major << 5U);
    if (value < 24U) bytes.push_back(static_cast<std::uint8_t>(initial | value));
    else {
        const unsigned width = value <= 255U ? 8U : value <= 65535U ? 16U : value <= 4294967295ULL ? 32U : 64U;
        bytes.push_back(static_cast<std::uint8_t>(initial | (width == 8U ? 24U : width == 16U ? 25U : width == 32U ? 26U : 27U)));
        for (unsigned shift = width; shift != 0U; shift -= 8U) bytes.push_back(static_cast<std::uint8_t>(value >> (shift - 8U)));
    }
}
void binary(std::vector<std::uint8_t>& bytes, const std::span<const std::uint8_t> value)
{ head(bytes, 2U, value.size()); bytes.insert(bytes.end(), value.begin(), value.end()); }
void address(std::vector<std::uint8_t>& bytes, const WireGuardIpAddress& value)
{ head(bytes, 0U, static_cast<unsigned>(value.family)); binary(bytes, std::span(value.bytes).first(value.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U)); }
void writePrefix(std::vector<std::uint8_t>& bytes, const WireGuardIpPrefix& value)
{ head(bytes, 4U, 3U); address(bytes, value.address); head(bytes, 0U, value.prefixLength); }
profile::SecretBytes encodeWireGuard(const WireGuardConfiguration& value)
{
    std::vector<std::uint8_t> bytes; const BytesWiper wipe{bytes};
    bytes.reserve(MaximumWireGuardConfigurationBytes);
    head(bytes, 4U, 3U); head(bytes, 0U, value.version);
    const auto& interface = value.interfaceConfiguration;
    head(bytes, 4U, 5U); binary(bytes, interface.privateKey.bytes()); head(bytes, 0U, interface.listenPort);
    head(bytes, 4U, interface.addresses.size()); for (const auto& ip : interface.addresses) writePrefix(bytes, ip);
    head(bytes, 4U, interface.dnsServers.size()); for (const auto& ip : interface.dnsServers) { head(bytes, 4U, 2U); address(bytes, ip); }
    head(bytes, 0U, interface.mtu);
    const auto& peer = value.peer;
    head(bytes, 4U, 5U); binary(bytes, peer.publicKey);
    if (peer.presharedKey) binary(bytes, peer.presharedKey->bytes()); else bytes.push_back(0xf6U);
    if (peer.endpointHostname) {
        head(bytes, 4U, 2U); head(bytes, 3U, peer.endpointHostname->size());
        bytes.insert(bytes.end(), peer.endpointHostname->begin(), peer.endpointHostname->end());
    } else { head(bytes, 4U, 3U); address(bytes, peer.endpoint.address); }
    head(bytes, 0U, peer.endpoint.port);
    head(bytes, 4U, peer.allowedNetworks.size()); for (const auto& ip : peer.allowedNetworks) writePrefix(bytes, ip);
    head(bytes, 0U, peer.persistentKeepaliveSeconds);
    return profile::SecretBytes(std::move(bytes));
}
profile::SecretBytes encodeAmnezia(const profile::SecretBytes& wireGuard, const AmneziaWireGuardObfuscation& obfuscation)
{
    std::vector<std::uint8_t> bytes; const BytesWiper wipe{bytes};
    bytes.reserve(MaximumTypedProtocolConfigurationBytes);
    head(bytes, 4U, 3U); head(bytes, 0U, obfuscation.version); binary(bytes, wireGuard.bytes()); head(bytes, 4U, 11U);
    for (const auto value : {obfuscation.junkPacketCount, obfuscation.junkPacketMinimumSize, obfuscation.junkPacketMaximumSize,
         obfuscation.initiationPadding, obfuscation.responsePadding, obfuscation.cookiePadding, obfuscation.dataPadding}) head(bytes, 0U, value);
    for (const auto value : obfuscation.messageHeaders) head(bytes, 0U, value);
    return profile::SecretBytes(std::move(bytes));
}
PoolWireGuardImportResult parseConf(std::string_view text)
{
    if (text.empty() || text.size() > MaximumWireGuardConfigurationBytes) fail(text.empty() ? Error::InvalidConfiguration : Error::TooLarge);
    if (text.find('\0') != std::string_view::npos) fail(Error::InvalidConfiguration);
    if (text.starts_with("\xef\xbb\xbf")) text.remove_prefix(3U);
    enum class Section { None, Interface, Peer } section{Section::None};
    bool interfaceSeen = false, peerSeen = false, awg = false;
    std::set<std::string> fields;
    WireGuardConfiguration configuration;
    configuration.interfaceConfiguration.mtu = 1420U;
    AmneziaWireGuardObfuscation obfuscation;
    while (!text.empty()) {
        const auto newline = text.find('\n'); auto line = trim(text.substr(0U, newline));
        if (newline == std::string_view::npos) text = {}; else text.remove_prefix(newline + 1U);
        line = trim(line.substr(0U, line.find('#')));
        if (line.empty()) continue;
        if (line.starts_with('[')) {
            const auto name = lower(line);
            if (name == "[interface]") {
                if (interfaceSeen || peerSeen) fail(Error::InvalidSections);
                interfaceSeen = true; section = Section::Interface;
            } else if (name == "[peer]") {
                if (peerSeen) fail(Error::MultiplePeers);
                if (!interfaceSeen) fail(Error::InvalidSections);
                peerSeen = true; section = Section::Peer;
            } else fail(Error::InvalidSections);
            continue;
        }
        const auto equal = line.find('=');
        if (equal == std::string_view::npos || section == Section::None) fail(Error::InvalidConfiguration);
        const auto name = lower(trim(line.substr(0U, equal))); const auto value = trim(line.substr(equal + 1U));
        if (name == "preup" || name == "postup" || name == "predown" || name == "postdown") fail(Error::CommandsForbidden);
        if (name == "table") fail(Error::TableForbidden);
        if (name == "saveconfig") fail(Error::SaveConfigForbidden);
        if (name == "fwmark") fail(Error::FwMarkForbidden);
        if (name == "i1" || name == "i2" || name == "i3" || name == "i4" || name == "i5" ||
            name == "headerprotectionkey" || name == "contentpaddingaddition" || name == "rekeyaftertime" ||
            name == "rekeytimeout" || name == "rejectaftertime" || name == "keepalivetimeout" || name == "maxhandshakeattempts" ||
            name == "randomtrailers" || name == "disablecookies") fail(Error::UnsupportedAmneziaField);
        if (name.empty() || value.empty()) fail(Error::InvalidConfiguration);
        if (!fields.insert(name).second) fail(Error::DuplicateField);
        if (section == Section::Interface && name == "privatekey") {
            std::array<std::uint8_t, 32U> decoded{}; const KeyWiper wipe{decoded};
            if (!decodeKey(value, decoded)) fail(Error::InvalidConfiguration);
            configuration.interfaceConfiguration.privateKey = profile::SecretBytes(std::vector<std::uint8_t>(decoded.begin(), decoded.end()));
        } else if (section == Section::Interface && name == "address") {
            commaList(value, MaximumWireGuardInterfaceAddresses, [&](const auto item) {
                const auto ip = prefix(item); if (!isValidWireGuardUnicastAddress(ip.address)) fail(Error::InvalidConfiguration);
                uniqueAdd(configuration.interfaceConfiguration.addresses, ip);
            });
        } else if (section == Section::Interface && name == "dns") {
            commaList(value, MaximumWireGuardDnsServers, [&](const auto item) {
                const auto ip = ipAddress(item); if (!ip || !isValidWireGuardUnicastAddress(*ip)) fail(Error::InvalidConfiguration);
                uniqueAdd(configuration.interfaceConfiguration.dnsServers, *ip);
            });
        } else if (section == Section::Interface && name == "mtu") {
            const auto mtu = number(value, 9000U); if (mtu < 1280U) fail(Error::InvalidConfiguration);
            configuration.interfaceConfiguration.mtu = static_cast<std::uint16_t>(mtu);
        } else if (section == Section::Interface && name == "listenport") {
            // Saved clients do not allocate a fixed inbound listener. Exports
            // often carry the client's local port; it is validated and dropped,
            // and the agent keeps its required ephemeral port.
            (void)number(value, 65535U);
        } else if (section == Section::Peer && name == "publickey") {
            if (!decodeKey(value, configuration.peer.publicKey)) fail(Error::InvalidConfiguration);
        } else if (section == Section::Peer && name == "presharedkey") {
            std::array<std::uint8_t, 32U> decoded{}; const KeyWiper wipe{decoded};
            if (!decodeKey(value, decoded)) fail(Error::InvalidConfiguration);
            configuration.peer.presharedKey.emplace(std::vector<std::uint8_t>(decoded.begin(), decoded.end()));
        } else if (section == Section::Peer && name == "endpoint") parseEndpoint(configuration, value);
        else if (section == Section::Peer && name == "allowedips") {
            commaList(value, MaximumWireGuardAllowedNetworks, [&](const auto item) { uniqueAdd(configuration.peer.allowedNetworks, prefix(item)); });
        } else if (section == Section::Peer && name == "persistentkeepalive") {
            configuration.peer.persistentKeepaliveSeconds = static_cast<std::uint16_t>(number(value, 65535U));
        } else if (section == Section::Interface &&
            (name == "jc" || name == "jmin" || name == "jmax" || name == "s1" || name == "s2" || name == "s3" || name == "s4" ||
             name == "h1" || name == "h2" || name == "h3" || name == "h4")) {
            awg = true;
            if (name.front() == 'h' && value.find('-') != std::string_view::npos) fail(Error::UnsupportedAmneziaField);
            const auto parsed = number(value, (std::numeric_limits<std::uint32_t>::max)(), Error::InvalidAmneziaParameters);
            if (name == "jc") obfuscation.junkPacketCount = parsed;
            else if (name == "jmin") obfuscation.junkPacketMinimumSize = parsed;
            else if (name == "jmax") obfuscation.junkPacketMaximumSize = parsed;
            else if (name == "s1") obfuscation.initiationPadding = parsed;
            else if (name == "s2") obfuscation.responsePadding = parsed;
            else if (name == "s3") { obfuscation.cookiePadding = parsed; obfuscation.version = AmneziaWireGuardConfigurationVersionV2; }
            else if (name == "s4") { obfuscation.dataPadding = parsed; obfuscation.version = AmneziaWireGuardConfigurationVersionV2; }
            else obfuscation.messageHeaders[static_cast<std::size_t>(name[1U] - '1')] = parsed;
        } else fail(Error::UnknownField);
    }
    if (!interfaceSeen || !peerSeen) fail(Error::InvalidSections);
    for (const auto* field : {"privatekey", "address", "publickey", "endpoint", "allowedips"}) if (!fields.contains(field)) fail(Error::InvalidConfiguration);
    if (!fields.contains("dns")) fail(Error::DnsRequired);
    // "AllowedIPs = 0.0.0.0/0" alone is the usual export of a server without
    // IPv6. Route ::/0 into the tunnel as well, like our own WG profiles do:
    // IPv6 then cannot bypass it (with no IPv6 address it is dropped there).
    if (configuration.peer.allowedNetworks.size() == 1U &&
        wireGuardConfigurationHasDefaultRoute(configuration, WireGuardAddressFamily::Ipv4))
        uniqueAdd(configuration.peer.allowedNetworks, prefix("::/0"));
    if (configuration.peer.allowedNetworks.size() != 2U ||
        !wireGuardConfigurationHasDefaultRoute(configuration, WireGuardAddressFamily::Ipv4) ||
        !wireGuardConfigurationHasDefaultRoute(configuration, WireGuardAddressFamily::Ipv6)) fail(Error::SplitRoutesUnsupported);
    if (awg) {
        for (const auto* field : {"jc", "jmin", "jmax", "s1", "s2", "h1", "h2", "h3", "h4"})
            if (!fields.contains(field)) fail(Error::InvalidAmneziaParameters);
        if (!isValidAmneziaWireGuardObfuscation(obfuscation)) fail(Error::InvalidAmneziaParameters);
    }
    auto encoded = encodeWireGuard(configuration);
    if (awg) encoded = encodeAmnezia(encoded, obfuscation);
    AgentProfileCandidate candidate; candidate.protocol = awg ? "amneziawg" : "wg_adaptive";
    candidate.transport = profile::CandidateTransport::Udp;
    candidate.probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    if (!validateProtocolConfiguration(candidate, encoded).validated()) fail(Error::InvalidConfiguration);
    return {.key = ImportedPoolWireGuardKey{.protocol = candidate.protocol,
        .label = awg ? "AmneziaWG" : "WireGuard", .configuration = std::move(encoded)}};
}

// The bounded JSON reader keeps every string, including ignored administrator
// credentials, in wiping storage. Error handling never formats source tokens.
struct JsonNode {
    enum class Kind { Object, Array, String, Number, Other } kind{Kind::Other};
    profile::SecretBytes name, value;
    std::vector<std::unique_ptr<JsonNode>> children;
};
// Wipe retired allocations as well as final tokens, including failed parses.
// The token vector has no small-string storage that can retain old fragments.
template<typename T>
struct WipingAllocator {
    using value_type = T;
    WipingAllocator() noexcept = default;
    template<typename U> WipingAllocator(const WipingAllocator<U>&) noexcept {}
    [[nodiscard]] T* allocate(const std::size_t count) { return std::allocator<T>{}.allocate(count); }
    void deallocate(T* pointer, const std::size_t count) noexcept {
        profile::secureWipe({reinterpret_cast<std::uint8_t*>(pointer), count * sizeof(T)});
        std::allocator<T>{}.deallocate(pointer, count);
    }
    template<typename U> bool operator==(const WipingAllocator<U>&) const noexcept { return true; }
};
using JsonToken = std::vector<char, WipingAllocator<char>>;
std::string_view view(const profile::SecretBytes& bytes)
{ return {reinterpret_cast<const char*>(bytes.bytes().data()), bytes.size()}; }
profile::SecretBytes secret(const std::string_view text)
{ return profile::SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end())); }
class JsonReader final {
public:
    explicit JsonReader(const std::string_view text) : text_(text) {}
    std::unique_ptr<JsonNode> read() {
        auto root = value(0U); whitespace();
        if (position_ != text_.size()) fail(Error::InvalidVpnPayload);
        return root;
    }
private:
    std::string_view text_;
    std::size_t position_{0U}, nodes_{0U};
    void whitespace() {
        while (position_ < text_.size() && (text_[position_] == ' ' || text_[position_] == '\t' || text_[position_] == '\r' || text_[position_] == '\n')) ++position_;
    }
    bool take(const char c) {
        whitespace();
        if (position_ == text_.size() || text_[position_] != c) return false;
        ++position_; return true;
    }
    void require(const char c) { if (!take(c)) fail(Error::InvalidVpnPayload); }
    std::uint32_t hex4() {
        if (text_.size() - position_ < 4U) fail(Error::InvalidVpnPayload);
        std::uint32_t value = 0U;
        for (unsigned i = 0U; i < 4U; ++i) {
            const char c = text_[position_++];
            const int digit = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
            if (digit < 0) fail(Error::InvalidVpnPayload);
            value = (value << 4U) | static_cast<std::uint32_t>(digit);
        }
        return value;
    }
    static void appendUnicode(JsonToken& result, const std::uint32_t code) {
        if (code <= 0x7fU) result.push_back(static_cast<char>(code));
        else if (code <= 0x7ffU) {
            result.push_back(static_cast<char>(0xc0U | (code >> 6U))); result.push_back(static_cast<char>(0x80U | (code & 63U)));
        } else if (code <= 0xffffU) {
            result.push_back(static_cast<char>(0xe0U | (code >> 12U))); result.push_back(static_cast<char>(0x80U | ((code >> 6U) & 63U))); result.push_back(static_cast<char>(0x80U | (code & 63U)));
        } else {
            result.push_back(static_cast<char>(0xf0U | (code >> 18U))); result.push_back(static_cast<char>(0x80U | ((code >> 12U) & 63U)));
            result.push_back(static_cast<char>(0x80U | ((code >> 6U) & 63U))); result.push_back(static_cast<char>(0x80U | (code & 63U)));
        }
    }
    profile::SecretBytes quoted() {
        require('"'); JsonToken result; const StringWiper wipe{result};
        while (position_ < text_.size()) {
            const auto c = static_cast<std::uint8_t>(text_[position_++]);
            if (c == '"') return secret({result.data(), result.size()});
            if (c < 0x20U) fail(Error::InvalidVpnPayload);
            if (c == '\\') {
                if (position_ == text_.size()) fail(Error::InvalidVpnPayload);
                const char escaped = text_[position_++];
                if (escaped == '"' || escaped == '\\' || escaped == '/') result.push_back(escaped);
                else if (escaped == 'b') result.push_back('\b');
                else if (escaped == 'f') result.push_back('\f');
                else if (escaped == 'n') result.push_back('\n');
                else if (escaped == 'r') result.push_back('\r');
                else if (escaped == 't') result.push_back('\t');
                else if (escaped == 'u') {
                    auto code = hex4();
                    if (code >= 0xd800U && code <= 0xdbffU) {
                        if (text_.size() - position_ < 2U || text_[position_++] != '\\' || text_[position_++] != 'u') fail(Error::InvalidVpnPayload);
                        const auto low = hex4(); if (low < 0xdc00U || low > 0xdfffU) fail(Error::InvalidVpnPayload);
                        code = 0x10000U + ((code - 0xd800U) << 10U) + low - 0xdc00U;
                    } else if (code >= 0xdc00U && code <= 0xdfffU) fail(Error::InvalidVpnPayload);
                    appendUnicode(result, code);
                } else fail(Error::InvalidVpnPayload);
            } else if (c < 0x80U) result.push_back(static_cast<char>(c));
            else {
                unsigned count = 0U; std::uint32_t code = 0U, minimum = 0U;
                if (c >= 0xc2U && c <= 0xdfU) { count = 1U; code = c & 31U; minimum = 0x80U; }
                else if (c >= 0xe0U && c <= 0xefU) { count = 2U; code = c & 15U; minimum = 0x800U; }
                else if (c >= 0xf0U && c <= 0xf4U) { count = 3U; code = c & 7U; minimum = 0x10000U; }
                else fail(Error::InvalidVpnPayload);
                for (unsigned i = 0U; i < count; ++i) {
                    if (position_ == text_.size()) fail(Error::InvalidVpnPayload);
                    const auto continuation = static_cast<std::uint8_t>(text_[position_++]);
                    if ((continuation & 0xc0U) != 0x80U) fail(Error::InvalidVpnPayload);
                    code = (code << 6U) | (continuation & 63U);
                }
                if (code < minimum || code > 0x10ffffU || (code >= 0xd800U && code <= 0xdfffU)) fail(Error::InvalidVpnPayload);
                appendUnicode(result, code);
            }
        }
        fail(Error::InvalidVpnPayload);
    }
    std::unique_ptr<JsonNode> value(const std::size_t depth) {
        if (depth > 16U || ++nodes_ > 4096U) fail(Error::InvalidVpnPayload);
        whitespace(); if (position_ == text_.size()) fail(Error::InvalidVpnPayload);
        auto node = std::make_unique<JsonNode>();
        const char initial = text_[position_];
        if (initial == '{' || initial == '[') {
            ++position_; const bool object = initial == '{'; node->kind = object ? JsonNode::Kind::Object : JsonNode::Kind::Array;
            const char closing = object ? '}' : ']';
            if (!take(closing)) for (;;) {
                profile::SecretBytes name;
                if (object) {
                    name = quoted(); require(':');
                    for (const auto& child : node->children) if (view(child->name) == view(name)) fail(Error::InvalidVpnPayload);
                }
                auto child = value(depth + 1U); child->name = std::move(name); node->children.push_back(std::move(child));
                if (take(closing)) break;
                require(',');
            }
        } else if (initial == '"') { node->kind = JsonNode::Kind::String; node->value = quoted(); }
        else if (initial == 'n' || initial == 't' || initial == 'f') {
            const std::string_view literal = initial == 'n' ? "null" : initial == 't' ? "true" : "false";
            if (text_.substr(position_, literal.size()) != literal) fail(Error::InvalidVpnPayload);
            position_ += literal.size();
        } else {
            const auto start = position_;
            if (text_[position_] == '-') ++position_;
            if (position_ == text_.size()) fail(Error::InvalidVpnPayload);
            if (text_[position_] == '0') ++position_;
            else {
                if (text_[position_] < '1' || text_[position_] > '9') fail(Error::InvalidVpnPayload);
                while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') ++position_;
            }
            if (position_ < text_.size() && text_[position_] == '.') {
                ++position_; const auto digits = position_;
                while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') ++position_;
                if (position_ == digits) fail(Error::InvalidVpnPayload);
            }
            if (position_ < text_.size() && (text_[position_] == 'e' || text_[position_] == 'E')) {
                ++position_;
                if (position_ < text_.size() && (text_[position_] == '+' || text_[position_] == '-')) ++position_;
                const auto digits = position_;
                while (position_ < text_.size() && text_[position_] >= '0' && text_[position_] <= '9') ++position_;
                if (position_ == digits) fail(Error::InvalidVpnPayload);
            }
            node->kind = JsonNode::Kind::Number; node->value = secret(text_.substr(start, position_ - start));
        }
        return node;
    }
};
std::unique_ptr<JsonNode> json(const std::string_view text)
{
    if (text.empty() || text.size() > MaximumPoolWireGuardImportBytes) fail(Error::InvalidVpnPayload);
    return JsonReader(text).read();
}
const JsonNode* member(const JsonNode& object, const std::string_view name)
{
    if (object.kind != JsonNode::Kind::Object) return nullptr;
    for (const auto& child : object.children) if (view(child->name) == name) return child.get();
    return nullptr;
}
std::vector<std::uint8_t> decodeBase64Url(std::string_view text)
{
    if (text.empty() || text.size() > MaximumPoolWireGuardImportBytes || text.size() % 4U == 1U) fail(Error::InvalidVpnPayload);
    std::size_t padding = 0U;
    while (text.ends_with('=')) { ++padding; text.remove_suffix(1U); }
    if (padding > 2U || (padding != 0U && (text.size() + padding) % 4U != 0U)) fail(Error::InvalidVpnPayload);
    std::vector<std::uint8_t> output; const BytesWiper wipe{output}; output.reserve((text.size() * 3U) / 4U);
    std::uint32_t accumulator = 0U; unsigned bits = 0U;
    for (const char c : text) {
        const int digit = c >= 'A' && c <= 'Z' ? c - 'A' : c >= 'a' && c <= 'z' ? c - 'a' + 26 :
            c >= '0' && c <= '9' ? c - '0' + 52 : c == '-' ? 62 : c == '_' ? 63 : -1;
        if (digit < 0) fail(Error::InvalidVpnPayload);
        accumulator = (accumulator << 6U) | static_cast<std::uint32_t>(digit); bits += 6U;
        if (bits >= 8U) { bits -= 8U; output.push_back(static_cast<std::uint8_t>(accumulator >> bits)); }
        accumulator &= (1U << bits) - 1U;
    }
    if (bits >= 6U || accumulator != 0U || (padding != 0U && padding != (4U - text.size() % 4U) % 4U)) fail(Error::InvalidVpnPayload);
    auto result = std::move(output);
    return result;
}
// zlib's sliding window also contains private JSON. Its custom allocator
// wipes internal buffers before releasing them on success and every failure.
struct alignas(std::max_align_t) ZlibAllocation { std::size_t bytes; };
voidpf wipingZlibAllocate(voidpf, const uInt items, const uInt size)
{
    if (size != 0U && items > ((std::numeric_limits<std::size_t>::max)() - sizeof(ZlibAllocation)) / size) return nullptr;
    const auto bytes = static_cast<std::size_t>(items) * size;
    auto* allocation = static_cast<ZlibAllocation*>(std::calloc(1U, sizeof(ZlibAllocation) + bytes));
    if (!allocation) return nullptr;
    allocation->bytes = bytes;
    return allocation + 1;
}
void wipingZlibFree(voidpf, voidpf pointer)
{
    if (!pointer) return;
    auto* allocation = static_cast<ZlibAllocation*>(pointer) - 1;
    const auto bytes = allocation->bytes;
    profile::secureWipe({reinterpret_cast<std::uint8_t*>(allocation), sizeof(ZlibAllocation) + bytes});
    std::free(allocation);
}
PoolWireGuardImportResult parseVpnConfiguration(const JsonNode& root, const JsonNode& protocol,
    const JsonNode& config, const JsonNode* metadata)
{
    static constexpr std::array<std::string_view, 11U> awgFields{"Jc", "Jmin", "Jmax", "S1", "S2", "S3", "S4", "H1", "H2", "H3", "H4"};
    static constexpr std::array<std::string_view, 14U> unsupportedAwgFields{
        "I1", "I2", "I3", "I4", "I5", "HeaderProtectionKey", "ContentPaddingAddition", "RekeyAfterTime", "RekeyTimeout",
        "RejectAfterTime", "KeepaliveTimeout", "MaxHandshakeAttempts", "RandomTrailers", "DisableCookies"};
    // WireGuardClientConfig::toJson and WireGuard/AwgServerConfig::toJson.
    // Unknown protocol settings cannot disappear just because a parallel
    // native config string happens to be runnable. Root server metadata is
    // ignored without granting any SSH/administration authority.
    static constexpr std::array<std::string_view, 24U> metadataFields{
        "config", "last_config", "hostName", "port", "client_ip", "client_priv_key", "client_pub_key", "server_pub_key", "psk_key", "clientId",
        "allowed_ips", "persistent_keep_alive", "mtu", "isObfuscationEnabled", "transport_proto", "subnet_address", "subnet_mask", "subnet_cidr",
        "isThirdPartyConfig", "protocol_version", "clientName", "creationDate", "description", "name"};
    std::array<std::optional<std::uint32_t>, 11U> metadataAwg{}, explicitAwg{};
    std::optional<std::uint32_t> metadataKeepalive;
    for (const auto* object : {&protocol, metadata}) {
        if (!object) continue;
        for (const auto& field : object->children) {
            const auto name = view(field->name);
            if (std::ranges::find(metadataFields, name) == metadataFields.end() && std::ranges::find(awgFields, name) == awgFields.end() &&
                std::ranges::find(unsupportedAwgFields, name) == unsupportedAwgFields.end()) fail(Error::UnknownField);
        }
        if (const auto* version = member(*object, "protocol_version")) {
            const auto value = view(version->value);
            if ((version->kind != JsonNode::Kind::String && version->kind != JsonNode::Kind::Number) ||
                (value != "1" && value != "1.0" && value != "2" && value != "2.0" && !value.empty())) fail(Error::UnsupportedAmneziaField);
        }
        if (const auto* transport = member(*object, "transport_proto"); transport &&
            (transport->kind != JsonNode::Kind::String || view(transport->value) != "udp")) fail(Error::InvalidVpnPayload);
        if (const auto* routes = member(*object, "allowed_ips")) {
            if (routes->kind != JsonNode::Kind::Array || routes->children.empty() || routes->children.size() > 2U)
                fail(Error::SplitRoutesUnsupported);
            bool ipv4 = false, ipv6 = false;
            for (const auto& route : routes->children) {
                if (route->kind != JsonNode::Kind::String) fail(Error::SplitRoutesUnsupported);
                const auto value = trim(view(route->value));
                if (value == "0.0.0.0/0" && !ipv4) ipv4 = true;
                else if (value == "::/0" && !ipv6) ipv6 = true;
                else fail(Error::SplitRoutesUnsupported);
            }
            // IPv4-only is admitted: the configuration gains ::/0 when parsed.
            if (!ipv4) fail(Error::SplitRoutesUnsupported);
        }
        if (const auto* keepalive = member(*object, "persistent_keep_alive")) {
            if (keepalive->kind != JsonNode::Kind::String && keepalive->kind != JsonNode::Kind::Number) fail(Error::InvalidVpnPayload);
            const auto value = number(view(keepalive->value), 65535U, Error::InvalidVpnPayload);
            if (metadataKeepalive && *metadataKeepalive != value) fail(Error::InvalidVpnPayload);
            metadataKeepalive = value;
        }
        for (const auto name : unsupportedAwgFields) {
            if (const auto* field = member(*object, name); field &&
                !(field->kind == JsonNode::Kind::String && field->value.size() == 0U)) fail(Error::UnsupportedAmneziaField);
        }
        for (std::size_t i = 0U; i < awgFields.size(); ++i) {
            const auto* field = member(*object, awgFields[i]);
            if (!field || (field->kind == JsonNode::Kind::String && field->value.size() == 0U)) continue;
            if (field->kind != JsonNode::Kind::String && field->kind != JsonNode::Kind::Number) fail(Error::InvalidAmneziaParameters);
            if (awgFields[i].front() == 'H' && view(field->value).find('-') != std::string_view::npos) fail(Error::UnsupportedAmneziaField);
            const auto parsed = number(view(field->value), (std::numeric_limits<std::uint32_t>::max)(), Error::InvalidAmneziaParameters);
            if (metadataAwg[i] && *metadataAwg[i] != parsed) fail(Error::InvalidAmneziaParameters);
            metadataAwg[i] = parsed;
        }
    }
    std::optional<std::uint32_t> metadataMtu;
    for (const auto* object : {&protocol, metadata}) {
        if (object) if (const auto* mtu = member(*object, "mtu")) {
            if (mtu->kind != JsonNode::Kind::String && mtu->kind != JsonNode::Kind::Number) fail(Error::InvalidVpnPayload);
            const auto value = number(view(mtu->value), 9000U, Error::InvalidVpnPayload);
            if (value < 1280U || (metadataMtu && *metadataMtu != value)) fail(Error::InvalidVpnPayload);
            metadataMtu = value;
        }
    }
    auto input = view(config.value);
    if (input.size() > MaximumWireGuardConfigurationBytes) fail(Error::TooLarge);
    bool explicitMtu = false, explicitKeepalive = false;
    auto scan = input;
    while (!scan.empty()) {
        const auto newline = scan.find('\n'); auto line = trim(scan.substr(0U, newline));
        if (newline == std::string_view::npos) scan = {}; else scan.remove_prefix(newline + 1U);
        line = trim(line.substr(0U, line.find('#')));
        const auto equal = line.find('=');
        if (equal != std::string_view::npos) {
            const auto name = trim(line.substr(0U, equal));
            for (std::size_t i = 0U; i < awgFields.size(); ++i) if (lower(name) == lower(awgFields[i])) {
                const auto value = trim(line.substr(equal + 1U));
                if (awgFields[i].front() == 'H' && value.find('-') != std::string_view::npos) fail(Error::UnsupportedAmneziaField);
                explicitAwg[i] = number(value, (std::numeric_limits<std::uint32_t>::max)(), Error::InvalidAmneziaParameters);
                if (metadataAwg[i] && *metadataAwg[i] != *explicitAwg[i]) fail(Error::InvalidAmneziaParameters);
            }
        }
        if (equal != std::string_view::npos && lower(trim(line.substr(0U, equal))) == "mtu") {
            explicitMtu = true;
            if (metadataMtu && number(trim(line.substr(equal + 1U)), 9000U, Error::InvalidVpnPayload) != *metadataMtu) fail(Error::InvalidVpnPayload);
        }
        if (equal != std::string_view::npos && lower(trim(line.substr(0U, equal))) == "persistentkeepalive") {
            explicitKeepalive = true;
            if (metadataKeepalive && number(trim(line.substr(equal + 1U)), 65535U, Error::InvalidVpnPayload) != *metadataKeepalive) fail(Error::InvalidVpnPayload);
        }
    }
    std::vector<std::uint8_t> materialized; const BytesWiper wipe{materialized};
    materialized.reserve(MaximumWireGuardConfigurationBytes);
    const auto append = [&](const std::string_view value) {
        if (value.size() > MaximumWireGuardConfigurationBytes - materialized.size()) fail(Error::TooLarge);
        materialized.insert(materialized.end(), value.begin(), value.end());
    };
    const auto dns = [&](const std::string_view name) -> std::string_view {
        const auto* value = member(root, name);
        if (!value || value->kind != JsonNode::Kind::String) fail(Error::InvalidVpnPayload);
        const auto ip = ipAddress(view(value->value));
        if (!ip || !isValidWireGuardUnicastAddress(*ip)) fail(Error::InvalidVpnPayload);
        return view(value->value);
    };
    const auto appendNumber = [&](const std::string_view name, const std::uint32_t value) {
        append(name); append(" = ");
        std::array<char, 12U> buffer{}; const auto converted = std::to_chars(buffer.data(), buffer.data() + buffer.size(), value);
        append({buffer.data(), static_cast<std::size_t>(converted.ptr - buffer.data())}); append("\n");
    };
    while (!input.empty()) {
        const auto newline = input.find('\n'); const auto raw = input.substr(0U, newline);
        if (newline == std::string_view::npos) input = {}; else input.remove_prefix(newline + 1U);
        auto line = trim(raw); line = trim(line.substr(0U, line.find('#')));
        const bool peerHeader = line.starts_with('[') && lower(line) == "[peer]";
        if (peerHeader) {
            if (metadataMtu && !explicitMtu) appendNumber("MTU", *metadataMtu);
            for (std::size_t i = 0U; i < awgFields.size(); ++i)
                if (metadataAwg[i] && !explicitAwg[i]) appendNumber(awgFields[i], *metadataAwg[i]);
        }
        const auto equal = line.find('=');
        if (equal != std::string_view::npos && lower(trim(line.substr(0U, equal))) == "dns") {
            append("DNS = "); bool first = true;
            commaList(trim(line.substr(equal + 1U)), MaximumWireGuardDnsServers, [&](const auto token) {
                if (!first) append(", "); first = false;
                if (token == "$PRIMARY_DNS") append(dns("dns1"));
                else if (token == "$SECONDARY_DNS") append(dns("dns2"));
                else append(token);
            });
        } else append(raw);
        append("\n");
        if (peerHeader && metadataKeepalive && !explicitKeepalive) appendNumber("PersistentKeepalive", *metadataKeepalive);
    }
    return parseConf({reinterpret_cast<const char*>(materialized.data()), materialized.size()});
}
PoolWireGuardImportResult parseVpn(const std::string_view text)
{
    auto compressed = decodeBase64Url(text); const BytesWiper wipeCompressed{compressed};
    if (compressed.size() < 6U) fail(Error::InvalidVpnPayload);
    const std::uint32_t length = (static_cast<std::uint32_t>(compressed[0]) << 24U) |
        (static_cast<std::uint32_t>(compressed[1]) << 16U) | (static_cast<std::uint32_t>(compressed[2]) << 8U) | compressed[3];
    if (length == 0U || length > MaximumPoolWireGuardImportBytes) fail(Error::InvalidVpnPayload);
    std::vector<std::uint8_t> decompressed(length); const BytesWiper wipeDecompressed{decompressed};
    z_stream stream{}; stream.zalloc = wipingZlibAllocate; stream.zfree = wipingZlibFree;
    if (inflateInit(&stream) != Z_OK) fail(Error::InvalidVpnPayload);
    struct InflaterWiper { z_stream& stream; ~InflaterWiper() { inflateEnd(&stream); } } wipeInflater{stream};
    stream.next_in = compressed.data() + 4U; stream.avail_in = static_cast<uInt>(compressed.size() - 4U);
    stream.next_out = decompressed.data(); stream.avail_out = static_cast<uInt>(decompressed.size());
    if (inflate(&stream, Z_FINISH) != Z_STREAM_END || stream.total_out != length || stream.avail_in != 0U) fail(Error::InvalidVpnPayload);
    auto root = json({reinterpret_cast<const char*>(decompressed.data()), decompressed.size()});
    const auto* containers = member(*root, "containers");
    if (!containers || containers->kind != JsonNode::Kind::Array || containers->children.empty()) fail(Error::UnsupportedVpnContainer);
    if (containers->children.size() != 1U) fail(Error::MultipleVpnConfigurations);
    const auto& container = *containers->children.front(); const auto* type = member(container, "container");
    if (!type || type->kind != JsonNode::Kind::String) fail(Error::UnsupportedVpnContainer);
    const auto name = view(type->value);
    const bool awg = name == "amnezia-awg" || name == "amnezia-awg2";
    if (!awg && name != "amnezia-wireguard") fail(Error::UnsupportedVpnContainer);
    const auto* protocol = member(container, awg ? "awg" : "wireguard");
    if (!protocol || protocol->kind != JsonNode::Kind::Object) fail(Error::InvalidVpnPayload);
    const auto* config = member(*protocol, "config");
    if (config && member(*protocol, "last_config")) fail(Error::InvalidVpnPayload);
    const JsonNode* metadata = nullptr;
    std::unique_ptr<JsonNode> inner;
    if (!config) {
        const auto* last = member(*protocol, "last_config");
        if (!last) fail(Error::InvalidVpnPayload);
        if (last->kind == JsonNode::Kind::Object) { metadata = last; config = member(*last, "config"); }
        else if (last->kind == JsonNode::Kind::String) {
            if (trim(view(last->value)).starts_with('[')) config = last;
            else { inner = json(view(last->value)); metadata = inner.get(); config = member(*inner, "config"); }
        }
    }
    if (!config || config->kind != JsonNode::Kind::String) fail(Error::InvalidVpnPayload);
    auto result = parseVpnConfiguration(*root, *protocol, *config, metadata);
    if (!result.key || (result.key->protocol == "amneziawg") != awg) fail(Error::InvalidVpnPayload);
    return result;
}
} // namespace

PoolWireGuardImportResult parsePoolWireGuardImport(std::string_view text) noexcept
{
    try {
        if (text.size() > MaximumPoolWireGuardImportBytes) return {.error = Error::TooLarge};
        text = trim(text);
        if (text.starts_with("vpn://")) return parseVpn(text.substr(6U));
        return parseConf(text);
    } catch (const Failure& failure) { return {.error = failure.error}; }
    catch (...) { return {.error = Error::InvalidConfiguration}; }
}

std::string_view poolWireGuardImportErrorCode(const PoolWireGuardImportError error) noexcept
{
    switch (error) {
    case Error::None: return "none";
    case Error::InvalidConfiguration: return "wg_invalid_config";
    case Error::TooLarge: return "wg_too_large";
    case Error::InvalidSections: return "wg_sections";
    case Error::MultiplePeers: return "wg_multiple_peers";
    case Error::CommandsForbidden: return "wg_commands_forbidden";
    case Error::TableForbidden: return "wg_table_forbidden";
    case Error::SaveConfigForbidden: return "wg_save_config_forbidden";
    case Error::FwMarkForbidden: return "wg_fwmark_forbidden";
    case Error::UnknownField: return "wg_unknown_field";
    case Error::DuplicateField: return "wg_duplicate_field";
    case Error::SplitRoutesUnsupported: return "wg_split_routes_unsupported";
    case Error::DnsRequired: return "wg_dns_required";
    case Error::UnsupportedAmneziaField: return "awg_unsupported_field";
    case Error::InvalidAmneziaParameters: return "awg_invalid_parameters";
    case Error::InvalidVpnPayload: return "vpn_invalid_payload";
    case Error::UnsupportedVpnContainer: return "vpn_unsupported_container";
    case Error::MultipleVpnConfigurations: return "vpn_multiple_configs";
    }
    return "wg_invalid_config";
}
} // namespace devour::client
