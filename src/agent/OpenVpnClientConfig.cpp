#include "agent/OpenVpnClientConfig.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {
namespace {

void append(std::vector<std::uint8_t>& output,
            const std::string_view value)
{
    output.insert(output.end(), value.begin(), value.end());
}

void appendUnsigned(std::vector<std::uint8_t>& output,
                    const std::uint64_t value,
                    const int base = 10)
{
    std::array<char, 32U> buffer{};
    const auto converted = std::to_chars(
        buffer.data(), buffer.data() + buffer.size(), value, base);
    if (converted.ec != std::errc{}) {
        throw std::invalid_argument("unable to render OpenVPN numeric field");
    }
    output.insert(output.end(), buffer.data(), converted.ptr);
}

void appendIp(std::vector<std::uint8_t>& output,
              const WireGuardIpAddress& address)
{
    if (address.family == WireGuardAddressFamily::Ipv4) {
        for (std::size_t index = 0U; index < 4U; ++index) {
            if (index != 0U) {
                output.push_back('.');
            }
            appendUnsigned(output, address.bytes[index]);
        }
        return;
    }
    if (address.family != WireGuardAddressFamily::Ipv6) {
        throw std::invalid_argument("invalid OpenVPN endpoint family");
    }
    // A full representation is deliberate: it is deterministic and accepted
    // by OpenVPN for both `remote` and `route-ipv6` operands.
    for (std::size_t group = 0U; group < 8U; ++group) {
        if (group != 0U) {
            output.push_back(':');
        }
        const std::uint16_t value = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(address.bytes[group * 2U]) << 8U) |
            address.bytes[(group * 2U) + 1U]);
        appendUnsigned(output, value, 16);
    }
}

void appendSecret(std::vector<std::uint8_t>& output,
                  const profile::SecretBytes& value)
{
    output.insert(output.end(), value.bytes().begin(), value.bytes().end());
    if (!value.bytes().empty() && value.bytes().back() != '\n') {
        output.push_back('\n');
    }
}

[[nodiscard]] bool printableCredential(
    const profile::SecretBytes& value) noexcept
{
    for (const std::uint8_t byte : value.bytes()) {
        if (byte < 0x20U || byte > 0x7eU || byte == '<' || byte == '>') {
            return false;
        }
    }
    return value.size() > 0U;
}

[[nodiscard]] bool safeAlias(const std::string_view alias) noexcept
{
    return !alias.empty() && alias.size() <= 63U && std::ranges::all_of(alias, [](const char character) {
        return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') || character == '_' || character == '-';
    });
}

[[nodiscard]] bool safeInline(const profile::SecretBytes& value) noexcept
{
    return value.size() > 0U && value.size() <= 32U * 1024U && std::ranges::all_of(value.bytes(), [](std::uint8_t byte) {
        return ((byte >= 32U && byte <= 126U) || byte == '\n' || byte == '\r' || byte == '\t') && byte != '<' && byte != '>';
    });
}

[[nodiscard]] bool staticControlKey(const profile::SecretBytes& value) noexcept
{
    if (!safeInline(value)) return false;
    std::string_view text(reinterpret_cast<const char*>(value.bytes().data()), value.size());
    bool begun = false, ended = false;
    std::size_t digits = 0U;
    while (!text.empty()) {
        const auto newline = text.find('\n');
        auto line = text.substr(0, newline);
        text = newline == std::string_view::npos ? std::string_view{} : text.substr(newline + 1U);
        const auto begin = line.find_first_not_of(" \t\r");
        if (begin == std::string_view::npos) continue;
        line = line.substr(begin, line.find_last_not_of(" \t\r") - begin + 1U);
        if (line.starts_with('#')) continue;
        if (!begun) { if (line != "-----BEGIN OpenVPN Static key V1-----") return false; begun = true; }
        else if (line == "-----END OpenVPN Static key V1-----") { if (ended) return false; ended = true; }
        else {
            if (ended || line.size() > 128U) return false;
            for (const char character : line) {
                if (!((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f') ||
                    (character >= 'A' && character <= 'F'))) return false;
                ++digits;
            }
        }
    }
    return begun && ended && digits == 512U;
}

} // namespace

bool isSafeOpenVpnServerName(const std::string_view name) noexcept
{
    return !name.empty() && name.size() <= MaximumWireGuardEndpointHostnameBytes &&
        std::ranges::all_of(name, [](const char character) {
            return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9') || character == '_' || character == '-' || character == '.';
        });
}

profile::SecretBytes renderOpenVpnClientConfigurationForPlatform(
    const OpenVpnConfiguration& configuration,
    const OpenVpnClientPlatform platform,
    const std::string_view windowsAlias,
    const bool windowsEndpointRoute,
    const std::optional<WireGuardIpAddress> windowsLocalAddress,
    const WindowsOpenVpnDriver windowsDriver)
{
    const auto* local = configuration.localImportPolicy ? &*configuration.localImportPolicy : nullptr;
    const bool legacyCipher = local && local->dataChannel == OpenVpnDataChannelMode::LegacyAes256CbcSha1;
    const bool caOnlyIdentity = local && local->caAndServerEkuOnly;
    if (configuration.endpoint.hostname.has_value() ||
        !isValidWireGuardEndpointAddress(
            configuration.endpoint.address.address) ||
        configuration.endpoint.address.port == 0U ||
        (caOnlyIdentity ? !configuration.serverName.empty() : !isSafeOpenVpnServerName(configuration.serverName)) ||
        configuration.mtu < 1280U || configuration.mtu > 9000U ||
        !safeInline(configuration.caCertificatePem) ||
        !safeInline(configuration.clientCertificatePem) ||
        !safeInline(configuration.clientPrivateKeyPem) ||
        configuration.username.has_value() !=
            configuration.password.has_value() ||
        (configuration.password &&
         (!printableCredential(*configuration.password) || configuration.password->size() > 256U)) ||
        (configuration.username && (configuration.username->empty() || configuration.username->size() > 128U ||
            !std::ranges::all_of(*configuration.username, [](unsigned char byte) {
                return byte >= 32U && byte <= 126U && byte != '<' && byte != '>';
            }))) ||
        !safeAlias(windowsAlias) ||
        (windowsLocalAddress && (platform != OpenVpnClientPlatform::Windows ||
            configuration.endpoint.address.address.family != WireGuardAddressFamily::Ipv4 ||
            windowsLocalAddress->family != WireGuardAddressFamily::Ipv4 ||
            !isValidWireGuardEndpointAddress(*windowsLocalAddress) ||
            !std::all_of(windowsLocalAddress->bytes.begin() + 4, windowsLocalAddress->bytes.end(),
                [](std::uint8_t byte) { return byte == 0U; }))) ||
        (configuration.tlsAuthKey && configuration.tlsCryptKey) ||
        (configuration.tlsAuthKey.has_value() != configuration.tlsAuthDirection.has_value()) ||
        (configuration.tlsAuthDirection && *configuration.tlsAuthDirection != 1U) ||
        (configuration.tlsAuthKey && !staticControlKey(*configuration.tlsAuthKey)) ||
        (configuration.tlsCryptKey && !staticControlKey(*configuration.tlsCryptKey)) ||
        (windowsDriver != WindowsOpenVpnDriver::Dco && windowsDriver != WindowsOpenVpnDriver::TapWindows6) ||
        (windowsDriver == WindowsOpenVpnDriver::TapWindows6 && (platform != OpenVpnClientPlatform::Windows || !local)) ||
        (local && (local->dataChannel != OpenVpnDataChannelMode::AeadOnly &&
            local->dataChannel != OpenVpnDataChannelMode::LegacyAes256CbcSha1)) ||
        (legacyCipher && (platform != OpenVpnClientPlatform::Windows || windowsDriver != WindowsOpenVpnDriver::TapWindows6)) ||
        (local && local->linkMtu && (*local->linkMtu < 1280U || *local->linkMtu > 9000U)) ||
        (local && local->keepaliveSeconds && ((*local->keepaliveSeconds)[0] == 0U || (*local->keepaliveSeconds)[0] > 120U ||
            (*local->keepaliveSeconds)[1] < (*local->keepaliveSeconds)[0] * 2U || (*local->keepaliveSeconds)[1] > 600U)) ||
        (local && (local->remoteEndpoints.empty() || local->remoteEndpoints.size() > 4U)) ||
        (platform != OpenVpnClientPlatform::Windows &&
         platform != OpenVpnClientPlatform::Linux)) {
        throw std::invalid_argument("invalid OpenVPN client policy");
    }

    const bool ipv6 = configuration.endpoint.address.address.family ==
        WireGuardAddressFamily::Ipv6;
    std::string_view protocol;
    switch (configuration.transport) {
    case OpenVpnTransport::Udp:
        protocol = ipv6 ? "udp6" : "udp4";
        break;
    case OpenVpnTransport::TcpTls:
        protocol = ipv6 ? "tcp6-client" : "tcp4-client";
        break;
    default:
        throw std::invalid_argument("invalid OpenVPN transport");
    }

    std::vector<std::uint8_t> output;
    struct WipeOnFailure {
        std::vector<std::uint8_t>& bytes;
        ~WipeOnFailure() { profile::secureWipe(bytes); }
    } wipeOnFailure{output};
    output.reserve(
        4096U + configuration.caCertificatePem.size() +
        configuration.clientCertificatePem.size() +
        configuration.clientPrivateKeyPem.size() +
        (configuration.password ? configuration.password->size() : 0U) +
        (configuration.username ? configuration.username->size() : 0U) +
        (configuration.tlsAuthKey ? configuration.tlsAuthKey->size() : 0U) +
        (configuration.tlsCryptKey ? configuration.tlsCryptKey->size() : 0U));
    append(output, "client\n");
    if (platform == OpenVpnClientPlatform::Windows) {
        append(output, "dev tun\ndev-node ");
        append(output, windowsAlias);
        output.push_back('\n');
        if (windowsDriver == WindowsOpenVpnDriver::TapWindows6) {
            // 2.7's windows-driver option alone is deprecated; disable-dco is
            // the effective, explicit selection of the TAP-compatible path.
            append(output, "windows-driver tap-windows6\ndisable-dco\n");
        }
    } else {
        append(output,
               "dev rbov0\n"
               "dev-type tun\n"
               "mark 51803\n"
               "disable-dco\n");
    }
    append(output, "proto ");
    append(output, protocol);
    if (windowsLocalAddress) {
        append(output, "\nlocal ");
        appendIp(output, *windowsLocalAddress);
    }
    append(output, "\nremote ");
    appendIp(output, configuration.endpoint.address.address);
    output.push_back(' ');
    appendUnsigned(output, configuration.endpoint.address.port);
    // OpenVPN 2.7.5 options.c rejects local+nobind. Its local_list forces
    // binding for UDP and TCP clients, while lport 0 is explicitly accepted
    // and passed to the socket bind as an OS-selected ephemeral source port.
    append(output, windowsLocalAddress ? "\nlport 0\n" : "\nnobind\n");
    append(output,
           "resolv-retry 0\n"
           "connect-retry 2 5\n"
           "connect-retry-max 3\n"
           "route-nopull\n"
           "pull-filter ignore \"dhcp-option\"\n"
           "pull-filter ignore \"dns\"\n"
           "pull-filter ignore \"block-outside-dns\"\n");
    if (platform == OpenVpnClientPlatform::Windows && local) {
        // route-nopull already blocks route/DNS mutations, but still permits
        // pushed ifconfig-ipv6. LAN import is IPv4-only; do not start an IPv6
        // native helper outside the tunnel's single-process job.
        append(output, "pull-filter ignore \"ifconfig-ipv6\"\n");
    }
    append(output, platform == OpenVpnClientPlatform::Windows
            ? "script-security 1\n"
            : "script-security 0\n");
    append(output,
           "auth-retry nointeract\n"
           "auth-nocache\n"
           "persist-key\n"
           "remote-cert-tls server\n");
    if (!caOnlyIdentity) {
        append(output, "verify-x509-name ");
        append(output, configuration.serverName);
        append(output, " name\n");
    }
    append(output,
           "tls-version-min 1.2\n"
           "tls-cert-profile preferred\n");
    if (legacyCipher) {
        // Explicit local AES-256-CBC exports only: prefer AEAD negotiation,
        // permit the declared CBC cipher for old/non-negotiating peers, and
        // retain their HMAC-SHA1 default. This does not change TLS signatures,
        // TLS minimum, CA validation, EKU checks, or managed-profile policy.
        append(output, "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC\n"
            "data-ciphers-fallback AES-256-CBC\ncipher AES-256-CBC\nauth SHA1\n");
    } else {
        append(output, "data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305\nauth SHA256\n");
    }
    append(output, "allow-compression no\n");
    if (local && local->keepaliveSeconds) {
        append(output, "keepalive ");
        appendUnsigned(output, (*local->keepaliveSeconds)[0]);
        output.push_back(' ');
        appendUnsigned(output, (*local->keepaliveSeconds)[1]);
        output.push_back('\n');
    }
    // OpenVPN rejects configs that define both link-mtu and tun-mtu.
    append(output, local && local->linkMtu ? "link-mtu " : "tun-mtu ");
    appendUnsigned(output, local && local->linkMtu ? *local->linkMtu : configuration.mtu);
    append(output,
           "\nmachine-readable-output\n"
           "verb 3\n");

    // Keep an IPv4 transport endpoint on the pre-tunnel gateway.
    // route-nopull blocks every server-pushed route/DNS directive, while this
    // one local host route prevents the newly installed IPv4 default tunnel
    // route from recursively capturing OpenVPN's own socket. For an IPv6
    // transport the runtime deliberately installs no IPv6 tunnel default yet,
    // so the pre-existing endpoint route remains authoritative. The runtime
    // requests a graceful service-event exit so OpenVPN removes this route.
    if (platform == OpenVpnClientPlatform::Windows && windowsEndpointRoute && !ipv6) {
        append(output, "route ");
        appendIp(output, configuration.endpoint.address.address);
        append(output, " 255.255.255.255 net_gateway 1\n");
    }

    append(output, "<ca>\n");
    appendSecret(output, configuration.caCertificatePem);
    append(output, "</ca>\n<cert>\n");
    appendSecret(output, configuration.clientCertificatePem);
    append(output, "</cert>\n<key>\n");
    appendSecret(output, configuration.clientPrivateKeyPem);
    append(output, "</key>\n");
    if (configuration.tlsAuthKey) {
        append(output, "key-direction 1\n<tls-auth>\n");
        appendSecret(output, *configuration.tlsAuthKey);
        append(output, "</tls-auth>\n");
    }
    if (configuration.tlsCryptKey) {
        append(output, "<tls-crypt>\n");
        appendSecret(output, *configuration.tlsCryptKey);
        append(output, "</tls-crypt>\n");
    }
    if (configuration.username && configuration.password) {
        append(output, "<auth-user-pass>\n");
        append(output, *configuration.username);
        output.push_back('\n');
        appendSecret(output, *configuration.password);
        append(output, "</auth-user-pass>\n");
    }
    return profile::SecretBytes(std::move(output));
}

profile::SecretBytes renderOpenVpnClientConfiguration(
    const OpenVpnConfiguration& configuration,
    const std::string_view windowsAlias,
    const bool windowsEndpointRoute,
    const std::optional<WireGuardIpAddress> windowsLocalAddress,
    const WindowsOpenVpnDriver windowsDriver)
{
    return renderOpenVpnClientConfigurationForPlatform(
        configuration, OpenVpnClientPlatform::Windows, windowsAlias, windowsEndpointRoute, windowsLocalAddress, windowsDriver);
}

} // namespace devour::agent
