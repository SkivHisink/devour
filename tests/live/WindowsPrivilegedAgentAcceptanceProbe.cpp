// Windows named-pipe analog of LinuxPrivilegedAgentAcceptanceProbe.cpp. Unlike
// Linux's WireGuard modes (which stage a fixed, disposable-container test
// vector), wireguard-connect here takes real tunnel parameters from argv so
// it can dial an administrator's own live WireGuard server; the agent's pipe
// name and expected service SID come from DEVOUR_WINDOWS_AGENT_PIPE_NAME /
// DEVOUR_WINDOWS_AGENT_EXPECTED_SID env vars (falling back to the
// scripts/provision-agent.ps1 defaults) instead of argv.

#include "agent/CredentialEnvelope.h"
#include "agent/LocalAgentContract.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/WireGuardConfiguration.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "profile/Encoding.h"
#include "profile/SecretBytes.h"

#include <nlohmann/json.hpp>

#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <random>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace devour::agent;

namespace {

constexpr std::wstring_view DefaultPipeName =
    LR"(\\.\pipe\Devour.VpnAgent.v1)";
constexpr std::wstring_view DefaultServerSid = L"S-1-5-18";

// Fixed, self-consistent identifiers for the single manually-staged profile.
// Unlike the Linux probe's fixed *credential* vectors, only these bookkeeping
// ids are fixed here -- the WireGuard credentials themselves come from argv.
constexpr std::string_view ProfileId =
    "c9f10000-1111-4111-8111-000000000001";
constexpr std::string_view DeviceId =
    "c9f10000-1111-4111-8111-000000000002";
constexpr std::string_view CandidateId =
    "c9f10000-1111-4111-8111-000000000003";
constexpr std::string_view StandbyCandidateId =
    "c9f10000-1111-4111-8111-000000000004";
constexpr std::string_view ConnectOperationId =
    "c9f10000-1111-4111-8111-0000000000a1";
constexpr std::string_view DisconnectOperationId =
    "c9f10000-1111-4111-8111-0000000000b1";
// Reconnect deliberately has no fixed operation id: the agent keys session
// replay off the idempotency key, so reusing one would let a second reconnect
// be answered from the cache instead of really re-activating the adapter.
// isValidWindowsWireGuardSessionIdempotencyKey() requires
// "connect-session:" + a canonical lowercase UUID v4.
[[nodiscard]] std::string randomUuidV4()
{
    std::array<std::uint8_t, 16U> bytes{};
    std::random_device entropy;
    for (auto& byte : bytes) {
        byte = static_cast<std::uint8_t>(
            entropy() & 0xffU);
    }
    bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0fU) | 0x40U);
    bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3fU) | 0x80U);
    constexpr std::string_view digits = "0123456789abcdef";
    std::string text;
    text.reserve(36U);
    for (std::size_t index = 0U; index < bytes.size(); ++index) {
        if (index == 4U || index == 6U || index == 8U || index == 10U) {
            text.push_back('-');
        }
        text.push_back(digits[bytes[index] >> 4U]);
        text.push_back(digits[bytes[index] & 0x0fU]);
    }
    return text;
}
constexpr std::uint64_t ManifestVersion = 1U;
constexpr std::uint16_t DefaultMtu = 1420U;
constexpr std::uint16_t DefaultKeepaliveSeconds = 25U;

void printUsage()
{
    std::cerr
        << "usage: devour_windows_privileged_acceptance_probe <agent-sha256> "
           "wireguard-connect <server-pubkey-b64> <preshared-key-b64|none> "
           "<client-private-key-b64> <endpoint-host:port|[ipv6]:port> "
           "<address-cidr[,cidr...]> <allowed-ips-cidr[,cidr...]> "
           "<dns[,dns...]> [mtu] [keepalive-seconds]\n"
           "   or: devour_windows_privileged_acceptance_probe <agent-sha256> "
           "wireguard-reconnect\n"
           "   or: devour_windows_privileged_acceptance_probe <agent-sha256> "
           "wireguard-status\n"
           "   or: devour_windows_privileged_acceptance_probe <agent-sha256> "
           "wireguard-disconnect\n"
           "wireguard-reconnect issues connectSession only against the "
           "profile already staged by a previous wireguard-connect, which is "
           "how the product reconnects (a profile is staged once and then "
           "connected/disconnected repeatedly); each reconnect mints a fresh "
           "UUID v4 idempotency key so it is not answered from the replay "
           "cache\n"
           "keys are standard WireGuard base64 (32 raw bytes each); "
           "allowed-ips must include 0.0.0.0/0 and ::/0 (full-tunnel policy); "
           "the agent pipe name and expected server SID default to the "
           "scripts/provision-agent.ps1 values and can be overridden via the "
           "DEVOUR_WINDOWS_AGENT_PIPE_NAME / DEVOUR_WINDOWS_AGENT_EXPECTED_SID "
           "environment variables\n";
}

[[nodiscard]] std::optional<std::wstring> widenAscii(
    const std::string_view narrow)
{
    std::wstring wide;
    wide.reserve(narrow.size());
    for (const char character : narrow) {
        if (static_cast<unsigned char>(character) > 0x7fU) {
            return std::nullopt;
        }
        wide.push_back(static_cast<wchar_t>(character));
    }
    return wide;
}

[[nodiscard]] std::wstring environmentOr(
    const char* const name, const std::wstring_view fallback)
{
    char buffer[512];
    const DWORD written =
        GetEnvironmentVariableA(name, buffer, sizeof(buffer));
    if (written == 0U || written >= sizeof(buffer)) {
        return std::wstring(fallback);
    }
    auto widened = widenAscii(std::string_view(buffer, written));
    return widened.has_value() ? *widened : std::wstring(fallback);
}

// Deployments without region-announcing probe endpoints cannot satisfy the
// default policy, so the tunnel is torn down at the connect grace. Set
// DEVOUR_PROBE_CONNECTIVITY_ONLY=1 to stage the connectivity-only policy
// instead and keep both paths testable from one binary.
[[nodiscard]] AgentHealthProbePolicy selectedProbePolicy()
{
    std::array<char, 8> buffer{};
    const DWORD length = GetEnvironmentVariableA(
        "DEVOUR_PROBE_CONNECTIVITY_ONLY", buffer.data(),
        static_cast<DWORD>(buffer.size()));
    if (length == 1U && buffer[0] == '1') {
        return AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly;
    }
    return AgentHealthProbePolicy::TunnelNativeHttps204;
}

[[nodiscard]] std::chrono::milliseconds requestTimeoutOverride()
{
    std::array<char, 32> buffer{};
    const DWORD length = GetEnvironmentVariableA(
        "DEVOUR_WINDOWS_AGENT_REQUEST_TIMEOUT_MS", buffer.data(),
        static_cast<DWORD>(buffer.size()));
    if (length == 0U || length >= buffer.size()) {
        return std::chrono::milliseconds(10000);
    }
    const std::string_view text(buffer.data(), length);
    std::uint32_t millis = 0U;
    const auto parsed =
        std::from_chars(text.data(), text.data() + text.size(), millis);
    if (parsed.ec != std::errc{} || millis == 0U) {
        return std::chrono::milliseconds(10000);
    }
    return std::chrono::milliseconds(millis);
}

[[nodiscard]] std::unique_ptr<WindowsNamedPipeAgentClient> makeClient(
    const std::string& expectedSha256)
{
    return std::make_unique<WindowsNamedPipeAgentClient>(
        WindowsNamedPipeClientConfiguration{
            .pipeName = environmentOr(
                "DEVOUR_WINDOWS_AGENT_PIPE_NAME", DefaultPipeName),
            .expectedServerSid = environmentOr(
                "DEVOUR_WINDOWS_AGENT_EXPECTED_SID", DefaultServerSid),
            .expectedServerImageSha256 = expectedSha256,
            .requestTimeout = requestTimeoutOverride(),
        });
}

[[nodiscard]] LocalAgentSessionSelection selection()
{
    return {
        .profileId = std::string(ProfileId),
        .deviceId = std::string(DeviceId),
        .manifestVersion = ManifestVersion,
        .candidateId = std::string(CandidateId),
    };
}

[[nodiscard]] std::optional<std::array<std::uint8_t, WireGuardKeyBytes>>
parseWireGuardKey(const std::string_view encoded)
{
    auto decoded = devour::profile::decodeBase64Strict(encoded);
    if (!decoded.has_value() || decoded->size() != WireGuardKeyBytes) {
        return std::nullopt;
    }
    std::array<std::uint8_t, WireGuardKeyBytes> key{};
    std::ranges::copy(*decoded, key.begin());
    devour::profile::secureWipe(*decoded);
    return key;
}

struct AddressBytes {
    WireGuardAddressFamily family{WireGuardAddressFamily::Ipv4};
    std::vector<std::uint8_t> bytes;
};

[[nodiscard]] std::optional<AddressBytes> parseIpLiteral(
    const std::string& text)
{
    IN_ADDR ipv4{};
    if (InetPtonA(AF_INET, text.c_str(), &ipv4) == 1) {
        const auto* const raw =
            reinterpret_cast<const std::uint8_t*>(&ipv4);
        return AddressBytes{
            .family = WireGuardAddressFamily::Ipv4,
            .bytes = std::vector<std::uint8_t>(raw, raw + 4U),
        };
    }
    IN6_ADDR ipv6{};
    if (InetPtonA(AF_INET6, text.c_str(), &ipv6) == 1) {
        const auto* const raw =
            reinterpret_cast<const std::uint8_t*>(&ipv6);
        return AddressBytes{
            .family = WireGuardAddressFamily::Ipv6,
            .bytes = std::vector<std::uint8_t>(raw, raw + 16U),
        };
    }
    return std::nullopt;
}

struct Cidr {
    WireGuardAddressFamily family{WireGuardAddressFamily::Ipv4};
    std::vector<std::uint8_t> bytes;
    std::uint8_t prefixLength{0U};
};

[[nodiscard]] std::optional<Cidr> parseCidr(const std::string& token)
{
    const auto slash = token.find('/');
    if (slash == std::string::npos || slash == 0U ||
        slash + 1U >= token.size()) {
        return std::nullopt;
    }
    auto address = parseIpLiteral(token.substr(0U, slash));
    if (!address.has_value()) {
        return std::nullopt;
    }
    const std::string prefixText = token.substr(slash + 1U);
    if (prefixText.empty() || prefixText.size() > 3U ||
        !std::ranges::all_of(prefixText, [](const char character) {
            return character >= '0' && character <= '9';
        })) {
        return std::nullopt;
    }
    std::uint32_t prefixValue = 0U;
    const auto parsed = std::from_chars(
        prefixText.data(), prefixText.data() + prefixText.size(),
        prefixValue);
    const std::uint32_t maximum =
        address->family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
    if (parsed.ec != std::errc{} || prefixValue > maximum) {
        return std::nullopt;
    }
    return Cidr{
        .family = address->family,
        .bytes = std::move(address->bytes),
        .prefixLength = static_cast<std::uint8_t>(prefixValue),
    };
}

[[nodiscard]] std::vector<std::string> splitCommaList(
    const std::string_view value)
{
    std::vector<std::string> tokens;
    std::size_t start = 0U;
    while (start <= value.size()) {
        const auto comma = value.find(',', start);
        const auto end =
            comma == std::string_view::npos ? value.size() : comma;
        if (end > start) {
            tokens.emplace_back(value.substr(start, end - start));
        }
        if (comma == std::string_view::npos) {
            break;
        }
        start = comma + 1U;
    }
    return tokens;
}

struct EndpointArgument {
    bool literal{false};
    WireGuardAddressFamily family{WireGuardAddressFamily::Ipv4};
    std::vector<std::uint8_t> addressBytes;
    std::string hostname;
    std::uint16_t port{0U};
};

[[nodiscard]] std::optional<EndpointArgument> parseEndpoint(
    const std::string& value)
{
    std::string host;
    std::string portText;
    if (!value.empty() && value.front() == '[') {
        const auto close = value.find(']');
        if (close == std::string::npos || close + 2U >= value.size() ||
            value[close + 1U] != ':') {
            return std::nullopt;
        }
        host = value.substr(1U, close - 1U);
        portText = value.substr(close + 2U);
    } else {
        const auto colon = value.rfind(':');
        if (colon == std::string::npos || colon == 0U ||
            colon + 1U >= value.size()) {
            return std::nullopt;
        }
        host = value.substr(0U, colon);
        portText = value.substr(colon + 1U);
    }
    if (portText.empty() || portText.size() > 5U ||
        !std::ranges::all_of(portText, [](const char character) {
            return character >= '0' && character <= '9';
        })) {
        return std::nullopt;
    }
    std::uint32_t port = 0U;
    const auto parsed = std::from_chars(
        portText.data(), portText.data() + portText.size(), port);
    if (parsed.ec != std::errc{} || port == 0U || port > 65535U) {
        return std::nullopt;
    }

    EndpointArgument endpoint;
    endpoint.port = static_cast<std::uint16_t>(port);
    if (auto literal = parseIpLiteral(host); literal.has_value()) {
        endpoint.literal = true;
        endpoint.family = literal->family;
        endpoint.addressBytes = std::move(literal->bytes);
    } else {
        endpoint.literal = false;
        endpoint.hostname = std::move(host);
    }
    return endpoint;
}

struct WireGuardConnectArguments {
    std::array<std::uint8_t, WireGuardKeyBytes> serverPublicKey{};
    std::optional<devour::profile::SecretBytes> presharedKey;
    devour::profile::SecretBytes clientPrivateKey;
    EndpointArgument endpoint;
    std::vector<Cidr> interfaceAddresses;
    std::vector<Cidr> allowedIps;
    std::vector<AddressBytes> dnsServers;
    std::uint16_t mtu{DefaultMtu};
    std::uint16_t keepaliveSeconds{DefaultKeepaliveSeconds};
};

[[nodiscard]] std::optional<WireGuardConnectArguments> parseConnectArguments(
    const int argc, char* const argv[])
{
    WireGuardConnectArguments args;

    auto serverKey = parseWireGuardKey(argv[3]);
    if (!serverKey.has_value()) {
        std::cerr
            << "invalid server public key (expected base64, 32 bytes)\n";
        return std::nullopt;
    }
    args.serverPublicKey = *serverKey;

    const std::string_view presharedToken(argv[4]);
    if (presharedToken != "none") {
        auto presharedKey = parseWireGuardKey(presharedToken);
        if (!presharedKey.has_value()) {
            std::cerr << "invalid preshared key (expected base64, 32 "
                         "bytes, or 'none')\n";
            return std::nullopt;
        }
        args.presharedKey = devour::profile::SecretBytes(
            std::vector<std::uint8_t>(
                presharedKey->begin(), presharedKey->end()));
        devour::profile::secureWipe(*presharedKey);
    }

    auto privateKey = parseWireGuardKey(argv[5]);
    if (!privateKey.has_value()) {
        std::cerr
            << "invalid client private key (expected base64, 32 bytes)\n";
        return std::nullopt;
    }
    args.clientPrivateKey = devour::profile::SecretBytes(
        std::vector<std::uint8_t>(privateKey->begin(), privateKey->end()));
    devour::profile::secureWipe(*privateKey);

    auto endpoint = parseEndpoint(argv[6]);
    if (!endpoint.has_value()) {
        std::cerr
            << "invalid endpoint (expected host:port or [ipv6]:port)\n";
        return std::nullopt;
    }
    args.endpoint = std::move(*endpoint);

    for (const auto& token : splitCommaList(argv[7])) {
        auto cidr = parseCidr(token);
        if (!cidr.has_value()) {
            std::cerr << "invalid interface address: " << token << '\n';
            return std::nullopt;
        }
        args.interfaceAddresses.push_back(std::move(*cidr));
    }
    if (args.interfaceAddresses.empty()) {
        std::cerr << "at least one interface address is required\n";
        return std::nullopt;
    }

    for (const auto& token : splitCommaList(argv[8])) {
        auto cidr = parseCidr(token);
        if (!cidr.has_value()) {
            std::cerr << "invalid allowed-ips entry: " << token << '\n';
            return std::nullopt;
        }
        args.allowedIps.push_back(std::move(*cidr));
    }
    if (args.allowedIps.empty()) {
        std::cerr << "at least one allowed-ips entry is required "
                     "(full-tunnel policy needs 0.0.0.0/0 and ::/0)\n";
        return std::nullopt;
    }

    for (const auto& token : splitCommaList(argv[9])) {
        auto address = parseIpLiteral(token);
        if (!address.has_value()) {
            std::cerr << "invalid DNS server: " << token << '\n';
            return std::nullopt;
        }
        args.dnsServers.push_back(std::move(*address));
    }
    if (args.dnsServers.empty()) {
        std::cerr << "at least one DNS server is required\n";
        return std::nullopt;
    }

    if (argc >= 11) {
        const std::string_view mtuText(argv[10]);
        std::uint32_t mtu = 0U;
        const auto parsed = std::from_chars(
            mtuText.data(), mtuText.data() + mtuText.size(), mtu);
        if (parsed.ec != std::errc{} || mtu < 1280U || mtu > 9000U) {
            std::cerr << "invalid MTU (expected 1280-9000 for full-tunnel "
                         "policy)\n";
            return std::nullopt;
        }
        args.mtu = static_cast<std::uint16_t>(mtu);
    }

    if (argc >= 12) {
        const std::string_view keepaliveText(argv[11]);
        std::uint32_t keepalive = 0U;
        const auto parsed = std::from_chars(
            keepaliveText.data(),
            keepaliveText.data() + keepaliveText.size(), keepalive);
        if (parsed.ec != std::errc{} || keepalive > 65535U) {
            std::cerr
                << "invalid keepalive seconds (expected 0-65535)\n";
            return std::nullopt;
        }
        args.keepaliveSeconds = static_cast<std::uint16_t>(keepalive);
    }

    return args;
}

[[nodiscard]] devour::profile::SecretBytes wireGuardPlaintext(
    const WireGuardConnectArguments& args)
{
    using Json = nlohmann::json;
    const auto binary = [](std::vector<std::uint8_t> bytes) {
        return Json::binary(std::move(bytes));
    };
    const auto keyBinary =
        [](const std::array<std::uint8_t, WireGuardKeyBytes>& key) {
            return Json::binary(
                std::vector<std::uint8_t>(key.begin(), key.end()));
        };
    const auto secretKeyBinary =
        [](const devour::profile::SecretBytes& key) {
            const auto span = key.bytes();
            return Json::binary(
                std::vector<std::uint8_t>(span.begin(), span.end()));
        };

    Json addresses = Json::array();
    for (const auto& cidr : args.interfaceAddresses) {
        addresses.push_back(Json::array({
            static_cast<std::uint8_t>(cidr.family),
            binary(cidr.bytes),
            cidr.prefixLength,
        }));
    }

    Json dns = Json::array();
    for (const auto& server : args.dnsServers) {
        dns.push_back(Json::array({
            static_cast<std::uint8_t>(server.family),
            binary(server.bytes),
        }));
    }

    const Json interfaceConfig = Json::array({
        secretKeyBinary(args.clientPrivateKey),
        0U,
        addresses,
        dns,
        args.mtu,
    });

    Json endpoint;
    std::uint32_t version = WireGuardConfigurationVersionV1;
    if (args.endpoint.literal) {
        endpoint = Json::array({
            static_cast<std::uint8_t>(args.endpoint.family),
            binary(args.endpoint.addressBytes),
            args.endpoint.port,
        });
    } else {
        version = WireGuardConfigurationVersionV2;
        endpoint = Json::array({args.endpoint.hostname, args.endpoint.port});
    }

    Json allowed = Json::array();
    for (const auto& cidr : args.allowedIps) {
        allowed.push_back(Json::array({
            static_cast<std::uint8_t>(cidr.family),
            binary(cidr.bytes),
            cidr.prefixLength,
        }));
    }

    Json peerConfig = Json::array();
    peerConfig.push_back(keyBinary(args.serverPublicKey));
    if (args.presharedKey.has_value()) {
        peerConfig.push_back(secretKeyBinary(*args.presharedKey));
    } else {
        peerConfig.push_back(nullptr);
    }
    peerConfig.push_back(std::move(endpoint));
    peerConfig.push_back(std::move(allowed));
    peerConfig.push_back(args.keepaliveSeconds);

    const Json value = Json::array({version, interfaceConfig, peerConfig});
    return devour::profile::SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] StageProfileRequest wireGuardStageRequest(
    const AgentEncryptionIdentity& identity,
    const WireGuardConnectArguments& args)
{
    StageProfileRequest request{
        .profileId = std::string(ProfileId),
        .deviceId = std::string(DeviceId),
        .manifestVersion = ManifestVersion,
        .expectedExitRegion = "manual",
        .connectGraceSeconds = 30U,
        .candidates = {},
    };
    // The wire contract rejects a manifest with fewer than two candidates in
    // distinct fault domains (docs/ADR/0002-profile-manifest-trust.md), and
    // decodeStagePayload() enforces it, so a one-candidate stage frame is
    // undecodable and the agent drops the connection without answering. The
    // probe therefore stages the primary candidate plus a standby that carries
    // the same credentials under its own envelope; connect selects by candidate
    // id, so the standby is never used unless asked for.
    const auto sealCandidate =
        [&](const std::string_view id,
            const std::string_view entryCode,
            const std::string_view faultDomain,
            const std::uint32_t priority) {
            AgentProfileCandidate candidate{
                .id = std::string(id),
                .entryCode = std::string(entryCode),
                .faultDomain = std::string(faultDomain),
                .protocol = "wg_adaptive",
                .priority = priority,
                .transport = devour::profile::CandidateTransport::Udp,
                .probePolicy = selectedProbePolicy(),
                .envelopeVersion = 1U,
                .recipientKeyId = identity.keyId,
                .encryptedConfiguration = {},
            };
            auto plaintext = wireGuardPlaintext(args);
            const auto validated =
                validateProtocolConfiguration(candidate, plaintext);
            if (!validated.validated()) {
                throw std::runtime_error(
                    "invalid WireGuard configuration: " +
                    std::string(
                        protocolConfigurationErrorCode(validated.error)));
            }
            auto sealed = sealCredentialEnvelope(
                identity,
                credentialEnvelopeContext(request, candidate),
                plaintext);
            if (!sealed.sealed()) {
                throw std::runtime_error(
                    "unable to seal the WireGuard configuration");
            }
            candidate.encryptedConfiguration = std::move(*sealed.ciphertext);
            return candidate;
        };
    request.candidates.push_back(
        sealCandidate(CandidateId, "manual_01", "manual/probe-a", 100U));
    request.candidates.push_back(
        sealCandidate(
            StandbyCandidateId, "manual_02", "manual/probe-b", 200U));
    return request;
}

} // namespace

int main(const int argc, char* argv[])
{
    if (argc < 3) {
        printUsage();
        return 2;
    }
    const std::string agentSha256 = argv[1];
    const std::string mode = argv[2];

    try {
        if (mode == "capabilities") {
            if (argc != 3) {
                printUsage();
                return 2;
            }
            auto client = makeClient(agentSha256);
            auto caps = client->capabilities();
            std::cout << "available=" << (caps.available ? "1" : "0")
                       << " protocolVersion=" << caps.protocolVersion
                       << " maximumRequestBytes=" << caps.maximumRequestBytes
                       << " sessionCommandsAvailable="
                       << (caps.sessionCommandsAvailable ? "1" : "0")
                       << " healthCommandAvailable="
                       << (caps.healthCommandAvailable ? "1" : "0")
                       << " supportedProtocols=[";
            for (std::size_t index = 0; index < caps.supportedProtocols.size();
                 ++index) {
                if (index != 0) {
                    std::cout << ",";
                }
                std::cout << caps.supportedProtocols[index];
            }
            std::cout << "]\n";
            return 0;
        }

        if (mode == "wireguard-connect") {
            if (argc < 10 || argc > 12) {
                printUsage();
                return 2;
            }
            auto args = parseConnectArguments(argc, argv);
            if (!args.has_value()) {
                return 2;
            }

            auto client = makeClient(agentSha256);
            auto identity = client->encryptionIdentity();
            if (!identity.succeeded()) {
                std::cerr << "encryption identity unavailable; error="
                          << static_cast<int>(identity.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }

            StageProfileRequest request;
            try {
                request = wireGuardStageRequest(*identity.identity, *args);
            } catch (const std::exception& error) {
                std::cerr << "failed to build the WireGuard profile: "
                          << error.what() << '\n';
                return 2;
            }
            auto staged = client->stageProfile(std::move(request));
            if (!staged.succeeded()) {
                std::cerr << "profile stage failed; error="
                          << static_cast<int>(staged.error)
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto connected = client->connectSession(
                selection(), "connect-session:" + std::string(
                                  ConnectOperationId));
            if (!connected.succeeded() ||
                connected.state != LocalAgentConnectionState::Connected) {
                std::cerr << "WireGuard connect failed; error="
                          << static_cast<int>(connected.error)
                          << "; session_error="
                          << static_cast<int>(connected.sessionError)
                          << "; adapter_error="
                          << connected.adapterErrorCode << '\n';
                return 1;
            }
            std::cout
                << "PASS: encrypted stage and committed WireGuard session "
                   "accepted\n";
            return 0;
        }

        if (mode == "wireguard-reconnect") {
            // connectSession only: the profile staged by a previous
            // wireguard-connect is reused via selection(). Re-staging the same
            // profileId/manifestVersion with a freshly sealed envelope is what
            // the agent's replay protection refuses, and the product never
            // does it -- a profile is staged once and then connected and
            // disconnected repeatedly.
            if (argc != 3) {
                printUsage();
                return 2;
            }
            auto client = makeClient(agentSha256);
            const std::string operationId = randomUuidV4();
            std::cout << "reconnect_operation_id=" << operationId << '\n';
            auto connected = client->connectSession(
                selection(), "connect-session:" + operationId);
            if (!connected.succeeded() ||
                connected.state != LocalAgentConnectionState::Connected) {
                std::cerr << "WireGuard reconnect failed; error="
                          << static_cast<int>(connected.error)
                          << "; session_error="
                          << static_cast<int>(connected.sessionError)
                          << "; state=" << static_cast<int>(connected.state)
                          << "; adapter_error="
                          << connected.adapterErrorCode
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            std::cout << "PASS: previously staged WireGuard profile "
                         "reconnected without restaging\n";
            return 0;
        }

        if (mode == "wireguard-status") {
            if (argc != 3) {
                printUsage();
                return 2;
            }
            auto client = makeClient(agentSha256);
            auto status = client->sessionStatus();
            // The health snapshot is printed on every path, including the
            // failure paths, so a polling caller can build a retention
            // timeline instead of only seeing a pass/fail verdict.
            const auto reportHealth = [&client]() {
                auto health = client->sessionHealth();
                std::cout << "health_error="
                          << static_cast<int>(health.error)
                          << " health_session_error="
                          << static_cast<int>(health.sessionError)
                          << " health_adapter_error="
                          << health.adapterErrorCode;
                if (health.snapshot.has_value()) {
                    std::cout
                        << " engine_healthy="
                        << health.snapshot->engineHealthy
                        << " native_authenticated="
                        << health.snapshot->nativeAuthenticated
                        << " rx_observed=" << health.snapshot->rxObserved
                        << " dns_healthy=" << health.snapshot->dnsHealthy
                        << " egress_probe_healthy="
                        << health.snapshot->egressProbeHealthy
                        << " hard_failure=" << health.snapshot->hardFailure
                        << " rx_bytes=" << health.snapshot->rxBytes
                        << " tx_bytes=" << health.snapshot->txBytes;
                } else {
                    std::cout << " snapshot=none";
                }
                std::cout << '\n';
                return health;
            };
            std::cout << "status_error=" << static_cast<int>(status.error)
                      << " status_session_error="
                      << static_cast<int>(status.sessionError)
                      << " state=" << static_cast<int>(status.state)
                      << " adapter_error=" << status.adapterErrorCode
                      << " candidate="
                      << (status.selection.has_value()
                              ? status.selection->candidateId
                              : std::string("none"))
                      << '\n';
            if (!status.succeeded() ||
                status.state != LocalAgentConnectionState::Connected ||
                !status.selection.has_value() ||
                status.selection->candidateId != CandidateId) {
                static_cast<void>(reportHealth());
                std::cerr << "connected session status failed; error="
                          << static_cast<int>(status.error)
                          << "; session_error="
                          << static_cast<int>(status.sessionError)
                          << "; state=" << static_cast<int>(status.state)
                          << "; adapter_error=" << status.adapterErrorCode
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            auto health = reportHealth();
            if (!health.succeeded() || !health.snapshot->engineHealthy ||
                health.snapshot->hardFailure) {
                std::cerr << "native topology health failed; error="
                          << static_cast<int>(health.error)
                          << "; session_error="
                          << static_cast<int>(health.sessionError)
                          << "; adapter_error=" << health.adapterErrorCode
                          << "; client_error="
                          << static_cast<int>(client->lastError()) << '\n';
                return 1;
            }
            std::cout
                << "PASS: committed WireGuard session and native "
                   "device/network topology observed\n";
            return 0;
        }

        if (mode == "wireguard-disconnect") {
            if (argc != 3) {
                printUsage();
                return 2;
            }
            auto client = makeClient(agentSha256);
            auto disconnected = client->disconnectSession(
                "disconnect-session:" +
                std::string(DisconnectOperationId));
            if (!disconnected.succeeded() ||
                disconnected.state !=
                    LocalAgentConnectionState::Disconnected) {
                std::cerr << "WireGuard disconnect failed; session_error="
                          << static_cast<int>(disconnected.sessionError)
                          << "; adapter_error="
                          << disconnected.adapterErrorCode << '\n';
                return 1;
            }
            std::cout << "PASS: committed WireGuard session and owned "
                         "network state removed\n";
            return 0;
        }

        std::cerr << "unknown mode: " << mode << '\n';
        printUsage();
        return 2;
    } catch (const std::exception& error) {
        std::cerr << "acceptance probe failed: " << error.what() << '\n';
        return 1;
    }
}
