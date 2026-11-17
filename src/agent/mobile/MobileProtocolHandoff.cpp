#include "agent/mobile/MobileProtocolHandoff.h"

#include "agent/ProtocolConfiguration.h"
#include "agent/mobile/MobileAmneziaWireGuardHandoff.h"
#include "agent/mobile/MobileWireGuardHandoff.h"

#include <algorithm>
#include <array>
#include <limits>
#include <ranges>
#include <utility>
#include <vector>

namespace devour::agent::mobile {

std::vector<std::string> mobileRuntimeProtocolCodes()
{
    std::vector<std::string> protocols;
    protocols.reserve(protocolDescriptors().size());
    for (const ProtocolDescriptor& descriptor : protocolDescriptors()) {
        // The native mobile typed handoff supports version-one Xray/Reality;
        // the four newer Xray codecs cannot be advertised until implemented.
        if (descriptor.code == "vmess" || descriptor.code == "trojan" ||
            descriptor.code == "shadowsocks" || descriptor.code == "vless_tls") continue;
        protocols.emplace_back(descriptor.code);
    }
    return protocols;
}

namespace {

constexpr std::array<std::uint8_t, 8U> Magic{
    'R', 'B', 'P', 'H', '0', '0', '0', '1'};
constexpr std::array<std::uint8_t, 8U> ValidityMagic{
    'R', 'B', 'P', 'H', '0', '0', '0', '2'};

constexpr std::size_t TotalSizeOffset = 8U;
constexpr std::size_t EngineOffset = 12U;
constexpr std::size_t TransportOffset = 13U;
constexpr std::size_t PayloadKindOffset = 14U;
constexpr std::size_t ProtocolLengthOffset = 15U;
constexpr std::size_t EndpointFamilyOffset = 16U;
constexpr std::size_t ReservedOffset = 17U;
constexpr std::size_t EndpointPortOffset = 18U;
constexpr std::size_t EndpointAddressOffset = 20U;
constexpr std::size_t PayloadSizeOffset = 36U;
static_assert(PayloadSizeOffset + 4U == MobileProtocolHandoffHeaderSize);
static_assert(MaximumMobileProtocolHandoffBytes <=
              (std::numeric_limits<std::uint32_t>::max)());

struct ProtocolEndpointView {
    const WireGuardEndpoint* endpoint{nullptr};
    std::optional<std::string_view> hostname;
};

[[nodiscard]] bool canonicalAddress(
    const WireGuardIpAddress& address) noexcept
{
    if (address.family != WireGuardAddressFamily::Ipv4 &&
        address.family != WireGuardAddressFamily::Ipv6) {
        return false;
    }
    return (address.family == WireGuardAddressFamily::Ipv6 ||
            std::ranges::all_of(
                std::span(address.bytes).subspan(4U),
                [](const std::uint8_t byte) { return byte == 0U; })) &&
        isValidWireGuardEndpointAddress(address);
}

[[nodiscard]] std::uint8_t encodedEngine(
    const ProtocolEngineKind engine) noexcept
{
    switch (engine) {
    case ProtocolEngineKind::WireGuard:
        return 1U;
    case ProtocolEngineKind::AmneziaWireGuard:
        return 2U;
    case ProtocolEngineKind::XrayReality:
        return 3U;
    case ProtocolEngineKind::Hysteria2:
        return 4U;
    case ProtocolEngineKind::OpenVpn:
        return 5U;
    }
    return 0U;
}

[[nodiscard]] std::optional<ProtocolEngineKind> decodedEngine(
    const std::uint8_t value) noexcept
{
    switch (value) {
    case 1U:
        return ProtocolEngineKind::WireGuard;
    case 2U:
        return ProtocolEngineKind::AmneziaWireGuard;
    case 3U:
        return ProtocolEngineKind::XrayReality;
    case 4U:
        return ProtocolEngineKind::Hysteria2;
    case 5U:
        return ProtocolEngineKind::OpenVpn;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] std::uint8_t encodedTransport(
    const profile::CandidateTransport transport) noexcept
{
    switch (transport) {
    case profile::CandidateTransport::Udp:
        return 1U;
    case profile::CandidateTransport::UdpQuic:
        return 2U;
    case profile::CandidateTransport::Tcp:
        return 3U;
    case profile::CandidateTransport::TcpTls:
        return 4U;
    }
    return 0U;
}

[[nodiscard]] std::optional<profile::CandidateTransport> decodedTransport(
    const std::uint8_t value) noexcept
{
    switch (value) {
    case 1U:
        return profile::CandidateTransport::Udp;
    case 2U:
        return profile::CandidateTransport::UdpQuic;
    case 3U:
        return profile::CandidateTransport::Tcp;
    case 4U:
        return profile::CandidateTransport::TcpTls;
    default:
        return std::nullopt;
    }
}

[[nodiscard]] ProtocolEndpointView configurationEndpoint(
    const ProtocolConfigurationResult& configuration) noexcept
{
    if (configuration.wireGuard) {
        return {
            .endpoint = &configuration.wireGuard->peer.endpoint,
            .hostname = configuration.wireGuard->peer.endpointHostname
                ? std::optional<std::string_view>(
                      *configuration.wireGuard->peer.endpointHostname)
                : std::nullopt,
        };
    }
    if (configuration.amneziaWireGuard) {
        const auto& wireGuard = configuration.amneziaWireGuard->wireGuard;
        return {
            .endpoint = &wireGuard.peer.endpoint,
            .hostname = wireGuard.peer.endpointHostname
                ? std::optional<std::string_view>(
                      *wireGuard.peer.endpointHostname)
                : std::nullopt,
        };
    }
    const auto makeView = [](const ProtocolEndpoint& endpoint) {
        return ProtocolEndpointView{
            .endpoint = &endpoint.address,
            .hostname = endpoint.hostname
                ? std::optional<std::string_view>(*endpoint.hostname)
                : std::nullopt,
        };
    };
    if (configuration.xrayReality) {
        return makeView(configuration.xrayReality->endpoint);
    }
    if (configuration.hysteria2) {
        return makeView(configuration.hysteria2->endpoint);
    }
    if (configuration.openVpn) {
        return makeView(configuration.openVpn->endpoint);
    }
    return {};
}

[[nodiscard]] bool endpointMatchesPrepared(
    const ProtocolEndpointView& configured,
    const WireGuardEndpoint& prepared) noexcept
{
    return configured.endpoint != nullptr &&
        configured.endpoint->port == prepared.port &&
        (configured.hostname.has_value() ||
         configured.endpoint->address == prepared.address);
}

[[nodiscard]] AgentProfileCandidate validationCandidate(
    std::string protocol,
    const profile::CandidateTransport transport)
{
    return {
        .id = "00000000-0000-4000-8000-000000000000",
        .entryCode = "mobile-handoff",
        .faultDomain = "mobile-handoff",
        .protocol = std::move(protocol),
        .transport = transport,
        .envelopeVersion = 1U,
        .recipientKeyId = "mobile-handoff",
    };
}

[[nodiscard]] MobileProtocolHandoffError validateEnginePayload(
    const AgentProfileCandidate& candidate,
    const ProtocolDescriptor& descriptor,
    const MobileProtocolPayloadKind payloadKind,
    const WireGuardEndpoint& resolvedEndpoint,
    const profile::SecretBytes& engineConfiguration) noexcept
{
    if (engineConfiguration.size() == 0U) {
        return MobileProtocolHandoffError::Empty;
    }
    if (engineConfiguration.size() > MaximumTypedProtocolConfigurationBytes) {
        return MobileProtocolHandoffError::TooLarge;
    }
    if (descriptor.engine == ProtocolEngineKind::WireGuard) {
        if (payloadKind != MobileProtocolPayloadKind::WireGuardBinary) {
            return MobileProtocolHandoffError::InvalidConfiguration;
        }
        const auto decoded = decodeMobileWireGuardHandoff(
            engineConfiguration.bytes());
        return decoded.decoded() &&
                decoded.configuration->peer.endpoint == resolvedEndpoint &&
                !decoded.configuration->peer.endpointHostname.has_value()
            ? MobileProtocolHandoffError::None
            : MobileProtocolHandoffError::InvalidConfiguration;
    }
    if (descriptor.engine == ProtocolEngineKind::AmneziaWireGuard) {
        if (payloadKind !=
            MobileProtocolPayloadKind::AmneziaWireGuardBinary) {
            return MobileProtocolHandoffError::InvalidConfiguration;
        }
        const auto decoded = decodeMobileAmneziaWireGuardHandoff(
            engineConfiguration.bytes());
        return decoded.decoded() &&
                decoded.configuration->wireGuard.peer.endpoint ==
                    resolvedEndpoint &&
                !decoded.configuration->wireGuard.peer.endpointHostname
                     .has_value()
            ? MobileProtocolHandoffError::None
            : MobileProtocolHandoffError::InvalidConfiguration;
    }
    if (payloadKind != MobileProtocolPayloadKind::TypedCbor) {
        return MobileProtocolHandoffError::InvalidConfiguration;
    }
    const auto validated = validateProtocolConfiguration(
        candidate, engineConfiguration);
    return validated.validated() && endpointMatchesPrepared(
               configurationEndpoint(validated), resolvedEndpoint)
        ? MobileProtocolHandoffError::None
        : MobileProtocolHandoffError::InvalidConfiguration;
}

void appendU16(
    std::vector<std::uint8_t>& output, const std::uint16_t value)
{
    output.push_back(static_cast<std::uint8_t>(value & 0xffU));
    output.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
}

void appendU32(
    std::vector<std::uint8_t>& output, const std::uint32_t value)
{
    for (std::uint32_t shift = 0U; shift < 32U; shift += 8U) {
        output.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}

void appendU64(std::vector<std::uint8_t>& output, std::uint64_t value)
{
    for (unsigned shift = 0U; shift < 64U; shift += 8U) {
        output.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}

std::uint64_t readU64(std::span<const std::uint8_t> input, std::size_t offset) noexcept
{
    std::uint64_t result = 0U;
    for (unsigned index = 0U; index < 8U; ++index) {
        result |= static_cast<std::uint64_t>(input[offset + index]) << (index * 8U);
    }
    return result;
}

bool validAnchor(const ProfileValidityClockSample& anchor) noexcept
{
    return isValidProfileValidityClockSample(anchor);
}

[[nodiscard]] std::uint16_t readU16(
    const std::span<const std::uint8_t> value,
    const std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(value[offset]) |
        static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(value[offset + 1U]) << 8U);
}

[[nodiscard]] std::uint32_t readU32(
    const std::span<const std::uint8_t> value,
    const std::size_t offset) noexcept
{
    std::uint32_t result = 0U;
    for (std::uint32_t index = 0U; index < 4U; ++index) {
        result |= static_cast<std::uint32_t>(value[offset + index]) <<
            (index * 8U);
    }
    return result;
}

} // namespace

MobileProtocolHandoffEncoding encodeMobileProtocolHandoff(
    const AgentProfileCandidate& candidate,
    const MobileProtocolPayloadKind payloadKind,
    const WireGuardEndpoint& resolvedEndpoint,
    profile::SecretBytes engineConfiguration,
    std::optional<AgentProfileValidity> validity,
    std::optional<ProfileValidityClockSample> validityAnchor,
    std::string_view profileBinding, std::uint64_t manifestVersion) noexcept
{
    try {
        if (validity.has_value() != validityAnchor.has_value() ||
            (validity && (manifestVersion == 0U || profileBinding.size() != 64U ||
                          !std::ranges::all_of(profileBinding, [](char value) {
                              return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
                          }) || !isValidAgentProfileValidity(*validity) ||
                          !validAnchor(*validityAnchor) ||
                          validity->bootElapsedMilliseconds > validityAnchor->elapsedMilliseconds ||
                          validityAnchor->wallUnixSeconds < validity->notBeforeUnixSeconds ||
                          validityAnchor->wallUnixSeconds >= validity->offlineUsableUntilUnixSeconds))) {
            return {.error = MobileProtocolHandoffError::Malformed};
        }
        const ProtocolDescriptor* descriptor =
            findProtocolDescriptor(candidate.protocol);
        if (!descriptor) {
            return {.error =
                MobileProtocolHandoffError::UnsupportedProtocol};
        }
        if (!protocolSupportsTransport(*descriptor, candidate.transport)) {
            return {.error =
                MobileProtocolHandoffError::UnsupportedTransport};
        }
        if (candidate.protocol.empty() ||
            candidate.protocol.size() > MaximumMobileProtocolCodeBytes ||
            !canonicalAddress(resolvedEndpoint.address) ||
            resolvedEndpoint.port == 0U) {
            return {.error = MobileProtocolHandoffError::InvalidEndpoint};
        }
        const auto payloadError = validateEnginePayload(
            candidate, *descriptor, payloadKind, resolvedEndpoint,
            engineConfiguration);
        if (payloadError != MobileProtocolHandoffError::None) {
            return {.error = payloadError};
        }
        const auto headerSize = validity ? MobileProtocolValidityHandoffHeaderSize
                                         : MobileProtocolHandoffHeaderSize;
        const std::size_t totalSize = headerSize +
            candidate.protocol.size() + engineConfiguration.size();
        if (totalSize > MaximumMobileProtocolHandoffBytes) {
            return {.error = MobileProtocolHandoffError::TooLarge};
        }
        std::vector<std::uint8_t> output;
        output.reserve(totalSize);
        const auto& magic = validity ? ValidityMagic : Magic;
        output.insert(output.end(), magic.begin(), magic.end());
        appendU32(output, static_cast<std::uint32_t>(totalSize));
        output.push_back(encodedEngine(descriptor->engine));
        output.push_back(encodedTransport(candidate.transport));
        output.push_back(static_cast<std::uint8_t>(payloadKind));
        output.push_back(static_cast<std::uint8_t>(candidate.protocol.size()));
        output.push_back(static_cast<std::uint8_t>(
            resolvedEndpoint.address.family));
        output.push_back(0U);
        appendU16(output, resolvedEndpoint.port);
        output.insert(
            output.end(), resolvedEndpoint.address.bytes.begin(),
            resolvedEndpoint.address.bytes.end());
        appendU32(
            output,
            static_cast<std::uint32_t>(engineConfiguration.size()));
        if (validity) {
            appendU64(output, validity->issuedAtUnixSeconds);
            appendU64(output, validity->refreshAfterUnixSeconds);
            appendU64(output, validity->notBeforeUnixSeconds);
            appendU64(output, validity->offlineUsableUntilUnixSeconds);
            appendU64(output, validity->continueExistingUntilUnixSeconds);
            appendU64(output, validity->notAfterUnixSeconds);
            appendU64(output, validity->epoch);
            appendU64(output, validityAnchor->wallUnixSeconds);
            appendU64(output, validityAnchor->elapsedMilliseconds);
            output.insert(output.end(), validityAnchor->bootId.begin(), validityAnchor->bootId.end());
            output.insert(output.end(), profileBinding.begin(), profileBinding.end());
            appendU64(output, manifestVersion);
            appendU64(output, validity->bootElapsedMilliseconds);
        }
        output.insert(
            output.end(), candidate.protocol.begin(),
            candidate.protocol.end());
        output.insert(
            output.end(), engineConfiguration.bytes().begin(),
            engineConfiguration.bytes().end());
        if (output.size() != totalSize) {
            profile::secureWipe(output);
            return {.error = MobileProtocolHandoffError::Malformed};
        }
        return {
            .payload = profile::SecretBytes(std::move(output)),
            .error = MobileProtocolHandoffError::None,
        };
    } catch (...) {
        return {.error = MobileProtocolHandoffError::Malformed};
    }
}

MobileProtocolHandoffDecoding decodeMobileProtocolHandoff(
    const std::span<const std::uint8_t> payload) noexcept
{
    try {
        if (payload.empty()) {
            return {.error = MobileProtocolHandoffError::Empty};
        }
        if (payload.size() > MaximumMobileProtocolHandoffBytes) {
            return {.error = MobileProtocolHandoffError::TooLarge};
        }
        if (payload.size() < MobileProtocolHandoffHeaderSize ||
            (!std::ranges::equal(payload.first(Magic.size()), Magic) &&
             !std::ranges::equal(payload.first(Magic.size()), ValidityMagic))) {
            return {.error = MobileProtocolHandoffError::UnsupportedVersion};
        }
        const bool hasValidity = payload[7U] == '2';
        const auto headerSize = hasValidity ? MobileProtocolValidityHandoffHeaderSize
                                            : MobileProtocolHandoffHeaderSize;
        std::optional<AgentProfileValidity> validity;
        std::optional<ProfileValidityClockSample> validityAnchor;
        std::string profileBinding;
        std::uint64_t manifestVersion = 0U;
        if (hasValidity) {
            if (payload.size() < headerSize) {
                return {.error = MobileProtocolHandoffError::Malformed};
            }
            validity = AgentProfileValidity{
                .issuedAtUnixSeconds = readU64(payload, 40U),
                .refreshAfterUnixSeconds = readU64(payload, 48U),
                .notBeforeUnixSeconds = readU64(payload, 56U),
                .offlineUsableUntilUnixSeconds = readU64(payload, 64U),
                .continueExistingUntilUnixSeconds = readU64(payload, 72U),
                .notAfterUnixSeconds = readU64(payload, 80U),
                .epoch = readU64(payload, 88U),
                .bootSessionId = std::string(reinterpret_cast<const char*>(payload.data() + 112U), 64U),
                .bootElapsedMilliseconds = readU64(payload, 248U),
            };
            validityAnchor = ProfileValidityClockSample{
                .wallUnixSeconds = readU64(payload, 96U),
                .elapsedMilliseconds = readU64(payload, 104U),
                .bootId = std::string(reinterpret_cast<const char*>(payload.data() + 112U), 64U),
            };
            profileBinding.assign(reinterpret_cast<const char*>(payload.data() + 176U), 64U);
            manifestVersion = readU64(payload, 240U);
            if (!isValidAgentProfileValidity(*validity) || !validAnchor(*validityAnchor) ||
                manifestVersion == 0U || !std::ranges::all_of(profileBinding, [](char value) {
                    return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
                }) ||
                validityAnchor->wallUnixSeconds < validity->notBeforeUnixSeconds ||
                validity->bootElapsedMilliseconds > validityAnchor->elapsedMilliseconds ||
                validityAnchor->wallUnixSeconds >= validity->offlineUsableUntilUnixSeconds) {
                return {.error = MobileProtocolHandoffError::Malformed};
            }
        }
        if (readU32(payload, TotalSizeOffset) != payload.size() ||
            payload[ReservedOffset] != 0U) {
            return {.error = MobileProtocolHandoffError::Malformed};
        }
        const auto engine = decodedEngine(payload[EngineOffset]);
        const auto transport = decodedTransport(payload[TransportOffset]);
        const auto payloadKind = static_cast<MobileProtocolPayloadKind>(
            payload[PayloadKindOffset]);
        const std::size_t protocolLength = payload[ProtocolLengthOffset];
        const std::size_t enginePayloadSize =
            readU32(payload, PayloadSizeOffset);
        if (!engine || !transport || protocolLength == 0U ||
            protocolLength > MaximumMobileProtocolCodeBytes ||
            enginePayloadSize == 0U ||
            enginePayloadSize > MaximumTypedProtocolConfigurationBytes ||
            headerSize + protocolLength +
                    enginePayloadSize != payload.size()) {
            return {.error = MobileProtocolHandoffError::Malformed};
        }
        std::string protocol(
            reinterpret_cast<const char*>(
                payload.data() + headerSize),
            protocolLength);
        const ProtocolDescriptor* descriptor =
            findProtocolDescriptor(protocol);
        if (!descriptor || descriptor->engine != *engine) {
            return {.error =
                MobileProtocolHandoffError::UnsupportedProtocol};
        }
        if (!protocolSupportsTransport(*descriptor, *transport)) {
            return {.error =
                MobileProtocolHandoffError::UnsupportedTransport};
        }
        WireGuardEndpoint resolvedEndpoint;
        resolvedEndpoint.address.family =
            static_cast<WireGuardAddressFamily>(
                payload[EndpointFamilyOffset]);
        std::ranges::copy(
            payload.subspan(EndpointAddressOffset, 16U),
            resolvedEndpoint.address.bytes.begin());
        resolvedEndpoint.port = readU16(payload, EndpointPortOffset);
        if (!canonicalAddress(resolvedEndpoint.address) ||
            resolvedEndpoint.port == 0U) {
            return {.error = MobileProtocolHandoffError::InvalidEndpoint};
        }
        std::vector<std::uint8_t> enginePayload(
            payload.begin() + static_cast<std::ptrdiff_t>(
                headerSize + protocolLength),
            payload.end());
        profile::SecretBytes secretPayload(std::move(enginePayload));
        const auto candidate = validationCandidate(protocol, *transport);
        const auto payloadError = validateEnginePayload(
            candidate, *descriptor, payloadKind, resolvedEndpoint,
            secretPayload);
        if (payloadError != MobileProtocolHandoffError::None) {
            return {.error = payloadError};
        }
        return {
            .handoff = MobileProtocolHandoff{
                .protocol = std::move(protocol),
                .engine = *engine,
                .transport = *transport,
                .payloadKind = payloadKind,
                .resolvedEndpoint = resolvedEndpoint,
                .validity = validity,
                .validityAnchor = std::move(validityAnchor),
                .profileBinding = std::move(profileBinding),
                .manifestVersion = manifestVersion,
                .engineConfiguration = std::move(secretPayload),
            },
            .error = MobileProtocolHandoffError::None,
        };
    } catch (...) {
        return {.error = MobileProtocolHandoffError::Malformed};
    }
}

std::string_view mobileProtocolHandoffErrorCode(
    const MobileProtocolHandoffError error) noexcept
{
    switch (error) {
    case MobileProtocolHandoffError::None:
        return "none";
    case MobileProtocolHandoffError::Empty:
        return "empty";
    case MobileProtocolHandoffError::TooLarge:
        return "too_large";
    case MobileProtocolHandoffError::Malformed:
        return "malformed";
    case MobileProtocolHandoffError::UnsupportedVersion:
        return "unsupported_version";
    case MobileProtocolHandoffError::UnsupportedProtocol:
        return "unsupported_protocol";
    case MobileProtocolHandoffError::UnsupportedTransport:
        return "unsupported_transport";
    case MobileProtocolHandoffError::InvalidEndpoint:
        return "invalid_endpoint";
    case MobileProtocolHandoffError::InvalidConfiguration:
        return "invalid_configuration";
    }
    return "unknown";
}

} // namespace devour::agent::mobile
