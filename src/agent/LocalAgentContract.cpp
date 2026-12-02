#include "agent/LocalAgentContract.h"
#include "agent/OpenVpnLanContract.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/RoutingGeodataIndex.h"

#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <memory>
#include <optional>
#include <string>

#ifdef _WIN32
#define NOMINMAX
#include <windows.h>
#endif

namespace devour::agent {

bool isValidOperatorEgressProbe(const OperatorEgressProbe& probe) noexcept
{
    const auto validPin = [](const std::string& value) {
        return value.empty() || (value.size() == 64U && std::ranges::all_of(value,
            [](const char c) { return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'); }));
    };
    if (!validPin(probe.leafSha256) || !validPin(probe.spkiSha256) ||
        !probe.origin.starts_with("https://") || probe.origin.size() > 1024U) return false;
    const auto authority = std::string_view(probe.origin).substr(8U);
    if (authority.empty() || authority.find_first_of("/?#@\\") != std::string_view::npos) return false;
    std::string_view host = authority;
    std::string_view port;
    if (authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string_view::npos) return false;
        host = authority.substr(1U, close - 1U);
        if (close + 1U < authority.size()) {
            if (authority[close + 1U] != ':') return false;
            port = authority.substr(close + 2U);
            if (port.empty()) return false;
        }
        if (host.empty() || host.find(':') == std::string_view::npos ||
            !std::ranges::all_of(host, [](const char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || c == ':' || c == '.';
            })) return false;
        if (host.size() > 45U) return false;
        std::array<char, 46U> literal{};
        std::ranges::copy(host, literal.begin());
        const std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> address(
            a2i_IPADDRESS(literal.data()), &ASN1_OCTET_STRING_free);
        if (!address || ASN1_STRING_length(address.get()) != 16) return false;
    } else {
        const auto colon = authority.find(':');
        if (colon != std::string_view::npos) {
            host = authority.substr(0U, colon);
            port = authority.substr(colon + 1U);
            if (port.empty()) return false;
        }
        if (host.empty() || host.size() > 253U) return false;
        for (std::size_t start = 0U; start < host.size();) {
            const auto end = host.find('.', start);
            const auto label = host.substr(start, end == std::string_view::npos ? host.size() - start : end - start);
            if (label.empty() || label.size() > 63U || label.front() == '-' || label.back() == '-' ||
                !std::ranges::all_of(label, [](const char c) {
                    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-';
                })) return false;
            if (end == std::string_view::npos) break;
            start = end + 1U;
            if (start == host.size()) return false;
        }
    }
    if (!port.empty()) {
        unsigned value = 0U;
        const auto parsed = std::from_chars(port.data(), port.data() + port.size(), value);
        if (parsed.ec != std::errc{} || parsed.ptr != port.data() + port.size() || value == 0U || value > 65535U ||
            (port.size() > 1U && port.front() == '0')) return false;
    }
    return true;
}

std::string_view localAgentUnavailableReasonCode(const std::string_view raw) noexcept
{
    if (raw.empty() || raw.size() > 600U) return "component_unavailable";
    std::array<char, 600U> storage{};
    for (std::size_t i = 0; i < raw.size(); ++i) {
        const auto value = static_cast<unsigned char>(raw[i]);
        if (value < 0x20U || value > 0x7eU) return "component_unavailable";
        storage[i] = static_cast<char>(value >= 'A' && value <= 'Z' ? value + ('a' - 'A') : value);
    }
    const std::string_view text(storage.data(), raw.size());
    constexpr std::array<std::string_view, 5U> Known{
        "component_missing", "access_denied", "integrity_rejected", "driver_unavailable", "component_unavailable"};
    for (const auto code : Known) if (text == code) return code;
    const auto token = text.substr(0U, text.find_first_of(" [:"));
    if (token == "rb_boot_pin" || token == "rb_openvpn_candidate") return "integrity_rejected";
    if (token == "rb_openvpn_existing_required") return "component_missing";
    if (token == "rb_openvpn_adapter_refused") return "driver_unavailable";
    // Fixed native error numbers are language independent. The protected raw
    // diagnostic stays in the service; only this classification leaves it.
    const auto nativeError = [&text](const unsigned expected) {
        auto offset = text.find("win32");
        while (offset != std::string_view::npos) {
            auto at = offset + 5U;
            if (at == text.size() || (text[at] != ' ' && text[at] != '=')) {
                offset = text.find("win32", offset + 5U);
                continue;
            }
            while (at < text.size() && text[at] == ' ') ++at;
            if (at < text.size() && text[at] == '=') ++at;
            while (at < text.size() && text[at] == ' ') ++at;
            const auto first = at;
            unsigned number = 0U;
            while (at < text.size() && text[at] >= '0' && text[at] <= '9' && at - first < 4U)
                number = number * 10U + static_cast<unsigned>(text[at++] - '0');
            if (at != first && number == expected &&
                (at == text.size() || std::string_view(" ;,)}").find(text[at]) != std::string_view::npos)) return true;
            offset = text.find("win32", offset + 5U);
        }
        return false;
    };
    if (nativeError(5U)) return "access_denied";
    if (nativeError(2U) || nativeError(3U)) return "component_missing";
    return "component_unavailable";
}

bool isValidLocalAgentUnavailableProtocols(const LocalAgentCapabilities& capabilities) noexcept
{
    if (capabilities.unavailableProtocols.size() > protocolDescriptors().size()) return false;
    for (std::size_t index = 0U; index < capabilities.unavailableProtocols.size(); ++index) {
        const auto& item = capabilities.unavailableProtocols[index];
        if (!findProtocolDescriptor(item.protocol) || item.reasonCode.empty() ||
            item.reasonCode.size() > MaximumAgentUnavailableReasonBytes ||
            localAgentUnavailableReasonCode(item.reasonCode) != item.reasonCode ||
            std::ranges::find(capabilities.supportedProtocols, item.protocol) != capabilities.supportedProtocols.end()) return false;
        for (std::size_t previous = 0U; previous < index; ++previous)
            if (capabilities.unavailableProtocols[previous].protocol == item.protocol) return false;
    }
    return true;
}

bool localAgentStandbyPairSupported(
    const LocalAgentStandbyCapabilities& capabilities,
    const std::string_view activeProtocol, const std::string_view reserveProtocol) noexcept
{
    if (!capabilities.available || !capabilities.prepareCommandAvailable ||
        !capabilities.healthCommandAvailable || !capabilities.promoteCommandAvailable ||
        !capabilities.dropCommandAvailable || capabilities.maximumReserveTunnels == 0U ||
        findProtocolDescriptor(activeProtocol) == nullptr ||
        findProtocolDescriptor(reserveProtocol) == nullptr) return false;
    if (capabilities.extensionVersion == 1U) {
        return reserveProtocol == "wg_adaptive" && capabilities.wireGuardReserveAvailable &&
            (activeProtocol == "wg_adaptive" || (activeProtocol == "amneziawg" &&
                capabilities.activeAwgWireGuardReserveAvailable));
    }
    const auto protocolCount = protocolDescriptors().size();
    if (capabilities.extensionVersion != 2U ||
        capabilities.protocolPairs.size() > protocolCount * protocolCount) return false;
    return std::ranges::any_of(capabilities.protocolPairs, [&](const auto& pair) {
        return pair.activeProtocol == activeProtocol && pair.reserveProtocol == reserveProtocol;
    });
}

ProtectionSnapshot ILocalAgentClient::protectionStatus() { return {}; }
ProtectionSnapshot ILocalAgentClient::mutateProtection(
    ProtectionOperation, ProtectionMutation, std::string) { return {}; }
namespace {

bool canonicalRouteUuid(const std::string_view value) noexcept
{
    if (value.size() != 36U) return false;
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') return false;
        } else if (!((value[index] >= '0' && value[index] <= '9') ||
                     (value[index] >= 'a' && value[index] <= 'f'))) {
            return false;
        }
    }
    return true;
}

struct RouteAddress {
    std::array<unsigned char, 16U> bytes{};
    std::size_t length{0U};
    bool operator==(const RouteAddress&) const noexcept = default;
};

std::optional<RouteAddress> numericRouteAddress(const std::string& text)
{
    if (text.empty() || text.size() > MaximumTunnelRouteAddressBytes ||
        !std::ranges::all_of(text, [](const char value) {
            return (value >= '0' && value <= '9') ||
                (value >= 'a' && value <= 'f') ||
                (value >= 'A' && value <= 'F') || value == ':' || value == '.';
        })) {
        return std::nullopt;
    }
    const bool ipv6 = text.find(':') != std::string::npos;
    // Reject ambiguous historical IPv4 syntaxes, leading zeros and mapped
    // IPv6. Native route binding must see one unambiguous address family.
    if (!ipv6) {
        std::size_t start = 0U;
        for (unsigned int part = 0U; part < 4U; ++part) {
            const auto end = text.find('.', start);
            if ((part == 3U) != (end == std::string::npos)) return std::nullopt;
            const auto size = (end == std::string::npos ? text.size() : end) - start;
            if (size == 0U || size > 3U || (size > 1U && text[start] == '0')) return std::nullopt;
            unsigned int value = 0U;
            for (std::size_t index = start; index < start + size; ++index) {
                if (text[index] < '0' || text[index] > '9') return std::nullopt;
                value = value * 10U + static_cast<unsigned int>(text[index] - '0');
            }
            if (value > 255U) return std::nullopt;
            start += size + 1U;
        }
    } else if (text.find('.') != std::string::npos) {
        return std::nullopt;
    }
    std::unique_ptr<ASN1_OCTET_STRING, decltype(&ASN1_OCTET_STRING_free)> parsed(
        a2i_IPADDRESS(text.c_str()), ASN1_OCTET_STRING_free);
    if (!parsed || ASN1_STRING_length(parsed.get()) != (ipv6 ? 16 : 4)) return std::nullopt;
    RouteAddress result{.length = ipv6 ? 16U : 4U};
    const auto* bytes = ASN1_STRING_get0_data(parsed.get());
    std::copy_n(bytes, result.length, result.bytes.begin());
    if (!ipv6) {
        // This network, loopback, multicast, reserved/broadcast are never
        // usable tunnel sources or upstream DNS servers.
        if (bytes[0] == 0U || bytes[0] == 127U || bytes[0] >= 224U) return std::nullopt;
    } else {
        const bool firstTwelveZero = std::all_of(bytes, bytes + 12U,
            [](const auto value) { return value == 0U; });
        const bool mapped = std::all_of(bytes, bytes + 10U,
            [](const auto value) { return value == 0U; }) && bytes[10] == 0xffU && bytes[11] == 0xffU;
        if (firstTwelveZero || mapped || bytes[0] == 0xffU) return std::nullopt;
    }
    return result;
}

bool validRouteAddresses(const std::vector<std::string>& addresses)
{
    if (addresses.empty() || addresses.size() > MaximumTunnelRouteAddresses) return false;
    std::array<RouteAddress, MaximumTunnelRouteAddresses> seen{};
    std::size_t count = 0U;
    for (const auto& text : addresses) {
        const auto parsed = numericRouteAddress(text);
        if (!parsed || std::find(seen.begin(), seen.begin() + count, *parsed) != seen.begin() + count) {
            return false;
        }
        seen[count++] = *parsed;
    }
    return true;
}

} // namespace

bool isValidLocalAgentTunnelRoute(const LocalAgentTunnelRoute& route) noexcept
{
    try {
        return route.interfaceId != 0U && route.selection.manifestVersion != 0U &&
            canonicalRouteUuid(route.selection.profileId) &&
            canonicalRouteUuid(route.selection.deviceId) &&
            canonicalRouteUuid(route.selection.candidateId) &&
            validRouteAddresses(route.sourceAddresses) && validRouteAddresses(route.dnsServers);
    } catch (...) {
        return false;
    }
}

bool isValidLocalAgentTunnelIdentity(
    const LocalAgentTunnelIdentity& identity,
    const bool requireInterfaceId) noexcept
{
    try {
        return identity.generation != 0U &&
            (!requireInterfaceId || identity.interfaceId != 0U) &&
            identity.selection.manifestVersion != 0U &&
            canonicalRouteUuid(identity.selection.profileId) &&
            canonicalRouteUuid(identity.selection.deviceId) &&
            canonicalRouteUuid(identity.selection.candidateId);
    } catch (...) {
        return false;
    }
}

bool isCompatibleLocalAgentPromotionIdentityPair(
    const LocalAgentTunnelIdentity& active,
    const LocalAgentTunnelIdentity& reserve) noexcept
{
    try {
        // The active role may retain a superseded lease until handover.
        // The service must separately authorize the reserve against its current stage.
        return isValidLocalAgentTunnelIdentity(active, true) &&
            isValidLocalAgentTunnelIdentity(reserve, true) &&
            active.selection.profileId == reserve.selection.profileId &&
            active.selection.deviceId == reserve.selection.deviceId &&
            active.selection.manifestVersion <=
                reserve.selection.manifestVersion &&
            active.selection.candidateId !=
                reserve.selection.candidateId &&
            active.generation != reserve.generation &&
            active.interfaceId != reserve.interfaceId;
    } catch (...) {
        return false;
    }
}

bool isValidProfileBootSessionId(const std::string_view bootSessionId) noexcept
{
    return bootSessionId.size() == 64U &&
        std::ranges::all_of(bootSessionId, [](const char value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        });
}

bool isValidAgentProfileValidity(
    const AgentProfileValidity& validity) noexcept
{
    constexpr std::uint64_t MaximumUnixSeconds = 4102444800ULL;
    constexpr std::uint64_t MaximumOfflineSeconds = 48U * 60U * 60U;
    constexpr std::uint64_t MaximumContinuationSeconds = 24U * 60U * 60U;
    return validity.issuedAtUnixSeconds > 0U &&
        validity.epoch > 0U && isValidProfileBootSessionId(validity.bootSessionId) &&
        validity.issuedAtUnixSeconds <= validity.notBeforeUnixSeconds &&
        validity.notBeforeUnixSeconds <= validity.refreshAfterUnixSeconds &&
        validity.refreshAfterUnixSeconds < validity.offlineUsableUntilUnixSeconds &&
        validity.offlineUsableUntilUnixSeconds <= validity.continueExistingUntilUnixSeconds &&
        validity.continueExistingUntilUnixSeconds <= validity.notAfterUnixSeconds &&
        validity.notAfterUnixSeconds <= MaximumUnixSeconds &&
        validity.offlineUsableUntilUnixSeconds - validity.issuedAtUnixSeconds <=
            MaximumOfflineSeconds &&
        validity.continueExistingUntilUnixSeconds - validity.offlineUsableUntilUnixSeconds <=
            MaximumContinuationSeconds;
}

AgentEncryptionIdentityResult
ILocalAgentClient::encryptionIdentity()
{
    return {.error = LocalAgentError::Unavailable};
}

OpenVpnLanStatus ILocalAgentClient::openVpnLanStatus()
{ return {.error = LocalAgentError::CapabilityUnavailable, .errorCode = "lan_unavailable"}; }
OpenVpnLanStatus ILocalAgentClient::connectOpenVpnLan(OpenVpnLanConnectRequest, std::string)
{ return {.error = LocalAgentError::CapabilityUnavailable, .errorCode = "lan_unavailable"}; }
OpenVpnLanStatus ILocalAgentClient::disconnectOpenVpnLan(std::string)
{ return {.error = LocalAgentError::CapabilityUnavailable, .errorCode = "lan_unavailable"}; }
OpenVpnLanStatus ILocalAgentClient::releaseOpenVpnLanProtection(std::string)
{ return {.error = LocalAgentError::CapabilityUnavailable, .errorCode = "lan_unavailable"}; }

LocalAgentSessionResult ILocalAgentClient::connectSession(
    LocalAgentSessionSelection selection,
    std::string idempotencyKey)
{
    static_cast<void>(selection);
    static_cast<void>(idempotencyKey);
    return {.error = LocalAgentError::Unavailable};
}

LocalAgentSessionResult ILocalAgentClient::connectSession(LocalAgentSessionSelection selection,
    std::string idempotencyKey, SplitTunnelPolicy policy)
{
    if (!isValidSplitTunnelPolicy(policy)) return {.error = LocalAgentError::InvalidRequest};
    // A transport without the policy extension must refuse device routing
    // rules, never connect a full tunnel the user did not choose.
    if (policy.mode != SplitTunnelMode::Off || policy.routingRulesEnabled)
        return {.error = LocalAgentError::CapabilityUnavailable};
    return connectSession(std::move(selection), std::move(idempotencyKey));
}

LocalAgentSessionResult ILocalAgentClient::connectSession(LocalAgentSessionSelection selection,
    std::string idempotencyKey, SplitTunnelPolicy policy, std::optional<protection::Generation>)
{
    // Preserve custom/legacy adapters. The native pipe implementation enforces
    // the authority contract before it sends an automatic reconnect.
    return connectSession(std::move(selection), std::move(idempotencyKey), std::move(policy));
}

LocalAgentSessionResult ILocalAgentClient::disconnectSession(
    std::string idempotencyKey)
{
    static_cast<void>(idempotencyKey);
    return {.error = LocalAgentError::Unavailable};
}

LocalAgentSessionResult ILocalAgentClient::sessionStatus()
{
    return {.error = LocalAgentError::Unavailable};
}

LocalAgentResult ILocalAgentClient::cancelConnect()
{
    return {.error = LocalAgentError::CapabilityUnavailable};
}

LocalAgentSessionResult ILocalAgentClient::releaseProtection(
    std::string idempotencyKey)
{
    static_cast<void>(idempotencyKey);
    return {.error = LocalAgentError::Unavailable};
}

LocalAgentHealthResult ILocalAgentClient::sessionHealth()
{
    return {.error = LocalAgentError::Unavailable};
}

LocalAgentHealthResult ILocalAgentClient::counterHealth()
{
    auto legacy = sessionHealth();
    if (legacy.snapshot) legacy.snapshot->counterIdentity = {};
    return legacy;
}

LocalAgentTunnelRouteResult ILocalAgentClient::tunnelRoute()
{
    return {.error = LocalAgentError::Unavailable};
}

ConnectionDiagnosticCapabilities ILocalAgentClient::diagnosticCapabilities() { return {}; }
DiagnosticStartResult ILocalAgentClient::startConnectionDiagnostic(OpaqueOperationId) { return {}; }
DiagnosticPollResult ILocalAgentClient::pollConnectionDiagnostic(OpaqueJobId) { return {}; }
DiagnosticCancelResult ILocalAgentClient::cancelConnectionDiagnostic(OpaqueJobId) { return {}; }
LocalAgentTunnelRouteResult ILocalAgentClient::diagnosticTunnelRoute()
{ return {.error = LocalAgentError::CapabilityUnavailable}; }

LocalAgentStandbyCapabilities ILocalAgentClient::extensionCapabilities()
{
    return {};
}

LocalAgentStandbyResult ILocalAgentClient::prepareStandby(
    LocalAgentSessionSelection selection,
    std::string idempotencyKey)
{
    static_cast<void>(selection);
    static_cast<void>(idempotencyKey);
    return {
        .error = LocalAgentError::CapabilityUnavailable,
        .sessionError = LocalAgentSessionError::UnsupportedProtocol,
    };
}

LocalAgentStandbyResult ILocalAgentClient::prepareStandby(LocalAgentSessionSelection selection,
    std::string idempotencyKey, SplitTunnelPolicy policy)
{
    if (!isValidSplitTunnelPolicy(policy)) return {.error = LocalAgentError::InvalidRequest};
    if (policy.mode != SplitTunnelMode::Off) return {.error = LocalAgentError::CapabilityUnavailable};
    return prepareStandby(std::move(selection), std::move(idempotencyKey));
}

LocalAgentStandbyHealthResult ILocalAgentClient::standbyHealth()
{
    return {
        .error = LocalAgentError::CapabilityUnavailable,
        .sessionError = LocalAgentSessionError::HealthUnavailable,
    };
}

LocalAgentPromotionResult ILocalAgentClient::promoteStandby(
    LocalAgentTunnelIdentity expectedActive,
    LocalAgentTunnelIdentity expectedReserve,
    std::string idempotencyKey)
{
    static_cast<void>(expectedActive);
    static_cast<void>(expectedReserve);
    static_cast<void>(idempotencyKey);
    return {
        .error = LocalAgentError::CapabilityUnavailable,
        .sessionError = LocalAgentSessionError::UnsupportedProtocol,
    };
}

LocalAgentStandbyResult ILocalAgentClient::dropStandby(
    LocalAgentTunnelIdentity expectedReserve,
    std::string idempotencyKey)
{
    static_cast<void>(expectedReserve);
    static_cast<void>(idempotencyKey);
    return {
        .error = LocalAgentError::CapabilityUnavailable,
        .sessionError = LocalAgentSessionError::UnsupportedProtocol,
    };
}

LocalAgentResult ILocalAgentClient::setSplitTunnelPolicy(SplitTunnelPolicy)
{
    return {.error = LocalAgentError::CapabilityUnavailable};
}

namespace {

[[nodiscard]] constexpr std::uint32_t splitTunnelMask(const std::uint8_t length) noexcept
{
    return length == 0U ? 0U : length >= 32U ? 0xffffffffU : ~(0xffffffffU >> length);
}

} // namespace

bool isPublicSplitTunnelPrefix(const SplitTunnelPrefix& prefix) noexcept
{
    if (prefix.length < 1U || prefix.length > 32U) {
        return false;
    }
    const std::uint32_t mask = splitTunnelMask(prefix.length);
    if ((prefix.address & ~mask) != 0U) {
        return false;
    }
    // Ranges that never belong to a public site: this network, private,
    // CGNAT, loopback, link-local, benchmarking, multicast and reserved.
    struct Range { std::uint32_t network; std::uint8_t length; };
    static constexpr Range Reserved[] = {
        {0x00000000U, 8U}, {0x0a000000U, 8U}, {0x64400000U, 10U},
        {0x7f000000U, 8U}, {0xa9fe0000U, 16U}, {0xac100000U, 12U},
        {0xc0000000U, 24U}, {0xc0a80000U, 16U}, {0xc6120000U, 15U},
        {0xe0000000U, 4U}, {0xf0000000U, 4U},
    };
    for (const auto& range : Reserved) {
        const std::uint32_t common =
            splitTunnelMask((std::min)(range.length, prefix.length));
        if ((prefix.address & common) == (range.network & common)) {
            return false;
        }
    }
    return true;
}

bool isValidSplitTunnelPrefix(const SplitTunnelPrefix& prefix) noexcept
{
    if (prefix.length < 1U || prefix.length > 32U) {
        return false;
    }
    const std::uint32_t mask = splitTunnelMask(prefix.length);
    if ((prefix.address & ~mask) != 0U) {
        return false;
    }
    // Any network the user names may bypass the tunnel (private LANs and
    // wide ranges such as 64.0.0.0/2 included). Refused are only prefixes
    // that lie entirely inside ranges a gateway route would break: this
    // network, loopback, link-local, multicast and reserved/broadcast. A
    // wider prefix that merely contains them is fine: their more specific
    // system routes keep winning.
    struct Range { std::uint32_t network; std::uint8_t length; };
    static constexpr Range Unroutable[] = {
        {0x00000000U, 8U}, {0x7f000000U, 8U}, {0xa9fe0000U, 16U},
        {0xe0000000U, 4U}, {0xf0000000U, 4U},
    };
    for (const auto& range : Unroutable) {
        if (prefix.length >= range.length &&
            (prefix.address & splitTunnelMask(range.length)) == range.network) {
            return false;
        }
    }
    return true;
}

namespace {
bool ipv6PrefixOverlaps(const SplitTunnelIpv6Prefix& prefix,
    const SplitTunnelIpv6Prefix& other) noexcept
{
    const auto bits = (std::min)(prefix.length, other.length);
    for (std::size_t index = 0U; index < 16U; ++index) {
        const auto remaining = static_cast<int>(bits) - static_cast<int>(index * 8U);
        const auto mask = remaining >= 8 ? 0xffU : remaining <= 0 ? 0U : (0xffU << (8 - remaining)) & 0xffU;
        if ((prefix.address[index] & mask) != (other.address[index] & mask)) return false;
    }
    return true;
}

bool splitDomainContains(const std::string_view parent, const std::string_view child) noexcept
{
    return child == parent || (child.size() > parent.size() && child.ends_with(parent) &&
        child[child.size() - parent.size() - 1U] == '.');
}
} // namespace

bool isValidSplitTunnelIpv6Prefix(const SplitTunnelIpv6Prefix& prefix) noexcept
{
    if (prefix.length < 1U || prefix.length > 128U) return false;
    for (std::size_t index = 0U; index < prefix.address.size(); ++index) {
        const auto remaining = static_cast<int>(prefix.length) - static_cast<int>(index * 8U);
        const auto hostMask = remaining >= 8 ? 0U : remaining <= 0 ? 0xffU : (1U << (8 - remaining)) - 1U;
        if ((prefix.address[index] & hostMask) != 0U) return false;
    }
    // The selected routes must never capture localhost DNS, link-local or
    // multicast, including when a wider CIDR merely overlaps those ranges.
    static constexpr SplitTunnelIpv6Prefix Reserved[] = {
        {.address = {}, .length = 96U},
        {.address = {0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, 0xffU, 0xffU}, .length = 96U},
        {.address = {0xfeU, 0x80U}, .length = 10U},
        {.address = {0xffU}, .length = 8U},
    };
    for (const auto& reserved : Reserved)
        if (ipv6PrefixOverlaps(prefix, reserved)) return false;
    return true;
}

bool isPublicSplitTunnelIpv6Prefix(const SplitTunnelIpv6Prefix& prefix) noexcept
{
    return isValidSplitTunnelIpv6Prefix(prefix) && prefix.length >= 3U &&
        (prefix.address[0] & 0xe0U) == 0x20U;
}

bool isValidSplitTunnelDomain(const std::string_view domain) noexcept
{
    if (domain.empty() || domain.size() > MaximumSplitTunnelDomainBytes) return false;
    std::size_t start = 0U;
    bool nonNumeric = false;
    while (start < domain.size()) {
        const auto dot = domain.find('.', start);
        const auto end = dot == std::string_view::npos ? domain.size() : dot;
        const auto label = domain.substr(start, end - start);
        nonNumeric = false;
        if (label.empty() || label.size() > 63U || label.front() == '-' || label.back() == '-') return false;
        for (const auto c : label) {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return false;
            nonNumeric = nonNumeric || (c >= 'a' && c <= 'z');
        }
        if (end == domain.size()) return nonNumeric;
        start = end + 1U;
    }
    return false;
}

bool inverseSplitTunnelProtocolSupported(const std::string_view protocol) noexcept
{
    const auto* descriptor = findProtocolDescriptor(protocol);
    if (!descriptor) return false;
    switch (descriptor->engine) {
    case ProtocolEngineKind::WireGuard:
    case ProtocolEngineKind::AmneziaWireGuard:
    case ProtocolEngineKind::XrayReality:
    case ProtocolEngineKind::Hysteria2: return true;
    case ProtocolEngineKind::OpenVpn: return false;
    }
    return false;
}

bool applicationSplitTunnelProtocolSupported(const std::string_view protocol) noexcept
{
    return applicationSplitTunnelProtocolSupported(protocol, false);
}

bool applicationSplitTunnelProtocolSupported(const std::string_view protocol,
    const bool captureExtensions) noexcept
{
    // Xray selects an outbound after identifying the process. Native
    // adapters receive already-routed traffic and cannot steer it by app ID.
    const auto* descriptor = findProtocolDescriptor(protocol);
    return descriptor && (descriptor->engine == ProtocolEngineKind::XrayReality ||
        (captureExtensions && (descriptor->engine == ProtocolEngineKind::WireGuard ||
            descriptor->engine == ProtocolEngineKind::AmneziaWireGuard ||
            descriptor->engine == ProtocolEngineKind::Hysteria2)));
}

bool applicationSplitTunnelProtocolAdvertised(const LocalAgentCapabilities& capabilities,
    const std::string_view protocol) noexcept
{
    if (!capabilities.applicationSplitTunnelAvailable) return false;
    return capabilities.applicationSplitTunnelProtocols
        ? std::ranges::find(*capabilities.applicationSplitTunnelProtocols, protocol) !=
            capabilities.applicationSplitTunnelProtocols->end()
        : applicationSplitTunnelProtocolSupported(protocol);
}

namespace {

// Match ApplicationSplitDraft's BMP-only path normalization without opening
// the selected file or resolving aliases under the privileged service token.
bool decodeExecutablePath(const std::string_view path,
    std::array<wchar_t, MaximumSplitTunnelExecutableUtf16Units>& decoded,
    std::size_t& count) noexcept
{
    count = 0U;
    if (path.empty() || path.size() > MaximumSplitTunnelExecutableBytes) return false;
    for (std::size_t index = 0U; index < path.size();) {
        const auto first = static_cast<unsigned char>(path[index++]);
        std::uint32_t value = first;
        unsigned continuation = 0U;
        if (first >= 0xc2U && first <= 0xdfU) { value = first & 0x1fU; continuation = 1U; }
        else if (first >= 0xe0U && first <= 0xefU) { value = first & 0x0fU; continuation = 2U; }
        else if (first >= 0x80U) return false;
        if (index + continuation > path.size()) return false;
        for (unsigned offset = 0U; offset < continuation; ++offset) {
            const auto next = static_cast<unsigned char>(path[index++]);
            if ((next & 0xc0U) != 0x80U) return false;
            value = (value << 6U) | (next & 0x3fU);
        }
        if ((continuation == 1U && value < 0x80U) || (continuation == 2U && value < 0x800U) ||
            (value >= 0xd800U && value <= 0xdfffU) || value < 0x20U ||
            (value >= 0x7fU && value <= 0x9fU) || value == 0x00adU ||
            (value >= 0x0600U && value <= 0x0605U) || value == 0x061cU || value == 0x06ddU ||
            value == 0x070fU || (value >= 0x0890U && value <= 0x0891U) || value == 0x08e2U ||
            value == 0x180eU || (value >= 0x200bU && value <= 0x200fU) ||
            (value >= 0x2028U && value <= 0x202eU) || (value >= 0x2060U && value <= 0x2064U) ||
            (value >= 0x2066U && value <= 0x206fU) || value == 0xfeffU ||
            (value >= 0xfff9U && value <= 0xfffbU) || count == decoded.size()) return false;
        decoded[count++] = static_cast<wchar_t>(value);
    }
    return true;
}

constexpr wchar_t executableAsciiLower(const wchar_t character) noexcept
{
    return character >= L'A' && character <= L'Z' ? static_cast<wchar_t>(character + (L'a' - L'A')) : character;
}

bool executablePathEqual(const std::string_view left, const std::string_view right) noexcept
{
    std::array<wchar_t, MaximumSplitTunnelExecutableUtf16Units> lhs{}, rhs{};
    std::size_t lhsSize = 0U, rhsSize = 0U;
    if (!decodeExecutablePath(left, lhs, lhsSize) || !decodeExecutablePath(right, rhs, rhsSize) || lhsSize != rhsSize)
        return false;
#ifdef _WIN32
    return CompareStringOrdinal(lhs.data(), static_cast<int>(lhsSize), rhs.data(), static_cast<int>(rhsSize), TRUE) == CSTR_EQUAL;
#else
    for (std::size_t index = 0U; index < lhsSize; ++index)
        if (executableAsciiLower(lhs[index]) != executableAsciiLower(rhs[index])) return false;
    return true;
#endif
}

bool executableWhitespace(const wchar_t character) noexcept
{
    return character == L' ' || character == 0x00a0 || character == 0x1680 ||
        (character >= 0x2000 && character <= 0x200a) || character == 0x202f ||
        character == 0x205f || character == 0x3000;
}

bool reservedExecutableComponent(std::wstring_view component) noexcept
{
    component = component.substr(0U, component.find(L'.'));
    while (!component.empty() && executableWhitespace(component.front())) component.remove_prefix(1U);
    while (!component.empty() && executableWhitespace(component.back())) component.remove_suffix(1U);
    const auto equals = [&](const std::wstring_view expected) {
        if (component.size() != expected.size()) return false;
        for (std::size_t index = 0U; index < component.size(); ++index)
            if (executableAsciiLower(component[index]) != expected[index]) return false;
        return true;
    };
    if (equals(L"con") || equals(L"prn") || equals(L"aux") || equals(L"nul") ||
        equals(L"conin$") || equals(L"conout$") || equals(L"clock$")) return true;
    if (component.size() != 4U) return false;
    const auto prefix = component.substr(0U, 3U);
    const auto digit = component.back();
    const bool devicePrefix = (executableAsciiLower(prefix[0]) == L'c' && executableAsciiLower(prefix[1]) == L'o' &&
        executableAsciiLower(prefix[2]) == L'm') || (executableAsciiLower(prefix[0]) == L'l' &&
        executableAsciiLower(prefix[1]) == L'p' && executableAsciiLower(prefix[2]) == L't');
    return devicePrefix && ((digit >= L'1' && digit <= L'9') || digit == 0x00b9 || digit == 0x00b2 || digit == 0x00b3);
}

} // namespace

bool isValidSplitTunnelExecutable(const std::string_view path) noexcept
{
    std::array<wchar_t, MaximumSplitTunnelExecutableUtf16Units> decoded{};
    std::size_t size = 0U;
    if (!decodeExecutablePath(path, decoded, size) || size < 8U || decoded[0] < L'A' || decoded[0] > L'Z' ||
        decoded[1] != L':' || decoded[2] != L'\\') return false;
    const std::wstring_view value(decoded.data(), size);
    if (value.find_first_of(L"<>\"|*?%/", 3U) != std::wstring_view::npos ||
        value.find(L':', 2U) != std::wstring_view::npos) return false;
    std::wstring_view last;
    for (std::size_t start = 3U; start < value.size();) {
        const auto end = value.find(L'\\', start);
        const auto component = value.substr(start, end == std::wstring_view::npos ? value.size() - start : end - start);
        if (component.empty() || component.size() > 255U || component == L"." || component == L".." ||
            component.back() == L' ' || component.back() == L'.' || reservedExecutableComponent(component)) return false;
        last = component;
        if (end == std::wstring_view::npos) break;
        start = end + 1U;
        if (start == value.size()) return false;
    }
    if (last.size() <= 4U) return false;
    for (std::size_t index = 0U; index + 5U <= last.size(); ++index)
        if (last[index] == L'.' && executableAsciiLower(last[index + 1U]) == L'e' &&
            executableAsciiLower(last[index + 2U]) == L'x' && executableAsciiLower(last[index + 3U]) == L'e' &&
            last[index + 4U] == L' ') return false;
    const auto extension = last.substr(last.size() - 4U);
    return extension[0] == L'.' && executableAsciiLower(extension[1]) == L'e' &&
        executableAsciiLower(extension[2]) == L'x' && executableAsciiLower(extension[3]) == L'e';
}

namespace {

bool routingCategoryValid(const std::string_view value) noexcept
{
    // geosite/geoip list names: "category-ru", "geolocation-!cn", "ru-blocked".
    if (value.empty() || value.size() > 64U || value.front() == '-' || value.front() == '.') return false;
    for (const auto c : value)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '!' || c == '.'))
            return false;
    return true;
}

bool parseRoutingPrefixLength(const std::string_view text, const unsigned maximum, unsigned& length) noexcept
{
    if (text.empty() || text.size() > 3U || (text.size() > 1U && text.front() == '0')) return false;
    unsigned value = 0U;
    for (const auto c : text) {
        if (c < '0' || c > '9') return false;
        value = value * 10U + static_cast<unsigned>(c - '0');
    }
    if (value > maximum) return false;
    length = value;
    return true;
}

bool parseRoutingIpv4(const std::string_view text, std::array<std::uint8_t, 4>& bytes) noexcept
{
    std::size_t start = 0U;
    for (std::size_t index = 0U; index < 4U; ++index) {
        const auto dot = text.find('.', start);
        if ((index < 3U) == (dot == std::string_view::npos)) return false;
        const auto part = text.substr(start, (dot == std::string_view::npos ? text.size() : dot) - start);
        unsigned value = 0U;
        if (!parseRoutingPrefixLength(part, 255U, value)) return false;
        bytes[index] = static_cast<std::uint8_t>(value);
        start = dot + 1U;
    }
    return true;
}

bool parseRoutingIpv6(const std::string_view text, std::array<std::uint8_t, 16>& bytes) noexcept
{
    // Hex groups with at most one "::"; no embedded IPv4, no zone.
    bytes = {};
    const auto gap = text.find("::");
    if (gap != std::string_view::npos && text.find("::", gap + 1U) != std::string_view::npos) return false;
    const auto parseGroups = [](std::string_view part, std::array<std::uint16_t, 8>& groups, std::size_t& count) {
        count = 0U;
        if (part.empty()) return true;
        std::size_t start = 0U;
        while (true) {
            const auto colon = part.find(':', start);
            const auto group = part.substr(start, (colon == std::string_view::npos ? part.size() : colon) - start);
            if (group.empty() || group.size() > 4U || count == groups.size()) return false;
            std::uint16_t value = 0U;
            for (const auto c : group) {
                unsigned digit = 0U;
                if (c >= '0' && c <= '9') digit = static_cast<unsigned>(c - '0');
                else if (c >= 'a' && c <= 'f') digit = static_cast<unsigned>(c - 'a' + 10);
                else return false;
                value = static_cast<std::uint16_t>((value << 4U) | digit);
            }
            groups[count++] = value;
            if (colon == std::string_view::npos) return true;
            start = colon + 1U;
        }
    };
    std::array<std::uint16_t, 8> head{}, tail{};
    std::size_t headCount = 0U, tailCount = 0U;
    if (gap == std::string_view::npos) {
        if (!parseGroups(text, head, headCount) || headCount != 8U) return false;
    } else {
        if (!parseGroups(text.substr(0U, gap), head, headCount) ||
            !parseGroups(text.substr(gap + 2U), tail, tailCount) || headCount + tailCount > 7U) return false;
    }
    for (std::size_t index = 0U; index < headCount; ++index) {
        bytes[index * 2U] = static_cast<std::uint8_t>(head[index] >> 8U);
        bytes[index * 2U + 1U] = static_cast<std::uint8_t>(head[index]);
    }
    for (std::size_t index = 0U; index < tailCount; ++index) {
        const auto slot = 8U - tailCount + index;
        bytes[slot * 2U] = static_cast<std::uint8_t>(tail[index] >> 8U);
        bytes[slot * 2U + 1U] = static_cast<std::uint8_t>(tail[index]);
    }
    return true;
}

template <std::size_t Size>
bool routingHostBitsClear(const std::array<std::uint8_t, Size>& bytes, const unsigned length) noexcept
{
    for (std::size_t bit = length; bit < Size * 8U; ++bit)
        if ((bytes[bit / 8U] >> (7U - bit % 8U)) & 1U) return false;
    return true;
}

} // namespace

bool isValidRoutingDomainMatcher(const std::string_view matcher) noexcept
{
    if (matcher.empty() || matcher.size() > MaximumRoutingMatcherBytes) return false;
    const auto value = [&](const std::string_view prefix) -> std::optional<std::string_view> {
        if (matcher.substr(0U, prefix.size()) != prefix) return std::nullopt;
        return matcher.substr(prefix.size());
    };
    if (const auto domain = value("domain:")) return isValidSplitTunnelDomain(*domain);
    if (const auto full = value("full:")) return isValidSplitTunnelDomain(*full);
    if (const auto keyword = value("keyword:")) {
        if (keyword->empty() || keyword->size() > MaximumSplitTunnelDomainBytes) return false;
        for (const auto c : *keyword)
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.')) return false;
        return true;
    }
    if (const auto regexp = value("regexp:")) {
        // Go RE2 syntax, linear time in the engine; printable ASCII only here.
        if (regexp->empty()) return false;
        for (const auto c : *regexp)
            if (static_cast<unsigned char>(c) < 0x20U || static_cast<unsigned char>(c) > 0x7eU) return false;
        return true;
    }
    if (const auto geosite = value("geosite:")) {
        const auto at = geosite->find('@');
        // Only lists the shipped geosite.dat contains: an unknown one would
        // stop the engine at start instead of being refused here.
        if (!routingCategoryValid(geosite->substr(0U, at)) ||
            !std::ranges::binary_search(geodata::GeositeCategories, geosite->substr(0U, at))) return false;
        if (at == std::string_view::npos) return true;
        auto attribute = geosite->substr(at + 1U);
        if (!attribute.empty() && attribute.front() == '!') attribute.remove_prefix(1U);
        if (attribute.empty() || attribute.size() > 64U) return false;
        for (const auto c : attribute)
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
        return true;
    }
    return false;
}

bool isValidRoutingIpMatcher(const std::string_view matcher) noexcept
{
    if (matcher.empty() || matcher.size() > 64U) return false;
    if (matcher.substr(0U, 6U) == "geoip:") {
        auto code = matcher.substr(6U);
        if (!code.empty() && code.front() == '!') code.remove_prefix(1U);
        return routingCategoryValid(code) && std::ranges::binary_search(geodata::GeoipCategories, code);
    }
    const auto slash = matcher.find('/');
    const auto address = matcher.substr(0U, slash);
    const bool ipv6 = address.find(':') != std::string_view::npos;
    unsigned length = ipv6 ? 128U : 32U;
    if (slash != std::string_view::npos &&
        !parseRoutingPrefixLength(matcher.substr(slash + 1U), ipv6 ? 128U : 32U, length)) return false;
    if (ipv6) {
        std::array<std::uint8_t, 16> bytes{};
        return parseRoutingIpv6(address, bytes) && routingHostBitsClear(bytes, length);
    }
    std::array<std::uint8_t, 4> bytes{};
    return parseRoutingIpv4(address, bytes) && routingHostBitsClear(bytes, length);
}

bool isValidRoutingRules(const SplitTunnelPolicy& policy) noexcept
{
    if (!policy.routingRulesEnabled)
        return policy.routingRules.empty() && policy.routingFinal == RoutingRuleAction::Proxy;
    if ((policy.routingFinal != RoutingRuleAction::Proxy && policy.routingFinal != RoutingRuleAction::Direct) ||
        policy.routingRules.size() > MaximumRoutingRules) return false;
    try {
        std::size_t total = 0U;
        for (const auto& rule : policy.routingRules) {
            if (rule.action != RoutingRuleAction::Direct && rule.action != RoutingRuleAction::Proxy &&
                rule.action != RoutingRuleAction::Block) return false;
            if (rule.network != RoutingRuleNetwork::Any && rule.network != RoutingRuleNetwork::Tcp &&
                rule.network != RoutingRuleNetwork::Udp) return false;
            const auto count = rule.domains.size() + rule.ips.size();
            if (count == 0U || count > MaximumRoutingRuleMatchers) return false;
            total += count;
            if (total > MaximumRoutingMatchersTotal) return false;
            for (const auto& domain : rule.domains) if (!isValidRoutingDomainMatcher(domain)) return false;
            for (const auto& ip : rule.ips) if (!isValidRoutingIpMatcher(ip)) return false;
            auto domains = rule.domains;
            auto ips = rule.ips;
            std::ranges::sort(domains);
            std::ranges::sort(ips);
            if (std::ranges::adjacent_find(domains) != domains.end() ||
                std::ranges::adjacent_find(ips) != ips.end()) return false;
        }
    } catch (...) {
        return false;
    }
    return true;
}

bool routingRulesProtocolSupported(const std::string_view protocol) noexcept
{
    const auto* descriptor = findProtocolDescriptor(protocol);
    if (!descriptor) return false;
#ifdef _WIN32
    if (descriptor->engine == ProtocolEngineKind::WireGuard ||
        descriptor->engine == ProtocolEngineKind::AmneziaWireGuard ||
        descriptor->engine == ProtocolEngineKind::Hysteria2) return true;
#endif
    return descriptor->engine == ProtocolEngineKind::XrayReality;
}

bool isValidSplitTunnelPolicy(const SplitTunnelPolicy& policy) noexcept
{
    if (!isValidRoutingRules(policy)) return false;
    if (policy.routingRulesEnabled && (!policy.prefixes.empty() || !policy.ipv6Prefixes.empty() ||
            !policy.domains.empty() || policy.mode != policy.applicationsMode)) return false;
#ifndef _WIN32
    if (policy.routingRulesEnabled && policy.applicationsMode != SplitTunnelMode::Off) return false;
#endif
    const auto total = policy.prefixes.size() + policy.ipv6Prefixes.size() + policy.domains.size();
    if (policy.applicationsMode == SplitTunnelMode::Off) {
        if (!policy.executables.empty()) return false;
    } else if (policy.applicationsMode != policy.mode ||
        (policy.applicationsMode != SplitTunnelMode::Include && policy.applicationsMode != SplitTunnelMode::Exclude)) return false;
    if (policy.executables.size() > MaximumSplitTunnelExecutables) return false;
    for (std::size_t index = 0U; index < policy.executables.size(); ++index) {
        if (!isValidSplitTunnelExecutable(policy.executables[index])) return false;
        for (std::size_t previous = 0U; previous < index; ++previous)
            if (executablePathEqual(policy.executables[index], policy.executables[previous])) return false;
    }
    if (policy.mode == SplitTunnelMode::Off) return total == 0U;
    if ((policy.mode != SplitTunnelMode::Exclude && policy.mode != SplitTunnelMode::Include) ||
        total > MaximumSplitTunnelPrefixes || policy.domains.size() > MaximumSplitTunnelDomains ||
        (policy.mode == SplitTunnelMode::Exclude && ((policy.prefixes.empty() && policy.domains.empty() &&
            policy.applicationsMode != SplitTunnelMode::Exclude) || !policy.ipv6Prefixes.empty()))) return false;
    for (std::size_t index = 0U; index < policy.prefixes.size(); ++index) {
        const auto& prefix = policy.prefixes[index];
        if (!isValidSplitTunnelPrefix(prefix)) return false;
        if (policy.mode == SplitTunnelMode::Include) {
            struct Range { std::uint32_t address; std::uint8_t length; };
            static constexpr Range Reserved[] = {{0U, 8U}, {0x7f000000U, 8U}, {0xa9fe0000U, 16U},
                {0xe0000000U, 4U}, {0xf0000000U, 4U}};
            for (const auto& reserved : Reserved) {
                const auto common = splitTunnelMask((std::min)(prefix.length, reserved.length));
                if ((prefix.address & common) == (reserved.address & common)) return false;
            }
        }
        for (std::size_t previous = 0U; previous < index; ++previous) {
            const auto& other = policy.prefixes[previous];
            const auto common = splitTunnelMask((std::min)(other.length, prefix.length));
            if ((other.address & common) == (prefix.address & common)) return false;
        }
    }
    for (std::size_t index = 0U; index < policy.ipv6Prefixes.size(); ++index) {
        if (!isValidSplitTunnelIpv6Prefix(policy.ipv6Prefixes[index])) return false;
        for (std::size_t previous = 0U; previous < index; ++previous)
            if (ipv6PrefixOverlaps(policy.ipv6Prefixes[previous], policy.ipv6Prefixes[index])) return false;
    }
    for (std::size_t index = 0U; index < policy.domains.size(); ++index) {
        if (!isValidSplitTunnelDomain(policy.domains[index])) return false;
        for (std::size_t previous = 0U; previous < index; ++previous)
            if (splitDomainContains(policy.domains[previous], policy.domains[index]) ||
                splitDomainContains(policy.domains[index], policy.domains[previous])) return false;
    }
    return true;
}

LocalAgentCapabilities UnavailableLocalAgentClient::capabilities()
{
    return {};
}

LocalAgentResult UnavailableLocalAgentClient::stageProfile(
    StageProfileRequest request)
{
    static_cast<void>(request);
    return {.error = LocalAgentError::Unavailable};
}

std::string_view localAgentErrorCode(
    const LocalAgentError error) noexcept
{
    switch (error) {
    case LocalAgentError::None:
        return "none";
    case LocalAgentError::Unavailable:
        return "unavailable";
    case LocalAgentError::ProtocolVersionMismatch:
        return "protocol_version_mismatch";
    case LocalAgentError::AuthenticationRequired:
        return "authentication_required";
    case LocalAgentError::InvalidRequest:
        return "invalid_request";
    case LocalAgentError::CapabilityUnavailable:
        return "capability_unavailable";
    case LocalAgentError::Rejected:
        return "rejected";
    case LocalAgentError::ProfileExpired:
        return "profile_expired";
    case LocalAgentError::ClockUntrusted:
        return "clock_untrusted";
    case LocalAgentError::ProfileNotYetValid:
        return "profile_not_yet_valid";
    case LocalAgentError::SplitPolicyRecoveryRequired:
        return "split_policy_recovery_required";
    case LocalAgentError::RoutingRuleNetworkUnsupported:
        return "routing_rule_network_unsupported";
    case LocalAgentError::ApplicationSplitAmneziaWireGuardUnsupported:
        return "application_split_amneziawg_unsupported";
    case LocalAgentError::RoutingRulesApplyFailed:
        return "routing_rules_apply_failed";
    case LocalAgentError::RoutingRulesRollbackFailed:
        return "routing_rules_rollback_failed";
    }
    return "unknown";
}

std::string_view localAgentSessionErrorCode(
    const LocalAgentSessionError error) noexcept
{
    switch (error) {
    case LocalAgentSessionError::None:
        return "none";
    case LocalAgentSessionError::RecoveryRequired:
        return "recovery_required";
    case LocalAgentSessionError::RecoveryFailure:
        return "recovery_failure";
    case LocalAgentSessionError::ProfileUnavailable:
        return "profile_unavailable";
    case LocalAgentSessionError::ProfileNotApplied:
        return "profile_not_applied";
    case LocalAgentSessionError::SelectionMismatch:
        return "selection_mismatch";
    case LocalAgentSessionError::CandidateUnavailable:
        return "candidate_unavailable";
    case LocalAgentSessionError::UnsupportedProtocol:
        return "unsupported_protocol";
    case LocalAgentSessionError::DecryptionFailure:
        return "decryption_failure";
    case LocalAgentSessionError::AdapterFailure:
        return "adapter_failure";
    case LocalAgentSessionError::CleanupFailure:
        return "cleanup_failure";
    case LocalAgentSessionError::JournalFailure:
        return "journal_failure";
    case LocalAgentSessionError::HealthUnavailable:
        return "health_unavailable";
    case LocalAgentSessionError::ConnectDeadlineExceeded:
        return "connect_deadline_exceeded";
    case LocalAgentSessionError::ProfileNotYetValid:
        return "profile_not_yet_valid";
    case LocalAgentSessionError::ProfileExpired:
        return "profile_expired";
    case LocalAgentSessionError::ClockUntrusted:
        return "clock_untrusted";
    }
    return "unknown";
}

std::string stageProfileIdempotencyKey(
    const StageProfileRequest& request)
{
    return std::string(request.localKeySource ? "stage-local-keys:" : "stage-profile:") + request.profileId + ":" +
        std::to_string(request.manifestVersion);
}

LocalAgentResult ILocalAgentClient::stageLocalKeys(StageProfileRequest)
{
    return {.error = LocalAgentError::CapabilityUnavailable};
}

bool isValidLocalKeyStage(const StageProfileRequest& request) noexcept
{
    const auto uuid = [](const std::string& value) {
        if (value.size() != 36U || value[14] != '4' ||
            (value[19] != '8' && value[19] != '9' && value[19] != 'a' && value[19] != 'b')) return false;
        for (std::size_t index = 0U; index < value.size(); ++index) {
            if (index == 8U || index == 13U || index == 18U || index == 23U) {
                if (value[index] != '-') return false;
            } else if (!((value[index] >= '0' && value[index] <= '9') ||
                (value[index] >= 'a' && value[index] <= 'f'))) return false;
        }
        return true;
    };
    if (!request.localKeySource || request.localKeySource->serverId != request.profileId ||
        !uuid(request.profileId) || !uuid(request.deviceId) || request.manifestVersion == 0U ||
        request.protocolVersion != LocalAgentProtocolVersion ||
        request.connectGraceSeconds < MinimumConnectGraceSeconds || request.connectGraceSeconds > MaximumConnectGraceSeconds ||
        request.expectedExitRegion != "local" ||
        request.validity || request.operatorEgressProbe || request.candidates.empty() ||
        request.candidates.size() > MaximumAgentCandidates) return false;
    return std::ranges::all_of(request.candidates, [&](const auto& candidate) {
        const auto& protocol = candidate.protocol;
        const bool supportedLocalProtocol = protocol == "xray_client" || protocol == "vless_tls" ||
            protocol == "vmess" || protocol == "trojan" || protocol == "shadowsocks" || protocol == "hysteria2" ||
            protocol == "wg_adaptive" || protocol == "amneziawg";
        const auto* descriptor = findProtocolDescriptor(protocol);
        return uuid(candidate.id) && supportedLocalProtocol && descriptor &&
            protocolSupportsTransport(*descriptor, candidate.transport) &&
            std::ranges::count(request.candidates, candidate.id, &AgentProfileCandidate::id) == 1 &&
            candidate.entryCode == "local" && candidate.faultDomain == request.localKeySource->serverId &&
            candidate.probePolicy == AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    });
}

LocalAgentError localAgentStageValidityError(
    const LocalAgentSessionError error) noexcept
{
    switch (error) {
    case LocalAgentSessionError::None:
        return LocalAgentError::None;
    case LocalAgentSessionError::ProfileExpired:
        return LocalAgentError::ProfileExpired;
    case LocalAgentSessionError::ClockUntrusted:
        return LocalAgentError::ClockUntrusted;
    case LocalAgentSessionError::ProfileNotYetValid:
        return LocalAgentError::ProfileNotYetValid;
    default:
        return LocalAgentError::Rejected;
    }
}

} // namespace devour::agent
