#include "agent/apple/AppleMobileVpnPlatformRuntime.h"

#if defined(__APPLE__)

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <ranges>
#include <utility>

namespace devour::agent::apple_tunnel {
namespace {

struct AddrInfoDeleter {
    void operator()(addrinfo* value) const noexcept
    {
        if (value != nullptr) {
            freeaddrinfo(value);
        }
    }
};

[[nodiscard]] std::optional<WireGuardIpAddress> addressFrom(
    const sockaddr* value,
    const socklen_t length) noexcept
{
    WireGuardIpAddress result;
    if (value != nullptr && value->sa_family == AF_INET &&
        length >= static_cast<socklen_t>(sizeof(sockaddr_in))) {
        result.family = WireGuardAddressFamily::Ipv4;
        const auto* ipv4 = reinterpret_cast<const sockaddr_in*>(value);
        std::memcpy(
            result.bytes.data(), &ipv4->sin_addr,
            sizeof(ipv4->sin_addr));
    } else if (value != nullptr && value->sa_family == AF_INET6 &&
               length >= static_cast<socklen_t>(sizeof(sockaddr_in6))) {
        result.family = WireGuardAddressFamily::Ipv6;
        const auto* ipv6 = reinterpret_cast<const sockaddr_in6*>(value);
        std::memcpy(
            result.bytes.data(), &ipv6->sin6_addr,
            sizeof(ipv6->sin6_addr));
    } else {
        return std::nullopt;
    }
    return isValidWireGuardEndpointAddress(result)
        ? std::optional<WireGuardIpAddress>{result}
        : std::nullopt;
}

[[nodiscard]] profile::SecretBytes randomRouteToken() noexcept
{
    try {
        std::vector<std::uint8_t> token(mobile::MobileRouteTokenBytes);
        for (int attempt = 0; attempt < 2; ++attempt) {
            if (RAND_bytes(token.data(), static_cast<int>(token.size())) == 1 &&
                std::ranges::any_of(token, [](const std::uint8_t byte) {
                    return byte != 0U;
                })) {
                return profile::SecretBytes(std::move(token));
            }
        }
    } catch (...) {
    }
    return {};
}

[[nodiscard]] mobile::MobileVpnPlatformError mapError(
    const ApplePacketTunnelControllerError error) noexcept
{
    switch (error) {
    case ApplePacketTunnelControllerError::None:
        return mobile::MobileVpnPlatformError::None;
    case ApplePacketTunnelControllerError::ProfileValidityRejected:
        return mobile::MobileVpnPlatformError::ProfileValidityRejected;
    case ApplePacketTunnelControllerError::InvalidRequest:
    case ApplePacketTunnelControllerError::Busy:
        return mobile::MobileVpnPlatformError::InvalidRequest;
    case ApplePacketTunnelControllerError::Unavailable:
        return mobile::MobileVpnPlatformError::PlatformUnavailable;
    case ApplePacketTunnelControllerError::HandoffFailure:
    case ApplePacketTunnelControllerError::PreferencesFailure:
    case ApplePacketTunnelControllerError::StartFailure:
    case ApplePacketTunnelControllerError::StopFailure:
        return mobile::MobileVpnPlatformError::SystemFailure;
    }
    return mobile::MobileVpnPlatformError::SystemFailure;
}

[[nodiscard]] mobile::MobileVpnPlatformState mapState(
    const ApplePacketTunnelState state) noexcept
{
    switch (state) {
    case ApplePacketTunnelState::Unavailable:
        return mobile::MobileVpnPlatformState::Unavailable;
    case ApplePacketTunnelState::Disconnected:
        return mobile::MobileVpnPlatformState::Ready;
    case ApplePacketTunnelState::Connecting:
    case ApplePacketTunnelState::Reasserting:
        return mobile::MobileVpnPlatformState::Starting;
    case ApplePacketTunnelState::Connected:
        return mobile::MobileVpnPlatformState::Active;
    case ApplePacketTunnelState::Disconnecting:
        return mobile::MobileVpnPlatformState::Stopping;
    case ApplePacketTunnelState::Invalid:
        return mobile::MobileVpnPlatformState::Failed;
    }
    return mobile::MobileVpnPlatformState::Unavailable;
}

} // namespace

std::optional<mobile::MobileEndpointPreparation>
AppleMobileEndpointPreparer::prepare(
    const WireGuardEndpoint& signedEndpoint,
    const std::optional<std::string_view> hostname) noexcept
{
    try {
        if (signedEndpoint.port == 0U) {
            return std::nullopt;
        }
        WireGuardIpAddress address = signedEndpoint.address;
        if (hostname.has_value()) {
            if (!isCanonicalWireGuardEndpointHostname(*hostname)) {
                return std::nullopt;
            }
            const std::string host(*hostname);
            addrinfo hints{};
            hints.ai_family = AF_UNSPEC;
            hints.ai_socktype = SOCK_DGRAM;
            hints.ai_protocol = IPPROTO_UDP;
            addrinfo* raw = nullptr;
            if (getaddrinfo(host.c_str(), nullptr, &hints, &raw) != 0 ||
                raw == nullptr) {
                return std::nullopt;
            }
            const std::unique_ptr<addrinfo, AddrInfoDeleter> results(raw);
            std::optional<WireGuardIpAddress> resolved;
            for (const addrinfo* item = results.get(); item != nullptr;
                 item = item->ai_next) {
                resolved = addressFrom(
                    item->ai_addr,
                    static_cast<socklen_t>(item->ai_addrlen));
                if (resolved.has_value()) {
                    break;
                }
            }
            if (!resolved.has_value()) {
                return std::nullopt;
            }
            address = *resolved;
        } else if (!isValidWireGuardEndpointAddress(address)) {
            return std::nullopt;
        }

        auto routeToken = randomRouteToken();
        if (routeToken.size() != mobile::MobileRouteTokenBytes) {
            return std::nullopt;
        }
        return mobile::MobileEndpointPreparation{
            .address = address,
            .routeToken = std::move(routeToken),
        };
    } catch (...) {
        return std::nullopt;
    }
}

AppleMobileVpnPlatformRuntime::AppleMobileVpnPlatformRuntime(
    std::string providerBundleIdentifier,
    std::string localizedDescription,
    std::string handoffService,
    std::string keychainAccessGroup)
    : controller_(
          std::move(providerBundleIdentifier),
          std::move(localizedDescription),
          std::move(handoffService),
          std::move(keychainAccessGroup))
{
}

mobile::MobileVpnPlatformSnapshot
AppleMobileVpnPlatformRuntime::snapshot() noexcept
{
    return map(controller_.snapshot());
}

mobile::MobileVpnPlatformSnapshot
AppleMobileVpnPlatformRuntime::requestConsent() noexcept
{
    // Apple asks for VPN permission as part of saving/starting the provider
    // configuration. There is no separate secret-bearing consent operation.
    return snapshot();
}

mobile::MobileVpnPlatformSnapshot
AppleMobileVpnPlatformRuntime::startPreparedOwned(
    profile::SecretBytes handoff,
    profile::SecretBytes routeToken) noexcept
{
    // The route token proves endpoint preparation to the main process. Apple
    // packet-tunnel sockets are kept outside their own virtual interface by
    // NetworkExtension, so no token crosses startTunnel(options:).
    static_cast<void>(routeToken);
    const auto error = controller_.startPreparedOwned(std::move(handoff));
    if (error != ApplePacketTunnelControllerError::None) {
        return {
            .state = mobile::MobileVpnPlatformState::Failed,
            .error = mapError(error),
            .generation = generation_.load(),
        };
    }
    generation_.fetch_add(1U);
    return map(controller_.snapshot());
}

mobile::MobileVpnPlatformSnapshot AppleMobileVpnPlatformRuntime::stop() noexcept
{
    const auto error = controller_.stop();
    generation_.fetch_add(1U);
    auto result = map(controller_.snapshot());
    if (error != ApplePacketTunnelControllerError::None) {
        result.error = mapError(error);
    }
    return result;
}

mobile::MobileVpnPlatformSnapshot AppleMobileVpnPlatformRuntime::map(
    const ApplePacketTunnelSnapshot& snapshot) const noexcept
{
    const auto state = mapState(snapshot.state);
    return {
        .state = state,
        .error = mapError(snapshot.error),
        .trafficContained = state == mobile::MobileVpnPlatformState::Active,
        .engineRunning = state == mobile::MobileVpnPlatformState::Active,
        .generation = generation_.load(),
    };
}

} // namespace devour::agent::apple_tunnel

#endif
