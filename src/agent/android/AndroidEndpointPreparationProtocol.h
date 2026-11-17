#pragma once

#include "agent/WireGuardConfiguration.h"
#include "agent/mobile/MobileStageProfileActivation.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent::android_endpoint::protocol {

inline constexpr std::size_t RequestHeaderSize = 32U;
inline constexpr std::size_t MaximumRequestSize =
    RequestHeaderSize + MaximumWireGuardEndpointHostnameBytes;
inline constexpr std::size_t ResponseSize = 44U;

enum class RequestMode : std::uint8_t {
    Numeric = 1U,
    Hostname = 2U,
};

enum class Status : std::uint8_t {
    Success = 1U,
    Unavailable = 2U,
    Failure = 3U,
};

struct Request {
    WireGuardEndpoint signedEndpoint;
    std::optional<std::string> hostname;
};

struct Response {
    Status status{Status::Failure};
    WireGuardIpAddress address;
    std::array<std::uint8_t, mobile::MobileRouteTokenBytes> routeToken{};
};

[[nodiscard]] std::vector<std::uint8_t> encodeRequest(
    const Request& request) noexcept;
[[nodiscard]] std::optional<Request> decodeRequest(
    std::span<const std::uint8_t> encoded) noexcept;

[[nodiscard]] std::array<std::uint8_t, ResponseSize> encodeResponse(
    const Response& response) noexcept;
[[nodiscard]] std::optional<Response> decodeResponse(
    std::span<const std::uint8_t> encoded) noexcept;

[[nodiscard]] Response failureResponse() noexcept;
[[nodiscard]] std::string_view statusCode(Status status) noexcept;

} // namespace devour::agent::android_endpoint::protocol
