#include "agent/android/AndroidEndpointPreparationProtocol.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace devour::agent::android_endpoint::protocol {
namespace {

constexpr std::array<std::uint8_t, 8> RequestMagic{
    'R', 'B', 'E', 'P', '0', '0', '0', '1',
};
constexpr std::array<std::uint8_t, 8> ResponseMagic{
    'R', 'B', 'E', 'Q', '0', '0', '0', '1',
};
constexpr std::size_t ModeOffset = 8U;
constexpr std::size_t FamilyOffset = 9U;
constexpr std::size_t HostnameSizeOffset = 10U;
constexpr std::size_t PortOffset = 12U;
constexpr std::size_t RequestReservedOffset = 14U;
constexpr std::size_t RequestAddressOffset = 16U;
constexpr std::size_t StatusOffset = 8U;
constexpr std::size_t ResponseFamilyOffset = 9U;
constexpr std::size_t ResponseReservedOffset = 10U;
constexpr std::size_t ResponseAddressOffset = 12U;
constexpr std::size_t RouteTokenOffset = 28U;
static_assert(RequestAddressOffset + 16U == RequestHeaderSize);
static_assert(RouteTokenOffset + mobile::MobileRouteTokenBytes ==
              ResponseSize);

[[nodiscard]] bool allZero(
    const std::span<const std::uint8_t> bytes) noexcept
{
    return std::ranges::all_of(
        bytes, [](const std::uint8_t byte) { return byte == 0U; });
}

[[nodiscard]] bool knownFamily(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ||
        family == WireGuardAddressFamily::Ipv6;
}

[[nodiscard]] bool canonicalAddress(
    const WireGuardIpAddress& address) noexcept
{
    return knownFamily(address.family) &&
        (address.family == WireGuardAddressFamily::Ipv6 ||
         allZero(std::span(address.bytes).subspan(4U))) &&
        isValidWireGuardEndpointAddress(address);
}

[[nodiscard]] bool validToken(
    const std::array<
        std::uint8_t,
        mobile::MobileRouteTokenBytes>& token) noexcept
{
    return !allZero(token);
}

void writeU16(
    const std::span<std::uint8_t> output,
    const std::size_t offset,
    const std::uint16_t value) noexcept
{
    output[offset] = static_cast<std::uint8_t>(value & 0xffU);
    output[offset + 1U] =
        static_cast<std::uint8_t>((value >> 8U) & 0xffU);
}

[[nodiscard]] std::uint16_t readU16(
    const std::span<const std::uint8_t> input,
    const std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(input[offset]) |
        (static_cast<std::uint16_t>(input[offset + 1U]) << 8U));
}

} // namespace

std::vector<std::uint8_t> encodeRequest(
    const Request& request) noexcept
{
    try {
        if (request.signedEndpoint.port == 0U) {
            return {};
        }
        const bool hostname = request.hostname.has_value();
        if ((hostname &&
             (!isCanonicalWireGuardEndpointHostname(*request.hostname) ||
              !allZero(request.signedEndpoint.address.bytes))) ||
            (!hostname &&
             !canonicalAddress(request.signedEndpoint.address))) {
            return {};
        }
        std::vector<std::uint8_t> encoded(
            RequestHeaderSize +
                (hostname ? request.hostname->size() : 0U),
            0U);
        std::ranges::copy(RequestMagic, encoded.begin());
        encoded[ModeOffset] = static_cast<std::uint8_t>(
            hostname ? RequestMode::Hostname : RequestMode::Numeric);
        encoded[FamilyOffset] = hostname
            ? 0U
            : static_cast<std::uint8_t>(
                  request.signedEndpoint.address.family);
        writeU16(
            encoded,
            HostnameSizeOffset,
            static_cast<std::uint16_t>(
                hostname ? request.hostname->size() : 0U));
        writeU16(encoded, PortOffset, request.signedEndpoint.port);
        if (hostname) {
            std::ranges::copy(
                *request.hostname,
                encoded.begin() +
                    static_cast<std::ptrdiff_t>(RequestHeaderSize));
        } else {
            std::ranges::copy(
                request.signedEndpoint.address.bytes,
                encoded.begin() +
                    static_cast<std::ptrdiff_t>(RequestAddressOffset));
        }
        return encoded;
    } catch (...) {
        return {};
    }
}

std::optional<Request> decodeRequest(
    const std::span<const std::uint8_t> encoded) noexcept
{
    try {
        if (encoded.size() < RequestHeaderSize ||
            encoded.size() > MaximumRequestSize ||
            !std::ranges::equal(
                RequestMagic, encoded.first(RequestMagic.size())) ||
            encoded[RequestReservedOffset] != 0U ||
            encoded[RequestReservedOffset + 1U] != 0U) {
            return std::nullopt;
        }
        const auto mode = static_cast<RequestMode>(encoded[ModeOffset]);
        const auto hostnameSize = readU16(encoded, HostnameSizeOffset);
        const auto port = readU16(encoded, PortOffset);
        if (port == 0U ||
            encoded.size() != RequestHeaderSize + hostnameSize) {
            return std::nullopt;
        }

        Request request;
        request.signedEndpoint.port = port;
        if (mode == RequestMode::Numeric) {
            if (hostnameSize != 0U ||
                (encoded[FamilyOffset] !=
                     static_cast<std::uint8_t>(
                         WireGuardAddressFamily::Ipv4) &&
                 encoded[FamilyOffset] !=
                     static_cast<std::uint8_t>(
                         WireGuardAddressFamily::Ipv6))) {
                return std::nullopt;
            }
            request.signedEndpoint.address.family =
                static_cast<WireGuardAddressFamily>(
                    encoded[FamilyOffset]);
            std::ranges::copy(
                encoded.subspan(RequestAddressOffset, 16U),
                request.signedEndpoint.address.bytes.begin());
            if (!canonicalAddress(request.signedEndpoint.address)) {
                return std::nullopt;
            }
        } else if (mode == RequestMode::Hostname) {
            if (encoded[FamilyOffset] != 0U || hostnameSize == 0U ||
                !allZero(encoded.subspan(RequestAddressOffset, 16U))) {
                return std::nullopt;
            }
            request.hostname.emplace(
                reinterpret_cast<const char*>(
                    encoded.data() + RequestHeaderSize),
                hostnameSize);
            if (!isCanonicalWireGuardEndpointHostname(
                    *request.hostname)) {
                return std::nullopt;
            }
        } else {
            return std::nullopt;
        }

        const auto canonical = encodeRequest(request);
        if (!std::ranges::equal(canonical, encoded)) {
            return std::nullopt;
        }
        return request;
    } catch (...) {
        return std::nullopt;
    }
}

std::array<std::uint8_t, ResponseSize> encodeResponse(
    const Response& response) noexcept
{
    std::array<std::uint8_t, ResponseSize> encoded{};
    std::ranges::copy(ResponseMagic, encoded.begin());
    encoded[StatusOffset] =
        static_cast<std::uint8_t>(response.status);
    if (response.status == Status::Success &&
        canonicalAddress(response.address) &&
        validToken(response.routeToken)) {
        encoded[ResponseFamilyOffset] =
            static_cast<std::uint8_t>(response.address.family);
        std::ranges::copy(
            response.address.bytes,
            encoded.begin() +
                static_cast<std::ptrdiff_t>(ResponseAddressOffset));
        std::ranges::copy(
            response.routeToken,
            encoded.begin() +
                static_cast<std::ptrdiff_t>(RouteTokenOffset));
        return encoded;
    }
    if (response.status != Status::Unavailable &&
        response.status != Status::Failure) {
        encoded[StatusOffset] =
            static_cast<std::uint8_t>(Status::Failure);
    }
    return encoded;
}

std::optional<Response> decodeResponse(
    const std::span<const std::uint8_t> encoded) noexcept
{
    if (encoded.size() != ResponseSize ||
        !std::ranges::equal(
            ResponseMagic, encoded.first(ResponseMagic.size())) ||
        encoded[ResponseReservedOffset] != 0U ||
        encoded[ResponseReservedOffset + 1U] != 0U) {
        return std::nullopt;
    }
    Response response;
    response.status = static_cast<Status>(encoded[StatusOffset]);
    if (response.status == Status::Success) {
        if (encoded[ResponseFamilyOffset] !=
                static_cast<std::uint8_t>(
                    WireGuardAddressFamily::Ipv4) &&
            encoded[ResponseFamilyOffset] !=
                static_cast<std::uint8_t>(
                    WireGuardAddressFamily::Ipv6)) {
            return std::nullopt;
        }
        response.address.family = static_cast<WireGuardAddressFamily>(
            encoded[ResponseFamilyOffset]);
        std::ranges::copy(
            encoded.subspan(ResponseAddressOffset, 16U),
            response.address.bytes.begin());
        std::ranges::copy(
            encoded.subspan(RouteTokenOffset, mobile::MobileRouteTokenBytes),
            response.routeToken.begin());
        if (!canonicalAddress(response.address) ||
            !validToken(response.routeToken)) {
            return std::nullopt;
        }
    } else if ((response.status == Status::Unavailable ||
                response.status == Status::Failure) &&
               encoded[ResponseFamilyOffset] == 0U &&
               allZero(encoded.subspan(ResponseAddressOffset, 16U)) &&
               allZero(encoded.subspan(
                   RouteTokenOffset, mobile::MobileRouteTokenBytes))) {
        // Canonical error response.
    } else {
        return std::nullopt;
    }
    if (!std::ranges::equal(encodeResponse(response), encoded)) {
        return std::nullopt;
    }
    return response;
}

Response failureResponse() noexcept
{
    return {.status = Status::Failure};
}

std::string_view statusCode(const Status status) noexcept
{
    switch (status) {
    case Status::Success:
        return "success";
    case Status::Unavailable:
        return "unavailable";
    case Status::Failure:
        return "failure";
    }
    return "unknown";
}

} // namespace devour::agent::android_endpoint::protocol
