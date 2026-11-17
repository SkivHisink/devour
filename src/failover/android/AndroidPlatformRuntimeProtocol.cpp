#include "failover/android/AndroidPlatformRuntimeProtocol.h"

#include <algorithm>
#include <array>
#include <string_view>

namespace devour::failover::android_runtime::protocol {
namespace {

constexpr std::string_view Magic{"RBRT0001"};
constexpr std::size_t OperationOffset = Magic.size();
constexpr std::size_t StatusOffset = OperationOffset + 1U;
constexpr std::size_t FlagsOffset = StatusOffset + 1U;
constexpr std::size_t TokenOffset = FlagsOffset + 2U;
constexpr std::size_t GenerationOffset = TokenOffset + 8U;
constexpr std::size_t MonotonicOffset = GenerationOffset + 8U;
constexpr std::size_t DigestOffset = MonotonicOffset + 8U;
static_assert(DigestOffset + DigestSize == ResponseSize);

[[nodiscard]] bool isKnownOperation(
    const std::uint8_t value) noexcept
{
    return value <= static_cast<std::uint8_t>(
        Operation::SessionTime);
}

[[nodiscard]] bool isKnownStatus(
    const std::uint8_t value) noexcept
{
    return value <= static_cast<std::uint8_t>(Status::Failure);
}

[[nodiscard]] bool hasDigest(
    const std::array<std::uint8_t, DigestSize>& digest) noexcept
{
    return std::ranges::any_of(
        digest, [](const std::uint8_t byte) { return byte != 0U; });
}

[[nodiscard]] bool isZeroPayload(
    const Response& response) noexcept
{
    return response.flags == 0U && response.token == 0U &&
        response.generation == 0U &&
        response.monotonicMilliseconds == 0U &&
        !hasDigest(response.digest);
}

[[nodiscard]] bool isSemanticallyValid(
    const Response& response) noexcept
{
    const auto reservedFlags = static_cast<std::uint16_t>(
        response.flags & static_cast<std::uint16_t>(~KnownEventFlags));
    if (reservedFlags != 0U) {
        return false;
    }

    if (response.status == Status::Failure) {
        return isZeroPayload(response);
    }

    switch (response.operation) {
    case Operation::LeaseAcquire:
    case Operation::LeaseStatus:
        if (response.status == Status::Contended) {
            return isZeroPayload(response);
        }
        return response.status == Status::Success &&
            response.flags == 0U && response.token != 0U &&
            response.generation == 0U &&
            response.monotonicMilliseconds == 0U &&
            !hasDigest(response.digest);

    case Operation::LeaseRelease:
    case Operation::MonitorStop:
        return response.status == Status::Success &&
            isZeroPayload(response);

    case Operation::NetworkScope:
        if (response.status == Status::Unavailable) {
            return response.flags == 0U &&
                response.token != 0U &&
                response.monotonicMilliseconds == 0U &&
                !hasDigest(response.digest);
        }
        return response.status == Status::Success &&
            response.flags == 0U && response.token != 0U &&
            response.monotonicMilliseconds == 0U &&
            hasDigest(response.digest);

    case Operation::MonitorStart:
        return response.status == Status::Success &&
            response.flags == 0U && response.token != 0U &&
            response.monotonicMilliseconds == 0U &&
            !hasDigest(response.digest);

    case Operation::MonitorPoll:
        return response.status == Status::Success &&
            response.token != 0U &&
            response.monotonicMilliseconds == 0U &&
            !hasDigest(response.digest);

    case Operation::SessionTime:
        return response.status == Status::Success &&
            response.flags == 0U && response.token == 0U &&
            response.generation == 0U &&
            hasDigest(response.digest);
    }
    return false;
}

void appendU16(
    std::vector<std::uint8_t>& output,
    const std::uint16_t value)
{
    for (std::size_t index = 0U; index < 2U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

void appendU64(
    std::vector<std::uint8_t>& output,
    const std::uint64_t value)
{
    for (std::size_t index = 0U; index < 8U; ++index) {
        output.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

[[nodiscard]] std::uint16_t readU16(
    const std::span<const std::uint8_t> bytes,
    const std::size_t offset) noexcept
{
    std::uint16_t value = 0U;
    for (std::size_t index = 0U; index < 2U; ++index) {
        value |= static_cast<std::uint16_t>(bytes[offset + index])
            << (index * 8U);
    }
    return value;
}

[[nodiscard]] std::uint64_t readU64(
    const std::span<const std::uint8_t> bytes,
    const std::size_t offset) noexcept
{
    std::uint64_t value = 0U;
    for (std::size_t index = 0U; index < 8U; ++index) {
        value |= static_cast<std::uint64_t>(bytes[offset + index])
            << (index * 8U);
    }
    return value;
}

} // namespace

std::vector<std::uint8_t> encodeResponse(
    const Response& response)
{
    if (!isSemanticallyValid(response)) {
        return {};
    }

    std::vector<std::uint8_t> encoded;
    encoded.reserve(ResponseSize);
    for (const char byte : Magic) {
        encoded.push_back(static_cast<std::uint8_t>(byte));
    }
    encoded.push_back(static_cast<std::uint8_t>(response.operation));
    encoded.push_back(static_cast<std::uint8_t>(response.status));
    appendU16(encoded, response.flags);
    appendU64(encoded, response.token);
    appendU64(encoded, response.generation);
    appendU64(encoded, response.monotonicMilliseconds);
    encoded.insert(
        encoded.end(), response.digest.begin(), response.digest.end());
    return encoded;
}

std::optional<Response> decodeResponse(
    const std::span<const std::uint8_t> encoded,
    const Operation expectedOperation) noexcept
{
    if (encoded.size() != ResponseSize ||
        !std::ranges::equal(Magic, encoded.first(Magic.size())) ||
        !isKnownOperation(encoded[OperationOffset]) ||
        !isKnownStatus(encoded[StatusOffset])) {
        return std::nullopt;
    }

    Response response{
        .operation = static_cast<Operation>(encoded[OperationOffset]),
        .status = static_cast<Status>(encoded[StatusOffset]),
        .flags = readU16(encoded, FlagsOffset),
        .token = readU64(encoded, TokenOffset),
        .generation = readU64(encoded, GenerationOffset),
        .monotonicMilliseconds = readU64(encoded, MonotonicOffset),
    };
    std::ranges::copy(
        encoded.subspan(DigestOffset, DigestSize),
        response.digest.begin());
    if (response.operation != expectedOperation ||
        !isSemanticallyValid(response)) {
        return std::nullopt;
    }
    return response;
}

Response failureResponse(const Operation operation) noexcept
{
    return {
        .operation = operation,
        .status = Status::Failure,
    };
}

} // namespace devour::failover::android_runtime::protocol
