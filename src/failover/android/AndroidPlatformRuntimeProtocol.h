#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devour::failover::android_runtime::protocol {

inline constexpr std::size_t DigestSize = 32U;
inline constexpr std::size_t ResponseSize = 68U;

enum class Operation : std::uint8_t {
    LeaseAcquire = 0U,
    LeaseStatus = 1U,
    LeaseRelease = 2U,
    NetworkScope = 3U,
    MonitorStart = 4U,
    MonitorPoll = 5U,
    MonitorStop = 6U,
    SessionTime = 7U,
};

enum class Status : std::uint8_t {
    Success = 0U,
    Contended = 1U,
    Unavailable = 2U,
    Failure = 3U,
};

inline constexpr std::uint16_t NetworkChangedFlag = 1U << 0U;
inline constexpr std::uint16_t SuspendedFlag = 1U << 1U;
inline constexpr std::uint16_t ResumedFlag = 1U << 2U;
inline constexpr std::uint16_t KnownEventFlags =
    NetworkChangedFlag | SuspendedFlag | ResumedFlag;

struct Response {
    Operation operation{Operation::LeaseAcquire};
    Status status{Status::Failure};
    std::uint16_t flags{0U};
    std::uint64_t token{0U};
    std::uint64_t generation{0U};
    std::uint64_t monotonicMilliseconds{0U};
    std::array<std::uint8_t, DigestSize> digest{};
};

// RBRT0001 is an exact, fixed-size, little-endian JNI response. Operation
// echoing prevents a response from one primitive being accepted by another;
// reserved flags and semantically impossible field combinations fail closed.
[[nodiscard]] std::vector<std::uint8_t> encodeResponse(
    const Response& response);

[[nodiscard]] std::optional<Response> decodeResponse(
    std::span<const std::uint8_t> encoded,
    Operation expectedOperation) noexcept;

[[nodiscard]] Response failureResponse(
    Operation operation) noexcept;

} // namespace devour::failover::android_runtime::protocol
