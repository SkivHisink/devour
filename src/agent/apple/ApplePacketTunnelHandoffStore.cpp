#include "agent/apple/ApplePacketTunnelHandoffStore.h"

#if defined(__APPLE__) || \
    defined(DEVOUR_APPLE_PACKET_TUNNEL_HOST_CONTRACT)

#include "agent/mobile/MobileProtocolHandoff.h"

#if defined(__APPLE__)
#include "client/apple/AppleKeychainRecordStore.h"

#include <Security/Security.h>
#endif

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace devour::agent::apple_tunnel {
namespace {

constexpr std::size_t MaximumConfigurationValueSize = 255U;
constexpr std::size_t AttemptRandomBytes = 16U;
constexpr std::size_t AttemptIdentifierSize = AttemptRandomBytes * 2U;
constexpr std::array<std::uint8_t, 8U> Binding{
    'R', 'B', 'A', 'T', '0', '0', '0', '1'};

[[nodiscard]] bool validConfigurationValue(
    const std::string_view value) noexcept
{
    return !value.empty() &&
        value.size() <= MaximumConfigurationValueSize &&
        std::ranges::all_of(value, [](const char character) {
            const auto byte = static_cast<unsigned char>(character);
            return byte >= 0x21U && byte <= 0x7eU;
        });
}

[[nodiscard]] bool validAttemptIdentifier(
    const std::string_view value) noexcept
{
    return value.size() == AttemptIdentifierSize &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

[[nodiscard]] std::string encodeAttemptIdentifier(
    const std::array<std::uint8_t, AttemptRandomBytes>& random)
{
    constexpr std::array<char, 16U> Hex{
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};
    std::string encoded;
    encoded.reserve(AttemptIdentifierSize);
    for (const std::uint8_t byte : random) {
        encoded.push_back(Hex[(byte >> 4U) & 0x0fU]);
        encoded.push_back(Hex[byte & 0x0fU]);
    }
    return encoded;
}

#if defined(__APPLE__)
[[nodiscard]] ApplePacketTunnelHandoffError mapKeychainError(
    const client::apple::AppleKeychainRecordError error) noexcept
{
    switch (error) {
    case client::apple::AppleKeychainRecordError::None:
        return ApplePacketTunnelHandoffError::None;
    case client::apple::AppleKeychainRecordError::Conflict:
        return ApplePacketTunnelHandoffError::Conflict;
    case client::apple::AppleKeychainRecordError::AccessDenied:
        return ApplePacketTunnelHandoffError::AccessDenied;
    case client::apple::AppleKeychainRecordError::NotFound:
    case client::apple::AppleKeychainRecordError::DecodeFailure:
    case client::apple::AppleKeychainRecordError::InvalidRecord:
    case client::apple::AppleKeychainRecordError::StorageFailure:
        return ApplePacketTunnelHandoffError::StorageFailure;
    }
    return ApplePacketTunnelHandoffError::StorageFailure;
}
#endif

} // namespace

ApplePacketTunnelHandoffStore::ApplePacketTunnelHandoffStore(
    std::string service,
    std::string accessGroup)
    : service_(std::move(service)),
      accessGroup_(std::move(accessGroup))
{
    if (!validConfigurationValue(service_) ||
        !validConfigurationValue(accessGroup_)) {
        throw std::invalid_argument(
            "invalid Apple packet-tunnel Keychain configuration");
    }
}

ApplePacketTunnelHandoffStageResult
ApplePacketTunnelHandoffStore::stageOwned(
    profile::SecretBytes handoff) const noexcept
{
#if defined(__APPLE__)
    try {
        const auto decoded = mobile::decodeMobileProtocolHandoff(handoff.bytes());
        if (!decoded.decoded()) {
            return {
                .error =
                    ApplePacketTunnelHandoffError::InvalidRequest,
            };
        }
        if (decoded.handoff->validity) {
            const client::apple::AppleKeychainRecordStore validityStore(
                "com.devour.mobile-profile-validity-v1", decoded.handoff->profileBinding,
                accessGroup_, 33U);
            auto existing = validityStore.load();
            if (existing.error != client::apple::AppleKeychainRecordError::NotFound) {
                if (!existing.loaded()) return {.error = mapKeychainError(existing.error)};
                const auto bytes = existing.record.bytes();
                constexpr std::string_view magic = "RBVL0001";
                if (bytes.size() != 33U || !std::ranges::equal(bytes.first(8U), magic) || bytes[32U] > 2U) {
                    return {.error = ApplePacketTunnelHandoffError::StorageFailure};
                }
                const auto read64 = [&](std::size_t offset) {
                    std::uint64_t value = 0U;
                    for (std::size_t index = 0U; index < 8U; ++index) {
                        value |= static_cast<std::uint64_t>(bytes[offset + index]) << (index * 8U);
                    }
                    return value;
                };
                const auto version = read64(8U);
                const auto epoch = read64(16U);
                const auto highWater = read64(24U);
                if (version == 0U || epoch == 0U || highWater == 0U) {
                    return {.error = ApplePacketTunnelHandoffError::StorageFailure};
                }
                const auto sample = SystemProfileValidityClock{}.sample();
                if (!sample || !decoded.handoff->validityAnchor ||
                    sample->bootId != decoded.handoff->validityAnchor->bootId) {
                    return {.error = ApplePacketTunnelHandoffError::ProfileValidityRejected};
                }
                if (decoded.handoff->manifestVersion < version || decoded.handoff->validity->epoch < epoch ||
                    (decoded.handoff->manifestVersion == version &&
                     (bytes[32U] != 0U || decoded.handoff->validity->epoch != epoch ||
                      sample->wallUnixSeconds < highWater))) {
                    return {.error = ApplePacketTunnelHandoffError::ProfileValidityRejected};
                }
            }
        }
        for (std::size_t attempt = 0U; attempt < 3U; ++attempt) {
            std::array<std::uint8_t, AttemptRandomBytes> random{};
            if (SecRandomCopyBytes(
                    kSecRandomDefault,
                    random.size(),
                    random.data()) != errSecSuccess) {
                profile::secureWipe(random);
                return {
                    .error =
                        ApplePacketTunnelHandoffError::StorageFailure,
                };
            }
            const std::string activationAttemptId =
                encodeAttemptIdentifier(random);
            profile::secureWipe(random);

            const client::apple::AppleKeychainRecordStore store(
                service_,
                activationAttemptId,
                accessGroup_,
                mobile::MaximumMobileProtocolHandoffBytes);
            const auto error = mapKeychainError(
                store.addIfAbsent(handoff.bytes(), Binding));
            if (error == ApplePacketTunnelHandoffError::None) {
                return {
                    .activationAttemptId = activationAttemptId,
                    .error = ApplePacketTunnelHandoffError::None,
                };
            }
            if (error != ApplePacketTunnelHandoffError::Conflict) {
                return {.error = error};
            }
        }
        return {.error = ApplePacketTunnelHandoffError::Conflict};
    } catch (...) {
        return {.error = ApplePacketTunnelHandoffError::StorageFailure};
    }
#else
    static_cast<void>(handoff);
    return {.error = ApplePacketTunnelHandoffError::Unavailable};
#endif
}

ApplePacketTunnelHandoffError ApplePacketTunnelHandoffStore::remove(
    const std::string_view activationAttemptId) const noexcept
{
#if defined(__APPLE__)
    try {
        if (!validAttemptIdentifier(activationAttemptId)) {
            return ApplePacketTunnelHandoffError::InvalidRequest;
        }
        const client::apple::AppleKeychainRecordStore store(
            service_,
            std::string(activationAttemptId),
            accessGroup_,
            mobile::MaximumMobileProtocolHandoffBytes);
        const auto result = store.remove();
        if (result == client::apple::AppleKeychainRecordError::NotFound) {
            return ApplePacketTunnelHandoffError::None;
        }
        return mapKeychainError(result);
    } catch (...) {
        return ApplePacketTunnelHandoffError::StorageFailure;
    }
#else
    static_cast<void>(activationAttemptId);
    return ApplePacketTunnelHandoffError::Unavailable;
#endif
}

} // namespace devour::agent::apple_tunnel

#endif
