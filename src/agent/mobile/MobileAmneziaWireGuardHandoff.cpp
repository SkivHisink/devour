#include "agent/mobile/MobileAmneziaWireGuardHandoff.h"

#include <algorithm>
#include <array>
#include <limits>
#include <ranges>
#include <utility>
#include <vector>

namespace devour::agent::mobile {
namespace {

constexpr std::array<std::uint8_t, 8U> Magic{
    'R', 'B', 'M', 'A', '0', '0', '0', '1'};

constexpr std::size_t TotalSizeOffset = 8U;
constexpr std::size_t WireGuardPayloadSizeOffset = 10U;
constexpr std::size_t ObfuscationVersionOffset = 12U;
constexpr std::size_t JunkPacketCountOffset = 16U;
constexpr std::size_t JunkPacketMinimumSizeOffset = 20U;
constexpr std::size_t JunkPacketMaximumSizeOffset = 24U;
constexpr std::size_t InitiationPaddingOffset = 28U;
constexpr std::size_t ResponsePaddingOffset = 32U;
constexpr std::size_t CookiePaddingOffset = 36U;
constexpr std::size_t DataPaddingOffset = 40U;
constexpr std::size_t MessageHeaderOneOffset = 44U;
constexpr std::size_t MessageHeaderTwoOffset = 48U;
constexpr std::size_t MessageHeaderThreeOffset = 52U;
constexpr std::size_t MessageHeaderFourOffset = 56U;
constexpr std::size_t ReservedOffset = 60U;
static_assert(ReservedOffset + 4U ==
              MobileAmneziaWireGuardHandoffHeaderSize);
static_assert(MaximumMobileAmneziaWireGuardHandoffBytes <=
              (std::numeric_limits<std::uint16_t>::max)());

class WipeVectorOnExit final {
public:
    explicit WipeVectorOnExit(
        std::vector<std::uint8_t>& bytes) noexcept
        : bytes_(bytes)
    {
    }

    WipeVectorOnExit(const WipeVectorOnExit&) = delete;
    WipeVectorOnExit& operator=(const WipeVectorOnExit&) = delete;

    ~WipeVectorOnExit()
    {
        profile::secureWipe(bytes_);
    }

private:
    std::vector<std::uint8_t>& bytes_;
};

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

[[nodiscard]] std::uint16_t readU16(
    const std::span<const std::uint8_t> payload,
    const std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(payload[offset]) |
        static_cast<std::uint16_t>(
            static_cast<std::uint16_t>(payload[offset + 1U]) << 8U);
}

[[nodiscard]] std::uint32_t readU32(
    const std::span<const std::uint8_t> payload,
    const std::size_t offset) noexcept
{
    std::uint32_t value = 0U;
    for (std::uint32_t index = 0U; index < 4U; ++index) {
        value |= static_cast<std::uint32_t>(payload[offset + index]) <<
            (index * 8U);
    }
    return value;
}

[[nodiscard]] bool knownObfuscationVersion(
    const std::uint32_t version) noexcept
{
    return version == AmneziaWireGuardConfigurationVersionV1 ||
        version == AmneziaWireGuardConfigurationVersionV2;
}

[[nodiscard]] MobileAmneziaWireGuardHandoffError wireGuardError(
    const MobileWireGuardHandoffError error) noexcept
{
    if (error == MobileWireGuardHandoffError::UnresolvedEndpoint) {
        return MobileAmneziaWireGuardHandoffError::UnresolvedEndpoint;
    }
    if (error == MobileWireGuardHandoffError::TooLarge) {
        return MobileAmneziaWireGuardHandoffError::TooLarge;
    }
    return MobileAmneziaWireGuardHandoffError::InvalidWireGuardConfiguration;
}

} // namespace

MobileAmneziaWireGuardHandoffEncoding encodeMobileAmneziaWireGuardHandoff(
    const AmneziaWireGuardConfiguration& configuration) noexcept
{
    try {
        if (!isValidAmneziaWireGuardObfuscation(
                configuration.obfuscation)) {
            return {.error =
                        MobileAmneziaWireGuardHandoffError::InvalidObfuscation};
        }
        auto wireGuard = encodeMobileWireGuardHandoff(
            configuration.wireGuard);
        if (!wireGuard.encoded()) {
            return {.error = wireGuardError(wireGuard.error)};
        }
        const std::size_t totalSize =
            MobileAmneziaWireGuardHandoffHeaderSize +
            wireGuard.payload->size();
        if (totalSize > MaximumMobileAmneziaWireGuardHandoffBytes) {
            return {.error = MobileAmneziaWireGuardHandoffError::TooLarge};
        }

        const auto& obfuscation = configuration.obfuscation;
        std::vector<std::uint8_t> payload;
        const WipeVectorOnExit wipePayload(payload);
        payload.reserve(totalSize);
        payload.insert(payload.end(), Magic.begin(), Magic.end());
        appendU16(payload, static_cast<std::uint16_t>(totalSize));
        appendU16(
            payload, static_cast<std::uint16_t>(wireGuard.payload->size()));
        appendU32(payload, obfuscation.version);
        appendU32(payload, obfuscation.junkPacketCount);
        appendU32(payload, obfuscation.junkPacketMinimumSize);
        appendU32(payload, obfuscation.junkPacketMaximumSize);
        appendU32(payload, obfuscation.initiationPadding);
        appendU32(payload, obfuscation.responsePadding);
        appendU32(payload, obfuscation.cookiePadding);
        appendU32(payload, obfuscation.dataPadding);
        for (const std::uint32_t header : obfuscation.messageHeaders) {
            appendU32(payload, header);
        }
        appendU32(payload, 0U);
        payload.insert(
            payload.end(), wireGuard.payload->bytes().begin(),
            wireGuard.payload->bytes().end());
        if (payload.size() != totalSize) {
            return {.error = MobileAmneziaWireGuardHandoffError::Malformed};
        }
        return {
            .payload = profile::SecretBytes(std::move(payload)),
            .error = MobileAmneziaWireGuardHandoffError::None,
        };
    } catch (...) {
        return {.error = MobileAmneziaWireGuardHandoffError::Malformed};
    }
}

MobileAmneziaWireGuardHandoffDecoding decodeMobileAmneziaWireGuardHandoff(
    const std::span<const std::uint8_t> payload) noexcept
{
    try {
        if (payload.empty()) {
            return {.error = MobileAmneziaWireGuardHandoffError::Empty};
        }
        if (payload.size() > MaximumMobileAmneziaWireGuardHandoffBytes) {
            return {.error = MobileAmneziaWireGuardHandoffError::TooLarge};
        }
        if (payload.size() < MobileAmneziaWireGuardHandoffHeaderSize) {
            return {.error = MobileAmneziaWireGuardHandoffError::Malformed};
        }
        if (!std::ranges::equal(payload.first(Magic.size()), Magic)) {
            return {.error =
                        MobileAmneziaWireGuardHandoffError::UnsupportedVersion};
        }
        const std::size_t wireGuardSize =
            readU16(payload, WireGuardPayloadSizeOffset);
        if (readU16(payload, TotalSizeOffset) != payload.size() ||
            wireGuardSize < MobileWireGuardHandoffHeaderSize ||
            wireGuardSize > MaximumMobileWireGuardHandoffBytes ||
            MobileAmneziaWireGuardHandoffHeaderSize + wireGuardSize !=
                payload.size() ||
            readU32(payload, ReservedOffset) != 0U) {
            return {.error = MobileAmneziaWireGuardHandoffError::Malformed};
        }

        AmneziaWireGuardObfuscation obfuscation{
            .version = readU32(payload, ObfuscationVersionOffset),
            .junkPacketCount = readU32(payload, JunkPacketCountOffset),
            .junkPacketMinimumSize =
                readU32(payload, JunkPacketMinimumSizeOffset),
            .junkPacketMaximumSize =
                readU32(payload, JunkPacketMaximumSizeOffset),
            .initiationPadding = readU32(payload, InitiationPaddingOffset),
            .responsePadding = readU32(payload, ResponsePaddingOffset),
            .cookiePadding = readU32(payload, CookiePaddingOffset),
            .dataPadding = readU32(payload, DataPaddingOffset),
            .messageHeaders = {
                readU32(payload, MessageHeaderOneOffset),
                readU32(payload, MessageHeaderTwoOffset),
                readU32(payload, MessageHeaderThreeOffset),
                readU32(payload, MessageHeaderFourOffset),
            },
        };
        if (!knownObfuscationVersion(obfuscation.version)) {
            return {.error =
                        MobileAmneziaWireGuardHandoffError::UnsupportedVersion};
        }
        if (!isValidAmneziaWireGuardObfuscation(obfuscation)) {
            return {.error =
                        MobileAmneziaWireGuardHandoffError::InvalidObfuscation};
        }
        auto wireGuard = decodeMobileWireGuardHandoff(payload.subspan(
            MobileAmneziaWireGuardHandoffHeaderSize, wireGuardSize));
        if (!wireGuard.decoded()) {
            return {.error = wireGuardError(wireGuard.error)};
        }
        return {
            .configuration = AmneziaWireGuardConfiguration{
                .wireGuard = std::move(*wireGuard.configuration),
                .obfuscation = std::move(obfuscation),
            },
            .error = MobileAmneziaWireGuardHandoffError::None,
        };
    } catch (...) {
        return {.error = MobileAmneziaWireGuardHandoffError::Malformed};
    }
}

std::string_view mobileAmneziaWireGuardHandoffErrorCode(
    const MobileAmneziaWireGuardHandoffError error) noexcept
{
    switch (error) {
    case MobileAmneziaWireGuardHandoffError::None:
        return "none";
    case MobileAmneziaWireGuardHandoffError::Empty:
        return "empty";
    case MobileAmneziaWireGuardHandoffError::TooLarge:
        return "too_large";
    case MobileAmneziaWireGuardHandoffError::Malformed:
        return "malformed";
    case MobileAmneziaWireGuardHandoffError::UnsupportedVersion:
        return "unsupported_version";
    case MobileAmneziaWireGuardHandoffError::UnresolvedEndpoint:
        return "unresolved_endpoint";
    case MobileAmneziaWireGuardHandoffError::InvalidWireGuardConfiguration:
        return "invalid_wireguard_configuration";
    case MobileAmneziaWireGuardHandoffError::InvalidObfuscation:
        return "invalid_obfuscation";
    }
    return "unknown";
}

} // namespace devour::agent::mobile
