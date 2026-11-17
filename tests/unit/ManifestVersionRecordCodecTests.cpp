#include "profile/ManifestVersionRecordCodec.h"
#include "profile/SecretBytes.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace {

constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view OtherProfileId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::array<std::uint8_t, 8> VersionOneMagic{
    'R', 'B', 'M', 'V', '0', '0', '0', '1',
};
constexpr std::size_t VersionOneRecordSize = 84U;
constexpr std::array<std::uint8_t, 8> VersionTwoMagic{
    'R', 'B', 'M', 'V', '0', '0', '0', '2',
};
constexpr std::size_t VersionTwoRecordSize = 92U;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::array<std::uint8_t, 32> digest(const std::uint8_t seed)
{
    std::array<std::uint8_t, 32> value{};
    for (std::size_t index = 0; index < value.size(); ++index) {
        value[index] = static_cast<std::uint8_t>(seed + index);
    }
    return value;
}

void recordRoundTripsAndRetainsV1Layout()
{
    const devour::profile::manifest_version_record::Record record{
        .version = 42U,
        .digest = digest(17U),
    };
    auto serialized =
        devour::profile::manifest_version_record::serialize(
            ProfileId, record);
    expect(
        serialized.size() == VersionOneRecordSize &&
            std::ranges::equal(
                VersionOneMagic,
                std::span<const std::uint8_t>(serialized)
                    .first(VersionOneMagic.size())),
        "manifest version v1 record layout changed");
    const auto parsed =
        devour::profile::manifest_version_record::parse(
            ProfileId, serialized);
    expect(
        parsed && parsed->version == record.version &&
            parsed->epoch == 0U &&
            parsed->digest == record.digest,
        "manifest version record did not round-trip");
    devour::profile::secureWipe(serialized);
}

void epochRecordRoundTripsAndLegacyRecordRemainsReadable()
{
    const devour::profile::manifest_version_record::Record record{
        .version = 43U,
        .epoch = 7U,
        .digest = digest(18U),
    };
    auto serialized =
        devour::profile::manifest_version_record::serialize(
            ProfileId, record);
    expect(
        serialized.size() == VersionTwoRecordSize &&
            std::ranges::equal(
                VersionTwoMagic,
                std::span<const std::uint8_t>(serialized)
                    .first(VersionTwoMagic.size())),
        "epoch manifest record did not use RBMV0002");
    const auto parsed =
        devour::profile::manifest_version_record::parse(
            ProfileId, serialized);
    expect(
        parsed && parsed->version == record.version &&
            parsed->epoch == record.epoch &&
            parsed->digest == record.digest,
        "epoch manifest record did not round-trip");

    const devour::profile::manifest_version_record::Record legacy{
        .version = 42U,
        .digest = digest(17U),
    };
    auto legacyBytes =
        devour::profile::manifest_version_record::serialize(
            ProfileId, legacy);
    const auto parsedLegacy =
        devour::profile::manifest_version_record::parse(
            ProfileId, legacyBytes);
    expect(
        parsedLegacy && parsedLegacy->version == legacy.version &&
            parsedLegacy->epoch == 0U &&
            parsedLegacy->digest == legacy.digest,
        "RBMV0001 record was not migrated as epoch zero");

    devour::profile::secureWipe(serialized);
    devour::profile::secureWipe(legacyBytes);
}

void identityAndCorruptionFailClosed()
{
    const devour::profile::manifest_version_record::Record record{
        .version = 42U,
        .digest = digest(17U),
    };
    auto serialized =
        devour::profile::manifest_version_record::serialize(
            ProfileId, record);
    expect(
        !devour::profile::manifest_version_record::parse(
            OtherProfileId, serialized),
        "manifest version record ignored its profile identity");

    auto badMagic = serialized;
    badMagic.front() ^= 0xffU;
    auto truncated = serialized;
    truncated.pop_back();
    auto trailing = serialized;
    trailing.push_back(0U);
    auto zeroVersion = serialized;
    std::ranges::fill(
        std::span<std::uint8_t>(zeroVersion)
            .subspan(VersionOneMagic.size() + ProfileId.size(), 8U),
        std::uint8_t{0});
    expect(
        !devour::profile::manifest_version_record::parse(
            ProfileId, badMagic) &&
            !devour::profile::manifest_version_record::parse(
                ProfileId, truncated) &&
            !devour::profile::manifest_version_record::parse(
                ProfileId, trailing) &&
            !devour::profile::manifest_version_record::parse(
                ProfileId, zeroVersion),
        "malformed manifest version record was accepted");

    devour::profile::secureWipe(serialized);
    devour::profile::secureWipe(badMagic);
    devour::profile::secureWipe(truncated);
    devour::profile::secureWipe(trailing);
    devour::profile::secureWipe(zeroVersion);
}

void transitionAndResetValidationRemainStrict()
{
    using devour::profile::VersionDecision;
    const devour::profile::manifest_version_record::Record existing{
        .version = 42U,
        .digest = digest(17U),
    };
    expect(
        devour::profile::manifest_version_record::evaluateAdvance(
            existing, 41U, digest(17U)) == VersionDecision::Rollback &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 42U, digest(17U)) ==
                VersionDecision::Idempotent &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 42U, digest(18U)) ==
                VersionDecision::Conflict &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 43U, digest(18U)) ==
                VersionDecision::Advanced,
        "manifest anti-rollback transition changed");
    expect(
        devour::profile::manifest_version_record::isValidProfileId(
            ProfileId) &&
            devour::profile::manifest_version_record::
                isValidLifecycleOperationId("reenroll:operation-123") &&
            !devour::profile::manifest_version_record::
                isValidLifecycleOperationId("") &&
            !devour::profile::manifest_version_record::
                isValidLifecycleOperationId("reenroll/operation"),
        "manifest reset identity validation changed");
}

void epochTransitionIsIndependentlyMonotonic()
{
    using devour::profile::VersionDecision;
    const devour::profile::manifest_version_record::Record existing{
        .version = 42U,
        .epoch = 7U,
        .digest = digest(17U),
    };
    expect(
        devour::profile::manifest_version_record::evaluateAdvance(
            existing, 42U, 7U, digest(17U)) ==
                VersionDecision::Idempotent &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 42U, 8U, digest(17U)) ==
                VersionDecision::Conflict &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 43U, 6U, digest(18U)) ==
                VersionDecision::Rollback &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 43U, 0U, digest(18U)) ==
                VersionDecision::Rollback &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 43U, 7U, digest(18U)) ==
                VersionDecision::Advanced &&
            devour::profile::manifest_version_record::evaluateAdvance(
                existing, 43U, 8U, digest(18U)) ==
                VersionDecision::Advanced,
        "manifest epoch anti-rollback transition changed");

    const devour::profile::manifest_version_record::Record legacy{
        .version = 41U,
        .digest = digest(16U),
    };
    expect(
        devour::profile::manifest_version_record::evaluateAdvance(
            legacy, 42U, 7U, digest(17U)) ==
            VersionDecision::Advanced,
        "legacy record could not migrate to a non-zero epoch");
}

} // namespace

int main()
{
    try {
        recordRoundTripsAndRetainsV1Layout();
        epochRecordRoundTripsAndLegacyRecordRemainsReadable();
        identityAndCorruptionFailClosed();
        transitionAndResetValidationRemainStrict();
        epochTransitionIsIndependentlyMonotonic();
        std::cout << "Manifest version record codec tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Manifest version record codec tests failed: "
                  << error.what() << '\n';
        return 1;
    }
}
