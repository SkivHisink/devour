#include "client/CatalogRefreshStateRecordCodec.h"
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

constexpr std::string_view StateId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view OtherStateId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::array<std::uint8_t, 8> VersionOneMagic{
    'R', 'B', 'C', 'R', '0', '0', '0', '1',
};
constexpr std::size_t VersionOneRecordSize = 56U;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void recordRoundTripsAndRetainsV1Layout()
{
    const devour::client::CatalogRefreshState state{
        .nextAttemptUnixMilliseconds = 1'900'000'000'123LL,
        .retryAttempt = 17U,
    };
    auto serialized =
        devour::client::catalog_refresh_record::serialize(StateId, state);
    expect(
        serialized.size() == VersionOneRecordSize &&
            std::ranges::equal(
                VersionOneMagic,
                std::span<const std::uint8_t>(serialized)
                    .first(VersionOneMagic.size())),
        "catalog refresh v1 record layout changed");
    const auto parsed =
        devour::client::catalog_refresh_record::parse(StateId, serialized);
    expect(
        parsed && parsed->nextAttemptUnixMilliseconds ==
                state.nextAttemptUnixMilliseconds &&
            parsed->retryAttempt == state.retryAttempt,
        "catalog refresh record did not round-trip");
    devour::profile::secureWipe(serialized);
}

void identityAndCorruptionFailClosed()
{
    const devour::client::CatalogRefreshState state{
        .nextAttemptUnixMilliseconds = 1'900'000'000'123LL,
        .retryAttempt = 3U,
    };
    auto serialized =
        devour::client::catalog_refresh_record::serialize(StateId, state);
    expect(
        !devour::client::catalog_refresh_record::parse(
            OtherStateId, serialized),
        "catalog refresh record ignored its state identity");

    auto badMagic = serialized;
    badMagic.front() ^= 0xffU;
    auto truncated = serialized;
    truncated.pop_back();
    auto trailing = serialized;
    trailing.push_back(0U);
    auto overflow = serialized;
    overflow[VersionOneMagic.size() + StateId.size() + 7U] = 0x80U;
    expect(
        !devour::client::catalog_refresh_record::parse(StateId, badMagic) &&
            !devour::client::catalog_refresh_record::parse(
                StateId, truncated) &&
            !devour::client::catalog_refresh_record::parse(
                StateId, trailing) &&
            !devour::client::catalog_refresh_record::parse(
                StateId, overflow),
        "malformed catalog refresh record was accepted");

    devour::profile::secureWipe(serialized);
    devour::profile::secureWipe(badMagic);
    devour::profile::secureWipe(truncated);
    devour::profile::secureWipe(trailing);
    devour::profile::secureWipe(overflow);
}

void typedValidationRemainsStrict()
{
    expect(
        devour::client::catalog_refresh_record::isValidStateId(StateId) &&
            !devour::client::catalog_refresh_record::isValidStateId(
                "not-a-uuid"),
        "catalog refresh state identity validation changed");
    expect(
        devour::client::isValidCatalogRefreshState({1, 63U}) &&
            !devour::client::isValidCatalogRefreshState({0, 0U}) &&
            !devour::client::isValidCatalogRefreshState({1, 64U}),
        "catalog refresh typed bounds changed");
}

} // namespace

int main()
{
    try {
        recordRoundTripsAndRetainsV1Layout();
        identityAndCorruptionFailClosed();
        typedValidationRemainsStrict();
        std::cout << "Catalog refresh state record codec tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Catalog refresh state record codec tests failed: "
                  << error.what() << '\n';
        return 1;
    }
}
