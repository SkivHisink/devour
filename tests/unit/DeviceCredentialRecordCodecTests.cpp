#include "agent/AgentEncryptionIdentity.h"
#include "client/DeviceCredentialRecordCodec.h"
#include "client/DeviceIdentity.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::client::DeviceEncryptionKeyOwner;
using devour::client::EnrolledDeviceCredentials;

constexpr std::string_view DeviceId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view RefreshFamilyId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::array<std::uint8_t, 8> VersionOneMagic{
    'R', 'B', 'D', 'C', '0', '0', '0', '1',
};

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::uint8_t> bytes(
    const std::uint8_t seed,
    const std::size_t size = 64U)
{
    std::vector<std::uint8_t> result(size, 0U);
    for (std::size_t index = 0; index < result.size(); ++index) {
        result[index] = static_cast<std::uint8_t>(seed + index);
    }
    return result;
}

EnrolledDeviceCredentials makeClientOwnedCredentials()
{
    auto generated = devour::client::generateDeviceIdentity();
    if (!generated.generated()) {
        throw std::runtime_error("device identity generation failed");
    }
    return {
        .identity = std::move(*generated.identity),
        .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId),
        .refreshFamilyId = std::string(RefreshFamilyId),
        .refreshCredential = devour::profile::SecretBytes(bytes(17U)),
    };
}

void expectSame(
    const EnrolledDeviceCredentials& actual,
    const EnrolledDeviceCredentials& expected)
{
    expect(
        actual.deviceId == expected.deviceId &&
            actual.profileId == expected.profileId &&
            actual.refreshFamilyId == expected.refreshFamilyId,
        "credential identifiers changed");
    expect(
        actual.identity.encryptionKeyOwner ==
                expected.identity.encryptionKeyOwner &&
            actual.identity.encryptionKeyId ==
                expected.identity.encryptionKeyId &&
            actual.identity.signingPublicKey ==
                expected.identity.signingPublicKey &&
            actual.identity.encryptionPublicKey ==
                expected.identity.encryptionPublicKey,
        "credential public identity changed");
    expect(
        std::ranges::equal(
            actual.identity.signingPrivateKey.bytes(),
            expected.identity.signingPrivateKey.bytes()) &&
            std::ranges::equal(
                actual.identity.encryptionPrivateKey.bytes(),
                expected.identity.encryptionPrivateKey.bytes()) &&
            std::ranges::equal(
                actual.refreshCredential.bytes(),
                expected.refreshCredential.bytes()),
        "credential secret material changed");
}

void clientOwnedRecordRoundTripsAndRetainsV1Magic()
{
    auto credentials = makeClientOwnedCredentials();
    expect(
        devour::client::credential_record::isValid(credentials),
        "valid client-owned record rejected");
    auto serialized =
        devour::client::credential_record::serialize(credentials);
    expect(
        serialized.size() > VersionOneMagic.size() &&
            std::ranges::equal(
                VersionOneMagic,
                std::span<const std::uint8_t>(serialized)
                    .first(VersionOneMagic.size())),
        "persisted v1 record magic changed");
    auto parsed = devour::client::credential_record::parse(serialized);
    expect(parsed.has_value(), "client-owned record did not parse");
    expectSame(*parsed, credentials);
    std::ranges::fill(serialized, std::uint8_t{0});
}

void agentOwnedRecordDoesNotInventAPrivateEncryptionKey()
{
    auto agentIdentity = devour::agent::generateAgentEncryptionIdentity();
    expect(agentIdentity.loaded(), "agent identity generation failed");
    auto generated = devour::client::generateDeviceIdentityForAgent(
        agentIdentity.material->identity);
    expect(generated.generated(), "agent-bound device identity failed");
    EnrolledDeviceCredentials credentials{
        .identity = std::move(*generated.identity),
        .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId),
        .refreshFamilyId = std::string(RefreshFamilyId),
        .refreshCredential = devour::profile::SecretBytes(bytes(71U)),
    };

    auto serialized =
        devour::client::credential_record::serialize(credentials);
    auto parsed = devour::client::credential_record::parse(serialized);
    expect(parsed.has_value(), "agent-owned record did not parse");
    expectSame(*parsed, credentials);
    expect(
            parsed->identity.encryptionKeyOwner ==
                DeviceEncryptionKeyOwner::LocalAgent &&
            parsed->identity.encryptionPrivateKey.size() == 0U,
        "agent-owned record invented a client private key");
    std::ranges::fill(serialized, std::uint8_t{0});
}

void malformedAndOutOfBoundsRecordsFailClosed()
{
    auto credentials = makeClientOwnedCredentials();
    auto serialized =
        devour::client::credential_record::serialize(credentials);

    auto badMagic = serialized;
    badMagic.front() ^= 0xffU;
    expect(
        !devour::client::credential_record::parse(badMagic),
        "bad record magic accepted");

    auto truncated = serialized;
    truncated.pop_back();
    expect(
        !devour::client::credential_record::parse(truncated),
        "truncated record accepted");

    auto trailing = serialized;
    trailing.push_back(0U);
    expect(
        !devour::client::credential_record::parse(trailing),
        "trailing record data accepted");

    credentials.refreshCredential = devour::profile::SecretBytes(bytes(3U, 31U));
    expect(
        !devour::client::credential_record::isValid(credentials),
        "undersized refresh credential accepted");

    std::ranges::fill(serialized, std::uint8_t{0});
    std::ranges::fill(badMagic, std::uint8_t{0});
    std::ranges::fill(truncated, std::uint8_t{0});
    std::ranges::fill(trailing, std::uint8_t{0});
}

void lifecycleOperationIdsRemainStrict()
{
    using devour::client::credential_record::isValidLifecycleOperationId;
    expect(
        isValidLifecycleOperationId("revoke:device_1.retry-2"),
        "valid lifecycle operation id rejected");
    expect(!isValidLifecycleOperationId(""), "empty operation id accepted");
    expect(
        !isValidLifecycleOperationId("revoke/device"),
        "operation id with path separator accepted");
    expect(
        !isValidLifecycleOperationId(std::string(129U, 'a')),
        "oversized operation id accepted");
}

} // namespace

int main()
{
    try {
        clientOwnedRecordRoundTripsAndRetainsV1Magic();
        agentOwnedRecordDoesNotInventAPrivateEncryptionKey();
        malformedAndOutOfBoundsRecordsFailClosed();
        lifecycleOperationIdsRemainStrict();
        std::cout << "Device credential record codec tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Device credential record codec tests failed: "
                  << error.what() << '\n';
        return 1;
    }
}
