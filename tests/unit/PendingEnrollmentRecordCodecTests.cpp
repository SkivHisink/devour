#include "agent/AgentEncryptionIdentity.h"
#include "client/DeviceIdentity.h"
#include "client/PendingEnrollmentRecordCodec.h"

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
using devour::client::PendingEnrollmentCompletion;

constexpr std::string_view IdempotencyKey =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view ChallengeId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::array<std::uint8_t, 8> VersionOneMagic{
    'R', 'B', 'P', 'E', '0', '0', '0', '1',
};

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

PendingEnrollmentCompletion makeClientOwnedPending()
{
    auto generated = devour::client::generateDeviceIdentity();
    if (!generated.generated()) {
        throw std::runtime_error("device identity generation failed");
    }
    return {
        .identity = std::move(*generated.identity),
        .idempotencyKey = std::string(IdempotencyKey),
        .challengeId = std::string(ChallengeId),
        .challengeNonce = "nonce_AZaz09-_",
        .retryUntilUnixSeconds = 1'900'000'000,
    };
}

void expectSame(
    const PendingEnrollmentCompletion& actual,
    const PendingEnrollmentCompletion& expected)
{
    expect(
        actual.idempotencyKey == expected.idempotencyKey &&
            actual.challengeId == expected.challengeId &&
            actual.challengeNonce == expected.challengeNonce &&
            actual.apiOrigin == expected.apiOrigin &&
            actual.accessKeyId == expected.accessKeyId &&
            actual.retryUntilUnixSeconds == expected.retryUntilUnixSeconds,
        "pending enrollment fields changed");
    expect(
        actual.identity.encryptionKeyOwner ==
                expected.identity.encryptionKeyOwner &&
            actual.identity.encryptionKeyId ==
                expected.identity.encryptionKeyId &&
            actual.identity.signingPublicKey ==
                expected.identity.signingPublicKey &&
            actual.identity.encryptionPublicKey ==
                expected.identity.encryptionPublicKey,
        "pending enrollment public identity changed");
    expect(
        std::ranges::equal(
            actual.identity.signingPrivateKey.bytes(),
            expected.identity.signingPrivateKey.bytes()) &&
            std::ranges::equal(
                actual.identity.encryptionPrivateKey.bytes(),
                expected.identity.encryptionPrivateKey.bytes()),
        "pending enrollment private identity changed");
}

void clientOwnedRecordRoundTripsAndRetainsV1Magic()
{
    auto pending = makeClientOwnedPending();
    expect(
        devour::client::pending_enrollment_record::isValid(pending),
        "valid client-owned pending record rejected");
    auto serialized =
        devour::client::pending_enrollment_record::serialize(pending);
    expect(
        serialized.size() > VersionOneMagic.size() &&
            std::ranges::equal(
                VersionOneMagic,
                std::span<const std::uint8_t>(serialized)
                    .first(VersionOneMagic.size())),
        "persisted pending-enrollment v1 magic changed");
    auto parsed =
        devour::client::pending_enrollment_record::parse(serialized);
    expect(parsed.has_value(), "client-owned pending record did not parse");
    expectSame(*parsed, pending);
    devour::profile::secureWipe(serialized);
}

void agentOwnedRecordDoesNotInventAPrivateEncryptionKey()
{
    auto agentIdentity = devour::agent::generateAgentEncryptionIdentity();
    expect(agentIdentity.loaded(), "agent identity generation failed");
    auto generated = devour::client::generateDeviceIdentityForAgent(
        agentIdentity.material->identity);
    expect(generated.generated(), "agent-bound device identity failed");
    PendingEnrollmentCompletion pending{
        .identity = std::move(*generated.identity),
        .idempotencyKey = std::string(IdempotencyKey),
        .challengeId = std::string(ChallengeId),
        .challengeNonce = "agent_nonce-1",
        .retryUntilUnixSeconds = 1'900'000'001,
    };

    auto serialized =
        devour::client::pending_enrollment_record::serialize(pending);
    auto parsed =
        devour::client::pending_enrollment_record::parse(serialized);
    expect(parsed.has_value(), "agent-owned pending record did not parse");
    expectSame(*parsed, pending);
    expect(
        parsed->identity.encryptionKeyOwner ==
                DeviceEncryptionKeyOwner::LocalAgent &&
            parsed->identity.encryptionPrivateKey.size() == 0U,
        "agent-owned pending record invented a client private key");
    devour::profile::secureWipe(serialized);
}

void malformedAndOutOfBoundsRecordsFailClosed()
{
    auto pending = makeClientOwnedPending();
    auto serialized =
        devour::client::pending_enrollment_record::serialize(pending);

    auto badMagic = serialized;
    badMagic.front() ^= 0xffU;
    expect(
        !devour::client::pending_enrollment_record::parse(badMagic),
        "bad pending record magic accepted");

    auto truncated = serialized;
    truncated.pop_back();
    expect(
        !devour::client::pending_enrollment_record::parse(truncated),
        "truncated pending record accepted");

    auto trailing = serialized;
    trailing.push_back(0U);
    expect(
        !devour::client::pending_enrollment_record::parse(trailing),
        "pending record with trailing data accepted");

    pending.challengeNonce = "nonce with spaces";
    expect(
        !devour::client::pending_enrollment_record::isValid(pending),
        "pending record with invalid nonce accepted");
    pending.challengeNonce = "valid_nonce";
    pending.retryUntilUnixSeconds = 0;
    expect(
        !devour::client::pending_enrollment_record::isValid(pending),
        "pending record with non-positive retry time accepted");

    devour::profile::secureWipe(serialized);
    devour::profile::secureWipe(badMagic);
    devour::profile::secureWipe(truncated);
    devour::profile::secureWipe(trailing);
}

void authorizedResetValidationRemainsStrict()
{
    const devour::client::AuthorizedPendingEnrollmentReset valid{
        .expectedIdempotencyKey = std::string(IdempotencyKey),
        .expectedChallengeId = std::string(ChallengeId),
        .lifecycleOperationId =
            "33333333-3333-4333-8333-333333333333",
    };
    expect(
        devour::client::pending_enrollment_record::isValidResetRequest(valid),
        "valid pending reset request rejected");
    auto invalid = valid;
    invalid.lifecycleOperationId = "not-a-canonical-uuid";
    expect(
        !devour::client::pending_enrollment_record::isValidResetRequest(
            invalid),
        "invalid pending reset request accepted");
}

void publicApiOriginExtensionIsBoundedAndLegacyCompatible()
{
    auto pending = makeClientOwnedPending();
    const auto legacy = devour::client::pending_enrollment_record::serialize(pending);
    expect(devour::client::pending_enrollment_record::parse(legacy)->apiOrigin.empty(),
        "legacy v1 record invented an API origin");
    pending.apiOrigin = "https://198.51.100.1:8443";
    auto encoded = devour::client::pending_enrollment_record::serialize(pending);
    const auto parsed = devour::client::pending_enrollment_record::parse(encoded);
    expect(parsed.has_value(), "public origin extension did not parse");
    expectSame(*parsed, pending);
    encoded.push_back(0U);
    expect(!devour::client::pending_enrollment_record::parse(encoded), "origin extension accepted trailing bytes");
    for (const auto& invalid : {std::string("http://198.51.100.1:8443"), std::string("https://a/?secret=x"),
            std::string("https://a/#fragment"), std::string("https://a/"), std::string(1025U, 'a')}) {
        pending.apiOrigin = invalid;
        expect(!devour::client::pending_enrollment_record::isValid(pending), "invalid public origin accepted");
    }
}

void protectedKeyIdentityExtensionSurvivesRestartWithoutBreakingLegacyRecords()
{
    auto pending = makeClientOwnedPending();
    pending.apiOrigin = "https://198.51.100.1:8443";
    auto legacy = devour::client::pending_enrollment_record::serialize(pending);
    const auto old = devour::client::pending_enrollment_record::parse(legacy);
    expect(old && old->accessKeyId.empty(), "origin-only record invented an originating key");
    pending.accessKeyId = "0123456789abcdef0123456789abcdef";
    auto encoded = devour::client::pending_enrollment_record::serialize(pending);
    const auto current = devour::client::pending_enrollment_record::parse(encoded);
    expect(current.has_value(), "protected key identity extension did not parse");
    expectSame(*current, pending);
    encoded.pop_back();
    expect(!devour::client::pending_enrollment_record::parse(encoded), "truncated key identity accepted");
    pending.accessKeyId = "not-a-canonical-key-id";
    expect(!devour::client::pending_enrollment_record::isValid(pending), "invalid key identity accepted");
    devour::profile::secureWipe(legacy);
    devour::profile::secureWipe(encoded);
}

} // namespace

int main()
{
    try {
        clientOwnedRecordRoundTripsAndRetainsV1Magic();
        agentOwnedRecordDoesNotInventAPrivateEncryptionKey();
        malformedAndOutOfBoundsRecordsFailClosed();
        authorizedResetValidationRemainsStrict();
        publicApiOriginExtensionIsBoundedAndLegacyCompatible();
        protectedKeyIdentityExtensionSurvivesRestartWithoutBreakingLegacyRecords();
        std::cout << "Pending enrollment record codec tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Pending enrollment record codec tests failed: "
                  << error.what() << '\n';
        return 1;
    }
}
