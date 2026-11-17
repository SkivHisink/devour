#include "client/PendingPairingRecordCodec.h"
#include "client/PairingContract.h"

#include <algorithm>
#include <cstdint>
#include <iostream>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace devour::client;

constexpr std::string_view Code = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCD";
constexpr std::string_view PairingId = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view ChallengeId = "22222222-2222-4222-8222-222222222222";
constexpr std::string_view RefreshFamilyId = "66666666-6666-4666-8666-666666666666";
constexpr std::string_view ClaimIdem = "77777777-7777-4777-8777-777777777777";
constexpr std::string_view CompleteIdem = "88888888-8888-4888-8888-888888888888";
constexpr std::string_view Nonce = "PAIRINGSTATUSNONCE1234567890ABCDEFGH";
constexpr std::int64_t RetryUntil = 1791504600;
constexpr std::int64_t PairingExpires = 1791504300;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::uint8_t> bytes(const std::string_view value)
{
    return std::vector<std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(value.data()),
        reinterpret_cast<const std::uint8_t*>(value.data() + value.size()));
}

devour::profile::SecretBytes secret(const std::string_view value)
{
    return devour::profile::SecretBytes(bytes(value));
}

devour::profile::SecretBytes cloneSecret(
    const devour::profile::SecretBytes& source)
{
    return devour::profile::SecretBytes(std::vector<std::uint8_t>(
        source.bytes().begin(), source.bytes().end()));
}

DeviceIdentityMaterial cloneIdentity(const DeviceIdentityMaterial& source)
{
    return DeviceIdentityMaterial{
        .signingPublicKey = source.signingPublicKey,
        .signingPrivateKey = cloneSecret(source.signingPrivateKey),
        .encryptionPublicKey = source.encryptionPublicKey,
        .encryptionPrivateKey = cloneSecret(source.encryptionPrivateKey),
        .encryptionKeyOwner = source.encryptionKeyOwner,
        .encryptionKeyId = source.encryptionKeyId,
    };
}

PairingCompletion cloneCompletion(const PairingCompletion& source)
{
    return PairingCompletion{
        .enrollment = EnrollmentCompletion{
            .deviceId = source.enrollment.deviceId,
            .profileId = source.enrollment.profileId,
            .encryptionKeyId = source.enrollment.encryptionKeyId,
            .session = SessionTokens{
                .accessToken = cloneSecret(source.enrollment.session.accessToken),
                .accessExpiresAtUnixSeconds =
                    source.enrollment.session.accessExpiresAtUnixSeconds,
                .refreshCredential = cloneSecret(
                    source.enrollment.session.refreshCredential),
                .refreshFamilyId = source.enrollment.session.refreshFamilyId,
            },
            .signedManifest = source.enrollment.signedManifest,
        },
        .pairingReceipt = source.pairingReceipt,
    };
}

PendingPairingRecord cloneRecord(const PendingPairingRecord& source)
{
    PendingPairingRecord copy{
        .stage = source.stage,
        .identity = cloneIdentity(source.identity),
        .code = cloneSecret(source.code),
        .claimBody = source.claimBody,
        .claimBodySha256 = source.claimBodySha256,
        .claimIdempotencyKey = source.claimIdempotencyKey,
        .completionIdempotencyKey = source.completionIdempotencyKey,
        .pairingId = source.pairingId,
        .challengeId = source.challengeId,
        .serverNonce = source.serverNonce,
        .fingerprint = source.fingerprint,
        .pairingState = source.pairingState,
        .pairingEtag = source.pairingEtag,
        .claimReceipt = source.claimReceipt,
        .pairingExpiresAtUnixSeconds = source.pairingExpiresAtUnixSeconds,
        .retryUntilUnixSeconds = source.retryUntilUnixSeconds,
    };
    if (source.verifiedCompletion) {
        copy.verifiedCompletion = cloneCompletion(*source.verifiedCompletion);
    }
    return copy;
}

PendingPairingRecord preparedRecord()
{
    auto generated = generateDeviceIdentity();
    expect(generated.generated(), "device identity generation failed");
    auto identity = std::move(*generated.identity);
    const auto claim = pairingClaimBody(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Code.data()), Code.size()),
        identity, "windows", "0.3.47");
    expect(claim.has_value(), "claim body generation failed");
    return PendingPairingRecord{
        .stage = PendingPairingStage::ClaimPrepared,
        .identity = std::move(identity),
        .code = secret(Code),
        .claimBody = claim->canonicalJson,
        .claimBodySha256 = claim->sha256,
        .claimIdempotencyKey = std::string(ClaimIdem),
        .completionIdempotencyKey = std::string(CompleteIdem),
        .retryUntilUnixSeconds = RetryUntil,
    };
}

PendingPairingRecord claimedRecord()
{
    auto record = preparedRecord();
    const auto claim = pairingClaimBody(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Code.data()), Code.size()),
        record.identity, "windows", "0.3.47");
    record.stage = PendingPairingStage::Claimed;
    record.code = devour::profile::SecretBytes{};
    record.pairingId = std::string(PairingId);
    record.challengeId = std::string(ChallengeId);
    record.serverNonce = std::string(Nonce);
    record.fingerprint = claim->fingerprint;
    record.pairingState = "claimed";
    record.pairingEtag = "etag-1";
    record.claimReceipt = "{\"kind\":\"devour-pairing\"}";
    record.pairingExpiresAtUnixSeconds = PairingExpires;
    return record;
}

PairingCompletion completionFor(const PendingPairingRecord& record)
{
    return PairingCompletion{
        .enrollment = EnrollmentCompletion{
            .deviceId = "44444444-4444-4444-8444-444444444444",
            .profileId = "55555555-5555-4555-8555-555555555555",
            .encryptionKeyId = record.identity.encryptionKeyId,
            .session = SessionTokens{
                .accessToken = secret("access-token-for-codec-tests-1234567"),
                .accessExpiresAtUnixSeconds = PairingExpires + 3600,
                .refreshCredential = secret("refresh-credential-for-codec-tests"),
                .refreshFamilyId = std::string(RefreshFamilyId),
            },
            .signedManifest = "{\"schema\":1,\"fixture\":\"codec\"}",
        },
        .pairingReceipt = "{\"kind\":\"devour-pairing-completion\"}",
    };
}

void preparedRecordRoundTripsWithDistinctMagic()
{
    const auto record = preparedRecord();
    expect(pending_pairing_record::isValid(record),
        "valid prepared record rejected by validator");
    auto encoded = pending_pairing_record::serialize(record);
    expect(encoded.size() > 8U, "encoded record missing magic");
    expect(std::string(encoded.begin(), encoded.begin() + 8) == "RBPP0001",
        "pending pairing codec reused the legacy enrollment magic");
    const auto decoded = pending_pairing_record::parse(encoded);
    expect(decoded.has_value(), "prepared record did not parse");
    expect(decoded->stage == PendingPairingStage::ClaimPrepared,
        "prepared stage did not round-trip");
    expect(decoded->code.size() == 40U,
        "prepared code did not round-trip inside protected record");
    expect(decoded->claimBody == record.claimBody,
        "canonical claim body did not round-trip");

    std::ranges::copy(std::string_view("RBPE0001"), encoded.begin());
    expect(!pending_pairing_record::parse(encoded).has_value(),
        "legacy enrollment record magic was accepted as pairing pending");
}

void stageValidatorsKeepCodeAndCompletionBoundariesStrict()
{
    auto claimed = claimedRecord();
    expect(pending_pairing_record::isValid(claimed),
        "valid claimed record rejected");
    auto withCode = cloneRecord(claimed);
    withCode.code = secret(Code);
    expect(!pending_pairing_record::isValid(withCode),
        "claimed record retained protected code");
    auto missingReceipt = cloneRecord(claimed);
    missingReceipt.claimReceipt.clear();
    expect(!pending_pairing_record::isValid(missingReceipt),
        "claimed record without signed receipt accepted");
    auto prematureCompletion = cloneRecord(claimed);
    prematureCompletion.verifiedCompletion = completionFor(prematureCompletion);
    expect(!pending_pairing_record::isValid(prematureCompletion),
        "claimed record accepted premature completion payload");

    auto completed = cloneRecord(claimed);
    completed.stage = PendingPairingStage::CompletionReceived;
    completed.verifiedCompletion = completionFor(completed);
    expect(pending_pairing_record::isValid(completed),
        "valid completion recovery record rejected");
    const auto encoded = pending_pairing_record::serialize(completed);
    const auto decoded = pending_pairing_record::parse(encoded);
    expect(decoded.has_value(), "completion record did not parse");
    expect(decoded->verifiedCompletion.has_value(),
        "verified completion was not persisted for crash recovery");
    expect(decoded->verifiedCompletion->enrollment.encryptionKeyId ==
            completed.identity.encryptionKeyId,
        "completion encryption key id did not round-trip");

    auto missingCompletion = cloneRecord(completed);
    missingCompletion.verifiedCompletion.reset();
    expect(!pending_pairing_record::isValid(missingCompletion),
        "completion stage without verified completion accepted");
}

void parserRejectsTamperedProtectedFields()
{
    auto record = claimedRecord();
    auto encoded = pending_pairing_record::serialize(record);
    expect(pending_pairing_record::parse(encoded).has_value(),
        "baseline claimed record did not parse");
    encoded[8] = 4U;
    expect(!pending_pairing_record::parse(encoded).has_value(),
        "unknown stage byte accepted");

    auto badHash = cloneRecord(record);
    badHash.claimBodySha256.replace(0, 1, "g");
    expect(!pending_pairing_record::parse(
                pending_pairing_record::serialize(badHash))
                .has_value(),
        "invalid claim body digest accepted after parse");

    auto badNonce = cloneRecord(record);
    badNonce.serverNonce = "short";
    expect(!pending_pairing_record::parse(
                pending_pairing_record::serialize(badNonce))
                .has_value(),
        "invalid server nonce accepted after parse");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string_view, void (*)()>> tests{
        {"prepared record round-trips with pairing magic", preparedRecordRoundTripsWithDistinctMagic},
        {"stage validators keep code and completion strict", stageValidatorsKeepCodeAndCompletionBoundariesStrict},
        {"parser rejects tampered protected fields", parserRejectsTamperedProtectedFields},
    };
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
            return 1;
        }
    }
    return 0;
}