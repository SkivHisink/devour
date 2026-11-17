#include "agent/ProfileValidityProof.h"

#include <algorithm>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class RawClock final : public IProfileValidityClock {
public:
    ProfileValidityClockSample value{
        .wallUnixSeconds = 1000U,
        .elapsedMilliseconds = 100000U,
        .bootId = std::string(64U, 'a'),
    };
    bool available{true};
    mutable unsigned int samples{0U};

    std::optional<ProfileValidityClockSample> sample() const noexcept override
    {
        ++samples;
        return available ? std::optional(value) : std::nullopt;
    }
};

// Public synthetic X25519 fixture: raw private bytes 00..1f. Never use this
// identity outside tests. The expected proof was independently produced by
// Python hashlib/hmac, not by the C++ implementation under test.
AgentEncryptionIdentityMaterial identity()
{
    constexpr std::string_view publicHex =
        "8f40c5adb68f25624ae5b214ea767a6ec94d829d3d7b5e1ad1ba6f3e2138285f";
    constexpr std::string_view digits = "0123456789abcdef";
    AgentEncryptionIdentityMaterial result;
    result.identity.keyId =
        "x25519-eedd883da0a9451593dc0a38e583fb770fa27dbbed209c20404e075e";
    std::vector<std::uint8_t> privateBytes(AgentEncryptionKeyBytes);
    for (std::size_t index = 0U; index < AgentEncryptionKeyBytes; ++index) {
        privateBytes[index] = static_cast<std::uint8_t>(index);
        result.identity.publicKey[index] = static_cast<std::uint8_t>(
            (digits.find(publicHex[index * 2U]) << 4U) |
            digits.find(publicHex[index * 2U + 1U]));
    }
    result.privateKey = devour::profile::SecretBytes(std::move(privateBytes));
    expect(isValidAgentEncryptionIdentityMaterial(result), "synthetic identity is invalid");
    return result;
}

AgentProfileValidity validity(const ProfileValidityCapabilities& capabilities)
{
    return {
        .issuedAtUnixSeconds = 1000U,
        .refreshAfterUnixSeconds = 1050U,
        .notBeforeUnixSeconds = 1000U,
        .offlineUsableUntilUnixSeconds = 1100U,
        .continueExistingUntilUnixSeconds = 1200U,
        .notAfterUnixSeconds = 1250U,
        .epoch = 7U,
        .bootSessionId = capabilities.profileBootId,
        .bootElapsedMilliseconds = capabilities.profileBootElapsedMilliseconds,
    };
}

void deterministicProofIsIndependentAndKeyIsCloned()
{
    auto source = std::make_shared<RawClock>();
    auto material = identity();
    AuthenticatedProfileValidityClock clock(source, material);
    material.privateKey = devour::profile::SecretBytes{};
    expect(!clock.issuanceProof(100000U), "proof minted before sampling native clock");
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities && capabilities->profileBootElapsedMilliseconds == 100000U,
        "capabilities did not preserve sampled elapsed time");
    expect(capabilities->profileBootId ==
        "09d983a163843d532bfd5f68a9043a4177192691fb4a3c81aa524b5ca67b2dd3",
        "proof differs from independent HMAC-SHA256 vector");
    expect(capabilities->profileBootId != source->value.bootId,
        "raw boot identity escaped as an issuance proof");
    expect(source->samples == 1U, "capabilities sampled the native clock more than once");
    expect(!clock.issuanceProof(100001U) &&
        !clock.issuanceProof((std::numeric_limits<std::uint64_t>::max)()),
        "future elapsed proof was minted");
    expect(clock.issuanceProof(100000U) == capabilities->profileBootId,
        "clearing original identity destroyed cloned proof key");
}

void proofAuthenticatesElapsedBootAndIdentity()
{
    auto source = std::make_shared<RawClock>();
    const auto material = identity();
    AuthenticatedProfileValidityClock clock(source, material);
    const auto original = sampleProfileValidityCapabilities(clock);
    expect(original.has_value(), "initial proof missing");
    source->value.elapsedMilliseconds += 1U;
    const auto advanced = sampleProfileValidityCapabilities(clock);
    expect(advanced && advanced->profileBootId != original->profileBootId,
        "elapsed sample is not authenticated");
    expect(clock.issuanceProof(100000U) == original->profileBootId,
        "old same-boot sample cannot be verified");
    source->value.bootId = std::string(64U, 'b');
    const auto nextBoot = sampleProfileValidityCapabilities(clock);
    expect(nextBoot && nextBoot->profileBootId != advanced->profileBootId &&
        clock.issuanceProof(100000U) != original->profileBootId,
        "boot identity is not authenticated");
    auto otherIdentity = generateAgentEncryptionIdentity();
    expect(otherIdentity.loaded(), "second identity generation failed");
    AuthenticatedProfileValidityClock otherClock(source, *otherIdentity.material);
    const auto otherProof = sampleProfileValidityCapabilities(otherClock);
    expect(otherProof && otherProof->profileBootId != nextBoot->profileBootId,
        "agent identity is not authenticated");
}

void rawMissingAndMalformedEvidenceFailsClosed()
{
    auto source = std::make_shared<RawClock>();
    const auto material = identity();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "wrapped clock missing proof");
    expect(!sampleProfileValidityCapabilities(source), "raw clock authorized issuance");
    expect(!sampleProfileValidityCapabilities(std::shared_ptr<IProfileValidityClock>{}),
        "missing clock authorized issuance");
    ProfileValidityLease unwrapped(source);
    expect(unwrapped.begin(validity(*capabilities)) == LocalAgentSessionError::JournalFailure,
        "raw clock without an authenticated issuance proof authorized signed validity");
    source->available = false;
    expect(!sampleProfileValidityCapabilities(clock) && !clock->issuanceProof(100000U),
        "unavailable sample retained stale proof evidence");
    source->available = true;
    source->value.bootId = "malformed";
    expect(!sampleProfileValidityCapabilities(clock) && !clock->issuanceProof(100000U),
        "malformed native boot evidence authorized issuance");
    source->value.bootId = std::string(64U, 'a');
    source->value.wallUnixSeconds = 0U;
    expect(!sampleProfileValidityCapabilities(clock), "invalid wall time authorized issuance");
}

void processRestartPreservesProofButRebootDoesNot()
{
    auto source = std::make_shared<RawClock>();
    const auto material = identity();
    auto firstClock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    const auto capabilities = sampleProfileValidityCapabilities(firstClock);
    expect(capabilities.has_value(), "initial proof missing");
    const auto signedValidity = validity(*capabilities);
    ProfileValidityLease first(firstClock);
    expect(first.begin(signedValidity) == LocalAgentSessionError::None,
        "authenticated lease was rejected");
    const auto checkpoint = first.checkpoint();
    expect(checkpoint.has_value(), "authenticated lease has no durable checkpoint");
    source->value.elapsedMilliseconds += 99000U;
    auto restartedClock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    ProfileValidityLease restarted(restartedClock);
    expect(restarted.restore(signedValidity, *checkpoint) == LocalAgentSessionError::None,
        "same-identity same-boot process restart rejected valid proof");
    source->value.elapsedMilliseconds += 1000U;
    expect(restarted.checkNewConnection() == LocalAgentSessionError::ProfileExpired,
        "process restart renewed signed elapsed lifetime");
    source->value.bootId = std::string(64U, 'b');
    source->value.elapsedMilliseconds = 100000U;
    auto rebootedClock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    ProfileValidityLease rebooted(rebootedClock);
    expect(rebooted.restore(signedValidity, *checkpoint) == LocalAgentSessionError::ClockUntrusted,
        "cross-boot restore accepted an old issuance proof");
    ProfileValidityLease unseen(rebootedClock);
    expect(unseen.begin(signedValidity) == LocalAgentSessionError::ClockUntrusted,
        "never-staged prior-boot cache acquired a fresh anchor");
}

void forgedFutureElapsedCannotBecomeValidLater()
{
    auto source = std::make_shared<RawClock>();
    const auto material = identity();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "initial proof missing");
    const auto original = validity(*capabilities);
    auto forged = original;
    // Even if a caller asks the issuer to sign a future elapsed value using
    // a real earlier proof, waiting until that value arrives cannot validate
    // the mismatched HMAC and reset this previously unstaged cache's age.
    forged.bootElapsedMilliseconds += 100000U;
    ProfileValidityLease early(clock);
    expect(early.begin(forged) == LocalAgentSessionError::ClockUntrusted,
        "future signed elapsed was accepted immediately");
    source->value.elapsedMilliseconds = forged.bootElapsedMilliseconds;
    ProfileValidityLease later(clock);
    expect(later.begin(forged) == LocalAgentSessionError::ClockUntrusted,
        "forged future elapsed became valid after waiting");
    ProfileValidityLease legitimate(clock);
    expect(legitimate.begin(original) == LocalAgentSessionError::ProfileExpired,
        "legitimate never-staged cache reset age while wall time was stalled");
    auto rawBootSubstitution = original;
    rawBootSubstitution.bootSessionId = source->value.bootId;
    ProfileValidityLease rawBoot(clock);
    expect(rawBoot.begin(rawBootSubstitution) == LocalAgentSessionError::ClockUntrusted,
        "public raw boot identity substituted for secret-key proof");
}

void freshIssuanceUsesNewSampleWithoutExtendingCachedProof()
{
    auto source = std::make_shared<RawClock>();
    const auto material = identity();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    const auto original = sampleProfileValidityCapabilities(clock);
    expect(original.has_value(), "initial proof missing");
    source->value.wallUnixSeconds += 200U;
    source->value.elapsedMilliseconds += 200000U;
    const auto fresh = sampleProfileValidityCapabilities(clock);
    expect(fresh && fresh->profileBootId != original->profileBootId,
        "fresh capabilities retained an old elapsed proof");
    auto renewed = validity(*fresh);
    renewed.issuedAtUnixSeconds += 200U;
    renewed.refreshAfterUnixSeconds += 200U;
    renewed.notBeforeUnixSeconds += 200U;
    renewed.offlineUsableUntilUnixSeconds += 200U;
    renewed.continueExistingUntilUnixSeconds += 200U;
    renewed.notAfterUnixSeconds += 200U;
    ++renewed.epoch;
    ProfileValidityLease lease(clock);
    expect(lease.begin(renewed) == LocalAgentSessionError::None,
        "fresh signed issuance pair could not establish a bounded lease");
}

void projectedServerTimeKeepsConservativeRestartBoundary()
{
    auto source = std::make_shared<RawClock>();
    const auto material = identity();
    auto clock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    const auto capabilities = sampleProfileValidityCapabilities(clock);
    expect(capabilities.has_value(), "initial proof missing");
    auto serverAhead = validity(*capabilities);
    serverAhead.issuedAtUnixSeconds += 10U;
    serverAhead.notBeforeUnixSeconds += 10U;
    ProfileValidityLease original(clock);
    expect(original.begin(serverAhead) == LocalAgentSessionError::None &&
        original.checkContinuation() == LocalAgentSessionError::None,
        "authenticated server time ahead of raw wall clock did not authorize live lease");
    const auto checkpoint = original.checkpoint();
    expect(checkpoint && checkpoint->wallUnixSeconds == 1010U &&
        checkpoint->wallUnixSeconds > source->value.wallUnixSeconds,
        "durable checkpoint lost the authenticated effective-time floor");

    auto restartedClock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    ProfileValidityLease restarted(restartedClock);
    // The protected effective-time floor survives a same-boot restart even
    // when raw wall time lags behind it. Monotonic aging must retain that
    // floor rather than reject a harmless wall correction or extend expiry.
    expect(restarted.restore(serverAhead, *checkpoint) == LocalAgentSessionError::None &&
        restarted.checkpoint() == checkpoint,
        "restart lost the protected effective-time floor");
    expect(original.checkContinuation() == LocalAgentSessionError::None,
        "the live lease incorrectly treated its own server projection as raw-wall rollback");

    source->value.wallUnixSeconds = 900U;
    source->value.elapsedMilliseconds = 190000U;
    expect(restarted.checkNewConnection() == LocalAgentSessionError::ProfileExpired &&
        restarted.checkpoint() && restarted.checkpoint()->wallUnixSeconds == 1100U,
        "raw wall rollback extended the persisted signed expiry");
    source->value.elapsedMilliseconds = 189999U;
    expect(restarted.checkContinuation() == LocalAgentSessionError::ClockUntrusted,
        "a genuine elapsed-clock rollback was accepted after restart");

    // Recovery must correct clock health and obtain fresh, higher-version
    // temporal authority through the normal fenced renewal path. A poisoned
    // live lease itself must never be cleared by a new signed policy.
    source->value.wallUnixSeconds = 1011U;
    source->value.elapsedMilliseconds = 191000U;
    const auto fresh = sampleProfileValidityCapabilities(restartedClock);
    expect(fresh.has_value(), "corrected clock has no fresh issuance proof");
    auto renewed = validity(*fresh);
    renewed.issuedAtUnixSeconds = 1011U;
    renewed.notBeforeUnixSeconds = 1011U;
    ++renewed.epoch;
    expect(restarted.begin(renewed) == LocalAgentSessionError::ClockUntrusted,
        "a new signed policy erased an observed restore failure");
    ProfileValidityLease recovered(restartedClock);
    expect(recovered.begin(renewed) == LocalAgentSessionError::None,
        "fresh temporal authority with corrected clock could not establish a new lease");
    const auto recoveredCheckpoint = recovered.checkpoint();
    expect(recoveredCheckpoint.has_value(), "recovered lease lacks checkpoint");
    ProfileValidityLease recoveredRestart(restartedClock);
    expect(recoveredRestart.restore(renewed, *recoveredCheckpoint) == LocalAgentSessionError::None,
        "corrected raw wall time and fresh proof still failed same-boot restart");
}

void invalidConstructionAndProofComparisonAreStrict()
{
    auto source = std::make_shared<RawClock>();
    auto material = identity();
    bool missingRejected = false;
    try { AuthenticatedProfileValidityClock invalid({}, material); }
    catch (const std::invalid_argument&) { missingRejected = true; }
    expect(missingRejected, "missing native clock was accepted");
    material.privateKey = devour::profile::SecretBytes{};
    bool identityRejected = false;
    try { AuthenticatedProfileValidityClock invalid(source, material); }
    catch (const std::invalid_argument&) { identityRejected = true; }
    expect(identityRejected, "missing identity private key was accepted");
    const auto proof = std::string(64U, 'a');
    expect(profileValidityProofEquals(proof, proof), "equal proof rejected");
    expect(!profileValidityProofEquals(proof, std::string(64U, 'b')) &&
        !profileValidityProofEquals(proof, std::string(64U, 'A')) &&
        !profileValidityProofEquals(proof, proof.substr(1U)) &&
        !profileValidityProofEquals({}, {}), "invalid proof comparison accepted");
}

void acceptedOldBootProofRequiresTheSameAgentKeyAndOriginalDeadline()
{
    auto source = std::make_shared<RawClock>();
    const auto material = identity();
    auto originalClock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    const auto capabilities = sampleProfileValidityCapabilities(originalClock);
    expect(capabilities.has_value(), "accepted old-boot fixture has no authenticated challenge");
    const auto document = validity(*capabilities);
    ProfileValidityLease original(originalClock);
    expect(original.begin(document) == LocalAgentSessionError::None, "authenticated acceptance fixture failed");
    source->value.wallUnixSeconds = 1050U;
    source->value.elapsedMilliseconds += 50000U;
    expect(original.checkNewConnection() == LocalAgentSessionError::None, "authenticated checkpoint failed");
    const auto anchor = *original.checkpoint();
    const ProfileValidityAcceptancePolicy policy{
        .originalOfflineUsableUntilUnixSeconds = document.offlineUsableUntilUnixSeconds,
        .originalBootId = anchor.bootId};
    source->value = {.wallUnixSeconds = 1060U, .elapsedMilliseconds = 1000U, .bootId = std::string(64U, 'b')};
    auto restartedClock = std::make_shared<AuthenticatedProfileValidityClock>(source, material);
    ProfileValidityLease rebooted(restartedClock);
    expect(rebooted.restore(document, anchor, policy) == LocalAgentSessionError::None &&
        rebooted.checkpoint()->bootId == source->value.bootId &&
        document.bootSessionId == capabilities->profileBootId,
        "same agent could not verify its accepted old-boot proof without rewriting the signed profile");
    auto replacement = generateAgentEncryptionIdentity();
    expect(replacement.loaded(), "replacement agent identity fixture failed");
    auto otherClock = std::make_shared<AuthenticatedProfileValidityClock>(source, *replacement.material);
    ProfileValidityLease copiedRecord(otherClock);
    expect(copiedRecord.restore(document, anchor, policy) == LocalAgentSessionError::ClockUntrusted,
        "accepted record transferred authority to a different agent key");
    ProfileValidityLease raw(source);
    expect(raw.restore(document, anchor, policy) == LocalAgentSessionError::JournalFailure,
        "raw clock without agent proof verification acquired accepted cross-boot authority");
    expect(raw.checkNewConnection() == LocalAgentSessionError::JournalFailure &&
        raw.restore(document, anchor, policy) != LocalAgentSessionError::None,
        "repeated restore bypassed missing accepted-proof verification after a transient failure");
    auto altered = document;
    altered.bootSessionId[0] = altered.bootSessionId[0] == '0' ? '1' : '0';
    ProfileValidityLease tampered(restartedClock);
    expect(tampered.restore(altered, anchor, policy) == LocalAgentSessionError::ClockUntrusted,
        "tampered old-boot proof acquired accepted cross-boot authority");
    source->value.wallUnixSeconds = document.offlineUsableUntilUnixSeconds;
    expect(rebooted.checkNewConnection() == LocalAgentSessionError::ProfileExpired,
        "authenticated accepted restore renewed the original offline deadline");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"independent HMAC and key clone", deterministicProofIsIndependentAndKeyIsCloned},
        {"elapsed boot and identity binding", proofAuthenticatesElapsedBootAndIdentity},
        {"missing and malformed evidence", rawMissingAndMalformedEvidenceFailsClosed},
        {"restart and reboot proof", processRestartPreservesProofButRebootDoesNot},
        {"forged future elapsed", forgedFutureElapsedCannotBecomeValidLater},
        {"fresh issuance pair", freshIssuanceUsesNewSampleWithoutExtendingCachedProof},
        {"conservative projected-time restart", projectedServerTimeKeepsConservativeRestartBoundary},
        {"construction and proof validation", invalidConstructionAndProofComparisonAreStrict},
        {"accepted old-boot proof stays on the same agent and cutoff", acceptedOldBootProofRequiresTheSameAgentKeyAndOriginalDeadline},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
