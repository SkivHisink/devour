#include "agent/AgentEncryptionIdentity.h"
#include "agent/CredentialEnvelope.h"
#include "profile/Encoding.h"
#include "profile/ManifestParser.h"
#include "profile/SecretBytes.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentEncryptionIdentityMaterial;
using devour::agent::AgentHealthProbePolicy;
using devour::agent::AgentProfileValidity;
using devour::agent::CredentialEnvelopeContext;
using devour::agent::CredentialEnvelopeError;
using devour::agent::MaximumEnvelopeBytes;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] std::vector<std::uint8_t> hex(
    const std::string& value)
{
    if (value.size() % 2U != 0U) {
        throw std::invalid_argument("odd hexadecimal input");
    }
    auto nibble = [](const char character) -> std::uint8_t {
        if (character >= '0' && character <= '9') {
            return static_cast<std::uint8_t>(character - '0');
        }
        if (character >= 'a' && character <= 'f') {
            return static_cast<std::uint8_t>(
                character - 'a' + 10);
        }
        throw std::invalid_argument(
            "invalid hexadecimal input");
    };
    std::vector<std::uint8_t> bytes;
    bytes.reserve(value.size() / 2U);
    for (std::size_t index = 0; index < value.size();
         index += 2U) {
        bytes.push_back(static_cast<std::uint8_t>(
            (nibble(value[index]) << 4U) |
            nibble(value[index + 1U])));
    }
    return bytes;
}

[[nodiscard]] AgentEncryptionIdentityMaterial identity()
{
    auto generated =
        devour::agent::generateAgentEncryptionIdentity();
    if (!generated.loaded()) {
        throw std::runtime_error(
            "unable to generate X25519 identity");
    }
    return std::move(*generated.material);
}

[[nodiscard]] CredentialEnvelopeContext context(
    const std::string_view recipientKeyId,
    const AgentHealthProbePolicy probePolicy =
        AgentHealthProbePolicy::TunnelNativeHttps204)
{
    return {
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .connectGraceSeconds = 30U,
        .candidateId =
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = "wg_adaptive",
        .priority = 100U,
        .transport = CandidateTransport::Udp,
        .probePolicy = probePolicy,
        .expectedExitRegion = "de",
        .recipientKeyId = recipientKeyId,
    };
}

[[nodiscard]] SecretBytes samplePlaintext()
{
    const std::string value =
        "[Interface]\nPrivateKey = redacted-in-test\n";
    return SecretBytes(std::vector<std::uint8_t>(
        value.begin(), value.end()));
}

[[nodiscard]] AgentProfileValidity validProfileValidity()
{
    return {
        .issuedAtUnixSeconds = 1789552800U,
        .refreshAfterUnixSeconds = 1789556400U,
        .notBeforeUnixSeconds = 1789552860U,
        .offlineUsableUntilUnixSeconds = 1789639200U,
        .continueExistingUntilUnixSeconds = 1789642800U,
        .notAfterUnixSeconds = 1789646400U,
        .epoch = 7U,
        .bootSessionId = std::string(64U, 'a'),
        .bootElapsedMilliseconds = 100000U,
    };
}

void rfc9180AppendixA1BaseVectorOpens()
{
    const auto privateKey = hex(
        "4612c550263fc8ad58375df3f557aac5"
        "31d26850903e55a9f23f21d8534e8ac8");
    const auto encapsulation = hex(
        "37fda3567bdbd628e88668c3c8d7e97d"
        "1d1253b6d4ea6d44c150f741f1bf4431");
    const auto ciphertext = hex(
        "f938558b5d72f1a23810b4be2ab4f843"
        "31acc02fc97babc53a52ae8218a355a9"
        "6d8770ac83d07bea87e13c512a");
    std::vector<std::uint8_t> envelope = encapsulation;
    envelope.insert(
        envelope.end(), ciphertext.begin(), ciphertext.end());
    const auto info = hex(
        "4f6465206f6e2061204772656369616e2055726e");
    const auto aad = hex("436f756e742d30");
    const auto expectedPlaintext = hex(
        "4265617574792069732074727574682c20"
        "747275746820626561757479");

    const auto result =
        devour::agent::
            openHpkeBaseX25519HkdfSha256Aes128Gcm(
                std::span<
                    const std::uint8_t,
                    devour::agent::AgentEncryptionKeyBytes>(
                    privateKey.data(),
                    devour::agent::AgentEncryptionKeyBytes),
                envelope,
                info,
                aad);
    expect(
        result.opened(),
        "RFC 9180 vector did not authenticate");
    expect(
        std::ranges::equal(
            result.plaintext->bytes(), expectedPlaintext),
        "RFC 9180 plaintext differs");
}

void applicationEnvelopeRoundTrips()
{
    const auto recipient = identity();
    const auto binding = context(recipient.identity.keyId);
    const auto plaintext = samplePlaintext();
    const auto sealed =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, binding, plaintext);
    expect(sealed.sealed(), "application envelope did not seal");
    expect(
        sealed.ciphertext->size() ==
            plaintext.size() +
                devour::agent::
                    CredentialEnvelopeEncapsulationBytes +
                devour::agent::
                    CredentialEnvelopeAuthenticationTagBytes,
        "application envelope has unexpected size");

    const auto opened =
        devour::agent::openCredentialEnvelope(
            recipient, binding, *sealed.ciphertext);
    expect(opened.opened(), "application envelope did not open");
    expect(
        std::ranges::equal(
            opened.plaintext->bytes(), plaintext.bytes()),
        "application plaintext differs");
}

void localKeySourceIsDomainSeparatedAndAuthenticated()
{
    const auto recipient = identity();
    auto binding = context(recipient.identity.keyId, AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly);
    binding.entryCode = "local";
    binding.faultDomain = binding.profileId;
    binding.expectedExitRegion = "local";
    binding.localSourceServerId = binding.profileId;
    const auto plaintext = samplePlaintext();
    const auto sealed = devour::agent::sealCredentialEnvelope(recipient.identity, binding, plaintext);
    expect(sealed.sealed() && devour::agent::openCredentialEnvelope(recipient, binding, *sealed.ciphertext).opened(),
        "explicit local envelope did not authenticate");
    auto changed = binding;
    changed.localSourceServerId = {};
    expect(!devour::agent::openCredentialEnvelope(recipient, changed, *sealed.ciphertext).opened(),
        "local envelope became an unsigned managed envelope by dropping source");
    const auto managed = devour::agent::sealCredentialEnvelope(recipient.identity, changed, plaintext);
    expect(managed.sealed() && !devour::agent::openCredentialEnvelope(recipient, binding, *managed.ciphertext).opened(),
        "managed envelope was relabelled as an explicitly admitted local source");
    changed = binding;
    changed.profileId = "44444444-4444-4444-8444-444444444444";
    changed.faultDomain = changed.profileId;
    changed.localSourceServerId = changed.profileId;
    expect(!devour::agent::openCredentialEnvelope(recipient, changed, *sealed.ciphertext).opened(),
        "local envelope moved to a different server group");
    changed = binding;
    changed.validity = validProfileValidity();
    expect(!devour::agent::credentialEnvelopeAssociatedData(changed),
        "local source accepted signed validity metadata");
}

void independentPythonReferenceEnvelopeOpens()
{
    const auto privateKey = hex(
        "000102030405060708090a0b0c0d0e0f"
        "101112131415161718191a1b1c1d1e1f");
    const auto publicKey = hex(
        "8f40c5adb68f25624ae5b214ea767a6e"
        "c94d829d3d7b5e1ad1ba6f3e2138285f");
    devour::agent::AgentEncryptionPublicKey publicKeyArray{};
    std::copy(
        publicKey.begin(),
        publicKey.end(),
        publicKeyArray.begin());
    const AgentEncryptionIdentityMaterial recipient{
        .identity =
            {
                .publicKey = publicKeyArray,
                .keyId =
                    "x25519-eedd883da0a9451593dc0a38e583fb770fa27dbbed209c20404e075e",
            },
        .privateKey = SecretBytes(privateKey),
    };
    const auto binding = context(recipient.identity.keyId);
    const auto envelope = hex(
        "358072d6365880d1aeea329adf912138"
        "3851ed21a28e3b75e965d0d2cd166254"
        "408bb6cddcba3e1f807247d01d067814"
        "50099b4688a35860119b9de7e6219bc0"
        "011ed2fbe8e3ac7cecffb7a10c3c8d86"
        "44fd29f5be116d8c21ca03970c082d");
    const SecretBytes encrypted(envelope);
    const auto expectedPlaintext = hex(
        "5b496e746572666163655d0a5072697661"
        "74654b6579203d2064657465726d696e69"
        "737469632d666978747572650a");
    const auto expectedAad = hex(
        "526f62426f742e43726564656e7469616c456e76656c6f70652e4141442e7631"
        "0000000600000001002432323232323232322d323232322d343232322d38323232"
        "2d323232323232323232323232002433333333333333332d333333332d34333333"
        "2d383333332d333333333333333333333333000000000000002a0000001e00002461"
        "61616161"
        "6161612d616161612d346161612d386161612d6161616161616161616161610006"
        "656e785f3031000a656e782f7261636b2d61000b77675f61646170746976650000"
        "0064000000026465003f7832353531392d65656464383833646130613934353135"
        "3933646330"
        "613338653538336662373730666132376462626564323039633230343034653037"
        "3565");

    const auto aad =
        devour::agent::credentialEnvelopeAssociatedData(
            binding);
    expect(
        aad.has_value() && *aad == expectedAad,
        "application AAD differs from Python reference");
    const auto opened =
        devour::agent::openCredentialEnvelope(
            recipient, binding, encrypted);
    expect(
        opened.opened() &&
            std::ranges::equal(
                opened.plaintext->bytes(),
                expectedPlaintext),
        "Python reference envelope did not interoperate");

    auto timedBinding = binding;
    timedBinding.validity = validProfileValidity();
    const auto timedEnvelope = hex(
        "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
        "408bb6cddcba3e1f807247d01d06781450099b4688a35860119b9de7e6219bc0"
        "011ed2fbe8e3ac7cecffb7a10c3c8d8aab4000bb05dfb96ed937817470a35e");
    const auto timedExpectedAad = hex(
        "526f62426f742e43726564656e7469616c456e76656c6f70652e4141442e7631"
        "0000000600000001002432323232323232322d323232322d343232322d383232"
        "322d323232323232323232323232002433333333333333332d333333332d3433"
        "33332d383333332d333333333333333333333333000000000000002a0000001e"
        "01000000006aaa68a0000000006aaa76b0000000006aaa68dc000000006aabba"
        "20000000006aabc830000000006aabd640000000000000000700406161616161"
        "6161616161616161616161616161616161616161616161616161616161616161"
        "6161616161616161616161616161616161616161616161616161610000000000"
        "0186a0002461616161616161612d616161612d346161612d386161612d616161"
        "6161616161616161610006656e785f3031000a656e782f7261636b2d61000b77"
        "675f616461707469766500000064000000026465003f7832353531392d656564"
        "6438383364613061393435313539336463306133386535383366623737306661"
        "323764626265643230396332303430346530373565");
    const auto timedAad =
        devour::agent::credentialEnvelopeAssociatedData(timedBinding);
    expect(
        timedAad.has_value() && *timedAad == timedExpectedAad,
        "schema2 AAD differs from independent Python reference");
    const auto timedOpened = devour::agent::openCredentialEnvelope(
        recipient, timedBinding, SecretBytes(timedEnvelope));
    expect(
        timedOpened.opened() && std::ranges::equal(
            timedOpened.plaintext->bytes(), expectedPlaintext),
        "schema2 Python reference envelope did not interoperate");

    auto oldProtocol = binding;
    oldProtocol.protocolVersion = 5U;
    expect(
        !devour::agent::credentialEnvelopeAssociatedData(
             oldProtocol)
             .has_value() &&
            !devour::agent::openCredentialEnvelope(
                 recipient, oldProtocol, encrypted)
                 .opened(),
        "v5 envelope context was relabelled as v6");
    const auto legacyEnvelope = hex(
        "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254"
        "408bb6cddcba3e1f807247d01d06781450099b4688a35860119b9de7e6219bc0"
        "011ed2fbe8e3ac7cecffb7a10c3c8db5381c558ce27e238b6827088e4ef065");
    const auto relabelled = devour::agent::openCredentialEnvelope(
        recipient, binding, SecretBytes(legacyEnvelope));
    expect(!relabelled.opened() && relabelled.error ==
        CredentialEnvelopeError::AuthenticationFailure,
        "v5 ciphertext was accepted under a v6 context");
}

void everySignedValidityFieldIsAuthenticated()
{
    const auto recipient = identity();
    auto binding = context(recipient.identity.keyId);
    binding.validity = validProfileValidity();
    const auto plaintext = samplePlaintext();
    const auto sealed = devour::agent::sealCredentialEnvelope(
        recipient.identity, binding, plaintext);
    expect(sealed.sealed(), "schema2 envelope did not seal");
    const auto opened = devour::agent::openCredentialEnvelope(
        recipient, binding, *sealed.ciphertext);
    expect(opened.opened(), "schema2 envelope did not open");

    const std::vector<std::uint64_t AgentProfileValidity::*> members{
        &AgentProfileValidity::issuedAtUnixSeconds,
        &AgentProfileValidity::refreshAfterUnixSeconds,
        &AgentProfileValidity::notBeforeUnixSeconds,
        &AgentProfileValidity::offlineUsableUntilUnixSeconds,
        &AgentProfileValidity::continueExistingUntilUnixSeconds,
        &AgentProfileValidity::notAfterUnixSeconds,
        &AgentProfileValidity::epoch,
        &AgentProfileValidity::bootElapsedMilliseconds,
    };
    for (const auto member : members) {
        auto changed = binding;
        ++((*changed.validity).*member);
        expect(devour::agent::isValidAgentProfileValidity(*changed.validity),
            "substitution must reach authentication with valid shape");
        const auto rejected = devour::agent::openCredentialEnvelope(
            recipient, changed, *sealed.ciphertext);
        expect(!rejected.opened() && rejected.error ==
            CredentialEnvelopeError::AuthenticationFailure,
            "signed validity field substitution was not authenticated");
    }
    auto differentBoot = binding;
    differentBoot.validity->bootSessionId = std::string(64U, 'b');
    const auto crossBoot = devour::agent::openCredentialEnvelope(
        recipient, differentBoot, *sealed.ciphertext);
    expect(!crossBoot.opened() && crossBoot.error == CredentialEnvelopeError::AuthenticationFailure,
        "signed boot-session identity substitution was not authenticated");
    auto removed = binding;
    removed.validity.reset();
    const auto stripped = devour::agent::openCredentialEnvelope(
        recipient, removed, *sealed.ciphertext);
    expect(!stripped.opened() && stripped.error ==
        CredentialEnvelopeError::AuthenticationFailure,
        "schema2 validity was stripped without authentication failure");
    const auto legacy = devour::agent::sealCredentialEnvelope(
        recipient.identity, removed, plaintext);
    expect(legacy.sealed(), "null-validity envelope did not seal");
    const auto added = devour::agent::openCredentialEnvelope(
        recipient, binding, *legacy.ciphertext);
    expect(!added.opened() && added.error ==
        CredentialEnvelopeError::AuthenticationFailure,
        "validity was added without authentication failure");

    auto invalid = binding;
    invalid.validity->epoch = 0U;
    expect(!devour::agent::credentialEnvelopeAssociatedData(invalid).has_value(),
        "invalid epoch entered associated data");
    const auto invalidResult = devour::agent::openCredentialEnvelope(
        recipient, invalid, *sealed.ciphertext);
    expect(!invalidResult.opened() && invalidResult.error ==
        CredentialEnvelopeError::InvalidContext,
        "invalid validity reached decryption");

    devour::agent::StageProfileRequest request;
    request.validity = binding.validity;
    devour::agent::AgentProfileCandidate candidate;
    expect(devour::agent::credentialEnvelopeContext(request, candidate).validity ==
        binding.validity, "stage validity was lost when constructing AAD context");
}

void productionIssuerV6ManifestEnvelopesInteroperate()
{
    std::ifstream stream(std::filesystem::path(DEVOUR_TEST_FIXTURE_DIR) /
        "devour-manifest-v6-vector.json", std::ios::binary);
    expect(static_cast<bool>(stream), "production issuer fixture unavailable");
    const auto fixture = nlohmann::json::parse(stream);
    expect(fixture.at("protocol_version") == devour::agent::LocalAgentProtocolVersion &&
        devour::agent::LocalAgentProtocolVersion == 6U,
        "production issuer/client protocol versions diverged");
    const auto parsed = devour::profile::ManifestParser::parse(
        fixture.at("signed_manifest").dump(), 5U * 1024U * 1024U, 8);
    expect(parsed.parsed.has_value() && parsed.parsed->manifest.schema == 2U &&
        parsed.parsed->manifest.validityV2.has_value(),
        "production schema2 manifest failed the real C++ parser");
    expect(parsed.parsed->canonicalUnsignedPayload == fixture.at("canonical_manifest").get<std::string>(),
        "production issuer and C++ canonical manifest bytes differ");

    std::string encodedPublicKey = fixture.at("recipient_public_key").get<std::string>();
    std::replace(encodedPublicKey.begin(), encodedPublicKey.end(), '-', '+');
    std::replace(encodedPublicKey.begin(), encodedPublicKey.end(), '_', '/');
    encodedPublicKey.append((4U - encodedPublicKey.size() % 4U) % 4U, '=');
    const auto publicKey = devour::profile::decodeBase64Strict(encodedPublicKey);
    expect(publicKey.has_value() && publicKey->size() == devour::agent::AgentEncryptionKeyBytes,
        "production issuer recipient public key is invalid");
    devour::agent::AgentEncryptionPublicKey publicKeyArray{};
    std::ranges::copy(*publicKey, publicKeyArray.begin());
    // The cross-repository emitter documents bytes 0..31 as public synthetic
    // recipient material. No runtime identity or production key is loaded.
    AgentEncryptionIdentityMaterial recipient{
        .identity = {.publicKey = publicKeyArray,
            .keyId = fixture.at("recipient_key_id").get<std::string>()},
        .privateKey = SecretBytes(hex(
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")),
    };
    const auto unixSeconds = [](const std::chrono::system_clock::time_point value) {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(value.time_since_epoch()).count());
    };
    const auto& manifest = parsed.parsed->manifest;
    const auto& validity = *manifest.validityV2;
    const AgentProfileValidity boundValidity{
        .issuedAtUnixSeconds = unixSeconds(manifest.issuedAt),
        .refreshAfterUnixSeconds = unixSeconds(validity.refreshAfter),
        .notBeforeUnixSeconds = unixSeconds(validity.notBefore),
        .offlineUsableUntilUnixSeconds = unixSeconds(validity.offlineUsableUntil),
        .continueExistingUntilUnixSeconds = unixSeconds(validity.continueExistingUntil),
        .notAfterUnixSeconds = unixSeconds(validity.notAfter),
        .epoch = validity.epoch,
        .bootSessionId = validity.bootSessionId,
        .bootElapsedMilliseconds = validity.bootElapsedMilliseconds,
    };
    const auto plaintext = hex(fixture.at("plaintext_hex").get<std::string>());
    expect(manifest.candidates.size() == 2U, "production vector lost candidate diversity");
    for (std::size_t index = 0U; index < manifest.candidates.size(); ++index) {
        const auto& candidate = manifest.candidates[index];
        const CredentialEnvelopeContext binding{
            .protocolVersion = fixture.at("protocol_version").get<std::uint32_t>(),
            .envelopeVersion = candidate.configEnvelope.version,
            .profileId = manifest.profileId,
            .deviceId = manifest.deviceId,
            .manifestVersion = manifest.version,
            .connectGraceSeconds = static_cast<std::uint32_t>(manifest.failover.connectGrace.count()),
            .validity = boundValidity,
            .candidateId = candidate.id,
            .entryCode = candidate.entryCode,
            .faultDomain = candidate.faultDomain,
            .protocol = candidate.protocol,
            .priority = candidate.priority,
            .transport = candidate.transport,
            .probePolicy = static_cast<AgentHealthProbePolicy>(candidate.probePolicy),
            .expectedExitRegion = manifest.exitPolicy.region,
            .recipientKeyId = candidate.configEnvelope.recipientKeyId,
        };
        if (index == 0U) {
            const auto aad = devour::agent::credentialEnvelopeAssociatedData(binding);
            expect(aad.has_value() && *aad == hex(fixture.at("aad_hex").get<std::string>()),
                "production issuer and C++ AAD bytes differ");
            expect(std::ranges::equal(candidate.configEnvelope.ciphertext.bytes(),
                hex(fixture.at("envelope_hex").get<std::string>())),
                "signed production ciphertext differs from producer fixture");
        }
        const auto opened = devour::agent::openCredentialEnvelope(
            recipient, binding, candidate.configEnvelope.ciphertext);
        expect(opened.opened() && std::ranges::equal(opened.plaintext->bytes(), plaintext),
            "production issuer candidate did not decrypt in actual C++ consumer");
        auto downgraded = binding;
        downgraded.protocolVersion = 5U;
        expect(devour::agent::openCredentialEnvelope(
            recipient, downgraded, candidate.configEnvelope.ciphertext).error ==
                CredentialEnvelopeError::InvalidContext,
            "production v6 envelope accepted a protocol-v5 context");
        auto stripped = binding;
        stripped.validity.reset();
        expect(devour::agent::openCredentialEnvelope(
            recipient, stripped, candidate.configEnvelope.ciphertext).error ==
                CredentialEnvelopeError::AuthenticationFailure,
            "production v6 envelope accepted stripped deadlines");
        auto changed = binding;
        ++changed.validity->epoch;
        expect(devour::agent::openCredentialEnvelope(
            recipient, changed, candidate.configEnvelope.ciphertext).error ==
                CredentialEnvelopeError::AuthenticationFailure,
            "production v6 envelope accepted a substituted epoch");
        changed = binding;
        changed.validity->bootSessionId = std::string(64U, 'b');
        expect(devour::agent::openCredentialEnvelope(
            recipient, changed, candidate.configEnvelope.ciphertext).error ==
                CredentialEnvelopeError::AuthenticationFailure,
            "production v6 envelope accepted a substituted boot-session identity");
        changed = binding;
        ++changed.validity->bootElapsedMilliseconds;
        expect(devour::agent::openCredentialEnvelope(
            recipient, changed, candidate.configEnvelope.ciphertext).error ==
                CredentialEnvelopeError::AuthenticationFailure,
            "production v6 envelope accepted substituted elapsed evidence");
    }
}

void everyBoundMetadataClassIsAuthenticated()
{
    const auto recipient = identity();
    const auto original = context(recipient.identity.keyId);
    const auto plaintext = samplePlaintext();
    const auto sealed =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, original, plaintext);
    expect(sealed.sealed(), "binding test could not seal");

    auto expectRejected =
        [&](CredentialEnvelopeContext changed,
            const std::string& field) {
            const auto opened =
                devour::agent::openCredentialEnvelope(
                    recipient, changed, *sealed.ciphertext);
            expect(
                !opened.opened() &&
                    opened.error ==
                        CredentialEnvelopeError::
                            AuthenticationFailure,
                field + " was not authenticated");
        };

    auto changed = original;
    changed.profileId =
        "22222222-2222-4222-8222-222222222223";
    expectRejected(changed, "profile_id");
    changed = original;
    changed.deviceId =
        "33333333-3333-4333-8333-333333333334";
    expectRejected(changed, "device_id");
    changed = original;
    changed.manifestVersion = 43U;
    expectRejected(changed, "manifest_version");
    changed = original;
    changed.connectGraceSeconds = 31U;
    expectRejected(changed, "connect_grace_seconds");
    changed = original;
    changed.candidateId =
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaab";
    expectRejected(changed, "candidate_id");
    changed = original;
    changed.entryCode = "enx_02";
    expectRejected(changed, "entry_code");
    changed = original;
    changed.faultDomain = "enx/rack-b";
    expectRejected(changed, "fault_domain");
    changed = original;
    changed.protocol = "wg_fallback";
    expectRejected(changed, "protocol");
    changed = original;
    changed.priority = 99U;
    expectRejected(changed, "priority");
    changed = original;
    changed.transport = CandidateTransport::Tcp;
    expectRejected(changed, "transport");
    changed = original;
    changed.probePolicy =
        AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly;
    expectRejected(changed, "probe_policy");
    changed = original;
    changed.probePolicy =
        static_cast<AgentHealthProbePolicy>(0xffU);
    const auto unsupportedProbePolicy =
        devour::agent::openCredentialEnvelope(
            recipient, changed, *sealed.ciphertext);
    expect(
        !unsupportedProbePolicy.opened() &&
            unsupportedProbePolicy.error ==
                CredentialEnvelopeError::InvalidContext,
        "unsupported probe_policy was not rejected");
    changed = original;
    changed.expectedExitRegion = "nl";
    expectRejected(changed, "expected_exit_region");
}

void probePolicySubstitutionFailsAuthentication()
{
    const auto recipient = identity();
    const auto plaintext = samplePlaintext();
    const auto strict = context(
        recipient.identity.keyId,
        AgentHealthProbePolicy::TunnelNativeHttps204);
    const auto connectivityOnly = context(
        recipient.identity.keyId,
        AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly);

    const auto strictAad =
        devour::agent::credentialEnvelopeAssociatedData(
            strict);
    const auto connectivityOnlyAad =
        devour::agent::credentialEnvelopeAssociatedData(
            connectivityOnly);
    expect(
        strictAad.has_value() &&
            connectivityOnlyAad.has_value() &&
            *strictAad != *connectivityOnlyAad,
        "the two probe policies share associated data");

    const auto sealedStrict =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, strict, plaintext);
    const auto sealedConnectivityOnly =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, connectivityOnly, plaintext);
    expect(
        sealedStrict.sealed() &&
            sealedConnectivityOnly.sealed(),
        "probe policy substitution test could not seal");

    const auto connectivityOnlyOpened =
        devour::agent::openCredentialEnvelope(
            recipient,
            connectivityOnly,
            *sealedConnectivityOnly.ciphertext);
    expect(
        connectivityOnlyOpened.opened() &&
            std::ranges::equal(
                connectivityOnlyOpened.plaintext->bytes(),
                plaintext.bytes()),
        "connectivity-only envelope did not round trip");

    // Flipping a staged profile onto the weaker policy in transit
    // must fail authentication before any adapter mutation.
    const auto downgraded =
        devour::agent::openCredentialEnvelope(
            recipient, connectivityOnly, *sealedStrict.ciphertext);
    expect(
        !downgraded.opened() &&
            downgraded.error ==
                CredentialEnvelopeError::
                    AuthenticationFailure,
        "probe policy downgrade was not authenticated");

    const auto upgraded =
        devour::agent::openCredentialEnvelope(
            recipient,
            strict,
            *sealedConnectivityOnly.ciphertext);
    expect(
        !upgraded.opened() &&
            upgraded.error ==
                CredentialEnvelopeError::
                    AuthenticationFailure,
        "probe policy upgrade was not authenticated");

    auto unassigned = connectivityOnly;
    unassigned.probePolicy =
        static_cast<AgentHealthProbePolicy>(2U);
    expect(
        !devour::agent::credentialEnvelopeAssociatedData(
             unassigned)
             .has_value(),
        "unassigned probe policy entered AAD");
    const auto unassignedResult =
        devour::agent::openCredentialEnvelope(
            recipient,
            unassigned,
            *sealedConnectivityOnly.ciphertext);
    expect(
        !unassignedResult.opened() &&
            unassignedResult.error ==
                CredentialEnvelopeError::InvalidContext,
        "unassigned probe policy reached decryption");
}

void recipientBindingIsCheckedBeforeDecrypt()
{
    const auto recipient = identity();
    const auto binding = context(recipient.identity.keyId);
    const auto plaintext = samplePlaintext();
    const auto sealed =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, binding, plaintext);
    expect(sealed.sealed(), "recipient test could not seal");

    auto mismatched = binding;
    mismatched.recipientKeyId =
        "x25519-00000000000000000000000000000000000000000000000000000000";
    const auto result =
        devour::agent::openCredentialEnvelope(
            recipient, mismatched, *sealed.ciphertext);
    expect(
        !result.opened() &&
            result.error ==
                CredentialEnvelopeError::RecipientMismatch,
        "recipient mismatch reached decryption");
}

void tamperingAndWrongKeyFailClosed()
{
    const auto recipient = identity();
    const auto binding = context(recipient.identity.keyId);
    const auto plaintext = samplePlaintext();
    const auto sealed =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, binding, plaintext);
    expect(sealed.sealed(), "tamper test could not seal");

    std::vector<std::uint8_t> tamperedBytes(
        sealed.ciphertext->bytes().begin(),
        sealed.ciphertext->bytes().end());
    tamperedBytes.back() ^= 0x01U;
    const SecretBytes tampered(std::move(tamperedBytes));
    const auto tamperedResult =
        devour::agent::openCredentialEnvelope(
            recipient, binding, tampered);
    expect(
        !tamperedResult.opened() &&
            tamperedResult.error ==
                CredentialEnvelopeError::
                    AuthenticationFailure,
        "tampered tag was accepted");

    const auto other = identity();
    auto otherBinding = binding;
    otherBinding.recipientKeyId = other.identity.keyId;
    const auto wrongKey =
        devour::agent::openCredentialEnvelope(
            other, otherBinding, *sealed.ciphertext);
    expect(
        !wrongKey.opened(),
        "wrong recipient private key opened envelope");
}

void malformedAndLowOrderInputsFailClosed()
{
    const auto recipient = identity();
    const auto binding = context(recipient.identity.keyId);
    const SecretBytes shortCiphertext(
        std::vector<std::uint8_t>(
            devour::agent::
                    CredentialEnvelopeMinimumCiphertextBytes -
                1U,
            0x42U));
    const auto shortResult =
        devour::agent::openCredentialEnvelope(
            recipient, binding, shortCiphertext);
    expect(
        shortResult.error ==
            CredentialEnvelopeError::MalformedCiphertext,
        "short envelope was not rejected structurally");

    const SecretBytes lowOrder(
        std::vector<std::uint8_t>(
            devour::agent::
                CredentialEnvelopeMinimumCiphertextBytes,
            0U));
    const auto lowOrderResult =
        devour::agent::openCredentialEnvelope(
            recipient, binding, lowOrder);
    expect(
        !lowOrderResult.opened() &&
            lowOrderResult.error ==
                CredentialEnvelopeError::
                    KeyAgreementFailure,
        "all-zero X25519 result was not rejected");
}

void contextEncodingIsDeterministicAndDomainSeparated()
{
    const std::string keyId =
        "x25519-00000000000000000000000000000000000000000000000000000000";
    const auto original = context(keyId);
    const auto first =
        devour::agent::credentialEnvelopeAssociatedData(
            original);
    const auto second =
        devour::agent::credentialEnvelopeAssociatedData(
            original);
    expect(
        first.has_value() && second.has_value() &&
            *first == *second,
        "AAD encoding is not deterministic");
    const std::string domain =
        "Devour.CredentialEnvelope.AAD.v1";
    expect(
        first->size() > domain.size() &&
            std::equal(
                domain.begin(),
                domain.end(),
                first->begin()),
        "AAD domain separator changed");

    auto changed = original;
    changed.manifestVersion += 1U;
    const auto different =
        devour::agent::credentialEnvelopeAssociatedData(
            changed);
    expect(
        different.has_value() && *different != *first,
        "different context produced identical AAD");

    auto invalidGrace = original;
    invalidGrace.connectGraceSeconds = 4U;
    expect(
        !devour::agent::credentialEnvelopeAssociatedData(
             invalidGrace)
             .has_value(),
        "short connect grace entered AAD");
    invalidGrace.connectGraceSeconds = 121U;
    expect(
        !devour::agent::credentialEnvelopeAssociatedData(
             invalidGrace)
             .has_value(),
        "long connect grace entered AAD");
}

void plaintextBoundsAreEnforced()
{
    const auto recipient = identity();
    const auto binding = context(recipient.identity.keyId);
    const SecretBytes empty;
    const auto emptyResult =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, binding, empty);
    expect(
        emptyResult.error ==
            CredentialEnvelopeError::MalformedCiphertext,
        "empty configuration was accepted");

    constexpr std::size_t Overhead =
        devour::agent::CredentialEnvelopeEncapsulationBytes +
        devour::agent::CredentialEnvelopeAuthenticationTagBytes;
    const SecretBytes maximum(
        std::vector<std::uint8_t>(
            MaximumEnvelopeBytes - Overhead, 0x5aU));
    const auto maximumSealed =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, binding, maximum);
    expect(
        maximumSealed.sealed() &&
            maximumSealed.ciphertext->size() ==
                MaximumEnvelopeBytes,
        "maximum bounded configuration did not seal");
    const auto maximumOpened =
        devour::agent::openCredentialEnvelope(
            recipient, binding, *maximumSealed.ciphertext);
    expect(
        maximumOpened.opened() &&
            maximumOpened.plaintext->size() ==
                maximum.size(),
        "maximum bounded configuration did not open");

    const SecretBytes oversized(
        std::vector<std::uint8_t>(
            MaximumEnvelopeBytes - Overhead + 1U,
            0x5aU));
    const auto oversizedResult =
        devour::agent::sealCredentialEnvelope(
            recipient.identity, binding, oversized);
    expect(
        oversizedResult.error ==
            CredentialEnvelopeError::MalformedCiphertext,
        "oversized configuration was accepted");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"explicit local source cryptographic binding", localKeySourceIsDomainSeparatedAndAuthenticated},
            {
                "RFC 9180 Appendix A.1 base vector",
                rfc9180AppendixA1BaseVectorOpens,
            },
            {
                "application envelope round trip",
                applicationEnvelopeRoundTrips,
            },
            {
                "independent Python reference envelope",
                independentPythonReferenceEnvelopeOpens,
            },
            {
                "authenticated application metadata",
                everyBoundMetadataClassIsAuthenticated,
            },
            {
                "authenticated signed validity",
                everySignedValidityFieldIsAuthenticated,
            },
            {
                "production issuer v6 interop",
                productionIssuerV6ManifestEnvelopesInteroperate,
            },
            {
                "probe policy substitution",
                probePolicySubstitutionFailsAuthentication,
            },
            {
                "recipient binding",
                recipientBindingIsCheckedBeforeDecrypt,
            },
            {
                "tamper and wrong key",
                tamperingAndWrongKeyFailClosed,
            },
            {
                "malformed and low-order inputs",
                malformedAndLowOrderInputsFailClosed,
            },
            {
                "deterministic domain-separated AAD",
                contextEncodingIsDeterministicAndDomainSeparated,
            },
            {
                "plaintext bounds",
                plaintextBoundsAreEnforced,
            },
        };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << "/" << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
