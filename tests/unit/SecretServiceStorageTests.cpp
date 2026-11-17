#include "client/SecretServiceRecordEnvelope.h"
#include "client/SecretServiceSessionCrypto.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::client::secret_service::decryptSessionSecret;
using devour::client::secret_service::deriveSessionAesKey;
using devour::client::secret_service::dhPublicKeyForPrivate;
using devour::client::secret_service::encryptSessionSecret;
using devour::client::secret_service::generateDhKeyPair;
using devour::client::secret_service::parseRecordEnvelope;
using devour::client::secret_service::serializeRecordEnvelope;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] bool bytesEqual(
    const std::span<const std::uint8_t> left,
    const std::span<const std::uint8_t> right)
{
    return left.size() == right.size() &&
        std::equal(left.begin(), left.end(), right.begin());
}

void envelopeRoundTripIsExact()
{
    const std::vector<std::uint8_t> record{0U, 1U, 2U, 255U};
    const std::vector<std::uint8_t> binding{9U, 8U, 7U};
    auto serialized = serializeRecordEnvelope(record, binding, 64U);
    expect(serialized.has_value(), "valid record envelope was rejected");
    expect(
        serialized->size() >= 8U &&
            std::string(
                reinterpret_cast<const char*>(
                    serialized->bytes().data()),
                8U) == "RBSS0001",
        "record envelope magic changed");
    auto parsed = parseRecordEnvelope(serialized->bytes(), 64U);
    expect(parsed.has_value(), "record envelope did not parse");
    expect(
        bytesEqual(parsed->record.bytes(), record) &&
            bytesEqual(parsed->binding.bytes(), binding),
        "record envelope changed payload or CAS binding");
}

void malformedEnvelopeFailsClosed()
{
    const std::vector<std::uint8_t> record{1U, 2U, 3U};
    const std::vector<std::uint8_t> binding{4U};
    expect(
        !serializeRecordEnvelope({}, binding, 64U) &&
            !serializeRecordEnvelope(record, {}, 64U) &&
            !serializeRecordEnvelope(record, binding, 2U),
        "invalid record envelope serialized");
    auto serialized = serializeRecordEnvelope(record, binding, 64U);
    expect(serialized.has_value(), "test envelope serialization failed");
    std::vector<std::uint8_t> corrupted(
        serialized->bytes().begin(), serialized->bytes().end());
    corrupted[0] ^= 0xffU;
    expect(
        !parseRecordEnvelope(corrupted, 64U),
        "corrupt record envelope magic was accepted");
    corrupted.assign(
        serialized->bytes().begin(), serialized->bytes().end());
    corrupted.push_back(0U);
    expect(
        !parseRecordEnvelope(corrupted, 64U),
        "record envelope trailing data was accepted");
}

void encryptedDhSessionRoundTrips()
{
    const std::vector<std::uint8_t> privateA{2U};
    const std::vector<std::uint8_t> privateB{3U};
    const auto publicA = dhPublicKeyForPrivate(privateA);
    const auto publicB = dhPublicKeyForPrivate(privateB);
    expect(publicA && publicB, "deterministic DH public key failed");
    const auto keyA = deriveSessionAesKey(privateA, *publicB);
    const auto keyB = deriveSessionAesKey(privateB, *publicA);
    const std::vector<std::uint8_t> expectedHkdfKey{
        0xebU, 0x71U, 0xacU, 0x0eU, 0x37U, 0x97U, 0x45U, 0xe5U,
        0xe9U, 0xe0U, 0xe2U, 0xd0U, 0xb2U, 0xb4U, 0x7bU, 0x3fU,
    };
    expect(
        keyA && keyB && bytesEqual(keyA->bytes(), keyB->bytes()) &&
            bytesEqual(keyA->bytes(), expectedHkdfKey),
        "DH/HKDF session key disagrees with the independent vector");

    const std::vector<std::uint8_t> plaintext{
        's', 'e', 'c', 'r', 'e', 't', 0U, 255U};
    auto encrypted = encryptSessionSecret(
        keyA->bytes(), plaintext, plaintext.size());
    expect(
        encrypted &&
            encrypted->initializationVector.size() == 16U &&
            encrypted->ciphertext.size() == 16U,
        "AES-CBC session encryption failed");
    auto decrypted = decryptSessionSecret(
        keyB->bytes(),
        encrypted->initializationVector,
        encrypted->ciphertext.bytes(),
        plaintext.size());
    expect(
        decrypted && bytesEqual(decrypted->bytes(), plaintext),
        "AES-CBC session secret did not round trip");
}

void invalidSessionMaterialFailsClosed()
{
    const std::vector<std::uint8_t> one{1U};
    expect(
        !dhPublicKeyForPrivate(one) &&
            !deriveSessionAesKey(std::vector<std::uint8_t>{2U}, one),
        "out-of-range DH material was accepted");
    const std::vector<std::uint8_t> key(16U, 7U);
    const std::vector<std::uint8_t> plaintext{1U, 2U, 3U};
    auto encrypted = encryptSessionSecret(key, plaintext, 3U);
    expect(encrypted.has_value(), "valid encryption setup failed");
    expect(
        !decryptSessionSecret(
            key,
            std::vector<std::uint8_t>(15U),
            encrypted->ciphertext.bytes(),
            3U) &&
            !decryptSessionSecret(
                key,
                encrypted->initializationVector,
                std::vector<std::uint8_t>(15U),
                3U),
        "invalid IV or ciphertext size was accepted");
}

void generatedKeyPairIsUsable()
{
    auto generated = generateDhKeyPair();
    expect(
        generated && !generated->publicKey.empty(),
        "secure DH key generation failed");
    const std::vector<std::uint8_t> otherPrivate{5U};
    const auto otherPublic = dhPublicKeyForPrivate(otherPrivate);
    const auto generatedKey = deriveSessionAesKey(
        generated->privateKey.bytes(), *otherPublic);
    const auto otherKey = deriveSessionAesKey(
        otherPrivate, generated->publicKey);
    expect(
        generatedKey && otherKey &&
            bytesEqual(generatedKey->bytes(), otherKey->bytes()),
        "generated DH key pair failed agreement");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"envelope round trip", envelopeRoundTripIsExact},
            {"envelope malformed", malformedEnvelopeFailsClosed},
            {"encrypted DH session", encryptedDhSessionRoundTrips},
            {"invalid session material", invalidSessionMaterialFailsClosed},
            {"generated key pair", generatedKeyPairIsUsable},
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
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
