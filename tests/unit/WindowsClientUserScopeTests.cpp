#include "agent/WindowsClientUserScope.h"

#include "profile/OpenSslCrypto.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace devour::agent;

constexpr std::string_view SidA = "S-1-5-21-1111111111-2222222222-3333333333-1001";
constexpr std::string_view SidB = "S-1-5-21-1111111111-2222222222-3333333333-1002";

void expect(const bool condition, const std::string& message)
{
    if (!condition) throw std::runtime_error(message);
}

std::array<std::uint8_t, 32U> bytes(const std::uint8_t seed)
{
    std::array<std::uint8_t, 32U> out{};
    for (std::size_t i = 0U; i < out.size(); ++i) out[i] = static_cast<std::uint8_t>(seed + i + 1U);
    return out;
}

std::string hexPrefixKeyId(const std::array<std::uint8_t, 32U>& publicKey)
{
    const std::string_view raw(reinterpret_cast<const char*>(publicKey.data()), publicKey.size());
    const auto digest = devour::profile::sha256(raw);
    expect(digest.has_value(), "fixture sha256 failed");
    constexpr char hex[] = "0123456789abcdef";
    std::string keyId = "x25519-";
    keyId.reserve(63U);
    for (std::size_t i = 0U; i < 28U; ++i) {
        const auto byte = (*digest)[i];
        keyId.push_back(hex[(byte >> 4U) & 0xfU]);
        keyId.push_back(hex[byte & 0xfU]);
    }
    return keyId;
}

WindowsUserScopeBinding bindingFor(std::string_view sid, const std::uint8_t publicSeed = 10U,
    const std::uint8_t cipherSeed = 90U)
{
    AgentEncryptionIdentity identity{.publicKey = bytes(publicSeed)};
    identity.keyId = hexPrefixKeyId(identity.publicKey);
    return WindowsUserScopeBinding{.sid = std::string(sid),
        .scopeDigest = windowsUserScopeDigest(sid),
        .identity = identity,
        .encryptedIdentityDigest = bytes(cipherSeed)};
}

std::span<const std::uint8_t> spanOf(const std::vector<std::uint8_t>& bytes)
{
    return std::span<const std::uint8_t>(bytes.data(), bytes.size());
}

std::vector<std::uint8_t> textBytes(const std::string& text)
{
    return std::vector<std::uint8_t>(text.begin(), text.end());
}

void exactRoundtripAndPublicOnlyOutput()
{
    const auto binding = bindingFor(SidA);
    const auto encoded = encodeWindowsUserScopeBinding(binding);
    expect(!encoded.empty(), "valid binding did not encode");

    const std::string text(encoded.begin(), encoded.end());
    expect(text.find("RBUBIND1") != std::string::npos, "missing binding magic");
    expect(text.find("private") == std::string::npos, "private key field leaked");
    expect(text.find("private_key") == std::string::npos, "private_key field leaked");
    expect(text.find("secret") == std::string::npos, "secret field leaked");
    expect(text.find(binding.identity.keyId) != std::string::npos, "public key id missing");

    const auto decoded = decodeWindowsUserScopeBinding(spanOf(encoded));
    expect(decoded.has_value(), "valid binding did not decode");
    expect(decoded->sid == binding.sid, "SID changed on roundtrip");
    expect(decoded->scopeDigest == binding.scopeDigest, "scope digest changed on roundtrip");
    expect(decoded->identity.keyId == binding.identity.keyId, "key id changed on roundtrip");
    expect(decoded->identity.publicKey == binding.identity.publicKey, "public key changed on roundtrip");
    expect(decoded->encryptedIdentityDigest == binding.encryptedIdentityDigest, "cipher digest changed on roundtrip");
    expect(encodeWindowsUserScopeBinding(*decoded) == encoded, "roundtrip was not exact canonical bytes");
}

void rejectsInvalidSidScopeKeyAndCipherDigest()
{
    auto invalid = bindingFor(SidA);
    invalid.sid = "S-1-5-32-544";
    expect(encodeWindowsUserScopeBinding(invalid).empty(), "invalid SID encoded");

    invalid = bindingFor(SidA);
    invalid.scopeDigest = windowsUserScopeDigest(SidB);
    expect(encodeWindowsUserScopeBinding(invalid).empty(), "wrong scope digest encoded");

    invalid = bindingFor(SidA);
    invalid.identity.keyId = "x25519-not-the-derived-key";
    expect(encodeWindowsUserScopeBinding(invalid).empty(), "wrong key id encoded");

    invalid = bindingFor(SidA);
    invalid.identity.publicKey = {};
    invalid.identity.keyId = hexPrefixKeyId(invalid.identity.publicKey);
    expect(encodeWindowsUserScopeBinding(invalid).empty(), "zero public key encoded");

    invalid = bindingFor(SidA);
    invalid.encryptedIdentityDigest = {};
    expect(encodeWindowsUserScopeBinding(invalid).empty(), "zero cipher digest encoded");

    const auto encoded = encodeWindowsUserScopeBinding(bindingFor(SidA));
    std::string text(encoded.begin(), encoded.end());
    const auto sidPos = text.find(std::string(SidA));
    expect(sidPos != std::string::npos, "fixture SID missing");
    text.replace(sidPos, SidA.size(), "S-1-5-32-544");
    expect(!decodeWindowsUserScopeBinding(spanOf(textBytes(text))), "decoded invalid SID");

    text.assign(encoded.begin(), encoded.end());
    const auto scopePos = text.find(windowsUserScopeDigest(SidA));
    expect(scopePos != std::string::npos, "fixture scope missing");
    text.replace(scopePos, windowsUserScopeDigest(SidA).size(), windowsUserScopeDigest(SidB));
    expect(!decodeWindowsUserScopeBinding(spanOf(textBytes(text))), "decoded mismatched scope digest");
}

void rejectsDuplicateExtraNoncanonicalAndOversizeInput()
{
    const auto encoded = encodeWindowsUserScopeBinding(bindingFor(SidA));
    expect(!encoded.empty(), "fixture binding did not encode");

    std::string text(encoded.begin(), encoded.end());
    text.insert(1U, " \n");
    expect(!decodeWindowsUserScopeBinding(spanOf(textBytes(text))), "noncanonical whitespace accepted");

    text.assign(encoded.begin(), encoded.end());
    text.insert(text.size() - 1U, ",\"extra\":true");
    expect(!decodeWindowsUserScopeBinding(spanOf(textBytes(text))), "extra field accepted");

    text.assign(encoded.begin(), encoded.end());
    text.insert(1U, "\"magic\":\"RBUBIND1\",");
    expect(!decodeWindowsUserScopeBinding(spanOf(textBytes(text))), "duplicate field accepted");

    text.assign(encoded.begin(), encoded.end());
    const std::string magicField = ",\"magic\":\"RBUBIND1\"";
    const auto magic = text.find(magicField);
    expect(magic != std::string::npos, "fixture magic missing");
    text.erase(magic, magicField.size());
    text.insert(text.size() - 1U, magicField);
    expect(!decodeWindowsUserScopeBinding(spanOf(textBytes(text))), "noncanonical field order accepted");

    std::vector<std::uint8_t> oversize(4097U, static_cast<std::uint8_t>(' '));
    expect(!decodeWindowsUserScopeBinding(spanOf(oversize)), "oversize binding accepted");
}

void distinctPerSidBinding()
{
    const auto a = bindingFor(SidA, 11U, 91U);
    const auto b = bindingFor(SidB, 11U, 91U);
    expect(a.identity.keyId == b.identity.keyId, "fixture should share public key id");
    expect(a.encryptedIdentityDigest == b.encryptedIdentityDigest, "fixture should share cipher digest");
    expect(a.scopeDigest != b.scopeDigest, "scope digest did not separate SIDs");

    const auto encodedA = encodeWindowsUserScopeBinding(a);
    const auto encodedB = encodeWindowsUserScopeBinding(b);
    expect(!encodedA.empty() && !encodedB.empty() && encodedA != encodedB, "per-SID bindings were not distinct");

    const auto decodedA = decodeWindowsUserScopeBinding(spanOf(encodedA));
    const auto decodedB = decodeWindowsUserScopeBinding(spanOf(encodedB));
    expect(decodedA.has_value() && decodedB.has_value(), "distinct bindings did not decode");
    expect(decodedA->sid == std::string(SidA) && decodedA->scopeDigest == windowsUserScopeDigest(SidA), "SID A binding mismatch");
    expect(decodedB->sid == std::string(SidB) && decodedB->scopeDigest == windowsUserScopeDigest(SidB), "SID B binding mismatch");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"roundtrip", exactRoundtripAndPublicOnlyOutput},
        {"invalid binding", rejectsInvalidSidScopeKeyAndCipherDigest},
        {"strict codec", rejectsDuplicateExtraNoncanonicalAndOversizeInput},
        {"per sid", distinctPerSidBinding},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        }
    }
    return passed == tests.size() ? 0 : 1;
}
