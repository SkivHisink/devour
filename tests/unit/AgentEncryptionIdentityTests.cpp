#include "agent/AgentEncryptionIdentity.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void generatedIdentityIsSelfConsistent()
{
    auto first =
        devour::agent::generateAgentEncryptionIdentity();
    auto second =
        devour::agent::generateAgentEncryptionIdentity();
    expect(first.loaded(), "first X25519 generation failed");
    expect(second.loaded(), "second X25519 generation failed");
    expect(
        devour::agent::isValidAgentEncryptionIdentityMaterial(
            *first.material),
        "generated identity is invalid");
    expect(
        first.material->identity.keyId.starts_with("x25519-") &&
            first.material->identity.keyId.size() == 63U,
        "derived key ID is not canonical");
    expect(
        first.material->identity.publicKey !=
            second.material->identity.publicKey,
        "two generated identities reused a public key");
}

void tamperingIsRejected()
{
    auto generated =
        devour::agent::generateAgentEncryptionIdentity();
    expect(generated.loaded(), "X25519 generation failed");
    generated.material->identity.keyId.back() =
        generated.material->identity.keyId.back() == '0'
        ? '1'
        : '0';
    expect(
        !devour::agent::isValidAgentEncryptionIdentityMaterial(
            *generated.material),
        "tampered key ID was accepted");

    auto privateTamper =
        devour::agent::generateAgentEncryptionIdentity();
    expect(privateTamper.loaded(), "X25519 generation failed");
    std::vector<std::uint8_t> privateBytes(
        privateTamper.material->privateKey.bytes().begin(),
        privateTamper.material->privateKey.bytes().end());
    privateBytes.front() ^= 0x80U;
    privateTamper.material->privateKey =
        devour::profile::SecretBytes(
            std::move(privateBytes));
    expect(
        !devour::agent::isValidAgentEncryptionIdentityMaterial(
            *privateTamper.material),
        "mismatched private key was accepted");
}

void errorCodesAreStable()
{
    using devour::agent::AgentEncryptionIdentityError;
    expect(
        devour::agent::agentEncryptionIdentityErrorCode(
            AgentEncryptionIdentityError::None) == "none",
        "none error code changed");
    expect(
        devour::agent::agentEncryptionIdentityErrorCode(
            AgentEncryptionIdentityError::InvalidRecord) ==
            "invalid_record",
        "invalid-record error code changed");
    expect(
        devour::agent::agentEncryptionIdentityErrorCode(
            AgentEncryptionIdentityError::StorageFailure) ==
            "storage_failure",
        "storage error code changed");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {
                "generated identity self-consistent",
                generatedIdentityIsSelfConsistent,
            },
            {
                "tampering rejected",
                tamperingIsRejected,
            },
            {
                "error codes stable",
                errorCodesAreStable,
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
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
