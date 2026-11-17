#include "agent/linux/LinuxAgentEncryptionIdentityStore.h"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes key(const std::uint8_t seed = 0x42U)
{
    return SecretBytes(std::vector<std::uint8_t>(
        LinuxJournalKeyBytes, seed));
}

class FakeStore final : public ILinuxSealedRecordStore {
public:
    LinuxSealedRecordLoad load(const std::string& name) override
    {
        lastName = name;
        if (loadError != LinuxSealedRecordStoreError::None) {
            return {.error = loadError};
        }
        if (record.empty()) {
            return {.error = LinuxSealedRecordStoreError::NotFound};
        }
        return {.record = record};
    }

    LinuxSealedRecordStoreError save(
        const std::string& name,
        const std::span<const std::uint8_t> value) override
    {
        lastName = name;
        ++saveCount;
        if (saveError == LinuxSealedRecordStoreError::None) {
            record.assign(value.begin(), value.end());
        }
        return saveError;
    }

    LinuxSealedRecordStoreError remove(const std::string&) override
    {
        record.clear();
        return LinuxSealedRecordStoreError::None;
    }

    std::vector<std::uint8_t> record;
    std::string lastName;
    std::size_t saveCount{0U};
    LinuxSealedRecordStoreError loadError{
        LinuxSealedRecordStoreError::None};
    LinuxSealedRecordStoreError saveError{
        LinuxSealedRecordStoreError::None};
};

void generatePersistReloadExact()
{
    auto storage = std::make_shared<FakeStore>();
    LinuxAgentEncryptionIdentityStore first(storage, key());
    auto generated = first.loadOrCreate();
    expect(generated.loaded(), "identity generation failed");
    expect(
        isValidAgentEncryptionIdentityMaterial(*generated.material),
        "generated identity is invalid");
    expect(
        storage->saveCount == 1U &&
            storage->lastName == "agent-identity-v1",
        "identity was not stored in the dedicated slot");
    expect(
        std::search(
            storage->record.begin(), storage->record.end(),
            generated.material->privateKey.bytes().begin(),
            generated.material->privateKey.bytes().end()) ==
            storage->record.end(),
        "sealed record exposed the raw private key");

    const auto expectedPublic = generated.material->identity.publicKey;
    const auto expectedId = generated.material->identity.keyId;
    LinuxAgentEncryptionIdentityStore second(storage, key());
    auto reloaded = second.loadOrCreate();
    expect(reloaded.loaded(), "persisted identity did not reload");
    expect(
        reloaded.material->identity.publicKey == expectedPublic &&
            reloaded.material->identity.keyId == expectedId &&
            storage->saveCount == 1U,
        "reload changed or regenerated the identity");
}

void tamperFailsClosed()
{
    auto storage = std::make_shared<FakeStore>();
    LinuxAgentEncryptionIdentityStore first(storage, key());
    expect(first.loadOrCreate().loaded(), "setup generation failed");
    storage->record.back() ^= 0x80U;
    LinuxAgentEncryptionIdentityStore second(storage, key());
    const auto result = second.loadOrCreate();
    expect(
        !result.loaded() &&
            result.error == AgentEncryptionIdentityError::UnprotectFailure,
        "tampered identity record was not rejected as authentication failure");
}

void wrongKeyFailsClosed()
{
    auto storage = std::make_shared<FakeStore>();
    LinuxAgentEncryptionIdentityStore first(storage, key());
    expect(first.loadOrCreate().loaded(), "setup generation failed");
    LinuxAgentEncryptionIdentityStore second(storage, key(0x43U));
    const auto result = second.loadOrCreate();
    expect(
        !result.loaded() &&
            result.error == AgentEncryptionIdentityError::UnprotectFailure,
        "wrong journal key was accepted");
}

void validCiphertextInvalidPlaintextRejected()
{
    auto storage = std::make_shared<FakeStore>();
    const SecretBytes journalKey = key();
    const SecretBytes invalid(std::vector<std::uint8_t>(135U, 0x55U));
    const auto sealed = sealLinuxJournalRecord(
        journalKey, "devour-linux-agent-identity-v1", invalid);
    expect(sealed.sealed(), "invalid fixture could not be sealed");
    storage->record = sealed.record;
    LinuxAgentEncryptionIdentityStore value(storage, key());
    const auto result = value.loadOrCreate();
    expect(
        !result.loaded() &&
            result.error == AgentEncryptionIdentityError::InvalidRecord,
        "authenticated malformed identity was accepted");
}

void storageFailureDoesNotReturnIdentity()
{
    auto storage = std::make_shared<FakeStore>();
    storage->saveError = LinuxSealedRecordStoreError::StorageFailure;
    LinuxAgentEncryptionIdentityStore value(storage, key());
    const auto result = value.loadOrCreate();
    expect(
        !result.loaded() &&
            result.error == AgentEncryptionIdentityError::StorageFailure,
        "identity was returned before durable save");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"generate persist reload exact", generatePersistReloadExact},
        {"tamper fails closed", tamperFailsClosed},
        {"wrong key fails closed", wrongKeyFailsClosed},
        {"invalid plaintext rejected", validCiphertextInvalidPlaintextRejected},
        {"storage failure no identity", storageFailureDoesNotReturnIdentity},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
