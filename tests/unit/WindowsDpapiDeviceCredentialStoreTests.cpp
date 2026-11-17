#include "client/DeviceCredentialStore.h"
#include "client/DeviceIdentity.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"

#ifdef _WIN32

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::client::AuthorizedDeviceCredentialClear;
using devour::client::DeviceCredentialClearDecision;
using devour::client::DeviceCredentialStoreError;
using devour::client::EnrolledDeviceCredentials;
using devour::client::WindowsDpapiDeviceCredentialStore;

constexpr std::string_view DeviceId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view OtherDeviceId =
    "99999999-9999-4999-8999-999999999999";
constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view RefreshFamilyId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0};
        const auto unique = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
            ("devour-device-credential-tests-" +
                std::to_string(unique));
        std::filesystem::create_directories(path_);
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

std::vector<std::uint8_t> secret(
    const std::uint8_t seed,
    const std::size_t size = 64U)
{
    std::vector<std::uint8_t> bytes(size, 0U);
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        bytes[index] =
            static_cast<std::uint8_t>(seed + index);
    }
    return bytes;
}

EnrolledDeviceCredentials makeCredentials(const std::uint8_t refreshSeed)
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
        .refreshCredential =
            devour::profile::SecretBytes(secret(refreshSeed)),
    };
}

void agentOwnedEncryptionIdentityRoundTripsWithoutPrivateKey()
{
    TemporaryDirectory temporary;
    auto agentGenerated =
        devour::agent::generateAgentEncryptionIdentity();
    expect(
        agentGenerated.loaded(),
        "agent encryption identity generation failed");
    const auto agentPublic =
        agentGenerated.material->identity.publicKey;
    const auto agentKeyId =
        agentGenerated.material->identity.keyId;

    auto deviceGenerated =
        devour::client::generateDeviceIdentityForAgent(
            agentGenerated.material->identity);
    expect(
        deviceGenerated.generated(),
        "agent-bound device identity generation failed");
    EnrolledDeviceCredentials credentials{
        .identity = std::move(*deviceGenerated.identity),
        .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId),
        .refreshFamilyId = std::string(RefreshFamilyId),
        .refreshCredential =
            devour::profile::SecretBytes(secret(9U)),
    };

    WindowsDpapiDeviceCredentialStore store(temporary.path());
    expect(
        store.save(credentials) ==
            DeviceCredentialStoreError::None,
        "agent-owned credential save failed");
    auto loaded = store.load();
    expect(
        loaded.loaded(),
        "agent-owned credential readback failed");
    expect(
        loaded.credentials->identity.encryptionKeyOwner ==
                devour::client::DeviceEncryptionKeyOwner::
                    LocalAgent &&
            loaded.credentials->identity.encryptionPrivateKey.size() ==
                0U &&
            loaded.credentials->identity.encryptionPublicKey ==
                agentPublic &&
            loaded.credentials->identity.encryptionKeyId ==
                agentKeyId,
        "agent-owned encryption identity changed or leaked a private key");
}

std::filesystem::path credentialFile(
    const std::filesystem::path& root)
{
    return root / "device-credentials.dpapi";
}

void saveLoadAndReplacePersistAcrossInstances()
{
    TemporaryDirectory temporary;
    auto credentials = makeCredentials(10U);
    const auto signingPublic = credentials.identity.signingPublicKey;
    const auto encryptionPublic =
        credentials.identity.encryptionPublicKey;
    const std::vector<std::uint8_t> signingPrivate(
        credentials.identity.signingPrivateKey.bytes().begin(),
        credentials.identity.signingPrivateKey.bytes().end());
    const std::vector<std::uint8_t> encryptionPrivate(
        credentials.identity.encryptionPrivateKey.bytes().begin(),
        credentials.identity.encryptionPrivateKey.bytes().end());

    {
        WindowsDpapiDeviceCredentialStore store(temporary.path());
        expect(
            store.save(credentials) ==
                DeviceCredentialStoreError::None,
            "initial credential save failed");
    }

    WindowsDpapiDeviceCredentialStore reopened(temporary.path());
    auto loaded = reopened.load();
    expect(loaded.loaded(), "credential readback failed");
    expect(
        loaded.credentials->deviceId == DeviceId &&
            loaded.credentials->profileId == ProfileId &&
            loaded.credentials->refreshFamilyId == RefreshFamilyId,
        "credential identifiers changed");
    expect(
        loaded.credentials->identity.signingPublicKey ==
                signingPublic &&
            loaded.credentials->identity.encryptionPublicKey ==
                encryptionPublic,
        "credential public keys changed");
    expect(
        std::ranges::equal(
            loaded.credentials->identity.signingPrivateKey.bytes(),
            signingPrivate) &&
            std::ranges::equal(
                loaded.credentials->identity.encryptionPrivateKey.bytes(),
                encryptionPrivate),
        "credential private keys changed");
    expect(
        std::ranges::equal(
            loaded.credentials->refreshCredential.bytes(),
            secret(10U)),
        "refresh credential changed");

    loaded.credentials->refreshCredential =
        devour::profile::SecretBytes(secret(90U));
    expect(
        reopened.save(*loaded.credentials) ==
            DeviceCredentialStoreError::None,
        "rotated credential replacement failed");
    auto rotated = reopened.load();
    expect(
        rotated.loaded() &&
            std::ranges::equal(
                rotated.credentials->refreshCredential.bytes(),
                secret(90U)),
        "rotated refresh credential was not persisted");
}

void protectedRecordDoesNotExposeCredentialMaterial()
{
    TemporaryDirectory temporary;
    auto credentials = makeCredentials(20U);
    const std::string signingPrivate(
        reinterpret_cast<const char*>(
            credentials.identity.signingPrivateKey.bytes().data()),
        credentials.identity.signingPrivateKey.size());
    const std::string refresh(
        reinterpret_cast<const char*>(
            credentials.refreshCredential.bytes().data()),
        credentials.refreshCredential.size());

    WindowsDpapiDeviceCredentialStore store(temporary.path());
    expect(
        store.save(credentials) == DeviceCredentialStoreError::None,
        "credential save failed");
    std::ifstream input(credentialFile(temporary.path()), std::ios::binary);
    const std::string protectedBytes(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());
    for (const std::string_view sensitive :
         {DeviceId, ProfileId, RefreshFamilyId,
          std::string_view(signingPrivate), std::string_view(refresh)}) {
        expect(
            protectedBytes.find(sensitive) == std::string::npos,
            "DPAPI record exposed credential material");
    }
}

void corruptionAndInvalidRecordsFailClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiDeviceCredentialStore store(temporary.path());
    auto credentials = makeCredentials(30U);
    expect(
        store.save(credentials) == DeviceCredentialStoreError::None,
        "credential save failed");
    {
        std::ofstream corrupted(
            credentialFile(temporary.path()),
            std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    const auto corrupted = store.load();
    expect(
        !corrupted.loaded() &&
            corrupted.error ==
                DeviceCredentialStoreError::UnprotectFailure,
        "corrupted credential record was accepted");

    auto invalid = makeCredentials(40U);
    invalid.refreshCredential =
        devour::profile::SecretBytes(secret(1U, 8U));
    expect(
        store.save(invalid) ==
            DeviceCredentialStoreError::InvalidRecord,
        "short refresh credential was persisted");
}

void explicitClearChecksDeviceAndOperation()
{
    TemporaryDirectory temporary;
    WindowsDpapiDeviceCredentialStore store(temporary.path());
    auto credentials = makeCredentials(50U);
    expect(
        store.save(credentials) == DeviceCredentialStoreError::None,
        "credential save failed");

    expect(
        store.clearAuthorized(
            {.expectedDeviceId = std::string(DeviceId),
             .lifecycleOperationId = ""}) ==
            DeviceCredentialClearDecision::InvalidRequest,
        "empty lifecycle operation cleared credentials");
    expect(store.load().loaded(), "invalid clear deleted credentials");
    expect(
        store.clearAuthorized(
            {.expectedDeviceId = std::string(OtherDeviceId),
             .lifecycleOperationId =
                 "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}) ==
            DeviceCredentialClearDecision::DeviceMismatch,
        "wrong device cleared credentials");
    expect(store.load().loaded(), "device mismatch deleted credentials");

    const AuthorizedDeviceCredentialClear clear{
        .expectedDeviceId = std::string(DeviceId),
        .lifecycleOperationId =
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    };
    expect(
        store.clearAuthorized(clear) ==
            DeviceCredentialClearDecision::Cleared,
        "authorized clear failed");
    expect(
        store.load().error == DeviceCredentialStoreError::NotFound,
        "cleared credential record remained readable");
    expect(
        store.clearAuthorized(clear) ==
            DeviceCredentialClearDecision::NotFound,
        "missing credential record was not distinguished");
}

void unavailableStorageFailsClosed()
{
    TemporaryDirectory temporary;
    const auto rootThatIsFile = temporary.path() / "not-a-directory";
    {
        std::ofstream marker(rootThatIsFile, std::ios::binary);
        marker << "marker";
    }
    WindowsDpapiDeviceCredentialStore store(rootThatIsFile);
    auto credentials = makeCredentials(60U);
    expect(
        store.save(credentials) ==
            DeviceCredentialStoreError::StorageFailure,
        "unavailable storage accepted credentials");
    expect(
        store.load().error ==
            DeviceCredentialStoreError::StorageFailure,
        "unavailable storage became an empty identity");
}

void concurrentReplacementLeavesOneValidRecord()
{
    TemporaryDirectory temporary;
    WindowsDpapiDeviceCredentialStore first(temporary.path());
    WindowsDpapiDeviceCredentialStore second(temporary.path());
    auto firstCredentials = makeCredentials(70U);
    auto secondCredentials = makeCredentials(80U);

    auto firstSave = std::async(std::launch::async, [&] {
        return first.save(firstCredentials);
    });
    auto secondSave = std::async(std::launch::async, [&] {
        return second.save(secondCredentials);
    });
    expect(
        firstSave.get() == DeviceCredentialStoreError::None &&
            secondSave.get() == DeviceCredentialStoreError::None,
        "concurrent credential save failed");
    auto loaded = first.load();
    expect(loaded.loaded(), "concurrent save corrupted the record");
    const bool firstWon = std::ranges::equal(
        loaded.credentials->refreshCredential.bytes(), secret(70U));
    const bool secondWon = std::ranges::equal(
        loaded.credentials->refreshCredential.bytes(), secret(80U));
    expect(
        firstWon || secondWon,
        "concurrent save produced a mixed credential record");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"save load replace persists", saveLoadAndReplacePersistAcrossInstances},
        {"agent-owned encryption identity persists",
            agentOwnedEncryptionIdentityRoundTripsWithoutPrivateKey},
        {"protected record opaque", protectedRecordDoesNotExposeCredentialMaterial},
        {"corruption and invalid fail closed", corruptionAndInvalidRecordsFailClosed},
        {"explicit clear checks request", explicitClearChecksDeviceAndOperation},
        {"unavailable storage fail closed", unavailableStorageFailsClosed},
        {"concurrent replacement valid", concurrentReplacementLeavesOneValidRecord},
    };

    std::size_t passed = 0;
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

#endif
