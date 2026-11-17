#include "client/DeviceIdentity.h"
#include "client/PendingEnrollmentStore.h"
#include "client/WindowsDpapiPendingEnrollmentStore.h"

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

using devour::client::PendingEnrollmentClearDecision;
using devour::client::PendingEnrollmentCompletion;
using devour::client::PendingEnrollmentResetDecision;
using devour::client::PendingEnrollmentStoreError;
using devour::client::WindowsDpapiPendingEnrollmentStore;

constexpr std::int64_t Now = 1785134400;
constexpr std::string_view ChallengeId =
    "33333333-3333-4333-8333-333333333333";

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
            ("devour-pending-enrollment-tests-" +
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

std::string idempotencyKey(const bool alternate)
{
    return alternate
        ? "77777777-7777-4777-8777-777777777777"
        : "66666666-6666-4666-8666-666666666666";
}

PendingEnrollmentCompletion makePending(const bool alternate = false)
{
    auto generated = devour::client::generateDeviceIdentity();
    if (!generated.generated()) {
        throw std::runtime_error("device identity generation failed");
    }
    auto identity = std::move(*generated.identity);
    return {
        .identity = std::move(identity),
        .idempotencyKey = idempotencyKey(alternate),
        .challengeId = std::string(ChallengeId),
        .challengeNonce = alternate
            ? "alternate_server_nonce"
            : "primary_server_nonce",
        .retryUntilUnixSeconds = Now + 300,
        .apiOrigin = "https://198.51.100.1:8443",
        .accessKeyId = "0123456789abcdef0123456789abcdef",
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
    PendingEnrollmentCompletion pending{
        .identity = std::move(*deviceGenerated.identity),
        .idempotencyKey = idempotencyKey(false),
        .challengeId = std::string(ChallengeId),
        .challengeNonce = "agent_owned_server_nonce",
        .retryUntilUnixSeconds = Now + 300,
    };

    WindowsDpapiPendingEnrollmentStore store(temporary.path());
    expect(
        store.save(pending) ==
            PendingEnrollmentStoreError::None,
        "agent-owned pending enrollment save failed");
    auto loaded = store.load();
    expect(
        loaded.loaded(),
        "agent-owned pending enrollment readback failed");
    expect(
        loaded.pending->identity.encryptionKeyOwner ==
                devour::client::DeviceEncryptionKeyOwner::
                    LocalAgent &&
            loaded.pending->identity.encryptionPrivateKey.size() ==
                0U &&
            loaded.pending->identity.encryptionPublicKey ==
                agentPublic &&
            loaded.pending->identity.encryptionKeyId ==
                agentKeyId,
        "agent-owned pending identity changed or leaked a private key");
}

std::filesystem::path pendingFile(
    const std::filesystem::path& root)
{
    return root / "pending-enrollment.dpapi";
}

void saveLoadAndClearPersistAcrossInstances()
{
    TemporaryDirectory temporary;
    auto pending = makePending();
    const auto signingPublic = pending.identity.signingPublicKey;
    const auto encryptionPublic = pending.identity.encryptionPublicKey;
    const std::vector<std::uint8_t> signingPrivate(
        pending.identity.signingPrivateKey.bytes().begin(),
        pending.identity.signingPrivateKey.bytes().end());
    const std::string nonce = pending.challengeNonce;

    {
        WindowsDpapiPendingEnrollmentStore store(temporary.path());
        expect(
            store.save(pending) == PendingEnrollmentStoreError::None,
            "pending enrollment save failed");
    }

    WindowsDpapiPendingEnrollmentStore reopened(temporary.path());
    auto loaded = reopened.load();
    expect(loaded.loaded(), "pending enrollment readback failed");
    expect(
        loaded.pending->idempotencyKey == idempotencyKey(false) &&
            loaded.pending->challengeId == ChallengeId &&
            loaded.pending->retryUntilUnixSeconds == Now + 300 &&
            loaded.pending->apiOrigin == pending.apiOrigin && loaded.pending->accessKeyId == pending.accessKeyId,
        "pending enrollment metadata changed");
    expect(
        loaded.pending->identity.signingPublicKey == signingPublic &&
            loaded.pending->identity.encryptionPublicKey ==
                encryptionPublic &&
            std::ranges::equal(
                loaded.pending->identity.signingPrivateKey.bytes(),
                signingPrivate) &&
            loaded.pending->challengeNonce == nonce,
        "pending enrollment identity or nonce changed");
    expect(
        reopened.clear() == PendingEnrollmentClearDecision::Cleared &&
            reopened.load().error ==
                PendingEnrollmentStoreError::NotFound &&
            reopened.clear() ==
                PendingEnrollmentClearDecision::NotFound,
        "pending enrollment clear was not durable");
}

void protectedRecordDoesNotExposePendingMaterial()
{
    TemporaryDirectory temporary;
    auto pending = makePending();
    const std::string signingPrivate(
        reinterpret_cast<const char*>(
            pending.identity.signingPrivateKey.bytes().data()),
        pending.identity.signingPrivateKey.size());

    WindowsDpapiPendingEnrollmentStore store(temporary.path());
    expect(
        store.save(pending) == PendingEnrollmentStoreError::None,
        "pending enrollment save failed");
    std::ifstream input(pendingFile(temporary.path()), std::ios::binary);
    const std::string protectedBytes(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());
    for (const std::string_view sensitive :
         {
             std::string_view(signingPrivate),
             std::string_view(pending.challengeNonce),
             std::string_view(pending.idempotencyKey),
             std::string_view(pending.challengeId),
         }) {
        expect(
            protectedBytes.find(sensitive) == std::string::npos,
            "DPAPI record exposed pending enrollment material");
    }
}

void corruptionAndInvalidRecordsFailClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiPendingEnrollmentStore store(temporary.path());
    auto pending = makePending();
    expect(
        store.save(pending) == PendingEnrollmentStoreError::None,
        "pending enrollment save failed");
    {
        std::ofstream corrupted(
            pendingFile(temporary.path()),
            std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    const auto corrupted = store.load();
    expect(
        !corrupted.loaded() &&
            corrupted.error ==
                PendingEnrollmentStoreError::UnprotectFailure,
        "corrupted pending record was accepted");

    auto invalidNonce = makePending();
    invalidNonce.challengeNonce = "invalid nonce";
    expect(
        store.save(invalidNonce) ==
            PendingEnrollmentStoreError::InvalidRecord,
        "invalid nonce was persisted");

    auto mismatchedKeys = makePending();
    auto other = makePending(true);
    mismatchedKeys.identity.signingPublicKey =
        other.identity.signingPublicKey;
    expect(
        store.save(mismatchedKeys) ==
            PendingEnrollmentStoreError::InvalidRecord,
        "mismatched private/public key pair was persisted");
}

void unavailableStorageFailsClosed()
{
    TemporaryDirectory temporary;
    const auto rootThatIsFile = temporary.path() / "not-a-directory";
    {
        std::ofstream marker(rootThatIsFile, std::ios::binary);
        marker << "marker";
    }
    WindowsDpapiPendingEnrollmentStore store(rootThatIsFile);
    auto pending = makePending();
    expect(
        store.save(pending) ==
            PendingEnrollmentStoreError::StorageFailure,
        "unavailable storage accepted pending enrollment");
    expect(
        store.load().error ==
            PendingEnrollmentStoreError::StorageFailure,
        "unavailable storage became an empty pending state");
    expect(
        store.clear() == PendingEnrollmentClearDecision::Failure,
        "unavailable storage reported successful clear");
}

void concurrentReplacementLeavesOneValidRecord()
{
    TemporaryDirectory temporary;
    WindowsDpapiPendingEnrollmentStore first(temporary.path());
    WindowsDpapiPendingEnrollmentStore second(temporary.path());
    auto firstPending = makePending();
    auto secondPending = makePending(true);

    auto firstSave = std::async(std::launch::async, [&] {
        return first.save(firstPending);
    });
    auto secondSave = std::async(std::launch::async, [&] {
        return second.save(secondPending);
    });
    expect(
        firstSave.get() == PendingEnrollmentStoreError::None &&
            secondSave.get() == PendingEnrollmentStoreError::None,
        "concurrent pending enrollment save failed");
    auto loaded = first.load();
    expect(loaded.loaded(), "concurrent save corrupted pending record");
    const bool firstWon =
        loaded.pending->idempotencyKey == idempotencyKey(false) &&
        loaded.pending->challengeNonce ==
            firstPending.challengeNonce;
    const bool secondWon =
        loaded.pending->idempotencyKey == idempotencyKey(true) &&
        loaded.pending->challengeNonce ==
            secondPending.challengeNonce;
    expect(
        firstWon || secondWon,
        "concurrent save produced a mixed pending record");
}

void authorizedResetRequiresExactPendingBinding()
{
    TemporaryDirectory temporary;
    WindowsDpapiPendingEnrollmentStore store(temporary.path());
    auto pending = makePending();
    expect(
        store.save(pending) == PendingEnrollmentStoreError::None,
        "pending enrollment save failed");
    expect(
        store.resetAuthorized(
            {
                .expectedIdempotencyKey = idempotencyKey(true),
                .expectedChallengeId = std::string(ChallengeId),
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            }) ==
                PendingEnrollmentResetDecision::PendingMismatch &&
            store.load().loaded(),
        "mismatched reset removed pending enrollment");
    expect(
        store.resetAuthorized(
            {
                .expectedIdempotencyKey = idempotencyKey(false),
                .expectedChallengeId = std::string(ChallengeId),
                .lifecycleOperationId = "not-a-uuid",
            }) ==
                PendingEnrollmentResetDecision::InvalidRequest &&
            store.load().loaded(),
        "invalid authorization removed pending enrollment");
    expect(
        store.resetAuthorized(
            {
                .expectedIdempotencyKey = idempotencyKey(false),
                .expectedChallengeId = std::string(ChallengeId),
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            }) ==
                PendingEnrollmentResetDecision::Reset &&
            store.load().error ==
                PendingEnrollmentStoreError::NotFound,
        "exact authorized reset did not clear pending enrollment");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"save load clear persists", saveLoadAndClearPersistAcrossInstances},
        {"agent-owned encryption identity persists",
            agentOwnedEncryptionIdentityRoundTripsWithoutPrivateKey},
        {"protected record opaque", protectedRecordDoesNotExposePendingMaterial},
        {"corruption and invalid fail closed", corruptionAndInvalidRecordsFailClosed},
        {"unavailable storage fail closed", unavailableStorageFailsClosed},
        {"concurrent replacement valid", concurrentReplacementLeavesOneValidRecord},
        {"authorized reset exact",
            authorizedResetRequiresExactPendingBinding},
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
