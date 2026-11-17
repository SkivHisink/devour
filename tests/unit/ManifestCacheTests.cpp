#include "client/ProfileLifecycle.h"
#include "profile/ManifestCache.h"
#include "profile/ManifestTrust.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <cerrno>
#include <sys/stat.h>
#include <system_error>
#include <unistd.h>
#endif

namespace {

using Json = nlohmann::json;
using namespace std::chrono_literals;
using devour::profile::Ed25519PublicKey;
using devour::profile::FileManifestCache;
using devour::profile::IManifestVersionStore;
using devour::profile::IManifestVersionReset;
using devour::profile::IWallClock;
using devour::profile::ManifestCacheError;
using devour::profile::ManifestError;
using devour::profile::ManifestTrustPolicy;
using devour::profile::ManifestTrustService;
using devour::profile::SemanticVersion;
using devour::profile::TrustedManifestCache;
using devour::profile::TrustedSigningKeys;
using devour::profile::VersionDecision;
using devour::profile::VersionResetDecision;

constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view OtherProfileId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view DeviceId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view RecipientKeyId = "device-key-1";
constexpr std::string_view FirstCiphertext = "AQIDBA==";
constexpr std::string_view SigningKeyId = "manifest-test-2026";

constexpr std::array<std::uint8_t, 32> SigningSeed{
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

constexpr Ed25519PublicKey SigningPublicKey{
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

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
            ("devour-manifest-cache-tests-" + std::to_string(unique));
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

std::string loadGoldenManifest()
{
    const std::filesystem::path fixture =
        std::filesystem::path(DEVOUR_TEST_FIXTURE_DIR) /
        "profile-v1.valid.json";
    std::ifstream stream(fixture, std::ios::binary);
    if (!stream) {
        throw std::runtime_error("unable to open manifest fixture");
    }
    std::ostringstream buffer;
    buffer << stream.rdbuf();
    return buffer.str();
}

Json loadGoldenJson()
{
    return Json::parse(loadGoldenManifest());
}

std::string encodeBase64(const std::span<const std::uint8_t> bytes)
{
    std::string encoded(((bytes.size() + 2U) / 3U) * 4U, '\0');
    const int size = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(encoded.data()),
        bytes.data(),
        static_cast<int>(bytes.size()));
    if (size < 0 || static_cast<std::size_t>(size) != encoded.size()) {
        throw std::runtime_error("test base64 encoding failed");
    }
    return encoded;
}

std::array<std::uint8_t, 64> signPayload(
    const std::string_view payload)
{
    using KeyPointer =
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using ContextPointer =
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    KeyPointer key(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519,
            nullptr,
            SigningSeed.data(),
            SigningSeed.size()),
        EVP_PKEY_free);
    ContextPointer context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !context ||
        EVP_DigestSignInit(
            context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        throw std::runtime_error("test Ed25519 initialization failed");
    }

    std::array<std::uint8_t, 64> signature{};
    std::size_t signatureSize = signature.size();
    if (EVP_DigestSign(
            context.get(),
            signature.data(),
            &signatureSize,
            reinterpret_cast<const unsigned char*>(payload.data()),
            payload.size()) != 1 ||
        signatureSize != signature.size()) {
        throw std::runtime_error("test Ed25519 signing failed");
    }
    return signature;
}

std::string signManifest(Json document)
{
    Json unsignedDocument = document;
    unsignedDocument.erase("signature");
    const std::string canonicalPayload = unsignedDocument.dump();
    const auto signature = signPayload(canonicalPayload);
    document["signature"] = {
        {"alg", "ed25519"},
        {"canonicalization", "devour-json-v1"},
        {"key_id", SigningKeyId},
        {"value", encodeBase64(signature)},
    };
    return document.dump(2);
}

class MutableClock final : public IWallClock {
public:
    MutableClock()
        : current_(
              std::chrono::sys_days(
                  std::chrono::year{2026} / std::chrono::July /
                  std::chrono::day{25}) +
              12h + 30min)
    {
    }

    [[nodiscard]] std::chrono::system_clock::time_point now() const override
    {
        return current_;
    }

    void advance(const std::chrono::hours duration)
    {
        current_ += duration;
    }

private:
    std::chrono::system_clock::time_point current_;
};

struct VersionRecord {
    std::uint64_t version{0};
    std::array<std::uint8_t, 32> digest{};
};

class InMemoryVersionStore final
    : public IManifestVersionStore
    , public IManifestVersionReset {
public:
    [[nodiscard]] VersionDecision checkAndAdvance(
        const std::string_view profileId,
        const std::uint64_t version,
        const std::span<const std::uint8_t, 32> canonicalDigest) override
    {
        ++calls;
        const std::string key(profileId);
        const auto existing = records.find(key);
        if (existing == records.end()) {
            VersionRecord record{.version = version};
            std::ranges::copy(canonicalDigest, record.digest.begin());
            records.emplace(key, record);
            return VersionDecision::Advanced;
        }
        if (version < existing->second.version) {
            return VersionDecision::Rollback;
        }
        if (version > existing->second.version) {
            existing->second.version = version;
            std::ranges::copy(
                canonicalDigest, existing->second.digest.begin());
            return VersionDecision::Advanced;
        }
        if (std::ranges::equal(canonicalDigest, existing->second.digest)) {
            return VersionDecision::Idempotent;
        }
        return VersionDecision::Conflict;
    }

    [[nodiscard]] VersionResetDecision resetAuthorized(
        const devour::profile::AuthorizedManifestVersionReset&
            request) override
    {
        if (request.lifecycleOperationId.empty()) {
            return VersionResetDecision::InvalidRequest;
        }
        const auto erased = records.erase(request.profileId);
        return erased == 0U ? VersionResetDecision::NotFound
                            : VersionResetDecision::Reset;
    }

    std::size_t calls{0};
    std::map<std::string, VersionRecord> records;
};

ManifestTrustPolicy makePolicy()
{
    return {
        .expectedDeviceId = std::string(DeviceId),
        .expectedRecipientKeyId = std::string(RecipientKeyId),
        .currentClientVersion = SemanticVersion{0, 1, 0},
        .supportedProtocols = {"wg_adaptive"},
    };
}

TrustedSigningKeys makeKeys()
{
    return {
        {std::string(SigningKeyId), SigningPublicKey},
    };
}

std::filesystem::path onlyFileWithExtension(
    const std::filesystem::path& root,
    const std::string_view extension)
{
    std::vector<std::filesystem::path> matches;
    for (const auto& entry : std::filesystem::directory_iterator(root)) {
        if (entry.is_regular_file() &&
            entry.path().filename().string().ends_with(extension)) {
            matches.push_back(entry.path());
        }
    }
    if (matches.size() != 1U) {
        throw std::runtime_error("unexpected cache file count");
    }
    return matches.front();
}

void primitiveCacheIsBoundedAndReplacesAtomically()
{
    TemporaryDirectory temporary;
    FileManifestCache cache(temporary.path(), 32U);

    expect(
        cache.load(ProfileId).error == ManifestCacheError::NotFound,
        "missing cache entry was not classified");
    expect(
        cache.store("../escape", "bad") ==
            ManifestCacheError::InvalidProfileId,
        "invalid profile ID reached the filesystem");
    expect(
        cache.store(ProfileId, std::string(33U, 'x')) ==
            ManifestCacheError::DocumentTooLarge,
        "oversized document reached the filesystem");

    expect(
        cache.store(ProfileId, "first") == ManifestCacheError::None,
        "initial atomic cache write failed");
    expect(
        cache.load(ProfileId).document == "first",
        "initial cache readback changed bytes");
    expect(
        cache.store(ProfileId, "second") == ManifestCacheError::None,
        "atomic cache replacement failed");
    const auto replacement = cache.load(ProfileId);
    expect(replacement.loaded(), "replacement was not readable");
    expect(
        replacement.document == "second",
        "replacement did not expose exactly the new document");

    const auto cachePath =
        onlyFileWithExtension(temporary.path(), ".manifest.json");
    expect(
        cachePath.filename().string().find(ProfileId) == std::string::npos,
        "cache filename exposed profile ID");
    for (const auto& entry :
         std::filesystem::directory_iterator(temporary.path())) {
        expect(
            entry.path().filename().string().find(".tmp.") ==
                std::string::npos,
            "successful replacement left a temporary file");
    }
}

void trustedRoundTripIsProfileBoundAndIdempotent()
{
    TemporaryDirectory temporary;
    InMemoryVersionStore store;
    MutableClock clock;
    ManifestTrustService trust(makePolicy(), makeKeys(), store, clock);
    FileManifestCache cache(temporary.path());
    TrustedManifestCache trustedCache(trust, cache);

    const auto stored =
        trustedCache.acceptAndStore(ProfileId, loadGoldenManifest());
    expect(stored.accepted(), "trusted manifest was not cached");
    expect(!stored.idempotent, "first acceptance was marked idempotent");
    expect(
        stored.manifest->candidates.front()
                .configEnvelope.ciphertext.size() == 4U,
        "accepted credentials were not decoded");

    const auto loaded = trustedCache.loadAndAccept(ProfileId);
    expect(loaded.accepted(), "trusted cache readback was rejected");
    expect(loaded.idempotent, "trusted cache replay was not idempotent");
    expect(store.calls == 2U, "cache readback bypassed the version store");
}

void corruptedTamperedAndRollbackCacheFailClosed()
{
    TemporaryDirectory temporary;
    InMemoryVersionStore store;
    MutableClock clock;
    ManifestTrustService trust(makePolicy(), makeKeys(), store, clock);
    FileManifestCache cache(temporary.path());
    TrustedManifestCache trustedCache(trust, cache);

    expect(
        trustedCache.acceptAndStore(ProfileId, loadGoldenManifest())
            .accepted(),
        "initial trusted cache write failed");

    Json tampered = loadGoldenJson();
    std::string signature = tampered["signature"]["value"];
    signature.front() = signature.front() == 'A' ? 'B' : 'A';
    tampered["signature"]["value"] = signature;
    expect(
        cache.store(ProfileId, tampered.dump()) ==
            ManifestCacheError::None,
        "unable to arrange tampered cache fixture");
    const auto tamperedResult = trustedCache.loadAndAccept(ProfileId);
    expect(!tamperedResult.accepted(), "tampered cache was accepted");
    expect(
        tamperedResult.trustError == ManifestError::BadSignature,
        "tampered cache was not classified as bad signature");
    expect(
        !tamperedResult.manifest,
        "tampered cache exposed credential-bearing manifest");

    expect(
        cache.store(ProfileId, "{") == ManifestCacheError::None,
        "unable to arrange corrupted cache fixture");
    const auto corruptedResult = trustedCache.loadAndAccept(ProfileId);
    expect(!corruptedResult.accepted(), "corrupted JSON cache was accepted");
    expect(
        corruptedResult.trustError == ManifestError::InvalidJson,
        "corrupted cache did not fail in the parser");

    Json rollback = loadGoldenJson();
    rollback["version"] = 41;
    expect(
        cache.store(ProfileId, signManifest(std::move(rollback))) ==
            ManifestCacheError::None,
        "unable to arrange rollback cache fixture");
    const auto rollbackResult = trustedCache.loadAndAccept(ProfileId);
    expect(!rollbackResult.accepted(), "cached rollback was accepted");
    expect(
        rollbackResult.trustError == ManifestError::Rollback,
        "cached rollback bypassed secure version state");
}

void mismatchedAndExpiredCacheStopBeforeVersionState()
{
    TemporaryDirectory temporary;
    InMemoryVersionStore store;
    MutableClock clock;
    ManifestTrustService trust(makePolicy(), makeKeys(), store, clock);
    FileManifestCache cache(temporary.path());
    TrustedManifestCache trustedCache(trust, cache);

    Json wrongProfile = loadGoldenJson();
    wrongProfile["profile_id"] = OtherProfileId;
    expect(
        cache.store(ProfileId, signManifest(std::move(wrongProfile))) ==
            ManifestCacheError::None,
        "unable to arrange wrong-profile cache fixture");
    const auto callsBeforeMismatch = store.calls;
    const auto mismatch = trustedCache.loadAndAccept(ProfileId);
    expect(
        mismatch.trustError == ManifestError::WrongProfile,
        "cache path was not bound to signed profile ID");
    expect(
        store.calls == callsBeforeMismatch,
        "wrong-profile cache advanced version state");

    expect(
        cache.store(ProfileId, loadGoldenManifest()) ==
            ManifestCacheError::None,
        "unable to restore valid cache fixture");
    clock.advance(72h);
    const auto callsBeforeExpiry = store.calls;
    const auto expired = trustedCache.loadAndAccept(ProfileId);
    expect(
        expired.trustError == ManifestError::Expired,
        "expired cached manifest was accepted");
    expect(
        store.calls == callsBeforeExpiry,
        "expired cache advanced version state");
}

void storageFailuresAreBoundedAndRecoverable()
{
    TemporaryDirectory temporary;
    const auto rootThatIsFile = temporary.path() / "not-a-directory";
    {
        std::ofstream marker(rootThatIsFile, std::ios::binary);
        marker << "marker";
    }

    InMemoryVersionStore store;
    MutableClock clock;
    ManifestTrustService trust(makePolicy(), makeKeys(), store, clock);
    FileManifestCache blockedCache(rootThatIsFile);
    TrustedManifestCache blockedTrustedCache(trust, blockedCache);
    const auto blocked =
        blockedTrustedCache.acceptAndStore(ProfileId, loadGoldenManifest());
    expect(!blocked.accepted(), "cache storage failure was ignored");
    expect(
        blocked.cacheError ==
            ManifestCacheError::UnsafePath,
        "cache storage failure was misclassified");
    expect(
        !blocked.manifest,
        "storage failure exposed credential-bearing manifest");
    {
        std::ifstream unchanged(rootThatIsFile, std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(unchanged)), {});
        expect(bytes == "marker", "unsafe-root refusal changed the original file");
    }

    std::filesystem::remove(rootThatIsFile);
    std::filesystem::create_directories(rootThatIsFile);
    const auto retried =
        blockedTrustedCache.acceptAndStore(ProfileId, loadGoldenManifest());
    expect(retried.accepted(), "idempotent retry did not repair cache");
    expect(
        retried.idempotent,
        "retry after cache failure changed anti-rollback semantics");

    FileManifestCache boundedCache(temporary.path() / "bounded", 16U);
    expect(
        boundedCache.store(ProfileId, "seed") ==
            ManifestCacheError::None,
        "unable to create bounded cache fixture");
    const auto boundedPath = onlyFileWithExtension(
        temporary.path() / "bounded", ".manifest.json");
    {
        std::ofstream oversized(
            boundedPath, std::ios::binary | std::ios::trunc);
        oversized << std::string(17U, 'x');
    }
    expect(
        boundedCache.load(ProfileId).error ==
            ManifestCacheError::DocumentTooLarge,
        "oversized cached file was read into memory");
}

#if !defined(_WIN32)
void requirePosixCall(const int result, const std::string& operation)
{
    if (result != 0) {
        throw std::system_error(
            errno, std::generic_category(), operation);
    }
}

void posixCacheRejectsUnsafeNodesAndRepairsReadExposure()
{
    TemporaryDirectory temporary;
    FileManifestCache cache(temporary.path());
    expect(
        cache.store(ProfileId, "private") == ManifestCacheError::None,
        "unable to create private POSIX cache fixture");
    const auto cachePath =
        onlyFileWithExtension(temporary.path(), ".manifest.json");

    requirePosixCall(
        chmod(cachePath.c_str(), S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH),
        "chmod cache fixture");
    expect(
        cache.load(ProfileId).error == ManifestCacheError::UnsafePath,
        "read accepted a cache file with non-private mode");
    expect(
        cache.store(ProfileId, "repaired") == ManifestCacheError::None,
        "atomic write did not repair read-only permission exposure");
    expect(
        cache.load(ProfileId).document == "repaired",
        "repaired cache was not readable");

    const auto hardLink = temporary.path() / "hard-link-fixture";
    requirePosixCall(
        link(cachePath.c_str(), hardLink.c_str()),
        "create cache hard link");
    expect(
        cache.load(ProfileId).error == ManifestCacheError::UnsafePath &&
            cache.store(ProfileId, "blocked") ==
                ManifestCacheError::UnsafePath &&
            cache.remove(ProfileId) == ManifestCacheError::UnsafePath,
        "hard-linked cache node did not fail closed");
    requirePosixCall(unlink(hardLink.c_str()), "remove cache hard link");

    requirePosixCall(unlink(cachePath.c_str()), "remove cache fixture");
    const auto symlinkTarget = temporary.path() / "symlink-target";
    {
        std::ofstream target(symlinkTarget, std::ios::binary);
        target << "must-not-be-read";
    }
    requirePosixCall(
        chmod(symlinkTarget.c_str(), S_IRUSR | S_IWUSR),
        "chmod symlink target");
    requirePosixCall(
        symlink(symlinkTarget.c_str(), cachePath.c_str()),
        "create cache symlink");
    expect(
        cache.load(ProfileId).error == ManifestCacheError::UnsafePath &&
            cache.store(ProfileId, "blocked") ==
                ManifestCacheError::UnsafePath &&
            cache.remove(ProfileId) == ManifestCacheError::UnsafePath,
        "symlink cache node did not fail closed");

    const auto realRoot = temporary.path() / "real-root";
    FileManifestCache realCache(realRoot);
    expect(
        realCache.store(ProfileId, "real") == ManifestCacheError::None,
        "unable to create directory-symlink fixture");
    const auto linkedRoot = temporary.path() / "linked-root";
    requirePosixCall(
        symlink(realRoot.c_str(), linkedRoot.c_str()),
        "create cache directory symlink");
    FileManifestCache linkedCache(linkedRoot);
    expect(
        linkedCache.load(ProfileId).error == ManifestCacheError::UnsafePath &&
            linkedCache.store(ProfileId, "blocked") ==
                ManifestCacheError::UnsafePath &&
            linkedCache.remove(ProfileId) == ManifestCacheError::UnsafePath,
        "symlinked cache directory did not fail closed");
}
#endif

void diagnosticsRemainCredentialFree()
{
    for (const auto error :
         {
             ManifestCacheError::InvalidProfileId,
             ManifestCacheError::ReadFailure,
             ManifestCacheError::WriteFailure,
             ManifestCacheError::ReplaceFailure,
         }) {
        const std::string code(
            devour::profile::manifestCacheErrorCode(error));
        expect(
            code.find(ProfileId) == std::string::npos,
            "cache error code exposed profile ID");
        expect(
            code.find(FirstCiphertext) == std::string::npos,
            "cache error code exposed credential ciphertext");
    }
    expect(
        devour::profile::manifestErrorCode(
            ManifestError::WrongProfile) == "wrong_profile",
        "wrong-profile diagnostic code is unstable");
}

void profileLifecycleUsesTrustedCacheAndExplicitReset()
{
    TemporaryDirectory temporary;
    InMemoryVersionStore store;
    MutableClock clock;
    FileManifestCache cache(temporary.path());
    devour::client::ProfileLifecycle lifecycle(
        makePolicy(),
        makeKeys(),
        cache,
        store,
        store,
        clock);

    const auto installed = lifecycle.install(
        DeviceId, ProfileId, RecipientKeyId, loadGoldenManifest());
    expect(installed.accepted(), "profile lifecycle install failed");
    expect(
        !installed.idempotent,
        "first profile lifecycle install was idempotent");

    const auto loaded =
        lifecycle.load(DeviceId, ProfileId, RecipientKeyId);
    expect(loaded.accepted(), "profile lifecycle cache load failed");
    expect(
        loaded.idempotent,
        "profile lifecycle cache replay was not idempotent");

    expect(
        lifecycle.clearAuthorized(
            ProfileId,
            "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb") ==
            devour::client::ProfileLifecycleError::None,
        "explicit profile lifecycle clear failed");
    expect(
        cache.load(ProfileId).error == ManifestCacheError::NotFound &&
            store.records.empty(),
        "profile lifecycle clear left cache or rollback state");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"primitive cache bounded and atomic", primitiveCacheIsBoundedAndReplacesAtomically},
        {"trusted round trip profile-bound", trustedRoundTripIsProfileBoundAndIdempotent},
        {"corrupt tamper rollback fail closed", corruptedTamperedAndRollbackCacheFailClosed},
        {"mismatch and expiry stop before state", mismatchedAndExpiredCacheStopBeforeVersionState},
        {"storage failures bounded and recoverable", storageFailuresAreBoundedAndRecoverable},
#if !defined(_WIN32)
        {"POSIX unsafe nodes fail closed", posixCacheRejectsUnsafeNodesAndRepairsReadExposure},
#endif
        {"diagnostics credential-free", diagnosticsRemainCredentialFree},
        {"profile lifecycle trusted and explicit", profileLifecycleUsesTrustedCacheAndExplicitReset},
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
