#include "client/CatalogLifecycle.h"

#include <nlohmann/json.hpp>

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
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using namespace std::chrono_literals;
using devour::client::CatalogFetchResponse;
using devour::client::CatalogLifecycle;
using devour::client::CatalogLifecycleError;
using devour::client::CatalogSource;
using devour::client::ClientApiError;
using devour::client::ClientApiResult;
using devour::client::ClientRequestContext;
using devour::client::EnrollmentChallenge;
using devour::client::EnrollmentChallengeRequest;
using devour::client::EnrollmentCompletion;
using devour::client::IClientApi;
using devour::client::IRequestIdGenerator;
using devour::client::ProfileFetchResponse;
using devour::client::ReconcileReason;
using devour::client::ReconcileResponse;
using devour::client::RevokeResponse;
using devour::client::SessionTokens;
using devour::profile::CatalogError;
using devour::profile::CatalogTrustPolicy;
using devour::profile::CatalogTrustService;
using devour::profile::Ed25519PublicKey;
using devour::profile::IManifestVersionStore;
using devour::profile::IWallClock;
using devour::profile::ManifestCacheError;
using devour::profile::SemanticVersion;
using devour::profile::TrustedSigningKeys;
using devour::profile::VersionDecision;

constexpr std::string_view CatalogStateId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view RequestId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view SigningKeyId = "catalog-2026-07";
constexpr std::string_view PythonGoldenSignature =
    "+Ya9Zf477CtmN762fveS0462WQUVkhBOdzYnpjux9bcHkN77krzBLvLIaWRvG+AC+"
    "N2AvhhDJfsw0+KpejvTDg==";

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

std::string goldenCatalog()
{
    return Json{
        {"schema", 1},
        {"issued_at", "2026-07-28T10:11:12Z"},
        {"expires_at", "2026-07-28T10:16:12Z"},
        {"minimum_client_version", "0.2.0"},
        {"protocols", Json::array({"wireguard"})},
        {"signature",
         {
             {"alg", "ed25519"},
             {"canonicalization", "devour-json-v1"},
             {"key_id", SigningKeyId},
             {"value", PythonGoldenSignature},
         }},
    }.dump();
}

class MutableClock final : public IWallClock {
public:
    [[nodiscard]] std::chrono::system_clock::time_point now() const override
    {
        return value;
    }

    std::chrono::system_clock::time_point value = [] {
        using namespace std::chrono;
        return sys_days(year{2026} / July / day{28}) + 10h + 12min;
    }();
};

struct VersionRecord {
    std::uint64_t version{0};
    std::array<std::uint8_t, 32> digest{};
};

class InMemoryVersionStore final : public IManifestVersionStore {
public:
    [[nodiscard]] VersionDecision checkAndAdvance(
        const std::string_view profileId,
        const std::uint64_t version,
        const std::span<const std::uint8_t, 32> canonicalDigest) override
    {
        auto existing = records.find(std::string(profileId));
        if (existing == records.end()) {
            VersionRecord record{.version = version};
            std::ranges::copy(canonicalDigest, record.digest.begin());
            records.emplace(std::string(profileId), record);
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
        return std::ranges::equal(
                   canonicalDigest, existing->second.digest)
            ? VersionDecision::Idempotent
            : VersionDecision::Conflict;
    }

    std::map<std::string, VersionRecord> records;
};

class FixedRequestIds final : public IRequestIdGenerator {
public:
    [[nodiscard]] std::string nextUuid() override
    {
        ++calls;
        return value;
    }

    std::string value{RequestId};
    std::size_t calls{0};
};

class FakeClientApi final : public IClientApi {
public:
    [[nodiscard]] ClientApiResult<CatalogFetchResponse>
    fetchCatalog(const ClientRequestContext& context) override
    {
        ++calls;
        lastContext = context;
        if (throwFailure) {
            throw std::runtime_error("simulated catalog transport exception");
        }
        if (context.requestId != RequestId ||
            !context.idempotencyKey.empty()) {
            return {.error = ClientApiError::InvalidRequest};
        }
        if (error != ClientApiError::None) {
            return {.error = error};
        }
        return {
            .value =
                CatalogFetchResponse{
                    .signedCatalog = document,
                },
        };
    }

    [[nodiscard]] ClientApiResult<EnrollmentChallenge>
    createEnrollmentChallenge(
        const ClientRequestContext&,
        const EnrollmentChallengeRequest&) override
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] ClientApiResult<EnrollmentCompletion>
    completeEnrollment(
        const ClientRequestContext&,
        std::string_view,
        std::string_view) override
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] ClientApiResult<SessionTokens> refreshSession(
        const ClientRequestContext&,
        std::string_view,
        std::span<const std::uint8_t>,
        std::string_view) override
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] ClientApiResult<ProfileFetchResponse> fetchProfile(
        const ClientRequestContext&,
        std::string_view,
        std::span<const std::uint8_t>,
        std::string_view,
        std::string_view) override
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] ClientApiResult<ReconcileResponse> reconcileProfile(
        const ClientRequestContext&,
        std::string_view,
        std::string_view,
        ReconcileReason,
        std::uint64_t,
        std::span<const std::uint8_t>,
        std::string_view) override
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    [[nodiscard]] ClientApiResult<RevokeResponse> revokeDevice(
        const ClientRequestContext&,
        std::string_view,
        std::span<const std::uint8_t>,
        std::string_view) override
    {
        return {.error = ClientApiError::InvalidRequest};
    }

    ClientApiError error{ClientApiError::None};
    std::string document{goldenCatalog()};
    bool throwFailure{false};
    std::size_t calls{0};
    ClientRequestContext lastContext;
};

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0};
        path_ = std::filesystem::temp_directory_path() /
            ("devour-catalog-lifecycle-" +
                std::to_string(sequence.fetch_add(1U)));
        std::error_code error;
        std::filesystem::remove_all(path_, error);
        error.clear();
        std::filesystem::create_directories(path_, error);
        if (error) {
            throw std::runtime_error("unable to create test directory");
        }
    }

    ~TemporaryDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(path_, error);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

struct TestContext {
    TemporaryDirectory temporary;
    FakeClientApi api;
    InMemoryVersionStore store;
    MutableClock clock;
    FixedRequestIds requestIds;
    devour::profile::FileManifestCache cache{
        temporary.path() / "catalog",
        64U * 1024U,
    };
    CatalogTrustService trust{
        CatalogTrustPolicy{
            .stateId = std::string(CatalogStateId),
            .currentClientVersion = SemanticVersion{0, 2, 0},
            .supportedProtocols = {"wireguard"},
        },
        TrustedSigningKeys{
            {std::string(SigningKeyId), SigningPublicKey},
        },
        store,
        clock,
    };
    CatalogLifecycle lifecycle{api, trust, cache, requestIds};
};

void onlineCatalogIsAcceptedAndDurablyCached()
{
    TestContext context;
    const auto result = context.lifecycle.refresh();
    expect(
        result.accepted() &&
            result.source == CatalogSource::Network &&
            result.apiError == ClientApiError::None &&
            result.catalog->protocols ==
                std::vector<std::string>{"wireguard"},
        "online catalog was not accepted from network");
    expect(
        context.api.lastContext.requestId == RequestId &&
            context.api.lastContext.idempotencyKey.empty() &&
            context.requestIds.calls == 1U,
        "catalog request context drifted");
    const auto cached = context.cache.load(CatalogStateId);
    expect(
        cached.loaded() && cached.document == goldenCatalog(),
        "accepted catalog was not cached exactly");
}

void retryableNetworkFailureUsesOnlyTrustedUnexpiredCache()
{
    TestContext context;
    expect(
        context.lifecycle.refresh().accepted(),
        "initial catalog cache setup failed");
    context.api.error = ClientApiError::TransportFailure;
    const auto cached = context.lifecycle.refresh();
    expect(
        cached.accepted() &&
            cached.source == CatalogSource::Cache &&
            cached.apiError == ClientApiError::TransportFailure,
        "transport failure did not use trusted cache");

    context.api.error = ClientApiError::RateLimited;
    const auto rateLimited = context.lifecycle.refresh();
    expect(
        rateLimited.accepted() &&
            rateLimited.source == CatalogSource::Cache &&
            rateLimited.apiError == ClientApiError::RateLimited,
        "rate limit did not use trusted cache");

    context.clock.value += 5min;
    const auto expired = context.lifecycle.refresh();
    expect(
        !expired.accepted() &&
            expired.error == CatalogLifecycleError::ApiFailure &&
            expired.trustError == CatalogError::None && expired.apiError == ClientApiError::RateLimited,
        "expired cached catalog hid the actual network cause");
}

void startupCacheLoadDoesNotTouchNetwork()
{
    TestContext context;
    expect(
        context.lifecycle.refresh().accepted(),
        "initial startup-cache fixture failed");
    const auto cached = context.lifecycle.loadTrustedCache();
    expect(
        cached.accepted() &&
            cached.source == CatalogSource::Cache &&
            cached.apiError == ClientApiError::None &&
            context.requestIds.calls == 1U,
        "startup cache load touched network or changed source");

    // Live upgrade shape: an authenticated catalogue can expire between app
    // sessions. Numeric trust_error=17 is Expired, not a signature failure.
    // Refuse only the old catalogue; keep its bytes and never touch enrollment
    // or the network while reading this optional startup cache.
    context.clock.value += 5min;
    const auto expired = context.lifecycle.loadTrustedCache();
    expect(static_cast<unsigned>(CatalogError::Expired) == 17U &&
            !expired.accepted() && !expired.catalog &&
            expired.error == CatalogLifecycleError::None &&
            expired.trustError == CatalogError::None &&
            expired.apiError == ClientApiError::None &&
            context.api.calls == 1U && context.requestIds.calls == 1U &&
            context.cache.load(CatalogStateId).document == goldenCatalog(),
        "expired startup cache was misclassified, contacted the API, or erased cached state");
    TestContext missing;
    const auto absent = missing.lifecycle.loadTrustedCache();
    expect(
        !absent.accepted() &&
            absent.error == CatalogLifecycleError::None &&
            absent.apiError == ClientApiError::None &&
            absent.cacheError == ManifestCacheError::None &&
            missing.requestIds.calls == 0U,
        "missing startup cache was not distinguished locally");
}

void expiredOptionalCachePreservesEveryInfrastructureCause()
{
    for (const auto error : {ClientApiError::TransportFailure, ClientApiError::RequestTimeout,
             ClientApiError::ServerUnavailable, ClientApiError::RateLimited}) {
        TestContext context;
        expect(context.lifecycle.refresh().accepted(), "signed golden cache setup failed");
        context.clock.value += 5min;
        context.api.error = error;
        const auto result = context.lifecycle.refresh();
        expect(!result.accepted() && result.error == CatalogLifecycleError::ApiFailure &&
            result.apiError == error && result.trustError == CatalogError::None &&
            result.source == CatalogSource::None && context.cache.load(CatalogStateId).document == goldenCatalog(),
            "expired optional catalogue hid the network cause or changed stored signed bytes");
    }
}

void missingCachePreservesRetryableApiFailure()
{
    TestContext context;
    context.api.error = ClientApiError::TransportFailure;
    const auto result = context.lifecycle.refresh();
    expect(
        !result.accepted() &&
            result.error == CatalogLifecycleError::ApiFailure &&
            result.apiError == ClientApiError::TransportFailure &&
            result.cacheError == ManifestCacheError::NotFound,
        "missing cache hid transport failure");
}

void protocolOrTrustFailureNeverFallsBackToOlderCache()
{
    TestContext context;
    expect(
        context.lifecycle.refresh().accepted(),
        "initial catalog cache setup failed");

    context.api.error = ClientApiError::InvalidResponse;
    const auto protocolFailure = context.lifecycle.refresh();
    expect(
        !protocolFailure.accepted() &&
            protocolFailure.error == CatalogLifecycleError::ApiFailure &&
            protocolFailure.source == CatalogSource::None,
        "invalid response fell back to cache");

    context.api.error = ClientApiError::None;
    Json tampered = Json::parse(goldenCatalog());
    std::string signature = tampered["signature"]["value"];
    signature.front() = signature.front() == 'A' ? 'B' : 'A';
    tampered["signature"]["value"] = signature;
    context.api.document = tampered.dump();
    const auto trustFailure = context.lifecycle.refresh();
    expect(
        !trustFailure.accepted() &&
            trustFailure.error == CatalogLifecycleError::TrustRejected &&
            trustFailure.trustError == CatalogError::BadSignature &&
            trustFailure.source == CatalogSource::None,
        "bad signature fell back to older cache");

    context.api.error = ClientApiError::TransportFailure;
    const auto unchangedCache = context.lifecycle.refresh();
    expect(
        unchangedCache.accepted() &&
            unchangedCache.source == CatalogSource::Cache,
        "bad network document replaced trusted cache");
}

void cacheWriteFailureDoesNotPublishCapabilities()
{
    TemporaryDirectory temporary;
    const auto blocker = temporary.path() / "blocker";
    {
        std::ofstream stream(blocker, std::ios::binary);
        stream << "not a directory";
    }
    FakeClientApi api;
    InMemoryVersionStore store;
    MutableClock clock;
    FixedRequestIds requestIds;
    devour::profile::FileManifestCache cache(
        blocker / "catalog", 64U * 1024U);
    CatalogTrustService trust(
        CatalogTrustPolicy{
            .stateId = std::string(CatalogStateId),
            .currentClientVersion = SemanticVersion{0, 2, 0},
            .supportedProtocols = {"wireguard"},
        },
        TrustedSigningKeys{
            {std::string(SigningKeyId), SigningPublicKey},
        },
        store,
        clock);
    CatalogLifecycle lifecycle(api, trust, cache, requestIds);

    const auto result = lifecycle.refresh();
    // Both backends reject an existing non-directory ancestor before creation.
    constexpr auto expectedCacheError = ManifestCacheError::UnsafePath;
    expect(
        !result.accepted() &&
            result.error == CatalogLifecycleError::CacheFailure &&
            result.cacheError == expectedCacheError,
        "cache write failure published catalog capabilities");
    expect(!result.catalog && result.source == CatalogSource::None,
        "unsafe-root refusal exposed catalog or source capabilities");
    {
        std::ifstream unchanged(blocker, std::ios::binary);
        const std::string bytes((std::istreambuf_iterator<char>(unchanged)), {});
        expect(bytes == "not a directory", "unsafe-root refusal changed the blocker");
    }
}

void invalidRequestIdAndTransportExceptionFailClosed()
{
    TestContext invalid;
    invalid.requestIds.value = "not-a-uuid";
    const auto invalidResult = invalid.lifecycle.refresh();
    expect(
        !invalidResult.accepted() &&
            invalidResult.error == CatalogLifecycleError::ApiFailure &&
            invalidResult.apiError == ClientApiError::InvalidRequest,
        "invalid request id did not fail catalog lifecycle");

    TestContext throwing;
    throwing.api.throwFailure = true;
    const auto exceptionResult = throwing.lifecycle.refresh();
    expect(
        !exceptionResult.accepted() &&
            exceptionResult.error == CatalogLifecycleError::ApiFailure &&
            exceptionResult.apiError == ClientApiError::TransportFailure,
        "transport exception escaped catalog lifecycle");
}

void diagnosticsAreStable()
{
    expect(
        devour::client::catalogLifecycleErrorCode(
            CatalogLifecycleError::TrustRejected) == "trust_rejected" &&
            devour::client::catalogSourceCode(CatalogSource::Network) ==
                "network" &&
            devour::client::catalogSourceCode(CatalogSource::Cache) ==
                "cache",
        "catalog lifecycle diagnostic codes drifted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"online accepted and cached", onlineCatalogIsAcceptedAndDurablyCached},
        {"retryable failure uses trusted cache", retryableNetworkFailureUsesOnlyTrustedUnexpiredCache},
        {"startup cache load is network-free", startupCacheLoadDoesNotTouchNetwork},
        {"expired optional cache preserves infrastructure cause", expiredOptionalCachePreservesEveryInfrastructureCause},
        {"missing cache preserves API failure", missingCachePreservesRetryableApiFailure},
        {"protocol trust failure never falls back", protocolOrTrustFailureNeverFallsBackToOlderCache},
        {"cache write failure withholds capabilities", cacheWriteFailureDoesNotPublishCapabilities},
        {"invalid request and exception fail closed", invalidRequestIdAndTransportExceptionFailClosed},
        {"diagnostics stable", diagnosticsAreStable},
    };

    std::size_t passed = 0;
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
