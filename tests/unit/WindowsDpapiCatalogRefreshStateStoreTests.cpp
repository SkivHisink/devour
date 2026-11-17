#include "client/WindowsDpapiCatalogRefreshStateStore.h"

#ifdef _WIN32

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

using devour::client::CatalogRefreshState;
using devour::client::CatalogRefreshStateStoreError;
using devour::client::WindowsDpapiCatalogRefreshStateStore;

constexpr std::string_view StateId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view OtherStateId =
    "22222222-2222-4222-8222-222222222222";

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
            std::chrono::steady_clock::now()
                .time_since_epoch()
                .count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
            ("devour-catalog-refresh-state-tests-" +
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

CatalogRefreshState state(
    const std::int64_t deadline,
    const std::uint32_t attempt)
{
    return {
        .nextAttemptUnixMilliseconds = deadline,
        .retryAttempt = attempt,
    };
}

void stateValidationIsStrict()
{
    using devour::client::isValidCatalogRefreshState;
    using devour::client::MaximumCatalogRefreshRetryAttempt;
    expect(
        isValidCatalogRefreshState(
            state(1, MaximumCatalogRefreshRetryAttempt)) &&
            !isValidCatalogRefreshState(state(0, 0)) &&
            !isValidCatalogRefreshState(state(-1, 0)) &&
            !isValidCatalogRefreshState(
                state(
                    1,
                    MaximumCatalogRefreshRetryAttempt + 1U)),
        "catalog refresh state validation accepted an invalid bound");

    bool rejectedStateId = false;
    try {
        WindowsDpapiCatalogRefreshStateStore invalid(
            std::filesystem::path("unused"), "not-a-uuid");
    } catch (const std::invalid_argument&) {
        rejectedStateId = true;
    }
    expect(rejectedStateId, "invalid state ID reached DPAPI store");
}

void roundTripAndEarlierOverwritePersist()
{
    TemporaryDirectory temporary;
    WindowsDpapiCatalogRefreshStateStore store(
        temporary.path(), std::string(StateId));
    expect(
        store.load().error ==
            CatalogRefreshStateStoreError::NotFound,
        "fresh catalog refresh store was not empty");

    const auto later = state(1785220200000LL, 4U);
    expect(
        store.save(later) ==
            CatalogRefreshStateStoreError::None,
        "initial catalog refresh state save failed");
    auto loaded = store.load();
    expect(
        loaded.loaded() &&
            loaded.state.nextAttemptUnixMilliseconds ==
                later.nextAttemptUnixMilliseconds &&
            loaded.state.retryAttempt == later.retryAttempt,
        "catalog refresh state round-trip changed fields");

    const auto earlier = state(1785219900000LL, 0U);
    expect(
        store.save(earlier) ==
            CatalogRefreshStateStoreError::None,
        "earlier success deadline was rejected as rollback");
    WindowsDpapiCatalogRefreshStateStore reopened(
        temporary.path(), std::string(StateId));
    loaded = reopened.load();
    expect(
        loaded.loaded() &&
            loaded.state.nextAttemptUnixMilliseconds ==
                earlier.nextAttemptUnixMilliseconds &&
            loaded.state.retryAttempt == 0U,
        "reopened store forgot exact overwritten state");
}

void protectedRecordIsOpaqueAndTamperFailsClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiCatalogRefreshStateStore store(
        temporary.path(), std::string(StateId));
    const auto fixture = state(1785220200000LL, 7U);
    expect(
        store.save(fixture) ==
            CatalogRefreshStateStoreError::None,
        "unable to create catalog refresh DPAPI fixture");

    const auto path =
        temporary.path() / "catalog-refresh-state.dpapi";
    std::ifstream input(path, std::ios::binary);
    const std::vector<char> bytes(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());
    input.close();
    const std::string protectedText(bytes.begin(), bytes.end());
    expect(
        !bytes.empty() &&
            protectedText.find(StateId) == std::string::npos &&
            protectedText.find("1785220200000") ==
                std::string::npos,
        "DPAPI record exposed typed state in plaintext");

    {
        std::ofstream corrupted(
            path, std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    expect(
        store.load().error ==
            CatalogRefreshStateStoreError::UnprotectFailure,
        "corrupted catalog refresh record was accepted");
    expect(
        store.save(state(1785220300000LL, 8U)) ==
            CatalogRefreshStateStoreError::None,
        "explicit save could not repair corrupted record");
}

void stateIdIsBoundToDpapiEntropy()
{
    TemporaryDirectory temporary;
    WindowsDpapiCatalogRefreshStateStore first(
        temporary.path(), std::string(StateId));
    expect(
        first.save(state(1785220200000LL, 1U)) ==
            CatalogRefreshStateStoreError::None,
        "unable to create state-ID binding fixture");

    WindowsDpapiCatalogRefreshStateStore wrongIdentity(
        temporary.path(), std::string(OtherStateId));
    expect(
        wrongIdentity.load().error ==
            CatalogRefreshStateStoreError::UnprotectFailure,
        "different catalog state ID decrypted shared record");
}

void storageFailureDoesNotDegradeToMemory()
{
    TemporaryDirectory temporary;
    const auto rootThatIsFile =
        temporary.path() / "not-a-directory";
    {
        std::ofstream marker(rootThatIsFile, std::ios::binary);
        marker << "marker";
    }
    WindowsDpapiCatalogRefreshStateStore store(
        rootThatIsFile, std::string(StateId));
    expect(
        store.load().error ==
                CatalogRefreshStateStoreError::LockFailure &&
            store.save(state(1785220200000LL, 1U)) ==
                CatalogRefreshStateStoreError::LockFailure,
        "unavailable storage degraded to volatile catalog state");
}

void concurrentStoresSerializeWholeRecords()
{
    TemporaryDirectory temporary;
    WindowsDpapiCatalogRefreshStateStore first(
        temporary.path(), std::string(StateId));
    WindowsDpapiCatalogRefreshStateStore second(
        temporary.path(), std::string(StateId));
    const auto firstState = state(1785220200000LL, 2U);
    const auto secondState = state(1785220300000LL, 3U);

    auto firstSave = std::async(std::launch::async, [&] {
        return first.save(firstState);
    });
    auto secondSave = std::async(std::launch::async, [&] {
        return second.save(secondState);
    });
    expect(
        firstSave.get() == CatalogRefreshStateStoreError::None &&
            secondSave.get() ==
                CatalogRefreshStateStoreError::None,
        "concurrent catalog refresh state save failed");

    const auto loaded = first.load();
    const bool firstWon = loaded.loaded() &&
        loaded.state.nextAttemptUnixMilliseconds ==
            firstState.nextAttemptUnixMilliseconds &&
        loaded.state.retryAttempt == firstState.retryAttempt;
    const bool secondWon = loaded.loaded() &&
        loaded.state.nextAttemptUnixMilliseconds ==
            secondState.nextAttemptUnixMilliseconds &&
        loaded.state.retryAttempt == secondState.retryAttempt;
    expect(
        firstWon || secondWon,
        "concurrent save produced a torn catalog refresh record");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>> tests{
        {"state validation is strict", stateValidationIsStrict},
        {"round-trip and earlier overwrite", roundTripAndEarlierOverwritePersist},
        {"opaque and tamper-safe", protectedRecordIsOpaqueAndTamperFailsClosed},
        {"state ID binds DPAPI entropy", stateIdIsBoundToDpapiEntropy},
        {"storage failure is fail-closed", storageFailureDoesNotDegradeToMemory},
        {"concurrent stores serialize records", concurrentStoresSerializeWholeRecords},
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

#endif
