#include "failover/WindowsDpapiFailoverStateStore.h"
#include "failover/windows/WindowsFailoverSessionTime.h"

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
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::failover::FailoverStateContext;
using devour::failover::FailoverStateLoadStatus;
using devour::failover::FailoverStatePruneStatus;
using devour::failover::FailoverStateResetDecision;
using devour::failover::FailoverStateSaveStatus;
using devour::failover::PersistedFailoverState;
using devour::failover::WindowsDpapiFailoverStateStore;
using devour::failover::WindowsFailoverSessionTimeSource;

constexpr std::string_view LifecycleOperationId =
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
        static std::atomic<std::uint64_t> sequence{0U};
        const auto unique = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now()
                .time_since_epoch()
                .count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
            ("devour-dpapi-failover-tests-" +
             std::to_string(unique));
        std::filesystem::create_directories(path_);
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(
        const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path&
    path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

[[nodiscard]] FailoverStateContext context(
    const char networkScopeCharacter = 'a')
{
    return {
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
        .networkScopeId =
            std::string(64U, networkScopeCharacter),
    };
}

[[nodiscard]] PersistedFailoverState state()
{
    return {
        .writtenAt = {
            .sessionAnchorId = std::string(64U, 'a'),
            .monotonicMilliseconds = 1'000'000U,
        },
        .candidateCooldowns = {{
            .candidateId = "candidate-primary",
            .remainingSeconds = 300U,
        }},
        .automaticSwitchAgesSeconds = {0U, 60U},
        .lastGoodCandidateId = "candidate-backup",
    };
}

[[nodiscard]] std::vector<std::filesystem::path>
stateFiles(const std::filesystem::path& root)
{
    std::vector<std::filesystem::path> matches;
    for (const auto& entry :
         std::filesystem::directory_iterator(root)) {
        if (entry.is_regular_file() &&
            entry.path().filename().string().ends_with(
                ".failover.dpapi")) {
            matches.push_back(entry.path());
        }
    }
    return matches;
}

void saveLoadPersistsAcrossInstances()
{
    TemporaryDirectory temporary;
    const auto key = context();
    {
        WindowsDpapiFailoverStateStore store(temporary.path());
        const auto saved = store.save(key, 0U, state());
        expect(
            saved.status == FailoverStateSaveStatus::Saved &&
                saved.revision == 1U,
            "initial failover state was not saved");
    }

    WindowsDpapiFailoverStateStore reopened(temporary.path());
    const auto loaded = reopened.load(key);
    expect(
        loaded.status == FailoverStateLoadStatus::Loaded &&
            loaded.revision == 1U &&
            loaded.state.has_value(),
        "reopened store did not load revision one");
    expect(
        loaded.state->writtenAt.sessionAnchorId ==
                std::string(64U, 'a') &&
            loaded.state->writtenAt.monotonicMilliseconds ==
                1'000'000U,
        "session time point changed after DPAPI readback");
    expect(
        loaded.state->candidateCooldowns.size() == 1U &&
            loaded.state->candidateCooldowns.front().candidateId ==
                "candidate-primary" &&
            loaded.state->candidateCooldowns.front()
                    .remainingSeconds == 300U,
        "cooldown changed after DPAPI readback");
    expect(
        loaded.state->automaticSwitchAgesSeconds ==
            std::vector<std::uint64_t>{0U, 60U},
        "switch budget changed after DPAPI readback");
    expect(
        loaded.state->lastGoodCandidateId ==
            std::optional<std::string>{"candidate-backup"},
        "last-good changed after DPAPI readback");
}

void staleWriterCannotOverwriteNewerRevision()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore first(temporary.path());
    WindowsDpapiFailoverStateStore second(temporary.path());
    const auto key = context();
    expect(
        first.save(key, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to create compare-and-save fixture");

    const auto firstView = first.load(key);
    const auto secondView = second.load(key);
    expect(
        firstView.revision == 1U &&
            secondView.revision == 1U,
        "writers did not observe the same revision");

    auto newer = *firstView.state;
    newer.writtenAt.monotonicMilliseconds += 1U;
    newer.lastGoodCandidateId = "candidate-last-resort";
    expect(
        first.save(key, firstView.revision, newer).status ==
            FailoverStateSaveStatus::Saved,
        "first writer did not advance the revision");

    auto stale = *secondView.state;
    stale.writtenAt.monotonicMilliseconds += 2U;
    stale.lastGoodCandidateId = "candidate-primary";
    const auto conflict =
        second.save(key, secondView.revision, stale);
    expect(
        conflict.status == FailoverStateSaveStatus::Conflict &&
            conflict.revision == 2U,
        "stale writer overwrote newer safety state");

    const auto final = first.load(key);
    expect(
        final.revision == 2U &&
            final.state->lastGoodCandidateId ==
                std::optional<std::string>{
                    "candidate-last-resort"},
        "conflict changed the committed state");
}

void concurrentWritersPublishExactlyOneRevision()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore first(temporary.path());
    WindowsDpapiFailoverStateStore second(temporary.path());
    const auto key = context();
    expect(
        first.save(key, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to create concurrent fixture");

    auto firstState = state();
    firstState.writtenAt.monotonicMilliseconds += 1U;
    firstState.lastGoodCandidateId = "candidate-first";
    auto secondState = state();
    secondState.writtenAt.monotonicMilliseconds += 1U;
    secondState.lastGoodCandidateId = "candidate-second";

    std::promise<void> startPromise;
    const std::shared_future<void> start =
        startPromise.get_future().share();
    auto firstSave = std::async(
        std::launch::async,
        [&] {
            start.wait();
            return first.save(key, 1U, firstState);
        });
    auto secondSave = std::async(
        std::launch::async,
        [&] {
            start.wait();
            return second.save(key, 1U, secondState);
        });
    startPromise.set_value();

    const auto firstResult = firstSave.get();
    const auto secondResult = secondSave.get();
    const bool firstWon =
        firstResult.status == FailoverStateSaveStatus::Saved;
    const bool secondWon =
        secondResult.status == FailoverStateSaveStatus::Saved;
    expect(
        firstWon != secondWon,
        "concurrent writers did not produce exactly one winner");
    const auto& conflict =
        firstWon ? secondResult : firstResult;
    expect(
        conflict.status == FailoverStateSaveStatus::Conflict &&
            conflict.revision == 2U,
        "concurrent loser did not observe revision conflict");

    const auto final = first.load(key);
    expect(
        final.status == FailoverStateLoadStatus::Loaded &&
            final.revision == 2U,
        "concurrent write did not publish revision two");
    const std::string expectedLastGood =
        firstWon ? "candidate-first" : "candidate-second";
    expect(
        final.state->lastGoodCandidateId ==
            std::optional<std::string>{expectedLastGood},
        "committed concurrent state did not match winner");
}

void networkScopesAreIsolated()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore store(temporary.path());
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    expect(
        store.save(scopeA, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to save scope-a");
    expect(
        store.load(scopeB).status ==
            FailoverStateLoadStatus::NotFound,
        "scope-b inherited scope-a state");

    auto stateB = state();
    stateB.lastGoodCandidateId = "candidate-scope-b";
    expect(
        store.save(scopeB, 0U, stateB).status ==
            FailoverStateSaveStatus::Saved,
        "unable to save scope-b");
    expect(
        stateFiles(temporary.path()).size() == 2U,
        "network scopes did not receive independent records");
    expect(
        store.load(scopeA).state->lastGoodCandidateId ==
            std::optional<std::string>{"candidate-backup"},
        "scope-b write changed scope-a");
}

void recordIsOpaqueAndTamperFailsClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore store(temporary.path());
    const auto key = context();
    expect(
        store.save(key, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to create opacity fixture");

    const auto files = stateFiles(temporary.path());
    expect(files.size() == 1U, "unexpected state file count");
    const std::string filename =
        files.front().filename().string();
    expect(
        filename.find(key.profileId) == std::string::npos &&
            filename.find(key.networkScopeId) ==
                std::string::npos,
        "state filename exposed binding fields");

    std::ifstream input(files.front(), std::ios::binary);
    const std::vector<char> bytes(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());
    const std::string protectedText(bytes.begin(), bytes.end());
    expect(
        protectedText.find(key.profileId) == std::string::npos &&
            protectedText.find("candidate-primary") ==
                std::string::npos,
        "DPAPI record exposed state in plaintext");

    {
        std::ofstream corrupted(
            files.front(),
            std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    expect(
        store.load(key).status ==
            FailoverStateLoadStatus::Failure,
        "corrupted record was accepted");
    expect(
        store.save(key, 1U, state()).status ==
            FailoverStateSaveStatus::Failure,
        "corrupted record was overwritten");
}

void invalidInputsFailWithoutCreatingState()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore store(temporary.path());
    auto invalidContext = context();
    invalidContext.networkScopeId = "raw-network-name";
    expect(
        store.load(invalidContext).status ==
            FailoverStateLoadStatus::Failure,
        "raw network identity was accepted");
    expect(
        store.save(invalidContext, 0U, state()).status ==
            FailoverStateSaveStatus::Failure,
        "invalid context was persisted");

    auto invalidState = state();
    invalidState.candidateCooldowns.front().remainingSeconds =
        86'401U;
    expect(
        store.save(context(), 0U, invalidState).status ==
            FailoverStateSaveStatus::Failure,
        "unbounded duration was persisted");
    invalidState = state();
    invalidState.writtenAt.sessionAnchorId =
        std::string(64U, 'G');
    expect(
        store.save(context(), 0U, invalidState).status ==
            FailoverStateSaveStatus::Failure,
        "malformed session anchor was persisted");
    expect(
        stateFiles(temporary.path()).empty(),
        "invalid input created a state file");
}

void windowsSessionTimeIsStableAndMonotonic()
{
    WindowsFailoverSessionTimeSource firstSource;
    WindowsFailoverSessionTimeSource secondSource;
    const auto first = firstSource.sample();
    const auto second = secondSource.sample();
    expect(
        first.has_value() && second.has_value(),
        "Windows logon-session time source was unavailable");
    expect(
        devour::failover::isValidFailoverSessionTimePoint(
            *first) &&
            devour::failover::isValidFailoverSessionTimePoint(
                *second),
        "Windows logon-session time source returned malformed data");
    expect(
        first->sessionAnchorId == second->sessionAnchorId,
        "same logon session produced different anchors");
    expect(
        second->monotonicMilliseconds >=
            first->monotonicMilliseconds,
        "GetTickCount64-derived session time moved backwards");
}

void authorizedExactResetIsBoundAndIdempotent()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore store(temporary.path());
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    expect(
        store.save(scopeA, 0U, state()).status ==
                FailoverStateSaveStatus::Saved &&
            store.save(scopeB, 0U, state()).status ==
                FailoverStateSaveStatus::Saved,
        "unable to create exact-reset fixtures");

    const devour::failover::AuthorizedFailoverStateReset
        request{
            .target = {
                .context = scopeA,
                .expectedRevision = 1U,
            },
            .lifecycleOperationId =
                std::string(LifecycleOperationId),
        };
    expect(
        store.resetAuthorized(request) ==
            FailoverStateResetDecision::Reset,
        "exact authorized reset did not remove its record");
    expect(
        store.load(scopeA).status ==
                FailoverStateLoadStatus::NotFound &&
            store.load(scopeB).status ==
                FailoverStateLoadStatus::Loaded,
        "exact reset crossed its context boundary");
    expect(
        store.resetAuthorized(request) ==
            FailoverStateResetDecision::NotFound,
        "exact reset retry was not idempotent");
}

void boundedPruneRemovesOnlyExactTargets()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore store(temporary.path());
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    const auto scopeC = context('c');
    for (const auto& key : {scopeA, scopeB, scopeC}) {
        expect(
            store.save(key, 0U, state()).status ==
                FailoverStateSaveStatus::Saved,
            "unable to create bounded-prune fixture");
    }

    const devour::failover::AuthorizedFailoverStatePrune
        request{
            .targets = {
                {
                    .context = scopeA,
                    .expectedRevision = 1U,
                },
                {
                    .context = scopeB,
                    .expectedRevision = 1U,
                },
            },
            .lifecycleOperationId =
                std::string(LifecycleOperationId),
        };
    const auto first = store.pruneAuthorized(request);
    expect(
        first.status == FailoverStatePruneStatus::Completed &&
            first.resetCount == 2U &&
            first.notFoundCount == 0U,
        "bounded prune did not report exact removals");
    expect(
        store.load(scopeA).status ==
                FailoverStateLoadStatus::NotFound &&
            store.load(scopeB).status ==
                FailoverStateLoadStatus::NotFound &&
            store.load(scopeC).status ==
                FailoverStateLoadStatus::Loaded,
        "bounded prune removed a retained context");

    const auto retry = store.pruneAuthorized(request);
    expect(
        retry.status == FailoverStatePruneStatus::Completed &&
            retry.resetCount == 0U &&
            retry.notFoundCount == 2U,
        "bounded prune retry was not idempotent");
}

void invalidAndConflictingPrunePreserveRecords()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore store(temporary.path());
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    expect(
        store.save(scopeA, 0U, state()).status ==
                FailoverStateSaveStatus::Saved &&
            store.save(scopeB, 0U, state()).status ==
                FailoverStateSaveStatus::Saved,
        "unable to create prune-validation fixtures");

    auto invalid =
        devour::failover::AuthorizedFailoverStatePrune{
            .targets = {{
                .context = scopeA,
                .expectedRevision = 1U,
            }},
            .lifecycleOperationId = "not-a-uuid",
        };
    expect(
        store.pruneAuthorized(invalid).status ==
            FailoverStatePruneStatus::InvalidRequest,
        "invalid maintenance operation ID was accepted");

    invalid.lifecycleOperationId =
        std::string(LifecycleOperationId);
    invalid.targets.front().expectedRevision = 0U;
    expect(
        store.pruneAuthorized(invalid).status ==
            FailoverStatePruneStatus::InvalidRequest,
        "zero expected revision was accepted");

    invalid.targets = {
        {
            .context = scopeA,
            .expectedRevision = 1U,
        },
        {
            .context = scopeA,
            .expectedRevision = 1U,
        },
    };
    expect(
        store.pruneAuthorized(invalid).status ==
            FailoverStatePruneStatus::InvalidRequest,
        "duplicate prune target was accepted");

    invalid.targets.assign(
        devour::failover::MaximumFailoverStatePruneTargets +
            1U,
        {
            .context = scopeA,
            .expectedRevision = 1U,
        });
    expect(
        store.pruneAuthorized(invalid).status ==
            FailoverStatePruneStatus::InvalidRequest,
        "over-limit prune request was accepted");

    auto newer = state();
    newer.writtenAt.monotonicMilliseconds += 1U;
    expect(
        store.save(scopeB, 1U, newer).status ==
            FailoverStateSaveStatus::Saved,
        "unable to advance prune-conflict fixture");
    const auto conflict = store.pruneAuthorized({
        .targets = {
            {
                .context = scopeA,
                .expectedRevision = 1U,
            },
            {
                .context = scopeB,
                .expectedRevision = 1U,
            },
        },
        .lifecycleOperationId =
            std::string(LifecycleOperationId),
    });
    expect(
        conflict.status ==
                FailoverStatePruneStatus::RevisionConflict &&
            conflict.resetCount == 0U &&
            store.load(scopeA).status ==
                FailoverStateLoadStatus::Loaded &&
            store.load(scopeB).revision == 2U,
        "revision conflict partially deleted the batch");
}

void corruptPreflightPreservesEveryTarget()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore store(temporary.path());
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    expect(
        store.save(scopeA, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to create first corruption fixture");
    const auto firstFiles = stateFiles(temporary.path());
    expect(
        firstFiles.size() == 1U,
        "unexpected first corruption fixture count");
    expect(
        store.save(scopeB, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to create second corruption fixture");
    const auto allFiles = stateFiles(temporary.path());
    const auto secondFile = std::ranges::find_if(
        allFiles,
        [&](const std::filesystem::path& candidate) {
            return candidate != firstFiles.front();
        });
    expect(
        allFiles.size() == 2U &&
            secondFile != allFiles.end(),
        "unable to identify second corruption fixture");

    {
        std::ofstream corrupted(
            *secondFile,
            std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    const auto result = store.pruneAuthorized({
        .targets = {
            {
                .context = scopeA,
                .expectedRevision = 1U,
            },
            {
                .context = scopeB,
                .expectedRevision = 1U,
            },
        },
        .lifecycleOperationId =
            std::string(LifecycleOperationId),
    });
    expect(
        result.status == FailoverStatePruneStatus::Failure &&
            result.resetCount == 0U &&
            store.load(scopeA).status ==
                FailoverStateLoadStatus::Loaded &&
            stateFiles(temporary.path()).size() == 2U,
        "corrupt preflight deleted another target");
}

void concurrentSaveAndPrunePublishOneWinner()
{
    TemporaryDirectory temporary;
    WindowsDpapiFailoverStateStore first(temporary.path());
    WindowsDpapiFailoverStateStore second(temporary.path());
    const auto key = context();
    expect(
        first.save(key, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to create concurrent prune fixture");

    auto newer = state();
    newer.writtenAt.monotonicMilliseconds += 1U;
    std::promise<void> startPromise;
    const std::shared_future<void> start =
        startPromise.get_future().share();
    auto saveResult = std::async(
        std::launch::async,
        [&] {
            start.wait();
            return first.save(key, 1U, newer);
        });
    auto pruneResult = std::async(
        std::launch::async,
        [&] {
            start.wait();
            return second.pruneAuthorized({
                .targets = {{
                    .context = key,
                    .expectedRevision = 1U,
                }},
                .lifecycleOperationId =
                    std::string(LifecycleOperationId),
            });
        });
    startPromise.set_value();

    const auto saved = saveResult.get();
    const auto pruned = pruneResult.get();
    const bool saveWon =
        saved.status == FailoverStateSaveStatus::Saved;
    const bool pruneWon =
        pruned.status == FailoverStatePruneStatus::Completed &&
        pruned.resetCount == 1U;
    expect(
        saveWon != pruneWon,
        "concurrent save and prune did not choose one winner");
    if (saveWon) {
        expect(
            pruned.status ==
                    FailoverStatePruneStatus::RevisionConflict &&
                first.load(key).revision == 2U,
            "winning save was not protected from stale prune");
    } else {
        expect(
            saved.status == FailoverStateSaveStatus::Conflict &&
                saved.revision == 0U &&
                first.load(key).status ==
                    FailoverStateLoadStatus::NotFound,
            "winning prune was resurrected by stale save");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>>
        tests{
            {
                "save load persists across instances",
                saveLoadPersistsAcrossInstances,
            },
            {
                "stale writer cannot overwrite",
                staleWriterCannotOverwriteNewerRevision,
            },
            {
                "concurrent writers publish one revision",
                concurrentWritersPublishExactlyOneRevision,
            },
            {
                "network scopes are isolated",
                networkScopesAreIsolated,
            },
            {
                "record is opaque and tamper fails closed",
                recordIsOpaqueAndTamperFailsClosed,
            },
            {
                "invalid inputs fail closed",
                invalidInputsFailWithoutCreatingState,
            },
            {
                "Windows session time is stable and monotonic",
                windowsSessionTimeIsStableAndMonotonic,
            },
            {
                "authorized exact reset is idempotent",
                authorizedExactResetIsBoundAndIdempotent,
            },
            {
                "bounded prune removes exact targets",
                boundedPruneRemovesOnlyExactTargets,
            },
            {
                "invalid and conflicting prune preserves",
                invalidAndConflictingPrunePreserveRecords,
            },
            {
                "corrupt preflight preserves batch",
                corruptPreflightPreservesEveryTarget,
            },
            {
                "concurrent save and prune choose one winner",
                concurrentSaveAndPrunePublishOneWinner,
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

#endif
