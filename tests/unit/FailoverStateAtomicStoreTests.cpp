#include "failover/FailoverStateAtomicStore.h"
#include "failover/FailoverStateRecordCodec.h"
#include "profile/SecretBytes.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using devour::failover::FailoverStateAtomicStore;
using devour::failover::FailoverStateContext;
using devour::failover::FailoverStateLoadStatus;
using devour::failover::FailoverStatePruneStatus;
using devour::failover::FailoverStateRecordBackendError;
using devour::failover::FailoverStateRecordBackendLoad;
using devour::failover::FailoverStateResetDecision;
using devour::failover::FailoverStateSaveStatus;
using devour::failover::PersistedFailoverState;

constexpr std::string_view LifecycleOperationId =
    "33333333-3333-4333-8333-333333333333";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] FailoverStateContext context(
    const char networkScopeCharacter = 'a')
{
    return {
        .profileId = "11111111-1111-4111-8111-111111111111",
        .deviceId = "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
        .networkScopeId = std::string(64U, networkScopeCharacter),
    };
}

[[nodiscard]] PersistedFailoverState state(
    const std::uint64_t monotonicMilliseconds = 1'000'000U)
{
    return {
        .writtenAt = {
            .sessionAnchorId = std::string(64U, 'a'),
            .monotonicMilliseconds = monotonicMilliseconds,
        },
        .candidateCooldowns = {{
            .candidateId = "candidate-primary",
            .remainingSeconds = 300U,
        }},
        .automaticSwitchAgesSeconds = {0U, 60U},
        .lastGoodCandidateId = "candidate-backup",
    };
}

class MemoryAtomicBackend final
    : public devour::failover::IFailoverStateRecordBackend {
public:
    struct Item {
        std::vector<std::uint8_t> record;
        std::vector<std::uint8_t> binding;
    };

    [[nodiscard]] FailoverStateRecordBackendLoad load(
        const std::string_view storageKey) override
    {
        if (failLoads) {
            return {.error = FailoverStateRecordBackendError::Failure};
        }
        const auto found = items.find(std::string(storageKey));
        if (found == items.end()) {
            return {.error = FailoverStateRecordBackendError::NotFound};
        }
        return {
            .record = devour::profile::SecretBytes(found->second.record),
            .error = FailoverStateRecordBackendError::None,
        };
    }

    [[nodiscard]] FailoverStateRecordBackendError addIfAbsent(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding) override
    {
        if (failWrites) {
            return FailoverStateRecordBackendError::Failure;
        }
        if (addConflicts > 0U) {
            --addConflicts;
            return FailoverStateRecordBackendError::Conflict;
        }
        auto [position, inserted] = items.try_emplace(
            std::string(storageKey));
        if (!inserted) {
            return FailoverStateRecordBackendError::Conflict;
        }
        position->second.record.assign(record.begin(), record.end());
        position->second.binding.assign(binding.begin(), binding.end());
        return FailoverStateRecordBackendError::None;
    }

    [[nodiscard]] FailoverStateRecordBackendError
    replaceIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        if (failWrites) {
            return FailoverStateRecordBackendError::Failure;
        }
        if (onReplaceConflict) {
            auto callback = std::move(onReplaceConflict);
            callback();
            return FailoverStateRecordBackendError::Conflict;
        }
        if (replaceConflicts > 0U) {
            --replaceConflicts;
            return FailoverStateRecordBackendError::Conflict;
        }
        const auto found = items.find(std::string(storageKey));
        if (found == items.end() ||
            !std::ranges::equal(found->second.binding, expectedBinding)) {
            return FailoverStateRecordBackendError::Conflict;
        }
        found->second.record.assign(record.begin(), record.end());
        found->second.binding.assign(
            replacementBinding.begin(), replacementBinding.end());
        return FailoverStateRecordBackendError::None;
    }

    [[nodiscard]] FailoverStateRecordBackendError
    removeIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> expectedBinding) override
    {
        if (failWrites) {
            return FailoverStateRecordBackendError::Failure;
        }
        if (storageKey == removeConflictKey) {
            return FailoverStateRecordBackendError::Conflict;
        }
        const auto found = items.find(std::string(storageKey));
        if (found == items.end()) {
            return FailoverStateRecordBackendError::NotFound;
        }
        if (!std::ranges::equal(found->second.binding, expectedBinding)) {
            return FailoverStateRecordBackendError::Conflict;
        }
        devour::profile::secureWipe(found->second.record);
        devour::profile::secureWipe(found->second.binding);
        items.erase(found);
        return FailoverStateRecordBackendError::None;
    }

    std::unordered_map<std::string, Item> items;
    std::size_t addConflicts{0U};
    std::size_t replaceConflicts{0U};
    bool failLoads{false};
    bool failWrites{false};
    std::string removeConflictKey;
    std::function<void()> onReplaceConflict;
};

void codecPreservesRBFS0002AndContextBinding()
{
    const auto scope = context();
    const auto source = state();
    auto bytes = devour::failover::failover_state_record::serialize(
        scope, {.revision = 7U, .state = source});
    expect(
        bytes.size() > 8U &&
            std::string_view(
                reinterpret_cast<const char*>(bytes.data()), 8U) ==
                "RBFS0002",
        "portable failover codec changed the persisted magic");
    auto parsed = devour::failover::failover_state_record::parse(
        scope, bytes);
    expect(
        parsed && parsed->revision == 7U &&
            devour::failover::failover_state_record::sameState(
                parsed->state, source),
        "portable failover codec did not round-trip state");
    expect(
        !devour::failover::failover_state_record::parse(
            context('b'), bytes),
        "portable failover codec crossed a network scope");
    bytes.resize(8U);
    expect(
        !devour::failover::failover_state_record::parse(scope, bytes),
        "portable failover codec accepted truncation");
    const auto key =
        devour::failover::failover_state_record::storageKey(scope);
    expect(
        key && key->size() == 64U &&
            key->find(scope.profileId) == std::string::npos,
        "failover storage key exposed raw context identity");
}

void revisionCasAndScopesRemainIsolated()
{
    MemoryAtomicBackend backend;
    FailoverStateAtomicStore store(backend);
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    const auto original = state();
    const auto newer = state(1'000'100U);
    expect(
        store.save(scopeA, 0U, original).status ==
                FailoverStateSaveStatus::Saved &&
            store.save(scopeB, 0U, newer).status ==
                FailoverStateSaveStatus::Saved,
        "atomic failover store could not create isolated scopes");
    const auto firstView = store.load(scopeA);
    expect(
        firstView.status == FailoverStateLoadStatus::Loaded &&
            firstView.revision == 1U,
        "atomic failover store lost its revision");
    expect(
        store.save(scopeA, 1U, newer).status ==
                FailoverStateSaveStatus::Saved &&
            store.save(scopeA, 1U, original).status ==
                FailoverStateSaveStatus::Conflict &&
            store.load(scopeB).revision == 1U,
        "atomic failover store weakened revision CAS or scope isolation");
}

void staleWriterCannotOverwriteConcurrentRevision()
{
    MemoryAtomicBackend backend;
    FailoverStateAtomicStore staleWriter(backend);
    FailoverStateAtomicStore peer(backend);
    const auto scope = context();
    expect(
        staleWriter.save(scope, 0U, state()).status ==
            FailoverStateSaveStatus::Saved,
        "unable to seed stale failover writer fixture");
    backend.onReplaceConflict = [&] {
        expect(
            peer.save(scope, 1U, state(1'000'200U)).status ==
                FailoverStateSaveStatus::Saved,
            "peer could not publish winning failover revision");
    };
    const auto stale = staleWriter.save(scope, 1U, state(1'000'100U));
    expect(
        stale.status == FailoverStateSaveStatus::Conflict &&
            stale.revision == 2U &&
            staleWriter.load(scope).revision == 2U,
        "stale failover writer overwrote a concurrent revision");
}

void resetAndPruneUseExactBindings()
{
    MemoryAtomicBackend backend;
    FailoverStateAtomicStore store(backend);
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    const auto scopeC = context('c');
    expect(
        store.save(scopeA, 0U, state()).status ==
                FailoverStateSaveStatus::Saved &&
            store.save(scopeB, 0U, state()).status ==
                FailoverStateSaveStatus::Saved,
        "unable to seed reset/prune fixtures");
    expect(
        store.resetAuthorized(
            {.target = {.context = scopeA, .expectedRevision = 2U},
             .lifecycleOperationId = std::string(LifecycleOperationId)}) ==
                FailoverStateResetDecision::RevisionConflict &&
            store.resetAuthorized(
                {.target = {.context = scopeA, .expectedRevision = 1U},
                 .lifecycleOperationId = "not-a-uuid"}) ==
                FailoverStateResetDecision::InvalidRequest,
        "exact reset validation was weakened");
    const auto pruned = store.pruneAuthorized({
        .targets = {
            {.context = scopeA, .expectedRevision = 1U},
            {.context = scopeB, .expectedRevision = 1U},
            {.context = scopeC, .expectedRevision = 1U},
        },
        .lifecycleOperationId = std::string(LifecycleOperationId),
    });
    expect(
        pruned.status == FailoverStatePruneStatus::Completed &&
            pruned.resetCount == 2U && pruned.notFoundCount == 1U,
        "bounded prune lost exact reset/not-found accounting");
}

void midPruneConflictReportsPartialFailure()
{
    MemoryAtomicBackend backend;
    FailoverStateAtomicStore store(backend);
    const auto scopeA = context('a');
    const auto scopeB = context('b');
    expect(
        store.save(scopeA, 0U, state()).status ==
                FailoverStateSaveStatus::Saved &&
            store.save(scopeB, 0U, state()).status ==
                FailoverStateSaveStatus::Saved,
        "unable to seed partial prune fixture");
    const auto keyB =
        devour::failover::failover_state_record::storageKey(scopeB);
    expect(keyB.has_value(), "unable to derive conflict storage key");
    backend.removeConflictKey = *keyB;
    const auto result = store.pruneAuthorized({
        .targets = {
            {.context = scopeA, .expectedRevision = 1U},
            {.context = scopeB, .expectedRevision = 1U},
        },
        .lifecycleOperationId = std::string(LifecycleOperationId),
    });
    expect(
        result.status == FailoverStatePruneStatus::Failure &&
            result.resetCount == 1U && result.notFoundCount == 0U &&
            store.load(scopeA).status == FailoverStateLoadStatus::NotFound &&
            store.load(scopeB).status == FailoverStateLoadStatus::Loaded,
        "mid-prune CAS conflict hid partial progress or deleted new state");
}

void corruptionAndConflictExhaustionFailClosed()
{
    MemoryAtomicBackend backend;
    FailoverStateAtomicStore store(backend, 3U);
    backend.addConflicts = 3U;
    expect(
        store.save(context(), 0U, state()).status ==
                FailoverStateSaveStatus::Failure &&
            backend.items.empty(),
        "failover CAS exhaustion did not fail closed");
    backend.addConflicts = 0U;
    const auto key =
        devour::failover::failover_state_record::storageKey(context());
    expect(key.has_value(), "unable to derive corruption storage key");
    backend.items[*key] = {
        .record = {1U, 2U, 3U},
        .binding = {4U, 5U, 6U},
    };
    expect(
        store.save(context(), 0U, state()).status ==
                FailoverStateSaveStatus::Failure &&
            store.load(context()).status ==
                FailoverStateLoadStatus::Failure,
        "corrupt failover state was overwritten as a fresh record");
}

void fortyCandidateCooldownsSurviveTheExistingRecordFormat()
{
    MemoryAtomicBackend backend;
    FailoverStateAtomicStore store(backend);
    auto expanded = state();
    expanded.candidateCooldowns.clear();
    for (std::size_t index = 0U; index < 40U; ++index) {
        expanded.candidateCooldowns.push_back({
            "aaaaaaaa-aaaa-4aaa-8aaa-" + std::to_string(100000000000ULL + index),
            300U,
        });
    }
    expect(store.save(context(), 0U, expanded).status == FailoverStateSaveStatus::Saved,
           "expanded profile could not persist bounded failover cooldowns");
    const auto loaded = store.load(context());
    expect(loaded.status == FailoverStateLoadStatus::Loaded && loaded.state.has_value() &&
               loaded.state->candidateCooldowns.size() == 40U,
           "existing failover record lost expanded candidate cooldowns");
    expanded.candidateCooldowns.push_back({"candidate-overflow", 300U});
    expect(!devour::failover::isStructurallyValidPersistedFailoverState(expanded),
           "failover record admitted more candidates than the signed manifest");
}

} // namespace

int main()
{
    try {
        codecPreservesRBFS0002AndContextBinding();
        revisionCasAndScopesRemainIsolated();
        staleWriterCannotOverwriteConcurrentRevision();
        resetAndPruneUseExactBindings();
        midPruneConflictReportsPartialFailure();
        corruptionAndConflictExhaustionFailClosed();
        fortyCandidateCooldownsSurviveTheExistingRecordFormat();
        std::cout << "Failover state atomic store tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Failover state atomic store tests failed: "
                  << error.what() << '\n';
        return 1;
    }
}
