#include "failover/FailoverStateAtomicStore.h"

#include "failover/FailoverStateRecordCodec.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace devour::failover {
namespace {

constexpr std::size_t MaximumConfiguredCasAttempts = 64U;

[[nodiscard]] std::optional<std::array<std::uint8_t, 32>> bindingFor(
    const std::span<const std::uint8_t> record) noexcept
{
    return profile::sha256(std::string_view(
        reinterpret_cast<const char*>(record.data()), record.size()));
}

[[nodiscard]] profile::SecretBytes makeRecord(
    const FailoverStateContext& context,
    const std::uint64_t revision,
    const PersistedFailoverState& state)
{
    return profile::SecretBytes(failover_state_record::serialize(
        context,
        {.revision = revision, .state = state}));
}

[[nodiscard]] bool isValidLifecycleOperationId(
    const std::string_view value) noexcept
{
    return profile::storage::isCanonicalUuid(value);
}

} // namespace

FailoverStateAtomicStore::FailoverStateAtomicStore(
    IFailoverStateRecordBackend& backend,
    const std::size_t maximumCasAttempts)
    : backend_(backend), maximumCasAttempts_(maximumCasAttempts)
{
    if (maximumCasAttempts_ == 0U ||
        maximumCasAttempts_ > MaximumConfiguredCasAttempts) {
        throw std::invalid_argument(
            "invalid failover-state CAS attempt bound");
    }
}

FailoverStateLoadResult FailoverStateAtomicStore::load(
    const FailoverStateContext& context)
{
    try {
        const auto key = failover_state_record::storageKey(context);
        if (!key) {
            return {};
        }
        auto loaded = backend_.load(*key);
        if (loaded.error == FailoverStateRecordBackendError::NotFound) {
            return {.status = FailoverStateLoadStatus::NotFound};
        }
        if (!loaded.loaded()) {
            return {};
        }
        auto record = failover_state_record::parse(
            context, loaded.record.bytes());
        if (!record) {
            return {};
        }
        return {
            .status = FailoverStateLoadStatus::Loaded,
            .revision = record->revision,
            .state = std::move(record->state),
        };
    } catch (...) {
        return {};
    }
}

FailoverStateSaveResult FailoverStateAtomicStore::save(
    const FailoverStateContext& context,
    const std::uint64_t expectedRevision,
    const PersistedFailoverState& state)
{
    try {
        const auto key = failover_state_record::storageKey(context);
        if (!key ||
            !isStructurallyValidPersistedFailoverState(state) ||
            expectedRevision ==
                (std::numeric_limits<std::uint64_t>::max)()) {
            return {};
        }
        const std::uint64_t nextRevision = expectedRevision + 1U;
        auto candidate = makeRecord(context, nextRevision, state);
        const auto candidateBinding = bindingFor(candidate.bytes());
        if (!candidateBinding) {
            return {};
        }

        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load(*key);
            if (loaded.error == FailoverStateRecordBackendError::NotFound) {
                if (expectedRevision != 0U) {
                    return {
                        .status = FailoverStateSaveStatus::Conflict,
                        .revision = 0U,
                    };
                }
                const auto result = backend_.addIfAbsent(
                    *key, candidate.bytes(), *candidateBinding);
                if (result == FailoverStateRecordBackendError::None) {
                    return {
                        .status = FailoverStateSaveStatus::Saved,
                        .revision = nextRevision,
                    };
                }
                if (result == FailoverStateRecordBackendError::Conflict) {
                    continue;
                }
                return {};
            }
            if (!loaded.loaded()) {
                return {};
            }
            const auto existing = failover_state_record::parse(
                context, loaded.record.bytes());
            if (!existing) {
                return {};
            }
            if (existing->revision != expectedRevision) {
                return {
                    .status = FailoverStateSaveStatus::Conflict,
                    .revision = existing->revision,
                };
            }
            const auto expectedBinding = bindingFor(loaded.record.bytes());
            if (!expectedBinding) {
                return {};
            }
            const auto result = backend_.replaceIfBindingMatches(
                *key,
                candidate.bytes(),
                *expectedBinding,
                *candidateBinding);
            if (result == FailoverStateRecordBackendError::None) {
                return {
                    .status = FailoverStateSaveStatus::Saved,
                    .revision = nextRevision,
                };
            }
            if (result != FailoverStateRecordBackendError::Conflict) {
                return {};
            }
        }
        return {};
    } catch (...) {
        return {};
    }
}

FailoverStateResetDecision FailoverStateAtomicStore::resetAuthorized(
    const AuthorizedFailoverStateReset& request)
{
    try {
        const auto key =
            failover_state_record::storageKey(request.target.context);
        if (!key || request.target.expectedRevision == 0U ||
            !isValidLifecycleOperationId(request.lifecycleOperationId)) {
            return FailoverStateResetDecision::InvalidRequest;
        }
        for (std::size_t attempt = 0U; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load(*key);
            if (loaded.error == FailoverStateRecordBackendError::NotFound) {
                return FailoverStateResetDecision::NotFound;
            }
            if (!loaded.loaded()) {
                return FailoverStateResetDecision::Failure;
            }
            const auto record = failover_state_record::parse(
                request.target.context, loaded.record.bytes());
            if (!record) {
                return FailoverStateResetDecision::Failure;
            }
            if (record->revision != request.target.expectedRevision) {
                return FailoverStateResetDecision::RevisionConflict;
            }
            const auto binding = bindingFor(loaded.record.bytes());
            if (!binding) {
                return FailoverStateResetDecision::Failure;
            }
            const auto result = backend_.removeIfBindingMatches(
                *key, *binding);
            if (result == FailoverStateRecordBackendError::None) {
                return FailoverStateResetDecision::Reset;
            }
            if (result == FailoverStateRecordBackendError::NotFound) {
                return FailoverStateResetDecision::NotFound;
            }
            if (result != FailoverStateRecordBackendError::Conflict) {
                return FailoverStateResetDecision::Failure;
            }
        }
        return FailoverStateResetDecision::Failure;
    } catch (...) {
        return FailoverStateResetDecision::Failure;
    }
}

FailoverStatePruneResult FailoverStateAtomicStore::pruneAuthorized(
    const AuthorizedFailoverStatePrune& request)
{
    try {
        if (!isValidLifecycleOperationId(request.lifecycleOperationId) ||
            request.targets.empty() ||
            request.targets.size() > MaximumFailoverStatePruneTargets) {
            return {
                .status = FailoverStatePruneStatus::InvalidRequest,
            };
        }

        struct PreflightTarget {
            std::string key;
            std::array<std::uint8_t, 32> binding{};
            bool present{false};
        };
        std::vector<PreflightTarget> preflight;
        preflight.reserve(request.targets.size());
        std::unordered_set<std::string> uniqueKeys;
        uniqueKeys.reserve(request.targets.size());
        std::size_t notFoundCount = 0U;

        for (const auto& target : request.targets) {
            const auto key = failover_state_record::storageKey(target.context);
            if (!key || target.expectedRevision == 0U ||
                !uniqueKeys.insert(*key).second) {
                return {
                    .status = FailoverStatePruneStatus::InvalidRequest,
                };
            }
            auto loaded = backend_.load(*key);
            if (loaded.error == FailoverStateRecordBackendError::NotFound) {
                ++notFoundCount;
                preflight.push_back({.key = *key});
                continue;
            }
            if (!loaded.loaded()) {
                return {};
            }
            const auto record = failover_state_record::parse(
                target.context, loaded.record.bytes());
            if (!record) {
                return {};
            }
            if (record->revision != target.expectedRevision) {
                return {
                    .status = FailoverStatePruneStatus::RevisionConflict,
                };
            }
            const auto binding = bindingFor(loaded.record.bytes());
            if (!binding) {
                return {};
            }
            preflight.push_back({
                .key = *key,
                .binding = *binding,
                .present = true,
            });
        }

        std::size_t resetCount = 0U;
        for (const auto& target : preflight) {
            if (!target.present) {
                continue;
            }
            if (backend_.removeIfBindingMatches(
                    target.key, target.binding) !=
                FailoverStateRecordBackendError::None) {
                return {
                    .status = FailoverStatePruneStatus::Failure,
                    .resetCount = resetCount,
                    .notFoundCount = notFoundCount,
                };
            }
            ++resetCount;
        }
        return {
            .status = FailoverStatePruneStatus::Completed,
            .resetCount = resetCount,
            .notFoundCount = notFoundCount,
        };
    } catch (...) {
        return {};
    }
}

} // namespace devour::failover
