#include "failover/FailoverStateStore.h"

#include "profile/StorageSupport.h"

#include <algorithm>
#include <unordered_set>

namespace devour::failover {
namespace {

[[nodiscard]] bool isLowercaseSha256(
    const std::string_view value) noexcept
{
    return value.size() == FailoverSessionAnchorIdSize &&
        std::ranges::all_of(
            value,
            [](const char character) {
                return (character >= '0' && character <= '9') ||
                    (character >= 'a' && character <= 'f');
            });
}

[[nodiscard]] bool isValidCandidateId(
    const std::string_view candidateId) noexcept
{
    if (candidateId.empty() || candidateId.size() > 128U) {
        return false;
    }
    return std::ranges::all_of(candidateId, [](const char character) {
        return (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') ||
            character == '-' || character == '_' || character == '.';
    });
}

} // namespace

bool isValidNetworkScopeId(
    const std::string_view networkScopeId) noexcept
{
    return networkScopeId.size() == NetworkScopeIdSize &&
        isLowercaseSha256(networkScopeId);
}

bool isValidFailoverStateContext(
    const FailoverStateContext& context) noexcept
{
    return profile::storage::isCanonicalUuid(context.profileId) &&
        profile::storage::isCanonicalUuid(context.deviceId) &&
        context.manifestVersion > 0U &&
        isValidNetworkScopeId(context.networkScopeId);
}

bool isValidFailoverSessionTimePoint(
    const FailoverSessionTimePoint& timePoint) noexcept
{
    return isLowercaseSha256(timePoint.sessionAnchorId);
}

bool isStructurallyValidPersistedFailoverState(
    const PersistedFailoverState& state) noexcept
{
    if (!isValidFailoverSessionTimePoint(state.writtenAt) ||
        state.candidateCooldowns.size() > MaximumPersistedCandidates ||
        state.failedEntries.size() > MaximumPersistedCandidates ||
        state.automaticSwitchAgesSeconds.size() >
            MaximumPersistedSwitches) {
        return false;
    }

    std::unordered_set<std::string> candidateIds;
    candidateIds.reserve(state.candidateCooldowns.size());
    for (const auto& cooldown : state.candidateCooldowns) {
        if (!isValidCandidateId(cooldown.candidateId) ||
            cooldown.remainingSeconds == 0U ||
            cooldown.remainingSeconds >
                MaximumPersistedDurationSeconds ||
            !candidateIds.insert(cooldown.candidateId).second) {
            return false;
        }
    }

    for (const auto& failed : state.failedEntries) {
        if (failed.entryCode.empty() || failed.entryCode.size() > 32U ||
            failed.faultDomain.size() > 64U ||
            !std::ranges::all_of(failed.entryCode, [](const char character) {
                return (character >= 'a' && character <= 'z') ||
                    (character >= '0' && character <= '9') ||
                    character == '-' || character == '_';
            }) ||
            !std::ranges::all_of(failed.faultDomain, [](const char character) {
                return (character >= 'a' && character <= 'z') ||
                    (character >= '0' && character <= '9') ||
                    character == '-' || character == '_' || character == '.' || character == '/';
            }) ||
            failed.remainingSeconds == 0U ||
            failed.remainingSeconds > MaximumPersistedDurationSeconds) {
            return false;
        }
    }

    if (std::ranges::any_of(
            state.automaticSwitchAgesSeconds,
            [](const std::uint64_t age) {
                return age > MaximumPersistedDurationSeconds;
            })) {
        return false;
    }

    return !state.lastGoodCandidateId.has_value() ||
        isValidCandidateId(*state.lastGoodCandidateId);
}

std::string_view failoverStateResetDecisionCode(
    const FailoverStateResetDecision decision) noexcept
{
    switch (decision) {
    case FailoverStateResetDecision::Reset:
        return "reset";
    case FailoverStateResetDecision::NotFound:
        return "not_found";
    case FailoverStateResetDecision::RevisionConflict:
        return "revision_conflict";
    case FailoverStateResetDecision::InvalidRequest:
        return "invalid_request";
    case FailoverStateResetDecision::Failure:
        return "failure";
    }
    return "unknown";
}

std::string_view failoverStatePruneStatusCode(
    const FailoverStatePruneStatus status) noexcept
{
    switch (status) {
    case FailoverStatePruneStatus::Completed:
        return "completed";
    case FailoverStatePruneStatus::RevisionConflict:
        return "revision_conflict";
    case FailoverStatePruneStatus::InvalidRequest:
        return "invalid_request";
    case FailoverStatePruneStatus::Failure:
        return "failure";
    }
    return "unknown";
}

} // namespace devour::failover
