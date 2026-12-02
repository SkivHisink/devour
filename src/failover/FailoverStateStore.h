#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::failover {

constexpr std::size_t NetworkScopeIdSize = 64U;
constexpr std::size_t MaximumPersistedCandidates = 40U;
constexpr std::size_t MaximumPersistedSwitches = 64U;
constexpr std::uint64_t MaximumPersistedDurationSeconds = 24U * 60U * 60U;
constexpr std::size_t MaximumFailoverStatePruneTargets = 64U;
constexpr std::size_t FailoverSessionAnchorIdSize = 64U;

struct FailoverStateContext {
    std::string profileId;
    std::string deviceId;
    std::uint64_t manifestVersion{0U};

    // Lowercase SHA-256 of a versioned, platform-owned network identity.
    // Raw SSIDs, BSSIDs, gateway addresses and interface names are forbidden.
    std::string networkScopeId;
};

struct PersistedCandidateCooldown {
    std::string candidateId;
    std::uint64_t remainingSeconds{0U};
};

struct PersistedFailedEntry {
    std::string entryCode;
    std::string faultDomain;
    std::uint64_t remainingSeconds{0U};

    [[nodiscard]] bool operator==(const PersistedFailedEntry&) const = default;
};

struct FailoverSessionTimePoint {
    // Lowercase SHA-256 of a versioned platform logon-session identity.
    std::string sessionAnchorId;
    std::uint64_t monotonicMilliseconds{0U};
};

struct PersistedFailoverState {
    FailoverSessionTimePoint writtenAt;
    std::vector<PersistedCandidateCooldown> candidateCooldowns;
    std::vector<std::uint64_t> automaticSwitchAgesSeconds;
    std::optional<std::string> lastGoodCandidateId;
    std::vector<PersistedFailedEntry> failedEntries;
};

enum class FailoverStateLoadStatus {
    NotFound,
    Loaded,
    Failure,
};

struct FailoverStateLoadResult {
    FailoverStateLoadStatus status{FailoverStateLoadStatus::Failure};
    std::uint64_t revision{0U};
    std::optional<PersistedFailoverState> state;
};

enum class FailoverStateSaveStatus {
    Saved,
    Conflict,
    Failure,
};

struct FailoverStateSaveResult {
    FailoverStateSaveStatus status{FailoverStateSaveStatus::Failure};
    std::uint64_t revision{0U};
};

struct FailoverStateResetTarget {
    FailoverStateContext context;
    std::uint64_t expectedRevision{0U};
};

struct AuthorizedFailoverStateReset {
    FailoverStateResetTarget target;
    std::string lifecycleOperationId;
};

enum class FailoverStateResetDecision {
    Reset,
    NotFound,
    RevisionConflict,
    InvalidRequest,
    Failure,
};

struct AuthorizedFailoverStatePrune {
    std::vector<FailoverStateResetTarget> targets;
    std::string lifecycleOperationId;
};

enum class FailoverStatePruneStatus {
    Completed,
    RevisionConflict,
    InvalidRequest,
    Failure,
};

struct FailoverStatePruneResult {
    FailoverStatePruneStatus status{
        FailoverStatePruneStatus::Failure};
    std::size_t resetCount{0U};
    std::size_t notFoundCount{0U};
};

class IFailoverStateStore {
public:
    [[nodiscard]] virtual FailoverStateLoadResult load(
        const FailoverStateContext& context) = 0;

    // The store must atomically compare expectedRevision and publish the next
    // revision. A stale writer returns Conflict instead of overwriting another
    // writer's hints. Hints cannot authorize a tunnel operation, and an
    // unavailable store does not prevent using the signed candidate plan.
    [[nodiscard]] virtual FailoverStateSaveResult save(
        const FailoverStateContext& context,
        std::uint64_t expectedRevision,
        const PersistedFailoverState& state) = 0;

    virtual ~IFailoverStateStore() = default;
};

class IFailoverStateMaintenance {
public:
    // The caller must authenticate/audit the lifecycle operation, own the
    // controller lease for this root, and exclude an active controller before
    // constructing either request. The store validates exact bindings and
    // revisions; a lifecycleOperationId is not local proof of authority.
    [[nodiscard]] virtual FailoverStateResetDecision
    resetAuthorized(
        const AuthorizedFailoverStateReset& request) = 0;

    // Multi-record deletion is bounded and retryable, not a filesystem
    // transaction. A Failure may report exact records already reset.
    [[nodiscard]] virtual FailoverStatePruneResult
    pruneAuthorized(
        const AuthorizedFailoverStatePrune& request) = 0;

    virtual ~IFailoverStateMaintenance() = default;
};

class IFailoverSessionTimeSource {
public:
    // A source failure, anchor change, or monotonic rollback invalidates only
    // the advisory hints. Wall time is never an elapsed-time fallback.
    [[nodiscard]] virtual std::optional<FailoverSessionTimePoint>
    sample() const noexcept = 0;
    virtual ~IFailoverSessionTimeSource() = default;
};

[[nodiscard]] bool isValidFailoverStateContext(
    const FailoverStateContext& context) noexcept;

[[nodiscard]] bool isValidNetworkScopeId(
    std::string_view networkScopeId) noexcept;

[[nodiscard]] bool isValidFailoverSessionTimePoint(
    const FailoverSessionTimePoint& timePoint) noexcept;

[[nodiscard]] bool isStructurallyValidPersistedFailoverState(
    const PersistedFailoverState& state) noexcept;

[[nodiscard]] std::string_view failoverStateResetDecisionCode(
    FailoverStateResetDecision decision) noexcept;

[[nodiscard]] std::string_view failoverStatePruneStatusCode(
    FailoverStatePruneStatus status) noexcept;

} // namespace devour::failover
