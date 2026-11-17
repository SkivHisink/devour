#pragma once

#include "failover/FailoverStateStore.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace devour::failover {

enum class FailoverStateRecordBackendError {
    None,
    NotFound,
    Conflict,
    Failure,
};

struct FailoverStateRecordBackendLoad {
    profile::SecretBytes record;
    FailoverStateRecordBackendError error{
        FailoverStateRecordBackendError::NotFound};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.size() > 0U &&
            error == FailoverStateRecordBackendError::None;
    }
};

class IFailoverStateRecordBackend {
public:
    [[nodiscard]] virtual FailoverStateRecordBackendLoad load(
        std::string_view storageKey) = 0;
    [[nodiscard]] virtual FailoverStateRecordBackendError addIfAbsent(
        std::string_view storageKey,
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) = 0;
    [[nodiscard]] virtual FailoverStateRecordBackendError
    replaceIfBindingMatches(
        std::string_view storageKey,
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) = 0;
    [[nodiscard]] virtual FailoverStateRecordBackendError
    removeIfBindingMatches(
        std::string_view storageKey,
        std::span<const std::uint8_t> binding) = 0;
    virtual ~IFailoverStateRecordBackend() = default;
};

class FailoverStateAtomicStore final
    : public IFailoverStateStore
    , public IFailoverStateMaintenance {
public:
    explicit FailoverStateAtomicStore(
        IFailoverStateRecordBackend& backend,
        std::size_t maximumCasAttempts = 8U);

    [[nodiscard]] FailoverStateLoadResult load(
        const FailoverStateContext& context) override;
    [[nodiscard]] FailoverStateSaveResult save(
        const FailoverStateContext& context,
        std::uint64_t expectedRevision,
        const PersistedFailoverState& state) override;
    [[nodiscard]] FailoverStateResetDecision resetAuthorized(
        const AuthorizedFailoverStateReset& request) override;
    [[nodiscard]] FailoverStatePruneResult pruneAuthorized(
        const AuthorizedFailoverStatePrune& request) override;

private:
    IFailoverStateRecordBackend& backend_;
    std::size_t maximumCasAttempts_;
};

} // namespace devour::failover
