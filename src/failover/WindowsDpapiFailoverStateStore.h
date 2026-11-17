#pragma once

#ifdef _WIN32

#include "failover/FailoverStateStore.h"

#include <filesystem>

namespace devour::failover {

class WindowsDpapiFailoverStateStore final
    : public IFailoverStateStore
    , public IFailoverStateMaintenance {
public:
    explicit WindowsDpapiFailoverStateStore(
        std::filesystem::path rootDirectory);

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
    [[nodiscard]] std::filesystem::path statePath(
        const FailoverStateContext& context) const;

    std::filesystem::path rootDirectory_;
};

} // namespace devour::failover

#endif
