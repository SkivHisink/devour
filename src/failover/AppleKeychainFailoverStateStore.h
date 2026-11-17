#pragma once

#if defined(__APPLE__)

#include "failover/FailoverStateStore.h"

#include <memory>
#include <string>

namespace devour::failover {

class AppleKeychainFailoverStateStore final
    : public IFailoverStateStore
    , public IFailoverStateMaintenance {
public:
    explicit AppleKeychainFailoverStateStore(
        std::string service,
        std::string accessGroup = {});
    ~AppleKeychainFailoverStateStore() override;

    AppleKeychainFailoverStateStore(
        const AppleKeychainFailoverStateStore&) = delete;
    AppleKeychainFailoverStateStore& operator=(
        const AppleKeychainFailoverStateStore&) = delete;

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
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::failover

#endif
