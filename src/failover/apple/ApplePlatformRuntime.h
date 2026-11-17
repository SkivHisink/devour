#pragma once

#if defined(__APPLE__)

#include "failover/FailoverControllerLease.h"
#include "failover/FailoverStateStore.h"
#include "failover/NetworkScope.h"

#include <filesystem>
#include <memory>
#include <optional>

namespace devour::failover::apple_runtime {

class AppleFailoverControllerLease final
    : public IFailoverControllerLease {
public:
    explicit AppleFailoverControllerLease(
        std::filesystem::path rootDirectory);
    ~AppleFailoverControllerLease() override;

    AppleFailoverControllerLease(
        const AppleFailoverControllerLease&) = delete;
    AppleFailoverControllerLease& operator=(
        const AppleFailoverControllerLease&) = delete;

    [[nodiscard]] FailoverControllerLeaseStatus
    tryAcquire() noexcept override;
    [[nodiscard]] FailoverControllerLeaseStatus
    status() const noexcept override;

private:
    std::filesystem::path rootDirectory_;
    int descriptor_{-1};
    FailoverControllerLeaseStatus status_{
        FailoverControllerLeaseStatus::Failure};
};

class AppleNetworkRuntime final {
public:
    AppleNetworkRuntime();
    ~AppleNetworkRuntime();

    AppleNetworkRuntime(const AppleNetworkRuntime&) = delete;
    AppleNetworkRuntime& operator=(const AppleNetworkRuntime&) = delete;

    [[nodiscard]] bool healthy() const noexcept;
    [[nodiscard]] NetworkScopeResult currentScope() noexcept;
    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept;

private:
    class Impl;
    std::shared_ptr<Impl> impl_;
};

class AppleNetworkScopeProvider final : public INetworkScopeProvider {
public:
    explicit AppleNetworkScopeProvider(
        std::shared_ptr<AppleNetworkRuntime> runtime);
    [[nodiscard]] NetworkScopeResult currentScope() override;

private:
    std::shared_ptr<AppleNetworkRuntime> runtime_;
};

class AppleNetworkChangeMonitor final : public INetworkChangeMonitor {
public:
    explicit AppleNetworkChangeMonitor(
        std::shared_ptr<AppleNetworkRuntime> runtime);
    [[nodiscard]] bool healthy() const noexcept override;
    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept override;

private:
    std::shared_ptr<AppleNetworkRuntime> runtime_;
};

class AppleFailoverSessionTimeSource final
    : public IFailoverSessionTimeSource {
public:
    AppleFailoverSessionTimeSource() noexcept;
    [[nodiscard]] std::optional<FailoverSessionTimePoint>
    sample() const noexcept override;

private:
    std::string sessionAnchorId_;
};

} // namespace devour::failover::apple_runtime

#endif
