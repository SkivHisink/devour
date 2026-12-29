#pragma once

#if defined(__linux__) && !defined(__ANDROID__)

#include "failover/FailoverControllerLease.h"
#include "failover/FailoverStateStore.h"
#include "failover/NetworkScope.h"

#include <chrono>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>

namespace devour::failover::linux_runtime {

class LinuxFailoverControllerLease final
    : public IFailoverControllerLease {
public:
    explicit LinuxFailoverControllerLease(
        std::filesystem::path rootDirectory);
    ~LinuxFailoverControllerLease() override;

    LinuxFailoverControllerLease(
        const LinuxFailoverControllerLease&) = delete;
    LinuxFailoverControllerLease& operator=(
        const LinuxFailoverControllerLease&) = delete;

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

// Reads the kernel's IPv4/IPv6 default-route view and publishes only a SHA-256
// scope id. Interface names, gateways, addresses and other raw network
// identity never leave this platform object or reach persistent state.
class LinuxNetworkRuntime final {
public:
    using SuspendTimeSource = std::function<std::optional<std::chrono::milliseconds>()>;
    using RouteScopeSource = std::function<NetworkScopeResult()>;
    explicit LinuxNetworkRuntime(SuspendTimeSource suspendTime = {}, RouteScopeSource routeScope = {});
    ~LinuxNetworkRuntime();

    LinuxNetworkRuntime(const LinuxNetworkRuntime&) = delete;
    LinuxNetworkRuntime& operator=(const LinuxNetworkRuntime&) = delete;

    [[nodiscard]] bool healthy() const noexcept;
    [[nodiscard]] NetworkScopeResult currentScope() noexcept;
    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept;

private:
    class Impl;
    std::shared_ptr<Impl> impl_;
};

class LinuxNetworkScopeProvider final : public INetworkScopeProvider {
public:
    explicit LinuxNetworkScopeProvider(
        std::shared_ptr<LinuxNetworkRuntime> runtime);
    [[nodiscard]] NetworkScopeResult currentScope() override;

private:
    std::shared_ptr<LinuxNetworkRuntime> runtime_;
};

class LinuxNetworkChangeMonitor final : public INetworkChangeMonitor {
public:
    explicit LinuxNetworkChangeMonitor(
        std::shared_ptr<LinuxNetworkRuntime> runtime);
    [[nodiscard]] bool healthy() const noexcept override;
    [[nodiscard]] NetworkChangeEvents consumeEvents() noexcept override;

private:
    std::shared_ptr<LinuxNetworkRuntime> runtime_;
};

class LinuxFailoverSessionTimeSource final
    : public IFailoverSessionTimeSource {
public:
    LinuxFailoverSessionTimeSource() noexcept;
    [[nodiscard]] std::optional<FailoverSessionTimePoint>
    sample() const noexcept override;

private:
    std::string sessionAnchorId_;
};

} // namespace devour::failover::linux_runtime

#endif
