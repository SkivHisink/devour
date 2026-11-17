#pragma once

#ifdef _WIN32

#include "failover/FailoverControllerLease.h"

#include <filesystem>
#include <memory>

namespace devour::failover {

class WindowsFailoverControllerLease final
    : public IFailoverControllerLease {
public:
    explicit WindowsFailoverControllerLease(
        std::filesystem::path rootDirectory);
    ~WindowsFailoverControllerLease() override;

    WindowsFailoverControllerLease(
        const WindowsFailoverControllerLease&) = delete;
    WindowsFailoverControllerLease& operator=(
        const WindowsFailoverControllerLease&) = delete;

    [[nodiscard]] FailoverControllerLeaseStatus
    tryAcquire() noexcept override;

    [[nodiscard]] FailoverControllerLeaseStatus
    status() const noexcept override;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::failover

#endif
