#pragma once

namespace devour::failover {

enum class FailoverControllerLeaseStatus {
    Acquired,
    Contended,
    Failure,
};

class IFailoverControllerLease {
public:
    [[nodiscard]] virtual FailoverControllerLeaseStatus
    tryAcquire() noexcept = 0;

    [[nodiscard]] virtual FailoverControllerLeaseStatus
    status() const noexcept = 0;

    virtual ~IFailoverControllerLease() = default;
};

} // namespace devour::failover
