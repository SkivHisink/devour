#pragma once

#ifdef _WIN32

#include "failover/FailoverStateStore.h"

namespace devour::failover {

class WindowsFailoverSessionTimeSource final
    : public IFailoverSessionTimeSource {
public:
    [[nodiscard]] std::optional<FailoverSessionTimePoint>
    sample() const noexcept override;
};

} // namespace devour::failover

#endif
