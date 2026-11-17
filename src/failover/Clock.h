#pragma once

#include <chrono>

namespace devour::failover {

using MonotonicTimePoint = std::chrono::steady_clock::time_point;

class IClock {
public:
    [[nodiscard]] virtual MonotonicTimePoint now() const = 0;
    virtual ~IClock() = default;
};

class SteadyClock final : public IClock {
public:
    [[nodiscard]] MonotonicTimePoint now() const override
    {
        return std::chrono::steady_clock::now();
    }
};

} // namespace devour::failover

