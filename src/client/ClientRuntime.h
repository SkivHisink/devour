#pragma once

#include <cstdint>
#include <string>

namespace devour::client {

class IClientClock {
public:
    [[nodiscard]] virtual std::int64_t unixSeconds() const noexcept = 0;
    virtual ~IClientClock() = default;
};

class SystemClientClock final : public IClientClock {
public:
    [[nodiscard]] std::int64_t unixSeconds() const noexcept override;
};

class IRequestIdGenerator {
public:
    [[nodiscard]] virtual std::string nextUuid() = 0;
    virtual ~IRequestIdGenerator() = default;
};

class OpenSslRequestIdGenerator final : public IRequestIdGenerator {
public:
    [[nodiscard]] std::string nextUuid() override;
};

} // namespace devour::client
