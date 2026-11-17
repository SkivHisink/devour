#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace devour::profile {

inline void secureWipe(
    const std::span<std::uint8_t> bytes) noexcept
{
    volatile std::uint8_t* cursor = bytes.data();
    for (std::size_t index = 0; index < bytes.size(); ++index) {
        cursor[index] = 0U;
    }
}

class SecretBytes {
public:
    SecretBytes() = default;

    explicit SecretBytes(std::vector<std::uint8_t> bytes)
        : bytes_(std::move(bytes))
    {
    }

    SecretBytes(const SecretBytes&) = delete;
    SecretBytes& operator=(const SecretBytes&) = delete;

    SecretBytes(SecretBytes&& other) noexcept
        : bytes_(std::move(other.bytes_))
    {
    }

    SecretBytes& operator=(SecretBytes&& other) noexcept
    {
        if (this != &other) {
            wipe();
            bytes_ = std::move(other.bytes_);
        }
        return *this;
    }

    ~SecretBytes()
    {
        wipe();
    }

    [[nodiscard]] std::span<const std::uint8_t> bytes() const noexcept
    {
        return bytes_;
    }

    [[nodiscard]] std::size_t size() const noexcept
    {
        return bytes_.size();
    }

private:
    void wipe() noexcept
    {
        secureWipe(bytes_);
        bytes_.clear();
    }

    std::vector<std::uint8_t> bytes_;
};

} // namespace devour::profile
