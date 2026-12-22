#pragma once

#include <cstdint>
#include <utility>

namespace devour::agent {

// Keep older guarded records byte-for-byte compatible. The high phase bit
// records that this plan was admitted without an output reject.
inline constexpr std::uint8_t LinuxRuntimeJournalNoKillSwitch = 0x80U;

// The privileged backend calls its adapters synchronously. Connect passes
// the owner's admitted preference. Startup cleanup prohibits creating a new
// guard, even when its journal describes an older guarded connection.
class LinuxConnectProtection final {
public:
    explicit LinuxConnectProtection(bool requested) noexcept : previous_(std::exchange(requested_, requested)) {}
    ~LinuxConnectProtection() { requested_ = previous_; }
    LinuxConnectProtection(const LinuxConnectProtection&) = delete;
    LinuxConnectProtection& operator=(const LinuxConnectProtection&) = delete;

    [[nodiscard]] static bool requested() noexcept { return requested_; }

private:
    inline static thread_local bool requested_{true};
    bool previous_;
};

} // namespace devour::agent
