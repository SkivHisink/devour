#pragma once

namespace devour::agent {

enum class LinuxStartupRestartReservation { Reserved, AlreadyUsed, Unavailable };

// A replacement must observe both the spent budget and its predecessor's
// failure. If storage cannot prove either, keep serving Failed on this owner.
template <typename RecordFailure>
[[nodiscard]] bool confirmLinuxStartupRecoveryRestart(
    const LinuxStartupRestartReservation reservation, const RecordFailure& recordFailure) noexcept
{
    return reservation == LinuxStartupRestartReservation::Reserved && recordFailure();
}

} // namespace devour::agent
