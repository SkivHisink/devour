#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/linux/LinuxAgentIpcContract.h"

#include <algorithm>
#include <cstdlib>
#include <thread>

namespace devour::agent {

// The caller supplies storage that lasts until process exit. The watchdog
// can still enforce the deadline once normal shutdown starts joining threads.
inline void armLinuxOwnerProcessExit(const LinuxAgentClock::time_point deadline,
    const std::atomic<int>& processExitCode)
{
    std::thread([deadline, &processExitCode] {
        std::this_thread::sleep_until(deadline);
        std::_Exit(processExitCode.load(std::memory_order_acquire));
    }).detach();
}

// The Linux owner-release Disconnect fences the single native session and
// returns the cleanup snapshot taken while processing its acknowledgement.
inline bool confirmLinuxOwnerRelease(ILocalAgentClient& client, const std::string& operationId,
    const LinuxAgentClock::time_point deadline)
{
    struct RestoreDeadline {
        LinuxAgentClock::time_point previous;
        ~RestoreDeadline() { linuxOwnerReleaseDeadline = previous; }
    } restore{linuxOwnerReleaseDeadline};
    linuxOwnerReleaseDeadline = deadline;

    const auto clean = [](const LocalAgentSessionResult& result) {
        return result.succeeded() && result.adapterErrorCode.empty() &&
            result.state == LocalAgentConnectionState::Disconnected && !result.selection;
    };
    const auto disconnect = std::string(LinuxOwnerDisconnectKeyPrefix) + operationId;
    while (LinuxAgentClock::now() < deadline) {
        if (clean(client.disconnectSession(disconnect)) && LinuxAgentClock::now() < deadline)
            return true;
        std::this_thread::sleep_until((std::min)(deadline,
            LinuxAgentClock::now() + std::chrono::milliseconds(250)));
    }
    return false;
}

} // namespace devour::agent
