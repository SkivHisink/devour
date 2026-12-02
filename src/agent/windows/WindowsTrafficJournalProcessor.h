#pragma once

#ifdef _WIN32

#include "agent/ProtocolDescriptor.h"
#include "agent/TrafficJournal.h"
#include "agent/windows/WindowsTrafficJournalEtw.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace devour::agent {

using WindowsTrafficJournalEndpoint = WireGuardEndpoint;

struct WindowsTrafficJournalSession {
    ProtocolEngineKind engine{ProtocolEngineKind::WireGuard};
    std::uint64_t interfaceLuid{0U};
    std::vector<WireGuardIpAddress> tunnelAddresses;
    std::vector<WindowsTrafficJournalEndpoint> underlayEndpoints;
    std::vector<std::uint32_t> ownProcessIds;

    [[nodiscard]] bool operator==(const WindowsTrafficJournalSession&) const noexcept = default;
};

inline constexpr std::size_t MaximumWindowsJournalUdpFlows = 4096U;
inline constexpr std::size_t MaximumWindowsJournalDnsAnswers = 2048U;
inline constexpr std::size_t MaximumWindowsJournalApps = 256U;
inline constexpr std::int64_t WindowsJournalUdpIdleMilliseconds = 60'000;
inline constexpr std::int64_t WindowsJournalDnsCacheMilliseconds = 120'000;
inline constexpr std::int64_t WindowsJournalAppCacheMilliseconds = 120'000;

struct WindowsTrafficJournalProcess {
    std::uint64_t creationTime100ns{0U};
    std::string imageName;
};

// Inspect the current PID and fetch the basename only if its creation time
// differs from the cached identity. A matching identity keeps the cached name.
using WindowsTrafficJournalProcessLookup = std::function<
    std::optional<WindowsTrafficJournalProcess>(std::uint32_t, std::uint64_t)>;

struct WindowsTrafficJournalProcessorStats {
    std::size_t udpFlows{0U};
    std::size_t dnsAnswers{0U};
    std::size_t apps{0U};
    std::uint64_t suppressedUdpDatagrams{0U};
    std::uint64_t udpEvictions{0U};
    std::uint64_t dnsEvictions{0U};
    std::uint64_t appEvictions{0U};
};

// One worker owns this processor for an active collection session. The input
// is normalized ETW metadata and no native ETW callback runs this code.
class WindowsTrafficJournalProcessor final {
public:
    explicit WindowsTrafficJournalProcessor(WindowsTrafficJournalProcessLookup processLookup = {});
    ~WindowsTrafficJournalProcessor();

    [[nodiscard]] std::optional<TrafficJournalEntry> observe(
        const WindowsTrafficJournalEvent& event, const WindowsTrafficJournalSession& session);
    void expire(std::int64_t unixMilliseconds);
    [[nodiscard]] WindowsTrafficJournalProcessorStats stats() const noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace devour::agent

#endif
