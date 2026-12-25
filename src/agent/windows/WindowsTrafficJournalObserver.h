#pragma once

#ifdef _WIN32

#include "agent/ProtocolDescriptor.h"
#include "agent/TrafficJournal.h"
#include "agent/WireGuardConfiguration.h"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string_view>

namespace devour::agent {

class IWindowsTrafficJournalEtw;

struct WindowsTrafficJournalBinding {
    ProtocolEngineKind engine{ProtocolEngineKind::WireGuard};
    std::uint64_t generation{0U};
    std::uint64_t interfaceLuid{0U};
    [[nodiscard]] bool operator==(const WindowsTrafficJournalBinding&) const noexcept = default;
};

struct WindowsTrafficJournalOwner {
    std::array<std::uint8_t, 32U> principal;
    std::uint64_t epoch;
    [[nodiscard]] bool operator==(const WindowsTrafficJournalOwner&) const noexcept = default;
};

enum class WindowsTrafficJournalAccess { Idle, Owner, Other };

// A missing binding means disconnected. A competing native operation leaves
// the binding unknown and suspends attribution until it can be checked again.
struct WindowsTrafficJournalBindingObservation {
    std::optional<WindowsTrafficJournalBinding> binding;
    bool busy{false};
};

class WindowsTrafficJournalObserver final {
public:
    using ObserveBinding = std::function<WindowsTrafficJournalBindingObservation()>;
    using ObserveAccess = std::function<WindowsTrafficJournalAccess(const WindowsTrafficJournalOwner&)>;
    using ReadAddresses = std::function<std::vector<WireGuardIpAddress>(std::uint64_t)>;
    using ReadEndpoint = std::function<std::optional<WireGuardEndpoint>(const WindowsTrafficJournalBinding&)>;

    WindowsTrafficJournalObserver(TrafficJournal&, std::unique_ptr<IWindowsTrafficJournalEtw>,
                                  ObserveBinding, ObserveAccess, ReadAddresses = {}, ReadEndpoint = {},
                                  std::chrono::milliseconds consumerGrace = TrafficJournalConsumerGrace);
    ~WindowsTrafficJournalObserver();

    [[nodiscard]] std::optional<TrafficJournalSnapshot> query(
        const TrafficJournalQuery&, const WindowsTrafficJournalOwner&);
    void shutdown() noexcept;
    [[nodiscard]] std::uint64_t dropped() const noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

// Only the trusted native engine launchers register held process identities.
// Entries disappear on exit or explicit retirement, even if the PID is reused.
class WindowsTrafficJournalOwnedProcess final {
public:
    WindowsTrafficJournalOwnedProcess() = default;
    ~WindowsTrafficJournalOwnedProcess() { reset(); }
    WindowsTrafficJournalOwnedProcess(const WindowsTrafficJournalOwnedProcess&) = delete;
    WindowsTrafficJournalOwnedProcess& operator=(const WindowsTrafficJournalOwnedProcess&) = delete;

    void attach(std::uint32_t pid, std::uint64_t expectedCreationTime = 0U) noexcept;
    void bindInterface(std::uint64_t luid) noexcept;
    void bindEndpoint(WireGuardEndpoint endpoint) noexcept;
    void reset() noexcept;
};

void observeWindowsXrayTrafficJournalLine(std::uint32_t pid, std::string_view line) noexcept;

} // namespace devour::agent

#endif
