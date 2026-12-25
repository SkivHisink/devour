#include "agent/windows/WindowsTrafficJournalObserver.h"
#include "agent/windows/WindowsTrafficJournalEtw.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <mutex>
#include <thread>

namespace {

using namespace devour::agent;
using namespace std::chrono_literals;

void require(bool condition, const char* description)
{
    if (condition) return;
    std::cerr << description << '\n';
    std::exit(1);
}

template<class Predicate>
void waitFor(Predicate predicate, const char* description)
{
    const auto deadline = std::chrono::steady_clock::now() + 10s;
    while (!predicate()) {
        require(std::chrono::steady_clock::now() < deadline, description);
        std::this_thread::sleep_for(10ms);
    }
}

class FakeEtw final : public IWindowsTrafficJournalEtw {
public:
    std::uint32_t cleanupStale() noexcept override { ++cleanups; return 0U; }

    std::uint32_t start(WindowsTrafficJournalEtwSink sink, void* context) noexcept override
    {
        const std::scoped_lock lock(mutex_);
        ++starts;
        if (startError != 0U) return startError.load();
        sink_ = sink;
        context_ = context;
        return 0U;
    }

    void stop() noexcept override
    {
        const std::scoped_lock lock(mutex_);
        ++stops;
        sink_ = nullptr;
    }

    std::uint32_t failure() const noexcept override { return 0U; }
    std::uint64_t dropped() const noexcept override { return 0U; }

    void sendTunnelConnect()
    {
        const std::scoped_lock lock(mutex_);
        require(sink_ != nullptr, "detached ETW callback");
        WindowsTrafficJournalRawEvent event;
        event.kind = WindowsTrafficJournalEtwKind::TcpV4;
        event.unixMilliseconds = trafficJournalNowMilliseconds();
        const std::array<std::uint8_t, 44U> payload{
            0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U, // PID and size
            203U, 0U, 113U, 7U, 10U, 42U, 0U, 2U,
            0x01U, 0xbbU, 0xc0U, 0x01U};
        event.size = static_cast<std::uint16_t>(payload.size());
        std::ranges::copy(payload, event.payload.begin());
        sink_(context_, event);
    }

    void flood()
    {
        const std::scoped_lock lock(mutex_);
        require(sink_ != nullptr, "detached ETW callback");
        WindowsTrafficJournalRawEvent event;
        event.kind = WindowsTrafficJournalEtwKind::TcpV4;
        for (unsigned index = 0U; index < 100000U; ++index) sink_(context_, event);
    }

    std::atomic<unsigned> cleanups{0U};
    std::atomic<unsigned> starts{0U};
    std::atomic<unsigned> stops{0U};
    std::atomic<std::uint32_t> startError{0U};

private:
    std::mutex mutex_;
    WindowsTrafficJournalEtwSink sink_{nullptr};
    void* context_{nullptr};
};

} // namespace

int main()
{
    TrafficJournal journal;
    auto api = std::make_unique<FakeEtw>();
    auto& etw = *api;
    std::atomic<unsigned> engine{0U};
    std::atomic<unsigned> idleObservations{0U};
    std::atomic<bool> newOwner{false};
    WindowsTrafficJournalOwner first{.principal = {1U}, .epoch = 1U};
    WindowsTrafficJournalOwner second{.principal = {2U}, .epoch = 1U};
    WindowsTrafficJournalObserver observer(journal, std::move(api), [&] {
        const auto active = engine.load();
        if (active == 0U) return WindowsTrafficJournalBindingObservation{};
        return WindowsTrafficJournalBindingObservation{.binding = WindowsTrafficJournalBinding{
            .engine = active == 1U ? ProtocolEngineKind::WireGuard : ProtocolEngineKind::XrayReality,
            .generation = active, .interfaceLuid = 50U}};
    }, [&](const auto& requester) {
        if ((newOwner ? second : first) != requester) return WindowsTrafficJournalAccess::Other;
        if (engine == 0U) { ++idleObservations; return WindowsTrafficJournalAccess::Idle; }
        return WindowsTrafficJournalAccess::Owner;
    }, [](std::uint64_t luid) {
        require(luid == 50U, "address lookup used a non-owned LUID");
        return std::vector<WireGuardIpAddress>{{.family = WireGuardAddressFamily::Ipv4, .bytes = {10U, 42U, 0U, 2U}}};
    }, {}, 3s);
    const auto state = [&](TrafficJournalState expected) {
        const auto snapshot = observer.query({}, first);
        return snapshot && snapshot->state == expected;
    };

    require(etw.cleanups == 1U && etw.starts == 0U && state(TrafficJournalState::Off), "off must only clean stale state");
    require(!observer.query({.setEnabled = true}, second), "other owner enabled the journal");
    require(observer.query({.setEnabled = true}, first).has_value(), "owner could not opt in before connection");
    require(state(TrafficJournalState::NotConnected) && etw.starts == 0U, "idle opt-in started ETW");
    const auto idleBefore = idleObservations.load();
    std::this_thread::sleep_for(350ms);
    require(idleObservations.load() <= idleBefore + 2U, "disconnected worker kept polling without another query");
    engine = 1U;
    waitFor([&] { return state(TrafficJournalState::Recording); }, "active WireGuard did not start ETW");
    require(etw.starts == 1U, "repeated polls created additional sessions");
    etw.sendTunnelConnect();
    waitFor([&] {
        const auto rows = observer.query({}, first)->entries;
        return rows.size() == 1U && rows.front().engine == "wireguard" && rows.front().rule == "tunnel" &&
            rows.front().outbound == "proxy" && rows.front().destination == "203.0.113.7:443";
    }, "synthetic TCP connect did not reach the owner journal");
    const auto floodStart = std::chrono::steady_clock::now();
    etw.flood();
    const std::chrono::duration<double> floodTime = std::chrono::steady_clock::now() - floodStart;
    waitFor([&] { return observer.dropped() > 0U; }, "bounded callback queue did not count dropped events");
    const auto dropped = observer.dropped();

    require(observer.query({}, first)->entries.size() == 1U, "owner row missing");
    engine = 0U;
    waitFor([&] { return state(TrafficJournalState::NotConnected) && etw.stops == 1U; }, "disconnect left ETW running");
    engine = 1U;
    waitFor([&] { return state(TrafficJournalState::Recording) && etw.starts == 2U; }, "reconnect did not restore ETW");
    engine = 2U;
    waitFor([&] { return state(TrafficJournalState::Unavailable) && etw.stops == 2U; }, "Xray kept ETW active");
    require(etw.starts == 2U, "Xray unexpectedly restarted ETW");
    engine = 0U;
    waitFor([&] { return state(TrafficJournalState::NotConnected); }, "disconnect left a source active");

    newOwner = true;
    require(!observer.query({}, first), "old owner received a snapshot after handoff");
    const auto handoff = observer.query({}, second);
    require(handoff && !handoff->enabled && handoff->entries.empty(), "new owner inherited private rows");
    etw.startError = 5U;
    engine = 1U;
    require(observer.query({.setEnabled = true}, second).has_value(), "new owner could not opt in");
    waitFor([&] {
        const auto snapshot = observer.query({}, second);
        return snapshot && snapshot->state == TrafficJournalState::Unavailable && snapshot->error == "etw-start-5";
    }, "ETW start failure did not reach the owner");
    const auto off = observer.query({.setEnabled = false}, second);
    require(off && !off->enabled && off->entries.empty(), "off did not clear the journal");

    etw.startError = 0U;
    require(observer.query({.setEnabled = true}, second).has_value(), "worker could not start again");
    waitFor([&] {
        const auto snapshot = observer.query({}, second);
        return snapshot && snapshot->state == TrafficJournalState::Recording;
    }, "ETW could not recover on re-enable");
    const auto disabled = observer.query({.setEnabled = false}, second);
    require(disabled && disabled->state == TrafficJournalState::Off && etw.stops == 3U,
        "disable returned before stopping the active trace");
    require(observer.query({.setEnabled = true}, second).has_value(), "service-stop fixture could not start ETW");
    waitFor([&] {
        const auto snapshot = observer.query({}, second);
        return snapshot && snapshot->state == TrafficJournalState::Recording;
    }, "service-stop fixture did not become active");
    waitFor([&] { return etw.stops == 4U; }, "ETW kept running after the consumer stopped querying");
    require(observer.query({}, second)->enabled, "consumer expiry lost the owner's opt-in");
    waitFor([&] { return etw.starts >= 6U; }, "reopening the journal did not restart ETW");
    observer.shutdown();
    require(etw.stops == 5U && !observer.query({}, second), "service stop left ETW running");
    std::cout << "100000 synthetic callback records in " << floodTime.count() << " s, "
              << dropped << " drops observed under overload\n";
}
