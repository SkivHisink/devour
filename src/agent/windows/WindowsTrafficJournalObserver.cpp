#include "agent/windows/WindowsTrafficJournalObserver.h"

#ifdef _WIN32

#include "agent/windows/WindowsTrafficJournalEtw.h"
#include "agent/windows/WindowsTrafficJournalProcessor.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <mutex>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

using namespace std::chrono_literals;
constexpr auto PollInterval = 50ms;
constexpr auto AddressRefresh = 1s;
constexpr auto RetryInterval = 5s;
constexpr std::size_t QueueSlots = 1025U;
constexpr std::size_t EventsPerPoll = 256U;

struct OwnedProcess {
    const WindowsTrafficJournalOwnedProcess* registration{nullptr};
    HANDLE handle{nullptr};
    std::uint32_t pid{0U};
    std::uint64_t luid{0U};
    std::optional<WireGuardEndpoint> endpoint;
};

std::mutex OwnedProcessMutex;
std::array<OwnedProcess, 16U> OwnedProcesses;
std::atomic<std::uint32_t> XrayPid{0U};
std::mutex XraySourceMutex;
TrafficJournal* XrayJournal{nullptr};

void selectXraySource(TrafficJournal* const journal, const std::uint32_t pid) noexcept
{
    const std::scoped_lock lock(XraySourceMutex);
    XrayJournal = pid == 0U ? nullptr : journal;
    XrayPid.store(pid, std::memory_order_release);
}

void readOwnedProcesses(WindowsTrafficJournalSession& session, std::uint32_t& xrayPid)
{
    const std::scoped_lock lock(OwnedProcessMutex);
    session.ownProcessIds.push_back(GetCurrentProcessId());
    for (const auto& process : OwnedProcesses) {
        if (!process.handle || WaitForSingleObject(process.handle, 0U) != WAIT_TIMEOUT) continue;
        session.ownProcessIds.push_back(process.pid);
        if (process.luid == 0U || process.luid != session.interfaceLuid) continue;
        if (process.endpoint) session.underlayEndpoints.push_back(*process.endpoint);
        if (session.engine == ProtocolEngineKind::XrayReality) xrayPid = process.pid;
    }
}

std::vector<WireGuardIpAddress> readAddresses(const std::uint64_t luid)
{
    MIB_UNICASTIPADDRESS_TABLE* rows = nullptr;
    if (GetUnicastIpAddressTable(AF_UNSPEC, &rows) != NO_ERROR || !rows) return {};
    const std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(rows, FreeMibTable);
    std::vector<WireGuardIpAddress> addresses;
    for (ULONG index = 0U; index < rows->NumEntries; ++index) {
        const auto& row = rows->Table[index];
        if (row.InterfaceLuid.Value != luid || row.DadState != IpDadStatePreferred) continue;
        if (addresses.size() == 32U) return {};
        if (row.Address.si_family == AF_INET) {
            auto& address = addresses.emplace_back();
            address.family = WireGuardAddressFamily::Ipv4;
            std::memcpy(address.bytes.data(), &row.Address.Ipv4.sin_addr, 4U);
        } else if (row.Address.si_family == AF_INET6) {
            auto& address = addresses.emplace_back();
            address.family = WireGuardAddressFamily::Ipv6;
            std::memcpy(address.bytes.data(), &row.Address.Ipv6.sin6_addr, 16U);
        }
    }
    return addresses;
}

// ETW ProcessTrace invokes the sink from one consumer thread. A release
// publishes each slot to our worker; a full ring drops without locking.
class EventQueue final {
public:
    static void receive(void* const context, const WindowsTrafficJournalRawEvent& event) noexcept
    {
        auto& queue = *static_cast<EventQueue*>(context);
        const auto write = queue.write_.load(std::memory_order_relaxed);
        const auto next = (write + 1U) % QueueSlots;
        if (next == queue.read_.load(std::memory_order_acquire)) {
            queue.dropped_.fetch_add(1U, std::memory_order_relaxed);
            return;
        }
        queue.events_[write] = event;
        queue.write_.store(next, std::memory_order_release);
    }

    bool take(WindowsTrafficJournalRawEvent& event) noexcept
    {
        const auto read = read_.load(std::memory_order_relaxed);
        if (read == write_.load(std::memory_order_acquire)) return false;
        event = events_[read];
        read_.store((read + 1U) % QueueSlots, std::memory_order_release);
        return true;
    }

    void discard() noexcept
    {
        const auto read = read_.load(std::memory_order_relaxed);
        const auto write = write_.load(std::memory_order_acquire);
        dropped_.fetch_add((write + QueueSlots - read) % QueueSlots, std::memory_order_relaxed);
        read_.store(write, std::memory_order_release);
    }

    [[nodiscard]] std::uint64_t dropped() const noexcept { return dropped_.load(std::memory_order_relaxed); }

private:
    std::array<WindowsTrafficJournalRawEvent, QueueSlots> events_;
    std::atomic<std::size_t> read_{0U};
    std::atomic<std::size_t> write_{0U};
    std::atomic<std::uint64_t> dropped_{0U};
};

} // namespace

struct WindowsTrafficJournalObserver::State {
    State(TrafficJournal& journal, std::unique_ptr<IWindowsTrafficJournalEtw> etw,
          ObserveBinding binding, ObserveAccess access, ReadAddresses addresses, ReadEndpoint endpoint,
          const std::chrono::milliseconds consumerGrace)
        : journal(journal), etw(std::move(etw)), binding(std::move(binding)), access(std::move(access)),
          addresses(addresses ? std::move(addresses) : readAddresses), endpoint(std::move(endpoint)),
          consumerGrace(consumerGrace)
    {
        // Run even when the journal is off, once per service lifetime. An ETW
        // logger is never created until an opted-in primary has a native binding.
        (void)this->etw->cleanupStale();
    }

    void stopWorker() noexcept
    {
        journal.setEnabled(false);
        if (worker.joinable()) {
            worker.request_stop();
            worker.join();
        }
        owner.reset();
    }

    void touchConsumer()
    {
        std::scoped_lock lock(consumerMutex);
        consumerUntil = std::chrono::steady_clock::now() + consumerGrace;
        ++consumerGeneration;
        wake.notify_one();
    }

    void run(const std::stop_token stop, const WindowsTrafficJournalOwner recordingOwner) noexcept
    {
        // Bulk optional work stays at the priority of ordinary programs.
        (void)SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_LOWEST);
        std::unique_ptr<EventQueue> queue;
        std::unique_ptr<WindowsTrafficJournalProcessor> processor;
        bool tracing = false;
        auto retiredDrops = dropped.load(std::memory_order_relaxed);
        const auto stopSource = [&] {
            selectXraySource(nullptr, 0U);
            if (tracing) {
                etw->stop();
                retiredDrops += etw->dropped();
                tracing = false;
            }
            if (queue) {
                queue->discard();
                retiredDrops += queue->dropped();
                queue.reset();
            }
            processor.reset();
        };
        try {
            std::optional<WindowsTrafficJournalBinding> active;
            std::vector<WireGuardIpAddress> currentAddresses;
            std::optional<WireGuardEndpoint> currentEndpoint;
            auto nextAddressRead = std::chrono::steady_clock::time_point::min();
            auto nextPrune = std::chrono::steady_clock::time_point::min();
            auto retry = std::chrono::steady_clock::time_point::min();
            std::unique_lock waitLock(consumerMutex);
            while (!stop.stop_requested()) {
                const auto lease = consumerUntil;
                const auto generation = consumerGeneration;
                waitLock.unlock();
                if (std::chrono::steady_clock::now() >= lease) {
                    if (active) {
                        stopSource();
                        journal.clearPendingXray();
                        active.reset();
                        dropped.store(retiredDrops, std::memory_order_relaxed);
                    }
                    waitLock.lock();
                    wake.wait(waitLock, stop, [&] { return consumerGeneration != generation; });
                    continue;
                }
                const auto authority = access(recordingOwner);
                if (authority == WindowsTrafficJournalAccess::Other) {
                    journal.setEnabled(false);
                    break;
                }
                const auto observed = authority == WindowsTrafficJournalAccess::Owner
                    ? binding() : WindowsTrafficJournalBindingObservation{};
                const auto now = std::chrono::steady_clock::now();
                if (observed.busy) {
                    if (queue) queue->discard();
                    selectXraySource(nullptr, 0U);
                } else {
                    if (active != observed.binding) {
                        stopSource();
                        journal.clearPendingXray();
                        active = observed.binding;
                        currentAddresses.clear();
                        nextAddressRead = retry = now;
                    }
                    if (!active) {
                        journal.setState(TrafficJournalState::NotConnected);
                    } else if (active->engine == ProtocolEngineKind::XrayReality) {
                        WindowsTrafficJournalSession session{.engine = active->engine, .interfaceLuid = active->interfaceLuid};
                        std::uint32_t pid = 0U;
                        readOwnedProcesses(session, pid);
                        if (pid == 0U) {
                            selectXraySource(nullptr, 0U);
                            journal.setState(TrafficJournalState::Unavailable, "xray-process-unavailable");
                        } else {
                            journal.setState(TrafficJournalState::Recording);
                            selectXraySource(&journal, pid);
                        }
                    } else {
                        if (now >= nextAddressRead) {
                            currentAddresses = addresses(active->interfaceLuid);
                            currentEndpoint = endpoint ? endpoint(*active) : std::nullopt;
                            nextAddressRead = now + AddressRefresh;
                        }
                        if (currentAddresses.empty()) {
                            stopSource();
                            journal.setState(TrafficJournalState::Unavailable, "tunnel-addresses-unavailable");
                        } else {
                            if (tracing) {
                                if (const auto error = etw->failure(); error != 0U) {
                                    stopSource();
                                    retry = now + RetryInterval;
                                    journal.setState(TrafficJournalState::Unavailable, "etw-consumer-" + std::to_string(error));
                                }
                            }
                            if (!tracing && now >= retry) {
                                if (!queue) queue = std::make_unique_for_overwrite<EventQueue>();
                                const auto error = etw->start(EventQueue::receive, queue.get());
                                tracing = error == 0U;
                                if (tracing) {
                                    processor = std::make_unique<WindowsTrafficJournalProcessor>();
                                    journal.setState(TrafficJournalState::Recording);
                                } else {
                                    retiredDrops += etw->dropped();
                                    stopSource();
                                    retry = now + RetryInterval;
                                    journal.setState(TrafficJournalState::Unavailable, "etw-start-" + std::to_string(error));
                                }
                            }
                            if (tracing) {
                                WindowsTrafficJournalSession session{.engine = active->engine,
                                    .interfaceLuid = active->interfaceLuid, .tunnelAddresses = currentAddresses};
                                if (currentEndpoint) session.underlayEndpoints.push_back(*currentEndpoint);
                                std::uint32_t unused = 0U;
                                readOwnedProcesses(session, unused);
                                WindowsTrafficJournalRawEvent raw;
                                for (std::size_t count = 0U; count < EventsPerPoll && !stop.stop_requested() &&
                                        queue->take(raw); ++count) {
                                    if (auto event = decodeWindowsTrafficJournalEtw(raw)) {
                                        if (auto entry = processor->observe(*event, session)) journal.record(std::move(*entry));
                                    }
                                }
                                processor->expire(trafficJournalNowMilliseconds());
                            }
                        }
                    }
                }
                if (now >= nextPrune) {
                    journal.prune(trafficJournalNowMilliseconds());
                    nextPrune = now + 1s;
                }
                dropped.store(retiredDrops + (queue ? queue->dropped() : 0U) + (tracing ? etw->dropped() : 0U),
                    std::memory_order_relaxed);
                // Disconnected consumers need no worker poll. The next
                // snapshot renews the lease and wakes binding discovery.
                const auto nextPoll = tracing || observed.busy ? now + PollInterval :
                    active ? now + AddressRefresh : lease;
                waitLock.lock();
                wake.wait_until(waitLock, stop, (std::min)(lease, nextPoll),
                    [&] { return consumerGeneration != generation; });
            }
        } catch (...) {
            stopSource();
            journal.clear();
            journal.setState(TrafficJournalState::Unavailable, "journal-worker-failed");
        }
        stopSource();
        dropped.store(retiredDrops, std::memory_order_relaxed);
    }

    TrafficJournal& journal;
    const std::unique_ptr<IWindowsTrafficJournalEtw> etw;
    const ObserveBinding binding;
    const ObserveAccess access;
    const ReadAddresses addresses;
    const ReadEndpoint endpoint;
    std::mutex commandMutex;
    std::mutex consumerMutex;
    std::condition_variable_any wake;
    const std::chrono::milliseconds consumerGrace;
    std::chrono::steady_clock::time_point consumerUntil{};
    std::uint64_t consumerGeneration{};
    std::optional<WindowsTrafficJournalOwner> owner;
    std::jthread worker;
    std::atomic<std::uint64_t> dropped{0U};
    bool closed{false};
};

WindowsTrafficJournalObserver::WindowsTrafficJournalObserver(TrafficJournal& journal,
    std::unique_ptr<IWindowsTrafficJournalEtw> etw, ObserveBinding binding, ObserveAccess access,
    ReadAddresses addresses, ReadEndpoint endpoint, const std::chrono::milliseconds consumerGrace)
    : state_(std::make_unique<State>(journal, std::move(etw), std::move(binding), std::move(access),
          std::move(addresses), std::move(endpoint), consumerGrace))
{
}

WindowsTrafficJournalObserver::~WindowsTrafficJournalObserver() { shutdown(); }

std::optional<TrafficJournalSnapshot> WindowsTrafficJournalObserver::query(
    const TrafficJournalQuery& query, const WindowsTrafficJournalOwner& owner)
{
    const std::scoped_lock lock(state_->commandMutex);
    if (state_->closed || state_->access(owner) == WindowsTrafficJournalAccess::Other) return std::nullopt;
    if (state_->owner && *state_->owner != owner) state_->stopWorker();
    if (query.setEnabled == false) state_->stopWorker();
    if (query.setEnabled == true && !state_->journal.enabled()) {
        state_->stopWorker();
        state_->journal.setEnabled(true);
        state_->owner = owner;
        state_->touchConsumer();
        try {
            state_->worker = std::jthread([this, owner](const std::stop_token stop) { state_->run(stop, owner); });
        } catch (...) {
            state_->journal.setState(TrafficJournalState::Unavailable, "journal-worker-start-failed");
        }
    }
    // Access can change during startup or while a thread joins.
    if (state_->access(owner) == WindowsTrafficJournalAccess::Other) return std::nullopt;
    if (state_->owner) state_->touchConsumer();
    return state_->journal.snapshot(query.since, trafficJournalNowMilliseconds());
}

void WindowsTrafficJournalObserver::shutdown() noexcept
{
    const std::scoped_lock lock(state_->commandMutex);
    state_->closed = true;
    state_->stopWorker();
}

std::uint64_t WindowsTrafficJournalObserver::dropped() const noexcept
{
    return state_->dropped.load(std::memory_order_relaxed);
}

void WindowsTrafficJournalOwnedProcess::attach(const std::uint32_t pid, const std::uint64_t expectedCreationTime) noexcept
{
    reset();
    const auto handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!handle) return;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (expectedCreationTime != 0U && (!GetProcessTimes(handle, &created, &exited, &kernel, &user) ||
        ((static_cast<std::uint64_t>(created.dwHighDateTime) << 32U) | created.dwLowDateTime) != expectedCreationTime)) {
        CloseHandle(handle);
        return;
    }
    const std::scoped_lock lock(OwnedProcessMutex);
    const auto free = std::ranges::find(OwnedProcesses, nullptr, &OwnedProcess::registration);
    if (free == OwnedProcesses.end()) CloseHandle(handle);
    else *free = {.registration = this, .handle = handle, .pid = pid};
}

void WindowsTrafficJournalOwnedProcess::bindInterface(const std::uint64_t luid) noexcept
{
    const std::scoped_lock lock(OwnedProcessMutex);
    if (const auto process = std::ranges::find(OwnedProcesses, this, &OwnedProcess::registration);
        process != OwnedProcesses.end()) process->luid = luid;
}

void WindowsTrafficJournalOwnedProcess::bindEndpoint(WireGuardEndpoint endpoint) noexcept
{
    const std::scoped_lock lock(OwnedProcessMutex);
    if (const auto process = std::ranges::find(OwnedProcesses, this, &OwnedProcess::registration);
        process != OwnedProcesses.end()) process->endpoint = endpoint;
}

void WindowsTrafficJournalOwnedProcess::reset() noexcept
{
    const std::scoped_lock lock(OwnedProcessMutex);
    if (const auto process = std::ranges::find(OwnedProcesses, this, &OwnedProcess::registration);
        process != OwnedProcesses.end()) {
        CloseHandle(process->handle);
        *process = {};
    }
}

void observeWindowsXrayTrafficJournalLine(const std::uint32_t pid, const std::string_view line) noexcept
{
    if (pid == 0U || pid != XrayPid.load(std::memory_order_acquire)) return;
    const std::scoped_lock lock(XraySourceMutex, OwnedProcessMutex);
    const auto process = std::ranges::find(OwnedProcesses, pid, &OwnedProcess::pid);
    if (XrayJournal && pid == XrayPid.load(std::memory_order_relaxed) &&
        process != OwnedProcesses.end() && process->luid != 0U) {
        try { XrayJournal->observeXrayLine(line, trafficJournalNowMilliseconds()); } catch (...) {}
    }
}

} // namespace devour::agent

#endif
