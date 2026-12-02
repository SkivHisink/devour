#include "agent/linux/LinuxTrafficJournal.h"

#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <thread>

namespace devour::agent {
namespace {

using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

std::int64_t monotonicMilliseconds()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
}

struct Datagram {
    std::array<std::uint8_t, LinuxJournalDatagramBytes> bytes;
    std::size_t size{0U};
    std::int64_t unixMs{0};
    std::int64_t monotonicMs{0};
};

// A single reader owns the producer cursor and a single worker owns the
// consumer cursor. A full ring drops the newly received datagram.
struct Queue {
    std::array<Datagram, LinuxJournalQueueCapacity + 1U> slots;
    std::atomic_size_t head{0U};
    std::atomic_size_t tail{0U};

    static std::size_t next(const std::size_t cursor) noexcept
    {
        return (cursor + 1U) % (LinuxJournalQueueCapacity + 1U);
    }
};

} // namespace

struct LinuxJournalObserver::State {
    TrafficJournal& journal;
    Nft nft;
    std::unique_ptr<ILinuxJournalSource> source;
    std::unique_ptr<ILinuxJournalApps> apps;
    std::optional<LinuxJournalSession> desired;
    Clock::time_point nextCleanup{};
    bool cleanupNeeded{true};
    bool sourceOpen{false};
    std::unique_ptr<Queue> queue;
    std::mutex sleepMutex;
    std::condition_variable wake;
    std::thread reader;
    std::thread worker;
    std::atomic_bool stopping{false};
    std::atomic_int failure{0};
    std::atomic_uint64_t queueDrops{0U};
    std::atomic_uint64_t readerLossNotices{0U};
    std::atomic_uint64_t rejectedMessages{0U};
    std::atomic_uint64_t sequenceGaps{0U};

    State(TrafficJournal& value, Nft runner, std::unique_ptr<ILinuxJournalSource> native,
          std::unique_ptr<ILinuxJournalApps> lookup)
        : journal(value), nft(std::move(runner)), source(std::move(native)), apps(std::move(lookup)) {}

    std::string cleanup()
    {
        if (!cleanupNeeded) return {};
        nextCleanup = Clock::now() + 1s;
        auto error = nft ? nft(std::nullopt) : "nftables unavailable";
        cleanupNeeded = !error.empty();
        return error;
    }

    void pause(const std::chrono::milliseconds interval)
    {
        std::unique_lock lock(sleepMutex);
        wake.wait_for(lock, interval, [&] { return stopping.load(); });
    }

    void receive()
    {
        Datagram scratch;
        while (!stopping.load()) {
            for (unsigned attempt = 0; attempt < 64U && !stopping.load(); ++attempt) {
                const auto head = queue->head.load(std::memory_order_relaxed);
                const auto next = Queue::next(head);
                const bool full = next == queue->tail.load(std::memory_order_acquire);
                auto& slot = full ? scratch : queue->slots[head];
                const auto result = source->read(slot.bytes);
                if (result.error) {
                    failure.store(result.error);
                    return;
                }
                if (result.loss || result.bytes > slot.bytes.size()) {
                    ++readerLossNotices;
                    continue;
                }
                if (!result.bytes) break;
                if (full) {
                    ++queueDrops;
                    continue;
                }
                slot.size = result.bytes;
                slot.unixMs = trafficJournalNowMilliseconds();
                slot.monotonicMs = monotonicMilliseconds();
                queue->head.store(next, std::memory_order_release);
            }
            pause(20ms);
        }
    }

    void process(const LinuxJournalSession& session)
    {
        LinuxJournalProcessor processor(session, apps.get());
        auto nextExpiry = monotonicMilliseconds();
        while (!stopping.load()) {
            for (unsigned attempt = 0; attempt < 32U && !stopping.load(); ++attempt) {
                const auto tail = queue->tail.load(std::memory_order_relaxed);
                if (tail == queue->head.load(std::memory_order_acquire)) break;
                const auto& slot = queue->slots[tail];
                rejectedMessages += decodeLinuxJournalDatagram(std::span(slot.bytes).first(slot.size),
                    [&](const auto& record) {
                        if (auto entry = processor.observe(record, slot.unixMs, slot.monotonicMs))
                            journal.record(std::move(*entry));
                    });
                queue->tail.store(Queue::next(tail), std::memory_order_release);
            }
            const auto now = monotonicMilliseconds();
            if (now >= nextExpiry) {
                const auto gaps = processor.stats().sequenceGaps;
                sequenceGaps.store(gaps);
                processor.expire(now);
                journal.prune(trafficJournalNowMilliseconds());
                nextExpiry = now + 1000;
            }
            pause(25ms);
        }
        sequenceGaps.store(processor.stats().sequenceGaps);
    }

    void stop()
    {
        {
            const std::scoped_lock lock(sleepMutex);
            stopping.store(true);
        }
        wake.notify_all();
        if (reader.joinable()) reader.join();
        if (worker.joinable()) worker.join();
        if (apps) apps->reset();
        if (sourceOpen) {
            source->close();
            sourceOpen = false;
        }
        queue.reset();
        failure.store(0);
        static_cast<void>(cleanup());
    }

    std::string start(const LinuxJournalSession& session)
    {
        if (!session.tunnelIndex || !session.loopbackIndex || !session.underlay || !session.ownerUid)
            return "Linux traffic journal tunnel binding unavailable";
        if (auto error = cleanup(); !error.empty()) return error;
        if (!source) return "NFLOG source unavailable";
        if (const auto error = source->open(); error != 0) return "NFLOG netlink errno " + std::to_string(error);
        sourceOpen = true;
        cleanupNeeded = true;
        if (auto error = nft(LinuxJournalCapture{session.tunnelIndex, *session.ownerUid}); !error.empty()) {
            stop();
            return error;
        }
        queue = std::make_unique<Queue>();
        stopping.store(false);
        sequenceGaps.store(0U);
        worker = std::thread([this, session] {
            try { process(session); } catch (...) { failure.store(EIO); }
        });
        reader = std::thread([this] {
            try { receive(); } catch (...) { failure.store(EIO); }
        });
        return {};
    }
};

LinuxJournalObserver::LinuxJournalObserver(TrafficJournal& journal, Nft nft,
    std::unique_ptr<ILinuxJournalSource> source, std::unique_ptr<ILinuxJournalApps> apps)
    : state_(std::make_unique<State>(journal, std::move(nft), std::move(source), std::move(apps)))
{
}

LinuxJournalObserver::~LinuxJournalObserver() { static_cast<void>(shutdown()); }

void LinuxJournalObserver::refresh(std::optional<LinuxJournalSession> session) noexcept
{
    auto& state = *state_;
    try {
        const bool enabled = state.journal.enabled();
        if (!enabled) session.reset();
        if (session != state.desired) {
            state.journal.setState(TrafficJournalState::NotConnected);
            state.stop();
            state.journal.clear();
            state.desired = session;
            if (session) {
                auto error = state.start(*session);
                if (error.empty()) state.journal.setState(TrafficJournalState::Recording);
                else state.journal.setState(TrafficJournalState::Unavailable, std::move(error));
            }
        }
        if (const auto failure = state.failure.load(); failure != 0) {
            state.stop();
            state.journal.setState(TrafficJournalState::Unavailable, "NFLOG netlink errno " + std::to_string(failure));
        }
        if (!state.sourceOpen && state.cleanupNeeded && Clock::now() >= state.nextCleanup) {
            static_cast<void>(state.cleanup());
        }
        if (enabled && !state.sourceOpen) state.journal.prune(trafficJournalNowMilliseconds());
    } catch (...) {
        try {
            state.stop();
            state.journal.setState(TrafficJournalState::Unavailable, "Linux traffic journal observer failed");
        } catch (...) {
        }
    }
}

bool LinuxJournalObserver::retire() noexcept
{
    // An explicit retirement must verify the current table even when a
    // previous observation proved it absent.
    state_->cleanupNeeded = true;
    state_->nextCleanup = {};
    refresh(std::nullopt);
    return !state_->sourceOpen && !state_->cleanupNeeded;
}

bool LinuxJournalObserver::shutdown() noexcept
{
    try {
        state_->journal.setEnabled(false);
        state_->desired.reset();
        state_->stop();
        return !state_->cleanupNeeded;
    } catch (...) {
        return false;
    }
}

LinuxJournalObserverStats LinuxJournalObserver::stats() const noexcept
{
    return {state_->queueDrops.load(), state_->readerLossNotices.load(),
        state_->rejectedMessages.load(), state_->sequenceGaps.load()};
}

} // namespace devour::agent
