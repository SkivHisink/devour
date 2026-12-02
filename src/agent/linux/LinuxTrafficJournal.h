#pragma once

#include "agent/ProtocolDescriptor.h"
#include "agent/TrafficJournal.h"
#include "agent/WireGuardConfiguration.h"

#include <functional>
#include <memory>
#include <span>

namespace devour::agent {

inline constexpr std::uint16_t LinuxJournalFlowGroup = 42760U;
inline constexpr std::uint16_t LinuxJournalDnsGroup = 42761U;
inline constexpr std::size_t LinuxJournalFlowSnaplen = 256U;
inline constexpr std::size_t LinuxJournalDnsSnaplen = 2048U;
inline constexpr std::size_t LinuxJournalDatagramBytes = 8192U;
inline constexpr std::size_t LinuxJournalQueueCapacity = 128U;
inline constexpr std::size_t LinuxJournalFlowCapacity = 4096U;
inline constexpr std::size_t LinuxJournalDnsCapacity = 2048U;
inline constexpr std::size_t LinuxJournalTcpDnsCapacity = 128U;
inline constexpr std::size_t LinuxJournalAppCapacity = 256U;

struct LinuxJournalUnderlay {
    WireGuardEndpoint endpoint;
    std::uint32_t mark{0U};
    std::uint32_t enginePid{0U};
    bool tcp{false};
    bool operator==(const LinuxJournalUnderlay&) const = default;
};

struct LinuxJournalSession {
    ProtocolEngineKind engine;
    std::uint64_t generation;
    std::uint32_t tunnelIndex{0U};
    std::uint32_t loopbackIndex{0U};
    std::uint32_t agentPid{0U};
    std::uint32_t agentUid{0U};
    std::optional<LinuxJournalUnderlay> underlay;
    std::optional<std::uint32_t> ownerUid;
    bool operator==(const LinuxJournalSession&) const = default;
};

struct LinuxJournalPacket {
    WireGuardIpAddress source;
    WireGuardIpAddress destination;
    std::uint16_t sourcePort{0U};
    std::uint16_t destinationPort{0U};
    std::uint32_t outputIndex{0U};
    std::uint32_t mark{0U};
    std::optional<std::uint32_t> uid;
    std::uint32_t tcpSequence{0U};
    std::uint8_t tcpFlags{0U};
    bool tcp{false};
};

struct LinuxJournalRecord {
    LinuxJournalPacket packet;
    std::span<const std::uint8_t> payload;
    std::optional<std::uint32_t> sequence;
    std::string_view prefix;
    bool dns{false};
    bool payloadTruncated{false};
};

using LinuxJournalRecordSink = std::function<void(const LinuxJournalRecord&)>;
// The views in each record are valid only for the duration of the sink call.
[[nodiscard]] std::size_t decodeLinuxJournalDatagram(
    std::span<const std::uint8_t> bytes, const LinuxJournalRecordSink& sink);

struct LinuxJournalDnsAnswer {
    WireGuardIpAddress address;
    std::string name;
    std::uint32_t ttlSeconds{0U};
};

[[nodiscard]] std::vector<LinuxJournalDnsAnswer> decodeLinuxJournalDns(std::span<const std::uint8_t>);

enum class LinuxJournalRoute { Skip, Tunnel, Split };
[[nodiscard]] LinuxJournalRoute classifyLinuxJournalFlow(
    const LinuxJournalPacket&, const LinuxJournalSession&, std::uint32_t pid = 0U) noexcept;
struct LinuxJournalCapture {
    std::uint32_t tunnelIndex;
    std::uint32_t ownerUid;
};
[[nodiscard]] std::string linuxJournalInstallScript(LinuxJournalCapture capture);

struct LinuxJournalProcess {
    std::uint64_t startTime{0U};
    std::string basename;
};

struct LinuxJournalSocketOwner {
    std::uint32_t pid{0U};
    std::uint64_t startTime{0U};
};

class ILinuxJournalApps {
public:
    virtual ~ILinuxJournalApps() = default;
    // Resolve a matching socket inode to a candidate process. Native lookup
    // receives the owned PIDs first, so underlay checks do not depend on /proc order.
    [[nodiscard]] virtual LinuxJournalSocketOwner socketOwner(
        const LinuxJournalPacket&, const LinuxJournalSession&) = 0;
    [[nodiscard]] virtual std::optional<LinuxJournalProcess> process(
        std::uint32_t pid, std::uint64_t cachedStart) = 0;
    [[nodiscard]] virtual std::string user(std::uint32_t uid) = 0;
    virtual void reset() noexcept {}
};

struct LinuxJournalProcessorStats {
    std::size_t flows{0U};
    std::size_t names{0U};
    std::size_t apps{0U};
    std::size_t users{0U};
    std::uint64_t duplicates{0U};
    std::uint64_t sequenceGaps{0U};
};

class LinuxJournalProcessor final {
public:
    LinuxJournalProcessor(LinuxJournalSession, ILinuxJournalApps* = nullptr);
    ~LinuxJournalProcessor();
    [[nodiscard]] std::optional<TrafficJournalEntry> observe(
        const LinuxJournalRecord&, std::int64_t unixMs, std::int64_t monotonicMs);
    void expire(std::int64_t monotonicMs);
    [[nodiscard]] LinuxJournalProcessorStats stats() const noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

struct LinuxJournalRead {
    std::size_t bytes{0U};
    int error{0};
    bool loss{false};
};

class ILinuxJournalSource {
public:
    virtual ~ILinuxJournalSource() = default;
    // Positive errno on startup failure. read() is nonblocking.
    [[nodiscard]] virtual int open() noexcept = 0;
    [[nodiscard]] virtual LinuxJournalRead read(std::span<std::uint8_t>) noexcept = 0;
    virtual void close() noexcept = 0;
};

struct LinuxJournalObserverStats {
    std::uint64_t queueDrops{0U};
    std::uint64_t readerLossNotices{0U};
    std::uint64_t rejectedMessages{0U};
    std::uint64_t sequenceGaps{0U};
};

class LinuxJournalObserver final {
public:
    // A tunnel and UID binding requests an exclusive install. An empty binding requests
    // ownership-checked retirement, including when there is no live observer.
    // An empty error means the desired state was reached.
    using Nft = std::function<std::string(std::optional<LinuxJournalCapture>)>;
    LinuxJournalObserver(TrafficJournal&, Nft, std::unique_ptr<ILinuxJournalSource>,
                         std::unique_ptr<ILinuxJournalApps> = {});
    ~LinuxJournalObserver();
    // All lifecycle calls are serialized by the backend. Retirement proves
    // absence of the table even when the observer has never started.
    void refresh(std::optional<LinuxJournalSession>) noexcept;
    [[nodiscard]] bool retire() noexcept;
    [[nodiscard]] bool shutdown() noexcept;
    [[nodiscard]] LinuxJournalObserverStats stats() const noexcept;

private:
    struct State;
    std::unique_ptr<State> state_;
};

#if defined(__linux__)
[[nodiscard]] std::unique_ptr<LinuxJournalObserver> makeLinuxJournalObserver(TrafficJournal&);
[[nodiscard]] std::string configureLinuxJournalNft(std::optional<LinuxJournalCapture> capture);
[[nodiscard]] std::optional<LinuxJournalSession> makeLinuxJournalSession(
    ProtocolEngineKind, std::uint64_t generation, std::uint32_t tunnelIndex,
    std::optional<LinuxJournalUnderlay>) noexcept;
#endif

} // namespace devour::agent
