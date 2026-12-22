#pragma once

#include "agent/WireGuardConfiguration.h"

#include <chrono>
#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsInverseDnsAddresses = 128U;
using WindowsInverseDnsTime = std::chrono::steady_clock::time_point;
inline constexpr std::uint32_t MaximumWindowsRoutingDnsTtl = 3600U;

struct WindowsRoutingDnsAddress {
    WireGuardIpPrefix prefix;
    std::uint32_t ttl;
    // Glue and LAN records can expose shared addresses without granting
    // the question's domain permission to take them outside the tunnel.
    bool allowDirect{true};
    bool allowProxy{true};
};

struct WindowsRoutingDnsPublication {
    enum class Status { Failed, Published, Blocked, Suppressed };

    WindowsRoutingDnsPublication(bool published) noexcept
        : status(published ? Status::Published : Status::Failed) {}
    WindowsRoutingDnsPublication(Status result) noexcept : status(result) {}

    Status status;
    std::vector<WireGuardIpPrefix> denied;
};

// Numeric, privacy-preserving query outcomes. Zero is an answered query.
enum class WindowsInverseDnsReason : std::uint32_t {
    Answered, MalformedQuery, UnselectedName, NoNetwork, Unavailable, SuppressedType,
    UpstreamFailure, InvalidResponse, UpstreamRcode, AliasFailure, AddressCapacity,
    PublicationFailure, ObservationCapacity, EncodingFailure, PolicyDenied,
};
struct WindowsInverseDnsExchangeStatus {
    std::uint32_t stage{0U};
    std::uint32_t error{0U};
    std::uint32_t resolver{0U};
    bool tcp{false};
};
struct WindowsInverseDnsDiagnostic {
    WindowsInverseDnsReason reason{WindowsInverseDnsReason::Answered};
    // 1 admission, 2 upstream, 3 response validation, 4 publication, 5 encoding.
    std::uint32_t stage{0U};
    std::uint32_t upstreamRcode{0xffffffffU};
    std::uint32_t publicationStage{0U};
    std::uint32_t publicationError{0U};
    WindowsInverseDnsExchangeStatus exchange;
    std::uint32_t questionType{0U};
    std::uint32_t addressCount{0U};
    std::uint32_t suppressedRecords{0U};
    std::uint32_t interfaceIndex{0U};
    std::uint64_t interfaceLuid{0U};
};
// Publication runs synchronously on the querying thread. Producers set the
// exact failed persistence/route/WFP stage without storing names or addresses.
void windowsInverseDnsSetPublicationFailure(std::uint32_t stage, std::uint32_t error = 0U) noexcept;
[[nodiscard]] bool windowsInverseDnsOwnsRule(std::wstring_view marker) noexcept;

// A successful registry commit is not a successful DNS policy withdrawal.
// Share this retry fence between native NRPT updates and injected lifecycle tests.
class WindowsInverseDnsReloadFence final {
public:
    [[nodiscard]] bool afterRulesUpdate(bool changed, bool forceReload, const std::function<bool()>& reload);
private:
    std::atomic<bool> pending_{false};
};

struct WindowsInverseDnsNetwork {
    std::uint32_t interfaceIndex{0U};
    std::vector<WireGuardIpAddress> dnsServers;
    std::uint64_t interfaceLuid{0U};
    std::vector<WireGuardIpAddress> sourceAddresses;
    bool operator==(const WindowsInverseDnsNetwork&) const noexcept = default;
};

struct WindowsInverseDnsLanNamespace {
    WindowsInverseDnsNetwork network;
    std::vector<std::string> suffixes;
    bool operator==(const WindowsInverseDnsLanNamespace&) const noexcept = default;
};

// Pure identity fence shared by native readback and injected tests.
[[nodiscard]] bool windowsInverseDnsBindingMatches(const WindowsInverseDnsNetwork&,
    std::uint64_t observedLuid, std::uint32_t observedIndex, const WireGuardIpAddress& source) noexcept;

// Implementations must use only the supplied tunnel, including TCP fallback.
// An empty response means failure; there is deliberately no system resolver.
class IWindowsInverseDnsBackend {
public:
    virtual ~IWindowsInverseDnsBackend() = default;
    virtual void beginQuery() noexcept {}
    [[nodiscard]] virtual std::vector<std::uint8_t> exchange(
        const WindowsInverseDnsNetwork&, std::span<const std::uint8_t>, bool tcp) = 0;
    [[nodiscard]] virtual WindowsInverseDnsExchangeStatus lastExchangeStatus() const noexcept { return {}; }
};

// Serialized by its owner. No native operations occur with an injected backend.
class WindowsInverseDnsController final {
public:
    using Protect = std::function<bool(const std::vector<WireGuardIpPrefix>&)>;
    using Diagnostic = std::function<void(const WindowsInverseDnsDiagnostic&)>;
    using PublishRoutingAnswers = std::function<WindowsRoutingDnsPublication(std::string_view,
        std::span<const WindowsRoutingDnsAddress>, WindowsInverseDnsTime, std::uint64_t tunnelLuid, bool allowPartial)>;
    using BlockRoutingName = std::function<bool(std::string_view, bool lan)>;
    WindowsInverseDnsController(std::shared_ptr<IWindowsInverseDnsBackend>, Protect, Diagnostic = {},
        PublishRoutingAnswers = {}, BlockRoutingName = {});
    // Include retains learned protection across edits because applications can
    // cache IPs beyond TTL. IPv4 Exclude clears direct permissions on suffix or
    // direction replacement; it never turns removed names into new bypasses.
    [[nodiscard]] bool setDomains(const std::vector<std::string>&, bool ipv4Only = false);
    // Route every original DNS name through a single synchronous publisher.
    [[nodiscard]] bool setRoutingRules();
    void setNetwork(std::optional<WindowsInverseDnsNetwork>);
    void setLanNamespace(std::optional<WindowsInverseDnsLanNamespace>);
    // Schedule both address families for configured apexes. Actual observed
    // subdomains are enrolled by answer(); no wildcard enumeration is needed.
    void primeDomains(WindowsInverseDnsTime);
    // `ownProbe`: the resolver's own health query; only its failures are logged.
    [[nodiscard]] std::vector<std::uint8_t> answer(std::span<const std::uint8_t>, WindowsInverseDnsTime,
        bool tcp = false, bool ownProbe = false);
    void refresh(WindowsInverseDnsTime);
    [[nodiscard]] const std::vector<WireGuardIpPrefix>& learnedPrefixes() const noexcept { return learned_; }
    [[nodiscard]] const std::vector<std::string>& domains() const noexcept { return domains_; }
    [[nodiscard]] bool networkAvailable() const noexcept { return network_.has_value(); }
    void resetAfterDisarm();
    [[nodiscard]] const WindowsInverseDnsDiagnostic& lastDiagnostic() const noexcept { return lastDiagnostic_; }
private:
    struct Observation {
        std::vector<std::uint8_t> query;
        WindowsInverseDnsTime refreshAt;
    };
    std::shared_ptr<IWindowsInverseDnsBackend> backend_;
    Protect protect_;
    Diagnostic diagnostic_;
    PublishRoutingAnswers publishRoutingAnswers_;
    BlockRoutingName blockRoutingName_;
    WindowsInverseDnsDiagnostic lastDiagnostic_;
    WindowsInverseDnsTime diagnosticWindow_{};
    WindowsInverseDnsTime nextRoutingExpirySweep_{};
    std::uint32_t diagnosticCount_{0U}, suppressedDiagnostics_{0U};
    std::optional<WindowsInverseDnsNetwork> network_;
    std::optional<WindowsInverseDnsLanNamespace> lan_;
    std::vector<std::string> domains_;
    bool ipv4Only_{false};
    bool routingRules_{false};
    std::vector<WireGuardIpPrefix> learned_;
    std::vector<Observation> observations_;
    [[nodiscard]] std::vector<std::uint8_t> resolve(std::span<const std::uint8_t>, WindowsInverseDnsTime, bool,
        bool tcp = false, bool ownProbe = false);
};

[[nodiscard]] bool windowsInverseDnsMatches(std::string_view name, std::span<const std::string> domains) noexcept;
[[nodiscard]] std::vector<std::uint8_t> windowsInverseDnsHealthQuery(std::uint16_t id, std::string_view name = "example.com");
[[nodiscard]] bool windowsInverseDnsHealthAnswer(std::span<const std::uint8_t> query,
    std::span<const std::uint8_t> answer, WindowsInverseDnsReason reason = WindowsInverseDnsReason::Answered);

#ifdef _WIN32
enum class WindowsInverseDnsStartStage : std::uint32_t {
    None, Interrupted, Configure, Winsock, Socket, Exclusive, Bind, Nonblocking, Listen, Worker, ProtectionStopped, UdpReset,
    ProfileNotReady, Retiring,
};
struct WindowsInverseDnsStartResult {
    WindowsInverseDnsStartStage stage{WindowsInverseDnsStartStage::None};
    std::uint32_t error{};
    std::uint32_t protocol{};
    explicit operator bool() const noexcept { return stage == WindowsInverseDnsStartStage::None; }
};
struct WindowsInverseDnsProbeResult {
    std::uint32_t stage{}, error{}, protocol{};
    explicit operator bool() const noexcept { return stage == 0U; }
};
// The same transition code drives the native supervisor and offline fixtures.
class WindowsRoutingDnsWatchdog final {
public:
    struct Operations {
        std::function<bool()> restoreProfile, start, probe, publishLoopback;
        std::function<void()> retire;
    };
    [[nodiscard]] bool restore(const Operations&);
    void poll(WindowsInverseDnsTime now, const Operations&);
    [[nodiscard]] bool active() const noexcept { return active_; }
    [[nodiscard]] bool needsRestore() const noexcept { return restorePending_; }
private:
    WindowsInverseDnsTime nextProbe_{WindowsInverseDnsTime::min()};
    bool active_{false};
    bool restorePending_{false};
};
// Native wrapper is opt-in: construction does not bind sockets or edit NRPT.
// start() binds loopback before installing durable owned NRPT rules. Rules are
// reconciled by marker at service startup and removed on session shutdown.
class WindowsInverseDnsService final {
public:
    struct Operations {
        std::function<bool(const std::vector<std::string>&)> updateRules;
    };
    explicit WindowsInverseDnsService(WindowsInverseDnsController::Protect,
        WindowsInverseDnsController::PublishRoutingAnswers = {});
    explicit WindowsInverseDnsService(WindowsInverseDnsController::PublishRoutingAnswers,
        WindowsInverseDnsController::BlockRoutingName);
    // Injected boundary executes the production lifecycle without binding
    // sockets, editing registry state, or launching a worker.
    WindowsInverseDnsService(std::shared_ptr<IWindowsInverseDnsBackend>,
        WindowsInverseDnsController::Protect, Operations, WindowsInverseDnsController::PublishRoutingAnswers = {});
    ~WindowsInverseDnsService();
    WindowsInverseDnsService(const WindowsInverseDnsService&) = delete;
    WindowsInverseDnsService& operator=(const WindowsInverseDnsService&) = delete;
    [[nodiscard]] bool start(const std::vector<std::string>&, bool ipv4Only = false);
    // Owns only the sockets. The supervisor publishes catch-all NRPT after
    // a real probe succeeds and withdraws it before stopping the listener.
    [[nodiscard]] WindowsInverseDnsStartResult startRoutingRules();
    [[nodiscard]] WindowsInverseDnsProbeResult probeRoutingRules(std::string_view name) const;
    // Disarm without joining a worker that may still be unwinding I/O or a
    // native route transaction. Call again until the listener is retired.
    [[nodiscard]] bool stopRoutingRules(bool waitForWorker = false);
    void interruptRoutingProbe() noexcept;
    void setNetwork(std::optional<WindowsInverseDnsNetwork>);
    void setLanNamespace(std::optional<WindowsInverseDnsLanNamespace>);
    // Only a freshly admitted connection may revoke a prior interruption.
    // Network observations and start() never grant this authority themselves.
    [[nodiscard]] std::uint64_t authorizationEpoch() const noexcept;
    [[nodiscard]] bool authorizeAnswers(std::uint64_t expectedEpoch) noexcept;
    void interruptAnswers() noexcept;
    [[nodiscard]] bool stopAndDisarm();
    [[nodiscard]] static bool cleanupOwnedRules();
    [[nodiscard]] static bool cleanupOwnedRules(const Operations&);
    [[nodiscard]] static std::optional<std::vector<std::string>> recoverDomains();
private:
    [[nodiscard]] WindowsInverseDnsStartResult startImpl(const std::vector<std::string>&, bool ipv4Only, bool routingRules);
    [[nodiscard]] bool stopImpl(bool withdrawLegacy);
    struct State;
    std::unique_ptr<State> state_;
};
#endif
} // namespace devour::agent
