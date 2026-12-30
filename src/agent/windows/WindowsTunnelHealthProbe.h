#pragma once

#ifdef _WIN32

#include "agent/EgressProofKind.h"
#include "agent/LocalAgentContract.h"
#include "agent/windows/WindowsOperatorEgressProbe.h"
#include "agent/WireGuardConfiguration.h"

#include <array>
#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t WindowsTunnelProbeEndpointCount = 2U;
inline constexpr std::size_t MaximumTunnelProbeHostBytes = 253U;
inline constexpr std::size_t MaximumTunnelProbePathBytes = 256U;
inline constexpr std::size_t MaximumTunnelProbeFaultDomainBytes = 64U;

struct WindowsTunnelProbeEndpoint {
    std::string host;
    std::string path;
    std::string faultDomain;

    [[nodiscard]] bool operator==(
        const WindowsTunnelProbeEndpoint&) const noexcept = default;
};

struct WindowsTunnelHealthProbeConfiguration {
    std::array<
        WindowsTunnelProbeEndpoint,
        WindowsTunnelProbeEndpointCount> endpoints;
    std::chrono::milliseconds endpointTimeout{2000};
    std::chrono::seconds refreshInterval{5};
    std::chrono::seconds staleAfter{45};
};

[[nodiscard]] bool isValidWindowsTunnelProbeEndpoint(
    const WindowsTunnelProbeEndpoint& endpoint) noexcept;

[[nodiscard]] bool isValidWindowsTunnelHealthProbeConfiguration(
    const WindowsTunnelHealthProbeConfiguration&
        configuration) noexcept;

struct WindowsTunnelHealthProbeRequest {
    LocalAgentSessionSelection selection;
    std::uint64_t interfaceLuid{0U};
    std::string expectedExitRegion;
    AgentHealthProbePolicy policy{
        AgentHealthProbePolicy::TunnelNativeHttps204};
    // Userspace engines need a completed, strictly validated origin request.
    bool requireTcpEgress{false};
    // Standby transport uses source + IP_UNICAST_IF and a constrained route.
    // It must never fall back to the current default-route WinHTTP path.
    bool interfaceBoundStandby{false};
    std::vector<WireGuardIpAddress> dnsServers;
    std::optional<OperatorEgressProbe> operatorEgressProbe;
    bool fastOutageDetection{false};

    [[nodiscard]] bool operator==(
        const WindowsTunnelHealthProbeRequest&) const noexcept = default;
};

[[nodiscard]] bool isValidWindowsTunnelHealthProbeRequest(
    const WindowsTunnelHealthProbeRequest& request) noexcept;

// How the probe's HTTPS connection relates to the tunnel.
enum class WindowsTunnelProbeBinding : std::uint8_t {
    // Source address on the tunnel adapter, route to the remote via it, and
    // the remote one of the addresses the probe resolved over the tunnel.
    Bound,
    // Left over the tunnel, but the remote is not one this probe resolved.
    Unproven,
    // The connection ended on this machine - a loopback address, or a remote
    // address assigned to one of its own interfaces: a local proxy (an
    // antivirus web filter redirecting HTTPS) answered, and where its own
    // onward connection went cannot be told from here.
    ViaLocalProxy,
    // Left over another interface: a leak.
    Escaped,
    // A strict origin 204 was locally redirected; the selected origin's
    // unrestricted best route and source belong to the same tunnel before
    // and after the request. Ordinal appended to preserve diagnostic values.
    BoundViaLocalProxy,
};

enum class WindowsTunnelProbeExitRegion : std::uint8_t {
    Unknown, Matched, Mismatched, Invalid,
};

// Public 204 endpoints do not announce an exit region. Missing evidence is
// unknown; only an explicitly different announcement disproves the exit.
[[nodiscard]] WindowsTunnelProbeExitRegion classifyWindowsTunnelProbeExitRegion(
    std::string_view expected, std::optional<std::string_view> observed) noexcept;

struct WindowsTunnelProbeHttpsVerdict {
    bool healthy{false};
    bool hardFailure{false};
    // Inconclusive because a local proxy carried the request.
    bool viaLocalProxy{false};
    // Diagnostics only: the Win32/WinHTTP error of the call that failed (0
    // when none did), the HTTP status received (0 when none), and the binding
    // of the connection that answered (WindowsTunnelProbeBinding + 1, 0 when
    // it was not examined).
    std::uint32_t error{0U};
    std::uint32_t httpStatus{0U};
    std::uint8_t binding{0U};
    WindowsTunnelProbeExitRegion exitRegion{WindowsTunnelProbeExitRegion::Unknown};
    std::string actualExitRegion;
    // Diagnostics only, with error == ERROR_WINHTTP_SECURE_FAILURE: the
    // WinHTTP WINHTTP_CALLBACK_STATUS_FLAG_* bits, or for the numeric
    // Schannel path a WindowsTunnelProbeCompatibilityTlsStage << 32 with the
    // last handshake status in the low byte.
    std::uint64_t secureFailureFlags{0U};
    std::uint32_t nativeTlsError{0U};
    bool intercepted{false};
};

enum class WindowsTunnelProbeCompatibilityTlsStage : std::uint8_t {
    None, Open, Handshake, PeerValidation,
};

// The verdict on a probe that got its 204. Only a proven leak is a hard
// failure; a local proxy makes it inconclusive, never healthy by itself.
[[nodiscard]] WindowsTunnelProbeHttpsVerdict classifyWindowsTunnelProbeBinding(
    WindowsTunnelProbeBinding binding) noexcept;

[[nodiscard]] WindowsTunnelProbeHttpsVerdict classifyWindowsTunnelProbeHttpResponse(
    std::uint32_t httpStatus, WindowsTunnelProbeBinding binding,
    WindowsTunnelProbeExitRegion exitRegion) noexcept;

[[nodiscard]] constexpr bool windowsTunnelProbeAsyncSubmissionAccepted(
    const bool completed, const std::uint32_t error) noexcept {
    return completed || error == 997U; // ERROR_IO_PENDING on async WinHTTP.
}

[[nodiscard]] constexpr bool windowsTunnelProbeResolutionOptionAccepted(
    const bool applied, const std::uint32_t error) noexcept {
    // Windows 10 1809 uses numeric source-bound Schannel with strict origin
    // hostname/SNI validation when the optional WinHTTP pin is unknown.
    return applied || error == 12009U; // ERROR_WINHTTP_INVALID_OPTION
}

// DNS alone cannot replace a strictly validated origin response and route
// binding, including when local antivirus redirects the TCP connection.
[[nodiscard]] bool windowsTunnelProbeEgressHealthy(
    const WindowsTunnelProbeHttpsVerdict& https,
    bool boundDnsEgressProven) noexcept;

// The DNS query for that proof: one A question for `name`, recursion desired.
// Empty when `name` is not a valid host name.
[[nodiscard]] std::vector<std::uint8_t> makeWindowsTunnelProbeDnsQuery(
    std::uint16_t id, std::string_view name);

// Whether `response` answers exactly `query`: same id, a response, no error,
// the same single question, and an answer section that parses within bounds
// and holds at least one complete IN A record (a CNAME chain before it is
// fine). Owner names may be compressed; pointers are never followed.
[[nodiscard]] bool isWindowsTunnelProbeDnsAnswer(
    std::span<const std::uint8_t> response,
    std::span<const std::uint8_t> query) noexcept;

// A tunnel interface address and its on-link prefix length.
struct WindowsTunnelProbeLocalPrefix {
    WireGuardIpAddress address;
    std::uint8_t prefixLength{0U};
};

// Where the bound DNS proof is sent: the DNS servers of the active profile
// (as applied to the tunnel interface) that are public IPv4 unicast
// addresses, in their order - not private, CGNAT, link-local, loopback,
// multicast/reserved or inside the tunnel's own subnet, which may be served by
// the entry itself and prove nothing about the internet - followed by
// 1.1.1.1 and 8.8.8.8. AmneziaWG's own firewall lets DNS reach only the
// profile's servers, so for it only a public server listed there can succeed.
[[nodiscard]] std::vector<WireGuardIpAddress> windowsTunnelProbeDnsProofResolvers(
    std::span<const WireGuardIpAddress> configuredServers,
    std::span<const WindowsTunnelProbeLocalPrefix> tunnelPrefixes);

// While a session is being established (no healthy cycle yet since it was
// armed), soft and inconclusive cycles are repeated after this delay instead
// of the steady-state refresh interval, so a path that becomes usable a moment
// later can still publish before the connect watchdog's cutoff.
inline constexpr std::chrono::seconds WindowsTunnelProbeEstablishmentRetry{2};
inline constexpr std::chrono::seconds WindowsTunnelProbeOnlineInterval{5};
inline constexpr std::chrono::milliseconds WindowsTunnelProbeActiveInterval{1800};
inline constexpr std::chrono::milliseconds WindowsTunnelProbeActiveBudget{5000};
inline constexpr std::chrono::seconds WindowsTunnelProbeSustainedFailure{16};
// An overloaded computer wakes the check late and lets its deadlines pass, so
// a failure then says little about the path. Such failures alone confirm an
// outage only after this longer time.
inline constexpr std::chrono::seconds WindowsTunnelProbeStarvedFailure{45};
inline constexpr std::chrono::milliseconds WindowsTunnelProbeWakeSample{100};
inline constexpr std::chrono::milliseconds WindowsTunnelProbeWakeTolerance{60};

// How far a timed wait overshot, ignoring ordinary timer granularity.
[[nodiscard]] constexpr std::chrono::steady_clock::duration windowsTunnelProbeLateWake(
    const std::chrono::steady_clock::time_point due,
    const std::chrono::steady_clock::time_point woke) noexcept
{
    return woke - due > WindowsTunnelProbeWakeTolerance ? woke - due : std::chrono::steady_clock::duration::zero();
}

[[nodiscard]] constexpr bool windowsTunnelProbeStarved(
    const std::chrono::steady_clock::duration late,
    const std::chrono::steady_clock::duration elapsed) noexcept
{
    return late > std::chrono::steady_clock::duration::zero() && late >= elapsed / 4;
}

// The service runs above the normal class and its engine processes do not. A
// thread that measures late wake-ups has to wait for a processor like an
// engine does; otherwise a starved engine looks like a dead path.
void matchWindowsTunnelProbeThreadToEngines() noexcept;

// Consecutive failed cycles since the last success.
class WindowsTunnelProbeFailureStreak {
public:
    using TimePoint = std::chrono::steady_clock::time_point;
    void reset() noexcept { all_ = {}; credible_ = {}; }
    void failed(const TimePoint observedAt, const bool starved) noexcept
    {
        if (all_.count != 0U && observedAt < all_.last) reset();
        all_.add(observedAt);
        if (!starved) credible_.add(observedAt);
    }
    [[nodiscard]] bool sustained() const noexcept
    {
        return credible_.spans(WindowsTunnelProbeSustainedFailure) || all_.spans(WindowsTunnelProbeStarvedFailure);
    }

private:
    struct Run {
        TimePoint first{};
        TimePoint last{};
        std::size_t count{0U};
        void add(const TimePoint at) noexcept
        {
            if (count == 0U) first = at;
            last = at;
            if (count < 2U) ++count;
        }
        [[nodiscard]] bool spans(const std::chrono::seconds duration) const noexcept
        {
            return count >= 2U && last - first >= duration;
        }
    };
    Run all_;
    Run credible_;
};
inline constexpr std::chrono::seconds WindowsOperatorProbeRefreshInterval{120};
inline constexpr std::chrono::seconds WindowsOperatorProbeFreshness{150};

[[nodiscard]] constexpr std::chrono::seconds windowsTunnelProbeHealthyInterval(std::chrono::seconds staleAfter) noexcept
{
    return (std::min)(std::chrono::seconds(15), staleAfter / 2);
}
inline constexpr std::chrono::milliseconds WindowsStandbyProbeBudget{2300};
inline constexpr std::chrono::seconds WindowsStandbyProbeInterval{35};
inline constexpr std::chrono::seconds WindowsStandbyProofMaxAge{45};

[[nodiscard]] std::optional<std::uint32_t> windowsProbeAgeMilliseconds(
    std::chrono::steady_clock::time_point observedAt,
    std::chrono::steady_clock::time_point now) noexcept;
inline constexpr std::chrono::milliseconds WindowsTunnelProbeCycleTimeout{5000};
inline constexpr std::chrono::milliseconds WindowsTunnelProbeDnsTimeout{2500};

[[nodiscard]] constexpr std::chrono::milliseconds windowsTunnelProbeDnsBudget(
    const std::chrono::milliseconds endpointBudget) noexcept {
    return (std::min)(WindowsTunnelProbeDnsTimeout, endpointBudget / 2);
}

[[nodiscard]] std::chrono::seconds windowsTunnelProbeNextDelay(
    bool healthySinceArmed,
    std::chrono::seconds refreshInterval) noexcept;

// Deadline is measured from the preceding cycle's start, including its I/O.
[[nodiscard]] std::chrono::steady_clock::time_point windowsTunnelProbeNextStart(
    std::chrono::steady_clock::time_point cycleStarted, bool healthySinceArmed,
    std::chrono::seconds refreshInterval) noexcept;

struct WindowsTunnelProbeFamilies {
    bool ipv4{false};
    bool ipv6{false};
};

struct WindowsTunnelProbeOriginRoute {
    std::uint64_t interfaceLuid{0U};
    std::array<std::uint8_t, 16U> interfaceGuid{};
    bool sourceOwned{false};
    WireGuardIpAddress sourceAddress{};
    bool foreignVpn{false};
};

[[nodiscard]] bool windowsTunnelProbeOriginRouteStable(
    const WindowsTunnelProbeOriginRoute& before,
    const WindowsTunnelProbeOriginRoute& after, std::uint64_t expectedLuid) noexcept;

struct WindowsTunnelProbeOriginSelection {
    std::vector<WireGuardIpAddress> addresses;
    std::uint8_t skippedForeignRoutes{0U};
};

// Another VPN may intentionally own a narrow prefix containing an origin.
// Skip that destination without treating its route as full-internet takeover.
[[nodiscard]] WindowsTunnelProbeOriginSelection selectWindowsTunnelProbeOrigins(
    std::span<const WireGuardIpAddress> addresses, std::uint64_t expectedLuid,
    const std::function<WindowsTunnelProbeOriginRoute(const WireGuardIpAddress&)>& route);

class IWindowsDiagnosticTlsContext;

class IWindowsTunnelProbeCompatibilitySocket {
public:
    virtual bool bind(std::uint32_t interfaceIndex, const WireGuardIpAddress& source) noexcept = 0;
    virtual bool connect(const WireGuardIpAddress& target,
        std::chrono::steady_clock::time_point deadline, std::stop_token stop) noexcept = 0;
    virtual bool bound(std::uint32_t interfaceIndex, const WireGuardIpAddress& source) noexcept = 0;
    [[nodiscard]] virtual WindowsTunnelProbeBinding peerBinding(const WireGuardIpAddress& target) noexcept = 0;
    virtual bool send(std::span<const std::uint8_t>,
        std::chrono::steady_clock::time_point deadline, std::stop_token stop) noexcept = 0;
    virtual std::size_t receive(std::span<std::uint8_t>,
        std::chrono::steady_clock::time_point deadline, std::stop_token stop) noexcept = 0;
    [[nodiscard]] virtual std::uint32_t lastError() const noexcept { return 0U; }
    virtual ~IWindowsTunnelProbeCompatibilitySocket() = default;
};

class IWindowsTunnelProbeCompatibilityPlatform {
public:
    [[nodiscard]] virtual WindowsTunnelProbeOriginRoute route(const WireGuardIpAddress& target) noexcept = 0;
    [[nodiscard]] virtual std::unique_ptr<IWindowsTunnelProbeCompatibilitySocket> openSocket(
        WireGuardAddressFamily family) = 0;
    [[nodiscard]] virtual std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(const std::string& host) = 0;
    virtual ~IWindowsTunnelProbeCompatibilityPlatform() = default;
};

// Actual Windows 1809 fallback dispatch: strict original-host Schannel over a
// numeric, source/interface-bound socket. Never performs another DNS lookup.
[[nodiscard]] WindowsTunnelProbeHttpsVerdict requestWindowsTunnelProbeCompatibilityHttps(
    std::uint32_t resolutionOptionError, IWindowsTunnelProbeCompatibilityPlatform& platform,
    std::uint64_t interfaceLuid, std::uint32_t interfaceIndex,
    const WindowsTunnelProbeEndpoint& endpoint, const std::string& expectedExitRegion,
    const WireGuardIpAddress& target, std::chrono::steady_clock::time_point deadline,
    std::stop_token stop = {});

// Full default or both /1 routes, plus a usable address on the adapter, are
// required. An IPv6 link-local address or an underlay default is insufficient.
[[nodiscard]] WindowsTunnelProbeFamilies windowsTunnelProbeCarriedFamilies(
    std::span<const WireGuardIpAddress> addresses,
    std::span<const WindowsTunnelProbeLocalPrefix> routes) noexcept;
// Inverse probes bind every socket to a fresh owned source and verify their
// admitted /32 or /128 origin route; they do not require default coverage.
[[nodiscard]] WindowsTunnelProbeFamilies windowsTunnelProbeBoundSourceFamilies(
    std::span<const WireGuardIpAddress> addresses) noexcept;

struct WindowsTunnelProbeDnsResult {
    bool completed{false};
    std::uint32_t status{1460U}; // ERROR_TIMEOUT
    std::vector<WireGuardIpAddress> addresses;
};

struct WindowsTunnelProbeEndpointDetail;

// The native DnsQueryEx owner and fake-boundary tests use the same first-answer
// orchestration. A cancelled asynchronous query retains its callback buffers.
class IWindowsTunnelProbeDnsQuery {
public:
    [[nodiscard]] virtual WindowsTunnelProbeDnsResult snapshot() const = 0;
    virtual void wait(std::chrono::milliseconds) noexcept = 0;
    virtual void cancel() noexcept = 0;
    virtual ~IWindowsTunnelProbeDnsQuery() = default;
};

[[nodiscard]] std::vector<WireGuardIpAddress> resolveWindowsTunnelProbeDnsQueries(
    const std::array<std::shared_ptr<IWindowsTunnelProbeDnsQuery>, 2U>& queries,
    std::chrono::milliseconds timeout, WindowsTunnelProbeEndpointDetail& detail,
    std::stop_token stop = {},
    const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress = {});

// Whether a WinHTTP failure is a probe configuration error (hard) rather
// than "not reachable / not verified" (soft). TLS failures are soft: a TLS
// intercepting antivirus or an unreachable revocation server says nothing
// about whether the tunnel leaks, and must never tear it down.
[[nodiscard]] bool windowsTunnelProbeErrorIsHard(std::uint32_t winHttpError) noexcept;

[[nodiscard]] bool isWindowsLoopbackAddress(const WireGuardIpAddress& address) noexcept;

// Why an endpoint check came out as it did, for the diagnostic log only:
// numeric codes, never a host name or an address.
struct WindowsTunnelProbeEndpointDetail {
    // DnsQueryEx status of the A and AAAA queries over the tunnel interface
    // (ERROR_TIMEOUT when unanswered in time) and the usable addresses found.
    std::uint32_t dnsIpv4Status{0U};
    std::uint32_t dnsIpv6Status{0U};
    std::uint8_t dnsAddresses{0U};
    bool httpsAttempted{false};
    std::uint32_t httpsError{0U};
    std::uint32_t httpStatus{0U};
    std::uint8_t binding{0U};
    WindowsTunnelProbeExitRegion exitRegion{WindowsTunnelProbeExitRegion::Unknown};
    std::optional<WindowsDiagnosticNativeReason> udpProofResult;
    std::uint8_t skippedForeignRoutes{0U};
    // WindowsTunnelProbeHttpsVerdict::secureFailureFlags of the HTTPS check.
    std::uint64_t httpsSecureFailureFlags{0U};
    std::uint32_t httpsNativeTlsError{0U};
    bool tlsIntercepted{false};

    [[nodiscard]] bool operator==(
        const WindowsTunnelProbeEndpointDetail&) const noexcept = default;
};

struct WindowsTunnelProbeEndpointObservation {
    bool dnsHealthy{false};
    bool httpsHealthy{false};
    bool hardFailure{false};
    WindowsTunnelProbeEndpointDetail detail{};
    bool inconclusive{false};
    std::string actualExitRegion;
    EgressProofKind proofKind{EgressProofKind::None};
};

class IWindowsTunnelProbeNativeApi {
public:
    [[nodiscard]] virtual
        WindowsTunnelProbeEndpointObservation
    probeEndpoint(
        std::uint64_t interfaceLuid,
        const WindowsTunnelProbeEndpoint& endpoint,
        const std::string& expectedExitRegion,
        AgentHealthProbePolicy policy,
        std::chrono::milliseconds timeout) noexcept = 0;

    [[nodiscard]] virtual WindowsTunnelProbeEndpointObservation probeEndpointBounded(
        std::uint64_t interfaceLuid, const WindowsTunnelProbeEndpoint& endpoint,
        const std::string& expectedExitRegion, AgentHealthProbePolicy policy,
        std::chrono::milliseconds timeout, std::stop_token) noexcept
    {
        return probeEndpoint(interfaceLuid, endpoint, expectedExitRegion, policy, timeout);
    }

    [[nodiscard]] virtual WindowsTunnelProbeEndpointObservation probeStandbyEndpointBounded(
        std::uint64_t, const WindowsTunnelProbeEndpoint&, const std::string&,
        AgentHealthProbePolicy, std::span<const WireGuardIpAddress>, std::chrono::milliseconds, std::stop_token) noexcept
    {
        // Unsupported native backends cannot silently reuse the active path.
        return {};
    }

    [[nodiscard]] virtual WindowsOperatorEgressObservation probeOperatorEgress(
        const WindowsTunnelHealthProbeRequest&, std::chrono::steady_clock::time_point,
        std::stop_token) noexcept { return {}; }

    virtual ~IWindowsTunnelProbeNativeApi() = default;
};

// Composed only by the agent from the admitted inverse policy and its fresh
// native binding. These callbacks are private to service composition.
struct WindowsTunnelProbeInversePolicy {
    std::function<bool()> active;
    std::function<std::optional<std::vector<WireGuardIpAddress>>(std::uint64_t)> dnsServers;
    std::function<bool(std::uint64_t, std::string_view,
        std::span<const WireGuardIpAddress>)> ensureRoutes;
    // The exact operator origin is authorized by the staged profile, separate
    // from the fixed public connectivity endpoint allowlist.
    std::function<bool(std::uint64_t, const OperatorEgressProbe&,
        std::span<const WireGuardIpAddress>)> ensureOperatorRoutes;
    // An active native name-rule leg advertises loopback to Windows. Bound
    // diagnostic probes use the profile resolvers of that same leg.
    std::function<std::optional<std::vector<WireGuardIpAddress>>(std::uint64_t)> routingRulesUpstreams;
    std::function<bool(std::string_view, const WireGuardIpAddress&)> routingRulesTunnelTarget;
};

class WindowsSystemTunnelProbeNativeApi final
    : public IWindowsTunnelProbeNativeApi {
public:
    explicit WindowsSystemTunnelProbeNativeApi(WindowsTunnelProbeInversePolicy inverse = {});
    [[nodiscard]] WindowsOperatorEgressObservation probeOperatorEgress(
        const WindowsTunnelHealthProbeRequest&, std::chrono::steady_clock::time_point,
        std::stop_token) noexcept override;
    [[nodiscard]] WindowsTunnelProbeEndpointObservation
    probeEndpoint(
        std::uint64_t interfaceLuid,
        const WindowsTunnelProbeEndpoint& endpoint,
        const std::string& expectedExitRegion,
        AgentHealthProbePolicy policy,
        std::chrono::milliseconds timeout) noexcept override;
    [[nodiscard]] WindowsTunnelProbeEndpointObservation probeEndpointBounded(
        std::uint64_t interfaceLuid, const WindowsTunnelProbeEndpoint& endpoint,
        const std::string& expectedExitRegion, AgentHealthProbePolicy policy,
        std::chrono::milliseconds timeout, std::stop_token stop) noexcept override;
    [[nodiscard]] WindowsTunnelProbeEndpointObservation probeStandbyEndpointBounded(
        std::uint64_t interfaceLuid, const WindowsTunnelProbeEndpoint& endpoint,
        const std::string& expectedExitRegion, AgentHealthProbePolicy policy,
        std::span<const WireGuardIpAddress> dnsServers,
        std::chrono::milliseconds timeout, std::stop_token stop) noexcept override;

private:
    [[nodiscard]] WindowsTunnelProbeEndpointObservation probeInterfaceEndpointBounded(
        std::uint64_t interfaceLuid, const WindowsTunnelProbeEndpoint& endpoint,
        const std::string& expectedExitRegion, AgentHealthProbePolicy policy,
        std::span<const WireGuardIpAddress> dnsServers,
        std::chrono::milliseconds timeout, std::stop_token stop, bool inverse,
        bool standby = false) noexcept;
    WindowsTunnelProbeInversePolicy inverse_;
};

struct WindowsTunnelHealthProbeSnapshot {
    bool ready{false};
    bool dnsHealthy{false};
    bool egressHealthy{false};
    bool hardFailure{false};
    // One completed worker cycle. Repeated reads of the same cycle cannot
    // count as independent failures. Zero means no attributable cycle.
    std::uint64_t sequence{0U};
    std::size_t consecutiveFailures{0U};
    std::optional<std::uint32_t> probeAgeMilliseconds;
    std::uint32_t lastProofError{0U};
    // No applicable origin remained because a foreign split VPN owns it.
    // This is neither a successful TCP proof nor a failed health cycle.
    bool inconclusive{false};
    std::string actualExitRegion;
    EgressProofKind proofKind{EgressProofKind::None};
    bool sustainedFailure{false};
};

class IWindowsTunnelHealthProbe {
public:
    virtual void refresh(const WindowsTunnelHealthProbeRequest&) noexcept {}
    [[nodiscard]] virtual bool validatePolicyChange(const WindowsTunnelHealthProbeRequest&) { return true; }
    [[nodiscard]] virtual bool arm(
        const WindowsTunnelHealthProbeRequest& request) = 0;

    virtual void stop() noexcept = 0;

    [[nodiscard]] virtual WindowsTunnelHealthProbeSnapshot sample(
        const WindowsTunnelHealthProbeRequest& request) noexcept = 0;

    virtual ~IWindowsTunnelHealthProbe() = default;
};

class WindowsTunnelHealthProbe final
    : public IWindowsTunnelHealthProbe {
public:
    void refresh(const WindowsTunnelHealthProbeRequest&) noexcept override;
    [[nodiscard]] bool validatePolicyChange(const WindowsTunnelHealthProbeRequest&) override;
    WindowsTunnelHealthProbe(
        WindowsTunnelHealthProbeConfiguration configuration,
        std::shared_ptr<IWindowsTunnelProbeNativeApi>
            nativeApi);

    WindowsTunnelHealthProbe(
        const WindowsTunnelHealthProbe&) = delete;
    WindowsTunnelHealthProbe& operator=(
        const WindowsTunnelHealthProbe&) = delete;

    ~WindowsTunnelHealthProbe() override;

    [[nodiscard]] bool arm(
        const WindowsTunnelHealthProbeRequest& request) override;

    void stop() noexcept override;

    [[nodiscard]] WindowsTunnelHealthProbeSnapshot sample(
        const WindowsTunnelHealthProbeRequest& request) noexcept override;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace devour::agent

#endif
