#include "agent/windows/WindowsTunnelHealthProbe.h"

#ifdef _WIN32

#include "agent/windows/WindowsBoundedWinHttp.h"
#include "agent/windows/WindowsDiagnosticNativeOperations.h"
#include "agent/windows/WindowsForeignVpnClassifier.h"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using devour::agent::AgentHealthProbePolicy;
using devour::agent::IWindowsTunnelProbeNativeApi;
using devour::agent::LocalAgentSessionSelection;
using devour::agent::WindowsTunnelHealthProbe;
using devour::agent::WindowsTunnelHealthProbeConfiguration;
using devour::agent::WindowsTunnelHealthProbeRequest;
using devour::agent::WindowsTunnelHealthProbeSnapshot;
using devour::agent::WindowsTunnelProbeEndpoint;
using devour::agent::WindowsTunnelProbeEndpointObservation;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] WindowsTunnelHealthProbeConfiguration
configuration()
{
    return {
        .endpoints =
            {
                WindowsTunnelProbeEndpoint{
                    .host = "health-primary.devour.example",
                    .path = "/vpn/health",
                    .faultDomain = "provider-a/eu",
                },
                WindowsTunnelProbeEndpoint{
                    .host = "health-secondary.devour.example",
                    .path = "/vpn/health",
                    .faultDomain = "provider-b/eu",
                },
            },
        .endpointTimeout = 750ms,
        .refreshInterval = 5s,
        .staleAfter = 10s,
    };
}

[[nodiscard]] WindowsTunnelHealthProbeRequest request(
    std::string expectedExitRegion = "de",
    const AgentHealthProbePolicy policy =
        AgentHealthProbePolicy::TunnelNativeHttps204)
{
    return {
        .selection =
            LocalAgentSessionSelection{
                .profileId =
                    "22222222-2222-4222-8222-222222222222",
                .deviceId =
                    "33333333-3333-4333-8333-333333333333",
                .manifestVersion = 42U,
                .candidateId =
                    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            },
        .interfaceLuid = 0x1020304050607080ULL,
        .expectedExitRegion = std::move(expectedExitRegion),
        .policy = policy,
    };
}

struct NativeCall {
    std::uint64_t interfaceLuid{0U};
    WindowsTunnelProbeEndpoint endpoint;
    std::string expectedExitRegion;
    AgentHealthProbePolicy policy{
        AgentHealthProbePolicy::TunnelNativeHttps204};
    std::chrono::milliseconds timeout{0};
};

class FakeNativeApi final
    : public IWindowsTunnelProbeNativeApi {
public:
    [[nodiscard]] WindowsTunnelProbeEndpointObservation
    probeEndpoint(
        const std::uint64_t interfaceLuid,
        const WindowsTunnelProbeEndpoint& endpoint,
        const std::string& expectedExitRegion,
        const AgentHealthProbePolicy policy,
        const std::chrono::milliseconds timeout) noexcept override
    {
        try {
            std::unique_lock lock(mutex_);
            calls_.push_back({
                .interfaceLuid = interfaceLuid,
                .endpoint = endpoint,
                .expectedExitRegion = expectedExitRegion,
                .policy = policy,
                .timeout = timeout,
            });
            if (blockFirstGerman_ &&
                expectedExitRegion == "de" &&
                !blockedOnce_) {
                blockedOnce_ = true;
                blocked_ = true;
                condition_.notify_all();
                condition_.wait(lock, [this] {
                    return released_;
                });
            }
            if (expectedExitRegion == "nl" &&
                succeedForDutch_) {
                return {
                    .dnsHealthy = true,
                    .httpsHealthy = true,
                };
            }
            return endpoint.host == primaryHost_
                ? observations_[0]
                : observations_[1];
        } catch (...) {
            return {.hardFailure = true};
        }
    }

    void setObservations(
        const WindowsTunnelProbeEndpointObservation primary,
        const WindowsTunnelProbeEndpointObservation secondary)
    {
        std::scoped_lock lock(mutex_);
        observations_ = {primary, secondary};
    }

    void blockFirstGerman()
    {
        std::scoped_lock lock(mutex_);
        blockFirstGerman_ = true;
    }

    void succeedForDutch()
    {
        std::scoped_lock lock(mutex_);
        succeedForDutch_ = true;
    }

    [[nodiscard]] bool waitUntilBlocked()
    {
        std::unique_lock lock(mutex_);
        return condition_.wait_for(lock, 2s, [this] {
            return blocked_;
        });
    }

    void release()
    {
        std::scoped_lock lock(mutex_);
        released_ = true;
        condition_.notify_all();
    }

    [[nodiscard]] std::vector<NativeCall> calls() const
    {
        std::scoped_lock lock(mutex_);
        return calls_;
    }

private:
    const std::string primaryHost_{
        "health-primary.devour.example"};
    mutable std::mutex mutex_;
    std::condition_variable condition_;
    std::array<WindowsTunnelProbeEndpointObservation, 2U>
        observations_{};
    std::vector<NativeCall> calls_;
    bool blockFirstGerman_{false};
    bool blockedOnce_{false};
    bool blocked_{false};
    bool released_{false};
    bool succeedForDutch_{false};
};

[[nodiscard]] WindowsTunnelHealthProbeSnapshot waitForReady(
    WindowsTunnelHealthProbe& probe,
    const WindowsTunnelHealthProbeRequest& probeRequest)
{
    const auto deadline =
        std::chrono::steady_clock::now() + 2s;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto snapshot = probe.sample(probeRequest);
        if (snapshot.ready) {
            return snapshot;
        }
        std::this_thread::sleep_for(2ms);
    }
    throw std::runtime_error("probe did not publish a bounded result");
}

void endpointAndConfigurationValidationIsStrict()
{
    const auto valid = configuration();
    expect(
        devour::agent::
            isValidWindowsTunnelHealthProbeConfiguration(valid),
        "valid two-fault-domain configuration was rejected");

    auto changed = valid;
    changed.endpoints[0].host = "127.0.0.1";
    expect(
        !devour::agent::
             isValidWindowsTunnelHealthProbeConfiguration(changed),
        "IP literal endpoint was accepted");
    changed = valid;
    changed.endpoints[0].host =
        "Health-primary.devour.example";
    expect(
        !devour::agent::
             isValidWindowsTunnelHealthProbeConfiguration(changed),
        "non-canonical endpoint hostname was accepted");
    changed = valid;
    changed.endpoints[0].path = "/vpn/health?region=de";
    expect(
        !devour::agent::
             isValidWindowsTunnelHealthProbeConfiguration(changed),
        "query-bearing probe path was accepted");
    changed = valid;
    changed.endpoints[1].host =
        changed.endpoints[0].host;
    expect(
        !devour::agent::
             isValidWindowsTunnelHealthProbeConfiguration(changed),
        "duplicate endpoint host was accepted");
    changed = valid;
    changed.endpoints[1].faultDomain =
        changed.endpoints[0].faultDomain;
    expect(
        !devour::agent::
             isValidWindowsTunnelHealthProbeConfiguration(changed),
        "duplicate endpoint fault domain was accepted");
    changed = valid;
    changed.endpointTimeout = 249ms;
    expect(
        !devour::agent::
             isValidWindowsTunnelHealthProbeConfiguration(changed),
        "sub-minimum endpoint timeout was accepted");
    changed = valid;
    changed.staleAfter = 9s;
    expect(
        !devour::agent::
             isValidWindowsTunnelHealthProbeConfiguration(changed),
        "under-bounded stale interval was accepted");
}

void requestBindingValidationIsStrict()
{
    const auto valid = request();
    expect(
        devour::agent::isValidWindowsTunnelHealthProbeRequest(
            valid),
        "valid exact probe request was rejected");
    expect(
        devour::agent::isValidWindowsTunnelHealthProbeRequest(
            request(
                "de",
                AgentHealthProbePolicy::
                    TunnelNativeHttps204ConnectivityOnly)),
        "connectivity-only probe request was rejected");

    auto changed = valid;
    changed.interfaceLuid = 0U;
    expect(
        !devour::agent::isValidWindowsTunnelHealthProbeRequest(
            changed),
        "zero interface LUID was accepted");
    changed = valid;
    changed.expectedExitRegion = "DE";
    expect(
        !devour::agent::isValidWindowsTunnelHealthProbeRequest(
            changed),
        "non-canonical exit region was accepted");
    changed = valid;
    changed.selection.manifestVersion = 0U;
    expect(
        !devour::agent::isValidWindowsTunnelHealthProbeRequest(
            changed),
        "unversioned session selection was accepted");
    changed = valid;
    changed.policy =
        static_cast<AgentHealthProbePolicy>(0xffU);
    expect(
        !devour::agent::isValidWindowsTunnelHealthProbeRequest(
            changed),
        "unsupported probe policy was accepted");
    changed = valid;
    changed.policy =
        static_cast<AgentHealthProbePolicy>(2U);
    expect(
        !devour::agent::isValidWindowsTunnelHealthProbeRequest(
            changed),
        "unassigned adjacent probe policy was accepted");

    // The connectivity-only policy drops only the exit-region
    // assertion; every other binding stays mandatory.
    auto connectivityOnly = request(
        "de",
        AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly);
    connectivityOnly.expectedExitRegion = "DE";
    expect(
        !devour::agent::isValidWindowsTunnelHealthProbeRequest(
            connectivityOnly),
        "connectivity-only policy relaxed exit-region validation");
    connectivityOnly = request(
        "de",
        AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly);
    connectivityOnly.interfaceLuid = 0U;
    expect(
        !devour::agent::isValidWindowsTunnelHealthProbeRequest(
            connectivityOnly),
        "connectivity-only policy relaxed LUID binding");
}

void connectivityOnlyPolicyReachesEveryNativeCall()
{
    auto native = std::make_shared<FakeNativeApi>();
    native->setObservations(
        {
            .dnsHealthy = true,
            .httpsHealthy = true,
        },
        {});
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto probeRequest = request(
        "de",
        AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly);
    expect(
        probe.arm(probeRequest),
        "connectivity-only probe did not arm");

    const auto observed = waitForReady(probe, probeRequest);
    expect(
        observed.dnsHealthy && observed.egressHealthy &&
            !observed.hardFailure,
        "connectivity-only success was not aggregated");
    const auto calls = native->calls();
    expect(!calls.empty() && calls.size() <= 2U, "no independent endpoint was probed");
    for (const auto& call : calls) {
        expect(
            call.policy ==
                AgentHealthProbePolicy::
                    TunnelNativeHttps204ConnectivityOnly,
            "native probe lost the connectivity-only policy");
        expect(
            call.expectedExitRegion == "de",
            "connectivity-only probe dropped the carried region");
    }

    // A request that differs only in policy is a different exact
    // binding and must not be sampleable.
    expect(
        probe.sample(request("de")).hardFailure,
        "a differing probe policy was sampled as the armed request");
}

void realPublic204DoesNotRequirePrivateRegionHeader()
{
    using namespace devour::agent;
    const auto unknown = classifyWindowsTunnelProbeExitRegion("de", std::nullopt);
    const auto match = classifyWindowsTunnelProbeExitRegion("de", std::string_view("de"));
    const auto wrong = classifyWindowsTunnelProbeExitRegion("de", std::string_view("pl"));
    expect(unknown == WindowsTunnelProbeExitRegion::Unknown && match == WindowsTunnelProbeExitRegion::Matched &&
        wrong == WindowsTunnelProbeExitRegion::Mismatched, "optional region evidence lost its three distinct states");
    expect(classifyWindowsTunnelProbeExitRegion("de", std::string_view("invalid")) ==
        WindowsTunnelProbeExitRegion::Invalid && !classifyWindowsTunnelProbeHttpResponse(204U,
            WindowsTunnelProbeBinding::Bound, WindowsTunnelProbeExitRegion::Invalid).healthy,
        "malformed region announcement became a healthy temporary exit");
    // These are the complete relevant gstatic/Cloudflare response facts:
    // trusted HTTPS, HTTP 204, no X-Devour-Exit-Region field.
    const auto response = classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound, unknown);
    expect(response.healthy && !response.hardFailure && response.exitRegion == WindowsTunnelProbeExitRegion::Unknown,
        "a real public 204 was rejected because an operator-specific header was absent");
    expect(classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound, wrong).healthy &&
        !classifyWindowsTunnelProbeHttpResponse(302U, WindowsTunnelProbeBinding::Bound, unknown).healthy &&
        !classifyWindowsTunnelProbeHttpResponse(200U, WindowsTunnelProbeBinding::Bound, unknown).healthy &&
        classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound, match).healthy,
        "temporary exit was rejected or redirect/proxy CONNECT was accepted as origin connectivity");
    expect(!windowsTunnelProbeEgressHealthy(classifyWindowsTunnelProbeHttpResponse(204U,
        WindowsTunnelProbeBinding::ViaLocalProxy, wrong), true),
        "UDP DNS overrode an explicitly wrong exit announcement");
    for (const auto policy : {AgentHealthProbePolicy::TunnelNativeHttps204,
             AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly}) {
        for (const bool requireTcp : {false, true}) {
            auto native = std::make_shared<FakeNativeApi>();
            WindowsTunnelProbeEndpointObservation parsed{
                .dnsHealthy = true, .httpsHealthy = response.healthy,
                .detail = {.httpsAttempted = true, .httpStatus = 204U,
                    .binding = 1U, .exitRegion = unknown}};
            native->setObservations(parsed, parsed);
            WindowsTunnelHealthProbe probe(configuration(), native);
            auto bound = request("de", policy);
            bound.requireTcpEgress = requireTcp;
            expect(probe.arm(bound), "public endpoint shape fixture failed to arm");
            const auto observed = waitForReady(probe, bound);
            expect(observed.ready && observed.egressHealthy && !observed.hardFailure,
                "WG/AWG or userspace bound-TUN probe rejected a real no-header 204");
            for (const auto& call : native->calls()) {
                expect(requireTcp ? call.timeout > 4s && call.timeout <= 5s : call.timeout == 750ms,
                    "userspace probe reused WG timeout or WG timeout unexpectedly increased");
            }
        }
    }
    expect(windowsTunnelProbeAsyncSubmissionAccepted(false, 997U) &&
        windowsTunnelProbeAsyncSubmissionAccepted(true, 0U) &&
        !windowsTunnelProbeAsyncSubmissionAccepted(false, 12002U),
        "normal WinHTTP async IO_PENDING was treated as a completed probe failure");
}

void tcpGateDoesNotUseLocalProxyUdpDnsSubstitution()
{
    auto native = std::make_shared<FakeNativeApi>();
    native->setObservations({.dnsHealthy = true, .httpsHealthy = true,
        .detail = {.httpsAttempted = true, .httpStatus = 204U, .binding = 3U}}, {});
    WindowsTunnelHealthProbe probe(configuration(), native);
    auto bound = request();
    bound.requireTcpEgress = true;
    expect(probe.arm(bound), "TCP-only probe failed to arm");
    const auto observed = waitForReady(probe, bound);
    expect(observed.ready && observed.dnsHealthy && !observed.egressHealthy,
        "Hy2 TCP gate accepted local TLS interception plus UDP DNS instead of TUN TCP");
}

void failingChecksCarryDiagnosticDetailOnly()
{
    // DNS over the tunnel timed out on one endpoint; the other resolved but
    // its HTTPS answer came through a local proxy and the bound DNS proof got
    // no reply. That is reported (and logged) as failing checks with their
    // codes - never as a hard failure of the tunnel.
    devour::agent::WindowsTunnelProbeEndpointDetail dnsTimeout{
        .dnsIpv4Status = 1460U,
        .dnsIpv6Status = 1460U,
    };
    devour::agent::WindowsTunnelProbeEndpointDetail proxied{
        .dnsAddresses = 2U,
        .httpsAttempted = true,
        .httpStatus = 204U,
        .binding = static_cast<std::uint8_t>(
            static_cast<std::uint8_t>(
                devour::agent::WindowsTunnelProbeBinding::ViaLocalProxy) + 1U),
        .udpProofResult = devour::agent::WindowsDiagnosticNativeReason::DnsUnanswered,
    };
    expect(!(dnsTimeout == proxied) && proxied == proxied,
        "probe detail is not a comparable value");
    auto native = std::make_shared<FakeNativeApi>();
    native->setObservations(
        {.detail = dnsTimeout},
        {.dnsHealthy = true, .detail = proxied});
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto probeRequest = request("de");
    expect(probe.arm(probeRequest), "detail probe did not arm");
    const auto observed = waitForReady(probe, probeRequest);
    expect(observed.dnsHealthy && !observed.egressHealthy && !observed.hardFailure,
        "failing checks with diagnostic detail were not aggregated as soft");
}

void oneIndependentSuccessProducesExactHealthyEvidence()
{
    auto native = std::make_shared<FakeNativeApi>();
    native->setObservations(
        {
            .dnsHealthy = true,
            .httpsHealthy = true,
        },
        {});
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto probeRequest = request();
    expect(probe.arm(probeRequest), "valid probe did not arm");
    const auto initial = probe.sample(probeRequest);
    expect(
        !initial.ready && !initial.dnsHealthy &&
            !initial.egressHealthy && !initial.hardFailure,
        "initial asynchronous sample invented evidence");

    const auto observed = waitForReady(probe, probeRequest);
    expect(
        observed.dnsHealthy && observed.egressHealthy &&
            !observed.hardFailure,
        "independent endpoint success was not aggregated");
    const auto calls = native->calls();
    expect(!calls.empty() && calls.size() <= 2U, "no independent endpoint was probed");
    for (const auto& call : calls) {
        expect(
            call.interfaceLuid == probeRequest.interfaceLuid &&
                call.expectedExitRegion == "de" &&
                call.policy ==
                    AgentHealthProbePolicy::
                        TunnelNativeHttps204 &&
                call.timeout == 750ms,
            "native probe lost LUID, region, policy, or timeout "
            "binding");
    }
    expect(
        calls.size() == 1U || (calls[0].endpoint.host != calls[1].endpoint.host &&
            calls[0].endpoint.faultDomain != calls[1].endpoint.faultDomain),
        "native calls lost independent endpoint domains");
}

void allSoftFailuresRemainReadyButUnhealthy()
{
    auto native = std::make_shared<FakeNativeApi>();
    native->setObservations({}, {});
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto probeRequest = request();
    expect(probe.arm(probeRequest), "valid probe did not arm");
    const auto observed = waitForReady(probe, probeRequest);
    expect(
        observed.ready && !observed.dnsHealthy &&
            !observed.egressHealthy && !observed.hardFailure,
        "soft endpoint failures were overstated or hardened");
}

void foreignSplitOriginIsSkippedWithoutInventingFailureOrSuccess()
{
    using namespace devour::agent;
    MIB_IF_ROW2 corporate{};
    corporate.InterfaceLuid.Value = 72U;
    corporate.Type = IF_TYPE_PROP_VIRTUAL;
    corporate.OperStatus = IfOperStatusUp;
    corporate.InterfaceGuid.Data1 = 72U;
    const foreignvpn::Ipv4RouteClaim split{.network = 0x8ef80000U, .prefixLength = 13U,
        .interfaceId = 72U, .metric = 0U, .foreignVpn = true}; // 142.248.0.0/13
    WireGuardIpAddress google{.family = WireGuardAddressFamily::Ipv4};
    google.bytes[0] = 142U; google.bytes[1] = 250U; google.bytes[2] = 3U; google.bytes[3] = 8U;
    WireGuardIpAddress alternative{.family = WireGuardAddressFamily::Ipv4};
    alternative.bytes[0] = 1U; alternative.bytes[1] = 1U; alternative.bytes[2] = 1U; alternative.bytes[3] = 1U;
    const auto routes = [&](const WireGuardIpAddress& address) {
        const auto destination = (static_cast<std::uint32_t>(address.bytes[0]) << 24U) |
            (static_cast<std::uint32_t>(address.bytes[1]) << 16U) |
            (static_cast<std::uint32_t>(address.bytes[2]) << 8U) | address.bytes[3];
        const bool diverted = foreignvpn::ipv4PrefixContains(split, destination);
        WindowsTunnelProbeOriginRoute result{.interfaceLuid = diverted ? 72U : 71U, .sourceOwned = true,
            .foreignVpn = diverted && isWindowsForeignVpnInterface(corporate)};
        result.interfaceGuid[0] = diverted ? 72U : 71U;
        return result;
    };
    const auto selected = selectWindowsTunnelProbeOrigins(std::vector{google, alternative}, 71U, routes);
    expect(selected.addresses == std::vector{alternative} && selected.skippedForeignRoutes == 1U &&
        !foreignvpn::fullIpv4ForeignVpn(std::span{&split, 1U}),
        "a narrow foreign /13 was not skipped independently, or became a full-tunnel refusal");
    const auto skipped = selectWindowsTunnelProbeOrigins(std::vector{google}, 71U, routes);
    expect(skipped.addresses.empty() && skipped.skippedForeignRoutes == 1U,
        "diverted-only origin was treated as applicable to tunnel health");
    auto native = std::make_shared<FakeNativeApi>();
    native->setObservations({.dnsHealthy = true, .detail = {.skippedForeignRoutes = 1U}, .inconclusive = true},
        {.dnsHealthy = true, .httpsHealthy = true});
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto value = request();
    expect(probe.arm(value), "split-origin alternative probe failed to arm");
    const auto healthy = waitForReady(probe, value);
    expect(healthy.egressHealthy && !healthy.hardFailure && !healthy.inconclusive,
        "a skipped foreign origin suppressed the other origin's actual TCP proof");
    probe.stop();
    native->setObservations({.dnsHealthy = true, .detail = {.skippedForeignRoutes = 1U}, .inconclusive = true},
        {.dnsHealthy = true, .detail = {.skippedForeignRoutes = 1U}, .inconclusive = true});
    expect(probe.arm(value), "skipped-only probe failed to rearm");
    const auto unavailable = waitForReady(probe, value);
    expect(unavailable.ready && unavailable.inconclusive && !unavailable.egressHealthy &&
        !unavailable.hardFailure && unavailable.consecutiveFailures == 0U,
        "skipped-only cycle invented TCP success or accumulated a reconnect failure");
}

void unrelatedBindingFailureDoesNotOverrideSuccess()
{
    auto native = std::make_shared<FakeNativeApi>();
    native->setObservations(
        {
            .dnsHealthy = true,
            .httpsHealthy = true,
        },
        {
            .dnsHealthy = true,
            .hardFailure = true,
        });
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto probeRequest = request();
    expect(probe.arm(probeRequest), "valid probe did not arm");
    const auto observed = waitForReady(probe, probeRequest);
    expect(
        observed.dnsHealthy && observed.egressHealthy &&
            !observed.hardFailure,
        "unrelated bad endpoint erased a valid bound origin proof");
}

void exactRequestMismatchAndStopFailClosed()
{
    auto native = std::make_shared<FakeNativeApi>();
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto active = request();
    expect(probe.arm(active), "valid probe did not arm");
    auto wrong = active;
    wrong.interfaceLuid += 1U;
    expect(
        probe.sample(wrong).hardFailure,
        "wrong interface request was sampled");
    probe.stop();
    expect(
        probe.sample(active).hardFailure,
        "stopped probe retained prior exact binding");
}

void rearmIgnoresLateGenerationResult()
{
    auto native = std::make_shared<FakeNativeApi>();
    native->blockFirstGerman();
    native->succeedForDutch();
    native->setObservations(
        {
            .dnsHealthy = true,
            .httpsHealthy = true,
            .hardFailure = true,
        },
        {});
    WindowsTunnelHealthProbe probe(configuration(), native);
    const auto oldRequest = request("de");
    expect(probe.arm(oldRequest), "old probe did not arm");
    expect(
        native->waitUntilBlocked(),
        "old generation did not enter native probe");

    const auto replacement = request("nl");
    expect(probe.arm(replacement), "replacement probe did not arm");
    expect(
        probe.sample(oldRequest).hardFailure,
        "old request remained sampleable after rearm");
    native->release();

    const auto observed = waitForReady(probe, replacement);
    expect(
        observed.dnsHealthy && observed.egressHealthy &&
            !observed.hardFailure,
        "late old-generation result contaminated replacement");
}

void probeVerdictsNeverHardFailOnLocalProxyOrTls()
{
    using devour::agent::WindowsTunnelProbeBinding;
    using devour::agent::classifyWindowsTunnelProbeBinding;
    using devour::agent::windowsTunnelProbeEgressHealthy;
    using devour::agent::windowsTunnelProbeErrorIsHard;
    using devour::agent::isWindowsLoopbackAddress;
    using devour::agent::WireGuardAddressFamily;
    using devour::agent::WireGuardIpAddress;

    // Only a proven leak is hard.
    const auto bound = classifyWindowsTunnelProbeBinding(WindowsTunnelProbeBinding::Bound);
    const auto unproven = classifyWindowsTunnelProbeBinding(WindowsTunnelProbeBinding::Unproven);
    const auto escaped = classifyWindowsTunnelProbeBinding(WindowsTunnelProbeBinding::Escaped);
    const auto proxied = classifyWindowsTunnelProbeBinding(WindowsTunnelProbeBinding::ViaLocalProxy);
    expect(bound.healthy && !bound.hardFailure && !unproven.healthy && !unproven.hardFailure &&
               !escaped.healthy && escaped.hardFailure,
        "direct probe verdicts changed");
    // A local proxy (antivirus web filter) carried the request: inconclusive,
    // never healthy by itself and never a hard failure.
    expect(!proxied.healthy && !proxied.hardFailure && proxied.viaLocalProxy,
        "a local-proxy probe was proven or treated as a leak");

    // Egress requires strict bound HTTPS; UDP DNS cannot substitute for it.
    expect(windowsTunnelProbeEgressHealthy(bound, false) &&
               !windowsTunnelProbeEgressHealthy(proxied, true) &&
               !windowsTunnelProbeEgressHealthy(proxied, false) &&
               !windowsTunnelProbeEgressHealthy(unproven, true) &&
               !windowsTunnelProbeEgressHealthy(escaped, true),
        "egress proof rule changed");

    // TLS trouble (interception, unreachable revocation) is soft.
    constexpr std::uint32_t SecureFailure = 12175U;  // ERROR_WINHTTP_SECURE_FAILURE
    constexpr std::uint32_t InvalidUrl = 12005U;     // ERROR_WINHTTP_INVALID_URL
    constexpr std::uint32_t Timeout = 12002U;        // ERROR_WINHTTP_TIMEOUT
    expect(!windowsTunnelProbeErrorIsHard(SecureFailure) && !windowsTunnelProbeErrorIsHard(Timeout) &&
               windowsTunnelProbeErrorIsHard(InvalidUrl),
        "TLS failure became a hard probe failure");

    WireGuardIpAddress v4{.family = WireGuardAddressFamily::Ipv4};
    v4.bytes[0] = 127U;
    v4.bytes[3] = 1U;
    WireGuardIpAddress v6{.family = WireGuardAddressFamily::Ipv6};
    v6.bytes[15] = 1U;
    WireGuardIpAddress mapped{.family = WireGuardAddressFamily::Ipv6};
    mapped.bytes[10] = 0xffU;
    mapped.bytes[11] = 0xffU;
    mapped.bytes[12] = 127U;
    mapped.bytes[15] = 1U;
    WireGuardIpAddress tunnel{.family = WireGuardAddressFamily::Ipv4};
    tunnel.bytes[0] = 10U;
    tunnel.bytes[1] = 9U;
    tunnel.bytes[2] = 1U;
    tunnel.bytes[3] = 2U;
    expect(isWindowsLoopbackAddress(v4) && isWindowsLoopbackAddress(v6) &&
               isWindowsLoopbackAddress(mapped) && !isWindowsLoopbackAddress(tunnel),
        "loopback detection changed");
}

void boundDnsProofMessagesAreExact()
{
    using devour::agent::makeWindowsTunnelProbeDnsQuery;
    using devour::agent::isWindowsTunnelProbeDnsAnswer;

    const auto query = makeWindowsTunnelProbeDnsQuery(0x1234U, "www.gstatic.com");
    const std::vector<std::uint8_t> expectedQuery{
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        3, 'w', 'w', 'w', 7, 'g', 's', 't', 'a', 't', 'i', 'c', 3, 'c', 'o', 'm', 0,
        0x00, 0x01, 0x00, 0x01};
    expect(query == expectedQuery, "DNS query encoding changed");
    expect(makeWindowsTunnelProbeDnsQuery(1U, "").empty() &&
               makeWindowsTunnelProbeDnsQuery(1U, "bad..name").empty() &&
               makeWindowsTunnelProbeDnsQuery(1U, "under_score.example").empty() &&
               makeWindowsTunnelProbeDnsQuery(1U, std::string(64U, 'a') + ".com").empty(),
        "an invalid name produced a DNS query");

    // A well-formed answer: same id, response, NOERROR, same question, 1 answer.
    std::vector<std::uint8_t> answer = query;
    answer[2] = 0x81U;
    answer[3] = 0x80U;
    answer[7] = 0x01U;
    answer.insert(answer.end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                                 0x00, 0x04, 142, 250, 74, 99});
    expect(isWindowsTunnelProbeDnsAnswer(answer, query), "a valid DNS answer was rejected");

    auto wrongId = answer;
    wrongId[1] ^= 0xffU;
    auto notResponse = answer;
    notResponse[2] = 0x01U;
    auto serverFailure = answer;
    serverFailure[3] = 0x82U;
    auto noAnswers = answer;
    noAnswers[7] = 0x00U;
    auto otherQuestion = answer;
    otherQuestion[14] = 'x';
    const std::vector<std::uint8_t> truncated(answer.begin(), answer.begin() + 20);
    for (const auto& bad : {wrongId, notResponse, serverFailure, noAnswers, otherQuestion, truncated}) {
        expect(!isWindowsTunnelProbeDnsAnswer(bad, query), "a mismatched DNS reply was accepted");
    }
}

void dnsAnswerSectionIsParsedWithinBounds()
{
    using devour::agent::makeWindowsTunnelProbeDnsQuery;
    using devour::agent::isWindowsTunnelProbeDnsAnswer;

    const auto query = makeWindowsTunnelProbeDnsQuery(0x4242U, "www.gstatic.com");
    auto header = query;
    header[2] = 0x81U;
    header[3] = 0x80U;
    header[7] = 0x01U; // ANCOUNT = 1

    // Codex counterexample: ANCOUNT says 1, but no record follows.
    expect(!isWindowsTunnelProbeDnsAnswer(header, query),
        "an answer count without an answer record was accepted");

    // CNAME (compressed owner, uncompressed target) followed by an A record
    // whose owner is a pointer to the CNAME target.
    auto chain = header;
    chain[7] = 0x02U;
    const std::size_t cnameTarget = chain.size() + 12U;
    chain.insert(chain.end(), {0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                               0x00, 0x0a, 6, 'g', 's', 't', 'a', 't', 'i', 'c', 0xc0, 0x18});
    chain.insert(chain.end(), {static_cast<std::uint8_t>(0xc0U | (cnameTarget >> 8U)),
                               static_cast<std::uint8_t>(cnameTarget & 0xffU),
                               0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                               0x00, 0x04, 142, 250, 74, 99});
    expect(isWindowsTunnelProbeDnsAnswer(chain, query), "a CNAME chain ending in A was rejected");

    // Only a CNAME: no address record.
    auto onlyCname = header;
    onlyCname.insert(onlyCname.end(), {0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                                       0x00, 0x02, 0xc0, 0x0c});
    expect(!isWindowsTunnelProbeDnsAnswer(onlyCname, query), "a CNAME-only answer was accepted");

    // A record with the wrong data length, truncated data, a forward pointer.
    auto wrongLength = header;
    wrongLength.insert(wrongLength.end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                                           0x00, 0x05, 1, 2, 3, 4, 5});
    auto truncated = header;
    truncated.insert(truncated.end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                                       0x00, 0x04, 1, 2});
    auto forward = header;
    forward.insert(forward.end(), {0xc0, 0xff, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3c,
                                   0x00, 0x04, 1, 2, 3, 4});
    auto otherClass = header;
    otherClass.insert(otherClass.end(), {0xc0, 0x0c, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x3c,
                                         0x00, 0x04, 1, 2, 3, 4});
    for (const auto& bad : {wrongLength, truncated, forward, otherClass}) {
        expect(!isWindowsTunnelProbeDnsAnswer(bad, query), "a malformed answer record was accepted");
    }
}

void dnsProofUsesPublicProfileServersFirst()
{
    using devour::agent::windowsTunnelProbeDnsProofResolvers;
    using devour::agent::WindowsTunnelProbeLocalPrefix;
    using devour::agent::WireGuardAddressFamily;
    using devour::agent::WireGuardIpAddress;
    const auto v4 = [](std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
        WireGuardIpAddress address{.family = WireGuardAddressFamily::Ipv4};
        address.bytes[0] = a;
        address.bytes[1] = b;
        address.bytes[2] = c;
        address.bytes[3] = d;
        return address;
    };
    const std::vector<WireGuardIpAddress> configured{
        v4(10, 9, 0, 1),      // private: may be the entry itself
        v4(45, 0, 0, 1),      // inside the tunnel's own subnet
        v4(9, 9, 9, 9),       // public: used first
        v4(100, 64, 0, 1),    // CGNAT
        v4(169, 254, 1, 1),   // link-local
        v4(127, 0, 0, 1),     // loopback
        v4(1, 1, 1, 1),       // public, and a fallback too: listed once
    };
    const std::vector<WindowsTunnelProbeLocalPrefix> tunnel{{v4(45, 0, 0, 2), 24U}};
    const auto resolvers = windowsTunnelProbeDnsProofResolvers(configured, tunnel);
    expect(resolvers == std::vector<WireGuardIpAddress>{v4(9, 9, 9, 9), v4(1, 1, 1, 1), v4(8, 8, 8, 8)},
        "DNS proof resolvers were not the public profile servers then the fallbacks");
    expect(windowsTunnelProbeDnsProofResolvers({}, {}) ==
               std::vector<WireGuardIpAddress>{v4(1, 1, 1, 1), v4(8, 8, 8, 8)},
        "a profile without public DNS did not use the fallbacks");

    // Fallbacks obey the same rule: one inside the tunnel's own subnet is
    // dropped (and an excluded configured server cannot come back that way);
    // with both inside, nothing is left and the proof is not attempted.
    const std::vector<WindowsTunnelProbeLocalPrefix> oneInside{{v4(1, 1, 1, 2), 24U}};
    expect(windowsTunnelProbeDnsProofResolvers(std::vector<WireGuardIpAddress>{v4(1, 1, 1, 1)}, oneInside) ==
               std::vector<WireGuardIpAddress>{v4(8, 8, 8, 8)},
        "a fallback inside the tunnel subnet was used");
    const std::vector<WindowsTunnelProbeLocalPrefix> bothInside{{v4(1, 1, 1, 2), 24U}, {v4(8, 8, 8, 2), 24U}};
    expect(windowsTunnelProbeDnsProofResolvers({}, bothInside).empty(),
        "fallbacks inside the tunnel subnets were used");
}

void establishmentRetriesSoftCyclesPromptly()
{
    using devour::agent::windowsTunnelProbeNextDelay;
    expect(windowsTunnelProbeNextDelay(false, 15s) == 2s &&
               windowsTunnelProbeNextDelay(true, 15s) == 5s &&
               windowsTunnelProbeNextDelay(false, 1s) == 1s,
        "probe retry schedule during establishment changed");
    const auto started = std::chrono::steady_clock::time_point(1s);
    const auto firstFailureEnd = devour::agent::windowsTunnelProbeNextStart(started, true, 1s) +
        devour::agent::WindowsTunnelProbeCycleTimeout;
    const auto secondFailureEnd = devour::agent::windowsTunnelProbeNextStart(
        started + 5s, true, 1s) + devour::agent::WindowsTunnelProbeCycleTimeout;
    expect(firstFailureEnd - started == 10s && secondFailureEnd - started == 15s &&
        devour::agent::windowsTunnelProbeNextStart(started + 5s, true, 60s) == started + 10s,
        "post-Online cadence added cycle duration to the five-second start interval or exceeded 20s");
}

class DnsQueryFixture final : public devour::agent::IWindowsTunnelProbeDnsQuery {
public:
    devour::agent::WindowsTunnelProbeDnsResult snapshot() const override { return result; }
    void wait(std::chrono::milliseconds) noexcept override { ++waits; if (completeOnWait) result = next; }
    void cancel() noexcept override { cancelled = true; }
    devour::agent::WindowsTunnelProbeDnsResult result;
    devour::agent::WindowsTunnelProbeDnsResult next;
    unsigned waits{0U};
    bool cancelled{false};
    bool completeOnWait{false};
};

void dnsUsesFirstSuccessfulCarriedFamilyAndCancelsPendingFamily()
{
    using namespace devour::agent;
    WireGuardIpAddress ipv4{.family = WireGuardAddressFamily::Ipv4};
    ipv4.bytes[0] = 142U; ipv4.bytes[1] = 250U; ipv4.bytes[3] = 3U;
    WireGuardIpAddress ipv6{.family = WireGuardAddressFamily::Ipv6};
    ipv6.bytes[0] = 0x26U; ipv6.bytes[1] = 0x06U; ipv6.bytes[15] = 1U;
    for (const std::size_t winner : {0U, 1U}) {
        const auto a = std::make_shared<DnsQueryFixture>();
        const auto aaaa = std::make_shared<DnsQueryFixture>();
        const std::array<std::shared_ptr<IWindowsTunnelProbeDnsQuery>, 2U> queries{a, aaaa};
        (winner == 0U ? a : aaaa)->result = {.completed = true, .status = 0U,
            .addresses = {winner == 0U ? ipv4 : ipv6}};
        WindowsTunnelProbeEndpointDetail detail;
        const auto result = resolveWindowsTunnelProbeDnsQueries(queries, 5s, detail);
        expect(result.size() == 1U && result[0] == (winner == 0U ? ipv4 : ipv6) &&
            a->waits == 0U && aaaa->waits == 0U && a->cancelled && aaaa->cancelled,
            "successful A/AAAA waited for the other pending native query or lost callback cancellation");
    }
    const auto noA = std::make_shared<DnsQueryFixture>();
    const auto delayedAaaa = std::make_shared<DnsQueryFixture>();
    noA->result = {.completed = true, .status = 9501U}; // DNS_INFO_NO_RECORDS
    delayedAaaa->completeOnWait = true;
    delayedAaaa->next = {.completed = true, .status = 0U, .addresses = {ipv6}};
    WindowsTunnelProbeEndpointDetail detail;
    expect(resolveWindowsTunnelProbeDnsQueries({noA, delayedAaaa}, 5s, detail) == std::vector{ipv6} &&
        delayedAaaa->waits == 1U && delayedAaaa->cancelled,
        "failed first family aborted a successful second native family");
    expect(windowsTunnelProbeDnsBudget(5s) == 2500ms && windowsTunnelProbeDnsBudget(2s) == 1s &&
        windowsTunnelProbeDnsBudget(250ms) == 125ms,
        "DNS exceeded 2.5s or consumed all remaining HTTPS time");
    const auto ownA = std::make_shared<DnsQueryFixture>();
    const auto divertedAaaa = std::make_shared<DnsQueryFixture>();
    ownA->completeOnWait = true;
    ownA->next = {.completed = true, .status = 0U, .addresses = {ipv4}};
    divertedAaaa->result = {.completed = true, .status = 0U, .addresses = {ipv6}};
    expect(resolveWindowsTunnelProbeDnsQueries({ownA, divertedAaaa}, 5s, detail, {},
            [](const auto& address) { return address.family == WireGuardAddressFamily::Ipv4; }) ==
                std::vector{ipv4} && ownA->waits == 1U && ownA->cancelled && divertedAaaa->cancelled,
        "diverted first-family probe origin cancelled a pending own-path alternative");
    const auto cancelled = std::make_shared<DnsQueryFixture>();
    std::stop_source stop; stop.request_stop();
    expect(resolveWindowsTunnelProbeDnsQueries({cancelled, {}}, 5s, detail, stop.get_token()).empty() &&
        cancelled->cancelled && cancelled->waits == 0U,
        "pre-cancelled DNS waited for a new native completion");
}

void actualTunnelRoutesDetermineFamiliesAndAvAcceptance()
{
    using namespace devour::agent;
    WireGuardIpAddress v4{.family = WireGuardAddressFamily::Ipv4};
    v4.bytes[0] = 10U; v4.bytes[1] = 66U; v4.bytes[3] = 2U;
    WireGuardIpAddress v6{.family = WireGuardAddressFamily::Ipv6};
    v6.bytes[0] = 0xfdU; v6.bytes[15] = 2U;
    WireGuardIpAddress linkLocal{.family = WireGuardAddressFamily::Ipv6};
    linkLocal.bytes[0] = 0xfeU; linkLocal.bytes[1] = 0x80U; linkLocal.bytes[15] = 1U;
    WireGuardIpAddress zero4{.family = WireGuardAddressFamily::Ipv4};
    WireGuardIpAddress high4 = zero4; high4.bytes[0] = 128U;
    WireGuardIpAddress zero6{.family = WireGuardAddressFamily::Ipv6};
    WireGuardIpAddress high6 = zero6; high6.bytes[0] = 128U;
    const std::vector<WireGuardIpAddress> local{v4, linkLocal};
    const std::vector<WindowsTunnelProbeLocalPrefix> openVpnRoutes{{zero4, 1U}, {high4, 1U}, {zero6, 0U}};
    const auto openVpn = windowsTunnelProbeCarriedFamilies(local, openVpnRoutes);
    expect(openVpn.ipv4 && !openVpn.ipv6,
        "IPv4-only OpenVPN plus underlay/link-local IPv6 admitted AAAA egress");
    const auto dual = windowsTunnelProbeCarriedFamilies(std::vector{v4, v6},
        std::vector<WindowsTunnelProbeLocalPrefix>{{zero4, 0U}, {zero6, 1U}, {high6, 1U}});
    expect(dual.ipv4 && dual.ipv6 &&
        !windowsTunnelProbeCarriedFamilies(std::vector{v6}, std::vector<WindowsTunnelProbeLocalPrefix>{{zero6, 1U}}).ipv6,
        "dual-stack full tunnel or incomplete split-route family was classified incorrectly");
    std::vector<WindowsTunnelProbeLocalPrefix> lanRoutes;
    for (const auto& prefix : wireGuardLanAllowedNetworks())
        lanRoutes.push_back({prefix.address, prefix.prefixLength});
    lanRoutes.push_back({v4,32U});
    const auto lan = windowsTunnelProbeCarriedFamilies(std::vector{v4,v6},lanRoutes);
    expect(lan.ipv4 && lan.ipv6, "exact LAN complement plus private DNS host lost Internet probe families");
    lanRoutes.erase(lanRoutes.begin());
    const auto missing = windowsTunnelProbeCarriedFamilies(std::vector{v4,v6},lanRoutes);
    expect(!missing.ipv4 && missing.ipv6, "incomplete LAN complement gained Internet probe coverage");
    WindowsTunnelProbeOriginRoute route{.interfaceLuid = 71U, .sourceOwned = true};
    route.interfaceGuid[0] = 9U;
    expect(windowsTunnelProbeOriginRouteStable(route, route, 71U),
        "same owned best route could not prove the origin beneath a local TLS scanner");
    auto changed = route; changed.interfaceLuid = 72U;
    expect(!windowsTunnelProbeOriginRouteStable(route, changed, 71U), "foreign best route accepted AV redirect");
    changed = route; changed.interfaceGuid[1] = 1U;
    expect(!windowsTunnelProbeOriginRouteStable(route, changed, 71U), "replaced adapter GUID accepted AV redirect");
    changed = route; changed.sourceOwned = false;
    expect(!windowsTunnelProbeOriginRouteStable(route, changed, 71U), "foreign source accepted AV redirect");
    const auto av = classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::BoundViaLocalProxy,
        WindowsTunnelProbeExitRegion::Unknown);
    expect(av.healthy && !av.hardFailure &&
        !classifyWindowsTunnelProbeHttpResponse(302U, WindowsTunnelProbeBinding::BoundViaLocalProxy,
            WindowsTunnelProbeExitRegion::Unknown).healthy &&
        classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::BoundViaLocalProxy,
            WindowsTunnelProbeExitRegion::Mismatched).healthy &&
        windowsTunnelProbeResolutionOptionAccepted(false, 12009U) &&
        !windowsTunnelProbeResolutionOptionAccepted(false, 87U),
        "valid public AV-scanned 204 or optional Windows 1809 resolution fallback was rejected, or bad response accepted");
}

void inverseProbeUsesOwnedSourcesAndRefusesMissingDnsBeforeAnyNativeIo()
{
    using namespace devour::agent;
    WireGuardIpAddress v4{.family = WireGuardAddressFamily::Ipv4};
    v4.bytes = {10U, 66U, 0U, 2U};
    WireGuardIpAddress v6{.family = WireGuardAddressFamily::Ipv6};
    v6.bytes[0] = 0xfdU; v6.bytes[15] = 2U;
    WireGuardIpAddress linkLocal{.family = WireGuardAddressFamily::Ipv6};
    linkLocal.bytes[0] = 0xfeU; linkLocal.bytes[1] = 0x80U;
    const auto bound = windowsTunnelProbeBoundSourceFamilies(std::vector{v4, v6});
    expect(bound.ipv4 && bound.ipv6 &&
               !windowsTunnelProbeCarriedFamilies(std::vector{v4, v6}, {}).ipv4 &&
               !windowsTunnelProbeBoundSourceFamilies(std::vector{linkLocal}).ipv6,
           "inverse source-bound families required default capture or accepted link-local IPv6");

    unsigned dnsReads = 0U, routeWrites = 0U;
    WindowsSystemTunnelProbeNativeApi native({
        .active = [] { return true; },
        .dnsServers = [&](const std::uint64_t luid) -> std::optional<std::vector<WireGuardIpAddress>> {
            ++dnsReads;
            expect(luid == 77U, "inverse probe changed its exact interface binding");
            return std::nullopt;
        },
        .ensureRoutes = [&](std::uint64_t, std::string_view, std::span<const WireGuardIpAddress>) {
            ++routeWrites; return false;
        },
    });
    const auto endpoint = configuration().endpoints[0];
    const auto failed = native.probeEndpointBounded(77U, endpoint, "de",
        AgentHealthProbePolicy::TunnelNativeHttps204, 750ms, {});
    expect(!failed.dnsHealthy && !failed.httpsHealthy && !failed.hardFailure &&
               dnsReads == 1U && routeWrites == 0U,
           "incomplete inverse DNS fell back to native interface/process DNS or route mutation");
    WireGuardIpAddress signedDns;
    signedDns.bytes = {1U, 1U, 1U, 1U};
    const auto standby = native.probeStandbyEndpointBounded(77U, endpoint, "de",
        AgentHealthProbePolicy::TunnelNativeHttps204, std::vector{signedDns}, 750ms, {});
    expect(!standby.dnsHealthy && !standby.httpsHealthy && !standby.hardFailure &&
               dnsReads == 2U && routeWrites == 0U,
           "inverse standby queried signed DNS without a fresh owned prepared-slot binding");
    std::stop_source cancelled; cancelled.request_stop();
    static_cast<void>(native.probeEndpointBounded(77U, endpoint, "de",
        AgentHealthProbePolicy::TunnelNativeHttps204, 750ms, cancelled.get_token()));
    expect(dnsReads == 2U && routeWrites == 0U,
           "cancelled inverse probe reached a new DNS/route owner");
}

struct CompatibilityState {
    devour::agent::WindowsTunnelProbeOriginRoute route;
    devour::agent::WindowsTunnelProbeBinding peer{devour::agent::WindowsTunnelProbeBinding::Bound};
    devour::agent::WireGuardIpAddress target;
    devour::agent::WireGuardIpAddress boundSource;
    std::uint32_t boundIndex{0U};
    unsigned sockets{0U};
    unsigned routes{0U};
    unsigned httpWrites{0U};
    bool certificateValid{true};
    bool certificateIntercepted{false};
    bool handshakeClosed{false};
    std::uint32_t handshakeError{0U};
    bool validated{false};
    bool sourceOwned{true};
    bool changeGuid{false};
    bool received{false};
    bool splitTlsRecords{false};
    unsigned decryptedRecords{0U};
    std::string tlsHostname;
    std::string request;
    std::string headers{"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"};
};

class CompatibilityTls final : public devour::agent::IWindowsDiagnosticTlsContext {
public:
    explicit CompatibilityTls(std::shared_ptr<CompatibilityState> state) : state_(std::move(state)) {}
    devour::agent::WindowsDiagnosticTlsTransfer handshake(std::span<const std::uint8_t>,
        std::vector<std::uint8_t>& output) noexcept override {
        output.clear();
        if (state_->handshakeError)
            return {devour::agent::WindowsDiagnosticTlsStatus::Failed, 0U, state_->handshakeError};
        return {state_->handshakeClosed ? devour::agent::WindowsDiagnosticTlsStatus::Closed
                                        : devour::agent::WindowsDiagnosticTlsStatus::Complete, 0U};
    }
    bool validatePeer(const devour::agent::WindowsDiagnosticApprovedEndpoint& endpoint) noexcept override {
        state_->validated = state_->certificateValid && endpoint.asciiHost == state_->tlsHostname &&
            !endpoint.publicSpkiSha256.has_value();
        return state_->validated;
    }
    bool peerIntercepted() noexcept override { return state_->certificateIntercepted; }
    bool encrypt(std::span<const std::uint8_t> plaintext, std::vector<std::uint8_t>& output) noexcept override {
        if (!state_->validated) return false;
        state_->request.assign(reinterpret_cast<const char*>(plaintext.data()), plaintext.size());
        ++state_->httpWrites;
        output = {1U}; return true;
    }
    devour::agent::WindowsDiagnosticTlsTransfer decrypt(std::span<const std::uint8_t> input,
        std::vector<std::uint8_t>& output) noexcept override {
        if (state_->splitTlsRecords) {
            const auto half = state_->headers.size() / 2U;
            const auto part = state_->decryptedRecords++ == 0U ? state_->headers.substr(0U, half)
                : state_->headers.substr(half);
            output.assign(part.begin(), part.end());
            return {devour::agent::WindowsDiagnosticTlsStatus::Complete, 1U};
        }
        output.assign(state_->headers.begin(), state_->headers.end());
        return {devour::agent::WindowsDiagnosticTlsStatus::Complete, input.size()};
    }
private:
    std::shared_ptr<CompatibilityState> state_;
};

class CompatibilitySocketFixture final : public devour::agent::IWindowsTunnelProbeCompatibilitySocket {
public:
    explicit CompatibilitySocketFixture(std::shared_ptr<CompatibilityState> state) : state_(std::move(state)) {}
    bool bind(std::uint32_t index, const devour::agent::WireGuardIpAddress& source) noexcept override {
        state_->boundIndex = index; state_->boundSource = source; return true;
    }
    bool connect(const devour::agent::WireGuardIpAddress& target,
        std::chrono::steady_clock::time_point deadline, std::stop_token stop) noexcept override {
        state_->target = target;
        return !stop.stop_requested() && std::chrono::steady_clock::now() < deadline &&
            target.family == state_->boundSource.family;
    }
    bool bound(std::uint32_t index, const devour::agent::WireGuardIpAddress& source) noexcept override {
        return state_->sourceOwned && index == state_->boundIndex && source == state_->boundSource;
    }
    devour::agent::WindowsTunnelProbeBinding peerBinding(const devour::agent::WireGuardIpAddress&) noexcept override {
        return state_->peer;
    }
    bool send(std::span<const std::uint8_t>, std::chrono::steady_clock::time_point deadline,
        std::stop_token stop) noexcept override { return !stop.stop_requested() && std::chrono::steady_clock::now() < deadline; }
    std::size_t receive(std::span<std::uint8_t> bytes, std::chrono::steady_clock::time_point,
        std::stop_token) noexcept override {
        if (state_->received || bytes.empty()) return 0U;
        state_->received = true; bytes[0] = 1U;
        if (state_->splitTlsRecords && bytes.size() > 1U) { bytes[1] = 2U; return 2U; }
        return 1U;
    }
private:
    std::shared_ptr<CompatibilityState> state_;
};

class CompatibilityPlatformFixture final : public devour::agent::IWindowsTunnelProbeCompatibilityPlatform {
public:
    explicit CompatibilityPlatformFixture(std::shared_ptr<CompatibilityState> state) : state_(std::move(state)) {}
    devour::agent::WindowsTunnelProbeOriginRoute route(const devour::agent::WireGuardIpAddress&) noexcept override {
        auto result = state_->route;
        if (state_->routes++ != 0U && state_->changeGuid) result.interfaceGuid[1] ^= 1U;
        return result;
    }
    std::unique_ptr<devour::agent::IWindowsTunnelProbeCompatibilitySocket> openSocket(
        devour::agent::WireGuardAddressFamily family) override {
        if (family != state_->route.sourceAddress.family) return {};
        ++state_->sockets;
        return std::make_unique<CompatibilitySocketFixture>(state_);
    }
    std::unique_ptr<devour::agent::IWindowsDiagnosticTlsContext> openTls(const std::string& hostname) override {
        state_->tlsHostname = hostname;
        return std::make_unique<CompatibilityTls>(state_);
    }
private:
    std::shared_ptr<CompatibilityState> state_;
};

void windows1809DispatchUsesNumericSourceBoundOriginalHostTls()
{
    using namespace devour::agent;
    WireGuardIpAddress target{.family = WireGuardAddressFamily::Ipv4};
    target.bytes[0] = 142U; target.bytes[1] = 250U; target.bytes[3] = 3U;
    const auto makeState = [] {
        const auto state = std::make_shared<CompatibilityState>();
        state->route.interfaceLuid = 71U;
        state->route.interfaceGuid[0] = 9U;
        state->route.sourceOwned = true;
        state->route.sourceAddress.family = WireGuardAddressFamily::Ipv4;
        state->route.sourceAddress.bytes[0] = 10U;
        state->route.sourceAddress.bytes[3] = 2U;
        return state;
    };
    const auto endpoint = configuration().endpoints[0];
    const auto invoke = [&](const std::shared_ptr<CompatibilityState>& state, const std::uint32_t error = 12009U) {
        CompatibilityPlatformFixture platform(state);
        return requestWindowsTunnelProbeCompatibilityHttps(error, platform, 71U, 91U,
            endpoint, "de", target, std::chrono::steady_clock::now() + 1s);
    };
    for (const auto peer : {WindowsTunnelProbeBinding::Bound, WindowsTunnelProbeBinding::ViaLocalProxy}) {
        const auto state = makeState(); state->peer = peer;
        const auto result = invoke(state);
        expect(result.healthy && state->sockets == 1U && state->routes == 2U && state->target == target &&
            state->boundIndex == 91U && state->boundSource == state->route.sourceAddress && state->validated &&
            state->tlsHostname == endpoint.host && state->request.find("Host: " + endpoint.host) != std::string::npos,
            "Windows 1809 fallback re-resolved a family, lost numeric/source binding, rejected proven AV, or changed TLS hostname");
    }
    const auto unsupportedError = makeState();
    expect(!invoke(unsupportedError, 87U).healthy && unsupportedError->sockets == 0U,
        "an unrelated WinHTTP option error dispatched the compatibility transport");
    const auto splitRecords = makeState(); splitRecords->splitTlsRecords = true;
    expect(invoke(splitRecords).healthy && splitRecords->decryptedRecords == 2U,
        "fallback waited for more TCP bytes instead of decrypting coalesced TLS records with split headers");
    const auto badCertificate = makeState(); badCertificate->certificateValid = false;
    const auto refused = invoke(badCertificate);
    expect(!refused.healthy && !refused.intercepted && badCertificate->httpWrites == 0U,
        "fallback sent origin HTTP before strict hostname/chain certificate validation");
    const auto intercepted = makeState();
    intercepted->certificateValid = false;
    intercepted->certificateIntercepted = true;
    expect(invoke(intercepted).intercepted && intercepted->httpWrites == 0U,
        "a local interception chain was not distinguished from general TLS failure");
    constexpr std::uint64_t PeerValidationStage = static_cast<std::uint64_t>(
        WindowsTunnelProbeCompatibilityTlsStage::PeerValidation) << 32U;
    expect(refused.error == 12175U && refused.secureFailureFlags ==
            (PeerValidationStage | static_cast<std::uint8_t>(WindowsDiagnosticTlsStatus::Failed)),
        "fallback certificate refusal did not record the peer validation stage");
    const auto closedHandshake = makeState(); closedHandshake->handshakeClosed = true;
    const auto closed = invoke(closedHandshake);
    constexpr std::uint64_t HandshakeStage = static_cast<std::uint64_t>(
        WindowsTunnelProbeCompatibilityTlsStage::Handshake) << 32U;
    expect(!closed.healthy && closed.error == 12175U && closedHandshake->httpWrites == 0U &&
            closed.secureFailureFlags == (HandshakeStage | static_cast<std::uint8_t>(WindowsDiagnosticTlsStatus::Closed)),
        "fallback handshake closed by the peer did not record the handshake stage and its last status");
    const auto healthy = makeState();
    expect(invoke(healthy).secureFailureFlags == 0U, "a healthy fallback reported TLS failure flags");
    const auto nativeFailure = makeState();
    nativeFailure->handshakeError = 0x80090331U;
    const auto failed = invoke(nativeFailure);
    expect(!failed.healthy && failed.error == 12175U && failed.nativeTlsError == nativeFailure->handshakeError &&
            nativeFailure->httpWrites == 0U,
        "Schannel status was lost or the probe sent HTTP after the failed handshake");
    const auto foreignPeer = makeState(); foreignPeer->peer = WindowsTunnelProbeBinding::Escaped;
    expect(invoke(foreignPeer).hardFailure && foreignPeer->httpWrites == 0U,
        "fallback accepted a nonlocal escaped peer as AV redirection");
    const auto changedGuid = makeState(); changedGuid->changeGuid = true;
    expect(!invoke(changedGuid).healthy, "fallback accepted a replaced adapter after the origin response");
    const auto foreignSource = makeState(); foreignSource->sourceOwned = false;
    expect(!invoke(foreignSource).healthy, "fallback accepted an unowned actual source/interface");
    for (const auto& headers : {std::string("HTTP/1.1 200 OK\r\n\r\n"),
             std::string("HTTP/1.1 302 Redirect\r\n\r\n"),
             std::string("HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: invalid\r\n\r\n"),
             std::string("HTTP/1.1 204 No Content\r\nX-Devour-Exit-Region: de\r\nX-Devour-Exit-Region: de\r\n\r\n"),
             std::string(17000U, 'x')}) {
        const auto state = makeState(); state->headers = headers;
        expect(!invoke(state).healthy, "fallback accepted non204, wrong/duplicate exit region, or unbounded headers");
    }
}

class StandbyNativeApi final : public IWindowsTunnelProbeNativeApi {
public:
    WindowsTunnelProbeEndpointObservation probeEndpoint(std::uint64_t, const WindowsTunnelProbeEndpoint&,
        const std::string&, AgentHealthProbePolicy, std::chrono::milliseconds) noexcept override {
        ++defaultCalls;
        return {.dnsHealthy = true, .httpsHealthy = true};
    }
    WindowsTunnelProbeEndpointObservation probeStandbyEndpointBounded(std::uint64_t luid,
        const WindowsTunnelProbeEndpoint&, const std::string&, AgentHealthProbePolicy,
        std::span<const devour::agent::WireGuardIpAddress> dns, std::chrono::milliseconds,
        std::stop_token) noexcept override {
        bound = luid == expectedLuid && dns.size() == 1U && dns[0].bytes[0] == 1U;
        ++standbyCalls;
        if (udpOnly) return {.dnsHealthy = true, .detail = {.tlsIntercepted = true},
            .proofKind = devour::agent::EgressProofKind::BoundUdpDns};
        return {.dnsHealthy = true, .httpsHealthy = true};
    }
    devour::agent::WindowsOperatorEgressObservation probeOperatorEgress(
        const WindowsTunnelHealthProbeRequest& request, std::chrono::steady_clock::time_point,
        std::stop_token) noexcept override {
        std::unique_lock lock(countryMutex);
        countryCondition.wait(lock, [&] { return countryReleased; });
        return {.actualExitRegion = request.operatorEgressProbe->origin == "https://second.example" ? "us" : "dk",
            .observedAt = std::chrono::steady_clock::now()};
    }
    void releaseCountry() { std::scoped_lock lock(countryMutex); countryReleased = true; countryCondition.notify_all(); }
    std::mutex countryMutex;
    std::condition_variable countryCondition;
    bool countryReleased{false};
    std::atomic<unsigned> defaultCalls{0U};
    std::atomic<unsigned> standbyCalls{0U};
    std::atomic<bool> bound{false};
    std::uint64_t expectedLuid{0U};
    bool udpOnly{false};
};

void standbyProbeNeverUsesTheActiveDefaultRoute()
{
    const auto native = std::make_shared<StandbyNativeApi>();
    auto value = request();
    value.interfaceBoundStandby = true;
    devour::agent::WireGuardIpAddress dns;
    dns.bytes[0] = 1U; dns.bytes[1] = 1U; dns.bytes[2] = 1U; dns.bytes[3] = 1U;
    value.dnsServers = {dns};
    native->expectedLuid = value.interfaceLuid;
    WindowsTunnelHealthProbe probe(configuration(), native);
    expect(probe.arm(value), "standby bound probe did not arm");
    const auto observed = waitForReady(probe, value);
    expect(observed.egressHealthy && observed.sequence != 0U && native->bound &&
        native->standbyCalls > 0U && native->defaultCalls == 0U,
        "standby proof used active route, lost profile DNS, or lost exact interface");
    expect(observed.probeAgeMilliseconds && *observed.probeAgeMilliseconds < 1000U,
        "the bound HTTPS cycle did not publish its proof age");
    expect(observed.proofKind == devour::agent::EgressProofKind::Https,
        "a bound HTTPS proof lost its kind");
    expect(observed.lastProofError == 0U, "a successful reserve proof reported an error");
    const auto refreshDeadline = std::chrono::steady_clock::now() + 3s;
    // Refresh while the worker is waiting on its 35 s periodic tick.
    probe.refresh(value);
    auto refreshed = probe.sample(value);
    while (refreshed.sequence == observed.sequence && std::chrono::steady_clock::now() < refreshDeadline) {
        std::this_thread::sleep_for(10ms);
        refreshed = probe.sample(value);
    }
    expect(refreshed.sequence > observed.sequence && refreshed.egressHealthy &&
        native->defaultCalls == 0U, "standby refresh did not run a new bound HTTPS cycle");
    auto other = value; ++other.interfaceLuid;
    expect(probe.sample(other).hardFailure, "standby sample accepted another interface");
    other = value; other.dnsServers[0].bytes[0] = 8U;
    expect(probe.sample(other).hardFailure, "standby sample accepted another resolver context");
    probe.stop();
    expect(!probe.sample(value).egressHealthy, "stopped standby retained proof");
    const auto oldApi = std::make_shared<FakeNativeApi>();
    oldApi->setObservations({.dnsHealthy = true, .httpsHealthy = true},
        {.dnsHealthy = true, .httpsHealthy = true});
    WindowsTunnelHealthProbe unsupported(configuration(), oldApi);
    expect(unsupported.arm(value), "unsupported standby fixture did not arm");
    const auto unknown = waitForReady(unsupported, value);
    expect(!unknown.egressHealthy && !unknown.probeAgeMilliseconds && unknown.lastProofError &&
        oldApi->calls().empty(),
        "unsupported native standby backend fell back to a successful default route");

    const auto udpNative = std::make_shared<StandbyNativeApi>();
    udpNative->udpOnly = true;
    udpNative->expectedLuid = value.interfaceLuid;
    value.policy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    WindowsTunnelHealthProbe udpProbe(configuration(), udpNative);
    expect(udpProbe.arm(value), "corroborated UDP fixture did not arm");
    const auto udp = waitForReady(udpProbe, value);
    expect(udp.egressHealthy && udp.proofKind == devour::agent::EgressProofKind::BoundUdpDns &&
        udp.probeAgeMilliseconds && !udp.lastProofError && udpNative->bound && udpNative->defaultCalls == 0U,
        "a bound UDP proof after interception did not publish proof kind and age");
    value.policy = AgentHealthProbePolicy::TunnelNativeHttps204;
    expect(udpProbe.arm(value), "region-asserting fixture did not arm");
    const auto requiredRegion = waitForReady(udpProbe, value);
    expect(!requiredRegion.egressHealthy && !requiredRegion.probeAgeMilliseconds,
        "a UDP proof was allowed to satisfy an exit-region assertion");
}

void systemSchannelProducesAnOfflineClientHello()
{
    using namespace devour::agent;
    auto tls = makeWindowsTunnelProbeSystemTls("probe.example");
    expect(tls != nullptr, "the system refused the tunnel TLS credentials");
    std::vector<std::uint8_t> token;
    const auto step = tls->handshake({}, token);
    expect(step.status == WindowsDiagnosticTlsStatus::Continue && !step.systemError &&
            token.size() > 5U && token.front() == 22U,
        "Schannel did not generate a TLS ClientHello token");
}

void operatorCountryCannotDelayOrCrossIndependentProofGeneration()
{
    const auto native = std::make_shared<StandbyNativeApi>();
    auto value = request();
    value.operatorEgressProbe = devour::agent::OperatorEgressProbe{.origin = "https://first.example"};
    WindowsTunnelHealthProbe probe(configuration(), native);
    expect(probe.arm(value), "operator country fixture did not arm");
    const auto first = waitForReady(probe, value);
    // Country I/O is still blocked. A successful public path must already be
    // usable within the original cold-connect budget.
    auto second = value;
    second.operatorEgressProbe->origin = "https://second.example";
    const bool rearmed = probe.arm(second);
    native->releaseCountry();
    expect(first.egressHealthy && first.actualExitRegion.empty() && rearmed,
        "optional operator country delayed or fabricated independent connectivity proof");
    const auto deadline = std::chrono::steady_clock::now() + 2s;
    WindowsTunnelHealthProbeSnapshot current;
    while (std::chrono::steady_clock::now() < deadline) {
        current = probe.sample(second);
        if (current.actualExitRegion == "us") break;
        std::this_thread::sleep_for(1ms);
    }
    expect(current.egressHealthy && current.actualExitRegion == "us" && probe.sample(value).hardFailure,
        "late operator metadata annotated another exact request generation");
    probe.stop();
    expect(probe.sample(second).actualExitRegion.empty(), "retired country metadata survived stop");
}

class RacingNativeApi final : public IWindowsTunnelProbeNativeApi {
public:
    WindowsTunnelProbeEndpointObservation probeEndpoint(std::uint64_t, const WindowsTunnelProbeEndpoint&,
        const std::string&, AgentHealthProbePolicy, std::chrono::milliseconds) noexcept override { return {}; }
    WindowsTunnelProbeEndpointObservation probeEndpointBounded(std::uint64_t, const WindowsTunnelProbeEndpoint& endpoint,
        const std::string&, AgentHealthProbePolicy, std::chrono::milliseconds, const std::stop_token stop) noexcept override {
        std::unique_lock lock(mutex);
        ++started; condition.notify_all();
        condition.wait(lock, [&] { return started == 2U; });
        if ((endpoint.host.find("primary") != std::string::npos) == slowPrimary) {
            condition.wait(lock, [&] { return releaseLoser; });
            cancelled = stop.stop_requested(); finished = true; condition.notify_all();
            return {.hardFailure = true};
        }
        return {.dnsHealthy = true, .httpsHealthy = true};
    }
    void release() { std::scoped_lock lock(mutex); releaseLoser = true; condition.notify_all(); }
    bool waitFinished() { std::unique_lock lock(mutex); return condition.wait_for(lock, 2s, [&] { return finished; }); }
    std::mutex mutex;
    std::condition_variable condition;
    unsigned started{0U};
    bool slowPrimary{false};
    bool releaseLoser{false};
    bool cancelled{false};
    bool finished{false};
};

void firstBoundOriginPublishesWithoutJoiningSlowLoser()
{
    for (const bool slowPrimary : {false, true}) {
        const auto native = std::make_shared<RacingNativeApi>();
        native->slowPrimary = slowPrimary;
        WindowsTunnelHealthProbe probe(configuration(), native);
        const auto value = request();
        expect(probe.arm(value), "racing native probe did not arm");
        const auto observed = waitForReady(probe, value);
        native->release();
        expect(native->waitFinished() && native->cancelled && observed.egressHealthy && !observed.hardFailure,
            "first bound 204 waited for a blocked loser or its late failure poisoned readiness");
    }
}

void policyValidationUsesAFreshProbeCycle()
{
    const auto native = std::make_shared<FakeNativeApi>();
    const auto healthy = WindowsTunnelProbeEndpointObservation{.dnsHealthy = true, .httpsHealthy = true};
    native->setObservations(healthy, healthy);
    WindowsTunnelHealthProbe probe(configuration(), native);
    auto value = request();
    value.fastOutageDetection = true;
    expect(probe.arm(value) && waitForReady(probe, value).egressHealthy, "initial health proof failed");
    native->setObservations({}, {});
    expect(!probe.validatePolicyChange(value) && !probe.sample(value).egressHealthy,
        "policy validation reused the pre-change success");
    native->setObservations(healthy, healthy);
    expect(probe.validatePolicyChange(value) && probe.sample(value).egressHealthy &&
        probe.sample(value).consecutiveFailures == 0U, "restored path reused speculative failure");
}

void healthyWorkerAvoidsContinuousRapidHttpsProbes()
{
    const auto native = std::make_shared<FakeNativeApi>();
    const auto healthy = WindowsTunnelProbeEndpointObservation{.dnsHealthy = true, .httpsHealthy = true};
    native->setObservations(healthy, healthy);
    WindowsTunnelHealthProbe probe(configuration(), native);
    auto value = request();
    value.fastOutageDetection = true;
    expect(probe.arm(value), "calm-path probe fixture could not arm");
    const auto initial = waitForReady(probe, value);
    expect(initial.egressHealthy, "calm-path probe fixture did not establish a proof");
    std::this_thread::sleep_for(2300ms);
    expect(probe.sample(value).sequence == initial.sequence,
        "a healthy path started another HTTPS cycle at the rapid failure cadence");
    native->setObservations({}, {});
    probe.refresh(value);
    const auto deadline = std::chrono::steady_clock::now() + 6s;
    auto sample = probe.sample(value);
    while (sample.sequence < initial.sequence + 2U && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(10ms);
        sample = probe.sample(value);
    }
    expect(sample.sequence >= initial.sequence + 2U && sample.consecutiveFailures >= 2U,
        "an explicit failure suspicion waited for the healthy path's slower cadence");
}

void workerPublishesTwoDistinctFailuresWithinPostOnlineBudget()
{
    const auto native = std::make_shared<FakeNativeApi>();
    native->setObservations({.dnsHealthy = true, .httpsHealthy = true},
        {.dnsHealthy = true, .httpsHealthy = true});
    WindowsTunnelHealthProbe probe(configuration(), native);
    auto value = request();
    value.fastOutageDetection = true;
    expect(probe.arm(value), "post-Online worker could not arm");
    const auto initial = waitForReady(probe, value);
    const auto diedAt = std::chrono::steady_clock::now();
    native->setObservations({}, {});
    probe.refresh(value);
    WindowsTunnelHealthProbeSnapshot first;
    WindowsTunnelHealthProbeSnapshot second;
    const auto deadline = diedAt + 6s;
    while (std::chrono::steady_clock::now() < deadline) {
        const auto current = probe.sample(value);
        if (current.sequence == initial.sequence + 1U) first = current;
        if (current.sequence >= initial.sequence + 2U) { second = current; break; }
        std::this_thread::sleep_for(10ms);
    }
    expect(first.ready && first.consecutiveFailures == 1U && !first.egressHealthy &&
        second.ready && second.consecutiveFailures == 2U && second.sequence == first.sequence + 1U &&
        !second.sustainedFailure &&
        std::chrono::steady_clock::now() - diedAt < 6s,
        "active worker did not publish two attributable failed cycles within six seconds");
    expect(probe.sample(value).sequence == second.sequence,
        "re-reading one worker failure invented a new cycle");
}

void starvedFailuresConfirmAnOutageLater()
{
    using devour::agent::WindowsTunnelProbeFailureStreak;
    using devour::agent::windowsTunnelProbeLateWake;
    using devour::agent::windowsTunnelProbeStarved;
    const auto start = std::chrono::steady_clock::now();
    expect(windowsTunnelProbeLateWake(start, start + 20ms) == 0ms &&
        windowsTunnelProbeLateWake(start, start + 400ms) == 400ms,
        "ordinary timer granularity was taken for an overloaded computer");
    expect(!windowsTunnelProbeStarved(0ms, 0ms) && !windowsTunnelProbeStarved(500ms, 5s) &&
        windowsTunnelProbeStarved(1250ms, 5s), "the share of late wake-ups is judged wrongly");

    WindowsTunnelProbeFailureStreak ordinary;
    ordinary.failed(start, false);
    ordinary.failed(start + 15s, false);
    expect(!ordinary.sustained(), "an outage was confirmed too early");
    ordinary.failed(start + 16s, false);
    expect(ordinary.sustained(), "a real outage is confirmed later than before");
    ordinary.reset();
    expect(!ordinary.sustained(), "a success kept the earlier outage");

    WindowsTunnelProbeFailureStreak starved;
    starved.failed(start, false);
    for (auto at = 5s; at < 45s; at += 5s) {
        starved.failed(start + at, true);
        expect(!starved.sustained(), "an overloaded computer confirmed an outage of the path");
    }
    starved.failed(start + 45s, true);
    expect(starved.sustained(), "an outage under constant load was never confirmed");

    WindowsTunnelProbeFailureStreak mixed;
    mixed.failed(start, false);
    mixed.failed(start + 5s, true);
    mixed.failed(start + 16s, false);
    expect(mixed.sustained(), "one late check delayed a proven outage");
}

void measuringThreadWaitsLikeAnEngineProcess()
{
    const auto level = [] {
        int value = THREAD_PRIORITY_ERROR_RETURN;
        std::thread([&value] {
            devour::agent::matchWindowsTunnelProbeThreadToEngines();
            value = GetThreadPriority(GetCurrentThread());
        }).join();
        return value;
    };
    const DWORD before = GetPriorityClass(GetCurrentProcess());
    const bool raised = SetPriorityClass(GetCurrentProcess(), ABOVE_NORMAL_PRIORITY_CLASS) != FALSE;
    const int inService = level();
    const bool ordinary = SetPriorityClass(GetCurrentProcess(), NORMAL_PRIORITY_CLASS) != FALSE;
    const int elsewhere = level();
    static_cast<void>(SetPriorityClass(GetCurrentProcess(), before));
    expect(raised && inService == THREAD_PRIORITY_LOWEST,
        "the raised service measures late wake-ups ahead of its engines");
    expect(ordinary && elsewhere == THREAD_PRIORITY_NORMAL,
        "a process of the normal class lowered its measuring thread");
}

void asyncRequestWaitUsesOneAbsoluteDeadlineAndCancellation()
{
    devour::agent::detail::WindowsBoundedWinHttp request;
    request.beginPhase();
    const auto started = std::chrono::steady_clock::now();
    expect(!request.wait(WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE, started + 20ms) &&
        GetLastError() == ERROR_WINHTTP_TIMEOUT,
        "an incomplete asynchronous request ignored its absolute deadline");
    expect(std::chrono::steady_clock::now() - started < 1s,
        "deadline wait acquired a fresh per-phase grace");
    std::stop_source cancellation;
    cancellation.request_stop();
    request.beginPhase();
    expect(!request.wait(WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE,
        std::chrono::steady_clock::now() + 10s, cancellation.get_token()) &&
        GetLastError() == ERROR_CANCELLED,
        "pre-cancelled asynchronous request waited for its network deadline");
}

} // namespace

int main()
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>> tests{
        {"operator country is asynchronous and generation bound", operatorCountryCannotDelayOrCrossIndependentProofGeneration},
        {"standby proof cannot use active default route", standbyProbeNeverUsesTheActiveDefaultRoute},
        {"offline system Schannel ClientHello", systemSchannelProducesAnOfflineClientHello},
        {"foreign split /13 origin is skipped and alternative is tried", foreignSplitOriginIsSkippedWithoutInventingFailureOrSuccess},
        {"first native DNS family wins and cancels pending query", dnsUsesFirstSuccessfulCarriedFamilyAndCancelsPendingFamily},
        {"actual carried families and AV route identity proof", actualTunnelRoutesDetermineFamiliesAndAvAcceptance},
        {"inverse source families and missing-DNS refusal", inverseProbeUsesOwnedSourcesAndRefusesMissingDnsBeforeAnyNativeIo},
        {"Windows 1809 numeric original-host strict TLS fallback dispatch", windows1809DispatchUsesNumericSourceBoundOriginalHostTls},
        {"first bound origin does not join slow losing request", firstBoundOriginPublishesWithoutJoiningSlowLoser},
        {"post-Online worker publishes two bounded distinct failures", workerPublishesTwoDistinctFailuresWithinPostOnlineBudget},
        {"healthy worker avoids continuous rapid HTTPS probes", healthyWorkerAvoidsContinuousRapidHttpsProbes},
        {"live policy validates its own fresh probe cycle", policyValidationUsesAFreshProbeCycle},
        {"public 204 optional region and async submission", realPublic204DoesNotRequirePrivateRegionHeader},
        {"userspace TCP gate rejects local proxy DNS substitution", tcpGateDoesNotUseLocalProxyUdpDnsSubstitution},
        {"failures of an overloaded computer confirm an outage later", starvedFailuresConfirmAnOutageLater},
        {"measuring thread waits like an engine process", measuringThreadWaitsLikeAnEngineProcess},
        {"async request absolute deadline and cancellation", asyncRequestWaitUsesOneAbsoluteDeadlineAndCancellation},
        {
            "strict endpoint configuration",
            endpointAndConfigurationValidationIsStrict,
        },
        {
            "local proxy and TLS verdicts are never hard",
            probeVerdictsNeverHardFailOnLocalProxyOrTls,
        },
        {
            "bound DNS proof messages are exact",
            boundDnsProofMessagesAreExact,
        },
        {
            "establishment retries soft cycles promptly",
            establishmentRetriesSoftCyclesPromptly,
        },
        {
            "DNS answer section is parsed within bounds",
            dnsAnswerSectionIsParsedWithinBounds,
        },
        {
            "DNS proof uses public profile servers first",
            dnsProofUsesPublicProfileServersFirst,
        },
        {
            "strict exact request binding",
            requestBindingValidationIsStrict,
        },
        {
            "independent endpoint success",
            oneIndependentSuccessProducesExactHealthyEvidence,
        },
        {
            "connectivity-only policy propagation",
            connectivityOnlyPolicyReachesEveryNativeCall,
        },
        {
            "failing checks carry diagnostic detail only",
            failingChecksCarryDiagnosticDetailOnly,
        },
        {
            "bounded soft failure",
            allSoftFailuresRemainReadyButUnhealthy,
        },
        {
            "unrelated bad origin does not override success",
            unrelatedBindingFailureDoesNotOverrideSuccess,
        },
        {
            "mismatch and stop",
            exactRequestMismatchAndStopFailClosed,
        },
        {
            "generation-safe rearm",
            rearmIgnoresLateGenerationResult,
        },
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
