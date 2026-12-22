#include "agent/windows/WindowsUserspaceReserveProbe.h"
#include "diagnostics/DiagnosticLog.h"

#ifdef _WIN32

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <functional>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;

void expect(const bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}

class FakeWitness final : public IWindowsUserspaceProcessWitness {
public:
    WindowsUserspaceProcessIdentity identity() const noexcept override { return processIdentity; }
    bool aliveInOwnedJob() const noexcept override { return alive.load(); }
    WindowsUserspaceListenerState listenerState(const std::uint16_t port) const noexcept override {
        return port == 45678U ? listener.load() : WindowsUserspaceListenerState::ForeignOrAmbiguous;
    }
    WindowsUserspaceProcessIdentity processIdentity{81U, 101U, 7654321U};
    std::atomic<bool> alive{true};
    std::atomic<WindowsUserspaceListenerState> listener{WindowsUserspaceListenerState::Owned};
};

std::shared_ptr<const WindowsUserspaceProxyAccess> proxy() {
    auto result = std::make_shared<WindowsUserspaceProxyAccess>();
    result->port = 45678U;
    result->username.assign(32U, 'a');
    result->password = devour::profile::SecretBytes(std::vector<std::uint8_t>(64U, 'b'));
    return result;
}

WindowsTunnelHealthProbeConfiguration configuration() {
    return {.endpoints = {
        WindowsTunnelProbeEndpoint{"health-primary.devour.example", "/vpn/health", "provider-a/eu"},
        WindowsTunnelProbeEndpoint{"health-secondary.devour.example", "/vpn/health", "provider-b/eu"}},
        .endpointTimeout = 250ms, .refreshInterval = 5s, .staleAfter = 10s};
}

WindowsUserspaceReserveProbeRequest request(const std::shared_ptr<FakeWitness>& witness) {
    return {.context = {
        .selection = {"22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333", 42U,
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        .expectedExitRegion = "de",
        .policy = AgentHealthProbePolicy::TunnelNativeHttps204},
        .slotEpoch = 5U, .process = witness, .proxy = proxy(),
        .engine = ProtocolEngineKind::Hysteria2, .slot = WindowsUserspaceSlot::Primary};
}

WindowsUserspaceProxyHttpsObservation success() {
    return {.completed = true, .strictTls = true, .exactProxyPeer = true,
        .httpStatus = 204U}; // gstatic/Cloudflare: strict TLS, 204, no region header.
}

class FakeNative final : public IWindowsUserspaceReserveProbeNativeApi {
public:
    WindowsUserspaceProxyHttpsObservation requestHttps204(
        const WindowsUserspaceReserveProbeRequest& value,
        const WindowsTunnelProbeEndpoint& endpoint, const Clock::time_point deadline,
        const std::stop_token stop) noexcept override {
        std::scoped_lock lock(mutex);
        // A first-origin winner can cancel the other owner before it enters
        // native I/O. Cancellation is expected, not a failed binding proof.
        if (stop.stop_requested()) return {};
        ++calls;
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - Clock::now());
        endpointBudgets.push_back(remaining);
        bound = bound && value.proxy && value.proxy->port == 45678U &&
            value.process && value.process->aliveInOwnedJob() &&
            value.process->ownsExactIpv4LoopbackListener(value.proxy->port) &&
            isValidWindowsTunnelProbeEndpoint(endpoint) && deadline > Clock::now();
        if (afterCall) afterCall();
        return response;
    }
    WindowsOperatorEgressObservation probeOperatorEgress(const WindowsUserspaceReserveProbeRequest& value,
        const Clock::time_point, std::stop_token) noexcept override {
        std::unique_lock lock(countryMutex);
        countryCondition.wait(lock, [&] { return countryReleased; });
        return {.actualExitRegion = value.context.operatorEgressProbe->origin == "https://second.example" ? "us" : "dk",
            .observedAt = Clock::now()};
    }
    void releaseCountry() { std::scoped_lock lock(countryMutex); countryReleased = true; countryCondition.notify_all(); }
    std::mutex countryMutex;
    std::condition_variable countryCondition;
    bool countryReleased{false};
    std::mutex mutex;
    unsigned calls{0U};
    bool bound{true};
    std::vector<std::chrono::milliseconds> endpointBudgets;
    WindowsUserspaceProxyHttpsObservation response{success()};
    std::function<void()> afterCall;
};

void privateNamesAndCredentialsAreStrict() {
    const auto& hy2 = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary);
    const auto& hy2Reserve = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Reserve);
    const auto& xray = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    const auto& xrayReserve = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve);
    expect(hy2.tunName == "DevourHy2" && hy2Reserve.tunName == "DevourHy2S1" &&
        xray.tunName == "DevourXray" && xrayReserve.tunName == "DevourXrayS1",
        "fixed userspace alias namespace changed");
    expect(hy2.adapterGuid != hy2Reserve.adapterGuid && xray.adapterGuid != xrayReserve.adapterGuid &&
        hy2Reserve.adapterGuid != xrayReserve.adapterGuid &&
        hy2.ipv4Address != hy2Reserve.ipv4Address && xray.ipv4Address != xrayReserve.ipv4Address &&
        hy2.endpointLeaseKey != hy2Reserve.endpointLeaseKey &&
        xray.endpointLeaseKey != xrayReserve.endpointLeaseKey,
        "two slots share an adapter, subnet or endpoint lease");
    auto changed = hy2Reserve;
    changed.tunName = "untrusted-tun";
    expect(!isValidWindowsUserspaceSlotIdentity(changed), "arbitrary TUN alias admitted");
    changed = hy2Reserve;
    changed.adapterGuid[0] ^= 1U;
    expect(!isValidWindowsUserspaceSlotIdentity(changed), "different native GUID admitted");
    bool threw = false;
    try { static_cast<void>(windowsUserspaceSlotIdentity(ProtocolEngineKind::OpenVpn, WindowsUserspaceSlot::Primary)); }
    catch (const std::invalid_argument&) { threw = true; }
    expect(threw, "unsupported engine obtained a userspace slot");
    const auto access = proxy();
    auto view = access->renderView();
    expect(isValidWindowsUserspaceProxyRenderView(view), "valid private credentials rejected");
    view.username = {};
    expect(!isValidWindowsUserspaceProxyRenderView(view), "empty username would disable engine authentication");
    view = access->renderView();
    view.password = {};
    expect(!isValidWindowsUserspaceProxyRenderView(view), "empty password would disable engine authentication");
    view = access->renderView();
    view.port = 0U;
    expect(!isValidWindowsUserspaceProxyRenderView(view), "unbound listener admitted");
}

void noCredentialsBeforeExactOwnership() {
    const auto witness = std::make_shared<FakeWitness>();
    const auto value = request(witness);
    FakeNative native;
    witness->listener = WindowsUserspaceListenerState::Missing;
    const auto preparing = observeWindowsUserspaceReserveProbeCycle(value, configuration(), native);
    expect(!preparing.ready && !preparing.hardFailure && native.calls == 0U,
        "missing startup listener received credentials or premature proof");
    witness->listener = WindowsUserspaceListenerState::ForeignOrAmbiguous;
    expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).hardFailure && native.calls == 0U,
        "foreign/wildcard listener received credentials");
    witness->listener = WindowsUserspaceListenerState::Owned;
    witness->alive = false;
    expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).hardFailure && native.calls == 0U,
        "dead child received credentials");
    witness->alive = true;
    native.afterCall = [witness] { witness->listener = WindowsUserspaceListenerState::ForeignOrAmbiguous; };
    expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).hardFailure && native.calls <= 2U,
        "listener substitution after request published healthy evidence");
}

void onlyStrictOwnedOriginResponseProvesEgress() {
    const auto witness = std::make_shared<FakeWitness>();
    const auto value = request(witness);
    FakeNative native;
    const auto healthy = observeWindowsUserspaceReserveProbeCycle(value, configuration(), native);
    expect(healthy.healthy() && healthy.processIdentity == witness->identity() &&
        healthy.slotEpoch == value.slotEpoch && native.calls >= 1U && native.calls <= 2U && native.bound,
        "owned origin response did not produce exact process-bound egress proof");
    native.response = success();
    native.response.strictTls = false;
    expect(!observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
        "unverified TLS produced readiness");
    native.response = success();
    native.response.httpStatus = 302U;
    expect(!observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
        "redirect response produced readiness");
    native.response.httpStatus = 200U;
    expect(!observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
        "proxy CONNECT 200 was mistaken for trusted-origin 204");
    native.response = success();
    native.response.exitRegionKnown = true;
    native.response.exitRegionMatches = false;
    expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
        "a temporary exit was mistaken for a dead path");
    native.response.exitRegionValid = false;
    expect(!observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
        "malformed country announcement produced readiness");
    native.response = success();
    native.response.exactProxyPeer = false;
    expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).hardFailure,
        "direct or redirected peer did not fail closed");
}

void public204WithoutRegionHeaderWorksForBothPolicies() {
    const auto witness = std::make_shared<FakeWitness>();
    for (const auto policy : {AgentHealthProbePolicy::TunnelNativeHttps204,
             AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly}) {
        auto value = request(witness);
        value.context.policy = policy;
        FakeNative native;
        expect(!native.response.exitRegionKnown && !native.response.exitRegionMatches &&
            observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
            "public 204 with no private region header failed the Hy2/VLESS proxy gate");
        native.response.exitRegionKnown = true;
        expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
            "temporary alternate exit failed a healthy connectivity proof");
        native.response.exitRegionMatches = true;
        expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).healthy(),
            "matching optional exit region rejected a valid path");
    }
    expect(!windowsUserspaceProbeReadinessExpired(Clock::time_point(1s), Clock::time_point(5s), false) &&
        windowsUserspaceProbeReadinessExpired(Clock::time_point(1s), Clock::time_point(6s), false) &&
        !windowsUserspaceProbeReadinessExpired(Clock::time_point(1s), Clock::time_point(20s), true),
        "userspace initial proof did not have a bounded five-second deadline");
}

void proxyDiagnosticsKeepOnlyFixedObservationBits() {
    const auto healthy = success();
    expect(windowsUserspaceProxyObservationFlags(healthy) == 7U,
        "public 204 without a region header lost its strict proxy diagnostic bits");
    auto wrongRegion = healthy;
    wrongRegion.exitRegionKnown = true;
    wrongRegion.exitRegionMatches = false;
    expect(windowsUserspaceProxyObservationFlags(wrongRegion) == 39U,
        "region refusal cannot be distinguished from a successful response");
    WindowsUserspaceProxyHttpsObservation wrongPeer{
        .completed = true, .hardFailure = true, .httpStatus = 204U};
    expect(windowsUserspaceProxyObservationFlags(wrongPeer) == 17U &&
        windowsUserspaceProxyObservationFlags({}) == 0U,
        "wrong-peer terminal response or empty observation lost diagnostic identity");
    wrongPeer.httpStatus = 407U;
    expect(windowsUserspaceProxyObservationFlags(wrongPeer) == 17U &&
        static_cast<unsigned>(WindowsUserspaceProxyProbeStage::Send) == 12U &&
        static_cast<unsigned>(WindowsUserspaceProxyProbeStage::Receive) == 13U &&
        static_cast<unsigned>(WindowsUserspaceProxyProbeStage::Completed) == 17U,
        "HTTP status leaked into flags or fixed WinHTTP diagnostic stages changed");
}

void probeDiagnosticsAttributeEngineSlotAndEpochWithoutNetworkIo() {
    const auto witness = std::make_shared<FakeWitness>();
    auto value = request(witness);
    expect(isValidWindowsUserspaceReserveProbeRequest(value), "valid attributed probe rejected");
    value.engine.reset();
    expect(!isValidWindowsUserspaceReserveProbeRequest(value), "unattributed engine acquired readiness");
    value = request(witness);
    value.slot.reset();
    expect(!isValidWindowsUserspaceReserveProbeRequest(value), "unattributed slot acquired readiness");
    value = request(witness);
    value.engine = ProtocolEngineKind::WireGuard;
    expect(!isValidWindowsUserspaceReserveProbeRequest(value), "non-userspace engine acquired proxy readiness");
    value = request(witness);
    value.slot = static_cast<WindowsUserspaceSlot>(255U);
    expect(!isValidWindowsUserspaceReserveProbeRequest(value), "unknown runtime slot acquired readiness");
    {
        WindowsUserspaceReserveProbe producer(configuration(), std::make_shared<FakeNative>());
        value = request(witness);
        expect(producer.arm(value), "attributed fake probe did not arm");
        auto other = value;
        other.engine = ProtocolEngineKind::XrayReality;
        expect(producer.sample(other).hardFailure, "another engine reused an existing probe request");
        other = value;
        other.slot = WindowsUserspaceSlot::Reserve;
        expect(producer.sample(other).hardFailure, "another slot reused an existing probe request");
        producer.stop();
    }

    const auto parent = std::filesystem::temp_directory_path() /
        ("Devour-probe-attribution-" + std::to_string(Clock::now().time_since_epoch().count()));
    expect(std::filesystem::create_directory(parent), "diagnostic fixture directory collision");
    const auto directory = parent / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "probe diagnostic sink unavailable");
    WindowsSystemUserspaceReserveProbeNativeApi native;
    for (const auto engine : {ProtocolEngineKind::Hysteria2, ProtocolEngineKind::XrayReality}) {
        for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
            value = request(witness);
            value.engine = engine;
            value.slot = slot;
            expect(isValidWindowsUserspaceReserveProbeRequest(value), "fixed engine/slot pair rejected");
            // Invalid credentials stop at validation, before any WinHTTP
            // session, socket, DNS or proxy request is created.
            value.proxy.reset();
            const auto observation = native.requestHttps204(value, configuration().endpoints.front(),
                Clock::now() + 100ms, {});
            expect(observation.hardFailure && observation.lastStage ==
                static_cast<unsigned>(WindowsUserspaceProxyProbeStage::InvalidRequest),
                "invalid diagnostic fixture reached network I/O");
        }
    }
    static_cast<void>(native.requestHttps204({}, configuration().endpoints.front(), Clock::now() + 100ms, {}));
    devour::diagnostics::stop();
    std::ifstream stream(directory / "diagnostic-current.jsonl", std::ios::binary);
    const std::string log{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    stream.close();
    for (const auto protocol : {3U, 4U}) {
        for (const auto slot : {1U, 2U}) {
            const auto fields = "\"operation\":120,\"protocol\":" + std::to_string(protocol) +
                ",\"runtime_slot\":" + std::to_string(slot) + ",\"epoch\":5,";
            expect(log.find(fields) != std::string::npos, "concurrent probe lost fixed engine/slot/epoch attribution");
        }
    }
    expect(log.find("\"operation\":120,\"protocol\":0,\"runtime_slot\":0,\"epoch\":0,") != std::string::npos,
        "missing metadata falsely attributed an engine or slot");
    expect(log.find("health-primary") == std::string::npos &&
        log.find(value.context.selection.candidateId) == std::string::npos &&
        log.find(std::string(32U, 'a')) == std::string::npos && log.find(std::string(64U, 'b')) == std::string::npos,
        "attributed diagnostic exposed an origin, selection or credential");
    // Only the freshly created fixture directory is removed.
    std::filesystem::remove_all(parent);
}

void coldProxyHandshakeHasBoundedThreeSecondPhasesAndFiveSecondPoints() {
    expect(windowsUserspaceProbePhaseTimeout(10s) == 3s &&
        windowsUserspaceProbePhaseTimeout(1500ms) == 1500ms &&
        windowsUserspaceProbePhaseTimeout(0ms) == 1ms &&
        WindowsUserspaceProbeCycleTimeout == 5s,
        "cold proxy timeout policy lost its phase or cycle bound");
    const auto witness = std::make_shared<FakeWitness>();
    FakeNative native;
    // The shared TUN configuration uses 250ms in this fixture. The explicit
    // proxy must still allow CONNECT + TLS + origin latency at each point.
    const auto observed = observeWindowsUserspaceReserveProbeCycle(request(witness), configuration(), native);
    expect(observed.healthy() && !native.endpointBudgets.empty() && native.endpointBudgets.size() <= 2U,
        "proxy point budgets were not captured for the requests that reached native I/O");
    for (const auto budget : native.endpointBudgets) {
        expect(budget > 4500ms && budget <= 5s,
            "cold proxy reused the short TUN timeout or exceeded its five-second point budget");
    }
}

void bothPrivateOriginsMustGoUnanswered() {
    class Native final : public IWindowsUserspaceReserveProbeNativeApi {
    public:
        WindowsUserspaceProxyHttpsObservation requestHttps204(
            const WindowsUserspaceReserveProbeRequest&, const WindowsTunnelProbeEndpoint& endpoint,
            Clock::time_point, std::stop_token) noexcept override {
            if (respond && endpoint.host.find("primary") != std::string::npos) {
                auto response = success();
                response.httpStatus = 503U;
                return response;
            }
            return {.unanswered = true};
        }
        bool respond{false};
    } native;
    const auto value = request(std::make_shared<FakeWitness>());
    const auto silent = observeWindowsUserspaceReserveProbeCycle(value, configuration(), native);
    expect(silent.ready && silent.unanswered && !silent.healthy() && !silent.confirmedUnanswered,
        "one cycle of private proxy silence was lost or treated as a confirmed outage");
    native.respond = true;
    const auto originError = observeWindowsUserspaceReserveProbeCycle(value, configuration(), native);
    expect(originError.ready && !originError.healthy() && !originError.unanswered,
        "a received origin error was classified as entry silence");
}

void activePrivateSilenceRequiresFiveCyclesAcrossThirtySeconds() {
    class Native final : public IWindowsUserspaceReserveProbeNativeApi {
    public:
        Clock::time_point monotonicNow() const noexcept override { return Clock::now() + std::chrono::seconds(offset.load()); }
        WindowsUserspaceProxyHttpsObservation requestHttps204(
            const WindowsUserspaceReserveProbeRequest&, const WindowsTunnelProbeEndpoint&,
            Clock::time_point, std::stop_token) noexcept override {
            return silent ? WindowsUserspaceProxyHttpsObservation{.unanswered = true} : success();
        }
        std::atomic<int> offset{-62};
        std::atomic<bool> silent{false};
    };
    const auto value = request(std::make_shared<FakeWitness>());
    const auto native = std::make_shared<Native>();
    auto config = configuration();
    config.staleAfter = 90s;
    WindowsUserspaceReserveProbe probe(config, native);
    expect(probe.arm(value), "private silence fixture did not arm");
    const auto next = [&](const std::uint64_t prior) {
        probe.refresh();
        const auto limit = Clock::now() + 2s;
        auto current = probe.sample(value);
        while (current.sequence == prior && Clock::now() < limit) {
            std::this_thread::sleep_for(1ms);
            current = probe.sample(value);
        }
        expect(current.sequence > prior, "private probe worker did not publish its next cycle");
        return current;
    };
    auto latest = next(0U);
    expect(latest.healthy(), "private silence fixture did not establish its initial proof");
    native->silent = true;
    for (int cycle = 0; cycle <= 4; ++cycle) {
        native->offset = cycle - 62;
        latest = next(latest.sequence);
        expect(latest.unanswered && !latest.confirmedUnanswered,
            "private silence matured before thirty seconds of distinct failed cycles");
    }
    native->offset = -31;
    latest = next(latest.sequence);
    expect(latest.confirmedUnanswered, "six consecutive silent cycles spanning thirty seconds were not confirmed");
    native->silent = false;
    latest = next(latest.sequence);
    expect(latest.healthy() && !latest.confirmedUnanswered, "a healthy cycle retained the failed private path verdict");
    native->silent = true;
    native->offset = 0;
    latest = next(latest.sequence);
    expect(latest.unanswered && !latest.confirmedUnanswered, "a new failure inherited silence across a healthy cycle");
}

class RacingNative final : public IWindowsUserspaceReserveProbeNativeApi {
public:
    WindowsUserspaceProxyHttpsObservation requestHttps204(
        const WindowsUserspaceReserveProbeRequest&, const WindowsTunnelProbeEndpoint& endpoint,
        Clock::time_point, const std::stop_token stop) noexcept override {
        std::unique_lock lock(mutex);
        ++started;
        condition.notify_all();
        condition.wait(lock, [&] { return started == 2U; });
        const bool primary = endpoint.host.find("primary") != std::string::npos;
        if (primary == slowPrimary) {
            if (badLoser) return {.completed = true, .hardFailure = true, .httpStatus = 204U};
            condition.wait(lock, [&] { return releaseLoser; });
            cancelled = stop.stop_requested();
            finished = true;
            condition.notify_all();
            return {};
        }
        return success();
    }
    void release() { std::scoped_lock lock(mutex); releaseLoser = true; condition.notify_all(); }
    bool waitFinished() { std::unique_lock lock(mutex); return condition.wait_for(lock, 2s, [&] { return finished; }); }
    std::mutex mutex;
    std::condition_variable condition;
    unsigned started{0U};
    bool slowPrimary{true};
    bool badLoser{false};
    bool releaseLoser{false};
    bool cancelled{false};
    bool finished{false};
};

void firstValidOriginCancelsTheOtherWithoutJoiningIt() {
    const auto witness = std::make_shared<FakeWitness>();
    for (const bool slowPrimary : {false, true}) {
        const auto native = std::make_shared<RacingNative>();
        native->slowPrimary = slowPrimary;
        const auto started = Clock::now();
        const auto observed = observeWindowsUserspaceReserveProbeCycle(request(witness), configuration(), native);
        const auto elapsed = Clock::now() - started;
        native->release();
        expect(native->waitFinished() && native->cancelled && observed.healthy() && elapsed < 1s,
            "first owned strict 204 waited for a slow origin or failed to cancel its I/O owner");
    }
    const auto native = std::make_shared<RacingNative>();
    native->badLoser = true;
    expect(observeWindowsUserspaceReserveProbeCycle(request(witness), configuration(), native).healthy(),
        "unrelated wrong-peer origin erased an independently valid origin proof");
}

class Late204Native final : public IWindowsUserspaceReserveProbeNativeApi {
public:
    Clock::time_point monotonicNow() const noexcept override {
        return Clock::time_point(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(ticks.load())));
    }
    WindowsUserspaceProxyHttpsObservation requestHttps204(
        const WindowsUserspaceReserveProbeRequest&, const WindowsTunnelProbeEndpoint&,
        const Clock::time_point deadline, std::stop_token) noexcept override {
        ticks.store(std::chrono::duration_cast<std::chrono::nanoseconds>(deadline.time_since_epoch()).count());
        return success();
    }
    std::atomic<std::int64_t> ticks{1000000000LL};
};

void late204CannotAcquireReadinessAfterTheSharedDeadline() {
    const auto witness = std::make_shared<FakeWitness>();
    Late204Native native;
    const auto started = native.monotonicNow();
    const auto observed = observeWindowsUserspaceReserveProbeCycle(request(witness), configuration(), native);
    expect(observed.ready && !observed.healthy() && native.monotonicNow() - started == 5s,
        "late strict origin 204 renewed a point budget or gained readiness past the common cycle deadline");
}

void evidenceExpiresAndCancellationDoesNoIo() {
    const auto witness = std::make_shared<FakeWitness>();
    auto value = request(witness);
    FakeNative native;
    const auto evidence = observeWindowsUserspaceReserveProbeCycle(value, configuration(), native);
    expect(isFreshWindowsUserspaceReserveProbeSnapshot(evidence, value, evidence.observedAt + 10s, 10s) &&
        !isFreshWindowsUserspaceReserveProbeSnapshot(evidence, value, evidence.observedAt + 11s, 10s) &&
        !isFreshWindowsUserspaceReserveProbeSnapshot(evidence, value, evidence.observedAt - 1s, 10s),
        "stale or future-dated proof was admitted");
    ++value.slotEpoch;
    expect(!isFreshWindowsUserspaceReserveProbeSnapshot(evidence, value, evidence.observedAt, 10s),
        "old child epoch reused readiness");
    std::stop_source stopped;
    stopped.request_stop();
    native.calls = 0U;
    expect(!observeWindowsUserspaceReserveProbeCycle(value, configuration(), native, stopped.get_token()).ready &&
        native.calls == 0U, "cancelled proof issued a native request");
    value.proxy.reset();
    expect(observeWindowsUserspaceReserveProbeCycle(value, configuration(), native).hardFailure && native.calls == 0U,
        "invalid private access reached native I/O");
}

class BlockingNative final : public IWindowsUserspaceReserveProbeNativeApi {
public:
    WindowsUserspaceProxyHttpsObservation requestHttps204(
        const WindowsUserspaceReserveProbeRequest& value, const WindowsTunnelProbeEndpoint&,
        Clock::time_point, std::stop_token) noexcept override {
        std::unique_lock lock(mutex);
        if (value.slotEpoch == 5U && !blocked) {
            blocked = true;
            condition.notify_all();
            condition.wait(lock, [&] { return released; });
        }
        return success();
    }
    bool waitBlocked() {
        std::unique_lock lock(mutex);
        return condition.wait_for(lock, 2s, [&] { return blocked; });
    }
    void release() {
        std::scoped_lock lock(mutex);
        released = true;
        condition.notify_all();
    }
    std::mutex mutex;
    std::condition_variable condition;
    bool blocked{false};
    bool released{false};
};

void rearmDiscardsAnOldInFlightResult() {
    const auto witness = std::make_shared<FakeWitness>();
    auto first = request(witness);
    const auto native = std::make_shared<BlockingNative>();
    WindowsUserspaceReserveProbe probe(configuration(), native);
    expect(probe.arm(first), "first context could not be armed");
    const bool blocked = native->waitBlocked();
    if (!blocked) { native->release(); throw std::runtime_error("fake native call did not start"); }
    auto second = first;
    second.slotEpoch = 6U;
    second.context.expectedExitRegion = "nl";
    const bool armed = probe.arm(second);
    native->release();
    expect(armed, "replacement context could not be armed");
    expect(probe.sample(first).hardFailure, "old context remained sampleable after rearm");
    const auto deadline = Clock::now() + 2s;
    WindowsUserspaceReserveProbeSnapshot sample;
    while (Clock::now() < deadline) {
        sample = probe.sample(second);
        if (sample.ready) break;
        std::this_thread::sleep_for(1ms);
    }
    expect(sample.healthy() && sample.slotEpoch == 6U, "late old epoch replaced new readiness");
    probe.stop();
    expect(probe.sample(second).hardFailure, "stopped probe retained usable evidence");
}

void userspaceOperatorCountryIsOptionalAndExactRequestBound() {
    const auto witness = std::make_shared<FakeWitness>();
    auto first = request(witness);
    first.context.operatorEgressProbe = OperatorEgressProbe{.origin = "https://first.example"};
    const auto native = std::make_shared<FakeNative>();
    WindowsUserspaceReserveProbe probe(configuration(), native);
    expect(probe.arm(first), "userspace operator fixture did not arm");
    const auto deadline = Clock::now() + 2s;
    WindowsUserspaceReserveProbeSnapshot initial;
    while (Clock::now() < deadline) {
        initial = probe.sample(first);
        if (initial.healthy()) break;
        std::this_thread::sleep_for(1ms);
    }
    auto second = first;
    second.context.operatorEgressProbe->origin = "https://second.example";
    const bool rearmed = probe.arm(second);
    native->releaseCountry();
    expect(initial.healthy() && initial.actualExitRegion.empty() && rearmed,
        "operator telemetry delayed userspace proof or invented a country");
    const auto secondDeadline = Clock::now() + 2s;
    WindowsUserspaceReserveProbeSnapshot current;
    while (Clock::now() < secondDeadline) {
        current = probe.sample(second);
        if (current.actualExitRegion == "us") break;
        std::this_thread::sleep_for(1ms);
    }
    expect(current.healthy() && current.actualExitRegion == "us" && probe.sample(first).hardFailure,
        "late userspace country escaped its exact authority/slot/process generation");
    probe.stop();
    expect(probe.sample(second).actualExitRegion.empty(), "stopped userspace probe kept country metadata");
}

void missingListenerPublishesTwoDistinctPostOnlineFailures() {
    const auto witness = std::make_shared<FakeWitness>();
    const auto value = request(witness);
    const auto native = std::make_shared<FakeNative>();
    WindowsUserspaceReserveProbe probe(configuration(), native);
    expect(probe.arm(value), "reserve worker did not arm");
    const auto initialDeadline = Clock::now() + 2s;
    WindowsUserspaceReserveProbeSnapshot initial;
    while (Clock::now() < initialDeadline) {
        initial = probe.sample(value);
        if (initial.healthy()) break;
        std::this_thread::sleep_for(1ms);
    }
    expect(initial.healthy() && initial.sequence != 0U, "reserve worker did not publish attributable readiness");
    witness->listener = WindowsUserspaceListenerState::Missing;
    const auto diedAt = Clock::now();
    probe.refresh();
    WindowsUserspaceReserveProbeSnapshot first;
    WindowsUserspaceReserveProbeSnapshot second;
    while (Clock::now() < diedAt + 6s) {
        const auto current = probe.sample(value);
        if (current.sequence == initial.sequence + 1U) first = current;
        if (current.sequence >= initial.sequence + 2U) { second = current; break; }
        std::this_thread::sleep_for(10ms);
    }
    expect(first.ready && !first.healthy() && !first.hardFailure && first.consecutiveFailures == 1U &&
        second.ready && !second.healthy() && !second.hardFailure && second.consecutiveFailures == 2U &&
        second.sequence == first.sequence + 1U && Clock::now() - diedAt < 6s,
        "missing listener lost cycle identity or escaped the two-cycle post-Online failure budget");
    expect(probe.sample(value).sequence == second.sequence,
        "sampling one completed reserve failure created another failure cycle");
}

void standbyRefreshUsesTheOwnedProxyBeforeThePeriodicTick() {
    const auto witness = std::make_shared<FakeWitness>();
    auto value = request(witness);
    value.standby = true;
    const auto native = std::make_shared<FakeNative>();
    WindowsUserspaceReserveProbe probe(configuration(), native);
    expect(probe.arm(value), "standby worker did not arm");
    const auto initialDeadline = Clock::now() + 3s;
    auto initial = probe.sample(value);
    while (!initial.healthy() && Clock::now() < initialDeadline) {
        std::this_thread::sleep_for(10ms);
        initial = probe.sample(value);
    }
    expect(initial.healthy() && initial.lastProofAt == initial.observedAt,
        "standby proof did not publish its successful cycle timestamp");
    probe.refresh();
    const auto refreshDeadline = Clock::now() + 3s;
    auto refreshed = probe.sample(value);
    while (refreshed.sequence == initial.sequence && Clock::now() < refreshDeadline) {
        std::this_thread::sleep_for(10ms);
        refreshed = probe.sample(value);
    }
    expect(refreshed.healthy() && refreshed.sequence > initial.sequence &&
        refreshed.processIdentity == initial.processIdentity &&
        refreshed.slotEpoch == initial.slotEpoch, "standby refresh lost the owned proxy identity");
}

void activeRefreshSurvivesAProbeAlreadyInFlight() {
    struct Gate {
        std::atomic<bool> entered{false};
        std::atomic<bool> released{false};
    };
    const auto value = request(std::make_shared<FakeWitness>());
    const auto native = std::make_shared<FakeNative>();
    const auto gate = std::make_shared<Gate>();
    native->afterCall = [gate] {
        gate->entered = true;
        const auto limit = Clock::now() + 3s;
        while (!gate->released && Clock::now() < limit)
            std::this_thread::sleep_for(1ms);
    };
    auto config = configuration();
    config.staleAfter = 45s;
    WindowsUserspaceReserveProbe probe(config, native);
    expect(probe.arm(value), "active private probe did not arm");
    const auto startedDeadline = Clock::now() + 2s;
    while (!gate->entered && Clock::now() < startedDeadline)
        std::this_thread::sleep_for(1ms);
    expect(gate->entered, "fixture did not observe the in-flight private probe");
    probe.refresh();
    gate->released = true;

    const auto refreshDeadline = Clock::now() + 3s;
    auto refreshed = probe.sample(value);
    while (refreshed.sequence < 2U && Clock::now() < refreshDeadline) {
        std::this_thread::sleep_for(10ms);
        refreshed = probe.sample(value);
    }
    expect(refreshed.healthy() && refreshed.sequence >= 2U && refreshed.slotEpoch == value.slotEpoch,
        "the active reconnect wake was lost while the old probe was in flight");
}

} // namespace

int main() {
    standbyRefreshUsesTheOwnedProxyBeforeThePeriodicTick();
    const std::pair<const char*, void(*)()> tests[]{
        {"active refresh survives a probe already in flight", activeRefreshSurvivesAProbeAlreadyInFlight},
        {"optional operator country stays request bound", userspaceOperatorCountryIsOptionalAndExactRequestBound},
        {"private names and credentials", privateNamesAndCredentialsAreStrict},
        {"credentials require exact ownership", noCredentialsBeforeExactOwnership},
        {"strict owned origin response", onlyStrictOwnedOriginResponseProvesEgress},
        {"public 204 optional region", public204WithoutRegionHeaderWorksForBothPolicies},
        {"fixed diagnostic flags", proxyDiagnosticsKeepOnlyFixedObservationBits},
        {"fixed engine slot epoch attribution", probeDiagnosticsAttributeEngineSlotAndEpochWithoutNetworkIo},
        {"cold proxy deadline budget", coldProxyHandshakeHasBoundedThreeSecondPhasesAndFiveSecondPoints},
        {"both private origins must go unanswered", bothPrivateOriginsMustGoUnanswered},
        {"active private silence requires spaced failed cycles", activePrivateSilenceRequiresFiveCyclesAcrossThirtySeconds},
        {"first valid origin cancels loser", firstValidOriginCancelsTheOtherWithoutJoiningIt},
        {"late 204 rejected", late204CannotAcquireReadinessAfterTheSharedDeadline},
        {"freshness and cancellation", evidenceExpiresAndCancellationDoesNoIo},
        {"rearm discards old result", rearmDiscardsAnOldInFlightResult},
        {"missing listener failure cycles", missingListenerPublishesTwoDistinctPostOnlineFailures},
    };
    for (const auto& [name, run] : tests) {
        try {
            run();
            std::cout << "PASS: " << name << std::endl;
        } catch (const std::exception& error) {
            std::cerr << "FAIL: " << name << ": " << error.what() << std::endl;
            return EXIT_FAILURE;
        }
    }
    std::cout << "PASS: Windows userspace reserve probe\n";
    return EXIT_SUCCESS;
}

#endif
