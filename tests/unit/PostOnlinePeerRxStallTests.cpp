#include "failover/PostOnlinePeerRxStall.h"

#include <iostream>
#include <limits>
#include <stdexcept>

using namespace std::chrono_literals;
using namespace devour::failover;

namespace {
void expect(const bool condition, const char* message)
{ if (!condition) throw std::runtime_error(message); }

struct Fixture {
    PostOnlinePeerRxStall detector;
    FailoverPolicy policy;
    HealthSnapshot sample{HealthSnapshot::online()};
    MonotonicTimePoint now{};
    std::uint64_t generation{1U};
    std::uint64_t handle{1U};
    bool owned{true};
    Fixture()
    {
        sample.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        sample.counterIdentity.epoch.fill(1U);
        sample.rxBytes = 100U; sample.txBytes = 100U;
        expect(!observe(), "first native observation triggered failure");
    }
    bool observe()
    { return detector.observe(policy, generation, handle, owned, sample, now) != PeerRxStallEvidence::None; }
    bool step(const std::chrono::seconds seconds = 5s, const std::uint64_t bytes = 256U)
    { now += seconds; sample.txBytes += bytes; return observe(); }
    void almost()
    { for (int i = 0; i < 11; ++i) expect(!step(), "stall before 60 seconds"); }
};

void defaultsAndBoundaries()
{
    Fixture f; f.almost();
    expect(!f.step(4s), "stall at 59 seconds");
    expect(f.step(1s), "qualified current demand did not stall at 60 seconds");
    Fixture bytes; bytes.policy.postOnlineRxStallTimeout = 10s;
    bytes.policy.postOnlineRxStallMinTxDelta = 1U;
    expect(!bytes.step(5s, 512U), "early bytes case");
    expect(!bytes.step(5s, 512U), "insufficient observations");
    expect(!bytes.step(5s, 1023U), "2047 bytes triggered");
    expect(bytes.step(5s, 1U), "2048 bytes did not trigger");
    Fixture samples; samples.policy.postOnlineRxStallTimeout = 5s;
    samples.policy.postOnlineRxStallMinTxBytes = 1U;
    expect(!samples.step(), "one observation triggered");
    expect(!samples.step(), "two observations triggered");
    expect(samples.step(), "third qualified observation missing");
}

void idleSparseBurstAndKeepalive()
{
    Fixture idle;
    for (int i = 0; i < 30; ++i) expect(!idle.step(5s, 0U), "idle failed");
    Fixture burst; expect(!burst.step(5s, 100000U), "one burst failed");
    for (int i = 0; i < 30; ++i) expect(!burst.step(5s, 0U), "old burst timed out");
    Fixture keepalive;
    for (int i = 0; i < 30; ++i) expect(!keepalive.step(5s, 148U), "small control growth failed");
    Fixture sparse;
    for (int i = 0; i < 30; ++i) {
        expect(!sparse.step(5s, 1024U), "sparse first");
        expect(!sparse.step(5s, 0U), "sparse idle");
        expect(!sparse.step(5s, 1024U), "demand gap boundary did not reset");
        expect(!sparse.step(5s, 0U), "sparse idle second");
    }
    Fixture current; current.almost();
    expect(!current.step(5s, 0U), "timer alone triggered without current growth");
    expect(current.step(1s), "recent sustained current demand not detected");
}

void progressTimeAndCounterResets()
{
    Fixture rx; rx.almost(); ++rx.sample.rxBytes;
    expect(!rx.step(), "RX progress did not reset");
    rx.almost(); expect(rx.step(), "new RX window did not restart");
    Fixture gap; gap.almost(); expect(!gap.step(6s), "sleep gap triggered");
    gap.almost(); expect(gap.step(), "fresh window after sleep missing");
    Fixture rollback; rollback.almost(); rollback.sample.txBytes = 0U;
    expect(!rollback.step(), "TX counter reset triggered");
    rollback.almost(); expect(rollback.step(), "counter reset window missing");
    Fixture backward; backward.almost(); backward.now -= 1s;
    expect(!backward.observe(), "clock rollback triggered");
    backward.almost(); expect(backward.step(), "clock rollback window missing");
    Fixture equal; equal.almost(); equal.sample.txBytes += 4096U;
    expect(!equal.observe(), "same timestamp counted as observation");
    expect(!equal.step(), "same-time accumulated old demand survived");
}

void identityAndArming()
{
    Fixture f; f.almost(); f.sample.counterIdentity.epoch.fill(2U);
    expect(!f.step(), "equal-or-larger counters crossed native epoch");
    f.almost(); expect(f.step(), "new epoch did not independently detect");
    Fixture missing; missing.almost(); missing.sample.counterIdentity.epoch.fill(0U);
    expect(!missing.step(), "missing epoch trusted");
    Fixture iface; iface.sample.counterIdentity.provenance =
        devour::traffic::TrafficCounterProvenance::InterfaceProcess;
    for (int i = 0; i < 30; ++i) expect(!iface.step(), "interface counters used as peer");
    Fixture awg; awg.sample.counterIdentity.provenance =
        devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer;
    expect(!awg.step(), "AWG provenance transition retained WG window");
    awg.almost(); expect(awg.step(), "explicit AWG peer counters not supported");
    Fixture gen; gen.almost(); ++gen.generation;
    expect(!gen.step(), "prior generation armed next generation");
    Fixture handle; handle.almost(); ++handle.handle;
    expect(!handle.step(), "owned handle changed without reset");
    Fixture foreign; foreign.almost(); foreign.owned = false;
    expect(!foreign.step(), "foreign active handle accepted");
    Fixture statistics; statistics.almost(); statistics.sample.peerStatisticsAvailable = false;
    expect(!statistics.step(), "unavailable statistics proved native response loss");
    statistics.sample.peerStatisticsAvailable = true;
    expect(!statistics.step(), "statistics recovery inherited demand from an unavailable interval");
    statistics.almost(); expect(statistics.step(), "fresh native demand window did not restart");
    Fixture offline; offline.sample.rxObserved = false;
    for (int i = 0; i < 30; ++i) expect(!offline.step(), "never Online was armed");
    offline.sample.rxObserved = true;
    expect(!offline.step(), "first Online reused connecting observations");
    Fixture noPeerRx; noPeerRx.sample.receiveRequired = false; noPeerRx.sample.rxObserved = false;
    for (int i = 0; i < 30; ++i) expect(!noPeerRx.step(), "no peer RX was armed by receive exception");
    Fixture legacy; legacy.sample.counterIdentity = {};
    for (int i = 0; i < 30; ++i) expect(!legacy.step(), "legacy counters inferred provenance");
    Fixture hy2; hy2.sample.receiveRequired = false; hy2.sample.rxObserved = false;
    hy2.sample.counterIdentity.provenance = devour::traffic::TrafficCounterProvenance::InterfaceProcess;
    expect(hy2.sample.isOnline(), "Hy2 readiness contract changed");
    for (int i = 0; i < 30; ++i) expect(!hy2.step(), "Hy2 TUN traffic became peer evidence");
}

void arithmeticAndDiagnostics()
{
    using Rep = MonotonicTimePoint::duration::rep;
    Fixture extreme; extreme.now = MonotonicTimePoint(MonotonicTimePoint::duration((std::numeric_limits<Rep>::min)()));
    expect(!extreme.observe(), "extreme negative clock");
    extreme.now = MonotonicTimePoint(MonotonicTimePoint::duration((std::numeric_limits<Rep>::max)()));
    extreme.sample.txBytes += 99999U;
    expect(!extreme.observe(), "full-range signed clock overflow");
    Fixture huge; huge.sample.txBytes = (std::numeric_limits<std::uint64_t>::max)() - 1000U;
    huge.now += 6s; expect(!huge.observe(), "huge initial counter inflated demand");
    expect(!huge.step(), "near maximum counter failed");
    huge.sample.txBytes = 0U; huge.now += 5s;
    expect(!huge.observe(), "wrapped counter failed");
    for (const bool dns : {false, true}) for (const bool egress : {false, true}) {
        Fixture diagnostics; diagnostics.sample.dnsHealthy = dns;
        diagnostics.sample.egressProbeHealthy = egress;
        expect(diagnostics.sample.isOnline(), "diagnostics changed Online");
        diagnostics.almost(); expect(diagnostics.step(), "diagnostics changed detector");
    }
    Fixture invalid; invalid.policy.postOnlineRxStallTimeout = std::chrono::seconds::max();
    for (int i = 0; i < 30; ++i) expect(!invalid.step(), "invalid policy converted with overflow");
}

void freshNativePeerResponseDominatesPayloadSilence()
{
    for (const auto provenance : {
             devour::traffic::TrafficCounterProvenance::WireGuardPeer,
             devour::traffic::TrafficCounterProvenance::AmneziaWireGuardPeer}) {
        Fixture f;
        f.sample.counterIdentity.provenance = provenance;
        f.sample.handshakeAgeBucket = 2U;
        f.sample.dnsHealthy = false;
        f.sample.egressProbeHealthy = false;
        f.sample.egressCheckFailed = true;
        for (unsigned sample = 0U; sample != 60U; ++sample) {
            expect(!f.step(), "fresh authenticated native peer lost to payload RX silence");
        }
        f.sample.handshakeAgeBucket = 3U;
        expect(!f.step(), "stale peer inherited a demand window from fresh native evidence");
        f.almost();
        expect(f.step(), "actual native response loss did not arm a new independent demand window");
    }
}

void inconclusiveProbeSparseDemandHasBoundedReplyWindow()
{
    Fixture f;
    const auto observeInconclusive = [&] {
        return f.detector.observe(f.policy, f.generation, f.handle, f.owned,
            f.sample, f.now, false, true);
    };
    for (int second = 0; second < 20; ++second) {
        f.now += 1s;
        f.sample.txBytes += 32U;
        expect(observeInconclusive() == PeerRxStallEvidence::None,
            "idle control traffic counted as unanswered demand");
    }
    f.now += 1s;
    f.sample.txBytes += 384U;
    expect(observeInconclusive() == PeerRxStallEvidence::None, "demand got no time to receive a reply");
    f.now += 3s;
    expect(observeInconclusive() == PeerRxStallEvidence::None, "reply window expired early");
    f.now += 1s;
    expect(observeInconclusive() == PeerRxStallEvidence::SustainedDemand,
        "sparse demand with inconclusive probes failed to reach recovery");
    f.now += 1s;
    ++f.sample.rxBytes;
    expect(observeInconclusive() == PeerRxStallEvidence::None, "RX progress did not cancel the short window");
}
} // namespace

int main()
{
    try {
        defaultsAndBoundaries(); idleSparseBurstAndKeepalive(); progressTimeAndCounterResets();
        identityAndArming(); arithmeticAndDiagnostics();
        freshNativePeerResponseDominatesPayloadSilence();
        inconclusiveProbeSparseDemandHasBoundedReplyWindow();
        std::cout << "Post-online peer RX stall tests passed (seven scenario groups)\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
