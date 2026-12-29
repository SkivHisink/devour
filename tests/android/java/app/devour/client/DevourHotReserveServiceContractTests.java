package app.devour.client;

import android.net.Network;
import android.net.ConnectivityManager;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.net.VpnService;
import android.content.Intent;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.SystemClock;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Focused host contracts: real service lifecycle with deterministic native ports. */
public final class DevourHotReserveServiceContractTests {
    private DevourHotReserveServiceContractTests() { }

    public static void main(String[] args) throws Exception {
        differentEntryIsRequired();
        onlyCompatibleNativeCandidatesAreAdmitted();
        zeroOrMissingEntryIdentityIsRejected();
        egressFreshnessIsBounded();
        promotionRequiresProvenFailureAndAuthentication();
        promotionRateIsSixtySeconds();
        authenticatedButUnprobedReserveIsNotReady();
        promotionPreservesTunForegroundIdentityAndCounters();
        prePromotionOwnedStopStillStopsTheSameSession();
        fullStopClosesBothPortsBeforeMuxAndFencesLateWork();
        exitHintAloneKeepsConnected();
        repeatedlyFailedReserveYieldsToNextEntry();
        persistentExitHintCanSelectFreshReserveWithoutDisconnecting();
        failedEntryEvidencePromotesFreshReserve();
        reserveSharesTheExactSignedLeaseWithoutAcquiringIt();
        reserveAdmissionExpiryDoesNotPoisonPrimaryContinuation();
        nativeDeathWithoutReserveKeepsBlockedTun();
        underlayLossAndResumeKeepTheSameTun();
        singleWireGuardEntryResumesOnNewUnderlay();
        sameEntryAmneziaCandidatesResumeOnNewUnderlay();
        diverseEntryStillPreferredOnNewUnderlay();
        failedRecoveryProbeKeepsTunBlocked();
        failedRecoveryRetriesWhileScreenOff();
        failedRecoveryPromotionSchedulesRetry();
        renewalInterruptingRecoverySchedulesRetry();
        expiredRecoveryAdmissionWaitsForRenewal();
        deadReserveRetiresWithBoundedRetryBackoff();
        foregroundHasNoLifetimeWakeLock();
        operationWakeLockIsTimedAndReleased();
        stopReleasesInFlightOperationWakeLock();
        screenOffPausesAllMaintenanceAndKeepsPrimary();
        dozePausesEvenWithInteractiveScreen();
        screenOnResumesOnlyOutsideDoze();
        sleepFencesAnInFlightProbe();
        nativeDeathWhileAsleepTriggersRecoveryWithoutPolling();
        sleepingHardDeathBypassesSpeculativeReserveBackoff();
        hardDeathRecoveryDoesNotNeedAPollAfterCooldownOrSlowHandshake();
        sleepingStopAndExpiryStillCloseTheTunnel();
        clockChangeChecksValidityWhileAsleep();
        forwardClockObservationShortensTheSingleSleepingAlarm();
        destructionUnregistersPowerReceiver();
        System.out.println("41/41 Java hot reserve service contract tests passed");
    }

    private static byte[] digest(int value) { byte[] bytes = new byte[32]; bytes[0] = (byte) value; return bytes; }
    private static void differentEntryIsRequired() {
        expect(DevourHotReservePolicy.admission(digest(1), digest(1), 1, true)
                == DevourHotReservePolicy.DROP_SAME_ENTRY, "same entry accepted under another candidate identity");
        expect(DevourHotReservePolicy.admission(digest(1), digest(2), 1, true) == 0, "different entry rejected");
    }
    private static void onlyCompatibleNativeCandidatesAreAdmitted() {
        expect(DevourHotReservePolicy.admission(digest(1), digest(2), 2, true) == 0, "AWG reserve rejected");
        expect(DevourHotReservePolicy.admission(digest(1), digest(2), 3, true)
                == DevourHotReservePolicy.DROP_UNSUPPORTED, "non-native reserve accepted");
        expect(DevourHotReservePolicy.admission(digest(1), digest(2), 1, false)
                == DevourHotReservePolicy.DROP_TUN, "incompatible TUN accepted without NAT");
    }
    private static void zeroOrMissingEntryIdentityIsRejected() {
        expect(DevourHotReservePolicy.admission(new byte[32], digest(2), 1, true)
                == DevourHotReservePolicy.DROP_INVALID, "legacy entry metadata authorized hot reserve");
        expect(DevourHotReservePolicy.admission(digest(1), null, 1, true)
                == DevourHotReservePolicy.DROP_INVALID, "absent entry metadata authorized hot reserve");
    }
    private static void egressFreshnessIsBounded() {
        expect(DevourHotReservePolicy.fresh(15_000L, 0L), "freshness boundary rejected");
        expect(!DevourHotReservePolicy.fresh(15_001L, 0L)
                && !DevourHotReservePolicy.fresh(100L, 101L)
                && !DevourHotReservePolicy.fresh(100L, -1L), "stale/absent/future egress proof accepted");
    }
    private static void promotionRequiresProvenFailureAndAuthentication() {
        expect(!DevourHotReservePolicy.mayPromote(100L, 90L, -1L, true, true, false), "healthy path promoted");
        expect(!DevourHotReservePolicy.mayPromote(100L, 90L, -1L, false, true, true), "unauthenticated reserve promoted");
        expect(!DevourHotReservePolicy.mayPromote(100L, 90L, -1L, true, false, true), "stale worker promoted");
    }
    private static void promotionRateIsSixtySeconds() {
        expect(!DevourHotReservePolicy.mayPromote(60_099L, 60_090L, 100L, true, true, true), "promotion rate gate bypassed");
        expect(DevourHotReservePolicy.mayPromote(60_100L, 60_090L, 100L, true, true, true), "sixty-second boundary rejected");
    }

    private static final class Bridge implements DevourNativePacketEngine.NativeBridge {
        final String name;
        final List<String> events;
        final long rx, tx;
        boolean closed, active, healthy = true, canActivate = true;
        int probe = 1, entry = 1;
        int probes, entries;
        Runnable onProbe;
        final CountDownLatch waitEntered = new CountDownLatch(1);
        final CountDownLatch stopped = new CountDownLatch(1);
        Bridge(String name, List<String> events, long rx, long tx) {
            this.name = name; this.events = events; this.rx = rx; this.tx = tx;
        }
        @Override public int openEmptyDevice(int fd, int port) { return 11; }
        @Override public int openOnMux(int muxId, int port) { return muxId == 9 ? 11 : -1; }
        @Override public int socketV4(int handle) { return 21; }
        @Override public int socketV6(int handle) { return 22; }
        @Override public boolean applyBinaryConfiguration(int handle, byte[] bytes) { return true; }
        @Override public boolean healthy(int handle) { return healthy && !closed; }
        @Override public int handshakeAgeSeconds(int handle) { return closed ? -1 : 0; }
        @Override public long[] trafficStatistics(int handle) { return new long[] {rx, tx}; }
        @Override public boolean muxActivate(int handle) {
            events.add(name + ":activate");
            active = canActivate;
            return active;
        }
        @Override public boolean muxIsActive(int handle) { return active; }
        @Override public boolean setKeepalive(int handle, int seconds) { return true; }
        @Override public int probe(int handle, byte[] address) {
            probes++;
            if (onProbe != null) onProbe.run();
            return probe;
        }
        @Override public int probeEntry(int handle) { entries++; return entry; }
        @Override public boolean awaitStopped(int handle) {
            waitEntered.countDown();
            try { stopped.await(); return true; }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); return false; }
        }
        @Override public void close(int handle) {
            if (!closed) events.add(name + ":close");
            closed = true;
            stopped.countDown();
        }
    }

    private static final class Fixture implements AutoCloseable {
        final List<String> events = new ArrayList<>();
        final Bridge primary = new Bridge("primary", events, 100L, 200L);
        final Bridge standby = new Bridge("standby", events, 10L, 20L);
        final DevourVpnService service;
        final DevourVpnPlan plan;
        final DevourTunnelMuxNativeBridge mux;
        final DevourNativePacketEngine active, reserve;
        final DevourMobileProtocolHandoff.Validity validity;
        Fixture() throws Exception { this(false); }
        Fixture(boolean observePower) throws Exception { this(observePower, null); }
        Fixture(boolean observePower, Bridge replacement) throws Exception {
            service = replacement == null ? new DevourVpnService() : new DevourVpnService(engine -> replacement);
            VpnService.setConsentRequiredForContract(false);
            DevourVpnPreparedStartRegistry.clear();
            DevourVpnServiceContract.markStopped(service);
            if (observePower) service.onCreate();
            byte[] signed = DevourProtocolHandoffTestFixture.withValidity(
                    replacement == null ? DevourProtocolHandoffTestFixture.wrapXrayReality()
                            : DevourProtocolHandoffTestFixture.wrapWireGuardForRenewal(),
                    System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime());
            DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(signed.clone());
            validity = decoded.validity(); decoded.close();
            plan = replacement == null
                    ? DevourVpnPlan.validateOwned(new byte[][] {signed.clone(), signed.clone()},
                            new byte[][] {digest(11), digest(22)}, new byte[][] {digest(1), digest(2)},
                            new Network[] {new Network(), new Network()})
                    : DevourVpnPlan.validateOwned(new byte[][] {signed.clone(), signed.clone(), signed.clone()},
                            new byte[][] {digest(11), digest(22), digest(33)},
                            new byte[][] {digest(1), digest(2), digest(3)},
                            new Network[] {new Network(), new Network(), new Network()});
            expect(plan != null, "signed plan fixture rejected");
            mux = DevourTunnelMuxNativeBridge.openOwnedTunnel(new ParcelFileDescriptor(501),
                    new DevourTunnelMuxNativeBridge.NativeBridge() {
                        @Override public int open(int fd) { return 9; }
                        @Override public void close(int id) { events.add("mux:close"); }
                    });
            if (replacement == null) active = engine(primary);
            else {
                active = new DevourNativePacketEngine(primary, new DevourAndroidSocketRouter(service));
                DevourVpnPreparedStartRegistry.PreparedStart start = plan.decodeCandidate(0);
                expect(start != null && active.startPreparedOnMux(mux, start.session, false) && active.activate(),
                        "native fixture could not open the initial TUN port");
                start.session.close();
            }
            reserve = engine(standby);
            set(service, "ownedPlan", plan); set(service, "packetEngine", active);
            set(service, "reserveEngine", reserve); set(service, "tunnelMux", mux);
            set(service, "activeValidity", validity); set(service, "validityConnectionStarted", true);
            set(service, "activationGeneration", 7L); set(service, "sessionEpoch", 123L);
            set(service, "observedEngine", 1); set(service, "reserveEngineId", 2);
            set(service, "reserveIndex", 1); set(service, "reserveState", 2); set(service, "reserveFlags", 3);
            set(service, "reserveReason", 0); set(service, "reserveEgressAt", SystemClock.elapsedRealtime());
            set(service, "failureEvidenceAt", SystemClock.elapsedRealtime());
            // Deterministic fixture blocks unrelated next-reserve construction.
            set(service, "reserveThread", new Thread());
            expect((Boolean) call(service, "promoteToForeground", new Class<?>[0]), "foreground fixture failed");
            DevourVpnServiceContract.markActiveTunnel();
        }
        DevourNativePacketEngine engine(Bridge bridge) throws Exception {
            DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, (network, fd) -> true);
            set(engine, "running", true); set(engine, "handle", 11); set(engine, "tunnelMux", mux);
            set(engine, "localIpv4", new byte[] {10, 0, 0, 1}); set(engine, "keepaliveEnabled", true);
            return engine;
        }
        @Override public void close() { service.stopFromOwner(); service.onDestroy(); }
    }

    private static PowerManager power(Fixture fixture) {
        return fixture.service.getSystemService(PowerManager.class);
    }
    private static void sleep(Fixture fixture) {
        power(fixture).interactive = false;
        fixture.service.sendBroadcastForContract(Intent.ACTION_SCREEN_OFF);
    }
    private static void foregroundHasNoLifetimeWakeLock() throws Exception {
        try (Fixture f = new Fixture()) {
            expect(power(f).lastWakeLock == null, "foreground acquired a lifetime CPU wake lock");
        }
    }
    private static void operationWakeLockIsTimedAndReleased() throws Exception {
        try (Fixture f = new Fixture()) {
            PowerManager.WakeLock wake = (PowerManager.WakeLock) call(f.service,
                    "beginOperationLocked", new Class<?>[] {long.class}, 7L);
            expect(wake.isHeld() && wake.timeoutMilliseconds == 60_000L, "operation lacks explicit bounded timeout");
            call(f.service, "endOperationLocked", new Class<?>[] {PowerManager.WakeLock.class}, wake);
            expect(!wake.isHeld() && wake.releases == 1, "completed operation retained its wake lock");
        }
    }
    private static void stopReleasesInFlightOperationWakeLock() throws Exception {
        try (Fixture f = new Fixture()) {
            PowerManager.WakeLock wake = (PowerManager.WakeLock) call(f.service,
                    "beginOperationLocked", new Class<?>[] {long.class}, 7L);
            f.service.stopFromOwner();
            call(f.service, "endOperationLocked", new Class<?>[] {PowerManager.WakeLock.class}, wake);
            expect(!wake.isHeld() && wake.releases == 1, "Stop retained or double-released an operation lock");
            expect(call(f.service, "beginOperationLocked", new Class<?>[] {long.class}, 7L) == null,
                    "stale operation reacquired CPU after Stop");
        }
    }
    private static void screenOffPausesAllMaintenanceAndKeepsPrimary() throws Exception {
        try (Fixture f = new Fixture(true)) {
            call(f.service, "updateMaintenanceLocked", new Class<?>[0]);
            expect(get(f.service, "engineMonitor") != null && get(f.service, "heartbeatMonitor") != null
                    && get(f.service, "probeMonitor") != null, "interactive monitors were not installed");
            ScheduledExecutorService probes = (ScheduledExecutorService) get(f.service, "probeMonitor");
            sleep(f);
            expect(probes.awaitTermination(2L, TimeUnit.SECONDS), "in-flight probe did not finish after sleep");
            expect(get(f.service, "engineMonitor") == null && get(f.service, "probeMonitor") == null
                    && get(f.service, "heartbeatMonitor") == null, "sleep retained a periodic executor");
            int before = f.primary.probes;
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            call(f.service, "prepareReserveLocked", new Class<?>[] {long.class}, 7L);
            expect(f.primary.probes == before && get(f.service, "reserveThread") == null,
                    "sleep launched a probe or reserve selection");
            expect(!f.primary.closed && f.standby.closed && f.mux.isOpen() && f.service.isForegroundForContract()
                    && f.service.ownedSessionSnapshot()[17] == DevourVpnServiceContract.STATE_ACTIVE,
                    "sleep removed the active entry/TUN/Connected state or kept spare keepalives");
        }
    }
    private static void dozePausesEvenWithInteractiveScreen() throws Exception {
        try (Fixture f = new Fixture(true)) {
            power(f).deviceIdle = true;
            f.service.sendBroadcastForContract(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(get(f.service, "engineMonitor") == null && f.primary.probes == 0 && f.standby.closed,
                    "Doze with screen on allowed maintenance");
            expect(f.service.ownedSessionSnapshot()[17] == DevourVpnServiceContract.STATE_ACTIVE, "Doze disconnected live entry");
        }
    }
    private static void screenOnResumesOnlyOutsideDoze() throws Exception {
        try (Fixture f = new Fixture(true)) {
            sleep(f);
            power(f).deviceIdle = true;
            power(f).interactive = true;
            f.service.sendBroadcastForContract(Intent.ACTION_SCREEN_ON);
            expect(get(f.service, "probeMonitor") == null, "screen-on bypassed Doze");
            power(f).deviceIdle = false;
            // Prevent real candidate construction in this deterministic fixture.
            set(f.service, "reserveThread", new Thread());
            f.service.sendBroadcastForContract(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
            Object monitor = get(f.service, "probeMonitor");
            expect(monitor != null && get(f.service, "engineMonitor") != null, "foreground did not resume maintenance");
            f.service.sendBroadcastForContract(Intent.ACTION_SCREEN_ON);
            expect(get(f.service, "probeMonitor") == monitor, "duplicate screen-on installed duplicate monitors");
        }
    }
    private static void sleepFencesAnInFlightProbe() throws Exception {
        try (Fixture f = new Fixture(true)) {
            f.primary.probe = 0;
            f.primary.onProbe = () -> sleep(f);
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(f.primary.probes == 1 && f.primary.entries == 0 && f.standby.probes == 0,
                    "in-flight probe continued entry/spare probing after sleep");
            expect(!(Boolean) get(f.service, "activeFailureEvidence") && !f.primary.closed,
                    "late probe result selected a reserve after sleep");
        }
    }
    private static void nativeDeathWhileAsleepTriggersRecoveryWithoutPolling() throws Exception {
        try (Fixture f = new Fixture(true)) {
            sleep(f);
            call(f.service, "observeEngineTerminationLocked",
                    new Class<?>[] {DevourRunningPacketEngine.class, long.class}, f.active, 7L);
            expect(f.primary.waitEntered.await(1L, TimeUnit.SECONDS), "native terminal watcher did not block");
            f.primary.healthy = false;
            f.primary.stopped.countDown();
            // Barrier on the service lock through a bounded observation loop.
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
            while (f.service.ownedSessionSnapshot()[17] != DevourVpnServiceContract.STATE_STARTING
                    && System.nanoTime() < deadline) Thread.yield();
            expect(f.service.ownedSessionSnapshot()[17] == DevourVpnServiceContract.STATE_STARTING
                    && f.mux.isOpen() && get(f.service, "engineMonitor") == null,
                    "real engine death needed polling or removed the blocked VPN route");
        }
    }
    private static void sleepingStopAndExpiryStillCloseTheTunnel() throws Exception {
        try (Fixture f = new Fixture(true)) {
            DevourVpnPlan automatic = DevourVpnPlan.validateOwned(new byte[][] {f.plan.handoffs[0].clone()},
                    new byte[][] {digest(11)}, new byte[][] {digest(1)}, new Network[] {new Network()});
            sleep(f);
            f.service.onStartCommand(new Intent(DevourVpnService.ACTION_STOP), 0, 1);
            expect(!f.mux.isOpen() && f.primary.closed && f.service.isStoppedForContract(), "sleep blocked Stop");
            byte[] stopped = new DevourVpnService().ownedSessionSnapshot();
            expect(new String(stopped, 0, 8, java.nio.charset.StandardCharsets.US_ASCII).equals("RBUS0001")
                            && longAt(stopped, 28) == 123L && stopped[17] == DevourVpnServiceContract.STATE_READY,
                    "notification Stop lost its epoch when the owner service was recreated");
            expect(automatic != null, "automatic restart fixture was invalid");
            expect(f.service.startOwnedPlan(automatic)[8] == DevourVpnServiceContract.STATUS_INVALID_REQUEST
                            && get(f.service, "ownedPlan") == null,
                    "an automatic start reached service admission after notification Stop");
            expect(f.service.clearUserStop(124L)[8] == DevourVpnServiceContract.STATUS_INVALID_REQUEST
                            && longAt(f.service.ownedSessionSnapshot(), 28) == 123L,
                    "a stale Connect cleared the Stop");
            expect(f.service.clearUserStop(123L)[8] == DevourVpnServiceContract.STATUS_NONE
                            && longAt(new DevourVpnService().ownedSessionSnapshot(), 28) == 0L,
                    "an explicit Connect could not clear the matching Stop");
        }
        try (Fixture f = new Fixture(true)) {
            sleep(f);
            f.service.onStartCommand(new Intent("app.devour.client.action.EXPIRE.6"), 0, 1);
            expect(f.mux.isOpen(), "stale deadline alarm stopped current session");
            f.service.onStartCommand(new Intent("app.devour.client.action.EXPIRE.7"), 0, 2);
            expect(!f.mux.isOpen() && f.primary.closed && f.service.isStoppedForContract(), "sleep bypassed signed expiry");
        }
    }
    private static void sleepingHardDeathBypassesSpeculativeReserveBackoff() throws Exception {
        try (Fixture f = new Fixture(true)) {
            sleep(f);
            set(f.service, "nextReserveAttemptAt", SystemClock.elapsedRealtime() + 30_000L);
            f.primary.healthy = false;
            call(f.service, "checkPacketEngine", new Class<?>[] {long.class}, 7L);
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2L);
            while (((Integer) get(f.service, "reserveReason")) != 2 && System.nanoTime() < deadline) {
                f.service.ownedSessionSnapshot();
                Thread.yield();
            }
            expect(((Integer) get(f.service, "reserveReason")) == 2 && f.mux.isOpen(),
                    "sleeping hard death remained stuck behind speculative reserve backoff");
        }
    }
    private static void hardDeathRecoveryDoesNotNeedAPollAfterCooldownOrSlowHandshake() throws Exception {
        try (Fixture f = new Fixture()) {
            power(f).interactive = false;
            f.primary.healthy = false;
            set(f.service, "recoveringMux", true);
            set(f.service, "activeFailureEvidence", true);
            set(f.service, "lastPromotionAt", SystemClock.elapsedRealtime());
            set(f.service, "failureEvidenceAt", SystemClock.elapsedRealtime() - 25_000L);
            expect((Boolean) call(f.service, "promoteReserveLocked", new Class<?>[] {long.class}, 7L),
                    "confirmed dead engine repair depended on a future poll/cooldown");
            expect(f.standby.active && f.mux.isOpen() && f.service.ownedSessionSnapshot()[17]
                    == DevourVpnServiceContract.STATE_ACTIVE, "hard repair lost Connected or TUN ownership");
        }
    }
    private static void clockChangeChecksValidityWhileAsleep() throws Exception {
        try (Fixture f = new Fixture(true)) {
            sleep(f);
            long previous = SystemClock.contractOffsetMilliseconds;
            try {
                SystemClock.contractOffsetMilliseconds = previous + 300_000L;
                f.service.sendBroadcastForContract(Intent.ACTION_TIME_CHANGED);
                expect(!f.mux.isOpen() && f.service.isStoppedForContract(), "clock-change validity event was ignored during sleep");
            } finally { SystemClock.contractOffsetMilliseconds = previous; }
        }
    }
    private static void destructionUnregistersPowerReceiver() throws Exception {
        try (Fixture f = new Fixture(true)) {
            expect(f.service.receiverCountForContract() == 1, "missing system power observer");
            f.service.onDestroy();
            expect(f.service.receiverCountForContract() == 0, "destruction leaked system power observer");
            f.service.sendBroadcastForContract(Intent.ACTION_SCREEN_ON);
            expect(get(f.service, "engineMonitor") == null && get(f.service, "probeMonitor") == null,
                    "power broadcast revived destroyed service");
        }
    }
    private static void forwardClockObservationShortensTheSingleSleepingAlarm() throws Exception {
        try (Fixture f = new Fixture(true)) {
            sleep(f);
            long original = f.validity.deadlineElapsedMilliseconds();
            set(f.service, "expiryAlarms", new AlarmManager());
            set(f.service, "expiryIntent", PendingIntent.getService(f.service, 1,
                    new Intent("app.devour.client.action.EXPIRE.7"), PendingIntent.FLAG_IMMUTABLE));
            set(f.service, "scheduledExpiryAt", original);
            expect(f.validity.permits(System.currentTimeMillis() / 1000L + 60L,
                    SystemClock.elapsedRealtime(), f.validity.bootId, false), "forward clock test expired too early");
            expect((Boolean) call(f.service, "shortenExpiryLocked", new Class<?>[0])
                    && AlarmManager.lastTrigger <= original - 59_000L,
                    "sleep retained a later alarm after a forward wall-clock observation");
            long shortened = AlarmManager.lastTrigger;
            call(f.service, "shortenExpiryLocked", new Class<?>[0]);
            expect(AlarmManager.lastTrigger == shortened && get(f.service, "engineMonitor") == null,
                    "forward clock event extended deadline or resumed polling");
        }
    }

    private static void authenticatedButUnprobedReserveIsNotReady() throws Exception {
        try (Fixture f = new Fixture()) {
            set(f.service, "reserveState", 1); set(f.service, "reserveFlags", 1); set(f.service, "reserveEgressAt", -1L);
            set(f.service, "activeFailureEvidence", true);
            expect(!(Boolean) call(f.service, "promoteReserveLocked", new Class<?>[] {long.class}, 7L), "handshake-only reserve promoted");
            expect(f.service.ownedSessionSnapshot()[158] == 1 && !f.primary.closed, "unprobed reserve claimed ready");
        }
    }
    private static void promotionPreservesTunForegroundIdentityAndCounters() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] before = f.service.ownedSessionSnapshot();
            set(f.service, "activeFailureEvidence", true);
            expect((Boolean) call(f.service, "promoteReserveLocked", new Class<?>[] {long.class}, 7L), "ready reserve did not promote");
            expect(!f.primary.closed, "old port did not retain bounded late-reply drain ownership");
            call(f.service, "finishRetiredLocked", new Class<?>[] {long.class}, 7L);
            byte[] after = f.service.ownedSessionSnapshot();
            expect(f.events.indexOf("standby:activate") < f.events.indexOf("primary:close"), "old port closed before atomic activation");
            expect(f.mux.isOpen() && !f.events.contains("mux:close") && f.service.isForegroundForContract(), "promotion tore down TUN/foreground");
            expect(after[100] == 22 && longAt(before, 132) == longAt(after, 132), "promotion lost active identity or epoch");
            expect(longAt(before, 140) == 110L && longAt(after, 140) == 110L
                    && longAt(after, 148) == 220L, "promotion duplicated/lost measured totals");
        }
    }
    private static void prePromotionOwnedStopStillStopsTheSameSession() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] before = f.service.ownedSessionSnapshot();
            set(f.service, "activeFailureEvidence", true);
            call(f.service, "promoteReserveLocked", new Class<?>[] {long.class}, 7L);
            f.service.stopOwnedSession(before);
            expect(f.standby.closed && !f.mux.isOpen(), "owned Stop rejected same epoch after invisible promotion");
        }
    }
    private static void fullStopClosesBothPortsBeforeMuxAndFencesLateWork() throws Exception {
        try (Fixture f = new Fixture()) {
            f.service.stopFromOwner();
            expect(f.primary.closed && f.standby.closed && !f.mux.isOpen(), "Stop leaked a port or sole TUN");
            expect(f.events.indexOf("primary:close") < f.events.indexOf("mux:close")
                    && f.events.indexOf("standby:close") < f.events.indexOf("mux:close"), "Stop closed mux before both engines");
            call(f.service, "prepareReserve", new Class<?>[] {long.class, PowerManager.WakeLock.class}, 7L, null);
            expect(!(Boolean) call(f.service, "promoteReserveLocked", new Class<?>[] {long.class}, 7L)
                    && !f.mux.isOpen(), "late worker revived stopped owner");
        }
    }
    private static void exitHintAloneKeepsConnected() throws Exception {
        try (Fixture f = new Fixture()) {
            f.primary.probe = 0; f.primary.entry = 1; f.standby.probe = 0;
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(!f.primary.closed && f.mux.isOpen() && f.service.ownedSessionSnapshot()[158] != 2,
                    "single exit hint disconnected or claimed failed standby ready");
        }
    }
    private static void repeatedlyFailedReserveYieldsToNextEntry() throws Exception {
        Bridge replacement = new Bridge("replacement", new ArrayList<>(), 0L, 0L);
        try (Fixture f = new Fixture(false, replacement)) {
            set(f.service, "reserveThread", null);
            f.standby.probe = 0;
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(!f.standby.closed, "one failed probe retired the reserve");
            f.standby.probe = 1;
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(f.service.ownedSessionSnapshot()[158] == 2, "successful probe did not restore readiness");
            f.standby.probe = 0;
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(!f.standby.closed, "a successful probe did not reset the failure streak");
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(f.standby.closed && !f.primary.closed && f.mux.isOpen(),
                    "repeated probe failures did not retire only the reserve");
            Object lock = get(f.service, "lifecycleLock");
            long offset = SystemClock.contractOffsetMilliseconds;
            try {
                Thread worker;
                synchronized (lock) {
                    call(f.service, "prepareReserveLocked", new Class<?>[] {long.class}, 7L);
                    expect(get(f.service, "reserveThread") == null, "replacement bypassed retry backoff");
                    SystemClock.contractOffsetMilliseconds += DevourHotReservePolicy.RETRY_INTERVAL_MS;
                    call(f.service, "prepareReserveLocked", new Class<?>[] {long.class}, 7L);
                    worker = (Thread) get(f.service, "reserveThread");
                }
                joinReserveWorker(worker);
                byte[] snapshot = f.service.ownedSessionSnapshot();
                expect(snapshot[158] == 2 && snapshot[164] == 33 && !replacement.active,
                        "next compatible entry did not take the reserve slot");
            } finally { SystemClock.contractOffsetMilliseconds = offset; }
        }
    }

    private static void persistentExitHintCanSelectFreshReserveWithoutDisconnecting() throws Exception {
        try (Fixture f = new Fixture()) {
            f.primary.probe = 0; f.primary.entry = 1;
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(!f.primary.closed, "one exit hint prematurely promoted");
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(f.standby.active && f.mux.isOpen() && f.service.isForegroundForContract(), "persistent exit hint lost connected ownership");
        }
    }
    private static void failedEntryEvidencePromotesFreshReserve() throws Exception {
        try (Fixture f = new Fixture()) {
            f.primary.probe = 0; f.primary.entry = 0;
            call(f.service, "probePaths", new Class<?>[] {long.class}, 7L);
            expect(f.standby.active && f.mux.isOpen(), "failed authenticated entry liveness did not promote ready reserve");
        }
    }
    private static void reserveSharesTheExactSignedLeaseWithoutAcquiringIt() throws Exception {
        try (Fixture f = new Fixture()) {
            expect((Boolean) call(f.service, "permitsReserve",
                    new Class<?>[] {DevourMobileProtocolHandoff.Validity.class, boolean.class}, f.validity, true),
                    "same signed lease could not admit reserve without second acquisition");
            byte[] other = DevourProtocolHandoffTestFixture.withValidity(DevourProtocolHandoffTestFixture.wrapXrayReality(),
                    System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime() - 1L);
            DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(other);
            try {
                expect((Boolean) call(f.service, "permitsReserve",
                        new Class<?>[] {DevourMobileProtocolHandoff.Validity.class, boolean.class}, decoded.validity(), true),
                        "same signed family with independently sampled anchor rejected");
                set(f.service, "activeValidity", decoded.validity());
                expect(!(Boolean) call(f.service, "permitsReserve",
                        new Class<?>[] {DevourMobileProtocolHandoff.Validity.class, boolean.class}, changedWindow(), true),
                        "changed signed continuation window admitted reserve");
            } finally { decoded.close(); }
        }
    }
    private static DevourMobileProtocolHandoff.Validity changedWindow() {
        byte[] bytes = DevourProtocolHandoffTestFixture.withValidity(DevourProtocolHandoffTestFixture.wrapXrayReality(),
                System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime());
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        buffer.putLong(40 + 4 * 8, buffer.getLong(40 + 4 * 8) + 1L);
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(bytes);
        DevourMobileProtocolHandoff.Validity validity = decoded.validity(); decoded.close(); return validity;
    }
    private static void reserveAdmissionExpiryDoesNotPoisonPrimaryContinuation() throws Exception {
        try (Fixture f = new Fixture()) {
            long oldOffset = SystemClock.contractOffsetMilliseconds;
            try {
                SystemClock.contractOffsetMilliseconds = oldOffset + 101_000L;
                expect(!(Boolean) call(f.service, "permitsReserve",
                        new Class<?>[] {DevourMobileProtocolHandoff.Validity.class, boolean.class}, f.validity, true),
                        "offline admission expiry authorized new reserve");
                expect(f.validity.permits(System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime(),
                        f.validity.bootId, false), "reserve admission poisoned valid primary continuation");
            } finally { SystemClock.contractOffsetMilliseconds = oldOffset; }
        }
    }
    private static void nativeDeathWithoutReserveKeepsBlockedTun() throws Exception {
        try (Fixture f = new Fixture()) {
            call(f.service, "dropReserveLocked", new Class<?>[0]);
            f.primary.healthy = false;
            call(f.service, "checkPacketEngine", new Class<?>[] {long.class}, 7L);
            byte[] snapshot = f.service.ownedSessionSnapshot();
            expect(f.mux.isOpen() && f.service.isForegroundForContract() && !f.service.isStoppedForContract(),
                    "dead main without ready reserve removed VPN route");
            expect(snapshot[17] == DevourVpnServiceContract.STATE_STARTING && snapshot[18] == 7,
                    "blocked TUN ownership was not reported as recovering");
        }
    }
    private static void underlayLossAndResumeKeepTheSameTun() throws Exception {
        try (Fixture f = new Fixture()) {
            Network old = f.plan.networks[0];
            set(f.service, "currentUnderlay", old);
            call(f.service, "lostUnderlay", new Class<?>[] {Network.class}, old);
            expect(f.primary.closed && f.standby.closed && f.mux.isOpen(), "underlay loss removed sole TUN or leaked old bound ports");
            expect(f.service.ownedSessionSnapshot()[18] == 7, "underlay loss did not preserve truthful route ownership");
            set(f.service, "reserveThread", new Thread());
            Network successor = new Network();
            call(f.service, "resumeOnUnderlayLocked", new Class<?>[] {Network.class}, successor);
            expect(f.plan.networks[0] == successor && f.plan.networks[1] == successor && f.mux.isOpen(),
                    "validated successor underlay did not reuse the existing TUN");
        }
    }
    private static void singleWireGuardEntryResumesOnNewUnderlay() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_WIREGUARD, 1, 0, 1);
    }

    private static void sameEntryAmneziaCandidatesResumeOnNewUnderlay() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD, 1, 0, 1, 1);
    }

    private static void diverseEntryStillPreferredOnNewUnderlay() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_WIREGUARD, 1, 1, 1, 2);
    }

    private static void failedRecoveryProbeKeepsTunBlocked() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_WIREGUARD, 0, 0, 1);
    }

    private static void failedRecoveryRetriesWhileScreenOff() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_WIREGUARD, 0, 0, RecoveryRetry.PROBE, 1);
    }

    private static void failedRecoveryPromotionSchedulesRetry() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_WIREGUARD, 1, 0, RecoveryRetry.PROMOTION, 1);
    }

    private static void renewalInterruptingRecoverySchedulesRetry() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_WIREGUARD, 1, 0, RecoveryRetry.RENEWAL, 1);
    }

    private static void expiredRecoveryAdmissionWaitsForRenewal() throws Exception {
        exerciseUnderlayRecovery(DevourMobileProtocolHandoff.ENGINE_WIREGUARD, 0, 0, RecoveryRetry.EXPIRED_ADMISSION, 1);
    }

    private enum RecoveryRetry { NONE, PROBE, PROMOTION, RENEWAL, EXPIRED_ADMISSION }

    private static void exerciseUnderlayRecovery(int engine, int probeResult, int expectedIndex,
            int... entries) throws Exception {
        exerciseUnderlayRecovery(engine, probeResult, expectedIndex, RecoveryRetry.NONE, entries);
    }

    private static void exerciseUnderlayRecovery(int engine, int probeResult, int expectedIndex,
            RecoveryRetry retry, int... entries) throws Exception {
        List<String> events = new ArrayList<>();
        Bridge primary = new Bridge("old", events, 0L, 0L);
        Bridge replacement = new Bridge("new", events, 0L, 0L);
        Bridge retried = new Bridge("retry", events, 0L, 0L);
        replacement.probe = probeResult;
        replacement.canActivate = retry != RecoveryRetry.PROMOTION;
        DevourVpnService service = new DevourVpnService(selected -> selected != engine ? null
                : retry != RecoveryRetry.NONE && replacement.closed ? retried : replacement);
        PowerManager power = service.getSystemService(PowerManager.class);
        VpnService.setConsentRequiredForContract(false);
        service.onCreate();
        Network oldNetwork = new Network();
        byte[] payload = engine == DevourMobileProtocolHandoff.ENGINE_WIREGUARD
                ? DevourProtocolHandoffTestFixture.wrapWireGuardForRenewal()
                : DevourNativePacketEngineContractTests.validAmneziaPayload();
        byte[] signed = DevourProtocolHandoffTestFixture.withValidity(payload,
                System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime());
        if (retry == RecoveryRetry.EXPIRED_ADMISSION) {
            ByteBuffer.wrap(signed).order(ByteOrder.LITTLE_ENDIAN).putLong(64, longAt(signed, 96) + 10L);
        }
        byte[][] handoffs = new byte[entries.length][];
        byte[][] hashes = new byte[entries.length][];
        byte[][] entryDigests = new byte[entries.length][];
        Network[] networks = new Network[entries.length];
        for (int i = 0; i < entries.length; ++i) {
            handoffs[i] = signed.clone();
            hashes[i] = digest(i + 11);
            entryDigests[i] = digest(entries[i]);
            networks[i] = oldNetwork;
        }
        DevourVpnPlan plan = DevourVpnPlan.validateOwned(handoffs, hashes, entryDigests, networks);
        expect(plan != null, "valid native plan fixture rejected");
        DevourTunnelMuxNativeBridge mux = DevourTunnelMuxNativeBridge.openOwnedTunnel(new ParcelFileDescriptor(502),
                new DevourTunnelMuxNativeBridge.NativeBridge() {
                    @Override public int open(int fd) { return 9; }
                    @Override public void close(int id) { events.add("mux:close"); }
                });
        DevourNativePacketEngine active = new DevourNativePacketEngine(primary, new DevourAndroidSocketRouter(service));
        long clockOffset = SystemClock.contractOffsetMilliseconds;
        try {
            set(service, "ownedPlan", plan);
            set(service, "tunnelMux", mux);
            set(service, "packetEngine", active);
            DevourVpnPreparedStartRegistry.PreparedStart start = plan.decodeCandidate(0);
            expect(start != null && active.startPreparedOnMux(mux, start.session, false) && active.activate(),
                    "native fixture could not open the initial TUN port");
            set(service, "activeValidity", start.validity);
            set(service, "validityConnectionStarted", true);
            set(service, "activationGeneration", 7L);
            set(service, "sessionEpoch", 123L);
            set(service, "observedEngine", engine);
            set(service, "currentUnderlay", oldNetwork);
            expect((Boolean) call(service, "promoteToForeground", new Class<?>[0]), "foreground fixture failed");
            DevourVpnServiceContract.markActiveTunnel();

            Object lock = get(service, "lifecycleLock");
            Thread worker;
            if (entries.length == 2 && entries[0] == entries[1]) {
                synchronized (lock) {
                    call(service, "prepareReserveLocked", new Class<?>[] {long.class}, 7L);
                    worker = (Thread) get(service, "reserveThread");
                }
                joinReserveWorker(worker);
                expect(replacement.probes == 0 && get(service, "reserveEngine") == null && !primary.closed,
                        "same-entry candidate became a hot reserve while the primary was healthy");
            }

            call(service, "lostUnderlay", new Class<?>[] {Network.class}, oldNetwork);
            expect(primary.closed && mux.isOpen()
                            && service.ownedSessionSnapshot()[17] == DevourVpnServiceContract.STATE_STARTING,
                    "underlay loss did not keep the existing VPN route in recovery");
            byte[] beforeRecovery = service.ownedSessionSnapshot();
            byte[][] duringRecovery = new byte[1][];
            List<String> successorBinds = new ArrayList<>();
            Network successor = new Network(successorBinds);
            CountDownLatch probeEntered = new CountDownLatch(1);
            CountDownLatch probeInterrupted = new CountDownLatch(1);
            PowerManager.WakeLock[] firstOperation = new PowerManager.WakeLock[1];
            replacement.onProbe = () -> {
                expect(mux.isOpen() && !replacement.active, "replacement accepted traffic before egress proof");
                firstOperation[0] = power.lastWakeLock;
                duringRecovery[0] = service.ownedSessionSnapshot();
                if (retry == RecoveryRetry.RENEWAL) {
                    probeEntered.countDown();
                    try { new CountDownLatch(1).await(5, TimeUnit.SECONDS); }
                    catch (InterruptedException stopped) {
                        probeInterrupted.countDown();
                        Thread.currentThread().interrupt();
                    }
                }
                if (retry == RecoveryRetry.EXPIRED_ADMISSION) {
                    SystemClock.contractOffsetMilliseconds += 11_000L;
                }
            };
            byte[] request = null;
            synchronized (lock) {
                if (retry != RecoveryRetry.NONE) power.interactive = false;
                if (retry == RecoveryRetry.RENEWAL || retry == RecoveryRetry.EXPIRED_ADMISSION) {
                    DevourSecureRecordStore.reset();
                    expect(DevourProfileValidityStore.acquire(service, start.validity), "could not pre-arm validity fixture");
                    set(service, "expiryAlarms", service.getSystemService(AlarmManager.class));
                    set(service, "renewalAt", SystemClock.elapsedRealtime());
                    call(service, "startRenewalLocked", new Class<?>[0]);
                    request = service.profileRenewalRequest();
                    expect(request != null, "could not start renewal fixture");
                }
                service.getSystemService(ConnectivityManager.class).availableForContract(successor);
                worker = (Thread) get(service, "reserveThread");
            }
            if (retry == RecoveryRetry.RENEWAL) {
                expect(probeEntered.await(5, TimeUnit.SECONDS), "recovery did not reach the blocked probe");
                expect(service.completeProfileRenewal(request, renewedWireGuardHandoff()), "could not renew during recovery");
            }
            joinReserveWorker(worker);
            expect(replacement.probes == 1 && successorBinds.equals(List.of("bind", "bind")),
                    "replacement did not use both protected sockets on the successor underlay");
            byte[] pending = duringRecovery[0];
            expect(pending[17] == DevourVpnServiceContract.STATE_STARTING, "in-flight recovery was not Starting");
            expect(java.util.Arrays.equals(beforeRecovery, 28, 140, pending, 28, 140),
                    "in-flight recovery lost owner identity");
            if (expectedIndex == 0) {
                expect(java.util.Arrays.equals(pending, 158, 196, new byte[38], 0, 38),
                        "reopening the current entry published a reserve for the active candidate");
            } else {
                expect(pending[158] == 1 && pending[164] == expectedIndex + 11,
                        "recovery hid a different candidate's reserve");
            }
            boolean promoted = probeResult == 1 && retry == RecoveryRetry.NONE;
            int expectedState = promoted
                    ? DevourVpnServiceContract.STATE_ACTIVE : DevourVpnServiceContract.STATE_STARTING;
            expect(replacement.active == promoted && plan.index == expectedIndex
                            && service.ownedSessionSnapshot()[17] == expectedState,
                    "underlay recovery selected an unexpected candidate or published the wrong state");
            expect(get(service, "tunnelMux") == mux && mux.isOpen()
                            && service.builderState().establishCalls == 0 && !service.isStoppedForContract(),
                    "recovery replaced or released the sole VPN interface");
            if (retry == RecoveryRetry.PROMOTION || retry == RecoveryRetry.RENEWAL) {
                expect(replacement.closed && get(service, "reserveEngine") == null && get(service, "underlayRetry") != null,
                        "unpromoted replacement was retained or no retry was scheduled");
                expect(retry == RecoveryRetry.PROMOTION ? events.contains("new:activate") : probeInterrupted.getCount() == 0,
                        "fixture did not fail promotion or interrupt the recovery probe");
            }
            if (retry == RecoveryRetry.EXPIRED_ADMISSION) {
                expect(get(service, "underlayRetry") == null && power.lastWakeLock == firstOperation[0]
                                && !firstOperation[0].isHeld() && mux.isOpen(),
                        "expired admission scheduled a wake-locked retry or released the tunnel");
                synchronized (lock) {
                    // The retry delay was already exercised by the probe-failure contract.
                    set(service, "nextReserveAttemptAt", 0L);
                    expect(service.completeProfileRenewal(request, renewedWireGuardHandoff()),
                            "expired admission poisoned continuation or prevented the renewal");
                }
            }
            if (retry == RecoveryRetry.PROBE || retry == RecoveryRetry.EXPIRED_ADMISSION) {
                PowerManager.WakeLock waiting = (PowerManager.WakeLock) get(service, "underlayRetryWake");
                if (retry == RecoveryRetry.PROBE) {
                    expect(waiting != null && waiting.isHeld() && firstOperation[0].anotherHeldAtRelease,
                            "worker released its wake lock before acquiring the waiting lock");
                }
                long deadline = SystemClock.elapsedRealtime() + DevourHotReservePolicy.RETRY_INTERVAL_MS + 5_000L;
                while (SystemClock.elapsedRealtime() < deadline) {
                    synchronized (lock) {
                        if (retried.active) break;
                    }
                    Thread.sleep(100L);
                }
                synchronized (lock) {
                    expect(retried.active && retried.probes == 1 && mux.isOpen()
                                    && service.ownedSessionSnapshot()[17] == DevourVpnServiceContract.STATE_ACTIVE
                                    && successorBinds.equals(List.of("bind", "bind", "bind", "bind")),
                            "screen-off underlay recovery did not retry and promote without another callback");
                    if (retry == RecoveryRetry.PROBE) {
                        expect(waiting.releases == 1 && waiting.anotherHeldAtRelease,
                                "retry released the waiting lock before acquiring the worker lock");
                    }
                }
            }
        } finally {
            service.stopFromOwner();
            service.onDestroy();
            SystemClock.contractOffsetMilliseconds = clockOffset;
        }
    }

    private static byte[] renewedWireGuardHandoff() {
        byte[] renewed = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapWireGuardForRenewal(),
                System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime());
        ByteBuffer.wrap(renewed).order(ByteOrder.LITTLE_ENDIAN).putLong(240, 8L);
        return renewed;
    }

    private static void joinReserveWorker(Thread worker) throws InterruptedException {
        expect(worker != null, "service did not start its reserve worker");
        worker.join(5_000L);
        expect(!worker.isAlive(), "reserve worker did not finish");
    }

    private static void deadReserveRetiresWithBoundedRetryBackoff() throws Exception {
        try (Fixture f = new Fixture()) {
            set(f.service, "reserveThread", null);
            f.standby.healthy = false;
            long before = SystemClock.elapsedRealtime();
            call(f.service, "checkPacketEngine", new Class<?>[] {long.class}, 7L);
            expect(f.standby.closed && f.mux.isOpen() && !f.primary.closed, "dead reserve was not independently retired");
            Field next = DevourVpnService.class.getDeclaredField("nextReserveAttemptAt"); next.setAccessible(true);
            expect(next.getLong(f.service) >= before + DevourHotReservePolicy.RETRY_INTERVAL_MS,
                    "dead reserve immediately retried in a health polling loop");
        }
    }
    private static long longAt(byte[] bytes, int offset) { return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN).getLong(offset); }
    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name); field.setAccessible(true); field.set(target, value);
    }
    private static Object get(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name); field.setAccessible(true); return field.get(target);
    }
    private static Object call(Object target, String name, Class<?>[] types, Object... values) throws Exception {
        Method method = target.getClass().getDeclaredMethod(name, types); method.setAccessible(true); return method.invoke(target, values);
    }
    private static void expect(boolean value, String message) { if (!value) throw new AssertionError(message); }
}
