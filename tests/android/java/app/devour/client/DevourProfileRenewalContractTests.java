package app.devour.client;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.app.NotificationManager;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.VpnService;
import android.os.PowerManager;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.util.Log;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/** Synthetic host contracts: no Android process, network, native engine or VPN is started. */
public final class DevourProfileRenewalContractTests {
    private static final long HOUR = DevourProfileRenewalSchedule.HOUR;
    private DevourProfileRenewalContractTests() { }

    public static void main(String[] args) throws Exception {
        if (args.length == 2 && args[0].equals("--export-owned-session")) {
            exportOwnedSession(Path.of(args[1]));
            return;
        }
        firstAttemptUsesSignedRefreshAfter();
        reservedPreExpiryAttemptsSurviveBackoff();
        failuresUseOnlyAHandfulOfWakeupsPerDay();
        successfulLeasesPreserveTheBackgroundBudget();
        noAttemptIsAuthorizedAtHardExpiry();
        activeSleepingVpnGetsOneAllowIdleAlarm();
        stoppedVpnGetsNoRenewalAlarm();
        successAtomicallyReplacesAndReschedulesTheLease();
        failureKeepsTheLeaseAndSchedulesTheNextAttempt();
        stopCancelsThePendingAlarm();
        stopFencesInFlightCompletionAndReleasesTheLock();
        interactiveRenewalDoesNotNeedActivityForeground();
        staleAndEarlyAlarmActionsCannotSpendTheBudget();
        staleCompletionCannotConsumeTheCurrentRequest();
        renewalHasAFiftyFiveSecondDeadlineAndSixtySecondLock();
        failedNewExpiryAlarmKeepsTheOldLease();
        deniedProtectedStoreUpdateKeepsTheOldLease();
        compareAndSwapFailureKeepsTheOldProtectedMarker();
        changedTunnelPayloadIsRejected();
        sameSignedVersionCannotRenewValidity();
        candidateChangeFencesAnInFlightResult();
        hardExpiryStillStopsDuringRenewal();
        unavailableSoftAlarmDoesNotRevokeTheLease();
        fullRenewalPlanCrossesThePrivateBinder();
        renewalRequestContainsOnlyBoundedIdentityMetadata();
        renewalResponseCloneIsWipedAfterSuccessfulMarshal();
        renewalResponseCloneIsWipedAfterFailedMarshal();
        renewalPlanClonesAreWipedAfterSuccessfulTransfer();
        renewalPlanClonesAreWipedAfterFailedTransfer();
        renewalPlanClonesAreWipedAfterMarshalException();
        rejectedRenewalEnvelopesAreWiped();
        renewalContextRejectsDifferentServiceEpochWithoutConsumingTheAttempt();
        sameWireGuardTwoIssuancesAccepted();
        renewalWhileAwaitingUnderlayPreservesPreparedBinding();
        renewalPreparedBeforeUnderlaySwitchUsesSuccessor();
        changedPreparedNetworkDoesNotRebindTheRunningTunnel();
        renewalNetworkHintUsesActualUnderlayOnlyDuringActiveRequest();
        renewalNetworkHintNeverCreatesAnOwnerConnection();
        renewalNetworkHintRejectsMalformedReplies();
        renewalNetworkHintRetainsPrivateBinderBounds();
        wireGuardAuthorityChangesAreRejected();
        rawWallBehindSignedIssueIsAccepted();
        serviceRejectionReasonsAreDistinct();
        replacementRejectionReasonsAreDistinct();
        noHandoffAndInvalidEnvelopeReasonsCrossBinder();
        hardExpiryPostsPersistentNotice();
        failedExpiryNotificationDoesNotResurrectTheService();
        silentlySuppressedExpiryNotificationDoesNotResurrectTheService();
        staleExpiryDoesNotStopOrNotify();
        revokedExactAlarmPermissionKeepsOldLease();
        renewalReasonIsPersistedWithoutChangingStatus();
        renewingActiveCandidateDoesNotAuthorizeOldReserve();
        System.out.println("52/52 Java Android profile renewal contract tests passed");
    }

    private static void firstAttemptUsesSignedRefreshAfter() {
        DevourProfileRenewalSchedule schedule = new DevourProfileRenewalSchedule();
        expect(schedule.next(0L, HOUR, 48L * HOUR, false) == HOUR,
                "first sleeping renewal was not scheduled after signed refresh_after");
    }

    private static List<Long> failedSchedule() {
        DevourProfileRenewalSchedule schedule = new DevourProfileRenewalSchedule();
        List<Long> points = new ArrayList<>();
        long now = 0L;
        for (int attempt = 0; attempt < 20; ++attempt) {
            long next = schedule.next(now, HOUR, 48L * HOUR, false);
            if (next == Long.MAX_VALUE) break;
            expect(next >= now && next < 48L * HOUR, "renewal escaped signed validity");
            points.add(next);
            schedule.attempted(next, false);
            now = next;
        }
        return points;
    }

    private static void reservedPreExpiryAttemptsSurviveBackoff() {
        List<Long> points = failedSchedule();
        expect(points.contains(42L * HOUR) && points.contains(47L * HOUR),
                "ordinary retry backoff lost the six-hour or one-hour pre-expiry attempt");
    }

    private static void failuresUseOnlyAHandfulOfWakeupsPerDay() {
        List<Long> points = failedSchedule();
        expect(points.size() <= 6, "48-hour failed lease produced too many wakeups");
        for (long start : points) {
            int count = 0;
            for (long point : points) if (point >= start && point < start + 24L * HOUR) count++;
            expect(count <= 4, "failed renewal exceeded four wakeups in a day");
        }
    }

    private static void successfulLeasesPreserveTheBackgroundBudget() {
        DevourProfileRenewalSchedule schedule = new DevourProfileRenewalSchedule();
        long now = HOUR;
        for (int renewal = 0; renewal < 20; ++renewal) {
            schedule.attempted(now, false);
            schedule.replaced();
            long next = schedule.next(now, now + HOUR, now + 48L * HOUR, false);
            expect(next >= now + 6L * HOUR,
                    "new one-hour refresh_after reset the service's sleeping wakeup budget");
            now = next;
        }
    }

    private static void noAttemptIsAuthorizedAtHardExpiry() {
        DevourProfileRenewalSchedule schedule = new DevourProfileRenewalSchedule();
        expect(schedule.next(48L * HOUR, HOUR, 48L * HOUR, false) == Long.MAX_VALUE,
                "hard expiry authorized a soft renewal attempt");
    }

    private static class Bridge implements DevourNativePacketEngine.NativeBridge {
        boolean closed;
        @Override public int openEmptyDevice(int fd, int port) { throw new AssertionError("native start attempted"); }
        @Override public int socketV4(int handle) { return 21; }
        @Override public int socketV6(int handle) { return 22; }
        @Override public boolean applyBinaryConfiguration(int handle, byte[] bytes) { return true; }
        @Override public boolean healthy(int handle) { return !closed; }
        @Override public int handshakeAgeSeconds(int handle) { return 0; }
        @Override public long[] trafficStatistics(int handle) { return new long[] {1L, 2L}; }
        @Override public void close(int handle) { closed = true; }
    }

    private static final class Fixture implements AutoCloseable {
        final long clockOffset = SystemClock.contractOffsetMilliseconds;
        final DevourVpnService service;
        final Bridge bridge = new Bridge();
        final DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, (network, fd) -> true);
        final DevourMobileProtocolHandoff.Validity originalValidity;
        final DevourVpnPlan originalPlan;
        final byte[] originalHandoff;
        final PendingIntent originalExpiry;
        final boolean exactOwner;
        final boolean wireGuard;

        Fixture() throws Exception { this(false); }
        Fixture(boolean interactive) throws Exception { this(interactive, false); }
        Fixture(boolean interactive, boolean exactOwner) throws Exception { this(interactive, exactOwner, false); }
        Fixture(boolean interactive, boolean exactOwner, boolean wireGuard) throws Exception {
            this(interactive, exactOwner, wireGuard, null);
        }
        Fixture(boolean interactive, boolean exactOwner, boolean wireGuard, Bridge recoveryBridge) throws Exception {
            this.exactOwner = exactOwner;
            this.wireGuard = wireGuard;
            service = recoveryBridge == null ? new DevourVpnService() : new DevourVpnService(engine -> recoveryBridge);
            AlarmManager.permitted = true;
            AlarmManager.onSet = null;
            AlarmManager.failRenewal = false;
            AlarmManager.cancelCalls = 0;
            AlarmManager.renewalSetCalls = 0;
            DevourSecureRecordStore.reset();
            DevourVpnPreparedStartRegistry.clear();
            VpnService.setConsentRequiredForContract(false);
            DevourVpnServiceContract.markStopped(service);
            power().interactive = interactive;
            service.onCreate();
            originalHandoff = signed(7L);
            originalValidity = validity(originalHandoff);
            expect(originalValidity.permits(System.currentTimeMillis() / 1000L,
                    SystemClock.elapsedRealtime(), originalValidity.bootId, true)
                    && DevourProfileValidityStore.acquire(service, originalValidity),
                    "original protected validity fixture failed");
            originalPlan = DevourVpnPlan.validateOwned(new byte[][] {originalHandoff.clone()},
                    new byte[][] {exactOwner ? sha256("candidate-a") : digest(11)},
                    new byte[][] {digest(22)}, new Network[] {new Network()});
            expect(originalPlan != null, "synthetic signed plan was rejected");
            set(engine, "running", true);
            set(engine, "handle", 11);
            set(service, "ownedPlan", originalPlan);
            set(service, "packetEngine", engine);
            set(service, "activeValidity", originalValidity);
            set(service, "validityConnectionStarted", true);
            set(service, "activationGeneration", 7L);
            set(service, "sessionEpoch", 123L);
            set(service, "observedEngine", 1);
            set(service, "expiryAlarms", service.getSystemService(AlarmManager.class));
            originalExpiry = PendingIntent.getService(service, 1,
                    new Intent(service, DevourVpnService.class).setAction("fixture.expire"),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            set(service, "expiryIntent", originalExpiry);
            set(service, "expiryAction", "fixture.expire");
            set(service, "scheduledExpiryAt", originalValidity.deadlineElapsedMilliseconds());
            DevourVpnServiceContract.markActiveTunnel();
        }

        PowerManager power() { return service.getSystemService(PowerManager.class); }
        void schedule() throws Exception { call(service, "scheduleRenewalLocked"); }
        long next() throws Exception { return (Long) get(service, "renewalAt"); }
        String action() throws Exception { return (String) get(service, "renewalAction"); }
        void advanceTo(long elapsed) {
            SystemClock.contractOffsetMilliseconds += Math.max(0L, elapsed - SystemClock.elapsedRealtime());
        }
        byte[] begin() throws Exception {
            if (get(service, "renewalAction") == null) schedule();
            String action = action();
            advanceTo(next());
            service.onStartCommand(new Intent(service, DevourVpnService.class).setAction(action), 0, 1);
            byte[] request = service.profileRenewalRequest();
            expect(request != null, "due renewal did not start the synthetic headless request");
            return request;
        }
        byte[] signed(long version) {
            long wall = System.currentTimeMillis() / 1000L;
            long elapsed = SystemClock.elapsedRealtime();
            byte[] bytes = DevourProtocolHandoffTestFixture.withValidity(
                    wireGuard ? wireGuardEnvelope() : DevourProtocolHandoffTestFixture.wrapXrayReality(), wall, elapsed);
            long[] fields = {wall, wall + 3600L, wall, wall + 172800L,
                    wall + 172800L, wall + 172800L, 7L, wall, elapsed};
            ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            for (int index = 0; index < fields.length; ++index) buffer.putLong(40 + index * 8, fields[index]);
            byte[] boot = DevourAndroidPlatformRuntime.profileValidityBootId(service).getBytes(StandardCharsets.US_ASCII);
            System.arraycopy(boot, 0, bytes, 112, boot.length);
            if (exactOwner) {
                byte[] binding = hex(sha256("Devour.MobileProfileLease.v1:"
                        + "22222222-2222-4222-8222-222222222222:33333333-3333-4333-8333-333333333333"))
                        .getBytes(StandardCharsets.US_ASCII);
                System.arraycopy(binding, 0, bytes, 176, binding.length);
            }
            buffer.putLong(240, version);
            buffer.putLong(248, elapsed);
            return bytes;
        }
        @Override public void close() {
            AlarmManager.onSet = null;
            AlarmManager.failRenewal = false;
            service.stopFromOwner();
            service.onDestroy();
            SystemClock.contractOffsetMilliseconds = clockOffset;
            DevourSecureRecordStore.reset();
        }
    }

    private static void activeSleepingVpnGetsOneAllowIdleAlarm() throws Exception {
        try (Fixture f = new Fixture()) {
            f.schedule();
            expect(AlarmManager.renewalSetCalls == 1
                    && f.next() == f.originalValidity.renewalElapsedMilliseconds(f.originalValidity.refreshAfter)
                    && AlarmManager.lastRenewalTrigger == f.next(), "signed refresh did not install a one-shot alarm");
            expect(get(f.service, "renewalTimer") == null && f.power().lastWakeLock == null,
                    "sleeping schedule created a polling timer or held CPU awake");
        }
    }

    private static void stoppedVpnGetsNoRenewalAlarm() throws Exception {
        DevourVpnService service = new DevourVpnService();
        AlarmManager.renewalSetCalls = 0;
        call(service, "scheduleRenewalLocked");
        expect(AlarmManager.renewalSetCalls == 0 && get(service, "renewalIntent") == null,
                "VPN-off service scheduled a profile alarm");
        service.stopFromOwner();
    }

    private static void successAtomicallyReplacesAndReschedulesTheLease() throws Exception {
        try (Fixture f = new Fixture()) {
            f.schedule();
            String oldAction = f.action();
            byte[] request = f.begin();
            PowerManager.WakeLock wake = f.power().lastWakeLock;
            int before = AlarmManager.cancelCalls;
            byte[] renewed = f.signed(8L);
            DevourVpnPlan renewedPlan = DevourVpnPlan.validateOwned(new byte[][] {renewed.clone(), renewed.clone()},
                    new byte[][] {digest(11), digest(33)}, new byte[][] {digest(22), digest(44)},
                    new Network[] {new Network(), new Network()});
            expect(renewedPlan != null && f.service.completeProfileRenewal(request, renewedPlan),
                    "verified same-configuration renewal was rejected");
            DevourMobileProtocolHandoff.Validity current = (DevourMobileProtocolHandoff.Validity) get(f.service, "activeValidity");
            DevourVpnPlan plan = (DevourVpnPlan) get(f.service, "ownedPlan");
            expect(current != f.originalValidity && current.manifestVersion == 8L && plan != f.originalPlan
                    && Arrays.equals(plan.handoffs[0], renewed) && plan.handoffs.length == 2
                    && Arrays.equals(plan.candidateHashes[1], digest(33)),
                    "new signed lease did not retain both renewed active and reserve authorities");
            expect(get(f.service, "expiryIntent") != f.originalExpiry && AlarmManager.cancelCalls > before
                    && !oldAction.equals(f.action()), "success retained an old deadline or renewal action");
            expect(allZero(f.originalPlan.handoffs[0]) && f.service.profileRenewalRequest() == null && !wake.isHeld(),
                    "success retained old lease bytes, request or operation wake lock");
            expect(f.next() >= SystemClock.elapsedRealtime() + 6L * HOUR - 100L,
                    "success did not reschedule the new lease within the sleeping budget");
        }
    }

    private static void failureKeepsTheLeaseAndSchedulesTheNextAttempt() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            long attempted = (Long) get(get(f.service, "renewalSchedule"), "attemptedAt");
            PowerManager.WakeLock wake = f.power().lastWakeLock;
            expect(!f.service.completeProfileRenewal(request, (byte[]) null), "failed refresh was accepted");
            expectOldLease(f);
            expect(f.service.profileRenewalRequest() == null && !wake.isHeld() && f.next() >= attempted + 6L * HOUR,
                    "failure retained work or did not back off to the next alarm");
        }
    }

    private static void stopCancelsThePendingAlarm() throws Exception {
        try (Fixture f = new Fixture()) {
            f.schedule();
            int before = AlarmManager.cancelCalls;
            f.service.stopFromOwner();
            expect(AlarmManager.cancelCalls > before && get(f.service, "renewalIntent") == null
                    && get(f.service, "renewalAction") == null && get(f.service, "renewalTimer") == null
                    && (Long) get(f.service, "renewalAt") == Long.MAX_VALUE, "Stop left a renewal alarm or timer");
            int scheduled = AlarmManager.renewalSetCalls;
            f.schedule();
            expect(AlarmManager.renewalSetCalls == scheduled, "stopped VPN rearmed renewal");
        }
    }

    private static void stopFencesInFlightCompletionAndReleasesTheLock() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            byte[] result = f.signed(8L);
            PowerManager.WakeLock wake = f.power().lastWakeLock;
            ScheduledExecutorService deadline = (ScheduledExecutorService) get(f.service, "renewalTimeout");
            f.service.stopFromOwner();
            expect(f.service.profileRenewalRequest() == null && deadline.isShutdown() && !wake.isHeld()
                    && !f.service.completeProfileRenewal(request, result)
                    && get(f.service, "ownedPlan") == null && get(f.service, "renewalIntent") == null,
                    "Stop retained the headless deadline/lock or accepted late authority");
        }
    }

    private static void interactiveRenewalDoesNotNeedActivityForeground() throws Exception {
        try (Fixture f = new Fixture(true)) {
            expect(!f.service.isForegroundForContract(), "fixture unexpectedly started foreground presentation");
            f.schedule();
            expect(get(f.service, "renewalTimer") != null, "interactive service lacks its non-wakeup due timer");
            f.advanceTo(f.next());
            f.schedule();
            // Exercise the actual ordinary timer callback without delivering an
            // alarm or invoking the private attempt method from the test.
            long timeout = System.nanoTime() + 2_000_000_000L;
            while (f.service.profileRenewalRequest() == null && System.nanoTime() < timeout) Thread.sleep(5L);
            expect(f.service.profileRenewalRequest() != null, "screen-on due timer did not run outside Activity foreground");
            expect(f.service.startServiceCalls() == 1 && !f.service.isForegroundForContract(),
                    "interactive renewal outside Activity foreground did not launch the minimal path");
        }
    }

    private static void staleAndEarlyAlarmActionsCannotSpendTheBudget() throws Exception {
        try (Fixture f = new Fixture()) {
            f.schedule();
            String stale = f.action();
            f.schedule();
            String current = f.action();
            f.service.onStartCommand(new Intent().setAction(current), 0, 1);
            expect(f.service.profileRenewalRequest() == null, "early alarm started renewal before refresh_after");
            f.advanceTo(f.next());
            f.service.onStartCommand(new Intent().setAction(stale), 0, 1);
            expect(f.service.profileRenewalRequest() == null && f.service.startServiceCalls() == 0,
                    "stale alarm consumed the current lease's budget");
            f.service.onStartCommand(new Intent().setAction(current), 0, 1);
            expect(f.service.profileRenewalRequest() != null && f.service.startServiceCalls() == 1,
                    "current alarm failed after stale/early actions were ignored");
        }
    }

    private static void staleCompletionCannotConsumeTheCurrentRequest() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            byte[] wrong = request.clone();
            wrong[0] ^= 1;
            expect(!f.service.completeProfileRenewal(wrong, f.signed(8L))
                    && Arrays.equals(request, f.service.profileRenewalRequest()), "foreign completion consumed a live request");
            f.service.completeProfileRenewal(request, (byte[]) null);
            byte[] retry = f.begin();
            expect(!Arrays.equals(request, retry) && !f.service.completeProfileRenewal(request, f.signed(8L))
                    && Arrays.equals(retry, f.service.profileRenewalRequest()), "old attempt consumed the retry request");
        }
    }

    private static void renewalHasAFiftyFiveSecondDeadlineAndSixtySecondLock() throws Exception {
        try (Fixture f = new Fixture()) {
            long before;
            f.schedule();
            f.advanceTo(f.next());
            before = SystemClock.elapsedRealtime();
            f.begin();
            long deadline = (Long) get(f.service, "renewalDeadlineAt");
            expect(deadline >= before + 55_000L && deadline <= SystemClock.elapsedRealtime() + 55_000L,
                    "headless operation does not carry a 55-second elapsed deadline");
            PowerManager.WakeLock wake = f.power().lastWakeLock;
            expect(wake != null && wake.isHeld() && wake.timeoutMilliseconds > 0L
                    && wake.timeoutMilliseconds <= 60_000L, "renewal operation lock was absent or unbounded");
            f.service.completeProfileRenewal(f.service.profileRenewalRequest(), (byte[]) null);
            expect(!wake.isHeld() && (Long) get(f.service, "renewalDeadlineAt") == Long.MAX_VALUE,
                    "completion retained the operation deadline or lock");
        }
    }

    private static void failedNewExpiryAlarmKeepsTheOldLease() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            AlarmManager.onSet = () -> { throw new IllegalStateException("synthetic exact alarm rejection"); };
            expect(!f.service.completeProfileRenewal(request, f.signed(8L)), "failed exact deadline install renewed lease");
            AlarmManager.onSet = null;
            expectOldLease(f);
            expect(get(f.service, "renewalIntent") != null, "deadline failure lost the next soft attempt");
        }
    }

    private static void deniedProtectedStoreUpdateKeepsTheOldLease() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            DevourMobileProtocolHandoff.Validity competing = validity(f.signed(100L));
            expect(competing.permits(System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime(),
                    competing.bootId, true) && DevourProfileValidityStore.acquire(f.service, competing),
                    "competing protected marker fixture failed");
            expect(!f.service.completeProfileRenewal(request, f.signed(8L)), "denied protected marker renewed lease");
            expectOldLease(f);
            expect(get(f.service, "renewalIntent") != null, "protected-store rejection lost the next soft attempt");
        }
    }

    private static void compareAndSwapFailureKeepsTheOldProtectedMarker() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            byte[] before = protectedMarker(f);
            DevourSecureRecordStore.failCompareAndSwapForContract = true;
            try {
                expect(!f.service.completeProfileRenewal(request, f.signed(8L)),
                        "failed compare-and-swap committed a renewed lease");
            } finally { DevourSecureRecordStore.failCompareAndSwapForContract = false; }
            expectOldLease(f);
            expect(Arrays.equals(before, protectedMarker(f)) && get(f.service, "renewalIntent") != null,
                    "failed compare-and-swap changed the protected marker or lost retries");
        }
    }

    private static byte[] protectedMarker(Fixture f) {
        return DevourSecureRecordStore.transact(f.service, "com.devour.mobile-profile-validity-v1",
                f.originalValidity.profileBinding, 81, 3, new byte[0], new byte[0], new byte[0]);
    }

    private static void changedTunnelPayloadIsRejected() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            byte[] changed = f.signed(8L);
            changed[changed.length - 1] ^= 1;
            expect(!f.service.completeProfileRenewal(request, changed), "changed running tunnel payload renewed in place");
            expectOldLease(f);
        }
    }

    private static void sameSignedVersionCannotRenewValidity() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            expect(!f.service.completeProfileRenewal(request, f.signed(7L)), "same manifest version extended signed validity");
            expectOldLease(f);
        }
    }

    private static void candidateChangeFencesAnInFlightResult() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            f.originalPlan.candidateHashes[0][0] ^= 1;
            expect(!f.service.completeProfileRenewal(request, f.signed(8L)), "old candidate result renewed the new active entry");
            expectOldLease(f);
        }
    }

    private static void hardExpiryStillStopsDuringRenewal() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            byte[] result = f.signed(8L);
            PowerManager.WakeLock wake = f.power().lastWakeLock;
            f.advanceTo(f.originalValidity.deadlineElapsedMilliseconds());
            call(f.service, "checkValidityLocked");
            expect(f.bridge.closed && get(f.service, "ownedPlan") == null && !wake.isHeld()
                    && !f.service.completeProfileRenewal(request, result), "in-flight renewal bypassed signed hard expiry");
        }
    }

    private static void unavailableSoftAlarmDoesNotRevokeTheLease() throws Exception {
        try (Fixture f = new Fixture()) {
            AlarmManager.failRenewal = true;
            f.schedule();
            expectOldLease(f);
            expect(get(f.service, "renewalIntent") == null && f.power().lastWakeLock == null,
                    "failed soft alarm retained an apparent alarm or CPU lock");
        }
    }

    private static void fullRenewalPlanCrossesThePrivateBinder() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] expected = f.begin();
            byte[] signed = f.signed(8L);
            byte[] envelope = ByteBuffer.allocate(16 + 2 * (84 + signed.length)).order(ByteOrder.LITTLE_ENDIAN)
                    .put("RBPL0002".getBytes(StandardCharsets.US_ASCII)).putInt(2).putInt(0)
                    .put(digest(11)).put(digest(22)).putInt(signed.length).put(new byte[16]).put(signed)
                    .put(digest(33)).put(digest(44)).putInt(signed.length).put(new byte[16]).put(signed).array();
            Context.binderForContract = f.service.onBind(new Intent(f.service, DevourVpnService.class)
                    .setAction(DevourVpnIpc.ACTION_BIND));
            DevourAndroidPlatformRuntime.networkForContract = new Network();
            try {
                Context worker = new Context();
                expect(Arrays.equals(expected, DevourVpnIpc.renewalRequest(worker)),
                        "private Binder changed the current request/candidate identity");
                expect(DevourVpnIpc.completeRenewal(worker, expected, envelope) && allZero(envelope),
                        "verified RBPL0002 result did not transfer through bounded private Binder");
                DevourVpnPlan plan = (DevourVpnPlan) get(f.service, "ownedPlan");
                expect(plan.handoffs.length == 2 && plan.manifestVersion == 8L
                        && Arrays.equals(plan.candidateHashes[0], digest(11))
                        && Arrays.equals(plan.entryDigests[1], digest(44))
                        && Arrays.equals(plan.handoffs[1], signed), "Binder renewal lost signed reserve metadata");
            } finally {
                Context.binderForContract = null;
                DevourAndroidPlatformRuntime.networkForContract = null;
                Field remote = DevourVpnIpc.class.getDeclaredField("remote");
                remote.setAccessible(true);
                remote.set(null, null);
            }
        }
    }

    private static void renewalRequestContainsOnlyBoundedIdentityMetadata() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            ByteBuffer context = ByteBuffer.wrap(request).order(ByteOrder.LITTLE_ENDIAN);
            expect(request.length == 128 && context.getLong(8) > 0L && context.getLong(112) == 7L
                    && context.getLong(120) == 123L
                    && new String(request, 0, 8, StandardCharsets.US_ASCII).equals("RBPR0001")
                    && Arrays.equals(Arrays.copyOfRange(request, 16, 48), digest(11))
                    && new String(request, 48, 64, StandardCharsets.US_ASCII).equals(f.originalPlan.binding),
                    "renewal request was not the exact bounded identity/attempt metadata");
            expect(request.length < f.originalHandoff.length
                    && !contains(request, Arrays.copyOfRange(f.originalHandoff, 256, f.originalHandoff.length)),
                    "renewal metadata retained the active engine payload");
        }
    }

    private static void renewalResponseCloneIsWipedAfterSuccessfulMarshal() throws Exception {
        renewalResponseCloneIsWiped(false);
    }

    private static void renewalResponseCloneIsWipedAfterFailedMarshal() throws Exception {
        renewalResponseCloneIsWiped(true);
    }

    private static void renewalResponseCloneIsWiped(boolean fail) throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] expected = f.begin();
            byte[][] clone = new byte[1][];
            Parcel.onWriteByteArrayForContract = bytes -> {
                if (bytes.length == DevourVpnIpc.RENEWAL_CONTEXT_BYTES) {
                    clone[0] = bytes;
                    if (fail) throw new IllegalStateException("synthetic response marshal failure");
                }
            };
            bindWorker(f.service.onBind(new Intent().setAction(DevourVpnIpc.ACTION_BIND)));
            try {
                byte[] result = DevourVpnIpc.renewalRequest(new Context());
                expect((fail ? result == null : Arrays.equals(result, expected))
                        && clone[0] != null && allZero(clone[0])
                        && Arrays.equals(expected, f.service.profileRenewalRequest()),
                        "server response clone survived marshal success/failure or current request was wiped");
            } finally { resetBinderHooks(); }
        }
    }

    private static void renewalPlanClonesAreWipedAfterSuccessfulTransfer() throws Exception {
        renewalPlanClonesAreWiped(0);
    }

    private static void renewalPlanClonesAreWipedAfterFailedTransfer() throws Exception {
        renewalPlanClonesAreWiped(1);
    }

    private static void renewalPlanClonesAreWipedAfterMarshalException() throws Exception {
        renewalPlanClonesAreWiped(2);
    }

    private static void renewalPlanClonesAreWiped(int failure) throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] expected = f.begin();
            byte[] signed = f.signed(8L);
            byte[] envelope = ByteBuffer.allocate(16 + 84 + signed.length).order(ByteOrder.LITTLE_ENDIAN)
                    .put("RBPL0002".getBytes(StandardCharsets.US_ASCII)).putInt(1).putInt(0)
                    .put(digest(11)).put(digest(22)).putInt(signed.length).put(new byte[16]).put(signed).array();
            List<byte[]> clones = new ArrayList<>();
            Parcel.onWriteByteArrayForContract = bytes -> {
                if (bytes.length == signed.length) {
                    clones.add(bytes);
                    if (failure == 2) throw new IllegalStateException("synthetic handoff marshal failure");
                }
            };
            IBinder endpoint = failure == 1 ? new Binder() {
                @Override protected boolean onTransact(int code, Parcel request, Parcel reply, int flags) {
                    return false;
                }
            } : f.service.onBind(new Intent().setAction(DevourVpnIpc.ACTION_BIND));
            bindWorker(endpoint);
            DevourAndroidPlatformRuntime.networkForContract = new Network();
            try {
                expect(DevourVpnIpc.completeRenewal(new Context(), expected, envelope) == (failure == 0)
                        && allZero(envelope) && !clones.isEmpty()
                        && clones.stream().allMatch(DevourProfileRenewalContractTests::allZero),
                        "transient renewal handoff clone survived transfer success/failure/exception");
                if (failure == 0) {
                    DevourVpnPlan committed = (DevourVpnPlan) get(f.service, "ownedPlan");
                    expect(Arrays.equals(committed.handoffs[0], signed), "cleanup wiped the committed service plan");
                } else expectOldLease(f);
            } finally { resetBinderHooks(); }
        }
    }

    private static void rejectedRenewalEnvelopesAreWiped() {
        byte[] oversized = new byte[DevourVpnPlan.MAX_BYTES + 1];
        Arrays.fill(oversized, (byte) 7);
        byte[] invalidContext = new byte[] {1, 2, 3};
        byte[] secret = new byte[] {4, 5, 6};
        expect(!DevourVpnIpc.completeRenewal(new Context(), new byte[128], oversized) && allZero(oversized)
                && !DevourVpnIpc.completeRenewal(new Context(), invalidContext, secret) && allZero(secret),
                "size/context rejection retained a supplied secret-bearing renewal envelope");
    }

    private static void renewalContextRejectsDifferentServiceEpochWithoutConsumingTheAttempt() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] expected = f.begin();
            byte[] otherSession = expected.clone();
            ByteBuffer.wrap(otherSession).order(ByteOrder.LITTLE_ENDIAN).putLong(120, 124L);
            expect(Arrays.equals(Arrays.copyOf(expected, 120), Arrays.copyOf(otherSession, 120))
                    && !f.service.completeProfileRenewal(otherSession, f.signed(8L))
                    && Arrays.equals(expected, f.service.profileRenewalRequest()),
                    "foreign service epoch consumed an otherwise identical current renewal attempt");
            expectOldLease(f);
            expect(f.service.completeProfileRenewal(expected, f.signed(8L)),
                    "foreign service epoch prevented the exact current attempt from committing");
        }
    }

    private static void bindWorker(IBinder endpoint) throws Exception {
        Context.binderForContract = endpoint;
        Field remote = DevourVpnIpc.class.getDeclaredField("remote");
        remote.setAccessible(true);
        remote.set(null, endpoint);
    }

    /** Synthetic fixed WG keys, tun0=10.9.0.246, DNS and dual-stack full tunnel. */
    private static byte[] wireGuardEnvelope() {
        return DevourProtocolHandoffTestFixture.wrapWireGuardForRenewal();
    }

    private static DevourVpnPlan plan(Fixture f, byte[] handoff) {
        DevourVpnPlan result = DevourVpnPlan.validateOwned(new byte[][] {handoff},
                new byte[][] {f.originalPlan.candidateHashes[0].clone()},
                new byte[][] {f.originalPlan.entryDigests[0].clone()}, new Network[] {new Network()});
        expect(result != null, "renewed plan fixture failed validation");
        return result;
    }

    private static void sameWireGuardTwoIssuancesAccepted() throws Exception {
        try (Fixture f = new Fixture(false, false, true)) {
            byte[] request = f.begin();
            byte[] second = f.signed(21L);
            ByteBuffer fields = ByteBuffer.wrap(second).order(ByteOrder.LITTLE_ENDIAN);
            long issued = fields.getLong(40);
            fields.putLong(48, issued + 30L); // Actual server short-refresh policy.
            expect(!Arrays.equals(f.originalHandoff, second)
                    && Arrays.equals(Arrays.copyOfRange(f.originalHandoff, 256, f.originalHandoff.length),
                        Arrays.copyOfRange(second, 256, second.length)), "two issuances reused their lease metadata");
            expect(f.service.completeProfileRenewal(request, second), "unchanged WG configuration could not renew");
            expectReason(0);
            expect(!f.bridge.closed && get(f.service, "ownedPlan") != f.originalPlan
                    && ((String) get(f.service, "expiryAction")).matches("app.devour.client.action.EXPIRE.7.\\d+")
                    && get(f.service, "expiryIntent") != f.originalExpiry,
                    "accepted WG renewal restarted engine or retained the old hard alarm");
        }
    }

    private static void renewalPreparedBeforeUnderlaySwitchUsesSuccessor() throws Exception {
        exercisePreparedRenewalAcrossUnderlayChange(false);
    }

    private static void renewalWhileAwaitingUnderlayPreservesPreparedBinding() throws Exception {
        exercisePreparedRenewalAcrossUnderlayChange(true);
    }

    private static void exercisePreparedRenewalAcrossUnderlayChange(boolean loseSuccessor) throws Exception {
        CountDownLatch probeEntered = new CountDownLatch(1);
        Bridge recovery = new Bridge() {
            @Override public int openOnMux(int muxId, int port) { return muxId == 9 ? 12 : -1; }
            @Override public boolean setKeepalive(int handle, int seconds) { return true; }
            @Override public int probe(int handle, byte[] address) { probeEntered.countDown(); return 0; }
        };
        try (Fixture f = new Fixture(false, false, true, recovery)) {
            DevourTunnelMuxNativeBridge mux = DevourTunnelMuxNativeBridge.openOwnedTunnel(new ParcelFileDescriptor(502),
                    new DevourTunnelMuxNativeBridge.NativeBridge() {
                        @Override public int open(int fd) { return 9; }
                        @Override public void close(int id) { }
                    });
            expect(mux != null, "could not create the held TUN fixture");
            set(f.service, "tunnelMux", mux);
            DevourVpnPreparedStartRegistry.PreparedStart start = f.originalPlan.decodeCandidate(0);
            expect(start != null, "could not decode the original candidate");
            try (DevourPreparedPacketSession session = start.session) {
                mux.adoptTunMetadata(new DevourNativePacketEngine.TunMetadata(session.handoffForNativeEngine()));
            }
            Network original = f.originalPlan.networks[0];
            List<String> successorBinds = new ArrayList<>();
            Network successor = new Network(successorBinds);
            List<String> resumedBinds = new ArrayList<>();
            Network resumed = new Network(resumedBinds);
            ConnectivityManager connectivity = f.service.getSystemService(ConnectivityManager.class);
            synchronized (get(f.service, "lifecycleLock")) {
                set(f.service, "currentUnderlay", original);
                connectivity.availableForContract(original);
                byte[] request = f.begin();
                DevourVpnPlan renewed = DevourVpnPlan.validateOwned(new byte[][] {f.signed(8L)},
                        new byte[][] {f.originalPlan.candidateHashes[0].clone()},
                        new byte[][] {f.originalPlan.entryDigests[0].clone()}, new Network[] {original});
                expect(renewed != null, "renewal plan failed validation on the original underlay");
                connectivity.lostForContract(original);
                connectivity.availableForContract(successor);
                expect(get(f.service, "currentUnderlay") == successor && !(Boolean) get(f.service, "awaitingUnderlay"),
                        "fixture did not resume on the successor underlay");
                // A second loss makes the last current underlay different from the prepared binding.
                if (loseSuccessor) connectivity.lostForContract(successor);
                set(f.service, "nextReserveAttemptAt", 0L);
                expect(f.service.completeProfileRenewal(request, renewed), "could not commit the prepared renewal");
                expect(get(f.service, "ownedPlan") == renewed, "service did not install the renewed plan");
                if (loseSuccessor) {
                    expect((Boolean) get(f.service, "awaitingUnderlay") && renewed.networks[0] == original &&
                                    get(f.service, "underlayRetry") == null && get(f.service, "reserveThread") == null,
                            "renewal replaced the prepared binding or restarted recovery while awaiting an underlay");
                    connectivity.availableForContract(resumed);
                    expect(renewed.networks[0] == resumed, "later resume did not rebind the renewed plan");
                } else {
                    expect(renewed.networks[0] == successor, "renewal kept the lost underlay in the owned plan");
                    expect(get(f.service, "underlayRetry") != null, "renewal did not schedule an underlay retry");
                }
            }
            expect(probeEntered.await(5, TimeUnit.SECONDS), "renewed recovery did not reach its probe");
            expect(loseSuccessor ? resumedBinds.equals(List.of("bind", "bind")) && successorBinds.isEmpty()
                                : successorBinds.equals(List.of("bind", "bind")),
                    "renewed recovery did not bind both sockets to the resumed underlay");
        }
    }

    private static void changedPreparedNetworkDoesNotRebindTheRunningTunnel() throws Exception {
        try (Fixture f = new Fixture(false, false, true)) {
            Network runningUnderlay = f.originalPlan.networks[0];
            set(f.service, "currentUnderlay", runningUnderlay);
            List<String> alternateNetworkEvents = new ArrayList<>();
            Network alternateUnderlay = new Network(alternateNetworkEvents);
            byte[] request = f.begin();
            byte[] renewed = f.signed(8L);
            DevourVpnPlan replacement = DevourVpnPlan.validateOwned(new byte[][] {renewed},
                    new byte[][] {f.originalPlan.candidateHashes[0].clone()},
                    new byte[][] {f.originalPlan.entryDigests[0].clone()}, new Network[] {alternateUnderlay});
            int tunnelEstablishments = f.service.builderState().establishCalls;
            int socketProtections = f.service.events().size();
            expect(replacement != null && f.service.completeProfileRenewal(request, replacement),
                    "unchanged effective configuration was rejected for a different prepared underlay");
            expectReason(0);
            expect(get(f.service, "ownedPlan") == replacement && replacement.networks[0] == runningUnderlay,
                    "renewal did not bind the replacement plan to the running underlay");
            expect(get(f.service, "currentUnderlay") == runningUnderlay
                    && get(f.service, "packetEngine") == f.engine && !f.bridge.closed
                    && f.service.builderState().establishCalls == tunnelEstablishments
                    && f.service.events().size() == socketProtections && alternateNetworkEvents.isEmpty(),
                    "lease renewal implicitly rebound or restarted the running tunnel");
        }
    }

    private static void renewalNetworkHintUsesActualUnderlayOnlyDuringActiveRequest() throws Exception {
        try (Fixture f = new Fixture()) {
            Network[] serialized = {null};
            Network runningUnderlay = new Network() {
                @Override public void writeToParcel(Parcel parcel, int flags) {
                    serialized[0] = this;
                    super.writeToParcel(parcel, flags);
                }
            };
            set(f.service, "currentUnderlay", runningUnderlay);
            expect(runningUnderlay != f.originalPlan.networks[0], "hint fixture did not have a stale plan network");
            bindWorker(f.service.onBind(new Intent().setAction(DevourVpnIpc.ACTION_BIND)));
            try {
                expect(DevourVpnIpc.preferredRenewalNetwork() == null && serialized[0] == null,
                        "owner disclosed an underlay without an active renewal request");
                byte[] expected = f.begin();
                expect(DevourVpnIpc.preferredRenewalNetwork() != null && serialized[0] == runningUnderlay
                        && Arrays.equals(expected, f.service.profileRenewalRequest()) && !f.bridge.closed,
                        "renewal hint used the plan network or changed the active request/tunnel");
                f.service.stopFromOwner();
                serialized[0] = null;
                expect(DevourVpnIpc.preferredRenewalNetwork() == null && serialized[0] == null,
                        "stopped owner disclosed a stale renewal underlay");
            } finally { resetBinderHooks(); }
        }
    }

    private static void renewalNetworkHintNeverCreatesAnOwnerConnection() throws Exception {
        Field application = DevourVpnIpc.class.getDeclaredField("application");
        application.setAccessible(true);
        Object previous = application.get(null);
        Context context = new Context() {
            @Override public boolean bindService(Intent intent, android.content.ServiceConnection connection, int flags) {
                throw new AssertionError("optional renewal hint attempted to bind/create the VPN owner");
            }
        };
        try {
            bindWorker(null);
            application.set(null, context);
            expect(DevourVpnIpc.preferredRenewalNetwork() == null && context.startServiceCalls() == 0
                    && context.startForegroundServiceCalls() == 0, "optional hint started a VPN service");
        } finally {
            application.set(null, previous);
            resetBinderHooks();
        }
    }

    private static void renewalNetworkHintRejectsMalformedReplies() throws Exception {
        try {
            for (int shape = 0; shape < 6; shape++) {
                final int malformed = shape;
                bindWorker(new Binder() {
                    @Override protected boolean onTransact(int code, Parcel request, Parcel reply, int flags)
                            throws android.os.RemoteException {
                        expect(code == 11, "network hint used a different private operation");
                        request.enforceInterface("app.devour.client.PrivateVpn.v1");
                        expect(request.dataAvail() == 0, "network hint contained unexpected request data");
                        reply.writeNoException();
                        if (malformed == 0) reply.writeInt(2);
                        else if (malformed == 1) { reply.writeInt(0); reply.writeInt(99); }
                        else if (malformed == 2) reply.writeInt(1);
                        else if (malformed == 3) {
                            reply.writeInt(1);
                            new Network().writeToParcel(reply, 0);
                            reply.writeInt(99);
                        } else if (malformed == 4) throw new SecurityException("synthetic hint refusal");
                        else throw new android.os.RemoteException();
                        return true;
                    }
                });
                expect(DevourVpnIpc.preferredRenewalNetwork() == null,
                        "malformed/failed renewal hint reply was accepted: " + malformed);
            }
        } finally { resetBinderHooks(); }
    }

    private static void renewalNetworkHintRetainsPrivateBinderBounds() throws Exception {
        try (Fixture f = new Fixture()) {
            set(f.service, "currentUnderlay", f.originalPlan.networks[0]);
            f.begin();
            IBinder endpoint = f.service.onBind(new Intent().setAction(DevourVpnIpc.ACTION_BIND));
            bindWorker(endpoint);
            expect(DevourVpnIpc.preferredRenewalNetwork() != null, "private hint UID fixture was not active");
            int callerUid = Binder.callerUid;
            try {
                Binder.callerUid = callerUid + 1;
                expect(DevourVpnIpc.preferredRenewalNetwork() == null, "foreign UID obtained an owner underlay hint");
            } finally { Binder.callerUid = callerUid; }
            Parcel request = Parcel.obtain();
            Parcel reply = Parcel.obtain();
            try {
                request.writeInterfaceToken("app.devour.client.PrivateVpn.v1");
                request.writeInt(99);
                boolean rejected = false;
                try { endpoint.transact(11, request, reply, 0); }
                catch (SecurityException expected) { rejected = true; }
                expect(rejected, "renewal network query accepted trailing data");
            } finally {
                request.recycle();
                reply.recycle();
                resetBinderHooks();
            }
        }
    }

    private static void wireGuardAuthorityChangesAreRejected() throws Exception {
        // Nested configuration: private/public/PSK, MTU, keepalive, endpoint,
        // interface address, DNS and AllowedIPs must all remain exact.
        for (int offset : new int[] {26, 58, 90, 14, 18, 122, 143, 160, 174}) {
            try (Fixture f = new Fixture(false, false, true)) {
                byte[] request = f.begin();
                byte[] changed = f.signed(8L);
                changed[256 + "wg_adaptive".length() + offset] ^= 1;
                expect(!f.service.completeProfileRenewal(request, changed), "changed WG authority admitted at " + offset);
                expectReason(14);
                expectOldLease(f);
            }
        }
    }

    private static void rawWallBehindSignedIssueIsAccepted() throws Exception {
        try (Fixture f = new Fixture(false, false, true)) {
            byte[] request = f.begin();
            byte[] second = f.signed(8L);
            ByteBuffer fields = ByteBuffer.wrap(second).order(ByteOrder.LITTLE_ENDIAN);
            // This is the signed effective-time checkpoint produced by C++,
            // not an arbitrary local clock tolerance or a later expiry.
            for (int offset : new int[] {40, 48, 56, 64, 72, 80, 96})
                fields.putLong(offset, fields.getLong(offset) + 30L);
            expect(f.service.completeProfileRenewal(request, second), "raw wall lag ignored the signed effective floor");
            expectReason(0);
        }
    }

    private interface Mutation { void apply(Fixture fixture, DevourVpnPlan renewed) throws Exception; }

    private static void rejection(int reason, Mutation mutation) throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            DevourVpnPlan renewed = plan(f, f.signed(8L));
            mutation.apply(f, renewed);
            expect(!f.service.completeProfileRenewal(request, renewed), "rejection accepted for reason " + reason);
            expectReason(reason);
            if (reason != 4 && reason != 5 && reason != 29) expectOldLease(f);
        }
    }

    private static void serviceRejectionReasonsAreDistinct() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            byte[] stale = request.clone(); stale[8] ^= 1;
            expect(!f.service.completeProfileRenewal(stale, (DevourVpnPlan) null), "stale attempt accepted");
            expectReason(2);
            expect(!f.service.completeProfileRenewal(new byte[3], (DevourVpnPlan) null), "short context accepted");
            expectReason(3);
            expect(Arrays.equals(request, f.service.profileRenewalRequest()), "stale result consumed current attempt");
        }
        rejection(4, (f, p) -> f.advanceTo(f.originalValidity.deadlineElapsedMilliseconds()));
        rejection(5, (f, p) -> set(f.service, "ownedPlan", null));
        rejection(6, (f, p) -> set(f.service, "sessionEpoch", 124L));
        rejection(7, (f, p) -> f.originalPlan.index = -1);
        rejection(8, (f, p) -> f.originalPlan.candidateHashes[0][0] ^= 1);
    }

    private static void replacementRejectionReasonsAreDistinct() throws Exception {
        rejection(9, (f, p) -> p.index = 1);
        rejection(10, (f, p) -> p.candidateHashes[0][0] ^= 1);
        rejection(11, (f, p) -> p.entryDigests[0][0] ^= 1);
        rejection(12, (f, p) -> p.handoffs[0] = Arrays.copyOf(p.handoffs[0], p.handoffs[0].length + 1));
        rejection(13, (f, p) -> p.handoffs[0][18] ^= 1);
        rejection(14, (f, p) -> p.handoffs[0][p.handoffs[0].length - 1] ^= 1);
        rejection(15, (f, p) -> ByteBuffer.wrap(p.handoffs[0]).order(ByteOrder.LITTLE_ENDIAN).putLong(40, 0L));
        rejection(29, (f, p) -> set(f.service, "activeValidity", null));
        rejection(17, (f, p) -> p.handoffs[0][176] = 'c');
        rejection(18, (f, p) -> p.handoffs[0][112] = 'b');
        rejection(19, (f, p) -> ByteBuffer.wrap(p.handoffs[0]).order(ByteOrder.LITTLE_ENDIAN).putLong(240, 7L));
        rejection(19, (f, p) -> ByteBuffer.wrap(p.handoffs[0]).order(ByteOrder.LITTLE_ENDIAN).putLong(240, 6L));
        rejection(20, (f, p) -> ByteBuffer.wrap(p.handoffs[0]).order(ByteOrder.LITTLE_ENDIAN).putLong(88, 6L));
        rejection(21, (f, p) -> ByteBuffer.wrap(p.handoffs[0]).order(ByteOrder.LITTLE_ENDIAN)
                .putLong(104, SystemClock.elapsedRealtime() + 60000L));
        rejection(22, (f, p) -> set(f.service, "expiryAlarms", null));
        rejection(23, (f, p) -> AlarmManager.onSet = () -> { throw new IllegalStateException("synthetic alarm failure"); });
        rejection(24, (f, p) -> DevourSecureRecordStore.failCompareAndSwapForContract = true);
        DevourSecureRecordStore.failCompareAndSwapForContract = false;
        rejection(25, (f, p) -> p.handoffs[0] = null);
    }

    private static void noHandoffAndInvalidEnvelopeReasonsCrossBinder() throws Exception {
        try (Fixture f = new Fixture()) {
            bindWorker(f.service.onBind(new Intent().setAction(DevourVpnIpc.ACTION_BIND)));
            try {
                expect(!DevourVpnIpc.completeRenewal(new Context(), f.begin(), null), "empty worker result accepted");
                expectReason(1);
                expectOldLease(f);
                byte[] invalid = new byte[16];
                expect(!DevourVpnIpc.completeRenewal(new Context(), f.begin(), invalid), "bad worker envelope accepted");
                expectReason(52);
                expectOldLease(f);
            } finally { resetBinderHooks(); }
        }
    }

    private static void hardExpiryPostsPersistentNotice() throws Exception {
        try (Fixture f = new Fixture()) {
            f.begin();
            f.advanceTo(f.originalValidity.deadlineElapsedMilliseconds());
            call(f.service, "checkValidityLocked");
            NotificationManager notifications = f.service.getSystemService(NotificationManager.class);
            expect(f.bridge.closed && f.service.isStoppedForContract() && notifications.noticeCount == 1
                    && notifications.lastNoticeId == 0x52B1 + 3, "hard expiry removed the VPN without a terminal notice");
        }
    }

    private static void failedExpiryNotificationDoesNotResurrectTheService() throws Exception {
        try (Fixture f = new Fixture()) {
            NotificationManager notifications = f.service.getSystemService(NotificationManager.class);
            notifications.notifyFailureForContract = new SecurityException("synthetic notification permission denial");
            expiryNotificationDoesNotResurrectTheService(f, notifications, 1);
        }
    }

    private static void silentlySuppressedExpiryNotificationDoesNotResurrectTheService() throws Exception {
        for (boolean deniedPermission : new boolean[] {true, false}) {
            try (Fixture f = new Fixture()) {
                NotificationManager notifications = f.service.getSystemService(NotificationManager.class);
                notifications.notificationPermissionForContract = !deniedPermission;
                notifications.channelEnabledForContract = deniedPermission;
                expiryNotificationDoesNotResurrectTheService(f, notifications, 0);
            }
        }
    }

    private static void expiryNotificationDoesNotResurrectTheService(
            Fixture f, NotificationManager notifications, int diagnosticStatus) throws Exception {
        f.begin();
        int serviceStarts = f.service.startServiceCalls();
        int foregroundStarts = f.service.startForegroundServiceCalls();
        int renewalAlarms = AlarmManager.renewalSetCalls;
        int diagnosticsBefore = Log.messages.size();
        f.advanceTo(f.originalValidity.deadlineElapsedMilliseconds());
        call(f.service, "checkValidityLocked");
        f.schedule();
        expect(f.bridge.closed && f.service.isStoppedForContract() && !f.service.isForegroundForContract()
                && get(f.service, "packetEngine") == null && get(f.service, "ownedPlan") == null
                && get(f.service, "activeValidity") == null && f.service.profileRenewalRequest() == null
                && get(f.service, "renewalIntent") == null && get(f.service, "renewalTimeout") == null
                && !f.power().lastWakeLock.isHeld(), "notification failure/suppression interrupted expiry teardown");
        expect(notifications.notifyCalls == 1 && notifications.noticeCount == 0,
                "expiry notification failure/suppression was not exercised");
        expect(f.service.startServiceCalls() == serviceStarts
                && f.service.startForegroundServiceCalls() == foregroundStarts
                && AlarmManager.renewalSetCalls == renewalAlarms,
                "expiry notification failure/suppression restarted service or rearmed renewal");
        expect(Log.messages.subList(diagnosticsBefore, Log.messages.size()).stream().anyMatch(
                line -> line.equals("DevourVpn: event=584 engine=0 status=" + diagnosticStatus)),
                "expiry notification diagnostics confused submitted and failed posting");
    }

    private static void staleExpiryDoesNotStopOrNotify() throws Exception {
        try (Fixture f = new Fixture()) {
            f.service.onStartCommand(new Intent().setAction("app.devour.client.action.EXPIRE.3"), 0, 1);
            expectOldLease(f);
            expect(f.service.getSystemService(NotificationManager.class).noticeCount == 0,
                    "stale expiry emitted a false terminal notice");
            expect(f.service.completeProfileRenewal(f.begin(), f.signed(8L)), "fixture renewal failed");
            f.service.onStartCommand(new Intent().setAction("app.devour.client.action.EXPIRE.7"), 0, 1);
            expect(!f.bridge.closed, "old same-generation alarm stopped renewed serial lease");
        }
    }

    private static void revokedExactAlarmPermissionKeepsOldLease() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] request = f.begin();
            AlarmManager.permitted = false;
            expect(!f.service.completeProfileRenewal(request, f.signed(8L)), "revoked exact alarm permission renewed lease");
            expectReason(22);
            expectOldLease(f);
        } finally { AlarmManager.permitted = true; }
    }

    private static void renewalReasonIsPersistedWithoutChangingStatus() throws Exception {
        try (Fixture f = new Fixture()) {
            expect(DevourVpnDiagnostics.initialize(f.service), "numeric diagnostics unavailable in host fixture");
            DevourVpnDiagnostics.renewal(1, 24);
            expectReason(24);
            long end = System.nanoTime() + 3_000_000_000L;
            String snapshot;
            do {
                snapshot = DevourVpnDiagnostics.readSnapshot();
                if (snapshot.lines().anyMatch(line -> line.contains("\"code\":581")
                        && line.contains("\"status\":1") && line.contains("\"reason_code\":24"))) return;
                Thread.sleep(10L);
            } while (System.nanoTime() < end);
            throw new AssertionError("event581 reason did not persist in numeric diagnostic NDJSON");
        }
    }

    private static void renewingActiveCandidateDoesNotAuthorizeOldReserve() throws Exception {
        try (Fixture f = new Fixture()) {
            byte[] oldReserve = f.signed(7L);
            DevourVpnPlan withReserve = DevourVpnPlan.validateOwned(
                    new byte[][] {f.originalHandoff.clone(), oldReserve},
                    new byte[][] {digest(11), digest(33)}, new byte[][] {digest(22), digest(44)},
                    new Network[] {new Network(), new Network()});
            expect(withReserve != null, "old reserve plan setup failed");
            f.originalPlan.close();
            set(f.service, "ownedPlan", withReserve);
            expect(f.service.completeProfileRenewal(f.begin(), f.signed(8L)), "active lease replacement failed");
            DevourVpnPlan replacement = (DevourVpnPlan) get(f.service, "ownedPlan");
            expect(allZero(oldReserve) && replacement.handoffs.length == 1 && replacement.manifestVersion == 8L,
                    "active renewal retained an old reserve under the new lease");
        }
    }

    private static void expectReason(int reason) {
        for (int index = Log.messages.size() - 1; index >= 0; --index) {
            String line = Log.messages.get(index);
            if (line.contains("event=581 ")) {
                expect(line.endsWith("status=" + (reason == 0 ? 0 : 1) + " reason_code=" + reason),
                        "wrong renewal reason: expected " + reason + ", got " + line);
                return;
            }
        }
        throw new AssertionError("no event581 diagnostic");
    }

    private static void resetBinderHooks() throws Exception {
        Context.binderForContract = null;
        DevourAndroidPlatformRuntime.networkForContract = null;
        Field remote = DevourVpnIpc.class.getDeclaredField("remote");
        remote.setAccessible(true);
        remote.set(null, null);
        Parcel.onWriteByteArrayForContract = null;
        Parcel.onReadByteArrayForContract = null;
        Parcel.lastCreatedByteArrayForContract = null;
    }

    private static void exportOwnedSession(Path directory) throws Exception {
        Files.createDirectories(directory);
        try (Fixture f = new Fixture(false, true)) {
            byte[] previous = f.service.ownedSessionSnapshot();
            expect(f.service.completeProfileRenewal(f.begin(), f.signed(8L)),
                    "cross-boundary fixture could not renew actual service revision 7 to 8");
            byte[] current = f.service.ownedSessionSnapshot();
            Files.write(directory.resolve("revision-7.bin"), previous);
            Files.write(directory.resolve("revision-8.bin"), current);
            for (String name : new String[] {"foreign-binding-stop.bin", "foreign-epoch-stop.bin"}) {
                Path receipt = directory.resolve(name);
                if (Files.exists(receipt)) {
                    byte[] result = f.service.stopOwnedSession(Files.readAllBytes(receipt));
                    expect(result[8] == DevourVpnServiceContract.STATUS_INVALID_REQUEST && !f.bridge.closed,
                            "cross-boundary foreign binding/epoch Stop closed the service");
                }
            }
            Path stop = directory.resolve("stop-revision-8.bin");
            if (Files.exists(stop)) {
                byte[] result = f.service.stopOwnedSession(Files.readAllBytes(stop));
                expect(result[9] == DevourVpnServiceContract.STATE_READY && f.bridge.closed,
                        "cross-boundary C++ refreshed receipt failed actual service owned Stop");
                Files.write(directory.resolve("stopped.bin"), f.service.ownedSessionSnapshot());
                System.out.println("3/3 Java cross-boundary owned Stop contracts passed");
            } else System.out.println("Java service revision 7 to 8 owned-session receipts exported");
        }
    }

    private static byte[] sha256(String value) {
        try { return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)); }
        catch (NoSuchAlgorithmException unavailable) { throw new AssertionError(unavailable); }
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder();
        for (byte value : bytes) result.append(String.format("%02x", value & 0xff));
        return result.toString();
    }

    private static boolean contains(byte[] bytes, byte[] sequence) {
        for (int index = 0; index <= bytes.length - sequence.length; ++index)
            if (Arrays.equals(Arrays.copyOfRange(bytes, index, index + sequence.length), sequence)) return true;
        return false;
    }

    private static void expectOldLease(Fixture f) throws Exception {
        expect(get(f.service, "activeValidity") == f.originalValidity && get(f.service, "ownedPlan") == f.originalPlan
                && get(f.service, "expiryIntent") == f.originalExpiry && !f.bridge.closed
                && Arrays.equals(f.originalPlan.handoffs[0], f.originalHandoff),
                "failed renewal changed or destroyed the existing signed lease");
    }

    private static DevourMobileProtocolHandoff.Validity validity(byte[] bytes) {
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(bytes.clone());
        expect(decoded != null, "synthetic validity handoff rejected");
        DevourMobileProtocolHandoff.Validity result = decoded.validity();
        decoded.close();
        return result;
    }
    private static byte[] digest(int value) { byte[] bytes = new byte[32]; bytes[0] = (byte) value; return bytes; }
    private static boolean allZero(byte[] bytes) {
        if (bytes == null) return true;
        for (byte value : bytes) if (value != 0) return false;
        return true;
    }
    private static Object get(Object target, String name) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }
    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
    private static Object call(Object target, String name) throws Exception {
        Method method = target.getClass().getDeclaredMethod(name);
        method.setAccessible(true);
        return method.invoke(target);
    }
    private static void expect(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
