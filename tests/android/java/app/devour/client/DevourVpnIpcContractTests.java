package app.devour.client;

import android.content.Context;
import android.content.Intent;
import android.net.Network;
import android.net.VpnService;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;
import android.os.PowerManager;

import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Executes real private Binder serialization against byte-based Android host stubs. */
public final class DevourVpnIpcContractTests {
    private static final String DESCRIPTOR = "app.devour.client.PrivateVpn.v1";
    private DevourVpnIpcContractTests() { }

    public static void main(String[] args) throws Exception {
        unauthorizedUidIsRejected();
        malformedBoundIsRejected();
        trailingCommandIsRejected();
        signedContextMismatchWipesAllCandidates();
        oversizedPlanWipesInput();
        planLimitRejectsFortyOne();
        planConsumesTokensAndWipesEnvelope();
        planAndOwnedStopRoundTripAcrossBinder();
        taskRemovalKeepsEngineAndCounters();
        staleOwnedStopCannotCloseSuccessor();
        exactOwnedStopClosesAndReleasesOperationWakeLock();
        remoteStopCancelsPendingConsentBeforeLateResult();
        unavailableCountersNeverExposeOldTotalsAsLive();
        versionedPlanMetadataIsBoundedAndNeverInventedForLegacy();
        versionedPlanAndOwnedSnapshotCrossBinder();
        oversizedRenewalResponseIsWiped();
        trailingRenewalResponseIsWiped();
        allocatedHandoffIsWipedWhenParcelReadThrows();
        journalUsesTheExistingPrivateBinder();
        System.out.println("19/19 Java private VPN Binder/lifetime contract tests passed");
    }

    private static byte[] signedPayload() {
        return DevourProtocolHandoffTestFixture.withValidity(DevourProtocolHandoffTestFixture.wrapXrayReality(),
                System.currentTimeMillis() / 1000L, android.os.SystemClock.elapsedRealtime());
    }

    private static DevourVpnPlan plan() {
        return DevourVpnPlan.validateOwned(new byte[][] {signedPayload()}, new byte[][] {new byte[32]},
                new Network[] {new Network()});
    }

    private static Parcel request() {
        Parcel request = Parcel.obtain();
        request.writeInterfaceToken(DESCRIPTOR);
        return request;
    }

    private static IBinder endpoint(DevourVpnService service) {
        return service.onBind(new Intent(service, DevourVpnService.class).setAction(DevourVpnIpc.ACTION_BIND));
    }

    private static void unauthorizedUidIsRejected() throws Exception {
        Parcel request = request();
        Binder.callerUid = 1001;
        try {
            expectRejected(() -> endpoint(new DevourVpnService()).transact(1, request, Parcel.obtain(), 0),
                    "foreign UID reached private VPN state");
        } finally { Binder.callerUid = 1000; request.recycle(); }
    }

    private static void malformedBoundIsRejected() throws Exception {
        Parcel request = request();
        request.writeInt(131361);
        expectRejected(() -> endpoint(new DevourVpnService()).transact(2, request, Parcel.obtain(), 0),
                "oversized handoff allocation was allowed");
        request.recycle();
    }

    private static void trailingCommandIsRejected() throws Exception {
        Parcel request = request();
        request.writeInt(1);
        expectRejected(() -> endpoint(new DevourVpnService()).transact(4, request, Parcel.obtain(), 0),
                "trailing Stop bytes were accepted");
        request.recycle();
    }

    private static void journalUsesTheExistingPrivateBinder() throws Exception {
        resetConnection();
        DevourVpnService service = new DevourVpnService();
        IBinder owner = endpoint(service);
        Context.binderForContract = owner;
        try {
            Context ui = new Context();
            byte[] enabled = DevourVpnIpc.trafficJournal(ui, 0L, 1);
            expect(enabled != null, "journal reply did not cross Binder");
            String encoded = new String(enabled, StandardCharsets.ISO_8859_1);
            expect(encoded.contains("traffic_journal_v2") && encoded.contains("not-connected"),
                    "journal Binder reply did not include v2 idle state");
            byte[] disabled = DevourVpnIpc.trafficJournal(ui, Long.MAX_VALUE, 0);
            expect(disabled != null && new String(disabled, StandardCharsets.ISO_8859_1).contains("off"),
                    "journal Binder clear was not acknowledged");
            Parcel malformed = request();
            try {
                malformed.writeLong(0L);
                malformed.writeInt(2);
                expectRejected(() -> owner.transact(12, malformed, Parcel.obtain(), 0), "accepted invalid journal toggle");
            } finally { malformed.recycle(); }
        } finally {
            service.onDestroy();
            Context.binderForContract = null;
            resetConnection();
        }
    }

    private static void signedContextMismatchWipesAllCandidates() {
        byte[] first = signedPayload();
        byte[] other = signedPayload();
        other[176] = 'c';
        expect(DevourVpnPlan.validateOwned(new byte[][] {first, other},
                new byte[][] {new byte[32], new byte[32]}, new Network[] {new Network(), new Network()}) == null
                && allZero(first) && allZero(other), "mixed profile plan retained candidate secrets");
    }

    private static void oversizedPlanWipesInput() {
        byte[] bytes = new byte[DevourVpnPlan.MAX_BYTES + 1];
        bytes[0] = 1;
        expect(DevourVpnPlan.consumeOwned(bytes) == null && allZero(bytes), "oversized envelope not wiped");
    }

    private static void planLimitRejectsFortyOne() {
        byte[] bytes = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                .put("RBPL0001".getBytes(StandardCharsets.US_ASCII)).putInt(41).putInt(0).array();
        expect(DevourVpnPlan.consumeOwned(bytes) == null && allZero(bytes), "candidate limit not enforced");
    }

    private static void planConsumesTokensAndWipesEnvelope() {
        byte[] payload = signedPayload();
        byte[] bytes = ByteBuffer.allocate(16 + 52 + payload.length).order(ByteOrder.LITTLE_ENDIAN)
                .put("RBPL0001".getBytes(StandardCharsets.US_ASCII)).putInt(1).putInt(0)
                .put(new byte[32]).putInt(payload.length).put(new byte[16]).put(payload).array();
        DevourAndroidPlatformRuntime.networkForContract = new Network();
        try {
            DevourVpnPlan plan = DevourVpnPlan.consumeOwned(bytes);
            expect(plan != null && allZero(bytes), "route capability did not become memory-only plan");
            byte[] retained = plan.handoffs[0];
            plan.close();
            expect(allZero(retained), "closed plan retained handoff secret");
        } finally { DevourAndroidPlatformRuntime.networkForContract = null; }
    }

    private static void planAndOwnedStopRoundTripAcrossBinder() throws Exception {
        resetConnection();
        VpnService.setConsentRequiredForContract(false);
        DevourVpnService service = new DevourVpnService();
        DevourVpnServiceContract.markStopped(service);
        Context.binderForContract = endpoint(service);
        DevourAndroidPlatformRuntime.networkForContract = new Network();
        byte[] payload = signedPayload();
        byte[] hash = new byte[32]; hash[0] = 77;
        byte[] token = new byte[16]; token[0] = 1;
        byte[] bytes = ByteBuffer.allocate(16 + 52 + payload.length).order(ByteOrder.LITTLE_ENDIAN)
                .put("RBPL0001".getBytes(StandardCharsets.US_ASCII)).putInt(1).putInt(0)
                .put(hash).putInt(payload.length).put(token).put(payload).array();
        try {
            Context ui = new Context();
            byte[] response = DevourVpnServiceContract.requestPreparedPlan(ui, bytes);
            expect(allZero(bytes) && response[9] == DevourVpnServiceContract.STATE_STARTING,
                    "Binder start did not transfer and wipe UI plan");
            byte[] snapshot = DevourVpnServiceContract.queryOwnedSession(ui);
            expect(snapshot != null && snapshot[100] == 77
                    && ByteBuffer.wrap(snapshot).order(ByteOrder.LITTLE_ENDIAN).getLong(92) == 7,
                    "Binder snapshot lost candidate/profile identity");
            Field field = DevourVpnService.class.getDeclaredField("ownedPlan"); field.setAccessible(true);
            byte[] retained = ((DevourVpnPlan) field.get(service)).handoffs[0];
            response = DevourVpnServiceContract.requestOwnedStop(ui, snapshot);
            expect(response[9] == DevourVpnServiceContract.STATE_READY && allZero(retained),
                    "Binder owned Stop did not synchronously wipe service plan");
        } finally {
            service.onDestroy();
            Context.binderForContract = null;
            DevourAndroidPlatformRuntime.networkForContract = null;
            resetConnection();
        }
    }

    private static byte[] versionedPlan(byte[] hash, byte[] entry, byte[] payload) {
        return ByteBuffer.allocate(16 + 84 + payload.length).order(ByteOrder.LITTLE_ENDIAN)
                .put("RBPL0002".getBytes(StandardCharsets.US_ASCII)).putInt(1).putInt(0)
                .put(hash).put(entry).putInt(payload.length).put(new byte[16]).put(payload).array();
    }

    private static void versionedPlanMetadataIsBoundedAndNeverInventedForLegacy() {
        byte[] hash = new byte[32]; hash[0] = 11;
        byte[] entry = new byte[32]; entry[0] = 22;
        byte[] payload = signedPayload();
        byte[] encoded = versionedPlan(hash, entry, payload);
        DevourAndroidPlatformRuntime.networkForContract = new Network();
        try {
            DevourVpnPlan plan = DevourVpnPlan.consumeOwned(encoded);
            expect(plan != null && plan.entryMetadataAvailable && Arrays.equals(plan.entryDigests[0], entry)
                    && Arrays.equals(plan.candidateHashes[0], hash) && allZero(encoded),
                    "v2 discarded distinct entry binding or retained envelope");
            plan.close();
            encoded = versionedPlan(hash, new byte[32], payload);
            expect(DevourVpnPlan.consumeOwned(encoded) == null && allZero(encoded),
                    "v2 accepted missing entry proof or retained rejected envelope");
            encoded = versionedPlan(new byte[32], entry, payload);
            expect(DevourVpnPlan.consumeOwned(encoded) == null && allZero(encoded),
                    "v2 accepted missing candidate proof");
            encoded = versionedPlan(hash, entry, payload);
            encoded[7] = '3';
            expect(DevourVpnPlan.consumeOwned(encoded) == null && allZero(encoded), "future plan version accepted");
            plan = plan();
            expect(plan != null && !plan.entryMetadataAvailable && allZero(plan.entryDigests[0]),
                    "legacy plan invented distinct-entry metadata");
            plan.close();
        } finally { DevourAndroidPlatformRuntime.networkForContract = null; }
    }

    private static void versionedPlanAndOwnedSnapshotCrossBinder() throws Exception {
        resetConnection();
        VpnService.setConsentRequiredForContract(false);
        DevourVpnService service = new DevourVpnService();
        DevourVpnServiceContract.markStopped(service);
        Context.binderForContract = endpoint(service);
        DevourAndroidPlatformRuntime.networkForContract = new Network();
        byte[] hash = new byte[32]; hash[0] = 33;
        byte[] entry = new byte[32]; entry[0] = 44;
        byte[] encoded = versionedPlan(hash, entry, signedPayload());
        try {
            Context ui = new Context();
            byte[] response = DevourVpnServiceContract.requestPreparedPlan(ui, encoded);
            expect(response != null && response[9] == DevourVpnServiceContract.STATE_STARTING && allZero(encoded),
                    "v2 plan was not consumed by private Binder");
            Field field = DevourVpnService.class.getDeclaredField("ownedPlan"); field.setAccessible(true);
            DevourVpnPlan plan = (DevourVpnPlan) field.get(service);
            expect(plan != null && plan.entryMetadataAvailable && Arrays.equals(plan.entryDigests[0], entry),
                    "private Binder lost entry metadata");
            byte[] snapshot = DevourVpnServiceContract.queryOwnedSession(ui);
            expect(snapshot != null && snapshot.length == 208 && snapshot[7] == '2'
                    && snapshot[100] == 33 && snapshot[158] == 0 && snapshot[159] == 0,
                    "v2 service observation lost identity or fabricated reserve readiness");
            response = DevourVpnServiceContract.requestOwnedStop(ui, snapshot);
            expect(response != null && response[9] == DevourVpnServiceContract.STATE_READY,
                    "v2 exact owned Stop did not cross Binder");
        } finally {
            service.onDestroy(); Context.binderForContract = null;
            DevourAndroidPlatformRuntime.networkForContract = null; resetConnection();
        }
    }

    private static final class Engine implements DevourRunningPacketEngine {
        boolean closed;
        boolean measured = true;
        @Override public boolean isRunning() { return !closed; }
        @Override public long[] trafficStatistics() { return measured ? new long[] {128, 256} : null; }
        @Override public void close() { closed = true; }
    }

    private static DevourVpnService activeService(Engine engine) throws Exception {
        VpnService.setConsentRequiredForContract(false);
        DevourVpnPreparedStartRegistry.clear();
        DevourVpnService service = new DevourVpnService();
        DevourVpnServiceContract.markStopped(service);
        byte[] result = service.startOwnedPlan(plan());
        expect(result[9] == DevourVpnServiceContract.STATE_STARTING, "plan did not start");
        set(service, "packetEngine", engine);
        set(service, "observedEngine", 1);
        DevourVpnPreparedStartRegistry.clear();
        Method promote = DevourVpnService.class.getDeclaredMethod("promoteToForeground");
        promote.setAccessible(true);
        expect((Boolean) promote.invoke(service), "foreground promotion failed");
        DevourVpnServiceContract.markActiveTunnel();
        return service;
    }

    private static void taskRemovalKeepsEngineAndCounters() throws Exception {
        Engine engine = new Engine();
        DevourVpnService service = activeService(engine);
        service.onTaskRemoved(new Intent());
        byte[] snapshot = service.ownedSessionSnapshot();
        ByteBuffer decoded = ByteBuffer.wrap(snapshot).order(ByteOrder.LITTLE_ENDIAN);
        expect(!engine.closed && !service.isStoppedForContract() && snapshot[17] == 5
                && decoded.getLong(140) == 128 && decoded.getLong(148) == 256 && snapshot[156] == 1,
                "task removal stopped service or lost engine counters");
        service.stopFromOwner(); service.onDestroy();
    }

    private static void staleOwnedStopCannotCloseSuccessor() throws Exception {
        Engine engine = new Engine();
        DevourVpnService service = activeService(engine);
        byte[] snapshot = service.ownedSessionSnapshot();
        snapshot[132] ^= 1;
        byte[] response = service.stopOwnedSession(snapshot);
        expect(!engine.closed && response[8] == DevourVpnServiceContract.STATUS_INVALID_REQUEST,
                "stale epoch closed service successor");
        service.stopFromOwner(); service.onDestroy();
    }

    private static void exactOwnedStopClosesAndReleasesOperationWakeLock() throws Exception {
        Engine engine = new Engine();
        DevourVpnService service = activeService(engine);
        expect(service.getSystemService(PowerManager.class).lastWakeLock == null,
                "foreground service retained a lifetime wake lock");
        Field generation = DevourVpnService.class.getDeclaredField("activationGeneration");
        generation.setAccessible(true);
        Method begin = DevourVpnService.class.getDeclaredMethod("beginOperationLocked", long.class);
        begin.setAccessible(true);
        PowerManager.WakeLock wake = (PowerManager.WakeLock) begin.invoke(service, generation.getLong(service));
        expect(wake != null && wake.isHeld() && wake.timeoutMilliseconds == 60_000L,
                "operation did not acquire a timed wake lock");
        byte[] response = service.stopOwnedSession(service.ownedSessionSnapshot());
        expect(engine.closed && !wake.isHeld() && response[9] == DevourVpnServiceContract.STATE_READY,
                "exact owned Stop did not synchronously release engine/operation ownership");
        service.onDestroy();
    }

    private static void remoteStopCancelsPendingConsentBeforeLateResult() throws Exception {
        resetConnection();
        Context.binderForContract = new Binder() {
            @Override protected boolean onTransact(int code, Parcel input, Parcel reply, int flags) {
                reply.writeNoException();
                byte[] response = DevourVpnServiceContract.unavailableSnapshot(DevourVpnServiceContract.STATUS_NONE);
                response[9] = DevourVpnServiceContract.STATE_CONSENT_REQUIRED;
                reply.writeByteArray(response);
                return true;
            }
        };
        try {
            VpnService.setConsentRequiredForContract(true);
            DevourActivity activity = new DevourActivity();
            DevourVpnServiceContract.markStopped(activity);
            DevourVpnServiceContract.transact(activity, 1);
            DevourVpnServiceContract.transact(activity, 3);
            VpnService.setConsentRequiredForContract(false);
            DevourVpnServiceContract.onConsentActivityResult(activity,
                    DevourVpnServiceContract.CONSENT_REQUEST_CODE, android.app.Activity.RESULT_OK);
            Field state = DevourVpnServiceContract.class.getDeclaredField("state");
            state.setAccessible(true);
            expect(state.getInt(null) == DevourVpnServiceContract.STATE_CONSENT_REQUIRED,
                    "late consent after remote Stop revived cancelled UI generation");
        } finally { Context.binderForContract = null; resetConnection(); }
    }

    private static void unavailableCountersNeverExposeOldTotalsAsLive() throws Exception {
        Engine engine = new Engine();
        DevourVpnService service = activeService(engine);
        service.ownedSessionSnapshot();
        engine.measured = false;
        byte[] snapshot = service.ownedSessionSnapshot();
        expect(snapshot[156] == 0 && snapshot[157] == 0
                && ByteBuffer.wrap(snapshot).order(ByteOrder.LITTLE_ENDIAN).getLong(140) == 0,
                "unavailable engine counters were exposed as live measurements");
        service.stopFromOwner(); service.onDestroy();
    }

    private static void oversizedRenewalResponseIsWiped() throws Exception {
        rejectedRenewalResponseIsWiped(false);
    }

    private static void trailingRenewalResponseIsWiped() throws Exception {
        rejectedRenewalResponseIsWiped(true);
    }

    private static void rejectedRenewalResponseIsWiped(boolean trailing) throws Exception {
        resetConnection();
        Context.binderForContract = new Binder() {
            @Override protected boolean onTransact(int code, Parcel input, Parcel reply, int flags) {
                reply.writeNoException();
                byte[] response = new byte[DevourVpnIpc.RENEWAL_CONTEXT_BYTES + (trailing ? 0 : 1)];
                Arrays.fill(response, (byte) 77);
                reply.writeByteArray(response);
                if (trailing) reply.writeInt(99);
                return true;
            }
        };
        try {
            expect(DevourVpnIpc.renewalRequest(new Context()) == null
                    && Parcel.lastCreatedByteArrayForContract != null
                    && allZero(Parcel.lastCreatedByteArrayForContract),
                    "size/trailing rejection abandoned an allocated renewal reply array");
        } finally {
            Parcel.lastCreatedByteArrayForContract = null;
            Context.binderForContract = null;
            resetConnection();
        }
    }

    private static void allocatedHandoffIsWipedWhenParcelReadThrows() throws Exception {
        byte[] secret = signedPayload();
        Parcel request = request();
        request.writeInt(secret.length);
        request.writeByteArray(secret);
        Parcel reply = Parcel.obtain();
        byte[][] allocated = new byte[1][];
        Parcel.onReadByteArrayForContract = bytes -> {
            allocated[0] = bytes;
            throw new IllegalStateException("synthetic partial Parcel read failure");
        };
        try {
            try {
                endpoint(new DevourVpnService()).transact(2, request, reply, 0);
                throw new AssertionError("partial Parcel read failure was accepted");
            } catch (IllegalStateException expected) {
                expect(allocated[0] != null && allZero(allocated[0]),
                        "Parcel read exception abandoned its allocated handoff clone");
            }
        } finally {
            Parcel.onReadByteArrayForContract = null;
            request.recycle();
            reply.recycle();
        }
    }

    private static void resetConnection() throws Exception {
        Field remote = DevourVpnIpc.class.getDeclaredField("remote");
        remote.setAccessible(true); remote.set(null, null);
        Field binding = DevourVpnIpc.class.getDeclaredField("binding");
        binding.setAccessible(true); binding.setBoolean(null, false);
    }

    private static void set(Object object, String name, Object value) throws Exception {
        Field field = object.getClass().getDeclaredField(name);
        field.setAccessible(true); field.set(object, value);
    }

    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) if (value != 0) return false;
        return true;
    }

    @FunctionalInterface private interface Checked { void run() throws Exception; }
    private static void expectRejected(Checked operation, String message) throws Exception {
        try { operation.run(); } catch (SecurityException expected) { return; }
        throw new AssertionError(message);
    }
    private static void expect(boolean condition, String message) { if (!condition) throw new AssertionError(message); }
}
