package app.devour.client;

import android.content.Context;
import android.content.Intent;
import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.lang.reflect.Method;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class DevourVpnServiceContractTests {
    private DevourVpnServiceContractTests() {
    }

    public static void main(String[] args) throws Exception {
        missingConsentWipesPreparedOwnership();
        invalidPreparedNetworkWipesWithoutStartingAService();
        payloadlessStartRemainsFailClosed();
        stopClearsUnconsumedPreparedOwnership();
        unavailableNativeLibraryClosesTunAndSecrets();
        serviceGateClearsPendingStartBeforeCreatingTun();
        expiredNativeLeasePreventsTunnelCreation();
        exactAlarmCapabilityIsRequiredAndExpiryOwnsCleanup();
        expiryDuringProtectedSetupCannotCreateTunnel();
        terminalAndHighWaterSurviveNativeRestart();
        bootChallengeIsRandomProtectedAndStableWithinBoot();
        terminalFailureSurvivesObservationUntilExplicitStop();
        activeTunnelRejectsDuplicatePreparedStart();
        engineDeathStopsOwnedTunnelAndPublishesFailure();
        consentResultIsObservedWithoutAnotherPrompt();
        controlledEngineFailureReleasesLeaseForNextCandidate();
        expiredFailureDoesNotReleaseLease();
        unexpectedDestructionDoesNotReleaseLease();
        alarmSetupFailureReleasesOnlyTheUnstartedLease();
        staleActivationCannotCreateTunnelAfterStop();
        networkLossBeforeActivationReleasesThePreparedStart();
        networkChangeBeforeTheStartCommandKeepsTheConnection();
        stopOwnsTunBeforeNativeTransfer();
        repeatedQueriesNeverPollSystemConsent();
        pendingConsentRequestsDoNotPollOrReopenDialog();
        activityResumeRefreshesConsentOnce();
        pendingConsentTimeoutStopsWithoutSystemPolling();
        cancelledConsentIgnoresLateActivityResult();
        activityResumeDetectsRevocationOnce();
        consentResultPlatformFailureFailsClosed();
        resumeObservationFailurePreservesServiceOwnership();
        cancelledQueuedConsentNeverOpensDialog();
        oldQueuedConsentCannotLaunchForSuccessor();
        staleConsentDispatchFailureCannotClobberSuccessor();
        System.out.println("34/34 Java Android VpnService contract tests passed");
    }

    private static void cancelledQueuedConsentNeverOpensDialog() {
        DevourActivity activity = new DevourActivity();
        activity.deferUiThreadForContract();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        expect(status(DevourVpnServiceContract.transact(activity, 1)) ==
                        DevourVpnServiceContract.STATUS_CONSENT_PENDING,
                "deferred consent did not become pending");
        DevourVpnServiceContract.transact(activity, 3);
        activity.drainUiThreadForContract();
        byte[] result = DevourVpnServiceContract.transact(activity, 0);
        expect(activity.consentRequestsForContract() == 0 &&
                        status(result) == DevourVpnServiceContract.STATUS_CONSENT_REQUIRED &&
                        (result[9] & 0xff) == DevourVpnServiceContract.STATE_CONSENT_REQUIRED,
                "Stop before UI dispatch still opened the cancelled consent dialog");
    }

    private static void oldQueuedConsentCannotLaunchForSuccessor() {
        DevourActivity activity = new DevourActivity();
        activity.deferUiThreadForContract();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        DevourVpnServiceContract.transact(activity, 1);
        DevourVpnServiceContract.transact(activity, 3);
        DevourVpnServiceContract.transact(activity, 1);
        activity.drainUiThreadForContract();
        expect(activity.consentRequestsForContract() == 1 &&
                        status(DevourVpnServiceContract.transact(activity, 0)) ==
                        DevourVpnServiceContract.STATUS_CONSENT_PENDING,
                "stale queued request launched a second dialog for its successor");
        DevourVpnServiceContract.transact(activity, 3);
    }

    private static void staleConsentDispatchFailureCannotClobberSuccessor() {
        for (boolean active : new boolean[]{false, true}) {
            DevourActivity activity = new DevourActivity();
            activity.deferUiThreadForContract();
            VpnService.setConsentRequiredForContract(true);
            DevourVpnServiceContract.markStopped(activity);
            DevourVpnServiceContract.transact(activity, 1);
            activity.onConsentStartForContract(() -> {
                DevourVpnServiceContract.markStopped(activity);
                DevourVpnServiceContract.markForegroundService();
                if (active) DevourVpnServiceContract.markActiveTunnel();
                throw new IllegalStateException("contract stale dispatch failure");
            });
            activity.drainUiThreadForContract();
            byte[] result = DevourVpnServiceContract.transact(activity, 0);
            expect(status(result) == DevourVpnServiceContract.STATUS_NONE &&
                            (result[9] & 0xff) == (active
                            ? DevourVpnServiceContract.STATE_ACTIVE
                            : DevourVpnServiceContract.STATE_STARTING) &&
                            result[10] == (active ? 15 : 3),
                    "stale consent launch failure erased successor service ownership");
            DevourVpnServiceContract.markStopped(activity);
        }
    }

    private static void consentResultPlatformFailureFailsClosed() {
        DevourActivity activity = new DevourActivity();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        DevourVpnServiceContract.transact(activity, 1);
        try {
            VpnService.prepareFailureForContract = new IllegalStateException("contract platform failure");
            activity.onActivityResult(DevourVpnServiceContract.CONSENT_REQUEST_CODE,
                    android.app.Activity.RESULT_OK, null);
            byte[] result = DevourVpnServiceContract.transact(activity, 0);
            expect(status(result) == DevourVpnServiceContract.STATUS_SYSTEM_FAILURE &&
                            (result[9] & 0xff) == DevourVpnServiceContract.STATE_FAILED &&
                            result[10] == 0 && activity.startForegroundServiceCalls() == 0,
                    "platform consent result exception escaped or retained pending ownership");
        } finally {
            VpnService.prepareFailureForContract = null;
            DevourVpnServiceContract.markStopped(activity);
        }
    }

    private static void resumeObservationFailurePreservesServiceOwnership() {
        DevourActivity activity = new DevourActivity();
        DevourVpnServiceContract.markActiveTunnel();
        try {
            VpnService.prepareFailureForContract = new IllegalStateException("contract platform failure");
            activity.onResume();
            byte[] result = DevourVpnServiceContract.transact(activity, 0);
            expect(status(result) == DevourVpnServiceContract.STATUS_SYSTEM_FAILURE &&
                            (result[9] & 0xff) == DevourVpnServiceContract.STATE_ACTIVE &&
                            result[10] == 15,
                    "failed permission observation erased live service ownership");
        } finally {
            VpnService.prepareFailureForContract = null;
            DevourVpnServiceContract.markStopped(activity);
        }
    }

    private static void repeatedQueriesNeverPollSystemConsent() {
        Context context = new Context();
        VpnService.setConsentRequiredForContract(false);
        DevourVpnServiceContract.markStopped(context);
        VpnService.resetPrepareCallsForContract();
        for (int query = 0; query < 1_000; query++) {
            expect(status(DevourVpnServiceContract.transact(context, 0)) ==
                    DevourVpnServiceContract.STATUS_NONE, "Ready query changed cached consent");
        }
        DevourVpnServiceContract.markActiveTunnel();
        for (int query = 0; query < 1_000; query++) {
            expect((DevourVpnServiceContract.transact(context, 0)[9] & 0xff) ==
                    DevourVpnServiceContract.STATE_ACTIVE, "Active query changed cached state");
        }
        expect(VpnService.prepareCallsForContract() == 0,
                "health/UI observation continuously called VpnService.prepare");
        DevourVpnServiceContract.markStopped(context);
    }

    private static void pendingConsentRequestsDoNotPollOrReopenDialog() {
        DevourActivity activity = new DevourActivity();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        VpnService.resetPrepareCallsForContract();
        for (int request = 0; request < 1_000; request++) {
            expect(status(DevourVpnServiceContract.transact(activity, 1)) ==
                    DevourVpnServiceContract.STATUS_CONSENT_PENDING,
                    "duplicate pending request changed consent state");
            DevourVpnServiceContract.transact(activity, 0);
        }
        expect(VpnService.prepareCallsForContract() == 1 &&
                        activity.consentRequestsForContract() == 1,
                "pending consent was polled or its system dialog was reopened");
        VpnService.setConsentRequiredForContract(false);
        activity.onActivityResult(DevourVpnServiceContract.CONSENT_REQUEST_CODE,
                android.app.Activity.RESULT_OK, null);
        byte[] result = DevourVpnServiceContract.transact(activity, 0);
        expect(status(result) == DevourVpnServiceContract.STATUS_NONE &&
                        (result[9] & 0xff) == DevourVpnServiceContract.STATE_READY &&
                        VpnService.prepareCallsForContract() == 2,
                "real Activity result was not visible to the pending native connect");
    }

    private static void activityResumeRefreshesConsentOnce() {
        DevourActivity activity = new DevourActivity();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        VpnService.setConsentRequiredForContract(false);
        VpnService.resetPrepareCallsForContract();
        activity.onResume();
        for (int query = 0; query < 1_000; query++) {
            expect((DevourVpnServiceContract.transact(activity, 0)[9] & 0xff) ==
                    DevourVpnServiceContract.STATE_READY, "resume did not refresh cached consent");
        }
        expect(VpnService.prepareCallsForContract() == 1 &&
                        activity.consentRequestsForContract() == 0,
                "resume performed more than one consent check or opened a dialog");
    }

    private static void pendingConsentTimeoutStopsWithoutSystemPolling() {
        DevourActivity activity = new DevourActivity();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        DevourVpnServiceContract.transact(activity, 1);
        VpnService.resetPrepareCallsForContract();
        try {
            android.os.SystemClock.contractOffsetMilliseconds = 121_000L;
            expect(status(DevourVpnServiceContract.transact(activity, 0)) ==
                    DevourVpnServiceContract.STATUS_CONSENT_DENIED,
                    "abandoned system consent did not terminate the pending connect");
            activity.onResume();
            expect(status(DevourVpnServiceContract.transact(activity, 0)) ==
                            DevourVpnServiceContract.STATUS_CONSENT_DENIED &&
                            VpnService.prepareCallsForContract() == 0,
                    "expired consent retried or polled the platform");
        } finally {
            android.os.SystemClock.contractOffsetMilliseconds = 0L;
            DevourVpnServiceContract.transact(activity, 3);
        }
    }

    private static void cancelledConsentIgnoresLateActivityResult() {
        DevourActivity activity = new DevourActivity();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        DevourVpnServiceContract.transact(activity, 1);
        DevourVpnServiceContract.transact(activity, 3);
        VpnService.setConsentRequiredForContract(false);
        VpnService.resetPrepareCallsForContract();
        activity.onActivityResult(DevourVpnServiceContract.CONSENT_REQUEST_CODE,
                android.app.Activity.RESULT_OK, null);
        byte[] result = DevourVpnServiceContract.transact(activity, 0);
        expect((result[9] & 0xff) == DevourVpnServiceContract.STATE_CONSENT_REQUIRED &&
                        VpnService.prepareCallsForContract() == 0 &&
                        activity.startForegroundServiceCalls() == 0,
                "late consent result revived a cancelled connection");
        DevourVpnServiceContract.transact(activity, 3);
    }

    private static void activityResumeDetectsRevocationOnce() {
        DevourActivity activity = new DevourActivity();
        VpnService.setConsentRequiredForContract(false);
        DevourVpnServiceContract.markActiveTunnel();
        VpnService.setConsentRequiredForContract(true);
        VpnService.resetPrepareCallsForContract();
        activity.onResume();
        for (int query = 0; query < 1_000; query++) {
            expect((DevourVpnServiceContract.transact(activity, 0)[9] & 0xff) ==
                    DevourVpnServiceContract.STATE_REVOKED,
                    "resume revocation was erased by observation");
        }
        expect(VpnService.prepareCallsForContract() == 1,
                "revocation observation continuously checked system consent");
        DevourVpnServiceContract.markStopped(activity);
    }

    private static void stopOwnsTunBeforeNativeTransfer() throws Exception {
        DevourVpnPreparedStartRegistry.clear();
        expect(DevourVpnPreparedStartRegistry.installOwned(validPayload(), routeToken(), ignored -> new Network()),
                "pre-native ownership fixture failed");
        DevourVpnPreparedStartRegistry.PreparedStart prepared = DevourVpnPreparedStartRegistry.takeStart();
        DevourVpnService service = new DevourVpnService();
        Method establish = DevourVpnService.class.getDeclaredMethod("establishPreparedTunnel",
                DevourPreparedPacketSession.class, DevourMobileProtocolHandoff.Validity.class, long.class);
        establish.setAccessible(true);
        ParcelFileDescriptor tunnel = (ParcelFileDescriptor) establish.invoke(service, prepared.session, null, 0L);
        expect(tunnel != null && !tunnel.isClosed(), "current generation did not establish its prepared TUN");
        service.onStartCommand(new Intent(service, DevourVpnService.class)
                .setAction(DevourVpnService.ACTION_STOP), 0, 1);
        expect(tunnel.isClosed(), "Stop missed a TUN between establish and native descriptor transfer");
        prepared.session.close();
        service.onDestroy();
        DevourVpnServiceContract.markStopped(service);
    }

    private static void staleActivationCannotCreateTunnelAfterStop() throws Exception {
        DevourVpnPreparedStartRegistry.clear();
        ParcelFileDescriptor.resetContractState();
        byte[] payload = validPayload();
        expect(DevourVpnPreparedStartRegistry.installOwned(payload, routeToken(), ignored -> new Network()),
                "stale activation fixture failed");
        DevourVpnService service = new DevourVpnService();
        Method activate = DevourVpnService.class.getDeclaredMethod("activatePreparedTunnel", long.class);
        activate.setAccessible(true);
        expect(!(Boolean) activate.invoke(service, 1L) && ParcelFileDescriptor.lastConstructed() == null,
                "cancelled old activation created a TUN after its generation was stopped");
        expect(DevourVpnPreparedStartRegistry.pendingEngine() != 0,
                "stopped worker consumed the start prepared for its successor");
        service.onDestroy();
        DevourVpnServiceContract.markStopped(service);
        expect(DevourVpnPreparedStartRegistry.pendingEngine() == 0,
                "Stop kept an unconsumed prepared start");
    }

    private static void set(Object target, String name, Object value) throws Exception {
        java.lang.reflect.Field field = DevourVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static Object get(Object target, String name) throws Exception {
        java.lang.reflect.Field field = DevourVpnService.class.getDeclaredField(name);
        field.setAccessible(true);
        return field.get(target);
    }

    private static DevourVpnPlan ownedPlan(Network network) throws Exception {
        byte[] signed = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapWireGuardForRenewal(),
                System.currentTimeMillis() / 1000L, android.os.SystemClock.elapsedRealtime());
        byte[] identity = new byte[32];
        identity[0] = 1;
        DevourVpnPlan plan = DevourVpnPlan.validateOwned(new byte[][] {signed},
                new byte[][] {identity.clone()}, new byte[][] {identity.clone()}, new Network[] {network});
        expect(plan != null, "network loss plan fixture rejected");
        return plan;
    }

    private static void networkChangeBeforeTheStartCommandKeepsTheConnection() throws Exception {
        for (boolean recovering : new boolean[] {false, true}) {
            DevourVpnPreparedStartRegistry.clear();
            VpnService.setConsentRequiredForContract(false);
            DevourVpnService service = new DevourVpnService();
            DevourVpnPlan plan = ownedPlan(new Network());
            set(service, "ownedPlan", plan);
            Thread worker = new Thread();
            if (recovering) set(service, "activationThread", worker);
            else set(service, "awaitingUnderlay", true);
            service.onStartCommand(new Intent(service, DevourVpnService.class)
                    .setAction(DevourVpnService.ACTION_START), 0, 1);
            expect(get(service, "ownedPlan") == plan && !(Boolean) get(service, "terminalStatePublished"),
                    "start command ended a connection whose network had just changed");
            expect((Boolean) get(service, "foreground"),
                    "start command skipped the promotion that Android requires");
            expect(get(service, "activationThread") == (recovering ? worker : null),
                    "start command competed with the recovery worker");
            set(service, "activationThread", null);
            service.stopFromOwner();
            service.onDestroy();
            DevourVpnServiceContract.markStopped(service);
        }
    }

    private static void networkLossBeforeActivationReleasesThePreparedStart() throws Exception {
        DevourVpnPreparedStartRegistry.clear();
        byte[] payload = validPayload();
        expect(DevourVpnPreparedStartRegistry.installOwned(payload, routeToken(), ignored -> new Network()),
                "network loss fixture failed");
        DevourVpnService service = new DevourVpnService();
        Network lost = new Network();
        DevourVpnPlan plan = ownedPlan(lost);
        set(service, "ownedPlan", plan);
        set(service, "currentUnderlay", lost);
        Method loss = DevourVpnService.class.getDeclaredMethod("lostUnderlay", Network.class);
        loss.setAccessible(true);
        loss.invoke(service, lost);
        expect(DevourVpnPreparedStartRegistry.pendingEngine() == 0,
                "lost network kept a prepared start that blocks the recovery start");
        expect(plan.installCurrent(), "recovery on the next network could not prepare its start");
        service.stopFromOwner();
        service.onDestroy();
        DevourVpnServiceContract.markStopped(service);
    }

    private static DevourVpnService serviceWithLease(DevourMobileProtocolHandoff.Validity lease)
            throws Exception {
        DevourVpnService service = new DevourVpnService();
        Method begin = DevourVpnService.class.getDeclaredMethod("beginValidity",
                DevourMobileProtocolHandoff.Validity.class, long.class);
        begin.setAccessible(true);
        expect((Boolean) begin.invoke(service, lease, 0L), "controlled-cleanup lease did not arm");
        return service;
    }

    private static void controlledEngineFailureReleasesLeaseForNextCandidate() throws Exception {
        DevourSecureRecordStore.reset();
        DevourVpnService service = serviceWithLease(currentValidity());
        Method failure = DevourVpnService.class.getDeclaredMethod("failAndStop", int.class, boolean.class);
        failure.setAccessible(true);
        failure.invoke(service, DevourVpnServiceContract.STATUS_SYSTEM_FAILURE, true);
        expect(DevourProfileValidityStore.acquire(service, currentValidity()),
                "clean engine failure poisoned the signed profile for the next candidate");
        service.onDestroy();
        DevourVpnServiceContract.markStopped(service);
    }

    private static void expiredFailureDoesNotReleaseLease() throws Exception {
        DevourSecureRecordStore.reset();
        DevourVpnService service = serviceWithLease(currentValidity());
        try {
            android.os.SystemClock.contractOffsetMilliseconds = 211_000L;
            Method failure = DevourVpnService.class.getDeclaredMethod("failAndStop", int.class, boolean.class);
            failure.setAccessible(true);
            failure.invoke(service, DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED, true);
            android.os.SystemClock.contractOffsetMilliseconds = 0L;
            expect(!DevourProfileValidityStore.acquire(service, currentValidity()),
                    "expired native lease was revived by failure cleanup");
        } finally {
            android.os.SystemClock.contractOffsetMilliseconds = 0L;
            service.onDestroy();
            DevourVpnServiceContract.markStopped(service);
        }
    }

    private static void unexpectedDestructionDoesNotReleaseLease() throws Exception {
        DevourSecureRecordStore.reset();
        DevourVpnService service = serviceWithLease(currentValidity());
        service.onDestroy();
        expect(!DevourProfileValidityStore.acquire(service, currentValidity()),
                "unexpected service destruction renewed an occupied lease");
        DevourVpnServiceContract.markStopped(service);
    }

    private static void alarmSetupFailureReleasesOnlyTheUnstartedLease() throws Exception {
        DevourSecureRecordStore.reset();
        DevourVpnService service = new DevourVpnService();
        Method begin = DevourVpnService.class.getDeclaredMethod("beginValidity",
                DevourMobileProtocolHandoff.Validity.class, long.class);
        begin.setAccessible(true);
        android.app.AlarmManager.onSet = () -> { throw new IllegalStateException("contract alarm failure"); };
        try {
            expect(!(Boolean) begin.invoke(service, currentValidity(), 0L),
                    "failing alarm setup was accepted");
            expect(DevourProfileValidityStore.acquire(service, currentValidity()),
                    "alarm setup failure leaked its acquired but unstarted lease");
        } finally {
            android.app.AlarmManager.onSet = null;
            service.onDestroy();
            DevourVpnServiceContract.markStopped(service);
        }
    }

    private static void terminalFailureSurvivesObservationUntilExplicitStop() {
        Context context = new Context();
        VpnService.setConsentRequiredForContract(false);
        DevourVpnServiceContract.markFailed(DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED, true);
        expect(status(DevourVpnServiceContract.transact(context, 0)) ==
                DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED,
                "query erased the terminal native failure before failover observed it");
        DevourVpnServiceContract.transact(context, 3);
        expect(status(DevourVpnServiceContract.transact(context, 0)) == DevourVpnServiceContract.STATUS_NONE,
                "explicit Stop did not reset a terminal failure");
    }

    private static void activeTunnelRejectsDuplicatePreparedStart() {
        Context context = new Context();
        DevourVpnServiceContract.markActiveTunnel();
        byte[] payload = validPayload();
        byte[] token = routeToken();
        byte[] result = DevourVpnServiceContract.requestPreparedStart(context, payload, token);
        expect(status(result) == DevourVpnServiceContract.STATUS_INVALID_REQUEST &&
                (result[9] & 0xff) == DevourVpnServiceContract.STATE_ACTIVE && allZero(payload) && allZero(token) &&
                context.startForegroundServiceCalls() == 0,
                "prepared retry clobbered Active or launched a second engine");
        DevourVpnServiceContract.markStopped(context);
    }

    private static void engineDeathStopsOwnedTunnelAndPublishesFailure() throws Exception {
        DevourVpnService service = new DevourVpnService();
        int[] closeCalls = {0};
        DevourRunningPacketEngine deadEngine = new DevourRunningPacketEngine() {
            @Override public boolean isRunning() { return false; }
            @Override public void close() { closeCalls[0]++; }
        };
        Field engine = DevourVpnService.class.getDeclaredField("packetEngine");
        engine.setAccessible(true);
        engine.set(service, deadEngine);
        ParcelFileDescriptor owned = new ParcelFileDescriptor(902);
        Field tunnel = DevourVpnService.class.getDeclaredField("ownedTunnel");
        tunnel.setAccessible(true);
        tunnel.set(service, owned);
        DevourVpnServiceContract.markActiveTunnel();
        Method check = DevourVpnService.class.getDeclaredMethod("checkPacketEngine", long.class);
        check.setAccessible(true);
        check.invoke(service, 0L);
        expect(closeCalls[0] == 1 && owned.isClosed() && service.isStoppedForContract() &&
                status(DevourVpnServiceContract.transact(service, 0)) == DevourVpnServiceContract.STATUS_SYSTEM_FAILURE,
                "engine death leaked ownership or remained Active");
        service.onDestroy();
        DevourVpnServiceContract.markStopped(service);
    }

    private static void consentResultIsObservedWithoutAnotherPrompt() {
        android.app.Activity activity = new android.app.Activity();
        VpnService.setConsentRequiredForContract(true);
        DevourVpnServiceContract.markStopped(activity);
        expect(status(DevourVpnServiceContract.transact(activity, 1)) ==
                DevourVpnServiceContract.STATUS_CONSENT_PENDING, "consent prompt did not become pending");
        DevourVpnServiceContract.onConsentActivityResult(activity,
                DevourVpnServiceContract.CONSENT_REQUEST_CODE, 0);
        expect(status(DevourVpnServiceContract.transact(activity, 0)) ==
                DevourVpnServiceContract.STATUS_CONSENT_DENIED, "query swallowed consent denial");
        DevourVpnServiceContract.transact(activity, 3);
        DevourVpnServiceContract.transact(activity, 1);
        VpnService.setConsentRequiredForContract(false);
        DevourVpnServiceContract.onConsentActivityResult(activity,
                DevourVpnServiceContract.CONSENT_REQUEST_CODE, android.app.Activity.RESULT_OK);
        expect(status(DevourVpnServiceContract.transact(activity, 0)) == DevourVpnServiceContract.STATUS_NONE,
                "consent acceptance was not Ready");
    }

    private static void bootChallengeIsRandomProtectedAndStableWithinBoot() throws Exception {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        byte[] first = DevourProfileValidityStore.bootIdentity(context, 100L);
        expect(first != null && first.length == 32 && !allZero(first), "protected boot challenge unavailable");
        Field cached = DevourProfileValidityStore.class.getDeclaredField("cachedBootIdentity");
        cached.setAccessible(true);
        cached.set(null, null);
        byte[] reopened = DevourProfileValidityStore.bootIdentity(context, 100L);
        expect(Arrays.equals(first, reopened), "app restart rotated current boot challenge");
        byte[] successor = DevourProfileValidityStore.bootIdentity(context, 101L);
        expect(successor != null && !Arrays.equals(first, successor), "new OS boot reused challenge");
        cached.set(null, null);
        expect(DevourProfileValidityStore.bootIdentity(context, 100L) == null,
                "boot-count rollback revived old protected challenge");
    }

    private static DevourMobileProtocolHandoff.Validity leaseForVersion(int version) {
        byte[] payload = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapXrayReality());
        payload[240] = (byte) version;
        DevourMobileProtocolHandoff handoff = DevourMobileProtocolHandoff.parseOwned(payload);
        DevourMobileProtocolHandoff.Validity result = handoff.validity();
        handoff.close();
        return result;
    }

    private static void terminalAndHighWaterSurviveNativeRestart() {
        DevourSecureRecordStore.reset();
        Context context = new Context();
        DevourMobileProtocolHandoff.Validity original = leaseForVersion(7);
        expect(DevourProfileValidityStore.acquire(context, original), "native durable lease was not armed");
        expect(!DevourProfileValidityStore.acquire(context, leaseForVersion(7)),
                "process restart replayed an occupied or terminal native tuple");
        expect(DevourProfileValidityStore.acquire(context, leaseForVersion(8)),
                "fresh higher version did not replace crashed lease");
        expect(!DevourProfileValidityStore.release(context, original),
                "old tunnel stop cleared newer lease marker");
        DevourMobileProtocolHandoff.Validity successor = leaseForVersion(8);
        String boot = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        expect(successor.permits(1090L, 95000L, boot, false) &&
                DevourProfileValidityStore.release(context, successor), "clean stop did not retain highwater");
        expect(!DevourProfileValidityStore.acquire(context, leaseForVersion(8)),
                "wall rollback after clean stop revived old clock state");
        successor = leaseForVersion(8);
        expect(successor.permits(1090L, 95000L, boot, true) &&
                DevourProfileValidityStore.acquire(context, successor),
                "clean offline reconnect with valid clock was rejected");
        expect(DevourProfileValidityStore.invalidate(context, successor) &&
                !DevourProfileValidityStore.release(context, successor) &&
                !DevourProfileValidityStore.acquire(context, leaseForVersion(8)),
                "terminal native invalidation vanished on restart");
    }

    private static void expiredNativeLeasePreventsTunnelCreation() throws Exception {
        DevourVpnPreparedStartRegistry.clear();
        ParcelFileDescriptor.resetContractState();
        byte[] payload = DevourProtocolHandoffTestFixture.withValidity(validPayload());
        expect(DevourVpnPreparedStartRegistry.installOwned(payload, routeToken(), ignored -> new Network()),
                "expired-start fixture preparation failed");
        DevourVpnService service = new DevourVpnService();
        Method activate = DevourVpnService.class.getDeclaredMethod("activatePreparedTunnel", long.class);
        activate.setAccessible(true);
        expect(!(Boolean) activate.invoke(service, 0L) && ParcelFileDescriptor.lastConstructed() == null,
                "expired native handoff created a TUN");
        expect(DevourVpnPreparedStartRegistry.takeStart() == null && allZero(payload),
                "expired native handoff retained replayable secrets");
    }

    private static DevourMobileProtocolHandoff.Validity currentValidity() {
        DevourMobileProtocolHandoff handoff = DevourMobileProtocolHandoff.parseOwned(DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapXrayReality(),
                System.currentTimeMillis() / 1000L, android.os.SystemClock.elapsedRealtime()));
        DevourMobileProtocolHandoff.Validity validity = handoff.validity();
        handoff.close();
        return validity;
    }

    private static void exactAlarmCapabilityIsRequiredAndExpiryOwnsCleanup() throws Exception {
        DevourSecureRecordStore.reset();
        Method begin = DevourVpnService.class.getDeclaredMethod("beginValidity",
                DevourMobileProtocolHandoff.Validity.class, long.class);
        begin.setAccessible(true);
        DevourVpnService service = new DevourVpnService();
        android.app.AlarmManager.permitted = false;
        expect(!(Boolean) begin.invoke(service, currentValidity(), 0L),
                "schema2 started without exact alarm capability");
        Field failure = DevourVpnService.class.getDeclaredField("activationFailure");
        failure.setAccessible(true);
        expect(failure.getInt(service) == DevourVpnServiceContract.STATUS_DEADLINE_ENFORCEMENT_UNAVAILABLE,
                "missing alarm capability lost actionable failure code");
        android.app.AlarmManager.permitted = true;
        android.app.AlarmManager.cancelCalls = 0;
        DevourMobileProtocolHandoff.Validity lease = currentValidity();
        expect((Boolean) begin.invoke(service, lease, 0L) &&
                android.app.AlarmManager.lastTrigger == lease.deadlineElapsedMilliseconds(),
                "native continuation hard stop was not armed");
        ParcelFileDescriptor owned = new ParcelFileDescriptor(901);
        Field tunnel = DevourVpnService.class.getDeclaredField("ownedTunnel");
        tunnel.setAccessible(true);
        tunnel.set(service, owned);
        service.onStartCommand(new Intent(service, DevourVpnService.class)
                .setAction("app.devour.client.action.EXPIRE.1"), 0, 1);
        expect(!owned.isClosed(), "stale generation alarm stopped current tunnel");
        service.onStartCommand(new Intent(service, DevourVpnService.class)
                .setAction("app.devour.client.action.EXPIRE.0"), 0, 2);
        expect(owned.isClosed() && service.isStoppedForContract() &&
                android.app.AlarmManager.cancelCalls == 1,
                "native expiry did not close tunnel and cancel watchdog");
    }

    private static void expiryDuringProtectedSetupCannotCreateTunnel() throws Exception {
        DevourSecureRecordStore.reset();
        DevourVpnPreparedStartRegistry.clear();
        ParcelFileDescriptor.resetContractState();
        byte[] payload = DevourProtocolHandoffTestFixture.withValidity(validPayload(),
                System.currentTimeMillis() / 1000L, android.os.SystemClock.elapsedRealtime());
        expect(DevourVpnPreparedStartRegistry.installOwned(payload, routeToken(), ignored -> new Network()),
                "setup-expiry fixture failed");
        DevourVpnService service = new DevourVpnService();
        Method activate = DevourVpnService.class.getDeclaredMethod("activatePreparedTunnel", long.class);
        activate.setAccessible(true);
        android.app.AlarmManager.onSet = () -> android.os.SystemClock.contractOffsetMilliseconds = 101000L;
        try {
            expect(!(Boolean) activate.invoke(service, 0L) && ParcelFileDescriptor.lastConstructed() == null,
                    "expiry during durable/alarm setup escaped pre-TUN gate");
        } finally {
            service.onDestroy();
            android.app.AlarmManager.onSet = null;
            android.os.SystemClock.contractOffsetMilliseconds = 0L;
        }
    }

    private static void missingConsentWipesPreparedOwnership() {
        Context context = new Context();
        VpnService.setConsentRequiredForContract(true);
        byte[] payload = validPayload();
        byte[] token = routeToken();

        byte[] response = DevourVpnServiceContract.requestPreparedStart(
                context,
                payload,
                token);
        expect(status(response)
                        == DevourVpnServiceContract.STATUS_CONSENT_REQUIRED
                        && allZero(payload) && allZero(token),
                "missing consent retained prepared ownership");
        expect(context.startForegroundServiceCalls() == 0
                        && context.startServiceCalls() == 0,
                "service started without platform consent");
    }

    private static void invalidPreparedNetworkWipesWithoutStartingAService() {
        Context context = new Context();
        VpnService.setConsentRequiredForContract(false);
        byte[] payload = validPayload();
        byte[] token = routeToken();

        byte[] response = DevourVpnServiceContract.requestPreparedStart(
                context,
                payload,
                token);
        expect(status(response)
                        == DevourVpnServiceContract.STATUS_INVALID_REQUEST
                        && allZero(payload) && allZero(token),
                "invalid prepared network retained ownership");
        expect(context.startForegroundServiceCalls() == 0
                        && context.startServiceCalls() == 0,
                "invalid prepared network started the service");
    }

    private static void payloadlessStartRemainsFailClosed() {
        Context context = new Context();
        VpnService.setConsentRequiredForContract(false);

        byte[] response = DevourVpnServiceContract.transact(context, 2);
        expect(status(response)
                        == DevourVpnServiceContract.STATUS_ENGINE_UNAVAILABLE,
                "payload-less RBVS start did not fail closed");
        expect(context.startForegroundServiceCalls() == 0
                        && context.startServiceCalls() == 0,
                "payload-less RBVS start launched a service");
    }

    private static void stopClearsUnconsumedPreparedOwnership() {
        DevourVpnPreparedStartRegistry.clear();
        byte[] payload = validPayload();
        byte[] token = routeToken();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        payload,
                        token,
                        ignored -> new Network()),
                "stop cleanup setup failed");
        DevourVpnServiceContract.transact(new Context(), 3);
        expect(allZero(payload)
                        && DevourVpnPreparedStartRegistry.take() == null,
                "stop retained an unconsumed prepared start");
    }

    private static void unavailableNativeLibraryClosesTunAndSecrets()
            throws Exception {
        DevourVpnPreparedStartRegistry.clear();
        ParcelFileDescriptor.resetContractState();
        byte[] payload = validPayload();
        byte[] token = routeToken();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        payload,
                        token,
                        ignored -> new Network()),
                "native-library cleanup setup failed");
        DevourVpnService service = new DevourVpnService();
        Method activate = DevourVpnService.class.getDeclaredMethod(
                "activatePreparedTunnel", long.class);
        activate.setAccessible(true);
        boolean activated = (Boolean) activate.invoke(service, 0L);

        ParcelFileDescriptor tunnel = ParcelFileDescriptor.lastConstructed();
        expect(!activated && tunnel != null && tunnel.isClosed()
                        && allZero(payload),
                "missing JNI library leaked TUN or secret ownership");
    }

    private static void serviceGateClearsPendingStartBeforeCreatingTun() {
        DevourVpnPreparedStartRegistry.clear();
        ParcelFileDescriptor.resetContractState();
        VpnService.setConsentRequiredForContract(false);
        byte[] payload = validPayload();
        byte[] token = routeToken();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        payload,
                        token,
                        ignored -> new Network()),
                "service-gate cleanup setup failed");
        DevourVpnService service = new DevourVpnService();
        Intent start = new Intent(service, DevourVpnService.class)
                .setAction(DevourVpnService.ACTION_START);

        int result = service.onStartCommand(start, 0, 1);
        expect(result == android.app.Service.START_NOT_STICKY
                        && service.isStoppedForContract()
                        && !service.isForegroundForContract()
                        && ParcelFileDescriptor.lastConstructed() == null
                        && allZero(payload),
                "service engine gate leaked foreground/TUN/secret ownership");
    }

    private static int status(byte[] response) {
        expect(response != null && response.length == 20,
                "invalid RBVS response envelope");
        return response[8] & 0xff;
    }

    private static byte[] routeToken() {
        byte[] token = new byte[16];
        Arrays.fill(token, (byte) 0x5a);
        return token;
    }

    private static byte[] validPayload() {
        byte[] payload = new byte[209];
        byte[] magic = "RBMH0001".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, payload, 0, magic.length);
        writeUnsignedShort(payload, 8, payload.length);
        payload[10] = 2;
        payload[11] = 1;
        writeUnsignedShort(payload, 12, 51820);
        writeUnsignedShort(payload, 14, 1280);
        writeUnsignedShort(payload, 16, 51820);
        writeUnsignedShort(payload, 18, 25);
        payload[20] = 1;
        payload[21] = 1;
        payload[22] = 2;
        payload[23] = 4;
        Arrays.fill(payload, 26, 58, (byte) 0x11);
        Arrays.fill(payload, 58, 90, (byte) 0x22);
        Arrays.fill(payload, 90, 122, (byte) 0x33);
        payload[122] = (byte) 198;
        payload[123] = 51;
        payload[124] = 100;
        payload[125] = 10;

        int offset = 138;
        payload[offset] = 4;
        payload[offset + 1] = 24;
        payload[offset + 2] = 10;
        payload[offset + 5] = 2;
        offset += 18;
        payload[offset] = 4;
        payload[offset + 1] = 1;
        payload[offset + 2] = 1;
        payload[offset + 3] = 1;
        payload[offset + 4] = 1;
        offset += 17;
        payload[offset] = 4;
        offset += 18;
        payload[offset] = 6;
        return DevourProtocolHandoffTestFixture.wrapWireGuard(payload);
    }

    private static void writeUnsignedShort(
            byte[] payload,
            int offset,
            int value) {
        payload[offset] = (byte) (value & 0xff);
        payload[offset + 1] = (byte) ((value >>> 8) & 0xff);
    }

    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
