package app.devour.client;

import android.app.Activity;
import android.content.Context;
import android.content.Intent;
import android.net.VpnService;
import android.net.Network;
import android.os.Build;
import android.os.SystemClock;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;

/**
 * Process-local coordinator for the native RBVS0001 service protocol. It does
 * logs only numeric state/error/generation, never intent data, exception text
 * or profile identity.
 */
public final class DevourVpnServiceContract {
    private static final Object LOCK = new Object();

    private static final byte[] MAGIC =
            "RBVS0001".getBytes(StandardCharsets.US_ASCII);
    private static final int RESPONSE_SIZE = 20;

    private static final int OP_QUERY = 0;
    private static final int OP_REQUEST_CONSENT = 1;
    private static final int OP_START = 2;
    private static final int OP_STOP = 3;

    static final int STATUS_NONE = 0;
    static final int STATUS_CONSENT_REQUIRED = 1;
    static final int STATUS_CONSENT_PENDING = 2;
    static final int STATUS_CONSENT_DENIED = 3;
    static final int STATUS_ACTIVITY_UNAVAILABLE = 4;
    static final int STATUS_ENGINE_UNAVAILABLE = 5;
    static final int STATUS_SERVICE_UNAVAILABLE = 6;
    static final int STATUS_INVALID_REQUEST = 7;
    static final int STATUS_SYSTEM_FAILURE = 8;
    static final int STATUS_DEADLINE_ENFORCEMENT_UNAVAILABLE = 9;
    static final int STATUS_PROFILE_VALIDITY_REJECTED = 10;

    static final int STATE_UNAVAILABLE = 0;
    static final int STATE_CONSENT_REQUIRED = 1;
    static final int STATE_CONSENT_PENDING = 2;
    static final int STATE_READY = 3;
    static final int STATE_STARTING = 4;
    static final int STATE_ACTIVE = 5;
    static final int STATE_STOPPING = 6;
    static final int STATE_REVOKED = 7;
    static final int STATE_FAILED = 8;

    private static final int FLAG_CONSENT_PREPARED = 1 << 0;
    private static final int FLAG_FOREGROUND_SERVICE = 1 << 1;
    private static final int FLAG_TUN_OWNED = 1 << 2;
    private static final int FLAG_PACKET_ENGINE_RUNNING = 1 << 3;

    static final int CONSENT_REQUEST_CODE = 0x52B0;
    private static final long CONSENT_TIMEOUT_MILLISECONDS = 120_000L;

    private static int status = STATUS_SERVICE_UNAVAILABLE;
    private static int state = STATE_UNAVAILABLE;
    private static boolean consentPrepared;
    private static boolean foregroundService;
    private static boolean tunOwned;
    private static boolean packetEngineRunning;
    private static long generation;
    private static long consentRequestedAt;

    private DevourVpnServiceContract() {
    }

    public static byte[] transact(Context context, int operation) {
        if (context == null) {
            synchronized (LOCK) {
                publishLocked(
                        STATUS_SERVICE_UNAVAILABLE,
                        STATE_UNAVAILABLE,
                        false,
                        false,
                        false,
                        false);
                return encodeLocked();
            }
        }

        if (!(context instanceof DevourVpnService)) {
            if (operation == OP_STOP) {
                synchronized (LOCK) {
                    // Cancel the UI consent generation before IPC. A remote
                    // Stop reply must not leave a live local pending marker
                    // which could accept a late Activity RESULT_OK.
                    if (state == STATE_CONSENT_PENDING) publishPreparationLocked(context);
                    consentRequestedAt = 0L;
                }
                byte[] stopped = DevourVpnIpc.stop(context);
                synchronized (LOCK) {
                    if (stopped != null) return stopped;
                }
            } else if (operation == OP_QUERY || operation == OP_REQUEST_CONSENT || operation == OP_START) {
                byte[] remote = DevourVpnIpc.query(context);
                if (remote != null && remote.length == RESPONSE_SIZE) {
                    int remoteState = remote[9] & 0xff;
                    synchronized (LOCK) {
                        if (remoteState == STATE_STARTING || remoteState == STATE_ACTIVE
                                || remoteState == STATE_STOPPING || remoteState == STATE_FAILED
                                || remoteState == STATE_REVOKED) return remote;
                    }
                }
            }
        }

        try {
            switch (operation) {
                case OP_QUERY:
                    return query(context);
                case OP_REQUEST_CONSENT:
                    return requestConsent(context);
                case OP_START:
                    return requestStart(context);
                case OP_STOP:
                    return requestStop(context);
                default:
                    synchronized (LOCK) {
                        publishLocked(
                                STATUS_INVALID_REQUEST,
                                state,
                                consentPrepared,
                                foregroundService,
                                tunOwned,
                                packetEngineRunning);
                        return encodeLocked();
                    }
            }
        } catch (RuntimeException error) {
            synchronized (LOCK) {
                publishLocked(
                        STATUS_SYSTEM_FAILURE,
                        state,
                        consentPrepared,
                        foregroundService,
                        tunOwned,
                        packetEngineRunning);
                return encodeLocked();
            }
        }
    }

    /**
     * Transfers owned RBPH0001 and route-capability bytes to the process-local
     * service registry, then starts the service without secret Intent extras.
     * Both arrays are consumed or wiped on every return path.
     */
    public static synchronized byte[] requestPreparedStart(
            Context context,
            byte[] ownedHandoff,
            byte[] ownedRouteToken) {
        if (context != null && !(context instanceof DevourVpnService)) {
            synchronized (LOCK) {
                refreshPreparationLocked(context);
                if (!consentPrepared || busyLocked()) {
                    DevourVpnPreparedStartRegistry.wipe(ownedHandoff);
                    DevourVpnPreparedStartRegistry.wipe(ownedRouteToken);
                    if (busyLocked()) publishLocked(STATUS_INVALID_REQUEST, state, consentPrepared,
                            foregroundService, tunOwned, packetEngineRunning);
                    return encodeLocked();
                }
            }
            byte[] result = DevourVpnIpc.start(context, ownedHandoff, ownedRouteToken);
            return result != null ? result : unavailableSnapshot(STATUS_INVALID_REQUEST);
        }
        return requestPreparedStartLocal(context, ownedHandoff, ownedRouteToken,
                DevourAndroidPlatformRuntime::consumePreparedNetwork);
    }

    static byte[] requestTransferredStart(DevourVpnService service, byte[] ownedHandoff, Network network) {
        byte[] token = new byte[16];
        token[0] = 1;
        return requestPreparedStartLocal(service, ownedHandoff, token, ignored -> network);
    }

    public static byte[] requestPreparedPlan(Context context, byte[] ownedPlan) {
        if (context == null) {
            DevourVpnPreparedStartRegistry.wipe(ownedPlan);
            return unavailableSnapshot(STATUS_SERVICE_UNAVAILABLE);
        }
        byte[] response = DevourVpnIpc.startPlan(context, ownedPlan);
        return response != null ? response : unavailableSnapshot(STATUS_INVALID_REQUEST);
    }

    public static byte[] queryOwnedSession(Context context) {
        return context instanceof DevourVpnService
                ? ((DevourVpnService) context).ownedSessionSnapshot() : DevourVpnIpc.snapshot(context);
    }

    public static byte[] clearUserStop(Context context, byte[] expected) {
        if (expected == null || expected.length != Long.BYTES) return unavailableSnapshot(STATUS_INVALID_REQUEST);
        long epoch = ByteBuffer.wrap(expected).order(ByteOrder.LITTLE_ENDIAN).getLong();
        byte[] response = DevourVpnIpc.clearUserStop(context, epoch);
        return response != null ? response : unavailableSnapshot(STATUS_SERVICE_UNAVAILABLE);
    }

    public static byte[] requestOwnedStop(Context context, byte[] expectedSnapshot) {
        byte[] response = context instanceof DevourVpnService
                ? ((DevourVpnService) context).stopOwnedSession(expectedSnapshot)
                : DevourVpnIpc.stopOwned(context, expectedSnapshot);
        return response != null ? response : unavailableSnapshot(STATUS_SERVICE_UNAVAILABLE);
    }

    public static long[] trafficSnapshot(Context context) {
        byte[] bytes = queryOwnedSession(context);
        if (bytes == null || bytes.length != 164 || bytes[156] == 0) return null;
        ByteBuffer snapshot = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        return new long[] { snapshot.getLong(140), snapshot.getLong(148), snapshot.getLong(132) };
    }

    static byte[] unavailableSnapshot(int failure) {
        ByteBuffer response = ByteBuffer.allocate(RESPONSE_SIZE).order(ByteOrder.LITTLE_ENDIAN);
        response.put(MAGIC).put((byte) failure).put((byte) STATE_UNAVAILABLE);
        return response.array();
    }

    private static synchronized byte[] requestPreparedStartLocal(
            Context context, byte[] ownedHandoff, byte[] ownedRouteToken,
            DevourPreparedPacketSession.PreparedNetworkConsumer consumer) {
        boolean registryOwnsSession = false;
        if (context == null) {
            DevourVpnPreparedStartRegistry.wipe(ownedHandoff);
            DevourVpnPreparedStartRegistry.wipe(ownedRouteToken);
            synchronized (LOCK) {
                publishLocked(
                        STATUS_SERVICE_UNAVAILABLE,
                        STATE_UNAVAILABLE,
                        false,
                        false,
                        false,
                        false);
                return encodeLocked();
            }
        }

        try {
            synchronized (LOCK) {
                refreshPreparationLocked(context);
                if (!consentPrepared) {
                    DevourVpnPreparedStartRegistry.wipe(ownedHandoff);
                    DevourVpnPreparedStartRegistry.wipe(ownedRouteToken);
                    return encodeLocked();
                }
                if (state == STATE_STARTING || state == STATE_ACTIVE
                        || state == STATE_STOPPING) {
                    DevourVpnPreparedStartRegistry.wipe(ownedHandoff);
                    DevourVpnPreparedStartRegistry.wipe(ownedRouteToken);
                    publishLocked(
                            STATUS_INVALID_REQUEST,
                            state,
                            true,
                            foregroundService,
                            tunOwned,
                            packetEngineRunning);
                    return encodeLocked();
                }
            }

            if (!DevourVpnPreparedStartRegistry.installOwned(
                    ownedHandoff,
                    ownedRouteToken, consumer)) {
                synchronized (LOCK) {
                    publishLocked(
                            STATUS_INVALID_REQUEST,
                            STATE_READY,
                            true,
                            false,
                            false,
                            false);
                    return encodeLocked();
                }
            }
            registryOwnsSession = true;

            int selectedEngine =
                    DevourVpnPreparedStartRegistry.pendingEngine();
            if (!DevourNativePacketEngine.isAvailable(selectedEngine)) {
                DevourVpnPreparedStartRegistry.clear();
                registryOwnsSession = false;
                synchronized (LOCK) {
                    publishLocked(
                            STATUS_ENGINE_UNAVAILABLE,
                            STATE_READY,
                            true,
                            false,
                            false,
                            false);
                    return encodeLocked();
                }
            }

            Intent serviceIntent = new Intent(
                    context,
                    DevourVpnService.class);
            serviceIntent.setAction(DevourVpnService.ACTION_START);
            synchronized (LOCK) {
                // Publish before dispatch: a service callback may run before
                // startForegroundService returns. Never overwrite its terminal
                // result or Active acknowledgement with Starting afterward.
                publishLocked(
                        STATUS_NONE, STATE_STARTING, true, false, false, false);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(serviceIntent);
            } else {
                context.startService(serviceIntent);
            }
            synchronized (LOCK) {
                return encodeLocked();
            }
        } catch (RuntimeException error) {
            if (registryOwnsSession) {
                DevourVpnPreparedStartRegistry.clear();
            } else {
                DevourVpnPreparedStartRegistry.wipe(ownedHandoff);
                DevourVpnPreparedStartRegistry.wipe(ownedRouteToken);
            }
            synchronized (LOCK) {
                publishLocked(
                        STATUS_SYSTEM_FAILURE,
                        STATE_FAILED,
                        consentPrepared,
                        false,
                        false,
                        false);
                return encodeLocked();
            }
        }
    }

    static void onConsentActivityResult(
            Activity activity,
            int requestCode,
            int resultCode) {
        if (activity == null || requestCode != CONSENT_REQUEST_CODE) {
            return;
        }

        synchronized (LOCK) {
            // Stop may have cancelled the user's request while the Android
            // dialog was visible. A late result must not revive that request.
            if (state != STATE_CONSENT_PENDING) {
                DevourVpnDiagnostics.event(124, 0, status);
                return;
            }
            consentRequestedAt = 0L;
            final boolean granted;
            try {
                granted = resultCode == Activity.RESULT_OK &&
                        VpnService.prepare(activity) == null;
            } catch (RuntimeException error) {
                DevourVpnPreparedStartRegistry.clear();
                DevourVpnDiagnostics.event(123, 0, STATUS_SYSTEM_FAILURE);
                publishLocked(STATUS_SYSTEM_FAILURE, STATE_FAILED,
                        false, false, false, false);
                return;
            }
            if (granted) {
                DevourVpnDiagnostics.event(121, 0, STATUS_NONE);
                publishLocked(
                        STATUS_NONE,
                        STATE_READY,
                        true,
                        false,
                        false,
                        false);
            } else {
                DevourVpnDiagnostics.event(122, 0, STATUS_CONSENT_DENIED);
                DevourVpnPreparedStartRegistry.clear();
                publishLocked(
                        STATUS_CONSENT_DENIED,
                        STATE_CONSENT_REQUIRED,
                        false,
                        false,
                        false,
                        false);
            }
        }
    }

    /** Refresh consent only for an Android lifecycle event, never a query tick. */
    static void onActivityResumed(Activity activity) {
        if (activity == null) return;
        DevourVpnIpc.connect(activity);
        try {
            synchronized (LOCK) {
                // Keep a denial or a terminal service failure visible until an
                // explicit user Start/Stop. A resume is not a retry request.
                if (state == STATE_FAILED || state == STATE_REVOKED ||
                        status == STATUS_CONSENT_DENIED) {
                    return;
                }
                if (expireConsentLocked()) return;
                if (state == STATE_CONSENT_PENDING) return;
                if (busyLocked()) {
                    if (VpnService.prepare(activity) != null) {
                        DevourVpnPreparedStartRegistry.clear();
                        DevourVpnDiagnostics.event(127, 0, STATUS_CONSENT_REQUIRED);
                        publishLocked(STATUS_CONSENT_REQUIRED, STATE_REVOKED,
                                false, false, false, false);
                    }
                } else {
                    publishPreparationLocked(activity);
                }
            }
        } catch (RuntimeException error) {
            synchronized (LOCK) {
                DevourVpnDiagnostics.event(123, 0, STATUS_SYSTEM_FAILURE);
                // Retain actual service ownership if Android's permission
                // observation failed; native failover can then stop it.
                publishLocked(STATUS_SYSTEM_FAILURE, state,
                        consentPrepared, foregroundService, tunOwned, packetEngineRunning);
            }
        }
    }

    static void markForegroundService() {
        synchronized (LOCK) {
            publishLocked(
                    STATUS_NONE,
                    STATE_STARTING,
                    true,
                    true,
                    false,
                    false);
        }
    }

    /** The VPN route remains installed while its encrypted path is replaced. */
    static void markRecoveringTunnel() {
        synchronized (LOCK) {
            publishLocked(STATUS_NONE, STATE_STARTING, true, true, true, false);
        }
    }

    static byte[] dispatchInstalledPlan(DevourVpnService context) {
        synchronized (LOCK) {
            publishLocked(STATUS_NONE, STATE_STARTING, true, false, false, false);
        }
        try {
            Intent intent = new Intent(context, DevourVpnService.class).setAction(DevourVpnService.ACTION_START);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) context.startForegroundService(intent);
            else context.startService(intent);
            return query(context);
        } catch (RuntimeException unavailable) {
            markFailed(STATUS_SYSTEM_FAILURE, true);
            return query(context);
        }
    }

    static void markActiveTunnel() {
        synchronized (LOCK) {
            publishLocked(
                    STATUS_NONE,
                    STATE_ACTIVE,
                    true,
                    true,
                    true,
                    true);
        }
    }

    static void markFailed(int failureStatus, boolean prepared) {
        DevourVpnPreparedStartRegistry.clear();
        synchronized (LOCK) {
            publishLocked(
                    failureStatus,
                    STATE_FAILED,
                    prepared,
                    false,
                    false,
                    false);
        }
    }

    static void markStopped(Context context) {
        DevourVpnPreparedStartRegistry.clear();
        synchronized (LOCK) {
            publishPreparationLocked(context);
        }
    }

    static void markRevoked() {
        DevourVpnPreparedStartRegistry.clear();
        synchronized (LOCK) {
            publishLocked(
                    STATUS_CONSENT_REQUIRED,
                    STATE_REVOKED,
                    false,
                    false,
                    false,
                    false);
        }
    }

    private static byte[] query(Context context) {
        synchronized (LOCK) {
            // Native health/UI observers can query at 20 Hz. VpnService.prepare
            // performs an Android system call and must never run here. Consent
            // is refreshed on explicit Start, activity result and resume;
            // revocation also arrives through VpnService.onRevoke().
            expireConsentLocked();
            return encodeLocked();
        }
    }

    private static byte[] requestConsent(Context context) {
        final Activity activity;
        final Intent consentIntent;
        final long consentGeneration;
        synchronized (LOCK) {
            if (busyLocked()) return encodeLocked();
            if (state == STATE_CONSENT_PENDING) {
                if (!consentExpiredLocked()) return encodeLocked();
                // A successor request must receive a new snapshot generation
                // even if its predecessor expired before dispatch to the UI.
                expireConsentLocked();
            }
            if (!(context instanceof Activity)) {
                DevourVpnDiagnostics.event(123, 0, STATUS_ACTIVITY_UNAVAILABLE);
                publishLocked(
                        STATUS_ACTIVITY_UNAVAILABLE,
                        STATE_CONSENT_REQUIRED,
                        false,
                        false,
                        false,
                        false);
                return encodeLocked();
            }

            activity = (Activity) context;
            consentIntent = VpnService.prepare(activity);
            if (consentIntent == null) {
                DevourVpnDiagnostics.event(121, 0, STATUS_NONE);
                publishLocked(
                        STATUS_NONE,
                        STATE_READY,
                        true,
                        false,
                        false,
                        false);
                return encodeLocked();
            }

            consentRequestedAt = SystemClock.elapsedRealtime();
            DevourVpnDiagnostics.event(120, 0, STATUS_CONSENT_PENDING);
            publishLocked(
                    STATUS_CONSENT_PENDING,
                    STATE_CONSENT_PENDING,
                    false,
                    false,
                    false,
                    false);
            consentGeneration = generation;
        }

        try {
            activity.runOnUiThread(() -> {
                synchronized (LOCK) {
                    if (!currentConsentLocked(consentGeneration)
                            || expireConsentLocked()) return;
                    try {
                        // Serialize the launch with Stop: a cancelled queued
                        // request may neither open a prompt nor publish errors
                        // over a successor service/session.
                        activity.startActivityForResult(
                                consentIntent,
                                CONSENT_REQUEST_CODE);
                    } catch (RuntimeException error) {
                        failConsentDispatchLocked(consentGeneration);
                    }
                }
            });
        } catch (RuntimeException error) {
            synchronized (LOCK) {
                failConsentDispatchLocked(consentGeneration);
            }
        }

        synchronized (LOCK) {
            return encodeLocked();
        }
    }

    private static boolean currentConsentLocked(long consentGeneration) {
        return state == STATE_CONSENT_PENDING &&
                status == STATUS_CONSENT_PENDING && generation == consentGeneration;
    }

    private static void failConsentDispatchLocked(long consentGeneration) {
        if (!currentConsentLocked(consentGeneration)) return;
        consentRequestedAt = 0L;
        DevourVpnDiagnostics.event(123, 0, STATUS_ACTIVITY_UNAVAILABLE);
        publishLocked(STATUS_ACTIVITY_UNAVAILABLE, STATE_CONSENT_REQUIRED,
                false, false, false, false);
    }

    private static byte[] requestStart(Context context) {
        synchronized (LOCK) {
            refreshPreparationLocked(context);
            if (busyLocked()) return encodeLocked();
            if (!consentPrepared) {
                return encodeLocked();
            }
            // The integer-only RBVS operation carries no RBMH0001 handoff or
            // prepared route token. It must remain fail closed even after the
            // reviewed engine is eventually activated.
            publishLocked(
                    STATUS_ENGINE_UNAVAILABLE,
                    STATE_READY,
                    true,
                    false,
                    false,
                    false);
            return encodeLocked();
        }
    }

    private static byte[] requestStop(Context context) {
        DevourVpnPreparedStartRegistry.clear();
        synchronized (LOCK) {
            if (state != STATE_STARTING && state != STATE_ACTIVE &&
                    state != STATE_STOPPING) {
                // Cancel a pending consent request before refreshing the
                // snapshot. Its late Activity result must be ignored.
                consentRequestedAt = 0L;
                refreshPreparationLocked(context);
                return encodeLocked();
            }
            publishLocked(
                    STATUS_NONE,
                    STATE_STOPPING,
                    true,
                    foregroundService,
                    tunOwned,
                    packetEngineRunning);
        }

        Intent serviceIntent = new Intent(context, DevourVpnService.class);
        serviceIntent.setAction(DevourVpnService.ACTION_STOP);
        context.startService(serviceIntent);
        synchronized (LOCK) {
            return encodeLocked();
        }
    }

    private static void refreshPreparationLocked(Context context) {
        if (busyLocked()) return;
        if (state == STATE_CONSENT_PENDING && !consentExpiredLocked()) {
            return;
        }
        publishPreparationLocked(context);
    }

    private static boolean busyLocked() {
        return state == STATE_STARTING || state == STATE_ACTIVE ||
                state == STATE_STOPPING;
    }

    private static void publishPreparationLocked(Context context) {
        consentRequestedAt = 0L;
        if (VpnService.prepare(context) == null) {
            publishLocked(
                    STATUS_NONE,
                    STATE_READY,
                    true,
                    false,
                    false,
                    false);
        } else {
            publishLocked(
                    STATUS_CONSENT_REQUIRED,
                    STATE_CONSENT_REQUIRED,
                    false,
                    false,
                    false,
                    false);
        }
    }

    private static boolean consentExpiredLocked() {
        if (consentRequestedAt <= 0L) {
            return true;
        }
        long now = SystemClock.elapsedRealtime();
        return now < consentRequestedAt ||
                now - consentRequestedAt > CONSENT_TIMEOUT_MILLISECONDS;
    }

    private static boolean expireConsentLocked() {
        if (state != STATE_CONSENT_PENDING || !consentExpiredLocked()) return false;
        consentRequestedAt = 0L;
        DevourVpnPreparedStartRegistry.clear();
        DevourVpnDiagnostics.event(125, 0, STATUS_CONSENT_DENIED);
        publishLocked(STATUS_CONSENT_DENIED, STATE_CONSENT_REQUIRED,
                false, false, false, false);
        return true;
    }

    private static void publishLocked(
            int nextStatus,
            int nextState,
            boolean nextConsentPrepared,
            boolean nextForegroundService,
            boolean nextTunOwned,
            boolean nextPacketEngineRunning) {
        boolean changed = status != nextStatus || state != nextState ||
                consentPrepared != nextConsentPrepared ||
                foregroundService != nextForegroundService ||
                tunOwned != nextTunOwned ||
                packetEngineRunning != nextPacketEngineRunning;
        status = nextStatus;
        state = nextState;
        consentPrepared = nextConsentPrepared;
        foregroundService = nextForegroundService;
        tunOwned = nextTunOwned;
        packetEngineRunning = nextPacketEngineRunning;
        if (changed) {
            generation++;
            DevourVpnDiagnostics.state(state, status, generation);
        }
    }

    private static byte[] encodeLocked() {
        int flags = 0;
        if (consentPrepared) {
            flags |= FLAG_CONSENT_PREPARED;
        }
        if (foregroundService) {
            flags |= FLAG_FOREGROUND_SERVICE;
        }
        if (tunOwned) {
            flags |= FLAG_TUN_OWNED;
        }
        if (packetEngineRunning) {
            flags |= FLAG_PACKET_ENGINE_RUNNING;
        }

        ByteBuffer response = ByteBuffer
                .allocate(RESPONSE_SIZE)
                .order(ByteOrder.LITTLE_ENDIAN);
        response.put(MAGIC);
        response.put((byte) status);
        response.put((byte) state);
        response.put((byte) flags);
        response.put((byte) 0);
        response.putLong(generation);
        return response.array();
    }
}
