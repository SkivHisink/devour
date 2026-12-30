package app.devour.client;

import android.app.Notification;
import android.app.AlarmManager;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Icon;
import android.net.VpnService;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.Build;
import android.os.IBinder;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.SystemClock;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.IntFunction;

/**
 * Single-owner foreground VPN service. A prepared in-process handoff is
 * consumed only after consent and foreground promotion; the TUN is then opened
 * empty, its UDP sockets are protected and bound, and peer keys are applied
 * last. No method logs profile identity, network parameters, or exception text.
 */
public final class DevourVpnService extends VpnService {
    static final String ACTION_START =
            "app.devour.client.action.START";
    static final String ACTION_STOP =
            "app.devour.client.action.STOP";
    private static final String ACTION_EXPIRE = "app.devour.client.action.EXPIRE.";
    private static final String ACTION_RENEW = "app.devour.client.action.RENEW.";

    private static final String NOTIFICATION_CHANNEL =
            "devour_vpn_connection_v1";
    private static final int NOTIFICATION_ID = 0x52B1;
    private static final long OPERATION_WAKE_TIMEOUT_MS = 60_000L;

    private final Object lifecycleLock = new Object();
    private final IntFunction<DevourNativePacketEngine.NativeBridge> nativeBridgeFactory;
    private final DevourTrafficJournal trafficJournal = new DevourTrafficJournal(this);
    private ParcelFileDescriptor ownedTunnel;
    private DevourRunningPacketEngine packetEngine;
    private DevourRunningPacketEngine pendingEngine;
    private DevourTunnelMuxNativeBridge tunnelMux;
    private DevourNativePacketEngine reserveEngine;
    private DevourRunningPacketEngine retiringEngine;
    private Thread retiringThread;
    private Thread reserveThread;
    private ScheduledExecutorService probeMonitor;
    private int reserveIndex = -1;
    private int reserveEngineId;
    private int reserveState;
    private int reserveFlags;
    private int reserveReason = 2;
    private long reserveEgressAt = -1L;
    private long lastPromotionAt = -1L;
    private long nextReserveAttemptAt;
    private int reserveProbeFailures;
    private byte[] failedReserveEntry;
    private long failedReserveRetryAt;
    private long failureEvidenceAt = -1L;
    private boolean rateLimitLogged;
    private boolean recoveringMux;
    private int activeEntryFailures;
    private int activeExitFailures;
    private boolean activeFailureEvidence;
    private boolean exitFailureLogged;
    private long primaryRx, primaryTx, reserveRx, reserveTx;
    private long retiringRx, retiringTx;
    private Thread activationThread;
    private long activationGeneration;
    private boolean foreground;
    private boolean terminalStatePublished;
    private ScheduledExecutorService engineMonitor;
    private PendingIntent expiryIntent;
    private AlarmManager expiryAlarms;
    private long scheduledExpiryAt = Long.MAX_VALUE;
    private DevourMobileProtocolHandoff.Validity activeValidity;
    private boolean validityConnectionStarted;
    private volatile int activationFailure = DevourVpnServiceContract.STATUS_SYSTEM_FAILURE;
    private final DevourVpnIpc privateBinder = new DevourVpnIpc(this);
    private DevourVpnPlan ownedPlan;
    private long sessionEpoch;
    private static final String USER_STOP_EPOCH = "userStopEpoch";
    private long userStopEpoch;
    private long completedRx;
    private long completedTx;
    private long observedRx;
    private long observedTx;
    private boolean countersAvailable;
    private int observedEngine;
    private final LinkedHashSet<PowerManager.WakeLock> operationWakeLocks = new LinkedHashSet<>();
    private BroadcastReceiver powerReceiver;
    private long maintenanceEpoch;
    private ScheduledExecutorService heartbeatMonitor;
    private ConnectivityManager connectivity;
    private ConnectivityManager.NetworkCallback networkCallback;
    private final LinkedHashSet<Network> eligibleUnderlays = new LinkedHashSet<>();
    private Network currentUnderlay;
    private boolean awaitingUnderlay;
    private boolean recoveringUnderlay;
    private ScheduledExecutorService underlayRetry;
    private PowerManager.WakeLock underlayRetryWake;
    private final DevourProfileRenewalSchedule renewalSchedule = new DevourProfileRenewalSchedule();
    private PendingIntent renewalIntent;
    private String renewalAction;
    private String expiryAction;
    private long renewalAt = Long.MAX_VALUE;
    private long renewalSerial;
    private byte[] renewalRequest;
    private PowerManager.WakeLock renewalWake;
    private ScheduledExecutorService renewalTimer;
    private ScheduledExecutorService renewalTimeout;
    private long renewalDeadlineAt = Long.MAX_VALUE;

    public DevourVpnService() {
        this(DevourVpnService::nativeBridgeFor);
    }

    DevourVpnService(IntFunction<DevourNativePacketEngine.NativeBridge> nativeBridgeFactory) {
        this.nativeBridgeFactory = nativeBridgeFactory;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        DevourVpnDiagnostics.initialize(this);
        DevourVpnServiceContract.markStopped(this);
        observeUnderlays();
        powerReceiver = new BroadcastReceiver() {
            @Override public void onReceive(Context context, Intent intent) {
                synchronized (lifecycleLock) {
                    if (!checkValidityLocked()) return;
                    updateMaintenanceLocked();
                    scheduleRenewalLocked();
                }
            }
        };
        IntentFilter filter = new IntentFilter();
        filter.addAction(Intent.ACTION_SCREEN_ON);
        filter.addAction(Intent.ACTION_SCREEN_OFF);
        filter.addAction(Intent.ACTION_TIME_CHANGED);
        filter.addAction(PowerManager.ACTION_DEVICE_IDLE_MODE_CHANGED);
        // These are system-only broadcasts; no exported application commands.
        registerReceiver(powerReceiver, filter);
    }

    private boolean interactiveWorkAllowed() {
        PowerManager power = getSystemService(PowerManager.class);
        return power != null && power.isInteractive() && !power.isDeviceIdleMode();
    }

    private boolean checkValidityLocked() {
        if (activeValidity == null) return true;
        if (activeValidity.permits(System.currentTimeMillis() / 1000L,
                SystemClock.elapsedRealtime(), DevourAndroidPlatformRuntime.profileValidityBootId(this),
                !validityConnectionStarted)) return shortenExpiryLocked();
        failAndStop(DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED, true);
        return false;
    }

    private boolean shortenExpiryLocked() {
        if (activeValidity == null || expiryAlarms == null || expiryIntent == null) return true;
        long deadline = activeValidity.deadlineElapsedMilliseconds();
        if (deadline >= scheduledExpiryAt) return true;
        try {
            expiryAlarms.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, deadline, expiryIntent);
            scheduledExpiryAt = deadline;
            return true;
        } catch (RuntimeException unavailable) {
            failAndStop(DevourVpnServiceContract.STATUS_DEADLINE_ENFORCEMENT_UNAVAILABLE, true);
            return false;
        }
    }

    private void pauseMaintenanceLocked() {
        ++maintenanceEpoch;
        if (engineMonitor != null) { engineMonitor.shutdownNow(); engineMonitor = null; }
        if (probeMonitor != null) { probeMonitor.shutdownNow(); probeMonitor = null; }
        if (heartbeatMonitor != null) { heartbeatMonitor.shutdownNow(); heartbeatMonitor = null; }
    }

    private void updateMaintenanceLocked() {
        if (!interactiveWorkAllowed() || terminalStatePublished || packetEngine == null) {
            pauseMaintenanceLocked();
            if (!recoveringMux) {
                if (reserveThread != null) reserveThread.interrupt();
                reserveThread = null;
                dropReserveLocked();
            }
            return;
        }
        if (engineMonitor != null) return;
        final long generation = activationGeneration;
        final long epoch = ++maintenanceEpoch;
        engineMonitor = daemonScheduler("DevourEngineHealth");
        engineMonitor.scheduleWithFixedDelay(() -> {
            synchronized (lifecycleLock) {
                if (!maintenanceCurrentLocked(generation, epoch) || !checkValidityLocked()) return;
                checkPacketEngine(generation);
            }
        }, 1L, 1L, TimeUnit.SECONDS);
        heartbeatMonitor = daemonScheduler("DevourServiceHeartbeat");
        heartbeatMonitor.scheduleWithFixedDelay(() -> {
            synchronized (lifecycleLock) {
                if (!maintenanceCurrentLocked(generation, epoch)) return;
                sampleTrafficLocked();
                DevourVpnDiagnostics.heartbeat(observedRx, observedTx, sessionEpoch,
                        countersAvailable, observedEngine);
            }
        }, 30L, 30L, TimeUnit.SECONDS);
        if (packetEngine instanceof DevourNativePacketEngine && tunnelMux != null) {
            probeMonitor = daemonScheduler("DevourEgressProbes");
            probeMonitor.scheduleWithFixedDelay(() -> {
                synchronized (lifecycleLock) {
                    if (!maintenanceCurrentLocked(generation, epoch)) return;
                }
                probePaths(generation);
            }, 0L, DevourHotReservePolicy.PROBE_INTERVAL_MS, TimeUnit.MILLISECONDS);
            nextReserveAttemptAt = 0L;
            prepareReserveLocked(generation);
        }
    }

    private boolean maintenanceCurrentLocked(long generation, long epoch) {
        return generation == activationGeneration && epoch == maintenanceEpoch
                && !terminalStatePublished && interactiveWorkAllowed();
    }

    private static ScheduledExecutorService daemonScheduler(String name) {
        return Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, name);
            thread.setDaemon(true);
            return thread;
        });
    }

    private PowerManager.WakeLock beginOperationLocked(long generation) {
        if (generation != activationGeneration || terminalStatePublished) return null;
        PowerManager power = getSystemService(PowerManager.class);
        if (power == null) return null;
        try {
            PowerManager.WakeLock wake = power.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Devour:VpnOperation");
            wake.setReferenceCounted(false);
            wake.acquire(OPERATION_WAKE_TIMEOUT_MS);
            operationWakeLocks.add(wake);
            return wake;
        } catch (RuntimeException unavailable) {
            return null;
        }
    }

    private void endOperationLocked(PowerManager.WakeLock wake) {
        if (wake == null) return;
        operationWakeLocks.remove(wake);
        if (wake.isHeld()) wake.release();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return intent != null && DevourVpnIpc.ACTION_BIND.equals(intent.getAction())
                ? privateBinder : super.onBind(intent);
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // The started foreground service, native engine and signed plan belong
        // to :vpn. Removing the Qt task does not end this explicit connection.
        DevourVpnDiagnostics.event(572, observedEngine, DevourVpnServiceContract.STATUS_NONE);
        super.onTaskRemoved(rootIntent);
    }

    byte[] startOwnedPlan(DevourVpnPlan plan) {
        synchronized (lifecycleLock) {
            if (plan == null) return rejectedStart(DevourVpnServiceContract.STATUS_INVALID_REQUEST);
            if (userStopEpochLocked() != 0L || ownedPlan != null || activationThread != null
                    || packetEngine != null || pendingEngine != null) {
                plan.close();
                return rejectedStart(DevourVpnServiceContract.STATUS_INVALID_REQUEST);
            }
            if (VpnService.prepare(this) != null) {
                plan.close();
                return rejectedStart(DevourVpnServiceContract.STATUS_CONSENT_REQUIRED);
            }
            ownedPlan = plan;
            currentUnderlay = plan.networks[0];
            awaitingUnderlay = false;
            sessionEpoch = new SecureRandom().nextLong() & Long.MAX_VALUE;
            if (sessionEpoch == 0L) sessionEpoch = 1L;
            completedRx = completedTx = observedRx = observedTx = 0L;
            primaryRx = primaryTx = reserveRx = reserveTx = 0L;
            lastPromotionAt = -1L;
            countersAvailable = false;
            if (!plan.installCurrent()) {
                closePlanLocked();
                return rejectedStart(DevourVpnServiceContract.STATUS_INVALID_REQUEST);
            }
            return DevourVpnServiceContract.dispatchInstalledPlan(this);
        }
    }

    private byte[] rejectedStart(int reason) {
        byte[] snapshot = DevourVpnServiceContract.transact(this, 0);
        snapshot[8] = (byte) reason;
        return snapshot;
    }

    byte[] ownedSessionSnapshot() {
        synchronized (lifecycleLock) {
            checkValidityLocked();
            sampleTrafficLocked();
            refreshReserveReadinessLocked();
            ByteBuffer output = ByteBuffer.allocate(208).order(ByteOrder.LITTLE_ENDIAN);
            long stoppedEpoch = userStopEpochLocked();
            byte[] state = DevourVpnServiceContract.transact(this, 0);
            if (stoppedEpoch != 0L) {
                output.put("RBUS0001".getBytes(StandardCharsets.US_ASCII));
                output.put(state).putLong(stoppedEpoch);
                return output.array();
            }
            output.put("RBOS0002".getBytes(StandardCharsets.US_ASCII));
            output.put(state);
            byte[] binding = ownedPlan == null ? new byte[64]
                    : ownedPlan.binding.getBytes(StandardCharsets.US_ASCII);
            output.put(binding);
            output.putLong(ownedPlan == null ? 0L : ownedPlan.manifestVersion);
            output.put(ownedPlan == null ? new byte[32] : ownedPlan.candidateHashes[ownedPlan.index]);
            output.putLong(sessionEpoch);
            output.putLong(countersAvailable ? observedRx : 0L).putLong(countersAvailable ? observedTx : 0L);
            output.put((byte) (countersAvailable ? 1 : 0));
            output.put((byte) (countersAvailable ? observedEngine : 0));
            boolean reopeningCurrent = ownedPlan != null && reserveIndex == ownedPlan.index;
            if (!reopeningCurrent) {
                int reportedReserve = reserveState == 2 && state[9] != DevourVpnServiceContract.STATE_ACTIVE
                        ? 1 : reserveState;
                output.put((byte) reportedReserve).put((byte) reserveFlags).put((byte) reserveReason);
                if (ownedPlan != null && reserveIndex >= 0 && reportedReserve != 0) {
                    output.position(164);
                    output.put(ownedPlan.candidateHashes[reserveIndex]);
                }
            }
            return output.array();
        }
    }

    private long userStopEpochLocked() {
        if (userStopEpoch == 0L)
            userStopEpoch = getSharedPreferences("vpnOwner", MODE_PRIVATE).getLong(USER_STOP_EPOCH, 0L);
        return userStopEpoch;
    }

    byte[] clearUserStop(long expectedEpoch) {
        synchronized (lifecycleLock) {
            if (expectedEpoch <= 0L || expectedEpoch != userStopEpochLocked()
                    || !getSharedPreferences("vpnOwner", MODE_PRIVATE).edit().remove(USER_STOP_EPOCH).commit())
                return rejectedStart(DevourVpnServiceContract.STATUS_INVALID_REQUEST);
            userStopEpoch = 0L;
            return DevourVpnServiceContract.transact(this, 0);
        }
    }

    byte[] stopOwnedSession(byte[] expected) {
        synchronized (lifecycleLock) {
            byte[] current = ownedSessionSnapshot();
            if (expected == null || expected.length != current.length || ownedPlan == null
                    || !Arrays.equals(Arrays.copyOfRange(current, 28, 100),
                            Arrays.copyOfRange(expected, 28, 100))
                    || !Arrays.equals(Arrays.copyOfRange(current, 132, 140),
                            Arrays.copyOfRange(expected, 132, 140))) {
                return rejectedStart(DevourVpnServiceContract.STATUS_INVALID_REQUEST);
            }
            shutdown();
            stopSelf();
            return DevourVpnServiceContract.transact(this, 0);
        }
    }

    void stopFromOwner() { shutdown(); stopSelf(); }

    private void sampleTrafficLocked() {
        if (packetEngine == null) { countersAvailable = false; return; }
        try {
            long[] sample = packetEngine.trafficStatistics();
            countersAvailable = sample != null && sample.length == 2 && sample[0] >= 0L && sample[1] >= 0L;
            if (countersAvailable) {
                primaryRx = Math.max(primaryRx, sample[0]);
                primaryTx = Math.max(primaryTx, sample[1]);
            }
            if (reserveEngine != null) {
                long[] standby = reserveEngine.trafficStatistics();
                boolean available = standby != null && standby.length == 2 && standby[0] >= 0L && standby[1] >= 0L;
                if (available) {
                    reserveRx = Math.max(reserveRx, standby[0]);
                    reserveTx = Math.max(reserveTx, standby[1]);
                }
                countersAvailable &= available;
            }
            if (retiringEngine != null) {
                long[] retiring = retiringEngine.trafficStatistics();
                boolean available = retiring != null && retiring.length == 2 && retiring[0] >= 0L && retiring[1] >= 0L;
                if (available) {
                    retiringRx = Math.max(retiringRx, retiring[0]);
                    retiringTx = Math.max(retiringTx, retiring[1]);
                }
                countersAvailable &= available;
            }
            observedRx = Math.max(observedRx, saturatingAdd(completedRx,
                    saturatingAdd(primaryRx, saturatingAdd(reserveRx, retiringRx))));
            observedTx = Math.max(observedTx, saturatingAdd(completedTx,
                    saturatingAdd(primaryTx, saturatingAdd(reserveTx, retiringTx))));
        } catch (Throwable unavailable) { countersAvailable = false; }
    }

    private static long saturatingAdd(long left, long right) {
        return Long.MAX_VALUE - left < right ? Long.MAX_VALUE : left + right;
    }

    private void closePlanLocked() {
        if (ownedPlan != null) { ownedPlan.close(); ownedPlan = null; }
        currentUnderlay = null;
        awaitingUnderlay = false;
    }

    private static boolean eligible(NetworkCapabilities capabilities) {
        return capabilities != null
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                && capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                && !capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }

    private void observeUnderlays() {
        try {
            connectivity = getSystemService(ConnectivityManager.class);
            if (connectivity == null) return;
            networkCallback = new ConnectivityManager.NetworkCallback() {
                @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) {
                    synchronized (lifecycleLock) {
                        if (eligible(capabilities)) {
                            eligibleUnderlays.add(network);
                            if (ownedPlan != null && awaitingUnderlay) resumeOnUnderlayLocked(network);
                        } else lostUnderlay(network);
                    }
                }
                @Override public void onLost(Network network) {
                    synchronized (lifecycleLock) { lostUnderlay(network); }
                }
            };
            connectivity.registerNetworkCallback(new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN).build(), networkCallback);
            synchronized (lifecycleLock) {
                for (Network network : connectivity.getAllNetworks()) {
                    if (eligible(connectivity.getNetworkCapabilities(network))) eligibleUnderlays.add(network);
                }
            }
        } catch (RuntimeException unavailable) {
            // Initial handoffs still carry a validated framework Network. A
            // failed callback registration cannot authorize an unvalidated one.
            DevourVpnDiagnostics.event(574, 0, DevourVpnServiceContract.STATUS_SERVICE_UNAVAILABLE);
        }
    }

    private void lostUnderlay(Network network) {
        eligibleUnderlays.remove(network);
        if (ownedPlan == null || !network.equals(currentUnderlay) || awaitingUnderlay) return;
        cancelUnderlayRetryLocked();
        if (tunnelMux != null) {
            // Keep the OS VPN route installed while its old underlay is gone.
            // Old bound sockets are closed; no packet can escape via a direct
            // fallback between independently authenticated replacements.
            awaitingUnderlay = true;
            recoveringMux = true;
            if (reserveThread != null) reserveThread.interrupt();
            reserveThread = null;
            dropReserveLocked();
            finishRetiredLocked(activationGeneration);
            sampleTrafficLocked();
            if (packetEngine != null) packetEngine.close();
            activeFailureEvidence = true;
            failureEvidenceAt = SystemClock.elapsedRealtime();
            DevourVpnServiceContract.markRecoveringTunnel();
            DevourVpnDiagnostics.event(575, observedEngine, 0);
            if (!eligibleUnderlays.isEmpty()) resumeOnUnderlayLocked(eligibleUnderlays.iterator().next());
            return;
        }
        closeTunnelLocked(true);
        // The retired worker may not have taken its start yet; a leftover one
        // would refuse the start prepared for the next network.
        DevourVpnPreparedStartRegistry.clear();
        awaitingUnderlay = true;
        terminalStatePublished = false;
        DevourVpnServiceContract.markForegroundService();
        DevourVpnDiagnostics.event(575, observedEngine, DevourVpnServiceContract.STATUS_NONE);
        if (!eligibleUnderlays.isEmpty()) resumeOnUnderlayLocked(eligibleUnderlays.iterator().next());
    }

    private void resumeOnUnderlayLocked(Network network) {
        if (ownedPlan == null || terminalStatePublished || VpnService.prepare(this) != null) return;
        currentUnderlay = network;
        failedReserveEntry = null;
        Arrays.fill(ownedPlan.networks, network);
        awaitingUnderlay = false;
        if (tunnelMux != null) {
            recoveringUnderlay = true;
            nextReserveAttemptAt = 0L;
            DevourVpnDiagnostics.event(576, observedEngine, 0);
            prepareReserveLocked(activationGeneration);
            return;
        }
        if (!ownedPlan.installCurrent()) {
            failAndStop(DevourVpnServiceContract.STATUS_INVALID_REQUEST, true);
            return;
        }
        long generation = ++activationGeneration;
        Thread worker = new Thread(() -> finishPreparedActivation(generation), "DevourVpnUnderlay");
        worker.setDaemon(true);
        activationThread = worker;
        DevourVpnDiagnostics.event(576, observedEngine, DevourVpnServiceContract.STATUS_NONE);
        try { worker.start(); }
        catch (RuntimeException unavailable) { failAndStop(DevourVpnServiceContract.STATUS_SYSTEM_FAILURE, true); }
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (action != null && action.startsWith(ACTION_RENEW)) {
            synchronized (lifecycleLock) {
                if (action.equals(renewalAction) && checkValidityLocked()) startRenewalLocked();
                if (packetEngine == null && activationThread == null && pendingEngine == null)
                    stopSelfResult(startId);
            }
            return Service.START_NOT_STICKY;
        }
        if (action != null && action.startsWith(ACTION_EXPIRE)) {
            synchronized (lifecycleLock) {
                if (!action.equals(expiryAction == null ? ACTION_EXPIRE + activationGeneration : expiryAction)) {
                    return Service.START_NOT_STICKY;
                }
                failAndStop(DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED,
                        VpnService.prepare(this) == null);
            }
            return Service.START_NOT_STICKY;
        }
        if (ACTION_STOP.equals(action)) {
            synchronized (lifecycleLock) {
                long stoppedEpoch = ownedPlan == null ? 0L : sessionEpoch;
                shutdown();
                if (stoppedEpoch != 0L) {
                    userStopEpoch = stoppedEpoch;
                    getSharedPreferences("vpnOwner", MODE_PRIVATE).edit().putLong(USER_STOP_EPOCH, userStopEpoch).commit();
                }
                stopSelfResult(startId);
            }
            return Service.START_NOT_STICKY;
        }
        if (!ACTION_START.equals(action)) {
            failAndStop(
                    DevourVpnServiceContract.STATUS_INVALID_REQUEST,
                    VpnService.prepare(this) == null);
            return Service.START_NOT_STICKY;
        }
        synchronized (lifecycleLock) {
            if (activationThread != null || packetEngine != null || pendingEngine != null) {
                DevourVpnDiagnostics.event(201, 0,
                        DevourVpnServiceContract.STATUS_INVALID_REQUEST);
                // A network change can start the recovery worker before this
                // command arrives. Android still expects the promotion.
                if (foreground) return Service.START_NOT_STICKY;
            } else {
                terminalStatePublished = false;
            }
        }
        /*
         * ACTION_START is issued with startForegroundService() on Android O+.
         * Satisfy that OS contract before every consent/profile/engine gate;
         * failAndStop() removes the notification immediately on rejection.
         */
        if (!promoteToForeground()) {
            failAndStop(
                    DevourVpnServiceContract.STATUS_SYSTEM_FAILURE,
                    VpnService.prepare(this) == null);
            return Service.START_NOT_STICKY;
        }
        synchronized (lifecycleLock) {
            if (userStopEpochLocked() != 0L) {
                failAndStop(DevourVpnServiceContract.STATUS_INVALID_REQUEST, VpnService.prepare(this) == null);
                return Service.START_NOT_STICKY;
            }
            // The network of this plan was lost before the command arrived.
            // Its recovery prepares the start and owns the worker.
            if (awaitingUnderlay || activationThread != null || packetEngine != null || pendingEngine != null) {
                return Service.START_NOT_STICKY;
            }
            DevourVpnServiceContract.markForegroundService();
            if (VpnService.prepare(this) != null) {
                failAndStop(
                        DevourVpnServiceContract.STATUS_CONSENT_REQUIRED,
                        false);
                return Service.START_NOT_STICKY;
            }
            int selectedEngine = DevourVpnPreparedStartRegistry.pendingEngine();
            DevourVpnDiagnostics.event(200, selectedEngine, DevourVpnServiceContract.STATUS_NONE);
            if (!DevourNativePacketEngine.isAvailable(selectedEngine)) {
                if (tryNextCandidateLocked()) return Service.START_NOT_STICKY;
                failAndStop(
                        DevourVpnServiceContract.STATUS_ENGINE_UNAVAILABLE,
                        true);
                return Service.START_NOT_STICKY;
            }
            final long generation = ++activationGeneration;
            Thread worker = new Thread(
                    () -> finishPreparedActivation(generation),
                    "DevourVpnActivation");
            worker.setDaemon(true);
            activationThread = worker;
            try {
                worker.start();
            } catch (RuntimeException error) {
                failAndStop(
                        DevourVpnServiceContract.STATUS_SYSTEM_FAILURE,
                        true);
            }
        }
        return Service.START_NOT_STICKY;
    }

    @Override
    public void onRevoke() {
        DevourVpnDiagnostics.event(220, 0, DevourVpnServiceContract.STATUS_CONSENT_REQUIRED);
        synchronized (lifecycleLock) {
            closeTunnelLocked(true);
            removeForegroundLocked();
            terminalStatePublished = true;
            closePlanLocked();
        }
        DevourVpnServiceContract.markRevoked();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        boolean publishStopped;
        synchronized (lifecycleLock) {
            // A destruction without a completed Stop/failure transition may
            // be process/service loss. Keep its occupied marker fail closed.
            closeTunnelLocked(false);
            trafficJournal.disable();
            removeForegroundLocked();
            publishStopped = !terminalStatePublished;
            terminalStatePublished = true;
            closePlanLocked();
            if (powerReceiver != null) {
                unregisterReceiver(powerReceiver);
                powerReceiver = null;
            }
            if (connectivity != null && networkCallback != null) {
                try { connectivity.unregisterNetworkCallback(networkCallback); } catch (RuntimeException ignored) { }
                networkCallback = null;
            }
            eligibleUnderlays.clear();
        }
        if (publishStopped) {
            DevourVpnServiceContract.markStopped(this);
        }
        super.onDestroy();
    }

    private boolean promoteToForeground() {
        try {
            NotificationManager manager =
                    getSystemService(NotificationManager.class);
            if (manager == null) {
                return false;
            }
            manager.cancel(NOTIFICATION_ID + 3);
            NotificationChannel channel = new NotificationChannel(
                    NOTIFICATION_CHANNEL,
                    getString(app.devour.client.R.string.devour_vpn_channel_name),
                    NotificationManager.IMPORTANCE_LOW);
            channel.setDescription(
                    getString(app.devour.client.R.string.devour_vpn_channel_description));
            channel.setShowBadge(false);
            manager.createNotificationChannel(channel);

            Intent openIntent = new Intent(this, DevourActivity.class);
            PendingIntent openPendingIntent = PendingIntent.getActivity(
                    this,
                    0,
                    openIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT |
                            PendingIntent.FLAG_IMMUTABLE);
            Intent stopIntent = new Intent(this, DevourVpnService.class);
            stopIntent.setAction(ACTION_STOP);
            PendingIntent stopPendingIntent = PendingIntent.getService(
                    this,
                    1,
                    stopIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT |
                            PendingIntent.FLAG_IMMUTABLE);

            Notification notification = new Notification.Builder(
                    this,
                    NOTIFICATION_CHANNEL)
                    .setSmallIcon(app.devour.client.R.drawable.devour_vpn_status)
                    .setContentTitle(getString(
                            app.devour.client.R.string.devour_vpn_notification_title))
                    .setContentText(getString(
                            app.devour.client.R.string.devour_vpn_notification_text))
                    .setContentIntent(openPendingIntent)
                    .setOngoing(true)
                    .setCategory(Notification.CATEGORY_SERVICE)
                    .addAction(new Notification.Action.Builder(
                            Icon.createWithResource(
                                    this,
                                    android.R.drawable.ic_menu_close_clear_cancel),
                            getString(app.devour.client.R.string.devour_vpn_disconnect),
                            stopPendingIntent).build())
                    .build();

            synchronized (lifecycleLock) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(
                            NOTIFICATION_ID,
                            notification,
                            ServiceInfo.FOREGROUND_SERVICE_TYPE_SYSTEM_EXEMPTED);
                } else {
                    startForeground(NOTIFICATION_ID, notification);
                }
                foreground = true;
                PowerManager power = getSystemService(PowerManager.class);
                if (power == null) return false;
                DevourVpnDiagnostics.event(577, 0,
                        power.isIgnoringBatteryOptimizations(getPackageName()) ? 1 : 0);
            }
            return true;
        } catch (RuntimeException error) {
            return false;
        }
    }

    private void finishPreparedActivation(long generation) {
        PowerManager.WakeLock wake;
        synchronized (lifecycleLock) { wake = beginOperationLocked(generation); }
        boolean activated;
        try { activated = activatePreparedTunnel(generation); }
        finally { synchronized (lifecycleLock) { endOperationLocked(wake); } }
        synchronized (lifecycleLock) {
            if (activationThread == Thread.currentThread()) {
                activationThread = null;
            }
            if (generation != activationGeneration || terminalStatePublished) {
                return;
            }
            if (!activated) {
                // Keep the generation fence through failure publication. A
                // delayed old worker must not stop a later explicit Start.
                if (activationFailure != DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED
                        && activationFailure != DevourVpnServiceContract.STATUS_DEADLINE_ENFORCEMENT_UNAVAILABLE
                        && tryNextCandidateLocked()) return;
                failAndStop(activationFailure, true);
                return;
            }
        }
        synchronized (lifecycleLock) {
            if (generation != activationGeneration || terminalStatePublished) return;
            DevourVpnServiceContract.markActiveTunnel();
            trafficJournal.setEngine(observedEngine);
            observeEngineTerminationLocked(packetEngine, generation);
            updateMaintenanceLocked();
            if (!(packetEngine instanceof DevourNativePacketEngine) || tunnelMux == null) {
                reserveReason = 1;
                DevourVpnDiagnostics.event(613, observedEngine, DevourHotReservePolicy.DROP_UNSUPPORTED);
            }
        }
    }

    private void observeEngineTerminationLocked(DevourRunningPacketEngine engine, long generation) {
        Thread waiter = new Thread(() -> {
            if (!engine.awaitStopped()) return;
            synchronized (lifecycleLock) {
                if (generation != activationGeneration || packetEngine != engine || terminalStatePublished) return;
                checkPacketEngine(generation);
            }
        }, "DevourEngineTermination");
        waiter.setDaemon(true);
        waiter.start();
    }

    private void checkPacketEngine(long generation) {
        synchronized (lifecycleLock) {
            if (generation != activationGeneration || terminalStatePublished || packetEngine == null) return;
            if (reserveEngine != null && reserveThread == null && !reserveEngine.isRunning()) {
                DevourVpnDiagnostics.event(601, reserveEngineId, DevourHotReservePolicy.DROP_UNAVAILABLE);
                dropReserveLocked();
                nextReserveAttemptAt = SystemClock.elapsedRealtime() + DevourHotReservePolicy.RETRY_INTERVAL_MS;
            }
            boolean healthy;
            try {
                healthy = packetEngine.isRunning();
            } catch (Throwable ignored) {
                healthy = false;
            }
            if (!healthy) {
                if (packetEngine instanceof DevourNativePacketEngine && tunnelMux != null) {
                    if (!activeFailureEvidence) DevourVpnDiagnostics.event(608, observedEngine, 0);
                    activeFailureEvidence = true;
                    failureEvidenceAt = SystemClock.elapsedRealtime();
                    if (!recoveringMux) {
                        recoveringMux = true;
                        // A terminal event is new evidence, not a speculative
                        // reserve retry. There is no sleeping polling tick to
                        // revisit an old maintenance backoff later.
                        nextReserveAttemptAt = 0L;
                        DevourVpnServiceContract.markRecoveringTunnel();
                        trafficJournal.setEngine(0);
                    }
                    if (promoteReserveLocked(generation)) return;
                    // Holding this TUN blocks direct fallback even when every
                    // compatible candidate is unavailable. Only explicit Stop,
                    // revocation or the unchanged signed deadline releases it.
                    prepareReserveLocked(generation);
                    return;
                }
                DevourVpnDiagnostics.event(211, 0, DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                if (tryNextCandidateLocked()) return;
                failAndStop(DevourVpnServiceContract.STATUS_SYSTEM_FAILURE, true);
            } else if (activeFailureEvidence) {
                promoteReserveLocked(generation);
            }
            refreshReserveReadinessLocked();
            prepareReserveLocked(generation);
        }
    }

    private boolean tryNextCandidateLocked() {
        if (ownedPlan == null || ownedPlan.index + 1 >= ownedPlan.handoffs.length) return false;
        closeTunnelLocked(true);
        DevourVpnPreparedStartRegistry.clear();
        terminalStatePublished = false;
        while (++ownedPlan.index < ownedPlan.handoffs.length) {
            if (!ownedPlan.installCurrent()) continue;
            int engine = DevourVpnPreparedStartRegistry.pendingEngine();
            if (!DevourNativePacketEngine.isAvailable(engine)) {
                DevourVpnPreparedStartRegistry.clear();
                continue;
            }
            observedEngine = engine;
            currentUnderlay = ownedPlan.networks[ownedPlan.index];
            DevourVpnDiagnostics.event(573, engine, DevourVpnServiceContract.STATUS_NONE);
            DevourVpnServiceContract.markForegroundService();
            long generation = ++activationGeneration;
            Thread worker = new Thread(() -> finishPreparedActivation(generation), "DevourVpnFailover");
            worker.setDaemon(true);
            activationThread = worker;
            try { worker.start(); return true; }
            catch (RuntimeException unavailable) { activationThread = null; return false; }
        }
        // Keep snapshot indexing within its last valid metadata slot.
        ownedPlan.index = ownedPlan.handoffs.length - 1;
        return false;
    }

    private boolean activatePreparedTunnel(long generation) {
        DevourVpnPreparedStartRegistry.PreparedStart start;
        synchronized (lifecycleLock) {
            // A worker stopped before it ran must not consume the start that
            // was prepared for its successor.
            if (generation != activationGeneration || terminalStatePublished) return false;
            start = DevourVpnPreparedStartRegistry.takeStart();
            if (start == null) {
                DevourVpnDiagnostics.event(202, 0, DevourVpnServiceContract.STATUS_INVALID_REQUEST);
                activationFailure = DevourVpnServiceContract.STATUS_INVALID_REQUEST;
                return false;
            }
        }
        DevourPreparedPacketSession prepared = start.session;

        ParcelFileDescriptor tunnel = null;
        DevourRunningPacketEngine candidate = null;
        try {
            // Device routing rules (ROADMAP 19) are bound per start and run in
            // the Xray engine only; never start another engine as a silent
            // full tunnel while rules are on.
            if (!DevourRoutingRules.bindForStart(this, prepared.engine())) {
                DevourVpnDiagnostics.event(206, prepared.engine(), DevourVpnServiceContract.STATUS_INVALID_REQUEST);
                activationFailure = DevourVpnServiceContract.STATUS_INVALID_REQUEST;
                return false;
            }
            if (!beginValidity(start.validity, generation)) return false;
            boolean started;
            if (prepared instanceof DevourPreparedOpenVpnSession) {
                DevourPreparedOpenVpnSession openVpn =
                        (DevourPreparedOpenVpnSession) prepared;
                DevourOpenVpnPacketEngine openVpnEngine =
                        new DevourOpenVpnPacketEngine(
                                new DevourOpenVpnNativeBridge(
                                        this,
                                        openVpn.underlayNetwork(),
                                        new DevourAndroidSocketRouter(this)));
                candidate = openVpnEngine;
                if (!setPendingEngine(candidate, generation) || !permitsStart(start.validity)) return false;
                started = openVpnEngine.startPreparedOwned(openVpn);
            } else {
                // Protected CAS/alarm setup may block. Re-check at the actual
                // TUN side-effect boundary, not only before that setup.
                tunnel = establishPreparedTunnel(prepared, start.validity, generation);
                if (tunnel == null) {
                    DevourVpnDiagnostics.event(203, prepared.engine(), activationFailure);
                    return false;
                }
                DevourVpnDiagnostics.event(204, prepared.engine(), DevourVpnServiceContract.STATUS_NONE);
                if (prepared instanceof DevourPreparedUserspaceSession) {
                DevourPreparedUserspaceSession userspace =
                        (DevourPreparedUserspaceSession) prepared;
                DevourUserspacePacketEngine userspaceEngine =
                        new DevourUserspacePacketEngine(
                                new DevourUserspaceNativeBridge(
                                        new DevourAndroidSocketRouter(this),
                                        userspace.underlayNetwork()));
                candidate = userspaceEngine;
                if (!setPendingEngine(candidate, generation) || !permitsStart(start.validity)) return false;
                started = userspaceEngine.startPreparedOwnedTunnel(
                        tunnel, userspace);
                } else {
                    DevourNativePacketEngine.NativeBridge bridge =
                            nativeBridgeFactory.apply(prepared.engine());
                    if (bridge == null) {
                        return false;
                    }
                    DevourNativePacketEngine nativeEngine =
                            new DevourNativePacketEngine(
                                    bridge,
                                    new DevourAndroidSocketRouter(this));
                    candidate = nativeEngine;
                    if (!setPendingEngine(candidate, generation) || !permitsStart(start.validity)) return false;
                    DevourTunnelMuxNativeBridge mux = openOwnedMux(tunnel, generation);
                    tunnel = null;
                    if (mux == null) return false;
                    started = nativeEngine.startPreparedOnMux(mux, prepared, false);
                }
            }
            // The engine method owns both objects after invocation.
            synchronized (lifecycleLock) {
                if (ownedTunnel == tunnel) ownedTunnel = null;
            }
            tunnel = null;
            prepared = null;
            if (!started || !candidate.isRunning() || !permitsStart(start.validity)) {
                DevourVpnDiagnostics.event(205, start.session.engine(), activationFailure);
                return false;
            }
            if (candidate instanceof DevourOpenVpnPacketEngine) {
                synchronized (lifecycleLock) {
                    if (generation != activationGeneration ||
                            terminalStatePublished) {
                        return false;
                    }
                    pendingEngine = candidate;
                }
                if (!((DevourOpenVpnPacketEngine) candidate)
                        .awaitConnected(45_000L)) {
                    return false;
                }
            }
            if (candidate instanceof DevourNativePacketEngine &&
                    !((DevourNativePacketEngine) candidate).awaitAuthenticatedHandshake()) {
                return false;
            }
            synchronized (lifecycleLock) {
                if (generation != activationGeneration ||
                        terminalStatePublished || !permitsStart(start.validity)) {
                    return false;
                }
                if (candidate instanceof DevourNativePacketEngine && tunnelMux != null) {
                    DevourNativePacketEngine nativeEngine = (DevourNativePacketEngine) candidate;
                    if (!nativeEngine.activate()) return false;
                    nativeEngine.restoreProfileKeepalive();
                }
                if (pendingEngine == candidate) {
                    pendingEngine = null;
                }
                packetEngine = candidate;
                observedEngine = start.session.engine();
                validityConnectionStarted = true;
                renewalSchedule.replaced();
                scheduleRenewalLocked();
            }
            candidate = null;
            DevourVpnDiagnostics.event(210, start.session.engine(), DevourVpnServiceContract.STATUS_NONE);
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            // Retain pending ownership while native close runs. A concurrent
            // Stop then joins this same idempotent close before releasing the
            // validity lease or allowing the next candidate to acquire it.
            if (candidate != null) {
                candidate.close();
            }
            synchronized (lifecycleLock) {
                if (pendingEngine == candidate) {
                    pendingEngine = null;
                }
            }
            if (prepared != null) {
                prepared.close();
            }
            if (tunnel != null) {
                try {
                    tunnel.close();
                } catch (IOException ignored) {
                    // TUN never reached the native owner.
                }
            }
            synchronized (lifecycleLock) {
                if (ownedTunnel == tunnel) ownedTunnel = null;
            }
        }
    }

    private DevourTunnelMuxNativeBridge openOwnedMux(ParcelFileDescriptor tunnel, long generation) {
        synchronized (lifecycleLock) {
            if (generation != activationGeneration || terminalStatePublished) return null;
            DevourTunnelMuxNativeBridge mux = DevourTunnelMuxNativeBridge.openOwnedTunnel(tunnel);
            if (ownedTunnel == tunnel) ownedTunnel = null;
            tunnelMux = mux;
            return mux;
        }
    }

    private boolean currentOwnerLocked(long generation) {
        return generation == activationGeneration && !terminalStatePublished && ownedPlan != null;
    }

    private boolean permitsReserve(DevourMobileProtocolHandoff.Validity validity, boolean admission) {
        DevourMobileProtocolHandoff.Validity active = activeValidity;
        if (active == null || validity == null || !active.profileBinding.equals(validity.profileBinding)
                || active.manifestVersion != validity.manifestVersion || active.epoch != validity.epoch
                || !active.bootId.equals(validity.bootId) || active.notBefore != validity.notBefore
                || active.offlineUntil != validity.offlineUntil || active.continueUntil != validity.continueUntil) return false;
        long wall = System.currentTimeMillis() / 1000L;
        long elapsed = SystemClock.elapsedRealtime();
        String boot = DevourAndroidPlatformRuntime.profileValidityBootId(this);
        if (!active.permits(wall, elapsed, boot, false)) return false;
        if (admission && Math.max(active.observedWall(), Math.max(wall,
                active.anchorWall + (elapsed - active.anchorElapsed) / 1000L)) >= active.offlineUntil) return false;
        return (!admission || active.permits(wall, elapsed, boot, true))
                && validity.permits(wall, elapsed, boot, admission);
    }

    private boolean continuationPermittedLocked() {
        return activeValidity != null && activeValidity.permits(System.currentTimeMillis() / 1000L,
                SystemClock.elapsedRealtime(), DevourAndroidPlatformRuntime.profileValidityBootId(this), false);
    }

    private void prepareReserveLocked(long generation) {
        if (!currentOwnerLocked(generation) || reserveThread != null || reserveEngine != null
                || retiringEngine != null || awaitingUnderlay
                || (!interactiveWorkAllowed() && !recoveringMux)
                || !(packetEngine instanceof DevourNativePacketEngine) || tunnelMux == null) return;
        if (recoveringUnderlay && !underlayRecoveryPermittedLocked(generation)) return;
        long now = SystemClock.elapsedRealtime();
        if (now < nextReserveAttemptAt) return;
        nextReserveAttemptAt = now + DevourHotReservePolicy.RETRY_INTERVAL_MS;
        if (!ownedPlan.entryMetadataAvailable && !recoveringUnderlay) {
            reserveReason = 1;
            DevourVpnDiagnostics.event(613, observedEngine, DevourHotReservePolicy.DROP_INVALID);
            return;
        }
        // The retry callback can release its waiting lock after this returns.
        PowerManager.WakeLock wake = beginOperationLocked(generation);
        try {
            reserveThread = new Thread(() -> prepareReserve(generation, wake), "DevourHotReserve");
            reserveThread.setDaemon(true);
            reserveThread.start();
        } catch (RuntimeException unavailable) {
            reserveThread = null;
            reserveReason = 3;
            DevourVpnDiagnostics.event(607, observedEngine, DevourHotReservePolicy.DROP_PREPARE);
            try { scheduleUnderlayRetryLocked(generation); }
            finally { endOperationLocked(wake); }
        }
    }

    private void cancelUnderlayRetryLocked() {
        if (underlayRetry == null) return;
        underlayRetry.shutdownNow();
        underlayRetry = null;
        endOperationLocked(underlayRetryWake);
        underlayRetryWake = null;
    }

    private boolean underlayRecoveryPermittedLocked(long generation) {
        return currentOwnerLocked(generation) && recoveringUnderlay && !awaitingUnderlay
                && eligibleUnderlays.contains(currentUnderlay) && VpnService.prepare(this) == null
                && checkValidityLocked() && permitsReserve(activeValidity, true);
    }

    private void scheduleUnderlayRetryLocked(long generation) {
        if (underlayRetry != null || reserveThread != null || !underlayRecoveryPermittedLocked(generation)) return;
        Network network = currentUnderlay;
        ScheduledExecutorService retry = daemonScheduler("DevourUnderlayRetry");
        underlayRetry = retry;
        // Cover the bounded retry interval when the screen is off. Stop,
        // underlay loss and promotion cancel the retry and release its lock.
        underlayRetryWake = beginOperationLocked(generation);
        long delay = Math.max(0L, nextReserveAttemptAt - SystemClock.elapsedRealtime());
        retry.schedule(() -> {
            synchronized (lifecycleLock) {
                if (underlayRetry != retry) return;
                PowerManager.WakeLock wake = underlayRetryWake;
                underlayRetry = null;
                underlayRetryWake = null;
                retry.shutdown();
                try {
                    if (network.equals(currentUnderlay) && underlayRecoveryPermittedLocked(generation)) {
                        if (SystemClock.elapsedRealtime() < nextReserveAttemptAt) scheduleUnderlayRetryLocked(generation);
                        else prepareReserveLocked(generation);
                    }
                } finally {
                    endOperationLocked(wake);
                }
            }
        }, delay, TimeUnit.MILLISECONDS);
    }

    private void prepareReserve(long generation, PowerManager.WakeLock wake) {
        try {
            int count;
            synchronized (lifecycleLock) {
                if (!currentReserveWorkerLocked(generation)) return;
                count = ownedPlan.handoffs.length;
            }
            // Try diverse candidates first. Only the loss of the old underlay
            // permits reopening the exact current candidate on the held TUN.
            for (int attempt = 0; attempt <= count && !Thread.currentThread().isInterrupted(); attempt++) {
                boolean resumeCurrent = attempt == count;
                DevourVpnPreparedStartRegistry.PreparedStart start = null;
                DevourNativePacketEngine candidate = null;
                boolean accepted = false;
                int engine = 0;
                int drop = DevourHotReservePolicy.DROP_PREPARE;
                try {
                    synchronized (lifecycleLock) {
                        if (!currentReserveWorkerLocked(generation) || tunnelMux == null
                                || !(packetEngine instanceof DevourNativePacketEngine)) return;
                        if (resumeCurrent && !recoveringUnderlay) break;
                        int index = resumeCurrent ? ownedPlan.index : attempt;
                        if (!resumeCurrent && (!ownedPlan.entryMetadataAvailable || index == ownedPlan.index)) continue;
                        if (!resumeCurrent && Arrays.equals(ownedPlan.entryDigests[ownedPlan.index], ownedPlan.entryDigests[index])) {
                            DevourVpnDiagnostics.event(601, 0, DevourHotReservePolicy.DROP_SAME_ENTRY);
                            continue;
                        }
                        if (!resumeCurrent && SystemClock.elapsedRealtime() < failedReserveRetryAt
                                && Arrays.equals(failedReserveEntry, ownedPlan.entryDigests[index])) continue;
                        start = ownedPlan.decodeCandidate(index);
                        if (start == null) {
                            DevourVpnDiagnostics.event(601, 0, DevourHotReservePolicy.DROP_INVALID);
                            continue;
                        }
                        engine = start.session.engine();
                        boolean compatible = DevourHotReservePolicy.nativeEngine(engine)
                                && tunnelMux.compatibleTun(start.session);
                        drop = resumeCurrent ? DevourHotReservePolicy.nativeAdmission(engine, compatible)
                                : DevourHotReservePolicy.admission(ownedPlan.entryDigests[ownedPlan.index],
                                        ownedPlan.entryDigests[index], engine, compatible);
                        if (drop != 0) continue;
                        if (!permitsReserve(start.validity, true)) { drop = DevourHotReservePolicy.DROP_VALIDITY; continue; }
                        DevourNativePacketEngine.NativeBridge bridge = nativeBridgeFactory.apply(engine);
                        if (bridge == null) { drop = DevourHotReservePolicy.DROP_UNAVAILABLE; continue; }
                        candidate = new DevourNativePacketEngine(bridge, new DevourAndroidSocketRouter(this));
                        reserveEngine = candidate;
                        reserveIndex = index;
                        reserveEngineId = engine;
                        reserveState = 1;
                        reserveFlags = 0;
                        reserveReason = 0;
                        reserveEgressAt = -1L;
                        DevourVpnDiagnostics.event(600, engine, 0);
                        // Stop owns this engine before it can open a port.
                        if (!candidate.startPreparedOnMux(tunnelMux, start.session, true)) {
                            drop = DevourHotReservePolicy.DROP_PREPARE;
                            continue;
                        }
                    }
                    if (!candidate.awaitAuthenticatedHandshake()) {
                        drop = DevourHotReservePolicy.DROP_AUTHENTICATION;
                        continue;
                    }
                    synchronized (lifecycleLock) {
                        if (!currentReserveWorkerLocked(generation) || reserveEngine != candidate) return;
                        if (!permitsReserve(start.validity, false)) { drop = DevourHotReservePolicy.DROP_VALIDITY; continue; }
                        reserveFlags = 1;
                    }
                    int probe = candidate.egressProbe();
                    synchronized (lifecycleLock) {
                        if (!currentReserveWorkerLocked(generation) || reserveEngine != candidate) return;
                        DevourVpnDiagnostics.event(probe == 1 ? 603 : 604, engine, probe == 1 ? 0 : 1);
                        if (probe != 1 || !candidate.isEntryAuthenticated()) {
                            drop = DevourHotReservePolicy.DROP_EGRESS;
                            continue;
                        }
                        if (!permitsReserve(start.validity, false)) { drop = DevourHotReservePolicy.DROP_VALIDITY; continue; }
                        reserveEgressAt = SystemClock.elapsedRealtime();
                        reserveFlags = 3;
                        reserveState = 2;
                        reserveReason = 0;
                        accepted = true;
                        DevourVpnDiagnostics.event(602, engine, 0);
                        // A concurrent hard death can use this just-proven path.
                        try {
                            if (activeFailureEvidence) promoteReserveLocked(generation);
                        } finally {
                            if (recoveringUnderlay && reserveEngine == candidate) {
                                // An unpromoted port cannot complete underlay recovery.
                                drop = DevourHotReservePolicy.DROP_PREPARE;
                                accepted = false;
                                dropReserveLocked();
                                candidate = null;
                            }
                        }
                    }
                    return;
                } catch (Throwable unavailable) {
                    drop = DevourHotReservePolicy.DROP_PREPARE;
                } finally {
                    if (start != null) start.session.close();
                    synchronized (lifecycleLock) {
                        if (!accepted && candidate != null) {
                            if (reserveEngine == candidate) dropReserveLocked();
                            else candidate.close();
                        }
                        if (!accepted && start != null && currentOwnerLocked(generation)) {
                            DevourVpnDiagnostics.event(601, engine, drop);
                        }
                    }
                }
            }
            synchronized (lifecycleLock) {
                if (currentOwnerLocked(generation) && reserveEngine == null) {
                    reserveReason = 2;
                    DevourVpnDiagnostics.event(611, observedEngine, 0);
                }
            }
        } finally {
            synchronized (lifecycleLock) {
                try {
                    if (reserveThread == Thread.currentThread()) {
                        reserveThread = null;
                        if (currentOwnerLocked(generation) && reserveEngine == null) {
                            nextReserveAttemptAt = SystemClock.elapsedRealtime() + DevourHotReservePolicy.RETRY_INTERVAL_MS;
                            scheduleUnderlayRetryLocked(generation);
                        }
                    }
                } finally {
                    endOperationLocked(wake);
                }
            }
        }
    }

    private boolean currentReserveWorkerLocked(long generation) {
        return currentOwnerLocked(generation) && reserveThread == Thread.currentThread()
                && !Thread.currentThread().isInterrupted() && (interactiveWorkAllowed() || recoveringMux);
    }

    private void refreshReserveReadinessLocked() {
        if (reserveState == 2 && (reserveEngine == null || !reserveEngine.isRunning()
                || !reserveEngine.isEntryAuthenticated()
                || !continuationPermittedLocked()
                || !DevourHotReservePolicy.fresh(SystemClock.elapsedRealtime(), reserveEgressAt))) {
            reserveState = reserveEngine == null ? 0 : 1;
            reserveFlags = reserveEngine != null && reserveEngine.isEntryAuthenticated() ? 1 : 0;
            reserveReason = reserveEngine == null ? 4 : 0;
            DevourVpnDiagnostics.event(616, observedEngine, 0);
        }
    }

    private void probePaths(long generation) {
        DevourNativePacketEngine active;
        DevourNativePacketEngine standby;
        final long epoch;
        synchronized (lifecycleLock) {
            if (!currentOwnerLocked(generation) || !interactiveWorkAllowed()
                    || !(packetEngine instanceof DevourNativePacketEngine)) return;
            epoch = maintenanceEpoch;
            active = (DevourNativePacketEngine) packetEngine;
            // A preparing worker owns its candidate until it publishes Ready.
            // Probing/promoting it earlier could race that worker's cleanup.
            standby = reserveState == 2 || (reserveState == 1 && reserveThread == null)
                    ? reserveEngine : null;
        }
        // Both native operations are bounded; neither runs under the service lock.
        int activeProbe = active.egressProbe();
        synchronized (lifecycleLock) { if (!maintenanceCurrentLocked(generation, epoch)) return; }
        int entry = activeProbe == 0 ? active.entryProbe() : -1;
        synchronized (lifecycleLock) { if (!maintenanceCurrentLocked(generation, epoch)) return; }
        int standbyProbe = standby == null ? -1 : standby.egressProbe();
        synchronized (lifecycleLock) {
            if (!maintenanceCurrentLocked(generation, epoch) || packetEngine != active) return;
            DevourVpnDiagnostics.event(activeProbe == 1 ? 603 : 604, observedEngine,
                    activeProbe == 1 ? 2 : (activeProbe == 0 ? 2 : 4));
            if (!continuationPermittedLocked()) {
                DevourVpnDiagnostics.event(614, observedEngine, DevourHotReservePolicy.DROP_VALIDITY);
                failAndStop(DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED, true);
                return;
            }
            if (activeProbe == 1) {
                exitFailureLogged = false;
                activeExitFailures = activeEntryFailures = 0;
                activeFailureEvidence = false;
                failureEvidenceAt = -1L;
                rateLimitLogged = false;
            } else if (activeProbe == 0) {
                if (!exitFailureLogged) DevourVpnDiagnostics.event(610, observedEngine, 0);
                exitFailureLogged = true;
                activeExitFailures++;
                if (entry == 0) {
                    if (activeEntryFailures++ == 0) DevourVpnDiagnostics.event(609, observedEngine, 0);
                } else if (entry == 1) activeEntryFailures = 0;
                // Authenticated entry life preserves Connected. A persistent
                // exit hint may still choose a separately proven reserve.
                activeFailureEvidence = activeEntryFailures > 0 || activeExitFailures >= 2;
                if (activeFailureEvidence) failureEvidenceAt = SystemClock.elapsedRealtime();
            } else {
                activeExitFailures = 0;
            }
            if (standby != null && reserveEngine == standby) {
                DevourVpnDiagnostics.event(standbyProbe == 1 ? 603 : 604, reserveEngineId,
                        standbyProbe == 1 ? 3 : (standbyProbe == 0 ? 3 : 5));
                if (standbyProbe == 1 && standby.isEntryAuthenticated()) {
                    reserveProbeFailures = 0;
                    reserveEgressAt = SystemClock.elapsedRealtime();
                    if (reserveState != 2) DevourVpnDiagnostics.event(602, observedEngine, 0);
                    reserveState = 2;
                    reserveFlags = 3;
                    reserveReason = 0;
                } else {
                    reserveState = 1;
                    reserveFlags = standby.isEntryAuthenticated() ? 1 : 0;
                    if (standbyProbe != 0) reserveProbeFailures = 0;
                    else if (reserveThread == null && !awaitingUnderlay && !recoveringUnderlay
                            && reserveEgressAt >= 0L && ++reserveProbeFailures >= 2) {
                        failedReserveEntry = ownedPlan.entryDigests[reserveIndex].clone();
                        nextReserveAttemptAt = SystemClock.elapsedRealtime() + DevourHotReservePolicy.RETRY_INTERVAL_MS;
                        failedReserveRetryAt = nextReserveAttemptAt + DevourHotReservePolicy.RETRY_INTERVAL_MS;
                        DevourVpnDiagnostics.event(601, reserveEngineId, DevourHotReservePolicy.DROP_EGRESS);
                        dropReserveLocked();
                    }
                }
            }
            if (activeFailureEvidence) promoteReserveLocked(generation);
        }
    }

    private boolean promoteReserveLocked(long generation) {
        refreshReserveReadinessLocked();
        long now = SystemClock.elapsedRealtime();
        // Local termination remains authoritative while a replacement performs
        // its bounded handshake. It must not age out or wait for an interactive
        // polling tick. The cooldown still applies to live-entry exit hints.
        boolean terminated = recoveringMux && packetEngine != null && !packetEngine.isRunning();
        if (terminated) {
            activeFailureEvidence = true;
            failureEvidenceAt = now;
        }
        if (!terminated && reserveState == 2 && activeFailureEvidence && lastPromotionAt >= 0L
                && now >= lastPromotionAt && now - lastPromotionAt < DevourHotReservePolicy.PROMOTION_INTERVAL_MS
                && !rateLimitLogged) {
            rateLimitLogged = true;
            DevourVpnDiagnostics.event(615, observedEngine, 0);
        }
        if (reserveState != 2 || reserveEngine == null || ownedPlan == null
                || !DevourHotReservePolicy.mayPromote(now, reserveEgressAt, terminated ? -1L : lastPromotionAt,
                        reserveEngine.isEntryAuthenticated(), currentOwnerLocked(generation),
                        activeFailureEvidence && DevourHotReservePolicy.fresh(now, failureEvidenceAt))) return false;
        if (!continuationPermittedLocked()) return false;
        DevourNativePacketEngine promoted = reserveEngine;
        DevourRunningPacketEngine previous = packetEngine;
        DevourVpnDiagnostics.event(605, observedEngine, 0);
        if (!promoted.activate()) {
            DevourVpnDiagnostics.event(607, observedEngine, DevourHotReservePolicy.DROP_PREPARE);
            return false;
        }
        // Native activation atomically redirects the single TUN before old close.
        sampleTrafficLocked();
        retiringEngine = previous;
        retiringRx = primaryRx;
        retiringTx = primaryTx;
        primaryRx = reserveRx;
        primaryTx = reserveTx;
        reserveRx = reserveTx = 0L;
        packetEngine = promoted;
        observeEngineTerminationLocked(promoted, generation);
        ownedPlan.index = reserveIndex;
        observedEngine = reserveEngineId;
        trafficJournal.setEngine(observedEngine);
        reserveEngine = null;
        reserveIndex = -1;
        reserveEngineId = 0;
        reserveState = reserveFlags = 0;
        reserveReason = 2;
        reserveEgressAt = -1L;
        reserveProbeFailures = 0;
        lastPromotionAt = now;
        activeExitFailures = activeEntryFailures = 0;
        activeFailureEvidence = exitFailureLogged = false;
        failureEvidenceAt = -1L;
        rateLimitLogged = false;
        nextReserveAttemptAt = 0L;
        promoted.restoreProfileKeepalive();
        if (recoveringMux) {
            recoveringMux = false;
            recoveringUnderlay = false;
            cancelUnderlayRetryLocked();
            DevourVpnServiceContract.markActiveTunnel();
        }
        DevourVpnDiagnostics.event(606, observedEngine, 0);
        // Keep exactly two owned ports while late authenticated replies drain.
        // Another reserve is opened only after the old port has closed.
        if (reserveThread == Thread.currentThread()) reserveThread = null;
        retiringThread = new Thread(() -> {
            try { Thread.sleep(750L); }
            catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); }
            synchronized (lifecycleLock) {
                if (currentOwnerLocked(generation) && retiringEngine == previous) {
                    finishRetiredLocked(generation);
                }
                if (retiringThread == Thread.currentThread()) retiringThread = null;
            }
        }, "DevourRetiredPortDrain");
        retiringThread.setDaemon(true);
        try { retiringThread.start(); }
        catch (RuntimeException unavailable) { retiringThread = null; finishRetiredLocked(generation); }
        return true;
    }

    private void finishRetiredLocked(long generation) {
        if (!currentOwnerLocked(generation) || retiringEngine == null) return;
        sampleTrafficLocked();
        completedRx = saturatingAdd(completedRx, retiringRx);
        completedTx = saturatingAdd(completedTx, retiringTx);
        retiringEngine.close();
        retiringEngine = null;
        retiringRx = retiringTx = 0L;
        prepareReserveLocked(generation);
    }

    private void dropReserveLocked() {
        if (reserveEngine != null) {
            sampleTrafficLocked();
            completedRx = saturatingAdd(completedRx, reserveRx);
            completedTx = saturatingAdd(completedTx, reserveTx);
            reserveEngine.close();
        }
        reserveEngine = null;
        reserveRx = reserveTx = 0L;
        reserveIndex = -1;
        reserveEngineId = 0;
        reserveState = reserveFlags = 0;
        reserveReason = 3;
        reserveEgressAt = -1L;
        reserveProbeFailures = 0;
    }

    private ParcelFileDescriptor establishPreparedTunnel(
            DevourPreparedPacketSession prepared,
            DevourMobileProtocolHandoff.Validity validity,
            long generation) {
        synchronized (lifecycleLock) {
            // Stop fences the actual OS TUN side effect, then owns the
            // descriptor until a pending native engine takes it. A cancelled
            // old activation can never create a tunnel after Stop returns.
            if (generation != activationGeneration || terminalStatePublished ||
                    !permitsStart(validity)) return null;
            ParcelFileDescriptor tunnel = DevourVpnTunnelBuilder.establish(this, prepared);
            if (tunnel != null) ownedTunnel = tunnel;
            return tunnel;
        }
    }

    private boolean setPendingEngine(DevourRunningPacketEngine candidate, long generation) {
        synchronized (lifecycleLock) {
            if (generation != activationGeneration || terminalStatePublished) return false;
            pendingEngine = candidate;
            return true;
        }
    }

    private boolean permitsStart(DevourMobileProtocolHandoff.Validity validity) {
        boolean permitted = validity == null || validity.permits(System.currentTimeMillis() / 1000L,
                SystemClock.elapsedRealtime(),
                DevourAndroidPlatformRuntime.profileValidityBootId(this), true);
        if (!permitted) {
            activationFailure = DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED;
            if (validity != null) DevourProfileValidityStore.invalidate(this, validity);
        }
        return permitted;
    }

    private boolean beginValidity(DevourMobileProtocolHandoff.Validity validity, long generation) {
        activationFailure = DevourVpnServiceContract.STATUS_SYSTEM_FAILURE;
        if (validity == null) return true;
        if (!permitsStart(validity)) return false;
        synchronized (lifecycleLock) {
            if (generation != activationGeneration || terminalStatePublished) return false;
            try {
                AlarmManager alarms = getSystemService(AlarmManager.class);
                if (alarms == null || (Build.VERSION.SDK_INT >= 31 &&
                        !alarms.canScheduleExactAlarms())) {
                    activationFailure = DevourVpnServiceContract.STATUS_DEADLINE_ENFORCEMENT_UNAVAILABLE;
                    return false;
                }
                if (!DevourProfileValidityStore.acquire(this, validity)) {
                    activationFailure = DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED;
                    return false;
                }
                // Own the protected lease as soon as acquire succeeds, so a
                // later alarm/monitor failure can release it after cleanup.
                activeValidity = validity;
                validityConnectionStarted = false;
                Intent expire = new Intent(this, DevourVpnService.class)
                        .setAction(ACTION_EXPIRE + generation);
                expiryIntent = PendingIntent.getService(this, NOTIFICATION_ID + 1, expire,
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                expiryAlarms = alarms;
                alarms.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                        validity.deadlineElapsedMilliseconds(), expiryIntent);
                scheduledExpiryAt = validity.deadlineElapsedMilliseconds();
                expiryAction = expire.getAction();
                // The monotonic signed deadline is a single wakeup, including
                // Doze. Clock changes, observations and activation boundaries
                // validate the lease without keeping a 200ms polling thread.
                return true;
            } catch (RuntimeException unavailable) {
                activationFailure = DevourVpnServiceContract.STATUS_DEADLINE_ENFORCEMENT_UNAVAILABLE;
                DevourMobileProtocolHandoff.Validity cleanLease = activeValidity;
                cancelValidityLocked();
                releaseReusableLeaseLocked(cleanLease);
                return false;
            }
        }
    }

    private void cancelValidityLocked() {
        cancelRenewalLocked();
        activeValidity = null;
        validityConnectionStarted = false;
        if (expiryAlarms != null && expiryIntent != null) {
            try {
                expiryAlarms.cancel(expiryIntent);
            } catch (RuntimeException ignored) {
                // A stale generation alarm cannot authorize a new tunnel.
            }
        }
        expiryAlarms = null;
        expiryIntent = null;
        scheduledExpiryAt = Long.MAX_VALUE;
        expiryAction = null;
    }

    private void cancelRenewalAlarmLocked() {
        if (renewalIntent != null) {
            AlarmManager alarms = getSystemService(AlarmManager.class);
            if (alarms != null) try { alarms.cancel(renewalIntent); } catch (RuntimeException ignored) { }
        }
        renewalIntent = null;
        renewalAction = null;
        renewalAt = Long.MAX_VALUE;
        if (renewalTimer != null) { renewalTimer.shutdownNow(); renewalTimer = null; }
    }

    private void finishRenewalAttemptLocked() {
        DevourVpnPreparedStartRegistry.wipe(renewalRequest);
        renewalRequest = null;
        renewalDeadlineAt = Long.MAX_VALUE;
        if (renewalTimeout != null) { renewalTimeout.shutdownNow(); renewalTimeout = null; }
        endOperationLocked(renewalWake);
        renewalWake = null;
    }

    private void cancelRenewalLocked() {
        cancelRenewalAlarmLocked();
        if (renewalRequest != null) {
            try { stopService(new Intent(this, DevourProfileRenewalService.class)); }
            catch (RuntimeException ignored) { }
        }
        ++renewalSerial;
        finishRenewalAttemptLocked();
    }

    private void scheduleRenewalLocked() {
        cancelRenewalAlarmLocked();
        if (terminalStatePublished || packetEngine == null || ownedPlan == null || activeValidity == null
                || !validityConnectionStarted || renewalRequest != null) return;
        long now = SystemClock.elapsedRealtime();
        long hard = Math.min(activeValidity.deadlineElapsedMilliseconds(),
                activeValidity.renewalElapsedMilliseconds(activeValidity.offlineUntil));
        renewalAt = renewalSchedule.next(now,
                activeValidity.renewalElapsedMilliseconds(activeValidity.refreshAfter), hard, interactiveWorkAllowed());
        if (renewalAt == Long.MAX_VALUE) return;
        final String action = ACTION_RENEW + activationGeneration + "." + (++renewalSerial);
        renewalAction = action;
        try {
            AlarmManager alarms = getSystemService(AlarmManager.class);
            if (alarms != null) {
                renewalIntent = PendingIntent.getService(this, NOTIFICATION_ID + 2,
                        new Intent(this, DevourVpnService.class).setAction(action),
                        PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
                alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, renewalAt, renewalIntent);
            }
            // Screen-on renewal is independent of Activity/Qt foreground. This
            // one-shot ordinary timer cannot wake the CPU from suspend.
            if (interactiveWorkAllowed()) {
                renewalTimer = daemonScheduler("DevourProfileRenewalDue");
                renewalTimer.schedule(() -> {
                    synchronized (lifecycleLock) {
                        if (action.equals(renewalAction) && interactiveWorkAllowed() && checkValidityLocked())
                            startRenewalLocked();
                    }
                }, Math.max(0L, renewalAt - now), TimeUnit.MILLISECONDS);
            }
        } catch (RuntimeException unavailable) {
            // Soft alarm failure cannot revoke or extend the current lease.
            cancelRenewalAlarmLocked();
            DevourVpnDiagnostics.renewal(observedEngine, DevourProfileRenewalReason.RENEWAL_ALARM);
        }
    }

    private void startRenewalLocked() {
        if (renewalRequest != null || terminalStatePublished || packetEngine == null || ownedPlan == null
                || activeValidity == null || !validityConnectionStarted) return;
        long now = SystemClock.elapsedRealtime();
        // Allow-idle alarms can be delivered out of order. A stale/early
        // delivery never spends the next lease's background budget.
        if (now < renewalAt) return;
        cancelRenewalAlarmLocked();
        renewalSchedule.attempted(now, interactiveWorkAllowed());
        renewalWake = beginOperationLocked(activationGeneration);
        if (renewalWake == null) { scheduleRenewalLocked(); return; }
        byte[] active = ownedPlan.handoffs[ownedPlan.index];
        if (active == null) { finishRenewalAttemptLocked(); scheduleRenewalLocked(); return; }
        long serial = ++renewalSerial;
        // The worker needs identity metadata only. Keep tunnel secrets in the
        // service-owned plan and compare the renewed payload here at commit.
        renewalRequest = ByteBuffer.allocate(DevourVpnIpc.RENEWAL_CONTEXT_BYTES).order(ByteOrder.LITTLE_ENDIAN)
                .put("RBPR0001".getBytes(StandardCharsets.US_ASCII)).putLong(serial)
                .put(ownedPlan.candidateHashes[ownedPlan.index])
                .put(ownedPlan.binding.getBytes(StandardCharsets.US_ASCII)).putLong(ownedPlan.manifestVersion)
                .putLong(sessionEpoch).array();
        renewalTimeout = daemonScheduler("DevourProfileRenewalDeadline");
        renewalDeadlineAt = now + 55_000L;
        renewalTimeout.schedule(() -> {
            synchronized (lifecycleLock) {
                if (renewalRequest == null || serial != renewalSerial) return;
                DevourVpnDiagnostics.renewal(observedEngine, DevourProfileRenewalReason.WORKER_TIMEOUT);
                try { stopService(new Intent(this, DevourProfileRenewalService.class)); }
                catch (RuntimeException ignored) { }
                finishRenewalAttemptLocked();
                scheduleRenewalLocked();
            }
        }, 55L, TimeUnit.SECONDS);
        try {
            startService(new Intent(this, DevourProfileRenewalService.class));
            DevourVpnDiagnostics.event(580, observedEngine, 0);
        } catch (RuntimeException unavailable) {
            DevourVpnDiagnostics.renewal(observedEngine, DevourProfileRenewalReason.WORKER_START);
            finishRenewalAttemptLocked();
            scheduleRenewalLocked();
        }
    }

    byte[] profileRenewalRequest() {
        synchronized (lifecycleLock) {
            return renewalRequest != null && checkValidityLocked() ? renewalRequest.clone() : null;
        }
    }

    /** A preference for endpoint preparation; it grants no network or lease authority. */
    Network profileRenewalNetwork() {
        synchronized (lifecycleLock) {
            return renewalRequest != null && ownedPlan != null && packetEngine != null
                    && activeValidity != null && !terminalStatePublished ? currentUnderlay : null;
        }
    }

    boolean completeProfileRenewal(byte[] expected, byte[] handoff) {
        synchronized (lifecycleLock) {
            DevourVpnPlan plan = null;
            byte[] cloned = null;
            int[] reason = {DevourProfileRenewalReason.NO_HANDOFF};
            try {
                if (handoff != null && ownedPlan != null && ownedPlan.index >= 0 && ownedPlan.index < ownedPlan.handoffs.length) {
                    int index = ownedPlan.index;
                    cloned = handoff.clone();
                    plan = DevourVpnPlan.validateOwned(new byte[][] {cloned},
                            new byte[][] {ownedPlan.candidateHashes[index].clone()},
                            new byte[][] {ownedPlan.entryDigests[index].clone()}, new Network[] {ownedPlan.networks[index]},
                            rejected -> reason[0] = rejected);
                    if (plan != null) cloned = null; // The validated plan owns this clone until commit or rejection.
                }
                return completeProfileRenewal(expected, plan, plan == null ? reason[0] : 0);
            } finally {
                DevourVpnPreparedStartRegistry.wipe(cloned);
            }
        }
    }

    boolean completeProfileRenewal(byte[] expected, DevourVpnPlan renewed) {
        return completeProfileRenewal(expected, renewed, DevourProfileRenewalReason.NO_HANDOFF);
    }

    boolean completeProfileRenewal(byte[] expected, DevourVpnPlan renewed, int preparationReason) {
        synchronized (lifecycleLock) {
            boolean accepted = false;
            boolean current = renewalRequest != null && Arrays.equals(expected, renewalRequest);
            int reason = DevourProfileRenewalReason.COMPLETION_EXCEPTION;
            try {
                if (expected == null || expected.length != DevourVpnIpc.RENEWAL_CONTEXT_BYTES) { reason = DevourProfileRenewalReason.REQUEST_SIZE; return false; }
                if (!current) { reason = DevourProfileRenewalReason.REQUEST_MISMATCH; return false; }
                if (!checkValidityLocked()) { reason = DevourProfileRenewalReason.CURRENT_VALIDITY; return false; }
                if (ownedPlan == null) { reason = DevourProfileRenewalReason.NO_OWNED_PLAN; return false; }
                if (ownedPlan.index < 0 || ownedPlan.index >= ownedPlan.handoffs.length) { reason = DevourProfileRenewalReason.CURRENT_INDEX; return false; }
                if (renewed == null) { reason = DevourProfileRenewalReason.workerFailure(preparationReason); return false; }
                if (ByteBuffer.wrap(expected).order(ByteOrder.LITTLE_ENDIAN).getLong(120) != sessionEpoch) {
                    reason = DevourProfileRenewalReason.SESSION_EPOCH; return false;
                }
                if (!Arrays.equals(Arrays.copyOfRange(expected, 16, 48), ownedPlan.candidateHashes[ownedPlan.index])) {
                    reason = DevourProfileRenewalReason.REQUEST_CANDIDATE; return false;
                }
                reason = replaceRenewedLeaseLocked(renewed);
                accepted = reason == DevourProfileRenewalReason.ACCEPTED;
                return accepted;
            } catch (RuntimeException rejected) {
                reason = DevourProfileRenewalReason.COMPLETION_EXCEPTION;
                return false;
            } finally {
                if (!accepted && renewed != null) renewed.close();
                if (current && renewalRequest != null && Arrays.equals(expected, renewalRequest)) {
                    finishRenewalAttemptLocked();
                    scheduleRenewalLocked();
                }
                DevourVpnDiagnostics.renewal(observedEngine, reason);
            }
        }
    }

    private int replaceRenewedLeaseLocked(DevourVpnPlan renewed) {
        if (ownedPlan == null) return DevourProfileRenewalReason.REPLACEMENT_NO_PLAN;
        if (activeValidity == null) return DevourProfileRenewalReason.ACTIVE_VALIDITY_MISSING;
        if (renewed.index != 0) return DevourProfileRenewalReason.RENEWED_INDEX;
        if (!Arrays.equals(renewed.candidateHashes[0], ownedPlan.candidateHashes[ownedPlan.index])) return DevourProfileRenewalReason.RENEWED_CANDIDATE;
        if (!Arrays.equals(renewed.entryDigests[0], ownedPlan.entryDigests[ownedPlan.index])) return DevourProfileRenewalReason.RENEWED_ENTRY;
        byte[] handoff = renewed.handoffs[0];
        byte[] previous = ownedPlan.handoffs[ownedPlan.index];
        // Only a newly verified lease for the exact running configuration may
        // renew in place. Old reserve configurations receive no new authority.
        if (previous.length != handoff.length) return DevourProfileRenewalReason.CONFIG_LENGTH;
        for (int i = 0; i < handoff.length; ++i)
            if ((i < 40 || i >= 256) && previous[i] != handoff[i]) return i < 40 ? DevourProfileRenewalReason.CONFIG_HEADER : DevourProfileRenewalReason.CONFIG_PAYLOAD;
        byte[] cloned = handoff.clone();
        DevourMobileProtocolHandoff decoded = null;
        DevourMobileProtocolHandoff.Validity next;
        try {
            decoded = DevourMobileProtocolHandoff.parseOwned(cloned);
            if (decoded == null) return DevourProfileRenewalReason.REPLACEMENT_DECODE;
            next = decoded.validity();
        } finally {
            DevourVpnPreparedStartRegistry.wipe(cloned);
            if (decoded != null) decoded.close();
        }
        if (next == null) return DevourProfileRenewalReason.REPLACEMENT_VALIDITY;
        if (!activeValidity.profileBinding.equals(next.profileBinding)) return DevourProfileRenewalReason.PROFILE_BINDING;
        if (!activeValidity.bootId.equals(next.bootId)) return DevourProfileRenewalReason.BOOT_ID;
        if (next.manifestVersion <= activeValidity.manifestVersion) return DevourProfileRenewalReason.MANIFEST_VERSION;
        if (next.epoch < activeValidity.epoch) return DevourProfileRenewalReason.LEASE_EPOCH;
        if (!next.permits(System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime(),
                DevourAndroidPlatformRuntime.profileValidityBootId(this), true)) return DevourProfileRenewalReason.PERMITS;
        String action = ACTION_EXPIRE + activationGeneration + "." + renewalSerial;
        PendingIntent deadline = null;
        boolean committed = false;
        try {
            if (expiryAlarms == null || (Build.VERSION.SDK_INT >= 31 && !expiryAlarms.canScheduleExactAlarms())) return DevourProfileRenewalReason.ALARM_UNAVAILABLE;
            deadline = PendingIntent.getService(this, NOTIFICATION_ID + 1,
                    new Intent(this, DevourVpnService.class).setAction(action),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            expiryAlarms.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP,
                    next.deadlineElapsedMilliseconds(), deadline);
            if (!DevourProfileValidityStore.acquire(this, next)) return DevourProfileRenewalReason.ACQUIRE;
            PendingIntent oldDeadline = expiryIntent;
            DevourVpnPlan oldPlan = ownedPlan;
            activeValidity = next;
            ownedPlan = renewed;
            if (currentUnderlay != null && !awaitingUnderlay) Arrays.fill(ownedPlan.networks, currentUnderlay);
            expiryIntent = deadline;
            expiryAction = action;
            scheduledExpiryAt = next.deadlineElapsedMilliseconds();
            committed = true;
            // Results admitted by an old reserve epoch cannot join this lease.
            pauseMaintenanceLocked();
            if (reserveThread != null) reserveThread.interrupt();
            reserveThread = null;
            dropReserveLocked();
            oldPlan.close();
            if (oldDeadline != null) try { expiryAlarms.cancel(oldDeadline); } catch (RuntimeException ignored) { }
            renewalSchedule.replaced();
            scheduleUnderlayRetryLocked(activationGeneration);
            updateMaintenanceLocked();
            return DevourProfileRenewalReason.ACCEPTED;
        } catch (RuntimeException unavailable) {
            return committed ? DevourProfileRenewalReason.ACCEPTED : DevourProfileRenewalReason.ALARM_INSTALL;
        } finally {
            if (!committed) {
                try { if (expiryAlarms != null && deadline != null) expiryAlarms.cancel(deadline); }
                catch (RuntimeException ignored) { }
            }
        }
    }

    private static DevourNativePacketEngine.NativeBridge nativeBridgeFor(
            int engine) {
        if (engine == DevourMobileProtocolHandoff.ENGINE_WIREGUARD) {
            return DevourWireGuardNativeBridge.createIfLoaded();
        }
        if (engine
                == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD) {
            return DevourAmneziaWireGuardNativeBridge.createIfLoaded();
        }
        return null;
    }

    private void failAndStop(int failureStatus, boolean prepared) {
        DevourVpnDiagnostics.event(230, 0, failureStatus);
        DevourVpnPreparedStartRegistry.clear();
        synchronized (lifecycleLock) {
            closeTunnelLocked(true);
            removeForegroundLocked();
            terminalStatePublished = true;
            closePlanLocked();
        }
        if (failureStatus == DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED)
            notifyProfileValidityStopped();
        DevourVpnServiceContract.markFailed(failureStatus, prepared);
        stopSelf();
    }

    private void notifyProfileValidityStopped() {
        try {
            NotificationManager manager = getSystemService(NotificationManager.class);
            if (manager == null) return;
            manager.createNotificationChannel(new NotificationChannel(NOTIFICATION_CHANNEL,
                    getString(R.string.devour_vpn_channel_name), NotificationManager.IMPORTANCE_LOW));
            PendingIntent open = PendingIntent.getActivity(this, 0, new Intent(this, DevourActivity.class),
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            // A separate, dismissible notification survives removal of the
            // ongoing foreground-service notification. Android still controls
            // visibility through notification permission and channel settings.
            manager.notify(NOTIFICATION_ID + 3, new Notification.Builder(this, NOTIFICATION_CHANNEL)
                    .setSmallIcon(R.drawable.devour_vpn_status)
                    .setContentTitle(getString(R.string.devour_vpn_notification_title))
                    .setContentText(getString(R.string.devour_vpn_profile_expired))
                    .setContentIntent(open).setAutoCancel(true).build());
            DevourVpnDiagnostics.event(584, 0, 0);
        } catch (RuntimeException unavailable) {
            DevourVpnDiagnostics.event(584, 0, 1);
        }
    }

    private void shutdown() {
        DevourVpnDiagnostics.event(240, 0, DevourVpnServiceContract.STATUS_NONE);
        DevourVpnPreparedStartRegistry.clear();
        synchronized (lifecycleLock) {
            closeTunnelLocked(true);
            removeForegroundLocked();
            terminalStatePublished = true;
            closePlanLocked();
        }
        DevourVpnServiceContract.markStopped(this);
    }

    private void closeTunnelLocked(boolean releaseReusableLease) {
        trafficJournal.setEngine(0);
        DevourMobileProtocolHandoff.Validity cleanLease = activeValidity;
        pauseMaintenanceLocked();
        for (PowerManager.WakeLock wake : operationWakeLocks) {
            if (wake.isHeld()) wake.release();
        }
        operationWakeLocks.clear();
        cancelValidityLocked();
        ++activationGeneration;
        if (probeMonitor != null) { probeMonitor.shutdownNow(); probeMonitor = null; }
        if (reserveThread != null && reserveThread != Thread.currentThread()) reserveThread.interrupt();
        reserveThread = null;
        if (retiringThread != null && retiringThread != Thread.currentThread()) retiringThread.interrupt();
        retiringThread = null;
        if (activationThread != null &&
                activationThread != Thread.currentThread()) {
            activationThread.interrupt();
        }
        activationThread = null;
        if (pendingEngine != null) {
            pendingEngine.close();
            pendingEngine = null;
        }
        if (packetEngine != null) {
            sampleTrafficLocked();
            completedRx = saturatingAdd(completedRx, primaryRx);
            completedTx = saturatingAdd(completedTx, primaryTx);
            packetEngine.close();
            packetEngine = null;
        }
        primaryRx = primaryTx = 0L;
        dropReserveLocked();
        if (retiringEngine != null) {
            completedRx = saturatingAdd(completedRx, retiringRx);
            completedTx = saturatingAdd(completedTx, retiringTx);
            retiringEngine.close();
            retiringEngine = null;
        }
        retiringRx = retiringTx = 0L;
        activeExitFailures = activeEntryFailures = 0;
        activeFailureEvidence = exitFailureLogged = false;
        failureEvidenceAt = -1L;
        rateLimitLogged = false;
        nextReserveAttemptAt = 0L;
        failedReserveEntry = null;
        recoveringMux = false;
        recoveringUnderlay = false;
        cancelUnderlayRetryLocked();
        // Both engines have relinquished their ports before the sole TUN owner.
        if (tunnelMux != null) { tunnelMux.close(); tunnelMux = null; }
        countersAvailable = false;
        if (ownedTunnel != null) {
            try {
                ownedTunnel.close();
            } catch (IOException ignored) {
                // Cleanup remains fail closed; exception text is never logged.
            } finally {
                ownedTunnel = null;
            }
        }
        if (releaseReusableLease) releaseReusableLeaseLocked(cleanLease);
    }

    byte[] trafficJournal(long since, int toggle) { return trafficJournal.query(since, toggle); }

    private void releaseReusableLeaseLocked(DevourMobileProtocolHandoff.Validity cleanLease) {
        // A controlled engine failure/Stop may try another candidate with the
        // same signed tuple. Release only after its TUN/engine are closed and
        // its original clock/deadline still permits continuation. Expiry,
        // rollback and process loss retain the terminal/occupied marker.
        if (cleanLease != null && cleanLease.permits(
                System.currentTimeMillis() / 1000L, SystemClock.elapsedRealtime(),
                DevourAndroidPlatformRuntime.profileValidityBootId(this), false)) {
            boolean released = DevourProfileValidityStore.release(this, cleanLease);
            DevourVpnDiagnostics.event(released ? 250 : 251, 0,
                    released ? DevourVpnServiceContract.STATUS_NONE
                            : DevourVpnServiceContract.STATUS_PROFILE_VALIDITY_REJECTED);
        }
    }

    private void removeForegroundLocked() {
        if (!foreground) {
            return;
        }
        try {
            stopForeground(STOP_FOREGROUND_REMOVE);
        } catch (RuntimeException ignored) {
            // The owned TUN has already been closed; do not leak error text.
        } finally {
            foreground = false;
        }
    }
}
