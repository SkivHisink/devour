package app.devour.client;

import android.app.Activity;
import android.app.ActivityManager;
import android.app.NotificationManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Bundle;
import android.os.Process;
import android.os.SystemClock;
import android.util.Log;
import android.widget.TextView;

import java.lang.reflect.Field;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/**
 * Runs only in a staged, test-signed copy of the generated Android package.
 * Production APK/AAB archives never contain this exported activity. The
 * verifier drives the real system VPN-consent dialog from ADB and accepts only
 * the terminal RBAT0001 log envelope emitted by the normal application UID.
 */
public final class DevourEmulatorAcceptanceActivity extends Activity {
    static final String ACTION_RUN = "app.devour.client.acceptance.RUN";
    static final String ACTION_VERIFY_REVOKED =
            "app.devour.client.acceptance.VERIFY_REVOKED";
    static final String ACTION_VERIFY_WIREGUARD_TUN =
            "app.devour.client.acceptance.VERIFY_WIREGUARD_TUN";
    static final String ACTION_VERIFY_AMNEZIA_WIREGUARD_TUN =
            "app.devour.client.acceptance.VERIFY_AMNEZIA_WIREGUARD_TUN";
    static final String ACTION_VERIFY_XRAY_TUN =
            "app.devour.client.acceptance.VERIFY_XRAY_TUN";
    static final String ACTION_VERIFY_HYSTERIA2_TUN =
            "app.devour.client.acceptance.VERIFY_HYSTERIA2_TUN";
    static final String ACTION_VERIFY_OPENVPN_NATIVE_START =
            "app.devour.client.acceptance.VERIFY_OPENVPN_NATIVE_START";
    static final String ACTION_VERIFY_OPENVPN_CONNECTED_TUN =
            "app.devour.client.acceptance.VERIFY_OPENVPN_CONNECTED_TUN";
    static final String LOG_TAG = "DevourAcceptance";

    private static final String TARGET_PACKAGE = "app.devour.client";
    private static final String SERVICE_CLASS =
            "app.devour.client.DevourVpnService";
    private static final String SERVICE_ACTION_START =
            "app.devour.client.action.START";
    private static final String NOTIFICATION_CHANNEL =
            "devour_vpn_connection_v1";

    private static final int STATUS_NONE = 0;
    private static final int STATUS_CONSENT_REQUIRED = 1;
    private static final int STATUS_CONSENT_PENDING = 2;
    private static final int STATUS_ENGINE_UNAVAILABLE = 5;
    private static final int STATE_CONSENT_REQUIRED = 1;
    private static final int STATE_CONSENT_PENDING = 2;
    private static final int STATE_READY = 3;
    private static final int STATE_STARTING = 4;
    private static final int STATE_ACTIVE = 5;
    private static final int STATE_STOPPING = 6;
    private static final int STATE_FAILED = 8;
    private static final int FLAG_CONSENT_PREPARED = 1;
    private static final int FLAG_FOREGROUND_SERVICE = 1 << 1;
    private static final int FLAG_TUN_OWNED = 1 << 2;
    private static final int FLAG_PACKET_ENGINE_RUNNING = 1 << 3;

    private static final int PLATFORM_STATUS_SUCCESS = 0;
    private static final int PLATFORM_OP_MONITOR_START = 4;
    private static final int PLATFORM_OP_MONITOR_POLL = 5;
    private static final int PLATFORM_OP_MONITOR_STOP = 6;
    private static final int ENDPOINT_STATUS_SUCCESS = 1;
    private static final int ENDPOINT_STATUS_UNAVAILABLE = 2;
    private static final int WIREGUARD_HOST_PORT = 41821;
    private static final int AMNEZIA_WIREGUARD_HOST_PORT = 41822;
    private static final int XRAY_HOST_PORT = 41823;
    private static final int HYSTERIA2_HOST_PORT = 41824;
    private static final int OPENVPN_HOST_PORT = 41825;
    private static final int OPENVPN_CONNECTED_HOST_PORT = 41826;
    private static final String OPENVPN_CA_EXTRA = "rbat_openvpn_ca";
    private static final String OPENVPN_CERTIFICATE_EXTRA =
            "rbat_openvpn_certificate";
    private static final String OPENVPN_PRIVATE_KEY_EXTRA =
            "rbat_openvpn_private_key";
    private static final byte[] WIREGUARD_HOST_ADDRESS =
            new byte[]{10, 0, 2, 2};
    private static final byte[] TUNNELED_TRAFFIC_ADDRESS =
            new byte[]{(byte) 198, 51, 100, 7};

    private static final int OP_QUERY = 0;
    private static final int OP_REQUEST_CONSENT = 1;
    private static final int OP_START = 2;
    private static final int OP_STOP = 3;

    private int passed;
    private boolean terminal;
    private String contractId = "RBAT0001";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        TextView status = new TextView(this);
        status.setText("Devour Android emulator acceptance is running");
        status.setTextSize(18.0f);
        status.setPadding(32, 32, 32, 32);
        setContentView(status);

        try {
            String action = getIntent().getAction();
            if (ACTION_VERIFY_WIREGUARD_TUN.equals(action)) {
                contractId = "RBAT0002";
            } else if (ACTION_VERIFY_AMNEZIA_WIREGUARD_TUN.equals(action)) {
                contractId = "RBAT0003";
            } else if (ACTION_VERIFY_XRAY_TUN.equals(action)) {
                contractId = "RBAT0004";
            } else if (ACTION_VERIFY_HYSTERIA2_TUN.equals(action)) {
                contractId = "RBAT0005";
            } else if (ACTION_VERIFY_OPENVPN_NATIVE_START.equals(action)) {
                contractId = "RBAT0006";
            } else if (ACTION_VERIFY_OPENVPN_CONNECTED_TUN.equals(action)) {
                contractId = "RBAT0007";
            }
            verifyIdentity();
            if (ACTION_VERIFY_REVOKED.equals(action)) {
                verifyRevoked();
                finishPass("revocation");
                return;
            }
            if (ACTION_VERIFY_WIREGUARD_TUN.equals(action)) {
                require(DevourWireGuardNativeBridge.isLoaded(),
                        "WireGuard JNI library did not load in isolation");
                pass();
                Response ready = Response.decode(
                        DevourVpnServiceContract.transact(this, OP_QUERY));
                require(ready.status == STATUS_NONE
                                && ready.state == STATE_READY
                                && ready.flags == FLAG_CONSENT_PREPARED,
                        "accepted VPN consent did not remain READY");
                Thread activeTunnelTest = new Thread(
                        this::runWireGuardTunTest,
                        "DevourEmulatorWireGuardTunAcceptance");
                activeTunnelTest.setDaemon(true);
                activeTunnelTest.start();
                return;
            }
            if (ACTION_VERIFY_XRAY_TUN.equals(action)
                    || ACTION_VERIFY_HYSTERIA2_TUN.equals(action)) {
                require(DevourUserspaceNativeBridge.isLoaded(),
                        "sing-box JNI library did not load in isolation");
                pass();
                Response ready = Response.decode(
                        DevourVpnServiceContract.transact(this, OP_QUERY));
                require(ready.status == STATUS_NONE
                                && ready.state == STATE_READY
                                && ready.flags == FLAG_CONSENT_PREPARED,
                        "accepted VPN consent did not remain READY");
                boolean hysteria2 = ACTION_VERIFY_HYSTERIA2_TUN.equals(action);
                Thread activeTunnelTest = new Thread(
                        () -> runUserspaceTunTest(hysteria2),
                        hysteria2
                                ? "DevourEmulatorHysteria2TunAcceptance"
                                : "DevourEmulatorXrayTunAcceptance");
                activeTunnelTest.setDaemon(true);
                activeTunnelTest.start();
                return;
            }
            if (ACTION_VERIFY_OPENVPN_NATIVE_START.equals(action)) {
                require(DevourOpenVpnNativeBridge.isLoaded(),
                        "OpenVPN3 JNI library did not load in isolation");
                pass();
                Response ready = Response.decode(
                        DevourVpnServiceContract.transact(this, OP_QUERY));
                require(ready.status == STATUS_NONE
                                && ready.state == STATE_READY
                                && ready.flags == FLAG_CONSENT_PREPARED,
                        "accepted VPN consent did not remain READY");
                Thread nativeStartTest = new Thread(
                        this::runOpenVpnNativeStartTest,
                        "DevourEmulatorOpenVpnNativeStartAcceptance");
                nativeStartTest.setDaemon(true);
                nativeStartTest.start();
                return;
            }
            if (ACTION_VERIFY_OPENVPN_CONNECTED_TUN.equals(action)) {
                require(DevourOpenVpnNativeBridge.isLoaded(),
                        "OpenVPN3 JNI library did not load in isolation");
                pass();
                Response ready = Response.decode(
                        DevourVpnServiceContract.transact(this, OP_QUERY));
                require(ready.status == STATUS_NONE
                                && ready.state == STATE_READY
                                && ready.flags == FLAG_CONSENT_PREPARED,
                        "accepted VPN consent did not remain READY");
                Thread connectedTunTest = new Thread(
                        this::runOpenVpnConnectedTunTest,
                        "DevourEmulatorOpenVpnConnectedTunAcceptance");
                connectedTunTest.setDaemon(true);
                connectedTunTest.start();
                return;
            }
            if (ACTION_VERIFY_AMNEZIA_WIREGUARD_TUN.equals(action)) {
                require(DevourAmneziaWireGuardNativeBridge.isLoaded(),
                        "AmneziaWG JNI library did not load in isolation");
                pass();
                Response ready = Response.decode(
                        DevourVpnServiceContract.transact(this, OP_QUERY));
                require(ready.status == STATUS_NONE
                                && ready.state == STATE_READY
                                && ready.flags == FLAG_CONSENT_PREPARED,
                        "accepted VPN consent did not remain READY");
                Thread activeTunnelTest = new Thread(
                        this::runAmneziaWireGuardTunTest,
                        "DevourEmulatorAmneziaWireGuardTunAcceptance");
                activeTunnelTest.setDaemon(true);
                activeTunnelTest.start();
                return;
            }
            require(ACTION_RUN.equals(action),
                    "invalid acceptance action");
            verifySharedProcessNativeLibrary();
            Response initial = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_QUERY));
            require(initial.status == STATUS_CONSENT_REQUIRED
                            && initial.state == STATE_CONSENT_REQUIRED
                            && initial.flags == 0,
                    "fresh package did not require VPN consent");

            Response pending = Response.decode(
                    DevourVpnServiceContract.transact(
                            this, OP_REQUEST_CONSENT));
            require(pending.status == STATUS_CONSENT_PENDING
                            && pending.state == STATE_CONSENT_PENDING,
                    "system VPN-consent activity was not requested");
            Log.i(LOG_TAG, "RBAT0001 CONSENT_PENDING uid="
                    + Process.myUid());
        } catch (Throwable failure) {
            finishFailure(failure);
        }
    }

    @Override
    protected void onActivityResult(
            int requestCode,
            int resultCode,
            Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        DevourVpnServiceContract.onConsentActivityResult(
                this, requestCode, resultCode);
        if (terminal) {
            return;
        }
        try {
            Response ready = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_QUERY));
            require(resultCode == Activity.RESULT_OK
                            && ready.status == STATUS_NONE
                            && ready.state == STATE_READY
                            && ready.flags == FLAG_CONSENT_PREPARED,
                    "system VPN consent did not reach READY");
            pass();
            Thread serviceTest = new Thread(
                    this::runFailClosedServiceTest,
                    "DevourEmulatorAcceptance");
            serviceTest.setDaemon(true);
            serviceTest.start();
        } catch (Throwable failure) {
            finishFailure(failure);
        }
    }

    private void verifyIdentity() throws Exception {
        int packageUid = getPackageManager().getPackageUid(
                TARGET_PACKAGE, 0);
        require(Process.myUid() == packageUid,
                "acceptance activity is not running under the package UID");
        require(Build.VERSION.SDK_INT == 36,
                "acceptance requires Android API 36");
        require(Build.SUPPORTED_ABIS.length > 0
                        && "x86_64".equals(Build.SUPPORTED_ABIS[0]),
                "acceptance requires the x86_64 package and emulator");
        pass();
    }

    private void verifySharedProcessNativeLibrary() {
        // OpenVPN3 is the only packet engine here that is not an independent
        // Go c-shared runtime. Each Go family is loaded and exercised only by
        // its dedicated action after the verifier force-stops this process.
        require(DevourOpenVpnNativeBridge.isLoaded(),
                "OpenVPN3 JNI library did not load");
        pass();
    }

    private void runFailClosedServiceTest() {
        try {
            Response integerStart = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_START));
            require(integerStart.state == STATE_READY
                            && integerStart.flags == FLAG_CONSENT_PREPARED,
                    "integer-only start did not remain fail closed");

            Class<?> contract = DevourVpnServiceContract.class;
            Field status = privateStaticField(contract, "status");
            Field state = privateStaticField(contract, "state");
            Field foreground = privateStaticField(
                    contract, "foregroundService");
            Field generation = privateStaticField(contract, "generation");
            long generationBeforeService = generation.getLong(null);

            Intent start = new Intent();
            start.setComponent(new ComponentName(
                    TARGET_PACKAGE, SERVICE_CLASS));
            start.setAction(SERVICE_ACTION_START);
            startForegroundService(start);

            boolean sawStarting = false;
            boolean sawForeground = false;
            boolean sawFailure = false;
            long deadline = SystemClock.elapsedRealtime() + 10_000L;
            while (SystemClock.elapsedRealtime() < deadline) {
                int currentState = state.getInt(null);
                int currentStatus = status.getInt(null);
                sawStarting |= currentState == STATE_STARTING;
                sawForeground |= foreground.getBoolean(null);
                sawFailure |= currentState == STATE_FAILED
                        && currentStatus == STATUS_ENGINE_UNAVAILABLE;
                if (sawStarting && sawForeground && sawFailure
                        && !serviceRunning()) {
                    break;
                }
                SystemClock.sleep(2L);
            }

            NotificationManager notifications =
                    getSystemService(NotificationManager.class);
            boolean channelCreated = notifications != null
                    && notifications.getNotificationChannel(
                            NOTIFICATION_CHANNEL) != null;
            long generationDelta = generation.getLong(null)
                    - generationBeforeService;
            // STARTING/foreground can be shorter than a Java polling turn
            // when the deliberately absent prepared profile fails instantly.
            // Two contract generations plus the service-created channel prove
            // that markForegroundService() preceded markFailed().
            boolean startingProven = sawStarting || generationDelta >= 2L;
            boolean foregroundProven = sawForeground
                    || (generationDelta >= 2L && channelCreated);

            Log.i(LOG_TAG, "RBAT0001 SERVICE starting=" + startingProven
                    + " foreground=" + foregroundProven
                    + " failure=" + sawFailure
                    + " running=" + serviceRunning());

            require(startingProven,
                    "foreground VPN service never entered STARTING");
            require(foregroundProven,
                    "foreground VPN service did not own its notification");
            require(sawFailure,
                    "missing prepared profile did not fail closed");
            waitUntilServiceStops(10_000L);

            require(channelCreated,
                    "foreground notification channel was not created");
            require(notifications.getActiveNotifications().length == 0,
                    "failed service left an active notification");

            ConnectivityManager connectivity =
                    getSystemService(ConnectivityManager.class);
            require(connectivity != null,
                    "ConnectivityManager unavailable");
            Network active = connectivity.getActiveNetwork();
            NetworkCapabilities capabilities = active == null
                    ? null : connectivity.getNetworkCapabilities(active);
            require(capabilities == null
                            || !capabilities.hasTransport(
                                    NetworkCapabilities.TRANSPORT_VPN),
                    "failed service left a VPN transport active");

            Response stopped = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_STOP));
            require(stopped.state == STATE_READY
                            && stopped.flags == FLAG_CONSENT_PREPARED,
                    "idempotent stop did not return to READY");
            pass();
            runOnUiThread(() -> finishPass("runtime"));
        } catch (Throwable failure) {
            runOnUiThread(() -> finishFailure(failure));
        }
    }

    private void verifyRevoked() {
        Response revoked = Response.decode(
                DevourVpnServiceContract.transact(this, OP_QUERY));
        require(revoked.status == STATUS_CONSENT_REQUIRED
                        && revoked.state == STATE_CONSENT_REQUIRED
                        && revoked.flags == 0,
                "revoked consent did not return to CONSENT_REQUIRED");
        pass();
    }

    private void runWireGuardTunTest() {
        runWireGuardFamilyTunTest(false);
    }

    private void runAmneziaWireGuardTunTest() {
        runWireGuardFamilyTunTest(true);
    }

    private void runWireGuardFamilyTunTest(boolean amneziaWireGuard) {
        long monitorToken = 0L;
        String protocolName = amneziaWireGuard
                ? "AmneziaWG" : "WireGuard";
        int hostPort = amneziaWireGuard
                ? AMNEZIA_WIREGUARD_HOST_PORT : WIREGUARD_HOST_PORT;
        try {
            PlatformResponse monitor = PlatformResponse.decode(
                    DevourAndroidPlatformRuntime.transact(
                            this,
                            PLATFORM_OP_MONITOR_START,
                            0L,
                            0L,
                            ""),
                    PLATFORM_OP_MONITOR_START);
            require(monitor.status == PLATFORM_STATUS_SUCCESS
                            && monitor.token != 0L
                            && monitor.generation > 0L,
                    "validated underlay monitor did not start");
            monitorToken = monitor.token;

            PreparedEndpoint endpoint = prepareEndpoint(
                    monitorToken,
                    monitor.generation,
                    10_000L,
                    hostPort);
            require(endpoint != null,
                    "one-use endpoint route capability was unavailable");
            byte[] handoff = amneziaWireGuard
                    ? DevourEmulatorAmneziaWireGuardFixture.validEnvelope(
                            endpoint.address,
                            hostPort)
                    : DevourEmulatorWireGuardFixture.validEnvelope(
                            endpoint.address,
                            hostPort);
            Response starting = Response.decode(
                    DevourVpnServiceContract.requestPreparedStart(
                            this,
                            handoff,
                            endpoint.routeToken));
            require(starting.status == STATUS_NONE
                            && starting.state == STATE_STARTING
                            && starting.flags == FLAG_CONSENT_PREPARED,
                    "prepared " + protocolName
                            + " service did not enter STARTING");

            Response active = waitForState(STATE_ACTIVE, 15_000L);
            int activeFlags = FLAG_CONSENT_PREPARED
                    | FLAG_FOREGROUND_SERVICE
                    | FLAG_TUN_OWNED
                    | FLAG_PACKET_ENGINE_RUNNING;
            require(active.status == STATUS_NONE
                            && active.flags == activeFlags
                            && serviceRunning(),
                    protocolName + " TUN/engine did not become ACTIVE");
            NotificationManager notifications =
                    getSystemService(NotificationManager.class);
            require(notifications != null
                            && notifications.getActiveNotifications().length
                            == 1,
                    "active " + protocolName
                            + " service did not own one notification");
            require(ownedVpnTransportIsActive(),
                    "owned Android VPN transport is not active");
            pass();

            SystemClock.sleep(2_000L);
            Response stopping = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_STOP));
            require(stopping.state == STATE_STOPPING,
                    "active " + protocolName
                            + " service did not enter STOPPING");
            waitUntilServiceStops(10_000L);
            Response stopped = waitForState(STATE_READY, 10_000L);
            require(stopped.status == STATUS_NONE
                            && stopped.flags == FLAG_CONSENT_PREPARED,
                    protocolName + " service did not return to READY");
            require(notifications.getActiveNotifications().length == 0,
                    "stopped " + protocolName
                            + " service left a notification");
            require(waitUntilVpnTransportStops(10_000L),
                    "stopped " + protocolName
                            + " service left a VPN transport");
            pass();

            if (amneziaWireGuard) {
                Log.i(LOG_TAG,
                        "RBAT0003 ACTIVE_AWG starting=true foreground=true"
                        + " tun=true engine=true service=true vpn=true"
                        + " cleanup=true");
                runOnUiThread(() -> finishPass("amnezia-wireguard-tun"));
            } else {
                Log.i(LOG_TAG,
                        "RBAT0002 ACTIVE_WG starting=true foreground=true"
                        + " tun=true engine=true service=true vpn=true"
                        + " cleanup=true");
                runOnUiThread(() -> finishPass("wireguard-tun"));
            }
        } catch (Throwable failure) {
            try {
                DevourVpnServiceContract.transact(this, OP_STOP);
                waitUntilServiceStops(10_000L);
                waitUntilVpnTransportStops(10_000L);
            } catch (Throwable ignored) {
                // The verifier performs a second external cleanup audit.
            }
            runOnUiThread(() -> finishFailure(failure));
        } finally {
            if (monitorToken != 0L) {
                DevourAndroidPlatformRuntime.transact(
                        this,
                        PLATFORM_OP_MONITOR_STOP,
                        monitorToken,
                        0L,
                        "");
            }
        }
    }

    private void runUserspaceTunTest(boolean hysteria2) {
        long monitorToken = 0L;
        String protocolName = hysteria2 ? "Hysteria2" : "Xray/Reality";
        int hostPort = hysteria2 ? HYSTERIA2_HOST_PORT : XRAY_HOST_PORT;
        try {
            PlatformResponse monitor = PlatformResponse.decode(
                    DevourAndroidPlatformRuntime.transact(
                            this,
                            PLATFORM_OP_MONITOR_START,
                            0L,
                            0L,
                            ""),
                    PLATFORM_OP_MONITOR_START);
            require(monitor.status == PLATFORM_STATUS_SUCCESS
                            && monitor.token != 0L
                            && monitor.generation > 0L,
                    "validated underlay monitor did not start");
            monitorToken = monitor.token;

            PreparedEndpoint endpoint = prepareEndpoint(
                    monitorToken,
                    monitor.generation,
                    10_000L,
                    hostPort);
            require(endpoint != null,
                    "one-use endpoint route capability was unavailable");
            byte[] handoff = hysteria2
                    ? DevourEmulatorUserspaceFixture.validHysteriaEnvelope(
                            endpoint.address,
                            hostPort,
                            "hysteria2",
                            false)
                    : DevourEmulatorUserspaceFixture.validXrayEnvelope(
                            endpoint.address,
                            hostPort);
            Response starting = Response.decode(
                    DevourVpnServiceContract.requestPreparedStart(
                            this,
                            handoff,
                            endpoint.routeToken));
            require(starting.status == STATUS_NONE
                            && starting.state == STATE_STARTING
                            && starting.flags == FLAG_CONSENT_PREPARED,
                    "prepared " + protocolName
                            + " service did not enter STARTING");

            Response active = waitForState(STATE_ACTIVE, 15_000L);
            int activeFlags = FLAG_CONSENT_PREPARED
                    | FLAG_FOREGROUND_SERVICE
                    | FLAG_TUN_OWNED
                    | FLAG_PACKET_ENGINE_RUNNING;
            require(active.status == STATUS_NONE
                            && active.flags == activeFlags
                            && serviceRunning(),
                    protocolName + " TUN/engine did not become ACTIVE");
            NotificationManager notifications =
                    getSystemService(NotificationManager.class);
            require(notifications != null
                            && notifications.getActiveNotifications().length
                            == 1,
                    "active " + protocolName
                            + " service did not own one notification");
            Network ownedVpn = ownedVpnNetwork();
            require(ownedVpn != null,
                    "owned Android VPN transport is not active");
            Log.i(LOG_TAG, hysteria2
                    ? "RBAT0005 TUN_READY externalTrafficRequired=true"
                    : "RBAT0004 TUN_READY externalTrafficRequired=true");
            SystemClock.sleep(1_000L);
            SystemClock.sleep(500L);
            require(generateTunneledTraffic(hysteria2, ownedVpn),
                    protocolName + " test traffic was not submitted to TUN");
            pass();

            SystemClock.sleep(3_000L);
            Response stopping = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_STOP));
            require(stopping.state == STATE_STOPPING,
                    "active " + protocolName
                            + " service did not enter STOPPING");
            waitUntilServiceStops(10_000L);
            Response stopped = waitForState(STATE_READY, 10_000L);
            require(stopped.status == STATUS_NONE
                            && stopped.flags == FLAG_CONSENT_PREPARED,
                    protocolName + " service did not return to READY");
            require(notifications.getActiveNotifications().length == 0,
                    "stopped " + protocolName
                            + " service left a notification");
            require(waitUntilVpnTransportStops(10_000L),
                    "stopped " + protocolName
                            + " service left a VPN transport");
            pass();

            if (hysteria2) {
                Log.i(LOG_TAG,
                        "RBAT0005 ACTIVE_HY2 starting=true foreground=true"
                        + " tun=true engine=true service=true vpn=true"
                        + " tunneledTraffic=true cleanup=true");
                runOnUiThread(() -> finishPass("hysteria2-tun"));
            } else {
                Log.i(LOG_TAG,
                        "RBAT0004 ACTIVE_XRAY starting=true foreground=true"
                        + " tun=true engine=true service=true vpn=true"
                        + " tunneledTraffic=true cleanup=true");
                runOnUiThread(() -> finishPass("xray-reality-tun"));
            }
        } catch (Throwable failure) {
            try {
                DevourVpnServiceContract.transact(this, OP_STOP);
                waitUntilServiceStops(10_000L);
                waitUntilVpnTransportStops(10_000L);
            } catch (Throwable ignored) {
                // The verifier performs a second external cleanup audit.
            }
            runOnUiThread(() -> finishFailure(failure));
        } finally {
            if (monitorToken != 0L) {
                DevourAndroidPlatformRuntime.transact(
                        this,
                        PLATFORM_OP_MONITOR_STOP,
                        monitorToken,
                        0L,
                        "");
            }
        }
    }

    private void runOpenVpnNativeStartTest() {
        long monitorToken = 0L;
        try {
            PlatformResponse monitor = PlatformResponse.decode(
                    DevourAndroidPlatformRuntime.transact(
                            this,
                            PLATFORM_OP_MONITOR_START,
                            0L,
                            0L,
                            ""),
                    PLATFORM_OP_MONITOR_START);
            require(monitor.status == PLATFORM_STATUS_SUCCESS
                            && monitor.token != 0L
                            && monitor.generation > 0L,
                    "validated underlay monitor did not start");
            monitorToken = monitor.token;

            PreparedEndpoint endpoint = prepareEndpoint(
                    monitorToken,
                    monitor.generation,
                    10_000L,
                    OPENVPN_HOST_PORT);
            require(endpoint != null,
                    "one-use OpenVPN endpoint route capability was unavailable");
            long protectionCountBefore =
                    DevourOpenVpnNativeBridge
                            .successfulSocketProtectionCount();
            byte[] handoff = DevourEmulatorOpenVpnFixture.validEnvelope(
                    endpoint.address,
                    OPENVPN_HOST_PORT);
            Response starting = Response.decode(
                    DevourVpnServiceContract.requestPreparedStart(
                            this,
                            handoff,
                            endpoint.routeToken));
            require(starting.status == STATUS_NONE
                            && starting.state == STATE_STARTING
                            && starting.flags == FLAG_CONSENT_PREPARED,
                    "prepared OpenVPN service did not enter STARTING");

            NotificationManager notifications =
                    getSystemService(NotificationManager.class);
            require(notifications != null,
                    "NotificationManager unavailable");
            boolean protectedAndBound = false;
            Response observed = starting;
            long deadline = SystemClock.elapsedRealtime() + 20_000L;
            while (SystemClock.elapsedRealtime() < deadline) {
                observed = Response.decode(
                        DevourVpnServiceContract.transact(this, OP_QUERY));
                require(observed.state != STATE_FAILED,
                        "OpenVPN native start failed before underlay traffic");
                require(observed.state != STATE_ACTIVE,
                        "non-responsive fixture unexpectedly reached ACTIVE");
                protectedAndBound = DevourOpenVpnNativeBridge
                        .successfulSocketProtectionCount()
                        > protectionCountBefore;
                if (protectedAndBound
                        && observed.state == STATE_STARTING
                        && observed.flags == (FLAG_CONSENT_PREPARED
                        | FLAG_FOREGROUND_SERVICE)
                        && serviceRunning()
                        && notifications.getActiveNotifications().length
                        == 1) {
                    break;
                }
                SystemClock.sleep(20L);
            }
            require(protectedAndBound,
                    "OpenVPN3 did not protect and bind its underlay socket");
            require(observed.state == STATE_STARTING
                            && observed.flags == (FLAG_CONSENT_PREPARED
                            | FLAG_FOREGROUND_SERVICE)
                            && serviceRunning(),
                    "OpenVPN native engine did not remain fail-closed STARTING");
            require(notifications.getActiveNotifications().length == 1,
                    "starting OpenVPN service did not own one notification");
            require(!ownedVpnTransportIsActive(),
                    "OpenVPN created a VPN transport before server negotiation");
            pass();

            Log.i(LOG_TAG,
                    "RBAT0006 NATIVE_START starting=true foreground=true"
                    + " protect=true outboundTrafficRequired=true"
                    + " externalServerRequired=true connected=false"
                    + " tun=false vpn=false");
            SystemClock.sleep(3_000L);

            Response stopping = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_STOP));
            require(stopping.state == STATE_STOPPING,
                    "starting OpenVPN service did not enter STOPPING");
            waitUntilServiceStops(10_000L);
            Response stopped = waitForState(STATE_READY, 10_000L);
            require(stopped.status == STATUS_NONE
                            && stopped.flags == FLAG_CONSENT_PREPARED,
                    "OpenVPN service did not return to READY");
            require(notifications.getActiveNotifications().length == 0,
                    "stopped OpenVPN service left a notification");
            require(waitUntilVpnTransportStops(10_000L),
                    "stopped OpenVPN service left a VPN transport");
            pass();

            Log.i(LOG_TAG,
                    "RBAT0006 OPENVPN_NATIVE starting=true foreground=true"
                    + " protect=true outbound=true connected=false tun=false"
                    + " vpn=false cleanup=true");
            runOnUiThread(() -> finishPass("openvpn-native-start"));
        } catch (Throwable failure) {
            try {
                DevourVpnServiceContract.transact(this, OP_STOP);
                waitUntilServiceStops(10_000L);
                waitUntilVpnTransportStops(10_000L);
            } catch (Throwable ignored) {
                // The verifier performs a second external cleanup audit.
            }
            runOnUiThread(() -> finishFailure(failure));
        } finally {
            if (monitorToken != 0L) {
                DevourAndroidPlatformRuntime.transact(
                        this,
                        PLATFORM_OP_MONITOR_STOP,
                        monitorToken,
                        0L,
                        "");
            }
        }
    }

    private void runOpenVpnConnectedTunTest() {
        long monitorToken = 0L;
        byte[] caCertificate = null;
        byte[] clientCertificate = null;
        byte[] clientPrivateKey = null;
        try {
            caCertificate = requiredIntentBytes(OPENVPN_CA_EXTRA);
            clientCertificate = requiredIntentBytes(
                    OPENVPN_CERTIFICATE_EXTRA);
            clientPrivateKey = requiredIntentBytes(
                    OPENVPN_PRIVATE_KEY_EXTRA);

            PlatformResponse monitor = PlatformResponse.decode(
                    DevourAndroidPlatformRuntime.transact(
                            this,
                            PLATFORM_OP_MONITOR_START,
                            0L,
                            0L,
                            ""),
                    PLATFORM_OP_MONITOR_START);
            require(monitor.status == PLATFORM_STATUS_SUCCESS
                            && monitor.token != 0L
                            && monitor.generation > 0L,
                    "validated underlay monitor did not start");
            monitorToken = monitor.token;

            PreparedEndpoint endpoint = prepareEndpoint(
                    monitorToken,
                    monitor.generation,
                    10_000L,
                    OPENVPN_CONNECTED_HOST_PORT);
            require(endpoint != null,
                    "one-use OpenVPN endpoint route capability was unavailable");
            long protectionCountBefore = DevourOpenVpnNativeBridge
                    .successfulSocketProtectionCount();
            byte[] handoff = DevourEmulatorOpenVpnFixture.validEnvelope(
                    endpoint.address,
                    OPENVPN_CONNECTED_HOST_PORT,
                    caCertificate,
                    clientCertificate,
                    clientPrivateKey);
            Arrays.fill(caCertificate, (byte) 0);
            Arrays.fill(clientCertificate, (byte) 0);
            Arrays.fill(clientPrivateKey, (byte) 0);
            caCertificate = null;
            clientCertificate = null;
            clientPrivateKey = null;

            Response starting = Response.decode(
                    DevourVpnServiceContract.requestPreparedStart(
                            this,
                            handoff,
                            endpoint.routeToken));
            require(starting.status == STATUS_NONE
                            && starting.state == STATE_STARTING
                            && starting.flags == FLAG_CONSENT_PREPARED,
                    "prepared OpenVPN service did not enter STARTING");

            Response active;
            try {
                active = waitForState(STATE_ACTIVE, 35_000L);
            } catch (Throwable ignored) {
                throw new IllegalStateException(
                        "OpenVPN_tunnel_stage_"
                        + DevourOpenVpnNativeBridge
                                .lastTunnelCallbackStage()
                        + "_event_"
                        + DevourOpenVpnNativeBridge.lastNativeEvent());
            }
            int activeFlags = FLAG_CONSENT_PREPARED
                    | FLAG_FOREGROUND_SERVICE
                    | FLAG_TUN_OWNED
                    | FLAG_PACKET_ENGINE_RUNNING;
            require(active.status == STATUS_NONE
                            && active.flags == activeFlags
                            && serviceRunning(),
                    "OpenVPN TUN/engine did not become ACTIVE");
            require(DevourOpenVpnNativeBridge
                            .successfulSocketProtectionCount()
                            > protectionCountBefore,
                    "OpenVPN3 did not protect and bind its underlay socket");
            NotificationManager notifications =
                    getSystemService(NotificationManager.class);
            require(notifications != null
                            && notifications.getActiveNotifications().length
                            == 1,
                    "active OpenVPN service did not own one notification");
            Network ownedVpn = ownedVpnNetwork();
            require(ownedVpn != null,
                    "owned OpenVPN Android VPN transport is not active");
            Log.i(LOG_TAG,
                    "RBAT0007 TUN_READY externalTrafficRequired=true"
                    + " connected=true");
            SystemClock.sleep(750L);
            require(generateOpenVpnTunneledTraffic(ownedVpn),
                    "OpenVPN test traffic was not submitted to TUN");
            pass();
            Log.i(LOG_TAG,
                    "RBAT0007 TRAFFIC_SUBMITTED tunneledTraffic=true");

            SystemClock.sleep(3_000L);
            Response stopping = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_STOP));
            require(stopping.state == STATE_STOPPING,
                    "active OpenVPN service did not enter STOPPING");
            waitUntilServiceStops(10_000L);
            Response stopped = waitForState(STATE_READY, 10_000L);
            require(stopped.status == STATUS_NONE
                            && stopped.flags == FLAG_CONSENT_PREPARED,
                    "OpenVPN service did not return to READY");
            require(notifications.getActiveNotifications().length == 0,
                    "stopped OpenVPN service left a notification");
            require(waitUntilVpnTransportStops(10_000L),
                    "stopped OpenVPN service left a VPN transport");
            pass();

            Log.i(LOG_TAG,
                    "RBAT0007 ACTIVE_OPENVPN starting=true foreground=true"
                    + " tun=true engine=true service=true vpn=true"
                    + " connected=true tunneledTraffic=true cleanup=true");
            runOnUiThread(() -> finishPass("openvpn-connected-tun"));
        } catch (Throwable failure) {
            try {
                DevourVpnServiceContract.transact(this, OP_STOP);
                waitUntilServiceStops(10_000L);
                waitUntilVpnTransportStops(10_000L);
            } catch (Throwable ignored) {
                // The verifier performs a second external cleanup audit.
            }
            runOnUiThread(() -> finishFailure(failure));
        } finally {
            if (caCertificate != null) {
                Arrays.fill(caCertificate, (byte) 0);
            }
            if (clientCertificate != null) {
                Arrays.fill(clientCertificate, (byte) 0);
            }
            if (clientPrivateKey != null) {
                Arrays.fill(clientPrivateKey, (byte) 0);
            }
            if (monitorToken != 0L) {
                DevourAndroidPlatformRuntime.transact(
                        this,
                        PLATFORM_OP_MONITOR_STOP,
                        monitorToken,
                        0L,
                        "");
            }
        }
    }

    private byte[] requiredIntentBytes(String name) {
        String encoded = getIntent().getStringExtra(name);
        require(encoded != null && encoded.length() >= 64
                        && encoded.length() <= 48 * 1024,
                "missing bounded OpenVPN test credential");
        byte[] decoded = Base64.getDecoder().decode(encoded);
        require(decoded.length >= 64 && decoded.length <= 32 * 1024,
                "invalid bounded OpenVPN test credential");
        return decoded;
    }

    private boolean generateOpenVpnTunneledTraffic(Network ownedVpn) {
        if (ownedVpn == null) {
            return false;
        }
        try (DatagramSocket socket = new DatagramSocket()) {
            ownedVpn.bindSocket(socket);
            byte[] payload = "RBAT0007".getBytes(
                    StandardCharsets.US_ASCII);
            InetAddress destination = InetAddress.getByAddress(
                    TUNNELED_TRAFFIC_ADDRESS);
            socket.send(new DatagramPacket(
                    payload,
                    payload.length,
                    destination,
                    41828));
            Arrays.fill(payload, (byte) 0);
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private boolean generateTunneledTraffic(
            boolean hysteria2,
            Network ownedVpn) {
        if (ownedVpn == null) {
            return false;
        }
        try {
            InetAddress destination = InetAddress.getByAddress(
                    TUNNELED_TRAFFIC_ADDRESS);
            if (hysteria2) {
                try (DatagramSocket socket = new DatagramSocket()) {
                    ownedVpn.bindSocket(socket);
                    byte[] payload = "RBAT0005".getBytes(
                            StandardCharsets.US_ASCII);
                    socket.send(new DatagramPacket(
                            payload,
                            payload.length,
                            destination,
                            443));
                }
                return true;
            }
            try (Socket socket = ownedVpn.getSocketFactory().createSocket()) {
                try {
                    socket.connect(
                            new InetSocketAddress(destination, 443),
                            2_500);
                } catch (Throwable expectedForNonResponsiveFixture) {
                    // The host verifier observes the outer Reality transport;
                    // the test endpoint deliberately does not complete it.
                }
            }
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    private PreparedEndpoint prepareEndpoint(
            long monitorToken,
            long initialGeneration,
            long timeoutMilliseconds,
            int hostPort) {
        long generation = initialGeneration;
        long deadline = SystemClock.elapsedRealtime() + timeoutMilliseconds;
        while (SystemClock.elapsedRealtime() < deadline) {
            byte[] response = DevourAndroidPlatformRuntime.prepareEndpoint(
                    this,
                    monitorToken,
                    generation,
                    numericEndpointRequest(
                            WIREGUARD_HOST_ADDRESS,
                            hostPort));
            if (response != null && response.length == 44
                    && matchesAscii(response, 0, "RBEQ0001")) {
                int status = response[8] & 0xff;
                if (status == ENDPOINT_STATUS_SUCCESS
                        && response[9] == 4) {
                    byte[] address = Arrays.copyOfRange(response, 12, 16);
                    byte[] routeToken = Arrays.copyOfRange(
                            response, 28, 44);
                    require(Arrays.equals(
                                    address,
                                    WIREGUARD_HOST_ADDRESS),
                            "prepared endpoint address changed");
                    return new PreparedEndpoint(address, routeToken);
                }
                require(status == ENDPOINT_STATUS_UNAVAILABLE,
                        "endpoint preparation failed closed");
            }
            PlatformResponse poll = PlatformResponse.decode(
                    DevourAndroidPlatformRuntime.transact(
                            this,
                            PLATFORM_OP_MONITOR_POLL,
                            monitorToken,
                            generation,
                            ""),
                    PLATFORM_OP_MONITOR_POLL);
            require(poll.status == PLATFORM_STATUS_SUCCESS
                            && poll.token == monitorToken
                            && poll.generation >= generation,
                    "underlay monitor poll failed");
            generation = poll.generation;
            SystemClock.sleep(50L);
        }
        return null;
    }

    private Response waitForState(
            int expectedState,
            long timeoutMilliseconds) {
        long deadline = SystemClock.elapsedRealtime() + timeoutMilliseconds;
        Response response = null;
        while (SystemClock.elapsedRealtime() < deadline) {
            response = Response.decode(
                    DevourVpnServiceContract.transact(this, OP_QUERY));
            if (response.state == expectedState) {
                return response;
            }
            require(response.state != STATE_FAILED,
                    "VPN service entered FAILED");
            SystemClock.sleep(10L);
        }
        throw new IllegalStateException(
                "timed out waiting for service state " + expectedState);
    }

    private boolean waitUntilVpnTransportStops(long timeoutMilliseconds) {
        long deadline = SystemClock.elapsedRealtime() + timeoutMilliseconds;
        while (SystemClock.elapsedRealtime() < deadline) {
            if (!ownedVpnTransportIsActive()) {
                return true;
            }
            SystemClock.sleep(20L);
        }
        return !ownedVpnTransportIsActive();
    }

    private boolean ownedVpnTransportIsActive() {
        return ownedVpnNetwork() != null;
    }

    private Network ownedVpnNetwork() {
        ConnectivityManager connectivity =
                getSystemService(ConnectivityManager.class);
        if (connectivity == null) {
            return null;
        }
        for (Network network : connectivity.getAllNetworks()) {
            NetworkCapabilities capabilities =
                    connectivity.getNetworkCapabilities(network);
            if (capabilities != null
                    && capabilities.hasTransport(
                            NetworkCapabilities.TRANSPORT_VPN)
                    && capabilities.getOwnerUid() == Process.myUid()) {
                return network;
            }
        }
        return null;
    }

    private static byte[] numericEndpointRequest(
            byte[] address,
            int port) {
        byte[] request = new byte[32];
        byte[] magic = "RBEP0001".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, request, 0, magic.length);
        request[8] = 1;
        request[9] = 4;
        request[12] = (byte) (port & 0xff);
        request[13] = (byte) ((port >>> 8) & 0xff);
        System.arraycopy(address, 0, request, 16, address.length);
        return request;
    }

    private static boolean matchesAscii(
            byte[] bytes,
            int offset,
            String value) {
        byte[] expected = value.getBytes(StandardCharsets.US_ASCII);
        if (bytes == null || offset < 0
                || bytes.length - offset < expected.length) {
            return false;
        }
        for (int index = 0; index < expected.length; ++index) {
            if (bytes[offset + index] != expected[index]) {
                return false;
            }
        }
        return true;
    }

    private void waitUntilServiceStops(long timeoutMilliseconds) {
        long deadline = SystemClock.elapsedRealtime() + timeoutMilliseconds;
        while (serviceRunning()
                && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(20L);
        }
        require(!serviceRunning(),
                "failed VPN service remained registered");
    }

    @SuppressWarnings("deprecation")
    private boolean serviceRunning() {
        ActivityManager manager = getSystemService(ActivityManager.class);
        if (manager == null) {
            return true;
        }
        for (ActivityManager.RunningServiceInfo service
                : manager.getRunningServices(Integer.MAX_VALUE)) {
            if (service.service != null
                    && TARGET_PACKAGE.equals(
                            service.service.getPackageName())
                    && SERVICE_CLASS.equals(service.service.getClassName())) {
                return true;
            }
        }
        return false;
    }

    private static Field privateStaticField(Class<?> type, String name)
            throws Exception {
        Field field = type.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private void pass() {
        passed++;
    }

    private void finishPass(String phase) {
        if (terminal) {
            return;
        }
        terminal = true;
        Log.i(LOG_TAG, contractId + " PASS phase=" + phase
                + " tests=" + passed + " uid=" + Process.myUid());
        setResult(Activity.RESULT_OK);
        finishAndRemoveTask();
    }

    private void finishFailure(Throwable failure) {
        if (terminal) {
            return;
        }
        terminal = true;
        Log.e(LOG_TAG, contractId + " FAIL type="
                + rootType(failure) + " check=" + rootMessage(failure));
        setResult(Activity.RESULT_CANCELED);
        finishAndRemoveTask();
    }

    private static String rootType(Throwable failure) {
        Throwable cursor = failure;
        while (cursor.getCause() != null && cursor.getCause() != cursor) {
            cursor = cursor.getCause();
        }
        return cursor.getClass().getSimpleName();
    }

    private static String rootMessage(Throwable failure) {
        Throwable cursor = failure;
        while (cursor.getCause() != null && cursor.getCause() != cursor) {
            cursor = cursor.getCause();
        }
        String message = cursor.getMessage();
        return message == null ? "none"
                : message.replace(' ', '_');
    }

    private static void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    private static final class Response {
        final int status;
        final int state;
        final int flags;

        private Response(int status, int state, int flags) {
            this.status = status;
            this.state = state;
            this.flags = flags;
        }

        static Response decode(byte[] bytes) {
            require(bytes != null && bytes.length == 20,
                    "invalid RBVS0001 response size");
            byte[] magic = "RBVS0001".getBytes(
                    StandardCharsets.US_ASCII);
            require(Arrays.equals(
                            magic, Arrays.copyOfRange(bytes, 0, 8)),
                    "invalid RBVS0001 response magic");
            require(bytes[11] == 0,
                    "invalid RBVS0001 reserved byte");
            return new Response(
                    bytes[8] & 0xff,
                    bytes[9] & 0xff,
                    bytes[10] & 0xff);
        }
    }

    private static final class PlatformResponse {
        final int status;
        final long token;
        final long generation;

        private PlatformResponse(
                int status,
                long token,
                long generation) {
            this.status = status;
            this.token = token;
            this.generation = generation;
        }

        static PlatformResponse decode(byte[] bytes, int operation) {
            require(bytes != null && bytes.length == 68
                            && matchesAscii(bytes, 0, "RBRT0001")
                            && (bytes[8] & 0xff) == operation,
                    "invalid RBRT0001 response");
            ByteBuffer buffer = ByteBuffer.wrap(bytes)
                    .order(ByteOrder.LITTLE_ENDIAN);
            return new PlatformResponse(
                    bytes[9] & 0xff,
                    buffer.getLong(12),
                    buffer.getLong(20));
        }
    }

    private static final class PreparedEndpoint {
        final byte[] address;
        final byte[] routeToken;

        PreparedEndpoint(byte[] address, byte[] routeToken) {
            this.address = address;
            this.routeToken = routeToken;
        }
    }
}
