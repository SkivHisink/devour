package app.devour.client;

import android.net.Network;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;

import java.util.concurrent.atomic.AtomicLong;

/** Long-lived JNI callback owner for the pinned OpenVPN 3 Core client. */
final class DevourOpenVpnNativeBridge implements AutoCloseable {
    private static final boolean LOADED = loadLibrary();
    private static final AtomicLong SUCCESSFUL_SOCKET_PROTECTIONS =
            new AtomicLong();
    private static final java.util.concurrent.atomic.AtomicInteger
            LAST_TUNNEL_CALLBACK_STAGE =
            new java.util.concurrent.atomic.AtomicInteger();
    private static final java.util.concurrent.atomic.AtomicInteger
            LAST_NATIVE_EVENT =
            new java.util.concurrent.atomic.AtomicInteger();

    private final DevourVpnService owner;
    private final Network network;
    private final DevourNativePacketEngine.SocketRouter socketRouter;
    private final DevourOpenVpnTunnelPlan tunnelPlan =
            new DevourOpenVpnTunnelPlan();
    private int handle = -1;
    private boolean terminalError;

    DevourOpenVpnNativeBridge(
            DevourVpnService owner,
            Network network,
            DevourNativePacketEngine.SocketRouter socketRouter) {
        this.owner = owner;
        this.network = network;
        this.socketRouter = socketRouter;
    }

    static boolean isLoaded() {
        return LOADED;
    }

    static long successfulSocketProtectionCount() {
        return SUCCESSFUL_SOCKET_PROTECTIONS.get();
    }

    static int lastTunnelCallbackStage() {
        return LAST_TUNNEL_CALLBACK_STAGE.get();
    }

    static int lastNativeEvent() {
        return LAST_NATIVE_EVENT.get();
    }

    synchronized boolean start(DevourPreparedOpenVpnSession session) {
        if (!LOADED || handle >= 0 || session == null || owner == null
                || network == null || socketRouter == null) {
            return false;
        }
        byte[] endpoint = session.copyEndpointAddress();
        try {
            handle = nativeStart(
                    session.endpointFamily(),
                    endpoint,
                    session.endpointPort(),
                    session.secretPayloadForNativeEngine());
            return handle >= 0 && nativeHealthy(handle);
        } catch (Throwable ignored) {
            handle = -1;
            return false;
        } finally {
            DevourVpnPreparedStartRegistry.wipe(endpoint);
        }
    }

    synchronized boolean healthy() {
        return LOADED && handle >= 0 && !terminalError
                && nativeHealthy(handle);
    }

    synchronized boolean connected() {
        return healthy() && nativeConnected(handle);
    }

    synchronized boolean awaitStopped() {
        while (handle >= 0 && !terminalError) {
            try {
                wait();
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return true;
    }

    synchronized boolean awaitConnected(long timeoutMilliseconds) {
        if (timeoutMilliseconds <= 0L) {
            return connected();
        }
        long startedAt = SystemClock.elapsedRealtime();
        long deadline = startedAt + timeoutMilliseconds;
        if (deadline < startedAt) {
            return false;
        }
        while (handle >= 0 && !terminalError && !nativeConnected(handle)) {
            long now = SystemClock.elapsedRealtime();
            if (now < startedAt || now >= deadline) {
                return false;
            }
            try {
                wait(Math.min(deadline - now, 250L));
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return connected();
    }

    @Override
    public void close() {
        final int owned;
        synchronized (this) {
            owned = handle;
            handle = -1;
            terminalError = true;
            notifyAll();
        }
        if (LOADED && owned >= 0) {
            try {
                nativeClose(owned);
            } catch (Throwable ignored) {
                // Java ownership is revoked even if native cleanup fails.
            }
        }
        tunnelPlan.teardown();
    }

    @SuppressWarnings("unused") // Called from OpenVPN 3's worker thread.
    private boolean protectSocket(int socketFileDescriptor) {
        try {
            boolean accepted = socketRouter.protectAndBind(
                    network, socketFileDescriptor);
            if (accepted) {
                SUCCESSFUL_SOCKET_PROTECTIONS.incrementAndGet();
            }
            return accepted;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @SuppressWarnings("unused")
    private boolean resetTunnel() {
        return recordTunnelStage(tunnelPlan.reset(), 10);
    }

    @SuppressWarnings("unused")
    private boolean setRemoteAddress(String address, boolean ipv6) {
        return recordTunnelStage(tunnelPlan.setRemote(address, ipv6), 20);
    }

    @SuppressWarnings("unused")
    private boolean addAddress(
            String address,
            int prefixLength,
            String gateway,
            boolean ipv6,
            boolean net30) {
        return recordTunnelStage(
                tunnelPlan.addAddress(
                        address, prefixLength, gateway, ipv6, net30),
                30);
    }

    @SuppressWarnings("unused")
    private boolean rerouteGateway(boolean ipv4, boolean ipv6, int flags) {
        return recordTunnelStage(
                flags >= 0 && tunnelPlan.reroute(ipv4, ipv6),
                40);
    }

    @SuppressWarnings("unused")
    private boolean addRoute(
            String address,
            int prefixLength,
            int metric,
            boolean ipv6) {
        return recordTunnelStage(
                metric >= -1
                        && tunnelPlan.addRoute(
                                address, prefixLength, ipv6, false),
                50);
    }

    @SuppressWarnings("unused")
    private boolean excludeRoute(
            String address,
            int prefixLength,
            int metric,
            boolean ipv6) {
        return recordTunnelStage(
                metric >= -1
                        && tunnelPlan.addRoute(
                                address, prefixLength, ipv6, true),
                60);
    }

    @SuppressWarnings("unused")
    private boolean addDnsServer(String address) {
        return recordTunnelStage(tunnelPlan.addDns(address), 70);
    }

    @SuppressWarnings("unused")
    private boolean addSearchDomain(String domain) {
        return recordTunnelStage(tunnelPlan.addSearchDomain(domain), 80);
    }

    @SuppressWarnings("unused")
    private boolean setMtu(int mtu) {
        return recordTunnelStage(tunnelPlan.setMtu(mtu), 90);
    }

    @SuppressWarnings("unused")
    private boolean setAllowFamily(int family, boolean allow) {
        return recordTunnelStage(
                tunnelPlan.setAllowFamily(family, allow), 100);
    }

    @SuppressWarnings("unused")
    private int establishTunnel() {
        ParcelFileDescriptor tunnel = tunnelPlan.establish(owner, network);
        if (tunnel == null) {
            LAST_TUNNEL_CALLBACK_STAGE.set(-110);
            return -1;
        }
        try {
            int descriptor = tunnel.detachFd();
            LAST_TUNNEL_CALLBACK_STAGE.set(
                    descriptor >= 0 ? 110 : -110);
            return descriptor;
        } catch (Throwable ignored) {
            LAST_TUNNEL_CALLBACK_STAGE.set(-110);
            return -1;
        } finally {
            try {
                tunnel.close();
            } catch (Throwable ignored) {
                // detachFd transferred ownership or close consumed it.
            }
        }
    }

    @SuppressWarnings("unused")
    private void teardownTunnel(boolean disconnect) {
        tunnelPlan.teardown();
    }

    @SuppressWarnings("unused")
    private synchronized void onNativeEvent(int eventCode) {
        LAST_NATIVE_EVENT.set(eventCode);
        if (eventCode == 2 || eventCode == 3) {
            terminalError = true;
        }
        notifyAll();
    }

    private static boolean recordTunnelStage(
            boolean accepted,
            int stage) {
        LAST_TUNNEL_CALLBACK_STAGE.set(accepted ? stage : -stage);
        return accepted;
    }

    private static boolean loadLibrary() {
        try {
            System.loadLibrary("devour-openvpn3");
            return true;
        } catch (LinkageError | SecurityException ignored) {
            return false;
        }
    }

    private native int nativeStart(
            int endpointFamily,
            byte[] endpointAddress,
            int endpointPort,
            byte[] configuration);

    private static native boolean nativeHealthy(int handle);

    private static native boolean nativeConnected(int handle);

    private static native void nativeClose(int handle);
}
