package app.devour.client;

import android.net.Network;
import android.util.Log;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Narrow JNI owner for the pinned sing-box Xray/Reality and Hysteria2 engine.
 * Go calls {@link #protectSocket(int)} for every outbound socket, including
 * sockets created after a reconnect; no localhost proxy listener exists.
 */
final class DevourUserspaceNativeBridge implements AutoCloseable {
    private static final String LOG_TAG = "DevourUserspace";
    private static final boolean LOADED = loadLibrary();

    private final DevourNativePacketEngine.SocketRouter socketRouter;
    private final Network network;
    private final AtomicBoolean routingSuccessLogged = new AtomicBoolean();
    private int handle = -1;

    DevourUserspaceNativeBridge(
            DevourNativePacketEngine.SocketRouter socketRouter,
            Network network) {
        this.socketRouter = socketRouter;
        this.network = network;
    }

    static boolean isLoaded() {
        return LOADED;
    }

    synchronized boolean start(
            int tunFileDescriptor,
            DevourPreparedUserspaceSession session) {
        if (!LOADED || handle >= 0 || tunFileDescriptor < 0
                || session == null || socketRouter == null || network == null) {
            return false;
        }
        byte[] endpointAddress = session.copyEndpointAddress();
        try {
            handle = nativeStart(
                    tunFileDescriptor,
                    session.engine(),
                    session.endpointFamily(),
                    endpointAddress,
                    session.endpointPort(),
                    session.secretPayloadForNativeEngine());
            return handle >= 0 && nativeHealthy(handle);
        } catch (Throwable ignored) {
            handle = -1;
            return false;
        } finally {
            DevourVpnPreparedStartRegistry.wipe(endpointAddress);
        }
    }

    synchronized boolean healthy() {
        if (!LOADED || handle < 0) {
            return false;
        }
        try {
            return nativeHealthy(handle);
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public synchronized void close() {
        int owned = handle;
        handle = -1;
        if (!LOADED || owned < 0) {
            return;
        }
        try {
            nativeClose(owned);
        } catch (Throwable ignored) {
            // The Java owner is revoked even if native cleanup fails.
        }
    }

    @SuppressWarnings("unused") // Called by the long-lived native context.
    private boolean protectSocket(int socketFileDescriptor) {
        try {
            boolean accepted = socketRouter.protectAndBind(
                    network, socketFileDescriptor);
            if (accepted
                    && routingSuccessLogged.compareAndSet(false, true)) {
                Log.i(LOG_TAG, "outbound socket route accepted=true");
            } else if (!accepted) {
                Log.w(LOG_TAG, "outbound socket route accepted=false");
            }
            return accepted;
        } catch (Throwable failure) {
            Log.w(LOG_TAG, "outbound socket route failed", failure);
            return false;
        }
    }

    /** Device routing rules for the next start; null document = off. */
    static boolean setRouting(byte[] document, String geodataDirectory) {
        if (!LOADED) return document == null;
        try {
            return nativeSetRouting(document, geodataDirectory) == 0;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** RAM traffic journal snapshot (CBOR), or null. */
    static byte[] trafficJournal(long since, int setEnabled) {
        if (!LOADED) return null;
        try {
            return nativeTrafficJournal(since, setEnabled);
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean loadLibrary() {
        try {
            System.loadLibrary("devour-go-engines");
            return true;
        } catch (LinkageError | SecurityException ignored) {
            return false;
        }
    }

    private native int nativeStart(
            int tunFileDescriptor,
            int engine,
            int endpointFamily,
            byte[] endpointAddress,
            int endpointPort,
            byte[] configuration);

    private static native boolean nativeHealthy(int handle);

    private static native void nativeClose(int handle);

    private static native int nativeSetRouting(byte[] document, String geodataDirectory);

    private static native byte[] nativeTrafficJournal(long since, int setEnabled);
}
