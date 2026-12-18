package app.devour.client;

import android.os.ParcelFileDescriptor;

import java.io.IOException;

/** Sole owner of the shared TUN descriptor; engine ports never own this object. */
final class DevourTunnelMuxNativeBridge implements AutoCloseable {
    interface NativeBridge {
        /** Consumes the descriptor on invocation, including failure. */
        int open(int ownedTunFileDescriptor);

        void close(int muxId);
    }

    private static final NativeBridge JNI = new NativeBridge() {
        @Override
        public int open(int ownedTunFileDescriptor) {
            try {
                return nativeOpen(ownedTunFileDescriptor);
            } catch (LinkageError unavailableEntryPoint) {
                // A loaded older library can lack this JNI entry point. The
                // native owner was never invoked, so Java must consume it.
                try {
                    ParcelFileDescriptor.adoptFd(ownedTunFileDescriptor).close();
                } catch (IOException ignored) {
                    // Ownership stays revoked.
                }
                return -1;
            }
        }

        @Override
        public void close(int muxId) {
            nativeClose(muxId);
        }
    };

    private final NativeBridge bridge;
    private int muxId;
    // Addresses, DNS, routes and MTU the tun was established with.
    private DevourNativePacketEngine.TunMetadata tunMetadata;

    private DevourTunnelMuxNativeBridge(NativeBridge bridge, int muxId) {
        this.bridge = bridge;
        this.muxId = muxId;
    }

    /** Takes ownership on invocation, including unavailable JNI and failure. */
    static DevourTunnelMuxNativeBridge openOwnedTunnel(
            ParcelFileDescriptor ownedTunnel) {
        return openOwnedTunnel(ownedTunnel,
                DevourWireGuardNativeBridge.isLoaded() ? JNI : null);
    }

    static DevourTunnelMuxNativeBridge openOwnedTunnel(
            ParcelFileDescriptor ownedTunnel, NativeBridge bridge) {
        if (ownedTunnel == null) return null;
        try {
            if (bridge == null) return null;
            // nativeOpen owns the detached fd even when no mux is returned.
            int opened = bridge.open(ownedTunnel.detachFd());
            return opened > 0
                    ? new DevourTunnelMuxNativeBridge(bridge, opened) : null;
        } catch (Throwable ignored) {
            return null;
        } finally {
            try {
                ownedTunnel.close();
            } catch (IOException ignored) {
                // Either the wrapper or nativeOpen has consumed ownership.
            }
        }
    }

    synchronized int openPort(
            DevourNativePacketEngine.NativeBridge engineBridge,
            int listenPort) {
        return muxId >= 0 && engineBridge != null
                ? engineBridge.openOnMux(muxId, listenPort) : -1;
    }

    synchronized boolean isOpen() {
        return muxId >= 0;
    }

    /**
     * The first engine opened on this mux is the one the tun was established
     * for, so its metadata becomes the tun's; later engines get the tun's.
     */
    synchronized DevourNativePacketEngine.TunMetadata adoptTunMetadata(
            DevourNativePacketEngine.TunMetadata engine) {
        if (tunMetadata == null) tunMetadata = engine;
        return tunMetadata;
    }

    /** Compare against the held TUN even after the active port has closed. */
    synchronized boolean compatibleTun(DevourPreparedPacketSession candidate) {
        if (!isOpen() || tunMetadata == null || candidate == null) return false;
        try {
            return tunMetadata.addressMap(candidate.handoffForNativeEngine()) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public synchronized void close() {
        int owned = muxId;
        muxId = -1;
        if (owned < 0) return;
        try {
            bridge.close(owned);
        } catch (Throwable ignored) {
            // Ownership stays revoked even if native shutdown reports failure.
        }
    }

    private static native int nativeOpen(int ownedTunFileDescriptor);

    private static native void nativeClose(int muxId);
}
