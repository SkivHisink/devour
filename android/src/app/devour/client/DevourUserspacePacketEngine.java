package app.devour.client;

import android.os.ParcelFileDescriptor;

import java.io.IOException;

/** Single-owner lifecycle adapter for one prepared Xray or Hysteria session. */
final class DevourUserspacePacketEngine implements DevourRunningPacketEngine {
    private final DevourUserspaceNativeBridge bridge;
    private boolean startAttempted;
    private boolean running;
    private boolean closed;

    DevourUserspacePacketEngine(DevourUserspaceNativeBridge bridge) {
        this.bridge = bridge;
    }

    synchronized boolean startPreparedOwnedTunnel(
            ParcelFileDescriptor ownedTunnel,
            DevourPreparedUserspaceSession session) {
        if (closed || startAttempted || ownedTunnel == null || session == null
                || bridge == null) {
            if (session != null) {
                session.close();
            }
            closeTunnel(ownedTunnel);
            return false;
        }
        startAttempted = true;
        boolean accepted = false;
        try {
            accepted = bridge.start(ownedTunnel.getFd(), session);
            running = accepted;
            return accepted;
        } catch (Throwable ignored) {
            return false;
        } finally {
            session.close();
            closeTunnel(ownedTunnel);
            if (!accepted) {
                bridge.close();
            }
        }
    }

    @Override
    public synchronized boolean isRunning() {
        if (!running || closed || bridge == null || !bridge.healthy()) {
            running = false;
            return false;
        }
        return true;
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        running = false;
        if (bridge != null) {
            bridge.close();
        }
    }

    private static void closeTunnel(ParcelFileDescriptor tunnel) {
        if (tunnel == null) {
            return;
        }
        try {
            tunnel.close();
        } catch (IOException ignored) {
            // Native duplicated the descriptor synchronously or start failed.
        }
    }
}
