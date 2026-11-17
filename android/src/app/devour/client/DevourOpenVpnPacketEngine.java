package app.devour.client;

/** One-attempt lifecycle owner for an asynchronous OpenVPN 3 client. */
final class DevourOpenVpnPacketEngine implements DevourRunningPacketEngine {
    private final DevourOpenVpnNativeBridge bridge;
    private boolean startAttempted;
    private boolean running;
    private boolean closed;

    DevourOpenVpnPacketEngine(DevourOpenVpnNativeBridge bridge) {
        this.bridge = bridge;
    }

    synchronized boolean startPreparedOwned(
            DevourPreparedOpenVpnSession session) {
        if (closed || startAttempted || bridge == null || session == null) {
            if (session != null) {
                session.close();
            }
            return false;
        }
        startAttempted = true;
        try {
            running = bridge.start(session);
            return running;
        } catch (Throwable ignored) {
            return false;
        } finally {
            session.close();
            if (!running) {
                bridge.close();
            }
        }
    }

    @Override
    public synchronized boolean isRunning() {
        running = running && !closed && bridge != null && bridge.healthy();
        return running;
    }

    boolean awaitConnected(long timeoutMilliseconds) {
        synchronized (this) {
            if (!isRunning()) {
                return false;
            }
        }
        boolean connected = bridge.awaitConnected(timeoutMilliseconds);
        synchronized (this) {
            return connected && isRunning();
        }
    }

    @Override
    public boolean awaitStopped() {
        synchronized (this) {
            if (closed) return true;
            if (!running || bridge == null) return false;
        }
        return bridge.awaitStopped();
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
}
