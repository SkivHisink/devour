package app.devour.client;

/** Secret-free lifecycle surface retained by the Android VpnService. */
interface DevourRunningPacketEngine extends AutoCloseable {
    boolean isRunning();

    /** Blocks until a terminal engine event; false means no event source exists. */
    default boolean awaitStopped() {
        return false;
    }

    /** Engine-owned received/sent bytes, or null when measurement is unavailable. */
    default long[] trafficStatistics() {
        return null;
    }

    @Override
    void close();
}
