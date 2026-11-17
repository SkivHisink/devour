package app.devour.client;

/**
 * Narrow JNI surface for the RBWG0001 source fork. Loading the library never
 * makes the packet engine available by itself: production activation also
 * requires reviewed ABI artifacts and the single-owner VpnService wiring.
 */
final class DevourWireGuardNativeBridge
        implements DevourNativePacketEngine.NativeBridge {
    private static final int MINIMUM_HANDOFF_SIZE = 138;
    private static final int MAXIMUM_HANDOFF_SIZE = 926;
    private static final boolean LOADED = loadLibrary();

    static boolean isLoaded() {
        return LOADED;
    }

    static DevourWireGuardNativeBridge createIfLoaded() {
        return LOADED ? new DevourWireGuardNativeBridge() : null;
    }

    private DevourWireGuardNativeBridge() {
    }

    @Override
    public int openEmptyDevice(int ownedTunFd, int listenPort) {
        return LOADED && ownedTunFd >= 0
                && listenPort >= 0 && listenPort <= 0xffff
                ? nativeOpenEmptyDevice(ownedTunFd, listenPort) : -1;
    }

    @Override
    public int openOnMux(int muxId, int listenPort) {
        return LOADED && muxId > 0 && listenPort >= 0 && listenPort <= 0xffff
                ? nativeOpenOnMux(muxId, listenPort) : -1;
    }

    @Override
    public boolean muxActivate(int handle) {
        return LOADED && handle >= 0 && nativeMuxActivate(handle);
    }

    @Override
    public boolean muxIsActive(int handle) {
        return LOADED && handle >= 0 && nativeMuxIsActive(handle);
    }

    @Override
    public boolean setKeepalive(int handle, int seconds) {
        return LOADED && handle >= 0 && seconds >= 0 && seconds <= 0xffff
                && nativeSetKeepalive(handle, seconds);
    }

    @Override
    public int probe(int handle, byte[] localIpv4) {
        return LOADED && handle >= 0 && localIpv4 != null && localIpv4.length == 4
                ? nativeProbe(handle, localIpv4) : -1;
    }

    @Override
    public int probeEntry(int handle) {
        return LOADED && handle >= 0 ? nativeProbeEntry(handle) : -1;
    }

    @Override
    public boolean setAddressMap(int handle, byte[] encoded) {
        return LOADED && handle >= 0 && encoded != null && encoded.length <= 4096
                && nativeSetAddressMap(handle, encoded);
    }

    @Override
    public int socketV4(int handle) {
        return LOADED && handle >= 0 ? nativeSocketV4(handle) : -1;
    }

    @Override
    public int socketV6(int handle) {
        return LOADED && handle >= 0 ? nativeSocketV6(handle) : -1;
    }

    @Override
    public boolean applyBinaryConfiguration(int handle, byte[] payload) {
        return LOADED && handle >= 0 && payload != null
                && payload.length >= MINIMUM_HANDOFF_SIZE
                && payload.length <= MAXIMUM_HANDOFF_SIZE
                && nativeApplyBinaryConfiguration(handle, payload);
    }

    @Override
    public boolean healthy(int handle) {
        return LOADED && handle >= 0 && nativeHealthy(handle);
    }

    @Override
    public boolean awaitStopped(int handle) {
        return LOADED && handle >= 0 && nativeAwaitStopped(handle);
    }

    @Override
    public int handshakeAgeSeconds(int handle) {
        return LOADED && handle >= 0 ? nativeHandshakeAgeSeconds(handle) : -1;
    }

    @Override
    public long[] trafficStatistics(int handle) {
        return LOADED && handle >= 0 ? nativeTrafficStatistics(handle) : null;
    }

    @Override
    public void close(int handle) {
        if (LOADED && handle >= 0) {
            nativeClose(handle);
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

    private static native int nativeOpenEmptyDevice(
            int ownedTunFd,
            int listenPort);

    private static native int nativeOpenOnMux(int muxId, int listenPort);

    private static native boolean nativeMuxActivate(int handle);

    private static native boolean nativeMuxIsActive(int handle);

    private static native boolean nativeSetKeepalive(int handle, int seconds);

    private static native int nativeProbe(int handle, byte[] localIpv4);

    private static native int nativeProbeEntry(int handle);

    private static native boolean nativeSetAddressMap(int handle, byte[] encoded);

    private static native int nativeSocketV4(int handle);

    private static native int nativeSocketV6(int handle);

    private static native boolean nativeApplyBinaryConfiguration(
            int handle,
            byte[] payload);

    private static native boolean nativeHealthy(int handle);

    private static native boolean nativeAwaitStopped(int handle);

    private static native int nativeHandshakeAgeSeconds(int handle);

    private static native long[] nativeTrafficStatistics(int handle);

    private static native void nativeClose(int handle);
}
