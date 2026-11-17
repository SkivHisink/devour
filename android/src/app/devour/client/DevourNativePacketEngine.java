package app.devour.client;

import android.net.Network;
import android.os.ParcelFileDescriptor;
import android.os.SystemClock;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Fail-closed staged coordinator for a reviewed binary packet engine.
 *
 * The ordering is shared by RBWG0001 and RBAWG001: open an empty device,
 * discover both UDP sockets, route both sockets, then and only then apply the
 * mutable engine-specific payload. No key-bearing String is created and the
 * prepared session is closed on every path.
 */
final class DevourNativePacketEngine implements DevourRunningPacketEngine {
    private static final int INVALID_HANDLE = -1;
    private static final int GO_RUNTIME_NONE = 0;
    private static final int GO_RUNTIME_SHARED = 1;
    private static final long INITIAL_HANDSHAKE_GRACE_MILLISECONDS = 25_000L;
    private static final int KEEPALIVE_HANDSHAKE_STALE_SECONDS = 180;
    private static final int STANDBY_KEEPALIVE_SECONDS = 25;

    /*
     * Go c-shared runtimes own process-wide signal/runtime state. Loading two
     * independently built Go runtimes into this process can crash after TUN
     * activation. WG, AWG and sing-box therefore share one c-shared library
     * and the same Go runtime. OpenVPN is not a Go c-shared runtime.
     */
    private static int claimedGoRuntimeFamily = GO_RUNTIME_NONE;

    interface NativeBridge {
        /** Takes ownership of ownedTunFd on invocation, including failure. */
        int openEmptyDevice(int ownedTunFd, int listenPort);

        /** Opens an inactive port; this call never acquires TUN ownership. */
        default int openOnMux(int muxId, int listenPort) { return -1; }

        default boolean muxActivate(int handle) { return false; }

        default boolean muxIsActive(int handle) { return false; }

        default boolean setKeepalive(int handle, int seconds) { return false; }

        /** Engine-bound authenticated probe: 1 reply, 0 timeout, -1 unavailable. */
        default int probe(int handle, byte[] localIpv4) { return -1; }

        /** Fresh authenticated entry response: 1 reply, 0 timeout, -1 unknown. */
        default int probeEntry(int handle) { return -1; }

        /** Installs the tun<->engine address rewrite before traffic flows. */
        default boolean setAddressMap(int handle, byte[] encoded) { return false; }

        int socketV4(int handle);

        int socketV6(int handle);

        /** Must synchronously copy/consume payload and retain no Java reference. */
        boolean applyBinaryConfiguration(int handle, byte[] payload);

        boolean healthy(int handle);

        /** Blocks without polling; close must release this wait. */
        default boolean awaitStopped(int handle) { return false; }

        /** Authenticated peer handshake age; -1 means none observed. */
        int handshakeAgeSeconds(int handle);

        /** Returns only engine-owned received/sent bytes; never configuration. */
        default long[] trafficStatistics(int handle) {
            return null;
        }

        void close(int handle);
    }

    @FunctionalInterface
    interface SocketRouter {
        /** Protects the descriptor and binds it to this exact Network. */
        boolean protectAndBind(Network network, int socketFileDescriptor);
    }

    private final NativeBridge bridge;
    private final SocketRouter socketRouter;
    private int handle = INVALID_HANDLE;
    private boolean startAttempted;
    private boolean running;
    private boolean closed;
    private int selectedEngine;
    private long startedAtElapsedMilliseconds;
    private boolean keepaliveEnabled;
    private boolean handshakeObserved;
    private DevourTunnelMuxNativeBridge tunnelMux;
    private int profileKeepaliveSeconds;
    private byte[] localIpv4;
    private TunMetadata tunMetadata;

    DevourNativePacketEngine(
            NativeBridge bridge,
            SocketRouter socketRouter) {
        this.bridge = bridge;
        this.socketRouter = socketRouter;
    }

    /**
     * Loads only the runtime selected by the already validated handoff.
     * Multiple Go c-shared runtimes must never be initialized in the same
     * Android process: each owns process-wide signal/runtime state.
     */
    static synchronized boolean isAvailable(int engine) {
        int requestedGoRuntimeFamily = goRuntimeFamily(engine);
        if (requestedGoRuntimeFamily != GO_RUNTIME_NONE
                && claimedGoRuntimeFamily != GO_RUNTIME_NONE
                && claimedGoRuntimeFamily != requestedGoRuntimeFamily) {
            DevourVpnDiagnostics.event(301, engine,
                    DevourVpnServiceContract.STATUS_ENGINE_UNAVAILABLE);
            return false;
        }

        boolean loaded;
        if (engine == DevourMobileProtocolHandoff.ENGINE_WIREGUARD) {
            loaded = DevourWireGuardNativeBridge.isLoaded();
        } else if (engine
                == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD) {
            loaded = DevourAmneziaWireGuardNativeBridge.isLoaded();
        } else if (engine == DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY
                || engine == DevourMobileProtocolHandoff.ENGINE_HYSTERIA2) {
            loaded = DevourUserspaceNativeBridge.isLoaded();
        } else if (engine == DevourMobileProtocolHandoff.ENGINE_OPENVPN) {
            loaded = DevourOpenVpnNativeBridge.isLoaded();
        } else {
            return false;
        }

        if (loaded && requestedGoRuntimeFamily != GO_RUNTIME_NONE) {
            claimedGoRuntimeFamily = requestedGoRuntimeFamily;
        }
        DevourVpnDiagnostics.event(loaded ? 302 : 303, engine,
                loaded ? DevourVpnServiceContract.STATUS_NONE
                        : DevourVpnServiceContract.STATUS_ENGINE_UNAVAILABLE);
        return loaded;
    }

    private static int goRuntimeFamily(int engine) {
        if (engine == DevourMobileProtocolHandoff.ENGINE_WIREGUARD) {
            return GO_RUNTIME_SHARED;
        }
        if (engine
                == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD) {
            return GO_RUNTIME_SHARED;
        }
        if (engine == DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY
                || engine == DevourMobileProtocolHandoff.ENGINE_HYSTERIA2) {
            return GO_RUNTIME_SHARED;
        }
        return GO_RUNTIME_NONE;
    }

    synchronized boolean startPrepared(
            int ownedTunFileDescriptor,
            DevourPreparedPacketSession preparedSession) {
        if (closed || startAttempted || ownedTunFileDescriptor < 0
                || preparedSession == null || bridge == null
                || socketRouter == null) {
            closeOwnedTunFileDescriptor(ownedTunFileDescriptor);
            if (preparedSession != null) {
                preparedSession.close();
            }
            return false;
        }

        startAttempted = true;
        boolean accepted = false;
        boolean nativeOpenInvoked = false;
        try {
            DevourMobileWireGuardHandoff handoff =
                    preparedSession.handoffForNativeEngine();
            Network network = preparedSession.underlayNetwork();
            selectedEngine = preparedSession.engine();
            keepaliveEnabled = handoff.keepaliveSeconds() > 0;

            nativeOpenInvoked = true;
            handle = bridge.openEmptyDevice(
                    ownedTunFileDescriptor,
                    handoff.listenPort());
            if (handle < 0) {
                handle = INVALID_HANDLE;
                DevourVpnDiagnostics.event(310, preparedSession.engine(),
                        DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                return false;
            }

            int socketV4 = bridge.socketV4(handle);
            int socketV6 = bridge.socketV6(handle);
            if (socketV4 < 0 || socketV6 < 0 || socketV4 == socketV6) {
                DevourVpnDiagnostics.event(311, preparedSession.engine(),
                        DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                return false;
            }
            if (!socketRouter.protectAndBind(network, socketV4)
                    || !socketRouter.protectAndBind(network, socketV6)) {
                DevourVpnDiagnostics.event(312, preparedSession.engine(),
                        DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                return false;
            }
            DevourVpnDiagnostics.event(313, preparedSession.engine(), DevourVpnServiceContract.STATUS_NONE);

            byte[] payload = preparedSession.secretPayloadForNativeEngine();
            if (!bridge.applyBinaryConfiguration(handle, payload)
                    || !bridge.healthy(handle)) {
                DevourVpnDiagnostics.event(314, preparedSession.engine(),
                        DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                return false;
            }

            running = true;
            startedAtElapsedMilliseconds = SystemClock.elapsedRealtime();
            accepted = true;
            DevourVpnDiagnostics.event(315, preparedSession.engine(), DevourVpnServiceContract.STATUS_NONE);
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            preparedSession.close();
            if (!nativeOpenInvoked) {
                closeOwnedTunFileDescriptor(ownedTunFileDescriptor);
            }
            if (!accepted) {
                closeHandleLocked();
            }
        }
    }

    /** Consumes the session, opens only an inactive mux port, never the TUN. */
    synchronized boolean startPreparedOnMux(
            DevourTunnelMuxNativeBridge mux,
            DevourPreparedPacketSession preparedSession,
            boolean standby) {
        if (closed || startAttempted || mux == null || !mux.isOpen()
                || preparedSession == null || bridge == null
                || socketRouter == null) {
            if (preparedSession != null) preparedSession.close();
            return false;
        }
        startAttempted = true;
        boolean accepted = false;
        try {
            selectedEngine = preparedSession.engine();
            if (selectedEngine != DevourMobileProtocolHandoff.ENGINE_WIREGUARD
                    && selectedEngine
                    != DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD) {
                return false;
            }
            DevourMobileWireGuardHandoff handoff =
                    preparedSession.handoffForNativeEngine();
            Network network = preparedSession.underlayNetwork();
            if (handoff == null || network == null) return false;
            tunMetadata = new TunMetadata(handoff);
            localIpv4 = tunMetadata.localIpv4();
            // The first engine on a mux is the one the tun was established for.
            byte[] addressMap = mux.adoptTunMetadata(tunMetadata).addressMap(handoff);
            if (addressMap == null) return false;
            profileKeepaliveSeconds = handoff.keepaliveSeconds();
            handle = mux.openPort(bridge, handoff.listenPort());
            if (handle <= 0) {
                handle = INVALID_HANDLE;
                return false;
            }
            tunnelMux = mux;
            // Another entry gave this device other addresses than the tun has.
            if (addressMap.length > 0 && !bridge.setAddressMap(handle, addressMap)) {
                DevourVpnDiagnostics.event(617, selectedEngine,
                        DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                return false;
            }
            int socketV4 = bridge.socketV4(handle);
            int socketV6 = bridge.socketV6(handle);
            if (socketV4 < 0 || socketV6 < 0 || socketV4 == socketV6
                    || !socketRouter.protectAndBind(network, socketV4)
                    || !socketRouter.protectAndBind(network, socketV6)) {
                return false;
            }
            if (!bridge.applyBinaryConfiguration(handle,
                    preparedSession.secretPayloadForNativeEngine())
                    || !bridge.healthy(handle)
                    || !bridge.setKeepalive(handle, standby
                            ? STANDBY_KEEPALIVE_SECONDS
                            : Math.max(profileKeepaliveSeconds,
                                    STANDBY_KEEPALIVE_SECONDS))) {
                return false;
            }
            // Trigger authentication while inactive, including profiles whose
            // normal keepalive is zero. Promotion restores the profile value.
            keepaliveEnabled = true;
            running = true;
            startedAtElapsedMilliseconds = SystemClock.elapsedRealtime();
            accepted = true;
            return true;
        } catch (Throwable ignored) {
            return false;
        } finally {
            preparedSession.close();
            if (!accepted) closeHandleLocked();
        }
    }

    /** Whether the candidate's engine can share this engine's tun. */
    synchronized boolean compatibleTun(DevourPreparedPacketSession candidate) {
        TunMetadata tun = tunnelMux == null ? null : tunnelMux.tunMetadata();
        if (tun == null || candidate == null) return false;
        try {
            return tun.addressMap(candidate.handoffForNativeEngine()) != null;
        } catch (Throwable ignored) {
            return false;
        }
    }

    /** Atomic native port promotion, allowed only after authentication. */
    synchronized boolean activate() {
        if (tunnelMux == null || !isEntryAuthenticated()) return false;
        try {
            return bridge.muxActivate(handle) && bridge.muxIsActive(handle);
        } catch (Throwable ignored) {
            return false;
        }
    }

    synchronized boolean isMuxActive() {
        if (!isEntryAlive() || tunnelMux == null) return false;
        try {
            return bridge.muxIsActive(handle);
        } catch (Throwable ignored) {
            return false;
        }
    }

    synchronized boolean setKeepalive(int seconds) {
        if (seconds < 0 || seconds > 0xffff || !isEntryAlive()
                || tunnelMux == null) return false;
        try {
            if (!bridge.setKeepalive(handle, seconds)) return false;
            keepaliveEnabled = seconds > 0;
            return true;
        } catch (Throwable ignored) {
            return false;
        }
    }

    synchronized boolean restoreProfileKeepalive() {
        return setKeepalive(profileKeepaliveSeconds);
    }

    /** Local native engine/socket liveness; no probe or age hint closes it. */
    synchronized boolean isEntryAlive() {
        if (!running || closed || handle < 0 || bridge == null
                || (tunnelMux != null && !tunnelMux.isOpen())) return false;
        try {
            return bridge.healthy(handle);
        } catch (Throwable ignored) {
            return false;
        }
    }

    @Override
    public boolean awaitStopped() {
        final int observedHandle;
        synchronized (this) {
            if (closed) return true;
            if (!running || handle < 0 || bridge == null) return false;
            observedHandle = handle;
        }
        // Never retain the lifecycle monitor while native close must wake us.
        try {
            return bridge.awaitStopped(observedHandle);
        } catch (Throwable ignored) {
            return false;
        }
    }

    synchronized int handshakeAgeSeconds() {
        if (!isEntryAlive()) return -1;
        try {
            return bridge.handshakeAgeSeconds(handle);
        } catch (Throwable ignored) {
            return -1;
        }
    }

    synchronized boolean isEntryAuthenticated() {
        int age = handshakeAgeSeconds();
        if (age < 0) return false;
        handshakeObserved = true;
        return !keepaliveEnabled || age <= KEEPALIVE_HANDSHAKE_STALE_SECONDS;
    }

    /** May block on the worker; the request is injected into this exact port. */
    int egressProbe() {
        final int probeHandle;
        final byte[] probeAddress;
        synchronized (this) {
            if (tunnelMux == null || localIpv4 == null || !isEntryAlive()) return -1;
            probeHandle = handle;
            probeAddress = localIpv4.clone();
        }
        try {
            int result = bridge.probe(probeHandle, probeAddress);
            synchronized (this) {
                return handle == probeHandle && !closed && running
                        && (result == 0 || result == 1) ? result : -1;
            }
        } catch (Throwable ignored) {
            return -1;
        }
    }

    /** Bounded native handshake probe; never changes lifecycle on its own. */
    int entryProbe() {
        final int probeHandle;
        synchronized (this) {
            if (tunnelMux == null || !isEntryAlive()) return -1;
            probeHandle = handle;
        }
        try {
            int result = bridge.probeEntry(probeHandle);
            synchronized (this) {
                return handle == probeHandle && !closed && running
                        && (result == 0 || result == 1) ? result : -1;
            }
        } catch (Throwable ignored) {
            return -1;
        }
    }

    /** Takes ownership of both arguments on invocation, including failure. */
    synchronized boolean startPreparedOwnedTunnel(
            ParcelFileDescriptor ownedTunnel,
            DevourPreparedPacketSession preparedSession) {
        if (ownedTunnel == null) {
            if (preparedSession != null) {
                preparedSession.close();
            }
            return false;
        }
        try {
            return startPrepared(ownedTunnel.detachFd(), preparedSession);
        } catch (Throwable ignored) {
            if (preparedSession != null) {
                preparedSession.close();
            }
            return false;
        } finally {
            try {
                ownedTunnel.close();
            } catch (IOException ignored) {
                // detachFd transferred ownership or close consumed it.
            }
        }
    }

    @Override
    public synchronized boolean isRunning() {
        // On the shared TUN, only the service owns promotion/retirement. An
        // absent ICMP response or stale handshake is evidence, not teardown.
        if (tunnelMux != null) return isEntryAlive();
        if (!running || closed || handle < 0) {
            return false;
        }
        try {
            if (bridge.healthy(handle)) {
                int age = bridge.handshakeAgeSeconds(handle);
                if (age >= 0) {
                    if (!handshakeObserved) {
                        handshakeObserved = true;
                        DevourVpnDiagnostics.event(316, selectedEngine, DevourVpnServiceContract.STATUS_NONE);
                    }
                    if (!keepaliveEnabled || age <= KEEPALIVE_HANDSHAKE_STALE_SECONDS) return true;
                    DevourVpnDiagnostics.event(318, selectedEngine,
                            DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                } else if (!handshakeObserved && SystemClock.elapsedRealtime()
                        - startedAtElapsedMilliseconds <= INITIAL_HANDSHAKE_GRACE_MILLISECONDS) {
                    return true;
                } else {
                    DevourVpnDiagnostics.event(317, selectedEngine,
                            DevourVpnServiceContract.STATUS_SYSTEM_FAILURE);
                }
            }
        } catch (Throwable ignored) {
            // Fall through to fail-closed cleanup.
        }
        closeHandleLocked();
        return false;
    }

    /** Called on the service activation worker, never the Android UI thread. */
    boolean awaitAuthenticatedHandshake() {
        while (!Thread.currentThread().isInterrupted()) {
            synchronized (this) {
                if (tunnelMux != null) {
                    if (!isEntryAlive()) return false;
                    if (isEntryAuthenticated()) return true;
                    if (SystemClock.elapsedRealtime()
                            - startedAtElapsedMilliseconds
                            > INITIAL_HANDSHAKE_GRACE_MILLISECONDS) return false;
                } else {
                    if (!isRunning()) return false;
                    if (handshakeObserved) return true;
                }
            }
            try {
                Thread.sleep(100L);
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return false;
            }
        }
        return false;
    }

    @Override
    public synchronized long[] trafficStatistics() {
        if (!running || closed || handle < 0 || bridge == null) {
            return null;
        }
        try {
            long[] sample = bridge.trafficStatistics(handle);
            if (sample != null && sample.length == 2
                    && sample[0] >= 0 && sample[1] >= 0) {
                return sample.clone();
            }
        } catch (Throwable ignored) {
            // Unavailable telemetry never becomes an invented zero measurement.
        }
        return null;
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        closeHandleLocked();
    }

    private void closeHandleLocked() {
        int ownedHandle = handle;
        handle = INVALID_HANDLE;
        running = false;
        tunnelMux = null;
        localIpv4 = null;
        if (ownedHandle < 0 || bridge == null) {
            return;
        }
        try {
            bridge.close(ownedHandle);
        } catch (Throwable ignored) {
            // Native ownership is considered revoked even if cleanup reports a
            // failure; no exception detail crosses the logging boundary.
        }
    }

    /** Public routing metadata only; retained after one-use secrets are wiped. */
    static final class TunMetadata {
        // Record roles of tunmux.Port.SetAddressMap.
        private static final int MAP_LOCAL = 1;
        private static final int MAP_REMOTE = 2;

        private final int mtu;
        private final List<DevourMobileWireGuardHandoff.Prefix> addresses;
        private final List<DevourMobileWireGuardHandoff.Address> dns;
        private final List<DevourMobileWireGuardHandoff.Prefix> routes;

        TunMetadata(DevourMobileWireGuardHandoff handoff) {
            mtu = handoff.mtu();
            addresses = new ArrayList<>(handoff.interfaceAddresses());
            dns = new ArrayList<>(handoff.dnsServers());
            routes = new ArrayList<>(handoff.allowedNetworks());
        }

        byte[] localIpv4() {
            for (DevourMobileWireGuardHandoff.Prefix prefix : addresses) {
                if (prefix.address().family() == 4) {
                    return prefix.address().copyInetAddressBytes();
                }
            }
            return null;
        }

        /**
         * The tun<->engine rewrite for an engine whose entry gave the device
         * its own tunnel addresses and DNS servers: empty when they equal this
         * tun's, null when the engine cannot share this tun (other routes, a
         * smaller MTU, or a tun address family the engine has no address for).
         */
        byte[] addressMap(DevourMobileWireGuardHandoff handoff) {
            if (handoff == null || handoff.mtu() < mtu
                    || !routes.equals(handoff.allowedNetworks())) {
                return null;
            }
            List<DevourMobileWireGuardHandoff.Address> tunLocal = new ArrayList<>();
            for (DevourMobileWireGuardHandoff.Prefix prefix : addresses) {
                tunLocal.add(prefix.address());
            }
            List<DevourMobileWireGuardHandoff.Address> engineLocal = new ArrayList<>();
            for (DevourMobileWireGuardHandoff.Prefix prefix : handoff.interfaceAddresses()) {
                engineLocal.add(prefix.address());
            }
            ByteArrayOutputStream encoded = new ByteArrayOutputStream();
            for (int family : new int[]{4, 6}) {
                if (!encodePairs(encoded, MAP_LOCAL, family, tunLocal, engineLocal)
                        || !encodePairs(encoded, MAP_REMOTE, family, dns, handoff.dnsServers())) {
                    return null;
                }
            }
            return encoded.toByteArray();
        }

        /** Pairs the n-th tun address of a family with the engine's n-th one. */
        private static boolean encodePairs(
                ByteArrayOutputStream encoded, int role, int family,
                List<DevourMobileWireGuardHandoff.Address> tun,
                List<DevourMobileWireGuardHandoff.Address> engine) {
            List<DevourMobileWireGuardHandoff.Address> engineOfFamily = new ArrayList<>();
            for (DevourMobileWireGuardHandoff.Address address : engine) {
                if (address.family() == family) engineOfFamily.add(address);
            }
            int index = 0;
            for (DevourMobileWireGuardHandoff.Address address : tun) {
                if (address.family() != family) continue;
                if (index >= engineOfFamily.size()) return false;
                DevourMobileWireGuardHandoff.Address mapped = engineOfFamily.get(index++);
                if (address.equals(mapped)) continue;
                byte[] from = address.copyInetAddressBytes();
                byte[] to = mapped.copyInetAddressBytes();
                encoded.write(role);
                encoded.write(from.length);
                encoded.write(from, 0, from.length);
                encoded.write(to, 0, to.length);
            }
            return true;
        }
    }

    private static void closeOwnedTunFileDescriptor(int ownedTunFileDescriptor) {
        if (ownedTunFileDescriptor < 0) {
            return;
        }
        ParcelFileDescriptor owned = null;
        try {
            owned = ParcelFileDescriptor.adoptFd(ownedTunFileDescriptor);
            owned.close();
        } catch (Throwable ignored) {
            // Ownership is considered revoked; no exception text is logged.
        } finally {
            if (owned != null) {
                try {
                    owned.close();
                } catch (IOException ignored) {
                    // Best-effort repeat close cannot transfer ownership back.
                }
            }
        }
    }
}
