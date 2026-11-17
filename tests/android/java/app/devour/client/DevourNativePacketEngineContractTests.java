package app.devour.client;

import android.net.Network;
import android.os.ParcelFileDescriptor;

import java.nio.charset.StandardCharsets;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

public final class DevourNativePacketEngineContractTests {
    private DevourNativePacketEngineContractTests() {
    }

    public static void main(String[] args) {
        successfulStartRoutesBeforeConfigurationAndWipesPayload();
        amneziaStartUsesCompleteBinaryPayload();
        routeFailurePreventsConfigurationAndCloses();
        duplicateSocketFailsClosed();
        configurationFailureClosesAndWipes();
        healthFailureAndExceptionClose();
        rejectedStartClosesDetachedTunOwnership();
        nativeBridgeSurfaceIsNarrowAndActivationStaysSeparate();
        conflictingGoRuntimeFamiliesFailClosedBeforeLoading();
        missingHandshakeTimesOutAndCloses();
        staleHandshakeRequiresKeepalive();
        activationWaitsForAuthenticatedHandshake();
        trafficStatisticsAreMeasuredAndNeverInvented();
        muxStartProtectsBothSocketsBeforeConfigurationAndActivation();
        muxActivationRequiresAuthenticationAndNativePromotion();
        muxPortClosePreservesSoleTunnelOwner();
        muxFailuresCloseOnlyTheRejectedPort();
        muxProbeHintsNeverTearDownActiveEngine();
        muxHandshakeDeadlineIsBoundedWithoutClosingPort();
        muxRetainsOnlyCompatibleRoutingMetadata();
        muxKeepaliveRestoresProfileAndCountsInactiveTraffic();
        closingMuxEngineCancelsOwnershipDuringProbe();
        terminalWaitReleasesLifecycleMonitorAndCloseCancelsIt();
        openVpnTerminalEventsReleaseWaitersWithoutPolling();
        System.out.println("24/24 Java native-engine staged contract tests passed");
    }

    private static void terminalWaitReleasesLifecycleMonitorAndCloseCancelsIt() {
        List<String> events = Collections.synchronizedList(new ArrayList<>());
        FakeBridge bridge = new FakeBridge(events);
        bridge.stoppedEntered = new CountDownLatch(1);
        bridge.stoppedRelease = new CountDownLatch(1);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(!engine.awaitStopped(), "unstarted engine registered a terminal watcher");
        expect(engine.startPrepared(716, preparedSession(validPayload(), new Network())),
                "terminal-wait fixture did not start");
        boolean[] terminal = {false};
        Thread waiter = new Thread(() -> terminal[0] = engine.awaitStopped());
        waiter.setDaemon(true);
        waiter.start();
        Thread closer = new Thread(engine::close);
        closer.setDaemon(true);
        try {
            expect(bridge.stoppedEntered.await(2, TimeUnit.SECONDS), "terminal watcher never entered bridge");
            expect(waiter.isAlive(), "live engine produced a terminal event");
            closer.start();
            closer.join(2_000L);
            waiter.join(2_000L);
            expect(!closer.isAlive() && !waiter.isAlive() && terminal[0],
                    "terminal wait retained the engine monitor or close failed to release it");
            engine.close();
            expect(bridge.closeCalls == 1 && engine.awaitStopped(),
                    "terminal watcher broke idempotent close or closed-engine observation");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new AssertionError("terminal-wait contract interrupted", interrupted);
        } finally {
            bridge.stoppedRelease.countDown();
            waiter.interrupt();
            engine.close();
        }
    }

    private static void openVpnTerminalEventsReleaseWaitersWithoutPolling() {
        DevourOpenVpnNativeBridge bridge = new DevourOpenVpnNativeBridge(null, null, null);
        DevourOpenVpnPacketEngine engine = new DevourOpenVpnPacketEngine(bridge);
        try {
            Field handle = DevourOpenVpnNativeBridge.class.getDeclaredField("handle");
            handle.setAccessible(true);
            handle.setInt(bridge, 42);
            Field running = DevourOpenVpnPacketEngine.class.getDeclaredField("running");
            running.setAccessible(true);
            running.setBoolean(engine, true);
            Method event = DevourOpenVpnNativeBridge.class.getDeclaredMethod("onNativeEvent", int.class);
            event.setAccessible(true);
            boolean[] terminal = {false};
            Thread waiter = new Thread(() -> terminal[0] = engine.awaitStopped());
            waiter.setDaemon(true);
            waiter.start();
            event.invoke(bridge, 1);
            waiter.join(50L);
            expect(waiter.isAlive() && !terminal[0], "OpenVPN connected event became terminal");
            event.invoke(bridge, 2);
            waiter.join(2_000L);
            expect(!waiter.isAlive() && terminal[0], "OpenVPN terminal event did not release watcher");

            Field terminalError = DevourOpenVpnNativeBridge.class.getDeclaredField("terminalError");
            terminalError.setAccessible(true);
            terminalError.setBoolean(bridge, false);
            terminal[0] = false;
            Thread closingWaiter = new Thread(() -> terminal[0] = engine.awaitStopped());
            closingWaiter.setDaemon(true);
            closingWaiter.start();
            engine.close();
            closingWaiter.join(2_000L);
            expect(!closingWaiter.isAlive() && terminal[0] && engine.awaitStopped(),
                    "OpenVPN close did not cancel terminal watcher");
        } catch (ReflectiveOperationException | InterruptedException failure) {
            if (failure instanceof InterruptedException) Thread.currentThread().interrupt();
            throw new AssertionError("OpenVPN terminal-wait contract failed", failure);
        } finally {
            engine.close();
        }
    }

    private static void muxStartProtectsBothSocketsBeforeConfigurationAndActivation() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        bridge.handshakeAge = -1;
        byte[] payload = validPayload();
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPreparedOnMux(mux, preparedSession(payload, new Network()), true),
                "valid inactive mux start failed");
        expect(events.equals(Arrays.asList("openMux:81:51820", "socket4:41", "socket6:41",
                        "route:101", "route:102", "configure:41", "healthy:41", "keepalive:41:25")),
                "mux did not protect both sockets before configuration: " + events);
        expect(allZero(payload) && !bridge.active && !engine.isEntryAuthenticated()
                        && !engine.activate(),
                "unhandshaken port became ready or active");
        engine.close();
        mux.close();
    }

    private static void muxActivationRequiresAuthenticationAndNativePromotion() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        bridge.handshakeAge = -1;
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPreparedOnMux(mux, preparedSession(validPayload(), new Network()), true)
                        && !engine.activate(), "inactive port accepted missing authentication");
        bridge.handshakeAge = 0;
        bridge.activateResult = false;
        expect(!engine.activate() && !engine.isMuxActive(), "native failed activation became active");
        bridge.activateResult = true;
        expect(engine.awaitAuthenticatedHandshake() && engine.activate() && engine.isMuxActive(),
                "fresh authenticated port did not atomically activate");
        engine.close();
        mux.close();
    }

    private static void muxPortClosePreservesSoleTunnelOwner() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPreparedOnMux(mux, preparedSession(validPayload(), new Network()), true),
                "close ownership fixture did not start");
        engine.close();
        engine.close();
        expect(bridge.closeCalls == 1 && muxBridge.closeCalls == 0 && mux.isOpen(),
                "closing inactive engine closed the shared TUN");
        mux.close();
        mux.close();
        expect(muxBridge.closeCalls == 1 && !mux.isOpen(), "mux close did not revoke fd exactly once");
        ParcelFileDescriptor unavailable = new ParcelFileDescriptor(802);
        expect(DevourTunnelMuxNativeBridge.openOwnedTunnel(unavailable, null) == null
                        && unavailable.isClosed() && !unavailable.isDetached(),
                "unavailable mux native surface leaked descriptor");
        muxBridge.openResult = 0;
        expect(DevourTunnelMuxNativeBridge.openOwnedTunnel(new ParcelFileDescriptor(803), muxBridge) == null,
                "invalid zero mux id was accepted");
    }

    private static void muxFailuresCloseOnlyTheRejectedPort() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        FakeRouter router = new FakeRouter(events);
        router.failOnCall = 2;
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, router);
        byte[] payload = validPayload();
        expect(!engine.startPreparedOnMux(mux, preparedSession(payload, new Network()), true)
                        && allZero(payload) && bridge.closeCalls == 1 && !bridge.configureCalled
                        && muxBridge.closeCalls == 0 && mux.isOpen(),
                "failed socket protection leaked payload/port or closed shared TUN");
        DevourNativePacketEngine rejected = new DevourNativePacketEngine(bridge, router);
        mux.close();
        payload = validPayload();
        int previousClose = bridge.closeCalls;
        expect(!rejected.startPreparedOnMux(mux, preparedSession(payload, new Network()), true)
                        && allZero(payload) && bridge.closeCalls == previousClose,
                "closed mux consumed a native port");
        byte[] token = new byte[16];
        byte[] invalidPayload = validPayload();
        expect(DevourPreparedWireGuardSession.prepareOwned(invalidPayload, token, ignored -> new Network()) == null
                        && allZero(invalidPayload) && allZero(token),
                "bad route token became an authenticated prepared session");
    }

    private static void muxProbeHintsNeverTearDownActiveEngine() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPreparedOnMux(mux, preparedSession(validPayload(), new Network()), true)
                        && engine.activate(), "probe fixture did not activate");
        bridge.egressResult = 0;
        bridge.entryResult = 0;
        bridge.handshakeAge = 181;
        expect(engine.egressProbe() == 0 && engine.entryProbe() == 0
                        && !engine.isEntryAuthenticated() && engine.isRunning() && engine.isMuxActive()
                        && bridge.closeCalls == 0 && muxBridge.closeCalls == 0,
                "exit/entry probe hints autonomously closed active port");
        expect(Arrays.equals(bridge.probeAddress, new byte[]{10, 0, 0, 2}),
                "probe did not bind to this engine's local tunnel address");
        bridge.egressResult = 17;
        bridge.entryResult = -9;
        expect(engine.egressProbe() == -1 && engine.entryProbe() == -1,
                "invalid native result became a liveness measurement");
        bridge.healthyResult = false;
        expect(!engine.isRunning() && bridge.closeCalls == 0,
                "hard native health observation unexpectedly owned shutdown");
        engine.close();
        mux.close();
    }

    private static void muxHandshakeDeadlineIsBoundedWithoutClosingPort() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        bridge.handshakeAge = -1;
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        try {
            expect(engine.startPreparedOnMux(mux, preparedSession(validPayload(), new Network()), true),
                    "deadline fixture did not start");
            android.os.SystemClock.contractOffsetMilliseconds = 26_000L;
            expect(!engine.awaitAuthenticatedHandshake() && engine.isRunning() && bridge.closeCalls == 0,
                    "mux handshake wait was unbounded or closed owner-managed port");
        } finally {
            android.os.SystemClock.contractOffsetMilliseconds = 0;
            engine.close();
            mux.close();
        }
    }

    private static void muxRetainsOnlyCompatibleRoutingMetadata() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(new FakeBridge(events), new FakeRouter(events));
        expect(engine.startPreparedOnMux(mux, preparedSession(validPayload(), new Network()), true),
                "metadata fixture did not start");
        DevourPreparedPacketSession same = preparedAmneziaSession(validAmneziaPayload(), new Network());
        expect(engine.compatibleTun(same), "WG/AWG equal network metadata was not compatible");
        same.close();
        byte[] envelope = validPayload();
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(envelope);
        byte[] nested = decoded.takeEnginePayload();
        decoded.close();
        // Another entry gives the device another tunnel address and DNS server.
        nested[143] = 3;
        nested[160] = 9;
        DevourPreparedPacketSession different = preparedSession(
                DevourProtocolHandoffTestFixture.wrapWireGuard(nested.clone()), new Network());
        expect(engine.compatibleTun(different), "other entry addresses could not share the TUN");
        different.close();
        byte[] dns = Arrays.copyOfRange(nested, 157, 161);
        nested[160] = 1;
        byte[] tunDns = Arrays.copyOfRange(nested, 157, 161);
        nested[160] = 9;
        FakeBridge reserveBridge = new FakeBridge(events);
        DevourNativePacketEngine reserve = new DevourNativePacketEngine(reserveBridge, new FakeRouter(events));
        expect(reserve.startPreparedOnMux(mux, preparedSession(
                        DevourProtocolHandoffTestFixture.wrapWireGuard(nested.clone()), new Network()), true),
                "reserve with other addresses did not start");
        byte[] expected = new byte[]{1, 4, 10, 0, 0, 2, 10, 0, 0, 3,
                2, 4, tunDns[0], tunDns[1], tunDns[2], tunDns[3], dns[0], dns[1], dns[2], dns[3]};
        expect(Arrays.equals(reserveBridge.addressMap, expected),
                "reserve address map was " + Arrays.toString(reserveBridge.addressMap));
        int mapAt = events.indexOf("addressMap:41:" + expected.length);
        int configureAt = -1;
        for (int i = 0; i < events.size(); i++) {
            if (events.get(i).startsWith("configure")) configureAt = i;
        }
        expect(mapAt >= 0 && mapAt < configureAt, "address map was not installed before configuration");
        expect(engine.compatibleTun(same = preparedAmneziaSession(validAmneziaPayload(), new Network()))
                        && engine.compatibleTun(same), "identical metadata stopped being compatible");
        same.close();
        reserve.close();

        // The same-entry engine never gets a rewrite; a failing map aborts the reserve.
        FakeBridge failing = new FakeBridge(events);
        failing.addressMapResult = false;
        DevourNativePacketEngine rejected = new DevourNativePacketEngine(failing, new FakeRouter(events));
        expect(!rejected.startPreparedOnMux(mux, preparedSession(
                        DevourProtocolHandoffTestFixture.wrapWireGuard(nested.clone()), new Network()), true),
                "reserve started without its address map");
        rejected.close();
        engine.close();
        mux.close();

        // A smaller MTU than the TUN's cannot carry its packets.
        FakeMuxBridge largeMuxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge largeMux = openedMux(largeMuxBridge);
        byte[] large = takeNested(validPayload());
        writeUnsignedShort(large, 14, 1420);
        DevourNativePacketEngine largeEngine = new DevourNativePacketEngine(new FakeBridge(events), new FakeRouter(events));
        expect(largeEngine.startPreparedOnMux(largeMux, preparedSession(
                        DevourProtocolHandoffTestFixture.wrapWireGuard(large), new Network()), true),
                "large MTU fixture did not start");
        DevourPreparedPacketSession small = preparedSession(validPayload(), new Network());
        expect(!largeEngine.compatibleTun(small), "smaller MTU reserve shared the TUN");
        small.close();
        largeEngine.close();
        largeMux.close();
    }

    private static byte[] takeNested(byte[] envelope) {
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(envelope);
        byte[] nested = decoded.takeEnginePayload();
        decoded.close();
        return nested;
    }

    private static void muxKeepaliveRestoresProfileAndCountsInactiveTraffic() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(validPayload());
        byte[] nested = decoded.takeEnginePayload();
        decoded.close();
        writeUnsignedShort(nested, 18, 0);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPreparedOnMux(mux, preparedSession(
                DevourProtocolHandoffTestFixture.wrapWireGuard(nested), new Network()), true)
                        && bridge.keepaliveSeconds == 25 && !bridge.active,
                "idle standby failed to initiate handshake at 25s keepalive");
        bridge.trafficSample = new long[]{333, 444};
        expect(engine.trafficStatistics()[0] == 333 && engine.trafficStatistics()[1] == 444,
                "inactive port counters were unavailable");
        expect(engine.activate() && engine.restoreProfileKeepalive() && bridge.keepaliveSeconds == 0,
                "promotion failed to restore zero profile keepalive");
        bridge.handshakeAge = 181;
        expect(engine.isEntryAuthenticated() && !engine.setKeepalive(-1) && !engine.setKeepalive(65536),
                "idle authenticated profile or keepalive bounds changed");
        engine.close();
        mux.close();
    }

    private static DevourTunnelMuxNativeBridge openedMux(FakeMuxBridge bridge) {
        ParcelFileDescriptor descriptor = new ParcelFileDescriptor(801);
        DevourTunnelMuxNativeBridge mux = DevourTunnelMuxNativeBridge.openOwnedTunnel(descriptor, bridge);
        expect(mux != null && descriptor.isDetached() && descriptor.isClosed()
                        && bridge.ownedFileDescriptor == 801,
                "mux did not take sole TUN descriptor ownership");
        return mux;
    }

    private static void closingMuxEngineCancelsOwnershipDuringProbe() {
        ArrayList<String> events = new ArrayList<>();
        FakeMuxBridge muxBridge = new FakeMuxBridge();
        DevourTunnelMuxNativeBridge mux = openedMux(muxBridge);
        FakeBridge bridge = new FakeBridge(events);
        bridge.probeEntered = new CountDownLatch(1);
        bridge.probeRelease = new CountDownLatch(1);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPreparedOnMux(mux, preparedSession(validPayload(), new Network()), true),
                "concurrent probe fixture did not start");
        int[] result = {-2};
        Thread worker = new Thread(() -> result[0] = engine.egressProbe());
        worker.start();
        try {
            expect(bridge.probeEntered.await(2, TimeUnit.SECONDS), "probe worker never entered native bridge");
            engine.close();
            expect(bridge.closeCalls == 1 && muxBridge.closeCalls == 0,
                    "blocked probe retained engine ownership or closed mux");
            bridge.probeRelease.countDown();
            worker.join(2_000);
            expect(!worker.isAlive() && result[0] == -1,
                    "late probe result escaped a closed engine generation");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new AssertionError("concurrent ownership contract interrupted", interrupted);
        } finally {
            bridge.probeRelease.countDown();
            worker.interrupt();
            engine.close();
            mux.close();
        }
    }

    private static void trafficStatisticsAreMeasuredAndNeverInvented() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.trafficStatistics() == null, "unstarted engine invented a zero sample");
        expect(engine.startPrepared(714, preparedSession(validPayload(), new Network())),
                "traffic-statistics fixture did not start");
        expect(engine.trafficStatistics() == null, "missing native telemetry invented zero bytes");
        bridge.trafficSample = new long[]{4096L, 1024L};
        long[] first = engine.trafficStatistics();
        expect(first != null && first[0] == 4096L && first[1] == 1024L,
                "engine did not expose native received/sent totals");
        first[0] = 0;
        expect(engine.trafficStatistics()[0] == 4096L, "traffic array escaped native ownership");
        bridge.trafficSample = new long[]{8192L, 2048L};
        expect(engine.trafficStatistics()[0] == 8192L, "counter did not follow native increments");
        bridge.trafficSample = new long[]{-1L, 2048L};
        expect(engine.trafficStatistics() == null, "negative sentinel became a measurement");
        bridge.trafficSample = new long[]{1L};
        expect(engine.trafficStatistics() == null, "malformed native telemetry became a measurement");
        bridge.trafficSample = new long[]{0L, 0L};
        expect(engine.trafficStatistics() != null, "real measured zero became unavailable");
        engine.close();
        expect(engine.trafficStatistics() == null, "closed engine exposed stale native telemetry");
    }

    private static void activationWaitsForAuthenticatedHandshake() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        bridge.handshakeAge = -1;
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPrepared(713, preparedSession(validPayload(), new Network())),
                "handshake-await fixture did not start");
        boolean[] authenticated = {false};
        Thread worker = new Thread(() -> authenticated[0] = engine.awaitAuthenticatedHandshake());
        worker.start();
        try {
            worker.join(50L);
            expect(worker.isAlive() && !authenticated[0],
                    "activation accepted a live local engine before peer authentication");
            bridge.handshakeAge = 0;
            worker.join(2_000L);
            expect(!worker.isAlive() && authenticated[0],
                    "authenticated handshake did not unblock activation");
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new AssertionError("handshake contract test interrupted", interrupted);
        } finally {
            engine.close();
            worker.interrupt();
        }
    }

    private static void conflictingGoRuntimeFamiliesFailClosedBeforeLoading() {
        try {
            Field claimedFamily = DevourNativePacketEngine.class
                    .getDeclaredField("claimedGoRuntimeFamily");
            claimedFamily.setAccessible(true);
            int originalFamily = claimedFamily.getInt(null);
            try {
                Method family = DevourNativePacketEngine.class.getDeclaredMethod("goRuntimeFamily", int.class);
                family.setAccessible(true);
                expect(family.invoke(null, DevourMobileProtocolHandoff.ENGINE_WIREGUARD)
                                .equals(family.invoke(null, DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD))
                                && family.invoke(null, DevourMobileProtocolHandoff.ENGINE_WIREGUARD)
                                .equals(family.invoke(null, DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY)),
                        "WG/AWG/sing-box do not share the single packaged Go runtime");
                claimedFamily.setInt(null, 2);
                expect(!DevourNativePacketEngine.isAvailable(
                                DevourMobileProtocolHandoff
                                        .ENGINE_AMNEZIA_WIREGUARD),
                        "AmneziaWG attempted to load after WireGuard claimed "
                                + "the process Go runtime");
                expect(!DevourNativePacketEngine.isAvailable(
                                DevourMobileProtocolHandoff
                                        .ENGINE_XRAY_REALITY),
                        "sing-box attempted to load after WireGuard claimed "
                                + "the process Go runtime");
            } finally {
                claimedFamily.setInt(null, originalFamily);
            }
        } catch (ReflectiveOperationException error) {
            throw new AssertionError(
                    "process Go-runtime ownership contract is not inspectable",
                    error);
        }
    }

    private static void missingHandshakeTimesOutAndCloses() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        bridge.handshakeAge = -1;
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        try {
            expect(engine.startPrepared(710, preparedSession(validPayload(), new Network())) && engine.isRunning(),
                    "initial handshake grace was not permitted");
            android.os.SystemClock.contractOffsetMilliseconds = 26_000L;
            expect(!engine.isRunning() && bridge.closeCalls == 1,
                    "unreachable peer stayed active after handshake deadline");
        } finally {
            android.os.SystemClock.contractOffsetMilliseconds = 0L;
            engine.close();
        }
    }

    private static void staleHandshakeRequiresKeepalive() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        DevourNativePacketEngine engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPrepared(711, preparedSession(validPayload(), new Network())) && engine.isRunning(),
                "authenticated engine did not start");
        bridge.handshakeAge = 181;
        expect(!engine.isRunning() && bridge.closeCalls == 1,
                "keepalive peer with stale authenticated handshake stayed active");

        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(validPayload());
        byte[] nested = decoded.takeEnginePayload();
        decoded.close();
        writeUnsignedShort(nested, 18, 0);
        bridge = new FakeBridge(events);
        bridge.handshakeAge = 181;
        engine = new DevourNativePacketEngine(bridge, new FakeRouter(events));
        expect(engine.startPrepared(712, preparedSession(DevourProtocolHandoffTestFixture.wrapWireGuard(nested),
                new Network())) && engine.isRunning(), "idle no-keepalive peer was falsely rejected");
        engine.close();
    }

    private static void amneziaStartUsesCompleteBinaryPayload() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        byte[] payload = validAmneziaPayload();
        DevourNativePacketEngine engine = new DevourNativePacketEngine(
                bridge,
                new FakeRouter(events));
        expect(engine.startPrepared(
                        13,
                        preparedAmneziaSession(payload, new Network())),
                "valid AmneziaWG staged start failed");
        expect(bridge.configurationObservedNonzero
                        && bridge.configurationLength == 273
                        && bridge.configurationMagic0 == 'R'
                        && bridge.configurationMagic3 == 'A'
                        && allZero(payload),
                "AmneziaWG did not receive or wipe complete RBMA0001");
        engine.close();
    }

    private static void successfulStartRoutesBeforeConfigurationAndWipesPayload() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        FakeRouter router = new FakeRouter(events);
        byte[] payload = validPayload();
        DevourNativePacketEngine engine =
                new DevourNativePacketEngine(bridge, router);

        expect(engine.startPrepared(
                        7,
                        preparedSession(payload, new Network())),
                "valid staged engine start failed");
        expect(events.equals(Arrays.asList(
                        "open:7:51820",
                        "socket4:41",
                        "socket6:41",
                        "route:101",
                        "route:102",
                        "configure:41",
                        "healthy:41")),
                "engine ordering changed: " + events);
        expect(bridge.configurationObservedNonzero,
                "native bridge did not observe the live mutable payload");
        expect(allZero(payload), "prepared payload was not wiped after start");
        expect(engine.isRunning(), "healthy engine was not reported running");
        engine.close();
        engine.close();
        expect(bridge.closeCalls == 1 && !engine.isRunning(),
                "engine close was not idempotent");
    }

    private static void routeFailurePreventsConfigurationAndCloses() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        FakeRouter router = new FakeRouter(events);
        router.failOnCall = 2;
        byte[] payload = validPayload();
        DevourNativePacketEngine engine =
                new DevourNativePacketEngine(bridge, router);

        expect(!engine.startPrepared(
                        8,
                        preparedSession(payload, new Network())),
                "route failure was accepted");
        expect(!events.contains("configure:41") && bridge.closeCalls == 1,
                "configuration ran or native handle leaked after route failure");
        expect(allZero(payload), "route-failure payload was not wiped");
    }

    private static void duplicateSocketFailsClosed() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        bridge.socketV6 = bridge.socketV4;
        FakeRouter router = new FakeRouter(events);
        byte[] payload = validPayload();
        DevourNativePacketEngine engine =
                new DevourNativePacketEngine(bridge, router);

        expect(!engine.startPrepared(
                        9,
                        preparedSession(payload, new Network())),
                "duplicate socket descriptor was accepted");
        expect(router.calls == 0 && !bridge.configureCalled
                        && bridge.closeCalls == 1 && allZero(payload),
                "duplicate socket did not fail before routing/configuration");
    }

    private static void configurationFailureClosesAndWipes() {
        ArrayList<String> events = new ArrayList<>();
        FakeBridge bridge = new FakeBridge(events);
        bridge.configureResult = false;
        byte[] payload = validPayload();
        DevourNativePacketEngine engine = new DevourNativePacketEngine(
                bridge,
                new FakeRouter(events));

        expect(!engine.startPrepared(
                        10,
                        preparedSession(payload, new Network())),
                "configuration failure was accepted");
        expect(bridge.configureCalled && bridge.closeCalls == 1
                        && allZero(payload),
                "configuration failure leaked handle or payload");
    }

    private static void healthFailureAndExceptionClose() {
        ArrayList<String> healthEvents = new ArrayList<>();
        FakeBridge unhealthyBridge = new FakeBridge(healthEvents);
        unhealthyBridge.healthyResult = false;
        byte[] unhealthyPayload = validPayload();
        DevourNativePacketEngine unhealthyEngine =
                new DevourNativePacketEngine(
                        unhealthyBridge,
                        new FakeRouter(healthEvents));
        expect(!unhealthyEngine.startPrepared(
                        11,
                        preparedSession(unhealthyPayload, new Network()))
                        && unhealthyBridge.closeCalls == 1
                        && allZero(unhealthyPayload),
                "unhealthy native engine was not closed and wiped");

        ArrayList<String> exceptionEvents = new ArrayList<>();
        FakeBridge exceptionBridge = new FakeBridge(exceptionEvents);
        FakeRouter throwingRouter = new FakeRouter(exceptionEvents);
        throwingRouter.throwOnCall = 1;
        byte[] exceptionPayload = validPayload();
        DevourNativePacketEngine exceptionEngine =
                new DevourNativePacketEngine(exceptionBridge, throwingRouter);
        expect(!exceptionEngine.startPrepared(
                        12,
                        preparedSession(exceptionPayload, new Network()))
                        && exceptionBridge.closeCalls == 1
                        && allZero(exceptionPayload),
                "routing exception leaked the native handle or payload");
    }

    private static void nativeBridgeSurfaceIsNarrowAndActivationStaysSeparate() {
        expect(DevourNativePacketEngine.NativeBridge.class.isAssignableFrom(
                        DevourWireGuardNativeBridge.class),
                "JNI bridge no longer implements the staged native surface");
        expect(DevourNativePacketEngine.NativeBridge.class.isAssignableFrom(
                        DevourAmneziaWireGuardNativeBridge.class),
                "AmneziaWG JNI bridge lost the staged native surface");
        String[] expected = {
                "nativeApplyBinaryConfiguration",
                "nativeAwaitStopped",
                "nativeClose",
                "nativeHandshakeAgeSeconds",
                "nativeHealthy",
                "nativeMuxActivate",
                "nativeMuxIsActive",
                "nativeOpenEmptyDevice",
                "nativeOpenOnMux",
                "nativeProbe",
                "nativeProbeEntry",
                "nativeSetAddressMap",
                "nativeSetKeepalive",
                "nativeSocketV4",
                "nativeSocketV6",
                "nativeTrafficStatistics"
        };
        for (Class<?> bridgeClass : Arrays.asList(
                DevourWireGuardNativeBridge.class,
                DevourAmneziaWireGuardNativeBridge.class)) {
            ArrayList<String> observed = new ArrayList<>();
            for (Method method : bridgeClass.getDeclaredMethods()) {
                if (Modifier.isNative(method.getModifiers())) {
                    expect(Modifier.isPrivate(method.getModifiers())
                                    && Modifier.isStatic(method.getModifiers()),
                            "JNI entry point is not private static: "
                                    + method.getName());
                    observed.add(method.getName());
                }
            }
            Collections.sort(observed);
            expect(observed.equals(Arrays.asList(expected)),
                    "JNI surface changed for " + bridgeClass.getSimpleName()
                            + ": " + observed);
        }
        expect(!DevourNativePacketEngine.isAvailable(0),
                "invalid engine reported the packet engine available");
    }

    private static void rejectedStartClosesDetachedTunOwnership() {
        ParcelFileDescriptor.resetContractState();
        DevourNativePacketEngine engine = new DevourNativePacketEngine(
                null,
                new FakeRouter(new ArrayList<>()));
        byte[] payload = validPayload();
        expect(!engine.startPrepared(
                        123,
                        preparedSession(payload, new Network())),
                "engine without a bridge accepted detached TUN ownership");
        ParcelFileDescriptor adopted = ParcelFileDescriptor.lastAdopted();
        expect(adopted != null && adopted.sourceFileDescriptor() == 123
                        && adopted.isClosed() && allZero(payload),
                "rejected detached TUN or session secret was leaked");
    }

    private static DevourPreparedWireGuardSession preparedSession(
            byte[] payload,
            Network network) {
        byte[] token = new byte[16];
        Arrays.fill(token, (byte) 0x5a);
        DevourPreparedWireGuardSession session =
                DevourPreparedWireGuardSession.prepareOwned(
                        payload,
                        token,
                        ignored -> network);
        expect(session != null && allZero(token),
                "test prepared-session setup failed");
        return session;
    }

    private static DevourPreparedAmneziaWireGuardSession
            preparedAmneziaSession(byte[] payload, Network network) {
        byte[] token = new byte[16];
        Arrays.fill(token, (byte) 0x5a);
        DevourPreparedAmneziaWireGuardSession session =
                DevourPreparedAmneziaWireGuardSession.prepareOwned(
                        payload,
                        token,
                        ignored -> network);
        expect(session != null && allZero(token),
                "test AmneziaWG prepared-session setup failed");
        return session;
    }

    private static byte[] validAmneziaPayload() {
        byte[] wireGuardEnvelope = validPayload();
        DevourMobileProtocolHandoff wireGuard =
                DevourMobileProtocolHandoff.parseOwned(wireGuardEnvelope);
        expect(wireGuard != null, "AmneziaWG fixture decode failed");
        byte[] nested = wireGuard.takeEnginePayload();
        wireGuard.close();
        byte[] amnezia =
                DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(nested);
        return DevourProtocolHandoffTestFixture.wrapAmneziaWireGuard(amnezia);
    }

    private static byte[] validPayload() {
        byte[] payload = new byte[209];
        byte[] magic = "RBMH0001".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, payload, 0, magic.length);
        writeUnsignedShort(payload, 8, payload.length);
        payload[10] = 2;
        payload[11] = 1;
        writeUnsignedShort(payload, 12, 51820);
        writeUnsignedShort(payload, 14, 1280);
        writeUnsignedShort(payload, 16, 51820);
        writeUnsignedShort(payload, 18, 25);
        payload[20] = 1;
        payload[21] = 1;
        payload[22] = 2;
        payload[23] = 4;
        Arrays.fill(payload, 26, 58, (byte) 0x11);
        Arrays.fill(payload, 58, 90, (byte) 0x22);
        Arrays.fill(payload, 90, 122, (byte) 0x33);
        payload[122] = (byte) 198;
        payload[123] = 51;
        payload[124] = 100;
        payload[125] = 10;

        int offset = 138;
        payload[offset] = 4;
        payload[offset + 1] = 24;
        payload[offset + 2] = 10;
        payload[offset + 5] = 2;
        offset += 18;
        payload[offset] = 4;
        payload[offset + 1] = 1;
        payload[offset + 2] = 1;
        payload[offset + 3] = 1;
        payload[offset + 4] = 1;
        offset += 17;
        payload[offset] = 4;
        payload[offset + 1] = 0;
        offset += 18;
        payload[offset] = 6;
        payload[offset + 1] = 0;
        return DevourProtocolHandoffTestFixture.wrapWireGuard(payload);
    }

    private static void writeUnsignedShort(
            byte[] payload,
            int offset,
            int value) {
        payload[offset] = (byte) (value & 0xff);
        payload[offset + 1] = (byte) ((value >>> 8) & 0xff);
    }

    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }

    private static final class FakeBridge
            implements DevourNativePacketEngine.NativeBridge {
        private final List<String> events;
        private int socketV4 = 101;
        private int socketV6 = 102;
        private boolean configureResult = true;
        private boolean healthyResult = true;
        private volatile int handshakeAge;
        private long[] trafficSample;
        private boolean configureCalled;
        private boolean configurationObservedNonzero;
        private int configurationLength;
        private int configurationMagic0;
        private int configurationMagic3;
        private int closeCalls;
        private boolean active;
        private boolean activateResult = true;
        private int keepaliveSeconds;
        private int egressResult = 1;
        private int entryResult = 1;
        private byte[] probeAddress;
        private CountDownLatch probeEntered;
        private CountDownLatch probeRelease;
        private byte[] addressMap;
        private boolean addressMapResult = true;
        private CountDownLatch stoppedEntered;
        private CountDownLatch stoppedRelease;

        private FakeBridge(List<String> events) {
            this.events = events;
        }

        @Override
        public boolean setAddressMap(int handle, byte[] encoded) {
            events.add("addressMap:" + handle + ":" + encoded.length);
            addressMap = encoded.clone();
            return addressMapResult;
        }

        @Override
        public int openEmptyDevice(int ownedTunFd, int listenPort) {
            events.add("open:" + ownedTunFd + ":" + listenPort);
            return 41;
        }

        @Override
        public int openOnMux(int muxId, int listenPort) {
            events.add("openMux:" + muxId + ":" + listenPort);
            return 41;
        }

        @Override
        public boolean muxActivate(int handle) {
            events.add("activate:" + handle);
            active = activateResult;
            return activateResult;
        }

        @Override
        public boolean muxIsActive(int handle) { return active; }

        @Override
        public boolean setKeepalive(int handle, int seconds) {
            events.add("keepalive:" + handle + ":" + seconds);
            keepaliveSeconds = seconds;
            return true;
        }

        @Override
        public int probe(int handle, byte[] address) {
            probeAddress = address.clone();
            if (probeEntered != null && probeRelease != null) {
                probeEntered.countDown();
                try {
                    if (!probeRelease.await(2, TimeUnit.SECONDS)) return -1;
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return -1;
                }
            }
            return egressResult;
        }

        @Override
        public int probeEntry(int handle) { return entryResult; }

        @Override
        public int socketV4(int handle) {
            events.add("socket4:" + handle);
            return socketV4;
        }

        @Override
        public int socketV6(int handle) {
            events.add("socket6:" + handle);
            return socketV6;
        }

        @Override
        public boolean applyBinaryConfiguration(int handle, byte[] payload) {
            events.add("configure:" + handle);
            configureCalled = true;
            configurationObservedNonzero = !allZero(payload);
            configurationLength = payload.length;
            configurationMagic0 = payload[0] & 0xff;
            configurationMagic3 = payload[3] & 0xff;
            return configureResult;
        }

        @Override
        public boolean healthy(int handle) {
            events.add("healthy:" + handle);
            return healthyResult;
        }

        @Override
        public boolean awaitStopped(int handle) {
            if (stoppedEntered == null || stoppedRelease == null) return false;
            stoppedEntered.countDown();
            try {
                stoppedRelease.await();
                return true;
            } catch (InterruptedException interrupted) {
                Thread.currentThread().interrupt();
                return false;
            }
        }

        @Override
        public int handshakeAgeSeconds(int handle) {
            return handshakeAge;
        }

        @Override
        public long[] trafficStatistics(int handle) {
            return trafficSample;
        }

        @Override
        public void close(int handle) {
            events.add("close:" + handle);
            closeCalls++;
            if (stoppedRelease != null) stoppedRelease.countDown();
        }
    }

    private static final class FakeMuxBridge implements DevourTunnelMuxNativeBridge.NativeBridge {
        private int ownedFileDescriptor = -1;
        private int closeCalls;
        private int openResult = 81;

        @Override
        public int open(int descriptor) {
            ownedFileDescriptor = descriptor;
            return openResult;
        }

        @Override
        public void close(int muxId) { closeCalls++; }
    }

    private static final class FakeRouter
            implements DevourNativePacketEngine.SocketRouter {
        private final List<String> events;
        private int calls;
        private int failOnCall;
        private int throwOnCall;

        private FakeRouter(List<String> events) {
            this.events = events;
        }

        @Override
        public boolean protectAndBind(Network network, int socketFileDescriptor) {
            calls++;
            events.add("route:" + socketFileDescriptor);
            if (calls == throwOnCall) {
                throw new IllegalStateException("contract injection");
            }
            return network != null && calls != failOnCall;
        }
    }
}
