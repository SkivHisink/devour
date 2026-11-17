package app.devour.client;

import android.content.Context;
import android.net.Network;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Executes the real platform registry with in-memory Android callbacks. */
public final class DevourAndroidEndpointGenerationTests {
    private DevourAndroidEndpointGenerationTests() { }

    public static void main(String[] args) throws Exception {
        freshPollAdmitsEndpointAfterInitialCallback();
        routeCapabilityCannotCrossGeneration();
        routeCapabilityDiesWithMonitor();
        defaultVpnUsesCallbackUnderlay();
        unobservedPhysicalDefaultCannotUseFallback();
        vpnFallbackStillFencesGenerationAndLoss();
        vpnPrefersEligibleOwnerUnderlay();
        vpnIgnoresUnobservedOwnerUnderlay();
        ownerHintCannotBypassGenerationLossOrPhysicalDefault();
        hostnameResolutionUsesOwnerUnderlayAndMatchingRouteToken();
        System.out.println("10/10 Java Android endpoint generation contract tests passed");
    }

    private static void vpnPrefersEligibleOwnerUnderlay() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        Network lowerHandle = new Network(10L);
        Network runningUnderlay = new Network(90L);
        context.connectivityForContract().availableForContract(lowerHandle);
        context.connectivityForContract().availableForContract(runningUnderlay);
        long generation = longAt(DevourAndroidPlatformRuntime.transact(context, 5, token, 1L, ""), 20);
        context.connectivityForContract().defaultVpnForContract(new Network(1002L));
        DevourVpnIpc.preferredNetworkForContract = runningUnderlay;
        try {
            byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint());
            expect(prepared[8] == 1 && DevourAndroidPlatformRuntime.consumePreparedNetwork(
                    Arrays.copyOfRange(prepared, 28, 44)) == runningUnderlay,
                    "VPN default selected lower-handle network instead of eligible running underlay");
        } finally {
            DevourVpnIpc.preferredNetworkForContract = null;
            DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
        }
    }

    private static void vpnIgnoresUnobservedOwnerUnderlay() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        Network eligible = new Network(91L);
        context.connectivityForContract().availableForContract(eligible);
        long generation = longAt(DevourAndroidPlatformRuntime.transact(context, 5, token, 1L, ""), 20);
        context.connectivityForContract().defaultVpnForContract(new Network(1003L));
        DevourVpnIpc.preferredNetworkForContract = new Network(1L);
        try {
            byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint());
            expect(prepared[8] == 1 && DevourAndroidPlatformRuntime.consumePreparedNetwork(
                    Arrays.copyOfRange(prepared, 28, 44)) == eligible,
                    "unobserved owner hint acquired network authority");
        } finally {
            DevourVpnIpc.preferredNetworkForContract = null;
            DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
        }
    }

    private static void ownerHintCannotBypassGenerationLossOrPhysicalDefault() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        Network lowerHandle = new Network(11L);
        Network runningUnderlay = new Network(92L);
        context.connectivityForContract().availableForContract(lowerHandle);
        context.connectivityForContract().availableForContract(runningUnderlay);
        long generation = longAt(DevourAndroidPlatformRuntime.transact(context, 5, token, 1L, ""), 20);
        DevourVpnIpc.preferredNetworkForContract = runningUnderlay;
        try {
            context.connectivityForContract().defaultUnobservedForContract(lowerHandle);
            int queries = DevourVpnIpc.queriesForContract;
            byte[] physical = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint());
            expect(physical[8] == 1 && DevourAndroidPlatformRuntime.consumePreparedNetwork(
                    Arrays.copyOfRange(physical, 28, 44)) == lowerHandle
                    && DevourVpnIpc.queriesForContract == queries,
                    "owner hint overrode eligible physical default or unnecessarily queried owner");
            context.connectivityForContract().defaultVpnForContract(new Network(1004L));
            expect(DevourAndroidPlatformRuntime.prepareEndpoint(context, token, 1L, numericEndpoint())[8] == 2,
                    "owner hint bypassed stale generation fence");
            byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint());
            context.connectivityForContract().lostForContract(runningUnderlay);
            expect(prepared[8] == 1 && DevourAndroidPlatformRuntime.consumePreparedNetwork(
                    Arrays.copyOfRange(prepared, 28, 44)) == null,
                    "owner hint capability survived running underlay loss");
        } finally {
            DevourVpnIpc.preferredNetworkForContract = null;
            DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
        }
    }

    private static void hostnameResolutionUsesOwnerUnderlayAndMatchingRouteToken() throws Exception {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        Network lowerHandle = new Network(12L, new java.net.InetAddress[] {
                java.net.InetAddress.getByAddress(new byte[] {(byte) 198, 51, 100, 12})});
        Network runningUnderlay = new Network(93L, new java.net.InetAddress[] {
                java.net.InetAddress.getByAddress(new byte[] {(byte) 198, 51, 100, 93})});
        context.connectivityForContract().availableForContract(lowerHandle);
        context.connectivityForContract().availableForContract(runningUnderlay);
        long generation = longAt(DevourAndroidPlatformRuntime.transact(context, 5, token, 1L, ""), 20);
        context.connectivityForContract().defaultVpnForContract(new Network(1005L));
        DevourVpnIpc.preferredNetworkForContract = runningUnderlay;
        try {
            byte[] hostname = "vpn.example.test".getBytes(StandardCharsets.US_ASCII);
            ByteBuffer request = ByteBuffer.allocate(32 + hostname.length).order(ByteOrder.LITTLE_ENDIAN);
            request.put("RBEP0001".getBytes(StandardCharsets.US_ASCII)).put((byte) 2).put((byte) 0)
                    .putShort((short) hostname.length).putShort((short) 51820).putShort((short) 0);
            request.position(32);
            request.put(hostname);
            byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, request.array());
            expect(prepared[8] == 1 && prepared[9] == 4 && prepared[15] == 93
                    && runningUnderlay.dnsQueriesForContract == 1 && lowerHandle.dnsQueriesForContract == 0
                    && DevourAndroidPlatformRuntime.consumePreparedNetwork(Arrays.copyOfRange(prepared, 28, 44)) == runningUnderlay,
                    "hostname resolved on a different underlay than the running tunnel or route capability");
        } finally {
            DevourVpnIpc.preferredNetworkForContract = null;
            DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
        }
    }

    private static void defaultVpnUsesCallbackUnderlay() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        Network underlay = new Network(44L);
        context.connectivityForContract().availableForContract(underlay);
        long generation = longAt(DevourAndroidPlatformRuntime.transact(
                context, 5, token, longAt(started, 20), ""), 20);
        // First issuance before connection; second issuance while our VPN is
        // the UID default. The signed numeric endpoint is exactly unchanged.
        long wall = System.currentTimeMillis() / 1000L;
        byte[] issuance20 = signedWireGuard(20L, wall);
        byte[] issuance21 = signedWireGuard(21L, wall + 120L);
        expect(!Arrays.equals(issuance20, issuance21)
                && Arrays.equals(Arrays.copyOfRange(issuance20, 256, issuance20.length),
                    Arrays.copyOfRange(issuance21, 256, issuance21.length)),
                "two WG issuances changed configuration instead of signed lease metadata");
        byte[] first = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint(issuance20));
        expect(first[8] == 1 && DevourAndroidPlatformRuntime.consumePreparedNetwork(
                Arrays.copyOfRange(first, 28, 44)) == underlay, "first issuance endpoint failed");
        context.connectivityForContract().defaultVpnForContract(new Network(999L));
        byte[] second = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint(issuance21));
        expect(second[8] == 1 && DevourAndroidPlatformRuntime.consumePreparedNetwork(
                Arrays.copyOfRange(second, 28, 44)) == underlay,
                "background renewal rejected unchanged endpoint because default network is VPN");
        DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
    }

    private static void unobservedPhysicalDefaultCannotUseFallback() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        context.connectivityForContract().availableForContract(new Network(45L));
        long generation = longAt(DevourAndroidPlatformRuntime.transact(
                context, 5, token, longAt(started, 20), ""), 20);
        context.connectivityForContract().defaultUnobservedForContract(new Network(1000L));
        expect(DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint())[8] == 2,
                "unobserved non-VPN default silently selected another underlay");
        DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
    }

    private static void vpnFallbackStillFencesGenerationAndLoss() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        Network first = new Network(47L);
        Network second = new Network(46L);
        context.connectivityForContract().availableForContract(first);
        context.connectivityForContract().availableForContract(second);
        long generation = longAt(DevourAndroidPlatformRuntime.transact(
                context, 5, token, longAt(started, 20), ""), 20);
        context.connectivityForContract().defaultVpnForContract(new Network(1001L));
        expect(DevourAndroidPlatformRuntime.prepareEndpoint(context, token, longAt(started, 20), numericEndpoint())[8] == 2,
                "VPN fallback accepted stale callback generation");
        byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint());
        expect(prepared[8] == 1 && DevourAndroidPlatformRuntime.consumePreparedNetwork(
                Arrays.copyOfRange(prepared, 28, 44)) == second, "VPN underlay selection is not deterministic");
        prepared = DevourAndroidPlatformRuntime.prepareEndpoint(context, token, generation, numericEndpoint());
        context.connectivityForContract().lostForContract(second);
        expect(DevourAndroidPlatformRuntime.consumePreparedNetwork(Arrays.copyOfRange(prepared, 28, 44)) == null,
                "VPN fallback capability survived underlay loss");
        DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
    }

    private static void freshPollAdmitsEndpointAfterInitialCallback() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        long initialGeneration = longAt(started, 20);
        expect(started[9] == 0 && token != 0L, "monitor registration failed");
        Network underlay = new Network(41L);
        context.connectivityForContract().availableForContract(underlay);
        byte[] stale = DevourAndroidPlatformRuntime.prepareEndpoint(
                context, token, initialGeneration, numericEndpoint());
        expect(stale[8] == 2 && allZero(Arrays.copyOfRange(stale, 28, 44)),
                "stale initial monitor generation was accepted");

        byte[] polled = DevourAndroidPlatformRuntime.transact(
                context, 5, token, initialGeneration, "");
        long freshGeneration = longAt(polled, 20);
        expect(polled[9] == 0 && freshGeneration > initialGeneration && polled[10] == 1,
                "poll did not observe the asynchronous callback generation");
        byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(
                context, token, freshGeneration, numericEndpoint());
        expect(prepared[8] == 1 && prepared[9] == 4,
                "fresh poll did not allow endpoint preparation");
        byte[] capability = Arrays.copyOfRange(prepared, 28, 44);
        expect(DevourAndroidPlatformRuntime.consumePreparedNetwork(capability) == underlay,
                "prepared capability lost the exact callback-observed underlay");
        expect(DevourAndroidPlatformRuntime.consumePreparedNetwork(capability) == null,
                "one-use underlay capability was replayed");
        DevourAndroidPlatformRuntime.transact(context, 6, token, freshGeneration, "");
    }

    private static void routeCapabilityCannotCrossGeneration() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        Network underlay = new Network(42L);
        context.connectivityForContract().availableForContract(underlay);
        long generation = longAt(DevourAndroidPlatformRuntime.transact(
                context, 5, token, longAt(started, 20), ""), 20);
        byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(
                context, token, generation, numericEndpoint());
        expect(prepared[8] == 1, "generation-change fixture failed to prepare");
        context.connectivityForContract().lostForContract(underlay);
        expect(DevourAndroidPlatformRuntime.consumePreparedNetwork(
                        Arrays.copyOfRange(prepared, 28, 44)) == null,
                "route capability survived loss of its observed underlay");
        expect(DevourAndroidPlatformRuntime.prepareEndpoint(
                        context, token, generation, numericEndpoint())[8] == 2,
                "lost underlay accepted stale generation");
        DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
    }

    private static void routeCapabilityDiesWithMonitor() {
        Context context = new Context();
        byte[] started = DevourAndroidPlatformRuntime.transact(context, 4, 0L, 0L, "");
        long token = longAt(started, 12);
        context.connectivityForContract().availableForContract(new Network(43L));
        long generation = longAt(DevourAndroidPlatformRuntime.transact(
                context, 5, token, longAt(started, 20), ""), 20);
        byte[] prepared = DevourAndroidPlatformRuntime.prepareEndpoint(
                context, token, generation, numericEndpoint());
        expect(prepared[8] == 1, "monitor teardown fixture failed to prepare");
        DevourAndroidPlatformRuntime.transact(context, 6, token, generation, "");
        expect(DevourAndroidPlatformRuntime.consumePreparedNetwork(
                        Arrays.copyOfRange(prepared, 28, 44)) == null,
                "route capability survived teardown of its monitor owner");
    }

    private static byte[] numericEndpoint() {
        ByteBuffer request = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN);
        request.put("RBEP0001".getBytes(StandardCharsets.US_ASCII));
        request.put((byte) 1).put((byte) 4).putShort((short) 0)
                .putShort((short) 51820).putShort((short) 0);
        request.put(new byte[]{(byte) 198, 51, 100, 10});
        return request.array();
    }

    private static byte[] signedWireGuard(long version, long wall) {
        long elapsed = android.os.SystemClock.elapsedRealtime();
        byte[] handoff = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapWireGuardForRenewal(), wall, elapsed);
        ByteBuffer fields = ByteBuffer.wrap(handoff).order(ByteOrder.LITTLE_ENDIAN);
        long[] values = {wall, wall + 30L, wall, wall + 172800L, wall + 172800L, wall + 172800L, 1L, wall, elapsed};
        for (int index = 0; index < values.length; ++index) fields.putLong(40 + index * 8, values[index]);
        fields.putLong(240, version);
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(handoff.clone());
        expect(decoded != null && decoded.engine() == 1 && decoded.validity().manifestVersion == version,
                "two-issuance handoff did not pass the real RBPH decoder");
        decoded.close();
        return handoff;
    }

    private static byte[] numericEndpoint(byte[] handoff) {
        ByteBuffer request = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN);
        request.put("RBEP0001".getBytes(StandardCharsets.US_ASCII)).put((byte) 1).put(handoff[16]).putShort((short) 0)
                .put(handoff, 18, 2).putShort((short) 0).put(handoff, 20, 16);
        return request.array();
    }

    private static long longAt(byte[] value, int offset) {
        return ByteBuffer.wrap(value).order(ByteOrder.LITTLE_ENDIAN).getLong(offset);
    }

    private static boolean allZero(byte[] value) {
        for (byte current : value) if (current != 0) return false;
        return true;
    }

    private static void expect(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
