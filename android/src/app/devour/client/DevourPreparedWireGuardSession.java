package app.devour.client;

import android.net.Network;

import java.util.Arrays;

/**
 * One-use join between an owned RBPH0001/WireGuard secret payload and the prepared
 * Android underlay capability. It never exposes the route token or a raw
 * network handle. The future single-owner engine must keep this object in the
 * VpnService process and close it after native start or any failure.
 */
final class DevourPreparedWireGuardSession
        implements DevourPreparedPacketSession {
    private static final int ROUTE_TOKEN_SIZE = 16;

    private DevourMobileWireGuardHandoff handoff;
    private DevourMobileProtocolHandoff protocolHandoff;
    private Network network;

    private DevourPreparedWireGuardSession(
            DevourMobileProtocolHandoff protocolHandoff,
            DevourMobileWireGuardHandoff handoff,
            Network network) {
        this.protocolHandoff = protocolHandoff;
        this.handoff = handoff;
        this.network = network;
    }

    static DevourPreparedWireGuardSession prepareOwned(
            byte[] ownedHandoff,
            byte[] ownedRouteToken) {
        return prepareOwned(
                ownedHandoff,
                ownedRouteToken,
                DevourAndroidPlatformRuntime::consumePreparedNetwork);
    }

    static DevourPreparedWireGuardSession prepareOwned(
            byte[] ownedHandoff,
            byte[] ownedRouteToken,
            DevourPreparedPacketSession.PreparedNetworkConsumer consumer) {
        DevourMobileProtocolHandoff protocolHandoff =
                DevourMobileProtocolHandoff.parseOwned(ownedHandoff);
        return prepareDecodedOwned(
                protocolHandoff,
                ownedRouteToken,
                consumer);
    }

    static DevourPreparedWireGuardSession prepareDecodedOwned(
            DevourMobileProtocolHandoff ownedProtocolHandoff,
            byte[] ownedRouteToken,
            DevourPreparedPacketSession.PreparedNetworkConsumer consumer) {
        DevourMobileProtocolHandoff protocolHandoff = ownedProtocolHandoff;
        DevourMobileWireGuardHandoff decoded = null;
        boolean accepted = false;
        try {
            byte[] wireGuardPayload = protocolHandoff != null
                    && protocolHandoff.engine()
                    == DevourMobileProtocolHandoff.ENGINE_WIREGUARD
                    ? protocolHandoff.takeEnginePayload()
                    : null;
            decoded = DevourMobileWireGuardHandoff.parseOwned(
                    wireGuardPayload);
            Network preparedNetwork = validRouteToken(ownedRouteToken)
                    && consumer != null
                    ? consumer.consume(ownedRouteToken)
                    : null;
            if (protocolHandoff == null || decoded == null
                    || !protocolHandoff.matchesWireGuard(decoded)
                    || preparedNetwork == null) {
                return null;
            }
            DevourPreparedWireGuardSession session =
                    new DevourPreparedWireGuardSession(
                            protocolHandoff,
                            decoded,
                            preparedNetwork);
            accepted = true;
            return session;
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (ownedRouteToken != null) {
                Arrays.fill(ownedRouteToken, (byte) 0);
            }
            if (!accepted && decoded != null) {
                decoded.close();
            }
            if (!accepted && protocolHandoff != null) {
                protocolHandoff.close();
            }
        }
    }

    @Override
    public int engine() {
        return DevourMobileProtocolHandoff.ENGINE_WIREGUARD;
    }

    @Override
    public DevourMobileWireGuardHandoff handoffForNativeEngine() {
        if (handoff == null) {
            throw new IllegalStateException("prepared session is closed");
        }
        return handoff;
    }

    @Override
    public byte[] secretPayloadForNativeEngine() {
        return handoffForNativeEngine().secretPayloadForNativeEngine();
    }

    @Override
    public Network underlayNetwork() {
        if (network == null) {
            throw new IllegalStateException("prepared session is closed");
        }
        return network;
    }

    @Override
    public void close() {
        if (handoff != null) {
            handoff.close();
            handoff = null;
        }
        if (protocolHandoff != null) {
            protocolHandoff.close();
            protocolHandoff = null;
        }
        network = null;
    }

    static boolean validRouteToken(byte[] token) {
        if (token == null || token.length != ROUTE_TOKEN_SIZE) {
            return false;
        }
        int aggregate = 0;
        for (byte value : token) {
            aggregate |= value & 0xff;
        }
        return aggregate != 0;
    }
}
