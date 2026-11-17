package app.devour.client;

import android.net.Network;

import java.util.Arrays;

/**
 * One-use join between an owned RBPH0001/RBMA0001 payload and the prepared
 * Android underlay. The nested RBMH0001 metadata configures the TUN while the
 * complete RBMA0001 payload is copied synchronously into AmneziaWG.
 */
final class DevourPreparedAmneziaWireGuardSession
        implements DevourPreparedPacketSession {
    private DevourMobileAmneziaWireGuardHandoff handoff;
    private DevourMobileProtocolHandoff protocolHandoff;
    private Network network;

    private DevourPreparedAmneziaWireGuardSession(
            DevourMobileProtocolHandoff protocolHandoff,
            DevourMobileAmneziaWireGuardHandoff handoff,
            Network network) {
        this.protocolHandoff = protocolHandoff;
        this.handoff = handoff;
        this.network = network;
    }

    static DevourPreparedAmneziaWireGuardSession prepareOwned(
            byte[] ownedHandoff,
            byte[] ownedRouteToken) {
        return prepareOwned(
                ownedHandoff,
                ownedRouteToken,
                DevourAndroidPlatformRuntime::consumePreparedNetwork);
    }

    static DevourPreparedAmneziaWireGuardSession prepareOwned(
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

    static DevourPreparedAmneziaWireGuardSession prepareDecodedOwned(
            DevourMobileProtocolHandoff ownedProtocolHandoff,
            byte[] ownedRouteToken,
            DevourPreparedPacketSession.PreparedNetworkConsumer consumer) {
        DevourMobileProtocolHandoff protocolHandoff = ownedProtocolHandoff;
        DevourMobileAmneziaWireGuardHandoff decoded = null;
        boolean accepted = false;
        try {
            byte[] amneziaPayload = protocolHandoff != null
                    && protocolHandoff.engine()
                    == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD
                    ? protocolHandoff.takeEnginePayload()
                    : null;
            decoded = DevourMobileAmneziaWireGuardHandoff.parseOwned(
                    amneziaPayload);
            Network preparedNetwork =
                    DevourPreparedWireGuardSession.validRouteToken(
                            ownedRouteToken)
                    && consumer != null
                    ? consumer.consume(ownedRouteToken)
                    : null;
            if (protocolHandoff == null || decoded == null
                    || !protocolHandoff.matchesAmneziaWireGuard(decoded)
                    || preparedNetwork == null) {
                return null;
            }
            DevourPreparedAmneziaWireGuardSession session =
                    new DevourPreparedAmneziaWireGuardSession(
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
        return DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD;
    }

    @Override
    public DevourMobileWireGuardHandoff handoffForNativeEngine() {
        if (handoff == null) {
            throw new IllegalStateException("prepared session is closed");
        }
        return handoff.wireGuardHandoff();
    }

    @Override
    public byte[] secretPayloadForNativeEngine() {
        if (handoff == null) {
            throw new IllegalStateException("prepared session is closed");
        }
        return handoff.secretPayloadForNativeEngine();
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
}
