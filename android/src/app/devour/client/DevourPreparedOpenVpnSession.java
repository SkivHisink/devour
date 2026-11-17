package app.devour.client;

import android.net.Network;

import java.util.Arrays;

/** One-use typed-CBOR and prepared-underlay owner for OpenVPN 3 Core. */
final class DevourPreparedOpenVpnSession
        implements DevourPreparedPacketSession {
    private DevourMobileProtocolHandoff envelope;
    private byte[] configuration;
    private Network network;

    private DevourPreparedOpenVpnSession(
            DevourMobileProtocolHandoff envelope,
            byte[] configuration,
            Network network) {
        this.envelope = envelope;
        this.configuration = configuration;
        this.network = network;
    }

    static DevourPreparedOpenVpnSession prepareDecodedOwned(
            DevourMobileProtocolHandoff ownedEnvelope,
            byte[] ownedRouteToken,
            PreparedNetworkConsumer consumer) {
        DevourMobileProtocolHandoff envelope = ownedEnvelope;
        byte[] configuration = null;
        boolean accepted = false;
        try {
            if (envelope == null
                    || envelope.engine()
                    != DevourMobileProtocolHandoff.ENGINE_OPENVPN) {
                return null;
            }
            configuration = envelope.takeEnginePayload();
            Network preparedNetwork =
                    DevourPreparedWireGuardSession.validRouteToken(
                            ownedRouteToken)
                    && consumer != null
                    ? consumer.consume(ownedRouteToken) : null;
            if (configuration == null || configuration.length == 0
                    || configuration.length > 128 * 1024
                    || preparedNetwork == null) {
                return null;
            }
            DevourPreparedOpenVpnSession result =
                    new DevourPreparedOpenVpnSession(
                            envelope, configuration, preparedNetwork);
            accepted = true;
            return result;
        } catch (Throwable ignored) {
            return null;
        } finally {
            DevourVpnPreparedStartRegistry.wipe(ownedRouteToken);
            if (!accepted) {
                DevourVpnPreparedStartRegistry.wipe(configuration);
                if (envelope != null) {
                    envelope.close();
                }
            }
        }
    }

    @Override
    public int engine() {
        ensureOpen();
        return envelope.engine();
    }

    @Override
    public DevourMobileWireGuardHandoff handoffForNativeEngine() {
        throw new IllegalStateException(
                "OpenVPN configuration is negotiated by OpenVPN 3 Core");
    }

    @Override
    public byte[] secretPayloadForNativeEngine() {
        ensureOpen();
        return configuration;
    }

    @Override
    public Network underlayNetwork() {
        ensureOpen();
        return network;
    }

    int endpointFamily() {
        ensureOpen();
        return envelope.endpointFamily();
    }

    byte[] copyEndpointAddress() {
        ensureOpen();
        return envelope.copyEndpointAddress();
    }

    int endpointPort() {
        ensureOpen();
        return envelope.endpointPort();
    }

    @Override
    public void close() {
        if (configuration != null) {
            Arrays.fill(configuration, (byte) 0);
            configuration = null;
        }
        if (envelope != null) {
            envelope.close();
            envelope = null;
        }
        network = null;
    }

    private void ensureOpen() {
        if (envelope == null || configuration == null || network == null) {
            throw new IllegalStateException("prepared OpenVPN session is closed");
        }
    }
}
