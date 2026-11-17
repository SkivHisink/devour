package app.devour.client;

import android.net.Network;

import java.util.Arrays;

/** One-use typed-CBOR session for the Xray/Reality or Hysteria2 engine. */
final class DevourPreparedUserspaceSession
        implements DevourPreparedPacketSession {
    private DevourMobileProtocolHandoff protocolHandoff;
    private byte[] configuration;
    private Network network;
    private final int mtu;
    private final boolean excludeLan;

    private DevourPreparedUserspaceSession(
            DevourMobileProtocolHandoff protocolHandoff,
            byte[] configuration,
            Network network,
            DevourMobileUserspaceConfiguration settings) {
        this.protocolHandoff = protocolHandoff;
        this.configuration = configuration;
        this.network = network;
        mtu = settings.mtu();
        excludeLan = settings.excludeLan();
    }

    static DevourPreparedUserspaceSession prepareDecodedOwned(
            DevourMobileProtocolHandoff ownedProtocolHandoff,
            byte[] ownedRouteToken,
            PreparedNetworkConsumer consumer) {
        DevourMobileProtocolHandoff envelope = ownedProtocolHandoff;
        byte[] configuration = null;
        boolean accepted = false;
        try {
            int engine = envelope == null ? 0 : envelope.engine();
            if (engine != DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY
                    && engine
                    != DevourMobileProtocolHandoff.ENGINE_HYSTERIA2) {
                return null;
            }
            configuration = envelope.takeEnginePayload();
            DevourMobileUserspaceConfiguration settings =
                    DevourMobileUserspaceConfiguration.parse(
                            envelope, configuration);
            Network preparedNetwork =
                    DevourPreparedWireGuardSession.validRouteToken(
                            ownedRouteToken)
                    && consumer != null
                    ? consumer.consume(ownedRouteToken) : null;
            if (settings == null || preparedNetwork == null) {
                return null;
            }
            DevourPreparedUserspaceSession result =
                    new DevourPreparedUserspaceSession(
                            envelope,
                            configuration,
                            preparedNetwork,
                            settings);
            accepted = true;
            return result;
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (ownedRouteToken != null) {
                Arrays.fill(ownedRouteToken, (byte) 0);
            }
            if (!accepted && configuration != null) {
                Arrays.fill(configuration, (byte) 0);
            }
            if (!accepted && envelope != null) {
                envelope.close();
            }
        }
    }

    @Override
    public int engine() {
        ensureOpen();
        return protocolHandoff.engine();
    }

    @Override
    public DevourMobileWireGuardHandoff handoffForNativeEngine() {
        throw new IllegalStateException(
                "userspace sessions do not contain RBMH metadata");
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

    int mtu() {
        ensureOpen();
        return mtu;
    }

    boolean excludeLan() {
        ensureOpen();
        return excludeLan;
    }

    int endpointFamily() {
        ensureOpen();
        return protocolHandoff.endpointFamily();
    }

    byte[] copyEndpointAddress() {
        ensureOpen();
        return protocolHandoff.copyEndpointAddress();
    }

    int endpointPort() {
        ensureOpen();
        return protocolHandoff.endpointPort();
    }

    @Override
    public void close() {
        if (configuration != null) {
            Arrays.fill(configuration, (byte) 0);
            configuration = null;
        }
        if (protocolHandoff != null) {
            protocolHandoff.close();
            protocolHandoff = null;
        }
        network = null;
    }

    private void ensureOpen() {
        if (protocolHandoff == null || configuration == null
                || network == null) {
            throw new IllegalStateException("prepared session is closed");
        }
    }
}
