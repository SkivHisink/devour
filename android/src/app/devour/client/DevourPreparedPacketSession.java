package app.devour.client;

import android.net.Network;

/**
 * One-use, in-process ownership boundary shared by packet-level mobile engines.
 * Implementations retain mutable secret bytes and wipe them when closed.
 */
interface DevourPreparedPacketSession extends AutoCloseable {
    @FunctionalInterface
    interface PreparedNetworkConsumer {
        Network consume(byte[] routeToken);
    }

    int engine();

    /** Validated network metadata used to configure Android's single TUN. */
    DevourMobileWireGuardHandoff handoffForNativeEngine();

    /** Mutable owned engine-specific payload for synchronous native copying. */
    byte[] secretPayloadForNativeEngine();

    Network underlayNetwork();

    @Override
    void close();
}
