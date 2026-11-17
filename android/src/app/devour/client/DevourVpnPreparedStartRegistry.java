package app.devour.client;

import java.util.Arrays;

/**
 * Process-local, single-slot ownership transfer for a prepared RBPH0001 start.
 * Secret bytes never enter Intent extras or Binder parcels. A second writer is
 * rejected and wiped; take removes the only reference before service startup.
 */
final class DevourVpnPreparedStartRegistry {
    private static DevourPreparedPacketSession pending;
    private static DevourMobileProtocolHandoff.Validity pendingValidity;

    static final class PreparedStart {
        final DevourPreparedPacketSession session;
        final DevourMobileProtocolHandoff.Validity validity;

        PreparedStart(DevourPreparedPacketSession session,
                DevourMobileProtocolHandoff.Validity validity) {
            this.session = session;
            this.validity = validity;
        }
    }

    private DevourVpnPreparedStartRegistry() {
    }

    static synchronized boolean installOwned(
            byte[] ownedHandoff,
            byte[] ownedRouteToken) {
        return installOwned(
                ownedHandoff,
                ownedRouteToken,
                DevourAndroidPlatformRuntime::consumePreparedNetwork);
    }

    static synchronized boolean installOwned(
            byte[] ownedHandoff,
            byte[] ownedRouteToken,
            DevourPreparedPacketSession.PreparedNetworkConsumer consumer) {
        if (pending != null) {
            wipe(ownedHandoff);
            wipe(ownedRouteToken);
            return false;
        }
        DevourMobileProtocolHandoff protocolHandoff =
                DevourMobileProtocolHandoff.parseOwned(ownedHandoff);
        if (protocolHandoff == null) {
            wipe(ownedRouteToken);
            return false;
        }
        DevourMobileProtocolHandoff.Validity validity = protocolHandoff.validity();
        DevourPreparedPacketSession prepared;
        if (protocolHandoff.engine()
                == DevourMobileProtocolHandoff.ENGINE_WIREGUARD) {
            prepared = DevourPreparedWireGuardSession.prepareDecodedOwned(
                    protocolHandoff,
                    ownedRouteToken,
                    consumer);
        } else if (protocolHandoff.engine()
                == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD) {
            prepared =
                    DevourPreparedAmneziaWireGuardSession.prepareDecodedOwned(
                            protocolHandoff,
                            ownedRouteToken,
                            consumer);
        } else if (protocolHandoff.engine()
                == DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY
                || protocolHandoff.engine()
                == DevourMobileProtocolHandoff.ENGINE_HYSTERIA2) {
            prepared = DevourPreparedUserspaceSession.prepareDecodedOwned(
                    protocolHandoff,
                    ownedRouteToken,
                    consumer);
        } else if (protocolHandoff.engine()
                == DevourMobileProtocolHandoff.ENGINE_OPENVPN) {
            prepared = DevourPreparedOpenVpnSession.prepareDecodedOwned(
                    protocolHandoff,
                    ownedRouteToken,
                    consumer);
        } else {
            protocolHandoff.close();
            wipe(ownedRouteToken);
            return false;
        }
        if (prepared == null) {
            return false;
        }
        pending = prepared;
        pendingValidity = validity;
        return true;
    }

    static synchronized DevourPreparedPacketSession take() {
        DevourPreparedPacketSession owned = pending;
        pending = null;
        pendingValidity = null;
        return owned;
    }

    static synchronized PreparedStart takeStart() {
        if (pending == null) return null;
        PreparedStart start = new PreparedStart(pending, pendingValidity);
        pending = null;
        pendingValidity = null;
        return start;
    }

    static synchronized int pendingEngine() {
        return pending == null ? 0 : pending.engine();
    }

    static synchronized void clear() {
        pendingValidity = null;
        if (pending != null) {
            pending.close();
            pending = null;
        }
    }

    static void wipe(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }
}
