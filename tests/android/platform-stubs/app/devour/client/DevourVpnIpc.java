package app.devour.client;

import android.net.Network;

/** Optional owner metadata only; real private Binder is tested separately. */
final class DevourVpnIpc {
    static Network preferredNetworkForContract;
    static int queriesForContract;

    private DevourVpnIpc() { }

    static Network preferredRenewalNetwork() {
        queriesForContract++;
        return preferredNetworkForContract;
    }
}
