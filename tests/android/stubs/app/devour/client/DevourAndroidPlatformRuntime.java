package app.devour.client;

import android.net.Network;

/** Host-only stub; Android OS behavior is outside this contract. */
final class DevourAndroidPlatformRuntime {
    static Network networkForContract;
    private DevourAndroidPlatformRuntime() {
    }

    static Network consumePreparedNetwork(byte[] routeToken) {
        return networkForContract;
    }

    static String profileValidityBootId(android.content.Context context) {
        return "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    }
}
