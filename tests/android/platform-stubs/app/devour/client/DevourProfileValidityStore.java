package app.devour.client;

import android.content.Context;

/** Session-time is outside the endpoint callback fixture. */
final class DevourProfileValidityStore {
    private DevourProfileValidityStore() { }
    static byte[] bootIdentity(Context context, long bootCount) {
        throw new AssertionError("unexpected secure storage operation");
    }
}
