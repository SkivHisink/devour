package android.app;

import android.content.Context;
import android.content.Intent;

/** Minimal immutable PendingIntent surface for host-only compilation. */
public final class PendingIntent {
    public static final int FLAG_UPDATE_CURRENT = 1 << 27;
    public static final int FLAG_IMMUTABLE = 1 << 26;

    public static PendingIntent getActivity(
            Context context,
            int requestCode,
            Intent intent,
            int flags) {
        return new PendingIntent();
    }

    public static PendingIntent getService(
            Context context,
            int requestCode,
            Intent intent,
            int flags) {
        return new PendingIntent();
    }

    private PendingIntent() {
    }
}
