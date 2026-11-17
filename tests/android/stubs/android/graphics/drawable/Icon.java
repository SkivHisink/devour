package android.graphics.drawable;

import android.content.Context;

/** Minimal modern notification icon surface for host-only compilation. */
public final class Icon {
    private Icon() {
    }

    public static Icon createWithResource(Context context, int resourceId) {
        return new Icon();
    }
}
