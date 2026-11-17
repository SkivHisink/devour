package android.app;

import android.content.Context;
import android.graphics.drawable.Icon;

/** Minimal fluent notification surface for host-only compilation. */
public class Notification {
    public static final String CATEGORY_SERVICE = "service";

    public static final class Builder {
        public Builder(Context context, String channelId) {
        }

        public Builder setSmallIcon(int resourceId) {
            return this;
        }

        public Builder setContentTitle(CharSequence title) {
            return this;
        }

        public Builder setContentText(CharSequence text) {
            return this;
        }

        public Builder setContentIntent(PendingIntent intent) {
            return this;
        }

        public Builder setOngoing(boolean ongoing) {
            return this;
        }

        public Builder setAutoCancel(boolean autoCancel) { return this; }

        public Builder setCategory(String category) {
            return this;
        }

        public Builder addAction(Action action) {
            return this;
        }

        public Notification build() {
            return new Notification();
        }
    }

    public static final class Action {
        public static final class Builder {
            public Builder(
                    Icon icon,
                    CharSequence title,
                    PendingIntent intent) {
            }

            public Action build() {
                return new Action();
            }
        }
    }
}
