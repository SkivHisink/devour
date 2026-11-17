package android.os;

/** Minimal API-level surface for host-only service contracts. */
public final class Build {
    public static final class VERSION {
        public static int SDK_INT = 35;

        private VERSION() {
        }
    }

    public static final class VERSION_CODES {
        public static final int O = 26;
        public static final int TIRAMISU = 33;
        public static final int UPSIDE_DOWN_CAKE = 34;

        private VERSION_CODES() {
        }
    }

    private Build() {
    }
}
