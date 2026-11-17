package android.provider;

public final class Settings {
    private Settings() { }
    public static final class Global {
        public static final String BOOT_COUNT = "boot_count";
        public static int bootCountForContract = 100;
        private Global() { }
        public static int getInt(Object resolver, String name, int fallback) {
            return BOOT_COUNT.equals(name) ? bootCountForContract : fallback;
        }
    }
}
