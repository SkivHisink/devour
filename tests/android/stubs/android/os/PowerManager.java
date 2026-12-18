package android.os;
public final class PowerManager {
    public static final int PARTIAL_WAKE_LOCK = 1;
    public static final String ACTION_DEVICE_IDLE_MODE_CHANGED = "android.os.action.DEVICE_IDLE_MODE_CHANGED";
    public boolean interactive = true;
    public boolean deviceIdle;
    public boolean isInteractive() { return interactive; }
    public boolean isDeviceIdleMode() { return deviceIdle; }
    public WakeLock lastWakeLock;
    private int heldWakeLocks;
    public boolean isIgnoringBatteryOptimizations(String packageName) { return false; }
    public WakeLock newWakeLock(int level, String tag) { lastWakeLock = new WakeLock(); return lastWakeLock; }
    public final class WakeLock {
        private boolean held;
        public long timeoutMilliseconds;
        public int releases;
        public boolean anotherHeldAtRelease;
        public void setReferenceCounted(boolean value) { }
        public void acquire() {
            if (!held) heldWakeLocks++;
            held = true;
        }
        public void acquire(long timeout) { timeoutMilliseconds = timeout; acquire(); }
        public boolean isHeld() { return held; }
        public void release() {
            if (held) heldWakeLocks--;
            anotherHeldAtRelease = heldWakeLocks > 0;
            releases++;
            held = false;
        }
    }
}
