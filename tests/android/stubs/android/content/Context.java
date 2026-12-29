package android.content;

/** Minimal Context service-start surface for host-only contracts. */
public class Context {
    public static final int BIND_AUTO_CREATE = 1;
    public static android.os.IBinder binderForContract;
    private int startServiceCalls;
    private int startForegroundServiceCalls;
    private Intent lastStartedIntent;
    private final java.util.Map<BroadcastReceiver, IntentFilter> receivers = new java.util.LinkedHashMap<>();

    public Intent registerReceiver(BroadcastReceiver receiver, IntentFilter filter) {
        receivers.put(receiver, filter);
        return null;
    }
    public void unregisterReceiver(BroadcastReceiver receiver) { receivers.remove(receiver); }
    public void sendBroadcastForContract(String action) {
        for (java.util.Map.Entry<BroadcastReceiver, IntentFilter> entry
                : new java.util.ArrayList<>(receivers.entrySet())) {
            if (entry.getValue().hasAction(action)) entry.getKey().onReceive(this, new Intent(action));
        }
    }
    public int receiverCountForContract() { return receivers.size(); }

    public void startService(Intent intent) {
        startServiceCalls++;
        lastStartedIntent = intent;
    }

    public boolean stopService(Intent intent) { return true; }

    public void startForegroundService(Intent intent) {
        startForegroundServiceCalls++;
        lastStartedIntent = intent;
    }

    public <T> T getSystemService(Class<T> serviceClass) {
        return null;
    }

    public String getString(int resourceId) {
        return Integer.toString(resourceId);
    }

    public int startServiceCalls() {
        return startServiceCalls;
    }

    public int startForegroundServiceCalls() {
        return startForegroundServiceCalls;
    }

    public Intent lastStartedIntent() {
        return lastStartedIntent;
    }

    public static final int MODE_PRIVATE = 0;
    private static final java.util.Map<String, Preferences> preferences = new java.util.HashMap<>();
    public Preferences getSharedPreferences(String name, int mode) {
        return preferences.computeIfAbsent(name, unused -> new Preferences());
    }

    public static final class Preferences {
        private final java.util.Map<String, Long> values = new java.util.HashMap<>();
        public long getLong(String key, long fallback) { return values.getOrDefault(key, fallback); }
        public Editor edit() { return new Editor(); }
        public final class Editor {
            private String key;
            private Long value;
            public Editor putLong(String key, long value) { this.key = key; this.value = value; return this; }
            public Editor remove(String key) { this.key = key; this.value = null; return this; }
            public boolean commit() {
                if (value == null) values.remove(key);
                else values.put(key, value);
                return true;
            }
        }
    }

    public java.io.File getFilesDir() {
        java.io.File directory = new java.io.File("out/.codex-tmp/android-vpn-logfiles");
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IllegalStateException();
        return directory;
    }

    public java.io.File getCacheDir() {
        java.io.File directory = new java.io.File("out/.codex-tmp/android-vpn-logcache");
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IllegalStateException();
        return directory;
    }

    public String getPackageName() { return "app.devour.client"; }
    public android.content.pm.PackageManager getPackageManager() { return new android.content.pm.PackageManager(); }
    public android.content.res.AssetManager getAssets() { return new android.content.res.AssetManager(); }
    public void startActivity(Intent intent) { }
    public Context getApplicationContext() { return this; }
    public boolean bindService(Intent intent, ServiceConnection connection, int flags) {
        if (binderForContract == null) return false;
        connection.onServiceConnected(new ComponentName(), binderForContract);
        return true;
    }
    public void unbindService(ServiceConnection connection) { }
}
