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
