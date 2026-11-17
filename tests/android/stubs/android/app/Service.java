package android.app;

import android.content.Context;
import android.content.Intent;

/** Minimal Service lifecycle/foreground surface for host-only contracts. */
public class Service extends Context {
    public static final int START_NOT_STICKY = 2;
    public static final int STOP_FOREGROUND_REMOVE = 1;

    private final NotificationManager notificationManager =
            new NotificationManager();
    private boolean stopped;
    private boolean foreground;
    private final android.os.PowerManager powerManager = new android.os.PowerManager();
    private final android.net.ConnectivityManager connectivityManager = new android.net.ConnectivityManager();

    public void onCreate() { }
    public android.os.IBinder onBind(Intent intent) { return null; }
    public void onTaskRemoved(Intent rootIntent) { }

    public int onStartCommand(Intent intent, int flags, int startId) {
        return START_NOT_STICKY;
    }

    public void onDestroy() {
    }

    public void startForeground(int id, Notification notification) {
        foreground = true;
    }

    public void startForeground(
            int id,
            Notification notification,
            int foregroundServiceType) {
        foreground = true;
    }

    public void stopForeground(int flags) {
        foreground = false;
    }

    public boolean stopSelfResult(int startId) {
        stopped = true;
        return true;
    }

    public void stopSelf() {
        stopped = true;
    }

    @Override
    public <T> T getSystemService(Class<T> serviceClass) {
        if (serviceClass == android.net.ConnectivityManager.class) return serviceClass.cast(connectivityManager);
        if (serviceClass == android.os.PowerManager.class) return serviceClass.cast(powerManager);
        if (serviceClass == AlarmManager.class) return serviceClass.cast(new AlarmManager());
        return serviceClass == NotificationManager.class
                ? serviceClass.cast(notificationManager) : null;
    }

    public boolean isStoppedForContract() {
        return stopped;
    }

    public boolean isForegroundForContract() {
        return foreground;
    }
}
