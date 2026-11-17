package android.app;

/** Minimal notification manager surface for host-only compilation. */
public final class NotificationManager {
    public static final int IMPORTANCE_LOW = 2;
    public int notifyCalls;
    public int noticeCount;
    public int lastNoticeId;
    public boolean notificationPermissionForContract = true;
    public boolean channelEnabledForContract = true;
    public RuntimeException notifyFailureForContract;
    public void notify(int id, Notification notification) {
        notifyCalls++;
        if (notifyFailureForContract != null) throw notifyFailureForContract;
        if (!notificationPermissionForContract || !channelEnabledForContract) return;
        noticeCount++;
        lastNoticeId = id;
    }
    public void cancel(int id) { }

    public void createNotificationChannel(NotificationChannel channel) {
    }
}
