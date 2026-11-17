package android.app;

/** Host-only shape; wakeup and Doze delivery require device acceptance. */
public class AlarmManager {
    public static final int ELAPSED_REALTIME_WAKEUP = 2;
    public static boolean permitted = true;
    public static long lastTrigger;
    public static int cancelCalls;
    public static Runnable onSet;
    public static long lastRenewalTrigger;
    public static int renewalSetCalls;
    public static boolean failRenewal;
    public void setAndAllowWhileIdle(int type, long trigger, PendingIntent intent) {
        if (failRenewal) throw new IllegalStateException("alarm unavailable");
        lastRenewalTrigger = trigger;
        renewalSetCalls++;
    }
    public boolean canScheduleExactAlarms() { return permitted; }
    public void setExactAndAllowWhileIdle(int type, long trigger, PendingIntent intent) {
        lastTrigger = trigger;
        if (onSet != null) onSet.run();
    }
    public void cancel(PendingIntent intent) { cancelCalls++; }
}
