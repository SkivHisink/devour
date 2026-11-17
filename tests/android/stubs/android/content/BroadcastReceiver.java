package android.content;

/** Host-only system broadcast receiver shape. */
public abstract class BroadcastReceiver {
    public abstract void onReceive(Context context, Intent intent);
}
