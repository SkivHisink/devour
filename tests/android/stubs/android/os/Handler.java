package android.os;

/** Host shape only: Android main-loop delivery is a device integration gate. */
public class Handler {
    public Handler(Looper looper) { }
    public boolean post(Runnable runnable) { runnable.run(); return true; }
    public boolean postDelayed(Runnable runnable, long delay) { return true; }
    public void removeCallbacks(Runnable runnable) { }
}
