package android.app;

import android.content.Context;
import android.content.Intent;
import java.util.ArrayDeque;

/** Minimal Activity consent surface for host-only contracts. */
public class Activity extends Context {
    public static final int RESULT_OK = -1;
    private int consentRequests;
    private boolean deferredUiThread;
    private final ArrayDeque<Runnable> uiActions = new ArrayDeque<>();
    private Runnable onConsentStart;

    public void runOnUiThread(Runnable action) {
        if (deferredUiThread) uiActions.addLast(action);
        else action.run();
    }

    public void deferUiThreadForContract() {
        deferredUiThread = true;
    }

    public void drainUiThreadForContract() {
        while (!uiActions.isEmpty()) uiActions.removeFirst().run();
    }

    public void onConsentStartForContract(Runnable callback) {
        onConsentStart = callback;
    }

    public void startActivityForResult(Intent intent, int requestCode) {
        if (intent == null || requestCode < 0) {
            throw new IllegalArgumentException("consent request");
        }
        consentRequests++;
        if (onConsentStart != null) onConsentStart.run();
    }

    public int consentRequestsForContract() {
        return consentRequests;
    }
}
