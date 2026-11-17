package app.devour.client;

import android.content.Intent;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;

import org.qtproject.qt.android.bindings.QtService;

/** One bounded authenticated refresh, isolated from the Activity and packet engine. */
public final class DevourProfileRenewalService extends QtService {
    private static final long MAXIMUM_OPERATION_MILLISECONDS = 55_000L;
    private static volatile DevourProfileRenewalService instance;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final Runnable deadline = this::finishProcess;
    private boolean finishing;

    @Override
    public void onCreate() {
        instance = this;
        // This also bounds Qt startup and any unexpected native failure. The
        // VPN owner holds its existing timed operation lock, never this service.
        handler.postDelayed(deadline, MAXIMUM_OPERATION_MILLISECONDS);
        super.onCreate();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        super.onStartCommand(intent, flags, startId);
        return START_NOT_STICKY;
    }

    public static byte[] request() {
        DevourProfileRenewalService current = instance;
        return current == null ? null : DevourVpnIpc.renewalRequest(current);
    }

    public static boolean complete(byte[] request, byte[] plan) {
        DevourProfileRenewalService current = instance;
        try {
            return current != null && DevourVpnIpc.completeRenewal(current, request, plan);
        } finally {
            DevourVpnPreparedStartRegistry.wipe(request);
            DevourVpnPreparedStartRegistry.wipe(plan);
        }
    }

    public static void finished() {
        DevourProfileRenewalService current = instance;
        if (current != null) current.handler.post(current::finishProcess);
    }

    private void finishProcess() {
        if (finishing) return;
        finishing = true;
        handler.removeCallbacks(deadline);
        stopSelf();
        // Qt's native entry point is one-shot. A fresh isolated runtime on the
        // next alarm avoids keeping another Qt application resident while idle.
        Process.killProcess(Process.myPid());
    }

    @Override
    public void onDestroy() {
        handler.removeCallbacks(deadline);
        if (instance == this) instance = null;
        // The owner can stop this service while native authentication is in
        // flight. Retire the whole isolated worker before Qt teardown can wait
        // for that operation, so a late completion cannot keep it resident.
        Process.killProcess(Process.myPid());
        super.onDestroy();
    }
}
