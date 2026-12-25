package app.devour.client;

import android.util.Log;
import android.app.Application;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.SystemClock;
import android.system.Os;

import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/** Numeric-only VPN diagnostics. Never pass profile, endpoint or exception data. */
public final class DevourVpnDiagnostics {
    private static DevourDiagnosticLogStore store;
    private static boolean initializationFailed;
    private static long lastHeartbeat;
    private DevourVpnDiagnostics() {
    }

    static void event(int code, int engine, int status) {
        Log.i("DevourVpn", "event=" + code + " engine=" + engine + " status=" + status);
        record(code, engine, status, 0, 0, 0, 0, 0, 0);
    }

    static void renewal(int engine, int reason) {
        int status = reason == DevourProfileRenewalReason.ACCEPTED ? 0 : 1;
        Log.i("DevourVpn", "event=581 engine=" + engine + " status=" + status
                + " reason_code=" + reason);
        record(581, engine, status, 0, 0, 0, 0, reason, 0);
    }

    static void state(int state, int status, long generation) {
        Log.i("DevourVpn", "event=100 state=" + state + " status=" + status
                + " generation=" + generation);
        record(100, 0, status, state, generation, 0, 0, 0, 0);
    }

    static void validity(int code, int reason, int mode) {
        Log.i("DevourVpn", "code=" + code + " event=profile_validity result=0 reason_code="
                + reason + " mode=" + mode);
        record(code, 0, 0, 0, 0, 0, 0, reason, mode);
    }

    public static synchronized boolean initialize(Context context) {
        if (store != null) return !store.failed();
        if (context == null) return false;
        try {
            File directory = new File(context.getFilesDir().getCanonicalFile(), "diagnostics");
            if (!directory.getAbsoluteFile().equals(directory.getCanonicalFile())
                    || (!directory.isDirectory() && !directory.mkdir())) return false;
            Os.chmod(directory.getPath(), 0700);
            String process = Application.getProcessName();
            store = new DevourDiagnosticLogStore(directory,
                    process != null && process.endsWith(":vpn"), file -> {
                        try { Os.chmod(file.getPath(), 0600); }
                        catch (Exception error) { throw new java.io.IOException("diagnostic_permissions"); }
                    });
            initializationFailed = false;
            event(570, 0, 0);
            return true;
        } catch (Exception error) {
            initializationFailed = true;
            Log.i("DevourVpn", "code=579 event=diagnostics_unavailable status=1");
            return false;
        }
    }

    public static synchronized int logStatus() {
        if (initializationFailed || (store != null && store.failed())) return 2;
        if (store == null) return 0;
        return store.dropped() > 0 ? 3 : 1;
    }

    private static synchronized void record(int code, int engine, int status,
            int state, long generation, long received, long sent, int reason, int mode) {
        if (store != null) store.record(code, engine, status, state, generation,
                received, sent, reason, mode, Math.max(0, System.currentTimeMillis()),
                Math.max(0, SystemClock.elapsedRealtime()));
    }

    /** Interactive service sampler; sleeping devices need no diagnostic heartbeat. */
    static synchronized void heartbeat(long received, long sent, long generation) {
        heartbeat(received, sent, generation, true, 0);
    }

    static synchronized void heartbeat(long received, long sent, long generation,
            boolean available, int engine) {
        long now = SystemClock.elapsedRealtime();
        if (lastHeartbeat != 0 && now - lastHeartbeat < 30_000) return;
        lastHeartbeat = now;
        received = Math.max(0, received);
        sent = Math.max(0, sent);
        Log.i("DevourVpn", "code=571 event=service_alive received_bytes=" + received
                + " sent_bytes=" + sent + " generation=" + generation
                + " counters_available=" + (available ? 1 : 0) + " engine=" + engine);
        // A live service can be preparing or recovering. The authoritative
        // VPN state is recorded by state(), never inferred from a heartbeat.
        record(571, engine, available ? 0 : 1, 0, generation, received, sent, 0, 0);
    }

    public static synchronized String readSnapshot() {
        if (store == null) return "";
        try {
            return store.snapshot(192 * 1024);
        } catch (Exception error) {
            return "";
        }
    }

    /** The reset: deletes the log files of the UI and the VPN process and the shared copy. */
    public static synchronized boolean erase(Context context) {
        if (context == null) return false;
        try {
            File shared = DevourDiagnosticProvider.exportFile(context);
            boolean erased = !shared.exists() || shared.delete();
            return (store == null || store.erase()) && erased;
        } catch (Exception error) {
            return false;
        }
    }

    /** Shares only the generated numeric log through a read-only URI grant. */
    public static boolean share(Context context, String nativeSnapshot) {
        if (context == null || nativeSnapshot == null || nativeSnapshot.length() > 512 * 1024) return false;
        try {
            File output = DevourDiagnosticProvider.exportFile(context);
            try (FileOutputStream stream = new FileOutputStream(output, false)) {
                Os.chmod(output.getPath(), 0600);
                stream.write(nativeSnapshot.getBytes(StandardCharsets.UTF_8));
                stream.write(readSnapshot().getBytes(StandardCharsets.US_ASCII));
                stream.getFD().sync();
            }
            Intent share = new Intent(Intent.ACTION_SEND);
            share.setType("application/x-ndjson");
            share.putExtra(Intent.EXTRA_STREAM, Uri.parse("content://"
                    + context.getPackageName() + ".diagnostics/diagnostic.jsonl"));
            share.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            Intent chooser = Intent.createChooser(share, null);
            chooser.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            context.startActivity(chooser);
            return true;
        } catch (Exception error) {
            Log.i("DevourVpn", "code=578 event=diagnostics_export status=1");
            return false;
        }
    }
}
