package android.content;

import android.net.ConnectivityManager;
import java.io.File;

/** Endpoint-only host fixture; no file or operating-system network operations. */
public final class Context {
    public static final String CONNECTIVITY_SERVICE = "connectivity";
    private final ConnectivityManager connectivity = new ConnectivityManager();

    public Context getApplicationContext() { return this; }
    public Object getSystemService(String name) { return connectivity; }
    public ConnectivityManager connectivityForContract() { return connectivity; }
    public File getNoBackupFilesDir() { throw new AssertionError("unexpected file operation"); }
    public Object getContentResolver() { return this; }
    public String getPackageName() { return "app.devour.client.contract"; }
}
