package app.devour.client;

import android.content.Context;
import android.content.pm.PackageInfo;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;

/**
 * Device routing rules (ROADMAP 19) and the RAM traffic journal (ROADMAP 18).
 * The app process writes the Xray-format rules document; the VPN process
 * binds it to the sing-box Xray engine before every start. The pinned
 * geosite/geoip lists ship as APK assets and are extracted once per version.
 */
final class DevourRoutingRules {
    private static final String DOCUMENT = "routing-rules-v1.json";
    private static final String GEODATA = "geodata";
    private static final String[] GEODATA_FILES = {"geoip.dat", "geosite.dat"};
    private static final int MAX_DOCUMENT = 512 * 1024;
    private static final Object LOCK = new Object();

    private DevourRoutingRules() { }

    /** App process: null turns rules off. Atomic replace; never partial. */
    static boolean publish(Context context, byte[] document) {
        if (context == null) return false;
        synchronized (LOCK) {
            File target = new File(context.getFilesDir(), DOCUMENT);
            if (document == null) return !target.exists() || target.delete();
            if (document.length < 2 || document.length > MAX_DOCUMENT) return false;
            File temporary = new File(context.getFilesDir(), DOCUMENT + ".tmp");
            try (FileOutputStream stream = new FileOutputStream(temporary)) {
                stream.write(document);
                stream.getFD().sync();
            } catch (Exception failed) {
                temporary.delete();
                return false;
            }
            return temporary.renameTo(target);
        }
    }

    /** Either process: rules are on while the document exists. */
    static boolean active(Context context) {
        return context != null && new File(context.getFilesDir(), DOCUMENT).exists();
    }

    /**
     * VPN process, before every engine start. Rules run inside the sing-box
     * Xray engine only: any other engine is refused instead of silently
     * becoming a full tunnel, as on desktop.
     */
    static boolean bindForStart(Context context, int engine) {
        if (!DevourUserspaceNativeBridge.isLoaded()) return !active(context);
        byte[] document;
        synchronized (LOCK) {
            File source = new File(context.getFilesDir(), DOCUMENT);
            if (!source.exists()) return DevourUserspaceNativeBridge.setRouting(null, null);
            try {
                if (source.length() < 2 || source.length() > MAX_DOCUMENT) throw new IllegalStateException();
                document = Files.readAllBytes(source.toPath());
            } catch (Exception unreadable) {
                DevourUserspaceNativeBridge.setRouting(null, null);
                return false;
            }
        }
        if (engine != DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY) {
            DevourUserspaceNativeBridge.setRouting(null, null);
            return false;
        }
        String directory = geodataDirectory(context);
        if (directory == null) {
            DevourUserspaceNativeBridge.setRouting(null, null);
            return false;
        }
        return DevourUserspaceNativeBridge.setRouting(document, directory);
    }

    /** VPN process; -1 keeps the switch, 0 off, 1 on. */
    static byte[] journal(long since, int setEnabled) {
        if (since < 0 || setEnabled < -1 || setEnabled > 1) return null;
        return DevourUserspaceNativeBridge.trafficJournal(since, setEnabled);
    }

    /** App process, called from Qt: reads the VPN process journal over the private Binder. */
    static byte[] trafficJournal(Context context, long since, int setEnabled) {
        if (context == null || since < 0 || setEnabled < -1 || setEnabled > 1) return null;
        return DevourVpnIpc.trafficJournal(context, since, setEnabled);
    }

    private static String geodataDirectory(Context context) {
        synchronized (LOCK) {
            try {
                File directory = new File(context.getFilesDir(), GEODATA);
                File marker = new File(directory, ".version");
                PackageInfo info = context.getPackageManager().getPackageInfo(context.getPackageName(), 0);
                String version = info.versionName + ":" + info.lastUpdateTime;
                boolean current = marker.exists() && version.equals(
                        new String(Files.readAllBytes(marker.toPath()), StandardCharsets.UTF_8));
                for (String name : GEODATA_FILES) current &= new File(directory, name).isFile();
                if (current) return directory.getCanonicalPath();
                if (!directory.isDirectory() && !directory.mkdirs()) return null;
                marker.delete();
                for (String name : GEODATA_FILES) {
                    File temporary = new File(directory, name + ".tmp");
                    try (InputStream input = context.getAssets().open(GEODATA + "/" + name);
                         FileOutputStream output = new FileOutputStream(temporary)) {
                        byte[] buffer = new byte[64 * 1024];
                        for (int count; (count = input.read(buffer)) > 0; ) output.write(buffer, 0, count);
                        output.getFD().sync();
                    }
                    if (!temporary.renameTo(new File(directory, name))) return null;
                }
                try (FileOutputStream output = new FileOutputStream(marker)) {
                    output.write(version.getBytes(StandardCharsets.UTF_8));
                }
                return directory.getCanonicalPath();
            } catch (Exception unavailable) {
                return null;
            }
        }
    }
}
