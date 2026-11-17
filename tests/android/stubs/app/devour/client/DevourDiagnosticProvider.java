package app.devour.client;

import android.content.Context;
import java.io.File;

/** Host service tests do not grant or open Android content-provider URIs. */
final class DevourDiagnosticProvider {
    private DevourDiagnosticProvider() { }
    static File exportFile(Context context) {
        return new File(context.getCacheDir(), "devour-diagnostic.jsonl");
    }
}
