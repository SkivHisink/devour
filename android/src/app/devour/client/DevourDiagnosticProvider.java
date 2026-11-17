package app.devour.client;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;

import java.io.File;
import java.io.FileNotFoundException;
import java.io.IOException;

/** One fixed generated log file; no directory, arbitrary path or write access. */
public final class DevourDiagnosticProvider extends ContentProvider {
    static File exportFile(Context context) throws IOException {
        File directory = context.getCacheDir().getCanonicalFile();
        File output = new File(directory, "devour-diagnostic.jsonl");
        if (!output.getCanonicalFile().equals(output.getAbsoluteFile())
                || (output.exists() && !output.isFile())) throw new IOException("unsafe_export");
        return output;
    }

    private boolean allowed(Uri uri) {
        Context context = getContext();
        return context != null && "content".equals(uri.getScheme())
                && (context.getPackageName() + ".diagnostics").equals(uri.getAuthority())
                && "/diagnostic.jsonl".equals(uri.getPath())
                && uri.getQuery() == null && uri.getFragment() == null;
    }

    @Override public boolean onCreate() { return true; }
    @Override public String getType(Uri uri) { return allowed(uri) ? "application/x-ndjson" : null; }
    @Override public Cursor query(Uri uri, String[] projection, String selection,
            String[] arguments, String sortOrder) {
        if (!allowed(uri)) return null;
        try {
            File output = exportFile(getContext());
            MatrixCursor result = new MatrixCursor(new String[] {
                    OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE});
            result.addRow(new Object[] {"devour-diagnostic.jsonl", output.length()});
            return result;
        } catch (IOException error) { return null; }
    }
    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!allowed(uri) || !"r".equals(mode)) throw new FileNotFoundException("unsupported_diagnostic_uri");
        try {
            return ParcelFileDescriptor.open(exportFile(getContext()), ParcelFileDescriptor.MODE_READ_ONLY);
        } catch (IOException error) { throw new FileNotFoundException("diagnostic_unavailable"); }
    }
    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] arguments) {
        throw new UnsupportedOperationException();
    }
    @Override public int delete(Uri uri, String selection, String[] arguments) {
        throw new UnsupportedOperationException();
    }
}
