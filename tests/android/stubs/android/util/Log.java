package android.util;

/** No-op host substitute for Android log calls exercised by bridge tests. */
public final class Log {
    public static final java.util.List<String> messages = new java.util.concurrent.CopyOnWriteArrayList<>();
    private Log() {
    }

    public static int i(String tag, String message) {
        messages.add(tag + ": " + message);
        return 0;
    }

    public static int w(String tag, String message) {
        return 0;
    }

    public static int w(String tag, String message, Throwable failure) {
        return 0;
    }
}
