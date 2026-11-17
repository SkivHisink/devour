package android.content;

/** Minimal secret-free Intent stub for host-only service contracts. */
public class Intent {
    public static final String ACTION_SCREEN_ON = "android.intent.action.SCREEN_ON";
    public static final String ACTION_SCREEN_OFF = "android.intent.action.SCREEN_OFF";
    public static final String ACTION_TIME_CHANGED = "android.intent.action.TIME_SET";
    public static final String ACTION_SEND = "android.intent.action.SEND";
    public static final String EXTRA_STREAM = "android.intent.extra.STREAM";
    public static final int FLAG_GRANT_READ_URI_PERMISSION = 1;
    public static final int FLAG_ACTIVITY_NEW_TASK = 0x10000000;
    private String action;
    private final Class<?> targetClass;

    public Intent() {
        targetClass = null;
    }

    public Intent(String intentAction) {
        targetClass = null;
        action = intentAction;
    }

    public Intent(Context context, Class<?> targetClass) {
        if (context == null || targetClass == null) {
            throw new IllegalArgumentException("context and targetClass");
        }
        this.targetClass = targetClass;
    }

    public Intent setAction(String action) {
        this.action = action;
        return this;
    }

    public String getAction() {
        return action;
    }

    public Class<?> targetClass() {
        return targetClass;
    }

    public Intent setType(String mimeType) { return this; }
    public Intent putExtra(String name, android.net.Uri uri) { return this; }
    public Intent addFlags(int flags) { return this; }
    public static Intent createChooser(Intent target, CharSequence title) { return target; }
}
