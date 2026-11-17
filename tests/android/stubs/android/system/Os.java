package android.system;

/** Host compilation only. Android production uses its real UID permission syscall. */
public final class Os {
    private Os() { }
    public static void chmod(String path, int mode) { }
}
