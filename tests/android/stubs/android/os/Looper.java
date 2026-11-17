package android.os;
public final class Looper {
    private static final Looper MAIN = new Looper();
    private Looper() { }
    public static Looper myLooper() { return MAIN; }
    public static Looper getMainLooper() { return MAIN; }
}
