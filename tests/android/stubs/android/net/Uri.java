package android.net;

/** Numeric diagnostic share compilation surface; no network operation. */
public final class Uri {
    private final String value;
    private Uri(String text) { value = text; }
    public static Uri parse(String text) { return new Uri(text); }
    @Override public String toString() { return value; }
}
