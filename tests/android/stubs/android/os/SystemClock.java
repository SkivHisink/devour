package android.os;

/** Monotonic host clock substitute for consent timeout contracts. */
public final class SystemClock {
    public static volatile long contractOffsetMilliseconds;
    private SystemClock() {
    }

    public static long elapsedRealtime() {
        return System.nanoTime() / 1_000_000L + contractOffsetMilliseconds;
    }
}
