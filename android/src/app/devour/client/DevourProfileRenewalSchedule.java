package app.devour.client;

/** One-shot soft deadlines. No local decision changes signed validity. */
final class DevourProfileRenewalSchedule {
    static final long HOUR = 3_600_000L;
    private long attemptedAt = -1L;
    private long backgroundAttemptAt = -1L;
    private int failures;

    void replaced() { attemptedAt = -1L; failures = 0; }

    void attempted(long now, boolean interactive) {
        attemptedAt = now;
        if (!interactive) backgroundAttemptAt = now;
        failures = Math.min(3, failures + 1);
    }

    long next(long now, long refreshAt, long hardAt, boolean interactive) {
        if (hardAt <= now) return Long.MAX_VALUE;
        long next = refreshAt;
        if (attemptedAt >= 0L) {
            long backoff = interactive ? HOUR : (failures <= 1 ? 6L : 12L) * HOUR;
            next = Math.max(next, attemptedAt + backoff);
        }
        // Preserve this floor even when a successful response resets the lease.
        if (!interactive && backgroundAttemptAt >= 0L)
            next = Math.max(next, backgroundAttemptAt + 6L * HOUR);
        // Reserved opportunities are independent of ordinary exponential backoff.
        for (long margin : new long[] {6L * HOUR, HOUR}) {
            long point = hardAt - margin;
            if (point >= refreshAt && point > attemptedAt) next = Math.min(next, point);
        }
        return next < hardAt ? Math.max(now, next) : Long.MAX_VALUE;
    }
}
