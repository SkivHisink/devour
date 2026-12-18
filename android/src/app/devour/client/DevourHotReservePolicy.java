package app.devour.client;

import java.util.Arrays;

/** Pure, secret-free admission and promotion rules for the single hot reserve. */
final class DevourHotReservePolicy {
    static final long PROBE_INTERVAL_MS = 10_000L;
    static final long RETRY_INTERVAL_MS = 30_000L;
    static final long EGRESS_FRESH_MS = 15_000L;
    static final long PROMOTION_INTERVAL_MS = 60_000L;
    static final int DROP_SAME_ENTRY = 1;
    static final int DROP_UNSUPPORTED = 2;
    static final int DROP_TUN = 3;
    static final int DROP_INVALID = 4;
    static final int DROP_UNAVAILABLE = 5;
    static final int DROP_VALIDITY = 6;
    static final int DROP_PREPARE = 7;
    static final int DROP_AUTHENTICATION = 8;
    static final int DROP_EGRESS = 9;

    private DevourHotReservePolicy() { }

    static boolean nativeEngine(int engine) {
        return engine == DevourMobileProtocolHandoff.ENGINE_WIREGUARD
                || engine == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD;
    }

    static int admission(byte[] activeEntry, byte[] candidateEntry, int engine,
            boolean compatible) {
        if (!digest(activeEntry) || !digest(candidateEntry)) return DROP_INVALID;
        if (Arrays.equals(activeEntry, candidateEntry)) return DROP_SAME_ENTRY;
        return nativeAdmission(engine, compatible);
    }

    static int nativeAdmission(int engine, boolean compatible) {
        if (!nativeEngine(engine)) return DROP_UNSUPPORTED;
        return compatible ? 0 : DROP_TUN;
    }

    private static boolean digest(byte[] value) {
        if (value == null || value.length != 32) return false;
        int bits = 0;
        for (byte item : value) bits |= item;
        return bits != 0;
    }

    static boolean fresh(long now, long verifiedAt) {
        return verifiedAt >= 0L && now >= verifiedAt && now - verifiedAt <= EGRESS_FRESH_MS;
    }

    static boolean mayPromote(long now, long verifiedAt, long lastPromotion,
            boolean authenticated, boolean ownerCurrent, boolean failureEvidence) {
        return ownerCurrent && failureEvidence && authenticated && fresh(now, verifiedAt)
                && (lastPromotion < 0L || (now >= lastPromotion
                        && now - lastPromotion >= PROMOTION_INTERVAL_MS));
    }
}
