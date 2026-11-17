package app.devour.client;

import android.content.Context;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;

/** Protected pre-armed terminal marker: process death never renews a lease. */
final class DevourProfileValidityStore {
    private static final String SERVICE = "com.devour.mobile-profile-validity-v1";
    private static final byte[] LEGACY_MAGIC = "RBVL0001".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] MAGIC = "RBVL0002".getBytes(StandardCharsets.US_ASCII);
    private static final int LEGACY_SIZE = 33;
    private static final int SIZE = 81;
    private static final byte[] EMPTY = new byte[0];
    private static long cachedBootCount = -1L;
    private static byte[] cachedBootIdentity;

    private DevourProfileValidityStore() { }

    static synchronized byte[] bootIdentity(Context context, long bootCount) {
        if (bootCount < 0L) return null;
        if (cachedBootCount == bootCount && cachedBootIdentity != null) return cachedBootIdentity.clone();
        try {
            byte[] magic = "RBVB0001".getBytes(StandardCharsets.US_ASCII);
            for (int attempt = 0; attempt < 8; ++attempt) {
                byte[] loaded = DevourSecureRecordStore.transact(context, SERVICE,
                        "os-boot", 48, 3, EMPTY, EMPTY, EMPTY);
                int status = status(loaded);
                byte[] previous = null;
                if (status == 0) {
                    if (loaded.length != 61) return null;
                    previous = Arrays.copyOfRange(loaded, 13, loaded.length);
                    if (!Arrays.equals(Arrays.copyOf(previous, 8), magic)) return null;
                    long previousBoot = readLong(previous, 8);
                    if (previousBoot < 0 || bootCount < previousBoot) return null;
                    if (previousBoot == bootCount) {
                        cachedBootCount = bootCount;
                        cachedBootIdentity = Arrays.copyOfRange(previous, 16, 48);
                        return cachedBootIdentity.clone();
                    }
                } else if (status != 1) {
                    return null;
                }
                byte[] record = new byte[48];
                System.arraycopy(magic, 0, record, 0, 8);
                writeLong(record, 8, bootCount);
                byte[] random = new byte[32];
                new SecureRandom().nextBytes(random);
                System.arraycopy(random, 0, record, 16, random.length);
                byte[] changed = DevourSecureRecordStore.transact(context, SERVICE,
                        "os-boot", 48, previous == null ? 1 : 2, record,
                        previous == null ? EMPTY : digest(previous), digest(record));
                if (status(changed) == 0) {
                    cachedBootCount = bootCount;
                    cachedBootIdentity = random;
                    return random.clone();
                }
                if (status(changed) != 5) return null;
            }
        } catch (Exception unavailable) {
            return null;
        }
        return null;
    }

    static boolean acquire(Context context, DevourMobileProtocolHandoff.Validity validity) {
        return change(context, validity, 1);
    }

    static boolean release(Context context, DevourMobileProtocolHandoff.Validity validity) {
        return change(context, validity, 0);
    }

    static boolean invalidate(Context context, DevourMobileProtocolHandoff.Validity validity) {
        return change(context, validity, 2);
    }

    private static boolean change(Context context, DevourMobileProtocolHandoff.Validity validity, int mode) {
        try {
            for (int attempt = 0; attempt < 8; ++attempt) {
                byte[] loaded = DevourSecureRecordStore.transact(context, SERVICE, validity.profileBinding,
                        SIZE, 3, EMPTY, EMPTY, EMPTY);
                int status = status(loaded);
                byte[] previous = null;
                long highWater = validity.observedWall();
                if (status == 0) {
                    if (loaded.length != 13 + SIZE && loaded.length != 13 + LEGACY_SIZE) return rejected(1, mode);
                    previous = Arrays.copyOfRange(loaded, 13, loaded.length);
                    boolean anchored = previous.length == SIZE;
                    if (!Arrays.equals(Arrays.copyOf(previous, 8), anchored ? MAGIC : LEGACY_MAGIC)
                            || previous[32] < 0 || previous[32] > 2) return rejected(1, mode);
                    long version = readLong(previous, 8);
                    long epoch = readLong(previous, 16);
                    long wall = readLong(previous, 24);
                    if (version <= 0 || epoch <= 0 || wall <= 0) return rejected(2, mode);
                    if (validity.manifestVersion < version) return rejected(3, mode);
                    if (validity.epoch < epoch) return rejected(4, mode);
                    if (validity.manifestVersion == version) {
                        if (validity.epoch != epoch) return rejected(4, mode);
                        if (mode == 1 && previous[32] != 0) return rejected(5, mode);
                        if (mode == 0 && previous[32] != 1) return rejected(7, mode);
                        if (mode != 2 && anchored) {
                            long savedElapsed = readLong(previous, 33);
                            long savedRawWall = readLong(previous, 41);
                            String savedBoot = hex(Arrays.copyOfRange(previous, 49, 81));
                            long elapsed = validity.observedElapsed();
                            long rawWall = validity.observedRawWall();
                            if (savedElapsed < 0L || savedRawWall <= 0L) return rejected(2, mode);
                            if (!savedBoot.equals(validity.bootId)) return rejected(13, mode);
                            if (elapsed < savedElapsed) return rejected(12, mode);
                            if (rawWall < savedRawWall) return rejected(6, mode);
                            long floor = Math.addExact(wall, (elapsed - savedElapsed) / 1000L);
                            // A release can occur after the new-connection window.
                            // Its own continuation checks are performed by the service.
                            if (mode == 1 && !validity.restoreDurableFloor(floor, elapsed, rawWall, savedBoot))
                                return rejected(6, mode);
                            highWater = Math.max(validity.observedWall(), floor);
                        } else if (mode == 1 && highWater < wall) {
                            // A legacy record has no elapsed/boot proof from which
                            // to carry a floor safely. Require signed refresh.
                            return rejected(6, mode);
                        }
                        highWater = Math.max(highWater, wall);
                    } else if (mode == 0) {
                        return rejected(7, mode);
                    }
                } else if (status != 1 || mode == 0) {
                    return rejected(8, mode);
                }
                byte[] record = new byte[SIZE];
                System.arraycopy(MAGIC, 0, record, 0, MAGIC.length);
                writeLong(record, 8, validity.manifestVersion);
                writeLong(record, 16, validity.epoch);
                writeLong(record, 24, highWater);
                record[32] = (byte) mode;
                writeLong(record, 33, validity.observedElapsed());
                writeLong(record, 41, validity.observedRawWall());
                byte[] boot = unhex(validity.bootId);
                if (boot == null) return rejected(13, mode);
                System.arraycopy(boot, 0, record, 49, boot.length);
                if (mode == 2 && previous != null && previous.length == SIZE
                        && validity.manifestVersion == readLong(previous, 8)) {
                    // Invalidation must keep the stronger saved clock proof even
                    // when the failing caller observed a rollback.
                    System.arraycopy(previous, 33, record, 33, SIZE - 33);
                }
                byte[] expected = previous == null ? EMPTY : digest(previous);
                byte[] response = DevourSecureRecordStore.transact(context, SERVICE, validity.profileBinding,
                        SIZE, previous == null ? 1 : 2, record, expected, digest(record));
                int result = status(response);
                if (result == 0) return true;
                if (result != 5) return rejected(9, mode);
            }
        } catch (Exception unavailable) {
            return rejected(11, mode);
        }
        return rejected(10, mode);
    }

    private static boolean rejected(int reason, int mode) {
        DevourVpnDiagnostics.validity(521, reason, mode);
        return false;
    }

    private static int status(byte[] response) {
        if (response == null || response.length < 13 ||
                !Arrays.equals(Arrays.copyOf(response, 8), "RBAR0001".getBytes(StandardCharsets.US_ASCII))) return -1;
        int size = (response[9] & 255) | ((response[10] & 255) << 8) |
                ((response[11] & 255) << 16) | ((response[12] & 255) << 24);
        if (size < 0 || response.length != 13 + size ||
                (response[8] != 0 && size != 0)) return -1;
        return response[8] & 0xff;
    }

    private static byte[] digest(byte[] bytes) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(bytes);
    }

    private static byte[] unhex(String text) {
        if (text == null || !text.matches("[0-9a-f]{64}")) return null;
        byte[] result = new byte[32];
        for (int index = 0; index < result.length; ++index)
            result[index] = (byte) Integer.parseInt(text.substring(index * 2, index * 2 + 2), 16);
        return result;
    }

    private static String hex(byte[] bytes) {
        char[] result = new char[bytes.length * 2];
        final char[] alphabet = "0123456789abcdef".toCharArray();
        for (int index = 0; index < bytes.length; ++index) {
            result[index * 2] = alphabet[(bytes[index] & 255) >>> 4];
            result[index * 2 + 1] = alphabet[bytes[index] & 15];
        }
        return new String(result);
    }

    private static long readLong(byte[] bytes, int offset) {
        long value = 0;
        for (int index = 0; index < 8; ++index) value |= ((long) bytes[offset + index] & 255L) << (index * 8);
        return value;
    }

    private static void writeLong(byte[] bytes, int offset, long value) {
        for (int index = 0; index < 8; ++index) bytes[offset + index] = (byte) (value >>> (index * 8));
    }
}
