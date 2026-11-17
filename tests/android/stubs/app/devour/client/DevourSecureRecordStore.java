package app.devour.client;

import android.content.Context;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

/** Host-only atomic persistence substitute; native Keystore acceptance is separate. */
public final class DevourSecureRecordStore {
    private static final Map<String, byte[]> records = new HashMap<>();
    private static final Map<String, byte[]> bindings = new HashMap<>();
    public static boolean failCompareAndSwapForContract;
    public static synchronized void reset() { records.clear(); bindings.clear(); failCompareAndSwapForContract = false; }
    public static synchronized byte[] transact(Context context, String service, String account,
            int maximumSize, int operation, byte[] record, byte[] expected, byte[] replacement) {
        String identity = service + ":" + account;
        if (operation == 3) return result(records.containsKey(identity) ? 0 : 1, records.get(identity));
        if (operation == 2 && failCompareAndSwapForContract) return result(5, null);
        if ((operation == 1 && records.containsKey(identity)) ||
                (operation == 2 && !Arrays.equals(expected, bindings.get(identity)))) return result(5, null);
        if (operation != 1 && operation != 2) return result(4, null);
        records.put(identity, record.clone());
        bindings.put(identity, replacement.clone());
        return result(0, null);
    }
    private static byte[] result(int status, byte[] payload) {
        int length = payload == null ? 0 : payload.length;
        byte[] output = new byte[13 + length];
        System.arraycopy("RBAR0001".getBytes(StandardCharsets.US_ASCII), 0, output, 0, 8);
        output[8] = (byte) status;
        for (int i = 0; i < 4; ++i) output[9 + i] = (byte) (length >>> (i * 8));
        if (payload != null) System.arraycopy(payload, 0, output, 13, payload.length);
        return output;
    }
}
