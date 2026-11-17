package app.devour.client;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Strict RBMA0001 decoder. It owns a deeply validated RBMH0001 payload and all
 * unsigned AmneziaWG obfuscation fields without converting key material to
 * Strings. Ordinary WireGuard payloads cannot pass this boundary.
 */
final class DevourMobileAmneziaWireGuardHandoff implements AutoCloseable {
    private static final byte[] MAGIC =
            "RBMA0001".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER_SIZE = 64;
    private static final int MAXIMUM_WIREGUARD_SIZE = 926;
    private static final int MAXIMUM_SIZE =
            HEADER_SIZE + MAXIMUM_WIREGUARD_SIZE;

    private byte[] payload;
    private DevourMobileWireGuardHandoff wireGuardHandoff;
    private final long version;
    private final long junkPacketCount;
    private final long junkPacketMinimumSize;
    private final long junkPacketMaximumSize;
    private final long initiationPadding;
    private final long responsePadding;
    private final long cookiePadding;
    private final long dataPadding;
    private final long[] messageHeaders;

    private DevourMobileAmneziaWireGuardHandoff(
            byte[] payload,
            DevourMobileWireGuardHandoff wireGuardHandoff,
            long version,
            long junkPacketCount,
            long junkPacketMinimumSize,
            long junkPacketMaximumSize,
            long initiationPadding,
            long responsePadding,
            long cookiePadding,
            long dataPadding,
            long[] messageHeaders) {
        this.payload = payload;
        this.wireGuardHandoff = wireGuardHandoff;
        this.version = version;
        this.junkPacketCount = junkPacketCount;
        this.junkPacketMinimumSize = junkPacketMinimumSize;
        this.junkPacketMaximumSize = junkPacketMaximumSize;
        this.initiationPadding = initiationPadding;
        this.responsePadding = responsePadding;
        this.cookiePadding = cookiePadding;
        this.dataPadding = dataPadding;
        this.messageHeaders = messageHeaders;
    }

    static DevourMobileAmneziaWireGuardHandoff parseOwned(
            byte[] ownedPayload) {
        DevourMobileWireGuardHandoff wireGuard = null;
        boolean accepted = false;
        try {
            if (ownedPayload == null || ownedPayload.length < HEADER_SIZE
                    || ownedPayload.length > MAXIMUM_SIZE
                    || !matchesMagic(ownedPayload)
                    || readUnsignedShort(ownedPayload, 8)
                    != ownedPayload.length
                    || !isAllZero(ownedPayload, 60, 4)) {
                return null;
            }
            int wireGuardSize = readUnsignedShort(ownedPayload, 10);
            if (wireGuardSize < 138
                    || wireGuardSize > MAXIMUM_WIREGUARD_SIZE
                    || HEADER_SIZE + wireGuardSize != ownedPayload.length) {
                return null;
            }
            long version = readUnsignedInt(ownedPayload, 12);
            long junkPacketCount = readUnsignedInt(ownedPayload, 16);
            long junkPacketMinimumSize = readUnsignedInt(ownedPayload, 20);
            long junkPacketMaximumSize = readUnsignedInt(ownedPayload, 24);
            long initiationPadding = readUnsignedInt(ownedPayload, 28);
            long responsePadding = readUnsignedInt(ownedPayload, 32);
            long cookiePadding = readUnsignedInt(ownedPayload, 36);
            long dataPadding = readUnsignedInt(ownedPayload, 40);
            long[] headers = new long[] {
                    readUnsignedInt(ownedPayload, 44),
                    readUnsignedInt(ownedPayload, 48),
                    readUnsignedInt(ownedPayload, 52),
                    readUnsignedInt(ownedPayload, 56),
            };
            if (!validObfuscation(
                    version,
                    junkPacketCount,
                    junkPacketMinimumSize,
                    junkPacketMaximumSize,
                    initiationPadding,
                    responsePadding,
                    cookiePadding,
                    dataPadding,
                    headers)) {
                return null;
            }

            byte[] nested = Arrays.copyOfRange(
                    ownedPayload, HEADER_SIZE, ownedPayload.length);
            wireGuard = DevourMobileWireGuardHandoff.parseOwned(nested);
            if (wireGuard == null) {
                return null;
            }
            DevourMobileAmneziaWireGuardHandoff result =
                    new DevourMobileAmneziaWireGuardHandoff(
                            ownedPayload,
                            wireGuard,
                            version,
                            junkPacketCount,
                            junkPacketMinimumSize,
                            junkPacketMaximumSize,
                            initiationPadding,
                            responsePadding,
                            cookiePadding,
                            dataPadding,
                            headers);
            accepted = true;
            return result;
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (!accepted && ownedPayload != null) {
                Arrays.fill(ownedPayload, (byte) 0);
            }
            if (!accepted && wireGuard != null) {
                wireGuard.close();
            }
        }
    }

    DevourMobileWireGuardHandoff wireGuardHandoff() {
        if (wireGuardHandoff == null) {
            throw new IllegalStateException("handoff is closed");
        }
        return wireGuardHandoff;
    }

    /** Returns the mutable owned RBMA0001 buffer for synchronous JNI use. */
    byte[] secretPayloadForNativeEngine() {
        if (payload == null) {
            throw new IllegalStateException("handoff is closed");
        }
        return payload;
    }

    long version() {
        return version;
    }

    long junkPacketCount() {
        return junkPacketCount;
    }

    long junkPacketMinimumSize() {
        return junkPacketMinimumSize;
    }

    long junkPacketMaximumSize() {
        return junkPacketMaximumSize;
    }

    long initiationPadding() {
        return initiationPadding;
    }

    long responsePadding() {
        return responsePadding;
    }

    long cookiePadding() {
        return cookiePadding;
    }

    long dataPadding() {
        return dataPadding;
    }

    long messageHeader(int index) {
        if (index < 0 || index >= messageHeaders.length) {
            throw new IndexOutOfBoundsException("message header index");
        }
        return messageHeaders[index];
    }

    @Override
    public void close() {
        if (payload != null) {
            Arrays.fill(payload, (byte) 0);
            payload = null;
        }
        if (wireGuardHandoff != null) {
            wireGuardHandoff.close();
            wireGuardHandoff = null;
        }
        Arrays.fill(messageHeaders, 0L);
    }

    private static boolean validObfuscation(
            long version,
            long junkPacketCount,
            long junkPacketMinimumSize,
            long junkPacketMaximumSize,
            long initiationPadding,
            long responsePadding,
            long cookiePadding,
            long dataPadding,
            long[] headers) {
        if ((version != 1 && version != 2)
                || junkPacketCount > 128
                || junkPacketMinimumSize > 1280
                || junkPacketMaximumSize > 1280
                || junkPacketMinimumSize > junkPacketMaximumSize
                || initiationPadding > 1132
                || responsePadding > 1188
                || cookiePadding > 1216
                || dataPadding > 1280
                || (version == 1 && (cookiePadding != 0 || dataPadding != 0))
                || headers == null || headers.length != 4) {
            return false;
        }
        for (int left = 0; left < headers.length; ++left) {
            if (headers[left] == 0) {
                return false;
            }
            for (int right = left + 1; right < headers.length; ++right) {
                if (headers[left] == headers[right]) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean matchesMagic(byte[] payload) {
        for (int index = 0; index < MAGIC.length; ++index) {
            if (payload[index] != MAGIC[index]) {
                return false;
            }
        }
        return true;
    }

    private static int readUnsignedShort(byte[] payload, int offset) {
        return (payload[offset] & 0xff)
                | ((payload[offset + 1] & 0xff) << 8);
    }

    private static long readUnsignedInt(byte[] payload, int offset) {
        return (payload[offset] & 0xffL)
                | ((payload[offset + 1] & 0xffL) << 8)
                | ((payload[offset + 2] & 0xffL) << 16)
                | ((payload[offset + 3] & 0xffL) << 24);
    }

    private static boolean isAllZero(
            byte[] payload,
            int offset,
            int length) {
        int aggregate = 0;
        for (int index = offset; index < offset + length; ++index) {
            aggregate |= payload[index] & 0xff;
        }
        return aggregate == 0;
    }
}
