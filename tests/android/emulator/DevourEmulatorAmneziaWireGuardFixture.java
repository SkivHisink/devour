package app.devour.client;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Test-only non-secret RBPH0001/RBMA0001 AmneziaWG activation fixture. */
final class DevourEmulatorAmneziaWireGuardFixture {
    static final int INITIATION_PADDING = 16;
    static final int INITIATION_HEADER = 0x11223344;

    private static final int RBPH_HEADER_SIZE = 40;
    private static final int RBMA_HEADER_SIZE = 64;

    private DevourEmulatorAmneziaWireGuardFixture() {
    }

    static byte[] validEnvelope(
            byte[] endpointAddress,
            int endpointPort) {
        if (endpointAddress == null || endpointAddress.length != 4
                || endpointPort < 1 || endpointPort > 0xffff) {
            throw new IllegalArgumentException("invalid fixture endpoint");
        }

        byte[] wireGuard = validWireGuardPayload(
                endpointAddress,
                endpointPort);
        byte[] amnezia = new byte[RBMA_HEADER_SIZE + wireGuard.length];
        copyAscii(amnezia, 0, "RBMA0001");
        writeUnsignedShort(amnezia, 8, amnezia.length);
        writeUnsignedShort(amnezia, 10, wireGuard.length);
        writeInt(amnezia, 12, 2);
        writeInt(amnezia, 16, 0);
        writeInt(amnezia, 20, 0);
        writeInt(amnezia, 24, 0);
        writeInt(amnezia, 28, INITIATION_PADDING);
        writeInt(amnezia, 32, 16);
        writeInt(amnezia, 36, 16);
        writeInt(amnezia, 40, 16);
        writeInt(amnezia, 44, INITIATION_HEADER);
        writeInt(amnezia, 48, 0x22334455);
        writeInt(amnezia, 52, 0x33445566);
        writeInt(amnezia, 56, 0x44556677);
        System.arraycopy(
                wireGuard,
                0,
                amnezia,
                RBMA_HEADER_SIZE,
                wireGuard.length);

        byte[] protocol = "amneziawg".getBytes(
                StandardCharsets.US_ASCII);
        byte[] envelope = new byte[
                RBPH_HEADER_SIZE + protocol.length + amnezia.length];
        copyAscii(envelope, 0, "RBPH0001");
        writeInt(envelope, 8, envelope.length);
        envelope[12] = 2;
        envelope[13] = 1;
        envelope[14] = 3;
        envelope[15] = (byte) protocol.length;
        envelope[16] = 4;
        writeUnsignedShort(envelope, 18, endpointPort);
        System.arraycopy(endpointAddress, 0, envelope, 20, 4);
        writeInt(envelope, 36, amnezia.length);
        System.arraycopy(
                protocol, 0, envelope, RBPH_HEADER_SIZE, protocol.length);
        System.arraycopy(
                amnezia,
                0,
                envelope,
                RBPH_HEADER_SIZE + protocol.length,
                amnezia.length);
        Arrays.fill(wireGuard, (byte) 0);
        Arrays.fill(amnezia, (byte) 0);
        return envelope;
    }

    private static byte[] validWireGuardPayload(
            byte[] endpointAddress,
            int endpointPort) {
        byte[] handoff = new byte[209];
        copyAscii(handoff, 0, "RBMH0001");
        writeUnsignedShort(handoff, 8, handoff.length);
        handoff[10] = 2;
        handoff[11] = 1;
        writeUnsignedShort(handoff, 12, 0);
        writeUnsignedShort(handoff, 14, 1280);
        writeUnsignedShort(handoff, 16, endpointPort);
        writeUnsignedShort(handoff, 18, 1);
        handoff[20] = 1;
        handoff[21] = 1;
        handoff[22] = 2;
        handoff[23] = 4;
        Arrays.fill(handoff, 26, 58, (byte) 0x11);
        Arrays.fill(handoff, 58, 90, (byte) 0x22);
        Arrays.fill(handoff, 90, 122, (byte) 0x33);
        System.arraycopy(endpointAddress, 0, handoff, 122, 4);

        int offset = 138;
        handoff[offset] = 4;
        handoff[offset + 1] = 24;
        handoff[offset + 2] = 10;
        handoff[offset + 3] = 78;
        handoff[offset + 5] = 2;
        offset += 18;

        handoff[offset] = 4;
        handoff[offset + 1] = 1;
        handoff[offset + 2] = 1;
        handoff[offset + 3] = 1;
        handoff[offset + 4] = 1;
        offset += 17;

        handoff[offset] = 4;
        handoff[offset + 1] = 0;
        offset += 18;
        handoff[offset] = 6;
        handoff[offset + 1] = 0;
        return handoff;
    }

    private static void copyAscii(
            byte[] destination,
            int offset,
            String value) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(bytes, 0, destination, offset, bytes.length);
    }

    private static void writeUnsignedShort(
            byte[] bytes,
            int offset,
            int value) {
        bytes[offset] = (byte) (value & 0xff);
        bytes[offset + 1] = (byte) ((value >>> 8) & 0xff);
    }

    private static void writeInt(
            byte[] bytes,
            int offset,
            int value) {
        bytes[offset] = (byte) (value & 0xff);
        bytes[offset + 1] = (byte) ((value >>> 8) & 0xff);
        bytes[offset + 2] = (byte) ((value >>> 16) & 0xff);
        bytes[offset + 3] = (byte) ((value >>> 24) & 0xff);
    }
}
