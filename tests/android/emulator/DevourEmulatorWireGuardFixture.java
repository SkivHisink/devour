package app.devour.client;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Test-only non-secret RBPH0001/RBMH0001 WireGuard activation fixture. */
final class DevourEmulatorWireGuardFixture {
    private static final int RBPH_HEADER_SIZE = 40;

    private DevourEmulatorWireGuardFixture() {
    }

    static byte[] validEnvelope(
            byte[] endpointAddress,
            int endpointPort) {
        if (endpointAddress == null || endpointAddress.length != 4
                || endpointPort < 1 || endpointPort > 0xffff) {
            throw new IllegalArgumentException("invalid fixture endpoint");
        }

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
        handoff[offset + 3] = 77;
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

        byte[] protocol = "wg_adaptive".getBytes(
                StandardCharsets.US_ASCII);
        byte[] envelope = new byte[
                RBPH_HEADER_SIZE + protocol.length + handoff.length];
        copyAscii(envelope, 0, "RBPH0001");
        writeInt(envelope, 8, envelope.length);
        envelope[12] = 1;
        envelope[13] = 1;
        envelope[14] = 1;
        envelope[15] = (byte) protocol.length;
        envelope[16] = 4;
        writeUnsignedShort(envelope, 18, endpointPort);
        System.arraycopy(endpointAddress, 0, envelope, 20, 4);
        writeInt(envelope, 36, handoff.length);
        System.arraycopy(
                protocol, 0, envelope, RBPH_HEADER_SIZE, protocol.length);
        System.arraycopy(
                handoff,
                0,
                envelope,
                RBPH_HEADER_SIZE + protocol.length,
                handoff.length);
        Arrays.fill(handoff, (byte) 0);
        return envelope;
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
