package app.devour.client;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Test-only, non-secret typed-CBOR fixtures for the sing-box engines. */
final class DevourEmulatorUserspaceFixture {
    private static final int RBPH_HEADER_SIZE = 40;

    private DevourEmulatorUserspaceFixture() {
    }

    static byte[] validXrayEnvelope(
            byte[] endpointAddress,
            int endpointPort) {
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        payload.write(0x89);
        appendUnsigned(payload, 1);
        appendEndpoint(payload, endpointAddress, endpointPort);
        byte[] uuid = new byte[16];
        Arrays.fill(uuid, (byte) 0x11);
        uuid[6] = 0x41;
        uuid[8] = (byte) 0x81;
        appendBytes(payload, uuid);
        byte[] realityPublicKey = new byte[32];
        Arrays.fill(realityPublicKey, (byte) 0x22);
        appendBytes(payload, realityPublicKey);
        appendText(payload, "www.microsoft.com");
        appendBytes(payload, new byte[]{0x33, 0x44, 0x55, 0x66});
        appendUnsigned(payload, 1);
        appendUnsigned(payload, 1);
        appendUnsigned(payload, 1500);
        Arrays.fill(uuid, (byte) 0);
        Arrays.fill(realityPublicKey, (byte) 0);
        return wrap(
                "xray_client", 3, 4,
                endpointAddress, endpointPort, payload.toByteArray());
    }

    static byte[] validHysteriaEnvelope(
            byte[] endpointAddress,
            int endpointPort,
            String protocol,
            boolean excludeLan) {
        if (!isHysteriaProtocol(protocol)) {
            throw new IllegalArgumentException("invalid Hysteria protocol");
        }
        ByteArrayOutputStream payload = new ByteArrayOutputStream();
        payload.write(0x89);
        appendUnsigned(payload, 1);
        appendEndpoint(payload, endpointAddress, endpointPort);
        appendText(payload, "emulator@hy2");
        byte[] password = "non-secret-test-token".getBytes(
                StandardCharsets.US_ASCII);
        appendBytes(payload, password);
        appendText(payload, "www.microsoft.com");
        appendUnsigned(payload, 1);
        payload.write(0xf6);
        appendUnsigned(payload, 1400);
        payload.write(excludeLan ? 0xf5 : 0xf4);
        Arrays.fill(password, (byte) 0);
        return wrap(
                protocol, 4, 2,
                endpointAddress, endpointPort, payload.toByteArray());
    }

    private static boolean isHysteriaProtocol(String protocol) {
        return "hysteria2".equals(protocol)
                || "hy2_adaptive".equals(protocol)
                || "hy2_adaptive_lan".equals(protocol)
                || "hy2_xray".equals(protocol)
                || "hy2_xray_lan".equals(protocol);
    }

    private static byte[] wrap(
            String protocolCode,
            int engine,
            int transport,
            byte[] endpointAddress,
            int endpointPort,
            byte[] payload) {
        if (endpointAddress == null || endpointAddress.length != 4
                || endpointPort < 1 || endpointPort > 0xffff) {
            throw new IllegalArgumentException("invalid fixture endpoint");
        }
        byte[] protocol = protocolCode.getBytes(StandardCharsets.US_ASCII);
        byte[] envelope = new byte[
                RBPH_HEADER_SIZE + protocol.length + payload.length];
        copyAscii(envelope, 0, "RBPH0001");
        writeInt(envelope, 8, envelope.length);
        envelope[12] = (byte) engine;
        envelope[13] = (byte) transport;
        envelope[14] = 2;
        envelope[15] = (byte) protocol.length;
        envelope[16] = 4;
        writeUnsignedShort(envelope, 18, endpointPort);
        System.arraycopy(endpointAddress, 0, envelope, 20, 4);
        writeInt(envelope, 36, payload.length);
        System.arraycopy(protocol, 0, envelope, RBPH_HEADER_SIZE, protocol.length);
        System.arraycopy(
                payload, 0, envelope,
                RBPH_HEADER_SIZE + protocol.length, payload.length);
        Arrays.fill(payload, (byte) 0);
        return envelope;
    }

    private static void appendEndpoint(
            ByteArrayOutputStream output,
            byte[] endpointAddress,
            int endpointPort) {
        output.write(0x83);
        appendUnsigned(output, 4);
        appendBytes(output, endpointAddress);
        appendUnsigned(output, endpointPort);
    }

    private static void appendUnsigned(
            ByteArrayOutputStream output,
            int value) {
        if (value < 24) {
            output.write(value);
        } else if (value <= 0xff) {
            output.write(0x18);
            output.write(value);
        } else {
            output.write(0x19);
            output.write((value >>> 8) & 0xff);
            output.write(value & 0xff);
        }
    }

    private static void appendBytes(
            ByteArrayOutputStream output,
            byte[] value) {
        if (value.length < 24) {
            output.write(0x40 | value.length);
        } else {
            output.write(0x58);
            output.write(value.length);
        }
        output.write(value, 0, value.length);
    }

    private static void appendText(
            ByteArrayOutputStream output,
            String value) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        if (bytes.length < 24) {
            output.write(0x60 | bytes.length);
        } else {
            output.write(0x78);
            output.write(bytes.length);
        }
        output.write(bytes, 0, bytes.length);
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
