package app.devour.client;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

final class DevourProtocolHandoffTestFixture {
    private static final int HEADER_SIZE = 40;

    private DevourProtocolHandoffTestFixture() {
    }

    static byte[] withValidity(byte[] legacy) {
        return withValidity(legacy, 1000L, 5000L);
    }

    static byte[] withValidity(byte[] legacy, long wall, long elapsed) {
        byte[] result = new byte[legacy.length + 216];
        System.arraycopy(legacy, 0, result, 0, 40);
        result[7] = '2';
        writeInt(result, 8, result.length);
        long[] fields = {wall - 100L, wall - 50L, wall - 100L,
                wall + 100L, wall + 200L, wall + 300L, 7L, wall, elapsed};
        for (int index = 0; index < fields.length; ++index) {
            for (int byteIndex = 0; byteIndex < 8; ++byteIndex) {
                result[40 + index * 8 + byteIndex] = (byte) (fields[index] >>> (byteIndex * 8));
            }
        }
        Arrays.fill(result, 112, 176, (byte) 'a');
        Arrays.fill(result, 176, 240, (byte) 'b');
        result[240] = 7;
        for (int index = 0; index < 8; ++index) result[248 + index] = (byte) (elapsed >>> (index * 8));
        System.arraycopy(legacy, 40, result, 256, legacy.length - 40);
        Arrays.fill(legacy, (byte) 0);
        return result;
    }

    static byte[] wrapWireGuard(byte[] wireGuardPayload) {
        return wrapProtocol(
                "wg_adaptive",
                1,
                1,
                1,
                wireGuardPayload,
                wireGuardPayload[23],
                wireGuardPayload[16],
                wireGuardPayload[17],
                wireGuardPayload,
                122);
    }

    /** Fixed synthetic keys, tun0=10.9.0.246, DNS and dual-stack full tunnel. */
    static byte[] wrapWireGuardForRenewal() {
        byte[] payload = new byte[209];
        ByteBuffer buffer = ByteBuffer.wrap(payload).order(ByteOrder.LITTLE_ENDIAN);
        buffer.put("RBMH0001".getBytes(StandardCharsets.US_ASCII)).putShort((short) payload.length);
        buffer.put((byte) 2).put((byte) 1).putShort((short) 0).putShort((short) 1280)
                .putShort((short) 51820).putShort((short) 25);
        buffer.put(new byte[] {1, 1, 2, 4}).putShort((short) 0);
        Arrays.fill(payload, 26, 58, (byte) 0x11);
        Arrays.fill(payload, 58, 90, (byte) 0x22);
        Arrays.fill(payload, 90, 122, (byte) 0x33);
        System.arraycopy(new byte[] {(byte) 198, 51, 100, 10}, 0, payload, 122, 4);
        System.arraycopy(new byte[] {4, 32, 10, 9, 0, (byte) 246}, 0, payload, 138, 6);
        System.arraycopy(new byte[] {4, 1, 1, 1, 1}, 0, payload, 156, 5);
        payload[173] = 4;
        payload[191] = 6;
        DevourMobileWireGuardHandoff decoded = DevourMobileWireGuardHandoff.parseOwned(payload.clone());
        if (decoded == null) throw new AssertionError("realistic WG fixture rejected by strict nested decoder");
        decoded.close();
        return wrapWireGuard(payload);
    }

    static byte[] makeAmneziaWireGuard(byte[] wireGuardPayload) {
        byte[] result = new byte[64 + wireGuardPayload.length];
        byte[] magic = "RBMA0001".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, result, 0, magic.length);
        writeUnsignedShort(result, 8, result.length);
        writeUnsignedShort(result, 10, wireGuardPayload.length);
        long[] values = new long[] {
                2L, 5L, 40L, 1000L, 128L, 256L, 64L, 96L,
                4136342092L, 1554590791L, 384387082L, 3318813352L,
        };
        for (int index = 0; index < values.length; ++index) {
            writeInt(result, 12 + index * 4, values[index]);
        }
        writeInt(result, 60, 0L);
        System.arraycopy(
                wireGuardPayload, 0, result, 64, wireGuardPayload.length);
        return result;
    }

    static byte[] wrapAmneziaWireGuard(byte[] amneziaPayload) {
        return wrapProtocol(
                "amneziawg",
                2,
                1,
                3,
                amneziaPayload,
                amneziaPayload[64 + 23],
                amneziaPayload[64 + 16],
                amneziaPayload[64 + 17],
                amneziaPayload,
                64 + 122);
    }

    static byte[] wrapXrayReality() {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        output.write(0x89);
        appendUnsigned(output, 1);
        appendEndpoint(output);
        byte[] uuid = new byte[16];
        Arrays.fill(uuid, (byte) 0x11);
        uuid[6] = 0x41;
        uuid[8] = (byte) 0x81;
        appendBytes(output, uuid);
        byte[] publicKey = new byte[32];
        Arrays.fill(publicKey, (byte) 0x22);
        appendBytes(output, publicKey);
        appendText(output, "www.microsoft.com");
        appendBytes(output, new byte[]{0x33, 0x44, 0x55, 0x66});
        appendUnsigned(output, 1);
        appendUnsigned(output, 1);
        appendUnsigned(output, 1500);
        return wrapUserspace("xray_client", 3, 4, output.toByteArray());
    }

    static byte[] wrapHysteria2(boolean excludeLan) {
        return wrapHysteria2("hysteria2", excludeLan);
    }

    static byte[] wrapHysteria2(String protocolCode, boolean excludeLan) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        output.write(0x89);
        appendUnsigned(output, 1);
        appendEndpoint(output);
        appendText(output, "u123456@hy2");
        appendBytes(output, "secret-token".getBytes(StandardCharsets.US_ASCII));
        appendText(output, "www.microsoft.com");
        appendUnsigned(output, 2);
        byte[] pin = new byte[32];
        Arrays.fill(pin, (byte) 0x44);
        appendBytes(output, pin);
        appendUnsigned(output, 1400);
        output.write(excludeLan ? 0xf5 : 0xf4);
        return wrapUserspace(protocolCode, 4, 2, output.toByteArray());
    }

    static byte[] wrapOpenVpn() {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        output.write(0x8a);
        appendUnsigned(output, 1);
        appendEndpoint(output);
        appendUnsigned(output, 1);
        byte[] certificate = (
                "-----BEGIN CERTIFICATE-----\n"
                + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
                + "-----END CERTIFICATE-----\n")
                .getBytes(StandardCharsets.US_ASCII);
        byte[] privateKey = (
                "-----BEGIN PRIVATE KEY-----\n"
                + "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
                + "-----END PRIVATE KEY-----\n")
                .getBytes(StandardCharsets.US_ASCII);
        appendBytes(output, certificate);
        appendBytes(output, certificate);
        appendBytes(output, privateKey);
        output.write(0xf6);
        output.write(0xf6);
        appendText(output, "vpn.example.net");
        appendUnsigned(output, 1500);
        return wrapUserspace("openvpn", 5, 1, output.toByteArray());
    }

    private static byte[] wrapUserspace(
            String protocolCode,
            int engine,
            int transport,
            byte[] payload) {
        byte[] endpoint = new byte[16];
        endpoint[0] = (byte) 203;
        endpoint[1] = 0;
        endpoint[2] = 113;
        endpoint[3] = 8;
        byte[] port = new byte[]{(byte) 0xbb, 0x01};
        return wrapProtocol(
                protocolCode,
                engine,
                transport,
                2,
                payload,
                (byte) 4,
                port[0],
                port[1],
                endpoint,
                0);
    }

    private static byte[] wrapProtocol(
            String protocolCode,
            int engine,
            int transport,
            int payloadKind,
            byte[] enginePayload,
            byte endpointFamily,
            byte endpointPortLow,
            byte endpointPortHigh,
            byte[] endpointPayload,
            int endpointAddressOffset) {
        byte[] protocol =
                protocolCode.getBytes(StandardCharsets.US_ASCII);
        byte[] result = new byte[
                HEADER_SIZE + protocol.length + enginePayload.length];
        byte[] magic = "RBPH0001".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, result, 0, magic.length);
        writeInt(result, 8, result.length);
        result[12] = (byte) engine;
        result[13] = (byte) transport;
        result[14] = (byte) payloadKind;
        result[15] = (byte) protocol.length;
        result[16] = endpointFamily;
        result[17] = 0;
        result[18] = endpointPortLow;
        result[19] = endpointPortHigh;
        System.arraycopy(endpointPayload, endpointAddressOffset, result, 20, 16);
        writeInt(result, 36, enginePayload.length);
        System.arraycopy(protocol, 0, result, HEADER_SIZE, protocol.length);
        System.arraycopy(
                enginePayload,
                0,
                result,
                HEADER_SIZE + protocol.length,
                enginePayload.length);
        return result;
    }

    private static void appendEndpoint(ByteArrayOutputStream output) {
        output.write(0x83);
        appendUnsigned(output, 4);
        appendBytes(output, new byte[]{(byte) 203, 0, 113, 8});
        appendUnsigned(output, 443);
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

    private static void writeInt(byte[] bytes, int offset, int value) {
        writeInt(bytes, offset, Integer.toUnsignedLong(value));
    }

    private static void writeInt(byte[] bytes, int offset, long value) {
        bytes[offset] = (byte) (value & 0xff);
        bytes[offset + 1] = (byte) ((value >>> 8) & 0xff);
        bytes[offset + 2] = (byte) ((value >>> 16) & 0xff);
        bytes[offset + 3] = (byte) ((value >>> 24) & 0xff);
    }

    private static void writeUnsignedShort(
            byte[] bytes,
            int offset,
            int value) {
        bytes[offset] = (byte) (value & 0xff);
        bytes[offset + 1] = (byte) ((value >>> 8) & 0xff);
    }
}
