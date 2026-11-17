package app.devour.client;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class DevourMobileAmneziaWireGuardHandoffContractTests {
    private DevourMobileAmneziaWireGuardHandoffContractTests() {
    }

    public static void main(String[] arguments) {
        int passed = 0;
        passed += run("all AWG fields", () -> allFieldsRoundTrip());
        passed += run("RBPH engine binding", () -> protocolEnvelopeBindsAwg());
        passed += run("tamper rejection", () -> tamperingFailsClosed());
        System.out.println(passed + "/3 tests passed");
        if (passed != 3) {
            throw new AssertionError("Android AmneziaWG handoff contract failed");
        }
    }

    private static void allFieldsRoundTrip() {
        byte[] wireGuard = validWireGuardPayload();
        byte[] amnezia =
                DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(
                        wireGuard);
        DevourMobileAmneziaWireGuardHandoff decoded =
                DevourMobileAmneziaWireGuardHandoff.parseOwned(amnezia);
        expect(decoded != null, "valid RBMA0001 rejected");
        try {
            expect(decoded.version() == 2L
                            && decoded.junkPacketCount() == 5L
                            && decoded.junkPacketMinimumSize() == 40L
                            && decoded.junkPacketMaximumSize() == 1000L
                            && decoded.initiationPadding() == 128L
                            && decoded.responsePadding() == 256L
                            && decoded.cookiePadding() == 64L
                            && decoded.dataPadding() == 96L
                            && decoded.messageHeader(0) == 4136342092L
                            && decoded.messageHeader(3) == 3318813352L,
                    "an unsigned AWG field changed");
            expect(decoded.wireGuardHandoff().endpointPort() == 51820,
                    "nested WireGuard endpoint changed");
        } finally {
            decoded.close();
        }
        expect(allZero(amnezia), "owned RBMA payload was not wiped");
    }

    private static void protocolEnvelopeBindsAwg() {
        byte[] amnezia =
                DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(
                        validWireGuardPayload());
        byte[] envelope =
                DevourProtocolHandoffTestFixture.wrapAmneziaWireGuard(amnezia);
        DevourMobileProtocolHandoff protocol =
                DevourMobileProtocolHandoff.parseOwned(envelope);
        expect(protocol != null, "valid AWG RBPH envelope rejected");
        DevourMobileAmneziaWireGuardHandoff handoff = null;
        try {
            handoff = DevourMobileAmneziaWireGuardHandoff.parseOwned(
                    protocol.takeEnginePayload());
            expect(handoff != null && protocol.matchesAmneziaWireGuard(handoff),
                    "AWG endpoint or engine binding rejected");
        } finally {
            if (handoff != null) {
                handoff.close();
            }
            protocol.close();
        }
        expect(allZero(envelope), "owned RBPH payload was not wiped");

        amnezia = DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(
                validWireGuardPayload());
        envelope = DevourProtocolHandoffTestFixture.wrapAmneziaWireGuard(
                amnezia);
        envelope[14] = 2;
        expect(DevourMobileProtocolHandoff.parseOwned(envelope) == null,
                "AWG accepted typed-CBOR payload kind");
        expect(allZero(envelope), "rejected RBPH payload was not wiped");
    }

    private static void tamperingFailsClosed() {
        byte[] payload =
                DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(
                        validWireGuardPayload());
        payload[10] ^= 1;
        expect(DevourMobileAmneziaWireGuardHandoff.parseOwned(payload) == null,
                "tampered nested size accepted");
        expect(allZero(payload), "size-tampered payload was not wiped");

        payload = DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(
                validWireGuardPayload());
        System.arraycopy(payload, 44, payload, 48, 4);
        expect(DevourMobileAmneziaWireGuardHandoff.parseOwned(payload) == null,
                "duplicate AWG headers accepted");
        expect(allZero(payload), "header-tampered payload was not wiped");

        payload = DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(
                validWireGuardPayload());
        payload[60] = 1;
        expect(DevourMobileAmneziaWireGuardHandoff.parseOwned(payload) == null,
                "non-zero reserved field accepted");
        expect(allZero(payload), "reserved-tampered payload was not wiped");
    }

    private static byte[] validWireGuardPayload() {
        byte[] payload = new byte[209];
        byte[] magic = "RBMH0001".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, payload, 0, magic.length);
        writeUnsignedShort(payload, 8, payload.length);
        payload[10] = 2;
        payload[11] = 1;
        writeUnsignedShort(payload, 12, 0);
        writeUnsignedShort(payload, 14, 1280);
        writeUnsignedShort(payload, 16, 51820);
        writeUnsignedShort(payload, 18, 25);
        payload[20] = 1;
        payload[21] = 1;
        payload[22] = 2;
        payload[23] = 4;
        Arrays.fill(payload, 26, 58, (byte) 0x11);
        Arrays.fill(payload, 58, 90, (byte) 0x22);
        Arrays.fill(payload, 90, 122, (byte) 0x33);
        payload[122] = (byte) 203;
        payload[123] = 0;
        payload[124] = 113;
        payload[125] = 10;
        int offset = 138;
        payload[offset] = 4;
        payload[offset + 1] = 32;
        payload[offset + 2] = 10;
        payload[offset + 3] = 66;
        payload[offset + 4] = 0;
        payload[offset + 5] = 2;
        offset += 18;
        payload[offset] = 4;
        payload[offset + 1] = 1;
        payload[offset + 2] = 1;
        payload[offset + 3] = 1;
        payload[offset + 4] = 1;
        offset += 17;
        payload[offset] = 4;
        payload[offset + 1] = 0;
        offset += 18;
        payload[offset] = 6;
        payload[offset + 1] = 0;
        return payload;
    }

    private static void writeUnsignedShort(
            byte[] payload,
            int offset,
            int value) {
        payload[offset] = (byte) (value & 0xff);
        payload[offset + 1] = (byte) ((value >>> 8) & 0xff);
    }

    private static boolean allZero(byte[] bytes) {
        int aggregate = 0;
        for (byte value : bytes) {
            aggregate |= value & 0xff;
        }
        return aggregate == 0;
    }

    private static int run(String name, Runnable test) {
        try {
            test.run();
            System.out.println("[PASS] " + name);
            return 1;
        } catch (Throwable error) {
            System.err.println("[FAIL] " + name + ": " + error.getMessage());
            return 0;
        }
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
