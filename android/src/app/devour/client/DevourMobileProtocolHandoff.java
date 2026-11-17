package app.devour.client;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/**
 * Strict mutable-buffer-backed RBPH0001/RBPH0002 decoder. Protected one-use
 * in-process delivery supplies authentication; this decoder validates the exact
 * protocol/engine/transport tuple and prepared numeric endpoint before a
 * native bridge receives the engine payload. WG and AWG use distinct binary
 * contracts; typed CBOR remains opaque until the selected native bridge parses
 * it with the shared policy parser.
 */
final class DevourMobileProtocolHandoff implements AutoCloseable {
    static final int ENGINE_WIREGUARD = 1;
    static final int ENGINE_AMNEZIA_WIREGUARD = 2;
    static final int ENGINE_XRAY_REALITY = 3;
    static final int ENGINE_HYSTERIA2 = 4;
    static final int ENGINE_OPENVPN = 5;

    static final int TRANSPORT_UDP = 1;
    static final int TRANSPORT_UDP_QUIC = 2;
    static final int TRANSPORT_TCP = 3;
    static final int TRANSPORT_TCP_TLS = 4;

    static final int PAYLOAD_WIREGUARD_BINARY = 1;
    static final int PAYLOAD_TYPED_CBOR = 2;
    static final int PAYLOAD_AMNEZIA_WIREGUARD_BINARY = 3;

    private static final byte[] MAGIC =
            "RBPH0001".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER_SIZE = 40;
    private static final int VALIDITY_HEADER_SIZE = 256;
    private static final int MAXIMUM_PROTOCOL_SIZE = 32;
    private static final int MAXIMUM_PAYLOAD_SIZE = 128 * 1024;
    private static final int MAXIMUM_SIZE =
            VALIDITY_HEADER_SIZE + MAXIMUM_PROTOCOL_SIZE + MAXIMUM_PAYLOAD_SIZE;

    private final String protocolCode;
    private final int engine;
    private final int transport;
    private final int payloadKind;
    private final int endpointFamily;
    private final byte[] endpointAddress;
    private final int endpointPort;
    private byte[] enginePayload;
    private final Validity validity;

    private DevourMobileProtocolHandoff(
            String protocolCode,
            int engine,
            int transport,
            int payloadKind,
            int endpointFamily,
            byte[] endpointAddress,
            int endpointPort,
            byte[] enginePayload, Validity validity) {
        this.protocolCode = protocolCode;
        this.engine = engine;
        this.transport = transport;
        this.payloadKind = payloadKind;
        this.endpointFamily = endpointFamily;
        this.endpointAddress = endpointAddress;
        this.endpointPort = endpointPort;
        this.enginePayload = enginePayload;
        this.validity = validity;
    }

    static DevourMobileProtocolHandoff parseOwned(byte[] ownedPayload) {
        boolean accepted = false;
        try {
            if (ownedPayload == null || ownedPayload.length < HEADER_SIZE
                    || ownedPayload.length > MAXIMUM_SIZE
                    || !matchesMagic(ownedPayload)
                    || readInt(ownedPayload, 8) != ownedPayload.length
                    || ownedPayload[17] != 0) {
                return null;
            }
            boolean hasValidity = ownedPayload[7] == '2';
            int headerSize = hasValidity ? VALIDITY_HEADER_SIZE : HEADER_SIZE;
            if (ownedPayload.length < headerSize) {
                return null;
            }
            Validity validity = hasValidity ? Validity.parse(ownedPayload) : null;
            if (hasValidity && validity == null) {
                return null;
            }
            int engine = ownedPayload[12] & 0xff;
            int transport = ownedPayload[13] & 0xff;
            int payloadKind = ownedPayload[14] & 0xff;
            int protocolSize = ownedPayload[15] & 0xff;
            int enginePayloadSize = readInt(ownedPayload, 36);
            if (protocolSize < 1 || protocolSize > MAXIMUM_PROTOCOL_SIZE
                    || enginePayloadSize < 1
                    || enginePayloadSize > MAXIMUM_PAYLOAD_SIZE
                    || headerSize + protocolSize + enginePayloadSize
                    != ownedPayload.length) {
                return null;
            }
            String protocol = new String(
                    ownedPayload,
                    headerSize,
                    protocolSize,
                    StandardCharsets.US_ASCII);
            if (!validProtocol(protocol, engine, transport)
                    || !validPayloadKind(payloadKind, engine)) {
                return null;
            }
            int family = ownedPayload[16] & 0xff;
            byte[] address = Arrays.copyOfRange(ownedPayload, 20, 36);
            int port = readUnsignedShort(ownedPayload, 18);
            if (port == 0 || !validEndpoint(family, address)) {
                Arrays.fill(address, (byte) 0);
                return null;
            }
            byte[] secret = Arrays.copyOfRange(
                    ownedPayload,
                    headerSize + protocolSize,
                    ownedPayload.length);
            DevourMobileProtocolHandoff decoded =
                    new DevourMobileProtocolHandoff(
                            protocol,
                            engine,
                            transport,
                            payloadKind,
                            family,
                            address,
                            port,
                            secret, validity);
            accepted = true;
            return decoded;
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (ownedPayload != null) {
                Arrays.fill(ownedPayload, (byte) 0);
            }
            if (!accepted) {
                // Any temporary arrays are local to the rejected branch and
                // either wiped there or unreachable after this return.
            }
        }
    }

    String protocolCode() {
        return protocolCode;
    }

    Validity validity() {
        return validity;
    }

    /** Immutable signed limits with a one-boot elapsed-time anchor. */
    static final class Validity {
        final long refreshAfter;
        final long notBefore;
        final long offlineUntil;
        final long continueUntil;
        final long anchorWall;
        final long anchorElapsed;
        final String bootId;
        final String profileBinding;
        final long manifestVersion;
        final long epoch;
        // The handoff anchor is an effective signed-time floor, which may be
        // ahead of Android's raw wall clock. Track raw rollback separately.
        private long lastWall;
        private long lastEffectiveWall;
        private long lastElapsed;
        private long durableFloorWall;
        private long durableFloorElapsed = -1L;
        private long durableDeadline = Long.MAX_VALUE;
        private boolean rejected;
        private int rejectionReason;

        private Validity(long[] fields, String bootId, String profileBinding, long manifestVersion) {
            refreshAfter = fields[1];
            notBefore = fields[2];
            offlineUntil = fields[3];
            continueUntil = Math.min(fields[4], fields[5]);
            anchorWall = fields[7];
            anchorElapsed = fields[8];
            lastWall = -1L;
            lastEffectiveWall = anchorWall;
            lastElapsed = anchorElapsed;
            this.bootId = bootId;
            this.profileBinding = profileBinding;
            this.manifestVersion = manifestVersion;
            epoch = fields[6];
        }

        static Validity parse(byte[] bytes) {
            long[] fields = new long[9];
            for (int index = 0; index < fields.length; ++index) {
                fields[index] = readLong(bytes, 40 + index * 8);
                if (fields[index] < 0L) return null;
            }
            if (fields[0] == 0L || fields[0] > fields[2]
                    || fields[2] > fields[1] || fields[1] >= fields[3]
                    || fields[3] > fields[4] || fields[4] > fields[5]
                    || fields[3] - fields[0] > 172800L
                    || fields[4] - fields[3] > 86400L
                    || fields[6] == 0L || fields[7] < fields[2]
                    || fields[7] >= fields[3]
                    || fields[5] > 253402300799L) return null;
            String bootId = new String(bytes, 112, 64, StandardCharsets.US_ASCII);
            String profileBinding = new String(bytes, 176, 64, StandardCharsets.US_ASCII);
            long manifestVersion = readLong(bytes, 240);
            long signedElapsed = readLong(bytes, 248);
            if (!bootId.matches("[0-9a-f]{64}") || !profileBinding.matches("[0-9a-f]{64}") ||
                    manifestVersion <= 0L || signedElapsed < 0L || signedElapsed > fields[8]) return null;
            try {
                Math.addExact(fields[8], Math.multiplyExact(fields[4] - fields[7], 1000L));
            } catch (ArithmeticException invalid) {
                return null;
            }
            return new Validity(fields, bootId, profileBinding, manifestVersion);
        }

        synchronized boolean permits(long wall, long elapsed, String boot, boolean newConnection) {
            if (rejected) return false;
            if (wall <= 0L || wall > 253402300799L || elapsed < 0L) return reject(1);
            if (boot == null) return reject(4);
            if (!bootId.equals(boot)) return reject(5);
            if (elapsed < lastElapsed) return reject(3);
            if (lastWall >= 0L && wall < lastWall) return reject(2);
            lastWall = wall;
            lastElapsed = elapsed;
            long effective = Math.max(lastEffectiveWall,
                    Math.max(wall, anchorWall + (elapsed - anchorElapsed) / 1000L));
            if (durableFloorElapsed >= 0L) {
                if (elapsed < durableFloorElapsed) return reject(3);
                effective = Math.max(effective,
                        durableFloorWall + (elapsed - durableFloorElapsed) / 1000L);
            }
            lastEffectiveWall = effective;
            if (effective < notBefore) return reject(6);
            if (effective >= (newConnection ? offlineUntil : continueUntil)) {
                return reject(newConnection ? 7 : 8);
            }
            return true;
        }

        private boolean reject(int reason) {
            rejected = true;
            rejectionReason = reason;
            DevourVpnDiagnostics.validity(520, reason, 0);
            return false;
        }

        synchronized long deadlineElapsedMilliseconds() {
            // A forward wall-clock observation consumes signed lifetime even
            // while asleep. Never leave the alarm at an older, later anchor.
            long observedDeadline = lastElapsed + (continueUntil - lastEffectiveWall) * 1000L;
            return Math.min(observedDeadline, Math.min(durableDeadline,
                    anchorElapsed + (continueUntil - anchorWall) * 1000L));
        }

        synchronized long renewalElapsedMilliseconds(long signedWall) {
            return Math.min(anchorElapsed + (signedWall - anchorWall) * 1000L,
                    lastElapsed + (signedWall - lastEffectiveWall) * 1000L);
        }

        /** A protected same-boot observation may advance time, never renew it. */
        synchronized boolean restoreDurableFloor(long floor, long sampledElapsed,
                long rawWall, String sampledBoot) {
            if (rejected || !bootId.equals(sampledBoot) || sampledElapsed < lastElapsed
                    || (lastWall >= 0L && rawWall < lastWall) || floor <= 0L) return false;
            long effective = Math.max(lastEffectiveWall, floor);
            if (effective >= offlineUntil) return false;
            try {
                long boundedDeadline = Math.addExact(sampledElapsed,
                        Math.multiplyExact(continueUntil - effective, 1000L));
                durableDeadline = Math.min(durableDeadline, boundedDeadline);
            } catch (ArithmeticException invalid) { return false; }
            durableFloorWall = effective;
            durableFloorElapsed = sampledElapsed;
            lastEffectiveWall = effective;
            lastElapsed = sampledElapsed;
            lastWall = rawWall;
            return true;
        }

        // Durable CAS compares effective signed-time high-water, never the
        // lower raw wall sample. Restart cannot restore consumed lease time.
        synchronized long observedWall() { return lastEffectiveWall; }
        synchronized long observedElapsed() { return lastElapsed; }
        synchronized long observedRawWall() { return lastWall >= 0L ? lastWall : anchorWall; }
        synchronized int rejectionReason() { return rejectionReason; }
    }

    int engine() {
        return engine;
    }

    int transport() {
        return transport;
    }

    int payloadKind() {
        return payloadKind;
    }

    int endpointFamily() {
        return endpointFamily;
    }

    byte[] copyEndpointAddress() {
        return Arrays.copyOf(endpointAddress, endpointAddress.length);
    }

    int endpointPort() {
        return endpointPort;
    }

    byte[] takeEnginePayload() {
        byte[] owned = enginePayload;
        enginePayload = null;
        return owned;
    }

    boolean matchesWireGuard(DevourMobileWireGuardHandoff handoff) {
        if (handoff == null || engine != ENGINE_WIREGUARD
                || payloadKind != PAYLOAD_WIREGUARD_BINARY
                || endpointFamily != handoff.endpointAddress().family()
                || endpointPort != handoff.endpointPort()) {
            return false;
        }
        byte[] nestedAddress = handoff.endpointAddress().copyBytes();
        try {
            return Arrays.equals(endpointAddress, nestedAddress);
        } finally {
            Arrays.fill(nestedAddress, (byte) 0);
        }
    }

    boolean matchesAmneziaWireGuard(
            DevourMobileAmneziaWireGuardHandoff handoff) {
        return handoff != null
                && engine == ENGINE_AMNEZIA_WIREGUARD
                && payloadKind == PAYLOAD_AMNEZIA_WIREGUARD_BINARY
                && matchesEndpoint(handoff.wireGuardHandoff());
    }

    @Override
    public void close() {
        Arrays.fill(endpointAddress, (byte) 0);
        if (enginePayload != null) {
            Arrays.fill(enginePayload, (byte) 0);
            enginePayload = null;
        }
    }

    private static boolean matchesMagic(byte[] payload) {
        for (int index = 0; index < MAGIC.length; ++index) {
            if (payload[index] != MAGIC[index] &&
                    !(index == 7 && payload[index] == '2')) {
                return false;
            }
        }
        return true;
    }

    private static boolean validPayloadKind(int kind, int engine) {
        if (engine == ENGINE_WIREGUARD) {
            return kind == PAYLOAD_WIREGUARD_BINARY;
        }
        if (engine == ENGINE_AMNEZIA_WIREGUARD) {
            return kind == PAYLOAD_AMNEZIA_WIREGUARD_BINARY;
        }
        return kind == PAYLOAD_TYPED_CBOR;
    }

    private boolean matchesEndpoint(DevourMobileWireGuardHandoff handoff) {
        if (handoff == null
                || endpointFamily != handoff.endpointAddress().family()
                || endpointPort != handoff.endpointPort()) {
            return false;
        }
        byte[] nestedAddress = handoff.endpointAddress().copyBytes();
        try {
            return Arrays.equals(endpointAddress, nestedAddress);
        } finally {
            Arrays.fill(nestedAddress, (byte) 0);
        }
    }

    private static boolean validProtocol(
            String protocol,
            int engine,
            int transport) {
        switch (protocol) {
            case "wg_adaptive":
                return engine == ENGINE_WIREGUARD
                        && transport == TRANSPORT_UDP;
            case "amneziawg":
                return engine == ENGINE_AMNEZIA_WIREGUARD
                        && transport == TRANSPORT_UDP;
            case "xray_client":
                return engine == ENGINE_XRAY_REALITY
                        && transport == TRANSPORT_TCP_TLS;
            case "hysteria2":
            case "hy2_client":
            case "hy2_adaptive":
            case "hy2_adaptive_lan":
            case "hy2_xray":
            case "hy2_xray_lan":
                return engine == ENGINE_HYSTERIA2
                        && transport == TRANSPORT_UDP_QUIC;
            case "openvpn":
                return engine == ENGINE_OPENVPN
                        && (transport == TRANSPORT_UDP
                        || transport == TRANSPORT_TCP_TLS);
            default:
                return false;
        }
    }

    private static boolean validEndpoint(int family, byte[] bytes) {
        if (bytes == null || bytes.length != 16) {
            return false;
        }
        if (family == 4) {
            return isAllZero(bytes, 4, 12)
                    && !isAllZero(bytes, 0, 4)
                    && (bytes[0] & 0xff) != 127
                    && (bytes[0] & 0xff) < 224
                    && !((bytes[0] & 0xff) == 169
                    && (bytes[1] & 0xff) == 254);
        }
        return family == 6
                && !isAllZero(bytes, 0, 16)
                && (bytes[0] & 0xff) != 0xff
                && !((bytes[0] & 0xff) == 0xfe
                && ((bytes[1] & 0xc0) == 0x80))
                && !(isAllZero(bytes, 0, 15) && bytes[15] == 1)
                && !(isAllZero(bytes, 0, 10)
                && (bytes[10] & 0xff) == 0xff
                && (bytes[11] & 0xff) == 0xff);
    }

    private static boolean isAllZero(byte[] bytes, int offset, int length) {
        int aggregate = 0;
        for (int index = 0; index < length; ++index) {
            aggregate |= bytes[offset + index] & 0xff;
        }
        return aggregate == 0;
    }

    private static int readUnsignedShort(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff) | ((bytes[offset + 1] & 0xff) << 8);
    }

    private static int readInt(byte[] bytes, int offset) {
        return (bytes[offset] & 0xff)
                | ((bytes[offset + 1] & 0xff) << 8)
                | ((bytes[offset + 2] & 0xff) << 16)
                | ((bytes[offset + 3] & 0xff) << 24);
    }

    private static long readLong(byte[] bytes, int offset) {
        long value = 0L;
        for (int index = 0; index < 8; ++index) {
            value |= ((long) bytes[offset + index] & 0xffL) << (index * 8);
        }
        return value;
    }
}
