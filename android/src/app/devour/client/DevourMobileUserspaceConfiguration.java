package app.devour.client;

/**
 * Allocation-minimal structural and policy validator for Xray/Reality and
 * Hysteria2 typed CBOR. The Go engine repeats the complete validation before
 * constructing sing-box options; this pass extracts only non-secret TUN policy
 * before Android establishes the interface.
 */
final class DevourMobileUserspaceConfiguration {
    private final int mtu;
    private final boolean excludeLan;

    private DevourMobileUserspaceConfiguration(int mtu, boolean excludeLan) {
        this.mtu = mtu;
        this.excludeLan = excludeLan;
    }

    int mtu() {
        return mtu;
    }

    boolean excludeLan() {
        return excludeLan;
    }

    static DevourMobileUserspaceConfiguration parse(
            DevourMobileProtocolHandoff envelope,
            byte[] payload) {
        if (envelope == null || payload == null || payload.length < 1
                || payload.length > 128 * 1024) {
            return null;
        }
        try {
            Reader reader = new Reader(payload);
            if (envelope.engine()
                    == DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY) {
                return parseXray(envelope, reader);
            }
            if (envelope.engine()
                    == DevourMobileProtocolHandoff.ENGINE_HYSTERIA2) {
                return parseHysteria(envelope, reader);
            }
            return null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static DevourMobileUserspaceConfiguration parseXray(
            DevourMobileProtocolHandoff envelope,
            Reader reader) {
        if (!reader.array(9) || reader.unsigned(1) != 1
                || !reader.endpointMatches(envelope)
                || !reader.uuidBytes() || !reader.nonZeroBytes(32, 32)
                || !reader.hostname() || !reader.bytes(4, 8)
                || !reader.unsignedInRange(1, 6)
                || !reader.unsignedInRange(1, 2)) {
            return null;
        }
        long mtu = reader.unsigned(9000);
        return mtu >= 1280 && reader.complete()
                ? new DevourMobileUserspaceConfiguration((int) mtu, false)
                : null;
    }

    private static DevourMobileUserspaceConfiguration parseHysteria(
            DevourMobileProtocolHandoff envelope,
            Reader reader) {
        if (!reader.array(9) || reader.unsigned(1) != 1
                || !reader.endpointMatches(envelope)
                || !reader.identifier(1, 128)
                || !reader.printableBytes(1, 256)
                || !reader.hostname()) {
            return null;
        }
        long tlsMode = reader.unsigned(2);
        if (tlsMode < 1 || !reader.pinMatchesMode(tlsMode)) {
            return null;
        }
        long mtu = reader.unsigned(9000);
        Boolean excludeLan = reader.bool();
        return mtu >= 1280 && excludeLan != null && reader.complete()
                ? new DevourMobileUserspaceConfiguration(
                        (int) mtu, excludeLan)
                : null;
    }

    private static final class Reader {
        private final byte[] payload;
        private int offset;

        Reader(byte[] payload) {
            this.payload = payload;
        }

        boolean complete() {
            return offset == payload.length;
        }

        boolean array(long expected) {
            return head(4) == expected;
        }

        long unsigned(long maximum) {
            long value = head(0);
            return value >= 0 && value <= maximum ? value : -1;
        }

        boolean unsignedInRange(long minimum, long maximum) {
            long value = unsigned(maximum);
            return value >= minimum;
        }

        boolean bytes(int minimum, int maximum) {
            int length = byteStringLength(minimum, maximum);
            if (length < 0) {
                return false;
            }
            offset += length;
            return true;
        }

        boolean nonZeroBytes(int minimum, int maximum) {
            int length = byteStringLength(minimum, maximum);
            if (length < 0) {
                return false;
            }
            int aggregate = 0;
            for (int index = 0; index < length; ++index) {
                aggregate |= payload[offset + index] & 0xff;
            }
            offset += length;
            return aggregate != 0;
        }

        boolean printableBytes(int minimum, int maximum) {
            int length = byteStringLength(minimum, maximum);
            if (length < 0) {
                return false;
            }
            for (int index = 0; index < length; ++index) {
                int value = payload[offset + index] & 0xff;
                if (value < 0x20 || value > 0x7e) {
                    return false;
                }
            }
            offset += length;
            return true;
        }

        boolean uuidBytes() {
            int length = byteStringLength(16, 16);
            if (length != 16) {
                return false;
            }
            int aggregate = 0;
            for (int index = 0; index < 16; ++index) {
                aggregate |= payload[offset + index] & 0xff;
            }
            int version = (payload[offset + 6] & 0xff) >>> 4;
            boolean valid = aggregate != 0 && version >= 1 && version <= 8
                    && (payload[offset + 8] & 0xc0) == 0x80;
            offset += 16;
            return valid;
        }

        boolean hostname() {
            int length = textLength(3, 253);
            if (length < 0) {
                return false;
            }
            boolean dot = false;
            boolean alphabetic = false;
            boolean labelStarted = false;
            int labelLength = 0;
            int previous = 0;
            for (int index = 0; index < length; ++index) {
                int value = payload[offset + index] & 0xff;
                if (value == '.') {
                    if (!labelStarted || previous == '-' || labelLength > 63) {
                        return false;
                    }
                    dot = true;
                    labelStarted = false;
                    labelLength = 0;
                    previous = value;
                    continue;
                }
                if (!((value >= 'a' && value <= 'z')
                        || (value >= '0' && value <= '9')
                        || (value == '-' && labelStarted))) {
                    return false;
                }
                alphabetic |= value >= 'a' && value <= 'z';
                labelStarted = true;
                previous = value;
                if (++labelLength > 63) {
                    return false;
                }
            }
            offset += length;
            return dot && alphabetic && labelStarted && previous != '-';
        }

        boolean identifier(int minimum, int maximum) {
            int length = textLength(minimum, maximum);
            if (length < 0) {
                return false;
            }
            for (int index = 0; index < length; ++index) {
                int value = payload[offset + index] & 0xff;
                if (!((value >= 'a' && value <= 'z')
                        || (value >= 'A' && value <= 'Z')
                        || (value >= '0' && value <= '9')
                        || value == '_' || value == '-' || value == '.'
                        || value == '@')) {
                    return false;
                }
            }
            offset += length;
            return true;
        }

        boolean endpointMatches(DevourMobileProtocolHandoff envelope) {
            long length = head(4);
            if (length == 2) {
                if (!hostname()) {
                    return false;
                }
                return unsigned(65535) == envelope.endpointPort();
            }
            if (length != 3) {
                return false;
            }
            long family = unsigned(6);
            int byteCount = family == 4 ? 4 : family == 6 ? 16 : 0;
            int valueLength = byteStringLength(byteCount, byteCount);
            if (byteCount == 0 || valueLength != byteCount
                    || family != envelope.endpointFamily()) {
                return false;
            }
            byte[] prepared = envelope.copyEndpointAddress();
            try {
                for (int index = 0; index < byteCount; ++index) {
                    if (payload[offset + index] != prepared[index]) {
                        return false;
                    }
                }
            } finally {
                DevourVpnPreparedStartRegistry.wipe(prepared);
            }
            offset += byteCount;
            return unsigned(65535) == envelope.endpointPort();
        }

        boolean pinMatchesMode(long tlsMode) {
            if (offset >= payload.length) {
                return false;
            }
            if (payload[offset] == (byte) 0xf6) {
                ++offset;
                return tlsMode == 1;
            }
            return tlsMode == 2 && nonZeroBytes(32, 32);
        }

        Boolean bool() {
            if (offset >= payload.length) {
                return null;
            }
            int value = payload[offset++] & 0xff;
            if (value == 0xf4) {
                return Boolean.FALSE;
            }
            return value == 0xf5 ? Boolean.TRUE : null;
        }

        private int byteStringLength(int minimum, int maximum) {
            long length = head(2);
            return length >= minimum && length <= maximum
                    && length <= payload.length - offset
                    ? (int) length : -1;
        }

        private int textLength(int minimum, int maximum) {
            long length = head(3);
            return length >= minimum && length <= maximum
                    && length <= payload.length - offset
                    ? (int) length : -1;
        }

        private long head(int expectedMajor) {
            if (offset >= payload.length) {
                return -1;
            }
            int initial = payload[offset++] & 0xff;
            if ((initial >>> 5) != expectedMajor) {
                return -1;
            }
            int additional = initial & 0x1f;
            if (additional < 24) {
                return additional;
            }
            int width;
            long minimum;
            if (additional == 24) {
                width = 1;
                minimum = 24;
            } else if (additional == 25) {
                width = 2;
                minimum = 256;
            } else if (additional == 26) {
                width = 4;
                minimum = 65536;
            } else {
                return -1;
            }
            if (width > payload.length - offset) {
                return -1;
            }
            long value = 0;
            for (int index = 0; index < width; ++index) {
                value = (value << 8) | (payload[offset++] & 0xffL);
            }
            return value >= minimum ? value : -1;
        }
    }
}
