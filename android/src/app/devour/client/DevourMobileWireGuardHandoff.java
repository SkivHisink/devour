package app.devour.client;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Strict, mutable-buffer-backed RBMH0001 parser for the future single-owner
 * Android packet engine. It never creates a wg-quick/userspace string or a
 * Java String containing key material. The caller transfers ownership of the
 * supplied array and must close the decoded object after native activation.
 */
final class DevourMobileWireGuardHandoff implements AutoCloseable {
    private static final byte[] MAGIC =
            "RBMH0001".getBytes(StandardCharsets.US_ASCII);
    private static final int HEADER_SIZE = 138;
    private static final int PREFIX_SIZE = 18;
    private static final int ADDRESS_SIZE = 17;
    private static final int MAXIMUM_SIZE = 926;
    private static final int PRIVATE_KEY_OFFSET = 26;
    private static final int PUBLIC_KEY_OFFSET = 58;
    private static final int PRESHARED_KEY_OFFSET = 90;
    private static final int ENDPOINT_ADDRESS_OFFSET = 122;
    private static final int KEY_SIZE = 32;
    private static final int PRESHARED_KEY_FLAG = 1;

    private byte[] payload;
    private final int configurationVersion;
    private final int listenPort;
    private final int mtu;
    private final int endpointPort;
    private final int keepaliveSeconds;
    private final boolean hasPresharedKey;
    private final Address endpointAddress;
    private final List<Prefix> interfaceAddresses;
    private final List<Address> dnsServers;
    private final List<Prefix> allowedNetworks;

    private DevourMobileWireGuardHandoff(
            byte[] payload,
            int configurationVersion,
            int listenPort,
            int mtu,
            int endpointPort,
            int keepaliveSeconds,
            boolean hasPresharedKey,
            Address endpointAddress,
            List<Prefix> interfaceAddresses,
            List<Address> dnsServers,
            List<Prefix> allowedNetworks) {
        this.payload = payload;
        this.configurationVersion = configurationVersion;
        this.listenPort = listenPort;
        this.mtu = mtu;
        this.endpointPort = endpointPort;
        this.keepaliveSeconds = keepaliveSeconds;
        this.hasPresharedKey = hasPresharedKey;
        this.endpointAddress = endpointAddress;
        this.interfaceAddresses = Collections.unmodifiableList(
                interfaceAddresses);
        this.dnsServers = Collections.unmodifiableList(dnsServers);
        this.allowedNetworks = Collections.unmodifiableList(allowedNetworks);
    }

    static DevourMobileWireGuardHandoff parseOwned(byte[] ownedPayload) {
        boolean accepted = false;
        try {
            if (ownedPayload == null || ownedPayload.length < HEADER_SIZE
                    || ownedPayload.length > MAXIMUM_SIZE
                    || !matchesMagic(ownedPayload)
                    || readUnsignedShort(ownedPayload, 8)
                    != ownedPayload.length) {
                return null;
            }

            int version = ownedPayload[10] & 0xff;
            int flags = ownedPayload[11] & 0xff;
            int addressCount = ownedPayload[20] & 0xff;
            int dnsCount = ownedPayload[21] & 0xff;
            int allowedCount = ownedPayload[22] & 0xff;
            if ((version != 1 && version != 2)
                    || (flags & ~PRESHARED_KEY_FLAG) != 0
                    || ownedPayload[24] != 0 || ownedPayload[25] != 0
                    || addressCount < 1 || addressCount > 8
                    || dnsCount < 1 || dnsCount > 4
                    || allowedCount < 1 || allowedCount > 32) {
                return null;
            }
            int expectedSize = HEADER_SIZE
                    + addressCount * PREFIX_SIZE
                    + dnsCount * ADDRESS_SIZE
                    + allowedCount * PREFIX_SIZE;
            if (ownedPayload.length != expectedSize) {
                return null;
            }

            boolean hasPresharedKey =
                    (flags & PRESHARED_KEY_FLAG) != 0;
            if (isAllZero(ownedPayload, PRIVATE_KEY_OFFSET, KEY_SIZE)
                    || isAllZero(ownedPayload, PUBLIC_KEY_OFFSET, KEY_SIZE)
                    || (hasPresharedKey
                        ? isAllZero(
                                ownedPayload,
                                PRESHARED_KEY_OFFSET,
                                KEY_SIZE)
                        : !isAllZero(
                                ownedPayload,
                                PRESHARED_KEY_OFFSET,
                                KEY_SIZE))) {
                return null;
            }

            int listenPort = readUnsignedShort(ownedPayload, 12);
            int mtu = readUnsignedShort(ownedPayload, 14);
            int endpointPort = readUnsignedShort(ownedPayload, 16);
            int keepalive = readUnsignedShort(ownedPayload, 18);
            Address endpoint = readAddress(
                    ownedPayload[23] & 0xff,
                    ownedPayload,
                    ENDPOINT_ADDRESS_OFFSET);
            if (mtu < 1280 || mtu > 9000 || endpointPort == 0
                    || endpoint == null || !endpoint.validEndpoint()) {
                return null;
            }

            int offset = HEADER_SIZE;
            ArrayList<Prefix> interfaceAddresses = new ArrayList<>();
            for (int index = 0; index < addressCount; ++index) {
                Prefix prefix = readPrefix(ownedPayload, offset);
                if (prefix == null || !prefix.address.validUnicast()) {
                    return null;
                }
                interfaceAddresses.add(prefix);
                offset += PREFIX_SIZE;
            }

            ArrayList<Address> dnsServers = new ArrayList<>();
            for (int index = 0; index < dnsCount; ++index) {
                int family = ownedPayload[offset] & 0xff;
                Address address = readAddress(
                        family,
                        ownedPayload,
                        offset + 1);
                if (address == null || !address.validUnicast()) {
                    return null;
                }
                dnsServers.add(address);
                offset += ADDRESS_SIZE;
            }

            ArrayList<Prefix> allowedNetworks = new ArrayList<>();
            boolean ipv4Default = false;
            boolean ipv6Default = false;
            for (int index = 0; index < allowedCount; ++index) {
                Prefix prefix = readPrefix(ownedPayload, offset);
                if (prefix == null || !prefix.validAllowedNetwork()) {
                    return null;
                }
                allowedNetworks.add(prefix);
                ipv4Default |= prefix.prefixLength == 0
                        && prefix.address.family == 4;
                ipv6Default |= prefix.prefixLength == 0
                        && prefix.address.family == 6;
                offset += PREFIX_SIZE;
            }
            if (offset != ownedPayload.length || !ipv4Default || !ipv6Default
                    || !allUnique(interfaceAddresses)
                    || !allUnique(dnsServers)
                    || !allUnique(allowedNetworks)) {
                return null;
            }

            DevourMobileWireGuardHandoff decoded =
                    new DevourMobileWireGuardHandoff(
                            ownedPayload,
                            version,
                            listenPort,
                            mtu,
                            endpointPort,
                            keepalive,
                            hasPresharedKey,
                            endpoint,
                            interfaceAddresses,
                            dnsServers,
                            allowedNetworks);
            accepted = true;
            return decoded;
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (!accepted && ownedPayload != null) {
                Arrays.fill(ownedPayload, (byte) 0);
            }
        }
    }

    int configurationVersion() {
        return configurationVersion;
    }

    int listenPort() {
        return listenPort;
    }

    int mtu() {
        return mtu;
    }

    int endpointPort() {
        return endpointPort;
    }

    int keepaliveSeconds() {
        return keepaliveSeconds;
    }

    boolean hasPresharedKey() {
        return hasPresharedKey;
    }

    Address endpointAddress() {
        return endpointAddress;
    }

    List<Prefix> interfaceAddresses() {
        return interfaceAddresses;
    }

    List<Address> dnsServers() {
        return dnsServers;
    }

    List<Prefix> allowedNetworks() {
        return allowedNetworks;
    }

    byte[] secretPayloadForNativeEngine() {
        if (payload == null) {
            throw new IllegalStateException("handoff is closed");
        }
        return payload;
    }

    @Override
    public void close() {
        if (payload != null) {
            Arrays.fill(payload, (byte) 0);
            payload = null;
        }
    }

    private static Prefix readPrefix(byte[] payload, int offset) {
        if (offset < 0 || payload.length - offset < PREFIX_SIZE) {
            return null;
        }
        int family = payload[offset] & 0xff;
        int prefixLength = payload[offset + 1] & 0xff;
        Address address = readAddress(family, payload, offset + 2);
        int maximumPrefix = family == 4 ? 32 : family == 6 ? 128 : -1;
        return address != null && prefixLength <= maximumPrefix
                ? new Prefix(address, prefixLength)
                : null;
    }

    private static Address readAddress(
            int family,
            byte[] payload,
            int offset) {
        if ((family != 4 && family != 6) || offset < 0
                || payload.length - offset < 16) {
            return null;
        }
        byte[] bytes = Arrays.copyOfRange(payload, offset, offset + 16);
        if (family == 4 && !isAllZero(bytes, 4, 12)) {
            return null;
        }
        return new Address(family, bytes);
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

    private static boolean isAllZero(
            byte[] bytes,
            int offset,
            int length) {
        for (int index = offset; index < offset + length; ++index) {
            if (bytes[index] != 0) {
                return false;
            }
        }
        return true;
    }

    private static <T> boolean allUnique(List<T> values) {
        for (int left = 0; left < values.size(); ++left) {
            for (int right = left + 1; right < values.size(); ++right) {
                if (values.get(left).equals(values.get(right))) {
                    return false;
                }
            }
        }
        return true;
    }

    static final class Address {
        private final int family;
        private final byte[] bytes;

        private Address(int family, byte[] bytes) {
            this.family = family;
            this.bytes = bytes;
        }

        int family() {
            return family;
        }

        byte[] copyBytes() {
            return bytes.clone();
        }

        byte[] copyInetAddressBytes() {
            return Arrays.copyOf(bytes, family == 4 ? 4 : 16);
        }

        private boolean validUnicast() {
            int count = family == 4 ? 4 : 16;
            if (isAllZero(bytes, 0, count)) {
                return false;
            }
            if (family == 4) {
                int first = bytes[0] & 0xff;
                return first != 127 && first < 224;
            }
            boolean loopback = isAllZero(bytes, 0, 15)
                    && bytes[15] == 1;
            return !loopback && (bytes[0] & 0xff) != 0xff;
        }

        private boolean validEndpoint() {
            if (!validUnicast()) {
                return false;
            }
            if (family == 4) {
                return !((bytes[0] & 0xff) == 169
                        && (bytes[1] & 0xff) == 254);
            }
            boolean linkLocal = (bytes[0] & 0xff) == 0xfe
                    && (bytes[1] & 0xc0) == 0x80;
            boolean ipv4Mapped = isAllZero(bytes, 0, 10)
                    && (bytes[10] & 0xff) == 0xff
                    && (bytes[11] & 0xff) == 0xff;
            return !linkLocal && !ipv4Mapped;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Address
                    && family == ((Address) other).family
                    && Arrays.equals(bytes, ((Address) other).bytes);
        }

        @Override
        public int hashCode() {
            return 31 * family + Arrays.hashCode(bytes);
        }
    }

    static final class Prefix {
        private final Address address;
        private final int prefixLength;

        private Prefix(Address address, int prefixLength) {
            this.address = address;
            this.prefixLength = prefixLength;
        }

        Address address() {
            return address;
        }

        int prefixLength() {
            return prefixLength;
        }

        private boolean validAllowedNetwork() {
            if (!canonicalNetwork()) {
                return false;
            }
            if (prefixLength == 0) {
                return true;
            }
            if (address.family == 4) {
                int first = address.bytes[0] & 0xff;
                return first != 127 && first < 224;
            }
            return (address.bytes[0] & 0xff) != 0xff;
        }

        private boolean canonicalNetwork() {
            int count = address.family == 4 ? 4 : 16;
            int fullBytes = prefixLength / 8;
            int remainingBits = prefixLength % 8;
            if (remainingBits != 0) {
                int hostMask = (1 << (8 - remainingBits)) - 1;
                if (((address.bytes[fullBytes] & 0xff) & hostMask) != 0) {
                    return false;
                }
            }
            int firstHostByte = fullBytes
                    + (remainingBits == 0 ? 0 : 1);
            return isAllZero(
                    address.bytes,
                    firstHostByte,
                    count - firstHostByte);
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Prefix
                    && prefixLength == ((Prefix) other).prefixLength
                    && address.equals(((Prefix) other).address);
        }

        @Override
        public int hashCode() {
            return 31 * address.hashCode() + prefixLength;
        }
    }
}
