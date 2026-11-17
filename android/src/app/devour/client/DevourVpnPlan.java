package app.devour.client;

import android.net.Network;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.IntConsumer;

/** Bounded, memory-only signed candidate plan. Every secret array has one owner. */
final class DevourVpnPlan implements AutoCloseable {
    static final int MAX_BYTES = 524288;
    static final int MAX_CANDIDATES = 40;
    final byte[][] handoffs;
    final byte[][] candidateHashes;
    final byte[][] entryDigests;
    final boolean entryMetadataAvailable;
    final Network[] networks;
    final String binding;
    final long manifestVersion;
    int index;

    private DevourVpnPlan(byte[][] handoffs, byte[][] hashes, byte[][] entries, Network[] networks,
            String binding, long manifestVersion, boolean entryMetadataAvailable) {
        this.handoffs = handoffs;
        this.candidateHashes = hashes;
        this.entryDigests = entries;
        this.entryMetadataAvailable = entryMetadataAvailable;
        this.networks = networks;
        this.binding = binding;
        this.manifestVersion = manifestVersion;
    }

    /** UI-only: consume each live route token before it leaves its registry process. */
    static DevourVpnPlan consumeOwned(byte[] bytes) {
        return consumeOwned(bytes, ignored -> { });
    }

    static DevourVpnPlan consumeOwned(byte[] bytes, IntConsumer failure) {
        byte[][] handoffs = null;
        byte[][] hashes = null;
        byte[][] entries = null;
        Network[] networks = null;
        boolean accepted = false;
        try {
            if (bytes == null || bytes.length < 16 || bytes.length > MAX_BYTES)
                return reject(failure, DevourProfileRenewalReason.ENVELOPE_SIZE);
            ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
            byte[] magic = new byte[8];
            buffer.get(magic);
            int count = buffer.getInt();
            boolean version2 = Arrays.equals(magic, "RBPL0002".getBytes(StandardCharsets.US_ASCII));
            if (!version2 && !Arrays.equals(magic, "RBPL0001".getBytes(StandardCharsets.US_ASCII)))
                return reject(failure, DevourProfileRenewalReason.ENVELOPE_MAGIC);
            if (count < 1 || count > MAX_CANDIDATES)
                return reject(failure, DevourProfileRenewalReason.ENVELOPE_COUNT);
            if (buffer.getInt() != 0) return reject(failure, DevourProfileRenewalReason.ENVELOPE_RESERVED);
            handoffs = new byte[count][];
            hashes = new byte[count][];
            entries = new byte[count][32];
            networks = new Network[count];
            for (int index = 0; index < count; index++) {
                if (buffer.remaining() < (version2 ? 84 : 52))
                    return reject(failure, DevourProfileRenewalReason.ENVELOPE_METADATA);
                hashes[index] = new byte[32];
                buffer.get(hashes[index]);
                if (version2) buffer.get(entries[index]);
                int size = buffer.getInt();
                byte[] token = new byte[16];
                buffer.get(token);
                try {
                    if (size < 256 || size > 131360 || size > buffer.remaining())
                        return reject(failure, DevourProfileRenewalReason.ENVELOPE_HANDOFF_SIZE);
                    handoffs[index] = new byte[size];
                    buffer.get(handoffs[index]);
                    networks[index] = DevourAndroidPlatformRuntime.consumePreparedNetwork(token);
                    if (networks[index] == null)
                        return reject(failure, DevourProfileRenewalReason.NETWORK_CAPABILITY);
                } finally {
                    Arrays.fill(token, (byte) 0);
                }
            }
            if (buffer.hasRemaining()) return reject(failure, DevourProfileRenewalReason.ENVELOPE_TRAILING);
            DevourVpnPlan plan = validateOwned(handoffs, hashes, entries, networks, version2, failure);
            accepted = plan != null;
            return plan;
        } catch (RuntimeException rejected) {
            return reject(failure, DevourProfileRenewalReason.ENVELOPE_EXCEPTION);
        } finally {
            DevourVpnPreparedStartRegistry.wipe(bytes);
            if (!accepted) wipe(handoffs);
        }
    }

    /** Service-only: validate every candidate with the existing strict RBPH decoder. */
    static DevourVpnPlan validateOwned(byte[][] handoffs, byte[][] hashes, Network[] networks) {
        return validateOwned(handoffs, hashes,
                handoffs == null ? null : new byte[handoffs.length][32], networks, false, ignored -> { });
    }

    static DevourVpnPlan validateOwned(byte[][] handoffs, byte[][] hashes, byte[][] entries, Network[] networks) {
        return validateOwned(handoffs, hashes, entries, networks, true, ignored -> { });
    }

    static DevourVpnPlan validateOwned(byte[][] handoffs, byte[][] hashes, byte[][] entries,
            Network[] networks, IntConsumer failure) {
        return validateOwned(handoffs, hashes, entries, networks, true, failure);
    }

    private static DevourVpnPlan validateOwned(byte[][] handoffs, byte[][] hashes,
            byte[][] entries, Network[] networks, boolean entryMetadataAvailable, IntConsumer failure) {
        boolean accepted = false;
        try {
            if (handoffs == null || hashes == null || entries == null || networks == null || handoffs.length < 1
                    || handoffs.length > MAX_CANDIDATES || handoffs.length != hashes.length
                    || handoffs.length != entries.length || handoffs.length != networks.length)
                return reject(failure, DevourProfileRenewalReason.PLAN_SHAPE);
            int total = 16;
            DevourMobileProtocolHandoff.Validity first = null;
            for (int index = 0; index < handoffs.length; index++) {
                byte[] bytes = handoffs[index];
                if (bytes == null || bytes.length < 256 || bytes.length > 131360)
                    return reject(failure, DevourProfileRenewalReason.HANDOFF_SIZE);
                if (hashes[index] == null || hashes[index].length != 32
                        || (entryMetadataAvailable && allZero(hashes[index])))
                    return reject(failure, DevourProfileRenewalReason.CANDIDATE_HASH);
                if (entries[index] == null || entries[index].length != 32
                        || (entryMetadataAvailable && allZero(entries[index])))
                    return reject(failure, DevourProfileRenewalReason.ENTRY_DIGEST);
                if (networks[index] == null) return reject(failure, DevourProfileRenewalReason.NETWORK);
                if (entryMetadataAvailable) for (int previous = 0; previous < index; previous++)
                    if (Arrays.equals(hashes[previous], hashes[index]))
                        return reject(failure, DevourProfileRenewalReason.DUPLICATE_CANDIDATE);
                total += (entryMetadataAvailable ? 84 : 52) + bytes.length;
                if (total > MAX_BYTES) return reject(failure, DevourProfileRenewalReason.PLAN_SIZE);
                DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(bytes.clone());
                if (decoded == null) return reject(failure, DevourProfileRenewalReason.HANDOFF_DECODE);
                try {
                    DevourMobileProtocolHandoff.Validity validity = decoded.validity();
                    if (validity == null) return reject(failure, DevourProfileRenewalReason.HANDOFF_VALIDITY);
                    if (first == null) first = validity;
                    else if (!first.profileBinding.equals(validity.profileBinding)
                            || first.manifestVersion != validity.manifestVersion
                            || first.epoch != validity.epoch || !first.bootId.equals(validity.bootId)
                            || first.notBefore != validity.notBefore || first.offlineUntil != validity.offlineUntil
                            || first.continueUntil != validity.continueUntil)
                        return reject(failure, DevourProfileRenewalReason.PLAN_LEASE_MISMATCH);
                } finally {
                    decoded.close();
                }
            }
            accepted = true;
            return new DevourVpnPlan(handoffs, hashes, entries, networks,
                    first.profileBinding, first.manifestVersion, entryMetadataAvailable);
        } catch (RuntimeException rejected) {
            return reject(failure, DevourProfileRenewalReason.PLAN_EXCEPTION);
        } finally {
            if (!accepted) wipe(handoffs);
        }
    }

    private static DevourVpnPlan reject(IntConsumer failure, int reason) {
        if (failure != null) failure.accept(reason);
        return null;
    }

    boolean installCurrent() {
        if (index >= handoffs.length || handoffs[index] == null) return false;
        byte[] bytes = handoffs[index].clone();
        Network network = networks[index];
        byte[] syntheticToken = new byte[16];
        syntheticToken[0] = 1;
        // The real one-use token was consumed and validated in the UI process.
        // Network itself is a framework Parcelable delivered by same-UID Binder.
        return DevourVpnPreparedStartRegistry.installOwned(bytes, syntheticToken, ignored -> network);
    }

    /** Each transport owns its decoded bytes; standby never touches the active registry slot. */
    DevourVpnPreparedStartRegistry.PreparedStart decodeCandidate(int candidateIndex) {
        if (candidateIndex < 0 || candidateIndex >= handoffs.length || handoffs[candidateIndex] == null)
            return null;
        DevourMobileProtocolHandoff decoded = DevourMobileProtocolHandoff.parseOwned(handoffs[candidateIndex].clone());
        if (decoded == null) return null;
        DevourMobileProtocolHandoff.Validity validity = decoded.validity();
        byte[] token = new byte[16];
        token[0] = 1;
        Network network = networks[candidateIndex];
        DevourPreparedPacketSession.PreparedNetworkConsumer consumer = ignored -> network;
        DevourPreparedPacketSession session;
        if (decoded.engine() == DevourMobileProtocolHandoff.ENGINE_WIREGUARD)
            session = DevourPreparedWireGuardSession.prepareDecodedOwned(decoded, token, consumer);
        else if (decoded.engine() == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD)
            session = DevourPreparedAmneziaWireGuardSession.prepareDecodedOwned(decoded, token, consumer);
        else if (decoded.engine() == DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY
                || decoded.engine() == DevourMobileProtocolHandoff.ENGINE_HYSTERIA2)
            session = DevourPreparedUserspaceSession.prepareDecodedOwned(decoded, token, consumer);
        else if (decoded.engine() == DevourMobileProtocolHandoff.ENGINE_OPENVPN)
            session = DevourPreparedOpenVpnSession.prepareDecodedOwned(decoded, token, consumer);
        else { decoded.close(); DevourVpnPreparedStartRegistry.wipe(token); return null; }
        return session == null ? null : new DevourVpnPreparedStartRegistry.PreparedStart(session, validity);
    }

    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) if (value != 0) return false;
        return true;
    }

    @Override
    public void close() {
        wipe(handoffs);
        Arrays.fill(networks, null);
    }

    static void wipe(byte[][] arrays) {
        if (arrays != null) for (byte[] bytes : arrays) DevourVpnPreparedStartRegistry.wipe(bytes);
    }
}
