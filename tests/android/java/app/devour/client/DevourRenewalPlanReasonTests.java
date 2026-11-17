package app.devour.client;

import android.content.Context;
import android.net.Network;
import android.os.Binder;
import android.os.IBinder;
import android.os.Parcel;

import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.function.Consumer;

/** Executes the real bounded plan decoder and private renewal serialization on the host. */
public final class DevourRenewalPlanReasonTests {
    private static int passed;

    private DevourRenewalPlanReasonTests() { }

    public static void main(String[] args) throws Exception {
        validPlanHasNoFailureAndWipesOnClose();
        planFailure(DevourProfileRenewalReason.PLAN_SHAPE, value -> value.hashes = new byte[0][]);
        planFailure(DevourProfileRenewalReason.HANDOFF_SIZE, value -> value.handoffs[0] = new byte[255]);
        planFailure(DevourProfileRenewalReason.CANDIDATE_HASH, value -> value.hashes[0] = new byte[32]);
        planFailure(DevourProfileRenewalReason.ENTRY_DIGEST, value -> value.entries[0] = new byte[31]);
        planFailure(DevourProfileRenewalReason.NETWORK, value -> value.networks[0] = null);
        planFailure(DevourProfileRenewalReason.DUPLICATE_CANDIDATE, value -> value.add(signed(), value.hashes[0].clone()));
        oversizedPlanIsRejectedBeforeItsLastPayloadIsDecoded();
        planFailure(DevourProfileRenewalReason.HANDOFF_DECODE, value -> value.handoffs[0][0] = 0);
        planFailure(DevourProfileRenewalReason.HANDOFF_VALIDITY,
                value -> value.handoffs[0] = DevourProtocolHandoffTestFixture.wrapOpenVpn());
        planFailure(DevourProfileRenewalReason.PLAN_LEASE_MISMATCH, value -> {
            byte[] other = signed();
            little(other).putLong(240, 8L);
            value.add(other, digest(3));
        });

        envelopeFailure(DevourProfileRenewalReason.ENVELOPE_SIZE, new byte[]{1, 2, 3});
        byte[] malformed = header(1, 0);
        malformed[0] = 0;
        envelopeFailure(DevourProfileRenewalReason.ENVELOPE_MAGIC, malformed);
        envelopeFailure(DevourProfileRenewalReason.ENVELOPE_COUNT, header(0, 0));
        envelopeFailure(DevourProfileRenewalReason.ENVELOPE_RESERVED, header(1, 1));
        envelopeFailure(DevourProfileRenewalReason.ENVELOPE_METADATA, header(1, 0));
        malformed = Arrays.copyOf(header(1, 0), 100);
        little(malformed).putInt(80, 255);
        envelopeFailure(DevourProfileRenewalReason.ENVELOPE_HANDOFF_SIZE, malformed);
        DevourAndroidPlatformRuntime.networkForContract = null;
        envelopeFailure(DevourProfileRenewalReason.NETWORK_CAPABILITY, envelope(signed(), digest(1), false));
        DevourAndroidPlatformRuntime.networkForContract = new Network();
        envelopeFailure(DevourProfileRenewalReason.ENVELOPE_TRAILING, envelope(signed(), digest(1), true));
        envelopeFailure(DevourProfileRenewalReason.CANDIDATE_HASH, envelope(signed(), new byte[32], false));

        ipcPreservesFailure(DevourProfileRenewalReason.NO_HANDOFF, null);
        malformed = header(1, 0);
        malformed[0] = 0;
        ipcPreservesFailure(DevourProfileRenewalReason.ENVELOPE_MAGIC, malformed);
        ipcPreservesFailure(DevourProfileRenewalReason.CANDIDATE_HASH, envelope(signed(), new byte[32], false));
        workerReasonsCannotClaimAServiceFailure();
        DevourAndroidPlatformRuntime.networkForContract = null;
        System.out.println("INFO reason 50 and 59 exception fallbacks are not injected: all ordinary malformed input is bounded before access; host network consumer has no exception hook");
        System.out.println(passed + "/" + passed + " Java renewal plan/reason contract tests passed");
    }

    private static final class Input {
        byte[][] handoffs = {signed()};
        byte[][] hashes = {digest(1)};
        byte[][] entries = {digest(2)};
        Network[] networks = {new Network()};

        void add(byte[] bytes, byte[] hash) {
            int count = handoffs.length;
            handoffs = Arrays.copyOf(handoffs, count + 1);
            hashes = Arrays.copyOf(hashes, count + 1);
            entries = Arrays.copyOf(entries, count + 1);
            networks = Arrays.copyOf(networks, count + 1);
            handoffs[count] = bytes;
            hashes[count] = hash;
            entries[count] = digest(count + 10);
            networks[count] = new Network();
        }
    }

    private static void validPlanHasNoFailureAndWipesOnClose() {
        Input input = new Input();
        int[] reason = {-1};
        DevourVpnPlan plan = DevourVpnPlan.validateOwned(input.handoffs, input.hashes,
                input.entries, input.networks, value -> reason[0] = value);
        expect(plan != null && reason[0] == -1, "valid plan emitted a rejection reason");
        plan.close();
        expect(wiped(input.handoffs), "closing the valid plan retained its owned bytes");
        passed++;
    }

    private static void planFailure(int expected, Consumer<Input> mutation) {
        Input input = new Input();
        mutation.accept(input);
        int[] reason = {-1};
        DevourVpnPlan plan = DevourVpnPlan.validateOwned(input.handoffs, input.hashes,
                input.entries, input.networks, value -> reason[0] = value);
        expect(plan == null && reason[0] == expected, "plan reason " + expected + " became " + reason[0]);
        expect(wiped(input.handoffs), "plan reason " + expected + " retained owned handoffs");
        passed++;
    }

    private static void oversizedPlanIsRejectedBeforeItsLastPayloadIsDecoded() {
        planFailure(DevourProfileRenewalReason.PLAN_SIZE, input -> {
            // RBPH typed payloads are deliberately opaque at this boundary.
            // These framed stress payloads are never submitted to an engine.
            byte[] large = Arrays.copyOf(signed(), 131000);
            little(large).putInt(8, large.length).putInt(36, large.length - 256 - (large[15] & 0xff));
            Arrays.fill(input.handoffs[0], (byte) 0);
            input.handoffs[0] = large;
            for (int index = 1; index < 5; index++) input.add(large.clone(), digest(index + 20));
        });
    }

    private static void envelopeFailure(int expected, byte[] bytes) {
        int[] reason = {-1};
        DevourVpnPlan plan = DevourVpnPlan.consumeOwned(bytes, value -> reason[0] = value);
        expect(plan == null && reason[0] == expected, "envelope reason " + expected + " became " + reason[0]);
        expect(allZero(bytes), "envelope reason " + expected + " retained its caller bytes");
        passed++;
    }

    private static void ipcPreservesFailure(int expectedReason, byte[] envelope) throws Exception {
        Field remote = DevourVpnIpc.class.getDeclaredField("remote");
        remote.setAccessible(true);
        Object previous = remote.get(null);
        int[] calls = {0};
        byte[] expected = new byte[DevourVpnIpc.RENEWAL_CONTEXT_BYTES];
        Arrays.fill(expected, (byte) 7);
        IBinder receiver = new Binder() {
            @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags) {
                calls[0]++;
                expect(code == 10, "renewal failure used an incompatible transaction");
                data.enforceInterface("app.devour.client.PrivateVpn.v1");
                expect(data.readInt() == expected.length, "renewal context bound changed");
                byte[] copied = data.createByteArray();
                try { expect(Arrays.equals(copied, expected), "renewal failure lost its exact context"); }
                finally { Arrays.fill(copied, (byte) 0); }
                expect(data.readInt() == expectedReason, "worker rejection reason was lost across Binder");
                expect(data.readInt() == 0 && data.dataAvail() == 0, "failed preparation sent a plan");
                reply.writeNoException();
                reply.writeByteArray(new byte[]{0});
                return true;
            }
        };
        try {
            remote.set(null, receiver);
            expect(!DevourVpnIpc.completeRenewal(new Context(), expected, envelope) && calls[0] == 1,
                    "failed preparation was accepted or not delivered");
            expect(envelope == null || allZero(envelope), "IPC retained the rejected envelope");
        } finally {
            remote.set(null, previous);
            Arrays.fill(expected, (byte) 0);
        }
        passed++;
    }

    private static void workerReasonsCannotClaimAServiceFailure() {
        for (int reason = -1; reason <= 61; reason++) {
            boolean allowed = reason == 1 || (reason >= 40 && reason <= 59);
            expect(DevourProfileRenewalReason.workerFailure(reason) == (allowed ? reason : 1),
                    "worker claimed service-only reason " + reason);
        }
        passed++;
    }

    private static byte[] signed() {
        return DevourProtocolHandoffTestFixture.withValidity(DevourProtocolHandoffTestFixture.wrapXrayReality());
    }

    private static byte[] header(int count, int reserved) {
        return ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
                .put("RBPL0002".getBytes(StandardCharsets.US_ASCII)).putInt(count).putInt(reserved).array();
    }

    private static byte[] envelope(byte[] handoff, byte[] hash, boolean trailing) {
        byte[] result = new byte[16 + 84 + handoff.length + (trailing ? 1 : 0)];
        ByteBuffer buffer = little(result);
        buffer.put(header(1, 0)).put(hash).put(digest(2)).putInt(handoff.length).put(new byte[16]).put(handoff);
        Arrays.fill(handoff, (byte) 0);
        return result;
    }

    private static byte[] digest(int value) {
        byte[] result = new byte[32];
        Arrays.fill(result, (byte) value);
        return result;
    }

    private static ByteBuffer little(byte[] bytes) { return ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN); }
    private static boolean wiped(byte[][] arrays) {
        for (byte[] bytes : arrays) if (bytes != null && !allZero(bytes)) return false;
        return true;
    }
    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) if (value != 0) return false;
        return true;
    }
    private static void expect(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
