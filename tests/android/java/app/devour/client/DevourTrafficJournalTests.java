package app.devour.client;

import android.os.SystemClock;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

public final class DevourTrafficJournalTests {
    private static void check(boolean value, String what) {
        if (!value) throw new AssertionError(what);
    }

    private static final class Source implements DevourTrafficJournal.Source {
        final ConcurrentLinkedQueue<byte[]> responses = new ConcurrentLinkedQueue<>();
        final List<Integer> operations = new ArrayList<>();
        boolean fail;
        @Override public boolean select(int engine) { operations.add(engine); return !fail || engine == 0; }
        @Override public byte[] drain() {
            byte[] next = responses.poll();
            return next == null ? new byte[0] : next;
        }
    }

    private static final class Decoder {
        final ByteBuffer data;
        Decoder(byte[] bytes) { data = ByteBuffer.wrap(bytes); }
        long head(int major) {
            int prefix = Byte.toUnsignedInt(data.get());
            check((prefix >> 5) == major, "CBOR type");
            int marker = prefix & 31;
            if (marker < 24) return marker;
            check(marker <= 27, "CBOR width");
            long number = 0;
            for (int n = 0; n < (1 << (marker - 24)); n++) number = (number << 8) | Byte.toUnsignedInt(data.get());
            return number;
        }
        String text() {
            byte[] bytes = new byte[(int) head(3)];
            data.get(bytes);
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private static final class Snapshot {
        boolean enabled;
        long next, generation;
        int count;
        String state, error;
        final List<String[]> fields = new ArrayList<>();
    }

    private static Snapshot snapshot(DevourTrafficJournal journal, long since, int toggle) {
        Decoder d = new Decoder(journal.query(since, toggle));
        Snapshot result = new Snapshot();
        check(d.head(4) == 7 && d.text().equals("traffic_journal_v2"), "v2 envelope");
        int enabled = Byte.toUnsignedInt(d.data.get());
        check(enabled == 0xf4 || enabled == 0xf5, "enabled boolean");
        result.enabled = enabled == 0xf5;
        result.next = d.head(0);
        result.count = (int) d.head(4);
        long sequence = since;
        for (int row = 0; row < result.count; row++) {
            check(d.head(4) == 9, "v2 row fields");
            long current = d.head(0);
            check(current > sequence && current < result.next && d.head(0) > 0, "cursor and timestamp");
            sequence = current;
            String[] fields = new String[7];
            for (int field = 0; field < fields.length; field++) fields[field] = d.text();
            result.fields.add(fields);
        }
        result.state = d.text();
        result.error = d.text();
        result.generation = d.head(0);
        check(result.generation > 0 && !d.data.hasRemaining(), "process generation");
        check(result.enabled == !result.state.equals("off"), "state agrees with enabled bit");
        check(result.error.isEmpty() != result.state.equals("unavailable"), "error agrees with state");
        return result;
    }

    private static byte[] batch(int engine, int count, int localPort) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(buffer)) {
            for (int n = 0; n < count; n++) {
                out.writeByte(engine);
                out.writeLong(System.currentTimeMillis());
                out.writeByte(6);
                boolean xray = engine == 3;
                out.writeByte(xray ? 0 : 4);
                if (!xray) {
                    out.write(new byte[] {(byte) 192,0,2,1,(byte) 192,0,2,10});
                    out.writeShort(localPort + n);
                    out.writeShort(443);
                }
                for (String field : new String[] {"192.0.2.10:443", "example.test", xray ? "u1" : "tunnel", "proxy"}) {
                    out.writeShort(field.length());
                    out.writeBytes(field);
                }
            }
        }
        return buffer.toByteArray();
    }

    private static Snapshot awaitRows(DevourTrafficJournal journal, long minimumNext) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(8);
        do {
            Snapshot result = snapshot(journal, 0, -1);
            if (result.next >= minimumNext) return result;
            Thread.sleep(20);
        } while (System.nanoTime() < deadline);
        throw new AssertionError("journal worker did not drain the fixture");
    }

    private static void statesAndRetention() throws Exception {
        Source source = new Source();
        AtomicInteger lookups = new AtomicInteger();
        DevourTrafficJournal journal = new DevourTrafficJournal(source, (protocol, local, remote) -> {
            check(Thread.currentThread().getName().equals("DevourJournal"), "Android worker");
            check(protocol == 6 && local.getPort() == 43000 && remote.getPort() == 443, "tuple ordering");
            lookups.incrementAndGet();
            return "Приложение";
        });
        try {
            Snapshot off = snapshot(journal, 0, -1);
            check(off.state.equals("off") && off.count == 0 && source.operations.isEmpty(), "off with no native work");
            check(snapshot(journal, 0, 1).state.equals("not-connected"), "enabled idle");
            source.fail = true;
            journal.setEngine(5);
            check(snapshot(journal, 0, 1).state.equals("unavailable"), "active source setup failure");
            source.fail = false;
            journal.setEngine(1);
            check(snapshot(journal, 0, -1).state.equals("recording"), "active mux");
            source.responses.add(batch(1, 1, 43000));
            awaitRows(journal, off.next + 1);
            journal.setEngine(2);
            source.responses.add(batch(2, 1, 43000));
            Snapshot mux = awaitRows(journal, off.next + 2);
            check(lookups.get() == 1 && source.operations.equals(List.of(5, 1)), "mux promotion and tuple cache");
            check(mux.fields.get(0)[6].equals("wireguard") && mux.fields.get(1)[6].equals("amneziawg"), "per-packet engine");
            check(mux.fields.get(1)[5].equals("Приложение"), "UTF-8 label");
            journal.setEngine(3);
            source.responses.add(batch(3, 1, 0));
            Snapshot xray = awaitRows(journal, off.next + 3);
            check(xray.fields.get(2)[6].equals("xray") && xray.fields.get(2)[3].equals("u1"), "legacy producer decisions");
            check(snapshot(journal, xray.next - 2, -1).count == 1, "since cursor");
            journal.setEngine(0);
            Snapshot idle = snapshot(journal, 0, -1);
            check(idle.count == 3 && idle.state.equals("not-connected"), "disconnect stops source and retains recent rows");
            SystemClock.contractOffsetMilliseconds += 15 * 60_000L + 1;
            check(snapshot(journal, 0, -1).count == 0, "monotonic 15 minute expiry");
            Snapshot cleared = snapshot(journal, 0, 0);
            check(cleared.count == 0 && cleared.generation == off.generation && cleared.next == xray.next, "stable process cursor");
            DevourTrafficJournal replacement = new DevourTrafficJournal(new Source(), (protocol, local, remote) -> "");
            Snapshot recreated = snapshot(replacement, 0, -1);
            check(recreated.generation == off.generation && recreated.next == xray.next
                    && recreated.count == 0, "service recreation keeps the process cursor");
        } finally {
            journal.disable();
            SystemClock.contractOffsetMilliseconds = 0;
        }
    }

    private static void responseBoundsAndFailure() throws Exception {
        Source source = new Source();
        DevourTrafficJournal journal = new DevourTrafficJournal(source, (protocol, local, remote) -> "");
        try {
            journal.setEngine(3);
            Snapshot first = snapshot(journal, 0, 1);
            for (int n = 0; n < 40; n++) source.responses.add(batch(3, 128, 0));
            Snapshot full = awaitRows(journal, first.next + 5120);
            check(full.count == 1000 && full.next == first.next + 5120, "response size");
            check(snapshot(journal, full.next - 2, -1).count == 1, "newest entry");
            check(snapshot(journal, full.next - 500, -1).count == 499, "short page");
            long end = full.next - 5001;
            check(snapshot(journal, end, -1).count == 1000, "oldest retained page");
            Decoder firstRow = new Decoder(journal.query(0, -1));
            firstRow.head(4); firstRow.text(); firstRow.data.get(); firstRow.head(0); firstRow.head(4); firstRow.head(4);
            check(firstRow.head(0) == end + 1, "5000 retained rows");
            source.responses.add(new byte[] {5, 4, 3});
            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(2);
            while (!snapshot(journal, full.next, -1).state.equals("unavailable")) {
                check(System.nanoTime() < deadline, "malformed native response surfaced as unavailable");
                Thread.sleep(20);
            }
        } finally { journal.disable(); }
    }

    private static void disableDuringAttribution() throws Exception {
        Source source = new Source();
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch released = new CountDownLatch(1);
        DevourTrafficJournal journal = new DevourTrafficJournal(source, (protocol, local, remote) -> {
            entered.countDown();
            try { released.await(2, TimeUnit.SECONDS); }
            catch (InterruptedException expected) { Thread.currentThread().interrupt(); }
            return "retired";
        });
        try {
            journal.setEngine(4);
            long before = snapshot(journal, 0, 1).next;
            source.responses.add(batch(4, 1, 1));
            check(entered.await(2, TimeUnit.SECONDS), "worker entered locator");
            Snapshot disabled = snapshot(journal, 0, 0);
            released.countDown();
            Snapshot restarted = snapshot(journal, 0, 1);
            check(disabled.count == 0 && restarted.next == before && restarted.count == 0, "enable after clear");
            Thread.sleep(100);
            check(snapshot(journal, 0, -1).count == 0, "stale resolution discarded");
        } finally { released.countDown(); journal.disable(); }
    }

    public static void main(String[] args) throws Exception {
        statesAndRetention();
        responseBoundsAndFailure();
        disableDuringAttribution();
        System.out.println("PASS traffic journal v2, state transitions, bounded retention and disable during attribution");
    }
}
