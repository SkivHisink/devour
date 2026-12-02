package app.devour.client;

import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.os.Build;
import android.os.SystemClock;

import java.io.ByteArrayOutputStream;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/** VPN-process owner of the switch, attribution worker and v2 journal. */
final class DevourTrafficJournal {
    private static final int MAX_ROWS = 5000;
    private static final int MAX_RESPONSE = 1000;
    private static final int MAX_BATCH = 128;
    private static final int MAX_APPS = 512;
    private static final int MAX_FIELD = 260;
    private static final long RETENTION_MS = 15 * 60_000L;
    private static final long APP_TTL_MS = 30_000L;
    private static final long LOOKUP_INTERVAL_MS = 63L;
    private static final String[] ENGINES = {"", "wireguard", "amneziawg", "xray", "hysteria2", "openvpn"};

    private static final class Generation {
        static final long VALUE = Math.max(1, new SecureRandom().nextLong() & Long.MAX_VALUE);
        static final AtomicLong SEQUENCE = new AtomicLong();
    }

    interface Source {
        boolean select(int engine);
        byte[] drain();
    }

    interface Resolver {
        String app(int protocol, InetSocketAddress local, InetSocketAddress remote);
    }

    private static final Source JNI = new Source() {
        @Override public boolean select(int engine) {
            return DevourUserspaceNativeBridge.isLoaded() && nativeSelect(engine);
        }
        @Override public byte[] drain() { return nativeDrain(); }
    };

    private final Source source;
    private final Resolver resolver;
    private final ArrayDeque<Row> rows = new ArrayDeque<>();
    private final LinkedHashMap<Tuple, App> apps = new LinkedHashMap<>(16, 0.75f, true);
    private ScheduledExecutorService worker;
    private boolean enabled;
    private boolean selected;
    private int engine;
    private String error = "";
    private long revision;
    private long nextLookup;
    private long nextPrune;

    DevourTrafficJournal(Context context) { this(JNI, (protocol, local, remote) -> resolve(context, protocol, local, remote)); }

    DevourTrafficJournal(Source source, Resolver resolver) {
        this.source = source;
        this.resolver = resolver;
    }

    synchronized void setEngine(int next) {
        if (engine == next) return;
        int prior = engine;
        engine = next;
        // Both mux ports carry their own native engine tag across promotion.
        if (selected && mux(prior) && mux(next)) return;
        resetSource();
    }

    private static boolean mux(int engine) {
        return engine == DevourMobileProtocolHandoff.ENGINE_WIREGUARD
                || engine == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD;
    }

    private void resetSource() {
        ++revision;
        apps.clear();
        if (selected) select(0);
        selected = false;
        error = "";
        if (enabled && engine != 0) {
            selected = select(engine);
            if (!selected) error = "Android journal source unavailable";
        }
    }

    private boolean select(int next) {
        try { return source.select(next); }
        catch (LinkageError | RuntimeException unavailable) { return false; }
    }

    synchronized void disable() {
        if (!enabled) return;
        enabled = false;
        resetSource();
        worker.shutdownNow();
        worker = null;
        rows.clear();
    }

    synchronized byte[] query(long since, int toggle) {
        if (toggle == 0) disable();
        if (toggle == 1 && !enabled) {
            enabled = true;
            resetSource();
            worker = Executors.newSingleThreadScheduledExecutor(task -> {
                Thread thread = new Thread(task, "DevourJournal");
                thread.setDaemon(true);
                return thread;
            });
            ScheduledExecutorService owner = worker;
            owner.scheduleWithFixedDelay(() -> collect(owner), 0, 50, TimeUnit.MILLISECONDS);
        }
        long now = SystemClock.elapsedRealtime();
        List<Row> response = new ArrayList<>();
        for (Row row : rows) {
            if (row.sequence > since && row.expires > now) response.add(row);
            if (response.size() == MAX_RESPONSE) break;
        }
        String state = !enabled ? "off" : engine == 0 ? "not-connected" : selected ? "recording" : "unavailable";
        Cbor cbor = new Cbor();
        cbor.head(4, 7);
        cbor.text("traffic_journal_v2");
        cbor.write(enabled ? 0xf5 : 0xf4);
        cbor.head(0, Generation.SEQUENCE.get() + 1);
        cbor.head(4, response.size());
        for (Row row : response) row.encode(cbor);
        cbor.text(state);
        cbor.text(error);
        cbor.head(0, Generation.VALUE);
        return cbor.toByteArray();
    }

    private void collect(ScheduledExecutorService owner) {
        final long version;
        final byte[] data;
        synchronized (this) {
            if (worker != owner) return;
            long now = SystemClock.elapsedRealtime();
            if (now >= nextPrune) {
                nextPrune = now + 1000;
                rows.removeIf(row -> row.expires <= now);
                apps.values().removeIf(app -> app.expires <= now);
            }
            if (!selected) return;
            version = revision;
            try {
                data = source.drain();
                if (data == null) throw new IllegalStateException();
            } catch (LinkageError | RuntimeException failed) {
                sourceFailed();
                return;
            }
        }
        try {
            ByteBuffer input = ByteBuffer.wrap(data);
            for (int count = 0; input.hasRemaining(); count++) {
                if (count >= MAX_BATCH) throw new IllegalArgumentException();
                Row row = new Row(input);
                synchronized (this) { if (version != revision) return; }
                String name = row.tuple == null ? "" : app(version, row.tuple);
                row.tuple = null;
                synchronized (this) {
                    if (version != revision) return;
                    long remaining = RETENTION_MS - Math.max(0, System.currentTimeMillis() - row.millis);
                    if (remaining <= 0) continue;
                    row.app = name;
                    row.sequence = Generation.SEQUENCE.incrementAndGet();
                    row.expires = SystemClock.elapsedRealtime() + remaining;
                    if (rows.size() == MAX_ROWS) rows.removeFirst();
                    rows.addLast(row);
                }
            }
        } catch (RuntimeException malformed) {
            synchronized (this) { if (version == revision) sourceFailed(); }
        } finally {
            java.util.Arrays.fill(data, (byte) 0);
        }
    }

    private void sourceFailed() {
        select(0);
        selected = false;
        error = "Android journal source stopped";
        ++revision;
        apps.clear();
    }

    private String app(long version, Tuple tuple) {
        long now = SystemClock.elapsedRealtime();
        synchronized (this) {
            if (version != revision) return "";
            App cached = apps.get(tuple);
            if (cached != null && now < cached.expires) return cached.name;
            if (now < nextLookup) return "";
            nextLookup = now + LOOKUP_INTERVAL_MS;
        }
        String name = resolver.app(tuple.protocol, tuple.local, tuple.remote);
        synchronized (this) {
            if (version != revision) return "";
            apps.put(tuple, new App(name, now + APP_TTL_MS));
            if (apps.size() > MAX_APPS) apps.remove(apps.keySet().iterator().next());
        }
        return name;
    }

    private static String resolve(Context context, int protocol, InetSocketAddress local, InetSocketAddress remote) {
        if (Build.VERSION.SDK_INT < 29) return "";
        try {
            ConnectivityManager connectivity = context.getSystemService(ConnectivityManager.class);
            if (connectivity == null) return "";
            int uid = connectivity.getConnectionOwnerUid(protocol, local, remote);
            if (uid < 0) return "";
            PackageManager packages = context.getPackageManager();
            String[] names = packages.getPackagesForUid(uid);
            if (names == null || names.length != 1) return "";
            String name = names[0];
            try {
                String label = packages.getApplicationLabel(packages.getApplicationInfo(name, 0)).toString();
                if (safeLabel(label)) return label;
            } catch (PackageManager.NameNotFoundException | RuntimeException unavailable) {
                // Use the visible package name if its label cannot be loaded.
            }
            return safeLabel(name) ? name : "";
        } catch (RuntimeException unknown) {
            return "";
        }
    }

    private static boolean safeLabel(String name) {
        return name != null && !name.isEmpty() && name.length() <= MAX_FIELD
                && name.getBytes(StandardCharsets.UTF_8).length <= MAX_FIELD
                && name.codePoints().noneMatch(c -> c == '<' || c == '&' || Character.isISOControl(c)
                        || c >= 0xd800 && c <= 0xdfff || c >= 0x202a && c <= 0x202e || c >= 0x2066 && c <= 0x2069);
    }

    private static final class App {
        final String name;
        final long expires;
        App(String name, long expires) { this.name = name; this.expires = expires; }
    }

    private static final class Tuple {
        final int protocol;
        final InetSocketAddress local, remote;
        Tuple(int protocol, InetAddress local, InetAddress remote, int localPort, int remotePort) {
            this.protocol = protocol;
            this.local = new InetSocketAddress(local, localPort);
            this.remote = new InetSocketAddress(remote, remotePort);
        }
        @Override public int hashCode() { return 31 * (31 * protocol + local.hashCode()) + remote.hashCode(); }
        @Override public boolean equals(Object other) {
            if (!(other instanceof Tuple)) return false;
            Tuple tuple = (Tuple) other;
            return protocol == tuple.protocol && local.equals(tuple.local) && remote.equals(tuple.remote);
        }
    }

    private static final class Row {
        final long millis;
        final int engine, protocol;
        Tuple tuple;
        final String destination, domain, rule, outbound;
        String app;
        long sequence, expires;

        Row(ByteBuffer input) {
            engine = Byte.toUnsignedInt(input.get());
            millis = input.getLong();
            protocol = Byte.toUnsignedInt(input.get());
            int width = Byte.toUnsignedInt(input.get());
            if (engine < 1 || engine >= ENGINES.length || millis <= 0 || (protocol != 6 && protocol != 17))
                throw new IllegalArgumentException();
            if (width == 0 && engine == DevourMobileProtocolHandoff.ENGINE_XRAY_REALITY) {
                tuple = null;
            } else {
                if (width != 4 && width != 16) throw new IllegalArgumentException();
                tuple = new Tuple(protocol, address(input, width), address(input, width),
                        Short.toUnsignedInt(input.getShort()), Short.toUnsignedInt(input.getShort()));
            }
            destination = text(input);
            domain = text(input);
            rule = text(input);
            outbound = text(input);
        }

        private static InetAddress address(ByteBuffer input, int width) {
            byte[] bytes = new byte[width];
            input.get(bytes);
            try { return width == 16 ? Inet6Address.getByAddress(null, bytes, -1) : InetAddress.getByAddress(bytes); }
            catch (UnknownHostException malformed) { throw new IllegalArgumentException(malformed); }
        }

        private static String text(ByteBuffer input) {
            int size = Short.toUnsignedInt(input.getShort());
            if (size > MAX_FIELD || size > input.remaining()) throw new IllegalArgumentException();
            byte[] bytes = new byte[size];
            input.get(bytes);
            return new String(bytes, StandardCharsets.UTF_8);
        }

        void encode(Cbor cbor) {
            cbor.head(4, 9);
            cbor.head(0, sequence);
            cbor.head(0, millis);
            cbor.text(protocol == 6 ? "tcp" : "udp");
            cbor.text(destination);
            cbor.text(domain);
            cbor.text(rule);
            cbor.text(outbound);
            cbor.text(app);
            cbor.text(ENGINES[engine]);
        }
    }

    private static final class Cbor extends ByteArrayOutputStream {
        void head(int major, long value) {
            int prefix = major << 5;
            if (value < 24) {
                write(prefix | (int) value);
                return;
            }
            int marker = value <= 0xff ? 24 : value <= 0xffff ? 25 : value <= 0xffffffffL ? 26 : 27;
            write(prefix | marker);
            for (int shift = 8 * ((1 << (marker - 24)) - 1); shift >= 0; shift -= 8)
                write((int) (value >>> shift) & 0xff);
        }

        void text(String value) {
            byte[] bytes = value.getBytes(StandardCharsets.UTF_8);
            head(3, bytes.length);
            write(bytes, 0, bytes.length);
        }
    }

    private static native boolean nativeSelect(int engine);
    private static native byte[] nativeDrain();
}
