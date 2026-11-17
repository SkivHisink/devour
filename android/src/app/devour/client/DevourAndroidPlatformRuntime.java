package app.devour.client;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.os.SystemClock;
import android.provider.Settings;

import java.io.File;
import java.io.RandomAccessFile;
import java.net.InetAddress;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.channels.FileChannel;
import java.nio.channels.FileLock;
import java.nio.channels.OverlappingFileLockException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.Future;
import java.util.concurrent.SynchronousQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

/**
 * Android-owned failover primitives exposed through the fixed RBRT0001 JNI
 * envelope. No raw network identifiers leave this class and no exception or
 * log message is used as part of the native contract.
 */
public final class DevourAndroidPlatformRuntime {
    private static final byte[] MAGIC =
            "RBRT0001".getBytes(StandardCharsets.US_ASCII);
    private static final int RESPONSE_SIZE = 68;
    private static final int DIGEST_SIZE = 32;
    private static final int MAXIMUM_NAMESPACE_SIZE = 255;
    private static final int MAXIMUM_OBSERVED_NETWORKS = 16;

    private static final byte[] ENDPOINT_REQUEST_MAGIC =
            "RBEP0001".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] ENDPOINT_RESPONSE_MAGIC =
            "RBEQ0001".getBytes(StandardCharsets.US_ASCII);
    private static final int ENDPOINT_REQUEST_HEADER_SIZE = 32;
    private static final int ENDPOINT_MAXIMUM_REQUEST_SIZE = 285;
    private static final int ENDPOINT_RESPONSE_SIZE = 44;
    private static final int ENDPOINT_ROUTE_TOKEN_SIZE = 16;
    private static final int ENDPOINT_MODE_NUMERIC = 1;
    private static final int ENDPOINT_MODE_HOSTNAME = 2;
    private static final int ENDPOINT_STATUS_SUCCESS = 1;
    private static final int ENDPOINT_STATUS_UNAVAILABLE = 2;
    private static final int ENDPOINT_STATUS_FAILURE = 3;
    private static final int ENDPOINT_MAXIMUM_ADDRESSES = 16;
    private static final int MAXIMUM_PREPARED_NETWORKS = 32;
    private static final long ENDPOINT_DNS_TIMEOUT_SECONDS = 5L;
    private static final long PREPARED_NETWORK_TTL_MILLISECONDS = 30_000L;

    private static final int OP_LEASE_ACQUIRE = 0;
    private static final int OP_LEASE_STATUS = 1;
    private static final int OP_LEASE_RELEASE = 2;
    private static final int OP_NETWORK_SCOPE = 3;
    private static final int OP_MONITOR_START = 4;
    private static final int OP_MONITOR_POLL = 5;
    private static final int OP_MONITOR_STOP = 6;
    private static final int OP_SESSION_TIME = 7;

    private static final int STATUS_SUCCESS = 0;
    private static final int STATUS_CONTENDED = 1;
    private static final int STATUS_UNAVAILABLE = 2;
    private static final int STATUS_FAILURE = 3;

    private static final int FLAG_NETWORK_CHANGED = 1;

    private static final byte[] NETWORK_SCOPE_DOMAIN =
            "Devour.AndroidUnderlayNetworkScope.v1"
                    .getBytes(StandardCharsets.US_ASCII);
    private static final Object REGISTRY_LOCK = new Object();
    private static final SecureRandom TOKEN_RANDOM = new SecureRandom();
    private static final Map<Long, LeaseHandle> LEASES = new HashMap<>();
    private static final Map<String, Long> LEASE_NAMESPACES =
            new HashMap<>();
    private static final Map<Long, MonitorRegistration> MONITORS =
            new HashMap<>();
    private static final Map<RouteTokenKey, PreparedNetwork>
            PREPARED_NETWORKS = new HashMap<>();
    private static final ThreadPoolExecutor ENDPOINT_DNS_EXECUTOR =
            new ThreadPoolExecutor(
                    0,
                    2,
                    30L,
                    TimeUnit.SECONDS,
                    new SynchronousQueue<>(),
                    runnable -> {
                        Thread thread = new Thread(
                                runnable,
                                "devour-endpoint-dns");
                        thread.setDaemon(true);
                        return thread;
                    },
                    new ThreadPoolExecutor.AbortPolicy());

    private DevourAndroidPlatformRuntime() {
    }

    public static byte[] transact(
            Context suppliedContext,
            int operation,
            long token,
            long generation,
            String stateNamespace) {
        try {
            if (suppliedContext == null || !isKnownOperation(operation)) {
                return failure(operation);
            }
            Context context = suppliedContext.getApplicationContext();
            if (context == null) {
                context = suppliedContext;
            }
            switch (operation) {
                case OP_LEASE_ACQUIRE:
                    return acquireLease(context, stateNamespace);
                case OP_LEASE_STATUS:
                    return leaseStatus(token);
                case OP_LEASE_RELEASE:
                    return releaseLease(token);
                case OP_NETWORK_SCOPE:
                    return networkScope(token);
                case OP_MONITOR_START:
                    return startMonitor(context);
                case OP_MONITOR_POLL:
                    return pollMonitor(token, generation);
                case OP_MONITOR_STOP:
                    return stopMonitor(token);
                case OP_SESSION_TIME:
                    return sessionTime(context);
                default:
                    return failure(operation);
            }
        } catch (Throwable ignored) {
            return failure(operation);
        }
    }

    /**
     * Resolves one signed WireGuard endpoint on the exact callback-observed
     * Android underlay. The response contains only the endpoint address and a
     * short-lived one-use capability; a raw Android network handle never
     * crosses JNI.
     */
    public static byte[] prepareEndpoint(
            Context suppliedContext,
            long monitorToken,
            long observedGeneration,
            byte[] encodedRequest) {
        try {
            EndpointRequest request = decodeEndpointRequest(encodedRequest);
            if (suppliedContext == null || monitorToken == 0L
                    || observedGeneration <= 0L || request == null) {
                return endpointFailure();
            }

            MonitorRegistration monitor;
            synchronized (REGISTRY_LOCK) {
                monitor = MONITORS.get(monitorToken);
            }
            if (monitor == null) {
                return endpointFailure();
            }

            Network activeNetwork = monitor.connectivity.getActiveNetwork();
            NetworkCapabilities activeCapabilities = activeNetwork == null ? null
                    : monitor.connectivity.getNetworkCapabilities(activeNetwork);
            boolean defaultIsVpn = activeCapabilities != null
                    && activeCapabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
            // The renewal worker already has a private connection to the VPN
            // owner. Query outside the monitor lock; the hint grants no network
            // authority and must pass the same callback/generation checks below.
            Network preferredUnderlay = defaultIsVpn
                    ? DevourVpnIpc.preferredRenewalNetwork() : null;
            EndpointNetworkSnapshot snapshot = monitor.snapshotForEndpoint(
                    observedGeneration,
                    activeNetwork,
                    defaultIsVpn,
                    preferredUnderlay);
            if (snapshot == null) {
                return endpointUnavailable();
            }

            ResolvedEndpoint resolved;
            if (request.mode == ENDPOINT_MODE_NUMERIC) {
                resolved = new ResolvedEndpoint(
                        request.family,
                        request.address.clone());
            } else {
                resolved = resolveEndpoint(
                        snapshot.network,
                        request.hostname);
                if (resolved == null) {
                    return endpointUnavailable();
                }
            }

            byte[] routeToken = monitor.issueRouteToken(
                    monitorToken,
                    observedGeneration,
                    snapshot.network);
            if (routeToken == null) {
                return endpointUnavailable();
            }
            try {
                return endpointSuccess(
                        resolved.family,
                        resolved.address,
                        routeToken);
            } finally {
                Arrays.fill(routeToken, (byte) 0);
            }
        } catch (Throwable ignored) {
            return endpointFailure();
        }
    }

    /**
     * Consumes the route capability exactly once. The future VpnService-owned
     * packet engine must call this immediately before binding its protected
     * transport socket and setting the VPN's underlying network.
     */
    static Network consumePreparedNetwork(byte[] routeToken) {
        if (routeToken == null
                || routeToken.length != ENDPOINT_ROUTE_TOKEN_SIZE
                || isAllZero(routeToken, 0, routeToken.length)) {
            return null;
        }
        PreparedNetwork prepared;
        long now = SystemClock.elapsedRealtime();
        synchronized (REGISTRY_LOCK) {
            cleanupPreparedNetworksLocked(now);
            prepared = removePreparedNetworkLocked(routeToken);
            if (prepared == null
                    || MONITORS.get(prepared.monitorToken)
                    != prepared.monitor) {
                return null;
            }
        }
        return prepared.monitor.consumePreparedNetwork(prepared, now);
    }

    private static EndpointRequest decodeEndpointRequest(byte[] encoded) {
        if (encoded == null
                || encoded.length < ENDPOINT_REQUEST_HEADER_SIZE
                || encoded.length > ENDPOINT_MAXIMUM_REQUEST_SIZE
                || !matchesMagic(encoded, ENDPOINT_REQUEST_MAGIC)
                || encoded[14] != 0 || encoded[15] != 0) {
            return null;
        }
        int mode = encoded[8] & 0xff;
        int family = encoded[9] & 0xff;
        int hostnameSize = readUnsignedShort(encoded, 10);
        int port = readUnsignedShort(encoded, 12);
        if (port == 0 || encoded.length
                != ENDPOINT_REQUEST_HEADER_SIZE + hostnameSize) {
            return null;
        }

        byte[] address = Arrays.copyOfRange(encoded, 16, 32);
        if (mode == ENDPOINT_MODE_NUMERIC) {
            if (hostnameSize != 0
                    || !isValidEndpointAddress(family, address)) {
                return null;
            }
            return new EndpointRequest(mode, family, address, null);
        }
        if (mode != ENDPOINT_MODE_HOSTNAME || family != 0
                || hostnameSize == 0 || !isAllZero(address, 0, 16)) {
            return null;
        }
        for (int index = ENDPOINT_REQUEST_HEADER_SIZE;
                index < encoded.length;
                ++index) {
            if ((encoded[index] & 0x80) != 0) {
                return null;
            }
        }
        String hostname = new String(
                encoded,
                ENDPOINT_REQUEST_HEADER_SIZE,
                hostnameSize,
                StandardCharsets.US_ASCII);
        if (!isCanonicalEndpointHostname(hostname)) {
            return null;
        }
        return new EndpointRequest(mode, 0, address, hostname);
    }

    private static ResolvedEndpoint resolveEndpoint(
            Network network,
            String hostname) {
        Future<InetAddress[]> future = null;
        try {
            future = ENDPOINT_DNS_EXECUTOR.submit(
                    () -> network.getAllByName(hostname));
            InetAddress[] addresses = future.get(
                    ENDPOINT_DNS_TIMEOUT_SECONDS,
                    TimeUnit.SECONDS);
            if (addresses == null || addresses.length == 0
                    || addresses.length > ENDPOINT_MAXIMUM_ADDRESSES) {
                return null;
            }
            ArrayList<byte[]> observed = new ArrayList<>();
            ResolvedEndpoint selected = null;
            for (InetAddress address : addresses) {
                if (address == null) {
                    return null;
                }
                byte[] raw = address.getAddress();
                int family = raw.length == 4 ? 4
                        : raw.length == 16 ? 6 : 0;
                byte[] canonical = new byte[16];
                if (family == 0) {
                    return null;
                }
                System.arraycopy(raw, 0, canonical, 0, raw.length);
                if (!isValidEndpointAddress(family, canonical)) {
                    return null;
                }
                for (byte[] previous : observed) {
                    if (Arrays.equals(previous, canonical)) {
                        return null;
                    }
                }
                observed.add(canonical);
                if (selected == null) {
                    selected = new ResolvedEndpoint(family, canonical);
                }
            }
            return selected;
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Throwable ignored) {
            return null;
        } finally {
            if (future != null) {
                future.cancel(true);
            }
        }
    }

    private static boolean isCanonicalEndpointHostname(String hostname) {
        if (hostname == null || hostname.length() < 3
                || hostname.length() > 253
                || hostname.charAt(0) == '.'
                || hostname.charAt(hostname.length() - 1) == '.'
                || hostname.indexOf('.') < 0) {
            return false;
        }
        int labelBytes = 0;
        boolean labelStarted = false;
        boolean alphabeticObserved = false;
        char previous = 0;
        for (int index = 0; index < hostname.length(); ++index) {
            char character = hostname.charAt(index);
            if (character == '.') {
                if (!labelStarted || previous == '-' || labelBytes > 63) {
                    return false;
                }
                labelBytes = 0;
                labelStarted = false;
                previous = character;
                continue;
            }
            boolean alphabetic = character >= 'a' && character <= 'z';
            if (!(alphabetic || (character >= '0' && character <= '9')
                    || (character == '-' && labelStarted))) {
                return false;
            }
            alphabeticObserved |= alphabetic;
            ++labelBytes;
            if (labelBytes > 63) {
                return false;
            }
            labelStarted = true;
            previous = character;
        }
        return labelStarted && previous != '-' && alphabeticObserved;
    }

    private static boolean isValidEndpointAddress(
            int family,
            byte[] address) {
        if (address == null || address.length != 16) {
            return false;
        }
        if (family == 4) {
            if (!isAllZero(address, 4, 12)) {
                return false;
            }
            boolean allZero = isAllZero(address, 0, 4);
            int first = address[0] & 0xff;
            return !allZero && first != 127 && first < 224
                    && !(first == 169 && (address[1] & 0xff) == 254);
        }
        if (family != 6 || isAllZero(address, 0, 16)) {
            return false;
        }
        boolean loopback = isAllZero(address, 0, 15)
                && address[15] == 1;
        boolean multicast = (address[0] & 0xff) == 0xff;
        boolean linkLocal = (address[0] & 0xff) == 0xfe
                && ((address[1] & 0xc0) == 0x80);
        boolean ipv4Mapped = isAllZero(address, 0, 10)
                && (address[10] & 0xff) == 0xff
                && (address[11] & 0xff) == 0xff;
        return !loopback && !multicast && !linkLocal && !ipv4Mapped;
    }

    private static byte[] endpointSuccess(
            int family,
            byte[] address,
            byte[] routeToken) {
        if (!isValidEndpointAddress(family, address)
                || routeToken == null
                || routeToken.length != ENDPOINT_ROUTE_TOKEN_SIZE
                || isAllZero(routeToken, 0, routeToken.length)) {
            return endpointFailure();
        }
        return endpointResponse(
                ENDPOINT_STATUS_SUCCESS,
                family,
                address,
                routeToken);
    }

    private static byte[] endpointUnavailable() {
        return endpointResponse(
                ENDPOINT_STATUS_UNAVAILABLE,
                0,
                null,
                null);
    }

    private static byte[] endpointFailure() {
        return endpointResponse(
                ENDPOINT_STATUS_FAILURE,
                0,
                null,
                null);
    }

    private static byte[] endpointResponse(
            int status,
            int family,
            byte[] address,
            byte[] routeToken) {
        ByteBuffer encoded = ByteBuffer.allocate(ENDPOINT_RESPONSE_SIZE)
                .order(ByteOrder.LITTLE_ENDIAN);
        encoded.put(ENDPOINT_RESPONSE_MAGIC);
        encoded.put((byte) status);
        encoded.put((byte) family);
        encoded.putShort((short) 0);
        if (status == ENDPOINT_STATUS_SUCCESS) {
            encoded.put(address);
            encoded.put(routeToken);
        } else {
            encoded.put(new byte[16]);
            encoded.put(new byte[ENDPOINT_ROUTE_TOKEN_SIZE]);
        }
        return encoded.array();
    }

    private static int readUnsignedShort(byte[] encoded, int offset) {
        return (encoded[offset] & 0xff)
                | ((encoded[offset + 1] & 0xff) << 8);
    }

    private static boolean matchesMagic(byte[] encoded, byte[] magic) {
        if (encoded.length < magic.length) {
            return false;
        }
        for (int index = 0; index < magic.length; ++index) {
            if (encoded[index] != magic[index]) {
                return false;
            }
        }
        return true;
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

    private static byte[] acquireLease(
            Context context,
            String stateNamespace) {
        if (!isValidNamespace(stateNamespace)) {
            return failure(OP_LEASE_ACQUIRE);
        }

        synchronized (REGISTRY_LOCK) {
            Long existingToken = LEASE_NAMESPACES.get(stateNamespace);
            if (existingToken != null) {
                LeaseHandle existing = LEASES.get(existingToken);
                if (existing != null && existing.valid()) {
                    return response(
                            OP_LEASE_ACQUIRE,
                            STATUS_CONTENDED,
                            0,
                            0L,
                            0L,
                            0L,
                            null);
                }
                LEASE_NAMESPACES.remove(stateNamespace);
                LEASES.remove(existingToken);
                closeLease(existing);
            }

            RandomAccessFile file = null;
            FileChannel channel = null;
            FileLock lock = null;
            try {
                File noBackupRoot = context.getNoBackupFilesDir();
                if (noBackupRoot == null) {
                    return failure(OP_LEASE_ACQUIRE);
                }
                File leaseDirectory = new File(
                        noBackupRoot,
                        "devour-platform-runtime");
                if ((!leaseDirectory.isDirectory()
                        && !leaseDirectory.mkdirs())
                        || !leaseDirectory.isDirectory()) {
                    return failure(OP_LEASE_ACQUIRE);
                }
                String filename = "lease-"
                        + hex(sha256(stateNamespace.getBytes(
                                StandardCharsets.US_ASCII)))
                        + ".lck";
                File leaseFile = new File(leaseDirectory, filename);
                file = new RandomAccessFile(leaseFile, "rw");
                channel = file.getChannel();
                lock = channel.tryLock(0L, 1L, false);
                if (lock == null) {
                    closeLease(new LeaseHandle(
                            stateNamespace, file, channel, null));
                    return response(
                            OP_LEASE_ACQUIRE,
                            STATUS_CONTENDED,
                            0,
                            0L,
                            0L,
                            0L,
                            null);
                }

                long newToken = nextTokenLocked();
                LeaseHandle handle = new LeaseHandle(
                        stateNamespace, file, channel, lock);
                file = null;
                channel = null;
                lock = null;
                LEASES.put(newToken, handle);
                LEASE_NAMESPACES.put(stateNamespace, newToken);
                return response(
                        OP_LEASE_ACQUIRE,
                        STATUS_SUCCESS,
                        0,
                        newToken,
                        0L,
                        0L,
                        null);
            } catch (OverlappingFileLockException ignored) {
                closeLease(new LeaseHandle(
                        stateNamespace, file, channel, lock));
                return response(
                        OP_LEASE_ACQUIRE,
                        STATUS_CONTENDED,
                        0,
                        0L,
                        0L,
                        0L,
                        null);
            } catch (Throwable ignored) {
                closeLease(new LeaseHandle(
                        stateNamespace, file, channel, lock));
                return failure(OP_LEASE_ACQUIRE);
            }
        }
    }

    private static byte[] leaseStatus(long token) {
        if (token == 0L) {
            return failure(OP_LEASE_STATUS);
        }
        synchronized (REGISTRY_LOCK) {
            LeaseHandle handle = LEASES.get(token);
            if (handle == null || !handle.valid()) {
                if (handle != null) {
                    LEASES.remove(token);
                    LEASE_NAMESPACES.remove(handle.stateNamespace);
                    closeLease(handle);
                }
                return failure(OP_LEASE_STATUS);
            }
            return response(
                    OP_LEASE_STATUS,
                    STATUS_SUCCESS,
                    0,
                    token,
                    0L,
                    0L,
                    null);
        }
    }

    private static byte[] releaseLease(long token) {
        if (token == 0L) {
            return failure(OP_LEASE_RELEASE);
        }
        LeaseHandle handle;
        synchronized (REGISTRY_LOCK) {
            handle = LEASES.remove(token);
            if (handle != null) {
                LEASE_NAMESPACES.remove(handle.stateNamespace);
            }
        }
        if (handle == null) {
            return failure(OP_LEASE_RELEASE);
        }
        closeLease(handle);
        return response(
                OP_LEASE_RELEASE,
                STATUS_SUCCESS,
                0,
                0L,
                0L,
                0L,
                null);
    }

    private static byte[] startMonitor(Context context) {
        ConnectivityManager connectivity =
                (ConnectivityManager) context.getSystemService(
                        Context.CONNECTIVITY_SERVICE);
        if (connectivity == null) {
            return failure(OP_MONITOR_START);
        }

        MonitorRegistration monitor =
                new MonitorRegistration(connectivity);
        try {
            NetworkRequest request = new NetworkRequest.Builder()
                    .addCapability(
                            NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(
                            NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    .addCapability(
                            NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            connectivity.registerNetworkCallback(request, monitor.callback);
            synchronized (monitor) {
                if (!monitor.healthy) {
                    monitor.close();
                    return failure(OP_MONITOR_START);
                }
                long token;
                synchronized (REGISTRY_LOCK) {
                    token = nextTokenLocked();
                    MONITORS.put(token, monitor);
                }
                return response(
                        OP_MONITOR_START,
                        STATUS_SUCCESS,
                        0,
                        token,
                        monitor.generation,
                        0L,
                        null);
            }
        } catch (Throwable ignored) {
            monitor.close();
            return failure(OP_MONITOR_START);
        }
    }

    private static byte[] networkScope(long token) {
        MonitorRegistration monitor;
        synchronized (REGISTRY_LOCK) {
            monitor = MONITORS.get(token);
        }
        return monitor == null
                ? failure(OP_NETWORK_SCOPE)
                : monitor.scopeResponse(token);
    }

    private static byte[] pollMonitor(
            long token,
            long observedGeneration) {
        MonitorRegistration monitor;
        synchronized (REGISTRY_LOCK) {
            monitor = MONITORS.get(token);
        }
        return monitor == null
                ? failure(OP_MONITOR_POLL)
                : monitor.pollResponse(token, observedGeneration);
    }

    private static byte[] stopMonitor(long token) {
        if (token == 0L) {
            return failure(OP_MONITOR_STOP);
        }
        MonitorRegistration monitor;
        synchronized (REGISTRY_LOCK) {
            monitor = MONITORS.remove(token);
            removePreparedNetworksForMonitorLocked(token);
        }
        if (monitor == null) {
            return failure(OP_MONITOR_STOP);
        }
        monitor.close();
        return response(
                OP_MONITOR_STOP,
                STATUS_SUCCESS,
                0,
                0L,
                0L,
                0L,
                null);
    }

    private static byte[] sessionTime(Context context) {
        int bootCount = Settings.Global.getInt(
                context.getContentResolver(),
                Settings.Global.BOOT_COUNT,
                -1);
        long elapsed = SystemClock.elapsedRealtime();
        String packageName = context.getPackageName();
        if (bootCount < 0 || elapsed < 0L || packageName == null
                || packageName.isEmpty()) {
            return failure(OP_SESSION_TIME);
        }

        byte[] bootIdentity = DevourProfileValidityStore.bootIdentity(context,
                Integer.toUnsignedLong(bootCount));
        if (bootIdentity == null) return failure(OP_SESSION_TIME);
        return response(
                OP_SESSION_TIME,
                STATUS_SUCCESS,
                0,
                0L,
                0L,
                elapsed,
                bootIdentity);
    }

    static String profileValidityBootId(Context context) {
        try {
            int bootCount = Settings.Global.getInt(context.getContentResolver(),
                    Settings.Global.BOOT_COUNT, -1);
            String packageName = context.getPackageName();
            if (bootCount < 0 || packageName == null || packageName.isEmpty()) return null;
            byte[] bootIdentity = DevourProfileValidityStore.bootIdentity(context,
                    Integer.toUnsignedLong(bootCount));
            if (bootIdentity == null) return null;
            StringBuilder result = new StringBuilder(64);
            for (byte value : bootIdentity) {
                result.append(Character.forDigit((value >>> 4) & 15, 16));
                result.append(Character.forDigit(value & 15, 16));
            }
            return result.toString();
        } catch (RuntimeException unavailable) {
            return null;
        }
    }

    private static boolean isKnownOperation(int operation) {
        return operation >= OP_LEASE_ACQUIRE
                && operation <= OP_SESSION_TIME;
    }

    private static boolean isValidNamespace(String value) {
        if (value == null || value.isEmpty()
                || value.length() > MAXIMUM_NAMESPACE_SIZE) {
            return false;
        }
        for (int index = 0; index < value.length(); ++index) {
            char character = value.charAt(index);
            if (character < 0x21 || character > 0x7e) {
                return false;
            }
        }
        return true;
    }

    private static long nextTokenLocked() {
        for (;;) {
            long token = TOKEN_RANDOM.nextLong();
            if (token != 0L && !LEASES.containsKey(token)
                    && !MONITORS.containsKey(token)) {
                return token;
            }
        }
    }

    private static RouteTokenAllocation nextRouteTokenLocked() {
        for (int attempt = 0; attempt < 64; ++attempt) {
            byte[] token = new byte[ENDPOINT_ROUTE_TOKEN_SIZE];
            TOKEN_RANDOM.nextBytes(token);
            if (isAllZero(token, 0, token.length)) {
                Arrays.fill(token, (byte) 0);
                continue;
            }
            RouteTokenKey key = new RouteTokenKey(token);
            if (!PREPARED_NETWORKS.containsKey(key)) {
                return new RouteTokenAllocation(token, key);
            }
            key.wipe();
            Arrays.fill(token, (byte) 0);
        }
        return null;
    }

    private static void cleanupPreparedNetworksLocked(long now) {
        Iterator<Map.Entry<RouteTokenKey, PreparedNetwork>> iterator =
                PREPARED_NETWORKS.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<RouteTokenKey, PreparedNetwork> entry = iterator.next();
            PreparedNetwork prepared = entry.getValue();
            if (prepared.expiresAtMilliseconds <= now
                    || MONITORS.get(prepared.monitorToken)
                    != prepared.monitor) {
                iterator.remove();
                entry.getKey().wipe();
            }
        }
    }

    private static PreparedNetwork removePreparedNetworkLocked(
            byte[] routeToken) {
        Iterator<Map.Entry<RouteTokenKey, PreparedNetwork>> iterator =
                PREPARED_NETWORKS.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<RouteTokenKey, PreparedNetwork> entry = iterator.next();
            if (entry.getKey().matches(routeToken)) {
                PreparedNetwork prepared = entry.getValue();
                iterator.remove();
                entry.getKey().wipe();
                return prepared;
            }
        }
        return null;
    }

    private static void removePreparedNetworksForMonitorLocked(
            long monitorToken) {
        Iterator<Map.Entry<RouteTokenKey, PreparedNetwork>> iterator =
                PREPARED_NETWORKS.entrySet().iterator();
        while (iterator.hasNext()) {
            Map.Entry<RouteTokenKey, PreparedNetwork> entry = iterator.next();
            if (entry.getValue().monitorToken == monitorToken) {
                iterator.remove();
                entry.getKey().wipe();
            }
        }
    }

    private static void closeLease(LeaseHandle handle) {
        if (handle == null) {
            return;
        }
        try {
            if (handle.lock != null && handle.lock.isValid()) {
                handle.lock.release();
            }
        } catch (Throwable ignored) {
        }
        try {
            if (handle.channel != null) {
                handle.channel.close();
            }
        } catch (Throwable ignored) {
        }
        try {
            if (handle.file != null) {
                handle.file.close();
            }
        } catch (Throwable ignored) {
        }
    }

    private static MessageDigest newSha256() {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (Throwable error) {
            throw new IllegalStateException(error);
        }
    }

    private static byte[] sha256(byte[] value) {
        return newSha256().digest(value);
    }

    private static String hex(byte[] value) {
        char[] alphabet = "0123456789abcdef".toCharArray();
        char[] encoded = new char[value.length * 2];
        for (int index = 0; index < value.length; ++index) {
            int current = value[index] & 0xff;
            encoded[index * 2] = alphabet[current >>> 4];
            encoded[index * 2 + 1] = alphabet[current & 0x0f];
        }
        return new String(encoded);
    }

    private static byte[] littleEndianLong(long value) {
        return ByteBuffer.allocate(Long.BYTES)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putLong(value)
                .array();
    }

    private static byte[] failure(int operation) {
        return response(
                operation,
                STATUS_FAILURE,
                0,
                0L,
                0L,
                0L,
                null);
    }

    private static byte[] response(
            int operation,
            int status,
            int flags,
            long token,
            long generation,
            long monotonicMilliseconds,
            byte[] digest) {
        byte[] exactDigest = digest;
        if (exactDigest == null || exactDigest.length != DIGEST_SIZE) {
            exactDigest = new byte[DIGEST_SIZE];
        }
        ByteBuffer encoded = ByteBuffer.allocate(RESPONSE_SIZE)
                .order(ByteOrder.LITTLE_ENDIAN);
        encoded.put(MAGIC);
        encoded.put((byte) operation);
        encoded.put((byte) status);
        encoded.putShort((short) flags);
        encoded.putLong(token);
        encoded.putLong(generation);
        encoded.putLong(monotonicMilliseconds);
        encoded.put(exactDigest);
        return encoded.array();
    }

    private static final class EndpointRequest {
        final int mode;
        final int family;
        final byte[] address;
        final String hostname;

        EndpointRequest(
                int mode,
                int family,
                byte[] address,
                String hostname) {
            this.mode = mode;
            this.family = family;
            this.address = address;
            this.hostname = hostname;
        }
    }

    private static final class ResolvedEndpoint {
        final int family;
        final byte[] address;

        ResolvedEndpoint(int family, byte[] address) {
            this.family = family;
            this.address = address;
        }
    }

    private static final class EndpointNetworkSnapshot {
        final Network network;

        EndpointNetworkSnapshot(Network network) {
            this.network = network;
        }
    }

    private static final class RouteTokenKey {
        private final byte[] bytes;
        private final int hashCode;

        RouteTokenKey(byte[] value) {
            bytes = value.clone();
            hashCode = Arrays.hashCode(bytes);
        }

        boolean matches(byte[] value) {
            return MessageDigest.isEqual(bytes, value);
        }

        void wipe() {
            Arrays.fill(bytes, (byte) 0);
        }

        @Override
        public int hashCode() {
            return hashCode;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof RouteTokenKey
                    && hashCode == other.hashCode()
                    && MessageDigest.isEqual(
                            bytes,
                            ((RouteTokenKey) other).bytes);
        }
    }

    private static final class RouteTokenAllocation {
        final byte[] token;
        final RouteTokenKey key;

        RouteTokenAllocation(byte[] token, RouteTokenKey key) {
            this.token = token;
            this.key = key;
        }
    }

    private static final class PreparedNetwork {
        final long monitorToken;
        final long generation;
        final MonitorRegistration monitor;
        final Network network;
        final long expiresAtMilliseconds;

        PreparedNetwork(
                long monitorToken,
                long generation,
                MonitorRegistration monitor,
                Network network,
                long expiresAtMilliseconds) {
            this.monitorToken = monitorToken;
            this.generation = generation;
            this.monitor = monitor;
            this.network = network;
            this.expiresAtMilliseconds = expiresAtMilliseconds;
        }
    }

    private static final class LeaseHandle {
        final String stateNamespace;
        final RandomAccessFile file;
        final FileChannel channel;
        final FileLock lock;

        LeaseHandle(
                String stateNamespace,
                RandomAccessFile file,
                FileChannel channel,
                FileLock lock) {
            this.stateNamespace = stateNamespace;
            this.file = file;
            this.channel = channel;
            this.lock = lock;
        }

        boolean valid() {
            return file != null && channel != null && channel.isOpen()
                    && lock != null && lock.isValid();
        }
    }

    private static final class MonitorRegistration {
        final ConnectivityManager connectivity;
        final Map<Long, Network> eligibleNetworks = new HashMap<>();
        final ConnectivityManager.NetworkCallback callback;
        long generation = 1L;
        boolean healthy = true;
        boolean registered = true;

        MonitorRegistration(ConnectivityManager connectivity) {
            this.connectivity = connectivity;
            this.callback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onCapabilitiesChanged(
                        Network network,
                        NetworkCapabilities capabilities) {
                    setEligibility(network, capabilities);
                }

                @Override
                public void onLost(Network network) {
                    removeNetwork(network);
                }

                @Override
                public void onUnavailable() {
                    markUnhealthy();
                }
            };
        }

        synchronized byte[] scopeResponse(long token) {
            if (!healthy || token == 0L
                    || eligibleNetworks.size()
                    > MAXIMUM_OBSERVED_NETWORKS) {
                return failure(OP_NETWORK_SCOPE);
            }
            if (eligibleNetworks.isEmpty()) {
                return response(
                        OP_NETWORK_SCOPE,
                        STATUS_UNAVAILABLE,
                        0,
                        token,
                        generation,
                        0L,
                        null);
            }

            ArrayList<Long> handles =
                    new ArrayList<>(eligibleNetworks.keySet());
            handles.sort(Long::compareUnsigned);
            MessageDigest digest = newSha256();
            digest.update(NETWORK_SCOPE_DOMAIN);
            digest.update((byte) 0);
            digest.update((byte) (handles.size() & 0xff));
            digest.update((byte) ((handles.size() >>> 8) & 0xff));
            for (Long handle : handles) {
                digest.update(littleEndianLong(handle));
            }
            return response(
                    OP_NETWORK_SCOPE,
                    STATUS_SUCCESS,
                    0,
                    token,
                    generation,
                    0L,
                    digest.digest());
        }

        synchronized byte[] pollResponse(
                long token,
                long observedGeneration) {
            if (!healthy || token == 0L || observedGeneration < 0L
                    || observedGeneration > generation) {
                return failure(OP_MONITOR_POLL);
            }
            int flags = observedGeneration < generation
                    ? FLAG_NETWORK_CHANGED
                    : 0;
            return response(
                    OP_MONITOR_POLL,
                    STATUS_SUCCESS,
                    flags,
                    token,
                    generation,
                    0L,
                    null);
        }

        synchronized void setEligibility(
                Network network,
                NetworkCapabilities capabilities) {
            if (!healthy || network == null || capabilities == null) {
                return;
            }
            boolean eligible = capabilities.hasCapability(
                    NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && capabilities.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_VALIDATED)
                    && capabilities.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    && !capabilities.hasTransport(
                            NetworkCapabilities.TRANSPORT_VPN);
            long handle = network.getNetworkHandle();
            boolean changed;
            if (eligible) {
                changed = eligibleNetworks.put(handle, network) == null;
            } else {
                changed = eligibleNetworks.remove(handle) != null;
            }
            if (changed) {
                advanceGeneration();
            }
        }

        synchronized void removeNetwork(Network network) {
            if (!healthy || network == null) {
                return;
            }
            if (eligibleNetworks.remove(network.getNetworkHandle()) != null) {
                advanceGeneration();
            }
        }

        synchronized EndpointNetworkSnapshot snapshotForEndpoint(
                long observedGeneration,
                Network activeNetwork, boolean defaultIsVpn,
                Network preferredUnderlay) {
            if (!healthy || !registered || activeNetwork == null
                    || observedGeneration != generation) {
                return null;
            }
            Network eligible = eligibleNetworks.get(
                    activeNetwork.getNetworkHandle());
            if (eligible == null || !eligible.equals(activeNetwork)) {
                if (!defaultIsVpn) return null;
                // A running VPN can be this UID's default network. Resolve
                // and bind its transport only on a callback-observed validated
                // NOT_VPN underlay. Prefer the owner's actual running network
                // to avoid resolving on a different network during renewal.
                eligible = preferredUnderlay == null ? null
                        : eligibleNetworks.get(preferredUnderlay.getNetworkHandle());
                if (eligible == null || !eligible.equals(preferredUnderlay)) {
                    // No live eligible owner hint: keep deterministic fallback.
                    Long selected = null;
                    for (Long handle : eligibleNetworks.keySet())
                        if (selected == null || Long.compareUnsigned(handle, selected) < 0) selected = handle;
                    if (selected == null) return null;
                    eligible = eligibleNetworks.get(selected);
                }
            }
            return new EndpointNetworkSnapshot(eligible);
        }

        synchronized byte[] issueRouteToken(
                long monitorToken,
                long observedGeneration,
                Network network) {
            if (!healthy || !registered || network == null
                    || observedGeneration != generation) {
                return null;
            }
            Network eligible = eligibleNetworks.get(network.getNetworkHandle());
            if (eligible == null || !eligible.equals(network)) {
                return null;
            }

            synchronized (REGISTRY_LOCK) {
                if (MONITORS.get(monitorToken) != this) {
                    return null;
                }
                long now = SystemClock.elapsedRealtime();
                if (now < 0L || now > Long.MAX_VALUE
                        - PREPARED_NETWORK_TTL_MILLISECONDS) {
                    return null;
                }
                cleanupPreparedNetworksLocked(now);
                if (PREPARED_NETWORKS.size()
                        >= MAXIMUM_PREPARED_NETWORKS) {
                    return null;
                }
                RouteTokenAllocation allocation = nextRouteTokenLocked();
                if (allocation == null) {
                    return null;
                }
                PREPARED_NETWORKS.put(
                        allocation.key,
                        new PreparedNetwork(
                                monitorToken,
                                generation,
                                this,
                                eligible,
                                now + PREPARED_NETWORK_TTL_MILLISECONDS));
                return allocation.token;
            }
        }

        synchronized Network consumePreparedNetwork(
                PreparedNetwork prepared,
                long now) {
            if (!healthy || !registered || prepared == null
                    || prepared.monitor != this
                    || prepared.generation != generation
                    || prepared.expiresAtMilliseconds <= now) {
                return null;
            }
            Network eligible = eligibleNetworks.get(
                    prepared.network.getNetworkHandle());
            return eligible != null && eligible.equals(prepared.network)
                    ? eligible
                    : null;
        }

        synchronized void markUnhealthy() {
            healthy = false;
        }

        synchronized void advanceGeneration() {
            if (generation == Long.MAX_VALUE) {
                healthy = false;
                return;
            }
            ++generation;
        }

        void close() {
            boolean shouldUnregister;
            synchronized (this) {
                healthy = false;
                eligibleNetworks.clear();
                shouldUnregister = registered;
                registered = false;
            }
            if (shouldUnregister) {
                try {
                    connectivity.unregisterNetworkCallback(callback);
                } catch (Throwable ignored) {
                }
            }
        }
    }
}
