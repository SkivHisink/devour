package app.devour.client;

import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.net.Network;
import android.os.Binder;
import android.os.IBinder;
import android.os.Looper;
import android.os.Parcel;
import android.os.Process;
import android.os.RemoteException;

import java.util.function.IntConsumer;

/** Private same-UID bounded command channel; never writes handoffs to Intents or disk. */
final class DevourVpnIpc extends Binder {
    static final String ACTION_BIND = "app.devour.client.action.PRIVATE_BIND";
    private static final String DESCRIPTOR = "app.devour.client.PrivateVpn.v1";
    private static final int QUERY = 1;
    private static final int START = 2;
    private static final int PLAN = 3;
    private static final int STOP = 4;
    private static final int SNAPSHOT = 5;
    private static final int OWNED_STOP = 6;
    private static final int PLAN_V2 = 7;
    private static final int RENEWAL_REQUEST = 8;
    private static final int RENEWAL_COMPLETE = 9;
    private static final int RENEWAL_COMPLETE_V2 = 10;
    private static final int RENEWAL_NETWORK = 11;
    // RAM traffic journal (ROADMAP 18): long since, int setEnabled -> CBOR.
    private static final int TRAFFIC_JOURNAL = 12;
    private static final int CLEAR_USER_STOP = 13;
    private static final int MAX_JOURNAL_BYTES = 1024 * 1024;
    // RBPR0001, attempt serial, candidate digest, profile binding, revision and session epoch.
    static final int RENEWAL_CONTEXT_BYTES = 128;
    private static final Object CONNECTION_LOCK = new Object();
    private static IBinder remote;
    private static boolean binding;
    private static Context application;
    private static final ServiceConnection CONNECTION = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder service) {
            synchronized (CONNECTION_LOCK) {
                remote = service;
                binding = false;
                CONNECTION_LOCK.notifyAll();
            }
        }
        @Override public void onServiceDisconnected(ComponentName name) { disconnected(); }
        @Override public void onBindingDied(ComponentName name) {
            synchronized (CONNECTION_LOCK) {
                disconnected();
                if (application != null) {
                    try { application.unbindService(this); } catch (RuntimeException ignored) { }
                }
            }
        }
        @Override public void onNullBinding(ComponentName name) { onBindingDied(name); }
    };

    private final DevourVpnService service;

    DevourVpnIpc(DevourVpnService service) { this.service = service; }

    @Override protected boolean onTransact(int code, Parcel data, Parcel reply, int flags)
            throws RemoteException {
        if (code == INTERFACE_TRANSACTION) {
            reply.writeString(DESCRIPTOR);
            return true;
        }
        if (Binder.getCallingUid() != Process.myUid()) throw new SecurityException("private VPN channel");
        data.enforceInterface(DESCRIPTOR);
        int maximumCommand = DevourVpnPlan.MAX_BYTES + 4096;
        if (data.dataAvail() > maximumCommand) throw new SecurityException("VPN command too large");
        byte[] response = null;
        try {
            if (code == QUERY) {
                if (data.dataAvail() != 0) throw new SecurityException("trailing VPN query");
                response = DevourVpnServiceContract.transact(service, 0);
            } else if (code == SNAPSHOT) {
                if (data.dataAvail() != 0) throw new SecurityException("trailing VPN snapshot");
                response = service.ownedSessionSnapshot();
            } else if (code == RENEWAL_REQUEST) {
                if (data.dataAvail() != 0) throw new SecurityException("trailing renewal query");
                response = service.profileRenewalRequest();
            } else if (code == RENEWAL_NETWORK) {
                if (data.dataAvail() != 0) throw new SecurityException("trailing renewal network query");
                Network network = service.profileRenewalNetwork();
                reply.writeNoException();
                reply.writeInt(network == null ? 0 : 1);
                if (network != null) network.writeToParcel(reply, 0);
                return true;
            } else if (code == RENEWAL_COMPLETE || code == RENEWAL_COMPLETE_V2) {
                byte[] expected = readBounded(data, RENEWAL_CONTEXT_BYTES);
                DevourVpnPlan renewed = null;
                try {
                    int[] reason = {code == RENEWAL_COMPLETE_V2
                            ? DevourProfileRenewalReason.workerFailure(data.readInt())
                            : DevourProfileRenewalReason.NO_HANDOFF};
                    int present = data.readInt();
                    if (present != 0 && present != 1) throw new SecurityException("renewal presence");
                    if (present == 1) {
                        renewed = readRenewalPlan(data, value -> reason[0] = value);
                        if (renewed != null) reason[0] = DevourProfileRenewalReason.ACCEPTED;
                    }
                    if (data.dataAvail() != 0) throw new SecurityException("trailing renewal result");
                    response = new byte[] {(byte) (service.completeProfileRenewal(expected, renewed, reason[0]) ? 1 : 0)};
                    renewed = null;
                } finally {
                    DevourVpnPreparedStartRegistry.wipe(expected);
                    if (renewed != null) renewed.close();
                }
            } else if (code == TRAFFIC_JOURNAL) {
                long since = data.readLong();
                int setEnabled = data.readInt();
                if (data.dataAvail() != 0 || since < 0 || setEnabled < -1 || setEnabled > 1)
                    throw new SecurityException("traffic journal query");
                response = service.trafficJournal(since, setEnabled);
            } else if (code == CLEAR_USER_STOP) {
                long expectedEpoch = data.readLong();
                if (data.dataAvail() != 0) throw new SecurityException("trailing user Stop epoch");
                response = service.clearUserStop(expectedEpoch);
            } else if (code == STOP) {
                if (data.dataAvail() != 0) throw new SecurityException("trailing VPN stop");
                service.stopFromOwner();
                response = DevourVpnServiceContract.transact(service, 0);
            } else if (code == OWNED_STOP) {
                byte[] expected = readBounded(data, 208);
                try {
                    if (data.dataAvail() != 0) throw new SecurityException("trailing VPN ownership");
                    response = service.stopOwnedSession(expected);
                }
                finally { DevourVpnPreparedStartRegistry.wipe(expected); }
            } else if (code == START) {
                byte[] handoff = readBounded(data, 131360);
                try {
                    Network network = data.readInt() == 1 ? Network.CREATOR.createFromParcel(data) : null;
                    if (data.dataAvail() != 0) throw new SecurityException("trailing VPN command");
                    response = DevourVpnServiceContract.requestTransferredStart(service, handoff, network);
                    handoff = null;
                } finally { DevourVpnPreparedStartRegistry.wipe(handoff); }
            } else if (code == PLAN || code == PLAN_V2) {
                int count = data.readInt();
                if (count < 1 || count > DevourVpnPlan.MAX_CANDIDATES) throw new SecurityException("VPN plan count");
                byte[][] handoffs = new byte[count][];
                byte[][] hashes = new byte[count][];
                byte[][] entries = new byte[count][];
                Network[] networks = new Network[count];
                DevourVpnPlan plan = null;
                boolean submitted = false;
                try {
                    int total = 16;
                    for (int index = 0; index < count; index++) {
                        hashes[index] = readBounded(data, 32);
                        if (code == PLAN_V2) entries[index] = readBounded(data, 32);
                        handoffs[index] = readBounded(data, 131360);
                        total += (code == PLAN_V2 ? 84 : 52) + handoffs[index].length;
                        if (total > DevourVpnPlan.MAX_BYTES) throw new SecurityException("VPN plan bytes");
                        networks[index] = data.readInt() == 1 ? Network.CREATOR.createFromParcel(data) : null;
                    }
                    if (data.dataAvail() != 0) throw new SecurityException("trailing VPN plan");
                    plan = code == PLAN_V2 ? DevourVpnPlan.validateOwned(handoffs, hashes, entries, networks)
                            : DevourVpnPlan.validateOwned(handoffs, hashes, networks);
                    submitted = plan != null;
                    response = service.startOwnedPlan(plan);
                    plan = null;
                } finally {
                    if (plan != null) plan.close();
                    // Accepted plans now own their arrays. Rejected arrays are wiped by validateOwned.
                    // Exceptions before validation must also wipe every allocated candidate.
                    if (!submitted) DevourVpnPlan.wipe(handoffs);
                }
            } else {
                return super.onTransact(code, data, reply, flags);
            }
            reply.writeNoException();
            reply.writeByteArray(response);
            return true;
        } finally {
            // Marshaling copies the response; release this server-owned clone on every path.
            DevourVpnPreparedStartRegistry.wipe(response);
        }
    }

    private static byte[] readBounded(Parcel parcel, int maximum) {
        int length = parcel.readInt();
        if (length < 1 || length > maximum || parcel.dataAvail() < length) throw new SecurityException("VPN buffer size");
        byte[] bytes = new byte[length];
        boolean accepted = false;
        try {
            parcel.readByteArray(bytes);
            accepted = true;
            return bytes;
        } finally {
            if (!accepted) DevourVpnPreparedStartRegistry.wipe(bytes);
        }
    }

    private static DevourVpnPlan readRenewalPlan(Parcel data, IntConsumer failure) {
        int count = data.readInt();
        if (count < 1 || count > DevourVpnPlan.MAX_CANDIDATES) throw new SecurityException("renewal plan count");
        byte[][] handoffs = new byte[count][];
        byte[][] hashes = new byte[count][];
        byte[][] entries = new byte[count][];
        Network[] networks = new Network[count];
        boolean accepted = false;
        try {
            int total = 16;
            for (int index = 0; index < count; ++index) {
                hashes[index] = readBounded(data, 32);
                entries[index] = readBounded(data, 32);
                handoffs[index] = readBounded(data, 131360);
                total += 84 + handoffs[index].length;
                if (total > DevourVpnPlan.MAX_BYTES) throw new SecurityException("renewal plan bytes");
                int present = data.readInt();
                if (present != 0 && present != 1) throw new SecurityException("renewal network presence");
                networks[index] = present == 1 ? Network.CREATOR.createFromParcel(data) : null;
            }
            DevourVpnPlan plan = DevourVpnPlan.validateOwned(handoffs, hashes, entries, networks, failure);
            accepted = plan != null;
            return plan;
        } finally {
            if (!accepted) DevourVpnPlan.wipe(handoffs);
        }
    }

    private static void writeBounded(Parcel parcel, byte[] bytes) {
        parcel.writeInt(bytes.length);
        parcel.writeByteArray(bytes);
    }

    private static void disconnected() {
        synchronized (CONNECTION_LOCK) {
            remote = null;
            binding = false;
            CONNECTION_LOCK.notifyAll();
        }
    }

    static void connect(Context context) { connection(context, false); }

    private static IBinder connection(Context context, boolean wait) {
        if (context == null) return null;
        synchronized (CONNECTION_LOCK) {
            if (remote != null && remote.isBinderAlive()) return remote;
            remote = null;
            if (!binding) {
                application = context.getApplicationContext();
                if (application == null) application = context;
                binding = true;
                try {
                    Intent intent = new Intent(application, DevourVpnService.class).setAction(ACTION_BIND);
                    if (!application.bindService(intent, CONNECTION, Context.BIND_AUTO_CREATE)) binding = false;
                } catch (RuntimeException unavailable) { binding = false; }
            }
            // Activity callbacks are on the main looper. Never block their Binder connection callback.
            if (wait && binding && Looper.myLooper() != Looper.getMainLooper()) {
                long deadline = android.os.SystemClock.elapsedRealtime() + 1500L;
                while (remote == null && binding) {
                    long remaining = deadline - android.os.SystemClock.elapsedRealtime();
                    if (remaining <= 0) break;
                    try { CONNECTION_LOCK.wait(remaining); }
                    catch (InterruptedException interrupted) { Thread.currentThread().interrupt(); break; }
                }
            }
            return remote;
        }
    }

    private interface Writer { void write(Parcel parcel); }

    private static byte[] call(Context context, int operation, Writer writer) {
        // Status and journal reads never wait for the VPN owner (like QUERY,
        // they may start binding it, which starts no tunnel).
        IBinder binder = connection(context, operation != QUERY && operation != SNAPSHOT
                && operation != TRAFFIC_JOURNAL);
        if (binder == null) return null;
        Parcel request = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        byte[] response = null;
        try {
            request.writeInterfaceToken(DESCRIPTOR);
            if (writer != null) writer.write(request);
            if (!binder.transact(operation, request, reply, 0)) return null;
            reply.readException();
            response = reply.createByteArray();
            int maximum = operation == RENEWAL_REQUEST ? RENEWAL_CONTEXT_BYTES
                    : operation == TRAFFIC_JOURNAL ? MAX_JOURNAL_BYTES : 208;
            if (response == null || response.length > maximum || reply.dataAvail() != 0
                    || (operation == RENEWAL_REQUEST && response.length != RENEWAL_CONTEXT_BYTES)) return null;
            byte[] accepted = response;
            response = null;
            return accepted;
        } catch (RemoteException | RuntimeException unavailable) {
            disconnected();
            return null;
        } finally {
            DevourVpnPreparedStartRegistry.wipe(response);
            // Requests can carry handoffs. Replies contain bounded metadata only.
            int requestSize = request.dataSize();
            request.setDataPosition(0);
            for (int offset = 0; offset < requestSize; offset += 4) request.writeInt(0);
            request.recycle();
            reply.recycle();
        }
    }

    static byte[] query(Context context) { return call(context, QUERY, null); }
    static byte[] snapshot(Context context) { return call(context, SNAPSHOT, null); }
    static byte[] clearUserStop(Context context, long epoch) {
        return call(context, CLEAR_USER_STOP, parcel -> parcel.writeLong(epoch));
    }
    static byte[] renewalRequest(Context context) { return call(context, RENEWAL_REQUEST, null); }
    /** Optional routing hint only: never bind to or create the VPN owner for it. */
    static Network preferredRenewalNetwork() {
        IBinder binder;
        synchronized (CONNECTION_LOCK) { binder = remote; }
        if (binder == null) return null;
        Parcel request = Parcel.obtain();
        Parcel reply = Parcel.obtain();
        try {
            request.writeInterfaceToken(DESCRIPTOR);
            if (!binder.transact(RENEWAL_NETWORK, request, reply, 0)) return null;
            reply.readException();
            int present = reply.readInt();
            if (present != 0 && present != 1) return null;
            Network network = present == 1 ? Network.CREATOR.createFromParcel(reply) : null;
            return reply.dataAvail() == 0 ? network : null;
        } catch (RemoteException | RuntimeException unavailable) {
            return null;
        } finally {
            request.recycle();
            reply.recycle();
        }
    }
    static boolean completeRenewal(Context context, byte[] expected, byte[] handoff) {
        DevourVpnPlan plan = null;
        try {
            if (expected == null || expected.length != RENEWAL_CONTEXT_BYTES
                    || (handoff != null && handoff.length > DevourVpnPlan.MAX_BYTES)) return false;
            int[] reason = {DevourProfileRenewalReason.NO_HANDOFF};
            plan = handoff == null ? null : DevourVpnPlan.consumeOwned(handoff, value -> reason[0] = value);
            final DevourVpnPlan transferred = plan;
            byte[] result = call(context, RENEWAL_COMPLETE_V2, parcel -> {
                writeBounded(parcel, expected);
                parcel.writeInt(transferred == null
                        ? DevourProfileRenewalReason.workerFailure(reason[0]) : DevourProfileRenewalReason.ACCEPTED);
                parcel.writeInt(transferred == null ? 0 : 1);
                if (transferred != null) {
                    parcel.writeInt(transferred.handoffs.length);
                    for (int index = 0; index < transferred.handoffs.length; ++index) {
                        writeBounded(parcel, transferred.candidateHashes[index]);
                        writeBounded(parcel, transferred.entryDigests[index]);
                        writeBounded(parcel, transferred.handoffs[index]);
                        parcel.writeInt(1);
                        transferred.networks[index].writeToParcel(parcel, 0);
                    }
                }
            });
            return result != null && result.length == 1 && result[0] == 1;
        } finally {
            if (plan != null) plan.close();
            DevourVpnPreparedStartRegistry.wipe(handoff);
        }
    }
    static byte[] trafficJournal(Context context, long since, int setEnabled) {
        if (since < 0 || setEnabled < -1 || setEnabled > 1) return null;
        return call(context, TRAFFIC_JOURNAL, parcel -> {
            parcel.writeLong(since);
            parcel.writeInt(setEnabled);
        });
    }
    static byte[] stop(Context context) { return call(context, STOP, null); }
    static byte[] stopOwned(Context context, byte[] expected) {
        if (expected == null || (expected.length != 208 && expected.length != 164)) return null;
        return call(context, OWNED_STOP, parcel -> writeBounded(parcel, expected));
    }

    static byte[] start(Context context, byte[] handoff, byte[] token) {
        try {
            if (handoff == null || handoff.length < 40 || handoff.length > 131360) return null;
            Network network = DevourAndroidPlatformRuntime.consumePreparedNetwork(token);
            if (network == null) return null;
            return call(context, START, parcel -> {
                writeBounded(parcel, handoff);
                parcel.writeInt(1);
                network.writeToParcel(parcel, 0);
            });
        } finally {
            DevourVpnPreparedStartRegistry.wipe(handoff);
            DevourVpnPreparedStartRegistry.wipe(token);
        }
    }

    static byte[] startPlan(Context context, byte[] bytes) {
        DevourVpnPlan plan = DevourVpnPlan.consumeOwned(bytes);
        if (plan == null) return null;
        try {
            return call(context, plan.entryMetadataAvailable ? PLAN_V2 : PLAN, parcel -> {
                parcel.writeInt(plan.handoffs.length);
                for (int index = 0; index < plan.handoffs.length; index++) {
                    writeBounded(parcel, plan.candidateHashes[index]);
                    if (plan.entryMetadataAvailable) writeBounded(parcel, plan.entryDigests[index]);
                    writeBounded(parcel, plan.handoffs[index]);
                    parcel.writeInt(1);
                    plan.networks[index].writeToParcel(parcel, 0);
                }
            });
        } finally { plan.close(); }
    }
}
