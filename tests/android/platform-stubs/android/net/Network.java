package android.net;

import java.net.InetAddress;

/** In-memory identity and optional synthetic DNS; no real DNS or sockets. */
public final class Network {
    private final long handle;
    private final InetAddress[] syntheticAnswers;
    public int dnsQueriesForContract;
    public Network(long handle) { this(handle, null); }
    public Network(long handle, InetAddress[] answers) {
        this.handle = handle;
        this.syntheticAnswers = answers == null ? null : answers.clone();
    }
    public long getNetworkHandle() { return handle; }
    public InetAddress[] getAllByName(String hostname) {
        if (syntheticAnswers == null) throw new AssertionError("unexpected DNS operation");
        if (!"vpn.example.test".equals(hostname)) throw new AssertionError("unexpected synthetic hostname");
        dnsQueriesForContract++;
        return syntheticAnswers.clone();
    }
}
