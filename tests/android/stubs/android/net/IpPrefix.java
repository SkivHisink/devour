package android.net;

import java.net.InetAddress;

/** Minimal immutable IpPrefix for host-only OpenVPN TunBuilder tests. */
public final class IpPrefix {
    public final InetAddress address;
    public final int prefixLength;

    public IpPrefix(InetAddress address, int prefixLength) {
        this.address = address;
        this.prefixLength = prefixLength;
    }
}
