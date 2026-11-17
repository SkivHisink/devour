package android.net;

public final class NetworkCapabilities {
    public static final int NET_CAPABILITY_INTERNET = 12;
    public static final int NET_CAPABILITY_VALIDATED = 16;
    public static final int NET_CAPABILITY_NOT_VPN = 15;
    public static final int TRANSPORT_VPN = 4;
    private final boolean eligible;
    private final boolean vpn;
    public NetworkCapabilities(boolean eligible) { this(eligible, false); }
    public NetworkCapabilities(boolean eligible, boolean vpn) { this.eligible = eligible; this.vpn = vpn; }
    public boolean hasCapability(int capability) { return eligible; }
    public boolean hasTransport(int transport) { return vpn && transport == TRANSPORT_VPN; }
}
