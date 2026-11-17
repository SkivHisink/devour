package android.net;
public final class NetworkCapabilities {
    public static final int NET_CAPABILITY_INTERNET = 12;
    public static final int NET_CAPABILITY_NOT_VPN = 15;
    public static final int NET_CAPABILITY_VALIDATED = 16;
    public static final int TRANSPORT_VPN = 4;
    private final boolean eligible;
    public NetworkCapabilities(boolean eligible) { this.eligible = eligible; }
    public boolean hasCapability(int capability) { return eligible; }
    public boolean hasTransport(int transport) { return false; }
}
