package android.net;
import java.util.LinkedHashSet;
public final class ConnectivityManager {
    private NetworkCallback callback;
    private final LinkedHashSet<Network> networks = new LinkedHashSet<>();
    public void registerNetworkCallback(NetworkRequest request, NetworkCallback next) { callback = next; }
    public void unregisterNetworkCallback(NetworkCallback old) { if (callback == old) callback = null; }
    public Network[] getAllNetworks() { return networks.toArray(new Network[0]); }
    public int getConnectionOwnerUid(int protocol, java.net.InetSocketAddress local,
            java.net.InetSocketAddress remote) { return -1; }
    public NetworkCapabilities getNetworkCapabilities(Network network) { return new NetworkCapabilities(networks.contains(network)); }
    public void availableForContract(Network network) {
        networks.add(network);
        if (callback != null) callback.onCapabilitiesChanged(network, new NetworkCapabilities(true));
    }
    public void lostForContract(Network network) {
        networks.remove(network);
        if (callback != null) callback.onLost(network);
    }
    public static class NetworkCallback {
        public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) { }
        public void onLost(Network network) { }
    }
}
