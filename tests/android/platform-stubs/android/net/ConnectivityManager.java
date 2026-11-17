package android.net;

/** Callback scheduling is explicit, matching asynchronous Android delivery. */
public final class ConnectivityManager {
    private NetworkCallback callback;
    private Network active;
    private final java.util.Map<Network, NetworkCapabilities> capabilities = new java.util.HashMap<>();
    public void registerNetworkCallback(NetworkRequest request, NetworkCallback next) {
        callback = next;
    }
    public void unregisterNetworkCallback(NetworkCallback old) {
        if (callback == old) callback = null;
    }
    public Network getActiveNetwork() { return active; }
    public NetworkCapabilities getNetworkCapabilities(Network network) { return capabilities.get(network); }
    public void defaultVpnForContract(Network network) {
        active = network;
        capabilities.put(network, new NetworkCapabilities(false, true));
    }
    public void defaultUnobservedForContract(Network network) {
        active = network;
        capabilities.put(network, new NetworkCapabilities(true));
    }
    public void availableForContract(Network network) {
        active = network;
        capabilities.put(network, new NetworkCapabilities(true));
        callback.onCapabilitiesChanged(network, new NetworkCapabilities(true));
    }
    public void lostForContract(Network network) {
        if (active == network) active = null;
        capabilities.remove(network);
        callback.onLost(network);
    }
    public static class NetworkCallback {
        public void onCapabilitiesChanged(Network network, NetworkCapabilities capabilities) { }
        public void onLost(Network network) { }
        public void onUnavailable() { }
    }
}
