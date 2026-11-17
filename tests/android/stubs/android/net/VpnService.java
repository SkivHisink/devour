package android.net;

import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.os.ParcelFileDescriptor;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/** Minimal VpnService/Builder surface for host-only data-plane contracts. */
public class VpnService extends Service {
    private static boolean consentRequired = true;
    private static int prepareCalls;
    public static RuntimeException prepareFailureForContract;

    private final ArrayList<String> events = new ArrayList<>();
    private final BuilderState builderState = new BuilderState();
    private boolean protectResult = true;
    private int establishedFileDescriptor = 700;

    public static Intent prepare(Context context) {
        prepareCalls++;
        if (prepareFailureForContract != null) throw prepareFailureForContract;
        return consentRequired ? new Intent() : null;
    }

    public static void resetPrepareCallsForContract() {
        prepareCalls = 0;
    }

    public static int prepareCallsForContract() {
        return prepareCalls;
    }

    public static void setConsentRequiredForContract(boolean required) {
        consentRequired = required;
    }

    public void onRevoke() {
    }

    public boolean protect(int socketFileDescriptor) {
        events.add("protect:" + socketFileDescriptor);
        return protectResult;
    }

    public void setProtectResult(boolean protectResult) {
        this.protectResult = protectResult;
    }

    public List<String> events() {
        return events;
    }

    public BuilderState builderState() {
        return builderState;
    }

    public final class Builder {
        public Builder setSession(String session) {
            builderState.session = session;
            return this;
        }

        public Builder setMtu(int mtu) {
            builderState.mtu = mtu;
            return this;
        }

        public Builder setBlocking(boolean blocking) {
            builderState.blocking = blocking;
            return this;
        }

        public Builder addAddress(InetAddress address, int prefixLength) {
            builderState.addresses.add(new PrefixEntry(address, prefixLength));
            return this;
        }

        public Builder addDnsServer(InetAddress address) {
            builderState.dnsServers.add(address);
            return this;
        }

        public Builder addRoute(InetAddress address, int prefixLength) {
            builderState.routes.add(new PrefixEntry(address, prefixLength));
            return this;
        }

        public Builder excludeRoute(IpPrefix prefix) {
            builderState.excludedRoutes.add(prefix);
            return this;
        }

        public Builder addSearchDomain(String domain) {
            builderState.searchDomains.add(domain);
            return this;
        }

        public Builder allowFamily(int family) {
            builderState.allowedFamilies.add(family);
            return this;
        }

        public Builder setUnderlyingNetworks(Network[] networks) {
            builderState.underlyingNetworks = networks == null
                    ? null : networks.clone();
            return this;
        }

        public ParcelFileDescriptor establish() {
            builderState.establishCalls++;
            return new ParcelFileDescriptor(establishedFileDescriptor);
        }
    }

    public static final class BuilderState {
        public String session;
        public int mtu;
        public boolean blocking = true;
        public int establishCalls;
        public Network[] underlyingNetworks;
        public final ArrayList<PrefixEntry> addresses = new ArrayList<>();
        public final ArrayList<InetAddress> dnsServers = new ArrayList<>();
        public final ArrayList<PrefixEntry> routes = new ArrayList<>();
        public final ArrayList<IpPrefix> excludedRoutes = new ArrayList<>();
        public final ArrayList<String> searchDomains = new ArrayList<>();
        public final ArrayList<Integer> allowedFamilies = new ArrayList<>();
    }

    public static final class PrefixEntry {
        public final InetAddress address;
        public final int prefixLength;

        private PrefixEntry(InetAddress address, int prefixLength) {
            this.address = address;
            this.prefixLength = prefixLength;
        }
    }
}
