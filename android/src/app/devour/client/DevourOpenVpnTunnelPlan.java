package app.devour.client;

import android.net.Network;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.List;

/** Bounded non-secret TunBuilderBase plan populated only by OpenVPN 3 Core. */
final class DevourOpenVpnTunnelPlan {
    private static final int MAXIMUM_ADDRESSES = 8;
    private static final int MAXIMUM_ROUTES = 128;
    private static final int MAXIMUM_DNS = 8;
    private static final int MAXIMUM_SEARCH_DOMAINS = 8;

    private final List<Address> addresses = new ArrayList<>();
    private final List<Route> includedRoutes = new ArrayList<>();
    private final List<Route> excludedRoutes = new ArrayList<>();
    private final List<InetAddress> dnsServers = new ArrayList<>();
    private final List<String> searchDomains = new ArrayList<>();
    private String remoteAddress;
    private int mtu;
    private boolean rerouteIpv4;
    private boolean rerouteIpv6;
    private boolean allowIpv4;
    private boolean allowIpv6;
    private boolean started;
    private boolean established;

    synchronized boolean reset() {
        if (established) {
            return false;
        }
        addresses.clear();
        includedRoutes.clear();
        excludedRoutes.clear();
        dnsServers.clear();
        searchDomains.clear();
        remoteAddress = null;
        mtu = 0;
        rerouteIpv4 = false;
        rerouteIpv6 = false;
        allowIpv4 = false;
        allowIpv6 = false;
        started = true;
        return true;
    }

    synchronized boolean setRemote(String address, boolean ipv6) {
        InetAddress parsed = parseAddress(address, ipv6);
        if (!mutable() || parsed == null || remoteAddress != null) {
            return false;
        }
        remoteAddress = parsed.getHostAddress();
        return true;
    }

    synchronized boolean addAddress(
            String address,
            int prefixLength,
            String gateway,
            boolean ipv6,
            boolean net30) {
        InetAddress parsed = parseAddress(address, ipv6);
        if (!mutable() || parsed == null || !validPrefix(prefixLength, ipv6)
                || addresses.size() >= MAXIMUM_ADDRESSES
                || (gateway != null && !gateway.isEmpty()
                && parseAddress(gateway, ipv6) == null)) {
            return false;
        }
        // Android's Builder accepts the already-normalized local/prefix pair;
        // OpenVPN 3 has already applied net30 topology semantics.
        addresses.add(new Address(parsed, prefixLength));
        return true;
    }

    synchronized boolean reroute(boolean ipv4, boolean ipv6) {
        if (!mutable() || (!ipv4 && !ipv6)) {
            return false;
        }
        rerouteIpv4 |= ipv4;
        rerouteIpv6 |= ipv6;
        return true;
    }

    synchronized boolean addRoute(
            String address,
            int prefixLength,
            boolean ipv6,
            boolean excluded) {
        InetAddress parsed = parseAddress(address, ipv6);
        List<Route> target = excluded ? excludedRoutes : includedRoutes;
        if (!mutable() || parsed == null || !validPrefix(prefixLength, ipv6)
                || target.size() >= MAXIMUM_ROUTES) {
            return false;
        }
        target.add(new Route(parsed, prefixLength));
        return true;
    }

    synchronized boolean addDns(String address) {
        InetAddress parsed = parseAddress(address, address != null
                && address.indexOf(':') >= 0);
        if (!mutable() || parsed == null || dnsServers.size() >= MAXIMUM_DNS) {
            return false;
        }
        dnsServers.add(parsed);
        return true;
    }

    synchronized boolean addSearchDomain(String domain) {
        if (!mutable() || !canonicalDomain(domain)
                || searchDomains.size() >= MAXIMUM_SEARCH_DOMAINS) {
            return false;
        }
        searchDomains.add(domain);
        return true;
    }

    synchronized boolean setMtu(int value) {
        if (!mutable() || value < 1280 || value > 9000 || mtu != 0) {
            return false;
        }
        mtu = value;
        return true;
    }

    synchronized boolean setAllowFamily(int family, boolean allow) {
        if (!mutable() || (family != 2 && family != 10)) {
            return false;
        }
        if (family == 2) {
            allowIpv4 = allow;
        } else {
            allowIpv6 = allow;
        }
        return true;
    }

    synchronized ParcelFileDescriptor establish(
            VpnService owner,
            Network network) {
        if (!mutable() || owner == null || network == null
                || remoteAddress == null || mtu == 0 || addresses.isEmpty()) {
            return null;
        }
        try {
            VpnService.Builder builder = owner.new Builder();
            builder.setSession("Devour");
            builder.setMtu(mtu);
            builder.setBlocking(false);
            builder.setUnderlyingNetworks(new Network[]{network});
            for (Address address : addresses) {
                builder.addAddress(address.address, address.prefixLength);
            }
            for (Route route : includedRoutes) {
                builder.addRoute(route.address, route.prefixLength);
            }
            if (rerouteIpv4) {
                builder.addRoute(InetAddress.getByAddress(new byte[4]), 0);
            }
            if (rerouteIpv6) {
                builder.addRoute(InetAddress.getByAddress(new byte[16]), 0);
            }
            if (!excludedRoutes.isEmpty()) {
                if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
                    return null;
                }
                for (Route route : excludedRoutes) {
                    builder.excludeRoute(new android.net.IpPrefix(
                            route.address, route.prefixLength));
                }
            }
            if (allowIpv4) {
                builder.allowFamily(android.system.OsConstants.AF_INET);
            }
            if (allowIpv6) {
                builder.allowFamily(android.system.OsConstants.AF_INET6);
            }
            for (InetAddress server : dnsServers) {
                builder.addDnsServer(server);
            }
            for (String domain : searchDomains) {
                builder.addSearchDomain(domain);
            }
            ParcelFileDescriptor result = builder.establish();
            established = result != null;
            return result;
        } catch (Throwable ignored) {
            return null;
        }
    }

    synchronized void teardown() {
        established = false;
        started = false;
        addresses.clear();
        includedRoutes.clear();
        excludedRoutes.clear();
        dnsServers.clear();
        searchDomains.clear();
        remoteAddress = null;
    }

    private boolean mutable() {
        return started && !established;
    }

    private static InetAddress parseAddress(String value, boolean ipv6) {
        try {
            if (value == null || value.isEmpty()
                    || (value.indexOf(':') >= 0) != ipv6
                    || !numericAddressCharacters(value, ipv6)) {
                return null;
            }
            InetAddress parsed = InetAddress.getByName(value);
            return parsed.getHostAddress().indexOf(':') >= 0 == ipv6
                    ? parsed : null;
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static boolean numericAddressCharacters(
            String value,
            boolean ipv6) {
        int dots = 0;
        int colons = 0;
        for (int index = 0; index < value.length(); ++index) {
            char current = value.charAt(index);
            if (current == '.') {
                ++dots;
                continue;
            }
            if (current == ':') {
                ++colons;
                continue;
            }
            if (current >= '0' && current <= '9') {
                continue;
            }
            if (ipv6 && ((current >= 'a' && current <= 'f')
                    || (current >= 'A' && current <= 'F'))) {
                continue;
            }
            return false;
        }
        return ipv6 ? colons >= 2 : dots == 3;
    }

    private static boolean validPrefix(int prefixLength, boolean ipv6) {
        return prefixLength >= 0 && prefixLength <= (ipv6 ? 128 : 32);
    }

    private static boolean canonicalDomain(String value) {
        if (value == null || value.length() < 1 || value.length() > 253
                || value.startsWith(".") || value.endsWith(".")) {
            return false;
        }
        int labelLength = 0;
        for (int index = 0; index < value.length(); ++index) {
            char current = value.charAt(index);
            if (current == '.') {
                if (labelLength < 1 || labelLength > 63
                        || value.charAt(index - 1) == '-') {
                    return false;
                }
                labelLength = 0;
                continue;
            }
            if (!((current >= 'a' && current <= 'z')
                    || (current >= '0' && current <= '9')
                    || (current == '-' && labelLength > 0))) {
                return false;
            }
            ++labelLength;
        }
        return labelLength > 0 && labelLength <= 63
                && value.charAt(value.length() - 1) != '-';
    }

    private static final class Address {
        final InetAddress address;
        final int prefixLength;

        Address(InetAddress address, int prefixLength) {
            this.address = address;
            this.prefixLength = prefixLength;
        }
    }

    private static final class Route {
        final InetAddress address;
        final int prefixLength;

        Route(InetAddress address, int prefixLength) {
            this.address = address;
            this.prefixLength = prefixLength;
        }
    }
}
