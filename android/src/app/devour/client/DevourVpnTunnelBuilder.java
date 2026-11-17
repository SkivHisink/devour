package app.devour.client;

import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Builds the only TUN from already-validated, non-secret RBMH metadata. */
final class DevourVpnTunnelBuilder {
    private DevourVpnTunnelBuilder() {
    }

    static ParcelFileDescriptor establish(
            VpnService owner,
            DevourPreparedPacketSession preparedSession) {
        if (owner == null || preparedSession == null) {
            return null;
        }
        try {
            if (preparedSession instanceof DevourPreparedUserspaceSession) {
                return establishUserspace(
                        owner,
                        (DevourPreparedUserspaceSession) preparedSession);
            }
            DevourMobileWireGuardHandoff handoff =
                    preparedSession.handoffForNativeEngine();
            Network network = preparedSession.underlayNetwork();
            VpnService.Builder builder = owner.new Builder();
            builder.setSession("Devour");
            builder.setMtu(handoff.mtu());
            builder.setBlocking(false);
            for (DevourMobileWireGuardHandoff.Prefix prefix
                    : handoff.interfaceAddresses()) {
                builder.addAddress(
                        InetAddress.getByAddress(
                                prefix.address().copyInetAddressBytes()),
                        prefix.prefixLength());
            }
            for (DevourMobileWireGuardHandoff.Address address
                    : handoff.dnsServers()) {
                builder.addDnsServer(InetAddress.getByAddress(
                        address.copyInetAddressBytes()));
            }
            for (DevourMobileWireGuardHandoff.Prefix prefix
                    : handoff.allowedNetworks()) {
                builder.addRoute(
                        InetAddress.getByAddress(
                                prefix.address().copyInetAddressBytes()),
                        prefix.prefixLength());
            }
            builder.setUnderlyingNetworks(new Network[]{network});
            return builder.establish();
        } catch (Throwable ignored) {
            return null;
        }
    }

    private static ParcelFileDescriptor establishUserspace(
            VpnService owner,
            DevourPreparedUserspaceSession session) throws Exception {
        VpnService.Builder builder = owner.new Builder();
        builder.setSession("Devour");
        builder.setMtu(session.mtu());
        builder.setBlocking(false);
        builder.addAddress(InetAddress.getByAddress(
                new byte[]{(byte) 172, 19, 0, 1}), 30);
        builder.addAddress(InetAddress.getByAddress(new byte[]{
                (byte) 0xfd, (byte) 0xfe, (byte) 0xdc, (byte) 0xba,
                (byte) 0x98, 0x76, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}), 126);
        builder.addDnsServer(InetAddress.getByAddress(
                new byte[]{1, 1, 1, 1}));
        builder.addDnsServer(InetAddress.getByAddress(new byte[]{
                0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0x11, 0x11}));
        for (RoutePrefix route : userspaceRoutes(session.excludeLan())) {
            builder.addRoute(InetAddress.getByAddress(route.address), route.bits);
        }
        builder.setUnderlyingNetworks(new Network[]{session.underlayNetwork()});
        return builder.establish();
    }

    private static List<RoutePrefix> userspaceRoutes(boolean excludeLan) {
        ArrayList<RoutePrefix> routes = new ArrayList<>();
        routes.add(new RoutePrefix(new byte[4], 0));
        routes.add(new RoutePrefix(new byte[16], 0));
        if (!excludeLan) {
            return routes;
        }
        for (RoutePrefix excluded : new RoutePrefix[]{
                prefix(new byte[]{10, 0, 0, 0}, 8),
                prefix(new byte[]{(byte) 172, 16, 0, 0}, 12),
                prefix(new byte[]{(byte) 192, (byte) 168, 0, 0}, 16),
                prefix(new byte[]{(byte) 169, (byte) 254, 0, 0}, 16),
                prefix(new byte[]{(byte) 0xfc, 0, 0, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0}, 7),
                prefix(new byte[]{(byte) 0xfe, (byte) 0x80, 0, 0, 0, 0,
                        0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 10),
        }) {
            routes = subtract(routes, excluded);
        }
        return routes;
    }

    private static ArrayList<RoutePrefix> subtract(
            List<RoutePrefix> routes,
            RoutePrefix excluded) {
        ArrayList<RoutePrefix> result = new ArrayList<>();
        for (RoutePrefix route : routes) {
            subtractOne(route, excluded, result);
        }
        return result;
    }

    private static void subtractOne(
            RoutePrefix route,
            RoutePrefix excluded,
            List<RoutePrefix> output) {
        if (route.address.length != excluded.address.length
                || !overlaps(route, excluded)) {
            output.add(route);
            return;
        }
        if (excluded.bits <= route.bits) {
            return;
        }
        RoutePrefix left = new RoutePrefix(route.address.clone(), route.bits + 1);
        byte[] rightAddress = route.address.clone();
        int byteIndex = route.bits / 8;
        int bitMask = 1 << (7 - (route.bits % 8));
        rightAddress[byteIndex] = (byte) (rightAddress[byteIndex] | bitMask);
        RoutePrefix right = new RoutePrefix(rightAddress, route.bits + 1);
        subtractOne(left, excluded, output);
        subtractOne(right, excluded, output);
    }

    private static boolean overlaps(RoutePrefix left, RoutePrefix right) {
        int comparedBits = Math.min(left.bits, right.bits);
        int fullBytes = comparedBits / 8;
        for (int index = 0; index < fullBytes; ++index) {
            if (left.address[index] != right.address[index]) {
                return false;
            }
        }
        int remaining = comparedBits % 8;
        if (remaining == 0) {
            return true;
        }
        int mask = 0xff << (8 - remaining);
        return (left.address[fullBytes] & mask)
                == (right.address[fullBytes] & mask);
    }

    private static RoutePrefix prefix(byte[] address, int bits) {
        return new RoutePrefix(address, bits);
    }

    private static final class RoutePrefix {
        final byte[] address;
        final int bits;

        RoutePrefix(byte[] address, int bits) {
            this.address = Arrays.copyOf(address, address.length);
            this.bits = bits;
        }
    }
}
