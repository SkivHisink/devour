package app.devour.client;

import android.net.Network;
import android.net.VpnService;
import android.os.ParcelFileDescriptor;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class DevourVpnDataPlaneContractTests {
    private DevourVpnDataPlaneContractTests() {
    }

    public static void main(String[] args) throws Exception {
        preparedRegistryTransfersOnceAndWipesEveryRejectedOwner();
        preparedRegistryDispatchesAmneziaWithoutEngineConfusion();
        preparedRegistryDispatchesUserspaceEnginesAndRejectsEndpointConfusion();
        tunnelBuilderUsesOnlyValidatedHandoffMetadata();
        userspaceTunnelBuilderHonorsMtuAndLanExclusion();
        preparedRegistryDispatchesOpenVpnAndWipesSecrets();
        openVpnTunBuilderPlanIsBoundedAndExact();
        socketRouterProtectsBeforeBindingAndClosesDuplicate();
        protectFailurePreventsBinding();
        schema2NativeDeadlineChecksFailClosed();
        schema2RegistryPreservesLeaseAndConsumesOnce();
        System.out.println("11/11 Java Android data-plane contract tests passed");
    }

    private static void schema2NativeDeadlineChecksFailClosed() {
        String boot = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        DevourMobileProtocolHandoff protocol = DevourMobileProtocolHandoff.parseOwned(
                DevourProtocolHandoffTestFixture.withValidity(
                        DevourProtocolHandoffTestFixture.wrapXrayReality()));
        expect(protocol != null && protocol.validity() != null, "schema2 native parser rejected fixture");
        DevourMobileProtocolHandoff.Validity validity = protocol.validity();
        expect(validity.permits(1000L, 5000L, boot, true), "valid native start rejected");
        expect(validity.deadlineElapsedMilliseconds() == 205000L, "native hard stop drifted");
        expect(validity.permits(1000L, 104999L, boot, true), "new connect rejected before boundary");
        expect(!validity.permits(1000L, 105000L, boot, true), "suspend elapsed crossed offline deadline");
        expect(!validity.permits(1000L, 5000L, boot, true), "clock rollback revived rejected lease");
        protocol.close();

        protocol = DevourMobileProtocolHandoff.parseOwned(
                DevourProtocolHandoffTestFixture.withValidity(
                        DevourProtocolHandoffTestFixture.wrapXrayReality()));
        expect(protocol.validity().permits(1000L, 105000L, boot, false),
                "continuation grace rejected");
        expect(!protocol.validity().permits(1000L, 205000L, boot, false),
                "existing tunnel continued at hard boundary");
        protocol.close();
        protocol = DevourMobileProtocolHandoff.parseOwned(
                DevourProtocolHandoffTestFixture.withValidity(
                        DevourProtocolHandoffTestFixture.wrapXrayReality()));
        expect(!protocol.validity().permits(1000L, 5000L, "new-boot", true),
                "reboot admitted old native handoff");
        protocol.close();
        byte[] malformed = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapXrayReality());
        Arrays.fill(malformed, 88, 96, (byte) 0);
        expect(DevourMobileProtocolHandoff.parseOwned(malformed) == null && allZero(malformed),
                "zero epoch accepted or rejected native secret retained");
    }

    private static void schema2RegistryPreservesLeaseAndConsumesOnce() {
        DevourVpnPreparedStartRegistry.clear();
        byte[] handoff = DevourProtocolHandoffTestFixture.withValidity(
                DevourProtocolHandoffTestFixture.wrapXrayReality());
        byte[] token = routeToken();
        expect(DevourVpnPreparedStartRegistry.installOwned(handoff, token, ignored -> new Network()),
                "schema2 registry rejected valid handoff");
        DevourVpnPreparedStartRegistry.PreparedStart start = DevourVpnPreparedStartRegistry.takeStart();
        expect(start != null && start.validity != null && start.session != null &&
                DevourVpnPreparedStartRegistry.takeStart() == null,
                "schema2 lease was dropped or handoff replayed");
        expect(allZero(handoff) && allZero(token), "schema2 ownership transfer retained caller secrets");
        start.session.close();
    }

    private static void
    preparedRegistryDispatchesUserspaceEnginesAndRejectsEndpointConfusion() {
        for (byte[] envelope : new byte[][]{
                DevourProtocolHandoffTestFixture.wrapXrayReality(),
                DevourProtocolHandoffTestFixture.wrapHysteria2(false),
                DevourProtocolHandoffTestFixture.wrapHysteria2("hy2_client", false),
        }) {
            DevourVpnPreparedStartRegistry.clear();
            Network network = new Network();
            byte[] token = routeToken();
            expect(DevourVpnPreparedStartRegistry.installOwned(
                            envelope, token, ignored -> network),
                    "valid userspace prepared start was rejected");
            DevourPreparedPacketSession prepared =
                    DevourVpnPreparedStartRegistry.take();
            expect(prepared instanceof DevourPreparedUserspaceSession
                            && prepared.underlayNetwork() == network,
                    "userspace registry dispatch changed type or underlay");
            byte[] secret = prepared.secretPayloadForNativeEngine();
            expect(secret.length > 32 && !allZero(secret),
                    "userspace engine lost its typed configuration");
            prepared.close();
            expect(allZero(secret) && allZero(token),
                    "userspace prepared ownership was not wiped");
        }

        byte[] confused =
                DevourProtocolHandoffTestFixture.wrapXrayReality();
        confused[20] ^= 1;
        byte[] token = routeToken();
        expect(!DevourVpnPreparedStartRegistry.installOwned(
                        confused, token, ignored -> new Network()),
                "outer/typed endpoint confusion was accepted");
        expect(allZero(confused) && allZero(token),
                "rejected userspace ownership was not wiped");
    }

    private static void preparedRegistryTransfersOnceAndWipesEveryRejectedOwner() {
        DevourVpnPreparedStartRegistry.clear();
        Network firstNetwork = new Network();
        byte[] firstPayload = validPayload();
        byte[] firstToken = routeToken();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        firstPayload,
                        firstToken,
                        ignored -> firstNetwork),
                "first prepared start was rejected");
        expect(DevourVpnPreparedStartRegistry.pendingEngine()
                        == DevourMobileProtocolHandoff.ENGINE_WIREGUARD,
                "registry did not expose the selected engine gate");
        expect(allZero(firstToken), "accepted route token was not wiped");

        byte[] rejectedPayload = validPayload();
        byte[] rejectedToken = routeToken();
        expect(!DevourVpnPreparedStartRegistry.installOwned(
                        rejectedPayload,
                        rejectedToken,
                        ignored -> new Network()),
                "second writer replaced the pending prepared start");
        expect(allZero(rejectedPayload) && allZero(rejectedToken),
                "rejected writer retained owned secret bytes");

        DevourPreparedPacketSession taken =
                DevourVpnPreparedStartRegistry.take();
        expect(taken != null
                        && taken.engine()
                        == DevourMobileProtocolHandoff.ENGINE_WIREGUARD
                        && taken.underlayNetwork() == firstNetwork,
                "registry did not transfer the original prepared session");
        expect(DevourVpnPreparedStartRegistry.take() == null,
                "prepared session was returned more than once");
        expect(DevourVpnPreparedStartRegistry.pendingEngine() == 0,
                "taken registry retained the selected engine gate");
        taken.close();
        expect(allZero(firstPayload), "taken handoff was not wiped on close");

        byte[] clearedPayload = validPayload();
        byte[] clearedToken = routeToken();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        clearedPayload,
                        clearedToken,
                        ignored -> firstNetwork),
                "clear-path setup failed");
        DevourVpnPreparedStartRegistry.clear();
        expect(allZero(clearedPayload),
                "registry clear did not wipe the pending handoff");
    }

    private static void preparedRegistryDispatchesAmneziaWithoutEngineConfusion() {
        DevourVpnPreparedStartRegistry.clear();
        Network network = new Network();
        byte[] wireGuardEnvelope = validPayload();
        DevourMobileProtocolHandoff wireGuard =
                DevourMobileProtocolHandoff.parseOwned(wireGuardEnvelope);
        expect(wireGuard != null, "AWG fixture WireGuard decode failed");
        byte[] nested = wireGuard.takeEnginePayload();
        wireGuard.close();
        byte[] amnezia =
                DevourProtocolHandoffTestFixture.makeAmneziaWireGuard(nested);
        byte[] envelope =
                DevourProtocolHandoffTestFixture.wrapAmneziaWireGuard(amnezia);
        byte[] token = routeToken();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        envelope,
                        token,
                        ignored -> network),
                "valid AWG prepared start was rejected");
        DevourPreparedPacketSession prepared =
                DevourVpnPreparedStartRegistry.take();
        expect(prepared != null
                        && prepared.engine()
                        == DevourMobileProtocolHandoff.ENGINE_AMNEZIA_WIREGUARD
                        && prepared.underlayNetwork() == network,
                "AWG registry dispatch changed engine or underlay");
        byte[] nativePayload = prepared.secretPayloadForNativeEngine();
        expect(nativePayload.length == 64 + nested.length
                        && nativePayload[0] == 'R'
                        && nativePayload[1] == 'B'
                        && nativePayload[2] == 'M'
                        && nativePayload[3] == 'A',
                "AWG prepared session exposed a confused native payload");
        prepared.close();
        expect(allZero(nativePayload) && allZero(token),
                "AWG prepared ownership was not wiped");
    }

    private static void tunnelBuilderUsesOnlyValidatedHandoffMetadata()
            throws Exception {
        VpnService owner = new VpnService();
        Network network = new Network();
        byte[] payload = validPayload();
        DevourPreparedWireGuardSession prepared = prepared(payload, network);

        ParcelFileDescriptor tunnel =
                DevourVpnTunnelBuilder.establish(owner, prepared);
        VpnService.BuilderState state = owner.builderState();
        expect(tunnel != null && state.establishCalls == 1,
                "validated TUN was not established exactly once");
        expect("Devour".equals(state.session)
                        && state.mtu == 1280 && !state.blocking,
                "TUN session, MTU, or blocking mode changed");
        expect(state.underlyingNetworks != null
                        && state.underlyingNetworks.length == 1
                        && state.underlyingNetworks[0] == network,
                "TUN did not retain the exact prepared underlay");
        expect(state.addresses.size() == 1
                        && state.addresses.get(0).prefixLength == 24
                        && Arrays.equals(
                                state.addresses.get(0).address.getAddress(),
                                new byte[]{10, 0, 0, 2}),
                "interface address metadata changed");
        expect(state.dnsServers.size() == 1
                        && Arrays.equals(
                                state.dnsServers.get(0).getAddress(),
                                new byte[]{1, 1, 1, 1}),
                "DNS metadata changed");
        expect(state.routes.size() == 2
                        && state.routes.get(0).prefixLength == 0
                        && state.routes.get(0).address.getAddress().length == 4
                        && state.routes.get(1).prefixLength == 0
                        && state.routes.get(1).address.getAddress().length == 16,
                "dual-stack default routes changed");

        tunnel.close();
        prepared.close();
        expect(allZero(payload), "builder test retained the RBMH payload");
    }

    private static void preparedRegistryDispatchesOpenVpnAndWipesSecrets() {
        DevourVpnPreparedStartRegistry.clear();
        byte[] envelope = DevourProtocolHandoffTestFixture.wrapOpenVpn();
        byte[] token = routeToken();
        Network network = new Network();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        envelope, token, ignored -> network),
                "valid OpenVPN prepared start was rejected");
        DevourPreparedPacketSession generic =
                DevourVpnPreparedStartRegistry.take();
        expect(generic instanceof DevourPreparedOpenVpnSession
                        && generic.engine()
                        == DevourMobileProtocolHandoff.ENGINE_OPENVPN
                        && generic.underlayNetwork() == network,
                "OpenVPN registry dispatch changed engine/type/underlay");
        byte[] secret = generic.secretPayloadForNativeEngine();
        expect(secret.length > 64 && !allZero(secret),
                "OpenVPN typed CBOR was lost before the native parser");
        generic.close();
        expect(allZero(secret) && allZero(envelope) && allZero(token),
                "OpenVPN prepared ownership was not wiped");
    }

    private static void openVpnTunBuilderPlanIsBoundedAndExact()
            throws Exception {
        DevourOpenVpnTunnelPlan plan = new DevourOpenVpnTunnelPlan();
        expect(plan.reset()
                        && plan.setRemote("203.0.113.8", false)
                        && plan.addAddress(
                        "10.8.0.2", 24, "10.8.0.1", false, false)
                        && plan.reroute(true, false)
                        && plan.addRoute("10.9.0.0", 16, false, false)
                        && plan.addRoute("192.168.0.0", 16, false, true)
                        && plan.addDns("1.1.1.1")
                        && plan.addSearchDomain("corp.example")
                        && plan.setMtu(1500)
                        && plan.setAllowFamily(2, true),
                "OpenVPN TunBuilderBase plan rejected valid metadata");
        VpnService owner = new VpnService();
        Network network = new Network();
        ParcelFileDescriptor descriptor = plan.establish(owner, network);
        VpnService.BuilderState state = owner.builderState();
        expect(descriptor != null && state.establishCalls == 1
                        && state.mtu == 1500 && !state.blocking
                        && state.addresses.size() == 1
                        && state.routes.size() == 2
                        && state.excludedRoutes.size() == 1
                        && state.dnsServers.size() == 1
                        && state.searchDomains.equals(
                        Arrays.asList("corp.example"))
                        && state.allowedFamilies.equals(Arrays.asList(2))
                        && state.underlyingNetworks[0] == network,
                "OpenVPN server-negotiated Android TUN plan changed");
        expect(!plan.setMtu(1400) && !plan.reset(),
                "established OpenVPN plan remained mutable");
        descriptor.close();
        plan.teardown();

        DevourOpenVpnTunnelPlan invalid = new DevourOpenVpnTunnelPlan();
        expect(invalid.reset()
                        && !invalid.setMtu(1200)
                        && !invalid.addAddress(
                        "10.8.0.2", 33, "", false, false)
                        && !invalid.addSearchDomain("Bad Domain"),
                "OpenVPN TunBuilderBase bounds became permissive");
    }

    private static void socketRouterProtectsBeforeBindingAndClosesDuplicate() {
        ParcelFileDescriptor.resetContractState();
        VpnService owner = new VpnService();
        Network network = new Network(owner.events());
        DevourAndroidSocketRouter router = new DevourAndroidSocketRouter(owner);

        expect(router.protectAndBind(network, 77),
                "valid socket routing failed");
        expect(owner.events().equals(Arrays.asList("protect:77", "bind")),
                "socket route order changed: " + owner.events());
        ParcelFileDescriptor duplicate = ParcelFileDescriptor.lastDuplicate();
        expect(duplicate != null && duplicate.sourceFileDescriptor() == 77
                        && duplicate.isClosed(),
                "bind duplicate was not closed after use");
    }

    private static void userspaceTunnelBuilderHonorsMtuAndLanExclusion()
            throws Exception {
        byte[] envelope =
                DevourProtocolHandoffTestFixture.wrapHysteria2(true);
        byte[] token = routeToken();
        Network network = new Network();
        expect(DevourVpnPreparedStartRegistry.installOwned(
                        envelope, token, ignored -> network),
                "Hysteria userspace setup failed");
        DevourPreparedPacketSession generic =
                DevourVpnPreparedStartRegistry.take();
        expect(generic instanceof DevourPreparedUserspaceSession,
                "Hysteria session type changed");
        DevourPreparedUserspaceSession prepared =
                (DevourPreparedUserspaceSession) generic;
        VpnService owner = new VpnService();
        ParcelFileDescriptor tunnel =
                DevourVpnTunnelBuilder.establish(owner, prepared);
        VpnService.BuilderState state = owner.builderState();
        expect(tunnel != null && state.mtu == 1400
                        && state.addresses.size() == 2
                        && state.dnsServers.size() == 2
                        && state.routes.size() > 2,
                "userspace TUN metadata changed");
        for (VpnService.PrefixEntry route : state.routes) {
            expect(!contains(route, new byte[]{10, 1, 2, 3})
                            && !contains(route,
                            new byte[]{(byte) 172, 16, 2, 3})
                            && !contains(route,
                            new byte[]{(byte) 192, (byte) 168, 2, 3})
                            && !contains(route,
                            new byte[]{(byte) 169, (byte) 254, 2, 3}),
                    "excludeLan route still captures an IPv4 LAN prefix");
        }
        tunnel.close();
        prepared.close();
    }

    private static boolean contains(
            VpnService.PrefixEntry prefix,
            byte[] address) {
        byte[] route = prefix.address.getAddress();
        if (route.length != address.length) {
            return false;
        }
        for (int bit = 0; bit < prefix.prefixLength; ++bit) {
            int mask = 1 << (7 - (bit % 8));
            if ((route[bit / 8] & mask) != (address[bit / 8] & mask)) {
                return false;
            }
        }
        return true;
    }

    private static void protectFailurePreventsBinding() {
        ParcelFileDescriptor.resetContractState();
        VpnService owner = new VpnService();
        owner.setProtectResult(false);
        Network network = new Network(owner.events());

        expect(!new DevourAndroidSocketRouter(owner).protectAndBind(network, 88),
                "unprotected socket was accepted");
        expect(owner.events().equals(Arrays.asList("protect:88"))
                        && ParcelFileDescriptor.lastDuplicate() == null,
                "bind or duplication ran after protect failure");
    }

    private static DevourPreparedWireGuardSession prepared(
            byte[] payload,
            Network network) {
        byte[] token = routeToken();
        DevourPreparedWireGuardSession prepared =
                DevourPreparedWireGuardSession.prepareOwned(
                        payload,
                        token,
                        ignored -> network);
        expect(prepared != null && allZero(token),
                "prepared-session setup failed");
        return prepared;
    }

    private static byte[] routeToken() {
        byte[] token = new byte[16];
        Arrays.fill(token, (byte) 0x5a);
        return token;
    }

    private static byte[] validPayload() {
        byte[] payload = new byte[209];
        byte[] magic = "RBMH0001".getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, payload, 0, magic.length);
        writeUnsignedShort(payload, 8, payload.length);
        payload[10] = 2;
        payload[11] = 1;
        writeUnsignedShort(payload, 12, 51820);
        writeUnsignedShort(payload, 14, 1280);
        writeUnsignedShort(payload, 16, 51820);
        writeUnsignedShort(payload, 18, 25);
        payload[20] = 1;
        payload[21] = 1;
        payload[22] = 2;
        payload[23] = 4;
        Arrays.fill(payload, 26, 58, (byte) 0x11);
        Arrays.fill(payload, 58, 90, (byte) 0x22);
        Arrays.fill(payload, 90, 122, (byte) 0x33);
        payload[122] = (byte) 198;
        payload[123] = 51;
        payload[124] = 100;
        payload[125] = 10;

        int offset = 138;
        payload[offset] = 4;
        payload[offset + 1] = 24;
        payload[offset + 2] = 10;
        payload[offset + 5] = 2;
        offset += 18;
        payload[offset] = 4;
        payload[offset + 1] = 1;
        payload[offset + 2] = 1;
        payload[offset + 3] = 1;
        payload[offset + 4] = 1;
        offset += 17;
        payload[offset] = 4;
        payload[offset + 1] = 0;
        offset += 18;
        payload[offset] = 6;
        payload[offset + 1] = 0;
        return DevourProtocolHandoffTestFixture.wrapWireGuard(payload);
    }

    private static void writeUnsignedShort(
            byte[] payload,
            int offset,
            int value) {
        payload[offset] = (byte) (value & 0xff);
        payload[offset + 1] = (byte) ((value >>> 8) & 0xff);
    }

    private static boolean allZero(byte[] bytes) {
        for (byte value : bytes) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private static void expect(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
