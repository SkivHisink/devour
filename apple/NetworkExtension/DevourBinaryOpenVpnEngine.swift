#if DEVOUR_APPLE_OPENVPN3_AVAILABLE
import Darwin
import Foundation
import NetworkExtension

enum DevourBinaryOpenVpnEngineError: Int, Error {
    case invalidState = 1
    case nativeStartFailed = 2
    case connectionFailed = 3
    case connectionTimedOut = 4
    case cancelled = 5
}

private func devourOpenVpnEngine(
    _ context: UnsafeMutableRawPointer?
) -> DevourBinaryOpenVpnEngine? {
    guard let context = context else { return nil }
    return Unmanaged<DevourBinaryOpenVpnEngine>
        .fromOpaque(context).takeUnretainedValue()
}

private func devourOpenVpnString(
    _ value: UnsafePointer<CChar>?
) -> String? {
    guard let value = value else { return nil }
    return String(validatingUTF8: value)
}

private let devourOpenVpnProtectSocket:
    @convention(c) (UnsafeMutableRawPointer?, Int32) -> Int32 = {
        context, descriptor in
        guard devourOpenVpnEngine(context) != nil, descriptor >= 0 else {
            return 0
        }
        // Sockets opened by a packet-tunnel provider are outside its virtual
        // interface; unlike Android, Apple requires no VpnService.protect().
        return 1
    }

private let devourOpenVpnTunNew:
    @convention(c) (UnsafeMutableRawPointer?) -> Int32 = { context in
        return devourOpenVpnEngine(context)?.resetTunnelPlan() == true ? 1 : 0
    }

private let devourOpenVpnTunSetRemote:
    @convention(c) (
        UnsafeMutableRawPointer?, UnsafePointer<CChar>?, Int32
    ) -> Int32 = { context, address, ipv6 in
        guard let value = devourOpenVpnString(address) else { return 0 }
        return devourOpenVpnEngine(context)?.setRemote(
            value, ipv6: ipv6 == 1) == true ? 1 : 0
    }

private let devourOpenVpnTunAddAddress:
    @convention(c) (
        UnsafeMutableRawPointer?, UnsafePointer<CChar>?, Int32,
        UnsafePointer<CChar>?, Int32, Int32
    ) -> Int32 = { context, address, prefix, gateway, ipv6, net30 in
        guard let value = devourOpenVpnString(address),
              let gatewayValue = devourOpenVpnString(gateway) else { return 0 }
        return devourOpenVpnEngine(context)?.addAddress(
            value,
            prefix: prefix,
            gateway: gatewayValue,
            ipv6: ipv6 == 1,
            net30: net30 == 1) == true ? 1 : 0
    }

private let devourOpenVpnTunRerouteGateway:
    @convention(c) (
        UnsafeMutableRawPointer?, Int32, Int32, UInt32
    ) -> Int32 = { context, ipv4, ipv6, flags in
        return devourOpenVpnEngine(context)?.rerouteGateway(
            ipv4: ipv4 == 1,
            ipv6: ipv6 == 1,
            flags: flags) == true ? 1 : 0
    }

private let devourOpenVpnTunAddRoute:
    @convention(c) (
        UnsafeMutableRawPointer?, UnsafePointer<CChar>?, Int32, Int32, Int32
    ) -> Int32 = { context, address, prefix, metric, ipv6 in
        guard let value = devourOpenVpnString(address) else { return 0 }
        return devourOpenVpnEngine(context)?.addRoute(
            value,
            prefix: prefix,
            metric: metric,
            ipv6: ipv6 == 1,
            excluded: false) == true ? 1 : 0
    }

private let devourOpenVpnTunExcludeRoute:
    @convention(c) (
        UnsafeMutableRawPointer?, UnsafePointer<CChar>?, Int32, Int32, Int32
    ) -> Int32 = { context, address, prefix, metric, ipv6 in
        guard let value = devourOpenVpnString(address) else { return 0 }
        return devourOpenVpnEngine(context)?.addRoute(
            value,
            prefix: prefix,
            metric: metric,
            ipv6: ipv6 == 1,
            excluded: true) == true ? 1 : 0
    }

private let devourOpenVpnTunAddDns:
    @convention(c) (
        UnsafeMutableRawPointer?, UnsafePointer<CChar>?
    ) -> Int32 = { context, address in
        guard let value = devourOpenVpnString(address) else { return 0 }
        return devourOpenVpnEngine(context)?.addDns(value) == true ? 1 : 0
    }

private let devourOpenVpnTunAddSearchDomain:
    @convention(c) (
        UnsafeMutableRawPointer?, UnsafePointer<CChar>?
    ) -> Int32 = { context, domain in
        guard let value = devourOpenVpnString(domain) else { return 0 }
        return devourOpenVpnEngine(context)?.addSearchDomain(value) == true
            ? 1 : 0
    }

private let devourOpenVpnTunSetMtu:
    @convention(c) (UnsafeMutableRawPointer?, Int32) -> Int32 = {
        context, mtu in
        return devourOpenVpnEngine(context)?.setMtu(mtu) == true ? 1 : 0
    }

private let devourOpenVpnTunSetAllowFamily:
    @convention(c) (UnsafeMutableRawPointer?, Int32, Int32) -> Int32 = {
        context, family, allow in
        return devourOpenVpnEngine(context)?.setAllowFamily(
            family, allow: allow == 1) == true ? 1 : 0
    }

private let devourOpenVpnTunEstablish:
    @convention(c) (UnsafeMutableRawPointer?) -> Int32 = { context in
        return devourOpenVpnEngine(context)?.establishTunnel() ?? -1
    }

private let devourOpenVpnTunTeardown:
    @convention(c) (UnsafeMutableRawPointer?, Int32) -> Void = {
        context, disconnect in
        devourOpenVpnEngine(context)?.teardownTunnel(
            disconnect: disconnect == 1)
    }

private let devourOpenVpnEvent:
    @convention(c) (UnsafeMutableRawPointer?, Int32) -> Void = {
        context, eventCode in
        devourOpenVpnEngine(context)?.receiveNativeEvent(eventCode)
    }

/// Owns one OpenVPN3 client and translates TunBuilderBase into immutable
/// NetworkExtension settings. Native callbacks contain network metadata only.
final class DevourBinaryOpenVpnEngine: DevourPacketTunnelEngine {
    typealias StartCompletion = (Error?) -> Void

    private struct Address {
        let value: String
        let prefix: Int
        let ipv6: Bool
    }

    private struct Route {
        let value: String
        let prefix: Int
        let ipv6: Bool
    }

    private weak var provider: NEPacketTunnelProvider?
    private let workQueue = DispatchQueue(
        label: "app.devour.client.packet-tunnel-engine.openvpn")
    private let planLock = NSLock()
    private var handle: Int32?
    private var completion: StartCompletion?
    private var timeout: DispatchWorkItem?
    private var remoteAddress: String?
    private var addresses: [Address] = []
    private var includedRoutes: [Route] = []
    private var excludedRoutes: [Route] = []
    private var dnsServers: [String] = []
    private var searchDomains: [String] = []
    private var mtu = 0
    private var rerouteIPv4 = false
    private var rerouteIPv6 = false
    private var allowIPv4 = true
    private var allowIPv6 = true
    private var planStarted = false
    private var planEstablished = false

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
    }

    deinit {
        timeout?.cancel()
        if let ownedHandle = handle { rbovTurnOff(ownedHandle) }
    }

    func startOwned(
        _ handoff: DevourMobileOpenVpnHandoff,
        completion: @escaping StartCompletion
    ) {
        workQueue.async { [weak self] in
            guard let self = self else {
                handoff.wipe()
                completion(DevourBinaryOpenVpnEngineError.cancelled)
                return
            }
            guard self.handle == nil, self.completion == nil else {
                handoff.wipe()
                completion(DevourBinaryOpenVpnEngineError.invalidState)
                return
            }
            self.completion = completion
            var callbacks = self.callbacks()
            let nativeHandle = handoff.startNative(
                context: Unmanaged.passUnretained(self).toOpaque(),
                callbacks: &callbacks)
            guard nativeHandle >= 0, rbovHealthy(nativeHandle) == 1 else {
                if nativeHandle >= 0 { rbovTurnOff(nativeHandle) }
                self.finishStart(DevourBinaryOpenVpnEngineError.nativeStartFailed)
                return
            }
            self.handle = nativeHandle
            let timeout = DispatchWorkItem { [weak self] in
                guard let self = self, self.completion != nil else { return }
                if let ownedHandle = self.handle {
                    self.handle = nil
                    rbovTurnOff(ownedHandle)
                }
                self.finishStart(
                    DevourBinaryOpenVpnEngineError.connectionTimedOut)
            }
            self.timeout = timeout
            self.workQueue.asyncAfter(
                deadline: .now() + 45,
                execute: timeout)
        }
    }

    func stop(completion: @escaping () -> Void) {
        workQueue.async { [weak self] in
            guard let self = self else { completion(); return }
            self.timeout?.cancel()
            self.timeout = nil
            if self.completion != nil {
                self.finishStart(DevourBinaryOpenVpnEngineError.cancelled)
            }
            if let ownedHandle = self.handle {
                self.handle = nil
                rbovTurnOff(ownedHandle)
            }
            completion()
        }
    }

    fileprivate func receiveNativeEvent(_ eventCode: Int32) {
        workQueue.async { [weak self] in
            guard let self = self else { return }
            if eventCode == Int32(RBOV_EVENT_CONNECTED) {
                guard let ownedHandle = self.handle,
                      rbovConnected(ownedHandle) == 1 else {
                    self.finishStart(
                        DevourBinaryOpenVpnEngineError.connectionFailed)
                    return
                }
                self.finishStart(nil)
            } else if eventCode == Int32(RBOV_EVENT_ERROR) ||
                        eventCode == Int32(RBOV_EVENT_DISCONNECTED) {
                if self.completion != nil {
                    self.finishStart(
                        DevourBinaryOpenVpnEngineError.connectionFailed)
                } else if self.handle != nil {
                    self.provider?.cancelTunnelWithError(
                        DevourBinaryOpenVpnEngineError.connectionFailed)
                }
            }
        }
    }

    fileprivate func resetTunnelPlan() -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        guard !planEstablished else { return false }
        remoteAddress = nil
        addresses.removeAll(keepingCapacity: false)
        includedRoutes.removeAll(keepingCapacity: false)
        excludedRoutes.removeAll(keepingCapacity: false)
        dnsServers.removeAll(keepingCapacity: false)
        searchDomains.removeAll(keepingCapacity: false)
        mtu = 0
        rerouteIPv4 = false
        rerouteIPv6 = false
        allowIPv4 = true
        allowIPv6 = true
        planStarted = true
        return true
    }

    fileprivate func setRemote(_ value: String, ipv6: Bool) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        guard mutablePlan(), remoteAddress == nil,
              Self.numericAddress(value, ipv6: ipv6) else { return false }
        remoteAddress = value
        return true
    }

    fileprivate func addAddress(
        _ value: String,
        prefix: Int32,
        gateway: String,
        ipv6: Bool,
        net30: Bool
    ) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        guard mutablePlan(), addresses.count < 8,
              Self.validPrefix(Int(prefix), ipv6: ipv6),
              Self.numericAddress(value, ipv6: ipv6),
              gateway.isEmpty || Self.numericAddress(gateway, ipv6: ipv6)
              else { return false }
        _ = net30
        addresses.append(Address(
            value: value, prefix: Int(prefix), ipv6: ipv6))
        return true
    }

    fileprivate func rerouteGateway(
        ipv4: Bool,
        ipv6: Bool,
        flags: UInt32
    ) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        guard mutablePlan(), ipv4 || ipv6 else { return false }
        _ = flags
        rerouteIPv4 = rerouteIPv4 || ipv4
        rerouteIPv6 = rerouteIPv6 || ipv6
        return true
    }

    fileprivate func addRoute(
        _ value: String,
        prefix: Int32,
        metric: Int32,
        ipv6: Bool,
        excluded: Bool
    ) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        let count = includedRoutes.count + excludedRoutes.count
        guard mutablePlan(), count < 128,
              Self.validPrefix(Int(prefix), ipv6: ipv6),
              Self.numericAddress(value, ipv6: ipv6) else { return false }
        _ = metric
        let route = Route(value: value, prefix: Int(prefix), ipv6: ipv6)
        if excluded { excludedRoutes.append(route) }
        else { includedRoutes.append(route) }
        return true
    }

    fileprivate func addDns(_ value: String) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        let ipv6 = value.contains(":")
        guard mutablePlan(), dnsServers.count < 8,
              Self.numericAddress(value, ipv6: ipv6) else { return false }
        dnsServers.append(value)
        return true
    }

    fileprivate func addSearchDomain(_ value: String) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        guard mutablePlan(), searchDomains.count < 8,
              Self.canonicalDomain(value) else { return false }
        searchDomains.append(value)
        return true
    }

    fileprivate func setMtu(_ value: Int32) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        guard mutablePlan(), mtu == 0, value >= 1280, value <= 9000
              else { return false }
        mtu = Int(value)
        return true
    }

    fileprivate func setAllowFamily(_ family: Int32, allow: Bool) -> Bool {
        planLock.lock()
        defer { planLock.unlock() }
        guard mutablePlan() else { return false }
        if family == AF_INET { allowIPv4 = allow; return true }
        if family == AF_INET6 { allowIPv6 = allow; return true }
        return false
    }

    fileprivate func establishTunnel() -> Int32 {
        guard let provider = provider else { return -1 }
        planLock.lock()
        guard mutablePlan(), let settings = makeNetworkSettings() else {
            planLock.unlock()
            return -1
        }
        planEstablished = true
        planLock.unlock()

        let semaphore = DispatchSemaphore(value: 0)
        var systemError: Error?
        provider.setTunnelNetworkSettings(settings) { error in
            systemError = error
            semaphore.signal()
        }
        guard semaphore.wait(timeout: .now() + 30) == .success,
              systemError == nil,
              let descriptor = DevourBinaryWireGuardEngine
                .tunnelFileDescriptorForPacketEngine() else {
            planLock.lock()
            planEstablished = false
            planLock.unlock()
            return -1
        }
        return dup(descriptor)
    }

    fileprivate func teardownTunnel(disconnect: Bool) {
        _ = disconnect
        planLock.lock()
        planEstablished = false
        planStarted = false
        planLock.unlock()
    }

    private func callbacks() -> rbov_callbacks {
        var result = rbov_callbacks()
        result.struct_size = UInt32(MemoryLayout<rbov_callbacks>.size)
        result.protect_socket = devourOpenVpnProtectSocket
        result.tun_new = devourOpenVpnTunNew
        result.tun_set_remote = devourOpenVpnTunSetRemote
        result.tun_add_address = devourOpenVpnTunAddAddress
        result.tun_reroute_gateway = devourOpenVpnTunRerouteGateway
        result.tun_add_route = devourOpenVpnTunAddRoute
        result.tun_exclude_route = devourOpenVpnTunExcludeRoute
        result.tun_add_dns = devourOpenVpnTunAddDns
        result.tun_add_search_domain = devourOpenVpnTunAddSearchDomain
        result.tun_set_mtu = devourOpenVpnTunSetMtu
        result.tun_set_allow_family = devourOpenVpnTunSetAllowFamily
        result.tun_establish = devourOpenVpnTunEstablish
        result.tun_teardown = devourOpenVpnTunTeardown
        result.event = devourOpenVpnEvent
        return result
    }

    private func finishStart(_ error: Error?) {
        timeout?.cancel()
        timeout = nil
        guard let ownedCompletion = completion else { return }
        completion = nil
        ownedCompletion(error)
    }

    private func mutablePlan() -> Bool {
        return planStarted && !planEstablished
    }

    private func makeNetworkSettings() -> NEPacketTunnelNetworkSettings? {
        guard let remoteAddress = remoteAddress, mtu > 0,
              !addresses.isEmpty else { return nil }
        let settings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: remoteAddress)
        settings.mtu = NSNumber(value: mtu)

        let ipv4Addresses = addresses.filter { !$0.ipv6 }
        if allowIPv4 && !ipv4Addresses.isEmpty {
            let ipv4 = NEIPv4Settings(
                addresses: ipv4Addresses.map(\.value),
                subnetMasks: ipv4Addresses.map {
                    Self.ipv4Mask(prefix: $0.prefix)
                })
            var routes = includedRoutes.filter { !$0.ipv6 }.map {
                NEIPv4Route(
                    destinationAddress: $0.value,
                    subnetMask: Self.ipv4Mask(prefix: $0.prefix))
            }
            if rerouteIPv4 { routes.append(NEIPv4Route.default()) }
            ipv4.includedRoutes = routes
            ipv4.excludedRoutes = excludedRoutes.filter { !$0.ipv6 }.map {
                NEIPv4Route(
                    destinationAddress: $0.value,
                    subnetMask: Self.ipv4Mask(prefix: $0.prefix))
            }
            settings.ipv4Settings = ipv4
        }

        let ipv6Addresses = addresses.filter(\.ipv6)
        if allowIPv6 && !ipv6Addresses.isEmpty {
            let ipv6 = NEIPv6Settings(
                addresses: ipv6Addresses.map(\.value),
                networkPrefixLengths: ipv6Addresses.map {
                    NSNumber(value: $0.prefix)
                })
            var routes = includedRoutes.filter(\.ipv6).map {
                NEIPv6Route(
                    destinationAddress: $0.value,
                    networkPrefixLength: NSNumber(value: $0.prefix))
            }
            if rerouteIPv6 { routes.append(NEIPv6Route.default()) }
            ipv6.includedRoutes = routes
            ipv6.excludedRoutes = excludedRoutes.filter(\.ipv6).map {
                NEIPv6Route(
                    destinationAddress: $0.value,
                    networkPrefixLength: NSNumber(value: $0.prefix))
            }
            settings.ipv6Settings = ipv6
        }
        guard settings.ipv4Settings != nil || settings.ipv6Settings != nil
              else { return nil }
        if !dnsServers.isEmpty {
            let dns = NEDNSSettings(servers: dnsServers)
            dns.searchDomains = searchDomains
            settings.dnsSettings = dns
        }
        return settings
    }

    private static func numericAddress(_ value: String, ipv6: Bool) -> Bool {
        var bytes = [UInt8](repeating: 0, count: ipv6 ? 16 : 4)
        return bytes.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return false }
            return inet_pton(ipv6 ? AF_INET6 : AF_INET, value, base) == 1
        }
    }

    private static func validPrefix(_ value: Int, ipv6: Bool) -> Bool {
        return value >= 0 && value <= (ipv6 ? 128 : 32)
    }

    private static func ipv4Mask(prefix: Int) -> String {
        let mask = prefix == 0 ? UInt32(0) : UInt32.max << (32 - prefix)
        return [24, 16, 8, 0].map {
            String((mask >> UInt32($0)) & 0xff)
        }.joined(separator: ".")
    }

    private static func canonicalDomain(_ value: String) -> Bool {
        guard !value.isEmpty, value.utf8.count <= 253 else { return false }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard !labels.isEmpty else { return false }
        return labels.allSatisfy { label in
            guard !label.isEmpty, label.utf8.count <= 63,
                  label.first != "-", label.last != "-" else { return false }
            return label.utf8.allSatisfy {
                ($0 >= 0x61 && $0 <= 0x7a) ||
                    ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2d
            }
        }
    }
}
#endif
