import Foundation
import Network
import NetworkExtension

/// Strict RBMH0001 decoder owned by the packet-tunnel process. Secret key
/// bytes remain mutable and are passed directly to the RBWA0001 Go bridge. The
/// bridge copies, parses, and wipes them without constructing a UAPI string.
final class DevourMobileWireGuardHandoff {
    private static let magic = Array("RBMH0001".utf8)
    private static let headerSize = 138
    private static let prefixSize = 18
    private static let addressSize = 17
    private static let maximumSize = 926
    private static let privateKeyOffset = 26
    private static let publicKeyOffset = 58
    private static let presharedKeyOffset = 90
    private static let endpointAddressOffset = 122
    private static let keySize = 32
    private static let presharedKeyFlag: UInt8 = 1

    struct Address: Hashable {
        let family: UInt8
        let bytes: Data

        func ipAddress() -> IPAddress? {
            if family == 4 {
                return IPv4Address(Data(bytes.prefix(4)))
            }
            if family == 6 {
                return IPv6Address(bytes)
            }
            return nil
        }

        func stringRepresentation() -> String? {
            return ipAddress().map { String(describing: $0) }
        }

        fileprivate var validUnicast: Bool {
            let count = family == 4 ? 4 : 16
            guard !DevourMobileWireGuardHandoff.isAllZero(
                    bytes,
                    offset: 0,
                    length: count) else {
                return false
            }
            if family == 4 {
                let first = bytes[0]
                return first != 127 && first < 224
            }
            let loopback = DevourMobileWireGuardHandoff.isAllZero(
                    bytes,
                    offset: 0,
                    length: 15) && bytes[15] == 1
            return !loopback && bytes[0] != 0xff
        }

        fileprivate var validEndpoint: Bool {
            guard validUnicast else { return false }
            if family == 4 {
                return !(bytes[0] == 169 && bytes[1] == 254)
            }
            let linkLocal = bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80
            let ipv4Mapped = DevourMobileWireGuardHandoff.isAllZero(
                    bytes,
                    offset: 0,
                    length: 10) && bytes[10] == 0xff && bytes[11] == 0xff
            return !linkLocal && !ipv4Mapped
        }
    }

    struct Prefix: Hashable {
        let address: Address
        let prefixLength: UInt8

        fileprivate var validAllowedNetwork: Bool {
            guard canonicalNetwork else { return false }
            if prefixLength == 0 { return true }
            if address.family == 4 {
                let first = address.bytes[0]
                return first != 127 && first < 224
            }
            return address.bytes[0] != 0xff
        }

        private var canonicalNetwork: Bool {
            let byteCount = address.family == 4 ? 4 : 16
            let fullBytes = Int(prefixLength / 8)
            let remainingBits = Int(prefixLength % 8)
            if remainingBits != 0 {
                let hostMask = UInt8((1 << (8 - remainingBits)) - 1)
                if address.bytes[fullBytes] & hostMask != 0 {
                    return false
                }
            }
            let firstHostByte = fullBytes + (remainingBits == 0 ? 0 : 1)
            return DevourMobileWireGuardHandoff.isAllZero(
                address.bytes,
                offset: firstHostByte,
                length: byteCount - firstHostByte)
        }

        func maskedAddress() -> Address {
            var masked = address.bytes
            let byteCount = address.family == 4 ? 4 : 16
            let fullBytes = Int(prefixLength / 8)
            let remainingBits = Int(prefixLength % 8)
            if remainingBits != 0 && fullBytes < byteCount {
                let networkMask = UInt8.max << (8 - remainingBits)
                masked[fullBytes] &= networkMask
            }
            let firstHostByte = fullBytes + (remainingBits == 0 ? 0 : 1)
            if firstHostByte < byteCount {
                masked.resetBytes(in: firstHostByte..<byteCount)
            }
            return Address(family: address.family, bytes: masked)
        }

        func ipv4SubnetMask() -> String? {
            guard address.family == 4, prefixLength <= 32 else { return nil }
            var remaining = Int(prefixLength)
            var octets: [String] = []
            octets.reserveCapacity(4)
            for _ in 0..<4 {
                let bits = min(remaining, 8)
                let value = bits == 0 ? 0 : 0xff << (8 - bits)
                octets.append(String(value))
                remaining -= bits
            }
            return octets.joined(separator: ".")
        }
    }

    let configurationVersion: UInt8
    let listenPort: UInt16
    let mtu: UInt16
    let endpointPort: UInt16
    let keepaliveSeconds: UInt16
    let hasPresharedKey: Bool
    let endpointAddress: Address
    let interfaceAddresses: [Prefix]
    let dnsServers: [Address]
    let allowedNetworks: [Prefix]

    private var payload: Data

    private init(
        payload: Data,
        configurationVersion: UInt8,
        listenPort: UInt16,
        mtu: UInt16,
        endpointPort: UInt16,
        keepaliveSeconds: UInt16,
        hasPresharedKey: Bool,
        endpointAddress: Address,
        interfaceAddresses: [Prefix],
        dnsServers: [Address],
        allowedNetworks: [Prefix]
    ) {
        self.payload = payload
        self.configurationVersion = configurationVersion
        self.listenPort = listenPort
        self.mtu = mtu
        self.endpointPort = endpointPort
        self.keepaliveSeconds = keepaliveSeconds
        self.hasPresharedKey = hasPresharedKey
        self.endpointAddress = endpointAddress
        self.interfaceAddresses = interfaceAddresses
        self.dnsServers = dnsServers
        self.allowedNetworks = allowedNetworks
    }

    deinit {
        wipe()
    }

    static func parseOwned(_ ownedPayload: inout Data) -> DevourMobileWireGuardHandoff? {
        var payload = Data()
        swap(&payload, &ownedPayload)
        guard payload.count >= headerSize,
              payload.count <= maximumSize,
              Array(payload.prefix(magic.count)) == magic,
              Int(readUInt16(payload, offset: 8)) == payload.count else {
            wipeData(&payload)
            return nil
        }

        let version = payload[10]
        let flags = payload[11]
        let addressCount = Int(payload[20])
        let dnsCount = Int(payload[21])
        let allowedCount = Int(payload[22])
        guard (version == 1 || version == 2),
              flags & ~presharedKeyFlag == 0,
              payload[24] == 0,
              payload[25] == 0,
              (1...8).contains(addressCount),
              (1...4).contains(dnsCount),
              (1...32).contains(allowedCount),
              payload.count == headerSize
                + addressCount * prefixSize
                + dnsCount * addressSize
                + allowedCount * prefixSize else {
            wipeData(&payload)
            return nil
        }

        let hasPresharedKey = flags & presharedKeyFlag != 0
        guard !isAllZero(
                    payload,
                    offset: privateKeyOffset,
                    length: keySize),
              !isAllZero(
                    payload,
                    offset: publicKeyOffset,
                    length: keySize),
              hasPresharedKey
                ? !isAllZero(
                    payload,
                    offset: presharedKeyOffset,
                    length: keySize)
                : isAllZero(
                    payload,
                    offset: presharedKeyOffset,
                    length: keySize) else {
            wipeData(&payload)
            return nil
        }

        let listenPort = readUInt16(payload, offset: 12)
        let mtu = readUInt16(payload, offset: 14)
        let endpointPort = readUInt16(payload, offset: 16)
        let keepalive = readUInt16(payload, offset: 18)
        guard (1280...9000).contains(Int(mtu)),
              endpointPort != 0,
              let endpoint = readAddress(
                    family: payload[23],
                    payload: payload,
                    offset: endpointAddressOffset),
              endpoint.validEndpoint else {
            wipeData(&payload)
            return nil
        }

        var offset = headerSize
        var interfaceAddresses: [Prefix] = []
        interfaceAddresses.reserveCapacity(addressCount)
        for _ in 0..<addressCount {
            guard let prefix = readPrefix(payload, offset: offset),
                  prefix.address.validUnicast else {
                wipeData(&payload)
                return nil
            }
            interfaceAddresses.append(prefix)
            offset += prefixSize
        }

        var dnsServers: [Address] = []
        dnsServers.reserveCapacity(dnsCount)
        for _ in 0..<dnsCount {
            guard let address = readAddress(
                    family: payload[offset],
                    payload: payload,
                    offset: offset + 1),
                  address.validUnicast else {
                wipeData(&payload)
                return nil
            }
            dnsServers.append(address)
            offset += addressSize
        }

        var allowedNetworks: [Prefix] = []
        allowedNetworks.reserveCapacity(allowedCount)
        var hasIpv4Default = false
        var hasIpv6Default = false
        for _ in 0..<allowedCount {
            guard let prefix = readPrefix(payload, offset: offset),
                  prefix.validAllowedNetwork else {
                wipeData(&payload)
                return nil
            }
            allowedNetworks.append(prefix)
            hasIpv4Default = hasIpv4Default ||
                (prefix.prefixLength == 0 && prefix.address.family == 4)
            hasIpv6Default = hasIpv6Default ||
                (prefix.prefixLength == 0 && prefix.address.family == 6)
            offset += prefixSize
        }

        guard offset == payload.count,
              hasIpv4Default,
              hasIpv6Default,
              Set(interfaceAddresses).count == interfaceAddresses.count,
              Set(dnsServers).count == dnsServers.count,
              Set(allowedNetworks).count == allowedNetworks.count else {
            wipeData(&payload)
            return nil
        }

        return DevourMobileWireGuardHandoff(
            payload: payload,
            configurationVersion: version,
            listenPort: listenPort,
            mtu: mtu,
            endpointPort: endpointPort,
            keepaliveSeconds: keepalive,
            hasPresharedKey: hasPresharedKey,
            endpointAddress: endpoint,
            interfaceAddresses: interfaceAddresses,
            dnsServers: dnsServers,
            allowedNetworks: allowedNetworks)
    }

    func makeNetworkSettings() -> NEPacketTunnelNetworkSettings? {
        guard payload.count >= Self.headerSize,
              endpointAddress.stringRepresentation() != nil,
              endpointPort != 0 else {
            return nil
        }

        let settings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: "127.0.0.1")
        settings.mtu = NSNumber(value: mtu)

        let dnsStrings = dnsServers.compactMap { $0.stringRepresentation() }
        guard dnsStrings.count == dnsServers.count else { return nil }
        let dnsSettings = NEDNSSettings(servers: dnsStrings)
        dnsSettings.matchDomains = [""]
        settings.dnsSettings = dnsSettings

        var ipv4Addresses: [String] = []
        var ipv4Masks: [String] = []
        var ipv4Routes: [NEIPv4Route] = []
        var ipv6Addresses: [String] = []
        var ipv6PrefixLengths: [NSNumber] = []
        var ipv6Routes: [NEIPv6Route] = []

        for prefix in interfaceAddresses {
            guard let address = prefix.address.stringRepresentation(),
                  let maskedAddress =
                    prefix.maskedAddress().stringRepresentation() else {
                return nil
            }
            if prefix.address.family == 4 {
                guard let subnetMask = prefix.ipv4SubnetMask() else {
                    return nil
                }
                ipv4Addresses.append(address)
                ipv4Masks.append(subnetMask)
                let route = NEIPv4Route(
                    destinationAddress: maskedAddress,
                    subnetMask: subnetMask)
                route.gatewayAddress = address
                ipv4Routes.append(route)
            } else {
                ipv6Addresses.append(address)
                ipv6PrefixLengths.append(
                    NSNumber(value: min(120, Int(prefix.prefixLength))))
                let route = NEIPv6Route(
                    destinationAddress: maskedAddress,
                    networkPrefixLength: NSNumber(
                        value: prefix.prefixLength))
                route.gatewayAddress = address
                ipv6Routes.append(route)
            }
        }

        for prefix in allowedNetworks {
            guard let address = prefix.address.stringRepresentation() else {
                return nil
            }
            if prefix.address.family == 4 {
                guard let subnetMask = prefix.ipv4SubnetMask() else {
                    return nil
                }
                ipv4Routes.append(NEIPv4Route(
                    destinationAddress: address,
                    subnetMask: subnetMask))
            } else {
                ipv6Routes.append(NEIPv6Route(
                    destinationAddress: address,
                    networkPrefixLength: NSNumber(
                        value: prefix.prefixLength)))
            }
        }

        let ipv4Settings = NEIPv4Settings(
            addresses: ipv4Addresses,
            subnetMasks: ipv4Masks)
        ipv4Settings.includedRoutes = ipv4Routes
        settings.ipv4Settings = ipv4Settings

        let ipv6Settings = NEIPv6Settings(
            addresses: ipv6Addresses,
            networkPrefixLengths: ipv6PrefixLengths)
        ipv6Settings.includedRoutes = ipv6Routes
        settings.ipv6Settings = ipv6Settings
        return settings
    }

    func startNative(tunnelFileDescriptor: Int32) -> Int32 {
        guard payload.count >= Self.headerSize else { return -1 }
        let payloadLength = payload.count
        defer { wipe() }
        return payload.withUnsafeMutableBytes { bytes in
            guard let baseAddress = bytes.baseAddress?
                    .assumingMemoryBound(to: UInt8.self) else {
                return -1
            }
            return rbwgAppleTurnOn(
                baseAddress,
                payloadLength,
                tunnelFileDescriptor)
        }
    }

    func wipe() {
        guard !payload.isEmpty else { return }
        payload.resetBytes(in: payload.startIndex..<payload.endIndex)
        payload.removeAll(keepingCapacity: false)
    }

    static func wipeData(_ data: inout Data) {
        if !data.isEmpty {
            data.resetBytes(in: data.startIndex..<data.endIndex)
            data.removeAll(keepingCapacity: false)
        }
    }

    private static func readPrefix(_ payload: Data, offset: Int) -> Prefix? {
        guard offset >= 0,
              payload.count - offset >= prefixSize else {
            return nil
        }
        let family = payload[offset]
        let prefixLength = payload[offset + 1]
        let maximumPrefix: UInt8 = family == 4 ? 32 : family == 6 ? 128 : 0
        guard (family == 4 || family == 6),
              prefixLength <= maximumPrefix,
              let address = readAddress(
                    family: family,
                    payload: payload,
                    offset: offset + 2) else {
            return nil
        }
        return Prefix(address: address, prefixLength: prefixLength)
    }

    private static func readAddress(
        family: UInt8,
        payload: Data,
        offset: Int
    ) -> Address? {
        guard (family == 4 || family == 6),
              offset >= 0,
              payload.count - offset >= 16 else {
            return nil
        }
        let bytes = Data(payload[offset..<(offset + 16)])
        guard family != 4 || isAllZero(bytes, offset: 4, length: 12) else {
            return nil
        }
        return Address(family: family, bytes: bytes)
    }

    private static func readUInt16(_ payload: Data, offset: Int) -> UInt16 {
        return UInt16(payload[offset]) | UInt16(payload[offset + 1]) << 8
    }

    private static func isAllZero(
        _ data: Data,
        offset: Int,
        length: Int
    ) -> Bool {
        guard offset >= 0,
              length >= 0,
              offset <= data.count,
              length <= data.count - offset else {
            return false
        }
        for index in offset..<(offset + length) where data[index] != 0 {
            return false
        }
        return true
    }
}
