#if DEVOUR_APPLE_USERSPACE_ENGINES_AVAILABLE
import Darwin
import Foundation
import NetworkExtension

/// Mutable, binary-only Xray/Reality or Hysteria2 activation. Swift validates
/// the complete typed-CBOR policy needed to establish the TUN; the Go engine
/// repeats validation before constructing programmatic sing-box options.
final class DevourMobileUserspaceHandoff {
    private(set) var configuration: Data
    let engine: DevourMobileProtocolHandoff.Engine
    let endpoint: DevourMobileProtocolHandoff.Endpoint
    let mtu: Int
    let excludeLAN: Bool

    private init(
        configuration: Data,
        engine: DevourMobileProtocolHandoff.Engine,
        endpoint: DevourMobileProtocolHandoff.Endpoint,
        mtu: Int,
        excludeLAN: Bool
    ) {
        self.configuration = configuration
        self.engine = engine
        self.endpoint = endpoint
        self.mtu = mtu
        self.excludeLAN = excludeLAN
    }

    deinit {
        wipe()
    }

    static func parseOwned(
        _ payload: inout Data,
        engine: DevourMobileProtocolHandoff.Engine,
        endpoint: DevourMobileProtocolHandoff.Endpoint
    ) -> DevourMobileUserspaceHandoff? {
        var owned = Data()
        swap(&owned, &payload)
        guard !owned.isEmpty, owned.count <= 128 * 1024 else {
            DevourMobileWireGuardHandoff.wipeData(&owned)
            return nil
        }
        var reader = Reader(owned)
        let settings: (Int, Bool)?
        switch engine {
        case .xrayReality:
            settings = reader.parseXray(endpoint: endpoint)
        case .hysteria2:
            settings = reader.parseHysteria(endpoint: endpoint)
        default:
            settings = nil
        }
        guard let settings = settings else {
            DevourMobileWireGuardHandoff.wipeData(&owned)
            return nil
        }
        return DevourMobileUserspaceHandoff(
            configuration: owned,
            engine: engine,
            endpoint: endpoint,
            mtu: settings.0,
            excludeLAN: settings.1)
    }

    func makeNetworkSettings() -> NEPacketTunnelNetworkSettings? {
        guard let remoteAddress = endpointAddressString() else { return nil }
        let settings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: remoteAddress)
        settings.mtu = NSNumber(value: mtu)

        let ipv4 = NEIPv4Settings(
            addresses: ["172.19.0.1"],
            subnetMasks: ["255.255.255.252"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        if excludeLAN {
            ipv4.excludedRoutes = [
                NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
                NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
                NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
                NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            ]
        }
        settings.ipv4Settings = ipv4

        let ipv6 = NEIPv6Settings(
            addresses: ["fdfe:dcba:9876::1"],
            networkPrefixLengths: [126])
        ipv6.includedRoutes = [NEIPv6Route.default()]
        if excludeLAN {
            ipv6.excludedRoutes = [
                NEIPv6Route(destinationAddress: "fc00::", networkPrefixLength: 7),
                NEIPv6Route(destinationAddress: "fe80::", networkPrefixLength: 10),
            ]
        }
        settings.ipv6Settings = ipv6
        settings.dnsSettings = NEDNSSettings(
            servers: ["1.1.1.1", "2606:4700:4700::1111"])
        return settings
    }

    func startNative(tunnelFileDescriptor: Int32) -> Int32 {
        guard tunnelFileDescriptor >= 0,
              configuration.count > 0,
              endpoint.bytes.count == 16 else {
            wipe()
            return -1
        }
        var address = endpoint.bytes
        let result = configuration.withUnsafeMutableBytes { payloadBuffer in
            address.withUnsafeMutableBytes { addressBuffer in
                guard let payloadBase = payloadBuffer.baseAddress,
                      let addressBase = addressBuffer.baseAddress else {
                    return Int32(-1)
                }
                return rbseAppleTurnOn(
                    payloadBase.assumingMemoryBound(to: UInt8.self),
                    payloadBuffer.count,
                    Int32(engine.rawValue),
                    endpoint.family,
                    addressBase.assumingMemoryBound(to: UInt8.self),
                    endpoint.port,
                    tunnelFileDescriptor)
            }
        }
        address.withUnsafeMutableBytes { buffer in
            guard let base = buffer.baseAddress else { return }
            memset(base, 0, buffer.count)
        }
        address.removeAll(keepingCapacity: false)
        wipe()
        return result
    }

    func wipe() {
        DevourMobileWireGuardHandoff.wipeData(&configuration)
    }

    private func endpointAddressString() -> String? {
        if endpoint.family == 4 {
            return endpoint.bytes.prefix(4).map(String.init).joined(separator: ".")
        }
        guard endpoint.family == 6 else { return nil }
        var bytes = endpoint.bytes
        var output = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        return bytes.withUnsafeMutableBytes { pointer in
            guard let base = pointer.baseAddress,
                  inet_ntop(AF_INET6, base, &output,
                            socklen_t(INET6_ADDRSTRLEN)) != nil else {
                return nil
            }
            return String(cString: output)
        }
    }

    private struct Reader {
        let payload: Data
        var offset = 0

        init(_ payload: Data) {
            self.payload = payload
        }

        mutating func parseXray(
            endpoint: DevourMobileProtocolHandoff.Endpoint
        ) -> (Int, Bool)? {
            guard array(9), unsigned(maximum: 1) == 1,
                  endpointMatches(endpoint), uuidBytes(),
                  nonZeroBytes(minimum: 32, maximum: 32), hostname(),
                  bytes(minimum: 4, maximum: 8),
                  unsignedInRange(1, 6), unsignedInRange(1, 2),
                  let mtu = unsigned(maximum: 9000), mtu >= 1280,
                  complete else { return nil }
            return (Int(mtu), false)
        }

        mutating func parseHysteria(
            endpoint: DevourMobileProtocolHandoff.Endpoint
        ) -> (Int, Bool)? {
            guard array(9), unsigned(maximum: 1) == 1,
                  endpointMatches(endpoint), identifier(minimum: 1, maximum: 128),
                  printableBytes(minimum: 1, maximum: 256), hostname(),
                  let tlsMode = unsigned(maximum: 2), tlsMode >= 1,
                  pinMatches(tlsMode),
                  let mtu = unsigned(maximum: 9000), mtu >= 1280,
                  let excludeLAN = boolean(), complete else { return nil }
            return (Int(mtu), excludeLAN)
        }

        var complete: Bool { offset == payload.count }

        mutating func array(_ expected: UInt64) -> Bool {
            head(major: 4) == expected
        }

        mutating func unsigned(maximum: UInt64) -> UInt64? {
            guard let value = head(major: 0), value <= maximum else { return nil }
            return value
        }

        mutating func unsignedInRange(_ minimum: UInt64, _ maximum: UInt64) -> Bool {
            guard let value = unsigned(maximum: maximum) else { return false }
            return value >= minimum
        }

        mutating func bytes(minimum: Int, maximum: Int) -> Bool {
            guard let length = byteStringLength(minimum, maximum) else { return false }
            offset += length
            return true
        }

        mutating func nonZeroBytes(minimum: Int, maximum: Int) -> Bool {
            guard let length = byteStringLength(minimum, maximum) else { return false }
            var aggregate: UInt8 = 0
            for index in 0..<length { aggregate |= payload[offset + index] }
            offset += length
            return aggregate != 0
        }

        mutating func printableBytes(minimum: Int, maximum: Int) -> Bool {
            guard let length = byteStringLength(minimum, maximum) else { return false }
            for index in 0..<length {
                let value = payload[offset + index]
                if value < 0x20 || value > 0x7e { return false }
            }
            offset += length
            return true
        }

        mutating func uuidBytes() -> Bool {
            guard let length = byteStringLength(16, 16), length == 16 else { return false }
            var aggregate: UInt8 = 0
            for index in 0..<16 { aggregate |= payload[offset + index] }
            let version = payload[offset + 6] >> 4
            let valid = aggregate != 0 && version >= 1 && version <= 8 &&
                payload[offset + 8] & 0xc0 == 0x80
            offset += 16
            return valid
        }

        mutating func hostname() -> Bool {
            guard let length = textLength(3, 253) else { return false }
            var labelStarted = false
            var labelLength = 0
            var dot = false
            var alphabetic = false
            var previous: UInt8 = 0
            for index in 0..<length {
                let value = payload[offset + index]
                if value == 0x2e {
                    if !labelStarted || previous == 0x2d || labelLength > 63 { return false }
                    dot = true
                    labelStarted = false
                    labelLength = 0
                    previous = value
                    continue
                }
                let valid = (value >= 0x61 && value <= 0x7a) ||
                    (value >= 0x30 && value <= 0x39) ||
                    (value == 0x2d && labelStarted)
                if !valid { return false }
                alphabetic = alphabetic || (value >= 0x61 && value <= 0x7a)
                labelStarted = true
                labelLength += 1
                previous = value
                if labelLength > 63 { return false }
            }
            offset += length
            return dot && alphabetic && labelStarted && previous != 0x2d
        }

        mutating func identifier(minimum: Int, maximum: Int) -> Bool {
            guard let length = textLength(minimum, maximum) else { return false }
            for index in 0..<length {
                let value = payload[offset + index]
                let valid = (value >= 0x61 && value <= 0x7a) ||
                    (value >= 0x41 && value <= 0x5a) ||
                    (value >= 0x30 && value <= 0x39) ||
                    [UInt8(0x5f), 0x2d, 0x2e, 0x40].contains(value)
                if !valid { return false }
            }
            offset += length
            return true
        }

        mutating func endpointMatches(
            _ endpoint: DevourMobileProtocolHandoff.Endpoint
        ) -> Bool {
            guard let count = head(major: 4) else { return false }
            if count == 2 {
                return hostname() && unsigned(maximum: 65535) == endpoint.port
            }
            guard count == 3,
                  let family = unsigned(maximum: 6),
                  family == UInt64(endpoint.family) else { return false }
            let width = family == 4 ? 4 : family == 6 ? 16 : 0
            guard width > 0,
                  let length = byteStringLength(width, width),
                  Data(payload[offset..<(offset + length)]) ==
                    Data(endpoint.bytes.prefix(width)) else { return false }
            offset += length
            return unsigned(maximum: 65535) == endpoint.port
        }

        mutating func pinMatches(_ tlsMode: UInt64) -> Bool {
            guard offset < payload.count else { return false }
            if payload[offset] == 0xf6 {
                offset += 1
                return tlsMode == 1
            }
            return tlsMode == 2 && nonZeroBytes(minimum: 32, maximum: 32)
        }

        mutating func boolean() -> Bool? {
            guard offset < payload.count else { return nil }
            let value = payload[offset]
            offset += 1
            if value == 0xf4 { return false }
            return value == 0xf5 ? true : nil
        }

        mutating func byteStringLength(
            _ minimum: Int,
            _ maximum: Int
        ) -> Int? {
            guard let length = head(major: 2),
                  length >= UInt64(minimum), length <= UInt64(maximum),
                  length <= UInt64(payload.count - offset) else { return nil }
            return Int(length)
        }

        mutating func textLength(_ minimum: Int, _ maximum: Int) -> Int? {
            guard let length = head(major: 3),
                  length >= UInt64(minimum), length <= UInt64(maximum),
                  length <= UInt64(payload.count - offset) else { return nil }
            return Int(length)
        }

        mutating func head(major: UInt8) -> UInt64? {
            guard offset < payload.count else { return nil }
            let initial = payload[offset]
            offset += 1
            guard initial >> 5 == major else { return nil }
            let additional = initial & 0x1f
            if additional < 24 { return UInt64(additional) }
            let width: Int
            let minimum: UInt64
            switch additional {
            case 24: width = 1; minimum = 24
            case 25: width = 2; minimum = 256
            case 26: width = 4; minimum = 65_536
            default: return nil
            }
            guard width <= payload.count - offset else { return nil }
            var value: UInt64 = 0
            for _ in 0..<width {
                value = (value << 8) | UInt64(payload[offset])
                offset += 1
            }
            return value >= minimum ? value : nil
        }
    }
}
#endif
