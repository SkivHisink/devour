import Foundation
import CryptoKit
import Darwin
import Security

/// Strict structural decoder for RBPH0001/RBPH0002 app-to-extension envelopes.
/// The one-use shared Keychain handoff supplies authentication; version 2 also
/// carries signed deadlines and their protected one-boot elapsed-time anchor.
/// WG and AWG use distinct strict binary payloads. Typed-CBOR payloads remain
/// mutable and opaque until the selected native bridge parses them with the
/// shared C++ policy parser and binds sockets to `resolvedEndpoint`.
final class DevourMobileProtocolHandoff {
    enum Engine: UInt8 {
        case wireGuard = 1
        case amneziaWireGuard = 2
        case xrayReality = 3
        case hysteria2 = 4
        case openVPN = 5
    }

    enum Transport: UInt8 {
        case udp = 1
        case udpQuic = 2
        case tcp = 3
        case tcpTLS = 4
    }

    enum PayloadKind: UInt8 {
        case wireGuardBinary = 1
        case typedCBOR = 2
        case amneziaWireGuardBinary = 3
    }

    struct Endpoint: Equatable {
        let family: UInt8
        let bytes: [UInt8]
        let port: UInt16
    }

    private static let magic = Array("RBPH0001".utf8)
    private static let headerSize = 40
    private static let validityHeaderSize = 256
    private static let maximumProtocolSize = 32
    private static let maximumPayloadSize = 128 * 1024
    private static let maximumSize =
        validityHeaderSize + maximumProtocolSize + maximumPayloadSize

    let protocolCode: String
    let engine: Engine
    let transport: Transport
    let payloadKind: PayloadKind
    let resolvedEndpoint: Endpoint
    let validity: Validity?
    private var enginePayload: Data

    private init(
        protocolCode: String,
        engine: Engine,
        transport: Transport,
        payloadKind: PayloadKind,
        resolvedEndpoint: Endpoint,
        enginePayload: Data,
        validity: Validity?
    ) {
        self.protocolCode = protocolCode
        self.engine = engine
        self.transport = transport
        self.payloadKind = payloadKind
        self.resolvedEndpoint = resolvedEndpoint
        self.enginePayload = enginePayload
        self.validity = validity
    }

    deinit {
        wipe()
    }

    static func parseOwned(
        _ ownedPayload: inout Data
    ) -> DevourMobileProtocolHandoff? {
        var payload = Data()
        swap(&payload, &ownedPayload)
        guard payload.count >= headerSize,
              payload.count <= maximumSize,
              (Array(payload.prefix(magic.count)) == magic ||
               Array(payload.prefix(magic.count)) == Array("RBPH0002".utf8)),
              Int(readUInt32(payload, offset: 8)) == payload.count,
              payload[17] == 0,
              let engine = Engine(rawValue: payload[12]),
              let transport = Transport(rawValue: payload[13]),
              let payloadKind = PayloadKind(rawValue: payload[14]) else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }

        let hasValidity = payload[7] == 50
        let headerSize = hasValidity ? validityHeaderSize : Self.headerSize
        guard payload.count >= headerSize else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }
        let validity = hasValidity ? Validity.parse(payload) : nil
        guard !hasValidity || validity != nil else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }

        let protocolSize = Int(payload[15])
        let enginePayloadSize = Int(readUInt32(payload, offset: 36))
        guard protocolSize > 0,
              protocolSize <= maximumProtocolSize,
              enginePayloadSize > 0,
              enginePayloadSize <= maximumPayloadSize,
              headerSize + protocolSize + enginePayloadSize == payload.count,
              let protocolCode = String(
                data: payload.subdata(
                    in: headerSize..<(headerSize + protocolSize)),
                encoding: .ascii),
              validProtocol(
                protocolCode,
                engine: engine,
                transport: transport),
              validPayloadKind(payloadKind, engine: engine) else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }

        let family = payload[16]
        let address = Array(payload[20..<36])
        let port = readUInt16(payload, offset: 18)
        guard validEndpoint(family: family, bytes: address), port != 0 else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }

        var secretPayload = payload.subdata(
            in: (headerSize + protocolSize)..<payload.count)
        DevourMobileWireGuardHandoff.wipeData(&payload)
        guard !secretPayload.isEmpty else {
            DevourMobileWireGuardHandoff.wipeData(&secretPayload)
            return nil
        }
        return DevourMobileProtocolHandoff(
            protocolCode: protocolCode,
            engine: engine,
            transport: transport,
            payloadKind: payloadKind,
            resolvedEndpoint: Endpoint(
                family: family,
                bytes: address,
                port: port),
            enginePayload: secretPayload,
            validity: validity)
    }

    final class Validity {
        private let notBefore: UInt64
        private let offlineUntil: UInt64
        private let continueUntil: UInt64
        private let anchorWall: UInt64
        private let anchorElapsed: UInt64
        private let bootId: String
        let profileBinding: String
        let manifestVersion: UInt64
        let epoch: UInt64
        private var lastWall: UInt64
        private var lastElapsed: UInt64
        private var rejected = false
        private let lock = NSLock()

        private init(_ fields: [UInt64], bootId: String, profileBinding: String, manifestVersion: UInt64) {
            notBefore = fields[2]
            offlineUntil = fields[3]
            continueUntil = min(fields[4], fields[5])
            anchorWall = fields[7]
            anchorElapsed = fields[8]
            lastWall = fields[7]
            lastElapsed = fields[8]
            self.bootId = bootId
            self.profileBinding = profileBinding
            self.manifestVersion = manifestVersion
            epoch = fields[6]
        }

        static func parse(_ bytes: Data) -> Validity? {
            let fields = (0..<9).map { readUInt64(bytes, offset: 40 + $0 * 8) }
            guard fields[0] > 0, fields[0] <= fields[2],
                  fields[2] <= fields[1], fields[1] < fields[3],
                  fields[3] <= fields[4], fields[4] <= fields[5],
                  fields[3] - fields[0] <= 172800,
                  fields[4] - fields[3] <= 86400,
                  fields[6] > 0, fields[7] >= fields[2], fields[7] < fields[3],
                  fields[5] <= 253402300799,
                  fields[8] <= UInt64.max - (fields[4] - fields[7]) * 1000,
                  let boot = String(data: bytes.subdata(in: 112..<176), encoding: .ascii),
                  boot.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  let binding = String(data: bytes.subdata(in: 176..<240), encoding: .ascii),
                  binding.utf8.allSatisfy({ (48...57).contains($0) || (97...102).contains($0) }),
                  readUInt64(bytes, offset: 240) > 0,
                  readUInt64(bytes, offset: 248) <= fields[8] else {
                return nil
            }
            return Validity(fields, bootId: boot, profileBinding: binding,
                manifestVersion: readUInt64(bytes, offset: 240))
        }

        func permits(newConnection: Bool) -> Bool {
            lock.lock()
            defer { lock.unlock() }
            guard !rejected, let elapsed = Self.elapsedMilliseconds(),
                  let boot = Self.currentBootId(),
                  boot == bootId, elapsed >= lastElapsed else {
                rejected = true
                return false
            }
            let wallValue = Date().timeIntervalSince1970
            guard wallValue > 0, wallValue <= 253402300799 else {
                rejected = true
                return false
            }
            let wall = UInt64(wallValue)
            guard wall >= lastWall else {
                rejected = true
                return false
            }
            lastElapsed = elapsed
            lastWall = wall
            let delta = (elapsed - anchorElapsed) / 1000
            guard delta <= UInt64.max - anchorWall else {
                rejected = true
                return false
            }
            let effective = max(wall, anchorWall + delta)
            let allowed = effective >= notBefore &&
                effective < (newConnection ? offlineUntil : continueUntil)
            if !allowed { rejected = true }
            return allowed
        }

        func observedWall() -> UInt64 {
            lock.lock()
            defer { lock.unlock() }
            return lastWall
        }

        private static func elapsedMilliseconds() -> UInt64? {
            var scale = mach_timebase_info_data_t()
            guard mach_timebase_info(&scale) == KERN_SUCCESS, scale.denom != 0 else { return nil }
            let ticks = mach_continuous_time()
            let milliseconds = Double(ticks) * Double(scale.numer) / Double(scale.denom) / 1_000_000
            guard milliseconds >= 0, milliseconds < Double(UInt64.max) else { return nil }
            return UInt64(milliseconds)
        }

        private static func currentBootId() -> String? {
            var length = 0
            guard sysctlbyname("kern.bootsessionuuid", nil, &length, nil, 0) == 0,
                  length > 1, length <= 128 else { return nil }
            var bytes = [CChar](repeating: 0, count: length)
            let result = bytes.withUnsafeMutableBytes { buffer in
                sysctlbyname("kern.bootsessionuuid", buffer.baseAddress, &length, nil, 0)
            }
            guard result == 0, length == 37, bytes[36] == 0 else { return nil }
            let uuid = String(cString: bytes).lowercased()
            let input = Data(("Devour.ProfileValidity.AppleBoot.v1:" + uuid).utf8)
            return SHA256.hash(data: input).map { String(format: "%02x", $0) }.joined()
        }

        private static func readUInt64(_ bytes: Data, offset: Int) -> UInt64 {
            var result: UInt64 = 0
            for index in 0..<8 {
                result |= UInt64(bytes[offset + index]) << UInt64(index * 8)
            }
            return result
        }
    }

    func takeEnginePayload() -> Data? {
        guard !enginePayload.isEmpty else { return nil }
        var owned = Data()
        swap(&owned, &enginePayload)
        return owned
    }

    func matchesWireGuard(
        _ handoff: DevourMobileWireGuardHandoff
    ) -> Bool {
        return engine == .wireGuard &&
            payloadKind == .wireGuardBinary &&
            resolvedEndpoint.family == handoff.endpointAddress.family &&
            Data(resolvedEndpoint.bytes) == handoff.endpointAddress.bytes &&
            resolvedEndpoint.port == handoff.endpointPort
    }

    func matchesAmneziaWireGuard(
        _ handoff: DevourMobileAmneziaWireGuardHandoff
    ) -> Bool {
        let wireGuard = handoff.wireGuardHandoff
        return engine == .amneziaWireGuard &&
            payloadKind == .amneziaWireGuardBinary &&
            resolvedEndpoint.family == wireGuard.endpointAddress.family &&
            Data(resolvedEndpoint.bytes) == wireGuard.endpointAddress.bytes &&
            resolvedEndpoint.port == wireGuard.endpointPort
    }

    func wipe() {
        DevourMobileWireGuardHandoff.wipeData(&enginePayload)
    }

    private static func validPayloadKind(
        _ payloadKind: PayloadKind,
        engine: Engine
    ) -> Bool {
        if engine == .wireGuard {
            return payloadKind == .wireGuardBinary
        }
        if engine == .amneziaWireGuard {
            return payloadKind == .amneziaWireGuardBinary
        }
        return payloadKind == .typedCBOR
    }

    private static func validProtocol(
        _ protocolCode: String,
        engine: Engine,
        transport: Transport
    ) -> Bool {
        switch protocolCode {
        case "wg_adaptive":
            return engine == .wireGuard && transport == .udp
        case "amneziawg":
            return engine == .amneziaWireGuard && transport == .udp
        case "xray_client":
            return engine == .xrayReality && transport == .tcpTLS
        case "hysteria2", "hy2_adaptive", "hy2_adaptive_lan",
             "hy2_xray", "hy2_xray_lan":
            return engine == .hysteria2 && transport == .udpQuic
        case "openvpn":
            return engine == .openVPN &&
                (transport == .udp || transport == .tcpTLS)
        default:
            return false
        }
    }

    private static func validEndpoint(
        family: UInt8,
        bytes: [UInt8]
    ) -> Bool {
        guard bytes.count == 16 else { return false }
        if family == 4 {
            guard bytes[4..<16].allSatisfy({ $0 == 0 }),
                  !bytes[0..<4].allSatisfy({ $0 == 0 }),
                  bytes[0] != 127,
                  bytes[0] < 224,
                  !(bytes[0] == 169 && bytes[1] == 254) else {
                return false
            }
            return true
        }
        guard family == 6,
              !bytes.allSatisfy({ $0 == 0 }),
              bytes[0] != 0xff,
              !(bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80),
              !(bytes[0..<15].allSatisfy({ $0 == 0 }) && bytes[15] == 1),
              !(bytes[0..<10].allSatisfy({ $0 == 0 }) &&
                bytes[10] == 0xff && bytes[11] == 0xff) else {
            return false
        }
        return true
    }

    private static func readUInt16(
        _ payload: Data,
        offset: Int
    ) -> UInt16 {
        return UInt16(payload[offset]) |
            (UInt16(payload[offset + 1]) << 8)
    }

    private static func readUInt32(
        _ payload: Data,
        offset: Int
    ) -> UInt32 {
        var result: UInt32 = 0
        for index in 0..<4 {
            result |= UInt32(payload[offset + index]) << UInt32(index * 8)
        }
        return result
    }
}

/// A durable occupied marker is committed before any native engine starts.
/// Expiry, rejected clocks and process death leave it terminal. Only a clean
/// checked stop can make the same version reconnectable; successors must have
/// a higher authenticated version and cannot lower epoch.
enum DevourProfileValidityStore {
    private static let service = "com.devour.mobile-profile-validity-v1"
    private static let magic = Data("RBVL0001".utf8)
    private static let size = 33

    static func acquire(_ validity: DevourMobileProtocolHandoff.Validity) -> Bool {
        return change(validity, mode: 1)
    }

    static func release(_ validity: DevourMobileProtocolHandoff.Validity) -> Bool {
        return change(validity, mode: 0)
    }

    static func invalidate(_ validity: DevourMobileProtocolHandoff.Validity) -> Bool {
        return change(validity, mode: 2)
    }

    private static func change(_ validity: DevourMobileProtocolHandoff.Validity, mode: UInt8) -> Bool {
        guard let group = Bundle.main.object(forInfoDictionaryKey: "DevourKeychainAccessGroup") as? String,
              !group.isEmpty else { return false }
        let base: [CFString: Any] = [
            kSecClass: kSecClassGenericPassword, kSecAttrService: service,
            kSecAttrAccount: validity.profileBinding, kSecAttrAccessGroup: group,
            kSecAttrSynchronizable: kCFBooleanFalse as Any,
            kSecUseDataProtectionKeychain: kCFBooleanTrue as Any
        ]
        for _ in 0..<8 {
            var query = base
            query[kSecMatchLimit] = kSecMatchLimitOne
            query[kSecReturnData] = kCFBooleanTrue as Any
            var result: CFTypeRef?
            let status = SecItemCopyMatching(query as CFDictionary, &result)
            var previous: Data?
            var highWater = validity.observedWall()
            if status == errSecSuccess {
                guard let record = result as? Data, record.count == size,
                      record.prefix(8) == magic, record[32] <= 2 else { return false }
                let version = read64(record, 8)
                let epoch = read64(record, 16)
                let wall = read64(record, 24)
                guard version > 0, epoch > 0, wall > 0,
                      validity.manifestVersion >= version, validity.epoch >= epoch else { return false }
                if validity.manifestVersion == version {
                    guard validity.epoch == epoch else { return false }
                    if mode == 1 && (record[32] != 0 || highWater < wall) { return false }
                    if mode == 0 && record[32] != 1 { return false }
                    highWater = max(highWater, wall)
                } else if mode == 0 {
                    return false
                }
                previous = record
            } else if status != errSecItemNotFound || mode == 0 {
                return false
            }
            var record = magic
            append64(&record, validity.manifestVersion)
            append64(&record, validity.epoch)
            append64(&record, highWater)
            record.append(mode)
            let binding = Data(SHA256.hash(data: record))
            let changed: OSStatus
            if let previous = previous {
                var updateQuery = base
                updateQuery[kSecAttrGeneric] = Data(SHA256.hash(data: previous))
                changed = SecItemUpdate(updateQuery as CFDictionary,
                    [kSecValueData: record, kSecAttrGeneric: binding] as CFDictionary)
            } else {
                var add = base
                add[kSecValueData] = record
                add[kSecAttrGeneric] = binding
                add[kSecAttrAccessible] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
                changed = SecItemAdd(add as CFDictionary, nil)
            }
            if changed == errSecSuccess { return true }
            if changed != errSecDuplicateItem && changed != errSecItemNotFound { return false }
        }
        return false
    }

    private static func read64(_ bytes: Data, _ offset: Int) -> UInt64 {
        var result: UInt64 = 0
        for index in 0..<8 { result |= UInt64(bytes[offset + index]) << UInt64(index * 8) }
        return result
    }

    private static func append64(_ bytes: inout Data, _ value: UInt64) {
        for index in 0..<8 { bytes.append(UInt8(truncatingIfNeeded: value >> UInt64(index * 8))) }
    }
}
