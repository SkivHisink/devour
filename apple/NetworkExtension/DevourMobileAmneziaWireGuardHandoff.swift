import Foundation
import NetworkExtension

/// Strict RBMA0001 decoder. All AmneziaWG unsigned obfuscation values are
/// validated before the nested RBMH0001 credentials can reach a native engine.
/// The complete mutable RBMA0001 and its nested metadata are wiped on
/// close/deinitialization. The outer payload is retained for the native AWG
/// entry point; no S3/S4 or header value is dropped at the Swift boundary.
final class DevourMobileAmneziaWireGuardHandoff {
    private static let magic = Array("RBMA0001".utf8)
    private static let headerSize = 64
    private static let maximumWireGuardSize = 926
    private static let maximumSize = headerSize + maximumWireGuardSize

    let wireGuardHandoff: DevourMobileWireGuardHandoff
    let version: UInt32
    let junkPacketCount: UInt32
    let junkPacketMinimumSize: UInt32
    let junkPacketMaximumSize: UInt32
    let initiationPadding: UInt32
    let responsePadding: UInt32
    let cookiePadding: UInt32
    let dataPadding: UInt32
    let messageHeaders: [UInt32]
    private var payload: Data

    private init(
        payload: Data,
        wireGuardHandoff: DevourMobileWireGuardHandoff,
        version: UInt32,
        junkPacketCount: UInt32,
        junkPacketMinimumSize: UInt32,
        junkPacketMaximumSize: UInt32,
        initiationPadding: UInt32,
        responsePadding: UInt32,
        cookiePadding: UInt32,
        dataPadding: UInt32,
        messageHeaders: [UInt32]
    ) {
        self.payload = payload
        self.wireGuardHandoff = wireGuardHandoff
        self.version = version
        self.junkPacketCount = junkPacketCount
        self.junkPacketMinimumSize = junkPacketMinimumSize
        self.junkPacketMaximumSize = junkPacketMaximumSize
        self.initiationPadding = initiationPadding
        self.responsePadding = responsePadding
        self.cookiePadding = cookiePadding
        self.dataPadding = dataPadding
        self.messageHeaders = messageHeaders
    }

    deinit {
        wipe()
    }

    static func parseOwned(
        _ ownedPayload: inout Data
    ) -> DevourMobileAmneziaWireGuardHandoff? {
        var payload = Data()
        swap(&payload, &ownedPayload)
        guard payload.count >= headerSize,
              payload.count <= maximumSize,
              Array(payload.prefix(magic.count)) == magic,
              Int(readUInt16(payload, offset: 8)) == payload.count,
              payload[60..<64].allSatisfy({ $0 == 0 }) else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }

        let wireGuardSize = Int(readUInt16(payload, offset: 10))
        guard (138...maximumWireGuardSize).contains(wireGuardSize),
              headerSize + wireGuardSize == payload.count else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }

        let version = readUInt32(payload, offset: 12)
        let junkPacketCount = readUInt32(payload, offset: 16)
        let junkPacketMinimumSize = readUInt32(payload, offset: 20)
        let junkPacketMaximumSize = readUInt32(payload, offset: 24)
        let initiationPadding = readUInt32(payload, offset: 28)
        let responsePadding = readUInt32(payload, offset: 32)
        let cookiePadding = readUInt32(payload, offset: 36)
        let dataPadding = readUInt32(payload, offset: 40)
        let headers = stride(from: 44, through: 56, by: 4).map {
            readUInt32(payload, offset: $0)
        }
        guard validObfuscation(
                version: version,
                junkPacketCount: junkPacketCount,
                junkPacketMinimumSize: junkPacketMinimumSize,
                junkPacketMaximumSize: junkPacketMaximumSize,
                initiationPadding: initiationPadding,
                responsePadding: responsePadding,
                cookiePadding: cookiePadding,
                dataPadding: dataPadding,
                headers: headers) else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            return nil
        }

        var nested = payload.subdata(in: headerSize..<payload.count)
        guard let wireGuard =
                DevourMobileWireGuardHandoff.parseOwned(&nested) else {
            DevourMobileWireGuardHandoff.wipeData(&payload)
            DevourMobileWireGuardHandoff.wipeData(&nested)
            return nil
        }
        return DevourMobileAmneziaWireGuardHandoff(
            payload: payload,
            wireGuardHandoff: wireGuard,
            version: version,
            junkPacketCount: junkPacketCount,
            junkPacketMinimumSize: junkPacketMinimumSize,
            junkPacketMaximumSize: junkPacketMaximumSize,
            initiationPadding: initiationPadding,
            responsePadding: responsePadding,
            cookiePadding: cookiePadding,
            dataPadding: dataPadding,
            messageHeaders: headers)
    }

    func makeNetworkSettings() -> NEPacketTunnelNetworkSettings? {
        return wireGuardHandoff.makeNetworkSettings()
    }

#if DEVOUR_APPLE_AMNEZIAWG_AVAILABLE
    func startNative(tunnelFileDescriptor: Int32) -> Int32 {
        guard payload.count >= Self.headerSize else { return -1 }
        let payloadLength = payload.count
        defer { wipe() }
        return payload.withUnsafeMutableBytes { bytes in
            guard let baseAddress = bytes.baseAddress?
                    .assumingMemoryBound(to: UInt8.self) else {
                return -1
            }
            return rbawgAppleTurnOn(
                baseAddress,
                payloadLength,
                tunnelFileDescriptor)
        }
    }
#endif

    func wipe() {
        DevourMobileWireGuardHandoff.wipeData(&payload)
        wireGuardHandoff.wipe()
    }

    private static func validObfuscation(
        version: UInt32,
        junkPacketCount: UInt32,
        junkPacketMinimumSize: UInt32,
        junkPacketMaximumSize: UInt32,
        initiationPadding: UInt32,
        responsePadding: UInt32,
        cookiePadding: UInt32,
        dataPadding: UInt32,
        headers: [UInt32]
    ) -> Bool {
        guard (version == 1 || version == 2),
              junkPacketCount <= 128,
              junkPacketMinimumSize <= 1280,
              junkPacketMaximumSize <= 1280,
              junkPacketMinimumSize <= junkPacketMaximumSize,
              initiationPadding <= 1132,
              responsePadding <= 1188,
              cookiePadding <= 1216,
              dataPadding <= 1280,
              version == 2 || (cookiePadding == 0 && dataPadding == 0),
              headers.count == 4,
              !headers.contains(0),
              Set(headers).count == headers.count else {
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
