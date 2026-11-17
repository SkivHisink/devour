#if DEVOUR_APPLE_OPENVPN3_AVAILABLE
import Darwin
import Foundation

/// Single-use typed-CBOR OpenVPN activation. The native OpenVPN3 bridge owns
/// the strict schema validation and immediately wipes both mutable inputs.
final class DevourMobileOpenVpnHandoff {
    private(set) var configuration: Data
    let endpoint: DevourMobileProtocolHandoff.Endpoint

    private init(
        configuration: Data,
        endpoint: DevourMobileProtocolHandoff.Endpoint
    ) {
        self.configuration = configuration
        self.endpoint = endpoint
    }

    deinit {
        wipe()
    }

    static func parseOwned(
        _ payload: inout Data,
        endpoint: DevourMobileProtocolHandoff.Endpoint
    ) -> DevourMobileOpenVpnHandoff? {
        var owned = Data()
        swap(&owned, &payload)
        guard !owned.isEmpty, owned.count <= 128 * 1024,
              endpoint.bytes.count == 16,
              endpoint.family == 4 || endpoint.family == 6,
              endpoint.port != 0 else {
            DevourMobileWireGuardHandoff.wipeData(&owned)
            return nil
        }
        return DevourMobileOpenVpnHandoff(
            configuration: owned,
            endpoint: endpoint)
    }

    func startNative(
        context: UnsafeMutableRawPointer,
        callbacks: inout rbov_callbacks
    ) -> Int32 {
        guard !configuration.isEmpty else { return -1 }
        var address = endpoint.bytes
        let result = configuration.withUnsafeMutableBytes { payloadBuffer in
            address.withUnsafeMutableBytes { addressBuffer in
                guard let payload = payloadBuffer.baseAddress,
                      let endpointAddress = addressBuffer.baseAddress else {
                    return Int32(-1)
                }
                return rbovTurnOn(
                    payload.assumingMemoryBound(to: UInt8.self),
                    payloadBuffer.count,
                    endpoint.family,
                    endpointAddress.assumingMemoryBound(to: UInt8.self),
                    endpoint.port,
                    context,
                    &callbacks)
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
}
#endif
