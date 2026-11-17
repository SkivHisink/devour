import Darwin
import Foundation
import Network
import NetworkExtension

enum DevourBinaryWireGuardEngineError: Int, Error {
    case invalidState = 1
    case invalidNetworkSettings = 2
    case setNetworkSettingsFailed = 3
    case cannotLocateTunnelFileDescriptor = 4
    case nativeStartFailed = 5
    case cancelled = 6
}

/// Serial, single-owner adapter from one mutable RBMH0001 payload to the exact
/// wireguard-apple Go backend. It never asks WireGuardKit to build textual UAPI.
final class DevourBinaryWireGuardEngine: DevourPacketTunnelEngine {
    typealias StartCompletion = (Error?) -> Void

    private struct PendingStart {
        let generation: UInt64
        let handoff: DevourMobileWireGuardHandoff
        let completion: StartCompletion
    }

    private weak var provider: NEPacketTunnelProvider?
    private let workQueue = DispatchQueue(
        label: "app.devour.client.packet-tunnel-engine")
    private var generation: UInt64 = 0
    private var pendingStart: PendingStart?
    private var handle: Int32?
    private var networkMonitor: NWPathMonitor?

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
    }

    deinit {
        pendingStart?.handoff.wipe()
        networkMonitor?.cancel()
        if let ownedHandle = handle {
            rbwgAppleTurnOff(ownedHandle)
        }
    }

    func startOwned(
        _ handoff: DevourMobileWireGuardHandoff,
        completion: @escaping StartCompletion
    ) {
        workQueue.async { [weak self] in
            guard let self = self else {
                handoff.wipe()
                completion(DevourBinaryWireGuardEngineError.cancelled)
                return
            }
            guard self.handle == nil, self.pendingStart == nil else {
                handoff.wipe()
                completion(DevourBinaryWireGuardEngineError.invalidState)
                return
            }
            guard let settings = handoff.makeNetworkSettings(),
                  let provider = self.provider else {
                handoff.wipe()
                completion(
                    DevourBinaryWireGuardEngineError.invalidNetworkSettings)
                return
            }

            self.generation &+= 1
            let currentGeneration = self.generation
            self.pendingStart = PendingStart(
                generation: currentGeneration,
                handoff: handoff,
                completion: completion)
            provider.setTunnelNetworkSettings(settings) { [weak self] error in
                guard let self = self else {
                    handoff.wipe()
                    completion(DevourBinaryWireGuardEngineError.cancelled)
                    return
                }
                self.workQueue.async {
                    self.finishStart(
                        generation: currentGeneration,
                        systemError: error)
                }
            }
        }
    }

    func stop(completion: @escaping () -> Void) {
        workQueue.async { [weak self] in
            guard let self = self else {
                completion()
                return
            }
            self.generation &+= 1
            if let pending = self.pendingStart {
                self.pendingStart = nil
                pending.handoff.wipe()
                pending.completion(
                    DevourBinaryWireGuardEngineError.cancelled)
            }
            self.networkMonitor?.cancel()
            self.networkMonitor = nil
            if let ownedHandle = self.handle {
                self.handle = nil
                rbwgAppleTurnOff(ownedHandle)
            }
            completion()
        }
    }

    private func finishStart(
        generation expectedGeneration: UInt64,
        systemError: Error?
    ) {
        guard let pending = pendingStart,
              pending.generation == expectedGeneration,
              generation == expectedGeneration else {
            return
        }
        pendingStart = nil

        guard systemError == nil else {
            pending.handoff.wipe()
            pending.completion(
                DevourBinaryWireGuardEngineError.setNetworkSettingsFailed)
            return
        }
        guard let tunnelFileDescriptor =
                Self.tunnelFileDescriptorForPacketEngine() else {
            pending.handoff.wipe()
            pending.completion(
                DevourBinaryWireGuardEngineError
                    .cannotLocateTunnelFileDescriptor)
            return
        }

        let nativeHandle = pending.handoff.startNative(
            tunnelFileDescriptor: tunnelFileDescriptor)
        guard nativeHandle >= 0 else {
            pending.completion(
                DevourBinaryWireGuardEngineError.nativeStartFailed)
            return
        }
        handle = nativeHandle
        startNetworkMonitor()
        pending.completion(nil)
    }

    private func startNetworkMonitor() {
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard path.status != .unsatisfied,
                  let ownedHandle = self?.handle else {
                return
            }
            rbwgAppleBumpSockets(ownedHandle)
        }
        networkMonitor = monitor
        monitor.start(queue: workQueue)
    }

    static func tunnelFileDescriptorForPacketEngine() -> Int32? {
        var controlInfo = rbwg_ctl_info()
        withUnsafeMutablePointer(to: &controlInfo.ctl_name) {
            $0.withMemoryRebound(
                to: CChar.self,
                capacity: MemoryLayout.size(ofValue: $0.pointee)
            ) {
                _ = strcpy($0, "com.apple.net.utun_control")
            }
        }

        for fileDescriptor: Int32 in 0...1024 {
            var address = rbwg_sockaddr_ctl()
            var result: Int32 = -1
            var length = socklen_t(MemoryLayout.size(ofValue: address))
            withUnsafeMutablePointer(to: &address) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    result = getpeername(fileDescriptor, $0, &length)
                }
            }
            if result != 0 || address.sc_family != AF_SYSTEM {
                continue
            }
            if controlInfo.ctl_id == 0 {
                result = ioctl(fileDescriptor, RBWG_CTLIOCGINFO, &controlInfo)
                if result != 0 {
                    continue
                }
            }
            if address.sc_id == controlInfo.ctl_id {
                return fileDescriptor
            }
        }
        return nil
    }
}
