#if DEVOUR_APPLE_USERSPACE_ENGINES_AVAILABLE
import Darwin
import Foundation
import NetworkExtension

enum DevourBinaryUserspaceEngineError: Int, Error {
    case invalidState = 1
    case invalidNetworkSettings = 2
    case setNetworkSettingsFailed = 3
    case cannotLocateTunnelFileDescriptor = 4
    case nativeStartFailed = 5
    case cancelled = 6
}

/// Serial owner for the in-process TUN→Xray/Reality or TUN→Hysteria2 engine.
final class DevourBinaryUserspaceEngine: DevourPacketTunnelEngine {
    typealias StartCompletion = (Error?) -> Void

    private struct PendingStart {
        let generation: UInt64
        let handoff: DevourMobileUserspaceHandoff
        let completion: StartCompletion
    }

    private weak var provider: NEPacketTunnelProvider?
    private let workQueue = DispatchQueue(
        label: "app.devour.client.packet-tunnel-engine.userspace")
    private var generation: UInt64 = 0
    private var pendingStart: PendingStart?
    private var handle: Int32?

    init(provider: NEPacketTunnelProvider) {
        self.provider = provider
    }

    deinit {
        pendingStart?.handoff.wipe()
        if let ownedHandle = handle { rbseTurnOff(ownedHandle) }
    }

    func startOwned(
        _ handoff: DevourMobileUserspaceHandoff,
        completion: @escaping StartCompletion
    ) {
        workQueue.async { [weak self] in
            guard let self = self else {
                handoff.wipe()
                completion(DevourBinaryUserspaceEngineError.cancelled)
                return
            }
            guard self.handle == nil, self.pendingStart == nil,
                  let settings = handoff.makeNetworkSettings(),
                  let provider = self.provider else {
                handoff.wipe()
                completion(DevourBinaryUserspaceEngineError.invalidNetworkSettings)
                return
            }
            self.generation &+= 1
            let current = self.generation
            self.pendingStart = PendingStart(
                generation: current,
                handoff: handoff,
                completion: completion)
            provider.setTunnelNetworkSettings(settings) { [weak self] error in
                guard let self = self else {
                    handoff.wipe()
                    completion(DevourBinaryUserspaceEngineError.cancelled)
                    return
                }
                self.workQueue.async {
                    self.finishStart(generation: current, systemError: error)
                }
            }
        }
    }

    func stop(completion: @escaping () -> Void) {
        workQueue.async { [weak self] in
            guard let self = self else { completion(); return }
            self.generation &+= 1
            if let pending = self.pendingStart {
                self.pendingStart = nil
                pending.handoff.wipe()
                pending.completion(DevourBinaryUserspaceEngineError.cancelled)
            }
            if let ownedHandle = self.handle {
                self.handle = nil
                rbseTurnOff(ownedHandle)
            }
            completion()
        }
    }

    private func finishStart(
        generation expected: UInt64,
        systemError: Error?
    ) {
        guard let pending = pendingStart,
              pending.generation == expected,
              generation == expected else { return }
        pendingStart = nil
        guard systemError == nil else {
            pending.handoff.wipe()
            pending.completion(
                DevourBinaryUserspaceEngineError.setNetworkSettingsFailed)
            return
        }
        guard let descriptor = DevourBinaryWireGuardEngine
                .tunnelFileDescriptorForPacketEngine() else {
            pending.handoff.wipe()
            pending.completion(
                DevourBinaryUserspaceEngineError.cannotLocateTunnelFileDescriptor)
            return
        }
        let nativeHandle = pending.handoff.startNative(
            tunnelFileDescriptor: descriptor)
        guard nativeHandle >= 0, rbseHealthy(nativeHandle) == 1 else {
            if nativeHandle >= 0 { rbseTurnOff(nativeHandle) }
            pending.completion(DevourBinaryUserspaceEngineError.nativeStartFailed)
            return
        }
        handle = nativeHandle
        pending.completion(nil)
    }
}
#endif
