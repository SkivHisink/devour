import Foundation
import NetworkExtension

private enum DevourPacketTunnelError: Int, Error {
    case invalidActivation = 1
    case handoffUnavailable = 2
    case handoffRejected = 3
    case engineStartFailed = 4
    case invalidState = 5
}

/// The only Apple packet/tunnel owner. Saved NETunnelProviderProtocol state
/// contains no protocol credentials. Every start consumes one RBPH0001/RBPH0002
/// envelope from the shared data-protection Keychain and dispatches only to an
/// engine whose exact native bundle was composed into this extension.
final class DevourPacketTunnelProvider: NEPacketTunnelProvider {
    private var engine: DevourPacketTunnelEngine?
    private let lifecycleLock = NSRecursiveLock()
    private var validity: DevourMobileProtocolHandoff.Validity?
    private var validityTimer: DispatchSourceTimer?
    private var connectionStarted = false
    private var stopping = false
    private var activationGeneration: UInt64 = 0

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        lifecycleLock.lock()
        defer {
            if engine == nil { clearValidity() }
            lifecycleLock.unlock()
        }
        guard engine == nil, !stopping else {
            completionHandler(DevourPacketTunnelError.invalidState)
            return
        }
        activationGeneration &+= 1
        let generation = activationGeneration
        guard let activationAttemptId =
                options?["activationAttemptId"] as? String else {
            completionHandler(DevourPacketTunnelError.invalidActivation)
            return
        }
        guard var payload = DevourTunnelHandoffKeychain.consumeOwned(
                activationAttemptId: activationAttemptId) else {
            completionHandler(DevourPacketTunnelError.handoffUnavailable)
            return
        }
        guard let protocolHandoff =
                DevourMobileProtocolHandoff.parseOwned(&payload) else {
            completionHandler(DevourPacketTunnelError.handoffRejected)
            return
        }
        guard protocolHandoff.validity?.permits(newConnection: true) ?? true else {
            if let rejected = protocolHandoff.validity { _ = DevourProfileValidityStore.invalidate(rejected) }
            protocolHandoff.wipe()
            completionHandler(DevourPacketTunnelError.handoffRejected)
            return
        }
        if let lease = protocolHandoff.validity, !DevourProfileValidityStore.acquire(lease) {
            protocolHandoff.wipe()
            completionHandler(DevourPacketTunnelError.handoffRejected)
            return
        }
        validity = protocolHandoff.validity
        connectionStarted = false
        if validity != nil {
            let timer = DispatchSource.makeTimerSource(queue: .global(qos: .userInitiated))
            timer.schedule(deadline: .now(), repeating: .milliseconds(200), leeway: .milliseconds(10))
            timer.setEventHandler { [weak self] in self?.enforceValidity() }
            validityTimer = timer
            timer.resume()
        }
        switch protocolHandoff.engine {
        case .wireGuard:
            guard protocolHandoff.payloadKind == .wireGuardBinary,
                  var wireGuardPayload = protocolHandoff.takeEnginePayload(),
                  let handoff = DevourMobileWireGuardHandoff.parseOwned(
                    &wireGuardPayload),
                  protocolHandoff.matchesWireGuard(handoff) else {
                protocolHandoff.wipe()
                completionHandler(DevourPacketTunnelError.handoffRejected)
                return
            }
            protocolHandoff.wipe()
            let candidate = DevourBinaryWireGuardEngine(provider: self)
            engine = candidate
            candidate.startOwned(handoff) { [weak self] error in
                guard let self = self else {
                    completionHandler(
                        DevourPacketTunnelError.engineStartFailed)
                    return
                }
                self.finishStart(error, generation: generation, completionHandler: completionHandler)
            }
        case .amneziaWireGuard:
#if DEVOUR_APPLE_AMNEZIAWG_AVAILABLE
            guard protocolHandoff.payloadKind == .amneziaWireGuardBinary,
                  var amneziaPayload = protocolHandoff.takeEnginePayload(),
                  let handoff =
                    DevourMobileAmneziaWireGuardHandoff.parseOwned(
                        &amneziaPayload),
                  protocolHandoff.matchesAmneziaWireGuard(handoff) else {
                protocolHandoff.wipe()
                completionHandler(DevourPacketTunnelError.handoffRejected)
                return
            }
            protocolHandoff.wipe()
            let candidate =
                DevourBinaryAmneziaWireGuardEngine(provider: self)
            engine = candidate
            candidate.startOwned(handoff) { [weak self] error in
                guard let self = self else {
                    completionHandler(
                        DevourPacketTunnelError.engineStartFailed)
                    return
                }
                self.finishStart(error, generation: generation, completionHandler: completionHandler)
            }
#else
            protocolHandoff.wipe()
            completionHandler(DevourPacketTunnelError.engineStartFailed)
#endif
        case .xrayReality, .hysteria2:
#if DEVOUR_APPLE_USERSPACE_ENGINES_AVAILABLE
            guard protocolHandoff.payloadKind == .typedCBOR,
                  var userspacePayload = protocolHandoff.takeEnginePayload(),
                  let handoff = DevourMobileUserspaceHandoff.parseOwned(
                    &userspacePayload,
                    engine: protocolHandoff.engine,
                    endpoint: protocolHandoff.resolvedEndpoint) else {
                protocolHandoff.wipe()
                completionHandler(DevourPacketTunnelError.handoffRejected)
                return
            }
            protocolHandoff.wipe()
            let candidate = DevourBinaryUserspaceEngine(provider: self)
            engine = candidate
            candidate.startOwned(handoff) { [weak self] error in
                guard let self = self else {
                    completionHandler(
                        DevourPacketTunnelError.engineStartFailed)
                    return
                }
                self.finishStart(error, generation: generation, completionHandler: completionHandler)
            }
#else
            protocolHandoff.wipe()
            completionHandler(DevourPacketTunnelError.engineStartFailed)
#endif
        case .openVPN:
#if DEVOUR_APPLE_OPENVPN3_AVAILABLE
            guard protocolHandoff.payloadKind == .typedCBOR,
                  var openVpnPayload = protocolHandoff.takeEnginePayload(),
                  let handoff = DevourMobileOpenVpnHandoff.parseOwned(
                    &openVpnPayload,
                    endpoint: protocolHandoff.resolvedEndpoint) else {
                protocolHandoff.wipe()
                completionHandler(DevourPacketTunnelError.handoffRejected)
                return
            }
            protocolHandoff.wipe()
            let candidate = DevourBinaryOpenVpnEngine(provider: self)
            engine = candidate
            candidate.startOwned(handoff) { [weak self] error in
                guard let self = self else {
                    completionHandler(
                        DevourPacketTunnelError.engineStartFailed)
                    return
                }
                self.finishStart(error, generation: generation, completionHandler: completionHandler)
            }
#else
            protocolHandoff.wipe()
            completionHandler(DevourPacketTunnelError.engineStartFailed)
#endif
        default:
            protocolHandoff.wipe()
            completionHandler(DevourPacketTunnelError.handoffRejected)
        }
    }

    private func finishStart(
        _ error: Error?,
        generation: UInt64,
        completionHandler: @escaping (Error?) -> Void
    ) {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        guard generation == activationGeneration, !stopping else {
            completionHandler(DevourPacketTunnelError.engineStartFailed)
            return
        }
        if error != nil || engine == nil || !(validity?.permits(newConnection: true) ?? true) {
            let failedEngine = engine
            engine = nil
            clearValidity()
            failedEngine?.stop { }
            completionHandler(DevourPacketTunnelError.engineStartFailed)
            return
        }
        connectionStarted = true
        completionHandler(nil)
    }

    private func clearValidity() {
        validityTimer?.cancel()
        validityTimer = nil
        validity = nil
        connectionStarted = false
    }

    private func enforceValidity() {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        guard let current = validity,
              !current.permits(newConnection: !connectionStarted) else { return }
        let expiredEngine = engine
        engine = nil
        activationGeneration &+= 1
        stopping = expiredEngine != nil
        clearValidity()
        expiredEngine?.stop { [weak self] in
            self?.lifecycleLock.lock()
            self?.stopping = false
            self?.lifecycleLock.unlock()
            self?.cancelTunnelWithError(DevourPacketTunnelError.handoffRejected)
        }
        if expiredEngine == nil {
            cancelTunnelWithError(DevourPacketTunnelError.handoffRejected)
        }
    }

    override func wake() {
        enforceValidity()
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        // Stop before suspension: the extension cannot prove that a userspace
        // callback will run at a signed hard deadline while the device sleeps.
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        guard validity != nil else {
            completionHandler()
            return
        }
        let sleepingEngine = engine
        engine = nil
        activationGeneration &+= 1
        stopping = sleepingEngine != nil
        clearValidity()
        if let sleepingEngine = sleepingEngine {
            sleepingEngine.stop { [weak self] in
                self?.lifecycleLock.lock()
                self?.stopping = false
                self?.lifecycleLock.unlock()
                self?.cancelTunnelWithError(DevourPacketTunnelError.handoffRejected)
                completionHandler()
            }
        } else {
            completionHandler()
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        lifecycleLock.lock()
        defer { lifecycleLock.unlock() }
        let cleanLease = reason == .userInitiated ? validity : nil
        clearValidity()
        activationGeneration &+= 1
        guard let ownedEngine = engine else {
            completionHandler()
            return
        }
        ownedEngine.stop { [weak self] in
            self?.lifecycleLock.lock()
            self?.engine = nil
            self?.stopping = false
            if let lease = cleanLease, lease.permits(newConnection: false) {
                _ = DevourProfileValidityStore.release(lease)
            }
            self?.lifecycleLock.unlock()
            completionHandler()
        }
    }

    override func handleAppMessage(
        _ messageData: Data,
        completionHandler: ((Data?) -> Void)? = nil
    ) {
        // Runtime configuration contains key material. Health IPC remains
        // unavailable until a dedicated fixed-size, secret-free native stats
        // envelope has device acceptance.
        completionHandler?(nil)
    }
}
