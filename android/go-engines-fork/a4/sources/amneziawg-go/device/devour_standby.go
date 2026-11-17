package device

import "time"

// DevourSetKeepalive overrides every peer's persistent keepalive interval.
// A positive interval also sends one keepalive now, which starts a handshake
// when no session exists: an idle standby device then keeps a fresh
// authenticated session without carrying any user traffic.
func (device *Device) DevourSetKeepalive(seconds uint16) {
	device.peers.RLock()
	defer device.peers.RUnlock()
	var interval UintRange
	interval.FromUint32(uint32(seconds), uint32(seconds))
	for _, peer := range device.peers.keyMap {
		peer.persistentKeepaliveInterval.Store(interval)
		if seconds > 0 && peer.isRunning.Load() {
			peer.SendKeepalive()
		}
	}
}

// DevourProbeEntry asks for a new authenticated handshake, independently of
// public ICMP egress. It respects the protocol initiation rate guard: a call
// inside that guard is unavailable, never evidence that an entry is dead.
// No configuration, key, endpoint, or peer identity leaves this method.
func (device *Device) DevourProbeEntry(timeout time.Duration) int32 {
	if timeout <= 0 || device.isClosed() {
		return -1
	}
	if timeout > 1500*time.Millisecond {
		timeout = 1500 * time.Millisecond
	}
	device.peers.RLock()
	var chosen *Peer
	for _, peer := range device.peers.keyMap {
		if peer.isRunning.Load() {
			chosen = peer
			break
		}
	}
	device.peers.RUnlock()
	if chosen == nil {
		return -1
	}
	before := chosen.lastHandshakeNano.Load()
	chosen.handshake.mutex.RLock()
	permitted := time.Since(chosen.handshake.lastSentHandshake) >= device.rekeyMinTimeout()
	chosen.handshake.mutex.RUnlock()
	if !permitted {
		return -1
	}
	// The timer bounds the JNI caller even if an OS UDP write is delayed.
	sent := make(chan error, 1)
	go func() { sent <- chosen.SendHandshakeInitiation(false) }()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case err := <-sent:
			if err != nil {
				return -1
			}
			sent = nil
		case <-ticker.C:
			if device.isClosed() || !chosen.isRunning.Load() {
				return -1
			}
			if chosen.lastHandshakeNano.Load() > before {
				return 1
			}
		case <-deadline.C:
			if chosen.lastHandshakeNano.Load() > before {
				return 1
			}
			return 0
		}
	}
}
