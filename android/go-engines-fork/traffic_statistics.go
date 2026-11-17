package device

// DevourTrafficStatistics reads the same peer counters as the numeric UAPI
// rx_bytes/tx_bytes fields, without materializing keys or configuration text.
// Counters include authenticated protocol overhead and are scoped to this device.
func (device *Device) DevourTrafficStatistics() (int64, int64) {
	device.peers.RLock()
	defer device.peers.RUnlock()
	var received, sent uint64
	const maximum = uint64(1<<63 - 1)
	add := func(total, value uint64) uint64 {
		if value >= maximum-total {
			return maximum
		}
		return total + value
	}
	for _, peer := range device.peers.keyMap {
		received = add(received, peer.rxBytes.Load())
		sent = add(sent, peer.txBytes.Load())
	}
	return int64(received), int64(sent)
}
