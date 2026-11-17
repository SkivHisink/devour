package device

import "testing"

func TestDevourTrafficStatisticsReadsPeerAtomics(t *testing.T) {
	device := &Device{}
	first, second := &Peer{}, &Peer{}
	device.peers.keyMap = map[NoisePublicKey]*Peer{{1}: first, {2}: second}
	first.rxBytes.Store(4096)
	first.txBytes.Store(8192)
	second.rxBytes.Store(512)
	second.txBytes.Store(128)
	rx, tx := device.DevourTrafficStatistics()
	if rx != 4608 || tx != 8320 {
		t.Fatalf("engine peer totals: received=%d sent=%d", rx, tx)
	}
	first.rxBytes.Add(1024)
	second.txBytes.Add(256)
	rx, tx = device.DevourTrafficStatistics()
	if rx != 5632 || tx != 8576 {
		t.Fatalf("updated engine totals: received=%d sent=%d", rx, tx)
	}
}

func TestDevourTrafficStatisticsEmptyDeviceIsMeasuredZero(t *testing.T) {
	rx, tx := (&Device{}).DevourTrafficStatistics()
	if rx != 0 || tx != 0 {
		t.Fatalf("empty device totals: received=%d sent=%d", rx, tx)
	}
}

func TestDevourTrafficStatisticsSaturatesWithoutSignedOverflow(t *testing.T) {
	device := &Device{}
	first, second := &Peer{}, &Peer{}
	device.peers.keyMap = map[NoisePublicKey]*Peer{{1}: first, {2}: second}
	first.rxBytes.Store(1<<63 - 2)
	second.rxBytes.Store(20)
	first.txBytes.Store(^uint64(0))
	rx, tx := device.DevourTrafficStatistics()
	if rx != 1<<63-1 || tx != 1<<63-1 {
		t.Fatalf("unsafe signed totals: received=%d sent=%d", rx, tx)
	}
}
