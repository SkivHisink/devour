package tunmux

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"sync"
	"time"
)

// Results distinguish missing public ICMP egress from an unavailable probe.
const (
	ProbeUnavailable = -1
	ProbeTimeout     = 0
	ProbeSuccess     = 1
)
const maxProbeDuration = 1500 * time.Millisecond

type icmpProbe struct {
	local, remote [4]byte
	echo          [40]byte // identifier/sequence plus a 256-bit random challenge
	until         time.Time
	done          chan struct{}
	once          sync.Once
}

// ProbeIPv4 queues an ICMP echo into this engine's private TUN adapter, even
// when it is inactive. No underlay socket exists in this path. A success needs
// the exact random reply after this engine authenticated and decrypted it.
// Public ICMP filtering can cause timeout while the encrypted entry is alive.
func (p *Port) ProbeIPv4(local []byte, timeout time.Duration) int {
	return p.probeIPv4(local, [4]byte{1, 1, 1, 1}, timeout)
}

func (p *Port) probeIPv4(local []byte, remote [4]byte, timeout time.Duration) int {
	if len(local) != 4 || local[0] == 0 || local[0] == 127 || local[0] >= 224 || timeout <= 0 {
		return ProbeUnavailable
	}
	if timeout > maxProbeDuration {
		timeout = maxProbeDuration
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	q := &icmpProbe{remote: remote, done: make(chan struct{}), until: time.Now().Add(30 * time.Second)}
	copy(q.local[:], local)
	if _, err := rand.Read(q.echo[:]); err != nil {
		return ProbeUnavailable
	}
	copy(q.echo[4:8], []byte("RBA4"))
	p.probeMu.Lock()
	if p.probe != nil {
		p.probeMu.Unlock()
		return ProbeUnavailable
	}
	p.probe = q
	// Retain recently issued challenges to consume late/duplicate replies too.
	history := []*icmpProbe{q}
	for _, old := range p.probeHistory {
		if len(history) < 4 && time.Now().Before(old.until) {
			history = append(history, old)
		}
	}
	p.probeHistory = history
	p.probeMu.Unlock()
	defer func() { p.probeMu.Lock(); p.probe = nil; p.probeMu.Unlock() }()
	select {
	case p.probeQueue <- q.packet():
	case <-p.closed:
		return ProbeUnavailable
	case <-timer.C:
		return ProbeTimeout
	}
	select {
	case <-q.done:
		return ProbeSuccess
	case <-p.closed:
		return ProbeUnavailable
	case <-timer.C:
		return ProbeTimeout
	}
}

func (q *icmpProbe) packet() []byte {
	packet := make([]byte, 20+4+len(q.echo))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	packet[8], packet[9] = 64, 1
	copy(packet[12:16], q.local[:])
	copy(packet[16:20], q.remote[:])
	binary.BigEndian.PutUint16(packet[10:12], checksum(packet[:20]))
	packet[20] = 8
	copy(packet[24:], q.echo[:])
	binary.BigEndian.PutUint16(packet[22:24], checksum(packet[20:]))
	return packet
}

func (p *Port) consumeProbeReply(packet []byte, now time.Time) bool {
	if len(packet) < 20 || packet[0]>>4 != 4 || packet[9] != 1 {
		return false
	}
	ihl := int(packet[0]&15) * 4
	total := int(binary.BigEndian.Uint16(packet[2:4]))
	if ihl < 20 || total != ihl+44 || total > len(packet) ||
		binary.BigEndian.Uint16(packet[6:8])&0x3fff != 0 || checksum(packet[:ihl]) != 0 {
		return false
	}
	icmp := packet[ihl:total]
	if icmp[0] != 0 || icmp[1] != 0 || checksum(icmp) != 0 {
		return false
	}
	p.probeMu.Lock()
	defer p.probeMu.Unlock()
	for _, q := range p.probeHistory {
		if now.After(q.until) || !bytes.Equal(packet[12:16], q.remote[:]) ||
			!bytes.Equal(packet[16:20], q.local[:]) || subtle.ConstantTimeCompare(icmp[4:], q.echo[:]) != 1 {
			continue
		}
		q.once.Do(func() { close(q.done) })
		return true
	}
	return false
}

func checksum(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) != 0 {
		sum += uint32(data[0]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
