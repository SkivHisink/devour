// Package tunmux lets several VPN engines share the one Android tun device.
//
// Android gives a VpnService a single tun file descriptor. A hot reserve needs
// a second engine that is already authenticated while the first one still
// carries traffic, so neither engine may own the descriptor. The Mux owns it:
// one reader hands every packet read from the tun to exactly one active Port,
// and any attached Port may write decrypted packets back. Activating another
// Port is atomic: the next packet goes to the new engine, while replies the
// previous engine already decrypted are still delivered (make-before-break).
package tunmux

import (
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"app.devour.client/a1-go-engines/packetjournal"
)

// PacketDevice is the part of a tun device the Mux needs. Both the WireGuard
// and the AmneziaWG tun devices satisfy it.
type PacketDevice interface {
	Read(bufs [][]byte, sizes []int, offset int) (int, error)
	Write(bufs [][]byte, offset int) (int, error)
	BatchSize() int
	MTU() (int, error)
	Close() error
}

// readOffset leaves the same headroom WireGuard leaves in front of a packet.
const readOffset = 16

// maxPacket bounds one IP packet read from the tun.
const maxPacket = 65535

// queueDepth is the number of read batches a Port may have waiting before the
// reader blocks; the reader also stops waiting when the Port loses activation.
const queueDepth = 64

var errMuxClosed = errors.New("tunmux: closed")

// Mux owns the real tun device.
type Mux struct {
	real PacketDevice

	mu     sync.Mutex
	active *Port
	ports  map[*Port]struct{}

	writeMu sync.Mutex

	closed    chan struct{}
	closeOnce sync.Once
	errMu     sync.Mutex
	err       error
}

// Port is one engine's view of the tun.
type Port struct {
	mux            *Mux
	engine         packetjournal.Engine
	queue          chan [][]byte
	probeQueue     chan []byte
	pending        [][]byte
	pendingFromApp bool
	probeMu        sync.Mutex
	probe          *icmpProbe
	probeHistory   []*icmpProbe

	// addressMap is nil for the entry the tun was established for.
	addressMap atomic.Pointer[addressMap]

	// deactivated is closed when this Port stops being the active one, so a
	// reader blocked on a full queue gives up instead of stalling the switch.
	stateMu     sync.Mutex
	deactivated chan struct{}

	closed    chan struct{}
	closeOnce sync.Once
}

// New takes ownership of real and starts reading from it.
func New(real PacketDevice) *Mux {
	m := &Mux{
		real:   real,
		ports:  make(map[*Port]struct{}),
		closed: make(chan struct{}),
	}
	go m.readLoop()
	return m
}

// Attach returns a new inactive Port.
func (m *Mux) Attach() (*Port, error) {
	return m.attach(0)
}

func (m *Mux) attach(engine packetjournal.Engine) (*Port, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-m.closed:
		return nil, m.closeErr()
	default:
	}
	p := &Port{
		mux:         m,
		engine:      engine,
		queue:       make(chan [][]byte, queueDepth),
		probeQueue:  make(chan []byte, 1),
		deactivated: closedChannel(),
		closed:      make(chan struct{}),
	}
	m.ports[p] = struct{}{}
	return p, nil
}

// Active reports the Port that currently receives tun packets, or nil.
func (m *Mux) Active() *Port {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.active
}

// Close closes the real tun and every Port.
func (m *Mux) Close() error {
	m.fail(errMuxClosed)
	return nil
}

// Err reports why the Mux stopped, or nil while it runs.
func (m *Mux) Err() error {
	select {
	case <-m.closed:
		return m.closeErr()
	default:
		return nil
	}
}

func (m *Mux) fail(err error) {
	m.closeOnce.Do(func() {
		m.errMu.Lock()
		m.err = err
		m.errMu.Unlock()
		close(m.closed)
		_ = m.real.Close()
		m.mu.Lock()
		ports := make([]*Port, 0, len(m.ports))
		for p := range m.ports {
			ports = append(ports, p)
		}
		m.active = nil
		m.mu.Unlock()
		for _, p := range ports {
			p.closeOnce.Do(func() { close(p.closed) })
		}
	})
}

func (m *Mux) closeErr() error {
	m.errMu.Lock()
	defer m.errMu.Unlock()
	if m.err == nil {
		return os.ErrClosed
	}
	return m.err
}

func (m *Mux) readLoop() {
	batch := m.real.BatchSize()
	if batch < 1 {
		batch = 1
	}
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, readOffset+maxPacket)
	}
	sizes := make([]int, batch)
	for {
		n, err := m.real.Read(bufs, sizes, readOffset)
		if err != nil {
			m.fail(err)
			return
		}
		if n == 0 {
			continue
		}
		packets := make([][]byte, n)
		for i := 0; i < n; i++ {
			packets[i] = append([]byte(nil), bufs[i][readOffset:readOffset+sizes[i]]...)
		}
		// A batch not yet accepted by an engine can safely follow a switch.
		// Preserve it while the old engine is congested instead of discarding it.
		for {
			m.mu.Lock()
			port := m.active
			if port == nil {
				m.mu.Unlock()
				break
			}
			port.stateMu.Lock()
			deactivated := port.deactivated
			port.stateMu.Unlock()
			m.mu.Unlock()
			select {
			case port.queue <- packets:
				packets = nil
			case <-deactivated:
				continue
			case <-port.closed:
				continue
			case <-m.closed:
				return
			}
			break
		}
	}
}

// Activate makes p the Port that receives tun packets.
func (p *Port) Activate() error {
	m := p.mux
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case <-p.closed:
		return os.ErrClosed
	default:
	}
	if _, attached := m.ports[p]; !attached {
		return os.ErrClosed
	}
	if m.active == p {
		return nil
	}
	if previous := m.active; previous != nil {
		previous.stateMu.Lock()
		close(previous.deactivated)
		previous.stateMu.Unlock()
	}
	p.stateMu.Lock()
	p.deactivated = make(chan struct{})
	p.stateMu.Unlock()
	m.active = p
	return nil
}

// IsActive reports whether p receives tun packets.
func (p *Port) IsActive() bool {
	p.mux.mu.Lock()
	defer p.mux.mu.Unlock()
	return p.mux.active == p
}

// Read blocks until the Mux hands this Port packets.
func (p *Port) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(p.pending) == 0 {
		p.pendingFromApp = false
		// A reserve has no user queue, but its engine still reads private probes.
		select {
		case packet := <-p.probeQueue:
			p.pending = [][]byte{packet}
		default:
		}
	}
	if len(p.pending) == 0 {
		select {
		case packet := <-p.probeQueue:
			p.pending = [][]byte{packet}
		case packets := <-p.queue:
			p.pending = packets
			p.pendingFromApp = true
		case <-p.closed:
			return 0, os.ErrClosed
		}
	}
	rewrite := p.addressMap.Load()
	var capture *packetjournal.Capture
	if p.pendingFromApp {
		capture = packetjournal.Active(p.engine)
	}
	n := 0
	for n < len(bufs) && n < len(sizes) && len(p.pending) > 0 {
		packet := p.pending[0]
		p.pending = p.pending[1:]
		if offset+len(packet) > len(bufs[n]) {
			continue
		}
		sizes[n] = copy(bufs[n][offset:], packet)
		if capture != nil {
			capture.Observe(p.engine, packetjournal.Bytes(packet), true)
		}
		if rewrite != nil {
			rewrite.toEngine(bufs[n][offset : offset+sizes[n]])
		}
		n++
	}
	return n, nil
}

// Write delivers decrypted packets to the tun. Every attached Port may write,
// so replies the previous engine decrypted survive a switch.
func (p *Port) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-p.closed:
		return 0, os.ErrClosed
	default:
	}
	rewrite := p.addressMap.Load()
	forward := make([][]byte, 0, len(bufs))
	consumed := 0
	for _, packet := range bufs {
		// Probes use the engine's own address, so match them before rewriting.
		if offset <= len(packet) && p.consumeProbeReply(packet[offset:], time.Now()) {
			consumed++
		} else {
			if rewrite != nil && offset <= len(packet) {
				rewrite.toTun(packet[offset:])
			}
			forward = append(forward, packet)
		}
	}
	if len(forward) == 0 {
		return consumed, nil
	}
	p.mux.writeMu.Lock()
	capture := packetjournal.Active(p.engine)
	n, err := p.mux.real.Write(forward, offset)
	p.mux.writeMu.Unlock()
	if capture != nil && err == nil {
		for _, packet := range forward {
			if offset <= len(packet) {
				capture.Observe(p.engine, packetjournal.Bytes(packet[offset:]), false)
			}
		}
	}
	return n + consumed, err
}

// MTU is the real tun MTU.
func (p *Port) MTU() (int, error) { return p.mux.real.MTU() }

// BatchSize is the number of packets one Read may return.
func (p *Port) BatchSize() int {
	if batch := p.mux.real.BatchSize(); batch > 0 {
		return batch
	}
	return 1
}

// Close detaches p; the real tun stays open for the other Ports.
func (p *Port) Close() error {
	m := p.mux
	m.mu.Lock()
	delete(m.ports, p)
	if m.active == p {
		m.active = nil
		p.stateMu.Lock()
		close(p.deactivated)
		p.stateMu.Unlock()
	}
	m.mu.Unlock()
	p.closeOnce.Do(func() { close(p.closed) })
	return nil
}

// Done is closed when p is closed.
func (p *Port) Done() <-chan struct{} { return p.closed }

func closedChannel() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}
