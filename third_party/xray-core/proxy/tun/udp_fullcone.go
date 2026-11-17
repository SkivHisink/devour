package tun

import (
	"io"
	"sync"
	"sync/atomic"

	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
)

// sub-handler specifically for udp connections under main handler
type udpConnectionHandler struct {
	sync.Mutex

	udpConns map[udpFlow]*udpConn

	handleConnection func(conn net.Conn, dest net.Destination)
	writePacket      func(data []byte, src net.Destination, dst net.Destination) error
	capture          func(net.Destination, net.Destination) (net.ProcessRoutingWitness, bool)
}

type udpFlow struct {
	src   net.Destination
	dst   net.Destination
	owner net.SourceProcessIdentity
	epoch string
}

const maximumRoutedUDPFlows = 4096

func newUdpConnectionHandler(handleConnection func(conn net.Conn, dest net.Destination), writePacket func(data []byte, src net.Destination, dst net.Destination) error) *udpConnectionHandler {
	handler := &udpConnectionHandler{
		udpConns:         make(map[udpFlow]*udpConn),
		handleConnection: handleConnection,
		writePacket:      writePacket,
		capture:          net.CaptureRoutingProcess,
	}

	return handler
}

// HandlePacket handles UDP packets coming from tun, to forward to the dispatcher
// Keep destination-specific routing decisions while retaining unrestricted
// reply sources in WriteMultiBuffer. A source-only cache would reuse the first
// site's direct/proxy decision for later destinations of the same UDP socket.
func (u *udpConnectionHandler) HandlePacket(src net.Destination, dst net.Destination, data []byte) bool {
	witness, captured := u.capture(src, dst)
	u.Lock()
	flow := udpFlow{src: src, dst: dst}
	if captured {
		flow.owner, flow.epoch = witness.Process, witness.Epoch
	}
	conn, found := u.udpConns[flow]
	if !found {
		// Sniffed domain routing can already select the proxy before its IP
		// enters the live snapshot. Recheck this flow's frozen routing context
		// before replacing a socket whose owner is unchanged.
		for previous, old := range u.udpConns {
			if previous.src == src && previous.dst == dst && previous.owner == flow.owner && old.recheckRoute != nil {
				if tag, proven := old.recheckRoute(); proven && tag == old.routeTag {
					delete(u.udpConns, previous)
					old.flow = flow
					u.udpConns[flow] = old
					conn, found = old, true
				}
				break
			}
		}
	}
	if !found {
		// A reused source port or a changed effective route must never
		// inherit an earlier owner's direct/proxy association.
		for previous, old := range u.udpConns {
			if previous.src == src && previous.dst == dst {
				u.retireLocked(previous, old)
			}
		}
		if len(u.udpConns) >= maximumRoutedUDPFlows {
			u.Unlock()
			return false
		}
		egress := make(chan []byte, 16)
		conn = &udpConn{handler: u, egress: egress, src: src, dst: dst}
		if captured {
			identity := witness.Process
			conn.sourceProcess = &identity
		}
		conn.flow = flow
		u.udpConns[flow] = conn

		go u.handleConnection(conn, dst)
	}
	// send packet data to the egress channel, if it has buffer, or discard
	// Sending and closing are serialized by this lock; retirement cannot close
	// the channel between lookup and a nonblocking packet enqueue.
	select {
	case conn.egress <- data:
	default:
	}
	u.Unlock()

	return true
}

func (u *udpConnectionHandler) retireLocked(flow udpFlow, conn *udpConn) {
	delete(u.udpConns, flow)
	conn.retired.Store(true)
	// Drop queued packets from the retired policy/owner epoch.
	for {
		select {
		case <-conn.egress:
		default:
			close(conn.egress)
			return
		}
	}
}

func (u *udpConnectionHandler) connectionFinished(finished *udpConn) {
	u.Lock()
	conn, found := u.udpConns[finished.flow]
	if found && conn == finished {
		u.retireLocked(finished.flow, conn)
	}
	u.Unlock()
}

// udp connection abstraction
type udpConn struct {
	net.Conn
	buf.Writer

	handler *udpConnectionHandler

	egress        chan []byte
	src           net.Destination
	dst           net.Destination
	flow          udpFlow
	sourceProcess *net.SourceProcessIdentity
	retired       atomic.Bool
	routeTag      string
	recheckRoute  func() (string, bool)
}

func (c *udpConn) SourceProcessIdentity() *net.SourceProcessIdentity { return c.sourceProcess }

func (c *udpConn) RecordRoutingDecision(tag string, recheck func() (string, bool)) {
	c.handler.Lock()
	defer c.handler.Unlock()
	if current := c.handler.udpConns[c.flow]; current == c && !c.retired.Load() {
		c.routeTag, c.recheckRoute = tag, recheck
	}
}

// Read packets from the connection
func (c *udpConn) Read(p []byte) (int, error) {
	data, ok := <-c.egress
	if !ok {
		return 0, io.EOF
	}

	n := copy(p, data)
	return n, nil
}

// Write returning packets back
func (c *udpConn) Write(p []byte) (int, error) {
	// sending packets back mean sending payload with source/destination reversed
	err := c.handler.writeCurrentPacket(c, p, c.dst)
	if err != nil {
		return 0, err
	}

	return len(p), nil
}

func (u *udpConnectionHandler) writeCurrentPacket(conn *udpConn, data []byte, from net.Destination) error {
	u.Lock()
	defer u.Unlock()
	current, found := u.udpConns[conn.flow]
	if !found || current != conn || conn.retired.Load() {
		return io.ErrClosedPipe
	}
	// Retirement and each returning packet share one lifetime barrier. A
	// multi-buffer writer must prove this again for every individual packet.
	return u.writePacket(data, from, conn.src)
}

func (c *udpConn) Close() error {
	c.handler.connectionFinished(c)

	return nil
}

func (c *udpConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: c.dst.Address.IP(), Port: int(c.dst.Port.Value())}
}

func (c *udpConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: c.src.Address.IP(), Port: int(c.src.Port.Value())}
}

// Write returning packets back
func (c *udpConn) WriteMultiBuffer(mb buf.MultiBuffer) error {
	defer buf.ReleaseMulti(mb)
	for _, b := range mb {
		dst := c.dst
		if b.UDP != nil {
			dst = *b.UDP
		}

		// validate address family matches between buffer packet and the connection
		if dst.Address.Family() != c.dst.Address.Family() {
			continue
		}

		// sending packets back mean sending payload with source/destination reversed
		err := c.handler.writeCurrentPacket(c, b.Bytes(), dst)
		if err == io.ErrClosedPipe {
			return err
		}
		if err != nil {
			// udp doesn't guarantee delivery, so in any failure we just continue to the next packet
			continue
		}
	}

	return nil
}
