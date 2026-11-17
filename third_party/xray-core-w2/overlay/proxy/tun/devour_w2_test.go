//go:build devour_w2_split && devour_w2_fixture

package tun

import (
	"context"
	"encoding/json"
	"io"
	stdnet "net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/devourw2"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"
)

type oracleClock struct{}

func (oracleClock) Now() devourw2.ClockValue {
	return devourw2.ClockValue{Wall: 1000, Elapsed: 100000, Boot: "boot"}
}

type oracleHost struct {
	action          devourw2.Action
	calls, releases int
}

func (h *oracleHost) Admit(_ context.Context, d xnet.Destination) (devourw2.Admission, error) {
	h.calls++
	return devourw2.Admission{Action: h.action, ID: "fixture", Owner: "owner", Boot: "boot", Generation: 1, Destination: d, IssuedWall: 1000, ExpiresWall: 1060, IssuedElapsed: 100000, ExpiresElapsed: 160000}, nil
}
func (h *oracleHost) AuthorizeBatch(context.Context, devourw2.Admission) bool { return true }
func (h *oracleHost) Release(context.Context, devourw2.Admission) error       { h.releases++; return nil }

type oracleEOF struct{}

func (oracleEOF) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }

type oracleWriter struct{}

func (oracleWriter) WriteMultiBuffer(m buf.MultiBuffer) error { buf.ReleaseMulti(m); return nil }

type oracleConnector struct{ opens int }

func (c *oracleConnector) Open(context.Context, devourw2.Admission) (*transport.Link, func(), error) {
	c.opens++
	return &transport.Link{Reader: oracleEOF{}, Writer: oracleWriter{}}, func() {}, nil
}

type oracleDNS struct{ calls int }

func (d *oracleDNS) Serve(context.Context, xnet.Destination, *transport.Link) error {
	d.calls++
	return nil
}

type oracleDispatcher struct {
	calls  int
	pinned bool
}

func (d *oracleDispatcher) Type() interface{} { return routing.DispatcherType() }
func (d *oracleDispatcher) Start() error      { return nil }
func (d *oracleDispatcher) Close() error      { return nil }
func (d *oracleDispatcher) Dispatch(context.Context, xnet.Destination) (*transport.Link, error) {
	panic("wrong dispatcher shape")
}
func (d *oracleDispatcher) DispatchLink(ctx context.Context, _ xnet.Destination, _ *transport.Link) error {
	d.calls++
	d.pinned = session.GetForcedOutboundTagFromContext(ctx) == devourw2.VPNTag && !session.ContentFromContext(ctx).SniffingRequest.Enabled
	return nil
}

// No socket, listener, TUN, DLL or Handler.Init is used.
type memoryConn struct{}

func (memoryConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (memoryConn) Write(p []byte) (int, error) { return len(p), nil }
func (memoryConn) Close() error                { return nil }
func (memoryConn) LocalAddr() stdnet.Addr {
	return &stdnet.TCPAddr{IP: stdnet.ParseIP("192.0.2.1"), Port: 443}
}
func (memoryConn) RemoteAddr() stdnet.Addr {
	return &stdnet.TCPAddr{IP: stdnet.ParseIP("192.0.2.2"), Port: 40000}
}
func (memoryConn) SetDeadline(time.Time) error      { return nil }
func (memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (memoryConn) SetWriteDeadline(time.Time) error { return nil }

type transcript struct {
	Schema  int `json:"schema"`
	Vectors []struct {
		Input struct {
			IP     *string         `json:"destination_ip"`
			Domain *string         `json:"domain"`
			Proto  *string         `json:"proto"`
			Port   json.RawMessage `json:"destination_port"`
		} `json:"input"`
		Expected string `json:"expected"`
		Common   string `json:"common_cpp_decision"`
	} `json:"vectors"`
}

func TestCommonCorpusThroughActualTUNHandler(t *testing.T) {
	paths := strings.Split(os.Getenv("DEVOUR_W2_TRANSCRIPTS"), ";")
	count := 0
	direct := 0
	for _, path := range paths {
		if path == "" {
			continue
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		var corpus transcript
		if e = json.Unmarshal(raw, &corpus); e != nil || corpus.Schema != 1 {
			t.Fatal("bad transcript", e)
		}
		for i, v := range corpus.Vectors {
			if v.Common != v.Expected || (v.Expected != "direct" && v.Expected != "vpn") {
				t.Fatalf("oracle divergence vector %d", i)
			}
			d := xnet.TCPDestination(xnet.DomainAddress("invalid.test"), 443)
			if v.Input.IP != nil {
				d.Address = xnet.ParseAddress(*v.Input.IP)
			} else if v.Input.Domain != nil {
				d.Address = xnet.DomainAddress(*v.Input.Domain)
			}
			if v.Input.Proto != nil && *v.Input.Proto == "udp" {
				d.Network = xnet.Network_UDP
			}
			var p uint16
			if json.Unmarshal(v.Input.Port, &p) == nil && p > 0 {
				d.Port = xnet.Port(p)
			}
			h := &oracleHost{}
			if v.Common == "direct" {
				h.action = devourw2.Direct
			}
			c := &oracleConnector{}
			dns := &oracleDNS{}
			dispatch := &oracleDispatcher{}
			ctx, _ := devourw2.FixtureContext(context.Background(), h, c, dns, oracleClock{}, "owner", "boot", 1)
			handler := &Handler{ctx: ctx, config: &Config{}, dispatcher: dispatch, tag: "devour-tun", sniffingRequest: session.SniffingRequest{Enabled: true}}
			handler.HandleConnection(memoryConn{}, d)
			wantDirect := v.Common == "direct" && d.Address.Family().IsIP() && d.Port != 53 && d.Port != 853 && !(d.Network == xnet.Network_TCP && d.Port == 9339)
			if wantDirect {
				direct++
				if c.opens != 1 || dispatch.calls != 0 || h.releases != 1 {
					t.Fatalf("direct seam vector %d", i)
				}
			} else if d.Port == 53 {
				if dns.calls != 1 || dispatch.calls != 0 || c.opens != 0 {
					t.Fatal("DNS leaked")
				}
			} else if dispatch.calls != 1 || !dispatch.pinned || c.opens != 0 {
				t.Fatalf("VPN seam vector %d", i)
			}
			count++
		}
	}
	if count == 0 {
		t.Fatal("explicit differential transcript required")
	}
	t.Logf("actual TUN seam vectors=%d direct=%d (host C++ common decisions)", count, direct)
}
func TestDefaultOffHandlerPreservesLegacyDispatcher(t *testing.T) {
	d := &oracleDispatcher{}
	h := &Handler{ctx: context.Background(), config: &Config{}, dispatcher: d}
	h.HandleConnection(memoryConn{}, xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 443))
	if d.calls != 1 || d.pinned {
		t.Fatal("default-OFF shape changed")
	}
}
func TestScopedUDPUsesBothEndpointsAndRejectsReturnOverride(t *testing.T) {
	callbacks := make(chan *udpConn, 4)
	var mu sync.Mutex
	writes := 0
	u := newScopedUdpConnectionHandler(func(c xnet.Conn, _ xnet.Destination) { callbacks <- c.(*udpConn) }, func([]byte, xnet.Destination, xnet.Destination) error { mu.Lock(); writes++; mu.Unlock(); return nil }, true)
	src := xnet.UDPDestination(xnet.ParseAddress("192.0.2.2"), 40000)
	a := xnet.UDPDestination(xnet.ParseAddress("203.0.113.10"), 443)
	b := a
	b.Port = 9339
	u.HandlePacket(src, a, []byte("a"))
	u.HandlePacket(src, b, []byte("b"))
	one := <-callbacks
	two := <-callbacks
	if one.dst == two.dst {
		t.Fatal("UDP destination conflated")
	}
	packet := buf.New()
	_, _ = packet.Write([]byte("bad"))
	other := one.dst
	other.Port++
	packet.UDP = &other
	_ = one.WriteMultiBuffer(buf.MultiBuffer{packet})
	mu.Lock()
	n := writes
	mu.Unlock()
	if n != 0 {
		t.Fatal("cross-tuple UDP response")
	}
	_ = one.Close()
	// A stale close must not delete a new flow that reused the same tuple.
	u.HandlePacket(src, one.dst, []byte("new"))
	fresh := <-callbacks
	_ = one.Close()
	u.Lock()
	retained := u.udpConns[fresh.key] == fresh
	u.Unlock()
	if !retained {
		t.Fatal("stale close removed reused tuple")
	}
	_ = two.Close()
	_ = fresh.Close()
	u.Lock()
	left := len(u.udpConns)
	u.Unlock()
	if left != 0 {
		t.Fatal("UDP drain")
	}
}
func TestLegacyUDPCacheRemainsSourceScoped(t *testing.T) {
	count := make(chan xnet.Conn, 2)
	u := newUdpConnectionHandler(func(c xnet.Conn, _ xnet.Destination) { count <- c }, func([]byte, xnet.Destination, xnet.Destination) error { return nil })
	src := xnet.UDPDestination(xnet.ParseAddress("192.0.2.2"), 40000)
	a := xnet.UDPDestination(xnet.ParseAddress("203.0.113.10"), 443)
	b := a
	b.Port = 9339
	u.HandlePacket(src, a, nil)
	u.HandlePacket(src, b, nil)
	c := <-count
	u.Lock()
	n := len(u.udpConns)
	u.Unlock()
	_ = c.Close()
	if n != 1 {
		t.Fatal("legacy default-OFF semantics changed")
	}
}
