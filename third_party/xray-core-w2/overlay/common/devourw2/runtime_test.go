//go:build devour_w2_split && devour_w2_fixture

package devourw2

import (
	"context"
	"io"
	"testing"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

type fakeClock struct{ n ClockValue }

func (c *fakeClock) Now() ClockValue { return c.n }

type fakeHost struct {
	a          Admission
	allowed    bool
	releases   int
	releaseErr error
}

func (h *fakeHost) Admit(context.Context, xnet.Destination) (Admission, error) { return h.a, nil }
func (h *fakeHost) AuthorizeBatch(context.Context, Admission) bool             { return h.allowed }
func (h *fakeHost) Release(context.Context, Admission) error                   { h.releases++; return h.releaseErr }

type eofReader struct{}

func (eofReader) ReadMultiBuffer() (buf.MultiBuffer, error) { return nil, io.EOF }

type discardWriter struct{ count int }

func (w *discardWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	w.count += int(mb.Len())
	buf.ReleaseMulti(mb)
	return nil
}

type fakeConnector struct {
	opens, closes int
	fail          bool
}

func (c *fakeConnector) Open(context.Context, Admission) (*transport.Link, func(), error) {
	c.opens++
	close := func() { c.closes++ }
	if c.fail {
		return nil, close, ErrClosed
	}
	return &transport.Link{Reader: eofReader{}, Writer: &discardWriter{}}, close, nil
}

type fakeDNS struct{ calls int }

func (d *fakeDNS) Serve(context.Context, xnet.Destination, *transport.Link) error {
	d.calls++
	return nil
}
func fixture(t *testing.T) (*Runtime, *fakeHost, *fakeConnector, *fakeClock, xnet.Destination) {
	t.Helper()
	d := xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 443)
	clock := &fakeClock{ClockValue{1000, 100000, "boot"}}
	h := &fakeHost{a: Admission{Action: Direct, ID: "lease", Owner: "owner", Boot: "boot", Generation: 7, Destination: d, IssuedWall: 1000, ExpiresWall: 1060, IssuedElapsed: 100000, ExpiresElapsed: 160000}, allowed: true}
	c := &fakeConnector{}
	_, r := FixtureContext(context.Background(), h, c, &fakeDNS{}, clock, "owner", "boot", 7)
	return r, h, c, clock, d
}
func TestNativeRefusesAndDefaultContextOff(t *testing.T) {
	r, e := NewNative()
	if r != nil || e == nil || NativeCapabilityClaimed || FromContext(context.Background()) != nil {
		t.Fatal("native proof manufactured")
	}
}
func TestDecisionProtectionAndPinnedVPN(t *testing.T) {
	for _, item := range []struct {
		name            string
		d               xnet.Destination
		action          Action
		vpn, dns, opens int
	}{
		{"direct", xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 443), Direct, 0, 0, 1},
		{"vpn", xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 443), VPN, 1, 0, 0},
		{"closed", xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 443), Closed, 0, 0, 0},
		{"protected_tcp9339", xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 9339), Direct, 1, 0, 0},
		{"udp9339", xnet.UDPDestination(xnet.ParseAddress("203.0.113.10"), 9339), Direct, 0, 0, 1},
		{"ipv6", xnet.TCPDestination(xnet.ParseAddress("2001:db8::10"), 443), Direct, 0, 0, 1},
		{"domain_never_dial", xnet.TCPDestination(xnet.DomainAddress("example.test"), 443), Direct, 1, 0, 0},
		{"dns_tcp", xnet.TCPDestination(xnet.ParseAddress("192.0.2.53"), 53), Direct, 0, 1, 0},
		{"dns_udp", xnet.UDPDestination(xnet.ParseAddress("192.0.2.53"), 53), Direct, 0, 1, 0},
		{"encrypted_dns_vpn", xnet.TCPDestination(xnet.ParseAddress("203.0.113.10"), 853), Direct, 1, 0, 0},
		{"encrypted_dns_udp_vpn", xnet.UDPDestination(xnet.ParseAddress("203.0.113.10"), 853), Direct, 1, 0, 0},
	} {
		t.Run(item.name, func(t *testing.T) {
			r, h, c, _, _ := fixture(t)
			h.a.Destination = item.d
			h.a.Action = item.action
			dns := r.dns.(*fakeDNS)
			vpn := 0
			_ = r.Dispatch(context.Background(), item.d, &transport.Link{Reader: eofReader{}, Writer: &discardWriter{}}, func() {}, func(ctx context.Context, d xnet.Destination, l *transport.Link) error {
				vpn++
				if session.GetForcedOutboundTagFromContext(ctx) != VPNTag || session.ContentFromContext(ctx).SniffingRequest.Enabled {
					t.Fatal("VPN routing/sniff override")
				}
				return nil
			})
			if vpn != item.vpn || dns.calls != item.dns || c.opens != item.opens {
				t.Fatalf("wrong path vpn=%d dns=%d opens=%d", vpn, dns.calls, c.opens)
			}
		})
	}
}
func TestLeaseBoundsBootGenerationOwnerAndAssociationLoss(t *testing.T) {
	for _, name := range []string{"ttl_exact", "wall_rollback", "elapsed_rollback", "reboot", "generation", "owner", "tuple", "association_loss", "stop"} {
		t.Run(name, func(t *testing.T) {
			r, h, _, clock, d := fixture(t)
			switch name {
			case "ttl_exact":
				clock.n.Elapsed = 160000
			case "wall_rollback":
				clock.n.Wall = 999
			case "elapsed_rollback":
				clock.n.Elapsed = 99999
			case "reboot":
				clock.n.Boot = "new"
			case "generation":
				h.a.Generation++
			case "owner":
				h.a.Owner = "other"
			case "tuple":
				h.a.Destination.Port++
			case "association_loss":
				h.allowed = false
			case "stop":
				r.Stop()
			}
			if r.valid(h.a, d) && r.authorize(context.Background(), h.a) {
				t.Fatal("expired/stale lease passed")
			}
		})
	}
}
func TestReaderRechecksAfterBlockedRead(t *testing.T) {
	checks := 0
	rr := &checkedReader{inner: &oneReader{onRead: func() { checks = 1 }}, check: func() bool { return checks == 0 }}
	mb, e := rr.ReadMultiBuffer()
	if e == nil || len(mb) != 0 {
		t.Fatal("stale blocked-read payload escaped")
	}
}

type oneReader struct{ onRead func() }

func (r *oneReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if r.onRead != nil {
		r.onRead()
	}
	b := buf.New()
	_, _ = b.Write([]byte("data"))
	return buf.MultiBuffer{b}, nil
}
func TestBothWriterDirectionsAndUDPCrossTuple(t *testing.T) {
	d := xnet.UDPDestination(xnet.ParseAddress("203.0.113.10"), 443)
	for _, m := range []string{"loss", "tuple"} {
		w := &discardWriter{}
		checked := &checkedWriter{inner: w, d: d, check: func() bool { return m != "loss" }}
		b := buf.New()
		_, _ = b.Write([]byte("data"))
		other := d
		other.Port++
		if m == "tuple" {
			b.UDP = &other
		}
		if checked.WriteMultiBuffer(buf.MultiBuffer{b}) == nil || w.count != 0 {
			t.Fatal("unauthorized batch passed")
		}
	}
}
func TestCleanupAndConnectorFailure(t *testing.T) {
	r, h, c, _, d := fixture(t)
	c.fail = true
	err := r.Dispatch(context.Background(), d, &transport.Link{Reader: eofReader{}, Writer: &discardWriter{}}, func() {}, func(context.Context, xnet.Destination, *transport.Link) error {
		t.Fatal("direct failure became VPN mid-flow")
		return nil
	})
	if err == nil || h.releases != 1 || c.closes != 1 {
		t.Fatal("failed connector retained lease/socket")
	}
}
func TestStopClosesAllTrackedFlows(t *testing.T) {
	r, _, _, _, _ := fixture(t)
	calls := 0
	r.flows[1] = func() { calls++ }
	r.flows[2] = func() { calls++ }
	r.Stop()
	r.Stop()
	if calls != 2 || !r.stoppedNow() {
		t.Fatal("STOP/owner death failed drain")
	}
}
