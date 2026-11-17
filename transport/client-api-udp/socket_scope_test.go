package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	quic "github.com/apernet/quic-go"
)

type fakePacketConn struct {
	writes     int
	closed     bool
	reads      []net.Addr
	writeN     int
	writeError error
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(f.reads) == 0 {
		return 0, nil, errors.New("synthetic")
	}
	address := f.reads[0]
	f.reads = f.reads[1:]
	p[0] = 1
	return 1, address, nil
}
func (f *fakePacketConn) WriteTo(p []byte, a net.Addr) (int, error) {
	f.writes++
	if f.writeError != nil {
		return 0, f.writeError
	}
	if f.writeN > 0 {
		return f.writeN, nil
	}
	return len(p), nil
}
func (f *fakePacketConn) Close() error { f.closed = true; return nil }
func (f *fakePacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(10, 0, 0, 2), Port: 1234}
}
func (f *fakePacketConn) SetDeadline(time.Time) error      { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error  { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error { return nil }

func TestScopeEveryDatagramAndStickyFailure(t *testing.T) {
	remote := netip.MustParseAddrPort("8.8.8.8:8443")
	raw := &fakePacketConn{}
	checks := 0
	healthy := true
	conn := &scopedPacketConn{conn: raw, ctx: context.Background(), remote: remote, check: func() error {
		checks++
		if !healthy {
			return ErrRouteUnavailable
		}
		return nil
	}}
	if _, ok := any(conn).(quic.OOBCapablePacketConn); ok {
		t.Fatal("QUIC can bypass WriteTo guard")
	}
	for range 3 {
		if _, err := conn.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(remote)); err != nil {
			t.Fatal(err)
		}
	}
	if checks != 3 || raw.writes != 3 {
		t.Fatal("not every datagram revalidated")
	}
	healthy = false
	if _, err := conn.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(remote)); !errors.Is(err, ErrRouteUnavailable) {
		t.Fatal("lost source accepted")
	}
	healthy = true
	if _, err := conn.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(remote)); !errors.Is(err, ErrRouteUnavailable) {
		t.Fatal("failed route silently rebound")
	}
	if raw.writes != 3 || !raw.closed {
		t.Fatal("packet emitted after lost scope")
	}
}

func TestScopeRejectsPeerMigrationAndCancellation(t *testing.T) {
	remote := netip.MustParseAddrPort("8.8.8.8:8443")
	for _, other := range []net.Addr{nil, &net.TCPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 8443},
		net.UDPAddrFromAddrPort(netip.MustParseAddrPort("8.8.4.4:8443")), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("8.8.8.8:443")),
		&net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 8443, Zone: "alternate"}} {
		raw := &fakePacketConn{}
		conn := &scopedPacketConn{conn: raw, ctx: context.Background(), remote: remote, check: func() error { return nil }}
		if _, err := conn.WriteTo([]byte{1}, other); !errors.Is(err, ErrRouteUnavailable) || raw.writes != 0 {
			t.Fatal("peer scope escaped")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	raw := &fakePacketConn{}
	conn := &scopedPacketConn{conn: raw, ctx: ctx, remote: remote, check: func() error { t.Fatal("checked cancelled write"); return nil }}
	if _, err := conn.WriteTo([]byte{1}, net.UDPAddrFromAddrPort(remote)); !errors.Is(err, context.Canceled) || raw.writes != 0 {
		t.Fatal("cancelled write emitted")
	}
}

func TestScopeDropsForeignDatagrams(t *testing.T) {
	remote := netip.MustParseAddrPort("8.8.8.8:8443")
	raw := &fakePacketConn{reads: []net.Addr{net.UDPAddrFromAddrPort(netip.MustParseAddrPort("8.8.4.4:8443")), net.UDPAddrFromAddrPort(remote)}}
	stats := newUDPDiagnostics(udpSocketModeRouteConnected)
	conn := &scopedPacketConn{conn: raw, ctx: context.Background(), remote: remote, check: func() error { return nil }, stats: stats}
	if n, address, err := conn.ReadFrom(make([]byte, 8)); err != nil || n != 1 || !exactPeer(address, remote) || len(raw.reads) != 0 {
		t.Fatal("foreign peer accepted")
	}
	if stats.rawReceived.Load() != 2 || stats.rejected.Load() != 1 || stats.accepted.Load() != 1 ||
		stats.firstRaw.Load() == 0 || stats.firstAccepted.Load() == 0 {
		t.Fatal("peer diagnostics did not distinguish raw, accepted and rejected datagrams")
	}
}

func TestScopeUsesConnectedWriteAndKeepsCounters(t *testing.T) {
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	remote := server.LocalAddr().(*net.UDPAddr).AddrPort()
	client, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(remote))
	if err != nil {
		t.Fatal(err)
	}
	stats := newUDPDiagnostics(udpSocketModeDirectConnected)
	conn := &scopedPacketConn{conn: &connectedUDPConn{conn: client}, ctx: context.Background(), remote: remote,
		check: func() error { return nil }, stats: stats}
	if _, ok := any(conn).(quic.OOBCapablePacketConn); ok {
		t.Fatal("connected wrapper exposed a QUIC OOB bypass")
	}
	if _, err := conn.WriteTo([]byte{7, 8, 9}, net.UDPAddrFromAddrPort(remote)); err != nil {
		t.Fatal("connected Write path failed:", err)
	}
	packet := make([]byte, 8)
	_ = server.SetReadDeadline(time.Now().Add(time.Second))
	if n, address, err := server.ReadFromUDP(packet); err != nil || n != 3 ||
		address.AddrPort().Addr() != conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr() {
		t.Fatal("connected datagram was not emitted from the scoped socket")
	}
	if stats.sent.Load() != 1 || stats.firstSent.Load() == 0 ||
		stats.writeAttempts.Load() != 1 || stats.writeErrors.Load() != 0 ||
		stats.response(0, []Header{}, "", "deadline", true).UDPSocketMode != uint32(udpSocketModeDirectConnected) {
		t.Fatal("write diagnostics changed")
	}
}

func TestScopeCountsPartialWriteFailure(t *testing.T) {
	remote := netip.MustParseAddrPort("8.8.8.8:8443")
	raw := &fakePacketConn{writeN: 1}
	stats := newUDPDiagnostics(udpSocketModeRouteConnected)
	conn := &scopedPacketConn{conn: raw, ctx: context.Background(), remote: remote, check: func() error { return nil }, stats: stats}
	if n, err := conn.WriteTo([]byte{1, 2, 3}, net.UDPAddrFromAddrPort(remote)); !errors.Is(err, io.ErrShortWrite) || n != 1 {
		t.Fatal("partial packet write did not fail closed")
	}
	if stats.writeAttempts.Load() != 1 || stats.writeErrors.Load() != 1 || stats.sent.Load() != 0 || stats.firstSent.Load() != 0 {
		t.Fatal("partial write diagnostics changed")
	}
}
