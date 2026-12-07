package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"sync/atomic"
	"time"

	quic "github.com/apernet/quic-go"
	"github.com/apernet/quic-go/http3"
)

var quietLogger = slog.New(slog.NewTextHandler(io.Discard, nil))

// Deliberately implements only net.PacketConn, not UDPConn, SyscallConn or
// OOBCapablePacketConn. QUIC must pass every datagram through this write guard,
// including handshake, ACK, retransmission and connection-close datagrams.
type scopedPacketConn struct {
	conn   net.PacketConn
	ctx    context.Context
	remote netip.AddrPort
	check  func() error
	stats  *udpDiagnostics
	failed atomic.Bool
}

type udpSocketMode uint32

const (
	udpSocketModeUnknown udpSocketMode = iota
	udpSocketModeDirectConnected
	udpSocketModeRouteConnected
)

type udpFailureStage uint32

const (
	udpFailureNone udpFailureStage = iota
	udpFailureSocketOpen
	udpFailureDeadline
	udpFailureDial
	udpFailureRoundTrip
	udpFailureResponse
	udpFailureBody
	udpFailureFinalRoute
)

type udpDiagnostics struct {
	start         time.Time
	mode          udpSocketMode
	failureStage  atomic.Uint32
	sent          atomic.Uint64
	writeAttempts atomic.Uint64
	writeErrors   atomic.Uint64
	rawReceived   atomic.Uint64
	accepted      atomic.Uint64
	rejected      atomic.Uint64
	firstSent     atomic.Uint32
	firstRaw      atomic.Uint32
	firstAccepted atomic.Uint32
}

type connectedUDPConn struct {
	conn *net.UDPConn
}

func (c *connectedUDPConn) ReadFrom(body []byte) (int, net.Addr, error)  { return c.conn.ReadFrom(body) }
func (c *connectedUDPConn) WriteTo(body []byte, _ net.Addr) (int, error) { return c.conn.Write(body) }
func (c *connectedUDPConn) Close() error                                 { return c.conn.Close() }
func (c *connectedUDPConn) LocalAddr() net.Addr                          { return c.conn.LocalAddr() }
func (c *connectedUDPConn) SetDeadline(t time.Time) error                { return c.conn.SetDeadline(t) }
func (c *connectedUDPConn) SetReadDeadline(t time.Time) error            { return c.conn.SetReadDeadline(t) }
func (c *connectedUDPConn) SetWriteDeadline(t time.Time) error           { return c.conn.SetWriteDeadline(t) }

func newUDPDiagnostics(mode udpSocketMode) *udpDiagnostics {
	return &udpDiagnostics{start: time.Now(), mode: mode}
}

func (d *udpDiagnostics) elapsed() uint32 {
	if d == nil || d.start.IsZero() {
		return 0
	}
	value := time.Since(d.start).Milliseconds()
	if value < 0 {
		return 0
	}
	if value > int64(^uint32(0)) {
		return ^uint32(0)
	}
	return uint32(value)
}

func (d *udpDiagnostics) markFirst(field *atomic.Uint32) {
	if d != nil && field.Load() == 0 {
		field.CompareAndSwap(0, d.elapsed()+1)
	}
}

func (d *udpDiagnostics) fail(stage udpFailureStage) {
	if d != nil && stage != udpFailureNone {
		d.failureStage.CompareAndSwap(uint32(udpFailureNone), uint32(stage))
	}
}

func (d *udpDiagnostics) response(status int, headers []Header, bodyBase64, code string, diagnostics bool) Response {
	if d == nil || !diagnostics {
		return Response{Schema: 1, Status: status, Headers: headers, BodyBase64: bodyBase64, ErrorCode: code}
	}
	sent := d.sent.Load()
	writeErrors := d.writeErrors.Load()
	writeAttempts := d.writeAttempts.Load()
	accepted := d.accepted.Load()
	rejected := d.rejected.Load()
	rawReceived := d.rawReceived.Load()
	return Response{
		Schema:                  2,
		Status:                  status,
		Headers:                 headers,
		BodyBase64:              bodyBase64,
		ErrorCode:               code,
		UDPSentDatagrams:        sent,
		UDPWriteAttempts:        writeAttempts,
		UDPWriteErrors:          writeErrors,
		UDPRawReceivedDatagrams: rawReceived,
		UDPAcceptedDatagrams:    accepted,
		UDPRejectedDatagrams:    rejected,
		UDPFirstSentMS:          d.firstSent.Load(),
		UDPFirstRawReceivedMS:   d.firstRaw.Load(),
		UDPFirstAcceptedMS:      d.firstAccepted.Load(),
		UDPSocketMode:           uint32(d.mode),
		UDPFailureStage:         d.failureStage.Load(),
	}
}

func (d *udpDiagnostics) failure(code string, diagnostics bool) Response {
	return d.response(0, []Header{}, "", code, diagnostics)
}

func exactPeer(address net.Addr, expected netip.AddrPort) bool {
	udp, ok := address.(*net.UDPAddr)
	return ok && udp != nil && udp.Zone == "" && udp.AddrPort().Addr().Unmap() == expected.Addr() &&
		udp.Port == int(expected.Port())
}

func (c *scopedPacketConn) WriteTo(body []byte, address net.Addr) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	if c.failed.Load() || !exactPeer(address, c.remote) || c.check() != nil {
		c.failed.Store(true)
		_ = c.conn.Close()
		return 0, ErrRouteUnavailable
	}
	if c.stats != nil {
		c.stats.writeAttempts.Add(1)
	}
	n, err := c.conn.WriteTo(body, address)
	if err != nil || n != len(body) {
		if c.stats != nil {
			c.stats.writeErrors.Add(1)
		}
		if err == nil {
			err = io.ErrShortWrite
		}
		return n, err
	}
	if c.stats != nil {
		c.stats.sent.Add(1)
		c.stats.markFirst(&c.stats.firstSent)
	}
	return n, err
}
func (c *scopedPacketConn) ReadFrom(body []byte) (int, net.Addr, error) {
	for {
		if err := c.ctx.Err(); err != nil {
			return 0, nil, err
		}
		n, address, err := c.conn.ReadFrom(body)
		if err != nil {
			return n, address, err
		}
		if c.stats != nil {
			c.stats.rawReceived.Add(1)
			c.stats.markFirst(&c.stats.firstRaw)
		}
		if exactPeer(address, c.remote) {
			if c.stats != nil {
				c.stats.accepted.Add(1)
				c.stats.markFirst(&c.stats.firstAccepted)
			}
			return n, address, nil
		}
		if c.stats != nil {
			c.stats.rejected.Add(1)
		}
	}
}
func (c *scopedPacketConn) Close() error                       { return c.conn.Close() }
func (c *scopedPacketConn) LocalAddr() net.Addr                { return c.conn.LocalAddr() }
func (c *scopedPacketConn) SetDeadline(t time.Time) error      { return c.conn.SetDeadline(t) }
func (c *scopedPacketConn) SetReadDeadline(t time.Time) error  { return c.conn.SetReadDeadline(t) }
func (c *scopedPacketConn) SetWriteDeadline(t time.Time) error { return c.conn.SetWriteDeadline(t) }

func transportError(ctx context.Context, err error, socket *scopedPacketConn) string {
	if errors.Is(err, errTLSVerification) {
		return "tls_verification"
	}
	if socket != nil && socket.failed.Load() || errors.Is(err, ErrRouteUnavailable) {
		return "route_unavailable"
	}
	if errors.Is(err, errUnsupportedRoute) {
		return "unsupported_route"
	}
	if errors.Is(ctx.Err(), context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return "deadline"
	}
	if errors.Is(ctx.Err(), context.Canceled) || errors.Is(err, context.Canceled) {
		return "cancelled"
	}
	var verification *tls.CertificateVerificationError
	var unknown x509.UnknownAuthorityError
	var hostname x509.HostnameError
	if errors.As(err, &verification) || errors.As(err, &unknown) || errors.As(err, &hostname) {
		return "tls_verification"
	}
	var wireError *quic.TransportError
	if errors.As(err, &wireError) && uint64(wireError.ErrorCode) >= 0x100 && uint64(wireError.ErrorCode) <= 0x1ff {
		return "tls_verification"
	}
	return "http3_unavailable"
}

func responseHeaders(headers http.Header, limit int) ([]Header, bool) {
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	sort.Strings(names)
	result := []Header{}
	size := 0
	for _, name := range names {
		for _, value := range headers[name] {
			size += len(name) + len(value) + 4
			if size > limit || len(result) >= 128 || !visibleASCII(name) || !visibleASCII(value) {
				return nil, false
			}
			result = append(result, Header{Name: name, Value: value})
		}
	}
	return result, true
}

// Only prepare() constructs this value on the executable path. Tests construct
// an internal preparedRequest for ephemeral loopback servers; there is no
// private-address, CA, proxy, DNS or protocol bypass in the JSON contract.
func clientAPIQUICConfig() *quic.Config {
	return &quic.Config{
		// Bound only authentication. A delivered HTTP operation keeps its own
		// original context deadline, including slow peer/profile provisioning.
		Versions: []quic.Version{quic.Version1}, HandshakeIdleTimeout: 3 * time.Second, MaxIdleTimeout: 30 * time.Second,
		InitialPacketSize: 1200, DisablePathMTUDiscovery: true,
		InitialStreamReceiveWindow: 64 << 10, MaxStreamReceiveWindow: 256 << 10,
		InitialConnectionReceiveWindow: 128 << 10, MaxConnectionReceiveWindow: 512 << 10,
		MaxIncomingStreams: -1, MaxIncomingUniStreams: 3,
	}
}

func perform(parent context.Context, p preparedRequest) Response {
	ctx, cancel := context.WithTimeout(parent, time.Duration(p.request.TimeoutMS)*time.Millisecond)
	defer cancel()
	if ctx.Err() != nil {
		return failure(transportError(ctx, ctx.Err(), nil))
	}
	udp, check, mode, err := platformUDP(p.request.Route, p.remote)
	stats := newUDPDiagnostics(mode)
	if err != nil {
		stats.fail(udpFailureSocketOpen)
		return stats.failure(transportError(ctx, err, nil), p.diagnostics)
	}
	socket := &scopedPacketConn{conn: udp, ctx: ctx, remote: p.remote, check: check, stats: stats}
	deadline, _ := ctx.Deadline()
	if socket.SetDeadline(deadline) != nil {
		_ = socket.Close()
		stats.fail(udpFailureDeadline)
		return stats.failure("route_unavailable", p.diagnostics)
	}
	quicTransport := &quic.Transport{Conn: socket, DisableGSO: true}
	var dialed atomic.Bool
	var handshakeComplete atomic.Bool
	var pinVerified atomic.Bool
	var finished atomic.Bool
	tlsConfig := &tls.Config{
		RootCAs: p.roots, ServerName: p.url.Hostname(), MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: []string{http3.NextProtoH3},
		// No session cache, key log writer, alternate verification or 0-RTT
		// in the existing CA mode.
	}
	var verifyPin func(tls.ConnectionState) error
	if p.leafPin != nil {
		verifyPin = func(state tls.ConnectionState) error {
			return verifyPinnedLeaf(state, *p.leafPin, p.url.Hostname(), time.Now())
		}
	} else if p.spkiPin != nil {
		verifyPin = func(state tls.ConnectionState) error {
			return verifyPinnedSPKI(state, *p.spkiPin, time.Now())
		}
	}
	if verifyPin != nil {
		// Only an explicitly validated pin request can select
		// this mode. The callback replaces CA verification, not TLS signature
		// or Finished verification; full Dial below is still mandatory.
		tlsConfig.RootCAs = x509.NewCertPool()
		tlsConfig.InsecureSkipVerify = true
		tlsConfig.SessionTicketsDisabled = true
		tlsConfig.VerifyConnection = func(state tls.ConnectionState) error {
			if err := verifyPin(state); err != nil {
				return err
			}
			pinVerified.Store(true)
			return nil
		}
	}
	transport := &http3.Transport{
		TLSClientConfig: tlsConfig,
		QUICConfig: clientAPIQUICConfig(),
		DisableCompression: true, MaxResponseHeaderBytes: int(p.request.MaxResponseHeaderBytes), Logger: quietLogger,
		Dial: func(dialCtx context.Context, address string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
			if address != p.remote.String() || !dialed.CompareAndSwap(false, true) {
				stats.fail(udpFailureDial)
				return nil, ErrRouteUnavailable
			}
			// Dial, not DialEarly: application bytes are sent only after the
			// authenticated handshake. No resolver or TCP transport exists here.
			connection, err := quicTransport.Dial(dialCtx, net.UDPAddrFromAddrPort(p.remote), tlsConfig, config)
			if err != nil {
				stats.fail(udpFailureDial)
			} else {
				handshakeComplete.Store(true)
			}
			return connection, err
		},
	}
	finish := func() {
		if !finished.CompareAndSwap(false, true) {
			return
		}
		// Closing the HTTP/3 and QUIC transports before the packet socket lets
		// any connection-close datagram pass through the same scoped guard, then
		// closing the socket wakes the reader before the diagnostic snapshot.
		_ = transport.Close()
		_ = quicTransport.Close()
		_ = socket.Close()
	}
	defer finish()
	fail := func(code string) Response {
		finish()
		return stats.failure(code, p.diagnostics)
	}
	respond := func(status int, headers []Header, bodyBase64, code string) Response {
		finish()
		return stats.response(status, headers, bodyBase64, code, p.diagnostics)
	}
	request, err := http.NewRequestWithContext(ctx, p.request.Method, p.url.String(), bytes.NewReader(p.body))
	if err != nil {
		stats.fail(udpFailureResponse)
		return fail("invalid_request")
	}
	request.GetBody = nil
	for _, header := range p.request.Headers {
		request.Header.Add(header.Name, header.Value)
	}
	// Direct RoundTrip does not follow redirects, consult proxies or retain a
	// cookie jar. This dedicated transport handles exactly one request.
	response, err := transport.RoundTrip(request)
	if err != nil {
		stage := udpFailureRoundTrip
		// RoundTrip can return on cancellation before its Dial callback does.
		if dialed.Load() && !handshakeComplete.Load() {
			stage = udpFailureDial
		}
		stats.fail(stage)
		return fail(transportError(ctx, err, socket))
	}
	defer response.Body.Close()
	if response.ProtoMajor != 3 || response.TLS == nil || !response.TLS.HandshakeComplete ||
		response.TLS.NegotiatedProtocol != http3.NextProtoH3 {
		stats.fail(udpFailureResponse)
		return fail("tls_verification")
	}
	if verifyPin == nil {
		if len(response.TLS.VerifiedChains) == 0 {
			stats.fail(udpFailureResponse)
			return fail("tls_verification")
		}
	} else if !pinVerified.Load() || verifyPin(*response.TLS) != nil {
		stats.fail(udpFailureResponse)
		return fail("tls_verification")
	}
	if response.StatusCode >= 300 && response.StatusCode <= 399 && response.StatusCode != http.StatusNotModified {
		stats.fail(udpFailureResponse)
		return fail("redirect_rejected")
	}
	if response.StatusCode < 200 || response.StatusCode > 599 {
		stats.fail(udpFailureResponse)
		return fail("http3_unavailable")
	}
	headers, ok := responseHeaders(response.Header, int(p.request.MaxResponseHeaderBytes))
	if !ok || response.ContentLength > int64(p.request.MaxResponseBodyBytes) {
		stats.fail(udpFailureResponse)
		return fail("response_too_large")
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(p.request.MaxResponseBodyBytes)+1))
	if err != nil {
		stats.fail(udpFailureBody)
		return fail(transportError(ctx, err, socket))
	}
	if len(body) > int(p.request.MaxResponseBodyBytes) {
		stats.fail(udpFailureBody)
		return fail("response_too_large")
	}
	// Trailers count toward the same response metadata budget; application
	// consumers never receive an unbounded or silently substituted trailer.
	if len(response.Trailer) != 0 {
		stats.fail(udpFailureResponse)
		return fail("http3_unavailable")
	}
	if ctx.Err() != nil {
		stats.fail(udpFailureBody)
		return fail(transportError(ctx, ctx.Err(), socket))
	}
	if socket.failed.Load() || check() != nil {
		stats.fail(udpFailureFinalRoute)
		return fail("route_unavailable")
	}
	return respond(response.StatusCode, headers, base64.StdEncoding.EncodeToString(body), "none")
}
