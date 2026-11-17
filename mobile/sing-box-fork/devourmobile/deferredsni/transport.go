package deferredsni

import (
	"context"
	"net"
	"net/http"

	"github.com/sagernet/quic-go"
	qtls "github.com/sagernet/sing-quic"
	M "github.com/sagernet/sing/common/metadata"
	aTLS "github.com/sagernet/sing/common/tls"
)

// Observe authentication itself, including a shared offer that finishes after
// its foreground caller stops waiting. Application stream/UDP errors must not
// reopen the startup SNI decision after authentication has already succeeded.
type observedConfig struct {
	aTLS.Config
	authenticated func()
}

var _ qtls.Config = (*observedConfig)(nil)

func (c *observedConfig) Clone() aTLS.Config {
	return &observedConfig{Config: c.Config.Clone(), authenticated: c.authenticated}
}

func (c *observedConfig) Dial(ctx context.Context, conn net.PacketConn, addr net.Addr, config *quic.Config) (*quic.Conn, error) {
	return qtls.Dial(ctx, conn, addr, c.Config, config)
}

func (c *observedConfig) DialEarly(ctx context.Context, conn net.PacketConn, addr net.Addr, config *quic.Config) (*quic.Conn, error) {
	return qtls.DialEarly(ctx, conn, addr, c.Config, config)
}

func (c *observedConfig) CreateTransport(conn net.PacketConn, quicConn **quic.Conn, server M.Socksaddr, config *quic.Config) http.RoundTripper {
	transport, err := qtls.CreateTransport(conn, quicConn, server, c.Config, config)
	return &observedTransport{transport: transport, createErr: err, authenticated: c.authenticated}
}

type observedTransport struct {
	transport     http.RoundTripper
	createErr     error
	authenticated func()
}

func (t *observedTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	if t.createErr != nil {
		return nil, t.createErr
	}
	response, err := t.transport.RoundTrip(request)
	// 233 is sing-quic hysteria2/internal/protocol.StatusAuthOK. This response
	// follows the completed pinned TLS handshake and Hysteria authentication.
	if err == nil && response.StatusCode == 233 {
		t.authenticated()
	}
	return response, err
}
