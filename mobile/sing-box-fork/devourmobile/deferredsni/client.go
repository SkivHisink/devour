// Package deferredsni implements the pinned Hysteria2 startup SNI policy.
package deferredsni

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/quic-go"
	M "github.com/sagernet/sing/common/metadata"
	aTLS "github.com/sagernet/sing/common/tls"
)

type Client interface {
	DialConn(context.Context, M.Socksaddr) (net.Conn, error)
	ListenPacket(context.Context) (net.PacketConn, error)
	CloseWithError(error) error
}

// Factory only constructs a lazy client; it must not perform network I/O.
type Factory func(context.Context, aTLS.Config) (Client, error)

type generation struct {
	ctx     context.Context
	cancel  context.CancelFunc
	gate    chan struct{}
	clients [2]Client
}

type DeferredClient struct {
	access  sync.Mutex
	ctx     context.Context
	factory Factory
	configs [2]aTLS.Config
	current *generation
	decided bool
	withSNI bool
	closed  bool
}

func New(ctx context.Context, config aTLS.Config, serverIP string, enabled bool, factory Factory) (*DeferredClient, error) {
	client := &DeferredClient{ctx: ctx, factory: factory, decided: !enabled, withSNI: !enabled}
	client.configs[1] = config.Clone()
	if enabled {
		standard, err := config.STDConfig()
		address, ipErr := netip.ParseAddr(serverIP)
		if err != nil || ipErr != nil || !address.IsValid() || config.ServerName() == "" ||
			!standard.InsecureSkipVerify || standard.VerifyPeerCertificate == nil {
			return nil, errors.New("deferred SNI requires pinned TLS and a literal endpoint")
		}
		client.configs[0] = config.Clone()
		// HTTP/3 replaces an empty name with the authentication URL host.
		// A literal IP survives that substitution and crypto/tls omits its SNI.
		client.configs[0].SetServerName(address.String())
	}
	return client, nil
}

func remoteTLSRejected(err error) bool {
	var transport *quic.TransportError
	return errors.As(err, &transport) && transport.Remote && transport.ErrorCode.IsCryptoError()
}

// acquire constructs only lazy native clients while holding access. Each native
// client owns its offer through this generation's context, not a caller context.
func (c *DeferredClient) acquire() (*generation, Client, bool, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil, nil, false, net.ErrClosed
	}
	if c.current == nil {
		ctx, cancel := context.WithCancel(c.ctx)
		c.current = &generation{ctx: ctx, cancel: cancel, gate: make(chan struct{}, 1)}
		c.current.gate <- struct{}{}
	}
	index := 0
	if c.withSNI {
		index = 1
	}
	g := c.current
	if g.clients[index] == nil {
		config := c.configs[index].Clone()
		if index == 0 {
			config = &observedConfig{Config: config, authenticated: func() {
				c.access.Lock()
				defer c.access.Unlock()
				if c.current == g && g.ctx.Err() == nil {
					c.decided = true
				}
			}}
		}
		client, err := c.factory(g.ctx, config)
		if err != nil {
			return nil, nil, false, err
		}
		g.clients[index] = client
	}
	return g, g.clients[index], c.decided, nil
}

func connect[T any](c *DeferredClient, ctx context.Context, operation func(Client) (T, error)) (T, error) {
	var zero T
	g, client, decided, err := c.acquire()
	if err != nil {
		return zero, err
	}
	if decided {
		return operation(client)
	}
	// Concurrent first TCP/UDP flows share the initial policy decision. Waiting
	// is cancellable; Stop/reset never waits for this token or network I/O.
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case <-g.ctx.Done():
		return zero, g.ctx.Err()
	case <-g.gate:
	}
	defer func() { g.gate <- struct{}{} }()
	current, client, decided, err := c.acquire()
	if err != nil {
		return zero, err
	}
	if current != g || g.ctx.Err() != nil {
		return zero, context.Canceled
	}
	result, err := operation(client)
	if decided {
		return result, err
	}
	c.access.Lock()
	if c.current != g || g.ctx.Err() != nil || c.decided {
		c.access.Unlock()
		return result, err
	}
	if err == nil {
		c.decided = true
		c.access.Unlock()
		return result, nil
	}
	if !remoteTLSRejected(err) || ctx.Err() != nil {
		c.access.Unlock()
		return result, err
	}
	// Windows keeps this selection even if the SNI retry fails. It only retries
	// initialization, never a later reconnect after a successful no-SNI start.
	c.decided, c.withSNI = true, true
	retry, factoryErr := c.factory(g.ctx, c.configs[1].Clone())
	if factoryErr == nil {
		g.clients[1] = retry
	}
	c.access.Unlock()
	_ = client.CloseWithError(err)
	if factoryErr != nil {
		return zero, factoryErr
	}
	if g.ctx.Err() != nil {
		return zero, g.ctx.Err()
	}
	return operation(retry)
}

func (c *DeferredClient) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	return connect(c, ctx, func(client Client) (net.Conn, error) {
		return client.DialConn(ctx, destination)
	})
}

func (c *DeferredClient) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	return connect(c, ctx, func(client Client) (net.PacketConn, error) {
		return client.ListenPacket(ctx)
	})
}

func (c *DeferredClient) retire(err error, closeClient bool) error {
	c.access.Lock()
	g := c.current
	c.current = nil
	c.closed = c.closed || closeClient
	if g != nil {
		// Cancel the native lifetime context before releasing access. This fences
		// even an offer that starts just after reset/Stop releases the mutex.
		g.cancel()
	}
	c.access.Unlock()
	if g != nil {
		for _, client := range g.clients {
			if client != nil {
				_ = client.CloseWithError(err)
			}
		}
	}
	return nil
}

// Reset preserves the selected mode across an underlay change/reconnect.
func (c *DeferredClient) Reset(err error) error { return c.retire(err, false) }

func (c *DeferredClient) Close() error { return c.retire(net.ErrClosed, true) }
