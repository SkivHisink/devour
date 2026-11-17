package client

import (
	"net"
	"sync"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

// reconnectableClientImpl is a wrapper of Client, which can reconnect when the connection is closed,
// except when the caller explicitly calls Close() to permanently close this client.
type reconnectableClientImpl struct {
	configFunc           func() (*Config, error)           // called before connecting
	connectedFunc        func(Client, *HandshakeInfo, int) // called when successfully connected
	connectionClosedFunc func()                            // called only for native QUIC closure
	client               Client
	count                int
	m                    sync.Mutex
	closed               bool // permanent close
}

// NewReconnectableClient creates a reconnectable client.
// If lazy is true, the client will not connect until the first call to TCP() or UDP().
// We use a function for config mainly to delay config evaluation
// (which involves DNS resolution) until the actual connection attempt.
func NewReconnectableClient(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), lazy bool) (Client, error) {
	return NewReconnectableClientWithConnectionEvents(configFunc, connectedFunc, nil, lazy)
}

// NewReconnectableClientWithConnectionEvents also reports native QUIC closure.
// Callbacks are serialized with replacement and must not call back into Client.
// A target failure or explicit Close does not report connection loss.
func NewReconnectableClientWithConnectionEvents(configFunc func() (*Config, error), connectedFunc func(Client, *HandshakeInfo, int), connectionClosedFunc func(), lazy bool) (Client, error) {
	rc := &reconnectableClientImpl{
		configFunc:           configFunc,
		connectedFunc:        connectedFunc,
		connectionClosedFunc: connectionClosedFunc,
	}
	if !lazy {
		rc.m.Lock()
		err := rc.reconnect()
		rc.m.Unlock()
		if err != nil {
			return nil, err
		}
	}
	return rc, nil
}

func (rc *reconnectableClientImpl) reconnect() error {
	if rc.client != nil {
		_ = rc.client.Close()
	}
	var info *HandshakeInfo
	config, err := rc.configFunc()
	if err != nil {
		return err
	}
	rc.client, info, err = NewClient(config)
	if err != nil {
		return err
	} else {
		rc.count++
		if rc.connectedFunc != nil {
			rc.connectedFunc(rc, info, rc.count)
		}
		go rc.watchConnection(rc.client)
		return nil
	}
}

type connectionLifetime interface {
	connectionDone() <-chan struct{}
}

func nativeConnectionClosed(client Client) bool {
	lifetime, ok := client.(connectionLifetime)
	if !ok {
		return false
	}
	select {
	case <-lifetime.connectionDone():
		return true
	default:
		return false
	}
}

func (rc *reconnectableClientImpl) retireClosedConnection(client Client) {
	if rc.client == client && !rc.closed {
		rc.client = nil
		if rc.connectionClosedFunc != nil {
			rc.connectionClosedFunc()
		}
		_ = client.Close()
	}
}

func (rc *reconnectableClientImpl) watchConnection(client Client) {
	lifetime, ok := client.(connectionLifetime)
	if !ok {
		return
	}
	<-lifetime.connectionDone()
	rc.m.Lock()
	defer rc.m.Unlock()
	// An old connection must never invalidate a newer authenticated generation.
	rc.retireClosedConnection(client)
}

// clientDo calls f with the current client.
// If the client is nil, it will first reconnect.
// It will also detect if the client is closed, and if so,
// set it to nil for reconnect next time.
func (rc *reconnectableClientImpl) clientDo(f func(Client) (interface{}, error)) (interface{}, error) {
	rc.m.Lock()
	if rc.closed {
		rc.m.Unlock()
		return nil, coreErrs.ClosedError{}
	}
	if rc.client == nil {
		// No active connection, connect first
		if err := rc.reconnect(); err != nil {
			rc.m.Unlock()
			return nil, err
		}
	}
	client := rc.client
	rc.m.Unlock()

	ret, err := f(client)
	if _, ok := err.(coreErrs.ClosedError); ok && nativeConnectionClosed(client) {
		// A stream or target error alone cannot retire a live QUIC connection.
		rc.m.Lock()
		rc.retireClosedConnection(client)
		rc.m.Unlock()
	}
	return ret, err
}

func (rc *reconnectableClientImpl) TCP(addr string) (net.Conn, error) {
	if c, err := rc.clientDo(func(client Client) (interface{}, error) {
		return client.TCP(addr)
	}); err != nil {
		return nil, err
	} else {
		return c.(net.Conn), nil
	}
}

func (rc *reconnectableClientImpl) UDP() (HyUDPConn, error) {
	if c, err := rc.clientDo(func(client Client) (interface{}, error) {
		return client.UDP()
	}); err != nil {
		return nil, err
	} else {
		return c.(HyUDPConn), nil
	}
}

func (rc *reconnectableClientImpl) Close() error {
	rc.m.Lock()
	defer rc.m.Unlock()
	rc.closed = true
	if rc.client != nil {
		return rc.client.Close()
	}
	return nil
}
