package client

import (
	"net"
	"sync"
	"testing"
	"time"

	coreErrs "github.com/apernet/hysteria/core/v2/errors"
)

// Pure lifetime fixture: these tests never create a socket or a QUIC engine.
type nativeLifetimeClient struct {
	done chan struct{}
	once sync.Once
}

func (c *nativeLifetimeClient) connectionDone() <-chan struct{} { return c.done }
func (c *nativeLifetimeClient) TCP(string) (net.Conn, error) {
	return nil, coreErrs.ClosedError{}
}
func (c *nativeLifetimeClient) UDP() (HyUDPConn, error) { return nil, coreErrs.ClosedError{} }
func (c *nativeLifetimeClient) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

func waitNativeLifetime(t *testing.T, done <-chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("native connection observer did not complete")
	}
}

func TestNativeLifetimeIdleClosureClearsAuthentication(t *testing.T) {
	c := &nativeLifetimeClient{done: make(chan struct{})}
	event := make(chan struct{}, 1)
	rc := &reconnectableClientImpl{client: c, connectionClosedFunc: func() { event <- struct{}{} }}
	observed := make(chan struct{})
	go func() { rc.watchConnection(c); close(observed) }()
	_ = c.Close()
	waitNativeLifetime(t, observed)
	select {
	case <-event:
	default:
		t.Fatal("idle QUIC closure did not emit the fixed native event")
	}
	if rc.client != nil {
		t.Fatal("closed native connection was retained for future requests")
	}
}

func TestNativeLifetimeOldClosureCannotInvalidateReplacement(t *testing.T) {
	old := &nativeLifetimeClient{done: make(chan struct{})}
	current := &nativeLifetimeClient{done: make(chan struct{})}
	rc := &reconnectableClientImpl{client: current, connectionClosedFunc: func() {
		t.Error("old connection emitted a loss after replacement authenticated")
	}}
	_ = old.Close()
	rc.watchConnection(old)
	if rc.client != current {
		t.Fatal("old native closure invalidated the authenticated replacement")
	}
}

func TestNativeLifetimeTargetFailureDoesNotCloseLiveQUIC(t *testing.T) {
	c := &nativeLifetimeClient{done: make(chan struct{})}
	rc := &reconnectableClientImpl{client: c, connectionClosedFunc: func() {
		t.Error("target request error emitted native connection loss")
	}}
	_, _ = rc.TCP("synthetic.invalid:443")
	if rc.client != c || nativeConnectionClosed(c) {
		t.Fatal("stream error retired a still-live QUIC connection")
	}
}

func TestNativeLifetimeExplicitStopDoesNotEmitLoss(t *testing.T) {
	c := &nativeLifetimeClient{done: make(chan struct{})}
	rc := &reconnectableClientImpl{client: c, connectionClosedFunc: func() {
		t.Error("explicit Stop emitted native connection loss")
	}}
	if err := rc.Close(); err != nil {
		t.Fatal(err)
	}
	rc.watchConnection(c)
}
