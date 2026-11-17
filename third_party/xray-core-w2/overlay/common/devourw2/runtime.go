//go:build devour_w2_split

// Package devourw2 is a private TUN seam, not a ruleset evaluator or a listener.
// The host owns verification, DNS associations, socket identity and dynamic grants.
package devourw2

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/transport"
)

const VPNTag = "devour-reality"
const NativeCapabilityClaimed = false

var ErrClosed = errors.New("W2 direct authorization unavailable")

type Action uint8

const (
	VPN Action = iota
	Direct
	Closed
)

type ClockValue struct {
	Wall    int64
	Elapsed uint64
	Boot    string
}
type Clock interface{ Now() ClockValue }

// Admission is an exact, short-lived host receipt, never a name-based dial request.
type Admission struct {
	Action                        Action
	ID, Owner, Boot               string
	Generation                    uint64
	Destination                   xnet.Destination
	IssuedWall, ExpiresWall       int64
	IssuedElapsed, ExpiresElapsed uint64
}
type Host interface {
	Admit(context.Context, xnet.Destination) (Admission, error)
	AuthorizeBatch(context.Context, Admission) bool
	Release(context.Context, Admission) error
}

// OwnedConnector must return only the already bound/read-back socket covered by
// the host's exact tuple/interface grant. No freedom outbound or net.Dial fallback.
type OwnedConnector interface {
	Open(context.Context, Admission) (*transport.Link, func(), error)
}

// TunnelDNS accepts all intercepted port-53 traffic over the verified private
// profile tunnel. Its absence is a refusal; there is no physical resolver fallback.
type TunnelDNS interface {
	Serve(context.Context, xnet.Destination, *transport.Link) error
}
type Runtime struct {
	host        Host
	connector   OwnedConnector
	dns         TunnelDNS
	clock       Clock
	owner, boot string
	generation  uint64
	mu          sync.Mutex
	stopped     bool
	next        uint64
	flows       map[uint64]func()
}
type contextKey struct{}

func FromContext(ctx context.Context) *Runtime {
	if ctx == nil {
		return nil
	}
	r, _ := ctx.Value(contextKey{}).(*Runtime)
	return r
}

// NewNative stays fail closed until an authenticated bridge, held engine/job,
// private profile DNS and native firewall arbitration are proved together.
func NewNative() (*Runtime, error)  { return nil, ErrClosed }
func (r *Runtime) stoppedNow() bool { r.mu.Lock(); defer r.mu.Unlock(); return r.stopped }
func (r *Runtime) Stop() {
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		return
	}
	r.stopped = true
	callbacks := make([]func(), 0, len(r.flows))
	for _, f := range r.flows {
		callbacks = append(callbacks, f)
	}
	r.mu.Unlock()
	for _, f := range callbacks {
		f()
	}
}
func callContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, 250*time.Millisecond)
}
func numeric(d xnet.Destination) bool {
	return d.Address != nil && d.Address.Family().IsIP() && d.Port != 0 && (d.Network == xnet.Network_TCP || d.Network == xnet.Network_UDP)
}
func (r *Runtime) valid(a Admission, d xnet.Destination) bool {
	n := r.clock.Now()
	return !r.stoppedNow() && numeric(d) && a.Action == Direct && a.ID != "" && a.Owner == r.owner && a.Boot == r.boot && n.Boot == r.boot && a.Generation == r.generation && a.Destination == d &&
		a.IssuedWall <= n.Wall && n.Wall < a.ExpiresWall && a.IssuedElapsed <= n.Elapsed && n.Elapsed < a.ExpiresElapsed && a.ExpiresWall > a.IssuedWall && a.ExpiresElapsed > a.IssuedElapsed
}
func (r *Runtime) authorize(ctx context.Context, a Admission) bool {
	if !r.valid(a, a.Destination) {
		return false
	}
	c, cancel := callContext(ctx)
	defer cancel()
	return r.host.AuthorizeBatch(c, a) && c.Err() == nil && r.valid(a, a.Destination)
}

// Dispatch consumes the incoming TUN link. Existing full-tunnel dispatcher shape
// is unchanged; split-active VPN traffic is pinned and sniffing cannot redirect it.
func (r *Runtime) Dispatch(ctx context.Context, d xnet.Destination, in *transport.Link, abortIncoming func(), vpn func(context.Context, xnet.Destination, *transport.Link) error) error {
	if r.stoppedNow() {
		return ErrClosed
	}
	ctx = session.ContextWithContent(ctx, &session.Content{})
	ctx = session.SetForcedOutboundTagToContext(ctx, VPNTag)
	if d.Port == 53 && (d.Network == xnet.Network_TCP || d.Network == xnet.Network_UDP) {
		if r.dns == nil {
			return ErrClosed
		}
		return r.dns.Serve(ctx, d, in)
	}
	c, cancel := callContext(ctx)
	a, err := r.host.Admit(c, d)
	timedOut := c.Err() != nil
	cancel()
	if r.stoppedNow() || a.Action == Closed {
		return ErrClosed
	}
	if err != nil || timedOut || a.Action != Direct || !numeric(d) || d.Port == 853 || (d.Network == xnet.Network_TCP && d.Port == 9339) {
		// Any host-issued direct receipt rejected locally is released before VPN.
		if a.Action == Direct && a.ID != "" {
			if e := r.release(ctx, a); e != nil {
				r.Stop()
				return ErrClosed
			}
		}
		return vpn(ctx, d, in)
	}
	if !r.valid(a, d) {
		if e := r.release(ctx, a); e != nil {
			r.Stop()
			return ErrClosed
		}
		return vpn(ctx, d, in)
	}
	out, closeSocket, err := r.connector.Open(ctx, a)
	if err != nil || out == nil || out.Reader == nil || out.Writer == nil || closeSocket == nil {
		if closeSocket != nil {
			closeSocket()
		}
		if e := r.release(ctx, a); e != nil {
			r.Stop()
		}
		return ErrClosed
	}
	var once sync.Once
	cleanup := func() {
		failed := false
		once.Do(func() { // Revoke grant before closing/draining both directions.
			failed = r.release(context.Background(), a) != nil
			closeSocket()
			abortIncoming()
		})
		if failed {
			r.Stop()
		}
	}
	r.mu.Lock()
	if r.stopped {
		r.mu.Unlock()
		cleanup()
		return ErrClosed
	}
	r.next++
	id := r.next
	r.flows[id] = cleanup
	r.mu.Unlock()
	defer func() { cleanup(); r.mu.Lock(); delete(r.flows, id); r.mu.Unlock() }()
	if !r.authorize(ctx, a) {
		return ErrClosed
	}
	checkedIn := &checkedReader{inner: in.Reader, check: func() bool { return r.authorize(ctx, a) }}
	checkedOut := &checkedReader{inner: out.Reader, check: func() bool { return r.authorize(ctx, a) }}
	writerOut := &checkedWriter{inner: out.Writer, d: d, check: func() bool { return r.authorize(ctx, a) }}
	writerIn := &checkedWriter{inner: in.Writer, d: d, check: func() bool { return r.authorize(ctx, a) }}
	results := make(chan error, 2)
	go func() { results <- buf.Copy(checkedIn, writerOut) }()
	go func() { results <- buf.Copy(checkedOut, writerIn) }()
	first := <-results
	cleanup()
	second := <-results
	if first != nil {
		return first
	}
	return second
}
func (r *Runtime) release(ctx context.Context, a Admission) error {
	c, cancel := callContext(ctx)
	defer cancel()
	err := r.host.Release(c, a)
	if c.Err() != nil {
		return ErrClosed
	}
	return err
}

type checkedReader struct {
	inner buf.Reader
	check func() bool
}

func (r *checkedReader) ReadMultiBuffer() (buf.MultiBuffer, error) {
	if !r.check() {
		return nil, ErrClosed
	}
	mb, e := r.inner.ReadMultiBuffer()
	if !r.check() {
		buf.ReleaseMulti(mb)
		return nil, ErrClosed
	}
	return mb, e
}

type checkedWriter struct {
	inner buf.Writer
	d     xnet.Destination
	check func() bool
}

func (w *checkedWriter) WriteMultiBuffer(mb buf.MultiBuffer) error {
	if !w.check() {
		buf.ReleaseMulti(mb)
		return ErrClosed
	}
	for _, b := range mb {
		if b.UDP != nil && *b.UDP != w.d {
			buf.ReleaseMulti(mb)
			return ErrClosed
		}
	}
	return w.inner.WriteMultiBuffer(mb)
}
