package entrysignal

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

// These fixed records describe only the managed entry transport. Public TLS
// inside its payload and direct/split traffic cannot produce entry evidence.
func Managed(ctx context.Context, authenticatedSecurity bool) bool {
	outbounds := session.OutboundsFromContext(ctx)
	return authenticatedSecurity && len(outbounds) != 0 && outbounds[len(outbounds)-1] != nil &&
		outbounds[len(outbounds)-1].Tag == "devour-reality"
}

type devourEntryObserver struct {
	sync.Mutex
	active int
	output io.Writer
}

var devourEntry = devourEntryObserver{output: os.Stderr}

func Failed(ctx context.Context, err error) { devourEntry.failed(ctx, err) }
func Track(conn net.Conn) *Conn             { return devourEntry.track(conn) }

func (o *devourEntryObserver) failed(ctx context.Context, err error) {
	// Local cancellation is inconclusive, not a server transport failure.
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	o.Lock()
	defer o.Unlock()
	if o.active == 0 {
		fmt.Fprintln(o.output, "DEVOUR_XRAY_ENTRY_TRANSPORT_DEAD")
	}
}

func (o *devourEntryObserver) track(conn net.Conn) *Conn {
	return &Conn{Conn: conn, observer: o}
}

type Conn struct {
	net.Conn
	observer    *devourEntryObserver
	established bool
	closed      bool
}

func (c *Conn) Authenticated() {
	c.observer.Lock()
	defer c.observer.Unlock()
	if !c.closed && !c.established {
		c.established = true
		c.observer.active++
		fmt.Fprintln(c.observer.output, "DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE")
	}
}

func (c *Conn) Close() error {
	c.observer.Lock()
	if !c.closed && c.established {
		c.observer.active--
		if c.observer.active == 0 {
			// An ordinarily closed stream says nothing about idle entry liveness.
			fmt.Fprintln(c.observer.output, "DEVOUR_XRAY_ENTRY_TRANSPORT_UNKNOWN")
		}
	}
	c.closed = true
	c.observer.Unlock()
	return c.Conn.Close()
}
