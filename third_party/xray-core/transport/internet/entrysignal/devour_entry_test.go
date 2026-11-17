package entrysignal

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
)

type devourSyntheticConn struct{ closes int }

func (c *devourSyntheticConn) Read([]byte) (int, error) {
	return 0, errors.New("synthetic payload failure")
}
func (c *devourSyntheticConn) Write(p []byte) (int, error)    { return len(p), nil }
func (c *devourSyntheticConn) Close() error                   { c.closes++; return nil }
func (*devourSyntheticConn) LocalAddr() net.Addr              { return nil }
func (*devourSyntheticConn) RemoteAddr() net.Addr             { return nil }
func (*devourSyntheticConn) SetDeadline(time.Time) error      { return nil }
func (*devourSyntheticConn) SetReadDeadline(time.Time) error  { return nil }
func (*devourSyntheticConn) SetWriteDeadline(time.Time) error { return nil }

func TestDevourEntrySignalRequiresManagedAuthenticatedTransport(t *testing.T) {
	ctx := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Tag: "devour-reality"}})
	if !Managed(ctx, true) || Managed(context.Background(), true) {
		t.Fatal("entry marker lost managed outbound isolation")
	}
	direct := session.ContextWithOutbounds(context.Background(), []*session.Outbound{{Tag: "devour-direct"}})
	if Managed(direct, true) {
		t.Fatal("direct public TLS became entry evidence")
	}
	if Managed(ctx, false) {
		t.Fatal("plain process/transport manufactured entry authentication")
	}
}

func TestDevourEntryTransportSignalsPreserveIdleAndPayloadUnknown(t *testing.T) {
	var output bytes.Buffer
	observer := devourEntryObserver{output: &output}
	first := observer.track(&devourSyntheticConn{})
	second := observer.track(&devourSyntheticConn{})
	if output.Len() != 0 {
		t.Fatal("TCP startup authenticated the entry")
	}
	first.Authenticated()
	second.Authenticated()
	output.Reset()
	observer.failed(context.Background(), errors.New("synthetic entry refusal"))
	first.Read(nil)
	first.Close()
	first.Close()
	if output.Len() != 0 || observer.active != 1 {
		t.Fatal("payload/one closed stream overrode another native entry")
	}
	second.Close()
	if output.String() != "DEVOUR_XRAY_ENTRY_TRANSPORT_UNKNOWN\n" || observer.active != 0 {
		t.Fatal("normal last stream close was not inconclusive")
	}
	output.Reset()
	observer.failed(context.Background(), errors.New("synthetic entry refusal"))
	if output.String() != "DEVOUR_XRAY_ENTRY_TRANSPORT_DEAD\n" {
		t.Fatal("native entry refusal was ignored")
	}
}

func TestDevourEntryTransportCancellationCannotManufactureDeath(t *testing.T) {
	var output bytes.Buffer
	observer := devourEntryObserver{output: &output}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	observer.failed(ctx, errors.New("local shutdown"))
	observer.failed(context.Background(), context.Canceled)
	if output.Len() != 0 {
		t.Fatal("local cancellation became entry death")
	}
	closed := observer.track(&devourSyntheticConn{})
	closed.Close()
	closed.Authenticated()
	if output.Len() != 0 || observer.active != 0 {
		t.Fatal("closed connection manufactured authentication")
	}
	connection := observer.track(&devourSyntheticConn{})
	connection.Authenticated()
	connection.Authenticated()
	if observer.active != 1 || strings.Count(output.String(), "ALIVE") != 1 {
		t.Fatal("one native connection authenticated twice")
	}
}
