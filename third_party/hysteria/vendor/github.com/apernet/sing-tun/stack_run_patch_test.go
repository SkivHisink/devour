package tun

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
)

type singleReaderTun struct {
	readers atomic.Int32
	both    chan struct{}
	once    sync.Once
}

func (t *singleReaderTun) Read([]byte) (int, error)            { return 0, os.ErrClosed }
func (t *singleReaderTun) Write([]byte) (int, error)           { return 0, os.ErrClosed }
func (t *singleReaderTun) WriteVectorised([]*buf.Buffer) error { return os.ErrClosed }
func (t *singleReaderTun) Close() error                        { return nil }
func (t *singleReaderTun) ReadPacket() ([]byte, func(), error) {
	if t.readers.Add(1) > 1 {
		t.once.Do(func() { close(t.both) })
	}
	select {
	case <-t.both:
	case <-time.After(100 * time.Millisecond):
	}
	return nil, nil, os.ErrClosed
}

func TestSystemRunOwnsExactlyOneTunReader(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	device := &singleReaderTun{both: make(chan struct{})}
	stack := &System{ctx: ctx, tun: device, mtu: 1280, udpTimeout: 30, skipWindowsFirewall: true}
	if err := stack.Run(); !errors.Is(err, os.ErrClosed) {
		t.Fatalf("unexpected Run error: %v", err)
	}
	if reads := device.readers.Load(); reads != 1 {
		t.Fatalf("Run started %d Wintun readers; want exactly one", reads)
	}
}
