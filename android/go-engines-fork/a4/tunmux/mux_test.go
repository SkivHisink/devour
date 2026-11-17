package tunmux

import (
	"bytes"
	"errors"
	"os"
	"sync"
	"testing"
	"time"
)

// fakeTun is a PacketDevice fed from a channel; writes are recorded.
type fakeTun struct {
	reads     chan []byte
	closed    chan struct{}
	closeOnce sync.Once
	mu        sync.Mutex
	written   [][]byte
	batch     int
}

func newFakeTun(batch int) *fakeTun {
	return &fakeTun{reads: make(chan []byte, 256), closed: make(chan struct{}), batch: batch}
}

func (f *fakeTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-f.closed:
		return 0, os.ErrClosed
	case packet := <-f.reads:
		n := 0
		for {
			sizes[n] = copy(bufs[n][offset:], packet)
			n++
			if n == len(bufs) {
				return n, nil
			}
			select {
			case packet = <-f.reads:
			default:
				return n, nil
			}
		}
	}
}

func (f *fakeTun) Write(bufs [][]byte, offset int) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, b := range bufs {
		f.written = append(f.written, append([]byte(nil), b[offset:]...))
	}
	return len(bufs), nil
}

func (f *fakeTun) BatchSize() int    { return f.batch }
func (f *fakeTun) MTU() (int, error) { return 1280, nil }
func (f *fakeTun) Close() error      { f.closeOnce.Do(func() { close(f.closed) }); return nil }
func (f *fakeTun) writes() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.written...)
}

type readResult struct {
	packets [][]byte
	err     error
}

// readAsync performs one Port.Read in the background.
func readAsync(p *Port, slots, offset int) chan readResult {
	result := make(chan readResult, 1)
	go func() {
		bufs := make([][]byte, slots)
		for i := range bufs {
			bufs[i] = make([]byte, offset+2048)
		}
		sizes := make([]int, slots)
		n, err := p.Read(bufs, sizes, offset)
		packets := make([][]byte, n)
		for i := 0; i < n; i++ {
			packets[i] = append([]byte(nil), bufs[i][offset:offset+sizes[i]]...)
		}
		result <- readResult{packets, err}
	}()
	return result
}

func expectPackets(t *testing.T, ch chan readResult, want ...[]byte) {
	t.Helper()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("read error: %v", r.err)
		}
		if len(r.packets) != len(want) {
			t.Fatalf("got %d packets, want %d", len(r.packets), len(want))
		}
		for i := range want {
			if !bytes.Equal(r.packets[i], want[i]) {
				t.Fatalf("packet %d = %q, want %q", i, r.packets[i], want[i])
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no packets delivered")
	}
}

func expectNothing(t *testing.T, ch chan readResult) {
	t.Helper()
	select {
	case r := <-ch:
		t.Fatalf("unexpected delivery: %d packets err=%v", len(r.packets), r.err)
	case <-time.After(150 * time.Millisecond):
	}
}

func TestPacketsGoOnlyToTheActivePort(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	b, _ := m.Attach()

	// Nothing is active: the packet is dropped, not queued for a later engine.
	real.reads <- []byte("dropped")
	time.Sleep(50 * time.Millisecond)

	if err := a.Activate(); err != nil {
		t.Fatal(err)
	}
	readA := readAsync(a, 1, 16)
	readB := readAsync(b, 1, 16)
	real.reads <- []byte("to-a")
	expectPackets(t, readA, []byte("to-a"))
	expectNothing(t, readB)

	if err := b.Activate(); err != nil {
		t.Fatal(err)
	}
	if a.IsActive() || !b.IsActive() || m.Active() != b {
		t.Fatal("activation did not move to b")
	}
	readA = readAsync(a, 1, 16)
	real.reads <- []byte("to-b")
	expectPackets(t, readB, []byte("to-b"))
	expectNothing(t, readA)
}

func TestEveryAttachedPortMayWrite(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	b, _ := m.Attach()
	_ = b.Activate()
	// a is no longer active but its late decrypted replies still reach the tun.
	if _, err := a.Write([][]byte{append(make([]byte, 16), []byte("late-reply")...)}, 16); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([][]byte{append(make([]byte, 16), []byte("new-reply")...)}, 16); err != nil {
		t.Fatal(err)
	}
	got := real.writes()
	if len(got) != 2 || string(got[0]) != "late-reply" || string(got[1]) != "new-reply" {
		t.Fatalf("writes = %q", got)
	}
}

func TestBatchLargerThanCallerSlotsIsDeliveredAcrossReads(t *testing.T) {
	real := newFakeTun(4)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	_ = a.Activate()
	for _, p := range []string{"p1", "p2", "p3"} {
		real.reads <- []byte(p)
	}
	expectPackets(t, readAsync(a, 2, 0), []byte("p1"), []byte("p2"))
	expectPackets(t, readAsync(a, 2, 0), []byte("p3"))
}

func TestOversizedPacketForCallerBufferIsSkipped(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	_ = a.Activate()
	real.reads <- bytes.Repeat([]byte("x"), 4000)
	r := readAsync(a, 1, 16)
	select {
	case got := <-r:
		if got.err != nil || len(got.packets) != 0 {
			t.Fatalf("oversized packet: %d packets err=%v", len(got.packets), got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("read blocked on an oversized packet")
	}
}

func TestSwitchIsNotBlockedByAStalledPreviousEngine(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	b, _ := m.Attach()
	_ = a.Activate()
	// a never reads: fill its queue and leave the reader blocked on it.
	for i := 0; i < queueDepth+2; i++ {
		real.reads <- []byte("stalled")
	}
	time.Sleep(100 * time.Millisecond)
	_ = b.Activate()
	readB := readAsync(b, 1, 0)
	// Whatever the reader held for a is dropped; new packets reach b.
	deadline := time.After(3 * time.Second)
	for {
		real.reads <- []byte("fresh")
		select {
		case r := <-readB:
			if r.err != nil {
				t.Fatal(r.err)
			}
			if len(r.packets) == 1 && string(r.packets[0]) == "fresh" {
				return
			}
			readB = readAsync(b, 1, 0)
		case <-deadline:
			t.Fatal("switch stalled behind the previous engine")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func TestClosingThePortOrMux(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	a, _ := m.Attach()
	b, _ := m.Attach()
	_ = a.Activate()
	readA := readAsync(a, 1, 0)
	_ = a.Close()
	select {
	case r := <-readA:
		if !errors.Is(r.err, os.ErrClosed) {
			t.Fatalf("closed port read err = %v", r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("closed port read did not return")
	}
	if m.Active() != nil {
		t.Fatal("closed port stayed active")
	}
	if err := a.Activate(); err == nil {
		t.Fatal("closed port could be activated")
	}
	readB := readAsync(b, 1, 0)
	_ = m.Close()
	select {
	case r := <-readB:
		if r.err == nil {
			t.Fatal("port read after mux close returned no error")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("port read did not return after mux close")
	}
	if _, err := m.Attach(); err == nil {
		t.Fatal("attach after close succeeded")
	}
	select {
	case <-real.closed:
	default:
		t.Fatal("mux close did not close the real tun")
	}
}

func TestRealTunFailureClosesThePorts(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	a, _ := m.Attach()
	readA := readAsync(a, 1, 0)
	_ = real.Close()
	select {
	case r := <-readA:
		if r.err == nil {
			t.Fatal("port read survived a dead tun")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("port read did not see the dead tun")
	}
	if m.Err() == nil {
		t.Fatal("mux did not report the tun failure")
	}
}
