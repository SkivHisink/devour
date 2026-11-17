package tunmux

import (
	"encoding/binary"
	"testing"
	"time"
)

func echoReply(packet []byte) []byte {
	reply := append([]byte(nil), packet...)
	copy(reply[12:16], packet[16:20])
	copy(reply[16:20], packet[12:16])
	reply[10], reply[11] = 0, 0
	binary.BigEndian.PutUint16(reply[10:12], checksum(reply[:20]))
	reply[20], reply[22], reply[23] = 0, 0, 0
	binary.BigEndian.PutUint16(reply[22:24], checksum(reply[20:]))
	return reply
}

func TestInactiveProbeUsesOnlyItsPortAndConsumesReplies(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	b, _ := m.Attach()
	_ = a.Activate()
	result := make(chan int, 1)
	go func() { result <- b.ProbeIPv4([]byte{10, 77, 0, 2}, time.Second) }()
	read := readAsync(b, 1, 16)
	var request []byte
	select {
	case r := <-read:
		if r.err != nil || len(r.packets) != 1 {
			t.Fatalf("probe read: %+v", r)
		}
		request = r.packets[0]
	case <-time.After(time.Second):
		t.Fatal("inactive engine did not receive probe")
	}
	if !a.IsActive() || b.IsActive() || len(real.writes()) != 0 {
		t.Fatal("probe changed active engine or touched real TUN")
	}
	reply := echoReply(request)
	if _, err := b.Write([][]byte{reply}, 0); err != nil {
		t.Fatal(err)
	}
	select {
	case status := <-result:
		if status != ProbeSuccess {
			t.Fatalf("status=%d", status)
		}
	case <-time.After(time.Second):
		t.Fatal("no success")
	}
	_, _ = b.Write([][]byte{reply, []byte("ordinary late user reply")}, 0)
	writes := real.writes()
	if len(writes) != 1 || string(writes[0]) != "ordinary late user reply" {
		t.Fatalf("probe response leaked into real TUN: %d writes", len(writes))
	}
}

func TestProbeReplyRequiresPortNonceAddressesAndChecksums(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	b, _ := m.Attach()
	q := &icmpProbe{local: [4]byte{10, 77, 0, 2}, remote: [4]byte{1, 1, 1, 1}, until: time.Now().Add(time.Second), done: make(chan struct{})}
	for i := range q.echo {
		q.echo[i] = byte(i + 1)
	}
	a.probeHistory = []*icmpProbe{q}
	valid := echoReply(q.packet())
	if b.consumeProbeReply(valid, time.Now()) {
		t.Fatal("other engine accepted this port's challenge")
	}
	for _, index := range []int{12, 16, 24, 10, 22} {
		bad := append([]byte(nil), valid...)
		bad[index] ^= 1
		if index == 12 || index == 16 {
			bad[10], bad[11] = 0, 0
			binary.BigEndian.PutUint16(bad[10:12], checksum(bad[:20]))
		}
		if index == 24 {
			bad[22], bad[23] = 0, 0
			binary.BigEndian.PutUint16(bad[22:24], checksum(bad[20:]))
		}
		if a.consumeProbeReply(bad, time.Now()) {
			t.Fatalf("accepted invalid field at %d", index)
		}
	}
	select {
	case <-q.done:
		t.Fatal("forgery completed probe")
	default:
	}
	if !a.consumeProbeReply(valid, time.Now()) {
		t.Fatal("valid response rejected")
	}
}

func TestProbeTimeoutUnavailableAndCloseAreBounded(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	p, _ := m.Attach()
	if got := p.ProbeIPv4(nil, time.Second); got != ProbeUnavailable {
		t.Fatalf("invalid local=%d", got)
	}
	start := time.Now()
	if got := p.ProbeIPv4([]byte{10, 77, 0, 2}, 30*time.Millisecond); got != ProbeTimeout {
		t.Fatalf("timeout=%d", got)
	}
	if time.Since(start) > time.Second {
		t.Fatal("timeout was not bounded")
	}
	result := make(chan int, 1)
	go func() { result <- p.ProbeIPv4([]byte{10, 77, 0, 2}, time.Hour) }()
	time.Sleep(20 * time.Millisecond)
	_ = p.Close()
	select {
	case got := <-result:
		if got != ProbeUnavailable {
			t.Fatalf("closed=%d", got)
		}
	case <-time.After(time.Second):
		t.Fatal("close did not cancel probe")
	}
}

func TestHeldReadBatchIsReroutedWhenCongestedPortLosesActivation(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	a, _ := m.Attach()
	b, _ := m.Attach()
	_ = a.Activate()
	for i := 0; i < queueDepth; i++ {
		real.reads <- []byte("queued-old")
	}
	deadline := time.Now().Add(time.Second)
	for len(a.queue) != queueDepth && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if len(a.queue) != queueDepth {
		t.Fatal("old queue did not fill")
	}
	real.reads <- []byte("held-must-survive")
	time.Sleep(20 * time.Millisecond)
	_ = b.Activate()
	expectPackets(t, readAsync(b, 1, 0), []byte("held-must-survive"))
}
