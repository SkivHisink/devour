package packetjournal

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
	"testing"
	"time"
	"unsafe"
)

func v4(protocol byte, source, dest uint16, payload []byte) []byte {
	transport := 8
	if protocol == TCP {
		transport = 20
	}
	p := make([]byte, 20+transport+len(payload))
	p[0], p[9] = 0x45, protocol
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	copy(p[12:20], []byte{192, 0, 2, 1, 192, 0, 2, 10})
	binary.BigEndian.PutUint16(p[20:], source)
	binary.BigEndian.PutUint16(p[22:], dest)
	if protocol == TCP {
		p[32], p[33] = 0x50, 0x02
	} else {
		binary.BigEndian.PutUint16(p[24:], uint16(transport+len(payload)))
	}
	copy(p[20+transport:], payload)
	return p
}

func v6() []byte {
	p := make([]byte, 68)
	p[0], p[6] = 0x60, 60
	binary.BigEndian.PutUint16(p[4:], 28)
	copy(p[8:24], netip.MustParseAddr("2001:db8::1").AsSlice())
	copy(p[24:40], netip.MustParseAddr("2001:db8::2").AsSlice())
	p[40] = TCP
	copy(p[48:], v4(TCP, 1234, 443, nil)[20:])
	return p
}

func TestPacketHeadersAndDirection(t *testing.T) {
	p := v4(UDP, 1234, 53, []byte("payload"))
	parsed, ok := parsePacket(Packet{First: p[:28], Size: len(p)})
	if !ok || parsed.tuple.Remote.String() != "192.0.2.10:53" || parsed.end-parsed.start != 7 {
		t.Fatal(parsed, ok)
	}
	p = v6()
	parsed, ok = parsePacket(Packet{First: p[:30], Size: len(p), Rest: [][]byte{p[30:44], p[44:]}})
	if !ok || !parsed.syn || parsed.tuple.Remote.String() != "[2001:db8::2]:443" {
		t.Fatal(parsed, ok)
	}
	for size := 0; size < len(p); size++ {
		if _, ok := parsePacket(Bytes(p[:size])); ok {
			t.Fatal("accepted truncation at", size)
		}
	}
	p[6] = 44
	if _, ok := parsePacket(Bytes(p)); ok {
		t.Fatal("accepted a fragment")
	}
	p = v4(TCP, 1234, 443, nil)
	p[33] = 0x12
	c := Select(WireGuard)
	defer Select(0)
	c.Observe(WireGuard, Bytes(p), true)
	c.Observe(WireGuard, Bytes(v4(UDP, 443, 1234, []byte("application data"))), false)
	c.Drain(QueueSize, func(Row) { t.Fatal("unexpected flow") })
	p[33] = 2
	c.Observe(WireGuard, Bytes(p), true)
	c.Observe(WireGuard, Bytes(p), true)
	binary.BigEndian.PutUint32(p[24:], 42)
	c.Observe(WireGuard, Bytes(p), true)
	count := 0
	c.Drain(QueueSize, func(row Row) {
		count++
		if row.Engine != WireGuard || row.Rule != "tunnel" || row.Outbound != "proxy" {
			t.Fatal(row)
		}
	})
	if count != 2 {
		t.Fatal("SYN retransmit or new sequence handling", count)
	}
}

func dnsFixture() []byte {
	msg := []byte{0, 1, 0x81, 0x80, 0, 1, 0, 4, 0, 0, 0, 0, 3, 'W', 'w', 'W', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1}
	add := func(owner []byte, kind byte, ttl uint32, data []byte) {
		msg = append(msg, owner...)
		msg = append(msg, 0, kind, 0, 1)
		msg = binary.BigEndian.AppendUint32(msg, ttl)
		msg = binary.BigEndian.AppendUint16(msg, uint16(len(data)))
		msg = append(msg, data...)
	}
	alias := len(msg) + 12
	add([]byte{0xc0, 12}, 5, 120, []byte{1, 'a', 0xc0, 16})
	final := len(msg) + 12
	add([]byte{0xc0, byte(alias)}, 5, 17, []byte{1, 'b', 0xc0, 16})
	add([]byte{0xc0, byte(final)}, 1, 30, []byte{192, 0, 2, 10})
	add([]byte{0xc0, byte(final)}, 28, 300, netip.MustParseAddr("2001:db8::2").AsSlice())
	return msg
}

func TestDNSCompressionChainTTLAndTCPFrames(t *testing.T) {
	msg := dnsFixture()
	var ips []netip.Addr
	readDNS(msg, func(ip netip.Addr, name string, ttl time.Duration) {
		if name != "www.example" || ttl != 17*time.Second {
			t.Fatal(name, ttl)
		}
		ips = append(ips, ip)
	})
	if len(ips) != 2 || !ips[0].Is4() || !ips[1].Is6() {
		t.Fatal(ips)
	}
	for size := 0; size < len(msg); size++ {
		readDNS(msg[:size], func(netip.Addr, string, time.Duration) { t.Fatal("partial DNS", size) })
	}
	broken := bytes.Clone(msg)
	broken[12], broken[13] = 0xc0, 12
	readDNS(broken, func(netip.Addr, string, time.Duration) { t.Fatal("compression loop") })
	c := Select(OpenVPN)
	defer Select(0)
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(msg)))
	framed = append(framed, msg...)
	for _, split := range [][2]int{{0, 1}, {1, 27}, {12, len(framed)}} {
		packet := v4(TCP, 53, 7890, framed[split[0]:split[1]])
		packet[33] = 0x18
		binary.BigEndian.PutUint32(packet[24:], uint32(10+split[0]))
		c.Observe(OpenVPN, Bytes(packet), false)
	}
	c.Observe(OpenVPN, Bytes(v4(UDP, 1001, 443, nil)), true)
	c.Observe(OpenVPN, Bytes(v6()), true)
	count := 0
	c.Drain(QueueSize, func(row Row) {
		count++
		if row.Domain != "www.example" {
			t.Fatal(row)
		}
	})
	if count != 2 {
		t.Fatal(count)
	}
	c.Prune(time.Now().Add(18 * time.Second))
	if len(c.names.entries) != 0 || len(c.streams.entries) != 0 {
		t.Fatal("expired DNS state")
	}
	// A complete segmented IPv4 UDP answer takes the same parser path.
	p := v4(UDP, 53, 7890, msg)
	c.Observe(OpenVPN, Packet{First: p[:28], Size: len(p), Rest: [][]byte{p[28:30], p[30:]}}, false)
	c.Drain(QueueSize, func(Row) { t.Fatal("DNS answer emitted as flow") })
	if len(c.names.entries) != 2 {
		t.Fatal("segmented UDP answer")
	}
}

func TestRingDropAndLRUBounds(t *testing.T) {
	c := Select(AmneziaWG)
	defer Select(0)
	if Active(WireGuard) != c || Active(AmneziaWG) != c || Active(OpenVPN) != nil {
		t.Fatal("mux source selection")
	}
	p := v4(UDP, 1234, 443, nil)
	for i := 0; i < QueueSize+15; i++ {
		c.Observe(AmneziaWG, Bytes(p), true)
	}
	count := 0
	emit := func(Row) { count++ }
	c.Drain(QueueSize, emit)
	if count != 1 || c.Dropped() != 15 {
		t.Fatal(count, c.Dropped())
	}
	for i := 0; i < MaxFlows+1; i++ {
		binary.BigEndian.PutUint16(p[20:], uint16(10_000+i))
		c.Observe(AmneziaWG, Bytes(p), true)
		c.Drain(1, emit)
	}
	if len(c.flows.entries) != MaxFlows || count != MaxFlows+2 {
		t.Fatal(count, len(c.flows.entries))
	}
	now := time.Now()
	for n := 0; n < MaxNames+1; n++ {
		c.names.put(netip.AddrFrom4([4]byte{192, 0, byte(n >> 8), byte(n)}), "example.test", now.Add(time.Second), MaxNames)
	}
	if len(c.names.entries) != MaxNames {
		t.Fatal("DNS cache capacity")
	}
	c.Prune(now.Add(61 * time.Second))
	if len(c.flows.entries) != 0 || len(c.names.entries) != 0 {
		t.Fatal("retained expired keys")
	}
	Select(0)
	if Active(WireGuard) != nil {
		t.Fatal("off")
	}
	newCapture := Select(WireGuard)
	c.Observe(AmneziaWG, Bytes(p), true)
	newCapture.Drain(QueueSize, func(Row) { t.Fatal("retired capture leaked") })
	t.Logf("ring slot=%d bytes capture=%d bytes", unsafe.Sizeof(event{}), unsafe.Sizeof(Capture{}))
}

func TestConcurrentProducerAndConsumer(t *testing.T) {
	c := &Capture{}
	p := Bytes(v4(UDP, 4242, 80, nil))
	var producers sync.WaitGroup
	for i := 0; i < 4; i++ {
		producers.Go(func() {
			for n := 0; n < 5000; n++ {
				c.Observe(WireGuard, p, true)
			}
		})
	}
	for i := 0; i < 30; i++ {
		c.Drain(32, func(Row) {})
	}
	producers.Wait()
	c.Drain(QueueSize, func(Row) {})
	if c.write.Load()+c.Dropped() != 20_000 || c.read.Load() != c.write.Load() {
		t.Fatal("lost queue accounting")
	}
}

func BenchmarkTap(b *testing.B) {
	p := Bytes(v4(UDP, 1234, 443, nil))
	for _, name := range []string{"off", "saturated", "observe-and-drain"} {
		b.Run(name, func(b *testing.B) {
			defer Select(0)
			if name != "off" {
				Select(WireGuard)
			}
			b.ReportAllocs()
			for n := 0; n < b.N; n++ {
				if c := Active(WireGuard); c != nil {
					c.Observe(WireGuard, p, true)
					if name == "observe-and-drain" {
						c.Drain(1, func(Row) {})
					}
				}
			}
		})
	}
}
