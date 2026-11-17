package tunmux

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

var (
	tunLocal4    = []byte{10, 9, 0, 5}
	engineLocal4 = []byte{10, 8, 0, 77}
	tunDNS4      = []byte{10, 9, 0, 1}
	engineDNS4   = []byte{10, 8, 0, 1}
	remote4      = []byte{142, 250, 74, 46}
	tunLocal6    = bytes.Repeat([]byte{0xfd, 0x09}, 8)
	engineLocal6 = bytes.Repeat([]byte{0xfd, 0x08}, 8)
	remote6      = bytes.Repeat([]byte{0x26, 0x07}, 8)
)

func encodeMap(records ...[]byte) []byte {
	var out []byte
	for _, r := range records {
		out = append(out, r...)
	}
	return out
}

func record(role byte, tun, engine []byte) []byte {
	return append(append([]byte{role, byte(len(tun))}, tun...), engine...)
}

func testMap(t *testing.T) *addressMap {
	t.Helper()
	m, err := parseAddressMap(encodeMap(
		record(MapLocal, tunLocal4, engineLocal4),
		record(MapRemote, tunDNS4, engineDNS4),
		record(MapLocal, tunLocal6, engineLocal6)))
	if err != nil || m == nil {
		t.Fatalf("parse: %v %v", m, err)
	}
	return m
}

func sum16(data []byte, initial uint32) uint32 {
	sum := initial
	for len(data) >= 2 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func pseudo4(packet []byte, proto byte, length int) uint32 {
	sum := sum16(packet[12:20], 0)
	return sum + uint32(proto) + uint32(length)
}

func pseudo6(packet []byte, proto byte, length int) uint32 {
	sum := sum16(packet[8:40], 0)
	return sum + uint32(proto) + uint32(length)
}

// ipv4 builds a valid IPv4 packet with a correct transport checksum.
func ipv4(proto byte, src, dst []byte, payload []byte, fragOffset uint16) []byte {
	l4 := 8
	if proto == 6 {
		l4 = 20
	}
	packet := make([]byte, 20+l4+len(payload))
	packet[0] = 0x45
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
	binary.BigEndian.PutUint16(packet[6:8], fragOffset)
	packet[8], packet[9] = 64, proto
	copy(packet[12:16], src)
	copy(packet[16:20], dst)
	binary.BigEndian.PutUint16(packet[10:12], fold(sum16(packet[:20], 0)))
	t := packet[20:]
	binary.BigEndian.PutUint16(t[0:2], 40000)
	binary.BigEndian.PutUint16(t[2:4], 53)
	copy(t[l4:], payload)
	if proto == 17 {
		binary.BigEndian.PutUint16(t[4:6], uint16(len(t)))
		binary.BigEndian.PutUint16(t[6:8], fold(sum16(t, pseudo4(packet, 17, len(t)))))
	} else {
		t[12] = 5 << 4
		binary.BigEndian.PutUint16(t[16:18], fold(sum16(t, pseudo4(packet, 6, len(t)))))
	}
	return packet
}

func ipv6(proto byte, src, dst []byte, payload []byte) []byte {
	l4 := 8
	if proto == 6 {
		l4 = 20
	}
	packet := make([]byte, 40+l4+len(payload))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:6], uint16(l4+len(payload)))
	packet[6], packet[7] = proto, 64
	copy(packet[8:24], src)
	copy(packet[24:40], dst)
	t := packet[40:]
	copy(t[l4:], payload)
	switch proto {
	case 17:
		binary.BigEndian.PutUint16(t[4:6], uint16(len(t)))
		binary.BigEndian.PutUint16(t[6:8], fold(sum16(t, pseudo6(packet, 17, len(t)))))
	case 58:
		t[0] = 128
		binary.BigEndian.PutUint16(t[2:4], fold(sum16(t, pseudo6(packet, 58, len(t)))))
	default:
		t[12] = 5 << 4
		binary.BigEndian.PutUint16(t[16:18], fold(sum16(t, pseudo6(packet, 6, len(t)))))
	}
	return packet
}

func checkIPv4(t *testing.T, packet []byte) {
	t.Helper()
	if fold(sum16(packet[:20], 0)) != 0 {
		t.Fatal("IPv4 header checksum invalid")
	}
	if binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0 {
		return
	}
	l4 := packet[20:]
	if packet[9] == 17 && binary.BigEndian.Uint16(l4[6:8]) == 0 {
		return
	}
	if fold(sum16(l4, pseudo4(packet, packet[9], len(l4)))) != 0 {
		t.Fatalf("IPv4 transport checksum invalid (proto %d)", packet[9])
	}
}

func checkIPv6(t *testing.T, packet []byte) {
	t.Helper()
	l4 := packet[40:]
	if fold(sum16(l4, pseudo6(packet, packet[6], len(l4)))) != 0 {
		t.Fatalf("IPv6 transport checksum invalid (proto %d)", packet[6])
	}
}

func TestAddressMapRewritesIPv4BothWaysWithValidChecksums(t *testing.T) {
	m := testMap(t)
	for _, proto := range []byte{6, 17} {
		original := ipv4(proto, tunLocal4, remote4, []byte("hello, odd payload"), 0)
		packet := append([]byte(nil), original...)
		m.toEngine(packet)
		if !bytes.Equal(packet[12:16], engineLocal4) || !bytes.Equal(packet[16:20], remote4) {
			t.Fatalf("proto %d: source not rewritten", proto)
		}
		checkIPv4(t, packet)

		reply := ipv4(proto, remote4, engineLocal4, []byte("reply"), 0)
		m.toTun(reply)
		if !bytes.Equal(reply[16:20], tunLocal4) {
			t.Fatalf("proto %d: reply destination not restored", proto)
		}
		checkIPv4(t, reply)

		// The reverse map restores the original bytes exactly.
		back := append([]byte(nil), packet...)
		copy(back[12:16], engineLocal4)
		reverse := &addressMap{local: []addressPair{{tun: engineLocal4, engine: tunLocal4}}}
		reverse.toEngine(back)
		if !bytes.Equal(back, original) {
			t.Fatalf("proto %d: round trip changed the packet", proto)
		}
	}
}

func TestAddressMapRewritesDNSDestinationAndReplySource(t *testing.T) {
	m := testMap(t)
	query := ipv4(17, tunLocal4, tunDNS4, []byte("dns query"), 0)
	m.toEngine(query)
	if !bytes.Equal(query[12:16], engineLocal4) || !bytes.Equal(query[16:20], engineDNS4) {
		t.Fatal("DNS query not rewritten on both addresses")
	}
	checkIPv4(t, query)

	answer := ipv4(17, engineDNS4, engineLocal4, []byte("dns answer"), 0)
	m.toTun(answer)
	if !bytes.Equal(answer[12:16], tunDNS4) || !bytes.Equal(answer[16:20], tunLocal4) {
		t.Fatal("DNS answer not rewritten on both addresses")
	}
	checkIPv4(t, answer)
}

func TestAddressMapKeepsAbsentUDPChecksumAndFixesFragments(t *testing.T) {
	m := testMap(t)
	packet := ipv4(17, tunLocal4, remote4, []byte("no checksum"), 0)
	packet[26], packet[27] = 0, 0
	m.toEngine(packet)
	if packet[26] != 0 || packet[27] != 0 {
		t.Fatal("absent IPv4 UDP checksum must stay absent")
	}
	checkIPv4(t, packet)

	// A non-first fragment has no transport header: only the IP header changes.
	fragment := ipv4(17, tunLocal4, remote4, []byte("fragment tail"), 185)
	tail := append([]byte(nil), fragment[20:]...)
	m.toEngine(fragment)
	if !bytes.Equal(fragment[20:], tail) || !bytes.Equal(fragment[12:16], engineLocal4) {
		t.Fatal("non-first fragment payload must not change")
	}
	checkIPv4(t, fragment)
}

func TestAddressMapRewritesIPv6TransportChecksums(t *testing.T) {
	m := testMap(t)
	for _, proto := range []byte{6, 17, 58} {
		packet := ipv6(proto, tunLocal6, remote6, []byte("v6 payload!"))
		m.toEngine(packet)
		if !bytes.Equal(packet[8:24], engineLocal6) {
			t.Fatalf("proto %d: IPv6 source not rewritten", proto)
		}
		checkIPv6(t, packet)
		reply := ipv6(proto, remote6, engineLocal6, []byte("v6 reply"))
		m.toTun(reply)
		if !bytes.Equal(reply[24:40], tunLocal6) {
			t.Fatalf("proto %d: IPv6 reply not restored", proto)
		}
		checkIPv6(t, reply)
	}
}

func TestAddressMapLeavesOtherTrafficUntouched(t *testing.T) {
	m := testMap(t)
	other := ipv4(6, []byte{192, 168, 1, 2}, remote4, []byte("x"), 0)
	original := append([]byte(nil), other...)
	m.toEngine(other)
	m.toTun(other)
	if !bytes.Equal(other, original) {
		t.Fatal("unrelated packet changed")
	}
	for _, short := range [][]byte{nil, {0x45}, make([]byte, 19), {0x60, 0, 0}} {
		m.toEngine(append([]byte(nil), short...))
		m.toTun(append([]byte(nil), short...))
	}
}

func TestParseAddressMapValidatesEncoding(t *testing.T) {
	if m, err := parseAddressMap(nil); err != nil || m != nil {
		t.Fatal("empty map must disable rewriting")
	}
	if m, err := parseAddressMap(record(MapLocal, tunLocal4, tunLocal4)); err != nil || m != nil {
		t.Fatal("identity pairs must disable rewriting")
	}
	for _, bad := range [][]byte{
		{MapLocal},
		{MapLocal, 5, 1, 2, 3, 4, 5, 1, 2, 3, 4, 5},
		{MapLocal, 4, 1, 2, 3, 4},
		{9, 4, 1, 2, 3, 4, 5, 6, 7, 8},
	} {
		if _, err := parseAddressMap(bad); err == nil {
			t.Fatalf("accepted %v", bad)
		}
	}
}

func TestPortAppliesAddressMapAndStillConsumesProbeReplies(t *testing.T) {
	real := newFakeTun(1)
	m := New(real)
	defer m.Close()
	port, err := m.Attach()
	if err != nil {
		t.Fatal(err)
	}
	if err := port.SetAddressMap(encodeMap(record(MapLocal, tunLocal4, engineLocal4))); err != nil {
		t.Fatal(err)
	}
	if err := port.Activate(); err != nil {
		t.Fatal(err)
	}
	read := readAsync(port, 1, 16)
	real.reads <- ipv4(6, tunLocal4, remote4, []byte("user"), 0)
	var got []byte
	select {
	case r := <-read:
		if r.err != nil || len(r.packets) != 1 {
			t.Fatalf("read %d %v", len(r.packets), r.err)
		}
		got = r.packets[0]
	case <-time.After(2 * time.Second):
		t.Fatal("no packet delivered")
	}
	if !bytes.Equal(got[12:16], engineLocal4) {
		t.Fatal("tun packet not rewritten for the engine")
	}
	checkIPv4(t, got)

	// A probe reply addressed to the engine's own address is still consumed.
	go func() { _ = port.ProbeIPv4(engineLocal4, time.Second) }()
	var probe []byte
	read = readAsync(port, 1, 16)
	select {
	case r := <-read:
		probe = r.packets[0]
	case <-time.After(2 * time.Second):
		t.Fatal("probe not queued")
	}
	if !bytes.Equal(probe[12:16], engineLocal4) {
		t.Fatal("probe source must stay the engine address")
	}
	before := len(real.writes())
	if n, err := port.Write([][]byte{append(make([]byte, 16), echoReply(probe)...)}, 16); err != nil || n != 1 {
		t.Fatalf("probe reply write %d %v", n, err)
	}
	if len(real.writes()) != before {
		t.Fatal("probe reply leaked to the tun")
	}

	reply := append(make([]byte, 16), ipv4(6, remote4, engineLocal4, []byte("reply"), 0)...)
	if _, err := port.Write([][]byte{reply}, 16); err != nil {
		t.Fatal(err)
	}
	writes := real.writes()
	written := writes[len(writes)-1]
	if !bytes.Equal(written[16:20], tunLocal4) {
		t.Fatal("engine reply not rewritten for the tun")
	}
	checkIPv4(t, written)
}
