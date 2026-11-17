package tun

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"

	"github.com/apernet/sing-tun/internal/clashtcpip"
	"github.com/sagernet/sing/common/buf"
)

type devourPacketSink struct{ packets [][]byte }

func (*devourPacketSink) Read([]byte) (int, error)  { return 0, io.EOF }
func (*devourPacketSink) Write([]byte) (int, error) { panic("use vectorised platform framing") }
func (*devourPacketSink) Close() error              { return nil }
func (s *devourPacketSink) WriteVectorised(buffers []*buf.Buffer) error {
	defer buf.ReleaseMulti(buffers)
	var packet []byte
	for _, b := range buffers {
		packet = append(packet, b.Bytes()...)
	}
	s.packets = append(s.packets, packet)
	return nil
}

func devourTestSystem(t *testing.T) (*System, *devourPacketSink) {
	t.Helper()
	sink := &devourPacketSink{}
	options := StackOptions{
		Context: context.Background(), Tun: sink,
		DevourIPv4Only: true,
		TunOptions: Options{MTU: 1500,
			Inet4Address: []netip.Prefix{netip.MustParsePrefix("100.100.100.101/30")},
			Inet6Address: []netip.Prefix{netip.MustParsePrefix("2001::ffff:ffff:ffff:fff1/126")}},
	}
	stack, err := NewSystem(options)
	if err != nil {
		t.Fatal(err)
	}
	system := stack.(*System)
	system.tcpNat = &TCPNat{addrMap: make(map[netip.AddrPort]uint16), portMap: make(map[uint16]*TCPSession)}
	system.tcpPort6 = 23456
	return system, sink
}

func devourTestIPv6TCP(flags byte) []byte {
	packet := make([]byte, 60)
	packet[0], packet[6], packet[7] = 0x60, byte(clashtcpip.TCP), 64
	ip := clashtcpip.IPv6Packet(packet)
	ip.SetPayloadLength(20)
	ip.SetSourceIP(netip.MustParseAddr("2001:db8::123"))
	ip.SetDestinationIP(netip.MustParseAddr("2606:4700:4408::ac40:9bd1"))
	tcp := clashtcpip.TCPPacket(packet[40:])
	tcp.SetSourcePort(54321)
	tcp.SetDestinationPort(443)
	binary.BigEndian.PutUint32(tcp[4:], 0x01020304)
	tcp[12], tcp[13] = 0x50, flags
	tcp.ResetChecksum(ip.PseudoSum())
	return packet
}

func TestDevourIPv4OnlyRejectsIPv6BeforeTCPAccept(t *testing.T) {
	system, sink := devourTestSystem(t)
	if system.processPacket(devourTestIPv6TCP(byte(clashtcpip.TCPSyn))) {
		t.Fatal("IPv6 SYN was accepted into the local TCP forwarder instead of being refused before NAT")
	}
	if len(system.tcpNat.addrMap) != 0 {
		t.Fatal("IPv6 refusal allocated a TCP forwarder session")
	}
	if len(sink.packets) != 1 {
		t.Fatalf("want one immediate refusal, got %d packets", len(sink.packets))
	}
	reply := clashtcpip.IPv6Packet(sink.packets[0])
	tcp := clashtcpip.TCPPacket(reply.Payload())
	if len(reply) != 60 || tcp.Flags() != clashtcpip.TCPRst|clashtcpip.TCPAck ||
		binary.BigEndian.Uint32(tcp[8:]) != 0x01020305 {
		t.Fatalf("invalid pre-accept TCP reset: %x", []byte(reply))
	}
	assertDevourReply(t, devourTestIPv6TCP(byte(clashtcpip.TCPSyn)), reply)
	if tcp.SourcePort() != 443 || tcp.DestinationPort() != 54321 || binary.BigEndian.Uint32(tcp[4:8]) != 0 {
		t.Fatal("TCP reset did not reverse the tuple or used a nonzero sequence")
	}
}

func assertDevourReply(t *testing.T, original []byte, reply clashtcpip.IPv6Packet) {
	t.Helper()
	if !reply.Valid() || len(reply) != 40+int(reply.PayloadLength()) || reply.HopLimit() != 64 {
		t.Fatalf("invalid refusal IPv6 frame: %x", []byte(reply))
	}
	originalIP := clashtcpip.IPv6Packet(original)
	if reply.SourceIP() != originalIP.DestinationIP() || reply.DestinationIP() != originalIP.SourceIP() {
		t.Fatal("refusal did not reverse IPv6 addresses")
	}
	if sum := clashtcpip.Checksum(reply.PseudoSum(), reply.Payload()); sum != [2]byte{0, 0} {
		t.Fatalf("invalid refusal pseudo-header checksum: %x", sum)
	}
}

func TestDevourIPv4OnlyTCPResetSequenceAndNoLoop(t *testing.T) {
	t.Run("ACK", func(t *testing.T) {
		system, sink := devourTestSystem(t)
		packet := devourTestIPv6TCP(byte(clashtcpip.TCPAck))
		binary.BigEndian.PutUint32(packet[48:52], 0xfefdfcfb)
		if system.processPacket(packet) || len(sink.packets) != 1 {
			t.Fatal("ACK did not receive an immediate reset")
		}
		reply := clashtcpip.IPv6Packet(sink.packets[0])
		tcp := clashtcpip.TCPPacket(reply.Payload())
		if tcp.Flags() != clashtcpip.TCPRst || binary.BigEndian.Uint32(tcp[4:8]) != 0xfefdfcfb || binary.BigEndian.Uint32(tcp[8:12]) != 0 {
			t.Fatal("ACK reset sequence/flags are invalid")
		}
		assertDevourReply(t, packet, reply)
	})
	t.Run("SYN FIN payload and wrap", func(t *testing.T) {
		system, sink := devourTestSystem(t)
		packet := append(devourTestIPv6TCP(byte(clashtcpip.TCPSyn|clashtcpip.TCPFin)), 1, 2, 3)
		binary.BigEndian.PutUint16(packet[4:6], 23)
		binary.BigEndian.PutUint32(packet[44:48], 0xfffffffe)
		if system.processPacket(packet) || len(sink.packets) != 1 {
			t.Fatal("segment did not receive an immediate reset")
		}
		reply := clashtcpip.IPv6Packet(sink.packets[0])
		if binary.BigEndian.Uint32(reply[48:52]) != 3 {
			t.Fatal("reset ACK did not count payload/SYN/FIN with sequence wrap")
		}
		assertDevourReply(t, packet, reply)
	})
	t.Run("RST", func(t *testing.T) {
		system, sink := devourTestSystem(t)
		if system.processPacket(devourTestIPv6TCP(byte(clashtcpip.TCPRst))) || len(sink.packets) != 0 {
			t.Fatal("incoming reset caused a reset loop")
		}
	})
}

func devourTestIPv6UDP(payloadLength int) []byte {
	packet := make([]byte, 48+payloadLength)
	copy(packet, devourTestIPv6TCP(0)[:40])
	packet[6] = byte(clashtcpip.UDP)
	binary.BigEndian.PutUint16(packet[4:6], uint16(8+payloadLength))
	binary.BigEndian.PutUint16(packet[40:42], 54321)
	binary.BigEndian.PutUint16(packet[42:44], 443)
	binary.BigEndian.PutUint16(packet[44:46], uint16(8+payloadLength))
	for i := 48; i < len(packet); i++ {
		packet[i] = byte(i)
	}
	return packet
}

func TestDevourIPv4OnlyUDPAndUnknownProtocolFailFast(t *testing.T) {
	for _, test := range []struct {
		name     string
		size     int
		protocol byte
	}{
		{"QUIC or non-sniffable UDP", 1200, byte(clashtcpip.UDP)},
		{"large UDP bounded quote", 3000, byte(clashtcpip.UDP)},
		{"unknown transport", 32, 253},
		{"encrypted transport", 32, 50},
	} {
		t.Run(test.name, func(t *testing.T) {
			system, sink := devourTestSystem(t)
			packet := devourTestIPv6UDP(test.size)
			packet[6] = test.protocol
			if system.processPacket(packet) || len(sink.packets) != 1 {
				t.Fatal("non-sniffable IPv6 packet did not receive immediate unreachable")
			}
			reply := clashtcpip.IPv6Packet(sink.packets[0])
			icmp := clashtcpip.ICMPv6Packet(reply.Payload())
			if reply.Protocol() != clashtcpip.ICMPv6 || icmp.Type() != clashtcpip.ICMPv6DstUnreachable || icmp.Code() != clashtcpip.ICMPv6Prohibited || len(reply) > 1280 {
				t.Fatal("invalid or oversized ICMPv6 refusal")
			}
			quoteLength := len(packet)
			if quoteLength > 1232 {
				quoteLength = 1232
			}
			if !bytes.Equal(icmp[8:], packet[:quoteLength]) {
				t.Fatal("unreachable did not quote the invoking packet")
			}
			assertDevourReply(t, packet, reply)
		})
	}
}

func TestDevourIPv4OnlyDropsMalformedAndAvoidsErrorLoops(t *testing.T) {
	syn := devourTestIPv6TCP(byte(clashtcpip.TCPSyn))
	mutate := func(fn func([]byte)) []byte { p := append([]byte(nil), syn...); fn(p); return p }
	for name, packet := range map[string][]byte{
		"empty":                 nil,
		"short IPv6":            {0x60},
		"truncated payload":     syn[:59],
		"short TCP header":      mutate(func(p []byte) { binary.BigEndian.PutUint16(p[4:6], 19) }),
		"invalid TCP offset":    mutate(func(p []byte) { p[52] = 0x40 }),
		"truncated TCP options": mutate(func(p []byte) { p[52] = 0xf0 }),
		"unspecified source": mutate(func(p []byte) {
			for i := 8; i < 24; i++ {
				p[i] = 0
			}
		}),
		"multicast source":            mutate(func(p []byte) { p[8] = 0xff }),
		"multicast destination":       mutate(func(p []byte) { p[24] = 0xff }),
		"ICMP error":                  mutate(func(p []byte) { p[6] = 58; p[40] = 1 }),
		"ICMP error behind extension": mutate(func(p []byte) { p[6] = 0; p[40] = 58; p[41] = 0; p[48] = 1 }),
		"noninitial fragment":         mutate(func(p []byte) { p[6] = 44; p[40] = 6; p[42] = 0; p[43] = 8 }),
		"truncated extension":         mutate(func(p []byte) { p[6] = 60; p[41] = 255 }),
		"no next header":              mutate(func(p []byte) { p[6] = 59 }),
		"invalid UDP length":          mutate(func(p []byte) { p[6] = 17; p[44] = 0; p[45] = 1 }),
	} {
		t.Run(name, func(t *testing.T) {
			system, sink := devourTestSystem(t)
			if system.processPacket(packet) || len(sink.packets) != 0 || len(system.tcpNat.addrMap) != 0 {
				t.Fatal("invalid/error IPv6 reached the forwarder or caused a response loop")
			}
		})
	}
}

func TestDevourIPv4OnlyExtensionTCPReset(t *testing.T) {
	packet := devourTestIPv6TCP(byte(clashtcpip.TCPSyn))
	packet = append(packet[:40:40], append([]byte{6, 0, 0, 0, 0, 0, 0, 0}, packet[40:]...)...)
	packet[6] = 60
	binary.BigEndian.PutUint16(packet[4:6], 28)
	system, sink := devourTestSystem(t)
	if system.processPacket(packet) || len(sink.packets) != 1 {
		t.Fatal("TCP behind a valid extension did not receive a reset")
	}
	assertDevourReply(t, packet, clashtcpip.IPv6Packet(sink.packets[0]))
}

func TestDevourIPv4OnlyInitialFragmentUDPFailFast(t *testing.T) {
	packet := devourTestIPv6UDP(24)
	packet = append(packet[:40:40], append([]byte{17, 0, 0, 1, 0x12, 0x34, 0x56, 0x78}, packet[40:]...)...)
	packet[6] = 44
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
	// The first fragment carries the UDP header and only the start of a larger
	// datagram. UDP length describes the reassembled datagram, not this fragment.
	binary.BigEndian.PutUint16(packet[52:54], 1200)
	system, sink := devourTestSystem(t)
	if system.processPacket(packet) || len(sink.packets) != 1 {
		t.Fatal("valid initial UDP fragment was silently dropped instead of receiving immediate unreachable")
	}
	reply := clashtcpip.IPv6Packet(sink.packets[0])
	assertDevourReply(t, packet, reply)
	if reply.Protocol() != clashtcpip.ICMPv6 || !bytes.Equal(reply[48:], packet) {
		t.Fatal("initial UDP fragment refusal did not quote the invoking packet")
	}
	for _, test := range []struct {
		name         string
		fragmentBits byte
	}{
		{"atomic fragment still validates datagram length", 0},
		{"noninitial fragment has no error response", 9},
	} {
		t.Run(test.name, func(t *testing.T) {
			invalid := append([]byte(nil), packet...)
			invalid[43] = test.fragmentBits
			system, sink := devourTestSystem(t)
			if system.processPacket(invalid) || len(sink.packets) != 0 {
				t.Fatal("atomic/trailing fragment bypassed UDP length/error-loop validation")
			}
		})
	}
	t.Run("unfragmented truncation still rejected", func(t *testing.T) {
		invalid := append(append([]byte(nil), packet[:40]...), packet[48:]...)
		invalid[6] = 17
		binary.BigEndian.PutUint16(invalid[4:6], uint16(len(invalid)-40))
		system, sink := devourTestSystem(t)
		if system.processPacket(invalid) || len(sink.packets) != 0 {
			t.Fatal("unfragmented truncated UDP bypassed validation")
		}
	})
}

func TestDevourIPv4OnlyActiveRoutingHeaderUsesICMPQuote(t *testing.T) {
	packet := devourTestIPv6TCP(byte(clashtcpip.TCPSyn))
	routing := make([]byte, 24)
	routing[0], routing[1], routing[2], routing[3] = 6, 2, 4, 1
	copy(routing[8:], netip.MustParseAddr("2001:db8::f").AsSlice())
	packet = append(packet[:40:40], append(routing, packet[40:]...)...)
	packet[6] = 43
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
	system, sink := devourTestSystem(t)
	if system.processPacket(packet) || len(sink.packets) != 1 {
		t.Fatal("valid active routing header did not receive an immediate refusal")
	}
	reply := clashtcpip.IPv6Packet(sink.packets[0])
	assertDevourReply(t, packet, reply)
	if reply.Protocol() != clashtcpip.ICMPv6 || !bytes.Equal(reply[48:], packet) {
		t.Fatal("active route was reset from the wrong peer instead of quoted in ICMP")
	}
}

func TestDevourIPv4OnlyInitialFragmentTCPUsesICMPQuote(t *testing.T) {
	packet := append(devourTestIPv6TCP(byte(clashtcpip.TCPSyn)), make([]byte, 12)...)
	packet = append(packet[:40:40], append([]byte{6, 0, 0, 1, 0x12, 0x34, 0x56, 0x78}, packet[40:]...)...)
	packet[6] = 44
	binary.BigEndian.PutUint16(packet[4:6], uint16(len(packet)-40))
	system, sink := devourTestSystem(t)
	if system.processPacket(packet) || len(sink.packets) != 1 {
		t.Fatal("initial TCP fragment did not receive an immediate refusal")
	}
	reply := clashtcpip.IPv6Packet(sink.packets[0])
	assertDevourReply(t, packet, reply)
	if reply.Protocol() != clashtcpip.ICMPv6 || !bytes.Equal(reply[48:], packet) {
		t.Fatal("initial TCP fragment was reset with an incomplete sequence span instead of quoted in ICMP")
	}
}

func TestDevourIPv4OnlyKeepsIPv4AndOptOut(t *testing.T) {
	t.Run("IPv4 unchanged", func(t *testing.T) {
		system, sink := devourTestSystem(t)
		packet := make([]byte, 40)
		packet[0], packet[9], packet[32], packet[33] = 0x45, 6, 0x50, byte(clashtcpip.TCPSyn)
		binary.BigEndian.PutUint16(packet[2:4], 40)
		copy(packet[12:16], []byte{100, 100, 100, 102})
		copy(packet[16:20], []byte{203, 0, 113, 9})
		binary.BigEndian.PutUint16(packet[20:22], 54321)
		binary.BigEndian.PutUint16(packet[22:24], 443)
		if !system.processPacket(packet) || len(sink.packets) != 0 || len(system.tcpNat.addrMap) != 1 {
			t.Fatal("IPv4 no longer follows the ordinary NAT path")
		}
	})
	t.Run("manual engine opt out", func(t *testing.T) {
		system, sink := devourTestSystem(t)
		system.devourIPv4Only = false
		if !system.processPacket(devourTestIPv6TCP(byte(clashtcpip.TCPSyn))) || len(sink.packets) != 0 || len(system.tcpNat.addrMap) != 1 {
			t.Fatal("manual engine opt-out no longer follows the ordinary NAT path")
		}
	})
	t.Run("standalone default", func(t *testing.T) {
		options := StackOptions{TunOptions: Options{Inet4Address: []netip.Prefix{netip.MustParsePrefix("100.100.100.101/30")}}}
		stack, err := NewSystem(options)
		if err != nil || stack.(*System).devourIPv4Only {
			t.Fatal("standalone engine silently opted into the managed IPv4-only policy")
		}
	})
}
