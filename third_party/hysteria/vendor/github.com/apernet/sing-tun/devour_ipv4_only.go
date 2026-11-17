package tun

import (
	"encoding/binary"
	"net/netip"

	"github.com/apernet/sing-tun/internal/clashtcpip"
)

// devourIPv6Refusal runs before NAT or local TCP accept. Returning a reset for
// the initial SYN lets applications try an A record instead of seeing a local
// successful IPv6 connect followed by a remote proxy error. IPv6 capture routes
// and agent-owned firewall policy stay in place to prevent physical IPv6 egress.
func devourIPv6Refusal(packet []byte) []byte {
	if len(packet) < 40 || packet[0]>>4 != 6 {
		return nil
	}
	length := 40 + int(binary.BigEndian.Uint16(packet[4:6]))
	if length > len(packet) || length == 40 {
		return nil
	}
	packet = packet[:length]
	source, _ := netip.AddrFromSlice(packet[8:24])
	destination, _ := netip.AddrFromSlice(packet[24:40])
	if source.IsUnspecified() || source.IsMulticast() || destination.IsUnspecified() || destination.IsMulticast() {
		return nil
	}
	protocol, offset, initialFragment, activeRouting, ok := devourIPv6Transport(packet)
	if !ok {
		return nil
	}
	payload := packet[offset:]
	// An active routing header may name a final peer different from the base
	// destination. A first fragment also lacks the complete TCP sequence span.
	// Quote either in ICMP instead of forging an unmatched or incomplete reset.
	if protocol == byte(clashtcpip.TCP) && !activeRouting && !initialFragment {
		if len(payload) < 20 || payload[13]&byte(clashtcpip.TCPRst) != 0 {
			return nil
		}
		headerLength := int(payload[12]>>4) * 4
		if headerLength < 20 || headerLength > len(payload) {
			return nil
		}
		reply := devourIPv6ReplyHeader(source, destination, byte(clashtcpip.TCP), 20)
		tcp := clashtcpip.TCPPacket(reply[40:])
		tcp.SetSourcePort(binary.BigEndian.Uint16(payload[2:4]))
		tcp.SetDestinationPort(binary.BigEndian.Uint16(payload[:2]))
		tcp[12], tcp[13] = 0x50, byte(clashtcpip.TCPRst)
		if payload[13]&byte(clashtcpip.TCPAck) != 0 {
			binary.BigEndian.PutUint32(tcp[4:8], binary.BigEndian.Uint32(payload[8:12]))
		} else {
			ack := binary.BigEndian.Uint32(payload[4:8]) + uint32(len(payload)-headerLength)
			if payload[13]&byte(clashtcpip.TCPSyn) != 0 {
				ack++
			}
			if payload[13]&byte(clashtcpip.TCPFin) != 0 {
				ack++
			}
			tcp[13] |= byte(clashtcpip.TCPAck)
			binary.BigEndian.PutUint32(tcp[8:12], ack)
		}
		tcp.ResetChecksum(clashtcpip.IPv6Packet(reply).PseudoSum())
		return reply
	}
	// Do not generate an ICMP error in response to another ICMP error, even
	// behind extension headers. Also ignore short/malformed upper-layer headers.
	if protocol == byte(clashtcpip.ICMPv6) && (len(payload) < 8 || payload[0] < 128) {
		return nil
	}
	if protocol == byte(clashtcpip.UDP) &&
		(len(payload) < 8 || int(binary.BigEndian.Uint16(payload[4:6])) < 8 ||
			(!initialFragment && int(binary.BigEndian.Uint16(payload[4:6])) > len(payload))) {
		return nil
	}
	// IPv6 minimum MTU is 1280. The outer IPv6 and ICMPv6 headers use 48
	// bytes, leaving at most 1232 bytes of the invoking packet to quote.
	quoteLength := len(packet)
	if quoteLength > 1232 {
		quoteLength = 1232
	}
	reply := devourIPv6ReplyHeader(source, destination, byte(clashtcpip.ICMPv6), 8+quoteLength)
	icmp := clashtcpip.ICMPv6Packet(reply[40:])
	icmp.SetType(clashtcpip.ICMPv6DstUnreachable)
	icmp.SetCode(clashtcpip.ICMPv6Prohibited)
	copy(icmp[8:], packet[:quoteLength])
	icmp.ResetChecksum(clashtcpip.IPv6Packet(reply).PseudoSum())
	return reply
}

func devourIPv6ReplyHeader(source, destination netip.Addr, protocol byte, payloadLength int) []byte {
	reply := make([]byte, 40+payloadLength)
	reply[0], reply[6], reply[7] = 0x60, protocol, 64
	ip := clashtcpip.IPv6Packet(reply)
	ip.SetPayloadLength(uint16(payloadLength))
	ip.SetSourceIP(destination)
	ip.SetDestinationIP(source)
	return reply
}

// Parse a bounded extension chain so an ICMPv6 error or a non-initial fragment
// cannot cause a response loop. Unparseable packets are dropped.
func devourIPv6Transport(packet []byte) (protocol byte, offset int, initialFragment bool, activeRouting bool, ok bool) {
	protocol, offset = packet[6], 40
	fragmentSeen := false
	for extensions := 0; extensions < 8; extensions++ {
		switch protocol {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if offset+2 > len(packet) {
				return 0, 0, false, false, false
			}
			length := (int(packet[offset+1]) + 1) * 8
			if offset+length > len(packet) {
				return 0, 0, false, false, false
			}
			if protocol == 43 && packet[offset+3] != 0 {
				activeRouting = true
			}
			protocol, offset = packet[offset], offset+length
		case 44: // fragment
			if fragmentSeen || offset+8 > len(packet) || binary.BigEndian.Uint16(packet[offset+2:offset+4])&0xfff8 != 0 {
				return 0, 0, false, false, false
			}
			fragmentSeen = true
			initialFragment = packet[offset+3]&1 != 0
			protocol, offset = packet[offset], offset+8
		case 51: // authentication header
			if offset+2 > len(packet) {
				return 0, 0, false, false, false
			}
			length := (int(packet[offset+1]) + 2) * 4
			if length < 12 || offset+length > len(packet) {
				return 0, 0, false, false, false
			}
			protocol, offset = packet[offset], offset+length
		case 59: // no next header
			return 0, 0, false, false, false
		default:
			return protocol, offset, initialFragment, activeRouting, offset < len(packet)
		}
	}
	return 0, 0, false, false, false
}
