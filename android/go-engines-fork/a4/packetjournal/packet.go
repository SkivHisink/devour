package packetjournal

import (
	"encoding/binary"
	"net/netip"
)

const (
	TCP        = 6
	UDP        = 17
	maxDNS     = 2048
	maxHeaders = 256
)

type Engine uint8

const (
	WireGuard Engine = 1
	AmneziaWG Engine = 2
	Xray      Engine = 3
	Hysteria2 Engine = 4
	OpenVPN   Engine = 5
)

type Tuple struct {
	Local, Remote netip.AddrPort
	Protocol      uint8
}

// Packet refers to borrowed storage, optionally split across gVisor views.
// A native observer may supply only a prefix of the original packet.
type Packet struct {
	First []byte
	Size  int
	Rest  [][]byte
}

func Bytes(p []byte) Packet { return Packet{First: p, Size: len(p)} }

func (p Packet) through(n int, scratch []byte) []byte {
	if n > p.Size {
		return nil
	}
	if n <= len(p.First) {
		return p.First[:n]
	}
	if len(p.Rest) == 0 || n > len(scratch) {
		return nil
	}
	filled := copy(scratch[:n], p.First)
	for _, data := range p.Rest {
		filled += copy(scratch[filled:n], data)
		if filled == n {
			return scratch[:n]
		}
	}
	return nil
}

type transport struct {
	tuple      Tuple
	start, end int
	syn        bool
	sequence   uint32
}

func parsePacket(p Packet) (transport, bool) {
	var result transport
	var scratch [maxHeaders]byte
	data := p.through(1, scratch[:])
	if data == nil {
		return result, false
	}
	var source, destination netip.Addr
	var offset, total int
	var protocol byte
	switch data[0] >> 4 {
	case 4:
		data = p.through(20, scratch[:])
		if data == nil {
			return result, false
		}
		offset = int(data[0]&15) * 4
		total = int(binary.BigEndian.Uint16(data[2:4]))
		if offset < 20 || offset > total || total > p.Size || binary.BigEndian.Uint16(data[6:8])&0x3fff != 0 {
			return result, false
		}
		protocol = data[9]
		source = netip.AddrFrom4([4]byte(data[12:16]))
		destination = netip.AddrFrom4([4]byte(data[16:20]))
	case 6:
		data = p.through(40, scratch[:])
		if data == nil {
			return result, false
		}
		offset = 40
		total = 40 + int(binary.BigEndian.Uint16(data[4:6]))
		if total > p.Size {
			return result, false
		}
		protocol = data[6]
		source = netip.AddrFrom16([16]byte(data[8:24]))
		destination = netip.AddrFrom16([16]byte(data[24:40]))
		for extensions := 0; protocol != TCP && protocol != UDP; extensions++ {
			if extensions == 8 || offset+2 > total || offset+2 > maxHeaders {
				return result, false
			}
			data = p.through(offset+2, scratch[:])
			if data == nil {
				return result, false
			}
			length := int(data[offset+1])
			switch protocol {
			case 0, 43, 60:
				length = (length + 1) * 8
			case 51:
				length = (length + 2) * 4
			default:
				return result, false // includes fragmented IP
			}
			protocol = data[offset]
			offset += length
		}
	default:
		return result, false
	}
	minimum := 8
	if protocol == TCP {
		minimum = 20
	} else if protocol != UDP {
		return result, false
	}
	if offset+minimum > total || offset+minimum > maxHeaders {
		return result, false
	}
	data = p.through(offset+minimum, scratch[:])
	if data == nil {
		return result, false
	}
	data = data[offset:]
	result.tuple = Tuple{netip.AddrPortFrom(source, binary.BigEndian.Uint16(data[:2])), netip.AddrPortFrom(destination, binary.BigEndian.Uint16(data[2:4])), protocol}
	if protocol == TCP {
		minimum = int(data[12]>>4) * 4
		if minimum < 20 || offset+minimum > total {
			return result, false
		}
		result.syn = data[13]&0x17 == 0x02
		result.sequence = binary.BigEndian.Uint32(data[4:8])
		if data[13]&0x02 != 0 {
			result.sequence++
		}
	} else {
		length := int(binary.BigEndian.Uint16(data[4:6]))
		if length < 8 || offset+length > total {
			return result, false
		}
		total = offset + length
	}
	result.start, result.end = offset+minimum, total
	return result, true
}
