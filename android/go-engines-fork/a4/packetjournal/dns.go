package packetjournal

import (
	"encoding/binary"
	"net/netip"
	"time"
)

type dnsAnswer struct {
	address netip.Addr
	target  string
	ttl     uint32
}

// dnsName follows only backward compression pointers and caps both the
// expanded name and pointer hops. end belongs to the original field.
func dnsName(msg []byte, offset int) (name string, end int, ok bool) {
	var text [253]byte
	used, jumps := 0, 0
	for offset < len(msg) {
		length := int(msg[offset])
		offset++
		if length == 0 {
			if end == 0 {
				end = offset
			}
			return string(text[:used]), end, true
		}
		if length >= 0xc0 {
			if offset >= len(msg) || jumps == 16 {
				break
			}
			target := (length&63)<<8 | int(msg[offset])
			if target < 12 || target >= offset-1 {
				break
			}
			if end == 0 {
				end = offset + 1
			}
			jumps++
			offset = target
			continue
		}
		if used != 0 {
			if used == len(text) {
				break
			}
			text[used] = '.'
			used++
		}
		if length > 63 || offset+length > len(msg) || used+length > len(text) {
			break
		}
		for _, c := range msg[offset : offset+length] {
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", 0, false
			}
			text[used] = c
			used++
		}
		offset += length
	}
	return "", 0, false
}

func readDNS(msg []byte, store func(netip.Addr, string, time.Duration)) {
	if len(msg) < 12 || msg[2]&0xfa != 0x80 || msg[3]&15 != 0 || binary.BigEndian.Uint16(msg[4:6]) != 1 {
		return
	}
	count := int(binary.BigEndian.Uint16(msg[6:8]))
	if count == 0 || count > 64 {
		return
	}
	query, offset, ok := dnsName(msg, 12)
	if !ok || query == "" || offset+4 > len(msg) || binary.BigEndian.Uint16(msg[offset+2:offset+4]) != 1 {
		return
	}
	offset += 4
	type namedAnswer struct {
		name string
		dnsAnswer
	}
	var answers [64]namedAnswer
	for i := 0; i < count; i++ {
		name, at, valid := dnsName(msg, offset)
		if !valid || at+10 > len(msg) {
			return
		}
		kind := binary.BigEndian.Uint16(msg[at : at+2])
		class := binary.BigEndian.Uint16(msg[at+2 : at+4])
		length := int(binary.BigEndian.Uint16(msg[at+8 : at+10]))
		offset = at + 10 + length
		if offset > len(msg) {
			return
		}
		if class != 1 {
			continue
		}
		answer := namedAnswer{name: name, dnsAnswer: dnsAnswer{ttl: binary.BigEndian.Uint32(msg[at+4 : at+8])}}
		rdata := msg[at+10 : offset]
		switch {
		case kind == 1 && length == 4:
			answer.address = netip.AddrFrom4([4]byte(rdata))
		case kind == 28 && length == 16:
			answer.address = netip.AddrFrom16([16]byte(rdata))
		case kind == 5:
			var end int
			answer.target, end, valid = dnsName(msg, at+10)
			if !valid || end != offset {
				return
			}
		}
		answers[i] = answer
	}
	name, ttl := query, uint32(300)
	for hop := 0; hop <= 16; hop++ {
		var next string
		for _, answer := range answers[:count] {
			if answer.name != name {
				continue
			}
			if answer.target != "" {
				if next != "" && next != answer.target {
					return
				}
				next, ttl = answer.target, min(ttl, answer.ttl)
			}
		}
		if next != "" {
			name = next
			continue
		}
		for _, answer := range answers[:count] {
			if answer.name == name && answer.address.IsValid() {
				store(answer.address, query, time.Duration(min(ttl, answer.ttl))*time.Second)
			}
		}
		return
	}
}
