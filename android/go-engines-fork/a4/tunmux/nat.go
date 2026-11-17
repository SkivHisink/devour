package tunmux

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// Every entry assigns the device its own tunnel address and DNS servers, but
// the tun keeps the addresses of the entry it was established for. A Port of
// another entry therefore rewrites them statelessly: on the way to its engine
// the tun address becomes the engine's own one and the tun DNS servers become
// the engine's DNS servers; replies get the reverse. Checksums are updated
// incrementally (RFC 1624), so fragments and payloads are never re-read.

// Address map record roles, as encoded by the Java service.
const (
	MapLocal  = 1 // this device's tunnel address: tun source <-> engine source
	MapRemote = 2 // a DNS server: tun destination <-> engine destination
)

var errBadAddressMap = errors.New("tunmux: invalid address map")

type addressPair struct {
	tun, engine []byte
}

type addressMap struct {
	local, remote []addressPair
}

// SetAddressMap installs the rewrite for this Port before it carries traffic.
// The encoding is a sequence of records: role (1 byte), address length (4 or
// 16), the tun address, then the engine address. An empty map disables it.
func (p *Port) SetAddressMap(encoded []byte) error {
	parsed, err := parseAddressMap(encoded)
	if err != nil {
		return err
	}
	p.addressMap.Store(parsed)
	return nil
}

func parseAddressMap(encoded []byte) (*addressMap, error) {
	m := &addressMap{}
	for len(encoded) > 0 {
		if len(encoded) < 2 {
			return nil, errBadAddressMap
		}
		role, size := encoded[0], int(encoded[1])
		if (size != 4 && size != 16) || len(encoded) < 2+2*size {
			return nil, errBadAddressMap
		}
		pair := addressPair{
			tun:    append([]byte(nil), encoded[2:2+size]...),
			engine: append([]byte(nil), encoded[2+size:2+2*size]...),
		}
		encoded = encoded[2+2*size:]
		if bytes.Equal(pair.tun, pair.engine) {
			continue
		}
		switch role {
		case MapLocal:
			m.local = append(m.local, pair)
		case MapRemote:
			m.remote = append(m.remote, pair)
		default:
			return nil, errBadAddressMap
		}
	}
	if len(m.local) == 0 && len(m.remote) == 0 {
		return nil, nil
	}
	return m, nil
}

// toEngine rewrites a packet read from the tun for this Port's engine.
func (m *addressMap) toEngine(packet []byte) {
	m.rewrite(packet, m.local, true, true)
	m.rewrite(packet, m.remote, false, true)
}

// toTun rewrites a packet decrypted by this Port's engine for the tun.
func (m *addressMap) toTun(packet []byte) {
	m.rewrite(packet, m.local, false, false)
	m.rewrite(packet, m.remote, true, false)
}

// rewrite replaces the source (source=true) or destination address of packet
// when it equals one side of a pair; toEngine selects the direction.
func (m *addressMap) rewrite(packet []byte, pairs []addressPair, source, toEngine bool) {
	if len(pairs) == 0 || len(packet) < 1 {
		return
	}
	var field []byte
	var ipChecksum, l4Checksum int
	udp := false
	switch packet[0] >> 4 {
	case 4:
		if len(packet) < 20 {
			return
		}
		ihl := int(packet[0]&15) * 4
		if ihl < 20 || ihl > len(packet) {
			return
		}
		if source {
			field = packet[12:16]
		} else {
			field = packet[16:20]
		}
		ipChecksum = 10
		l4Checksum = -1
		// Only the first fragment carries the transport checksum.
		if binary.BigEndian.Uint16(packet[6:8])&0x1fff == 0 {
			switch packet[9] {
			case 6:
				l4Checksum = ihl + 16
			case 17:
				l4Checksum, udp = ihl+6, true
			}
		}
	case 6:
		if len(packet) < 40 {
			return
		}
		if source {
			field = packet[8:24]
		} else {
			field = packet[24:40]
		}
		ipChecksum = -1
		l4Checksum = -1
		switch packet[6] {
		case 6:
			l4Checksum = 40 + 16
		case 17:
			l4Checksum, udp = 40+6, true
		case 58:
			l4Checksum = 40 + 2
		}
	default:
		return
	}
	for _, pair := range pairs {
		from, to := pair.tun, pair.engine
		if !toEngine {
			from, to = pair.engine, pair.tun
		}
		if len(from) != len(field) || !bytes.Equal(field, from) {
			continue
		}
		old := append([]byte(nil), field...)
		copy(field, to)
		if ipChecksum >= 0 {
			adjustChecksum(packet[ipChecksum:ipChecksum+2], old, to)
		}
		if l4Checksum >= 0 && l4Checksum+2 <= len(packet) {
			sum := packet[l4Checksum : l4Checksum+2]
			// An IPv4 UDP checksum of zero means "none" and stays absent.
			if udp && packet[0]>>4 == 4 && sum[0] == 0 && sum[1] == 0 {
				return
			}
			adjustChecksum(sum, old, to)
			if udp && sum[0] == 0 && sum[1] == 0 {
				sum[0], sum[1] = 0xff, 0xff
			}
		}
		return
	}
}

// adjustChecksum applies RFC 1624 eqn. 3 for every 16-bit word of old -> new.
func adjustChecksum(field, old, new []byte) {
	sum := uint32(^binary.BigEndian.Uint16(field))
	for i := 0; i+1 < len(old); i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(old[i:]))
		sum += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(field, ^uint16(sum))
}

