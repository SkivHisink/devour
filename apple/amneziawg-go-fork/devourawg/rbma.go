/* SPDX-License-Identifier: MIT */

// Package devourawg parses the mutable RBMA0001 handoff used by the combined
// Apple packet-engine archive. It never constructs a text/UAPI configuration.
package devourawg

import (
	"encoding/binary"
	"net/netip"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

const (
	rbmaHeaderSize       = 64
	rbmaMaximumSize      = rbmaHeaderSize + rbmhMaximumSize
	rbmhHeaderSize       = 138
	rbmhMaximumSize      = 926
	rbmhPrefixSize       = 18
	rbmhAddressSize      = 17
	rbmhPresharedKeyFlag = 1
)

var rbmaMagic = [8]byte{'R', 'B', 'M', 'A', '0', '0', '0', '1'}
var rbmhMagic = [8]byte{'R', 'B', 'M', 'H', '0', '0', '0', '1'}

// Decoded owns the fixed-size key values and allowed-prefix slice copied from
// one validated RBMA0001 payload. Wipe must run after device configuration.
type Decoded struct {
	ListenPort uint16
	Config     device.DevourBinaryConfig
}

// Parse validates the complete AWG envelope and nested WireGuard metadata.
func Parse(payload []byte) (Decoded, bool) {
	var decoded Decoded
	if len(payload) < rbmaHeaderSize || len(payload) > rbmaMaximumSize ||
		!equalMagic(payload, rbmaMagic) ||
		int(readU16(payload, 8)) != len(payload) ||
		!allZero(payload[60:64]) {
		return decoded, false
	}
	nestedSize := int(readU16(payload, 10))
	if nestedSize < rbmhHeaderSize || nestedSize > rbmhMaximumSize ||
		rbmaHeaderSize+nestedSize != len(payload) {
		return decoded, false
	}
	obfuscation := device.DevourAmneziaObfuscation{
		Version:               readU32(payload, 12),
		JunkPacketCount:       readU32(payload, 16),
		JunkPacketMinimumSize: readU32(payload, 20),
		JunkPacketMaximumSize: readU32(payload, 24),
		InitiationPadding:     readU32(payload, 28),
		ResponsePadding:       readU32(payload, 32),
		CookiePadding:         readU32(payload, 36),
		DataPadding:           readU32(payload, 40),
		MessageHeaders: [4]uint32{
			readU32(payload, 44), readU32(payload, 48),
			readU32(payload, 52), readU32(payload, 56),
		},
	}
	if !validObfuscation(obfuscation) {
		return decoded, false
	}
	decoded, ok := parseNestedWireGuard(payload[rbmaHeaderSize:])
	if !ok {
		decoded.Wipe()
		return Decoded{}, false
	}
	decoded.Config.Obfuscation = obfuscation
	return decoded, true
}

func parseNestedWireGuard(payload []byte) (Decoded, bool) {
	var decoded Decoded
	if len(payload) < rbmhHeaderSize || len(payload) > rbmhMaximumSize ||
		!equalMagic(payload, rbmhMagic) ||
		int(readU16(payload, 8)) != len(payload) {
		return decoded, false
	}
	version, flags := payload[10], payload[11]
	addressCount := int(payload[20])
	dnsCount := int(payload[21])
	allowedCount := int(payload[22])
	if (version != 1 && version != 2) ||
		flags & ^byte(rbmhPresharedKeyFlag) != 0 ||
		payload[24] != 0 || payload[25] != 0 ||
		addressCount < 1 || addressCount > 8 ||
		dnsCount < 1 || dnsCount > 4 ||
		allowedCount < 1 || allowedCount > 32 ||
		len(payload) != rbmhHeaderSize+addressCount*rbmhPrefixSize+
			dnsCount*rbmhAddressSize+allowedCount*rbmhPrefixSize {
		return decoded, false
	}

	copy(decoded.Config.PrivateKey[:], payload[26:58])
	copy(decoded.Config.PeerPublicKey[:], payload[58:90])
	copy(decoded.Config.PresharedKey[:], payload[90:122])
	decoded.Config.HasPresharedKey = flags&rbmhPresharedKeyFlag != 0
	if allZero(decoded.Config.PrivateKey[:]) ||
		allZero(decoded.Config.PeerPublicKey[:]) ||
		(decoded.Config.HasPresharedKey ==
			allZero(decoded.Config.PresharedKey[:])) {
		decoded.Wipe()
		return Decoded{}, false
	}

	decoded.ListenPort = readU16(payload, 12)
	mtu := readU16(payload, 14)
	endpointPort := readU16(payload, 16)
	decoded.Config.PersistentKeepalive = readU16(payload, 18)
	endpoint, ok := readAddress(payload[23], payload[122:138])
	if !ok || mtu < 1280 || mtu > 9000 || endpointPort == 0 ||
		!validEndpointAddress(endpoint) {
		decoded.Wipe()
		return Decoded{}, false
	}
	decoded.Config.Endpoint = netip.AddrPortFrom(endpoint, endpointPort)

	offset := rbmhHeaderSize
	interfaceAddresses := make([]netip.Prefix, 0, addressCount)
	for index := 0; index < addressCount; index++ {
		prefix, next, valid := readPrefix(payload, offset)
		if !valid || !validUnicastAddress(prefix.Addr()) ||
			containsPrefix(interfaceAddresses, prefix) {
			decoded.Wipe()
			return Decoded{}, false
		}
		interfaceAddresses = append(interfaceAddresses, prefix)
		offset = next
	}
	dnsServers := make([]netip.Addr, 0, dnsCount)
	for index := 0; index < dnsCount; index++ {
		address, valid := readAddress(
			payload[offset], payload[offset+1:offset+rbmhAddressSize])
		if !valid || !validUnicastAddress(address) ||
			containsAddress(dnsServers, address) {
			decoded.Wipe()
			return Decoded{}, false
		}
		dnsServers = append(dnsServers, address)
		offset += rbmhAddressSize
	}

	decoded.Config.AllowedPrefixes = make([]netip.Prefix, 0, allowedCount)
	var ipv4Default, ipv6Default bool
	for index := 0; index < allowedCount; index++ {
		prefix, next, valid := readPrefix(payload, offset)
		if !valid || prefix != prefix.Masked() ||
			!validAllowedPrefix(prefix) ||
			containsPrefix(decoded.Config.AllowedPrefixes, prefix) {
			decoded.Wipe()
			return Decoded{}, false
		}
		if prefix.Bits() == 0 {
			ipv4Default = ipv4Default || prefix.Addr().Is4()
			ipv6Default = ipv6Default || prefix.Addr().Is6()
		}
		decoded.Config.AllowedPrefixes = append(
			decoded.Config.AllowedPrefixes, prefix)
		offset = next
	}
	if offset != len(payload) || !ipv4Default || !ipv6Default {
		decoded.Wipe()
		return Decoded{}, false
	}
	return decoded, true
}

func validObfuscation(config device.DevourAmneziaObfuscation) bool {
	if (config.Version != 1 && config.Version != 2) ||
		config.JunkPacketCount > 128 ||
		config.JunkPacketMinimumSize > 1280 ||
		config.JunkPacketMaximumSize > 1280 ||
		config.JunkPacketMinimumSize > config.JunkPacketMaximumSize ||
		config.InitiationPadding > 1132 || config.ResponsePadding > 1188 ||
		config.CookiePadding > 1216 || config.DataPadding > 1280 ||
		(config.Version == 1 &&
			(config.CookiePadding != 0 || config.DataPadding != 0)) {
		return false
	}
	for left, header := range config.MessageHeaders {
		if header == 0 {
			return false
		}
		for right := left + 1; right < len(config.MessageHeaders); right++ {
			if header == config.MessageHeaders[right] {
				return false
			}
		}
	}
	return true
}

// Wipe clears key arrays and releases the owned prefix slice.
func (decoded *Decoded) Wipe() {
	for index := range decoded.Config.PrivateKey {
		decoded.Config.PrivateKey[index] = 0
	}
	for index := range decoded.Config.PeerPublicKey {
		decoded.Config.PeerPublicKey[index] = 0
	}
	for index := range decoded.Config.PresharedKey {
		decoded.Config.PresharedKey[index] = 0
	}
	decoded.Config.AllowedPrefixes = nil
}

func equalMagic(payload []byte, magic [8]byte) bool {
	var aggregate byte
	for index, expected := range magic {
		aggregate |= payload[index] ^ expected
	}
	return aggregate == 0
}

func readU16(payload []byte, offset int) uint16 {
	return binary.LittleEndian.Uint16(payload[offset : offset+2])
}

func readU32(payload []byte, offset int) uint32 {
	return binary.LittleEndian.Uint32(payload[offset : offset+4])
}

func readAddress(family byte, storage []byte) (netip.Addr, bool) {
	if len(storage) != 16 {
		return netip.Addr{}, false
	}
	if family == 4 {
		if !allZero(storage[4:]) {
			return netip.Addr{}, false
		}
		var address [4]byte
		copy(address[:], storage[:4])
		return netip.AddrFrom4(address), true
	}
	if family == 6 {
		var address [16]byte
		copy(address[:], storage)
		return netip.AddrFrom16(address), true
	}
	return netip.Addr{}, false
}

func readPrefix(payload []byte, offset int) (netip.Prefix, int, bool) {
	if offset < 0 || len(payload)-offset < rbmhPrefixSize {
		return netip.Prefix{}, offset, false
	}
	address, ok := readAddress(
		payload[offset], payload[offset+2:offset+rbmhPrefixSize])
	prefixLength := int(payload[offset+1])
	if !ok || (address.Is4() && prefixLength > 32) ||
		(address.Is6() && prefixLength > 128) {
		return netip.Prefix{}, offset, false
	}
	return netip.PrefixFrom(address, prefixLength),
		offset + rbmhPrefixSize, true
}

func validUnicastAddress(address netip.Addr) bool {
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() {
		return false
	}
	if address.Is4() {
		first := address.As4()[0]
		return first != 127 && first < 224
	}
	return address.As16()[0] != 0xff
}

func validEndpointAddress(address netip.Addr) bool {
	return validUnicastAddress(address) &&
		!address.IsLinkLocalUnicast() && !address.Is4In6()
}

func validAllowedPrefix(prefix netip.Prefix) bool {
	if prefix.Bits() == 0 {
		return true
	}
	address := prefix.Addr()
	if address.Is4() {
		first := address.As4()[0]
		return first != 127 && first < 224
	}
	return address.As16()[0] != 0xff
}

func allZero(values []byte) bool {
	var aggregate byte
	for _, value := range values {
		aggregate |= value
	}
	return aggregate == 0
}

func containsAddress(values []netip.Addr, expected netip.Addr) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func containsPrefix(values []netip.Prefix, expected netip.Prefix) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
