/* SPDX-License-Identifier: MIT */

package main

// RBMA0001 and its nested RBMH0001 are parsed directly from mutable bytes. No
// text configuration containing private keys is created by this bridge.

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

type devourDecodedAmneziaHandoff struct {
	listenPort uint16
	config     device.DevourBinaryConfig
}

func parseDevourAmneziaHandoff(payload []byte) (devourDecodedAmneziaHandoff, bool) {
	var decoded devourDecodedAmneziaHandoff
	if len(payload) < rbmaHeaderSize || len(payload) > rbmaMaximumSize ||
		!equalDevourMagic(payload, rbmaMagic) ||
		int(readDevourU16(payload, 8)) != len(payload) ||
		!allDevourZero(payload[60:64]) {
		return decoded, false
	}
	nestedSize := int(readDevourU16(payload, 10))
	if nestedSize < rbmhHeaderSize || nestedSize > rbmhMaximumSize ||
		rbmaHeaderSize+nestedSize != len(payload) {
		return decoded, false
	}
	obfuscation := device.DevourAmneziaObfuscation{
		Version:               readDevourU32(payload, 12),
		JunkPacketCount:       readDevourU32(payload, 16),
		JunkPacketMinimumSize: readDevourU32(payload, 20),
		JunkPacketMaximumSize: readDevourU32(payload, 24),
		InitiationPadding:     readDevourU32(payload, 28),
		ResponsePadding:       readDevourU32(payload, 32),
		CookiePadding:         readDevourU32(payload, 36),
		DataPadding:           readDevourU32(payload, 40),
		MessageHeaders: [4]uint32{
			readDevourU32(payload, 44),
			readDevourU32(payload, 48),
			readDevourU32(payload, 52),
			readDevourU32(payload, 56),
		},
	}
	if !validDevourObfuscation(obfuscation) {
		return decoded, false
	}
	decoded, ok := parseDevourNestedWireGuard(payload[rbmaHeaderSize:])
	if !ok {
		decoded.wipe()
		return devourDecodedAmneziaHandoff{}, false
	}
	decoded.config.Obfuscation = obfuscation
	return decoded, true
}

func parseDevourNestedWireGuard(payload []byte) (devourDecodedAmneziaHandoff, bool) {
	var decoded devourDecodedAmneziaHandoff
	if len(payload) < rbmhHeaderSize || len(payload) > rbmhMaximumSize ||
		!equalDevourMagic(payload, rbmhMagic) ||
		int(readDevourU16(payload, 8)) != len(payload) {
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

	copy(decoded.config.PrivateKey[:], payload[26:58])
	copy(decoded.config.PeerPublicKey[:], payload[58:90])
	copy(decoded.config.PresharedKey[:], payload[90:122])
	decoded.config.HasPresharedKey = flags&rbmhPresharedKeyFlag != 0
	if allDevourZero(decoded.config.PrivateKey[:]) ||
		allDevourZero(decoded.config.PeerPublicKey[:]) ||
		(decoded.config.HasPresharedKey ==
			allDevourZero(decoded.config.PresharedKey[:])) {
		decoded.wipe()
		return devourDecodedAmneziaHandoff{}, false
	}

	decoded.listenPort = readDevourU16(payload, 12)
	mtu := readDevourU16(payload, 14)
	endpointPort := readDevourU16(payload, 16)
	decoded.config.PersistentKeepalive = readDevourU16(payload, 18)
	endpoint, ok := readDevourAddress(payload[23], payload[122:138])
	if !ok || mtu < 1280 || mtu > 9000 || endpointPort == 0 ||
		!validDevourEndpointAddress(endpoint) {
		decoded.wipe()
		return devourDecodedAmneziaHandoff{}, false
	}
	decoded.config.Endpoint = netip.AddrPortFrom(endpoint, endpointPort)

	offset := rbmhHeaderSize
	interfaceAddresses := make([]netip.Prefix, 0, addressCount)
	for index := 0; index < addressCount; index++ {
		prefix, next, valid := readDevourPrefix(payload, offset)
		if !valid || !validDevourUnicastAddress(prefix.Addr()) ||
			containsDevourPrefix(interfaceAddresses, prefix) {
			decoded.wipe()
			return devourDecodedAmneziaHandoff{}, false
		}
		interfaceAddresses = append(interfaceAddresses, prefix)
		offset = next
	}
	dnsServers := make([]netip.Addr, 0, dnsCount)
	for index := 0; index < dnsCount; index++ {
		address, valid := readDevourAddress(
			payload[offset], payload[offset+1:offset+rbmhAddressSize])
		if !valid || !validDevourUnicastAddress(address) ||
			containsDevourAddress(dnsServers, address) {
			decoded.wipe()
			return devourDecodedAmneziaHandoff{}, false
		}
		dnsServers = append(dnsServers, address)
		offset += rbmhAddressSize
	}

	decoded.config.AllowedPrefixes = make([]netip.Prefix, 0, allowedCount)
	var ipv4Default, ipv6Default bool
	for index := 0; index < allowedCount; index++ {
		prefix, next, valid := readDevourPrefix(payload, offset)
		if !valid || prefix != prefix.Masked() ||
			!validDevourAllowedPrefix(prefix) ||
			containsDevourPrefix(decoded.config.AllowedPrefixes, prefix) {
			decoded.wipe()
			return devourDecodedAmneziaHandoff{}, false
		}
		if prefix.Bits() == 0 {
			ipv4Default = ipv4Default || prefix.Addr().Is4()
			ipv6Default = ipv6Default || prefix.Addr().Is6()
		}
		decoded.config.AllowedPrefixes = append(
			decoded.config.AllowedPrefixes, prefix)
		offset = next
	}
	if offset != len(payload) || !ipv4Default || !ipv6Default {
		decoded.wipe()
		return devourDecodedAmneziaHandoff{}, false
	}
	return decoded, true
}

func validDevourObfuscation(config device.DevourAmneziaObfuscation) bool {
	if (config.Version != 1 && config.Version != 2) ||
		config.JunkPacketCount > 128 ||
		config.JunkPacketMinimumSize > 1280 ||
		config.JunkPacketMaximumSize > 1280 ||
		config.JunkPacketMinimumSize > config.JunkPacketMaximumSize ||
		config.InitiationPadding > 1132 || config.ResponsePadding > 1188 ||
		config.CookiePadding > 1216 || config.DataPadding > 1280 ||
		(config.Version == 1 && (config.CookiePadding != 0 || config.DataPadding != 0)) {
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

func (decoded *devourDecodedAmneziaHandoff) wipe() {
	for index := range decoded.config.PrivateKey {
		decoded.config.PrivateKey[index] = 0
	}
	for index := range decoded.config.PeerPublicKey {
		decoded.config.PeerPublicKey[index] = 0
	}
	for index := range decoded.config.PresharedKey {
		decoded.config.PresharedKey[index] = 0
	}
	decoded.config.AllowedPrefixes = nil
}

func equalDevourMagic(payload []byte, magic [8]byte) bool {
	var aggregate byte
	for index, expected := range magic {
		aggregate |= payload[index] ^ expected
	}
	return aggregate == 0
}

func readDevourU16(payload []byte, offset int) uint16 {
	return binary.LittleEndian.Uint16(payload[offset : offset+2])
}

func readDevourU32(payload []byte, offset int) uint32 {
	return binary.LittleEndian.Uint32(payload[offset : offset+4])
}

func readDevourAddress(family byte, storage []byte) (netip.Addr, bool) {
	if len(storage) != 16 {
		return netip.Addr{}, false
	}
	if family == 4 {
		if !allDevourZero(storage[4:]) {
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

func readDevourPrefix(payload []byte, offset int) (netip.Prefix, int, bool) {
	if offset < 0 || len(payload)-offset < rbmhPrefixSize {
		return netip.Prefix{}, offset, false
	}
	address, ok := readDevourAddress(
		payload[offset], payload[offset+2:offset+rbmhPrefixSize])
	prefixLength := int(payload[offset+1])
	if !ok || (address.Is4() && prefixLength > 32) ||
		(address.Is6() && prefixLength > 128) {
		return netip.Prefix{}, offset, false
	}
	return netip.PrefixFrom(address, prefixLength),
		offset + rbmhPrefixSize, true
}

func validDevourUnicastAddress(address netip.Addr) bool {
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() {
		return false
	}
	if address.Is4() {
		first := address.As4()[0]
		return first != 127 && first < 224
	}
	return address.As16()[0] != 0xff
}

func validDevourEndpointAddress(address netip.Addr) bool {
	return validDevourUnicastAddress(address) &&
		!address.IsLinkLocalUnicast() && !address.Is4In6()
}

func validDevourAllowedPrefix(prefix netip.Prefix) bool {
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

func allDevourZero(values []byte) bool {
	var aggregate byte
	for _, value := range values {
		aggregate |= value
	}
	return aggregate == 0
}

func containsDevourAddress(values []netip.Addr, expected netip.Addr) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

func containsDevourPrefix(values []netip.Prefix, expected netip.Prefix) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}
