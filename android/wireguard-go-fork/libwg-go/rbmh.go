/* SPDX-License-Identifier: Apache-2.0 */

package main

// RBMH0001 is parsed directly from mutable bytes; no textual WireGuard
// configuration is constructed at this boundary.

import (
	"encoding/binary"
	"net/netip"

	"golang.zx2c4.com/wireguard/device"
)

const (
	rbmhHeaderSize       = 138
	rbmhMaximumSize      = 926
	rbmhPrefixSize       = 18
	rbmhAddressSize      = 17
	rbmhPresharedKeyFlag = 1
)

var rbmhMagic = [8]byte{'R', 'B', 'M', 'H', '0', '0', '0', '1'}

type devourDecodedHandoff struct {
	listenPort uint16
	config     device.DevourBinaryConfig
}

func parseDevourHandoff(payload []byte) (devourDecodedHandoff, bool) {
	var decoded devourDecodedHandoff
	if len(payload) < rbmhHeaderSize || len(payload) > rbmhMaximumSize ||
		!equalDevourMagic(payload) || int(readDevourU16(payload, 8)) != len(payload) {
		return decoded, false
	}
	version, flags := payload[10], payload[11]
	addressCount, dnsCount, allowedCount := int(payload[20]), int(payload[21]), int(payload[22])
	if (version != 1 && version != 2) || flags & ^byte(rbmhPresharedKeyFlag) != 0 ||
		payload[24] != 0 || payload[25] != 0 ||
		addressCount < 1 || addressCount > 8 || dnsCount < 1 || dnsCount > 4 ||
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
		(decoded.config.HasPresharedKey == allDevourZero(decoded.config.PresharedKey[:])) {
		decoded.wipe()
		return devourDecodedHandoff{}, false
	}

	decoded.listenPort = readDevourU16(payload, 12)
	mtu := readDevourU16(payload, 14)
	endpointPort := readDevourU16(payload, 16)
	decoded.config.PersistentKeepalive = readDevourU16(payload, 18)
	endpoint, ok := readDevourAddress(payload[23], payload[122:138])
	if !ok || mtu < 1280 || mtu > 9000 || endpointPort == 0 ||
		!validDevourEndpointAddress(endpoint) {
		decoded.wipe()
		return devourDecodedHandoff{}, false
	}
	decoded.config.Endpoint = netip.AddrPortFrom(endpoint, endpointPort)

	offset := rbmhHeaderSize
	interfaceAddresses := make([]netip.Prefix, 0, addressCount)
	for index := 0; index < addressCount; index++ {
		prefix, next, valid := readDevourPrefix(payload, offset)
		if !valid || !validDevourUnicastAddress(prefix.Addr()) ||
			containsDevourPrefix(interfaceAddresses, prefix) {
			decoded.wipe()
			return devourDecodedHandoff{}, false
		}
		interfaceAddresses = append(interfaceAddresses, prefix)
		offset = next
	}
	dnsServers := make([]netip.Addr, 0, dnsCount)
	for index := 0; index < dnsCount; index++ {
		address, valid := readDevourAddress(payload[offset], payload[offset+1:offset+17])
		if !valid || !validDevourUnicastAddress(address) ||
			containsDevourAddress(dnsServers, address) {
			decoded.wipe()
			return devourDecodedHandoff{}, false
		}
		dnsServers = append(dnsServers, address)
		offset += rbmhAddressSize
	}

	decoded.config.AllowedPrefixes = make([]netip.Prefix, 0, allowedCount)
	var ipv4Default, ipv6Default bool
	for index := 0; index < allowedCount; index++ {
		prefix, next, valid := readDevourPrefix(payload, offset)
		if !valid || prefix != prefix.Masked() || !validDevourAllowedPrefix(prefix) ||
			containsDevourPrefix(decoded.config.AllowedPrefixes, prefix) {
			decoded.wipe()
			return devourDecodedHandoff{}, false
		}
		if prefix.Bits() == 0 {
			ipv4Default = ipv4Default || prefix.Addr().Is4()
			ipv6Default = ipv6Default || prefix.Addr().Is6()
		}
		decoded.config.AllowedPrefixes = append(decoded.config.AllowedPrefixes, prefix)
		offset = next
	}
	if offset != len(payload) || !ipv4Default || !ipv6Default {
		decoded.wipe()
		return devourDecodedHandoff{}, false
	}
	return decoded, true
}

func (decoded *devourDecodedHandoff) wipe() {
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

func equalDevourMagic(payload []byte) bool {
	var aggregate byte
	for index, expected := range rbmhMagic {
		aggregate |= payload[index] ^ expected
	}
	return aggregate == 0
}

func readDevourU16(payload []byte, offset int) uint16 {
	return binary.LittleEndian.Uint16(payload[offset : offset+2])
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
	address, ok := readDevourAddress(payload[offset], payload[offset+2:offset+18])
	prefixLength := int(payload[offset+1])
	if !ok || (address.Is4() && prefixLength > 32) ||
		(address.Is6() && prefixLength > 128) {
		return netip.Prefix{}, offset, false
	}
	return netip.PrefixFrom(address, prefixLength), offset + rbmhPrefixSize, true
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
	return validDevourUnicastAddress(address) && !address.IsLinkLocalUnicast() &&
		!address.Is4In6()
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
