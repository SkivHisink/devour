/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2026 AmneziaWG authors.
 * Copyright (C) 2026 Devour contributors.
 */

package device

import (
	"errors"
	"net/netip"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

const devourMaximumAllowedPrefixes = 32

var errDevourBinaryConfigurationRejected = errors.New("devour binary configuration rejected")

// DevourAmneziaObfuscation is the fixed binary AWG configuration transported
// by RBMA0001. Headers are exact single-value ranges; no textual UAPI values
// or key-containing strings are constructed at the mobile boundary.
type DevourAmneziaObfuscation struct {
	Version               uint32
	JunkPacketCount       uint32
	JunkPacketMinimumSize uint32
	JunkPacketMaximumSize uint32
	InitiationPadding     uint32
	ResponsePadding       uint32
	CookiePadding         uint32
	DataPadding           uint32
	MessageHeaders        [4]uint32
}

// DevourBinaryConfig is a one-peer, one-use configuration accepted only by
// the Devour AWG mobile bridge. The caller owns and wipes this value.
type DevourBinaryConfig struct {
	PrivateKey          [NoisePrivateKeySize]byte
	PeerPublicKey       [NoisePublicKeySize]byte
	HasPresharedKey     bool
	PresharedKey        [NoisePresharedKeySize]byte
	Endpoint            netip.AddrPort
	PersistentKeepalive uint16
	AllowedPrefixes     []netip.Prefix
	Obfuscation         DevourAmneziaObfuscation
}

type devourNormalizedBinaryConfig struct {
	privateKey          NoisePrivateKey
	peerPublicKey       NoisePublicKey
	hasPresharedKey     bool
	presharedKey        NoisePresharedKey
	endpoint            netip.AddrPort
	persistentKeepalive uint16
	allowedPrefixes     []netip.Prefix
	obfuscation         DevourAmneziaObfuscation
}

// DevourSetListenPortBeforeUp sets the UDP port on a fresh down device.
func (device *Device) DevourSetListenPortBeforeUp(port uint16) error {
	device.state.Lock()
	defer device.state.Unlock()
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	if device.deviceState() != deviceStateDown || !device.devourConfigurationEmpty() {
		return errDevourBinaryConfigurationRejected
	}
	device.net.Lock()
	defer device.net.Unlock()
	device.net.port = port
	return nil
}

// DevourlyBinaryConfigOnce applies AWG obfuscation and credentials only
// after Android has protected/bound both UDP sockets. Peer start remains the
// final operation so no handshake can escape on an unprotected underlay.
func (device *Device) DevourlyBinaryConfigOnce(config *DevourBinaryConfig) error {
	normalized, ok := normalizeDevourBinaryConfig(config)
	if !ok {
		return errDevourBinaryConfigurationRejected
	}
	defer normalized.wipe()

	device.state.Lock()
	defer device.state.Unlock()
	device.ipcMutex.Lock()
	defer device.ipcMutex.Unlock()

	if device.deviceState() != deviceStateUp || !device.devourConfigurationEmpty() {
		return errDevourBinaryConfigurationRejected
	}
	device.devourlyObfuscation(normalized.obfuscation)
	if err := device.SetPrivateKey(normalized.privateKey); err != nil {
		return errDevourBinaryConfigurationRejected
	}
	peer, err := device.NewPeer(normalized.peerPublicKey)
	if err != nil {
		_ = device.SetPrivateKey(NoisePrivateKey{})
		return errDevourBinaryConfigurationRejected
	}

	peer.handshake.mutex.Lock()
	peer.handshake.presharedKey = normalized.presharedKey
	peer.handshake.mutex.Unlock()

	peer.endpoint.Lock()
	peer.endpoint.val = &conn.StdNetEndpoint{AddrPort: normalized.endpoint}
	peer.endpoint.disableRoaming = device.net.brokenRoaming
	peer.endpoint.Unlock()

	for _, prefix := range normalized.allowedPrefixes {
		device.allowedips.Insert(prefix, peer)
	}
	var keepalive UintRange
	keepalive.FromUint32(
		uint32(normalized.persistentKeepalive),
		uint32(normalized.persistentKeepalive))
	peer.persistentKeepaliveInterval.Store(keepalive)
	peer.Start()
	if normalized.persistentKeepalive > 0 {
		peer.SendKeepalive()
	}
	peer.SendStagedPackets()
	return nil
}

func (device *Device) devourlyObfuscation(config DevourAmneziaObfuscation) {
	device.junk.count.Store(config.JunkPacketCount)
	device.junk.min.Store(config.JunkPacketMinimumSize)
	device.junk.max.Store(config.JunkPacketMaximumSize)
	device.paddings.init.Store(config.InitiationPadding)
	device.paddings.response.Store(config.ResponsePadding)
	device.paddings.cookie.Store(config.CookiePadding)
	device.paddings.transport.Store(config.DataPadding)
	var headers [4]UintRange
	for index, value := range config.MessageHeaders {
		headers[index].FromUint32(value, value)
	}
	device.headers.init.Store(headers[0])
	device.headers.response.Store(headers[1])
	device.headers.cookie.Store(headers[2])
	device.headers.transport.Store(headers[3])
}

func (device *Device) devourConfigurationEmpty() bool {
	device.staticIdentity.RLock()
	identityEmpty := device.staticIdentity.privateKey.IsZero()
	device.staticIdentity.RUnlock()
	if !identityEmpty {
		return false
	}
	device.peers.RLock()
	peersEmpty := len(device.peers.keyMap) == 0
	device.peers.RUnlock()
	return peersEmpty
}

func normalizeDevourBinaryConfig(config *DevourBinaryConfig) (devourNormalizedBinaryConfig, bool) {
	var normalized devourNormalizedBinaryConfig
	if config == nil {
		return normalized, false
	}
	copy(normalized.privateKey[:], config.PrivateKey[:])
	copy(normalized.peerPublicKey[:], config.PeerPublicKey[:])
	normalized.hasPresharedKey = config.HasPresharedKey
	copy(normalized.presharedKey[:], config.PresharedKey[:])
	normalized.endpoint = config.Endpoint
	normalized.persistentKeepalive = config.PersistentKeepalive
	normalized.allowedPrefixes = append(
		make([]netip.Prefix, 0, len(config.AllowedPrefixes)),
		config.AllowedPrefixes...)
	normalized.obfuscation = config.Obfuscation

	if normalized.privateKey.IsZero() || normalized.peerPublicKey.IsZero() {
		normalized.wipe()
		return devourNormalizedBinaryConfig{}, false
	}
	normalized.privateKey.clamp()
	if normalized.privateKey.publicKey().Equals(normalized.peerPublicKey) ||
		normalized.hasPresharedKey == devourPresharedKeyIsZero(normalized.presharedKey) ||
		!validDevourEndpoint(normalized.endpoint) ||
		!validDevourAllowedPrefixes(normalized.allowedPrefixes) ||
		!validDevourAmneziaObfuscation(normalized.obfuscation) {
		normalized.wipe()
		return devourNormalizedBinaryConfig{}, false
	}
	return normalized, true
}

func validDevourAmneziaObfuscation(config DevourAmneziaObfuscation) bool {
	if (config.Version != 1 && config.Version != 2) ||
		config.JunkPacketCount > 128 ||
		config.JunkPacketMinimumSize > 1280 ||
		config.JunkPacketMaximumSize > 1280 ||
		config.JunkPacketMinimumSize > config.JunkPacketMaximumSize ||
		config.InitiationPadding > 1132 ||
		config.ResponsePadding > 1188 ||
		config.CookiePadding > 1216 ||
		config.DataPadding > 1280 ||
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

func devourPresharedKeyIsZero(key NoisePresharedKey) bool {
	var aggregate byte
	for _, value := range key {
		aggregate |= value
	}
	return aggregate == 0
}

func validDevourEndpoint(endpoint netip.AddrPort) bool {
	address := endpoint.Addr()
	return endpoint.IsValid() && endpoint.Port() != 0 &&
		(address.Is4() || address.Is6()) && !address.Is4In6() &&
		!address.IsUnspecified() && !address.IsLoopback() &&
		!address.IsMulticast() && !address.IsLinkLocalUnicast()
}

func validDevourAllowedPrefixes(prefixes []netip.Prefix) bool {
	if len(prefixes) == 0 || len(prefixes) > devourMaximumAllowedPrefixes {
		return false
	}
	var ipv4Default, ipv6Default bool
	for index, prefix := range prefixes {
		if !prefix.IsValid() || prefix != prefix.Masked() ||
			(!prefix.Addr().Is4() && !prefix.Addr().Is6()) ||
			prefix.Addr().Is4In6() {
			return false
		}
		if prefix.Bits() == 0 {
			ipv4Default = ipv4Default || prefix.Addr().Is4()
			ipv6Default = ipv6Default || prefix.Addr().Is6()
		} else if prefix.Addr().IsLoopback() || prefix.Addr().IsMulticast() {
			return false
		}
		for previous := 0; previous < index; previous++ {
			if prefixes[previous] == prefix {
				return false
			}
		}
	}
	return ipv4Default && ipv6Default
}

func (config *devourNormalizedBinaryConfig) wipe() {
	for index := range config.privateKey {
		config.privateKey[index] = 0
	}
	for index := range config.peerPublicKey {
		config.peerPublicKey[index] = 0
	}
	for index := range config.presharedKey {
		config.presharedKey[index] = 0
	}
	config.allowedPrefixes = nil
}
