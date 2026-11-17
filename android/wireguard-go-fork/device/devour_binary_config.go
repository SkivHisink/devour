/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 * Copyright (C) 2026 Devour contributors.
 */

package device

import (
	"errors"
	"net/netip"

	"golang.zx2c4.com/wireguard/conn"
)

const devourMaximumAllowedPrefixes = 32

var errDevourBinaryConfigurationRejected = errors.New("devour binary configuration rejected")

// DevourBinaryConfig is the non-textual, one-peer configuration accepted by
// the RBWG0001 Android fork. The caller retains ownership and must wipe this
// value immediately after DevourlyBinaryConfigOnce returns.
type DevourBinaryConfig struct {
	PrivateKey          [NoisePrivateKeySize]byte
	PeerPublicKey       [NoisePublicKeySize]byte
	HasPresharedKey     bool
	PresharedKey        [NoisePresharedKeySize]byte
	Endpoint            netip.AddrPort
	PersistentKeepalive uint16
	AllowedPrefixes     []netip.Prefix
}

type devourNormalizedBinaryConfig struct {
	privateKey          NoisePrivateKey
	peerPublicKey       NoisePublicKey
	hasPresharedKey     bool
	presharedKey        NoisePresharedKey
	endpoint            netip.AddrPort
	persistentKeepalive uint16
	allowedPrefixes     []netip.Prefix
}

// DevourSetListenPortBeforeUp sets the UDP listen port on a fresh, down device.
// The port must never be changed after sockets have been protected and bound.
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

// DevourlyBinaryConfigOnce applies a validated one-peer configuration to an
// already-up empty device. The Android owner must protect and bind every UDP
// socket before invoking this method; peer start is the last operation here.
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
	peer.persistentKeepaliveInterval.Store(uint32(normalized.persistentKeepalive))
	peer.Start()
	if normalized.persistentKeepalive > 0 {
		peer.SendKeepalive()
	}
	peer.SendStagedPackets()
	return nil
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

	if normalized.privateKey.IsZero() || normalized.peerPublicKey.IsZero() {
		normalized.wipe()
		return devourNormalizedBinaryConfig{}, false
	}
	normalized.privateKey.clamp()
	if normalized.privateKey.publicKey().Equals(normalized.peerPublicKey) ||
		normalized.hasPresharedKey == devourPresharedKeyIsZero(normalized.presharedKey) {
		normalized.wipe()
		return devourNormalizedBinaryConfig{}, false
	}
	if !validDevourEndpoint(normalized.endpoint) ||
		!validDevourAllowedPrefixes(normalized.allowedPrefixes) {
		normalized.wipe()
		return devourNormalizedBinaryConfig{}, false
	}
	return normalized, true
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
