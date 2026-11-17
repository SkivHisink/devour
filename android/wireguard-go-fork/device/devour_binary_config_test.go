/* SPDX-License-Identifier: MIT */

package device

import (
	"net/netip"
	"testing"

	"golang.zx2c4.com/wireguard/conn/bindtest"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func TestDevourBinaryConfigAppliesOnlyAfterEmptyUp(t *testing.T) {
	binds := bindtest.NewChannelBinds()
	tun := tuntest.NewChannelTUN()
	// ChannelTUN queues EventUp during construction. Drain that synthetic
	// event before NewDevice starts its event reader so this test begins in
	// the same deterministic down state as CreateUnmonitoredTUNFromFD.
	<-tun.TUN().Events()
	device := NewDevice(tun.TUN(), binds[0], NewLogger(LogLevelSilent, ""))
	t.Cleanup(device.Close)
	device.DisableSomeRoamingForBrokenMobileSemantics()

	if err := device.DevourSetListenPortBeforeUp(0); err != nil {
		t.Fatalf("listen-port preflight failed: %v", err)
	}
	config := validDevourBinaryConfig()
	if err := device.DevourlyBinaryConfigOnce(&config); err == nil {
		t.Fatal("binary configuration was accepted before device.Up")
	}
	if err := device.Up(); err != nil {
		t.Fatalf("empty device.Up failed: %v", err)
	}
	if err := device.DevourSetListenPortBeforeUp(51820); err == nil {
		t.Fatal("listen port changed after sockets opened")
	}
	if err := device.DevourlyBinaryConfigOnce(&config); err != nil {
		t.Fatalf("binary configuration failed: %v", err)
	}

	remote := NoisePublicKey(config.PeerPublicKey)
	peer := device.LookupPeer(remote)
	if peer == nil || device.allowedips.Lookup([]byte{203, 0, 113, 1}) != peer {
		t.Fatal("peer or IPv4 default route was not installed")
	}
	peer.endpoint.Lock()
	endpoint := peer.endpoint.val
	disableRoaming := peer.endpoint.disableRoaming
	peer.endpoint.Unlock()
	if endpoint == nil || endpoint.DstIP() != config.Endpoint.Addr() || !disableRoaming {
		t.Fatal("numeric endpoint or mobile roaming policy was not installed")
	}
	if err := device.DevourlyBinaryConfigOnce(&config); err == nil {
		t.Fatal("a second binary configuration was accepted")
	}
	if device.LookupPeer(remote) != peer {
		t.Fatal("rejected second configuration replaced the active peer")
	}
}

func TestDevourBinaryConfigValidation(t *testing.T) {
	valid := validDevourBinaryConfig()
	tests := []struct {
		name   string
		mutate func(*DevourBinaryConfig)
	}{
		{"nil private key", func(config *DevourBinaryConfig) { config.PrivateKey = [32]byte{} }},
		{"nil public key", func(config *DevourBinaryConfig) { config.PeerPublicKey = [32]byte{} }},
		{"same public key", func(config *DevourBinaryConfig) {
			private := NoisePrivateKey(config.PrivateKey)
			private.clamp()
			config.PeerPublicKey = [32]byte(private.publicKey())
		}},
		{"missing psk", func(config *DevourBinaryConfig) { config.PresharedKey = [32]byte{} }},
		{"unexpected psk", func(config *DevourBinaryConfig) { config.HasPresharedKey = false }},
		{"invalid endpoint", func(config *DevourBinaryConfig) { config.Endpoint = netip.AddrPort{} }},
		{"link local endpoint", func(config *DevourBinaryConfig) {
			config.Endpoint = netip.MustParseAddrPort("[fe80::1]:51820")
		}},
		{"missing IPv6 default", func(config *DevourBinaryConfig) {
			config.AllowedPrefixes = config.AllowedPrefixes[:1]
		}},
		{"duplicate prefix", func(config *DevourBinaryConfig) {
			config.AllowedPrefixes = append(config.AllowedPrefixes, config.AllowedPrefixes[0])
		}},
		{"noncanonical prefix", func(config *DevourBinaryConfig) {
			config.AllowedPrefixes = append(
				config.AllowedPrefixes,
				netip.MustParsePrefix("10.0.0.1/24"))
		}},
		{"too many prefixes", func(config *DevourBinaryConfig) {
			for index := 1; index <= devourMaximumAllowedPrefixes; index++ {
				config.AllowedPrefixes = append(
					config.AllowedPrefixes,
					netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(index), 0, 0}), 16))
			}
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := valid
			config.AllowedPrefixes = append([]netip.Prefix(nil), valid.AllowedPrefixes...)
			test.mutate(&config)
			normalized, ok := normalizeDevourBinaryConfig(&config)
			normalized.wipe()
			if ok {
				t.Fatal("invalid binary configuration was accepted")
			}
		})
	}
	if _, ok := normalizeDevourBinaryConfig(nil); ok {
		t.Fatal("nil binary configuration was accepted")
	}
}

func validDevourBinaryConfig() DevourBinaryConfig {
	var privateKey, remotePrivate, presharedKey [32]byte
	for index := range privateKey {
		privateKey[index] = byte(index + 1)
		remotePrivate[index] = byte(index + 33)
		presharedKey[index] = byte(0xa0 + index)
	}
	remote := NoisePrivateKey(remotePrivate)
	remote.clamp()
	return DevourBinaryConfig{
		PrivateKey:          privateKey,
		PeerPublicKey:       [32]byte(remote.publicKey()),
		HasPresharedKey:     true,
		PresharedKey:        presharedKey,
		Endpoint:            netip.MustParseAddrPort("198.51.100.10:51820"),
		PersistentKeepalive: 0,
		AllowedPrefixes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
	}
}
