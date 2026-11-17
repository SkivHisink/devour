/* SPDX-License-Identifier: MIT */

package device

import (
	"net/netip"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn/bindtest"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func TestDevourAmneziaBinaryConfigAppliesAllFieldsOnce(t *testing.T) {
	binds := bindtest.NewChannelBinds()
	tun := tuntest.NewChannelTUN()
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
	if err := device.DevourlyBinaryConfigOnce(&config); err != nil {
		t.Fatalf("AWG binary configuration failed: %v", err)
	}
	if device.junk.count.Load() != 5 || device.junk.min.Load() != 40 ||
		device.junk.max.Load() != 1000 || device.paddings.init.Load() != 128 ||
		device.paddings.response.Load() != 256 || device.paddings.cookie.Load() != 64 ||
		device.paddings.transport.Load() != 96 ||
		device.headers.init.Load().Lo() != 4136342092 ||
		device.headers.transport.Load().Lo() != 3318813352 {
		t.Fatal("AWG J/S/H fields were not applied exactly")
	}
	remote := NoisePublicKey(config.PeerPublicKey)
	peer := device.LookupPeer(remote)
	if peer == nil || device.allowedips.Lookup([]byte{203, 0, 113, 1}) != peer {
		t.Fatal("peer or IPv4 default route was not installed")
	}
	if err := device.DevourlyBinaryConfigOnce(&config); err == nil {
		t.Fatal("a second AWG binary configuration was accepted")
	}
}

func TestDevourAmneziaObfuscationValidation(t *testing.T) {
	valid := validDevourBinaryConfig()
	tests := []struct {
		name   string
		mutate func(*DevourBinaryConfig)
	}{
		{"unknown version", func(c *DevourBinaryConfig) { c.Obfuscation.Version = 3 }},
		{"reversed junk", func(c *DevourBinaryConfig) { c.Obfuscation.JunkPacketMinimumSize = 1001 }},
		{"v1 s3", func(c *DevourBinaryConfig) { c.Obfuscation.Version = 1 }},
		{"duplicate header", func(c *DevourBinaryConfig) { c.Obfuscation.MessageHeaders[1] = c.Obfuscation.MessageHeaders[0] }},
		{"zero header", func(c *DevourBinaryConfig) { c.Obfuscation.MessageHeaders[3] = 0 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config := valid
			config.AllowedPrefixes = append([]netip.Prefix(nil), valid.AllowedPrefixes...)
			test.mutate(&config)
			normalized, ok := normalizeDevourBinaryConfig(&config)
			normalized.wipe()
			if ok {
				t.Fatal("invalid AWG binary configuration accepted")
			}
		})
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
		Obfuscation: DevourAmneziaObfuscation{
			Version:               2,
			JunkPacketCount:       5,
			JunkPacketMinimumSize: 40,
			JunkPacketMaximumSize: 1000,
			InitiationPadding:     128,
			ResponsePadding:       256,
			CookiePadding:         64,
			DataPadding:           96,
			MessageHeaders: [4]uint32{
				4136342092, 1554590791, 384387082, 3318813352,
			},
		},
	}
}
