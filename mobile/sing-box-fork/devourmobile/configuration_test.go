package devourmobile

import (
	"crypto/sha256"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
)

func appendUnsigned(output []byte, value uint64) []byte {
	if value < 24 {
		return append(output, byte(value))
	}
	if value <= 0xff {
		return append(output, 0x18, byte(value))
	}
	return append(output, 0x19, byte(value>>8), byte(value))
}

func appendBytes(output []byte, value []byte) []byte {
	length := len(value)
	if length < 24 {
		output = append(output, 0x40|byte(length))
	} else if length <= 0xff {
		output = append(output, 0x58, byte(length))
	} else {
		output = append(output, 0x59, byte(length>>8), byte(length))
	}
	return append(output, value...)
}

func appendText(output []byte, value string) []byte {
	length := len(value)
	if length < 24 {
		output = append(output, 0x60|byte(length))
	} else {
		output = append(output, 0x78, byte(length))
	}
	return append(output, value...)
}

func fixtureEndpoint(output []byte) []byte {
	output = append(output, 0x83)
	output = appendUnsigned(output, 4)
	output = appendBytes(output, []byte{203, 0, 113, 8})
	return appendUnsigned(output, 443)
}

func xrayFixture() []byte {
	output := []byte{0x89}
	output = appendUnsigned(output, 1)
	output = fixtureEndpoint(output)
	userID := make([]byte, 16)
	for index := range userID {
		userID[index] = 0x11
	}
	userID[6], userID[8] = 0x41, 0x81
	output = appendBytes(output, userID)
	publicKey := make([]byte, 32)
	for index := range publicKey {
		publicKey[index] = 0x22
	}
	output = appendBytes(output, publicKey)
	output = appendText(output, "www.microsoft.com")
	output = appendBytes(output, []byte{0x33, 0x44, 0x55, 0x66})
	output = appendUnsigned(output, 1)
	output = appendUnsigned(output, 1)
	return appendUnsigned(output, 1500)
}

func hysteriaFixture() []byte {
	return hysteriaFixtureWithTLS("u123456@hy2", 2, true)
}

func hysteriaFixtureWithTLS(user string, mode uint64, pinned bool) []byte {
	output := []byte{0x89}
	output = appendUnsigned(output, 1)
	output = fixtureEndpoint(output)
	output = appendText(output, user)
	output = appendBytes(output, []byte("secret-token"))
	output = appendText(output, "www.microsoft.com")
	output = appendUnsigned(output, mode)
	if pinned {
		pin := sha256.Sum256([]byte("certificate-DER"))
		output = appendBytes(output, pin[:])
	} else {
		output = append(output, 0xf6)
	}
	output = appendUnsigned(output, 1500)
	return append(output, 0xf5)
}

func TestDevourXrayConfigurationBuildsBinaryOnlyOutbound(t *testing.T) {
	prepared := netip.MustParseAddrPort("203.0.113.8:443")
	parsed, err := parseXrayReality(xrayFixture())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.uuid() != "11111111-1111-4111-8111-111111111111" ||
		parsed.shortIDHex() != "33445566" || parsed.fingerprintName() != "chrome" {
		t.Fatal("Xray typed fields changed")
	}
	options, err := buildOptions(EngineXrayReality, xrayFixture(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	if len(options.Inbounds) != 1 || len(options.Outbounds) != 1 ||
		options.Route == nil || options.Route.Final != proxyTag ||
		options.Route.AutoDetectInterface {
		t.Fatal("Xray packet-level topology changed")
	}
	tunOptions := options.Inbounds[0].Options.(*option.TunInboundOptions)
	if tunOptions.Stack != "gvisor" {
		t.Fatal("Xray mobile TUN lost its userspace network stack")
	}
	outbound := options.Outbounds[0].Options.(*option.VLESSOutboundOptions)
	if outbound.Server != prepared.Addr().String() ||
		outbound.ServerPort != prepared.Port() || outbound.TLS == nil ||
		outbound.TLS.Reality == nil || !outbound.TLS.Reality.Enabled {
		t.Fatal("Xray did not bind to prepared endpoint with Reality")
	}
}

func TestDevourHysteriaConfigurationBuildsPinnedOutbound(t *testing.T) {
	prepared := netip.MustParseAddrPort("203.0.113.8:443")
	options, err := buildOptions(EngineHysteria2, hysteriaFixture(), prepared)
	if err != nil {
		t.Fatal(err)
	}
	outbound := options.Outbounds[0].Options.(*option.Hysteria2OutboundOptions)
	if outbound.Password != "u123456@hy2:secret-token" ||
		!outbound.DevourDeferSNI || outbound.TLS == nil ||
		outbound.TLS.ServerName != "www.microsoft.com" || len(outbound.TLS.DevourCertificateSHA256) != 1 ||
		len(outbound.TLS.DevourCertificateSHA256[0]) != sha256.Size {
		t.Fatal("Hysteria2 authentication or certificate pin changed")
	}
}

func TestDevourHysteriaDeferredSNIPredicate(t *testing.T) {
	pin := sha256.Sum256([]byte("certificate-DER"))
	for _, test := range []struct {
		name string
		mode uint64
		user string
		pin  []byte
		want bool
	}{
		{"service pinned", 2, "u123456@hy2", pin[:], true},
		{"CA service", 1, "u123456@hy2", nil, false},
		{"CA with pin", 1, "u123456@hy2", pin[:], false},
		{"missing pin", 2, "u123456@hy2", nil, false},
		{"short pin", 2, "u123456@hy2", pin[:31], false},
		{"zero pin", 2, "u123456@hy2", make([]byte, 32), false},
		{"imported user", 2, "imported-user", pin[:], false},
		{"raw auth", 2, "", pin[:], false},
		{"suffix case", 2, "u123456@HY2", pin[:], false},
		{"suffix followed by text", 2, "u123456@hy2.other", pin[:], false},
		{"invalid TLS mode", 0, "u123456@hy2", pin[:], false},
	} {
		t.Run(test.name, func(t *testing.T) {
			configuration := hysteria2Configuration{
				tlsMode: test.mode, user: test.user, certificateSHA256: test.pin,
			}
			if configuration.deferSNI() != test.want {
				t.Fatal("unexpected deferred SNI policy")
			}
		})
	}
}

func TestDevourHysteriaDeferredSNIOutboundPolicy(t *testing.T) {
	prepared := netip.MustParseAddrPort("203.0.113.8:443")
	for _, test := range []struct {
		name, user string
		mode       uint64
		pinned     bool
		want       bool
	}{
		{"service pinned", "u123456@hy2", 2, true, true},
		{"CA service", "u123456@hy2", 1, false, false},
		{"imported pinned", "imported-user", 2, true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			options, err := buildOptions(EngineHysteria2,
				hysteriaFixtureWithTLS(test.user, test.mode, test.pinned), prepared)
			if err != nil {
				t.Fatal(err)
			}
			outbound := options.Outbounds[0].Options.(*option.Hysteria2OutboundOptions)
			if outbound.DevourDeferSNI != test.want ||
				outbound.TLS.ServerName != "www.microsoft.com" || outbound.TLS.DisableSNI ||
				outbound.TLS.Insecure || outbound.Server != prepared.Addr().String() {
				t.Fatal("deferred policy changed the descriptor or TLS authentication mode")
			}
		})
	}
}

func TestDevourMobilePlatformProvidesDefaultInterfaceMonitor(t *testing.T) {
	platform := &mobilePlatform{}
	monitor := platform.CreateDefaultInterfaceMonitor(nil)
	if !platform.UsePlatformDefaultInterfaceMonitor() || monitor == nil {
		t.Fatal("mobile platform returned a nil default-interface monitor")
	}
	if err := monitor.Start(); err != nil {
		t.Fatal(err)
	}
	element := monitor.RegisterCallback(func(*control.Interface, int) {})
	if element == nil {
		t.Fatal("mobile platform did not retain the monitor callback")
	}
	monitor.RegisterMyInterface(tunnelName)
	if monitor.MyInterface() != tunnelName {
		t.Fatal("mobile platform did not retain the TUN identity")
	}
	monitor.UnregisterCallback(element)
	if err := monitor.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestDevourTypedConfigurationsRejectTampering(t *testing.T) {
	prepared := netip.MustParseAddrPort("203.0.113.8:443")
	wrongEndpoint := netip.MustParseAddrPort("203.0.113.9:443")
	if _, err := buildOptions(EngineXrayReality, xrayFixture(), wrongEndpoint); err == nil {
		t.Fatal("prepared endpoint substitution accepted")
	}
	if _, err := buildOptions(EngineHysteria2, hysteriaFixture(), wrongEndpoint); err == nil {
		t.Fatal("Hysteria prepared endpoint substitution accepted")
	}
	truncatedXray := xrayFixture()
	truncatedXray = truncatedXray[:len(truncatedXray)-1]
	if _, err := buildOptions(EngineXrayReality, truncatedXray, prepared); err == nil {
		t.Fatal("truncated Xray configuration accepted")
	}
	wrongHysteriaPinMode := hysteriaFixture()
	// The TLS mode directly precedes the fixed 32-byte pin.
	for index := 0; index+2 < len(wrongHysteriaPinMode); index++ {
		if wrongHysteriaPinMode[index] == 0x02 &&
			wrongHysteriaPinMode[index+1] == 0x58 &&
			wrongHysteriaPinMode[index+2] == 0x20 {
			wrongHysteriaPinMode[index] = 0x01
			break
		}
	}
	if _, err := buildOptions(
		EngineHysteria2, wrongHysteriaPinMode, prepared); err == nil {
		t.Fatal("system-trust Hysteria mode accepted a certificate pin")
	}
	nonCanonical := xrayFixture()
	nonCanonical[1] = 0x18
	nonCanonical = append(nonCanonical[:2], append([]byte{0x01}, nonCanonical[2:]...)...)
	if _, err := parseXrayReality(nonCanonical); err == nil {
		t.Fatal("non-canonical CBOR integer accepted")
	}
}
