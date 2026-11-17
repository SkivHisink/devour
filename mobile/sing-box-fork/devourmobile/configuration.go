// Package devourmobile contains the reviewed, binary-only mobile boundary for
// the pinned sing-box userspace packet engine. It deliberately accepts neither
// share links nor JSON configuration.
package devourmobile

import (
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	EngineXrayReality = 3
	EngineHysteria2   = 4

	maximumConfigurationBytes = 128 * 1024
)

var errInvalidConfiguration = errors.New("invalid typed protocol configuration")

type endpoint struct {
	hostname string
	address  netip.Addr
	port     uint16
}

type xrayRealityConfiguration struct {
	endpoint    endpoint
	userID      [16]byte
	publicKey   [32]byte
	serverName  string
	shortID     []byte
	fingerprint uint64
	flow        uint64
	mtu         uint16
}

type hysteria2Configuration struct {
	endpoint          endpoint
	user              string
	password          []byte
	serverName        string
	tlsMode           uint64
	certificateSHA256 []byte
	mtu               uint16
	excludeLAN        bool
}

func (c *hysteria2Configuration) wipe() {
	for index := range c.password {
		c.password[index] = 0
	}
	for index := range c.certificateSHA256 {
		c.certificateSHA256[index] = 0
	}
}

type reader struct {
	bytes  []byte
	offset int
}

func (r *reader) head(expectedMajor byte) (uint64, bool) {
	if r.offset >= len(r.bytes) {
		return 0, false
	}
	initial := r.bytes[r.offset]
	r.offset++
	if initial>>5 != expectedMajor {
		return 0, false
	}
	additional := initial & 0x1f
	if additional < 24 {
		return uint64(additional), true
	}
	width := 0
	minimum := uint64(0)
	switch additional {
	case 24:
		width, minimum = 1, 24
	case 25:
		width, minimum = 2, 256
	case 26:
		width, minimum = 4, 65536
	case 27:
		width, minimum = 8, 1<<32
	default:
		return 0, false
	}
	if width > len(r.bytes)-r.offset {
		return 0, false
	}
	var value uint64
	for index := 0; index < width; index++ {
		value = value<<8 | uint64(r.bytes[r.offset])
		r.offset++
	}
	return value, value >= minimum
}

func (r *reader) array(expected uint64) bool {
	value, ok := r.head(4)
	return ok && value == expected
}

func (r *reader) unsigned(maximum uint64) (uint64, bool) {
	value, ok := r.head(0)
	return value, ok && value <= maximum
}

func (r *reader) byteString(minimum, maximum int) ([]byte, bool) {
	length, ok := r.head(2)
	if !ok || length < uint64(minimum) || length > uint64(maximum) ||
		length > uint64(len(r.bytes)-r.offset) {
		return nil, false
	}
	result := append([]byte(nil), r.bytes[r.offset:r.offset+int(length)]...)
	r.offset += int(length)
	return result, true
}

func (r *reader) text(minimum, maximum int) (string, bool) {
	length, ok := r.head(3)
	if !ok || length < uint64(minimum) || length > uint64(maximum) ||
		length > uint64(len(r.bytes)-r.offset) {
		return "", false
	}
	value := r.bytes[r.offset : r.offset+int(length)]
	for _, item := range value {
		if item < 0x20 || item > 0x7e {
			return "", false
		}
	}
	r.offset += int(length)
	return string(value), true
}

func (r *reader) boolean() (bool, bool) {
	if r.offset >= len(r.bytes) {
		return false, false
	}
	value := r.bytes[r.offset]
	r.offset++
	if value == 0xf4 {
		return false, true
	}
	return value == 0xf5, value == 0xf5
}

func (r *reader) nullableFixedBytes(size int) ([]byte, bool) {
	if r.offset < len(r.bytes) && r.bytes[r.offset] == 0xf6 {
		r.offset++
		return nil, true
	}
	return r.byteString(size, size)
}

func (r *reader) complete() bool { return r.offset == len(r.bytes) }

func (r *reader) endpoint() (endpoint, bool) {
	length, ok := r.head(4)
	if !ok || (length != 2 && length != 3) {
		return endpoint{}, false
	}
	if length == 2 {
		hostname, valid := r.text(3, 253)
		port, portValid := r.unsigned(65535)
		if !valid || !portValid || port == 0 || !canonicalHostname(hostname) {
			return endpoint{}, false
		}
		return endpoint{hostname: hostname, port: uint16(port)}, true
	}
	family, familyValid := r.unsigned(6)
	if !familyValid || (family != 4 && family != 6) {
		return endpoint{}, false
	}
	width := 16
	if family == 4 {
		width = 4
	}
	addressBytes, addressValid := r.byteString(width, width)
	port, portValid := r.unsigned(65535)
	if !addressValid || !portValid || port == 0 {
		return endpoint{}, false
	}
	var address netip.Addr
	if family == 4 {
		var value [4]byte
		copy(value[:], addressBytes)
		address = netip.AddrFrom4(value)
	} else {
		var value [16]byte
		copy(value[:], addressBytes)
		address = netip.AddrFrom16(value)
	}
	if !validEndpointAddress(address) {
		return endpoint{}, false
	}
	return endpoint{address: address, port: uint16(port)}, true
}

func parseXrayReality(payload []byte) (xrayRealityConfiguration, error) {
	if len(payload) == 0 || len(payload) > maximumConfigurationBytes {
		return xrayRealityConfiguration{}, errInvalidConfiguration
	}
	r := reader{bytes: payload}
	version, versionOK := uint64(0), false
	if r.array(9) {
		version, versionOK = r.unsigned(1)
	}
	parsedEndpoint, endpointOK := r.endpoint()
	userID, userOK := r.byteString(16, 16)
	publicKey, keyOK := r.byteString(32, 32)
	serverName, serverOK := r.text(3, 253)
	shortID, shortOK := r.byteString(4, 8)
	fingerprint, fingerprintOK := r.unsigned(6)
	flow, flowOK := r.unsigned(2)
	mtu, mtuOK := r.unsigned(9000)
	if !versionOK || version != 1 || !endpointOK || !userOK || !keyOK ||
		!serverOK || !shortOK || !fingerprintOK || fingerprint == 0 ||
		!flowOK || flow == 0 || !mtuOK || mtu < 1280 || !r.complete() ||
		!canonicalHostname(serverName) || !validUUID(userID) || allZero(publicKey) {
		wipe(userID)
		wipe(publicKey)
		wipe(shortID)
		return xrayRealityConfiguration{}, errInvalidConfiguration
	}
	result := xrayRealityConfiguration{
		endpoint:    parsedEndpoint,
		serverName:  serverName,
		shortID:     shortID,
		fingerprint: fingerprint,
		flow:        flow,
		mtu:         uint16(mtu),
	}
	copy(result.userID[:], userID)
	copy(result.publicKey[:], publicKey)
	wipe(userID)
	wipe(publicKey)
	return result, nil
}

func parseHysteria2(payload []byte) (hysteria2Configuration, error) {
	if len(payload) == 0 || len(payload) > maximumConfigurationBytes {
		return hysteria2Configuration{}, errInvalidConfiguration
	}
	r := reader{bytes: payload}
	if !r.array(9) {
		return hysteria2Configuration{}, errInvalidConfiguration
	}
	version, versionOK := r.unsigned(1)
	parsedEndpoint, endpointOK := r.endpoint()
	user, userOK := r.text(1, 128)
	password, passwordOK := r.byteString(1, 256)
	serverName, serverOK := r.text(3, 253)
	tlsMode, tlsOK := r.unsigned(2)
	certificateSHA256, certificateOK := r.nullableFixedBytes(32)
	mtu, mtuOK := r.unsigned(9000)
	excludeLAN, excludeOK := r.boolean()
	validPin := (tlsMode == 1 && certificateSHA256 == nil) ||
		(tlsMode == 2 && len(certificateSHA256) == 32 && !allZero(certificateSHA256))
	if !versionOK || version != 1 || !endpointOK || !userOK ||
		!passwordOK || !serverOK || !tlsOK || tlsMode == 0 ||
		!certificateOK || !validPin || !mtuOK || mtu < 1280 ||
		!excludeOK || !r.complete() || !canonicalIdentifier(user, 128) ||
		!printable(password) || !canonicalHostname(serverName) {
		wipe(password)
		wipe(certificateSHA256)
		return hysteria2Configuration{}, errInvalidConfiguration
	}
	return hysteria2Configuration{
		endpoint:          parsedEndpoint,
		user:              user,
		password:          password,
		serverName:        serverName,
		tlsMode:           tlsMode,
		certificateSHA256: certificateSHA256,
		mtu:               uint16(mtu),
		excludeLAN:        excludeLAN,
	}, nil
}

func (c xrayRealityConfiguration) uuid() string {
	value := hex.EncodeToString(c.userID[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", value[0:8], value[8:12],
		value[12:16], value[16:20], value[20:32])
}

func (c xrayRealityConfiguration) realityPublicKey() string {
	return base64.RawURLEncoding.EncodeToString(c.publicKey[:])
}

func (c xrayRealityConfiguration) shortIDHex() string {
	return hex.EncodeToString(c.shortID)
}

func (c xrayRealityConfiguration) fingerprintName() string {
	return map[uint64]string{
		1: "chrome", 2: "firefox", 3: "safari", 4: "edge",
		5: "android", 6: "randomized",
	}[c.fingerprint]
}

func (c xrayRealityConfiguration) flowName() string {
	if c.flow == 2 {
		return "xtls-rprx-vision-udp443"
	}
	return "xtls-rprx-vision"
}

func (c hysteria2Configuration) authentication() string {
	return c.user + ":" + string(c.password)
}

func (c hysteria2Configuration) deferSNI() bool {
	// Version 1 is user/password auth only; raw-auth payloads are not accepted.
	return c.tlsMode == 2 && len(c.certificateSHA256) == 32 &&
		!allZero(c.certificateSHA256) && strings.HasSuffix(c.user, "@hy2")
}

func canonicalHostname(value string) bool {
	if len(value) < 3 || len(value) > 253 || value[0] == '.' ||
		value[len(value)-1] == '.' {
		return false
	}
	labelBytes := 0
	labelStarted := false
	alphabeticObserved := false
	previous := byte(0)
	dotObserved := false
	for index := 0; index < len(value); index++ {
		character := value[index]
		if character == '.' {
			if !labelStarted || previous == '-' || labelBytes > 63 {
				return false
			}
			dotObserved = true
			labelBytes = 0
			labelStarted = false
			previous = character
			continue
		}
		if !((character >= 'a' && character <= 'z') ||
			(character >= '0' && character <= '9') ||
			(character == '-' && labelStarted)) {
			return false
		}
		alphabeticObserved = alphabeticObserved ||
			(character >= 'a' && character <= 'z')
		labelBytes++
		if labelBytes > 63 {
			return false
		}
		labelStarted = true
		previous = character
	}
	return dotObserved && labelStarted && previous != '-' && alphabeticObserved
}

func canonicalIdentifier(value string, maximum int) bool {
	if len(value) == 0 || len(value) > maximum {
		return false
	}
	for index := 0; index < len(value); index++ {
		character := value[index]
		if !((character >= 'a' && character <= 'z') ||
			(character >= 'A' && character <= 'Z') ||
			(character >= '0' && character <= '9') ||
			character == '_' || character == '-' || character == '.' ||
			character == '@') {
			return false
		}
	}
	return true
}

func printable(value []byte) bool {
	for _, item := range value {
		if item < 0x20 || item > 0x7e {
			return false
		}
	}
	return true
}

func allZero(value []byte) bool {
	var aggregate byte
	for _, item := range value {
		aggregate |= item
	}
	return subtle.ConstantTimeByteEq(aggregate, 0) == 1
}

func validUUID(value []byte) bool {
	if len(value) != 16 || allZero(value) {
		return false
	}
	version := value[6] >> 4
	return version >= 1 && version <= 8 && value[8]&0xc0 == 0x80
}

func validEndpointAddress(address netip.Addr) bool {
	if !address.IsValid() || address.IsUnspecified() || address.IsLoopback() ||
		address.IsMulticast() || address.IsLinkLocalUnicast() || address.Is4In6() {
		return false
	}
	return true
}

func endpointMatchesPrepared(configured endpoint, prepared netip.AddrPort) bool {
	if !prepared.IsValid() || configured.port != prepared.Port() ||
		!validEndpointAddress(prepared.Addr()) {
		return false
	}
	return configured.hostname != "" || configured.address == prepared.Addr()
}

func wipe(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
