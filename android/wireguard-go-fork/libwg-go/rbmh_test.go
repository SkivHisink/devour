/* SPDX-License-Identifier: Apache-2.0 */

package main

import "testing"

func TestDevourHandoffParsesAndWipes(t *testing.T) {
	payload := validDevourHandoff()
	decoded, ok := parseDevourHandoff(payload)
	if !ok || decoded.listenPort != 51820 || decoded.config.Endpoint.String() != "198.51.100.10:51820" ||
		len(decoded.config.AllowedPrefixes) != 2 || !decoded.config.HasPresharedKey {
		t.Fatal("valid RBMH0001 payload was not decoded exactly")
	}
	decoded.wipe()
	if !allDevourZero(decoded.config.PrivateKey[:]) ||
		!allDevourZero(decoded.config.PeerPublicKey[:]) ||
		!allDevourZero(decoded.config.PresharedKey[:]) || decoded.config.AllowedPrefixes != nil {
		t.Fatal("decoded RBMH0001 secrets were not wiped")
	}
}

func TestDevourHandoffRejectsMalformedInput(t *testing.T) {
	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"empty", func([]byte) []byte { return nil }},
		{"magic", func(payload []byte) []byte { payload[0] ^= 0xff; return payload }},
		{"length", func(payload []byte) []byte { payload[8]--; return payload }},
		{"version", func(payload []byte) []byte { payload[10] = 3; return payload }},
		{"flags", func(payload []byte) []byte { payload[11] = 2; return payload }},
		{"reserved", func(payload []byte) []byte { payload[24] = 1; return payload }},
		{"private key", func(payload []byte) []byte {
			for index := 26; index < 58; index++ {
				payload[index] = 0
			}
			return payload
		}},
		{"psk conflict", func(payload []byte) []byte { payload[11] = 0; return payload }},
		{"mtu", func(payload []byte) []byte { putDevourU16(payload, 14, 1279); return payload }},
		{"endpoint", func(payload []byte) []byte { payload[122] = 127; return payload }},
		{"IPv4 padding", func(payload []byte) []byte { payload[126] = 1; return payload }},
		{"duplicate interface", func(payload []byte) []byte {
			payload = insertDevourBytes(payload, 156, payload[138:156])
			payload[20] = 2
			putDevourU16(payload, 8, uint16(len(payload)))
			return payload
		}},
		{"duplicate dns", func(payload []byte) []byte {
			payload = insertDevourBytes(payload, 173, payload[156:173])
			payload[21] = 2
			putDevourU16(payload, 8, uint16(len(payload)))
			return payload
		}},
		{"missing IPv6 default", func(payload []byte) []byte {
			payload = payload[:191]
			payload[22] = 1
			putDevourU16(payload, 8, uint16(len(payload)))
			return payload
		}},
		{"trailing", func(payload []byte) []byte { return append(payload, 0) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := test.mutate(validDevourHandoff())
			decoded, ok := parseDevourHandoff(payload)
			decoded.wipe()
			if ok {
				t.Fatal("malformed RBMH0001 payload was accepted")
			}
		})
	}
}

func validDevourHandoff() []byte {
	payload := make([]byte, 209)
	copy(payload, rbmhMagic[:])
	putDevourU16(payload, 8, uint16(len(payload)))
	payload[10] = 2
	payload[11] = rbmhPresharedKeyFlag
	putDevourU16(payload, 12, 51820)
	putDevourU16(payload, 14, 1280)
	putDevourU16(payload, 16, 51820)
	putDevourU16(payload, 18, 25)
	payload[20], payload[21], payload[22], payload[23] = 1, 1, 2, 4
	for index := 26; index < 58; index++ {
		payload[index] = byte(index - 25)
		payload[index+32] = byte(index + 7)
		payload[index+64] = byte(index + 71)
	}
	copy(payload[122:126], []byte{198, 51, 100, 10})
	offset := rbmhHeaderSize
	payload[offset], payload[offset+1] = 4, 24
	copy(payload[offset+2:offset+6], []byte{10, 0, 0, 2})
	offset += rbmhPrefixSize
	payload[offset] = 4
	copy(payload[offset+1:offset+5], []byte{1, 1, 1, 1})
	offset += rbmhAddressSize
	payload[offset], payload[offset+1] = 4, 0
	offset += rbmhPrefixSize
	payload[offset], payload[offset+1] = 6, 0
	return payload
}

func putDevourU16(payload []byte, offset int, value uint16) {
	payload[offset] = byte(value)
	payload[offset+1] = byte(value >> 8)
}

func insertDevourBytes(payload []byte, offset int, inserted []byte) []byte {
	result := make([]byte, len(payload)+len(inserted))
	copy(result, payload[:offset])
	copy(result[offset:], inserted)
	copy(result[offset+len(inserted):], payload[offset:])
	return result
}
