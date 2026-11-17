/* SPDX-License-Identifier: MIT */

package main

import (
	"encoding/binary"
	"testing"
)

func TestDevourAmneziaHandoffParsesEveryFieldAndWipes(t *testing.T) {
	payload := validDevourAmneziaHandoff()
	decoded, ok := parseDevourAmneziaHandoff(payload)
	obfuscation := decoded.config.Obfuscation
	if !ok || decoded.listenPort != 51820 ||
		decoded.config.Endpoint.String() != "198.51.100.10:51820" ||
		obfuscation.Version != 2 || obfuscation.JunkPacketCount != 5 ||
		obfuscation.CookiePadding != 64 || obfuscation.DataPadding != 96 ||
		obfuscation.MessageHeaders[0] != 4136342092 ||
		obfuscation.MessageHeaders[3] != 3318813352 {
		t.Fatal("valid RBMA0001 payload was not decoded exactly")
	}
	decoded.wipe()
	if !allDevourZero(decoded.config.PrivateKey[:]) ||
		!allDevourZero(decoded.config.PeerPublicKey[:]) ||
		!allDevourZero(decoded.config.PresharedKey[:]) ||
		decoded.config.AllowedPrefixes != nil {
		t.Fatal("decoded RBMA0001 secrets were not wiped")
	}
}

func TestDevourAmneziaHandoffRejectsTampering(t *testing.T) {
	tests := []struct {
		name   string
		mutate func([]byte)
	}{
		{"magic", func(payload []byte) { payload[0] ^= 0xff }},
		{"total size", func(payload []byte) { payload[8]-- }},
		{"nested size", func(payload []byte) { payload[10]-- }},
		{"version", func(payload []byte) { binary.LittleEndian.PutUint32(payload[12:16], 3) }},
		{"reserved", func(payload []byte) { payload[60] = 1 }},
		{"duplicate header", func(payload []byte) { copy(payload[48:52], payload[44:48]) }},
		{"nested magic", func(payload []byte) { payload[64] ^= 0xff }},
		{"nested endpoint", func(payload []byte) { payload[64+122] = 127 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			payload := validDevourAmneziaHandoff()
			test.mutate(payload)
			decoded, ok := parseDevourAmneziaHandoff(payload)
			decoded.wipe()
			if ok {
				t.Fatal("tampered RBMA0001 payload accepted")
			}
		})
	}
}

func validDevourAmneziaHandoff() []byte {
	nested := validDevourNestedWireGuard()
	payload := make([]byte, rbmaHeaderSize+len(nested))
	copy(payload, rbmaMagic[:])
	putDevourU16(payload, 8, uint16(len(payload)))
	putDevourU16(payload, 10, uint16(len(nested)))
	values := []uint32{
		2, 5, 40, 1000, 128, 256, 64, 96,
		4136342092, 1554590791, 384387082, 3318813352,
	}
	for index, value := range values {
		binary.LittleEndian.PutUint32(
			payload[12+index*4:16+index*4], value)
	}
	copy(payload[rbmaHeaderSize:], nested)
	return payload
}

func validDevourNestedWireGuard() []byte {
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
	binary.LittleEndian.PutUint16(payload[offset:offset+2], value)
}
