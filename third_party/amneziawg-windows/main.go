/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.
 */

package main

/*
#include <stdint.h>
typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t firewall_mode;
    uint32_t reserved;
    const uint16_t *sealed_operation_id;
} DevourManagedAwgStartV1;
typedef struct {
    uint32_t size;
    uint32_t version;
    uint32_t firewall_mode;
    uint32_t reserved;
    const uint16_t *sealed_operation_id;
    uint64_t selected_underlay_luid;
    uint32_t selected_underlay_if_index;
    uint32_t selected_underlay_family;
} DevourManagedAwgStartV2;
*/
import "C"

import (
	"golang.org/x/crypto/curve25519"
	"golang.org/x/sys/windows"

	"crypto/rand"
	"unsafe"
)

//export WireGuardTunnelService
func WireGuardTunnelService(confString16 *uint16, nameString16 *uint16) bool {
	// Legacy configuration text cannot select firewall/route authority.
	return false
}

// The capability and mode are an ABI, never configuration text. The caller
// validates the protected operation record before exposing its configuration.
//
//export DevourAgentManagedAwgCapabilityV1
func DevourAgentManagedAwgCapabilityV1() C.uint64_t {
	return 0
}

//export DevourAgentManagedAwgTunnelServiceV1
func DevourAgentManagedAwgTunnelServiceV1(confString16 *uint16, nameString16 *uint16, request *C.DevourManagedAwgStartV1) bool {
	return false
}

//export DevourAgentManagedAwgCapabilityV2
func DevourAgentManagedAwgCapabilityV2() C.uint64_t {
	return C.uint64_t((uint64(40) << 32) | (uint64(2) << 16) | 1)
}

//export DevourAgentManagedAwgTunnelServiceV2
func DevourAgentManagedAwgTunnelServiceV2(confString16 *uint16, nameString16 *uint16, request *C.DevourManagedAwgStartV2) bool {
	if request == nil || request.size != 40 || request.version != 2 || request.firewall_mode != 1 || request.reserved != 0 || request.sealed_operation_id == nil || confString16 == nil || nameString16 == nil {
		return false
	}
	underlay := managedUnderlay{luid: uint64(request.selected_underlay_luid), index: uint32(request.selected_underlay_if_index), family: uint32(request.selected_underlay_family)}
	if !underlay.valid() {
		return false
	}
	operation := windows.UTF16PtrToString((*uint16)(unsafe.Pointer(request.sealed_operation_id)))
	if len(operation) != 36 {
		return false
	}
	for i, c := range []byte(operation) {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	UseFixedGUIDInsteadOfDeterministic = true
	return runWithManagedUnderlay(windows.UTF16PtrToString(confString16), windows.UTF16PtrToString(nameString16), underlay) == nil
}

//export WireGuardGenerateKeypair
func WireGuardGenerateKeypair(publicKey *byte, privateKey *byte) {
	publicKeyArray := (*[32]byte)(unsafe.Pointer(publicKey))
	privateKeyArray := (*[32]byte)(unsafe.Pointer(privateKey))
	n, err := rand.Read(privateKeyArray[:])
	if err != nil || n != len(privateKeyArray) {
		panic("Unable to generate random bytes")
	}
	privateKeyArray[0] &= 248
	privateKeyArray[31] = (privateKeyArray[31] & 127) | 64

	curve25519.ScalarBaseMult(publicKeyArray, privateKeyArray)
}

func main() {}
