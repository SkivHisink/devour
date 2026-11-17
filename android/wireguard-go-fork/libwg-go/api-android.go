/* SPDX-License-Identifier: Apache-2.0
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 * Copyright (C) 2026 Devour contributors.
 */

package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"math"
	"sync"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type devourTunnelHandle struct {
	device     *device.Device
	listenPort uint16
	configured bool
}

var devourTunnelRegistry = struct {
	sync.Mutex
	handles map[int32]*devourTunnelHandle
}{handles: make(map[int32]*devourTunnelHandle)}

var devourSilentLogger = &device.Logger{
	Verbosef: device.DiscardLogf,
	Errorf:   device.DiscardLogf,
}

//export rbwgOpenEmpty
func rbwgOpenEmpty(tunFD C.int32_t, listenPort C.uint16_t) C.int32_t {
	fd := int(tunFD)
	tunDevice, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		_ = unix.Close(fd)
		return -1
	}

	wireGuardDevice := device.NewDevice(
		tunDevice,
		conn.NewStdNetBind(),
		devourSilentLogger,
	)
	wireGuardDevice.DisableSomeRoamingForBrokenMobileSemantics()
	if err := wireGuardDevice.DevourSetListenPortBeforeUp(uint16(listenPort)); err != nil {
		wireGuardDevice.Close()
		return -1
	}
	// No private key or peer exists yet. Up opens the two UDP sockets but
	// cannot emit a handshake before Java protects and binds those sockets.
	if err := wireGuardDevice.Up(); err != nil {
		wireGuardDevice.Close()
		return -1
	}

	devourTunnelRegistry.Lock()
	defer devourTunnelRegistry.Unlock()
	for candidate := int32(1); candidate < math.MaxInt32; candidate++ {
		if _, occupied := devourTunnelRegistry.handles[candidate]; occupied {
			continue
		}
		devourTunnelRegistry.handles[candidate] = &devourTunnelHandle{
			device:     wireGuardDevice,
			listenPort: uint16(listenPort),
		}
		return C.int32_t(candidate)
	}
	wireGuardDevice.Close()
	return -1
}

//export rbwgSocketV4
func rbwgSocketV4(handle C.int32_t) C.int32_t {
	return devourSocket(int32(handle), false)
}

//export rbwgSocketV6
func rbwgSocketV6(handle C.int32_t) C.int32_t {
	return devourSocket(int32(handle), true)
}

func devourSocket(handleID int32, ipv6 bool) C.int32_t {
	devourTunnelRegistry.Lock()
	defer devourTunnelRegistry.Unlock()
	handle := devourTunnelRegistry.handles[handleID]
	if handle == nil || handle.configured {
		return -1
	}
	peek, ok := handle.device.Bind().(conn.PeekLookAtSocketFd)
	if !ok {
		return -1
	}
	var fd int
	var err error
	if ipv6 {
		fd, err = peek.PeekLookAtSocketFd6()
	} else {
		fd, err = peek.PeekLookAtSocketFd4()
	}
	if err != nil || fd < 0 || fd > math.MaxInt32 {
		return -1
	}
	return C.int32_t(fd)
}

//export rbwgApplyBinary
func rbwgApplyBinary(
	handle C.int32_t,
	payload unsafe.Pointer,
	payloadSize C.int32_t,
) C.int32_t {
	if payload == nil || payloadSize < rbmhHeaderSize || payloadSize > rbmhMaximumSize {
		return 0
	}
	mutablePayload := C.GoBytes(payload, C.int(payloadSize))
	defer wipeDevourBytes(mutablePayload)
	decoded, ok := parseDevourHandoff(mutablePayload)
	if !ok {
		return 0
	}
	defer decoded.wipe()

	devourTunnelRegistry.Lock()
	defer devourTunnelRegistry.Unlock()
	tunnel := devourTunnelRegistry.handles[int32(handle)]
	if tunnel == nil || tunnel.configured || decoded.listenPort != tunnel.listenPort {
		return 0
	}
	if err := tunnel.device.DevourlyBinaryConfigOnce(&decoded.config); err != nil {
		return 0
	}
	tunnel.configured = true
	return 1
}

//export rbwgHealthy
func rbwgHealthy(handle C.int32_t) C.int32_t {
	devourTunnelRegistry.Lock()
	defer devourTunnelRegistry.Unlock()
	tunnel := devourTunnelRegistry.handles[int32(handle)]
	if tunnel == nil || !tunnel.configured {
		return 0
	}
	select {
	case <-tunnel.device.Wait():
		return 0
	default:
		return 1
	}
}

// rbwgAwaitStopped waits for the device's terminal channel without a timer.
// Snapshot before waiting so rbwgClose can remove and close the same device.
//
//export rbwgAwaitStopped
func rbwgAwaitStopped(handle C.int32_t) C.int32_t {
	devourTunnelRegistry.Lock()
	tunnel := devourTunnelRegistry.handles[int32(handle)]
	devourTunnelRegistry.Unlock()
	if tunnel != nil {
		<-tunnel.device.Wait()
	}
	return 1
}

//export rbwgClose
func rbwgClose(handle C.int32_t) {
	devourTunnelRegistry.Lock()
	tunnel := devourTunnelRegistry.handles[int32(handle)]
	delete(devourTunnelRegistry.handles, int32(handle))
	devourTunnelRegistry.Unlock()
	if tunnel != nil {
		tunnel.device.Close()
	}
}

func wipeDevourBytes(values []byte) {
	for index := range values {
		values[index] = 0
	}
}

func main() {}
