/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2018-2023 WireGuard LLC. All Rights Reserved.
 * Copyright (C) 2026 Devour contributors.
 */

package main

/*
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
*/
import "C"

import (
	"math"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

var devourleSilentLogger = &device.Logger{
	Verbosef: device.DiscardLogf,
	Errorf:   device.DiscardLogf,
}

type devourleTunnelHandle struct {
	device *device.Device
}

var devourleTunnelRegistry = struct {
	sync.Mutex
	handles map[int32]*devourleTunnelHandle
}{
	handles: make(map[int32]*devourleTunnelHandle),
}

//export rbwgAppleTurnOn
func rbwgAppleTurnOn(payload *C.uint8_t, payloadLength C.size_t, tunFd int32) int32 {
	if payload == nil || payloadLength < rbmhHeaderSize ||
		payloadLength > rbmhMaximumSize {
		return -1
	}

	mutablePayload := C.GoBytes(unsafe.Pointer(payload), C.int(payloadLength))
	C.memset(unsafe.Pointer(payload), 0, payloadLength)
	defer wipeDevourBytes(mutablePayload)
	decoded, ok := parseDevourHandoff(mutablePayload)
	if !ok {
		return -1
	}
	defer decoded.wipe()

	duplicateTunFd, err := unix.Dup(int(tunFd))
	if err != nil {
		return -1
	}
	if err := unix.SetNonblock(duplicateTunFd, true); err != nil {
		_ = unix.Close(duplicateTunFd)
		return -1
	}
	nativeTunDevice, err := tun.CreateTUNFromFile(
		os.NewFile(uintptr(duplicateTunFd), "/dev/tun"),
		0)
	if err != nil {
		_ = unix.Close(duplicateTunFd)
		return -1
	}
	tunDevice := newDevourleDeferredTunEvents(nativeTunDevice)

	wireGuardDevice := device.NewDevice(
		tunDevice,
		conn.NewStdNetBind(),
		devourleSilentLogger)
	wireGuardDevice.DisableSomeRoamingForBrokenMobileSemantics()
	if err := wireGuardDevice.DevourSetListenPortBeforeUp(decoded.listenPort); err != nil {
		wireGuardDevice.Close()
		return -1
	}
	if err := wireGuardDevice.Up(); err != nil {
		wireGuardDevice.Close()
		return -1
	}
	if err := wireGuardDevice.DevourlyBinaryConfigOnce(&decoded.config); err != nil {
		wireGuardDevice.Close()
		return -1
	}
	tunDevice.activateEvents()

	devourleTunnelRegistry.Lock()
	defer devourleTunnelRegistry.Unlock()
	for candidate := int32(0); candidate < math.MaxInt32; candidate++ {
		if _, occupied := devourleTunnelRegistry.handles[candidate]; occupied {
			continue
		}
		devourleTunnelRegistry.handles[candidate] = &devourleTunnelHandle{
			device: wireGuardDevice,
		}
		return candidate
	}
	wireGuardDevice.Close()
	return -1
}

//export rbwgAppleTurnOff
func rbwgAppleTurnOff(handle int32) {
	devourleTunnelRegistry.Lock()
	owned := devourleTunnelRegistry.handles[handle]
	delete(devourleTunnelRegistry.handles, handle)
	devourleTunnelRegistry.Unlock()
	if owned != nil {
		owned.device.Close()
	}
}

//export rbwgAppleBumpSockets
func rbwgAppleBumpSockets(handle int32) {
	devourleTunnelRegistry.Lock()
	owned := devourleTunnelRegistry.handles[handle]
	devourleTunnelRegistry.Unlock()
	if owned == nil {
		return
	}
	go func() {
		for attempt := 0; attempt < 10; attempt++ {
			if err := owned.device.BindUpdate(); err == nil {
				owned.device.SendKeepalivesToPeersWithCurrentKeypair()
				return
			}
			time.Sleep(time.Second / 2)
		}
	}()
}

func wipeDevourBytes(values []byte) {
	for index := range values {
		values[index] = 0
	}
}

func main() {}
