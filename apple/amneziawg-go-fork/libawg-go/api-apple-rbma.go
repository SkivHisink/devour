/* SPDX-License-Identifier: MIT */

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

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/apple/devourawg"
)

var devourleAmneziaSilentLogger = &device.Logger{
	Verbosef: device.DiscardLogf,
	Errorf:   device.DiscardLogf,
}

type devourleAmneziaTunnelHandle struct {
	device *device.Device
}

var devourleAmneziaTunnelRegistry = struct {
	sync.Mutex
	handles map[int32]*devourleAmneziaTunnelHandle
}{handles: make(map[int32]*devourleAmneziaTunnelHandle)}

//export rbawgAppleTurnOn
func rbawgAppleTurnOn(
	payload *C.uint8_t,
	payloadLength C.size_t,
	tunFD int32,
) int32 {
	if payload == nil || payloadLength < 202 || payloadLength > 990 {
		return -1
	}
	mutablePayload := C.GoBytes(unsafe.Pointer(payload), C.int(payloadLength))
	C.memset(unsafe.Pointer(payload), 0, payloadLength)
	defer wipeDevourAmneziaBytes(mutablePayload)
	decoded, ok := devourawg.Parse(mutablePayload)
	if !ok {
		return -1
	}
	defer decoded.Wipe()

	duplicateTunFD, err := unix.Dup(int(tunFD))
	if err != nil {
		return -1
	}
	if err := unix.SetNonblock(duplicateTunFD, true); err != nil {
		_ = unix.Close(duplicateTunFD)
		return -1
	}
	nativeTunDevice, err := tun.CreateTUNFromFile(
		os.NewFile(uintptr(duplicateTunFD), "/dev/tun"), 0)
	if err != nil {
		_ = unix.Close(duplicateTunFD)
		return -1
	}
	tunDevice := newDevourleAmneziaDeferredTunEvents(nativeTunDevice)
	awgDevice := device.NewDevice(
		tunDevice,
		conn.NewStdNetBind(),
		devourleAmneziaSilentLogger)
	awgDevice.DisableSomeRoamingForBrokenMobileSemantics()
	if err := awgDevice.DevourSetListenPortBeforeUp(decoded.ListenPort); err != nil {
		awgDevice.Close()
		return -1
	}
	if err := awgDevice.Up(); err != nil {
		awgDevice.Close()
		return -1
	}
	if err := awgDevice.DevourlyBinaryConfigOnce(&decoded.Config); err != nil {
		awgDevice.Close()
		return -1
	}
	tunDevice.activateEvents()

	devourleAmneziaTunnelRegistry.Lock()
	defer devourleAmneziaTunnelRegistry.Unlock()
	for candidate := int32(0); candidate < math.MaxInt32; candidate++ {
		if _, occupied :=
			devourleAmneziaTunnelRegistry.handles[candidate]; occupied {
			continue
		}
		devourleAmneziaTunnelRegistry.handles[candidate] =
			&devourleAmneziaTunnelHandle{device: awgDevice}
		return candidate
	}
	awgDevice.Close()
	return -1
}

//export rbawgAppleTurnOff
func rbawgAppleTurnOff(handle int32) {
	devourleAmneziaTunnelRegistry.Lock()
	owned := devourleAmneziaTunnelRegistry.handles[handle]
	delete(devourleAmneziaTunnelRegistry.handles, handle)
	devourleAmneziaTunnelRegistry.Unlock()
	if owned != nil {
		owned.device.Close()
	}
}

//export rbawgAppleBumpSockets
func rbawgAppleBumpSockets(handle int32) {
	devourleAmneziaTunnelRegistry.Lock()
	owned := devourleAmneziaTunnelRegistry.handles[handle]
	devourleAmneziaTunnelRegistry.Unlock()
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

func wipeDevourAmneziaBytes(values []byte) {
	for index := range values {
		values[index] = 0
	}
}
