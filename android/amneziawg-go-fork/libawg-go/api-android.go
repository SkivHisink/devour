/* SPDX-License-Identifier: MIT */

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

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"golang.org/x/sys/unix"
)

type devourAmneziaTunnelHandle struct {
	device     *device.Device
	listenPort uint16
	configured bool
}

var devourAmneziaTunnelRegistry = struct {
	sync.Mutex
	handles map[int32]*devourAmneziaTunnelHandle
}{handles: make(map[int32]*devourAmneziaTunnelHandle)}

var devourAmneziaSilentLogger = &device.Logger{
	Verbosef: device.DiscardLogf,
	Errorf:   device.DiscardLogf,
}

//export rbawgOpenEmpty
func rbawgOpenEmpty(tunFD C.int32_t, listenPort C.uint16_t) C.int32_t {
	fd := int(tunFD)
	tunDevice, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		_ = unix.Close(fd)
		return -1
	}
	awgDevice := device.NewDevice(
		tunDevice, conn.NewStdNetBind(), devourAmneziaSilentLogger)
	awgDevice.DisableSomeRoamingForBrokenMobileSemantics()
	if err := awgDevice.DevourSetListenPortBeforeUp(uint16(listenPort)); err != nil {
		awgDevice.Close()
		return -1
	}
	// Up creates empty UDP sockets only. Credentials and peers are applied after
	// Java has protected and bound both sockets to the selected underlay.
	if err := awgDevice.Up(); err != nil {
		awgDevice.Close()
		return -1
	}

	devourAmneziaTunnelRegistry.Lock()
	defer devourAmneziaTunnelRegistry.Unlock()
	for candidate := int32(1); candidate < math.MaxInt32; candidate++ {
		if _, occupied := devourAmneziaTunnelRegistry.handles[candidate]; occupied {
			continue
		}
		devourAmneziaTunnelRegistry.handles[candidate] =
			&devourAmneziaTunnelHandle{
				device: awgDevice, listenPort: uint16(listenPort),
			}
		return C.int32_t(candidate)
	}
	awgDevice.Close()
	return -1
}

//export rbawgSocketV4
func rbawgSocketV4(handle C.int32_t) C.int32_t {
	return devourAmneziaSocket(int32(handle), false)
}

//export rbawgSocketV6
func rbawgSocketV6(handle C.int32_t) C.int32_t {
	return devourAmneziaSocket(int32(handle), true)
}

func devourAmneziaSocket(handleID int32, ipv6 bool) C.int32_t {
	devourAmneziaTunnelRegistry.Lock()
	defer devourAmneziaTunnelRegistry.Unlock()
	handle := devourAmneziaTunnelRegistry.handles[handleID]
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

//export rbawgApplyBinary
func rbawgApplyBinary(
	handle C.int32_t,
	payload unsafe.Pointer,
	payloadSize C.int32_t,
) C.int32_t {
	if payload == nil || payloadSize < rbmaHeaderSize ||
		payloadSize > rbmaMaximumSize {
		return 0
	}
	mutablePayload := C.GoBytes(payload, C.int(payloadSize))
	defer wipeDevourBytes(mutablePayload)
	decoded, ok := parseDevourAmneziaHandoff(mutablePayload)
	if !ok {
		return 0
	}
	defer decoded.wipe()

	devourAmneziaTunnelRegistry.Lock()
	defer devourAmneziaTunnelRegistry.Unlock()
	tunnel := devourAmneziaTunnelRegistry.handles[int32(handle)]
	if tunnel == nil || tunnel.configured ||
		decoded.listenPort != tunnel.listenPort {
		return 0
	}
	if err := tunnel.device.DevourlyBinaryConfigOnce(
		&decoded.config); err != nil {
		return 0
	}
	tunnel.configured = true
	return 1
}

//export rbawgHealthy
func rbawgHealthy(handle C.int32_t) C.int32_t {
	devourAmneziaTunnelRegistry.Lock()
	defer devourAmneziaTunnelRegistry.Unlock()
	tunnel := devourAmneziaTunnelRegistry.handles[int32(handle)]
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

// rbawgAwaitStopped waits for the device's terminal channel without a timer.
// Snapshot before waiting so rbawgClose can remove and close the same device.
//
//export rbawgAwaitStopped
func rbawgAwaitStopped(handle C.int32_t) C.int32_t {
	devourAmneziaTunnelRegistry.Lock()
	tunnel := devourAmneziaTunnelRegistry.handles[int32(handle)]
	devourAmneziaTunnelRegistry.Unlock()
	if tunnel != nil {
		<-tunnel.device.Wait()
	}
	return 1
}

//export rbawgClose
func rbawgClose(handle C.int32_t) {
	devourAmneziaTunnelRegistry.Lock()
	tunnel := devourAmneziaTunnelRegistry.handles[int32(handle)]
	delete(devourAmneziaTunnelRegistry.handles, int32(handle))
	devourAmneziaTunnelRegistry.Unlock()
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
