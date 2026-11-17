package awgapi

/*
#include <stdint.h>
*/
import "C"

import (
	"math"
	"sync"
	"time"
	"unsafe"

	"app.devour.client/a1-go-engines/tunmux"
	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

type devourAmneziaTunnelMuxBinding struct {
	port   *tunmux.AmneziaPort
	tunnel *devourAmneziaTunnelHandle
}

// Protected by the existing registry lock; mux handles never recycle.
var devourAmneziaTunnelNextMuxHandle int32

// Ports of AmneziaWG devices opened on a shared tun mux, by tunnel handle.
var devourAmneziaTunnelPorts = struct {
	sync.Mutex
	ports map[int32]*devourAmneziaTunnelMuxBinding
}{ports: make(map[int32]*devourAmneziaTunnelMuxBinding)}

// rbawgOpenOnMux is rbawgOpenEmpty on an inactive mux port instead of the tun
// itself, so it can be authenticated as a hot reserve before it carries traffic.
//
//export rbawgOpenOnMux
func rbawgOpenOnMux(mux C.int32_t, listenPort C.uint16_t) C.int32_t {
	m := tunmux.Lookup(int32(mux))
	if m == nil {
		return -1
	}
	port, err := m.AttachAmnezia()
	if err != nil {
		return -1
	}
	awgDevice := device.NewDevice(port, conn.NewStdNetBind(), devourAmneziaSilentLogger)
	awgDevice.DisableSomeRoamingForBrokenMobileSemantics()
	if err := awgDevice.DevourSetListenPortBeforeUp(uint16(listenPort)); err != nil {
		awgDevice.Close()
		return -1
	}
	if err := awgDevice.Up(); err != nil {
		awgDevice.Close()
		return -1
	}

	devourAmneziaTunnelRegistry.Lock()
	defer devourAmneziaTunnelRegistry.Unlock()
	devourAmneziaTunnelPorts.Lock()
	defer devourAmneziaTunnelPorts.Unlock()
	// Forget ports of devices rbawgClose already closed.
	for handle := range devourAmneziaTunnelPorts.ports {
		if _, alive := devourAmneziaTunnelRegistry.handles[handle]; !alive {
			delete(devourAmneziaTunnelPorts.ports, handle)
		}
	}
	for devourAmneziaTunnelNextMuxHandle < math.MaxInt32 {
		devourAmneziaTunnelNextMuxHandle++
		candidate := devourAmneziaTunnelNextMuxHandle
		if _, occupied := devourAmneziaTunnelRegistry.handles[candidate]; occupied {
			continue
		}
		devourAmneziaTunnelRegistry.handles[candidate] = &devourAmneziaTunnelHandle{
			device:     awgDevice,
			listenPort: uint16(listenPort),
		}
		devourAmneziaTunnelPorts.ports[candidate] = &devourAmneziaTunnelMuxBinding{port: port, tunnel: devourAmneziaTunnelRegistry.handles[candidate]}
		return C.int32_t(candidate)
	}
	awgDevice.Close()
	return -1
}

func devourAmneziaTunnelBinding(handle C.int32_t) *devourAmneziaTunnelMuxBinding {
	devourAmneziaTunnelRegistry.Lock()
	defer devourAmneziaTunnelRegistry.Unlock()
	devourAmneziaTunnelPorts.Lock()
	defer devourAmneziaTunnelPorts.Unlock()
	binding := devourAmneziaTunnelPorts.ports[int32(handle)]
	if binding == nil || devourAmneziaTunnelRegistry.handles[int32(handle)] != binding.tunnel {
		return nil
	}
	return binding
}

func devourAmneziaTunnelPort(handle C.int32_t) *tunmux.AmneziaPort {
	if binding := devourAmneziaTunnelBinding(handle); binding != nil {
		return binding.port
	}
	return nil
}

// rbawgMuxActivate makes this device the one that receives tun packets.
//
//export rbawgMuxActivate
func rbawgMuxActivate(handle C.int32_t) C.int32_t {
	port := devourAmneziaTunnelPort(handle)
	if port == nil || port.Activate() != nil {
		return 0
	}
	return 1
}

//export rbawgMuxIsActive
func rbawgMuxIsActive(handle C.int32_t) C.int32_t {
	if port := devourAmneziaTunnelPort(handle); port != nil && port.IsActive() {
		return 1
	}
	return 0
}

// rbawgSetKeepalive keeps an idle reserve's session fresh (0 restores none).
//
//export rbawgSetKeepalive
func rbawgSetKeepalive(handle C.int32_t, seconds C.uint16_t) C.int32_t {
	devourAmneziaTunnelRegistry.Lock()
	defer devourAmneziaTunnelRegistry.Unlock()
	tunnel := devourAmneziaTunnelRegistry.handles[int32(handle)]
	if tunnel == nil || !tunnel.configured {
		return 0
	}
	tunnel.device.DevourSetKeepalive(uint16(seconds))
	return 1
}

// rbawgSetAddressMap is rbwgSetAddressMap for AmneziaWG ports.
//
//export rbawgSetAddressMap
func rbawgSetAddressMap(handle C.int32_t, encoded *C.uint8_t, length C.int32_t) C.int32_t {
	port := devourAmneziaTunnelPort(handle)
	if port == nil || length < 0 || length > 4096 || (length > 0 && encoded == nil) {
		return 0
	}
	var data []byte
	if length > 0 {
		data = C.GoBytes(unsafe.Pointer(encoded), C.int(length))
	}
	if port.SetAddressMap(data) != nil {
		return 0
	}
	return 1
}

//export rbawgProbe
func rbawgProbe(handle C.int32_t, localIPv4 *C.uint8_t) C.int32_t {
	port := devourAmneziaTunnelPort(handle)
	if port == nil || localIPv4 == nil {
		return -1
	}
	return C.int32_t(port.ProbeIPv4(C.GoBytes(unsafe.Pointer(localIPv4), 4), 1500*time.Millisecond))
}

//export rbawgProbeEntry
func rbawgProbeEntry(handle C.int32_t) C.int32_t {
	binding := devourAmneziaTunnelBinding(handle)
	if binding == nil {
		return -1
	}
	devourAmneziaTunnelRegistry.Lock()
	configured := binding.tunnel.configured
	devourAmneziaTunnelRegistry.Unlock()
	if !configured {
		return -1
	}
	return C.int32_t(binding.tunnel.device.DevourProbeEntry(1500 * time.Millisecond))
}
