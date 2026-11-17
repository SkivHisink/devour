package wgapi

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
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

type devourTunnelMuxBinding struct {
	port   *tunmux.WireGuardPort
	tunnel *devourTunnelHandle
}

// Protected by the existing registry lock; mux handles never recycle.
var devourTunnelNextMuxHandle int32

// Ports of WireGuard devices opened on a shared tun mux, by tunnel handle.
var devourTunnelPorts = struct {
	sync.Mutex
	ports map[int32]*devourTunnelMuxBinding
}{ports: make(map[int32]*devourTunnelMuxBinding)}

// rbtunMuxOpen takes ownership of the VpnService tun descriptor and returns a
// mux id that every engine package can attach to.
//
//export rbtunMuxOpen
func rbtunMuxOpen(tunFD C.int32_t) C.int32_t {
	fd := int(tunFD)
	tunDevice, _, err := tun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		// The verified factory consumes ownership on success and failure.
		return -1
	}
	m := tunmux.New(tunDevice)
	id := tunmux.Register(m)
	if id < 0 {
		_ = m.Close()
	}
	return C.int32_t(id)
}

// rbtunMuxClose closes the tun and detaches every engine still attached.
//
//export rbtunMuxClose
func rbtunMuxClose(mux C.int32_t) {
	if m := tunmux.Unregister(int32(mux)); m != nil {
		_ = m.Close()
	}
}

// rbwgOpenOnMux is rbwgOpenEmpty on an inactive mux port instead of the tun
// itself, so it can be authenticated as a hot reserve before it carries traffic.
//
//export rbwgOpenOnMux
func rbwgOpenOnMux(mux C.int32_t, listenPort C.uint16_t) C.int32_t {
	m := tunmux.Lookup(int32(mux))
	if m == nil {
		return -1
	}
	port, err := m.AttachWireGuard()
	if err != nil {
		return -1
	}
	wireGuardDevice := device.NewDevice(port, conn.NewStdNetBind(), devourSilentLogger)
	wireGuardDevice.DisableSomeRoamingForBrokenMobileSemantics()
	if err := wireGuardDevice.DevourSetListenPortBeforeUp(uint16(listenPort)); err != nil {
		wireGuardDevice.Close()
		return -1
	}
	if err := wireGuardDevice.Up(); err != nil {
		wireGuardDevice.Close()
		return -1
	}

	devourTunnelRegistry.Lock()
	defer devourTunnelRegistry.Unlock()
	devourTunnelPorts.Lock()
	defer devourTunnelPorts.Unlock()
	// Forget ports of devices rbwgClose already closed.
	for handle := range devourTunnelPorts.ports {
		if _, alive := devourTunnelRegistry.handles[handle]; !alive {
			delete(devourTunnelPorts.ports, handle)
		}
	}
	for devourTunnelNextMuxHandle < math.MaxInt32 {
		devourTunnelNextMuxHandle++
		candidate := devourTunnelNextMuxHandle
		if _, occupied := devourTunnelRegistry.handles[candidate]; occupied {
			continue
		}
		devourTunnelRegistry.handles[candidate] = &devourTunnelHandle{
			device:     wireGuardDevice,
			listenPort: uint16(listenPort),
		}
		devourTunnelPorts.ports[candidate] = &devourTunnelMuxBinding{port: port, tunnel: devourTunnelRegistry.handles[candidate]}
		return C.int32_t(candidate)
	}
	wireGuardDevice.Close()
	return -1
}

func devourTunnelBinding(handle C.int32_t) *devourTunnelMuxBinding {
	devourTunnelRegistry.Lock()
	defer devourTunnelRegistry.Unlock()
	devourTunnelPorts.Lock()
	defer devourTunnelPorts.Unlock()
	binding := devourTunnelPorts.ports[int32(handle)]
	if binding == nil || devourTunnelRegistry.handles[int32(handle)] != binding.tunnel {
		return nil
	}
	return binding
}

func devourTunnelPort(handle C.int32_t) *tunmux.WireGuardPort {
	if binding := devourTunnelBinding(handle); binding != nil {
		return binding.port
	}
	return nil
}

// rbwgMuxActivate makes this device the one that receives tun packets.
//
//export rbwgMuxActivate
func rbwgMuxActivate(handle C.int32_t) C.int32_t {
	port := devourTunnelPort(handle)
	if port == nil || port.Activate() != nil {
		return 0
	}
	return 1
}

//export rbwgMuxIsActive
func rbwgMuxIsActive(handle C.int32_t) C.int32_t {
	if port := devourTunnelPort(handle); port != nil && port.IsActive() {
		return 1
	}
	return 0
}

// rbwgSetKeepalive keeps an idle reserve's session fresh (0 restores none).
//
//export rbwgSetKeepalive
func rbwgSetKeepalive(handle C.int32_t, seconds C.uint16_t) C.int32_t {
	devourTunnelRegistry.Lock()
	defer devourTunnelRegistry.Unlock()
	tunnel := devourTunnelRegistry.handles[int32(handle)]
	if tunnel == nil || !tunnel.configured {
		return 0
	}
	tunnel.device.DevourSetKeepalive(uint16(seconds))
	return 1
}

// rbwgSetAddressMap installs the tun<->engine address rewrite of a port whose
// entry gave the device other addresses than the tun has; call it before the
// port carries traffic (see tunmux.Port.SetAddressMap).
//
//export rbwgSetAddressMap
func rbwgSetAddressMap(handle C.int32_t, encoded *C.uint8_t, length C.int32_t) C.int32_t {
	port := devourTunnelPort(handle)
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

//export rbwgProbe
func rbwgProbe(handle C.int32_t, localIPv4 *C.uint8_t) C.int32_t {
	port := devourTunnelPort(handle)
	if port == nil || localIPv4 == nil {
		return -1
	}
	return C.int32_t(port.ProbeIPv4(C.GoBytes(unsafe.Pointer(localIPv4), 4), 1500*time.Millisecond))
}

//export rbwgProbeEntry
func rbwgProbeEntry(handle C.int32_t) C.int32_t {
	binding := devourTunnelBinding(handle)
	if binding == nil {
		return -1
	}
	devourTunnelRegistry.Lock()
	configured := binding.tunnel.configured
	devourTunnelRegistry.Unlock()
	if !configured {
		return -1
	}
	return C.int32_t(binding.tunnel.device.DevourProbeEntry(1500 * time.Millisecond))
}
