//go:build windows

package main

import (
	"math/bits"
	"net"
	"net/netip"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ws2ipdef.h: IP_UNICAST_IF is not exported by x/sys/windows v0.47.0.
const windowsIPUnicastIF = 31

// Winsock interprets only the 0.0.0.0/8 range as an interface index.
const windowsMaximumInterfaceIndex = 0x00ffffff

var (
	windowsUDPIPHelper  = windows.NewLazySystemDLL("iphlpapi.dll")
	windowsUDPIndexProc = windowsUDPIPHelper.NewProc("ConvertInterfaceLuidToIndex")
	windowsUDPLUIDProc  = windowsUDPIPHelper.NewProc("ConvertInterfaceIndexToLuid")
)

type windowsUDPInterfaceOps struct {
	indexForLUID func(uint64) (uint32, error)
	luidForIndex func(uint32) (uint64, error)
	byIndex      func(int) (*net.Interface, error)
	addresses    func(*net.Interface) ([]net.Addr, error)
}

type windowsUDPSocketOps struct {
	setInt   func(windows.Handle, int, int, int) error
	getInt   func(windows.Handle, int, int) (int, error)
	sockName func(windows.Handle) (windows.Sockaddr, error)
	connect  func(windows.Handle, netip.AddrPort) error
	peerName func(windows.Handle) (windows.Sockaddr, error)
}

type windowsUDPBinding struct {
	luid   uint64
	index  uint32
	source netip.Addr
}

func windowsUDPIndexForLUID(luid uint64) (uint32, error) {
	if luid == 0 || windowsUDPIndexProc.Find() != nil {
		return 0, ErrRouteUnavailable
	}
	var index uint32
	result, _, _ := windowsUDPIndexProc.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&index)))
	if result != 0 || index == 0 || index > windowsMaximumInterfaceIndex {
		return 0, ErrRouteUnavailable
	}
	return index, nil
}

func windowsUDPLUIDForIndex(index uint32) (uint64, error) {
	if index == 0 || index > windowsMaximumInterfaceIndex || windowsUDPLUIDProc.Find() != nil {
		return 0, ErrRouteUnavailable
	}
	var luid uint64
	result, _, _ := windowsUDPLUIDProc.Call(uintptr(index), uintptr(unsafe.Pointer(&luid)))
	if result != 0 || luid == 0 {
		return 0, ErrRouteUnavailable
	}
	return luid, nil
}

func windowsCurrentUDPInterface(luid uint64, ops windowsUDPInterfaceOps) (uint32, []net.Addr, error) {
	if luid == 0 {
		return 0, nil, ErrRouteUnavailable
	}
	index, err := ops.indexForLUID(luid)
	if err != nil || index == 0 || index > windowsMaximumInterfaceIndex {
		return 0, nil, ErrRouteUnavailable
	}
	observedLUID, err := ops.luidForIndex(index)
	if err != nil || observedLUID != luid {
		return 0, nil, ErrRouteUnavailable
	}
	iface, err := ops.byIndex(int(index))
	if err != nil || iface == nil || iface.Index != int(index) ||
		iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
		return 0, nil, ErrRouteUnavailable
	}
	addresses, err := ops.addresses(iface)
	if err != nil {
		return 0, nil, ErrRouteUnavailable
	}
	// Index reuse while reading addresses must not turn a replacement NIC into
	// evidence for the original LUID. Repeat both directions after inspection.
	currentIndex, err := ops.indexForLUID(luid)
	if err != nil || currentIndex != index {
		return 0, nil, ErrRouteUnavailable
	}
	currentLUID, err := ops.luidForIndex(index)
	if err != nil || currentLUID != luid {
		return 0, nil, ErrRouteUnavailable
	}
	return index, addresses, nil
}

func windowsUsableUDPSource(source netip.Addr) bool {
	// IsGlobalUnicast includes RFC1918 tunnel sources; it excludes wildcard,
	// loopback, multicast and broadcast addresses. IPv4-mapped IPv6 is refused.
	return source.Is4() && source.IsGlobalUnicast() && !source.IsLoopback() && !source.IsLinkLocalUnicast()
}

func windowsInterfaceOwnsUDPSource(addresses []net.Addr, source netip.Addr) bool {
	for _, address := range addresses {
		var ip net.IP
		switch address := address.(type) {
		case *net.IPNet:
			if address != nil {
				ip = address.IP
			}
		case *net.IPAddr:
			if address != nil && address.Zone == "" {
				ip = address.IP
			}
		}
		if observed, ok := netip.AddrFromSlice(ip); ok && observed.Unmap() == source {
			return true
		}
	}
	return false
}

func windowsSelectUDPBinding(route Route, ops windowsUDPInterfaceOps) (windowsUDPBinding, error) {
	index, addresses, err := windowsCurrentUDPInterface(route.InterfaceID, ops)
	if err != nil {
		return windowsUDPBinding{}, ErrRouteUnavailable
	}
	for _, text := range route.SourceAddresses {
		source, err := netip.ParseAddr(text)
		if err == nil && windowsUsableUDPSource(source) && windowsInterfaceOwnsUDPSource(addresses, source) {
			return windowsUDPBinding{luid: route.InterfaceID, index: index, source: source}, nil
		}
	}
	return windowsUDPBinding{}, ErrRouteUnavailable
}

func windowsCheckUDPSource(binding windowsUDPBinding, ops windowsUDPInterfaceOps) error {
	if !windowsUsableUDPSource(binding.source) {
		return ErrRouteUnavailable
	}
	index, addresses, err := windowsCurrentUDPInterface(binding.luid, ops)
	if err != nil || index != binding.index || !windowsInterfaceOwnsUDPSource(addresses, binding.source) {
		return ErrRouteUnavailable
	}
	return nil
}

func windowsCheckUDPSocket(raw syscall.RawConn, binding windowsUDPBinding, port int,
	interfaces windowsUDPInterfaceOps, sockets windowsUDPSocketOps, initialize bool) error {
	if raw == nil || port <= 0 || port > 65535 || windowsCheckUDPSource(binding, interfaces) != nil {
		return ErrRouteUnavailable
	}
	checked := false
	err := raw.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		// Supported Windows Go architectures are little-endian. This is htonl,
		// not htons: IP_UNICAST_IF takes a DWORD in network byte order.
		if initialize && sockets.setInt(handle, windows.IPPROTO_IP, windowsIPUnicastIF,
			int(bits.ReverseBytes32(binding.index))) != nil {
			return
		}
		observed, err := sockets.getInt(handle, windows.IPPROTO_IP, windowsIPUnicastIF)
		if err != nil || observed != int(binding.index) {
			return
		}
		address, err := sockets.sockName(handle)
		local, ok := address.(*windows.SockaddrInet4)
		if err != nil || !ok || local == nil || local.Port != port ||
			netip.AddrFrom4(local.Addr) != binding.source {
			return
		}
		checked = true
	})
	if err != nil || !checked || windowsCheckUDPSource(binding, interfaces) != nil {
		return ErrRouteUnavailable
	}
	return nil
}

func windowsSockaddrMatchesRemote(address windows.Sockaddr, remote netip.AddrPort) bool {
	peer, ok := address.(*windows.SockaddrInet4)
	return ok && peer != nil && peer.Port == int(remote.Port()) && netip.AddrFrom4(peer.Addr) == remote.Addr()
}

func windowsConnectUDP(raw syscall.RawConn, remote netip.AddrPort, sockets windowsUDPSocketOps) error {
	if raw == nil || !remote.Addr().Is4() || remote.Port() == 0 {
		return ErrRouteUnavailable
	}
	connected := false
	err := raw.Control(func(fd uintptr) {
		handle := windows.Handle(fd)
		peer, peerErr := sockets.peerName(handle)
		if windowsSockaddrMatchesRemote(peer, remote) && peerErr == nil {
			connected = true
			return
		}
		if sockets.connect(handle, remote) != nil {
			return
		}
		peer, peerErr = sockets.peerName(handle)
		connected = peerErr == nil && windowsSockaddrMatchesRemote(peer, remote)
	})
	if err != nil || !connected {
		return ErrRouteUnavailable
	}
	return nil
}

func platformUDP(route *Route, remote netip.AddrPort) (net.PacketConn, func() error, udpSocketMode, error) {
	if !remote.Addr().Is4() || remote.Port() == 0 {
		return nil, nil, udpSocketModeUnknown, ErrRouteUnavailable
	}
	if route == nil {
		conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(remote))
		if err != nil {
			return nil, nil, udpSocketModeDirectConnected, ErrRouteUnavailable
		}
		return &connectedUDPConn{conn: conn}, func() error { return nil }, udpSocketModeDirectConnected, nil
	}
	interfaces := windowsUDPInterfaceOps{
		indexForLUID: windowsUDPIndexForLUID,
		luidForIndex: windowsUDPLUIDForIndex,
		byIndex:      net.InterfaceByIndex,
		addresses:    (*net.Interface).Addrs,
	}
	sockets := windowsUDPSocketOps{
		setInt: windows.SetsockoptInt, getInt: windows.GetsockoptInt, sockName: windows.Getsockname,
		connect: func(handle windows.Handle, remote netip.AddrPort) error {
			remote4 := remote.Addr().As4()
			return windows.Connect(handle, &windows.SockaddrInet4{Port: int(remote.Port()), Addr: remote4})
		},
		peerName: windows.Getpeername,
	}
	// Retain only the selected immutable identity, never the caller's Route
	// pointer or source slice. A later request cannot alter this socket's scope.
	binding, err := windowsSelectUDPBinding(*route, interfaces)
	if err != nil {
		return nil, nil, udpSocketModeRouteConnected, ErrRouteUnavailable
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IP(binding.source.AsSlice())})
	if err != nil {
		return nil, nil, udpSocketModeRouteConnected, ErrRouteUnavailable
	}
	local, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || local == nil || !local.IP.Equal(net.IP(binding.source.AsSlice())) || local.Zone != "" {
		_ = conn.Close()
		return nil, nil, udpSocketModeRouteConnected, ErrRouteUnavailable
	}
	port := local.Port
	raw, err := conn.SyscallConn()
	if err != nil || windowsCheckUDPSocket(raw, binding, port, interfaces, sockets, true) != nil {
		_ = conn.Close()
		return nil, nil, udpSocketModeRouteConnected, ErrRouteUnavailable
	}
	if windowsConnectUDP(raw, remote, sockets) != nil || windowsCheckUDPSocket(raw, binding, port, interfaces, sockets, false) != nil {
		_ = conn.Close()
		return nil, nil, udpSocketModeRouteConnected, ErrRouteUnavailable
	}
	// The common PacketConn wrapper must invoke this before every WriteTo and
	// must not expose SyscallConn, WriteMsgUDP or the underlying UDPConn.
	check := func() error {
		return windowsCheckUDPSocket(raw, binding, port, interfaces, sockets, false)
	}
	return &connectedUDPConn{conn: conn}, check, udpSocketModeRouteConnected, nil
}
