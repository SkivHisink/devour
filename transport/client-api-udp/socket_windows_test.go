//go:build windows

package main

import (
	"errors"
	"net"
	"net/netip"
	"testing"

	"golang.org/x/sys/windows"
)

type fakeWindowsUDPRaw struct {
	fail  bool
	skip  bool
	calls int
}

func (raw *fakeWindowsUDPRaw) Control(fn func(uintptr)) error {
	raw.calls++
	if raw.fail {
		return errors.New("private native failure")
	}
	if !raw.skip {
		fn(42)
	}
	return nil
}

func (*fakeWindowsUDPRaw) Read(func(uintptr) bool) error {
	return errors.New("unexpected raw read")
}

func (*fakeWindowsUDPRaw) Write(func(uintptr) bool) error {
	return errors.New("unexpected raw write")
}

type fakeWindowsUDPState struct {
	luid                   uint64
	index                  uint32
	iface                  net.Interface
	addresses              []net.Addr
	indexFailure           bool
	luidFailure            bool
	interfaceFailure       bool
	addressesFailure       bool
	setFailure             bool
	getFailure             bool
	nameFailure            bool
	connectFailure         bool
	peerFailure            bool
	preservePeer           bool
	observedIndex          int
	local                  windows.Sockaddr
	peer                   windows.Sockaddr
	setValues              []int
	optionCalls            int
	socketCalls            []string
	changeAfterAddresses   func()
	changeAfterSocketCheck func()
}

func newFakeWindowsUDPState() *fakeWindowsUDPState {
	return &fakeWindowsUDPState{
		luid:          0x123456789,
		index:         0x010203,
		iface:         net.Interface{Index: 0x010203, Flags: net.FlagUp},
		addresses:     []net.Addr{&net.IPNet{IP: net.IPv4(10, 66, 0, 2), Mask: net.CIDRMask(32, 32)}},
		observedIndex: 0x010203,
		local:         &windows.SockaddrInet4{Port: 44000, Addr: [4]byte{10, 66, 0, 2}},
		peer:          &windows.SockaddrInet4{Port: 8443, Addr: [4]byte{8, 8, 8, 8}},
	}
}

func (state *fakeWindowsUDPState) route() Route {
	return Route{InterfaceID: state.luid, SourceAddresses: []string{"10.66.0.2"}}
}

func (state *fakeWindowsUDPState) interfaces() windowsUDPInterfaceOps {
	return windowsUDPInterfaceOps{
		indexForLUID: func(uint64) (uint32, error) {
			if state.indexFailure {
				return 0, errors.New("private index failure")
			}
			return state.index, nil
		},
		luidForIndex: func(uint32) (uint64, error) {
			if state.luidFailure {
				return 0, errors.New("private LUID failure")
			}
			return state.luid, nil
		},
		byIndex: func(int) (*net.Interface, error) {
			if state.interfaceFailure {
				return nil, errors.New("private interface failure")
			}
			return &state.iface, nil
		},
		addresses: func(*net.Interface) ([]net.Addr, error) {
			if state.addressesFailure {
				return nil, errors.New("private addresses failure")
			}
			addresses := state.addresses
			if state.changeAfterAddresses != nil {
				state.changeAfterAddresses()
			}
			return addresses, nil
		},
	}
}

func (state *fakeWindowsUDPState) sockets(t *testing.T) windowsUDPSocketOps {
	return windowsUDPSocketOps{
		setInt: func(handle windows.Handle, level, option, value int) error {
			state.socketCalls = append(state.socketCalls, "set")
			if handle != 42 || level != windows.IPPROTO_IP || option != windowsIPUnicastIF {
				t.Fatal("incorrect socket identity or IP_UNICAST_IF parameters")
			}
			state.setValues = append(state.setValues, value)
			if state.setFailure {
				return errors.New("private setsockopt failure")
			}
			return nil
		},
		getInt: func(handle windows.Handle, level, option int) (int, error) {
			state.socketCalls = append(state.socketCalls, "get")
			state.optionCalls++
			if handle != 42 || level != windows.IPPROTO_IP || option != windowsIPUnicastIF {
				t.Fatal("incorrect socket option readback parameters")
			}
			if state.getFailure {
				return 0, errors.New("private getsockopt failure")
			}
			return state.observedIndex, nil
		},
		sockName: func(handle windows.Handle) (windows.Sockaddr, error) {
			state.socketCalls = append(state.socketCalls, "sock")
			if handle != 42 {
				t.Fatal("incorrect getsockname handle")
			}
			if state.nameFailure {
				return nil, errors.New("private getsockname failure")
			}
			if state.changeAfterSocketCheck != nil {
				state.changeAfterSocketCheck()
			}
			return state.local, nil
		},
		connect: func(handle windows.Handle, remote netip.AddrPort) error {
			state.socketCalls = append(state.socketCalls, "connect")
			if handle != 42 || remote != netip.MustParseAddrPort("8.8.8.8:8443") {
				t.Fatal("incorrect native connect target")
			}
			if state.connectFailure {
				return errors.New("private connect failure")
			}
			if !state.preservePeer {
				state.peer = &windows.SockaddrInet4{Port: int(remote.Port()), Addr: remote.Addr().As4()}
			}
			return nil
		},
		peerName: func(handle windows.Handle) (windows.Sockaddr, error) {
			state.socketCalls = append(state.socketCalls, "peer")
			if handle != 42 {
				t.Fatal("incorrect getpeername handle")
			}
			if state.peerFailure {
				return nil, errors.New("private peer failure")
			}
			return state.peer, nil
		},
	}
}

func TestWindowsUDPSelectsOnlySuppliedOwnedLiteralIPv4(t *testing.T) {
	state := newFakeWindowsUDPState()
	route := state.route()
	route.SourceAddresses = []string{"vpn.invalid", "::ffff:10.66.0.2", "10.66.0.3", "10.66.0.2"}
	binding, err := windowsSelectUDPBinding(route, state.interfaces())
	if err != nil || binding.luid != state.luid || binding.index != state.index ||
		binding.source != netip.MustParseAddr("10.66.0.2") {
		t.Fatal("exact RFC1918 route source was not selected")
	}
	for _, source := range []string{"vpn.invalid", "10.66.0.2:443", "10.66.0.2/32", "10.66.0.2%7",
		" 10.66.0.2", "::ffff:10.66.0.2", "2001:db8::1", "0.0.0.0", "127.0.0.1",
		"224.0.0.1", "255.255.255.255", "10.66.0.3"} {
		route.SourceAddresses = []string{source}
		if _, err := windowsSelectUDPBinding(route, state.interfaces()); err != ErrRouteUnavailable {
			t.Fatal("invalid or foreign source was accepted")
		}
	}
	route.SourceAddresses = nil
	if _, err := windowsSelectUDPBinding(route, state.interfaces()); err != ErrRouteUnavailable {
		t.Fatal("missing source fell back to the interface default")
	}
}

func TestWindowsUDPInterfaceIdentityFailuresAreClosed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeWindowsUDPState)
	}{
		{"index lookup", func(s *fakeWindowsUDPState) { s.indexFailure = true }},
		{"inverse lookup", func(s *fakeWindowsUDPState) { s.luidFailure = true }},
		{"interface lookup", func(s *fakeWindowsUDPState) { s.interfaceFailure = true }},
		{"addresses lookup", func(s *fakeWindowsUDPState) { s.addressesFailure = true }},
		{"zero index", func(s *fakeWindowsUDPState) { s.index = 0 }},
		{"non-index encoding", func(s *fakeWindowsUDPState) { s.index = 0x01000000 }},
		{"inverse LUID mismatch", func(s *fakeWindowsUDPState) { s.luid++ }},
		{"interface index mismatch", func(s *fakeWindowsUDPState) { s.iface.Index++ }},
		{"down", func(s *fakeWindowsUDPState) { s.iface.Flags = 0 }},
		{"loopback", func(s *fakeWindowsUDPState) { s.iface.Flags |= net.FlagLoopback }},
		{"missing addresses", func(s *fakeWindowsUDPState) { s.addresses = nil }},
		{"foreign address", func(s *fakeWindowsUDPState) {
			s.addresses = []net.Addr{&net.IPAddr{IP: net.IPv4(10, 66, 0, 3)}}
		}},
		{"index changed during lookup", func(s *fakeWindowsUDPState) {
			s.changeAfterAddresses = func() { s.index++ }
		}},
		{"LUID changed during lookup", func(s *fakeWindowsUDPState) {
			s.changeAfterAddresses = func() { s.luid++ }
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state := newFakeWindowsUDPState()
			route := state.route()
			test.mutate(state)
			if _, err := windowsSelectUDPBinding(route, state.interfaces()); err != ErrRouteUnavailable {
				t.Fatal("untrusted native identity did not return the fixed route error")
			}
		})
	}
	state := newFakeWindowsUDPState()
	route := state.route()
	route.InterfaceID = 0
	if _, err := windowsSelectUDPBinding(route, state.interfaces()); err != ErrRouteUnavailable {
		t.Fatal("zero LUID was accepted")
	}
}

func TestWindowsUDPSocketUsesDWORDNetworkOrderAndChecksEveryTime(t *testing.T) {
	state := newFakeWindowsUDPState()
	binding, err := windowsSelectUDPBinding(state.route(), state.interfaces())
	if err != nil {
		t.Fatal("fixture selection failed")
	}
	raw := &fakeWindowsUDPRaw{}
	if windowsCheckUDPSocket(raw, binding, 44000, state.interfaces(), state.sockets(t), true) != nil ||
		len(state.setValues) != 1 || uint32(state.setValues[0]) != 0x03020100 {
		t.Fatal("IP_UNICAST_IF did not use the complete network-order DWORD")
	}
	for range 3 {
		if windowsCheckUDPSocket(raw, binding, 44000, state.interfaces(), state.sockets(t), false) != nil {
			t.Fatal("unchanged socket validation failed")
		}
	}
	if state.optionCalls != 4 || raw.calls != 4 || len(state.setValues) != 1 {
		t.Fatal("per-write checks were cached or silently reset the socket option")
	}
	state.observedIndex = 0
	if windowsCheckUDPSocket(raw, binding, 44000, state.interfaces(), state.sockets(t), false) != ErrRouteUnavailable ||
		len(state.setValues) != 1 {
		t.Fatal("a socket reset to the default route was repaired or accepted")
	}
}

func TestWindowsUDPSocketReadbackAndPostBindOwnershipFailClosed(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*fakeWindowsUDPState, *fakeWindowsUDPRaw)
	}{
		{"set failure", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) { s.setFailure = true }},
		{"get failure", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) { s.getFailure = true }},
		{"name failure", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) { s.nameFailure = true }},
		{"wrong option", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) { s.observedIndex++ }},
		{"network order readback", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) { s.observedIndex = 0x03020100 }},
		{"wildcard source", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) {
			s.local = &windows.SockaddrInet4{Port: 44000}
		}},
		{"changed source", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) {
			s.local = &windows.SockaddrInet4{Port: 44000, Addr: [4]byte{10, 66, 0, 3}}
		}},
		{"changed port", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) {
			s.local = &windows.SockaddrInet4{Port: 44001, Addr: [4]byte{10, 66, 0, 2}}
		}},
		{"IPv6 socket", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) { s.local = &windows.SockaddrInet6{} }},
		{"nil socket address", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) { s.local = nil }},
		{"closed control", func(_ *fakeWindowsUDPState, raw *fakeWindowsUDPRaw) { raw.fail = true }},
		{"missing control callback", func(_ *fakeWindowsUDPState, raw *fakeWindowsUDPRaw) { raw.skip = true }},
		{"source removed after bind", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) {
			s.changeAfterSocketCheck = func() { s.addresses = nil }
		}},
		{"LUID replaced after bind", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) {
			s.changeAfterSocketCheck = func() { s.luid++ }
		}},
		{"interface down after bind", func(s *fakeWindowsUDPState, _ *fakeWindowsUDPRaw) {
			s.changeAfterSocketCheck = func() { s.iface.Flags = 0 }
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			state := newFakeWindowsUDPState()
			binding, err := windowsSelectUDPBinding(state.route(), state.interfaces())
			if err != nil {
				t.Fatal("fixture selection failed")
			}
			raw := &fakeWindowsUDPRaw{}
			test.mutate(state, raw)
			if windowsCheckUDPSocket(raw, binding, 44000, state.interfaces(), state.sockets(t), true) != ErrRouteUnavailable {
				t.Fatal("native socket failure did not return the fixed route error")
			}
		})
	}
}

func TestWindowsUDPConnectReadbackAndOrdering(t *testing.T) {
	state := newFakeWindowsUDPState()
	binding, err := windowsSelectUDPBinding(state.route(), state.interfaces())
	if err != nil {
		t.Fatal("fixture selection failed")
	}
	raw := &fakeWindowsUDPRaw{}
	state.peer = nil
	if windowsCheckUDPSocket(raw, binding, 44000, state.interfaces(), state.sockets(t), true) != nil ||
		windowsConnectUDP(raw, netip.MustParseAddrPort("8.8.8.8:8443"), state.sockets(t)) != nil ||
		windowsCheckUDPSocket(raw, binding, 44000, state.interfaces(), state.sockets(t), false) != nil {
		t.Fatal("connect with readback failed")
	}
	expected := []string{"set", "get", "sock", "peer", "connect", "peer", "get", "sock"}
	if len(state.socketCalls) != len(expected) {
		t.Fatalf("unexpected socket operation count: %#v", state.socketCalls)
	}
	for i, name := range expected {
		if state.socketCalls[i] != name {
			t.Fatalf("socket operation order changed: %#v", state.socketCalls)
		}
	}
	for _, test := range []struct {
		name   string
		mutate func(*fakeWindowsUDPState)
	}{
		{"connect failure", func(s *fakeWindowsUDPState) { s.connectFailure = true; s.peer = nil }},
		{"peer failure", func(s *fakeWindowsUDPState) { s.peerFailure = true }},
		{"wrong peer port", func(s *fakeWindowsUDPState) {
			s.preservePeer = true
			s.peer = &windows.SockaddrInet4{Port: 443, Addr: [4]byte{8, 8, 8, 8}}
		}},
		{"wrong peer address", func(s *fakeWindowsUDPState) {
			s.preservePeer = true
			s.peer = &windows.SockaddrInet4{Port: 8443, Addr: [4]byte{8, 8, 4, 4}}
		}},
		{"nil peer", func(s *fakeWindowsUDPState) { s.preservePeer = true; s.peer = nil }},
		{"IPv6 peer", func(s *fakeWindowsUDPState) { s.preservePeer = true; s.peer = &windows.SockaddrInet6{} }},
	} {
		t.Run(test.name, func(t *testing.T) {
			state := newFakeWindowsUDPState()
			raw := &fakeWindowsUDPRaw{}
			test.mutate(state)
			if windowsConnectUDP(raw, netip.MustParseAddrPort("8.8.8.8:8443"), state.sockets(t)) != ErrRouteUnavailable {
				t.Fatal("connected UDP peer readback failure was accepted")
			}
		})
	}
}
