//go:build !windows

package main

import (
	"net"
	"net/netip"
)

func platformUDP(route *Route, remote netip.AddrPort) (net.PacketConn, func() error, udpSocketMode, error) {
	if route != nil {
		return nil, nil, udpSocketModeRouteConnected, errUnsupportedRoute
	}
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(remote))
	if err != nil {
		return nil, nil, udpSocketModeDirectConnected, err
	}
	return &connectedUDPConn{conn: conn}, func() error { return nil }, udpSocketModeDirectConnected, nil
}
