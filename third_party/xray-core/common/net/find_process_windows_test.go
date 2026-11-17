//go:build windows

package net

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func processTable(s *searcher, address netip.Addr, port uint16, owners ...uint32) []byte {
	data := make([]byte, 4+s.itemSize*len(owners))
	binary.LittleEndian.PutUint32(data, uint32(len(owners)))
	for index, pid := range owners {
		row := data[4+index*s.itemSize : 4+(index+1)*s.itemSize]
		if s.tcpState >= 0 {
			binary.LittleEndian.PutUint32(row[s.tcpState:], 5)
		}
		copy(row[s.ip:s.ip+s.ipSize], address.AsSlice())
		binary.BigEndian.PutUint16(row[s.port:], port)
		binary.LittleEndian.PutUint32(row[s.pid:], pid)
	}
	return data
}

func TestWindowsProcessOwnerTablesRejectAmbiguityAndMalformedInput(t *testing.T) {
	for _, family := range []AddressFamily{AddressFamilyIPv4, AddressFamilyIPv6} {
		address := netip.MustParseAddr("192.0.2.10")
		wildcard := netip.IPv4Unspecified()
		if family == AddressFamilyIPv6 {
			address = netip.MustParseAddr("2001:db8::10")
			wildcard = netip.IPv6Unspecified()
		}
		for _, network := range []Network{Network_TCP, Network_UDP} {
			s := newSearcher(network, family)
			for _, tableAddress := range []netip.Addr{address, wildcard} {
				if network == Network_TCP && tableAddress.IsUnspecified() {
					continue
				}
				if pid, err := s.Search(processTable(s, tableAddress, 40123, 7, 7), address, 40123); err != nil || pid != 7 {
					t.Fatalf("unique owner failed for %v/%v: %d %v", network, family, pid, err)
				}
				if _, err := s.Search(processTable(s, tableAddress, 40123, 7, 8), address, 40123); err == nil {
					t.Fatal("ambiguous table selected the first executable")
				}
			}
			valid := processTable(s, address, 40123, 7)
			for _, invalid := range [][]byte{nil, {1}, valid[:len(valid)-1]} {
				if _, err := s.Search(invalid, address, 40123); err == nil {
					t.Fatal("malformed process table was accepted")
				}
			}
			if _, err := s.Search(valid, address, 40124); err == nil {
				t.Fatal("another source port matched")
			}
		}
	}
}
