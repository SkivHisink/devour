//go:build windows

package internet

import (
	"errors"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPhysicalSocketSelectorCannotFollowAnAliasToTun(t *testing.T) {
	physical := windows.MibIfRow2{
		InterfaceLuid: 17, InterfaceIndex: 8, Type: 6,
		InterfaceAndOperStatusFlags: 1, OperStatus: 1, MediaConnectState: 1,
	}
	copy(physical.Alias[:], windows.StringToUTF16("Ethernet 2"))
	read := func(luid uint64) (windows.MibIfRow2, error) {
		if luid != 17 {
			t.Fatal("selector looked up an alias or another interface instead of its anchored LUID")
		}
		return physical, nil
	}
	if index, err := resolveDevourUnderlayIndex("devour-luid/17/Ethernet 2", read); err != nil || index != 8 {
		t.Fatalf("exact physical interface was refused: %d %v", index, err)
	}
	if err := verifyDevourUnderlayIndex("devour-luid/17/Ethernet 2", 8, read); err != nil {
		t.Fatal("unchanged physical index failed socket readback")
	}
	if err := verifyDevourUnderlayIndex("devour-luid/17/Ethernet 2", 9, read); err == nil {
		t.Fatal("an index recycled during socket binding retained physical authority")
	}
	for _, mutate := range []func(*windows.MibIfRow2){
		func(row *windows.MibIfRow2) { row.InterfaceLuid = 18 },
		func(row *windows.MibIfRow2) { row.InterfaceIndex = 0 },
		func(row *windows.MibIfRow2) { row.Type = 53 },
		func(row *windows.MibIfRow2) { row.Type = 131 },
		func(row *windows.MibIfRow2) { row.Type = 24 },
		func(row *windows.MibIfRow2) { row.Type = 55; row.InterfaceAndOperStatusFlags = 0 },
		func(row *windows.MibIfRow2) { row.OperStatus = 2 },
		func(row *windows.MibIfRow2) { row.MediaConnectState = 2 },
		func(row *windows.MibIfRow2) { row.InterfaceAndOperStatusFlags |= 2 },
		func(row *windows.MibIfRow2) { row.Alias[0] = 'R' },
	} {
		other := physical
		mutate(&other)
		if _, err := resolveDevourUnderlayIndex("devour-luid/17/Ethernet 2", func(uint64) (windows.MibIfRow2, error) { return other, nil }); err == nil {
			t.Fatal("changed, virtual or unavailable interface retained physical socket authority")
		}
	}
	if _, err := resolveDevourUnderlayIndex("devour-luid/17/Ethernet 2", func(uint64) (windows.MibIfRow2, error) {
		return windows.MibIfRow2{}, errors.New("removed physical adapter")
	}); err == nil {
		t.Fatal("a vanished LUID fell back to an alias")
	}
	for _, selector := range []string{"devour-luid/0/Ethernet 2", "devour-luid/017/Ethernet 2", "devour-luid/-1/Ethernet 2", "devour-luid/17/", "devour-luid/18446744073709551616/Ethernet 2"} {
		if _, err := resolveDevourUnderlayIndex(selector, func(uint64) (windows.MibIfRow2, error) {
			t.Fatal("invalid interface selector reached native lookup")
			return physical, nil
		}); err == nil {
			t.Fatal("malformed physical identity was accepted")
		}
	}
}
