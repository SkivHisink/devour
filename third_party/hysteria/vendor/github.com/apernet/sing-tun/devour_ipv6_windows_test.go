package tun

import (
	"net/netip"
	"testing"

	"github.com/apernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

func TestDevourInet6AddressReportsWhatTheDeviceKept(t *testing.T) {
	prefix := netip.MustParsePrefix("2001::ffff:ffff:ffff:fff1/126")
	kept := &NativeTun{options: Options{Inet6Address: []netip.Prefix{prefix}}}
	if got := kept.DevourInet6Address(); len(got) != 1 || got[0] != prefix {
		t.Fatal("device lost the IPv6 prefix it kept")
	}
	// configure() clears the options when Windows has no IPv6 stack for it.
	if got := (&NativeTun{options: Options{}}).DevourInet6Address(); len(got) != 0 {
		t.Fatal("device without IPv6 reported a prefix the stack would bind")
	}
}

func TestDevourIPv6FamilyAbsentRequiresPositiveNativeProof(t *testing.T) {
	const luid winipcfg.LUID = 41
	v4 := winipcfg.MibIPInterfaceRow{InterfaceLUID: luid, Family: windows.AF_INET}
	v6 := winipcfg.MibIPInterfaceRow{InterfaceLUID: luid, Family: windows.AF_INET6}
	for _, tc := range []struct {
		name     string
		queryErr error
		rows     []winipcfg.MibIPInterfaceRow
		tableErr error
		want     bool
	}{
		{"disabled-with-live-ipv4", windows.ERROR_NOT_FOUND, []winipcfg.MibIPInterfaceRow{v4}, nil, true},
		{"ipv6-enabled", nil, []winipcfg.MibIPInterfaceRow{v4, v6}, nil, false},
		{"missing-address-is-not-disabled-family", windows.ERROR_NOT_FOUND, []winipcfg.MibIPInterfaceRow{v4, v6}, nil, false},
		{"access-denied", windows.ERROR_ACCESS_DENIED, []winipcfg.MibIPInterfaceRow{v4}, nil, false},
		{"snapshot-denied", windows.ERROR_NOT_FOUND, []winipcfg.MibIPInterfaceRow{v4}, windows.ERROR_ACCESS_DENIED, false},
		{"gone-interface", windows.ERROR_NOT_FOUND, nil, nil, false},
		{"wrong-interface", windows.ERROR_NOT_FOUND, []winipcfg.MibIPInterfaceRow{{InterfaceLUID: luid + 1, Family: windows.AF_INET}}, nil, false},
		{"ambiguous-snapshot", windows.ERROR_NOT_FOUND, []winipcfg.MibIPInterfaceRow{v4, v4}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := devourWindowsIPv6FamilyAbsent(luid, tc.queryErr, tc.rows, tc.tableErr); got != tc.want {
				t.Fatalf("family absence = %v, want %v", got, tc.want)
			}
		})
	}
}
