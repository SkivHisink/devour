package tun

import (
	"errors"
	"net/netip"

	"github.com/apernet/sing-tun/internal/winipcfg"
	"golang.org/x/sys/windows"
)

// DevourInet6Address returns the IPv6 prefixes this device kept after
// configure: none when Windows had no IPv6 stack for it. A stack built from
// the requested options instead binds an address that never reached the
// interface and fails on IPv6-disabled computers.
func (t *NativeTun) DevourInet6Address() []netip.Prefix {
	return t.options.Inet6Address
}

// An absent address is not proof that IPv6 is disabled. Only a successful
// complete interface-family snapshot with this live IPv4 LUID, no IPv6 row,
// and the precise IPv6 entry-not-found result permits IPv4-only operation.
// Access denied, an unknown/gone interface, and every other native failure
// retain the existing refusal. No global adapter/registry setting is changed.
func devourWindowsIPv6FamilyAbsent(luid winipcfg.LUID, queryErr error, rows []winipcfg.MibIPInterfaceRow, tableErr error) bool {
	if luid == 0 || !errors.Is(queryErr, windows.ERROR_NOT_FOUND) || tableErr != nil || len(rows) > 65536 {
		return false
	}
	ipv4Rows := 0
	for _, row := range rows {
		if row.InterfaceLUID != luid {
			continue
		}
		switch row.Family {
		case windows.AF_INET:
			ipv4Rows++
		case windows.AF_INET6:
			return false
		default:
			return false
		}
	}
	return ipv4Rows == 1
}
