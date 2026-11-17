package router

import (
	"bytes"
	"encoding/json"
	"io"
	"net/netip"
	"os"

	"github.com/xtls/xray-core/common/net"
)

const (
	devourRoutingSnapshotMaxBytes    = 128 * 1024
	devourRoutingSnapshotMaxPrefixes = 1024
)

// matchDevourRoutingSnapshot keeps destinations captured by the service's current
// site snapshot on the proxy route. An unavailable or invalid snapshot must never
// turn a previously protected destination into a direct connection.
func matchDevourRoutingSnapshot(path string, targets []net.IP) bool {
	// The service owns the protected parent directory and replaces regular files
	// atomically. Reject a final symlink and a changed file identity rather than
	// following a replacement to an unrelated file.
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() > devourRoutingSnapshotMaxBytes {
		return true
	}
	file, err := os.Open(path)
	if err != nil {
		return true
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) || opened.Size() > devourRoutingSnapshotMaxBytes {
		return true
	}
	// Read one byte beyond the limit so a growing file cannot hide extra data
	// behind a successful decode of its first JSON object.
	data, err := io.ReadAll(io.LimitReader(file, devourRoutingSnapshotMaxBytes+1))
	if err != nil || len(data) > devourRoutingSnapshotMaxBytes || int64(len(data)) != opened.Size() {
		return true
	}
	after, err := file.Stat()
	if err != nil || after.Size() != opened.Size() {
		return true
	}
	prefixes, valid := parseDevourRoutingSnapshot(data)
	if !valid {
		return true
	}
	for _, target := range targets {
		address, valid := netip.AddrFromSlice(target)
		if !valid {
			return true
		}
		// net.IP commonly represents IPv4 with 16 bytes. Prefix containment must
		// still use the IPv4 address family, not IPv4-mapped IPv6 semantics.
		address = address.Unmap()
		for _, prefix := range prefixes {
			if prefix.Contains(address) {
				return true
			}
		}
	}
	return false
}

func parseDevourRoutingSnapshot(data []byte) ([]netip.Prefix, bool) {
	if len(data) > devourRoutingSnapshotMaxBytes {
		return nil, false
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, false
	}
	var prefixes []netip.Prefix
	var schemaSeen, prefixesSeen bool
	for decoder.More() {
		token, err = decoder.Token()
		if err != nil {
			return nil, false
		}
		key, valid := token.(string)
		if !valid {
			return nil, false
		}
		switch key {
		case "schema":
			if schemaSeen {
				return nil, false
			}
			schemaSeen = true
			token, err = decoder.Token()
			if err != nil || token != json.Number("1") {
				return nil, false
			}
		case "prefixes":
			if prefixesSeen {
				return nil, false
			}
			prefixesSeen = true
			token, err = decoder.Token()
			if err != nil || token != json.Delim('[') {
				return nil, false
			}
			for decoder.More() {
				if len(prefixes) >= devourRoutingSnapshotMaxPrefixes {
					return nil, false
				}
				token, err = decoder.Token()
				if err != nil {
					return nil, false
				}
				text, valid := token.(string)
				if !valid {
					return nil, false
				}
				prefix, err := netip.ParsePrefix(text)
				if err != nil || prefix.Addr().Is4In6() || prefix.Addr() != prefix.Masked().Addr() {
					return nil, false
				}
				prefixes = append(prefixes, prefix)
			}
			token, err = decoder.Token()
			if err != nil || token != json.Delim(']') {
				return nil, false
			}
		default:
			return nil, false
		}
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') || !schemaSeen || !prefixesSeen {
		return nil, false
	}
	if _, err = decoder.Token(); err != io.EOF {
		return nil, false
	}
	return prefixes, true
}
