package router

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

func TestUDPProcessWitnessTracksOnlyItsEffectiveRoute(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray-routing-v1.json")
	store := func(prefixes string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(`{"schema":1,"prefixes":`+prefixes+`}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	store(`[]`)
	owner := net.SourceProcessIdentity{PID: 7, StartedAt: 11, AbsolutePath: "C:/Apps/known.exe"}
	matcher := &ProcessNameMatcher{RoutingSnapshot: path, MatchUnresolved: true}
	capture := makeDevourProcessCapture(matcher,
		func(net.Destination) net.SourceProcessIdentity { return owner },
		func(path string) (string, error) { return path, nil })
	destination := net.UDPDestination(net.ParseAddress("198.51.100.7"), 443)
	first := capture(net.Destination{}, destination)
	if first.Process != owner || first.Epoch != "unmatched" {
		t.Fatal("valid owner/policy witness was unavailable")
	}
	store(`["203.0.113.4/32"]`)
	if unrelated := capture(net.Destination{}, destination); unrelated != first {
		t.Fatal("learning an unrelated site changed the flow's effective routing witness")
	}
	store(`["198.51.100.7/32"]`)
	second := capture(net.Destination{}, destination)
	if first.Epoch == second.Epoch || second.Process != owner {
		t.Fatal("newly selected destination reused an older direct flow epoch")
	}
	store(`["198.51.100.7/32","2001:db8::1/128"]`)
	if unrelated := capture(net.Destination{}, destination); unrelated != second {
		t.Fatal("unrelated IPv6 learning retired an established selected destination")
	}
	store(`[]`)
	if removed := capture(net.Destination{}, destination); removed != first {
		t.Fatal("removing this destination did not restore its direct routing witness")
	}
	matcher.AbsPaths = []string{owner.AbsolutePath}
	selected := capture(net.Destination{}, destination)
	store(`["198.51.100.7/32"]`)
	if selected.Epoch != "matched" || capture(net.Destination{}, destination) != selected {
		t.Fatal("site learning changed an already selected application's effective proxy route")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	matcher.AbsPaths = nil
	unknown := capture(net.Destination{}, destination)
	if unknown.Process != owner || unknown.Epoch != "matched" {
		t.Fatal("missing snapshot retained direct UDP authority")
	}
	alias := makeDevourProcessCapture(&ProcessNameMatcher{MatchUnresolved: true},
		func(net.Destination) net.SourceProcessIdentity { return owner },
		func(string) (string, error) { return "D:/Retargeted/known.exe", nil })
	if witness := alias(net.Destination{}, destination); !witness.Process.Unresolved || witness.Epoch != "matched" {
		t.Fatal("changed loaded-image spelling retained direct UDP authority")
	}
}

func TestUDPProcessWitnessTracksIPv6DestinationSelection(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray-routing-v1.json")
	owner := net.SourceProcessIdentity{PID: 7, StartedAt: 11, AbsolutePath: "C:/Apps/known.exe"}
	capture := makeDevourProcessCapture(&ProcessNameMatcher{RoutingSnapshot: path, MatchUnresolved: true},
		func(net.Destination) net.SourceProcessIdentity { return owner },
		func(path string) (string, error) { return path, nil })
	destination := net.UDPDestination(net.ParseAddress("2001:db8::7"), 443)
	for _, step := range []struct{ snapshot, epoch string }{
		{`{"schema":1,"prefixes":[]}`, "unmatched"},
		{`{"schema":1,"prefixes":["2001:db8::8/128"]}`, "unmatched"},
		{`{"schema":1,"prefixes":["2001:db8::/64"]}`, "matched"},
		{`{"schema":1,"prefixes":[]}`, "unmatched"},
		{`invalid`, "matched"},
	} {
		if err := os.WriteFile(path, []byte(step.snapshot), 0600); err != nil {
			t.Fatal(err)
		}
		if witness := capture(net.Destination{}, destination); witness.Epoch != step.epoch || witness.Process != owner {
			t.Fatalf("unexpected IPv6 flow witness: %+v", witness)
		}
	}
}
