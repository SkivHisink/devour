package router

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	routingsession "github.com/xtls/xray-core/features/routing/session"
)

func TestProcessTuplePreservesBothIPFamiliesAndTransports(t *testing.T) {
	for _, address := range []string{"192.0.2.7", "2001:db8::7"} {
		for _, network := range []net.Network{net.Network_TCP, net.Network_UDP} {
			source := net.Destination{Network: network, Address: net.ParseAddress(address), Port: 42123}
			ctx := &routingsession.Context{
				Inbound:  &session.Inbound{Source: source},
				Outbound: &session.Outbound{Target: source},
			}
			matcher := NewProcessNameMatcher([]string{"C:/Apps/selected.exe", "unresolved/"})
			matcher.resolvePath = func(path string) (string, error) { return path, nil }
			calls := 0
			matcher.findProcess = func(got net.Destination) (int, string, string, error) {
				calls++
				if got != source {
					t.Fatalf("source tuple changed: got %v want %v", got, source)
				}
				return 42, "selected", "C:/Apps/selected.exe", nil
			}
			if !matcher.Apply(ctx) || calls != 1 {
				t.Fatal("full-path selector did not perform exactly one tuple lookup")
			}
			matcher.findProcess = func(net.Destination) (int, string, string, error) {
				return 0, "", "", errors.New("ambiguous owner")
			}
			if !matcher.Apply(ctx) {
				t.Fatal("unresolved identity could reach the inverse direct fallback")
			}
			matcher = NewProcessNameMatcher([]string{"C:/Apps/selected.exe"})
			matcher.findProcess = func(net.Destination) (int, string, string, error) {
				return 0, "", "", errors.New("unavailable owner")
			}
			if matcher.Apply(ctx) {
				t.Fatal("unresolved identity matched a bypass executable")
			}
		}
	}
}

func TestProcessFullPathNeverMatchesBasenameOrSibling(t *testing.T) {
	matcher := NewProcessNameMatcher([]string{"C:/Apps/Selected.exe"})
	matcher.resolvePath = func(path string) (string, error) { return path, nil }
	if len(matcher.AbsPaths) != 1 || len(matcher.ProcessNames) != 0 || len(matcher.Folders) != 0 {
		t.Fatal("full executable path broadened to basename or directory")
	}
	if matcher.matchIdentity(42, "Selected", "D:/Apps/Selected.exe") ||
		matcher.matchIdentity(42, "Selected", "C:/Apps/Selected.exe.evil") ||
		matcher.matchIdentity(42, "Selected", "C:/Apps/Selected.exe/child.exe") {
		t.Fatal("an executable outside the exact selected path matched")
	}
	want := runtime.GOOS == "windows"
	if got := matcher.matchIdentity(42, "selected", "c:/apps/selected.EXE"); got != want {
		t.Fatalf("platform path identity comparison: got %v want %v", got, want)
	}
}

func TestProcessRoutingSnapshotIsAnIndependentLiveOrCondition(t *testing.T) {
	path := filepath.Join(t.TempDir(), "xray-routing-v1.json")
	if err := os.WriteFile(path, []byte(`{"schema":1,"prefixes":["198.51.100.7/32"]}`), 0600); err != nil {
		t.Fatal(err)
	}
	source := net.TCPDestination(net.ParseAddress("192.0.2.7"), 42123)
	ctx := &routingsession.Context{
		Inbound:  &session.Inbound{Source: source},
		Outbound: &session.Outbound{Target: net.TCPDestination(net.ParseAddress("198.51.100.7"), 443)},
	}
	matcher := NewProcessNameMatcher([]string{"C:/Apps/selected.exe", "unresolved/", "devour-policy/" + path})
	matcher.resolvePath = func(path string) (string, error) { return path, nil }
	calls := 0
	matcher.findProcess = func(net.Destination) (int, string, string, error) {
		calls++
		return 42, "other", "C:/Apps/other.exe", nil
	}
	if !matcher.Apply(ctx) || calls != 0 {
		t.Fatal("a learned site required an executable or inspectable domain match")
	}
	if err := os.WriteFile(path, []byte(`{"schema":1,"prefixes":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	if matcher.Apply(ctx) || calls != 1 {
		t.Fatal("updated snapshot was ignored for a positively identified unselected executable")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !matcher.Apply(ctx) || calls != 1 {
		t.Fatal("missing routing policy enabled direct traffic")
	}
}

func TestProcessImageAliasesCannotChangeTheFrozenSelectedPath(t *testing.T) {
	selected := "C:/Program Files/Selected/app.exe"
	for _, inverse := range []bool{false, true} {
		selectors := []string{selected}
		if inverse {
			selectors = append(selectors, "unresolved/")
		}
		matcher := NewProcessNameMatcher(selectors)
		for _, actual := range []string{"C:/PROGRA~1/Selected/app.exe", "C:/AppJunction/app.exe"} {
			calls := 0
			matcher.resolvePath = func(path string) (string, error) {
				calls++
				if path != actual {
					t.Fatal("matcher followed the frozen configured selector again")
				}
				return selected, nil
			}
			if got := matcher.matchIdentity(42, "app", actual); got != inverse || calls != 1 {
				t.Fatal("uncertain loaded-image alias gained a direct route or resolved the selection again")
			}
			matcher.resolvePath = func(path string) (string, error) {
				if path != actual {
					t.Fatal("retargeted selected spelling was followed")
				}
				return "D:/Retargeted/app.exe", nil
			}
			if got := matcher.matchIdentity(42, "app", actual); got != inverse {
				t.Fatal("retargeting a process alias enabled a direct route")
			}
		}
		matcher.resolvePath = func(path string) (string, error) { return path, nil }
		if !matcher.matchIdentity(42, "app", selected) || matcher.matchIdentity(42, "app", "D:/Other/app.exe") {
			t.Fatal("a canonical loaded image lost exact frozen path matching")
		}
		matcher.resolvePath = func(string) (string, error) { return "", errors.New("image metadata inaccessible") }
		if got := matcher.matchIdentity(42, "app", "C:/Other/app.exe"); got != inverse {
			t.Fatal("failed process-image resolution enabled a direct route")
		}
		matcher.resolvePath = func(string) (string, error) { return "D:/Retargeted/app.exe", nil }
		if got := matcher.matchIdentity(42, "app", selected); got != inverse {
			t.Fatal("an image spelling whose current target changed was allowed directly")
		}
	}
}

func TestCapturedUDPOwnerNeverPerformsASecondOwnerLookup(t *testing.T) {
	identity := &net.SourceProcessIdentity{PID: 7, StartedAt: 11, AbsolutePath: "C:/Apps/selected.exe"}
	ctx := &routingsession.Context{Inbound: &session.Inbound{SourceProcess: identity}}
	for _, inverse := range []bool{false, true} {
		selectors := []string{"C:/Apps/selected.exe"}
		if inverse {
			selectors = append(selectors, "unresolved/")
		}
		matcher := NewProcessNameMatcher(selectors)
		matcher.findProcess = func(net.Destination) (int, string, string, error) {
			t.Fatal("captured UDP owner was looked up again")
			return 0, "", "", nil
		}
		matcher.resolvePath = func(string) (string, error) { t.Fatal("captured canonical UDP image was reopened"); return "", nil }
		if !matcher.Apply(ctx) {
			t.Fatal("captured selected executable did not retain its routing identity")
		}
		identity.Unresolved = true
		if got := matcher.Apply(ctx); got != inverse {
			t.Fatal("unresolved captured owner enabled direct routing")
		}
		identity.Unresolved = false
	}
}
