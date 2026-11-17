package router

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xtls/xray-core/common/net"
)

// Follow the caller's isolated TMP/TEMP directory for every synthetic fixture.
func devourSnapshotTestDirectory(t *testing.T) string {
	t.Helper()
	return t.TempDir()
}

func writeDevourSnapshotTestFile(t *testing.T, directory, contents string) string {
	t.Helper()
	path := filepath.Join(directory, "routing.json")
	if err := os.WriteFile(path, []byte(contents), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestDevourRoutingSnapshotMatchesBothFamilies(t *testing.T) {
	directory := devourSnapshotTestDirectory(t)
	path := writeDevourSnapshotTestFile(t, directory, `{"schema":1,"prefixes":["10.0.0.0/8","192.0.2.0/24","fd12:0:0:0:0:0:0:0/64","2001:db8::/32"]}`)
	for _, test := range []struct {
		name    string
		targets []net.IP
		want    bool
	}{
		{"private IPv4", []net.IP{net.ParseIP("10.20.30.40")}, true},
		{"four byte IPv4", []net.IP{{192, 0, 2, 7}}, true},
		{"mapped target IPv4", []net.IP{net.ParseIP("::ffff:192.0.2.7")}, true},
		{"private IPv6", []net.IP{net.ParseIP("fd12::7")}, true},
		{"IPv6", []net.IP{net.ParseIP("2001:db8:1234::7")}, true},
		{"any target matches", []net.IP{net.ParseIP("198.51.100.7"), net.ParseIP("2001:db8::7")}, true},
		{"both families do not match", []net.IP{net.ParseIP("198.51.100.7"), net.ParseIP("2001:db9::7")}, false},
		{"IPv6 sibling does not match", []net.IP{net.ParseIP("fd12:0:0:1::7")}, false},
		{"no targets", nil, false},
		{"invalid target stays protected", []net.IP{{1, 2, 3}}, true},
		{"nil target stays protected", []net.IP{nil}, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := matchDevourRoutingSnapshot(path, test.targets); got != test.want {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestDevourRoutingSnapshotValidEmptyAndBoundaryPrefixes(t *testing.T) {
	directory := devourSnapshotTestDirectory(t)
	for _, test := range []struct {
		name     string
		contents string
		target   string
		want     bool
	}{
		{"empty", `{"schema":1,"prefixes":[]}`, "192.0.2.7", false},
		{"field order", `{"prefixes":[],"schema":1}`, "192.0.2.7", false},
		{"whitespace", " \n { \"schema\" : 1, \"prefixes\" : [] } \r\n ", "192.0.2.7", false},
		{"IPv4 default", `{"schema":1,"prefixes":["0.0.0.0/0"]}`, "192.0.2.7", true},
		{"IPv4 default excludes IPv6", `{"schema":1,"prefixes":["0.0.0.0/0"]}`, "2001:db8::7", false},
		{"IPv6 default", `{"schema":1,"prefixes":["::/0"]}`, "2001:db8::7", true},
		{"IPv6 default excludes IPv4", `{"schema":1,"prefixes":["::/0"]}`, "192.0.2.7", false},
		{"single IPv4", `{"schema":1,"prefixes":["192.0.2.7/32"]}`, "192.0.2.7", true},
		{"single IPv6", `{"schema":1,"prefixes":["2001:db8::7/128"]}`, "2001:db8::7", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			path := writeDevourSnapshotTestFile(t, directory, test.contents)
			if got := matchDevourRoutingSnapshot(path, []net.IP{net.ParseIP(test.target)}); got != test.want {
				t.Fatalf("got %v, want %v", got, test.want)
			}
		})
	}
}

func TestDevourRoutingSnapshotInvalidDocumentsStayProtected(t *testing.T) {
	directory := devourSnapshotTestDirectory(t)
	for _, contents := range []string{
		``, `null`, `[]`, `1`, `{`, `{}`,
		`{"schema":1}`, `{"prefixes":[]}`,
		`{"schema":0,"prefixes":[]}`, `{"schema":2,"prefixes":[]}`,
		`{"schema":1.0,"prefixes":[]}`, `{"schema":1e0,"prefixes":[]}`,
		`{"schema":"1","prefixes":[]}`, `{"schema":null,"prefixes":[]}`,
		`{"schema":true,"prefixes":[]}`, `{"schema":{},"prefixes":[]}`,
		`{"Schema":1,"prefixes":[]}`, `{"schema":1,"Prefixes":[]}`,
		`{"schema":1,"prefixes":[],"extra":true}`,
		`{"schema":1,"schema":1,"prefixes":[]}`,
		`{"schema":1,"\u0073chema":1,"prefixes":[]}`,
		`{"schema":1,"prefixes":[],"prefixes":[]}`,
		`{"schema":1,"prefixes":null}`, `{"schema":1,"prefixes":{}}`,
		`{"schema":1,"prefixes":[null]}`, `{"schema":1,"prefixes":[1]}`,
		`{"schema":1,"prefixes":[true]}`, `{"schema":1,"prefixes":[[]]}`,
		`{"schema":1,"prefixes":[""]}`,
		`{"schema":1,"prefixes":["example.invalid/24"]}`,
		`{"schema":1,"prefixes":["192.0.2.0"]}`,
		`{"schema":1,"prefixes":["192.0.2.1/24"]}`,
		`{"schema":1,"prefixes":["2001:db8::1/32"]}`,
		`{"schema":1,"prefixes":["192.0.2.0/33"]}`,
		`{"schema":1,"prefixes":["2001:db8::/129"]}`,
		`{"schema":1,"prefixes":["fe80::%1/64"]}`,
		`{"schema":1,"prefixes":["::ffff:192.0.2.0/120"]}`,
		`{"schema":1,"prefixes":["192.0.2.0/24","invalid"]}`,
		`{"schema":1,"prefixes":["192.0.2.0/24",]}`,
		`{"schema":1,"prefixes":[]} {"schema":1,"prefixes":[]}`,
		`{"schema":1,"prefixes":[]} null`,
		`{"schema":1,"prefixes":[]} trailing`,
	} {
		t.Run(contents, func(t *testing.T) {
			path := writeDevourSnapshotTestFile(t, directory, contents)
			if !matchDevourRoutingSnapshot(path, []net.IP{net.ParseIP("192.0.2.7")}) {
				t.Fatal("invalid document selected the direct fallback")
			}
			if !matchDevourRoutingSnapshot(path, nil) {
				t.Fatal("invalid document without resolved targets selected the direct fallback")
			}
		})
	}
}

func TestDevourRoutingSnapshotBounds(t *testing.T) {
	directory := devourSnapshotTestDirectory(t)
	empty := `{"schema":1,"prefixes":[]}`
	exact := empty + strings.Repeat(" ", devourRoutingSnapshotMaxBytes-len(empty))
	path := writeDevourSnapshotTestFile(t, directory, exact)
	targets := []net.IP{net.ParseIP("192.0.2.7")}
	if matchDevourRoutingSnapshot(path, targets) {
		t.Fatal("a valid file exactly at the byte limit was rejected")
	}
	path = writeDevourSnapshotTestFile(t, directory, exact+" ")
	if !matchDevourRoutingSnapshot(path, targets) {
		t.Fatal("a file above the byte limit selected the direct fallback")
	}
	prefixes := strings.Repeat(`"10.0.0.0/8",`, devourRoutingSnapshotMaxPrefixes-1) + `"10.0.0.0/8"`
	path = writeDevourSnapshotTestFile(t, directory, `{"schema":1,"prefixes":[`+prefixes+`]}`)
	if matchDevourRoutingSnapshot(path, targets) {
		t.Fatal("a valid file exactly at the prefix limit was rejected")
	}
	path = writeDevourSnapshotTestFile(t, directory, `{"schema":1,"prefixes":[`+prefixes+`,"10.0.0.0/8"]}`)
	if !matchDevourRoutingSnapshot(path, targets) {
		t.Fatal("a file above the prefix limit selected the direct fallback")
	}
}

func TestDevourRoutingSnapshotMissingAndNonRegularStayProtected(t *testing.T) {
	directory := devourSnapshotTestDirectory(t)
	targets := []net.IP{net.ParseIP("192.0.2.7")}
	for _, path := range []string{"", filepath.Join(directory, "missing.json"), directory} {
		if !matchDevourRoutingSnapshot(path, targets) {
			t.Fatalf("unreadable or non-regular snapshot %q selected the direct fallback", path)
		}
	}
	t.Run("symlink", func(t *testing.T) {
		path := writeDevourSnapshotTestFile(t, directory, `{"schema":1,"prefixes":[]}`)
		link := filepath.Join(directory, "snapshot-link.json")
		if err := os.Symlink(path, link); err != nil {
			t.Skipf("creating a test symlink is unavailable: %v", err)
		}
		if !matchDevourRoutingSnapshot(link, targets) {
			t.Fatal("a symlink selected the direct fallback")
		}
	})
}

func TestDevourRoutingSnapshotMutationControl(t *testing.T) {
	directory := devourSnapshotTestDirectory(t)
	targets := []net.IP{net.ParseIP("192.0.2.7")}
	path := writeDevourSnapshotTestFile(t, directory, `{"schema":1,"prefixes":["192.0.2.0/24"]}`)
	if !matchDevourRoutingSnapshot(path, targets) {
		t.Fatal("the original selected prefix did not match")
	}
	writeDevourSnapshotTestFile(t, directory, `{"schema":1,"prefixes":["198.51.100.0/24"]}`)
	if matchDevourRoutingSnapshot(path, targets) {
		t.Fatal("a changed valid snapshot did not change the routing result")
	}
	writeDevourSnapshotTestFile(t, directory, `{"schema":1,"prefixes":["198.51.100.1/24"]}`)
	if !matchDevourRoutingSnapshot(path, targets) {
		t.Fatal("an invalid replacement did not restore conservative proxy routing")
	}
}
