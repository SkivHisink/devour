//go:build windows

package router

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCanonicalProcessPathUsesOnlyInertExeMetadata(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inert-image.exe")
	// This is a fixture filename, never an executable launched by the test.
	if err := os.WriteFile(path, []byte("inert metadata fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	final, err := canonicalProcessPath(path)
	if err != nil || !equalProcessPath(final, filepath.ToSlash(path)) {
		t.Fatalf("final executable metadata did not round-trip: %v", err)
	}
	if strings.Contains(final, `\`) || strings.HasPrefix(final, `//?/`) {
		t.Fatal("native final path did not normalize to the frozen-selector format")
	}
	if _, err := canonicalProcessPath(path + ".missing.exe"); err == nil {
		t.Fatal("missing executable metadata was accepted")
	}
	if _, err := canonicalProcessPath(filepath.Join(filepath.Dir(path), "metadata-only.txt")); err == nil {
		t.Fatal("a non-executable path reached metadata identity matching")
	}
}
