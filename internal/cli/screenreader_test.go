package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// The screen-reader hint under the dashboard: only while it's off, and
// only where there's a switch (Linux).
func TestScreenReaderLine(t *testing.T) {
	f := filepath.Join(t.TempDir(), "screen-reader.on")
	if screenReaderLine("") != "" {
		t.Fatal("a hint where there's no switch")
	}
	if screenReaderLine(f) == "" {
		t.Fatal("no hint while it's off")
	}
	os.WriteFile(f, nil, 0o644)
	if screenReaderLine(f) != "" {
		t.Fatal("a hint while it's on")
	}
}
