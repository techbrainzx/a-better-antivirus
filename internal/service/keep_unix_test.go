//go:build linux || darwin

package service

import (
	"os"
	"path/filepath"
	"testing"
)

// The kept record of who started what is root's alone, and replaced whole.
func TestWriteOwnFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "lineage.json")
	if err := os.WriteFile(p, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeOwnFile(p, []byte("new")); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
	if b, _ := os.ReadFile(p); string(b) != "new" {
		t.Errorf("content %q", b)
	}
	if m, _ := filepath.Glob(filepath.Join(filepath.Dir(p), ".*.tmp")); len(m) != 0 {
		t.Errorf("left behind: %v", m)
	}
	if bootMark() == "" {
		t.Error("no boot mark: nothing kept would ever be believed")
	}
}
