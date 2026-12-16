//go:build linux || darwin

package install

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRootOnly(t *testing.T) {
	// A file of this test's own (not root's), and a folder anyone may write to.
	dir := t.TempDir()
	p := filepath.Join(dir, "aba-app")
	os.WriteFile(p, []byte("x"), 0o755)
	if os.Geteuid() != 0 {
		if err := RootOnly(p); err == nil {
			t.Error("a file of this user's passed as root's")
		}
	}
	// Root's own programs are root's all the way (with /tmp-like sticky
	// folders nowhere on the way).
	for _, sys := range []string{"/bin/sh", "/usr/bin/env"} {
		if real, err := filepath.EvalSymlinks(sys); err == nil {
			if err := RootOnly(real); err != nil {
				t.Errorf("%s: %v", real, err)
			}
		}
	}
	if err := RootOnly(filepath.Join(dir, "nothing")); err == nil {
		t.Error("a missing file passed")
	}
}
