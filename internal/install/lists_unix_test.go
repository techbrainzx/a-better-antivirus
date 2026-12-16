//go:build !windows

package install

import (
	"os"
	"testing"
)

// adminOnly: root's alone (mode 0600; root owns it once root wrote it).
func adminOnly(t *testing.T, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o600 {
		t.Errorf("%s: mode %o, want 600 (no one else may read it)", path, m)
	}
}
