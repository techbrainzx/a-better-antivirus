//go:build !windows

package logx

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The service log is for administrators only: made 0600 whatever the
// umask of whoever writes or rotates it, and put back to 0600 at start.
func TestLogIsOwnerOnly(t *testing.T) {
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	p := filepath.Join(t.TempDir(), "service.log")
	l := New(p, false)
	l.max = 10
	l.Printf("%s", strings.Repeat("x", 20))
	l.Printf("again") // (rotated: a new log)
	for _, f := range []string{p, p + ".1"} {
		fi, err := os.Stat(f)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, fi.Mode(), err)
		}
	}
	os.Chmod(p, 0o644)
	os.Chmod(p+".1", 0o644)
	New(p, false)
	for _, f := range []string{p, p + ".1"} {
		if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s not put back: %v", f, fi.Mode())
		}
	}
}
