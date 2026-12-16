//go:build !windows

package paths

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// OpenRegular opens ordinary files, through links too, and never a device
// or a pipe, however it's reached.
func TestOpenRegular(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "file")
	os.WriteFile(f, []byte("hi"), 0o600)
	os.Symlink(dir, filepath.Join(dir, "sub"))
	os.Symlink("/dev", filepath.Join(dir, "dev"))
	os.Symlink("/dev/zero", filepath.Join(dir, "zero"))
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, ok := range []string{f, filepath.Join(dir, "sub", "file")} {
		h, err := OpenRegular(ok)
		if err != nil {
			t.Errorf("%s: %v", ok, err)
			continue
		}
		h.Close()
	}
	done := make(chan bool)
	go func() {
		for _, bad := range []string{filepath.Join(dir, "dev", "zero"), filepath.Join(dir, "zero"), fifo, dir, "/dev/null"} {
			if h, err := OpenRegular(bad); err == nil {
				h.Close()
				t.Errorf("%s was opened", bad)
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("waited on a pipe")
	}
}
