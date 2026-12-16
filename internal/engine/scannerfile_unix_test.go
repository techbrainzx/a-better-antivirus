//go:build darwin || linux

package engine

import (
	"os"
	"syscall"
	"testing"
)

// fileID: the device and inode of the file at p.
func fileID(t *testing.T, p string) (uint32, uint64) {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatal("no file status")
	}
	return uint32(st.Dev), st.Ino
}
