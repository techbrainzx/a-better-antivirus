package service

import (
	"os"
	"path/filepath"
	"testing"
)

// The look after dropped events names a running process by the file it runs.
func TestLookLivingNamesARunningProcess(t *testing.T) {
	path, start, ok := lookLiving(uint32(os.Getpid()))
	exe, _ := os.Executable()
	if !ok || start.IsZero() || filepath.Base(path) != filepath.Base(exe) {
		t.Fatalf("lookLiving(self) = %q, %v, %v; want %s", path, start, ok, exe)
	}
	if _, _, ok := lookLiving(0x7ffffff0); ok {
		t.Fatal("a process that doesn't exist was looked at")
	}
}
