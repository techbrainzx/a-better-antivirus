package safefile

import (
	"os"
	"path/filepath"
	"testing"
)

// Startup's Delete of a shortcut marked read-only deletes it (round 5 on
// the PC: it said "Access is denied." and left it there).
func TestRemoveReadOnlyFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "ro.lnk")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o444); err != nil { // read-only attribute
		t.Fatal(err)
	}
	if err := Remove(p); err != nil {
		t.Fatalf("Remove of a read-only file: %v", err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("the read-only file is still there: %v", err)
	}
}
