package install

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file an antivirus takes away (or empties) right after ABA wrote it is
// told apart from other failures, on every system.
func TestAVBlockedFileGoneOrEmptied(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "aba.exe")
	if err := os.WriteFile(f, []byte("program"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := CheckWritten(f, 7); err != nil {
		t.Fatalf("a whole file: %v", err)
	}
	if err := CheckWritten(f, 9); !AVBlocked(err) {
		t.Fatalf("cut short: %v", err)
	}
	os.Remove(f)
	if err := CheckWritten(f, 7); !AVBlocked(err) {
		t.Fatalf("gone: %v", err)
	}
	// CopyFile from a file that was taken away: the antivirus' doing.
	err := CopyFile(f, filepath.Join(dir, "copy.exe"))
	if !AVBlocked(err) {
		t.Fatalf("copy of a quarantined file: %v", err)
	}
	if !strings.Contains(err.Error(), "aba.exe") {
		t.Errorf("the error keeps its own words: %v", err)
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("and what it wraps: %v", err)
	}
	// (PC round 5: not "The system cannot find the file specified")
	if !strings.Contains(err.Error(), "taken away right after it was written, most likely by an antivirus") {
		t.Errorf("a file gone a moment after it was written says so: %v", err)
	}
	if err := CheckWritten(f, 7); err == nil || !strings.Contains(err.Error(), "taken away") || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("check of a file that's gone: %v", err)
	}
}

func TestAVBlockedNotForOtherFailures(t *testing.T) {
	for _, err := range []error{nil, errors.New("disk full"), os.ErrPermission} {
		if AVBlocked(err) {
			t.Errorf("%v taken for an antivirus", err)
		}
	}
	// A copy that works is checked and left alone.
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	os.WriteFile(src, []byte("abc"), 0o644)
	if err := CopyFile(src, filepath.Join(dir, "dst")); err != nil {
		t.Fatal(err)
	}
	if err := CopyFile(src, filepath.Join(dir, "missing-folder", "dst")); AVBlocked(err) || err == nil {
		t.Errorf("a missing destination folder isn't an antivirus: %v", err)
	}
}

func TestAVHintSaysWhatToDo(t *testing.T) {
	h := AVHint()
	for _, w := range []string{"antivirus", "safe", "allow", "restore", "try again"} {
		if !strings.Contains(strings.ToLower(h), w) {
			t.Errorf("hint lacks %q: %s", w, h)
		}
	}
	if AVExitCode != 225 {
		t.Errorf("Setup (aba.iss) and install.sh look for exit code 225")
	}
}
