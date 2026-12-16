package notify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The IDs the desktop gave tagged notifications are written down, and a
// withdrawal takes exactly its alert's (the current and previous tags),
// leaving a newer alert's.
func TestNotesWrittenDownAndCrossedOff(t *testing.T) {
	f := filepath.Join(t.TempDir(), "aba-notes")
	a, b := "20261210-150000-aaaa", "20261210-150100-bbbb"
	rememberNote(f, a, 11)
	rememberNote(f, b, 12)
	rememberNote(f, a+"-r", 13)
	rememberNote(f, "DEMO", 14)        // not an alert's: never written
	rememberNote(f, a, 0)              // no ID from the desktop
	rememberNote(f, "x\n20261210", 15) // no line breaks smuggled in
	got := takeNotes(f, a)
	if len(got) != 2 || got[0] != 11 || got[1] != 13 {
		t.Fatalf("took %v, want [11 13]", got)
	}
	if again := takeNotes(f, a); len(again) != 0 {
		t.Fatalf("crossed off, but taken again: %v", again)
	}
	b2, _ := os.ReadFile(f)
	if strings.TrimSpace(string(b2)) != b+" 12" {
		t.Fatalf("left %q", b2)
	}
	// It keeps the newest notesKept.
	for i := 0; i < notesKept+10; i++ {
		rememberNote(f, b, uint32(100+i))
	}
	b3, _ := os.ReadFile(f)
	if n := strings.Count(string(b3), "\n"); n != notesKept {
		t.Fatalf("%d lines kept", n)
	}
	if fi, _ := os.Stat(f); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}

// Without a runtime folder nothing is written down, and a withdrawal is
// nothing to do (no bus is even opened).
func TestWithdrawNeedsNoRuntimeFolder(t *testing.T) {
	t.Setenv("XDG_RUNTIME_DIR", "")
	Withdraw("20261210-150000-aaaa") // nothing written down anywhere: nothing to do, no panic
	if notesFile() != "" {
		t.Fatal("a notes file without a runtime folder")
	}
}
