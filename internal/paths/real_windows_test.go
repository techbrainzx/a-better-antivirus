package paths

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An existing file Windows doesn't name in time (or at all) is refused,
// never kept as typed (an odd spelling would pass as it is otherwise).
func TestRealRefusesWhatWindowsDoesNotName(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "a.exe")
	if err := os.WriteFile(f, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if r, err := Real(f); err != nil || r == "" {
		t.Fatalf("a plain file: %q %v", r, err)
	}
	defer func(w time.Duration, n func(string) (string, bool), e func(string) (string, error)) {
		canonWait, finalNameOf, evalSymlinks = w, n, e
	}(canonWait, finalNameOf, evalSymlinks)
	canonWait = 50 * time.Millisecond
	evalSymlinks = func(string) (string, error) { return "", errors.New("no") }
	finalNameOf = func(p string) (string, bool) { time.Sleep(time.Second); return p, true }
	if _, err := Real(dir + `.\a.exe`); err == nil {
		t.Error("a slow answer: kept as typed")
	}
	finalNameOf = func(string) (string, bool) { return "", false }
	if _, err := Real(f); err == nil {
		t.Error("no answer: kept as typed")
	}
}
