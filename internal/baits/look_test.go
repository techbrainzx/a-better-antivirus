package baits

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// lookAt (never opening the file: look.go) says what os.Lstat says: the
// size, the last write time and whether it's a plain file, and "not there"
// as os.ErrNotExist.
func TestLookAtSaysWhatLstatSays(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "passwords.txt")
	if err := os.WriteFile(f, []byte("not a real password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2026, 11, 3, 9, 41, 7, 123456700, time.UTC)
	if err := os.Chtimes(f, when, when); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{f, dir} {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		l, err := lookAt(p)
		if err != nil {
			t.Fatalf("lookAt(%s): %v", p, err)
		}
		if l.regular != fi.Mode().IsRegular() || (l.regular && (l.size != fi.Size() || !l.mod.Equal(fi.ModTime()))) {
			t.Fatalf("%s: lookAt %+v, Lstat size %d mod %v regular %v", p, l, fi.Size(), fi.ModTime(), fi.Mode().IsRegular())
		}
	}
	if _, err := lookAt(filepath.Join(dir, "nothing.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing file: %v", err)
	}
	if !gone(filepath.Join(dir, "nothing", "deeper.txt")) || gone(f) || !exists(f) || !exists(dir) {
		t.Fatal("exists/gone")
	}
}

// The Baits screen's replant check (ReplantableShown) decides as the one
// asked right before ABA writes (Replantable): same file, same answer.
func TestReplantableShownDecidesAsReplantable(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "keepass.kdbx")
	if err := os.WriteFile(f, []byte("fake vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(f)
	if err != nil {
		t.Fatal(err)
	}
	asLeft := &config.BaitState{ID: "keepass", Files: []config.BaitFile{{Path: f, Created: true, Size: fi.Size(), ModTime: fi.ModTime()}}}
	changed := &config.BaitState{ID: "keepass", Files: []config.BaitFile{{Path: f, Created: true, Size: fi.Size() + 1, ModTime: fi.ModTime()}}}
	missing := &config.BaitState{ID: "keepass", Files: []config.BaitFile{{Path: filepath.Join(dir, "gone.kdbx"), Created: true}}}
	yours := &config.BaitState{ID: "custom-x", Files: []config.BaitFile{{Path: f}}}
	for name, bs := range map[string]*config.BaitState{"as left": asLeft, "changed": changed, "missing": missing, "yours": yours, "none": nil} {
		if a, b := Replantable(bs), ReplantableShown(bs); a != b {
			t.Errorf("%s: Replantable %q, ReplantableShown %q", name, a, b)
		}
	}
	if ReplantableShown(asLeft) != "" || ReplantableShown(changed) == "" {
		t.Fatal("as left: replantable; changed: not")
	}
}
