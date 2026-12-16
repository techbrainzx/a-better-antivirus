package install

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// The service writes ABA's launcher entry, icon and polkit action after an
// update under its umask 077: they must still come out readable by everyone
// (the desktop draws the icon as the person, polkitd reads the action as its
// own user), and a copy an earlier version left root's only is put right.
func TestPutSharedIsReadableWhateverTheUmask(t *testing.T) {
	old := unix.Umask(0o077)
	defer unix.Umask(old)
	dir := t.TempDir()
	p := filepath.Join(dir, "share", "aba.policy")
	wrote, err := putShared(p, []byte("one"))
	if err != nil || !wrote {
		t.Fatalf("first write: %v %v", wrote, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Errorf("written as %o, want 644", fi.Mode().Perm())
	}
	// Left 0600 by an earlier version, same content: the mode comes back.
	os.Chmod(p, 0o600)
	wrote, err = putShared(p, []byte("one"))
	if err != nil || wrote {
		t.Fatalf("same content: %v %v", wrote, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Errorf("same content left at %o, want 644", fi.Mode().Perm())
	}
	// New content over a 0600 copy.
	os.Chmod(p, 0o600)
	if wrote, err = putShared(p, []byte("two")); err != nil || !wrote {
		t.Fatalf("new content: %v %v", wrote, err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 {
		t.Errorf("rewritten as %o, want 644", fi.Mode().Perm())
	}
	if _, err := os.Stat(p + ".new"); err == nil {
		t.Error("the temporary file was left behind")
	}
}
