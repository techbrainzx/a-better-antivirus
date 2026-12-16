//go:build !windows

package dataguard

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// scan lists what isn't root's, takes out links (only the link: what it
// points to stays), and refuses a data folder that is itself a link.
func TestScanTakesOutLinksOnly(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	target := filepath.Join(outside, "keep.txt")
	if err := os.WriteFile(target, []byte("not ABA's"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "state.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	f, err := scan(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.Removed, []string{link}) {
		t.Fatalf("removed = %v, want the link", f.Removed)
	}
	if _, err := os.Lstat(link); err != nil {
		t.Fatal("a look (remove=false) took the link out")
	}
	if os.Geteuid() != 0 && !slices.Contains(f.Foreign, filepath.Join(dir, "config.json")) {
		t.Fatalf("a file not root's isn't listed as someone else's: %+v", f)
	}

	if _, err := scan(dir, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Fatal("the link is still there")
	}
	if b, err := os.ReadFile(target); err != nil || string(b) != "not ABA's" {
		t.Fatal("what the link pointed to was touched")
	}

	top := filepath.Join(outside, "data")
	if err := os.Symlink(dir, top); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(top, true); err == nil {
		t.Fatal("a data folder that is a link was walked")
	}
}

func TestDataRootMustBeDirectory(t *testing.T) {
	p := filepath.Join(t.TempDir(), "data")
	if err := checkDir(p); !os.IsNotExist(err) {
		t.Fatalf("missing root: %v", err)
	}
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := scan(p, false); err == nil || checkDir(p) == nil {
		t.Fatal("a regular file passed as a data directory")
	}
}

func TestTouched(t *testing.T) {
	f := Folder{Opened: []string{"/d/a"}, Removed: []string{"/d/l"}}
	for p, want := range map[string]bool{"/d/a": true, "/d/a/b": true, "/d/l": true, "/d/c": false} {
		if touched(f, p) != want {
			t.Errorf("touched(%s) = %v", p, !want)
		}
	}
}
