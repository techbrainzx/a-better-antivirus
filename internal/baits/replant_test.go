package baits

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Replant writes over a bait's files only when every one is ABA's and still
// exactly as ABA left it; decided from metadata alone.
func TestReplantable(t *testing.T) {
	dir := t.TempDir()
	mk := func(name, text string) config.BaitFile {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		fi, _ := os.Stat(p)
		return config.BaitFile{Path: p, Created: true, Size: fi.Size(), ModTime: fi.ModTime()}
	}
	ok := &config.BaitState{ID: "a", Status: "ok", Files: []config.BaitFile{mk("a.txt", "fake"), mk("b.txt", "fake too")}}
	if why := Replantable(ok); why != "" {
		t.Fatalf("ABA's own files, as ABA left them: %s", why)
	}
	// One of them gone: planted again (that's what replant is for).
	gone := *ok
	gone.Files = append([]config.BaitFile{{Path: filepath.Join(dir, "gone.txt"), Created: true}}, ok.Files...)
	gone.Status = "missing"
	if why := Replantable(&gone); why != "" {
		t.Fatalf("a missing file: %s", why)
	}
	// Rewritten since (the real app moved in, or something else): left alone.
	changed := *ok
	f := mk("c.txt", "fake")
	os.WriteFile(f.Path, []byte("someone else's now"), 0o600)
	changed.Files = []config.BaitFile{f}
	if why := Replantable(&changed); !strings.Contains(why, "changed after ABA made it") {
		t.Fatalf("changed: %q", why)
	}
	// Same size, touched later: also changed.
	g := mk("d.txt", "fake")
	os.Chtimes(g.Path, time.Now(), g.ModTime.Add(time.Hour))
	if why := Replantable(&config.BaitState{Status: "ok", Files: []config.BaitFile{g}}); why == "" {
		t.Fatal("a later modification time went unnoticed")
	}
	// A file of yours you made a bait: never written over.
	mine := mk("mine.txt", "my own passwords")
	mine.Created = false
	if why := Replantable(&config.BaitState{Status: "ok", Files: []config.BaitFile{mine}}); !strings.Contains(why, "file of yours") {
		t.Fatalf("yours: %q", why)
	}
	// Replaced by a link to something else: left alone.
	l := mk("e.txt", "fake")
	os.Remove(l.Path)
	if err := os.Symlink(filepath.Join(dir, "a.txt"), l.Path); err == nil {
		if why := Replantable(&config.BaitState{Status: "ok", Files: []config.BaitFile{l}}); why == "" {
			t.Fatal("a link where the bait was")
		}
	}
	for _, bs := range []*config.BaitState{nil, {Status: "retired", Files: ok.Files}, {Status: "ok"}} {
		if Replantable(bs) == "" {
			t.Errorf("%+v: replantable", bs)
		}
	}
}
