package baits

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A bait you chose to hide is planted hidden, stays hidden (put back hidden
// after a delete, hidden again if something clears the flag), and hiding it
// isn't taken for an edit; switched off, it's shown again. A bait nobody
// chose to hide is never touched.
func TestHiddenBait(t *testing.T) {
	home := t.TempDir()
	u := config.UserInfo{Profile: home, Desktop: filepath.Join(home, "Desktop")}
	if err := os.MkdirAll(u.Desktop, 0o755); err != nil {
		t.Fatal(err)
	}
	asPersonHome(t, home, &u)
	spec := Spec{ID: "desktop-passwords", Name: "password list on the Desktop", Kind: KindFile, Hideable: true, Hide: true,
		Files: func(u config.UserInfo) []FileSpec {
			return []FileSpec{{Path: filepath.Join(u.Desktop, "passwords.txt"), Text: true, Gen: func(*Gen) []byte { return []byte("site: x\npass: y\n") }}}
		}}
	p := filepath.Join(u.Desktop, "passwords.txt")
	hidden := func(want bool, when string) {
		t.Helper()
		is, err := IsHidden(p)
		if err != nil || is != want {
			t.Fatalf("%s: hidden %v (%v), want %v", when, is, err, want)
		}
	}
	g := NewGen()
	bs, err := Create(spec, u, g)
	if err != nil {
		t.Fatal(err)
	}
	hidden(true, "planted")
	if !bs.Hidden || !HiddenAll(bs) || ShownAll(bs) {
		t.Fatalf("planted: Hidden %v, HiddenAll %v", bs.Hidden, HiddenAll(bs))
	}
	// Hiding isn't an edit: the health check finds nothing to put right,
	// and it's still ABA's file as ABA left it.
	if probs := Check(bs); len(probs) != 0 {
		t.Fatalf("hidden bait checked as %+v", probs)
	}
	if why := Replantable(bs); why != "" {
		t.Fatalf("hidden bait not replantable: %s", why)
	}
	if ch, err := KeepHidden(bs, spec, u); ch || err != nil {
		t.Fatalf("nothing to do: %v %v", ch, err)
	}
	hidden(true, "kept")

	// Something clears the flag: the health check hides it again.
	if err := newFS(u).setHidden(p, false); err != nil {
		t.Fatal(err)
	}
	hidden(false, "cleared")
	if _, err := KeepHidden(bs, spec, u); err != nil {
		t.Fatal(err)
	}
	hidden(true, "health check after a clear")
	if probs := Check(bs); len(probs) != 0 {
		t.Fatalf("hidden again, checked as %+v", probs)
	}

	// Deleted (in Explorer, say): put back hidden.
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	probs := Check(bs)
	if len(probs) != 1 || probs[0].Kind != "missing" {
		t.Fatalf("deleted: %+v", probs)
	}
	if err := Repair(bs, spec, u, g, probs); err != nil {
		t.Fatal(err)
	}
	hidden(true, "put back")
	if probs := Check(bs); len(probs) != 0 {
		t.Fatalf("put back, checked as %+v", probs)
	}

	// Switched off: shown again, and ABA forgets it hid it.
	off := spec
	off.Hide = false
	if ch, err := KeepHidden(bs, off, u); !ch || err != nil || bs.Hidden {
		t.Fatalf("switched off: changed %v, err %v, Hidden %v", ch, err, bs.Hidden)
	}
	hidden(false, "switched off")
	if !ShownAll(bs) {
		t.Fatal("ShownAll after switching off")
	}
	if probs := Check(bs); len(probs) != 0 {
		t.Fatalf("shown again, checked as %+v", probs)
	}

	// Nobody chose it: a flag you set yourself is left as it is.
	if err := newFS(u).setHidden(p, true); err != nil {
		t.Fatal(err)
	}
	if ch, err := KeepHidden(bs, off, u); ch || err != nil {
		t.Fatalf("never chosen: %v %v", ch, err)
	}
	hidden(true, "hidden by you, never chosen in ABA")
	newFS(u).setHidden(p, false)

	// Removed while hidden: nothing of it left (on Linux, not its name on
	// the folder's ".hidden" list either).
	if _, err := KeepHidden(bs, spec, u); err != nil || !bs.Hidden {
		t.Fatalf("hidden again: %v", err)
	}
	if err := Remove(bs, u); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("still there after Remove: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(u.Desktop, ".hidden")); err == nil && hiddenListHas(string(b), "passwords.txt") {
		t.Fatalf(".hidden still lists it: %q", b)
	}
}

// A bait that isn't hideable, or a file of yours, is never hidden, whatever
// the config says.
func TestHideOnlyHideable(t *testing.T) {
	if s, ok := SpecFor(config.BaitConfig{ID: "desktop-passwords", Hidden: true}); !ok || !s.Hideable || !s.Hide {
		t.Fatalf("desktop-passwords: hideable %v hide %v", s.Hideable, s.Hide)
	}
	if s, _ := SpecFor(config.BaitConfig{ID: "desktop-passwords"}); s.Hide {
		t.Fatal("hidden without being chosen")
	}
	for _, id := range []string{"discord", "chrome-profile", "ssh-backup", "keepass"} {
		if s, ok := SpecFor(config.BaitConfig{ID: id, Hidden: true}); ok && (s.Hideable || s.Hide) {
			t.Errorf("%s: hideable %v hide %v", id, s.Hideable, s.Hide)
		}
	}
	if s, _ := SpecFor(config.BaitConfig{ID: "custom-1a2b3c4d", Path: "/home/u/notes.txt", Hidden: true}); s.Hide || s.Hideable {
		t.Error("a file of yours made hideable")
	}
	// Every hideable bait is a plain text file (what the switch is for).
	for _, s := range Catalog {
		if !s.Hideable {
			continue
		}
		if s.Kind != KindFile {
			t.Errorf("%s: hideable but a %s", s.ID, s.Kind)
		}
		for _, f := range s.Files(config.UserInfo{Profile: "/h", Desktop: "/h/Desktop", Documents: "/h/Documents"}) {
			if !f.Text {
				t.Errorf("%s: hideable but %s isn't text", s.ID, f.Path)
			}
		}
	}

	// A file of yours (made a bait, not by ABA) is never hidden.
	dir := t.TempDir()
	mine := filepath.Join(dir, "mine.txt")
	os.WriteFile(mine, []byte("x"), 0o600)
	bs := &config.BaitState{ID: "custom-x", Status: "ok", Files: []config.BaitFile{{Path: mine}}}
	if _, err := KeepHidden(bs, Spec{Hide: true, Hideable: true}, config.UserInfo{Profile: dir}); err != nil {
		t.Fatal(err)
	}
	if is, _ := IsHidden(mine); is {
		t.Fatal("hid a file of yours")
	}
}

func TestHiddenList(t *testing.T) {
	cases := []struct{ list, add, remove string }{
		{"", "passwords.txt\n", ""},
		{"notes\n", "notes\npasswords.txt\n", "notes\n"},
		{"notes", "notes\npasswords.txt\n", "notes"},
		{"passwords.txt\n", "passwords.txt\n", ""},
		{"a\npasswords.txt\nb\n", "a\npasswords.txt\nb\n", "a\nb\n"},
		{"passwords.txt.bak\n", "passwords.txt.bak\npasswords.txt\n", "passwords.txt.bak\n"},
	}
	for _, c := range cases {
		if got := hiddenListAdd(c.list, "passwords.txt"); got != c.add {
			t.Errorf("add to %q: %q, want %q", c.list, got, c.add)
		}
		if got := hiddenListRemove(c.list, "passwords.txt"); got != c.remove {
			t.Errorf("remove from %q: %q, want %q", c.list, got, c.remove)
		}
	}
	if hiddenListHas("passwords.txt.bak\n", "passwords.txt") || !hiddenListHas("x\npasswords.txt", "passwords.txt") {
		t.Error("hiddenListHas")
	}
}
