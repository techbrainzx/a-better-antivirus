//go:build linux || darwin

package streamer

import (
	"os"
	"path/filepath"
	"testing"
)

func TestFileRoundTrip(t *testing.T) {
	p := filepath.Join(t.TempDir(), "ABA", "streamer.json")
	if s := loadFile(p); s != (Setting{}) {
		t.Fatalf("missing file: %+v", s)
	}
	want := Setting{On: true, Auto: true, Snooze: "obs:12"}
	if err := saveFile(p, want); err != nil {
		t.Fatal(err)
	}
	if got := loadFile(p); got != want {
		t.Fatalf("got %+v", got)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	// a link put in its place is not followed; a broken file is off
	os.Remove(p)
	other := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(other, []byte(`{"on":true}`), 0o600)
	os.Symlink(other, p)
	if s := loadFile(p); s.On {
		t.Error("followed a link")
	}
	os.Remove(p)
	os.WriteFile(p, []byte("{nope"), 0o600)
	if s := loadFile(p); s != (Setting{}) {
		t.Errorf("broken file: %+v", s)
	}
}

func TestProcessesListsThisOne(t *testing.T) {
	ps, err := processes()
	if err != nil {
		t.Fatal(err)
	}
	me := uint32(os.Getpid())
	for _, p := range ps {
		if p.PID == me && p.Name != "" {
			return
		}
	}
	t.Errorf("this test's own process isn't in the %d listed", len(ps))
}

func TestSaveUsesOwnTemporaryFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "streamer.json")
	if err := os.WriteFile(p+".new", []byte("another writer"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveFile(p, Setting{Auto: true}); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(p + ".new"); err != nil || string(b) != "another writer" {
		t.Fatalf("disturbed another writer: %q, %v", b, err)
	}
	if s := loadFile(p); !s.Auto {
		t.Errorf("lost preference: %+v", s)
	}
}
