package baits

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A planted bait's NTFS change time (readable by any program without
// opening the file) is as old as its last write, not the moment ABA made
// it, even after ABA's later steps on it (hiding it here; its owner and
// audit rule in a real install), which each move it to now.
func TestBaitChangeTimeLooksUsed(t *testing.T) {
	u := testUser(t)
	f := newFS(u)
	if _, err := f.mkdirAll(u.Documents); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(u.Documents, "passwords.txt")
	if err := f.writeNew(p, []byte("x")); err != nil {
		t.Fatal(err)
	}
	ageFile(f, p)
	f.setHidden(p, true) // moves the change time to now
	if c, w, err := ChangeTime(p); err != nil || c.Sub(w) < time.Hour {
		t.Fatalf("set-up: hiding should have moved the change time: %v %v %v", c, w, err)
	}
	f.settleChange(p)
	c, w, err := ChangeTime(p)
	if err != nil {
		t.Fatal(err)
	}
	if d := c.Sub(w); d < 0 || d > 2*time.Second || time.Since(c) < 24*time.Hour {
		t.Fatalf("change time %v, last written %v", c, w)
	}
	// A folder ABA made: the same.
	dir := filepath.Join(u.LocalAppData, "Fake", "User Data")
	if _, err := f.mkdirAll(dir); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "Local State"), []byte("{}"), 0o644)
	ageFile(f, filepath.Join(dir, "Local State"))
	ageTree(f, filepath.Join(u.LocalAppData, "Fake"))
	if c, _, err := ChangeTime(dir); err != nil || time.Since(c) < 24*time.Hour {
		t.Fatalf("folder change time %v %v", c, err)
	}
}
