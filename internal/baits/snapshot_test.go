package baits

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Issue #81: where a Chromium browser's update snapshot copies a fake
// profile's file (chrome/browser/downgrade/snapshot_manager.cc).
func TestSnapshotCopies(t *testing.T) {
	ud := t.TempDir()
	s := Spec{ID: "t-profile", Inside: func(config.UserInfo) string { return ud }, Host: func(config.UserInfo) []string { return nil }}
	u := config.UserInfo{Embedded: map[string]string{"t-profile": "Profile 23"}}
	login := filepath.Join(ud, "Profile 23", "Login Data")
	if got := SnapshotCopies(s, u, login); got != nil {
		t.Fatalf("no Snapshots folder yet: %v", got)
	}
	for _, d := range []string{"157.0.8103.81", "158.0.8127.89", "158.0.8127.89.delete", "loot", "Profile 23"} {
		os.MkdirAll(filepath.Join(ud, SnapshotsFolder, d), 0o755)
	}
	os.WriteFile(filepath.Join(ud, SnapshotsFolder, "1.2.3.4"), nil, 0o644) // a file, not a folder
	var got []string
	for _, c := range SnapshotCopies(s, u, login) {
		got = append(got, c.Path)
		if c.Folder != filepath.Dir(c.Path) || c.Version != filepath.Dir(c.Folder) {
			t.Errorf("%+v", c)
		}
	}
	sort.Strings(got)
	want := []string{
		filepath.Join(ud, SnapshotsFolder, "157.0.8103.81", "Profile 23", "Login Data"),
		filepath.Join(ud, SnapshotsFolder, "158.0.8127.89", "Profile 23", "Login Data"),
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("copies of Login Data: %v, want %v", got, want)
	}
	for _, p := range []string{
		filepath.Join(ud, "Profile 23", "Network", "Cookies"), // the snapshot copies <profile>\Cookies, not Network\Cookies
		filepath.Join(ud, "Profile 23", "Local Storage", "leveldb", "000003.log"),
		filepath.Join(ud, "Profile 24", "Login Data"), // not the fake profile
		filepath.Join(ud, "Default", "Login Data"),
		filepath.Join(filepath.Dir(ud), "elsewhere", "Profile 23", "Login Data"),
	} {
		if got := SnapshotCopies(s, u, p); got != nil {
			t.Errorf("%s: %v", p, got)
		}
	}
	if got := SnapshotCopies(s, u, filepath.Join(ud, "Profile 23", "Web Data")); len(got) != 2 {
		t.Errorf("Web Data: %v", got)
	}
	// Firefox keeps no such snapshots.
	ff := Spec{ID: "t-firefox", Inside: func(config.UserInfo) string { return ud }, Host: func(config.UserInfo) []string { return nil }, Profiles: firefoxIndex, ProfileDir: "Profiles"}
	if got := SnapshotCopies(ff, u, filepath.Join(ud, "Profiles", "x.default-release-1", "logins.json")); got != nil {
		t.Errorf("firefox: %v", got)
	}
}

func TestVersionName(t *testing.T) {
	for n, want := range map[string]bool{"158.0.8127.89": true, "1.0.0.0": true, "158.0.8127": false, "158.0.8127.89.delete": false, "a.b.c.d": false, "1..2.3": false, "": false} {
		if versionName(n) != want {
			t.Errorf("%q: want %v", n, want)
		}
	}
}

// Someone filling the Snapshots folder to make ABA look through it at
// length: past MaxSnapshotFolders entries ABA doesn't look at all.
func TestSnapshotCopiesBounded(t *testing.T) {
	ud := t.TempDir()
	s := Spec{ID: "t-profile", Inside: func(config.UserInfo) string { return ud }, Host: func(config.UserInfo) []string { return nil }}
	u := config.UserInfo{Embedded: map[string]string{"t-profile": "Profile 23"}}
	login := filepath.Join(ud, "Profile 23", "Login Data")
	for i := 0; i < MaxSnapshotFolders; i++ {
		os.MkdirAll(filepath.Join(ud, SnapshotsFolder, "1.0.0."+strconv.Itoa(i)), 0o755)
	}
	if got := SnapshotCopies(s, u, login); len(got) != MaxSnapshotFolders {
		t.Fatalf("%d snapshot folders: %d copies", MaxSnapshotFolders, len(got))
	}
	for i := MaxSnapshotFolders; i < 2000; i++ {
		os.MkdirAll(filepath.Join(ud, SnapshotsFolder, "1.0.0."+strconv.Itoa(i)), 0o755)
	}
	t0 := time.Now()
	if got := SnapshotCopies(s, u, login); got != nil {
		t.Fatalf("2000 snapshot folders: %d copies, want none", len(got))
	}
	if d := time.Since(t0); d > 200*time.Millisecond {
		t.Errorf("took %v", d)
	}
}
