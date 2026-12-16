//go:build !windows

package baits

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A custom bait is a file of yours in your home folder, reached without
// links (the same rules as on Windows: see guard_windows.go).
func TestCustomPathUnix(t *testing.T) {
	home := t.TempDir()
	other := t.TempDir()
	u := config.UserInfo{SID: strconv.Itoa(os.Getuid()), Profile: home}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(filepath.Join(home, "Documents"), 0o755))
	must(os.WriteFile(filepath.Join(home, "Documents", "mine.txt"), []byte("x"), 0o644))
	must(os.WriteFile(filepath.Join(other, "secret"), []byte("x"), 0o600))
	must(os.Symlink(other, filepath.Join(home, "elsewhere")))
	must(os.Symlink(filepath.Join(other, "secret"), filepath.Join(home, "Documents", "link.txt")))
	must(os.Link(filepath.Join(home, "Documents", "mine.txt"), filepath.Join(home, "twin.txt")))

	for _, c := range []struct {
		path, wantErr string
	}{
		{filepath.Join(home, "Documents", "new.txt"), ""},
		{filepath.Join(home, "Documents", "deeper", "new.txt"), ""},
		{filepath.Join(home, "Documents", "..", "Documents", "new.txt"), ""},
		{filepath.Join(other, "secret"), "isn't in your home folder"},
		{"/etc/passwd", "isn't in your home folder"},
		{home, "isn't in your home folder"},
		{"relative.txt", "isn't a full path"},
		{filepath.Join(home, "elsewhere", "secret"), "leads somewhere else"},
		{filepath.Join(home, "elsewhere", "new.txt"), "leads somewhere else"},
		{filepath.Join(home, "Documents", "link.txt"), "leads somewhere else"},
		{filepath.Join(home, "Documents"), "is a folder"},
		{filepath.Join(home, "twin.txt"), "hard link"},
		{filepath.Join(home, "Documents", "mine.txt", "x"), "isn't a folder"},
	} {
		got, err := CustomPath(c.path, u)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", c.path, err)
		case c.wantErr == "" && got != filepath.Clean(c.path):
			t.Errorf("%s: got %s", c.path, got)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: got %q, %v; want an error with %q", c.path, got, err, c.wantErr)
		}
	}
	// Someone else's file in your home folder.
	u.SID = "4242"
	if _, err := CustomPath(filepath.Join(home, "Documents", "mine.txt"), u); err == nil || !strings.Contains(err.Error(), "isn't yours") {
		t.Errorf("another user's file: %v", err)
	}
}

// A folder ABA made for one bait that holds another's goes too, once both
// are gone; one with someone else's file or folder in it stays.
func TestRemoveCreatedDirs(t *testing.T) {
	home := t.TempDir()
	u := config.UserInfo{SID: strconv.Itoa(os.Getuid()), Profile: home}
	cfg := filepath.Join(home, ".config")
	for _, d := range []string{"vivaldi", "gcloud", "keep"} {
		if err := os.MkdirAll(filepath.Join(cfg, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(cfg, "keep", "theirs"), []byte("x"), 0o600)
	RemoveCreatedDirs([]string{cfg, filepath.Join(cfg, "gcloud"), filepath.Join(cfg, "vivaldi")}, u)
	for _, gone := range []string{"vivaldi", "gcloud"} {
		if _, err := os.Lstat(filepath.Join(cfg, gone)); !os.IsNotExist(err) {
			t.Errorf("%s is still there", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(cfg, "keep", "theirs")); err != nil {
		t.Errorf("someone else's file went: %v", err)
	}
	// An empty folder ABA didn't make (an app's, made since) keeps .config.
	os.Remove(filepath.Join(cfg, "keep", "theirs"))
	RemoveCreatedDirs([]string{cfg}, u)
	if _, err := os.Lstat(filepath.Join(cfg, "keep")); err != nil {
		t.Error("an empty folder ABA didn't make was removed")
	}
	os.Remove(filepath.Join(cfg, "keep"))
	RemoveCreatedDirs([]string{cfg}, u)
	if _, err := os.Lstat(cfg); !os.IsNotExist(err) {
		t.Error(".config stayed once empty")
	}
}
