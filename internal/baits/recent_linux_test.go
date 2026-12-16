package baits

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

func TestRecentLinux(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("as root the lists would be root's: ABA never edits them as root")
	}
	home := t.TempDir()
	u := config.UserInfo{SID: strconv.Itoa(os.Getuid()), Profile: home, LocalAppData: filepath.Join(home, ".local", "share")}
	bait := filepath.Join(home, "Desktop", "passwords backup.txt")
	mine := filepath.Join(home, "Documents", "notes.txt")
	xbel := `<?xml version="1.0" encoding="UTF-8"?>
<xbel version="1.0" xmlns:bookmark="http://www.freedesktop.org/standards/desktop-bookmarks">
  <bookmark href="file://` + strings.ReplaceAll(bait, " ", "%20") + `" added="2026-11-29T10:00:00Z" modified="2026-11-29T10:00:00Z" visited="2026-11-29T10:00:00Z">
    <info><metadata owner="http://freedesktop.org"><mime:mime-type type="text/plain"/></metadata></info>
  </bookmark>
  <bookmark href="file://` + mine + `" added="2026-11-29T10:00:00Z" modified="2026-11-29T10:00:00Z" visited="2026-11-29T10:00:00Z">
    <info/>
  </bookmark>
</xbel>
`
	os.MkdirAll(filepath.Join(u.LocalAppData, "RecentDocuments"), 0o700)
	if err := os.WriteFile(filepath.Join(u.LocalAppData, "recently-used.xbel"), []byte(xbel), 0o600); err != nil {
		t.Fatal(err)
	}
	kde := filepath.Join(u.LocalAppData, "RecentDocuments", "passwords backup.txt.desktop")
	os.WriteFile(kde, []byte("[Desktop Entry]\nType=Link\nURL[$e]=file://"+bait+"\n"), 0o600)
	kdeMine := filepath.Join(u.LocalAppData, "RecentDocuments", "notes.txt.desktop")
	os.WriteFile(kdeMine, []byte("[Desktop Entry]\nType=Link\nURL[$e]=file://"+mine+"\n"), 0o600)

	idx := map[string]string{bait: "desktop-passwords"}
	if hits := RecentToBaits(u, idx); len(hits) != 2 {
		t.Fatalf("RecentToBaits = %q; want 2", hits)
	}
	removed := CleanRecent(u, idx)
	if len(removed) != 2 {
		t.Errorf("removed %v", removed)
	}
	b, _ := os.ReadFile(filepath.Join(u.LocalAppData, "recently-used.xbel"))
	if strings.Contains(string(b), "passwords") || !strings.Contains(string(b), "notes.txt") || !strings.Contains(string(b), "</xbel>") {
		t.Errorf("xbel now:\n%s", b)
	}
	if fi, _ := os.Stat(filepath.Join(u.LocalAppData, "recently-used.xbel")); fi == nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("xbel lost its permissions: %v", fi)
	}
	if _, err := os.Lstat(kde); !os.IsNotExist(err) {
		t.Error("the KDE entry for the bait is still there")
	}
	if _, err := os.Lstat(kdeMine); err != nil {
		t.Error("the KDE entry for your own file went")
	}
	if hits := RecentToBaits(u, idx); len(hits) != 0 {
		t.Errorf("after cleaning: %q", hits)
	}
	// A link in the list's place isn't followed.
	other := filepath.Join(t.TempDir(), "elsewhere.xbel")
	os.WriteFile(other, []byte(xbel), 0o600)
	os.Remove(filepath.Join(u.LocalAppData, "recently-used.xbel"))
	os.Symlink(other, filepath.Join(u.LocalAppData, "recently-used.xbel"))
	CleanRecent(u, idx)
	if b, _ := os.ReadFile(other); !strings.Contains(string(b), "passwords") {
		t.Error("followed a link to rewrite another file")
	}
}

func TestXbelSelfClosing(t *testing.T) {
	in := "<xbel>\n  <bookmark href=\"file:///h/a%26b.txt\"/>\n  <bookmark href=\"file:///h/keep.txt\"/>\n</xbel>\n"
	out, n := xbelWithout([]byte(in), map[string]bool{"/h/a&b.txt": true})
	if n != 1 || string(out) != "<xbel>\n  <bookmark href=\"file:///h/keep.txt\"/>\n</xbel>\n" {
		t.Errorf("%d %q", n, out)
	}
}

// As root, a file written into the person's folder is made with their
// rights: a link they put on the way doesn't reach root's places, and the
// file is theirs.
func TestWriteNewFileAsOwner(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	home, err := os.MkdirTemp("", "aba-home") // (t.TempDir's parent is root's alone)
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(home)
	os.Chmod(home, 0o755)
	const uid = 65534 // nobody
	os.Chown(home, uid, uid)
	u := config.UserInfo{SID: strconv.Itoa(uid), Profile: home}
	if err := WriteNewFile(u, filepath.Join(home, "example.json"), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(filepath.Join(home, "example.json")); err != nil || fi.Sys().(*syscall.Stat_t).Uid != uid {
		t.Errorf("not the person's file: %v", err)
	}
	rootDir := t.TempDir() // root's, 0700
	os.Symlink(rootDir, filepath.Join(home, "Downloads"))
	if err := WriteNewFile(u, filepath.Join(home, "Downloads", "x.json"), []byte("{}")); err == nil {
		t.Error("wrote through a link into root's folder")
	}
	if _, err := os.Lstat(filepath.Join(rootDir, "x.json")); err == nil {
		t.Error("the file is in root's folder")
	}
}

// The recent-documents folder made a link to /dev: nothing there is opened
// (a pipe stands in for a device: opening it would wait forever).
func TestRecentDoesNotOpenDevices(t *testing.T) {
	home := t.TempDir()
	share := filepath.Join(home, ".local", "share")
	os.MkdirAll(share, 0o700)
	devs := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(devs, "watchdog"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Symlink(devs, filepath.Join(share, "RecentDocuments"))
	os.Symlink(filepath.Join(devs, "watchdog"), filepath.Join(share, "recently-used.xbel"))
	u := config.UserInfo{SID: strconv.Itoa(os.Getuid()), Profile: home, LocalAppData: share}
	done := make(chan bool)
	go func() {
		RecentToBaits(u, map[string]string{"/x": "b"})
		CleanRecent(u, map[string]string{"/x": "b"})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("opened the pipe")
	}
}

// As root, files made for the person are never made with root's rights, even
// where every folder on the way is root's.
func TestNeverAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	rootDir := t.TempDir()
	for _, sid := range []string{"", "0"} {
		u := config.UserInfo{SID: sid, Profile: "/home/nobody"}
		if err := WriteNewFile(u, filepath.Join(rootDir, "x"), []byte("x")); err == nil {
			t.Errorf("SID %q: wrote into root's folder as root", sid)
		}
	}
	u := config.UserInfo{SID: "65534", Profile: "/nonexistent"}
	if err := WriteNewFile(u, filepath.Join(rootDir, "y"), []byte("x")); err == nil {
		t.Error("wrote into root's folder as the person")
	}
}
