package people

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

// What user-dirs.dirs says is taken only for a place of the user's: inside
// their home folder (also once links are followed), or a folder of theirs.
func TestXDGUserDirsStayHome(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("run as an ordinary user: root owns every folder")
	}
	home := t.TempDir()
	cfg := filepath.Join(home, ".config")
	os.MkdirAll(cfg, 0o700)
	mine := t.TempDir() // a folder of this user's, outside home
	os.Symlink("/etc", filepath.Join(home, "etc-link"))
	os.WriteFile(filepath.Join(cfg, "user-dirs.dirs"), []byte(
		`XDG_DESKTOP_DIR="/etc/cron.d"
XDG_DOCUMENTS_DIR="$HOME/../.."
XDG_DOWNLOAD_DIR="$HOME/etc-link/cron.d"
`), 0o600)
	uid := strconv.Itoa(os.Getuid())
	d := xdgUserDirs(home, cfg, uid)
	for k, want := range map[string]string{"DESKTOP": "Desktop", "DOCUMENTS": "Documents", "DOWNLOAD": "Downloads"} {
		if d[k] != filepath.Join(home, want) {
			t.Errorf("%s = %s, want the usual %s", k, d[k], filepath.Join(home, want))
		}
	}
	os.WriteFile(filepath.Join(cfg, "user-dirs.dirs"), []byte(
		`XDG_DESKTOP_DIR="$HOME/Schreibtisch"
XDG_DOCUMENTS_DIR="`+mine+`"
`), 0o600)
	d = xdgUserDirs(home, cfg, uid)
	if d["DESKTOP"] != filepath.Join(home, "Schreibtisch") || d["DOCUMENTS"] != mine {
		t.Errorf("places of the user's weren't taken: %v", d)
	}
	if os.Getuid() != 0 {
		if theirs(home, "/etc", uid) {
			t.Error("/etc taken as the user's")
		}
	}
	// The settings file itself a link to a device: not opened.
	os.Remove(filepath.Join(cfg, "user-dirs.dirs"))
	os.Symlink("/dev/zero", filepath.Join(cfg, "user-dirs.dirs"))
	if d := xdgUserDirs(home, cfg, uid); d["DESKTOP"] != filepath.Join(home, "Desktop") {
		t.Errorf("%v", d)
	}
}

func TestSeatUser(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "seat0")
	os.WriteFile(f, []byte("# This is private data. Do not parse.\nIS_SEAT0=1\nACTIVE=5\nACTIVE_UID=1000\nSESSIONS=5\nUIDS=1000\n"), 0o644)
	if got := seatUser(f); got != "1000" {
		t.Fatalf("seatUser = %q", got)
	}
	os.WriteFile(f, []byte("IS_SEAT0=1\nACTIVE_UID=x\n"), 0o644)
	if got := seatUser(f); got != "" {
		t.Fatalf("bad uid = %q", got)
	}
	if got := seatUser(filepath.Join(dir, "none")); got != "" {
		t.Fatalf("no file = %q", got)
	}
}
