package baits

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// The service cleans Recent files as SYSTEM in a folder the person controls.
// A junction at Recent, or a junction, link or hard link with a shortcut's
// name inside it, must never get a file outside deleted (or read).

func recentSetup(t *testing.T) (u recentCase, outside string) {
	t.Helper()
	uu := testUser(t)
	u = recentCase{uu, filepath.Join(uu.Desktop, "passwords.txt"), filepath.Join(uu.RoamingAppData, `Microsoft\Windows\Recent`)}
	os.WriteFile(u.bait, []byte("x"), 0o644)
	outside = filepath.Join(filepath.Dir(uu.Profile), "Program Files", "Victim")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	return u, outside
}

type recentCase struct {
	user         config.UserInfo
	bait, recent string
}

func (u recentCase) idx() map[string]string {
	return map[string]string{strings.ToLower(u.bait): "desktop-passwords"}
}

func mustExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("%s is gone: CleanRecent deleted it through a redirect (%v)", p, err)
	}
}

func TestCleanRecentRefusesJunctionAtRecent(t *testing.T) {
	u, outside := recentSetup(t)
	// A shortcut to a bait outside the profile, and Recent made a junction to
	// that folder (on the way: Windows\ itself is a plain folder).
	victim := filepath.Join(outside, "victim.lnk")
	makeShortcut(t, victim, u.bait)
	os.MkdirAll(filepath.Dir(u.recent), 0o755)
	junction(t, u.recent, outside)
	if got := CleanRecent(u.user, u.idx()); len(got) != 0 {
		t.Errorf("CleanRecent through a junction at Recent removed %v", got)
	}
	if got := RecentToBaits(u.user, u.idx()); len(got) != 0 {
		t.Errorf("RecentToBaits through a junction at Recent saw %v", got)
	}
	mustExist(t, victim)

	// Higher up: Roaming\Microsoft a junction.
	os.Remove(u.recent)
	ms := filepath.Join(u.user.RoamingAppData, "Microsoft")
	os.RemoveAll(ms)
	os.MkdirAll(filepath.Join(outside, "Windows", "Recent"), 0o755)
	victim2 := filepath.Join(outside, "Windows", "Recent", "victim.lnk")
	makeShortcut(t, victim2, u.bait)
	junction(t, ms, outside)
	if got := CleanRecent(u.user, u.idx()); len(got) != 0 {
		t.Errorf("CleanRecent through a junction above Recent removed %v", got)
	}
	mustExist(t, victim2)
}

func TestCleanRecentRefusesRedirectsInside(t *testing.T) {
	u, outside := recentSetup(t)
	os.MkdirAll(u.recent, 0o755)
	victimDir := filepath.Join(outside, "dir")
	os.MkdirAll(victimDir, 0o755)
	// A real bait shortcut in Recent (must go), next to the tricks.
	genuine := filepath.Join(u.recent, "passwords.lnk")
	makeShortcut(t, genuine, u.bait)

	// 1. A junction named like a shortcut, to a folder outside.
	junction(t, filepath.Join(u.recent, "dir.lnk"), victimDir)

	// 2. A hard link named like a shortcut, to a shortcut outside.
	victim := filepath.Join(outside, "victim.lnk")
	makeShortcut(t, victim, u.bait)
	hard := filepath.Join(u.recent, "hard.lnk")
	if out, err := exec.Command("cmd", "/c", "mklink", "/H", hard, victim).CombinedOutput(); err != nil {
		t.Fatalf("mklink /H: %v %s", err, out)
	}

	// 3. A file symbolic link (needs a privilege: only when the run has it).
	symlinked := filepath.Join(outside, "sym-victim.lnk")
	makeShortcut(t, symlinked, u.bait)
	sym := filepath.Join(u.recent, "sym.lnk")
	haveSym := os.Symlink(symlinked, sym) == nil

	got := CleanRecent(u.user, u.idx())
	if len(got) != 1 || !strings.EqualFold(got[0], genuine) {
		t.Errorf("CleanRecent removed %v, want only %s", got, genuine)
	}
	if _, err := os.Lstat(genuine); !os.IsNotExist(err) {
		t.Error("the real shortcut to a bait is still there")
	}
	mustExist(t, victimDir)
	mustExist(t, filepath.Join(u.recent, "dir.lnk"))
	mustExist(t, victim)
	mustExist(t, hard)
	if haveSym {
		mustExist(t, sym)
		mustExist(t, symlinked)
	}
}

// The flight recorder sets its folder rule by path, but only while the
// folder is held: a junction on the way is refused, and the folder (or one
// above it) can't be swapped while it's held.
func TestHoldDir(t *testing.T) {
	u := testUser(t)
	dir := filepath.Join(u.LocalAppData, "Google", "Chrome", "User Data", "Default")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	ran := false
	err := OnHeldDir(u, dir, func(d string) error {
		ran = true
		if err := os.Rename(dir, dir+"-moved"); err == nil {
			t.Error("the held folder could be renamed")
		}
		up := filepath.Join(u.LocalAppData, "Google")
		if err := os.Rename(up, up+"-moved"); err == nil {
			t.Error("a folder above the held one could be renamed")
		}
		// Others still work in it.
		return os.WriteFile(filepath.Join(d, "Local State"), []byte("{}"), 0o644)
	})
	if err != nil || !ran {
		t.Fatalf("OnHeldDir: %v (ran %v)", err, ran)
	}
	// The profile itself (the recorder's store for ~/.git-credentials).
	ran = false
	err = OnHeldDir(u, u.Profile, func(d string) error {
		ran = true
		if err := os.Rename(u.Profile, u.Profile+"-moved"); err == nil {
			t.Error("the held profile folder could be renamed")
		}
		return os.WriteFile(filepath.Join(d, ".git-credentials"), []byte("x"), 0o600)
	})
	if err != nil || !ran {
		t.Fatalf("OnHeldDir on the profile itself: %v (ran %v)", err, ran)
	}
	outside := t.TempDir()
	link := filepath.Join(u.LocalAppData, "Elsewhere")
	junction(t, link, outside)
	if err := OnHeldDir(u, link, func(string) error { return nil }); err == nil {
		t.Error("a junction was held")
	}
	if err := OnHeldDir(u, filepath.Join(link, "x"), func(string) error { return nil }); err == nil {
		t.Error("a folder below a junction was held")
	}
}
