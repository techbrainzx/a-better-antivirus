package baits

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// What a program running as you can do to the folders an administrator's
// ABA works in, and must get nowhere with: junctions (no privilege needed),
// hard links, short names, device names. Each test has a profile ("bob") and
// a folder outside it standing for Program Files or ABA's own data.

func guardSetup(t *testing.T) (u config.UserInfo, outside string) {
	t.Helper()
	if !winsec.IsElevated() {
		t.Skip("needs an elevated test run (audit rules, owners)")
	}
	tmp := t.TempDir()
	u = config.UserInfo{Profile: filepath.Join(tmp, "bob"), Documents: filepath.Join(tmp, "bob", "Documents")}
	outside = filepath.Join(tmp, "Program Files", "FileAccessMonitor")
	for _, d := range []string{u.Documents, outside} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return u, outside
}

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
}

func empty(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("%s: %v (it must still be there)", dir, err)
	}
	if len(ents) != 0 {
		t.Fatalf("ABA wrote into %s through a junction: %v", dir, ents)
	}
}

func TestBaitsDontFollowJunctions(t *testing.T) {
	u, outside := guardSetup(t)
	// A junction in the profile, to the protected folder.
	link := filepath.Join(u.Profile, "AppData")
	junction(t, link, outside)
	p := filepath.Join(link, "version.dll")
	if _, err := CustomPath(p, u); !errors.Is(err, ErrRedirect) {
		t.Errorf("CustomPath through a junction: %v, want refused", err)
	}
	bs, err := Create(CustomSpec("custom-j", p), u, NewGen())
	if err == nil || !errors.Is(err, ErrRedirect) {
		t.Errorf("Create through a junction: %v, want refused", err)
	}
	empty(t, outside)
	// Deeper: the folders ABA would make start below the junction.
	if _, err := Create(CustomSpec("custom-j2", filepath.Join(link, "sub", "x.dll")), u, NewGen()); err == nil {
		t.Error("Create below a junction worked")
	}
	empty(t, outside)
	if bs != nil {
		Remove(bs, u)
	}
	empty(t, outside)
}

// A bait planted the honest way, whose folder is swapped for a junction
// afterwards: putting it back (the service's Repair) and removing it (and
// the folders ABA made) must not reach where the junction leads.
func TestRepairAndRemoveDontFollowALaterJunction(t *testing.T) {
	u, outside := guardSetup(t)
	app := filepath.Join(u.Profile, "AppData", "Roaming", "Wallet")
	p := filepath.Join(app, "wallet.dat")
	spec := CustomSpec("custom-later", p)
	bs, err := Create(spec, u, NewGen())
	if err != nil {
		t.Fatal(err)
	}
	if len(bs.CreatedDirs) == 0 || !strings.EqualFold(bs.CreatedDirs[0], filepath.Join(u.Profile, "AppData")) {
		t.Fatalf("CreatedDirs = %v", bs.CreatedDirs)
	}
	// Swap the folder ABA made for a junction to the protected one, which has
	// an empty folder of its own (what the "delete a folder" trick needs).
	victim := filepath.Join(outside, "Config.Msi")
	os.MkdirAll(victim, 0o755)
	ClearTripwire(p)
	if err := os.RemoveAll(filepath.Join(u.Profile, "AppData")); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(u.Profile, "AppData", "Roaming"), 0o755)
	junction(t, app, outside)

	probs := Check(bs)
	if len(probs) == 0 || probs[0].Kind != "missing" {
		t.Fatalf("Check = %+v, want the bait missing", probs)
	}
	if err := Repair(bs, spec, u, NewGen(), probs); err == nil {
		t.Error("Repair through a junction worked")
	}
	if _, err := os.Lstat(filepath.Join(outside, "wallet.dat")); err == nil {
		t.Fatal("Repair wrote the bait into the protected folder")
	}
	// The record says ABA made the AppData tree; the junction inside it leads
	// to the protected folder. (The first try refuses the file, the second
	// has only the folders left to do.)
	if err := Remove(bs, u); !errors.Is(err, ErrRedirect) {
		t.Errorf("Remove through a junction: %v, want refused", err)
	}
	Remove(bs, u)
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("Remove deleted a folder through a junction: %v", err)
	}
	// And the junction at the very folder ABA made.
	os.Remove(app)
	os.Remove(filepath.Join(u.Profile, "AppData", "Roaming"))
	os.Remove(filepath.Join(u.Profile, "AppData"))
	junction(t, filepath.Join(u.Profile, "AppData"), outside)
	Remove(bs, u)
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("Remove deleted a folder through a junction at a folder it made: %v", err)
	}
}

// A file you make a bait is read (kept for `aba bait show`) only if it's
// yours and has no other name: not a hard link to an admin-only file.
func TestAdoptOnlyYourOwnFiles(t *testing.T) {
	u, outside := guardSetup(t)
	secret := filepath.Join(outside, "secrets.json")
	os.WriteFile(secret, []byte("admin only: hunter2"), 0o600)

	link := filepath.Join(u.Documents, "notes.txt")
	if err := os.Link(secret, link); err != nil {
		t.Skipf("no hard links here: %v", err)
	}
	if _, err := CustomPath(link, u); !errors.Is(err, ErrRedirect) {
		t.Errorf("CustomPath of a hard link: %v, want refused", err)
	}
	bs, err := Create(CustomSpec("custom-link", link), u, NewGen())
	if err == nil {
		t.Error("adopted a hard link")
	}
	if bs != nil && len(bs.Files) > 0 && strings.Contains(bs.Files[0].Text, "hunter2") {
		t.Fatal("the admin-only file's contents were read")
	}
	if ok, _ := HasTripwire(secret); ok {
		t.Error("an audit rule went on the admin-only file")
	}
	os.Remove(link)

	// Somebody else's file in your folder (here SYSTEM's).
	theirs := filepath.Join(u.Documents, "system.txt")
	os.WriteFile(theirs, []byte("written by a service: hunter2"), 0o600)
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err := winsec.EnablePrivilege("SeRestorePrivilege"); err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(theirs, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, system, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := CustomPath(theirs, u); err == nil || !strings.Contains(err.Error(), "isn't yours") {
		t.Errorf("CustomPath of SYSTEM's file: %v, want refused", err)
	}
	if bs, err := Create(CustomSpec("custom-sys", theirs), u, NewGen()); err == nil || (bs != nil && len(bs.Files) > 0) {
		t.Errorf("adopted SYSTEM's file: %v", err)
	}

	// Your own: adopted and kept; a big one adopted but not read.
	mine := filepath.Join(u.Documents, "bank.txt")
	os.WriteFile(mine, []byte("my bank: 1234"), 0o644)
	bs, err = Create(CustomSpec("custom-mine", mine), u, NewGen())
	if err != nil || bs.Files[0].Text != "my bank: 1234" || bs.Files[0].Created {
		t.Fatalf("adopting your own file: %v %+v", err, bs)
	}
	big := filepath.Join(u.Documents, "big.txt")
	os.WriteFile(big, []byte(strings.Repeat("x", maxAdoptText+1)), 0o644)
	bs2, err := Create(CustomSpec("custom-big", big), u, NewGen())
	if err != nil || bs2.Files[0].Text != "" {
		t.Fatalf("adopting a big file: %v, kept %d bytes", err, len(bs2.Files[0].Text))
	}
	Remove(bs, u)
	Remove(bs2, u)
	for _, p := range []string{mine, big} {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("your own file %s was deleted with the bait: %v", p, err)
		}
	}
}

func TestCustomPathShapes(t *testing.T) {
	u, outside := guardSetup(t)
	for _, bad := range []string{
		filepath.Join(outside, "x.dll"),                             // not in the profile
		`C:\PROGRA~1\x.dll`, `C:\PROGRA~3\FileAccessMonitor\x.json`, // short names of protected folders
		filepath.Join(u.Documents, "NUL"), filepath.Join(u.Documents, "com1.txt"),
		u.Documents + `\x.txt:stream`, `\\?\` + u.Documents + `\x.txt`, `\\.\` + u.Documents + `\x.txt`, `\\localhost\c$\x.txt`,
		u.Documents + `\..\..\x.txt`, u.Documents + `\x.txt.`, u.Documents, filepath.Dir(u.Profile) + `\alice\x.txt`,
	} {
		if p, err := CustomPath(bad, u); err == nil {
			t.Errorf("%s: allowed (as %s)", bad, p)
		}
	}
	good := filepath.Join(u.Documents, "Taxes", "bank logins.txt")
	if p, err := CustomPath(good, u); err != nil || !strings.HasSuffix(p, `\bob\Documents\Taxes\bank logins.txt`) || strings.Contains(p, "~") {
		t.Errorf("%s: %q, %v", good, p, err)
	}
	bs, err := Create(CustomSpec("custom-good", good), u, NewGen())
	if err != nil || !bs.Files[0].Created {
		t.Fatalf("a bait in Documents: %v", err)
	}
	if ok, _ := HasTripwire(good); !ok {
		t.Error("no audit rule on the new bait")
	}
	if err := Remove(bs, u); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(u.Documents, "Taxes")); !os.IsNotExist(err) {
		t.Errorf("the folder ABA made is still there (%v)", err)
	}
}

// WriteNewFile writes into the person's Downloads as an
// administrator: not through a junction, and not to a Downloads they "moved"
// out of their profile (that's HKCU: theirs to set to anywhere).
func TestWriteNewFileInDownloads(t *testing.T) {
	u, outside := guardSetup(t)
	u.Downloads = outside
	d := Downloads(u)
	if !strings.EqualFold(d, filepath.Join(u.Profile, "Downloads")) {
		t.Fatalf("Downloads = %s, want the one in the profile", d)
	}
	junction(t, d, outside)
	if err := WriteNewFile(u, filepath.Join(d, "aba-example.json"), []byte("{}")); !errors.Is(err, ErrRedirect) {
		t.Errorf("WriteNewFile through a junction: %v", err)
	}
	empty(t, outside)
	os.Remove(d)
	os.Mkdir(d, 0o755)
	p := filepath.Join(d, "aba-example.json")
	if err := WriteNewFile(u, p, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := WriteNewFile(u, p, []byte("again")); !errors.Is(err, os.ErrExist) {
		t.Errorf("second write: %v, want ErrExist", err)
	}
	if b, _ := os.ReadFile(p); string(b) != "{}" {
		t.Errorf("file = %q", b)
	}
}
