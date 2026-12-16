package config

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/winsec"
)

// The data folder made before ABA by someone who isn't an administrator
// (anyone may make a folder in C:\ProgramData): a junction to another
// folder, or a folder of their own. ABA moves it aside and makes its own;
// it never locks, writes into or reads the other folder. One an
// administrator made (an older ABA) is kept as it is; one whose owner
// can't be checked is moved aside too. (In a folder of the test's own
// standing for C:\ProgramData.)

func claimSetup(t *testing.T) (programData string) {
	t.Helper()
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated test run (owners)")
	}
	if err := winsec.EnablePrivilege("SeRestorePrivilege"); err != nil {
		t.Fatal(err)
	}
	return t.TempDir()
}

func sdString(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	return sd.String()
}

// ownerOf is p's owner (read as ABA does: whatever p's permissions say).
func ownerOf(t *testing.T, p string) *windows.SID {
	t.Helper()
	h, err := openItself(p, 0)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	o, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// setOwner gives p owner o (any account: the restore privilege) and
// permissions sddl.
func setOwner(t *testing.T, p string, o *windows.SID, sddl string) {
	t.Helper()
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, o, nil, nil, nil); err != nil {
		t.Fatalf("owner of %s: %v", p, err)
	}
	if sddl != "" {
		if err := SetSDDL(p, sddl); err != nil {
			t.Fatal(err)
		}
	}
}

// movedAside is the folder the data folder in programData was moved to.
func movedAside(t *testing.T, programData string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(programData, "FileAccessMonitor"+movedAsideMark+"*"))
	if len(m) != 1 {
		var names []string
		ents, _ := os.ReadDir(programData)
		for _, e := range ents {
			names = append(names, e.Name())
		}
		log, _ := os.ReadFile(filepath.Join(programData, "FileAccessMonitor", "service.log"))
		t.Fatalf("moved aside: %v, want one (there: %v; log: %q)", m, names, log)
	}
	return m[0]
}

func noneMovedAside(t *testing.T, programData string) {
	t.Helper()
	if m, _ := filepath.Glob(filepath.Join(programData, "FileAccessMonitor"+movedAsideMark+"*")); len(m) != 0 {
		t.Errorf("the data folder was moved aside: %v", m)
	}
}

// logSays checks the service log in the data folder dir has a line with
// all of words in it.
func logSays(t *testing.T, dir string, words ...string) {
	t.Helper()
	b, _ := os.ReadFile(filepath.Join(dir, "service.log"))
	for _, w := range words {
		if !strings.Contains(string(b), w) {
			t.Errorf("the log doesn't say %q: %q", w, b)
		}
	}
}

// ownedByAdmins checks dir is a plain folder of the Administrators group's
// now, and private.
func ownedByAdmins(t *testing.T, dir string) {
	t.Helper()
	h, err := openItself(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(h)
	if v, why := judge(h); v != admins {
		t.Errorf("the data folder %s", why)
	}
	if o := ownerOf(t, dir); !o.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		t.Errorf("the data folder's owner is %s, want the Administrators group", o)
	}
	if d := sdString(t, dir); !strings.Contains(d, "D:P") || strings.Contains(d, ";;;BU)") || strings.Contains(d, ";;;AU)") || strings.Contains(d, ";;;WD)") {
		t.Errorf("the data folder's permissions: %s", d)
	}
}

// fresh checks dir is a new data folder: the group's, private, with nothing
// in it but what lockDir makes and the log saying why.
func fresh(t *testing.T, dir string) {
	t.Helper()
	ownedByAdmins(t, dir)
	var names []string
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if strings.Join(names, " ") != "public service.log" {
		t.Errorf("the new data folder has %v in it", names)
	}
}

// handBack lets the test look into a folder moved aside (its owner may
// have shut administrators out), and clean it up.
func handBack(t *testing.T, p string) {
	t.Helper()
	ba, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	open, _ := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)")
	openDACL, _, _ := open.DACL()
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, ba, nil, openDACL, nil); err != nil {
		t.Fatalf("handing the moved folder back: %v", err)
	}
}

func TestDataFolderThatIsAJunction(t *testing.T) {
	pd := claimSetup(t)
	target := filepath.Join(pd, "Elsewhere")
	os.MkdirAll(target, 0o755)
	os.WriteFile(filepath.Join(target, "keep.txt"), []byte("x"), 0o644)
	dir := filepath.Join(pd, "FileAccessMonitor")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink /J: %v %s", err, out)
	}
	before := sdString(t, target)
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	if after := sdString(t, target); after != before {
		t.Errorf("the junction's target had its permissions changed:\n was %s\n now %s", before, after)
	}
	ents, _ := os.ReadDir(target)
	if len(ents) != 1 || ents[0].Name() != "keep.txt" {
		t.Errorf("the junction's target now has %v in it", ents)
	}
	fresh(t, dir)
	m := movedAside(t, pd)
	aside, _ := windows.UTF16PtrFromString(m)
	if a, err := windows.GetFileAttributes(aside); err != nil || a&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
		t.Errorf("what was moved aside isn't the junction (attributes %#x, %v)", a, err)
	}
	logSays(t, dir, "is a junction or link", "moved aside to "+m)
}

// newStandardUser makes a local account that isn't an administrator, for
// the test only.
func newStandardUser(t *testing.T) *windows.SID {
	t.Helper()
	b := make([]byte, 8)
	rand.Read(b)
	name := "abaclaim" + hex.EncodeToString(b)[:8]
	pw := "Ab1!" + hex.EncodeToString(b)[8:] // (14 characters at most, or net asks)
	if out, err := exec.Command("net", "user", name, pw, "/add").CombinedOutput(); err != nil {
		t.Fatalf("net user /add: %v %s", err, out)
	}
	t.Cleanup(func() { exec.Command("net", "user", name, "/delete").Run() })
	sid, _, _, err := windows.LookupSID("", name)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func TestDataFolderAStandardUserMade(t *testing.T) {
	pd := claimSetup(t)
	user := newStandardUser(t)
	dir := filepath.Join(pd, "FileAccessMonitor")
	os.MkdirAll(dir, 0o755)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"planted":true}`), 0o644)
	// Theirs, and shutting administrators out, as its owner may.
	setOwner(t, dir, user, "D:P(D;OICI;FA;;;BA)(A;OICI;FA;;;"+user.String()+")")
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	fresh(t, dir)
	aside := movedAside(t, pd)
	logSays(t, dir, "who isn't an administrator", "moved aside to "+aside)
	if o := ownerOf(t, aside); !o.Equals(user) {
		t.Errorf("the folder moved aside was changed: its owner is %s now", o)
	}
	handBack(t, aside)
	if b, err := os.ReadFile(filepath.Join(aside, "config.json")); err != nil || string(b) != `{"planted":true}` {
		t.Errorf("what they planted should be kept where it was moved, untouched: %q %v", b, err)
	}
}

// An account Windows can't look up (a domain one, the domain out of reach;
// or one deleted since): the folder may be an older ABA's, but it may as
// well be a standard user's of a domain or work account, with settings and
// links of theirs in it. It's moved aside like one, untouched, and the log
// says why.
func TestDataFolderOfAnAccountThatCantBeChecked(t *testing.T) {
	pd := claimSetup(t)
	gone, err := windows.StringToSid("S-1-5-21-1004336348-1177238915-682003330-1105")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(pd, "FileAccessMonitor")
	os.MkdirAll(filepath.Join(dir, "alerts"), 0o755)
	os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"planted":true}`), 0o644)
	setOwner(t, dir, gone, "D:P(A;OICI;FA;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	fresh(t, dir)
	aside := movedAside(t, pd)
	logSays(t, dir, gone.String(), "couldn't be looked up", "moved aside to "+aside)
	if o := ownerOf(t, aside); !o.Equals(gone) {
		t.Errorf("the folder moved aside was changed: its owner is %s now", o)
	}
	if b, err := os.ReadFile(filepath.Join(aside, "config.json")); err != nil || string(b) != `{"planted":true}` {
		t.Errorf("what was in it should be kept where it was moved, untouched: %q %v", b, err)
	}
	// Looked at again: nothing more to do, nothing more said.
	before, _ := os.ReadFile(filepath.Join(dir, "service.log"))
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "service.log")); string(after) != string(before) {
		t.Errorf("said again: %q", after)
	}
}

// With User Account Control off (or "Object creator" as administrators'
// default owner), what an administrator makes is their own account's.
func TestDataFolderAnAdministratorsAccountMade(t *testing.T) {
	pd := claimSetup(t)
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(pd, "FileAccessMonitor")
	os.MkdirAll(dir, 0o755)
	state := filepath.Join(dir, "state.json")
	os.WriteFile(state, []byte(`{"baits":{}}`), 0o644)
	setOwner(t, dir, tu.User.Sid, "")
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	noneMovedAside(t, pd)
	ownedByAdmins(t, dir)
	if b, err := os.ReadFile(state); err != nil || string(b) != `{"baits":{}}` {
		t.Errorf("an older install's records: %q %v", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "service.log")); len(b) != 0 {
		t.Errorf("the log says something about an administrator's folder: %q", b)
	}
}

func TestDataFolderAnAdministratorMade(t *testing.T) {
	pd := claimSetup(t)
	dir := filepath.Join(pd, "FileAccessMonitor")
	os.MkdirAll(dir, 0o755)
	ba, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	setOwner(t, dir, ba, "")
	state := filepath.Join(dir, "state.json")
	os.WriteFile(state, []byte(`{"baits":{}}`), 0o644)
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(state); err != nil || string(b) != `{"baits":{}}` {
		t.Errorf("an older install's records: %q %v", b, err)
	}
	noneMovedAside(t, pd)
	ownedByAdmins(t, dir)
}

// The data folder as an older version left it (private, the Administrators
// group's): exactly as it was, and everything in it.
func TestDataFolderFromAnOlderVersion(t *testing.T) {
	pd := claimSetup(t)
	dir := filepath.Join(pd, "FileAccessMonitor")
	public := filepath.Join(dir, "public")
	os.MkdirAll(public, 0o755)
	ba, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	setOwner(t, dir, ba, "")
	files := map[string]string{"state.json": `{"baits":{}}`, "config.json": `{"user":{}}`, "public\\status.json": `{}`}
	for f, c := range files {
		os.WriteFile(filepath.Join(dir, f), []byte(c), 0o644)
	}
	// (What an older version's lockDir did.)
	if err := SetSDDL(dir, privateSDDL); err != nil {
		t.Fatal(err)
	}
	if err := SetSDDL(public, publicSDDL); err != nil {
		t.Fatal(err)
	}
	before := map[string]string{dir: sdString(t, dir), public: sdString(t, public)}
	for f := range files {
		before[filepath.Join(dir, f)] = sdString(t, filepath.Join(dir, f))
	}
	if err := lockDir(dir, public); err != nil {
		t.Fatal(err)
	}
	for p, sd := range before {
		if now := sdString(t, p); now != sd {
			t.Errorf("%s changed:\n was %s\n now %s", p, sd, now)
		}
	}
	for f, c := range files {
		if b, err := os.ReadFile(filepath.Join(dir, f)); err != nil || string(b) != c {
			t.Errorf("%s: %q %v", f, b, err)
		}
	}
	noneMovedAside(t, pd)
	if _, err := os.Stat(filepath.Join(dir, "service.log")); err == nil {
		t.Error("the log says something about an older version's folder")
	}
}

func TestDataFolderMadePrivate(t *testing.T) {
	pd := claimSetup(t)
	dir := filepath.Join(pd, "FileAccessMonitor")
	if err := lockDir(dir, filepath.Join(dir, "public")); err != nil {
		t.Fatal(err)
	}
	ownedByAdmins(t, dir)
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "public" {
		t.Errorf("the new data folder has %v in it", ents)
	}
}
