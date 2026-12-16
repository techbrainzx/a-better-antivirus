package appsec

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/vulnix0x4/a-better-antivirus/internal/wintest"
)

// The access list of the WebView2 runtime's EmbeddedBrowserWebView.dll on a
// Windows 11 x64 PC with the Microsoft 365 app (Microsoft.MicrosoftOfficeHub):
// Windows gives that app read and execute through a conditional entry (XA).
// The app refused to open there ("unexpected access entry type 9") before
// conditional entries were read (release 0.11 test, x64 test).
const officeHubDLL = `O:BAG:SYD:AI(A;ID;0x1200a9;;;S-1-15-3-1024-3635283841-2530182609-996808640-1887759898-3848208603-3313616867-983405619-2501854204)(A;ID;FA;;;SY)(A;ID;0x1200a9;;;RC)(XA;ID;0x1200a9;;;BU;(WIN://SYSAPPID Contains "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe"))(A;ID;0x1200a9;;;S-1-15-2-930279079-3258969966-1203931420-3379063298-1496040207-3203565093-3038441310)(A;ID;FR;;;BU)(A;ID;0x1200a9;;;S-1-15-3-1024-3424233489-972189580-2057154623-747635277-1604371224-316187997-3786583170-1043257646)(A;ID;0x1200a9;;;S-1-15-3-1024-2302894289-466761758-1166120688-1039016420-2430351297-4240214049-4028510897-3317428798)(A;ID;0x1200a9;;;AC)(A;ID;FA;;;BA)(A;ID;0x1200a9;;;BU)(A;ID;0x1200a9;;;S-1-15-2-2)`

func writersOf(t *testing.T, sddl string) ([]string, error) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatalf("SDDL %s: %v", sddl, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	aces, err := readACEs(dacl)
	if err != nil {
		return nil, err
	}
	return UntrustedWriters(owner.String(), aces), nil
}

func TestReadACEsConditionalEntries(t *testing.T) {
	// The real one: read-only for everyone but SYSTEM and Administrators.
	if w, err := writersOf(t, officeHubDLL); err != nil || len(w) != 0 {
		t.Errorf("Office Hub's conditional read entry: writers %q, err %v (want none, no error)", w, err)
	}
	// A conditional entry that lets Users write is caught like a plain one.
	w, err := writersOf(t, `O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA)(XA;;FA;;;BU;(WIN://SYSAPPID Contains "Some.App_1"))`)
	if err != nil || len(w) != 1 || !strings.HasPrefix(w[0], "S-1-5-32-545 ") {
		t.Errorf("conditional write for Users: writers %q, err %v (want Users)", w, err)
	}
	// A conditional deny takes nothing away from what's counted.
	w, err = writersOf(t, `O:BAG:SYD:(XD;;FA;;;BU;(WIN://SYSAPPID Contains "Some.App_1"))(A;;FA;;;SY)(A;;0x1301bf;;;BU)`)
	if err != nil || len(w) != 1 {
		t.Errorf("conditional deny: writers %q, err %v (want Users)", w, err)
	}
	// Object entries are still refused.
	if _, err := writersOf(t, `O:BAG:SYD:(A;;FA;;;SY)(OA;;WP;bf967a7f-0de6-11d0-a285-00aa003049e2;;BU)`); err == nil {
		t.Error("an object entry was read")
	}
}

// The security descriptor the full view's folder is made with passes its
// own check; one the person owns, or may change, doesn't (S01).
func TestFullViewSDDL(t *testing.T) {
	const me = "S-1-5-21-1-2-3-1001"
	check := func(sddl string) error {
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatalf("SDDL %s: %v", sddl, err)
		}
		return fullViewSDProblem(`C:\x`, sd, me)
	}
	if err := check(FullViewSDDL(me)); err != nil {
		t.Errorf("as created: %v", err)
	}
	for name, sddl := range map[string]string{
		"owned by the person":   "O:" + me + "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
		"person full control":   "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + ")",
		"person's AppData-like": "O:" + me + "D:(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIID;FA;;;" + me + ")",
		"no access list":        "O:BA",
	} {
		if err := check(sddl); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
}

// prepareFullView: a fresh, empty folder each time; what was there before
// (the last start's profile, files put there while the app was closed, a
// junction) is moved aside, never used or followed; the root is
// administrators-only (S01).
func TestPrepareFullView(t *testing.T) {
	if !IsElevated() && !wintest.UnderWine() {
		t.Skip("needs an elevated administrator (or Wine)")
	}
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := tu.User.Sid.String()
	root := filepath.Join(t.TempDir(), "webview")
	if wintest.UnderWine() {
		// Wine keeps no owners or access lists: only links are looked for.
		noLink := func(p string) error {
			a, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(p))
			if err != nil {
				return err
			}
			if a&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
				return ErrLink
			}
			return nil
		}
		checkFullView = func(p, _ string) error { return noLink(p) }
		checkFullViewRoot = noLink
		t.Cleanup(func() { checkFullView, checkFullViewRoot = CheckFullViewDir, CheckAdminOnly })
	}
	checkDir, checkRoot := checkFullView, checkFullViewRoot
	dir, err := prepareFullView(root, sid, 1)
	if err != nil {
		t.Fatalf("first start: %v", err)
	}
	prefix := sid + "-1-"
	if filepath.Dir(dir) != root || !strings.HasPrefix(filepath.Base(dir), prefix) || !randomPart.MatchString(strings.TrimPrefix(filepath.Base(dir), prefix)) {
		t.Fatalf("folder %s", dir)
	}
	if err := checkRoot(root); err != nil {
		t.Errorf("root: %v", err)
	}
	if err := checkDir(dir, sid); err != nil {
		t.Errorf("folder: %v", err)
	}

	// Leftovers: the fixed name of an older version (here a link to
	// somewhere else) and a folder moved aside by one.
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(target, "keep")
	os.WriteFile(keep, []byte("x"), 0o644)
	linked := os.Symlink(target, filepath.Join(root, sid+"-1")) == nil
	if !linked {
		t.Log("no link here: link case not run")
	}
	os.MkdirAll(filepath.Join(root, asidePrefix+"x", "sub"), 0o755)

	// A file held open in the last start's folder (its browser still
	// closing) doesn't stop the next start, which gets a new name.
	held, err := os.Create(filepath.Join(dir, "held"))
	if err != nil {
		t.Fatal(err)
	}
	dir2, err := prepareFullView(root, sid, 1)
	if err != nil {
		t.Fatalf("second start: %v", err)
	}
	if dir2 == dir || !strings.HasPrefix(filepath.Base(dir2), prefix) {
		t.Fatalf("second start reused or misnamed: %s", dir2)
	}
	if ents, _ := os.ReadDir(dir2); len(ents) != 0 {
		t.Errorf("not new: %d entries", len(ents))
	}
	held.Close()
	// Another person's or session's folders are left alone.
	other := filepath.Join(root, sid+"-2-"+strings.Repeat("a", 32))
	os.Mkdir(other, 0o755)
	dir3, err := prepareFullView(root, sid, 1)
	if err != nil {
		t.Fatal(err)
	}
	waitOnly(t, root, filepath.Base(dir3), filepath.Base(other))
	if linked {
		if _, err := os.Stat(keep); err != nil {
			t.Errorf("the link's target was touched: %v", err)
		}
	}
}

// Two starts never get the same name, and the names aren't guessable from
// the person or session.
func TestFullViewNames(t *testing.T) {
	sid := "S-1-5-21-1-2-3-1001"
	a, _ := fullViewName(sid, 1)
	b, _ := fullViewName(sid, 1)
	if a == b {
		t.Fatal("same name twice")
	}
	for _, c := range []struct {
		name string
		want bool
	}{
		{sid + "-1", true}, {a, true}, {b, false}, {asidePrefix + "x", true},
		{sid + "-2-" + strings.Repeat("a", 32), false}, {sid + "-1-x", false}, {"S-1-5-21-1-2-3-1001-1-" + strings.Repeat("a", 31), false},
		{"other", false},
	} {
		if got := staleName(c.name, b, sid, 1); got != c.want {
			t.Errorf("staleName(%q) = %v", c.name, got)
		}
	}
}

// The root setup makes is owned by Administrators.
func TestFullViewRootOwner(t *testing.T) {
	if !IsElevated() || wintest.UnderWine() {
		t.Skip("needs an elevated administrator on Windows (Wine keeps no owners)")
	}
	root := filepath.Join(os.Getenv("ProgramData"), "aba-test-root-"+strings.TrimPrefix(filepath.Base(t.TempDir()), "Test"))
	defer os.RemoveAll(root)
	got, err := prepareFullViewRoot(root)
	if err != nil || got != root {
		t.Fatalf("%s, %v", got, err)
	}
	sd, err := windows.GetNamedSecurityInfo(root, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	owner, _, _ := sd.Owner()
	ba, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if owner == nil || !owner.Equals(ba) {
		t.Errorf("owner %v", owner)
	}
}

// waitOnly waits for the background clean-up to leave only names in root.
func waitOnly(t *testing.T, root string, names ...string) {
	t.Helper()
	var left []string
	for i := 0; i < 50; i++ {
		ents, _ := os.ReadDir(root)
		left = left[:0]
		for _, e := range ents {
			left = append(left, e.Name())
		}
		if len(left) == len(names) {
			ok := true
			for _, n := range names {
				found := false
				for _, l := range left {
					found = found || strings.EqualFold(l, n)
				}
				ok = ok && found
			}
			if ok {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Errorf("left in the root: %v, want %v", left, names)
}

// An elevated app never uses the person's own profile folder.
func TestElevatedNeverUsesPersonsProfile(t *testing.T) {
	if !IsElevated() {
		t.Skip("needs an elevated administrator (or Wine)")
	}
	if _, err := WebViewDir(); !errors.Is(err, ErrElevatedProfile) {
		t.Errorf("WebViewDir when elevated: %v", err)
	}
}
