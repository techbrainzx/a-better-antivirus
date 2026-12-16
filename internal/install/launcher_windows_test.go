package install

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/pehash"
)

// withApp is a test entry whose program folder holds the desktop app too.
func withApp(t *testing.T) appEntry {
	t.Helper()
	e := testEntry(t)
	e.app = filepath.Join(e.dir, "aba-app.exe")
	if err := os.WriteFile(e.app, []byte("app"), 0o644); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRegisterAppAddsTheAppShortcut(t *testing.T) {
	e := withApp(t)
	if err := e.register("v1.0.0"); err != nil {
		t.Fatal(err)
	}
	lnk := filepath.Join(e.menuDir, "ABA.lnk")
	target, err := shortcutTarget(lnk)
	if err != nil {
		t.Fatalf("no ABA shortcut: %v", err)
	}
	if !paths.Same(paths.Long(target), paths.Long(e.app)) {
		t.Errorf("the ABA shortcut opens %s, want %s", target, e.app)
	}
	if args, _ := shortcutArgs(lnk); args != "--elevate" {
		t.Errorf("the ABA shortcut passes %q, want --elevate (the UAC prompt first)", args)
	}
	// It is the only one: no terminal dashboard, no alerts in the browser.
	if exists(e.shortcut()) || exists(e.alertsShortcut()) {
		t.Error("with the app, the Start menu still has the terminal shortcuts")
	}

	if err := e.unregister(); err != nil {
		t.Fatal(err)
	}
	if exists(lnk) {
		t.Error("uninstall left the ABA shortcut")
	}
}

func TestRegisterWithoutTheAppHasNoAppShortcut(t *testing.T) {
	e := withApp(t)
	if err := e.register("v1.0.0"); err != nil {
		t.Fatal(err)
	}
	// Left out afterwards (install.ps1 with ABA_NO_APP): a repair takes the
	// entry away instead of leaving one that opens nothing.
	os.Remove(e.app)
	if err := e.register("v1.0.0"); err != nil {
		t.Fatal(err)
	}
	if exists(e.appShortcut()) {
		t.Error("an ABA shortcut with no app behind it")
	}
	// ...and the terminal dashboard and the alerts come back instead.
	if target, _ := shortcutTarget(e.shortcut()); !paths.Same(paths.Long(target), paths.Long(e.exe)) {
		t.Errorf("without the app, the A Better Antivirus shortcut opens %q", target)
	}
	if !exists(e.alertsShortcut()) {
		t.Error("without the app, no ABA alerts shortcut")
	}
}

func TestRefreshAddsTheAppShortcutOnce(t *testing.T) {
	// Listed by a version from before the app; the update brought it.
	e := testEntry(t)
	if err := e.register("v0.10.0"); err != nil {
		t.Fatal(err)
	}
	if exists(e.appShortcut()) {
		t.Fatal("an ABA shortcut before there was an app")
	}
	e.app = filepath.Join(e.dir, "aba-app.exe")
	if err := e.appShortcutOnce(); err != nil { // what InstallApp does: no app yet, nothing
		t.Fatal(err)
	}
	if exists(e.appShortcut()) {
		t.Fatal("an ABA shortcut with no app behind it")
	}
	os.WriteFile(e.app, []byte("app"), 0o644)
	if err := e.refresh("v0.11.0"); err != nil {
		t.Fatal(err)
	}
	if !exists(e.appShortcut()) {
		t.Fatal("the update didn't add the ABA shortcut")
	}
	if exists(e.shortcut()) || exists(e.alertsShortcut()) {
		t.Error("the update that brought the app left the terminal shortcuts")
	}
	// Deleted by the owner: the next update (or the app arriving again) leaves it deleted.
	os.Remove(e.appShortcut())
	if err := e.refresh("v0.11.1"); err != nil {
		t.Fatal(err)
	}
	if err := e.appShortcutOnce(); err != nil {
		t.Fatal(err)
	}
	if exists(e.appShortcut()) {
		t.Error("the ABA shortcut came back after the owner deleted it")
	}
}

func TestAppArrivingLaterTidiesTheStartMenu(t *testing.T) {
	// Updated by a version from before the app: the update listed ABA with
	// the two terminal shortcuts, then the service fetched the app
	// (update.KeepApp -> InstallApp -> appShortcutOnce).
	e := testEntry(t)
	if err := e.register("v0.10.2"); err != nil {
		t.Fatal(err)
	}
	if !exists(e.shortcut()) || !exists(e.alertsShortcut()) {
		t.Fatal("no terminal shortcuts without the app")
	}
	e.app = filepath.Join(e.dir, "aba-app.exe")
	os.WriteFile(e.app, []byte("app"), 0o644)
	if err := e.appShortcutOnce(); err != nil {
		t.Fatal(err)
	}
	if !exists(e.appShortcut()) {
		t.Fatal("no ABA shortcut once the app came")
	}
	if exists(e.shortcut()) || exists(e.alertsShortcut()) {
		t.Error("the terminal shortcuts stayed next to the app's")
	}
	// A later update, a repair: still just the one.
	if err := e.refresh("v0.11.0"); err != nil {
		t.Fatal(err)
	}
	if err := e.register("v0.11.0"); err != nil {
		t.Fatal(err)
	}
	if !exists(e.appShortcut()) || exists(e.shortcut()) || exists(e.alertsShortcut()) {
		t.Errorf("after an update and a repair: ABA %v, A Better Antivirus %v, ABA alerts %v",
			exists(e.appShortcut()), exists(e.shortcut()), exists(e.alertsShortcut()))
	}
}

func TestAppShortcutOnceBeforeTheListing(t *testing.T) {
	// A first install copies the app before ABA is listed: no shortcut yet
	// (and no error); the listing right after makes it.
	e := withApp(t)
	if err := e.appShortcutOnce(); err != nil {
		t.Fatal(err)
	}
	if exists(e.appShortcut()) {
		t.Error("a shortcut made before the listing")
	}
}

func TestRemoveWebViewProfile(t *testing.T) {
	lad := t.TempDir()
	profile := filepath.Join(lad, "ABA", "webview", "EBWebView", "Default")
	if err := os.MkdirAll(profile, 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(profile, "Cookies"), []byte("x"), 0o644)
	removed, err := removeWebViewProfile(lu(lad))
	if err != nil || !removed {
		t.Fatalf("removed %v, %v", removed, err)
	}
	if exists(filepath.Join(lad, "ABA")) {
		t.Error("ABA's empty folder is still there")
	}
	// Nothing there: nothing to do, no error.
	if removed, err := removeWebViewProfile(lu(lad)); removed || err != nil {
		t.Errorf("second time: %v, %v", removed, err)
	}
	if removed, err := removeWebViewProfile(lu(filepath.Join(lad, "nobody"))); removed || err != nil {
		t.Errorf("a profile that isn't there: %v, %v", removed, err)
	}
}

func TestRemoveWebViewProfileKeepsOtherFiles(t *testing.T) {
	lad := t.TempDir()
	os.MkdirAll(filepath.Join(lad, "ABA", "webview"), 0o755)
	os.WriteFile(filepath.Join(lad, "ABA", "notes.txt"), []byte("mine"), 0o644)
	if _, err := removeWebViewProfile(lu(lad)); err != nil {
		t.Fatal(err)
	}
	if !exists(filepath.Join(lad, "ABA", "notes.txt")) {
		t.Error("deleted a file that isn't the WebView2 profile")
	}
}

// The person owns their LocalAppData: a junction planted in the profile must
// not lead an administrator's delete out of it.
func TestRemoveWebViewProfileStaysInside(t *testing.T) {
	lad := t.TempDir()
	victim := t.TempDir()
	keep := filepath.Join(victim, "important.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	webview := filepath.Join(lad, "ABA", "webview")
	if err := os.MkdirAll(webview, 0o755); err != nil {
		t.Fatal(err)
	}
	// A junction inside the profile, and one as the profile itself.
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(webview, "EBWebView"), victim).CombinedOutput(); err != nil {
		t.Skipf("can't make a junction here: %v %s", err, out)
	}
	removeWebViewProfile(lu(lad))
	if !exists(keep) {
		t.Fatal("deleted a file through a junction in the profile")
	}

	lad2 := t.TempDir()
	os.MkdirAll(filepath.Join(lad2, "ABA"), 0o755)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", filepath.Join(lad2, "ABA", "webview"), victim).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	removeWebViewProfile(lu(lad2))
	if !exists(keep) {
		t.Fatal("deleted a file through a junction as the profile folder")
	}
}

// lu is a person whose profile (and LocalAppData, in these tests) is dir.
func lu(dir string) config.UserInfo { return config.UserInfo{Profile: dir, LocalAppData: dir} }

// A junction on the way to the profile (AppData\Local itself made one, to a
// folder that has an ABA\webview of its own) must not be followed either.
func TestRemoveWebViewProfileRefusesJunctionOnTheWay(t *testing.T) {
	prof := t.TempDir()
	victim := t.TempDir()
	keep := filepath.Join(victim, "ABA", "webview", "important.txt")
	os.MkdirAll(filepath.Dir(keep), 0o755)
	if err := os.WriteFile(keep, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	os.MkdirAll(filepath.Join(prof, "AppData"), 0o755)
	lad := filepath.Join(prof, "AppData", "Local")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", lad, victim).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v %s", err, out)
	}
	removed, err := removeWebViewProfile(config.UserInfo{Profile: prof, LocalAppData: lad})
	if removed || err == nil {
		t.Errorf("through a junction at AppData\\Local: removed %v, err %v (want refused)", removed, err)
	}
	if !exists(keep) {
		t.Fatal("deleted a file through a junction on the way to the profile")
	}
}

func TestIsApp(t *testing.T) {
	dir := paths.InstallDir()
	for img, want := range map[string]bool{
		filepath.Join(dir, "aba-app.exe"):                 true,
		filepath.Join(dir, "ABA-APP.EXE"):                 true,
		filepath.Join(dir, "aba-app.exe.old-17958626938"): true, // moved aside by an update while open
		filepath.Join(dir, "aba.exe"):                     false,
		filepath.Join(dir, "updates", "aba-app.exe"):      false,
		`C:\Users\x\Downloads\aba-app.exe`:                false,
	} {
		if got := isApp(img); got != want {
			t.Errorf("isApp(%s) = %v, want %v", img, got, want)
		}
	}
}

// Left out (install.ps1 with ABA_NO_APP), then wanted again (aba-app.off
// deleted, so update.KeepApp installs it): the app gets its "ABA" entry back,
// and the Start menu is never left with no ABA entry at all.
func TestAppLeftOutThenBackGetsItsShortcut(t *testing.T) {
	e := withApp(t)
	if err := e.register("v1.0.0"); err != nil {
		t.Fatal(err)
	}
	// What leaveAppOut does with the shortcut, then the listing step.
	os.Remove(e.app)
	if err := e.removeAppShortcut(); err != nil {
		t.Fatal(err)
	}
	if err := e.register("v1.0.0"); err != nil {
		t.Fatal(err)
	}
	if exists(e.appShortcut()) || !exists(e.shortcut()) || !exists(e.alertsShortcut()) {
		t.Fatalf("left out: ABA %v, A Better Antivirus %v, ABA alerts %v",
			exists(e.appShortcut()), exists(e.shortcut()), exists(e.alertsShortcut()))
	}
	// Back (InstallApp -> appShortcutOnce).
	os.WriteFile(e.app, []byte("app"), 0o644)
	if err := e.appShortcutOnce(); err != nil {
		t.Fatal(err)
	}
	if !exists(e.appShortcut()) {
		t.Fatal("the app came back without its ABA shortcut")
	}
	if exists(e.shortcut()) || exists(e.alertsShortcut()) {
		t.Error("the terminal shortcuts stayed next to the app's")
	}
}

// The owner deleted "ABA" (ABA remembers it made it): an update keeps the
// terminal shortcuts rather than leave the Start menu with no ABA at all.
func TestDeletedAppShortcutKeepsTheOthers(t *testing.T) {
	e := withApp(t)
	if err := e.register("v1.0.0"); err != nil {
		t.Fatal(err)
	}
	os.Remove(e.appShortcut())
	// Made by hand, say, or by an older version.
	if err := createShortcut(e.shortcut(), e.exe, "", e.dir, "x"); err != nil {
		t.Fatal(err)
	}
	if err := e.appShortcutOnce(); err != nil {
		t.Fatal(err)
	}
	if exists(e.appShortcut()) {
		t.Error("the deleted ABA shortcut came back")
	}
	if !exists(e.shortcut()) {
		t.Error("the only ABA entry left was taken away")
	}
}

// What's next to aba.exe when it installs is only installed if it is the
// release's own app (the digest aba.exe carries): a program dropped into the
// download folder while Windows asked for permission is refused.
func TestCheckedAppOnlyTakesTheReleasesApp(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	d, err := pehash.Digest(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	app := filepath.Join(dir, "aba-app.exe")
	os.WriteFile(app, b, 0o644)
	planted := filepath.Join(dir, "planted.exe")
	evil := append([]byte{}, b...)
	evil[len(evil)-100] ^= 0xff
	os.WriteFile(planted, evil, 0o644)

	old := appSHA256
	t.Cleanup(func() { appSHA256 = old })
	appSHA256 = "amd64:" + d + ",arm64:" + d
	if got, err := checkedApp(app, "v1.2.3"); err != nil || len(got) != len(b) {
		t.Errorf("the release's own app: %d bytes, %v", len(got), err)
	}
	if _, err := checkedApp(planted, "v1.2.3"); err == nil {
		t.Error("a planted app was taken")
	}
	// A release that doesn't know its app's digest takes none.
	appSHA256 = ""
	if _, err := checkedApp(app, "v1.2.3"); err == nil {
		t.Error("a release without the app's digest took an app")
	}
	// A build of one's own (CI, dev) does.
	if _, err := checkedApp(planted, "ci-abc"); err != nil {
		t.Errorf("a dev build refused its app: %v", err)
	}
}

// Only a copy of the app an update moved aside, in the install folder, is
// an old icon to end.
func TestMovedAsideApp(t *testing.T) {
	d := paths.InstallDir()
	for img, want := range map[string]bool{
		filepath.Join(d, paths.AppExe+".old-1796815266420655900"):      true,
		filepath.Join(d, strings.ToUpper(paths.AppExe)+".OLD-1"):       true,
		filepath.Join(d, paths.AppExe):                                 false,
		filepath.Join(d, "aba.exe.old-1"):                              false,
		filepath.Join(`C:\Users\sam\Downloads`, paths.AppExe+".old-1"): false,
		filepath.Join(d, "sub", paths.AppExe+".old-1"):                 false,
	} {
		if got := movedAsideApp(img); got != want {
			t.Errorf("movedAsideApp(%s) = %v, want %v", img, got, want)
		}
	}
}
