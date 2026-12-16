package engine

// Browsers built from Firefox that ABA plants no fake profile in (LibreWolf,
// Waterfox, Zen, Floorp) have real stores of their own, each with its own
// owner rule from the places file; Firefox Developer Edition and Nightly
// are Firefox's own programs. Their own program is never caught reading its
// data; anything else is, and so is a program that only has its name.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

var forks = []struct{ id, name string }{{"librewolf", "LibreWolf"}, {"waterfox", "Waterfox"}, {"zen", "Zen"}, {"floorp", "Floorp"}}

// forkRead is a read of logins.json in a real profile of the browser
// whose store is id, worked out the way the service does.
func forkRead(t *testing.T, id string, pid uint32, image string) *detect.Access {
	t.Helper()
	home := t.TempDir()
	u := config.UserInfo{Profile: home, Desktop: filepath.Join(home, "Desktop"), Documents: filepath.Join(home, "Documents"),
		Downloads: filepath.Join(home, "Downloads"), LocalAppData: filepath.Join(home, "local"), RoamingAppData: filepath.Join(home, "roaming")}
	if runtime.GOOS == "darwin" {
		u.LocalAppData = filepath.Join(home, "Library", "Application Support")
		u.RoamingAppData = u.LocalAppData
	}
	var st baits.Store
	for _, s := range baits.RealStores(u, nil) {
		if s.ID == id {
			st = s
		}
	}
	if st.ID == "" {
		t.Fatalf("no real store %q", id)
	}
	pat := st.Files[0] // ("Profiles/*/logins.json", "*/logins.json")
	f := filepath.Join(st.Root, filepath.FromSlash(strings.Replace(pat, "*", "x1y2z3.default-default", 1)))
	if err := os.MkdirAll(filepath.Dir(f), 0o700); err != nil {
		t.Fatal(err)
	}
	if !st.Matches(f) {
		t.Fatalf("%s isn't one of %s's files (%v)", f, id, st.Files)
	}
	r, _ := RealStoreOf(st, f)
	return &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: image, Path: f, Real: &r}
}

// ownProgram is the browser's own program where it installs, and its
// signature (signed by its maker; nil for a build its maker doesn't sign).
func ownProgram(t *testing.T, id string) (string, *provenance.Result) {
	t.Helper()
	s, _, ok := baits.OwnerOf(id)
	if !ok {
		t.Fatalf("no owner rule for %s", id)
	}
	dirs := baits.OwnerDirs(s, realUser())
	if len(dirs) == 0 || len(s.OwnerExes) == 0 {
		t.Fatalf("%s: owner rule without a program or a place: %+v", id, s)
	}
	img := filepath.Join(dirs[0], s.OwnerExes[0])
	if s.Signer == "" {
		return img, nil
	}
	return img, &provenance.Result{Signed: true, Valid: true, Signer: genuineSigner(s.Signer)}
}

// genuineSigner is a signer the rule want takes, as the system writes one:
// on macOS "Legal Name (TEAMID)" (a team rule's team, a name rule's exact
// name), elsewhere a name with the rule's part in it.
func genuineSigner(want string) string {
	w := strings.Split(want, "|")[0]
	switch {
	case strings.HasPrefix(w, "("):
		return "Maker Ltd " + w
	case strings.HasPrefix(w, "^"):
		return strings.TrimPrefix(w, "^") + "ZZZZZ99999)"
	}
	return "Maker " + w + " Ltd"
}

func TestForkStoresHaveAnOwnerRuleOnEverySystem(t *testing.T) {
	for _, f := range forks {
		s, installed, ok := baits.OwnerOf(f.id)
		if !ok || len(s.OwnerExes) == 0 || s.Host == nil || len(s.Host(realUser())) == 0 || (s.Signer == "" && !installed) {
			t.Errorf("%s: %+v (installed %v, ok %v)", f.id, s, installed, ok)
		}
		if s.Category != "Browsers" || s.Name != f.name {
			t.Errorf("%s: name %q, category %q", f.id, s.Name, s.Category)
		}
	}
	// Each way it's installed is the same browser's.
	if runtime.GOOS == "linux" {
		for _, id := range []string{"librewolf@flatpak", "zen@xdg", "floorp@flatpak-xdg"} {
			if s, _, ok := baits.OwnerOf(id); !ok || len(s.OwnerExes) == 0 {
				t.Errorf("%s: no owner rule", id)
			}
		}
		if s, _, ok := baits.OwnerOf("firefox-profile@flatpak-xdg"); !ok || s.ID != "firefox-profile" {
			t.Errorf("Firefox's newer flatpak folder isn't Firefox's: %+v", s)
		}
	}
}

func TestForkReadByItsOwnProgramIsLeftAlone(t *testing.T) {
	for i, f := range forks {
		t.Run(f.id, func(t *testing.T) {
			img, sig := ownProgram(t, f.id)
			if sig == nil {
				t.Skip("a build its maker doesn't sign: realfork_windows_test.go")
			}
			e, ops, _ := realEngine(t, true)
			pid := uint32(425100 + i)
			ops.images[pid] = img
			ops.sigs[img] = *sig
			e.HandleRealRead(forkRead(t, f.id, pid, img))
			if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
				t.Fatalf("%s reading its own data: suspended %v, alerts %d", img, ops.suspended, len(ops.alerts()))
			}
		})
	}
}

func TestForkReadByAnUnknownProgramIsFrozen(t *testing.T) {
	for i, f := range forks {
		t.Run(f.id, func(t *testing.T) {
			e, ops, _ := realEngine(t, true)
			pid := uint32(425200 + i)
			ops.images[pid] = downloaded()
			e.HandleRealRead(forkRead(t, f.id, pid, ops.images[pid]))
			if !ops.frozen(pid) {
				t.Fatalf("not frozen; calls: %v", ops.calls)
			}
			as := ops.alerts()
			if len(as) != 1 || !strings.Contains(as[0].Title, "your real "+f.name+" passwords and cookies") {
				t.Fatalf("alerts: %+v", as)
			}
		})
	}
}

// A program that has the browser's name, in the person's own folders
// (where anyone can put one): frozen, signed or not.
func TestForkNamedProgramInYourFoldersIsFrozen(t *testing.T) {
	for i, f := range forks {
		t.Run(f.id, func(t *testing.T) {
			own, _ := ownProgram(t, f.id)
			img := filepath.Join(realUser().Downloads, f.name, filepath.Base(own))
			e, ops, _ := realEngine(t, true)
			pid := uint32(425300 + i)
			ops.images[pid] = img
			e.HandleRealRead(forkRead(t, f.id, pid, img))
			if !ops.frozen(pid) {
				t.Fatalf("%s not frozen; calls: %v", img, ops.calls)
			}
		})
	}
}

// Firefox Developer Edition and Nightly share Firefox's profiles: their
// own program, signed by Mozilla, reading them is Firefox at work.
func TestFirefoxNightlyAndDeveloperEditionAreFirefox(t *testing.T) {
	spec, ok := baits.ByID("firefox-profile")
	if !ok {
		t.Skip("no Firefox profile bait on this system")
	}
	var want []string
	switch runtime.GOOS {
	case "windows":
		want = []string{`Firefox Developer Edition\firefox.exe`, `Firefox Nightly\firefox.exe`}
	case "darwin":
		want = []string{"Firefox Developer Edition.app/Contents/MacOS/firefox", "Firefox Nightly.app/Contents/MacOS/firefox"}
	default:
		want = []string{"firefox-devedition/firefox", "firefox-nightly/firefox", "firefox-beta/firefox"}
	}
	for i, w := range want {
		var img string
		for _, d := range baits.OwnerDirs(spec, realUser()) {
			if c := filepath.Join(d, filepath.Base(w)); strings.HasSuffix(c, filepath.FromSlash(w)) {
				img = c
				break
			}
		}
		if img == "" {
			t.Errorf("%s isn't where Firefox installs: %v", w, baits.OwnerDirs(spec, realUser()))
			continue
		}
		e, ops, _ := realEngine(t, true)
		pid := uint32(425400 + i)
		ops.images[pid] = img
		ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: genuineSigner(spec.Signer)}
		oa, _ := firefoxWalletRead(t, pid, img)
		e.HandleRealRead(oa)
		if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
			t.Errorf("%s reading Firefox's profile: suspended %v, alerts %d", img, ops.suspended, len(ops.alerts()))
		}
	}
}

// The rule for a build its maker doesn't sign never rests on a name: a
// signed or broken signature, another folder or another name is no owner.
func TestUnsignedOwnerNeedsItsFolderAndName(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "LibreWolf")
	ref := classify.Bait{OwnerExes: []string{"librewolf.exe", "librewolf"}, OwnerDirs: []string{dir}, OwnerInstalled: true}
	cls := &classify.Classifier{}
	for _, c := range []struct {
		image string
		sig   provenance.Result
	}{
		{filepath.Join(dir, "librewolf.exe"), provenance.Result{Signed: true, Error: "bad signature"}},
		{filepath.Join(dir, "librewolf.exe"), provenance.Result{Signed: true, Valid: true, Signer: "Someone"}},
		{filepath.Join(filepath.Dir(dir), "Other", "librewolf.exe"), provenance.Result{}},
		{filepath.Join(dir, "updater.exe"), provenance.Result{}},
		{filepath.Join(realUser().Downloads, "LibreWolf", "librewolf.exe"), provenance.Result{}},
	} {
		if why := unsignedOwner(cls, c.sig, c.image, 1, ref); why != "" {
			t.Errorf("%s (%+v): %q", c.image, c.sig, why)
		}
	}
	ref.OwnerDirs = nil
	if why := unsignedOwner(cls, provenance.Result{}, filepath.Join(dir, "librewolf.exe"), 1, ref); why != "" {
		t.Errorf("no install folder known: %q", why)
	}
}

// A fork installed as a system-wide flatpak, reading its own flatpak
// profile: its program sits in the flatpak's read-only image and is named
// by the flatpak's ID (provenance's "<id> (flatpak)"). Left alone, in both
// of the flatpak's folders: the owner rule's signer is in that name, and a
// folder only root writes to is where it's installed.
func TestForkFlatpakReadByItsOwnProgramIsLeftAlone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("flatpaks are Linux's")
	}
	apps := map[string]string{"librewolf": "io.gitlab.librewolf-community", "waterfox": "net.waterfox.waterfox", "zen": "app.zen_browser.zen", "floorp": "one.ablaze.floorp"}
	n := 0
	for _, f := range forks {
		app := apps[f.id]
		for _, store := range []string{f.id + "@flatpak", f.id + "@flatpak-xdg"} {
			t.Run(store, func(t *testing.T) {
				s, _, _ := baits.OwnerOf(f.id)
				// (the file as ABA names it: the per-version folder the flatpak
				// mounts, never the current/active links)
				img := filepath.Join("/var/lib/flatpak/app", app, "x86_64/stable/5f0c3e9a2b7d", "files/lib", f.id, s.OwnerExes[0])
				e, ops, _ := realEngine(t, true)
				pid := uint32(425500 + n)
				n++
				installed(t, img) // (root's, in Docker: as a system-wide flatpak's files are)
				ops.images[pid] = img
				ops.sigs[img] = provenance.Result{Signed: true, Valid: true, Signer: app + " (flatpak)"}
				e.HandleRealRead(forkRead(t, store, pid, img))
				if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
					t.Fatalf("%s reading its own data: suspended %v, alerts %d", img, ops.suspended, len(ops.alerts()))
				}
			})
		}
	}
}
