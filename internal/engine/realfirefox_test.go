package engine

// A wallet add-on in Firefox is guarded like one in Chrome: named as the
// wallet ("your real MetaMask wallet (in Firefox)"), Firefox itself never
// caught reading it, anything nobody vouches for frozen. Firefox keeps the
// add-on's data under a folder named anew for every install, found through
// the profile's prefs.js (baits: firefoxwallets.go).

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

const testMMUUID = "5a9e1f2c-3b4d-4e5f-8a9b-0c1d2e3f4a5b"

// firefoxWallet makes a person whose real Firefox has MetaMask installed,
// and returns Firefox's real store (worked out the way the service does)
// and a file of MetaMask's data in it.
func firefoxWallet(t *testing.T) (baits.Store, string) {
	t.Helper()
	return firefoxWalletIn(t, "firefox-profile")
}

// firefoxWalletIn is firefoxWallet for the Firefox whose real store is id
// (the flatpak's on Linux: firefox-flatpak-profile).
func firefoxWalletIn(t *testing.T, id string) (baits.Store, string) {
	t.Helper()
	home := t.TempDir()
	u := config.UserInfo{Profile: home, Desktop: filepath.Join(home, "Desktop"), Documents: filepath.Join(home, "Documents"),
		Downloads: filepath.Join(home, "Downloads"), LocalAppData: filepath.Join(home, "local"), RoamingAppData: filepath.Join(home, "roaming")}
	if runtime.GOOS == "darwin" {
		u.LocalAppData = filepath.Join(home, "Library", "Application Support")
		u.RoamingAppData = u.LocalAppData
	}
	find := func() (baits.Store, bool) {
		for _, st := range baits.RealStores(u, nil) {
			if st.ID == id {
				return st, true
			}
		}
		return baits.Store{}, false
	}
	st, ok := find()
	if !ok {
		t.Skip("no real Firefox store on this system")
	}
	// The profile folder: the store's own pattern for its profiles.
	var profPat string
	for _, f := range st.Files {
		if i := strings.LastIndex(f, "/"); i > 0 && strings.Contains(f[:i], "*") {
			profPat = f[:i]
			break
		}
	}
	if profPat == "" {
		t.Fatalf("no profile pattern in %v", st.Files)
	}
	prof := filepath.Join(st.Root, filepath.FromSlash(strings.Replace(profPat, "*", "q1w2e3r4.default-release", 1)))
	if err := os.MkdirAll(prof, 0o700); err != nil {
		t.Fatal(err)
	}
	prefs := `user_pref("extensions.webextensions.uuids", "{\"webextension@metamask.io\":\"` + testMMUUID + `\"}");` + "\n"
	if err := os.WriteFile(filepath.Join(prof, "prefs.js"), []byte(prefs), 0o600); err != nil {
		t.Fatal(err)
	}
	st, _ = find()
	f := filepath.Join(prof, "storage", "default", "moz-extension+++"+testMMUUID+"^userContextId=4294967295", "idb", "3647222921wleabcEoxlt-eengsairo.sqlite")
	if !st.Matches(f) {
		t.Fatalf("MetaMask's data isn't one of Firefox's guarded files: %s (%v)", f, st.Files)
	}
	return st, f
}

func firefoxWalletRead(t *testing.T, pid uint32, image string) (*detect.Access, baits.Store) {
	st, f := firefoxWallet(t)
	r, _ := RealStoreOf(st, f)
	return &detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: image, Path: f, Real: &r}, st
}

func TestFirefoxWalletIsNamedAsTheWallet(t *testing.T) {
	st, f := firefoxWallet(t)
	r, first := RealStoreOf(st, f)
	if r.Kind != baits.StoreWallet || r.Name != "your MetaMask wallet" || r.In != "Firefox" || r.ID != st.ID || first == st.ID {
		t.Fatalf("%+v (first %q)", r, first)
	}
	if got := realWhat(realApp(r.Name), r.Kind, r.In); got != "your real MetaMask wallet (in Firefox)" {
		t.Errorf("%q", got)
	}
	// Firefox's own passwords stay Firefox's.
	if r, _ := RealStoreOf(st, filepath.Join(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(filepath.Dir(f))))), "key4.db")); r.Kind != baits.StoreBrowser || r.In != "" {
		t.Errorf("key4.db: %+v", r)
	}
}

// A program nobody vouches for, reading MetaMask's data in Firefox: frozen,
// and told as the wallet, never as a bait.
func TestFirefoxWalletReadByAnUnknownProgramIsFrozen(t *testing.T) {
	e, ops, _ := realEngine(t, true)
	const pid = 424301
	ops.images[pid] = downloaded()
	oa, _ := firefoxWalletRead(t, pid, ops.images[pid])
	e.HandleRealRead(oa)
	if !ops.frozen(pid) {
		t.Fatalf("not frozen; calls: %v", ops.calls)
	}
	as := ops.alerts()
	if len(as) != 1 {
		t.Fatalf("%d alerts", len(as))
	}
	a := as[0]
	if !strings.Contains(a.Title, "your real MetaMask wallet (in Firefox)") || strings.Contains(strings.ToLower(a.Title+a.Summary), "bait") {
		t.Errorf("title %q, summary %q", a.Title, a.Summary)
	}
}

// Firefox reading its own add-on's data (its own program, where it
// installs, signed by Mozilla): never judged, never frozen for a moment.
func TestFirefoxWalletReadByFirefoxIsLeftAlone(t *testing.T) {
	e, ops, cfg := realEngine(t, true)
	spec, ok := baits.ByID("firefox-profile")
	if !ok {
		t.Skip("no Firefox profile bait on this system")
	}
	dirs := baits.OwnerDirs(spec, cfg.User)
	if len(dirs) == 0 || len(spec.OwnerExes) == 0 {
		t.Skip("no install folder known for Firefox here")
	}
	img := filepath.Join(dirs[0], spec.OwnerExes[0])
	const pid = 424302
	ops.images[pid] = img
	ops.sigs[img] = provenance.Result{Valid: true, Signer: spec.Signer}
	if runtime.GOOS == "darwin" {
		// (As macOS names a Developer ID: its team is what the bait asks
		// for, candidate 4's maker check. combine-e.)
		ops.sigs[img] = provenance.Result{Valid: true, Signer: "Mozilla Corporation " + spec.Signer}
	}
	oa, _ := firefoxWalletRead(t, pid, img)
	e.HandleRealRead(oa)
	if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
		t.Fatalf("Firefox reading its own add-on's data: suspended %v, alerts %d", ops.suspended, len(ops.alerts()))
	}
}

// The flatpak's Firefox reading its own add-on's data (Linux): its program
// by the name it has on this system (procinfo.HereName: under the root-only
// /var/lib/flatpak, never the /app/... it sees inside its sandbox), signed
// as the flatpak org.mozilla.firefox: never judged, never frozen.
func TestFirefoxWalletReadByFlatpakFirefoxIsLeftAlone(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("flatpak is Linux's")
	}
	e, ops, cfg := realEngine(t, true)
	for _, id := range []string{"firefox-flatpak-profile", "firefox-flatpak-xdg-profile"} {
		spec, ok := baits.ByID(id)
		if !ok {
			t.Fatalf("no %s in the bait places", id)
		}
		if dirs := baits.OwnerDirs(spec, cfg.User); len(dirs) == 0 || len(spec.OwnerExes) == 0 {
			t.Fatalf("%s: no install folder known", id)
		}
		// (ABA names the running file by the per-version folder the
		// flatpak mounts: /var/lib/flatpak/app/<id>/x86_64/stable/<commit>/…,
		// never the current/active links.)
		img := filepath.Join("/var/lib/flatpak/app/org.mozilla.firefox/x86_64/stable/5f0c3e9a2b7d/files/lib/firefox", spec.OwnerExes[0])
		installed(t, img) // (root's, in Docker: as a system-wide flatpak's files are)
		pid := uint32(424310 + len(id))
		ops.images[pid] = img
		ops.sigs[img] = provenance.Result{Valid: true, Signer: spec.Signer}
		st, f := firefoxWalletIn(t, id)
		r, _ := RealStoreOf(st, f)
		if r.Kind != baits.StoreWallet || r.Name != "your MetaMask wallet" {
			t.Fatalf("%s: the wallet isn't named: %+v", id, r)
		}
		e.HandleRealRead(&detect.Access{Time: time.Now(), Op: detect.OpRead, PID: pid, Image: img, Path: f, Real: &r})
		if len(ops.suspended) != 0 || len(ops.alerts()) != 0 {
			t.Fatalf("%s: Firefox reading its own add-on's data: suspended %v, alerts %d", id, ops.suspended, len(ops.alerts()))
		}
	}
	// The same flatpak wallet read by a program nobody vouches for: frozen.
	st, f := firefoxWalletIn(t, "firefox-flatpak-profile")
	r, _ := RealStoreOf(st, f)
	const stranger = 424399
	ops.images[stranger] = downloaded()
	e.HandleRealRead(&detect.Access{Time: time.Now(), Op: detect.OpRead, PID: stranger, Image: ops.images[stranger], Path: f, Real: &r})
	if !ops.frozen(stranger) {
		t.Fatalf("a stranger reading the flatpak Firefox's wallet: not frozen; calls: %v", ops.calls)
	}
}
