package baits

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// A profile profiles.ini keeps outside the browser's folder (IsRelative=0,
// the profile manager's "choose folder") is guarded where it is, wallet
// add-ons and all; relative ones, broken lines and paths inside the folder
// add nothing.
func TestProfilesKeptElsewhere(t *testing.T) {
	forgetFound(t)
	root := t.TempDir()
	away := filepath.Join(t.TempDir(), "My Firefox Profile")
	if err := os.MkdirAll(away, 0o700); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(root, "Profiles", "inside.default")
	ini := "\ufeff[General]\nStartWithLastProfile=1\n\n" +
		"[Profile0]\nName=default-release\nIsRelative=1\nPath=Profiles/abcd1234.default-release\n\n" +
		"[Profile1]\nName=away\nIsRelative=0\nPath=" + away + "\n\n" +
		"[Profile2]\nName=inside\nIsRelative=0\nPath=" + inside + "\n\n" +
		"[Profile3]\nName=broken\nIsRelative=0\nPath=not/absolute\n\n" +
		"[Install4F96D1932A9F858E]\nDefault=" + away + "\nLocked=1\n"
	if err := os.WriteFile(filepath.Join(root, "profiles.ini"), []byte(strings.ReplaceAll(ini, "\n", "\r\n")), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := profilesElsewhere(root); len(got) != 1 || got[0] != filepath.Clean(away) {
		t.Fatalf("profiles elsewhere: %v", got)
	}
	if err := os.WriteFile(filepath.Join(away, "prefs.js"), []byte(prefsLine(map[string]string{"webextension@metamask.io": mmUUID})+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := []string{"Profiles/*/logins.json", "Profiles/*/key4.db", "Profiles/*/cookies.sqlite"}
	stores := firefoxFamily([]Store{{ID: "firefox-profile", Name: "your Firefox", Kind: StoreBrowser, Root: root, Files: secrets}})
	if len(stores) != 2 {
		t.Fatalf("%d stores: %+v", len(stores), stores)
	}
	st := stores[1]
	if st.ID != "firefox-profile" || st.Name != "your Firefox" || st.Root != filepath.Clean(away) {
		t.Fatalf("%+v", st)
	}
	wallet := filepath.Join(away, "storage", "default", "moz-extension+++"+mmUUID, "idb", "x.sqlite")
	for _, f := range []string{filepath.Join(away, "logins.json"), filepath.Join(away, "key4.db"), wallet} {
		if !st.Matches(f) {
			t.Errorf("%s isn't guarded (%v)", f, st.Files)
		}
	}
	if BrowserWalletName(wallet) != "MetaMask" {
		t.Errorf("named %q", BrowserWalletName(wallet))
	}
	if st.Matches(filepath.Join(away, "places.sqlite")) {
		t.Error("history isn't a secret")
	}
	// A new profile kept elsewhere changes the stamp.
	before := FirefoxPrefsStamp(stores[:1])
	time.Sleep(20 * time.Millisecond)
	if err := os.WriteFile(filepath.Join(root, "profiles.ini"), []byte(ini+"\n[Profile5]\nIsRelative=0\nPath="+t.TempDir()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if FirefoxPrefsStamp(stores[:1]) == before {
		t.Error("the stamp didn't change with profiles.ini")
	}

	// No profiles.ini, an empty one, one that's too big to be one: nothing.
	for _, b := range [][]byte{nil, {}, []byte(strings.Repeat("x", profilesIniMax+1))} {
		r := t.TempDir()
		if b != nil {
			if err := os.WriteFile(filepath.Join(r, "profiles.ini"), b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := profilesElsewhere(r); len(got) != 0 {
			t.Errorf("%d bytes: %v", len(b), got)
		}
	}
}

// A store's owner rule is never a name alone.
func TestStoreOwnerRule(t *testing.T) {
	for _, c := range []struct {
		lines [][2]string
		ok    bool
	}{
		{nil, true}, // no owner rule
		{[][2]string{{"owner", "zen.exe"}, {"host", "{program-files}/Zen Browser/zen.exe"}, {"signer", "Someone"}}, true},
		{[][2]string{{"owner", "librewolf.exe"}, {"host", "{program-files}/LibreWolf/librewolf.exe"}, {"installed", "yes"}}, true},
		{[][2]string{{"owner", "zen.exe"}}, false},
		{[][2]string{{"owner", "zen.exe"}, {"host", "{program-files}/Zen Browser/zen.exe"}}, false},
		{[][2]string{{"owner", "zen.exe"}, {"signer", "Someone"}}, false},
		{[][2]string{{"host", "{program-files}/Zen Browser/zen.exe"}, {"signer", "Someone"}}, false},
		{[][2]string{{"owner", "zen.exe"}, {"host", "C:/Zen/zen.exe"}, {"signer", "Someone"}}, false},
	} {
		var o storeOwner
		err := error(nil)
		for _, l := range c.lines {
			if err = o.set(l[0], l[1]); err != nil {
				break
			}
		}
		if err == nil {
			err = o.check()
		}
		if (err == nil) != c.ok {
			t.Errorf("%v: %v", c.lines, err)
		}
	}
	var o storeOwner
	if o.set("installed", "no") == nil || o.set("colour", "red") == nil {
		t.Error("unknown lines taken")
	}
}

// LibreWolf, Waterfox, Zen and Floorp are real stores on every system, and
// their wallet add-ons are guarded like Firefox's.
func TestForkStoresGuardTheirWallets(t *testing.T) {
	forgetFound(t)
	home := t.TempDir()
	u := config.UserInfo{Profile: home, LocalAppData: filepath.Join(home, "local"), RoamingAppData: filepath.Join(home, "roaming")}
	if runtime.GOOS == "darwin" {
		u.LocalAppData = filepath.Join(home, "Library", "Application Support")
		u.RoamingAppData = u.LocalAppData
	}
	for _, id := range []string{"librewolf", "waterfox", "zen", "floorp"} {
		find := func() Store {
			for _, s := range RealStores(u, nil) {
				if s.ID == id {
					return s
				}
			}
			t.Fatalf("no store %s", id)
			return Store{}
		}
		st := find()
		prof := filepath.Join(st.Root, filepath.FromSlash(strings.Replace(filepath.ToSlash(filepath.Dir(st.Files[0])), "*", "p9.default-default", 1)))
		if err := os.MkdirAll(prof, 0o700); err != nil {
			t.Fatal(err)
		}
		if !st.Matches(filepath.Join(prof, "key4.db")) {
			t.Fatalf("%s: key4.db isn't guarded (%v)", id, st.Files)
		}
		if err := os.WriteFile(filepath.Join(prof, "prefs.js"), []byte(prefsLine(map[string]string{"webextension@metamask.io": mmUUID})+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		st = find()
		f := filepath.Join(prof, "storage", "default", "moz-extension+++"+mmUUID, "idb", "x.sqlite")
		if !st.Matches(f) || BrowserWalletName(f) != "MetaMask" {
			t.Errorf("%s: MetaMask's data isn't guarded (%v)", id, st.Files)
		}
	}
}

// The flatpak's newer Firefox folder is one real store (the
// firefox-flatpak-xdg-profile bait's), never watched twice.
func TestFlatpakFirefoxXDGIsOneStore(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("a Linux folder")
	}
	home := t.TempDir()
	u := config.UserInfo{Profile: home, LocalAppData: filepath.Join(home, "local"), RoamingAppData: filepath.Join(home, "roaming")}
	root := filepath.Join(home, ".var", "app", "org.mozilla.firefox", "config", "mozilla", "firefox")
	n := 0
	for _, s := range RealStores(u, nil) {
		if s.Root == root {
			n++
			if AppID(s.ID) != "firefox-flatpak-xdg-profile" {
				t.Errorf("owned by %s", s.ID)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d stores for %s", n, root)
	}
}
