package baits

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// tempPerson is a person whose folders are all in a temporary folder.
func tempPerson(t *testing.T) config.UserInfo {
	t.Helper()
	home := t.TempDir()
	u := config.UserInfo{Profile: home, RoamingAppData: filepath.Join(home, "roam"), LocalAppData: filepath.Join(home, "local"),
		Documents: filepath.Join(home, "Documents"), Desktop: filepath.Join(home, "Desktop"), Embedded: map[string]string{}}
	for _, d := range []string{u.RoamingAppData, u.LocalAppData, u.Documents, u.Desktop} {
		os.MkdirAll(d, 0o755)
	}
	return u
}

func available(plan []Availability, id string) (bool, string) {
	for _, a := range plan {
		if a.Spec.ID == id {
			return a.Available, a.Reason
		}
	}
	return false, "not in the catalog"
}

var discordSiblings = []string{"discord-ptb", "discord-canary"}

// onThisMachine reports whether one of bait id's markers outside the
// test's own folders exists on the machine the test runs on (a real
// /Applications/Discord.app): what Plan says of it then isn't the test's.
func onThisMachine(u config.UserInfo, id string) bool {
	s, ok := ByID(id)
	if !ok || s.Markers == nil {
		return false
	}
	for _, m := range s.Markers(u) {
		if !strings.HasPrefix(m, u.Profile) && firstExisting([]string{m}) != "" {
			return true
		}
	}
	return false
}

// The people a Discord token grabber is after have Discord. The Discord
// decoy only goes where Discord isn't, so they used to have no Discord bait
// at all: now each Discord app they don't have (the test builds) gets a
// decoy of its own, on the grabbers' walk right after the real one, and
// each steps aside only for its own app.
func TestDiscordSiblingDecoys(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	real := Genuine
	defer func() { Genuine = real }()
	Genuine = func(path, signer string) bool { return strings.Contains(strings.ToLower(signer), "discord") }
	for _, goos := range []string{"windows", "darwin", "linux"} {
		usePlaces(inUseFile, goos)
		u := tempPerson(t)
		stable, ok := ByID("discord")
		if !ok {
			t.Fatalf("%s: no discord bait", goos)
		}
		for _, m := range stable.Markers(u) {
			if l := strings.ToLower(m); strings.Contains(l, "ptb") || strings.Contains(l, "canary") {
				t.Errorf("%s: the Discord decoy steps aside for another Discord app (%s): a Discord user then has no bait", goos, m)
			}
		}
		for _, id := range discordSiblings {
			s, ok := ByID(id)
			if !ok {
				t.Errorf("%s: no %s decoy", goos, id)
				continue
			}
			if s.Kind != KindDecoy || !s.Default || s.Since != 9 || s.Category != "Apps" || s.Signer == "" || len(s.OwnerExes) == 0 {
				t.Errorf("%s %s: a default decoy of the Apps, since 9, with its signer and programs: %+v", goos, id, s)
			}
			want := strings.ReplaceAll(id, "-", "")
			if filepath.Base(s.Root(u)) != want {
				t.Errorf("%s %s: root %s, want the %s folder", goos, id, s.Root(u), want)
			}
			for _, m := range s.Markers(u) {
				if !strings.Contains(strings.ToLower(strings.ReplaceAll(m, " ", "")), strings.TrimPrefix(id, "discord-")) {
					t.Errorf("%s %s: marker %s isn't that app's", goos, id, m)
				}
			}
			var token, key bool
			for _, f := range s.Files(u) {
				token = token || f.Audit && strings.HasSuffix(f.Path, ".ldb")
				key = key || f.Audit && filepath.Base(f.Path) == "Local State"
			}
			if !token || !key {
				t.Errorf("%s %s: no watched token store and key", goos, id)
			}
		}
		// Nothing of Discord's: all three.
		plan := Plan(u, nil)
		for _, id := range append([]string{"discord"}, discordSiblings...) {
			if ok, why := available(plan, id); !ok && !onThisMachine(u, id) {
				t.Errorf("%s: %s not planted with no Discord at all: %s", goos, id, why)
			}
		}
		// A Discord user (its data folder there): the test builds' decoys.
		os.MkdirAll(stable.Root(u), 0o755)
		plan = Plan(u, nil)
		if ok, _ := available(plan, "discord"); ok {
			t.Errorf("%s: the Discord decoy planted over real Discord's data", goos)
		}
		for _, id := range discordSiblings {
			if ok, why := available(plan, id); !ok && !onThisMachine(u, id) {
				t.Errorf("%s: a Discord user gets no %s decoy: %s", goos, id, why)
			}
		}
		if goos == "linux" {
			continue // (the apps install where only root writes: /usr, /opt)
		}
		// PTB installed: only its own decoy steps aside.
		os.RemoveAll(stable.Root(u))
		ptb, _ := ByID("discord-ptb")
		var mk string
		for _, m := range ptb.Markers(u) {
			// (Not a pattern such as its installer's app-*/ folder: a
			// folder named "*" can't be made on Windows.)
			if (strings.HasPrefix(m, u.Profile) || strings.HasPrefix(m, u.LocalAppData)) && !strings.ContainsAny(m, "*?[") {
				mk = m
			}
		}
		if mk == "" {
			t.Fatalf("%s: no marker of PTB in the person's folders: %v", goos, ptb.Markers(u))
		}
		os.MkdirAll(filepath.Dir(mk), 0o755)
		os.WriteFile(mk, []byte("app"), 0o644)
		plan = Plan(u, nil)
		for id, want := range map[string]bool{"discord": true, "discord-ptb": false, "discord-canary": true} {
			if ok, why := available(plan, id); ok != want && !onThisMachine(u, id) {
				t.Errorf("%s with Discord PTB installed: %s available %v, want %v (%s)", goos, id, ok, want, why)
			}
		}
		if m, genuine := Installed(ptb, u); m != mk || !genuine {
			t.Errorf("%s: PTB's program not seen as PTB: %q %v", goos, m, genuine)
		}
		if m, _ := Installed(stable, u); m != "" && !onThisMachine(u, "discord") {
			t.Errorf("%s: PTB taken for stable Discord (%s): the stable decoy would retire too", goos, m)
		}
	}
}

// A Discord sibling is a chat login to the reader kinds and a session to
// the flight recorder, like the Discord decoy.
func TestDiscordSiblingsAreSessions(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	usePlaces(inUseFile, "windows")
	for _, id := range discordSiblings {
		s, _ := ByID(id)
		if k := storeKind(s); k != StoreSession {
			t.Errorf("%s: store kind %s", id, k)
		}
	}
}

// discordToken is the shape token grabbers search browsers' site storage
// for (a user ID in base64, a dot, six characters, a dot, the rest).
var discordToken = regexp.MustCompile(`[\w-]{24,26}\.[\w-]{6}\.[\w-]{25,110}`)

// Every fake Chromium browser and fake profile carries a Discord login in
// its site storage, where grabbers look for Discord on the web; never in the
// real stores the recorder watches.
func TestBrowserBaitsHoldADiscordLogin(t *testing.T) {
	g := &Gen{First: "Jordan", Last: "Marsh", User: "jmarsh91", Year: 1991, Beacon: map[string]map[string]string{}}
	b := genDiscordWebLog(g)
	if !discordToken.Match(b) || !strings.Contains(string(b), "_https://discord.com\x00\x01token") {
		t.Fatalf("no token a grabber would take:\n%q", b)
	}
	if strings.Contains(string(b), "dQw4") {
		t.Fatal("the web token is plain: only the desktop app seals it")
	}
	defer usePlaces(inUseFile, runtime.GOOS)
	for _, goos := range []string{"windows", "darwin", "linux"} {
		usePlaces(inUseFile, goos)
		u := tempPerson(t)
		n := 0
		for _, s := range Catalog {
			if s.Category != "Browsers" || strings.Contains(strings.ToLower(s.Name), "firefox") {
				continue
			}
			found := false
			for _, f := range s.Files(u) {
				if f.Audit && strings.Contains(filepath.ToSlash(f.Path), "/Local Storage/leveldb/") && strings.HasSuffix(f.Path, ".log") {
					found = true
					got := f.Gen(g)
					if !discordToken.Match(got) {
						t.Errorf("%s %s: %s holds no token", goos, s.ID, f.Path)
					}
				}
			}
			if !found {
				t.Errorf("%s %s: no Discord login in its site storage", goos, s.ID)
			}
			n++
		}
		if n < 4 {
			t.Errorf("%s: only %d Chromium browser baits", goos, n)
		}
		for _, st := range RealStores(u, nil) {
			for _, f := range st.Files {
				if strings.Contains(f, "Local Storage") && st.Kind == StoreBrowser {
					t.Errorf("%s: real store %s watches its site storage (%s)", goos, st.ID, f)
				}
			}
		}
	}
}

func TestListsBefore(t *testing.T) {
	rival := chromiumProfile
	for _, c := range []struct {
		listed []string
		want   bool
	}{
		{[]string{"Crashpad", "Backup Default", "Default", "Profile 1"}, true},
		{[]string{"Default", "Backup Default"}, false},
		{[]string{"Backup Default", "Profile 3", "Default"}, true},
		{[]string{"Profile 3", "Backup Default", "Default"}, false},
		{[]string{"Backup Default", "Crashpad"}, false}, // nothing real to come before
		{[]string{"Default"}, false},
	} {
		if got := listsBefore(c.listed, "Backup Default", rival); got != c.want {
			t.Errorf("%v: %v, want %v", c.listed, got, c.want)
		}
	}
}

// chromeData makes a Chrome data folder for u on this system: its program
// (a host), its Local State with the profiles in it, and those folders.
func chromeData(t *testing.T, u config.UserInfo, profiles ...string) Spec {
	t.Helper()
	s, ok := ByID("chrome-first")
	if !ok {
		t.Fatal("no chrome-first bait")
	}
	ud := s.Inside(u)
	os.MkdirAll(ud, 0o755)
	cache := []string{}
	for _, p := range profiles {
		os.MkdirAll(filepath.Join(ud, p), 0o755)
		os.WriteFile(filepath.Join(ud, p, "Login Data"), []byte("x"), 0o644)
		cache = append(cache, `"`+p+`":{}`)
	}
	for _, d := range []string{"Crashpad", "ShaderCache", "GrShaderCache"} {
		os.MkdirAll(filepath.Join(ud, d), 0o755)
	}
	os.WriteFile(filepath.Join(ud, "Local State"), []byte(`{"profile":{"info_cache":{`+strings.Join(cache, ",")+`},"profiles_created":2}}`), 0o644)
	return s
}

// madeOrder skips the test where dir's file system lists folders in the
// order they were made (Btrfs, and Docker's overlay on it): there no name
// lists first, and TestFirstInLineFallsBack covers what happens.
func madeOrder(t *testing.T, dir string) {
	t.Helper()
	tmp, err := os.MkdirTemp(dir, ".order")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(tmp)
	made := []string{"m", "c", "x", "a", "q", "f", "z", "b"}
	for _, n := range made {
		os.Mkdir(filepath.Join(tmp, n), 0o755)
	}
	d, _ := os.Open(tmp)
	listed, _ := d.Readdirnames(-1)
	d.Close()
	if slices.Equal(listed, made) {
		t.Skip("this file system lists folders in the order they were made: no name can list first")
	}
}

// A first-in-line fake profile lists before every real one, as this
// machine's file system lists the folder (APFS on a Mac: by a hash of the
// name; NTFS: by name; ext4: by a hash): a stealer walking the folder opens
// it before the real profiles.
func TestFirstInLineProfileListsFirst(t *testing.T) {
	u := tempPerson(t)
	s := chromeData(t, u, "Default", "Profile 1", "Profile 2")
	madeOrder(t, s.Inside(u))
	if len(s.FirstNames) < 4 || s.Since != 9 || !s.Default {
		t.Fatalf("chrome-first: %d names, since %d", len(s.FirstNames), s.Since)
	}
	for _, n := range s.FirstNames {
		if n == "Default" || strings.HasPrefix(n, "Profile ") || strings.ToUpper(n) >= "DEFAULT" {
			t.Errorf("%q: a name a Chromium browser makes, or after Default by name (NTFS order)", n)
		}
	}
	name := FreeProfile(s, u)
	if !slices.Contains(s.FirstNames, name) {
		t.Fatalf("FreeProfile = %q, not one of the pool", name)
	}
	u.Embedded["chrome-first"] = name
	if _, err := os.Stat(filepath.Join(s.Inside(u), name)); err == nil {
		t.Fatalf("the probe left %s behind", name)
	}
	os.MkdirAll(filepath.Join(s.Inside(u), name), 0o755)
	if !FirstInLine(s, u) {
		d, _ := os.Open(s.Inside(u))
		listed, _ := d.Readdirnames(-1)
		d.Close()
		t.Fatalf("%q doesn't list first here: %v", name, listed)
	}
	// The browser's own list never has it.
	if Adopted(s, u) || Crowded(s, u) {
		t.Fatal("a first-in-line profile taken for one of the browser's")
	}
}

// Where no name lists first (a file system that lists folders in the order
// they were made, Btrfs), the fake profile is still planted, under a name
// of the pool, and FirstInLine says it isn't first.
func TestFirstInLineFallsBack(t *testing.T) {
	u := tempPerson(t)
	s := chromeData(t, u, "Default")
	probe := probeFirst
	defer func() { probeFirst = probe }()
	probeFirst = func(_ config.UserInfo, dir, name string) ([]string, error) {
		d, _ := os.Open(dir)
		defer d.Close()
		listed, _ := d.Readdirnames(-1)
		slices.Sort(listed)
		return append(listed, name), nil // made last, listed last
	}
	name := FreeProfile(s, u)
	if want := inOrder(u, s.ID, s.FirstNames)[0]; name != want {
		t.Fatalf("FreeProfile = %q, want the install's first name %q", name, want)
	}
	// A name the browser uses, or another fake profile's, is never picked.
	ls := `{"profile":{"info_cache":{"Default":{},"` + name + `":{}}}}`
	os.WriteFile(filepath.Join(s.Inside(u), "Local State"), []byte(ls), 0o644)
	if again := FreeProfile(s, u); again == name {
		t.Fatalf("picked %q, which the browser lists as its own", again)
	}
}

// Firefox's profile folders have random names: the fake one gets one that
// lists before the real profiles, when one of a few does.
func TestFirefoxFakeProfileListsFirst(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	usePlaces(inUseFile, runtime.GOOS)
	s, ok := ByID("firefox-profile")
	if !ok {
		t.Skip("no Firefox profile bait on " + runtime.GOOS)
	}
	u := tempPerson(t)
	root := s.Inside(u)
	pdir := filepath.Join(root, s.ProfileDir)
	os.MkdirAll(filepath.Join(pdir, "k2v8m3qx.default-release"), 0o755)
	madeOrder(t, pdir)
	rel := "k2v8m3qx.default-release"
	if s.ProfileDir != "" {
		rel = filepath.ToSlash(filepath.Join(s.ProfileDir, rel))
	}
	os.WriteFile(filepath.Join(root, "profiles.ini"), []byte("[Profile0]\nName=default-release\nIsRelative=1\nPath="+rel+"\n"), 0o644)
	// (Eight random names a pick: about 1 pick in 256 has none that lists
	// first and falls back to one that doesn't, as it should. A few picks.)
	for try := 1; ; try++ {
		name := FreeProfile(s, u)
		if !strings.HasSuffix(name, ".default-release-1") {
			t.Fatalf("FreeProfile = %q", name)
		}
		u.Embedded[s.ID] = name
		os.MkdirAll(filepath.Join(pdir, name), 0o755)
		if FirstInLine(s, u) {
			return
		}
		if try == 4 {
			t.Fatalf("%q doesn't list before the real profile", name)
		}
		os.Remove(filepath.Join(pdir, name))
	}
}
