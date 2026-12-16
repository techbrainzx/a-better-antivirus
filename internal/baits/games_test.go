package baits

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// gameBaits are the game and streaming baits, by system: every one there,
// and none where it was left out on purpose (see bait-places.txt).
var gameBaits = map[string][]string{
	"windows": {"opera-gx", "steam", "roblox", "minecraft", "lunar", "obs", "riot", "epic"},
	"darwin":  {"opera-gx", "steam", "minecraft", "lunar", "obs", "epic"},
	"linux":   {"minecraft", "obs"},
}

var notThere = map[string][]string{
	"darwin": {"roblox", "riot"},
	"linux":  {"steam", "lunar", "roblox", "riot", "epic", "opera-gx"},
}

func TestGameBaitsInEveryCatalog(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	for goos, ids := range gameBaits {
		usePlaces(inUseFile, goos)
		for _, id := range ids {
			s, ok := ByID(id)
			if !ok {
				t.Errorf("%s: no %s bait", goos, id)
				continue
			}
			if s.Kind != KindDecoy || s.Root == nil || len(s.OwnerExes) == 0 || s.Signer == "" || s.Since != 8 || !s.Default {
				t.Errorf("%s %s: a decoy, with its data folder, owners, signer, since 8 and chosen by default: %+v", goos, id, s)
			}
			if s.Category != "Apps" && s.Category != "Browsers" {
				t.Errorf("%s %s: category %s", goos, id, s.Category)
			}
		}
		for _, id := range notThere[goos] {
			if _, ok := ByID(id); ok {
				t.Errorf("%s: %s was left out on purpose", goos, id)
			}
		}
	}
}

// What a game bait's file holds is the shape the real app writes, the one
// stealers check before they take it.
func TestGameBaitContents(t *testing.T) {
	g := &Gen{First: "Jordan", Last: "Marsh", Email: "jordan.marsh1991@proton.me", User: "jmarsh91", Year: 1991, Beacon: map[string]map[string]string{}}
	isJSON := func(what string, b []byte) map[string]any {
		t.Helper()
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%s isn't JSON: %v\n%s", what, err, b)
		}
		return m
	}
	// Steam: the same account in every file, the one the password list has.
	users, cfg, local := string(genSteamLoginUsers(g)), string(genSteamConfig(g)), string(genSteamLocal(g))
	id := regexp.MustCompile(`"(7656119\d{10})"`).FindStringSubmatch(users)
	if id == nil || !strings.Contains(cfg, `"SteamID"		"`+id[1]+`"`) || !strings.Contains(users, `"AccountName"		"jmarsh91_gg"`) ||
		!strings.Contains(users, `"RememberPassword"		"1"`) {
		t.Errorf("loginusers.vdf / config.vdf disagree:\n%s\n%s", users, cfg)
	}
	for what, v := range map[string]string{"config.vdf": cfg, "local.vdf": local} {
		if !regexp.MustCompile(`"ConnectCache"\n\t+\{\n\t+"[0-9a-f]{8}1"\t\t"01000000d08c9ddf0115d1118c7a00c04fc297eb[0-9a-f]+"`).MatchString(v) {
			t.Errorf("%s: no ConnectCache with a DPAPI blob:\n%s", what, v)
		}
		if strings.Count(v, "{") != strings.Count(v, "}") {
			t.Errorf("%s: braces don't match", what)
		}
	}
	if n := len(genSteamSentry(g)); n != 2048 {
		t.Errorf("ssfn: %d bytes", n)
	}
	// Roblox: the cookies file is JSON around a DPAPI blob.
	rc := isJSON("RobloxCookies.dat", genRobloxCookies(g))
	blob, err := base64.StdEncoding.DecodeString(rc["CookiesData"].(string))
	if rc["CookiesVersion"] != "1" || err != nil || !bytes.HasPrefix(blob, dpapiBlob(0)) || len(blob) < 1000 {
		t.Errorf("RobloxCookies.dat: %v %v", rc["CookiesVersion"], err)
	}
	if as := isJSON("appStorage.json", genRobloxAppStorage(g)); as["Username"] == "" || as["UserId"] == "" {
		t.Errorf("appStorage.json: %v", as)
	}
	// Minecraft and Lunar: the launcher's accounts, with a JWT access token.
	for what, b := range map[string][]byte{"launcher_accounts.json": genMinecraftAccounts(g), "accounts.json": genLunarAccounts(g)} {
		m := isJSON(what, b)
		accts, _ := m["accounts"].(map[string]any)
		if len(accts) != 1 || m["activeAccountLocalId"] == nil {
			t.Fatalf("%s: %v", what, m)
		}
		for local, a := range accts {
			a := a.(map[string]any)
			tok, _ := a["accessToken"].(string)
			if a["localId"] != local || a["username"] != g.Email || strings.Count(tok, ".") != 2 || !strings.HasPrefix(tok, "eyJ") {
				t.Errorf("%s: %v", what, a)
			}
			if p, _ := a["minecraftProfile"].(map[string]any); p["name"] != mcName(g) {
				t.Errorf("%s: profile %v", what, p)
			}
		}
	}
	// OBS: a Twitch stream key.
	obs := isJSON("service.json", genOBSService(g))
	if st, _ := obs["settings"].(map[string]any); obs["type"] != "rtmp_common" || !regexp.MustCompile(`^live_\d{9}_[A-Za-z0-9]{30}$`).MatchString(st["key"].(string)) {
		t.Errorf("service.json: %v", obs)
	}
	// Riot: the "stay signed in" cookies.
	riot := string(genRiotSettings(g))
	for _, want := range []string{"riot-login:\r\n", "name: \"ssid\"", "name: \"tdid\"", "name: \"sub\"", "domain: \"auth.riotgames.com\""} {
		if !strings.Contains(riot, want) {
			t.Errorf("RiotGamesPrivateSettings.yaml has no %q", want)
		}
	}
	// Epic: the [RememberMe] section stealers check for, with its data.
	epic := string(genEpicSettings(g))
	if !regexp.MustCompile(`\[RememberMe\]\r\nEnable=True\r\nData=[A-Za-z0-9+/]{400,}=*\r\n`).MatchString(epic) {
		t.Errorf("GameUserSettings.ini:\n%s", epic)
	}
	// Discord: the token as Discord keeps it, and the key to it.
	ldb := genDiscordLdb(g)
	if !regexp.MustCompile(`token\x01"dQw4w9WgXcQ:[A-Za-z0-9+/]+=*"`).Match(ldb) {
		t.Errorf("the Discord token isn't in the encrypted form")
	}
	m := regexp.MustCompile(`dQw4w9WgXcQ:([A-Za-z0-9+/]+=*)`).FindSubmatch(ldb)
	if sealed, err := base64.StdEncoding.DecodeString(string(m[1])); err != nil || !bytes.HasPrefix(sealed, []byte("v10")) || len(sealed) < 3+12+16+40 {
		t.Errorf("the token isn't v10 + nonce + ciphertext + tag: %v", err)
	}
	ls := isJSON("Discord's Local State", genDiscordLocalState(g))
	key, _ := base64.StdEncoding.DecodeString(ls["os_crypt"].(map[string]any)["encrypted_key"].(string))
	if !bytes.HasPrefix(key, append([]byte("DPAPI"), dpapiBlob(0)...)) {
		t.Error("Discord's Local State: the key isn't DPAPI-protected")
	}
	// A browser's Local State too.
	bl := isJSON("Local State", genLocalState(g))
	key, _ = base64.StdEncoding.DecodeString(bl["os_crypt"].(map[string]any)["encrypted_key"].(string))
	if !bytes.HasPrefix(key, append([]byte("DPAPI"), dpapiBlob(0)...)) {
		t.Error("Local State: the key isn't a DPAPI blob")
	}
}

// File grabbers pass files by on their size (one stealer takes only 121 to
// 6,143 bytes) and on words in their name or text (test, readme, license,
// about…). No text bait of the catalog may be one they skip.
func TestTextBaitsAreGrabbed(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	u := config.UserInfo{Profile: "/h", Desktop: "/h/Desktop", Documents: "/h/Documents", RoamingAppData: "/h/r", LocalAppData: "/h/l"}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		usePlaces(inUseFile, goos)
		for _, s := range Catalog {
			if s.Kind != KindFile || !s.Hideable {
				continue // the password lists, recovery phrase and codes
			}
			for _, f := range s.Files(u) {
				if f.Alt != nil {
					for _, n := range f.Alt.Pool {
						if hasSkipWord(n) {
							t.Errorf("%s %s: file name %q is one grabbers skip", goos, s.ID, n)
						}
					}
				}
				for i := 0; i < 300; i++ {
					b := f.Gen(NewGen())
					if len(b) < 121 || len(b) > 6143 {
						t.Fatalf("%s %s: %d bytes, outside what grabbers take", goos, s.ID, len(b))
					}
					if hasSkipWord(string(b)) {
						t.Fatalf("%s %s: has a word grabbers skip:\n%s", goos, s.ID, b)
					}
				}
			}
		}
	}
	for _, w := range seedWords {
		if hasSkipWord(w) {
			t.Errorf("seed word %q makes grabbers skip the file", w)
		}
	}
	// The re-roll gives up rather than loop for ever.
	if b := grabbable(func(*Gen) []byte { return []byte("README") })(NewGen()); string(b) != "README" {
		t.Error("grabbable")
	}
}

// Telegram's files are the ones a picky stealer copies: key_data*, maps,
// and a 17-character name ending in "s", each 7,120 bytes or less.
func TestTelegramFilesAreTaken(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	u := config.UserInfo{Profile: "/h", RoamingAppData: "/h/r", LocalAppData: "/h/l"}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		usePlaces(inUseFile, goos)
		s, _ := ByID("telegram")
		for _, f := range s.Files(u) {
			n := filepath.Base(f.Path)
			if !strings.HasPrefix(n, "key_data") && n != "maps" && !(len(n) == 17 && strings.HasSuffix(n, "s")) {
				t.Errorf("%s: tdata file %s isn't one stealers copy", goos, n)
			}
			for i := 0; i < 50; i++ {
				if l := len(f.Gen(NewGen())); l > 7120 {
					t.Errorf("%s: %s is %d bytes", goos, n, l)
				}
			}
		}
	}
}

// A publisher that signs under several names: any of them is it.
func TestSignedByAnyName(t *testing.T) {
	for _, c := range []struct {
		signer, want string
		ok           bool
	}{
		{"Mojang AB", "Mojang|Microsoft", true},
		{"Microsoft Corporation", "Mojang|Microsoft", true},
		{"Developer ID Application: Wizards of OBS LLC (2MMRE5MTB8)", "OBS Project|Wizards of OBS", true},
		{"Evil Corp", "Mojang|Microsoft", false},
		{"Valve Corp.", "", false},
		{"", "Valve", false},
	} {
		if got := provenance.SignedBy(c.signer, c.want); got != c.ok {
			t.Errorf("SignedBy(%q, %q) = %v", c.signer, c.want, got)
		}
	}
}

// The registry line: only in Windows' part, only below HKCU/Software, with
// a style ABA knows; and the value it makes is the bait's folder.
func TestRegistryLines(t *testing.T) {
	good, err := os.ReadFile(PlacesFileName)
	if err != nil {
		t.Fatal(err)
	}
	line := "\tregistry     HKCU/Software/Valve/Steam  SteamPath  slash-lower  {local}/Programs/Steam\n"
	if !bytes.Contains(good, []byte(line)) {
		t.Fatal("no Steam registry line")
	}
	for _, bad := range []string{
		"\tregistry     HKLM/Software/Valve/Steam  SteamPath  slash-lower  {local}/Programs/Steam\n",
		"\tregistry     HKCU/System/Valve  SteamPath  slash-lower  {local}/Programs/Steam\n",
		"\tregistry     HKCU/Software/../Steam  SteamPath  slash-lower  {local}/Programs/Steam\n",
		"\tregistry     HKCU/Software/Valve/Steam  SteamPath  upper  {local}/Programs/Steam\n",
		"\tregistry     HKCU/Software/Valve/Steam  SteamPath  slash-lower  C:/Steam\n",
		"\tregistry     HKCU/Software/Valve/Steam  SteamPath  slash-lower  {inside}/Steam\n",
		"\tregistry     HKCU/Software/Valve/Steam  SteamPath\n",
	} {
		if _, err := parsePlaces(bytes.Replace(good, []byte(line), []byte(bad), 1)); err == nil {
			t.Errorf("taken: %q", bad)
		}
	}
	// In macOS' part: refused.
	mac := bytes.Index(good, []byte("\nsystem darwin\n"))
	steam := bytes.Index(good[mac:], []byte("\nbait steam\n"))
	end := mac + steam + bytes.Index(good[mac+steam:], []byte("\tsigner "))
	moved := append(append(append([]byte{}, good[:end]...), line...), good[end:]...)
	if _, err := parsePlaces(moved); err == nil || !strings.Contains(err.Error(), "only Windows") {
		t.Errorf("a registry line for macOS: %v", err)
	}

	defer usePlaces(inUseFile, runtime.GOOS)
	usePlaces(inUseFile, "windows")
	s, _ := ByID("steam")
	u := config.UserInfo{LocalAppData: `C:\Users\Jo\AppData\Local`}
	regs := s.Registry(u)
	if len(regs) != 1 || regs[0].Key != `Software\Valve\Steam` || regs[0].Value != "SteamPath" {
		t.Fatalf("%+v", regs)
	}
	// Where the fake Steam's files are, the way Steam writes its own path.
	want := strings.ToLower(strings.ReplaceAll(filepath.Dir(filepath.Dir(s.Files(u)[0].Path)), `\`, "/"))
	if regs[0].Data != want || regs[0].Data != strings.ToLower(regs[0].Data) || strings.Contains(regs[0].Data, `\`) {
		t.Errorf("SteamPath %q, the folder is %q", regs[0].Data, want)
	}
	for _, id := range []string{"roblox", "minecraft", "obs", "discord"} {
		if s, _ := ByID(id); s.Registry != nil {
			t.Errorf("%s sets registry values", id)
		}
	}
}

// Roblox installs a folder per version: the folder that holds them is where
// the genuine program runs from.
func TestOwnerDirsOfVersionedApps(t *testing.T) {
	sep := string(filepath.Separator)
	d := filepath.Join(sep+"U", "local", "Roblox", "Versions", "*")
	if got := globParent(d); got != filepath.Join(sep+"U", "local", "Roblox", "Versions") {
		t.Errorf("globParent(%s) = %s", d, got)
	}
	if got := globParent(filepath.Join(sep+"*", "x")); got != "" {
		t.Errorf("too broad: %q", got)
	}
}

// Every game bait of this system plants in a folder of the person's (a
// temporary one here), is whole when checked, and goes away entirely.
func TestPlantGameBaits(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows plants through its own guard: see the VM checks in docs/bait-places.md")
	}
	home := t.TempDir()
	u := config.UserInfo{Profile: home, Desktop: filepath.Join(home, "Desktop"), Documents: filepath.Join(home, "Documents"),
		RoamingAppData: filepath.Join(home, "roaming"), LocalAppData: filepath.Join(home, "roaming"), Variant: "abc123"}
	if runtime.GOOS == "linux" {
		u.RoamingAppData, u.LocalAppData = filepath.Join(home, ".config"), filepath.Join(home, ".local", "share")
	}
	if runtime.GOOS != "windows" {
		asPersonHome(t, home, &u)
	}
	plan := map[string]Availability{}
	for _, a := range Plan(u, nil) {
		plan[a.Spec.ID] = a
	}
	for _, id := range gameBaits[runtime.GOOS] {
		a := plan[id]
		if !a.Available && strings.HasPrefix(a.Reason, "you have it installed") {
			t.Logf("%s: the real app is on this machine (%s): not planted", id, a.Reason)
			continue
		}
		if !a.Available {
			t.Errorf("%s: not available in an empty home: %s", id, a.Reason)
			continue
		}
		bs, err := Create(a.Spec, u, NewGen())
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if len(bs.Files) == 0 || len(bs.Registry) != 0 {
			t.Fatalf("%s: %+v", id, bs)
		}
		for _, f := range bs.Files {
			if !strings.HasPrefix(f.Path, home+string(filepath.Separator)) || !f.Created {
				t.Errorf("%s: %s", id, f.Path)
			}
			if b, err := os.ReadFile(f.Path); err != nil || len(b) == 0 {
				t.Errorf("%s: %s: %v", id, f.Path, err)
			}
		}
		if probs := Check(bs); len(probs) != 0 {
			t.Errorf("%s: checked as %+v", id, probs)
		}
		// Planted, it's still available (it's ours); its folder isn't a
		// "you use it" any more only because it's ours.
		for _, a := range Plan(u, map[string]bool{id: true}) {
			if a.Spec.ID == id && !a.Available {
				t.Errorf("%s: planted, then not available: %s", id, a.Reason)
			}
		}
		if err := Remove(bs, u); err != nil {
			t.Fatalf("%s: remove: %v", id, err)
		}
		for _, f := range bs.Files {
			if _, err := os.Lstat(f.Path); !os.IsNotExist(err) {
				t.Errorf("%s: %s is still there", id, f.Path)
			}
		}
		for _, d := range bs.CreatedDirs {
			if _, err := os.Lstat(d); !os.IsNotExist(err) {
				t.Errorf("%s: folder %s is still there", id, d)
			}
		}
	}
	// Planting the decoy left nothing; a real app's data folder there makes
	// it unavailable ("you use it").
	os.MkdirAll(filepath.Join(u.RoamingAppData, "obs-studio"), 0o755)
	for _, a := range Plan(u, nil) {
		if a.Spec.ID == "obs" && a.Available && !strings.HasPrefix(a.Reason, "you have it installed") {
			t.Error("OBS's own data folder is there: the decoy should be unavailable")
		}
	}
}
