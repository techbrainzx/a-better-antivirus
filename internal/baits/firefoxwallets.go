package baits

// Wallet add-ons in Firefox-family browsers (Firefox, its ESR, Developer
// and Nightly builds, LibreWolf, Waterfox, Zen, Floorp; on Linux the snap
// and flatpak homes too).
//
// A Chromium-family browser keeps an add-on's data in a folder named by the
// add-on's ID, the same on every PC ("wallet-addon" in the bait places).
// Firefox keeps it under the profile in storage/default/moz-extension+++<uuid>
// (with "^userContextId=…" after it on newer versions), and the uuid is made
// anew for each install: the map from the add-on's ID to it is in the
// profile's prefs.js, in the pref extensions.webextensions.uuids, as JSON
// inside a string. So the wallet folders of a Firefox profile are worked out
// from its prefs.js, for the add-on IDs the bait places list
// ("firefox-wallet <name>|<add-on id>"), each time the real stores are (at
// start, after every reload and health check, and when a prefs.js changes:
// FirefoxPrefsStamp). prefs.js is read once each time, never held open, with
// the same care as any file in a person's folders (ReadUserFile).
//
// A read in such a folder is the wallet's, like a Chrome wallet's: "your
// real MetaMask wallet (in Firefox)" (BrowserWalletName).

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// prefsMax: how much of a prefs.js is read. A big one (many add-ons,
// years of prefs) is a few hundred KB; the add-on pref is read from what
// fits.
const prefsMax = 8 << 20

// profilesMax: how many profiles of one browser are looked at.
const profilesMax = 64

// uuidPref is the pref that maps add-on IDs to their per-install uuids.
const uuidPref = `"extensions.webextensions.uuids"`

// mozUUID is a per-install uuid as Firefox writes it.
var mozUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// mozFolder is the start of an add-on's data folder in a profile.
const mozFolder = "moz-extension+++"

// walletDepth: an add-on's folder, and the files in it up to three folders
// down (idb/<name>.sqlite, idb/<name>.files/<n>): what a stealer copies.
var walletDepth = []string{"/*", "/*/*", "/*/*/*"}

// ffWallets: the per-install uuids found so far, and whose wallet each is
// (kept for the program's life: a uuid isn't used again).
var ffWallets = struct {
	sync.Mutex
	names map[string]string // uuid -> wallet name
}{names: map[string]string{}}

// WalletUUIDs reads a prefs.js's (or a user.js's) add-on map and returns,
// for each add-on in wallets (add-on ID -> wallet name), its uuid -> the
// wallet's name. Anything else in it, a file cut short or a pref that isn't
// there: none.
//
// Every copy of the pref in the file counts. Firefox takes the last one
// (and a user.js's over its prefs.js's), but the file is the person's, so
// anything running as them can write a copy of its own ahead of or behind
// the real one: ABA guards the folders every copy names, so an added copy
// can only add a guard, never hide one (and see ffFound for a copy taken
// away).
func WalletUUIDs(prefs []byte, wallets map[string]string) map[string]string {
	if len(wallets) == 0 {
		return nil
	}
	s := string(prefs)
	out := map[string]string{}
	for n := 0; n < prefCopiesMax; n++ {
		i := strings.Index(s, uuidPref)
		if i < 0 {
			break
		}
		s = s[i+len(uuidPref):]
		for uuid, name := range walletMap(s, wallets) {
			out[uuid] = name
		}
	}
	return out
}

// prefCopiesMax: how many copies of the add-on pref in one file are read.
const prefCopiesMax = 64

// walletMap reads the value after one copy of the add-on pref's name (rest:
// what follows it) as WalletUUIDs does.
func walletMap(rest string, wallets map[string]string) map[string]string {
	// user_pref("extensions.webextensions.uuids", "<JSON, escaped>");
	rest = strings.TrimLeft(rest, " \t\r\n")
	rest, ok := strings.CutPrefix(rest, ",")
	if !ok {
		return nil
	}
	val, ok := jsString(strings.TrimLeft(rest, " \t\r\n"))
	if !ok {
		return nil
	}
	var m map[string]string
	if json.Unmarshal([]byte(val), &m) != nil {
		return nil
	}
	out := map[string]string{}
	for id, uuid := range m {
		name := wallets[strings.ToLower(id)]
		uuid = strings.ToLower(uuid)
		if name != "" && mozUUID.MatchString(uuid) {
			out[uuid] = name
		}
	}
	return out
}

// jsString reads the double-quoted string literal s starts with, as
// prefs.js writes it (\" \\ \n \t \uXXXX); false when it isn't one or it's
// cut short.
func jsString(s string) (string, bool) {
	if !strings.HasPrefix(s, `"`) {
		return "", false
	}
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"':
			return b.String(), true
		case c != '\\':
			b.WriteByte(c)
			continue
		}
		i++
		if i >= len(s) {
			return "", false
		}
		switch e := s[i]; e {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'u':
			if i+4 >= len(s) {
				return "", false
			}
			var r rune
			if _, err := fmt.Sscanf(s[i+1:i+5], "%04x", &r); err != nil {
				return "", false
			}
			b.WriteRune(r)
			i += 4
		default:
			b.WriteByte(e) // \" \\ \/ \'
		}
	}
	return "", false
}

// firefoxWallets is the bait places' Firefox wallet add-ons (ID -> name).
func firefoxWallets() map[string]string {
	if inUse == nil {
		return nil
	}
	return inUse.ffAddons
}

// profilePatterns are the profile folders of a Firefox-family store, from
// its own patterns: the folders its Firefox secrets (from the places, each
// in a profile's own folder) are in ("Profiles/*/<secret>" -> "Profiles/*").
func profilePatterns(files []string) []string {
	return firefoxProfilePatterns(files, firefoxSecrets())
}

func firefoxProfilePatterns(files, secrets []string) []string {
	var out []string
	for _, sec := range secrets {
		base := "/" + path.Base(sec)
		for _, f := range files {
			if d, ok := strings.CutSuffix(f, base); ok && !strings.Contains(d, mozFolder) {
				out = appendNew(out, d)
			}
		}
	}
	return out
}

// prefsFiles are the prefs.js of the profiles of a Firefox-family store at
// root (files: its patterns), at most profilesMax per pattern: the
// profiles found before first (see profilesFirst).
func prefsFiles(root string, files []string) []string {
	var out []string
	for _, d := range profilePatterns(files) {
		out = append(out, profilesFirst(root, d)...)
	}
	return out
}

// profilesFirst is the prefs.js of each profile of a Firefox-family store
// at root, its profiles matching the pattern d: those a wallet was found
// in before (ffFound) first, even with their prefs.js gone, then the
// others in order, at most profilesMax in all. (Folders made to look like
// profiles, as many as it takes, can't push a profile known to hold a
// wallet out of the look.)
func profilesFirst(root, d string) []string {
	pat := filepath.Join(globEscape(root), filepath.FromSlash(d))
	found, _ := filepath.Glob(filepath.Join(pat, "prefs.js"))
	sort.Strings(found)
	var out []string
	ffFound.Lock()
	for prof := range ffFound.wallets {
		if ok, _ := filepath.Match(pat, prof); ok {
			out = append(out, filepath.Join(prof, "prefs.js"))
		}
	}
	ffFound.Unlock()
	sort.Strings(out)
	for _, p := range found {
		if len(out) >= profilesMax {
			break
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	if len(out) > profilesMax {
		out = out[:profilesMax]
	}
	return out
}

// firefoxWalletFiles are the patterns of the wallet add-ons' folders in the
// profiles of a Firefox-family store at root (files: its patterns), from
// each profile's prefs.js. The uuids found are remembered for naming reads
// (BrowserWalletName).
func firefoxWalletFiles(root string, files []string) []string {
	if len(firefoxWallets()) == 0 {
		return nil
	}
	var out []string
	for _, d := range profilePatterns(files) {
		for _, p := range profilesFirst(root, d) {
			// The profile's own folder (not "*": a pattern per profile
			// that has the wallet).
			out = appendNew(out, walletPatterns(p, path.Join(path.Dir(d), filepath.Base(filepath.Dir(p))))...)
		}
	}
	return out
}

// walletPatterns are the patterns of the wallet add-ons' folders the
// profile whose prefs.js is at p lists, prof being the profile's folder as
// a pattern ("" for the store's own root): every copy of the add-on pref
// in its prefs.js and its user.js, and every wallet folder found in that
// profile before that is still there (ffFound). The uuids found are
// remembered for naming reads (BrowserWalletName).
func walletPatterns(p, prof string) []string {
	wallets := firefoxWallets()
	if len(wallets) == 0 {
		return nil
	}
	dir := filepath.Clean(filepath.Dir(p))
	got := map[string]string{}
	for _, f := range []string{p, filepath.Join(dir, "user.js")} {
		if b, err := ReadUserFile(f, prefsMax); err == nil {
			maps.Copy(got, WalletUUIDs(b, wallets))
		}
	}
	got = keepWallets(dir, got)
	ids := make([]string, 0, len(got))
	for uuid, name := range got {
		ids = append(ids, uuid)
		rememberWallet(uuid, name)
	}
	sort.Strings(ids)
	if prof != "" {
		prof += "/"
	}
	var out []string
	for _, uuid := range ids {
		for _, tail := range walletDepth {
			out = append(out, prof+"storage/default/"+mozFolder+uuid+"*"+tail)
		}
	}
	return out
}

// What was found before. prefs.js, user.js and profiles.ini are the
// person's files: anything running as them can take a wallet's line out
// (or the whole file away) for a moment, read the wallet while ABA no
// longer guards it, and put it back. So a look can add a guard, never take
// one away: a wallet folder found in a profile stays guarded while it's
// there on disk (gone: the add-on was removed, and Firefox deleted it),
// and a profile found outside its browser's folder while that folder is
// there. Kept across a restart of ABA by the service (TakeFirefoxFound,
// KeepFirefoxFound), in ABA's own data folder.
var ffFound = struct {
	sync.Mutex
	wallets  map[string]map[string]string // profile folder -> uuid -> wallet name
	profiles map[string][]string          // browser folder -> its profiles kept elsewhere
	changed  bool
}{wallets: map[string]map[string]string{}, profiles: map[string][]string{}}

// Limits on what's kept.
const (
	foundProfilesMax = 256 // profiles with a wallet, all browsers
	foundWalletsMax  = 64  // wallets in one profile
	foundBrowsersMax = 64  // browser folders with profiles kept elsewhere
)

// keepWallets is got (the wallets a profile's files name now, dir being
// the profile's folder) with every wallet found in it before whose folder
// is still there; it notes the new ones.
func keepWallets(dir string, got map[string]string) map[string]string {
	ffFound.Lock()
	defer ffFound.Unlock()
	was := ffFound.wallets[dir]
	out := maps.Clone(got)
	for uuid, name := range was {
		if _, ok := got[uuid]; ok {
			continue
		}
		if walletFolderThere(dir, uuid) {
			out[uuid] = name
			continue
		}
		delete(was, uuid) // (removed: Firefox deletes its folder)
		ffFound.changed = true
	}
	for uuid, name := range got {
		if was == nil {
			if len(ffFound.wallets) >= foundProfilesMax {
				break
			}
			was = map[string]string{}
			ffFound.wallets[dir] = was
		}
		if was[uuid] != name && (was[uuid] != "" || len(was) < foundWalletsMax) {
			was[uuid] = name
			ffFound.changed = true
		}
	}
	if was != nil && len(was) == 0 {
		delete(ffFound.wallets, dir)
	}
	return out
}

// walletFolderThere: the profile at dir has a folder for the add-on uuid.
func walletFolderThere(dir, uuid string) bool {
	m, _ := filepath.Glob(filepath.Join(globEscape(dir), "storage", "default", mozFolder+uuid+"*"))
	return len(m) > 0
}

// keepProfiles is now (the profiles a browser's profiles.ini, in root,
// lists outside root) with every one found before that is still there,
// those first; at most elsewhereMax. It notes the new ones.
func keepProfiles(root string, now []string) []string {
	ffFound.Lock()
	defer ffFound.Unlock()
	var out []string
	for _, p := range ffFound.profiles[root] {
		if fi, err := os.Stat(p); err == nil && fi.IsDir() {
			out = append(out, p)
		} else {
			ffFound.changed = true // (gone)
		}
	}
	for _, p := range now {
		if len(out) >= elsewhereMax {
			break
		}
		if !slices.ContainsFunc(out, func(o string) bool { return paths.Same(o, p) }) {
			out = append(out, p)
			ffFound.changed = true
		}
	}
	switch {
	case len(out) == 0:
		delete(ffFound.profiles, root)
	case ffFound.profiles[root] != nil || len(ffFound.profiles) < foundBrowsersMax:
		ffFound.profiles[root] = out
	}
	return out
}

// FirefoxFound is what was found before (see ffFound), as the service
// keeps it across a restart.
type FirefoxFound struct {
	Wallets  map[string]map[string]string `json:"wallets,omitempty"`
	Profiles map[string][]string          `json:"profiles,omitempty"`
}

// TakeFirefoxFound is a copy of what's been found, and whether it changed
// since the last take.
func TakeFirefoxFound() (FirefoxFound, bool) {
	ffFound.Lock()
	defer ffFound.Unlock()
	f := FirefoxFound{Wallets: map[string]map[string]string{}, Profiles: map[string][]string{}}
	for dir, m := range ffFound.wallets {
		f.Wallets[dir] = maps.Clone(m)
	}
	for root, ps := range ffFound.profiles {
		f.Profiles[root] = slices.Clone(ps)
	}
	changed := ffFound.changed
	ffFound.changed = false
	return f, changed
}

// KeepFirefoxFound takes back what was found before ABA's restart (f, from
// ABA's own file), added to anything found since. What isn't shaped as ABA
// writes it (a folder that isn't a full path, a uuid that isn't one) is
// left out, and the limits hold.
func KeepFirefoxFound(f FirefoxFound) {
	ffFound.Lock()
	defer ffFound.Unlock()
	for dir, m := range f.Wallets {
		if !filepath.IsAbs(dir) || dir != filepath.Clean(dir) {
			continue
		}
		was := ffFound.wallets[dir]
		for uuid, name := range m {
			if !mozUUID.MatchString(uuid) || strings.TrimSpace(name) == "" {
				continue
			}
			if was == nil {
				if len(ffFound.wallets) >= foundProfilesMax {
					break
				}
				was = map[string]string{}
				ffFound.wallets[dir] = was
			}
			if _, ok := was[uuid]; !ok && len(was) < foundWalletsMax {
				was[uuid] = name
			}
		}
	}
	for root, ps := range f.Profiles {
		if !filepath.IsAbs(root) {
			continue
		}
		have := ffFound.profiles[root]
		if have == nil && len(ffFound.profiles) >= foundBrowsersMax {
			continue
		}
		for _, p := range ps {
			if filepath.IsAbs(p) && len(have) < elsewhereMax && !slices.ContainsFunc(have, func(o string) bool { return paths.Same(o, p) }) {
				have = append(have, filepath.Clean(p))
			}
		}
		if len(have) > 0 {
			ffFound.profiles[root] = have
		}
	}
}

func rememberWallet(uuid, name string) {
	ffWallets.Lock()
	defer ffWallets.Unlock()
	if len(ffWallets.names) < 4096 {
		ffWallets.names[uuid] = name
	}
}

// firefoxWalletName is the wallet whose Firefox add-on folder path is in
// (path in lower case, "/" between folders), or "".
func firefoxWalletName(low string) string {
	i := strings.Index(low, "/"+mozFolder)
	if i < 0 {
		return ""
	}
	rest := low[i+1+len(mozFolder):]
	if len(rest) < 36 {
		return ""
	}
	ffWallets.Lock()
	defer ffWallets.Unlock()
	return ffWallets.names[rest[:36]]
}

// FirefoxPrefsStamp says how the prefs.js (and user.js) of every
// Firefox-family profile in stores are now (which there are, their size
// and time): when it changes, a wallet add-on may have come or gone, or a
// profile been made, and the stores are worked out again. Only stats: nothing is read.
func FirefoxPrefsStamp(stores []Store) string {
	var b strings.Builder
	for _, st := range stores {
		if st.Kind != StoreBrowser {
			continue
		}
		for _, pf := range prefsFiles(st.Root, st.Files) {
			for _, p := range []string{pf, filepath.Join(filepath.Dir(pf), "user.js")} {
				fi, err := os.Stat(p)
				if err != nil {
					continue
				}
				fmt.Fprintf(&b, "%s|%d|%d\n", p, fi.Size(), fi.ModTime().UnixNano())
			}
		}
		// (profiles.ini: a profile made outside the folder; a store that is
		// such a profile: its own prefs.js.)
		b.WriteString(profilesIniStamp(st))
	}
	return b.String()
}

// firefoxAddonID: a Firefox add-on's ID, as AMO lists it: an e-mail-like
// name (webextension@metamask.io) or a {uuid}.
var firefoxAddonID = regexp.MustCompile(`^(\{[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}|[a-z0-9._-]+@[a-z0-9.-]+\.[a-z]{2,})$`)

// addFirefoxWallet takes a "firefox-wallet <name>|<add-on ID>" line.
func (sys *systemPlaces) addFirefoxWallet(val string) error {
	name, id, _ := strings.Cut(val, "|")
	name, id = strings.TrimSpace(name), strings.ToLower(strings.TrimSpace(id))
	if name == "" || !firefoxAddonID.MatchString(id) {
		return fmt.Errorf("firefox-wallet %q: its name, \"|\", then its add-on ID (name@site or {uuid})", val)
	}
	if sys.ffAddons == nil {
		sys.ffAddons = map[string]string{}
	}
	if sys.ffAddons[id] != "" {
		return fmt.Errorf("firefox-wallet %s listed twice", id)
	}
	sys.ffAddons[id] = name
	return nil
}
