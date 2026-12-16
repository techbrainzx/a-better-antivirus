package baits

// Where the baits go, and where the real apps keep the secrets they stand in
// for: the bait places, read from a plain data file, bait-places.txt.
//
// ABA has to know where browsers, wallets, chat apps, SSH and cloud tools
// keep their passwords and sessions on each system: to plant its fakes
// there, and to watch the real ones (stores.go). A program that carries
// that list is what antivirus engines take for a password stealer
// (Kaspersky called ABA for macOS one: HEUR:Trojan-PSW.OSX.Agent.b), so the
// program does not carry it. The list is data, next to the program.
//
//   - every installer puts bait-places.txt next to ABA (PlacesFile), and
//     every release lists it in its signed checksum lists, so updates bring
//     it and check it like the program itself;
//   - ABA only uses the copy its own version ships: the file's SHA-256 is
//     in the program (PlacesSHA256), and a file that doesn't match it, or
//     can't be read, is refused, whoever changed it. A list of someone
//     else's making could move the baits, or blind ABA to a real store;
//   - without it (a build from source, a broken install), ABA still runs and
//     says so (PlacesErr, `aba doctor`, the status): what's already planted
//     is still watched, from the record of what was planted, and nothing is
//     planted, moved or taken away until the list is back. The service
//     fetches its own release's copy, checked against the signed checksums.
//
// The file is read once, when the program starts (LoadPlaces), before
// anything else in it runs: Catalog doesn't change while it's in use.

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// PlacesFileName is the bait places' file, in the source (this folder) and
// where ABA is installed (PlacesFile).
const PlacesFileName = "bait-places.txt"

// maxPlaces is the most a bait places file may weigh: it's about 40 KB.
const maxPlaces = 1 << 20

// Catalog lists every bait of this system, in display order: read from the
// bait places file (LoadPlaces). Empty without it.
var Catalog []Spec

// What's in use: this system's part of the file, and why there's none.
var (
	inUse     *systemPlaces
	placesErr = errors.New("the list of bait places hasn't been read")
)

// ErrNotOurPlaces: a bait places file that isn't the one this version of
// ABA ships.
var ErrNotOurPlaces = errors.New("isn't the one this version of ABA ships (it was changed, or belongs to another version)")

// PlacesErr is why there's no list of bait places in use, or nil. Without
// one, nothing is planted or taken away, and the flight recorder doesn't
// know your real stores.
func PlacesErr() error { return placesErr }

// PlacesLoaded reports whether the list of bait places is in use.
func PlacesLoaded() bool { return placesErr == nil }

// LoadPlaces reads the installed bait places file (PlacesFile), or the one
// next to the running program (a download that isn't installed yet), and
// puts it in use. Only a file this version ships is taken (CheckPlaces).
// It's for a program's start, before anything else runs: Catalog changes.
// A list already in use stays if neither file can be used.
func LoadPlaces() error {
	var errs []error
	for _, p := range placesCandidates() {
		err := LoadPlacesFrom(p)
		if err == nil {
			return nil
		}
		errs = append(errs, err)
	}
	err := errs[0]
	for _, e := range errs[1:] {
		if !errors.Is(e, fs.ErrNotExist) && errors.Is(err, fs.ErrNotExist) {
			err = e // the file that's there but can't be used says more
		}
	}
	if inUse == nil {
		placesErr = err
	}
	return err
}

// placesCandidates are where LoadPlaces looks: where ABA installs the file,
// next to the running program, then where a package put it
// (PackagedPlaces).
func placesCandidates() []string {
	out := []string{PlacesFile()}
	add := func(p string) {
		for _, o := range out {
			if strings.EqualFold(p, o) {
				return
			}
		}
		out = append(out, p)
	}
	if exe, err := os.Executable(); err == nil {
		add(filepath.Join(filepath.Dir(exe), PlacesFileName))
	}
	for _, p := range PackagedPlaces() {
		add(p)
	}
	return out
}

// LoadPlacesFrom reads the bait places file at path and puts it in use, if
// it's this version's (CheckPlaces). On an error the list in use stays.
func LoadPlacesFrom(path string) error {
	b, err := readPlaces(path)
	if err == nil {
		var p *places
		if p, err = CheckPlaces(b); err == nil {
			usePlaces(p, runtime.GOOS)
			return nil
		}
	}
	err = fmt.Errorf("the list of bait places (%s) %w", path, err)
	if inUse == nil {
		placesErr = err
	}
	return err
}

func readPlaces(path string) ([]byte, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("is missing: %w", fs.ErrNotExist)
	}
	if err != nil {
		return nil, fmt.Errorf("can't be read: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxPlaces+1))
	if err != nil {
		return nil, fmt.Errorf("can't be read: %w", err)
	}
	if len(b) > maxPlaces {
		return nil, errors.New("is too big to be one")
	}
	return b, nil
}

// CheckPlaces checks that b is the bait places file this version of ABA
// ships (its SHA-256 is PlacesSHA256) and reads it. It's how a file is
// checked before it's installed and before it's used.
func CheckPlaces(b []byte) (*places, error) {
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != PlacesSHA256 {
		return nil, ErrNotOurPlaces
	}
	p, err := parsePlaces(b)
	if err != nil {
		return nil, fmt.Errorf("is damaged: %w", err)
	}
	if p.systems[runtime.GOOS] == nil {
		return nil, fmt.Errorf("has nothing for %s", runtime.GOOS)
	}
	return p, nil
}

// usePlaces puts goos's part of p in use.
func usePlaces(p *places, goos string) {
	sys := p.systems[goos]
	inUse = sys
	Catalog = sys.specs()
	uploadsInUse = p.uploads
	placesErr = nil
}

// PasswordsFile reports whether a real store's file called name (any case)
// is a browser's saved passwords (bait places: "passwords-file").
func PasswordsFile(name string) bool {
	if inUse == nil {
		return false
	}
	for _, p := range inUse.passwords {
		if strings.EqualFold(p, name) {
			return true
		}
	}
	return false
}

// BrowserWallet reports whether a Chromium-family browser's file (path,
// any case) is in a wallet add-on's folder: an extension's folder the bait
// places name among the browsers' secrets ("chromium-secret */<id>/*", the
// 32-letter extension ID). Read from the places, so no add-on's ID is in
// the program.
func BrowserWallet(path string) bool { return BrowserWalletName(path) != "" }

// BrowserWalletName is the name of the wallet add-on whose folder path is
// in ("wallet-addon <id> <name>" in the places; "MetaMask" for one listed
// only as "chromium-secret", as places files before names had it), or "".
func BrowserWalletName(path string) string {
	if inUse == nil {
		return ""
	}
	low := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
	if n := firefoxWalletName(low); n != "" {
		return n // (a Firefox profile's add-on folder: firefoxwallets.go)
	}
	for _, p := range inUse.chromium {
		id := chromiumWalletID(p)
		if id != "" && (strings.Contains(low, "/"+id+"/") || strings.HasSuffix(low, "/"+id)) {
			return inUse.walletName(id)
		}
	}
	return ""
}

func chromiumWalletID(pattern string) string {
	dir, ok := strings.CutSuffix(pattern, "/*")
	if !ok {
		return ""
	}
	id := dir[strings.LastIndex(dir, "/")+1:]
	if len(id) != 32 || strings.Trim(id, "abcdefghijklmnop") != "" {
		return ""
	}
	return id
}

func (sys *systemPlaces) walletName(id string) string {
	if name := sys.addons[id]; name != "" {
		return name
	}
	return "MetaMask"

}

// ---- the file ----

// places is a bait places file: each system's part.
type places struct {
	systems map[string]*systemPlaces
	uploads []UploadPlace // (see uploads.go)
}

// systemPlaces is one system's part of the file.
type systemPlaces struct {
	rulesOnce         sync.Once
	rules             []AppRule
	chromium, firefox []string          // chromiumSecrets, firefoxSecrets
	addons            map[string]string // wallet add-on ID -> its name ("wallet-addon")
	ffAddons          map[string]string // Firefox add-on ID (lower case) -> wallet name ("firefox-wallet")
	passwords         []string          // PasswordsFile
	stores            []storePlace
	pools             map[string][]string
	baits             []*baitPlace
	wallets           []walletPlace
	goos              string
}

// walletPlace is a "wallet-app": a desktop wallet app whose own code a
// same-user program could change (wallet software).
type walletPlace struct {
	id, name, site string
	installs       []string
	version        string // a pattern of its version folders' names ("" : none)
	program        string // its main program, in the install (or version) folder
	code           []string
}

// storePlace is a "store": a real store no bait stands in for.
type storePlace struct {
	id, name, kind, root string
	match, skip          []string
	owner                storeOwner // (firefoxfamily.go)
}

// baitPlace is a "bait": one bait of the catalog.
type baitPlace struct {
	id, name, category, kind, description, caveat string
	def, sharedSDK, hideable, first               bool
	since                                         int
	requires                                      []string
	synced                                        string
	root, userData, inside                        string
	// within is the real app's own folder an inner bait's file goes in
	// (see inner.go), experimental the switch that must be on for it.
	within, experimental         string
	markers, hosts, owners       []string
	signer, profiles, profileDir string
	files                        []filePlace
	registry                     []regPlace
}

// regPlace is one "registry" line of a bait (Windows): a value ABA sets in
// the person's part of the registry while the bait is planted, pointing at
// the bait's folder, the way the real app's installer leaves one for
// programs to find it by.
type regPlace struct {
	key, value, style, path string
}

// filePlace is one "file" of a bait.
type filePlace struct {
	maker           string
	audit, text, lf bool
	path            string
}

// Systems a file has parts for.
var placeSystems = map[string]bool{"windows": true, "darwin": true, "linux": true}

func parsePlaces(b []byte) (*places, error) {
	p := &places{systems: map[string]*systemPlaces{}}
	var sys *systemPlaces
	var bait *baitPlace
	var store *storePlace
	var upload *UploadPlace
	var wallet *walletPlace
	sc := bufio.NewScanner(bytes.NewReader(b))
	n := 0
	for sc.Scan() {
		n++
		raw := strings.TrimRight(sc.Text(), "\r")
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val := line, ""
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			key, val = line[:i], strings.TrimSpace(line[i:])
		}
		indented := raw[0] == ' ' || raw[0] == '\t'
		fail := func(f string, a ...any) error { return fmt.Errorf("line %d: %s", n, fmt.Sprintf(f, a...)) }
		if !indented {
			bait, store, upload, wallet = nil, nil, nil, nil
			if key == "upload" {
				if sys != nil {
					return nil, fail("upload places go before the first \"system\" line")
				}
				if val == "" {
					return nil, fail("upload of what?")
				}
				p.uploads = append(p.uploads, UploadPlace{ID: val})
				upload = &p.uploads[len(p.uploads)-1]
				continue
			}
			if key == "system" {
				if !placeSystems[val] || p.systems[val] != nil {
					return nil, fail("system %q unknown or listed twice", val)
				}
				sys = &systemPlaces{pools: map[string][]string{}, goos: val}
				p.systems[val] = sys
				continue
			}
			if sys == nil {
				return nil, fail("%q before any \"system\" line", key)
			}
			if val == "" {
				return nil, fail("%s of what?", key)
			}
			switch key {
			case "chromium-secret":
				sys.chromium = append(sys.chromium, val)
			case "wallet-addon":
				// A browser wallet add-on, "<name>|<its storage>": the
				// storage (ending in the add-on's 32-letter ID) is one of
				// the browsers' secrets, under the wallet's name.
				name, pat, _ := strings.Cut(val, "|")
				name, pat = strings.TrimSpace(name), strings.TrimSpace(pat)
				dir, ok := strings.CutSuffix(pat, "/*")
				id := dir[strings.LastIndex(dir, "/")+1:]
				if !ok || name == "" || len(id) != 32 || strings.Trim(id, "abcdefghijklmnop") != "" {
					return nil, fail("wallet-addon %q: its name, \"|\", then its storage ending in the add-on's ID", val)
				}
				if sys.addons == nil {
					sys.addons = map[string]string{}
				}
				if sys.addons[id] != "" {
					return nil, fail("wallet-addon %s listed twice", id)
				}
				sys.addons[id] = name
				sys.chromium = append(sys.chromium, pat)
			case "firefox-secret":
				sys.firefox = append(sys.firefox, val)
			case "firefox-wallet":
				// A wallet add-on in Firefox-family browsers, "<name>|<its
				// add-on ID>" (firefoxwallets.go).
				if err := sys.addFirefoxWallet(val); err != nil {
					return nil, fail("%v", err)
				}
			case "passwords-file":
				sys.passwords = append(sys.passwords, val)
			case "pool":
				name, list, _ := strings.Cut(val, " ")
				names := splitBar(strings.TrimSpace(list))
				if len(names) == 0 || sys.pools[name] != nil {
					return nil, fail("pool %q empty or listed twice", name)
				}
				sys.pools[name] = names
			case "store":
				sys.stores = append(sys.stores, storePlace{id: val})
				store = &sys.stores[len(sys.stores)-1]
			case "bait":
				bait = &baitPlace{id: val}
				sys.baits = append(sys.baits, bait)
			case "wallet-app":
				sys.wallets = append(sys.wallets, walletPlace{id: val})
				wallet = &sys.wallets[len(sys.wallets)-1]
			default:
				return nil, fail("%q not understood", key)
			}
			continue
		}
		if val == "" {
			return nil, fail("%s: nothing after it", key)
		}
		switch {
		case upload != nil:
			if err := upload.set(key, val); err != nil {
				return nil, fail("%v", err)
			}
		case store != nil:
			if err := store.set(key, val); err != nil {
				return nil, fail("%v", err)
			}
		case bait != nil:
			if err := bait.set(key, val); err != nil {
				return nil, fail("%v", err)
			}
		case wallet != nil:
			if err := wallet.set(key, val); err != nil {
				return nil, fail("%v", err)
			}
		default:
			return nil, fail("%q isn't part of a bait, a store or a wallet app", key)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(p.systems) == 0 {
		return nil, errors.New("no system in it")
	}
	for goos, sys := range p.systems {
		if err := sys.check(); err != nil {
			return nil, fmt.Errorf("%s: %w", goos, err)
		}
	}
	if err := checkUploads(p.uploads); err != nil {
		return nil, err
	}
	return p, nil
}

func splitBar(s string) []string {
	if s == "" {
		return nil
	}
	out := strings.Split(s, "|")
	for i := range out {
		out[i] = strings.TrimSpace(out[i])
		if out[i] == "" {
			return nil
		}
	}
	return out
}

func (s *storePlace) set(key, val string) error {
	switch key {
	case "name":
		s.name = val
	case "kind":
		s.kind = val
	case "root":
		s.root = val
	case "match":
		s.match = append(s.match, val)
	case "skip":
		s.skip = append(s.skip, val)
	default:
		return s.owner.set(key, val)
	}
	return nil
}

func (w *walletPlace) set(key, val string) error {
	switch key {
	case "name":
		w.name = val
	case "site":
		w.site = val
	case "install":
		w.installs = append(w.installs, val)
	case "version":
		w.version = val
	case "program":
		w.program = val
	case "code":
		w.code = append(w.code, splitBar(val)...)
	default:
		return fmt.Errorf("a wallet app has no %q", key)
	}
	return nil
}

func (b *baitPlace) set(key, val string) error {
	yes := func() (bool, error) {
		if val != "yes" {
			return false, fmt.Errorf("%s: %q, not yes", key, val)
		}
		return true, nil
	}
	var err error
	switch key {
	case "name":
		b.name = val
	case "category":
		b.category = val
	case "kind":
		b.kind = val
	case "description":
		b.description = val
	case "caveat":
		b.caveat = val
	case "default":
		b.def, err = yes()
	case "shared-sdk":
		b.sharedSDK, err = yes()
	case "hideable":
		b.hideable, err = yes()
	case "first":
		b.first, err = yes()
	case "since":
		if b.since, err = strconv.Atoi(val); err != nil || b.since < 1 {
			err = fmt.Errorf("since: %q isn't a version", val)
		}
	case "requires":
		b.requires = strings.Fields(val)
	case "synced":
		if val != "documents" && val != "desktop" {
			err = fmt.Errorf("synced: %q, not documents or desktop", val)
		}
		b.synced = val
	case "root":
		b.root = val
	case "user-data":
		b.userData = val
	case "inside":
		b.inside = val
	case "within":
		b.within = val
	case "experimental":
		b.experimental = val
	case "marker":
		b.markers = append(b.markers, val)
	case "host":
		b.hosts = append(b.hosts, val)
	case "owner":
		b.owners = append(b.owners, val)
	case "signer":
		// More than one: the publisher signs under each of these names
		// (provenance.SignedBy).
		if b.signer != "" {
			b.signer += "|"
		}
		b.signer += val
	case "profiles":
		b.profiles = val
	case "profile-dir":
		b.profileDir = val
	case "file":
		f := strings.Fields(val)
		if len(f) < 3 {
			return fmt.Errorf("file: %q, not <maker> <flags> <path>", val)
		}
		fp := filePlace{maker: f[0]}
		if f[1] != "-" {
			for _, flag := range strings.Split(f[1], ",") {
				switch flag {
				case "audit":
					fp.audit = true
				case "text":
					fp.text = true
				case "lf":
					fp.lf = true
				default:
					return fmt.Errorf("file: flag %q unknown", flag)
				}
			}
		}
		rest := strings.TrimSpace(val[len(f[0]):])
		fp.path = strings.TrimSpace(rest[len(f[1]):])
		b.files = append(b.files, fp)
	case "registry":
		f := strings.Fields(val)
		if len(f) < 4 {
			return fmt.Errorf("registry: %q, not <key> <value> <style> <path>", val)
		}
		rest := strings.TrimSpace(val[len(f[0]):])
		rest = strings.TrimSpace(rest[len(f[1]):])
		rest = strings.TrimSpace(rest[len(f[2]):])
		b.registry = append(b.registry, regPlace{key: f[0], value: f[1], style: f[2], path: rest})
	default:
		return fmt.Errorf("a bait has no %q", key)
	}
	return err
}

// check makes sure everything in the system's part can be used: what's
// needed is there, every name is one the program knows, every path starts
// where a path may start.
func (sys *systemPlaces) check() error {
	if len(sys.chromium) == 0 || len(sys.firefox) == 0 {
		return errors.New("no browser files in it")
	}
	if len(sys.baits) == 0 {
		return errors.New("no baits in it")
	}
	for _, s := range sys.stores {
		switch {
		case s.id == "" || s.name == "" || s.root == "" || len(s.match) == 0:
			return fmt.Errorf("store %s: something missing", s.id)
		case s.kind != StoreBrowser && s.kind != StoreWallet && s.kind != StoreSession && s.kind != StoreKeys && s.kind != StoreApp:
			return fmt.Errorf("store %s: unknown kind %q", s.id, s.kind)
		}
		if err := checkPath(s.root, nil); err != nil {
			return fmt.Errorf("store %s: %w", s.id, err)
		}
		if err := s.owner.check(); err != nil {
			return fmt.Errorf("store %s: %w", s.id, err)
		}
	}
	wseen := map[string]bool{}
	for _, w := range sys.wallets {
		switch {
		case w.id == "" || w.name == "" || w.site == "" || len(w.installs) == 0 || wseen[w.id]:
			return fmt.Errorf("wallet app %s: something missing, or listed twice", w.id)
		case (w.program == "") != (len(w.code) == 0):
			// Either a signed bundle checked whole (macOS: neither), or a
			// folder of files checked one by one (both).
			return fmt.Errorf("wallet app %s: a program needs its code files, and code files their program", w.id)
		case strings.ContainsAny(w.program+w.version, "/\\") || w.version == "." || w.version == "..":
			return fmt.Errorf("wallet app %s: program and version are names, not paths", w.id)
		}
		wseen[w.id] = true
		for _, in := range w.installs {
			if err := checkPath(in, nil); err != nil {
				return fmt.Errorf("wallet app %s: %w", w.id, err)
			}
		}
		for _, c := range w.code {
			if c == "" || strings.ContainsAny(c, "/\\") {
				return fmt.Errorf("wallet app %s: code %q isn't a file name pattern", w.id, c)
			}
		}
	}
	seen := map[string]bool{}
	for _, b := range sys.baits {
		if err := sys.checkBait(b, seen); err != nil {
			return fmt.Errorf("bait %s: %w", b.id, err)
		}
		seen[b.id] = true
	}
	return nil
}

func (sys *systemPlaces) checkBait(b *baitPlace, before map[string]bool) error {
	switch {
	case before[b.id]:
		return errors.New("listed twice")
	case b.name == "" || b.category == "" || b.description == "":
		return errors.New("no name, category or description")
	case b.kind != KindFile && b.kind != KindDecoy && b.kind != KindBeacon:
		return fmt.Errorf("unknown kind %q", b.kind)
	case len(b.files) == 0:
		return errors.New("no files")
	case b.profiles != "" && b.profiles != firefoxIndex:
		return fmt.Errorf("profiles: %q unknown", b.profiles)
	case b.inside != "" && b.within != "":
		return errors.New("inside and within: one or the other")
	case (b.inside == "" && b.within == "") != (len(b.hosts) == 0):
		return errors.New("inside (or within) and host go together")
	case b.within != "" && (b.experimental == "" || b.def || len(b.files) != 1 || !b.files[0].audit):
		return errors.New("within: an experimental bait, not chosen by default, of one watched file")
	case b.within != "" && b.experimental != "" && !innerSwitches[b.experimental]:
		return fmt.Errorf("experimental: %q isn't a switch ABA knows", b.experimental)
	case b.first && (b.inside == "" || b.profiles != "" || len(sys.pools[firstPool]) == 0):
		return errors.New("first: only for a fake profile inside a Chromium browser, with a first-profile pool")
	}
	for _, r := range b.requires {
		if !before[r] {
			return fmt.Errorf("requires %s, which isn't listed before it", r)
		}
	}
	own := map[string]bool{"root": b.root != "", "inside": b.inside != "", "user-data": b.userData != "", "within": b.within != ""}
	for _, r := range b.registry {
		if err := sys.checkRegistry(r, own); err != nil {
			return fmt.Errorf("registry %s: %w", r.key, err)
		}
	}
	for _, p := range append([]string{b.root, b.userData, b.inside, b.within}, append(b.markers, b.hosts...)...) {
		if p == "" {
			continue
		}
		if err := checkPath(p, nil); err != nil {
			return err
		}
	}
	for _, f := range b.files {
		if makers[f.maker] == nil {
			return fmt.Errorf("file %s: %q makes nothing the program knows", f.path, f.maker)
		}
		err := checkPath(f.path, func(tok string) error {
			name, arg, _ := strings.Cut(tok, ":")
			switch name {
			case "root", "inside", "user-data", "within":
				if !own[name] || arg != "" {
					return fmt.Errorf("{%s}, but the bait has no %s", tok, name)
				}
			case "pick":
				what, pool, ok := strings.Cut(arg, ":")
				if !ok || what == "" || sys.pools[pool] == nil {
					return fmt.Errorf("{%s}: no such pool", tok)
				}
			case "leveldb":
				what, def, ok := strings.Cut(arg, ":")
				if !ok || what == "" || filepath.Ext(def) == "" {
					return fmt.Errorf("{%s}: not {leveldb:<what>:<name>}", tok)
				}
			case "extra-profile":
				if b.inside == "" {
					return fmt.Errorf("{%s} for a bait that isn't inside an app", tok)
				}
			case "inner-first":
				if b.within == "" || arg == "" {
					return fmt.Errorf("{%s}: only {inner-first:<what>}, for a bait within an app's own folder", tok)
				}
			case "firefox-default", "decoy-browser":
			default:
				return fmt.Errorf("{%s} unknown", tok)
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("file %s: %w", f.path, err)
		}
	}
	return nil
}

// checkRegistry: a "registry" line is Windows', names a key of the
// person's own (HKCU, below Software) by its plain names, a value, how its
// path is written ("path" as Windows writes one, "slash-lower" in lower
// case with "/", the way some apps do) and a path like a file's folder.
func (sys *systemPlaces) checkRegistry(r regPlace, own map[string]bool) error {
	if sys.goos != "windows" {
		return errors.New("only Windows has a registry")
	}
	segs := strings.Split(r.key, "/")
	if len(segs) < 3 || segs[0] != "HKCU" || segs[1] != "Software" {
		return errors.New("not a key of the person's own (HKCU/Software/…)")
	}
	for _, s := range segs[2:] {
		if s == "" || s == "." || s == ".." || strings.ContainsAny(s, "{}\\*?") {
			return fmt.Errorf("%q isn't a plain key name", s)
		}
	}
	if r.style != "path" && r.style != "slash-lower" {
		return fmt.Errorf("style %q unknown", r.style)
	}
	return checkPath(r.path, func(tok string) error {
		if (tok == "root" || tok == "inside" || tok == "user-data") && own[tok] {
			return nil
		}
		return fmt.Errorf("{%s} isn't a folder of the bait's", tok)
	})
}

// bases are the folders a path may start with.
var bases = map[string]func(u config.UserInfo) string{
	"home":              func(u config.UserInfo) string { return u.Profile },
	"roaming":           func(u config.UserInfo) string { return u.RoamingAppData },
	"local":             func(u config.UserInfo) string { return u.LocalAppData },
	"documents":         func(u config.UserInfo) string { return u.Documents },
	"desktop":           func(u config.UserInfo) string { return u.Desktop },
	"program-files":     func(config.UserInfo) string { pf, _ := programFiles(); return pf },
	"program-files-x86": func(config.UserInfo) string { _, pf86 := programFiles(); return pf86 },
}

// checkPath: a path starts with one of bases or "/" (an absolute path), and
// has no "." or ".." in it; inner, if not nil, checks each other {…}.
func checkPath(p string, inner func(tok string) error) error {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		tok, isTok := placeToken(s)
		if i == 0 {
			switch {
			case s == "" && len(segs) > 1: // an absolute path
			case isTok && bases[tok] != nil:
			case isTok && inner != nil && (tok == "root" || tok == "inside" || tok == "user-data" || tok == "within" || tok == "decoy-browser"):
				if err := inner(tok); err != nil {
					return err
				}
			default:
				return fmt.Errorf("%q doesn't start with a folder ABA knows", p)
			}
			continue
		}
		switch {
		case s == "" || s == "." || s == "..":
			return fmt.Errorf("%q has an empty, . or .. part", p)
		case isTok && bases[tok] != nil:
			return fmt.Errorf("%q has {%s} inside it", p, tok)
		case isTok:
			if inner == nil {
				return fmt.Errorf("%q has {%s} in it", p, tok)
			}
			if err := inner(tok); err != nil {
				return err
			}
		case strings.ContainsAny(s, "{}"):
			return fmt.Errorf("%q: %q isn't a whole {…}", p, s)
		}
	}
	return nil
}

func placeToken(seg string) (string, bool) {
	if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
		return seg[1 : len(seg)-1], true
	}
	return "", false
}

// ---- from the file to the catalog ----

// specs is the system's catalog.
func (sys *systemPlaces) specs() []Spec {
	out := make([]Spec, 0, len(sys.baits))
	for _, b := range sys.baits {
		out = append(out, sys.spec(b))
	}
	return out
}

func (sys *systemPlaces) spec(b *baitPlace) Spec {
	s := Spec{ID: b.id, Name: b.name, Category: b.category, Kind: b.kind, Description: b.description, Caveat: b.caveat,
		Default: b.def, SharedSDK: b.sharedSDK, Hideable: b.hideable, Since: b.since, RequiresAny: b.requires,
		OwnerExes: b.owners, Signer: b.signer, Profiles: b.profiles, ProfileDir: filepath.FromSlash(b.profileDir)}
	if b.first {
		s.FirstNames = append([]string(nil), sys.pools[firstPool]...)
	}
	path := func(u config.UserInfo, p string) string { r, _ := sys.resolve(b, u, p); return r }
	paths := func(u config.UserInfo, ps []string) []string {
		out := make([]string, len(ps))
		for i, p := range ps {
			out[i] = path(u, p)
		}
		return out
	}
	if b.root != "" {
		s.Root = func(u config.UserInfo) string { return path(u, b.root) }
	}
	if len(b.markers) > 0 {
		s.Markers = func(u config.UserInfo) []string { return paths(u, b.markers) }
	}
	if b.inside != "" {
		s.Inside = func(u config.UserInfo) string { return path(u, b.inside) }
		s.Host = func(u config.UserInfo) []string { return paths(u, b.hosts) }
	}
	if b.within != "" {
		s.Within = func(u config.UserInfo) string { return path(u, b.within) }
		s.Host = func(u config.UserInfo) []string { return paths(u, b.hosts) }
		s.Experimental = b.experimental
	}
	if b.synced != "" {
		where := b.synced
		s.Synced = func(u config.UserInfo) string {
			if where == "desktop" {
				return syncedNote(u.Desktop)
			}
			return syncedNote(u.Documents)
		}
	}
	if len(b.registry) > 0 {
		s.Registry = func(u config.UserInfo) []RegSpec {
			out := make([]RegSpec, 0, len(b.registry))
			for _, r := range b.registry {
				data := path(u, r.path)
				if r.style == "slash-lower" {
					data = strings.ToLower(strings.ReplaceAll(data, `\`, "/"))
				}
				out = append(out, RegSpec{Key: strings.Join(strings.Split(r.key, "/")[1:], `\`), Value: r.value, Data: data})
			}
			return out
		}
	}
	s.Files = func(u config.UserInfo) []FileSpec {
		out := make([]FileSpec, 0, len(b.files))
		for _, f := range b.files {
			p, alt := sys.resolve(b, u, f.path)
			gen := makers[f.maker](u)
			if f.lf {
				gen = lf(gen)
			}
			out = append(out, FileSpec{Path: p, Audit: f.audit, Text: f.text, Gen: gen, Alt: alt})
		}
		return out
	}
	return s
}

// resolve is the path p of bait b for the person u (and, for a name picked
// from a pool, what Settle needs to pick another).
func (sys *systemPlaces) resolve(b *baitPlace, u config.UserInfo, p string) (string, *Alt) {
	segs := strings.Split(p, "/")
	parts := make([]string, 0, len(segs))
	var alt *Alt
	for i, s := range segs {
		tok, isTok := placeToken(s)
		if i == 0 && s == "" {
			parts = append(parts, string(filepath.Separator))
			continue
		}
		if !isTok {
			parts = append(parts, s)
			continue
		}
		name, arg, _ := strings.Cut(tok, ":")
		switch name {
		case "root":
			s, _ = sys.resolve(b, u, b.root)
		case "inside":
			s, _ = sys.resolve(b, u, b.inside)
		case "user-data":
			s, _ = sys.resolve(b, u, b.userData)
		case "within":
			s, _ = sys.resolve(b, u, b.within)
		case "inner-first":
			s = innerNames(u, arg)[0]
		case "decoy-browser":
			s = sys.browserUserData(u, u.DecoyBrowser)
		case "pick":
			what, pool, _ := strings.Cut(arg, ":")
			s, alt = varyFile(u, what, sys.pools[pool]...)
		case "leveldb":
			what, def, _ := strings.Cut(arg, ":")
			s = ldbName(u, what, def, filepath.Ext(def))
		case "extra-profile":
			if b.profiles == firefoxIndex {
				s = firefoxFolder(u, b.id)
			} else {
				s = ProfileFolder(u, b.id)
			}
		case "firefox-default":
			s = firefoxProfile(u)
		default:
			if base := bases[name]; base != nil {
				s = base(u)
			}
		}
		parts = append(parts, s)
	}
	return filepath.Join(parts...), alt
}

// hostBrowsers are the fake browsers that can hold a fake wallet extension
// (what a bait "requires"), in order of preference.
func (sys *systemPlaces) hostBrowsers() []string {
	var out []string
	for _, b := range sys.baits {
		out = appendNew(out, b.requires...)
	}
	return out
}

// browserUserData is the profile folder of fake browser id ("user-data"),
// or of the first of hostBrowsers for one that has none.
func (sys *systemPlaces) browserUserData(u config.UserInfo, id string) string {
	var first *baitPlace
	hosts := sys.hostBrowsers()
	for _, b := range sys.baits {
		if b.userData == "" {
			continue
		}
		if b.id == id {
			p, _ := sys.resolve(b, u, b.userData)
			return p
		}
		if len(hosts) > 0 && b.id == hosts[0] {
			first = b
		}
	}
	if first == nil {
		return ""
	}
	p, _ := sys.resolve(first, u, first.userData)
	return p
}

// WalletApp is a desktop wallet app as the bait places file lists it
// ("wallet-app"), with its install folders resolved for one person.
type WalletApp struct {
	ID, Name string
	// Site is the wallet's own web site, where it's to be installed from.
	Site string
	// Installs are where it may be installed: a folder, or (macOS) an app
	// bundle. Each may not exist.
	Installs []string
	// Version is a pattern of the names of the version folders in an
	// install ("app-*"); empty when the install folder is the version.
	Version string
	// Program is its main program's name, in the version folder; Code the
	// patterns of the names of its code files there and below. Both empty
	// on macOS: an app bundle is checked whole, by its signature.
	Program string
	Code    []string
}

// WalletApps are the wallet apps of this system the person u may have
// installed: none without the bait places file.
func WalletApps(u config.UserInfo) []WalletApp {
	if inUse == nil {
		return nil
	}
	var out []WalletApp
	for _, w := range inUse.wallets {
		a := WalletApp{ID: w.id, Name: w.name, Site: w.site, Version: w.version, Program: w.program, Code: append([]string(nil), w.code...)}
		for _, in := range w.installs {
			if p, _ := inUse.resolve(&baitPlace{}, u, in); filepath.IsAbs(p) || len(p) > 2 && p[1] == ':' {
				a.Installs = append(a.Installs, p)
			}
		}
		out = append(out, a)
	}
	return out
}

// extraStores are this system's real stores no bait stands in for.
func (sys *systemPlaces) extraStores(u config.UserInfo) []Store {
	var out []Store
	var packages *packageFolders
	for _, s := range sys.stores {
		if sys.goos == "windows" && strings.HasSuffix(s.id, "@store") {
			if packages == nil {
				packages = installedPackages(u)
			}
			out = append(out, packages.browserStores(sys, s)...)
			continue
		}
		root, _ := sys.resolve(&baitPlace{}, u, s.root)
		out = append(out, Store{ID: s.id, Name: s.name, Kind: s.kind, Root: root,
			Files: append([]string(nil), s.match...), Skip: append([]string(nil), s.skip...)})
	}
	return out
}

// ---- what makes each file ----

// makers make the contents of a bait file, by the name the file gives them.
var makers = map[string]func(u config.UserInfo) func(*Gen) []byte{
	"password-list":     always(grabbable(genPasswordsTxt)),
	"seed-phrase":       always(grabbable(genSeedTxt)),
	"backup-codes":      always(grabbable(genBackupCodes)),
	"keepass":           always(genKdbx),
	"local-state":       always(genLocalState),
	"login-data":        always(genLoginData),
	"cookies":           always(genCookies),
	"web-data":          always(genWebData),
	"preferences":       always(genPreferences),
	"metamask-log":      always(genMetamaskLog),
	"leveldb-current":   always(func(*Gen) []byte { return []byte("MANIFEST-000001\n") }),
	"leveldb-manifest":  always(genLevelDBManifest),
	"empty":             always(func(*Gen) []byte { return nil }),
	"exodus-seco":       always(genSeco),
	"exodus-passphrase": always(genExodusPassphrase),
	"electrum-wallet":   always(genElectrumWallet),
	"electrum-config": always(func(*Gen) []byte {
		return []byte("{\n    \"auto_connect\": true,\n    \"check_updates\": false,\n    \"config_version\": 3,\n    \"decimal_point\": 8,\n    \"is_maximized\": false,\n    \"oneserver\": false\n}")
	}),
	"atomic-log":       always(genAtomicLog),
	"telegram-tdf":     always(genTDF),
	"discord-ldb":      always(genDiscordLdb),
	"discord-web-log":  always(genDiscordWebLog),
	"filezilla-sites":  always(genSiteManager),
	"filezilla-recent": always(genRecentServers),
	"aws-credentials":  always(genAWSCredentials),
	"aws-config":       always(genAWSConfig),
	"git-credentials":  always(genGitCredentials),
	"ssh-key":          always(genSSHKey),
	"firefox-profiles-ini": func(u config.UserInfo) func(*Gen) []byte {
		return func(*Gen) []byte { return genProfilesIni(firefoxProfile(u)) }
	},
	// Linux: the profile folder right next to profiles.ini.
	"firefox-profiles-ini-flat": func(u config.UserInfo) func(*Gen) []byte {
		return func(*Gen) []byte {
			return bytes.ReplaceAll(genProfilesIni(firefoxProfile(u)), []byte("Path=Profiles/"), []byte("Path="))
		}
	},
	"firefox-logins":    always(genFirefoxLogins),
	"firefox-logins-db": always(genFirefoxLoginsDB),
	"firefox-key4":      always(genKey4),
	"firefox-cookies":   always(genMozCookies),
	"firefox-times": always(func(*Gen) []byte {
		return []byte(fmt.Sprintf(`{"created":%d,"firstUse":null}`, past(400).UnixMilli()))
	}),
	"gcloud-credentials": always(genGcloudCredentials),
	"gcloud-tokens":      always(genGcloudTokens),
	"gcloud-adc":         always(genGcloudADC),
	// Games and streaming (content_games.go).
	"discord-local-state": always(genDiscordLocalState),
	"steam-loginusers":    always(genSteamLoginUsers),
	"steam-config":        always(genSteamConfig),
	"steam-local":         always(genSteamLocal),
	"steam-sentry":        always(genSteamSentry),
	"roblox-cookies":      always(genRobloxCookies),
	"roblox-app-storage":  always(genRobloxAppStorage),
	"minecraft-accounts":  always(genMinecraftAccounts),
	"lunar-accounts":      always(genLunarAccounts),
	"obs-service":         always(genOBSService),
	"riot-settings":       always(genRiotSettings),
	"epic-settings":       always(genEpicSettings),
	"epic-settings-mac":   always(genEpicSettingsMac),
	// What remote-access trojans' password modules go for (content_rat.go).
	"thunderbird-logins": always(genThunderbirdLogins),
	"thunderbird-prefs":  always(genThunderbirdPrefs),
	"winscp-ini":         always(genWinSCPIni),
	"mremoteng":          always(genMRemoteNG),
	"rdp-file":           always(genRDPFile),
	"ovpn":               always(lf(genOVPN)),
	"bitwarden-data":     always(genBitwardenData),
	"cyberduck-bookmark": always(genCyberduckBookmark),
	"remmina":            always(genRemmina),
}

func always(gen func(*Gen) []byte) func(config.UserInfo) func(*Gen) []byte {
	return func(config.UserInfo) func(*Gen) []byte { return gen }
}

// lf gives a text bait Unix line endings.
func lf(gen func(*Gen) []byte) func(*Gen) []byte {
	return func(g *Gen) []byte { return bytes.ReplaceAll(gen(g), []byte("\r\n"), []byte("\n")) }
}
