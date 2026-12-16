package baits

// The real things the baits imitate.
//
// Every decoy in the catalog stands in for a real app's data, and every bait
// inside a real browser sits next to that browser's real profiles. So the
// catalog already knows where your real passwords, cookies, wallets and
// sessions are: next to the baits, or where a decoy would go if you didn't
// have the app. The flight recorder (package recorder) watches those real
// files, quietly, so that after a catch ABA can say whether the program that
// tripped a bait had already been at the real thing.
//
// Nothing here ever reads a real file. RealStores only names them; Resolve
// lists the ones that exist.

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// RecorderDirGone distinguishes a deleted Windows store folder from an
// unavailable account root. A redirected drive can be disconnected at
// cleanup. Keep its audit rule on record for the next attempt.
func RecorderDirGone(u config.UserInfo, dir string, err error) bool {
	if !errors.Is(err, os.ErrNotExist) || Refused(err) {
		return false
	}
	for _, root := range []string{u.Profile, u.Desktop, u.Documents, u.Downloads, u.LocalAppData, u.RoamingAppData} {
		if root != "" && paths.Same(dir, root) {
			return false
		}
	}
	return true
}

// Kinds of real store, for what to do about one that was read.
const (
	StoreBrowser = "browser" // saved passwords, cookies, the key that unlocks them
	StoreWallet  = "wallet"
	StoreSession = "session" // a logged-in app: Telegram, Discord
	StoreKeys    = "keys"    // SSH keys, cloud keys, saved git passwords, the system's password store
	StoreApp     = "app"     // other saved logins (FileZilla…)
)

// Store is one real app's secrets: a folder and the files in it that matter.
type Store struct {
	ID   string // the catalog ID it comes from, or a name of its own
	Name string // "your Chrome", "your Exodus wallet"
	Kind string
	Root string
	// Files are the files that matter, relative to Root, with "/" between
	// folders: "*" stands for any one folder or part of a name ("*/Login
	// Data" is Login Data in every profile).
	Files []string
	// Skip are folders under Root, in the same form, that hold baits (a fake
	// profile inside a real browser): never part of the real store.
	Skip []string
}

// chromiumSecrets and firefoxSecrets are the files of a Chromium-family
// browser (Chrome, Edge, Brave…) and of Firefox that hold what stealers
// take, in every profile: the key that unlocks the passwords and cookies,
// the passwords, cookies, saved cards, MetaMask's vault. extraStores are the
// real stores no bait stands in for. All three come from the bait places
// file (places.go): none without it.
func chromiumSecrets() []string {
	if inUse == nil {
		return nil
	}
	return inUse.chromium
}

func firefoxSecrets() []string {
	if inUse == nil {
		return nil
	}
	return inUse.firefox
}

func extraStores(u config.UserInfo) []Store {
	if inUse == nil {
		return nil
	}
	return inUse.extraStores(u)
}

// RealStores lists the real stores this person may have. planted lists the
// bait IDs that are planted now (not retired): a decoy that's planted means
// the real app isn't there, and its folder is fake.
//
// A browser profile bait planted inside a folder a planted decoy made (the
// fake Brave on a PC without Brave: the decoy's root is BraveSoftware, the
// profile baits go in BraveSoftware/Brave-Browser) isn't a real browser
// either: without this, the decoy's own Default profile counted as "your
// Brave" (the "I think I got hacked" list named a Brave that isn't there).
func RealStores(u config.UserInfo, planted map[string]bool) []Store {
	// The folders of planted decoys are fake, and so is any browser a fake
	// profile would be planted in there: with Brave missing, the Brave decoy
	// makes Brave's folder, and brave-profile's "real Brave" in it would be
	// the decoy's own files (the recovery list said "MetaMask (Vivaldi)" and
	// "Brave" on a Mac that had neither).
	var fake []string
	for _, s := range Catalog {
		if s.Inside == nil && s.Root != nil && s.Kind != KindFile && planted[s.ID] {
			if r := s.Root(u); r != "" {
				fake = append(fake, r)
			}
		}
	}
	inFake := func(root string) bool {
		for _, f := range fake {
			if paths.Same(root, f) || paths.Under(root, f) {
				return true
			}
		}
		return false
	}
	var out []Store
	for _, s := range Catalog {
		var st Store
		var ok bool
		switch {
		case s.Inside != nil:
			st, ok = insideStore(s, u)
			if ok && inFake(st.Root) {
				ok = false
			}
		case s.Root != nil && s.Kind != KindFile && !planted[s.ID]:
			st, ok = decoyStore(s, u)
		}
		if ok {
			out = append(out, st)
		}
	}
	out = append(out, extraStores(u)...)
	return dedupe(firefoxFamily(out)) // (firefoxfamily.go)
}

// underAny: p is one of roots or inside one.
func underAny(p string, roots []string) bool {
	p = filepath.Clean(p)
	for _, r := range roots {
		if p == r || strings.HasPrefix(p, r+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// insideStore is the real browser a bait profile was (or would be) planted in.
func insideStore(s Spec, u config.UserInfo) (Store, bool) {
	root := s.Inside(u)
	if root == "" {
		return Store{}, false
	}
	app := s.Name
	if _, after, ok := strings.Cut(app, " inside your "); ok {
		app = after // ("extra profile inside your Chrome", "first-in-line profile inside your Chrome")
	}
	st := Store{ID: s.ID, Name: "your " + app, Kind: StoreBrowser, Root: root}
	if s.profilesFile() == firefoxIndex {
		sub := ""
		if s.ProfileDir != "" {
			sub = filepath.ToSlash(s.ProfileDir) + "/"
		}
		for _, f := range firefoxSecrets() {
			st.Files = append(st.Files, sub+f)
		}
		st.Skip = []string{sub + firefoxFolder(u, s.ID)}
		return st, true
	}
	st.Files = append([]string(nil), chromiumSecrets()...)
	st.Skip = []string{ProfileFolder(u, s.ID)}
	return st, true
}

var seqName = regexp.MustCompile(`^\d{6}\.(log|ldb)$`)

// decoyStore is where the real app a decoy imitates keeps its data: the
// decoy's own files, with the parts that differ from one person to the next
// (the profile folder, LevelDB's numbered files) left open.
func decoyStore(s Spec, u config.UserInfo) (Store, bool) {
	root := s.Root(u)
	if root == "" {
		return Store{}, false
	}
	files := s.Files(u)
	if len(files) == 1 && paths.Same(files[0].Path, root) {
		root = filepath.Dir(root) // the store is a single file (~/.git-credentials)
	}
	kind := storeKind(s)
	st := Store{ID: s.ID, Name: "your " + s.Name, Kind: kind, Root: root}
	seen := map[string]bool{}
	for _, f := range files {
		if !f.Audit {
			continue
		}
		if kind == StoreBrowser && strings.Contains(filepath.ToSlash(f.Path), "/Local Storage/") {
			// The sites' own storage (a fake browser's Discord login): a
			// bait's lure, not one of the stores the recorder watches in a
			// real browser, which writes and reads it all day.
			continue
		}
		rel, err := filepath.Rel(root, f.Path)
		if err != nil || strings.HasPrefix(rel, "..") {
			continue
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		for i, p := range parts {
			switch {
			case p == "Default" || p == firefoxProfile(u) || strings.HasSuffix(p, ".default-release") || strings.HasSuffix(p, ".default"):
				parts[i] = "*"
			case i == len(parts)-1 && seqName.MatchString(p):
				parts[i] = "*" + filepath.Ext(p)
			case i == len(parts)-1 && f.Alt != nil:
				// A name picked for this install (Steam's ssfn file): the
				// real one is any name the pool's have in common.
				parts[i] = poolPrefix(f.Alt.Pool) + "*"
			}
		}
		pat := strings.Join(parts, "/")
		if !seen[pat] {
			seen[pat] = true
			st.Files = append(st.Files, pat)
		}
	}
	if st.Kind == StoreBrowser {
		if strings.Contains(strings.ToLower(s.Name), "firefox") {
			st.Files = appendNew(st.Files, prefixed(st.Files, firefoxSecrets())...)
		} else {
			st.Files = appendNew(st.Files, prefixed(st.Files, chromiumSecrets())...)
		}
	}
	return st, len(st.Files) > 0
}

// poolPrefix is what every name of a pool starts with.
func poolPrefix(pool []string) string {
	if len(pool) == 0 {
		return ""
	}
	pre := pool[0]
	for _, n := range pool[1:] {
		for !strings.HasPrefix(n, pre) {
			pre = pre[:len(pre)-1]
		}
	}
	return pre
}

// prefixed puts the folder the decoy's own patterns are in ("User Data/",
// "Opera Stable/") in front of a browser's usual secrets.
func prefixed(have, secrets []string) []string {
	prefix := ""
	for _, h := range have {
		if i := strings.Index(h, "*/"); i > 0 {
			prefix = h[:i]
			break
		}
		if strings.HasSuffix(h, "Local State") && h != "Local State" {
			prefix = strings.TrimSuffix(h, "Local State")
			break
		}
	}
	out := make([]string, len(secrets))
	for i, s := range secrets {
		out[i] = prefix + s
	}
	return out
}

func appendNew(xs []string, add ...string) []string {
	for _, a := range add {
		found := false
		for _, x := range xs {
			found = found || x == a
		}
		if !found {
			xs = append(xs, a)
		}
	}
	return xs
}

func storeKind(s Spec) string {
	switch s.Category {
	case "Browsers":
		return StoreBrowser
	case "Wallets":
		return StoreWallet
	case "Credentials":
		return StoreKeys
	}
	if s.ID == "telegram" || s.ID == "discord" || strings.HasPrefix(s.ID, "discord-") {
		return StoreSession
	}
	return StoreApp
}

// dedupe keeps one store per folder: a browser both a decoy and a bait
// profile know about is listed once (the bait profile's, which knows its
// fake folder).
func dedupe(in []Store) []Store {
	var out []Store
	for _, s := range in {
		dup := false
		for i, o := range out {
			if paths.Same(o.Root, s.Root) || paths.Under(o.Root, s.Root) || paths.Under(s.Root, o.Root) {
				if o.Kind == s.Kind && sameApp(o, s) {
					if len(o.Skip) == 0 && len(s.Skip) > 0 {
						out[i] = s
					} else if len(s.Skip) > 0 && paths.Same(o.Root, s.Root) {
						// Two fake profiles in one real browser (the extra one
						// and the first-in-line one): neither is real.
						out[i].Skip = appendNew(append([]string(nil), o.Skip...), s.Skip...)
					} else if len(o.Skip) == 0 && len(s.Skip) == 0 && paths.Same(o.Root, s.Root) {
						// One app's folder named twice (Linux's gcloud: the decoy
						// knows its token databases, the developer keys' store
						// the file every Google SDK reads): one store, every
						// file of both.
						out[i].Files = appendNew(append([]string(nil), o.Files...), s.Files...)
					}
					dup = true
					break
				}
			}
		}
		if !dup {
			out = append(out, s)
		}
	}
	return out
}

func sameApp(a, b Store) bool {
	return strings.EqualFold(firstWord(a.Name), firstWord(b.Name))
}

func firstWord(name string) string {
	f := strings.Fields(strings.TrimPrefix(name, "your "))
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// Matches reports whether path is one of the store's files (and not in a
// folder holding baits).
func (s Store) Matches(path string) bool {
	if !paths.Under(path, s.Root) {
		return false
	}
	rel, err := filepath.Rel(s.Root, path)
	if err != nil {
		return false
	}
	rel = filepath.ToSlash(rel)
	for _, sk := range s.Skip {
		if matchRel(sk, rel, true) {
			return false
		}
	}
	for _, f := range s.Files {
		if matchRel(f, rel, false) {
			return true
		}
	}
	return false
}

// matchRel matches a pattern of Store.Files against a path relative to the
// store's root, one folder at a time. prefix: the pattern only has to match
// the start of the path (a folder and everything in it).
func matchRel(pattern, rel string, prefix bool) bool {
	ps, rs := strings.Split(pattern, "/"), strings.Split(rel, "/")
	if len(rs) < len(ps) || (!prefix && len(rs) != len(ps)) {
		return false
	}
	for i, p := range ps {
		a, b := p, rs[i]
		if paths.FoldsCase() {
			a, b = strings.ToLower(a), strings.ToLower(b)
		}
		if ok, err := filepath.Match(a, b); err != nil || !ok {
			return false
		}
	}
	return true
}

// Resolve lists the store's files that exist now, sorted.
func (s Store) Resolve() []string {
	if _, err := os.Stat(s.Root); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range s.Files {
		found, _ := filepath.Glob(filepath.Join(globEscape(s.Root), filepath.FromSlash(f)))
		for _, p := range found {
			if seen[p] || !s.Matches(p) {
				continue
			}
			if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// globEscape keeps the characters glob gives a meaning to as they are, in a
// folder name that has them.
func globEscape(p string) string {
	if !strings.ContainsAny(p, "*?[") {
		return p
	}
	if paths.FoldsCase() && filepath.Separator == '\\' {
		// Windows has no escape character in globs: a "[" is matched by "[[]".
		r := strings.NewReplacer("[", "[[]", "*", "[*]", "?", "[?]")
		return r.Replace(p)
	}
	r := strings.NewReplacer(`\`, `\\`, "[", `\[`, "*", `\*`, "?", `\?`)
	return r.Replace(p)
}

// Dirs lists the folders that exist now and can hold the store's files
// (every profile folder of a browser, a wallet's folder): watchers that
// watch folders rather than files watch these. Folders holding baits are
// left out.
func (s Store) Dirs() []string {
	if _, err := os.Stat(s.Root); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, f := range s.Files {
		d := path.Dir(f)
		var found []string
		if d == "." {
			found = []string{s.Root}
		} else {
			found, _ = filepath.Glob(filepath.Join(globEscape(s.Root), filepath.FromSlash(d)))
		}
		for _, p := range found {
			if seen[p] {
				continue
			}
			if fi, err := os.Stat(p); err != nil || !fi.IsDir() {
				continue
			}
			rel, _ := filepath.Rel(s.Root, p)
			skip := false
			for _, sk := range s.Skip {
				skip = skip || (rel != "." && matchRel(sk, filepath.ToSlash(rel), true))
			}
			if skip {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// Prefixes are the longest fixed beginnings of the store's file paths (the
// root, and each pattern up to its first wildcard): a path that's one of the
// store's files starts with one of them. Watchers that can only match text
// cheaply look for these.
func (s Store) Prefixes() []string {
	var out []string
	for _, f := range s.Files {
		parts := strings.Split(f, "/")
		var fixed []string
		for _, p := range parts {
			if strings.ContainsAny(p, "*?[") {
				break
			}
			fixed = append(fixed, p)
		}
		pre := s.Root
		if len(fixed) > 0 {
			pre = filepath.Join(append([]string{s.Root}, fixed...)...)
		}
		if len(fixed) < len(parts) {
			pre += string(filepath.Separator)
		}
		out = appendNew(out, pre)
	}
	// One that starts with another adds nothing.
	var keep []string
	for _, a := range out {
		covered := false
		for _, b := range out {
			covered = covered || (a != b && strings.HasPrefix(a, b) && strings.HasSuffix(b, string(filepath.Separator)))
		}
		if !covered {
			keep = append(keep, a)
		}
	}
	sort.Strings(keep)
	return keep
}

// StoreFor says which of stores path belongs to.
func StoreFor(stores []Store, path string) (Store, bool) {
	for _, s := range stores {
		if s.Matches(path) {
			return s, true
		}
	}
	return Store{}, false
}
