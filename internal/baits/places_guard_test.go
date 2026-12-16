package baits

import (
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"unicode"
)

// The bait places stay out of the program: no string in ABA's Go code (nor
// in the app's pages) names where an app keeps its secrets, the way
// bait-places.txt does. A program carrying that list is what antivirus
// engines take for a password stealer: Kaspersky called ABA for macOS one
// (HEUR:Trojan-PSW.OSX.Agent.b) while it carried it (places.go). Tests may
// name them: they never go into a program.
//
// What's looked for comes from bait-places.txt itself (placeNeedles):
//
//   - runs of two or more folder and file names from its paths ("Google/
//     Chrome/User Data", with "/" and with "\"), anywhere in a string;
//   - the names in the paths of real stores and baits' files that can only
//     be a place ("Telegram Desktop", "exodus.wallet", "Brave-Browser",
//     "login.keychain-db", the wallet extension's ID…), as a whole string or
//     a whole part of a path in one: code that wrote a place out a folder at
//     a time, the way the catalog used to (j(dir, "Telegram Desktop",
//     "tdata")), is caught too. Words of everyday use ("Default", "Cookies",
//     "discord") on their own aren't.
//
// Not looked at: code built only for the screens' design previews (the
// "preview" build tag), and the app's translations, which translate the
// baits' descriptions ("Fake seed.seco + passphrase.json."): sentences, not
// a list of places. allowedPlaces are the few strings that are fine where
// they are.
func TestNoBaitPlacesShip(t *testing.T) {
	runs, names := placeNeedles(t)
	if len(runs) < 100 || len(names) < 30 {
		t.Fatalf("only %d runs and %d names to look for: is bait-places.txt read right?", len(runs), len(names))
	}
	for _, want := range []string{"Library/Keychains", `Google\Chrome\User Data`, "Exodus/exodus.wallet/seed.seco"} {
		if !slices.Contains(runs, want) {
			t.Errorf("%q isn't looked for", want)
		}
	}
	for _, want := range []string{"login.keychain-db", "Cookies.binarycookies", "nkbihfbeogaeaoehlefnkodbefgpgknn", "Telegram Desktop",
		"Login Data For Account", "logins.json", "exodus.wallet", "Brave-Browser", "D877F783D5D3EF8C"} {
		if !slices.Contains(names, want) {
			t.Errorf("%q isn't looked for", want)
		}
	}
	root := filepath.Join("..", "..")
	checked := 0
	for _, dir := range []string{"cmd", "internal", "third_party"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			name := d.Name()
			if d.IsDir() {
				if name == "testdata" || name == "uitest" || name == "node_modules" || name == "vendor" || name == "i18n" {
					return fs.SkipDir
				}
				return nil
			}
			var lits []string
			switch {
			case strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go"):
				var ships bool
				if lits, ships = goStrings(t, p); !ships {
					return nil
				}
			case strings.Contains(filepath.ToSlash(p), "/frontend/") && (strings.HasSuffix(name, ".js") || strings.HasSuffix(name, ".html")):
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				lits = []string{string(b)}
			default:
				return nil
			}
			checked++
			file := filepath.ToSlash(rel(root, p))
			for _, l := range lits {
				for _, n := range runs {
					if strings.Contains(l, n) && !allowedPlaces[file+": "+n] {
						t.Errorf("%s names a bait place (%q, from bait-places.txt): the places stay out of the program; read them from the bait places instead", file, n)
					}
				}
				for _, n := range names {
					if namesPart(l, n) && !allowedPlaces[file+": "+n] {
						t.Errorf("%s names a bait place (%q, from bait-places.txt): the places stay out of the program; read them from the bait places instead", file, n)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 100 {
		t.Fatalf("only %d files checked: is the walk looking in the right place?", checked)
	}
}

// namesPart: s is n, or has n as a whole part of a path in it ("…/n",
// "n\…").
func namesPart(s, n string) bool {
	for i := 0; i < len(s); {
		k := strings.Index(s[i:], n)
		if k < 0 {
			return false
		}
		a, b := i+k, i+k+len(n)
		before := a == 0 || s[a-1] == '/' || s[a-1] == '\\'
		after := b == len(s) || s[b] == '/' || s[b] == '\\'
		if before && after {
			return true
		}
		i = a + 1
	}
	return false
}

// allowedPlaces are strings that name a bait place where that's fine:
// "<file>: <what>".
var allowedPlaces = map[string]bool{
	// Microsoft's WebView2 download page (the app-window repair's words),
	// a web address, not a place on disk.
	`internal/appsec/runtimefix.go: microsoft-edge`: true,
	// Browsers' program names on Linux, for what an alert calls the program.
	"internal/alerts/alerts.go: google-chrome": true,
	// Telegram's program name on Linux (a place too since its snap's
	// folder is a store: snap/telegram-desktop).
	"internal/classify/readers_linux.go: telegram-desktop": true,
	"internal/alerts/alerts.go: microsoft-edge":            true,
	// What the AWS bait token's alert says, in a sentence.
	"internal/install/install.go: .aws/credentials": true,
	// The reader kinds on macOS: the apps' names, to know a genuine browser
	// or chat app when it opens something.
	"internal/classify/readers_darwin.go: Microsoft Edge":   true,
	"internal/classify/readers_darwin.go: Telegram Desktop": true,
	// How it got here: the browsers' program names on Linux, for which app
	// a download stamp names (the quarantine's agent).
	"internal/origin/story.go: google-chrome":  true,
	"internal/origin/story.go: microsoft-edge": true,
	// The WebView2 download page in a problem's steps: a web address.
	"internal/plainerr/words.go: microsoft-edge": true,
}

func rel(root, p string) string {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return p
	}
	return r
}

// goStrings are the string literals of the Go file at p (comments aren't
// in a program), and whether the file goes into a program at all (not if
// it's only built with the "preview" tag).
func goStrings(t *testing.T, p string) ([]string, bool) {
	f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.SkipObjectResolution|parser.ParseComments)
	if err != nil {
		t.Fatalf("%s: %v", p, err)
	}
	for _, g := range f.Comments {
		for _, c := range g.List {
			if x, err := constraint.Parse(c.Text); err == nil && !x.Eval(func(tag string) bool { return tag != "preview" }) {
				return nil, false
			}
		}
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
			if s, err := strconv.Unquote(l.Value); err == nil {
				out = append(out, s)
			}
		}
		return true
	})
	return out, true
}

// everyday are folder and file names too common to be a bait place on
// their own, and generic runs of folders everything uses.
var (
	everyday = map[string]bool{
		"Default": true, "Profiles": true, "Preferences": true, "CURRENT": true, "LOCK": true, "config": true,
		"Applications": true, "Contents": true, "MacOS": true, "Application": true, "Programs": true, "Library": true,
		"Local State": true, "Cookies": true, "Network": true, "Web Data": true, "Login Data": true, "Local Storage": true,
		"leveldb": true, "credentials": true, "profiles.ini": true, "times.json": true, "User Data": true,
		"Microsoft": true, "Google": true, "Chrome": true, "Credentials": true, "MANIFEST-000001": true,
		"config.json": true, // (Docker's login file: every other program's settings file too)
		// Every Mac app's data folder; every Mozilla app's settings file
		// (Firefox's, and Thunderbird's decoy's).
		"Application Support": true, "prefs.js": true,
	}
	// "Local Storage/leveldb" is where every Chromium browser and Electron
	// app keeps its sites' storage: not one app's place on its own.
	generic = map[string]bool{".local/share": true, "Local Storage/leveldb": true}
)

// placeName: a name from a place's path that can only be a place: not a
// word of everyday use, and not a plain word (a name with a space, dot,
// dash, underscore or digit in it, or a capital inside: "BraveSoftware").
func placeName(s string) bool {
	if everyday[s] || len(s) < 5 || (strings.HasPrefix(s, ".") && !strings.Contains(s[1:], ".")) {
		return false
	}
	for i, r := range s {
		if r == ' ' || r == '.' || r == '-' || r == '_' || unicode.IsDigit(r) || (i > 0 && unicode.IsUpper(r)) {
			return true
		}
	}
	return false
}

// placeNeedles are what TestNoBaitPlacesShip looks for: runs of names, and
// names alone.
func placeNeedles(t *testing.T) (runs, names []string) {
	b, err := os.ReadFile(PlacesFileName)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePlaces(b)
	if err != nil {
		t.Fatal(err)
	}
	runSet, nameSet := map[string]bool{}, map[string]bool{}
	// secret: a place where secrets are (a real store, a bait's file), not
	// where a program is installed (a marker or a host).
	addPath := func(path string, secret bool) {
		var lit []string
		flush := func() {
			if len(lit) >= 2 && !generic[strings.Join(lit, "/")] {
				runSet[strings.Join(lit, "/")] = true
				runSet[strings.Join(lit, `\`)] = true
			}
			lit = nil
		}
		for _, s := range strings.Split(path, "/") {
			if _, isTok := placeToken(s); isTok || s == "" || strings.ContainsAny(s, "*?[") {
				flush()
				continue
			}
			lit = append(lit, s)
			if secret && placeName(s) {
				nameSet[s] = true
			}
		}
		flush()
	}
	for _, sys := range p.systems {
		// A browser's secrets: every name in them that isn't an everyday
		// word is one (the wallet extension's ID…).
		for _, s := range append(append(append([]string(nil), sys.chromium...), sys.firefox...), sys.passwords...) {
			addPath(s, true)
			for _, part := range strings.Split(s, "/") {
				if !everyday[part] && len(part) >= 5 && !strings.ContainsAny(part, "*?[") {
					nameSet[part] = true
				}
			}
		}
		for _, st := range sys.stores {
			addPath(st.root, true)
			for _, m := range st.match {
				addPath(st.root+"/"+m, true)
			}
		}
		for _, bt := range sys.baits {
			for _, x := range append(append([]string(nil), bt.markers...), bt.hosts...) {
				addPath(x, false)
			}
			// A file's whole path, its bait's folder written out: runs that
			// start in the bait's own folder ("Telegram Desktop/tdata").
			expand := strings.NewReplacer("{root}", bt.root, "{inside}", bt.inside, "{user-data}", bt.userData)
			for _, x := range []string{bt.root, bt.userData, bt.inside} {
				addPath(x, true)
			}
			for _, f := range bt.files {
				addPath(expand.Replace(f.path), true)
			}
		}
	}
	for n := range runSet {
		runs = append(runs, n)
	}
	for n := range nameSet {
		names = append(names, n)
	}
	sort.Strings(runs)
	sort.Strings(names)
	return runs, names
}
