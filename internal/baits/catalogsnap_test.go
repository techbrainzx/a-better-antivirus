package baits

// A snapshot of every system's catalog and real-store lists, as the program
// works them out for a few made-up people: where each bait goes, what its
// files hold, which apps own it, which real stores are watched.
//
// testdata/catalog-snapshot-<os>.json were made from the catalog as it was
// written out in Go (main at 082019b7), before it moved to the data file
// (bait-places.txt), and the catalog read from the data file must still
// come out exactly the same: TestCatalogSnapshot. Paths are written with
// "/" (so that every system's catalog can be checked on any system: the
// Windows one's "\" count as folder separators too, wherever it's made)
// and each file's contents as the SHA-256 of what it's made with a fixed
// random seed at a fixed time.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/cryptotest"
	"testing/synctest"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

type snapFile struct {
	Path    string   `json:"path"`
	Audit   bool     `json:"audit,omitempty"`
	Text    bool     `json:"text,omitempty"`
	AltWhat string   `json:"altWhat,omitempty"`
	AltPool []string `json:"altPool,omitempty"`
	Content string   `json:"content"`
}

type snapSpec struct {
	ID            string     `json:"id"`
	Name          string     `json:"name"`
	Category      string     `json:"category"`
	Kind          string     `json:"kind"`
	Description   string     `json:"description"`
	Caveat        string     `json:"caveat,omitempty"`
	Default       bool       `json:"default,omitempty"`
	SharedSDK     bool       `json:"sharedSDK,omitempty"`
	Adopt         bool       `json:"adopt,omitempty"`
	Since         int        `json:"since,omitempty"`
	RequiresAny   []string   `json:"requiresAny,omitempty"`
	OwnerExes     []string   `json:"ownerExes,omitempty"`
	Signer        string     `json:"signer,omitempty"`
	Profiles      string     `json:"profiles,omitempty"`
	ProfileDir    string     `json:"profileDir,omitempty"`
	Root          *string    `json:"root,omitempty"`
	Markers       []string   `json:"markers,omitempty"`
	HasMarkers    bool       `json:"hasMarkers,omitempty"`
	Inside        *string    `json:"inside,omitempty"`
	Host          []string   `json:"host,omitempty"`
	HasHost       bool       `json:"hasHost,omitempty"`
	Synced        bool       `json:"synced,omitempty"`
	Files         []snapFile `json:"files"`
	OwnerDirs     []string   `json:"ownerDirs,omitempty"`
	ProfilesIndex string     `json:"profilesIndex,omitempty"`
	Registry      []RegSpec  `json:"registry,omitempty"`
}

type snapUser struct {
	Specs           []snapSpec          `json:"specs"`
	BrowserUserData map[string]string   `json:"browserUserData"`
	Stores          []Store             `json:"stores"`
	StoresPlanted   []Store             `json:"storesPlanted"`
	ChooseHost      map[string]string   `json:"chooseHost"`
	Dependents      map[string][]string `json:"dependents"`
	Categories      []string            `json:"categories"`
}

// snapUsers are the made-up people: an install from before per-install
// names, and two with names of their own (one with picks Settle changed and
// fake profiles already placed).
func snapUsers() map[string]config.UserInfo {
	base := config.UserInfo{SID: "S-1-5-21-1", Name: "ann", Profile: "/U/home", Desktop: "/U/home/Desktop", Documents: "/U/home/Documents",
		Downloads: "/U/home/Downloads", LocalAppData: "/U/local", RoamingAppData: "/U/roam"}
	u1, u2 := base, base
	u1.Variant, u1.DecoyBrowser = "alpha", "yandex"
	u2.Variant, u2.DecoyBrowser = "beta", "brave"
	u2.Names = map[string]string{"seed": "seed phrase.txt", "passwords-home": "pass.txt", "ssh": "id_rsa.old"}
	u2.Embedded = map[string]string{"chrome-profile": "Profile 31", "firefox-profile": "abcd1234.default-release-1", "brave-profile": "Profile 27"}
	return map[string]config.UserInfo{"old": base, "alpha": u1, "beta": u2}
}

func slashes(s string) string { return strings.ReplaceAll(s, `\`, "/") }

func slashesAll(xs []string) []string {
	if xs == nil {
		return nil
	}
	out := make([]string, len(xs))
	for i, x := range xs {
		out[i] = slashes(x)
	}
	return out
}

func slashStores(in []Store) []Store {
	out := make([]Store, len(in))
	for i, s := range in {
		s.Root = slashes(s.Root)
		s.Files = slashesAll(s.Files)
		s.Skip = slashesAll(s.Skip)
		out[i] = s
	}
	return out
}

// catalogSnapshot is the snapshot of the catalog in use (Catalog and the
// functions that work on it), as JSON.
func catalogSnapshot(t *testing.T) []byte {
	persona := &Gen{First: "Jordan", Last: "Marsh", Email: "jordan.marsh@proton.me", User: "jmarsh", Year: 1991,
		Beacon: map[string]map[string]string{}}
	out := map[string]snapUser{}
	for name, u := range snapUsers() {
		su := snapUser{BrowserUserData: map[string]string{}, ChooseHost: map[string]string{}, Dependents: map[string][]string{}, Categories: Categories()}
		for _, id := range []string{"", "vivaldi", "yandex", "brave"} {
			su.BrowserUserData[id] = slashes(BrowserUserData(u, id))
		}
		for _, sel := range [][]string{nil, {"brave"}, {"brave", "yandex"}, {"vivaldi", "yandex", "brave"}, {"opera"}} {
			m := map[string]bool{}
			for _, s := range sel {
				m[s] = true
			}
			su.ChooseHost[strings.Join(sel, ",")] = ChooseHost(m)
		}
		planted := map[string]bool{}
		for _, s := range Catalog {
			su.Dependents[s.ID] = DependentsOf(s.ID)
			if s.Root != nil && s.Kind != KindFile {
				planted[s.ID] = true
			}
			sp := snapSpec{ID: s.ID, Name: s.Name, Category: s.Category, Kind: s.Kind, Description: s.Description, Caveat: s.Caveat,
				Default: s.Default, SharedSDK: s.SharedSDK, Adopt: s.Adopt, Since: s.Since, RequiresAny: s.RequiresAny,
				OwnerExes: s.OwnerExes, Signer: s.Signer, Profiles: s.Profiles, ProfileDir: slashes(s.ProfileDir),
				Synced: s.Synced != nil, OwnerDirs: slashesAll(OwnerDirs(s, u)), ProfilesIndex: slashes(ProfilesIndex(s, u))}
			if s.Root != nil {
				r := slashes(s.Root(u))
				sp.Root = &r
			}
			if s.Markers != nil {
				sp.HasMarkers, sp.Markers = true, slashesAll(s.Markers(u))
			}
			if s.Inside != nil {
				r := slashes(s.Inside(u))
				sp.Inside = &r
			}
			if s.Host != nil {
				sp.HasHost, sp.Host = true, slashesAll(s.Host(u))
			}
			if s.Registry != nil {
				for _, r := range s.Registry(u) {
					r.Data = slashes(r.Data)
					sp.Registry = append(sp.Registry, r)
				}
			}
			if s.Files != nil {
				for _, f := range s.Files(u) {
					sf := snapFile{Path: slashes(f.Path), Audit: f.Audit, Text: f.Text}
					if f.Alt != nil {
						sf.AltWhat, sf.AltPool = f.Alt.What, f.Alt.Pool
					}
					sf.Content = genSum(t, f.Gen, persona)
					sp.Files = append(sp.Files, sf)
				}
			}
			su.Specs = append(su.Specs, sp)
		}
		su.Stores = slashStores(RealStores(u, nil))
		su.StoresPlanted = slashStores(RealStores(u, planted))
		out[name] = su
	}
	b, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// genSum is the SHA-256 of what gen makes, with the same random numbers
// and the same clock every time.
func genSum(t *testing.T, gen func(*Gen) []byte, persona *Gen) string {
	if gen == nil {
		return "nil"
	}
	var sum string
	time.Local = time.UTC
	synctest.Test(t, func(t *testing.T) {
		cryptotest.SetGlobalRandom(t, 7)
		g := *persona
		b := gen(&g)
		h := sha256.Sum256(b)
		sum = hex.EncodeToString(h[:])
	})
	return sum
}

// The catalog read from bait-places.txt is, for every system, the one that
// was written out in Go: the same baits in the same places, the same owners,
// the same files with the same contents, the same real stores.
func TestCatalogSnapshot(t *testing.T) {
	b, err := os.ReadFile(PlacesFileName)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePlaces(b)
	if err != nil {
		t.Fatal(err)
	}
	defer usePlaces(inUseFile, runtime.GOOS)
	pf := programFiles
	defer func() { programFiles = pf }()
	programFiles = func() (string, string) { return "/PF", "/PF86" }
	for _, goos := range []string{"windows", "darwin", "linux"} {
		want, err := os.ReadFile(filepath.Join("testdata", "catalog-snapshot-"+goos+".json"))
		if err != nil {
			t.Fatal(err)
		}
		want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")) // (a Windows checkout may have CRLF)
		usePlaces(p, goos)
		got := catalogSnapshot(t)
		if !bytes.Equal(got, want) {
			out := filepath.Join(os.TempDir(), "aba-catalog-snapshot-"+goos+".json")
			os.WriteFile(out, got, 0o644)
			t.Errorf("%s: the catalog from bait-places.txt isn't the one from before (diff %s %s)", goos, filepath.Join("testdata", "catalog-snapshot-"+goos+".json"), out)
		}
	}
}
