package baits

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// inUseFile is bait-places.txt, as every test of this package uses it.
var inUseFile *places

func TestMain(m *testing.M) {
	b, err := os.ReadFile(PlacesFileName)
	if err == nil {
		inUseFile, err = parsePlaces(b)
	}
	if err != nil {
		panic(err)
	}
	usePlaces(inUseFile, runtime.GOOS)
	os.Exit(m.Run())
}

func TestPlacesSHA256(t *testing.T) {
	b, err := os.ReadFile(PlacesFileName)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if got := hex.EncodeToString(sum[:]); got != PlacesSHA256 {
		t.Fatalf("bait-places.txt changed: set PlacesSHA256 in places_sum.go to %s", got)
	}
}

// withNoPlaces runs f as a program without bait places would (none was
// ever read), and puts the source tree's back afterwards.
func withNoPlaces(t *testing.T, f func()) {
	t.Helper()
	inUse, Catalog, placesErr = nil, nil, errors.New("the list of bait places hasn't been read")
	defer usePlaces(inUseFile, runtime.GOOS)
	f()
}

// A file that's missing, or isn't this version's own (changed by a byte,
// another version's, too big, damaged), is refused: nothing in it is
// used, and the list in use stays.
func TestPlacesRefusedKeepTheListInUse(t *testing.T) {
	good, err := os.ReadFile(PlacesFileName)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	before := len(Catalog)
	if before < 20 {
		t.Fatalf("only %d baits in use", before)
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// One store moved somewhere else: a list someone else made could move
	// the baits, or blind ABA to a real store.
	i := bytes.Index(good, []byte("\nstore "))
	if i < 0 {
		t.Fatal("no store in bait-places.txt")
	}
	moved := append(append(append([]byte{}, good[:i+1]...), []byte("# moved\n")...), good[i+1:]...)
	for _, c := range []struct {
		name string
		path string
		want error
	}{
		{"missing", filepath.Join(dir, "none.txt"), fs.ErrNotExist},
		{"changed", write("changed.txt", moved), ErrNotOurPlaces},
		{"empty", write("empty.txt", nil), ErrNotOurPlaces},
		{"one more line", write("longer.txt", append(append([]byte{}, good...), "\n"...)), ErrNotOurPlaces},
		{"too big", write("big.txt", bytes.Repeat([]byte("#\n"), maxPlaces)), nil},
	} {
		err := LoadPlacesFrom(c.path)
		if err == nil || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if !PlacesLoaded() || len(Catalog) != before {
			t.Errorf("%s: the list in use went (%d baits, %v)", c.name, len(Catalog), PlacesErr())
		}
	}
	if err := LoadPlacesFrom(write("good.txt", good)); err != nil || len(Catalog) != before {
		t.Errorf("the shipped file: %v (%d baits)", err, len(Catalog))
	}
}

// Without bait places, ABA runs: it knows no bait and no real store, says
// why, and nothing that asks about them breaks.
func TestNoPlaces(t *testing.T) {
	u := config.UserInfo{SID: "S-1", Name: "tester", Profile: t.TempDir()}
	withNoPlaces(t, func() {
		err := LoadPlacesFrom(filepath.Join(t.TempDir(), PlacesFileName))
		if PlacesLoaded() || !errors.Is(PlacesErr(), fs.ErrNotExist) || !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("no file: loaded %v, %v / %v", PlacesLoaded(), PlacesErr(), err)
		}
		if !strings.Contains(PlacesErr().Error(), "is missing") {
			t.Errorf("what it says: %v", PlacesErr())
		}
		if len(Catalog) != 0 || len(Plan(u, nil)) != 0 || len(RealStores(u, nil)) != 0 {
			t.Error("baits or stores without bait places")
		}
		if _, ok := ByID("exodus"); ok {
			t.Error("a bait without bait places")
		}
		if ChooseHost(map[string]bool{"metamask": true}) != "" || BrowserUserData(u, "chrome") != "" || PasswordsFile("login data") {
			t.Error("places without bait places")
		}
		// A bait made of your own file needs no list.
		if s, ok := SpecFor(config.BaitConfig{ID: "custom-1", Path: filepath.Join(u.Profile, "notes.txt")}); !ok || s.Kind != KindFile {
			t.Errorf("custom bait: %+v %v", s, ok)
		}
		// The file turns up (the service fetched it): in use.
		if err := LoadPlacesFrom(PlacesFileName); err != nil || !PlacesLoaded() || len(Catalog) == 0 {
			t.Errorf("then the file: %v", err)
		}
	})
	if !PlacesLoaded() || len(Catalog) == 0 {
		t.Fatal("the source tree's places weren't put back")
	}
}

// Wallet add-ons are browser secrets on every system, named; a malformed
// line is refused.
func TestWalletAddons(t *testing.T) {
	b, err := os.ReadFile("bait-places.txt")
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePlaces(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		sys := p.systems[goos]
		if sys.addons["bfnaelmomeimhlpmgjnjophhpkkoljpa"] != "Phantom" || len(sys.addons) < 10 {
			t.Fatalf("%s: add-ons %v", goos, sys.addons)
		}
		found := false
		for _, c := range sys.chromium {
			found = found || c == "*/Local Extension Settings/bfnaelmomeimhlpmgjnjophhpkkoljpa/*"
		}
		if !found {
			t.Fatalf("%s: Phantom isn't a browser secret", goos)
		}
	}
	if got := BrowserWalletName(`C:\u\AppData\Local\Google\Chrome\User Data\Default\Local Extension Settings\bfnaelmomeimhlpmgjnjophhpkkoljpa\000003.log`); got != "Phantom" {
		t.Fatalf("named %q", got)
	}
	if got := BrowserWalletName("/c/Default/Local Extension Settings/nkbihfbeogaeaoehlefnkodbefgpgknn/x"); got != "MetaMask" {
		t.Fatalf("named %q", got)
	}
	if BrowserWallet("/c/Default/Local Extension Settings/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/x") {
		t.Fatal("an unlisted add-on counted")
	}
}

func TestWalletAddonRefused(t *testing.T) {
	for _, line := range []string{"wallet-addon  */x/bfnaelmomeimhlpmgjnjophhpkkoljpa/*", "wallet-addon  Phantom|*/x/BFNAELMOMEIMHLPMGJNJOPHHPKKOLJPA/*", "wallet-addon  Phantom|*/x/abc/*", "wallet-addon  Phantom|*/x/bfnaelmomeimhlpmgjnjophhpkkoljpa"} {
		if _, err := parsePlaces([]byte("system linux\n" + line + "\n")); err == nil {
			t.Errorf("accepted %q", line)
		}
	}
}

// Firefox keeps saved passwords in logins.db now (Firefox 162 on macOS
// has no logins.json at all). Everywhere logins.json counts as Firefox's
// secrets, logins.db counts too.
func TestFirefoxLoginsDB(t *testing.T) {
	b, err := os.ReadFile("bait-places.txt")
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePlaces(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		sys := p.systems[goos]
		if !slices.Contains(sys.firefox, "*/logins.db") {
			t.Errorf("%s: logins.db isn't a Firefox secret: %v", goos, sys.firefox)
		}
		if !slices.Contains(sys.passwords, "logins.db") {
			t.Errorf("%s: logins.db isn't a passwords file: %v", goos, sys.passwords)
		}
		for _, st := range sys.stores {
			for _, m := range st.match {
				if db, ok := strings.CutSuffix(m, "logins.json"); ok && !slices.Contains(st.match, db+"logins.db") {
					t.Errorf("%s: store %s has %s but not %slogins.db", goos, st.id, m, db)
				}
			}
		}
	}
}
