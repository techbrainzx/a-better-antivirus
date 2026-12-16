package update

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// fakeReleases publishes one release, v9.9.9, on a stand-in update site,
// and returns it as the stable manifest names it.
func fakeReleases(t *testing.T, files map[string][]byte, tamper string) (*fakeSite, *Release) {
	t.Helper()
	s := newFakeSite(t)
	r := s.release("v9.9.9", files, tamper)
	s.manifest(Stable, r, "")
	return s, r
}

func TestDownloadWithoutAPoolList(t *testing.T) {
	// Releases from before the list was a file of its own.
	exe := AssetName("v9.9.9")
	_, rel := fakeReleases(t, map[string][]byte{exe: []byte("new program")}, "")
	_, err := Download(context.Background(), rel, t.TempDir(), Stable)
	if err != nil {
		t.Fatal(err)
	}
}

// A release's bait places come with its program, checked against the signed
// checksum list like it; a file that isn't the signed one is refused.
func TestDownloadBringsTheBaitPlaces(t *testing.T) {
	exe := AssetName("v9.9.9")
	places := []byte("system linux\n")
	_, rel := fakeReleases(t, map[string][]byte{exe: []byte("new program"), baits.PlacesFileName: places}, "")
	out, err := Download(context.Background(), rel, t.TempDir(), Stable)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(PlacesBeside(out)); err != nil || string(b) != string(places) {
		t.Errorf("bait places beside the exe: %q %v", b, err)
	}
	if got, err := Places(context.Background(), "v9.9.9"); err != nil || string(got) != string(places) {
		t.Errorf("Places: %q %v", got, err)
	}
	if _, err := Places(context.Background(), "ci-abc"); err == nil {
		t.Error("fetched bait places for a build that was never published")
	}
}

func TestDownloadRefusesTamperedBaitPlaces(t *testing.T) {
	exe := AssetName("v9.9.9")
	_, rel := fakeReleases(t, map[string][]byte{exe: []byte("new program"), baits.PlacesFileName: []byte("system linux\n")}, baits.PlacesFileName)
	dir := t.TempDir()
	if _, err := Download(context.Background(), rel, dir, Stable); err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("bait places that aren't the signed ones were taken: %v", err)
	}
	if _, err := Places(context.Background(), "v9.9.9"); err == nil {
		t.Error("Places took a file that isn't the signed one")
	}
	if files, _ := filepath.Glob(filepath.Join(dir, "*")); len(files) != 0 {
		t.Errorf("left behind: %v", files)
	}
}

// The whole way, as the service and `aba update` go: the manifest, the
// signed list, the files, all from the update site and nowhere else.
func TestFindThenDownload(t *testing.T) {
	exe := AssetName("v9.9.9")
	s, _ := fakeReleases(t, map[string][]byte{exe: []byte("new program")}, "")
	r, err := Find(context.Background(), Stable)
	if err != nil || r.Tag != "v9.9.9" {
		t.Fatalf("Find: %v %v", r, err)
	}
	out, err := Download(context.Background(), r, t.TempDir(), Stable)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(out); string(b) != "new program" {
		t.Errorf("exe: %q", b)
	}
	for _, p := range []string{"/stable/latest.json", "/releases/v9.9.9/" + sumsName, "/releases/v9.9.9/" + sumsName + ".sig", "/releases/v9.9.9/" + exe} {
		if !s.asked(p) {
			t.Errorf("never asked for %s", p)
		}
	}
}

// A file or the checksum list changed after signing, or the signature
// itself: nothing is installed, nothing left behind.
func TestDownloadRefusesATamperedRelease(t *testing.T) {
	exe := AssetName("v9.9.9")
	for _, tamper := range []string{sumsName, sumsName + ".sig", exe} {
		_, rel := fakeReleases(t, map[string][]byte{exe: []byte("new program")}, tamper)
		dir := t.TempDir()
		_, err := Download(context.Background(), rel, dir, Stable)
		if err == nil {
			t.Errorf("tampered %s: installed", tamper)
			continue
		}
		if !slices.ContainsFunc([]string{"INVALID", "malformed", "checksum mismatch"}, func(s string) bool { return strings.Contains(err.Error(), s) }) {
			t.Errorf("tampered %s: %v", tamper, err)
		}
		if files, _ := os.ReadDir(dir); len(files) != 0 {
			t.Errorf("tampered %s: left %d files", tamper, len(files))
		}
	}
}

// The checksum list must carry its own signature: a release whose .sig is
// missing, or signed by a key ABA doesn't trust, is refused.
func TestDownloadRefusesUnsigned(t *testing.T) {
	exe := AssetName("v9.9.9")
	s, rel := fakeReleases(t, map[string][]byte{exe: []byte("new program")}, "")
	s.mu.Lock()
	delete(s.files, "/releases/v9.9.9/"+sumsName+".sig")
	s.mu.Unlock()
	if _, err := Download(context.Background(), rel, t.TempDir(), Stable); err == nil || !strings.Contains(err.Error(), "not signed") {
		t.Errorf("unsigned release not refused: %v", err)
	}
	s.put("/releases/v9.9.9/"+sumsName+".sig", sign(stranger(t), s.files["/releases/v9.9.9/"+sumsName]))
	if _, err := Download(context.Background(), rel, t.TempDir(), Stable); err == nil || !strings.Contains(err.Error(), "INVALID") {
		t.Errorf("a list signed by a stranger was taken: %v", err)
	}
}

// A checksum list that is validly signed, but isn't the one the manifest
// names (another release's, swapped in): refused.
func TestDownloadRefusesAListTheManifestDoesntName(t *testing.T) {
	exe := AssetName("v9.9.9")
	s, rel := fakeReleases(t, map[string][]byte{exe: []byte("new program")}, "")
	other := s.release("v9.9.9", map[string][]byte{exe: []byte("other program")}, "") // re-signed, different list
	if other.Lists[sumsName] == rel.Lists[sumsName] {
		t.Fatal("same list")
	}
	if _, err := Download(context.Background(), rel, t.TempDir(), Stable); err == nil || !strings.Contains(err.Error(), "manifest names") {
		t.Errorf("took a list the manifest doesn't name: %v", err)
	}
}

func TestDownloadRefusesAReleaseWithoutThisSystem(t *testing.T) {
	exe := AssetName("v9.9.9")
	_, rel := fakeReleases(t, map[string][]byte{exe: []byte("new program")}, "")
	rel.Lists = map[string]string{"SHA256SUMS-other.txt": rel.Lists[sumsName]}
	if _, err := Download(context.Background(), rel, t.TempDir(), Stable); err == nil || !strings.Contains(err.Error(), "no files for this system") {
		t.Errorf("%v", err)
	}
	// A list without this PC's program.
	_, rel = fakeReleases(t, map[string][]byte{"aba_v9.9.9_plan9_mips.exe": []byte("x")}, "")
	if _, err := Download(context.Background(), rel, t.TempDir(), Stable); err == nil || !strings.Contains(err.Error(), "has no") {
		t.Errorf("%v", err)
	}
}

// Only https://update.abetterantivirus.com (here, the stand-in): no other
// host, scheme, user info or look-alike.
func TestOnlyTheUpdateSite(t *testing.T) {
	s := newFakeSite(t)
	s.put("/x", []byte("ok"))
	if b, err := get(t.Context(), site+"/x", 10); err != nil || string(b) != "ok" {
		t.Fatalf("the site itself: %q %v", b, err)
	}
	host := strings.TrimPrefix(site, "https://")
	for _, u := range []string{
		"http://" + host + "/x", "https://github.com/x", "https://api.github.com/x", "https://evil.example/x",
		"https://" + host + ".evil.example/x", "https://user@" + host + "/x", "file:///C:/x.exe", "//" + host + "/x",
		"https://update.abetterantivirus.com.evil.example/x",
	} {
		if _, err := get(t.Context(), u, 10); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("get(%q) not refused: %v", u, err)
		}
	}
}

// In a built ABA the site is the real one, and nothing can change it.
func TestTheSiteIsBuiltIn(t *testing.T) {
	if site != "https://update.abetterantivirus.com" || Host != "update.abetterantivirus.com" {
		t.Fatalf("site = %q", site)
	}
	if ReleaseURL("v1.2.3") != "https://update.abetterantivirus.com/releases/v1.2.3/" {
		t.Error(ReleaseURL("v1.2.3"))
	}
	for _, u := range []string{"https://update.abetterantivirus.com/stable/latest.json", "https://UPDATE.abetterantivirus.com/x"} {
		p, _ := url.Parse(u)
		if !onSite(p) {
			t.Errorf("%s is the update site", u)
		}
	}
}

// Redirects: to another page of the site, followed; anywhere else, refused
// (the stand-in redirects to a server of its own on another port, which is
// another site).
func TestRedirectsStayOnTheSite(t *testing.T) {
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("elsewhere")) }))
	defer other.Close()
	s := newFakeSite(t)
	s.put("/here", []byte("here"))
	mux := s
	mux.handle("/to-here", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/here", http.StatusFound) })
	mux.handle("/to-other", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL+"/x", http.StatusFound) })
	mux.handle("/to-http", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+strings.TrimPrefix(site, "https://")+"/here", http.StatusFound)
	})
	mux.handle("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/loop", http.StatusFound) })
	if b, err := get(t.Context(), site+"/to-here", 10); err != nil || string(b) != "here" {
		t.Errorf("redirect within the site: %q %v", b, err)
	}
	for _, p := range []string{"/to-other", "/to-http", "/loop"} {
		if b, err := get(t.Context(), site+p, 100); err == nil {
			t.Errorf("%s: followed, got %q", p, b)
		}
	}
}

func TestGetCapsTheSize(t *testing.T) {
	s := newFakeSite(t)
	s.put("/big", make([]byte, 101))
	s.put("/fits", make([]byte, 100))
	if _, err := get(t.Context(), site+"/big", 100); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("read past the cap: %v", err)
	}
	if b, err := get(t.Context(), site+"/fits", 100); err != nil || len(b) != 100 {
		t.Errorf("at the cap: %d %v", len(b), err)
	}
}
