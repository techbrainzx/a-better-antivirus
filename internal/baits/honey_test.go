package baits

import (
	"runtime"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Each install's fake person has a made-up domain of its own, under the
// reserved ending, kept with the persona; one kept by an older ABA (no
// "honey") gets the same one every time it's read.
func TestHoneyDomain(t *testing.T) {
	a, b := NewGen(), NewGen()
	if !validHoney(a.Honey) || !strings.HasSuffix(a.Honey, ".internal") {
		t.Fatalf("honey domain %q", a.Honey)
	}
	if a.Honey == b.Honey && a.Last == b.Last {
		t.Errorf("two installs, one honey domain: %s", a.Honey)
	}
	if got := GenFromPersona(a.Persona()).Honey; got != a.Honey {
		t.Errorf("kept %s, read back %s", a.Honey, got)
	}
	old := a.Persona()
	delete(old, "honey")
	d1, d2 := GenFromPersona(old).Honey, HoneyDomainOf(old)
	if !validHoney(d1) || d1 != d2 || !strings.HasPrefix(d1, strings.ToLower(a.Last)+"-") {
		t.Errorf("persona from before: %q and %q", d1, d2)
	}
	if HoneyDomainOf(nil) != "" {
		t.Errorf("no persona, a honey domain")
	}
	for _, bad := range []string{"", "x.internal", "marsh-k7q2.net", "Marsh-K7Q2.internal", "ma.rsh-k7q2.internal", "marsh-k7.internal"} {
		if validHoney(bad) {
			t.Errorf("%q taken for a honey domain", bad)
		}
	}
	for name, want := range map[string]bool{"marsh-k7q2.internal": true, "TS01.Marsh-K7Q2.internal.": true, "nas.marsh-k7q2.internal": true,
		"marsh-k7q2.internal.evil.com": false, "xmarsh-k7q2.internal": false, "": false} {
		if IsHoneyName(name, "marsh-k7q2.internal") != want {
			t.Errorf("IsHoneyName(%q) = %v", name, !want)
		}
	}
	if IsHoneyName("anything", "") {
		t.Errorf("no domain matches")
	}
}

// Every decoy said to carry a honey host is in a catalog, and every file of
// every catalog that names a server names a honey host, never a real one's
// look-alike (the old "-studio.net").
func TestHoneyInDecoys(t *testing.T) {
	defer usePlaces(inUseFile, runtime.GOOS)
	u := config.UserInfo{Profile: "/h", Desktop: "/h/Desktop", Documents: "/h/Documents", RoamingAppData: "/h/r", LocalAppData: "/h/l"}
	g := NewGen()
	found := map[string]bool{}
	for _, goos := range []string{"windows", "darwin", "linux"} {
		usePlaces(inUseFile, goos)
		for _, id := range HoneyCarriers() {
			s, ok := ByID(id)
			if !ok {
				continue
			}
			found[id] = true
			named := false
			for _, f := range s.Files(u) {
				if f.Gen == nil {
					continue
				}
				body := string(f.Gen(g))
				named = named || strings.Contains(body, "."+g.Honey)
				if strings.Contains(body, "-studio.net") {
					t.Errorf("%s %s: %s names a real-looking domain", goos, id, f.Path)
				}
			}
			if !named {
				t.Errorf("%s %s: no honey host in it", goos, id)
			}
		}
	}
	for _, id := range HoneyCarriers() {
		if !found[id] {
			t.Errorf("%s: in no catalog", id)
		}
	}
	for _, h := range honeyHosts {
		got := HoneyBaitsFor(h.prefix+"."+g.Honey, g.Honey)
		if len(got) == 0 || got[0] != h.baits[0] {
			t.Errorf("%s: decoys %v", h.prefix, got)
		}
	}
	if got := HoneyBaitsFor("www."+g.Honey, g.Honey); len(got) != len(HoneyCarriers()) {
		t.Errorf("a name no decoy has: %v", got)
	}
}
