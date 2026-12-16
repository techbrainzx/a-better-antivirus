package update

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseVersion(t *testing.T) {
	good := map[string]Version{
		"v0.11.0":         {Core: [3]int{0, 11, 0}},
		" v1.2.3 ":        {Core: [3]int{1, 2, 3}},
		"v0.11.0-beta.1":  {Core: [3]int{0, 11, 0}, Beta: 1},
		"v0.11.0-beta.12": {Core: [3]int{0, 11, 0}, Beta: 12},
	}
	for s, want := range good {
		if got, ok := ParseVersion(s); !ok || got != want {
			t.Errorf("ParseVersion(%q) = %v, %v; want %v", s, got, ok, want)
		}
	}
	for _, s := range []string{"", "dev", "ci-abc123", "v1.2", "v1.2.3.4", "v1.2.3-rc1", "v1.2.3-beta", "v1.2.3-beta.0",
		"v1.2.3-beta.x", "v1.2.3-beta.1.2", "v1.2.3-BETA.1", "v1.2.3-beta.-1", "v1.2.3+meta", "v-1.2.3", "v1.+2.3",
		"pre-0.8.0-1", "beta-0.11.0-1", "v1.2.3-beta.1-beta.2", "v9999999.0.0",
		"0.11.0", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.3-beta.01", "V1.2.3"} {
		if v, ok := ParseVersion(s); ok {
			t.Errorf("ParseVersion(%q) = %v, want refused", s, v)
		}
	}
}

func TestVersionOrder(t *testing.T) {
	// Oldest first: the order every pair must agree with.
	order := []string{"v0.9.9", "v0.10.0-beta.1", "v0.10.0-beta.2", "v0.10.0-beta.10", "v0.10.0", "v0.10.1-beta.1",
		"v0.10.1", "v0.11.0-beta.1", "v0.11.0", "v1.0.0-beta.3", "v1.0.0"}
	for i, a := range order {
		for j, b := range order {
			va, _ := ParseVersion(a)
			vb, _ := ParseVersion(b)
			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			if got := va.Compare(vb); got != want {
				t.Errorf("Compare(%s, %s) = %d, want %d", a, b, got, want)
			}
			if got := Newer(a, b); got != (j > i) {
				t.Errorf("Newer(%s, %s) = %v", a, b, got)
			}
		}
	}
}

func TestBetaUpdates(t *testing.T) {
	cases := []struct {
		cur, tag string
		want     bool
		why      string
	}{
		{"v0.10.2", "v0.11.0-beta.1", true, "a release PC on beta takes the next beta"},
		{"v0.11.0-beta.1", "v0.11.0-beta.2", true, "the next beta"},
		{"v0.11.0-beta.2", "v0.11.0", true, "the release after its betas: never stuck on a beta"},
		{"v0.11.0-beta.2", "v0.11.1", true, "a later release"},
		{"v0.11.0", "v0.11.0-beta.2", false, "never back to a beta of the release it runs"},
		{"v0.11.0-beta.2", "v0.11.0-beta.1", false, "never downgrade"},
		{"v0.11.0-beta.2", "v0.10.2", false, "switched back to stable: waits for a release >= the beta"},
		{"v0.11.0-beta.1", "v0.11.0-rc1", false, "only beta pre-releases"},
		{"dev", "v0.11.0-beta.1", false, "dev builds never update"},
	}
	for _, c := range cases {
		if got := Newer(c.cur, c.tag); got != c.want {
			t.Errorf("Newer(%s, %s) = %v: %s", c.cur, c.tag, got, c.why)
		}
	}
	if !Updatable("v0.11.0-beta.3") || Updatable("pre-0.8.0-1") || Updatable("v0.11.0-rc1") {
		t.Error("Updatable: a beta updates itself; other pre-release names don't")
	}
}

func TestChannel(t *testing.T) {
	for in, want := range map[string]string{"": Stable, "stable": Stable, "beta": Beta, "Beta": Beta, " beta ": Beta, "nightly": Stable} {
		if got := Channel(in); got != want {
			t.Errorf("Channel(%q) = %q, want %q", in, got, want)
		}
	}
}

// withFiles gives r this system's signed checksum list, as a release
// with this system's files has in its manifest.
func withFiles(r Release) Release {
	r.Lists = map[string]string{sumsName: strings.Repeat("ab", 32)}
	return r
}

func TestNewestPerChannel(t *testing.T) {
	list := []Release{
		withFiles(Release{Tag: "v0.10.2"}),
		withFiles(Release{Tag: "v0.11.0-beta.10"}),
		withFiles(Release{Tag: "v0.11.0-beta.2"}),
		withFiles(Release{Tag: "v0.11.0-rc1"}),
		withFiles(Release{Tag: "pre-0.8.0-1"}),
		{Tag: "v0.11.0-beta.11"}, // no files for this system
	}
	if r := Newest(Beta, list); r == nil || r.Tag != "v0.11.0-beta.10" {
		t.Errorf("beta: %v", r)
	}
	if r := Newest(Stable, list); r == nil || r.Tag != "v0.10.2" {
		t.Errorf("stable: %v", r)
	}
	// The release ships: beta PCs move to it.
	shipped := append([]Release{withFiles(Release{Tag: "v0.11.0"})}, list...)
	if r := Newest(Beta, shipped); r == nil || r.Tag != "v0.11.0" {
		t.Errorf("beta after the release: %v", r)
	}
	if Newest(Beta, nil) != nil || Newest(Stable, []Release{withFiles(Release{Tag: "v1.0.0-beta.1"})}) != nil {
		t.Error("something out of nothing")
	}
}

func TestAllowed(t *testing.T) {
	cases := []struct {
		tag, channel string
		ok           bool
	}{
		{"v1.0.0", Stable, true},
		{"v1.0.0", Beta, true},
		{"v1.0.0-beta.1", Beta, true},
		{"v1.0.0-beta.1", Stable, false},
		{"v1.0.0-rc1", Beta, false},
		{"pre-0.8.0-1", Beta, false},
		{"../../x", Beta, false},
		{"", Stable, false},
	}
	for _, c := range cases {
		if err := Allowed(c.channel, &Release{Tag: c.tag}); (err == nil) != c.ok {
			t.Errorf("Allowed(%s, %s) = %v", c.channel, c.tag, err)
		}
	}
}

func TestFind(t *testing.T) {
	s := newFakeSite(t)
	ctx := context.Background()
	rel := withFiles(Release{Tag: "v0.10.2"})
	beta := withFiles(Release{Tag: "v0.11.0-beta.10"})
	s.manifest(Stable, &rel, "Fixes.")
	// No beta manifest at all yet: beta PCs take the release.
	if r, err := Find(ctx, Beta); err != nil || r.Tag != "v0.10.2" {
		t.Errorf("beta, no beta yet: %v %v", r, err)
	}
	s.manifest(Beta, &beta, "")
	if r, err := Find(ctx, Stable); err != nil || r.Tag != "v0.10.2" || r.Notes != "Fixes." {
		t.Errorf("stable: %+v %v", r, err)
	}
	if r, err := Find(ctx, ""); err != nil || r.Tag != "v0.10.2" {
		t.Errorf("no channel set: %v %v", r, err)
	}
	if r, err := Find(ctx, Beta); err != nil || r.Tag != "v0.11.0-beta.10" {
		t.Errorf("beta: %v %v", r, err)
	}
	// The release is out, the beta manifest still names its beta: beta PCs
	// take the release all the same.
	shipped := withFiles(Release{Tag: "v0.11.0"})
	s.manifest(Stable, &shipped, "")
	if r, err := Find(ctx, Beta); err != nil || r.Tag != "v0.11.0" {
		t.Errorf("beta after the release: %v %v", r, err)
	}
	// A release without this system's files: nothing to take.
	other := Release{Tag: "v0.12.0", Lists: map[string]string{"SHA256SUMS-other.txt": strings.Repeat("ab", 32)}}
	if sumsName == "SHA256SUMS-other.txt" {
		t.Fatal("?")
	}
	s.put(ManifestPath(Stable), s.signedManifest(Manifest{Channel: Stable, Version: other.Tag, Lists: map[string]string{otherList(): strings.Repeat("ab", 32)}}, s.priv))
	if r, err := Find(ctx, Stable); err == nil || !strings.Contains(err.Error(), "no files for this system") {
		t.Errorf("stable took a release without this system's files: %v %v", r, err)
	}
	// No manifest at all: an error, not "up to date".
	s.mu.Lock()
	delete(s.files, ManifestPath(Stable))
	delete(s.files, ManifestPath(Beta))
	s.mu.Unlock()
	if r, err := Find(ctx, Stable); err == nil {
		t.Errorf("stable found %v on an empty site", r)
	}
	if r, err := Find(ctx, Beta); err == nil {
		t.Errorf("beta found %v on an empty site", r)
	}
}

// otherList is a checksum list of another system than this one.
func otherList() string {
	for _, l := range Lists {
		if l != sumsName {
			return l
		}
	}
	return ""
}

// The manifests are signed, and ABA reads only what a release key signed
// for that very channel.
func TestFindRefusesBadManifests(t *testing.T) {
	ctx := context.Background()
	lists := map[string]string{sumsName: strings.Repeat("ab", 32)}
	good := Manifest{Channel: Stable, Version: "v9.9.9", Lists: lists}
	cases := []struct {
		name string
		file func(s *fakeSite) []byte
		want string
	}{
		{"signed by a stranger", func(s *fakeSite) []byte { return s.signedManifest(good, stranger(t)) }, "INVALID"},
		{"tampered after signing", func(s *fakeSite) []byte {
			b := s.signedManifest(good, s.priv)
			var sm signedManifest
			json.Unmarshal(b, &sm)
			payload, _ := base64.StdEncoding.DecodeString(sm.Manifest)
			payload = []byte(strings.Replace(string(payload), "v9.9.9", "v9.9.8", 1))
			out, _ := wrapUnchecked(payload, []byte(sm.Signature))
			return out
		}, "INVALID"},
		{"no signature", func(s *fakeSite) []byte {
			payload, _ := NewManifest(good)
			return []byte(`{"manifest": "` + b64(payload) + `", "signature": ""}`)
		}, "malformed"},
		{"the beta channel's", func(s *fakeSite) []byte {
			m := good
			m.Channel = Beta
			return s.signedManifest(m, s.priv)
		}, "channel"},
		{"a beta on stable", func(s *fakeSite) []byte {
			payload := []byte(`{"kind":"aba-update-manifest","schema":1,"channel":"stable","version":"v9.9.9-beta.1","lists":{"` + sumsName + `":"` + strings.Repeat("ab", 32) + `"}}`)
			out, _ := wrapUnchecked(payload, sign(s.priv, payload))
			return out
		}, "beta"},
		{"not a version", func(s *fakeSite) []byte {
			payload := []byte(`{"kind":"aba-update-manifest","schema":1,"channel":"stable","version":"v9.9.9/../x","lists":{"` + sumsName + `":"` + strings.Repeat("ab", 32) + `"}}`)
			out, _ := wrapUnchecked(payload, sign(s.priv, payload))
			return out
		}, "not a release version"},
		{"another kind of signed file", func(s *fakeSite) []byte {
			payload := []byte(strings.Repeat("ab", 32) + "  " + AssetName("v9.9.9") + "\n")
			out, _ := wrapUnchecked(payload, sign(s.priv, payload))
			return out
		}, "update manifest"},
		{"a schema this version can't read", func(s *fakeSite) []byte {
			payload := []byte(`{"kind":"aba-update-manifest","schema":2,"channel":"stable","version":"v9.9.9","lists":{"` + sumsName + `":"` + strings.Repeat("ab", 32) + `"}}`)
			out, _ := wrapUnchecked(payload, sign(s.priv, payload))
			return out
		}, "schema"},
		{"an unknown list", func(s *fakeSite) []byte {
			payload := []byte(`{"kind":"aba-update-manifest","schema":1,"channel":"stable","version":"v9.9.9","lists":{"../evil.txt":"` + strings.Repeat("ab", 32) + `"}}`)
			out, _ := wrapUnchecked(payload, sign(s.priv, payload))
			return out
		}, "unknown checksum list"},
		{"too large", func(s *fakeSite) []byte { return []byte(`{"manifest": "` + strings.Repeat("A", maxManifest) + `"}`) }, "too large"},
		{"not JSON", func(s *fakeSite) []byte { return []byte("<html>") }, "update manifest"},
	}
	for _, c := range cases {
		s := newFakeSite(t)
		s.put(ManifestPath(Stable), c.file(s))
		r, err := Find(ctx, Stable)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v %v, want an error with %q", c.name, r, err, c.want)
		}
	}
}

// A newer ABA may add fields to the manifest: older ones still read it.
func TestManifestWithMoreFields(t *testing.T) {
	s := newFakeSite(t)
	payload := []byte(`{"kind":"aba-update-manifest","schema":1,"channel":"stable","version":"v9.9.9","lists":{"` + sumsName + `":"` + strings.Repeat("ab", 32) + `"},"something":"new"}`)
	b, _ := wrapUnchecked(payload, sign(s.priv, payload))
	s.put(ManifestPath(Stable), b)
	if r, err := Find(context.Background(), Stable); err != nil || r.Tag != "v9.9.9" {
		t.Errorf("%v %v", r, err)
	}
}

func TestManifestRoundTrip(t *testing.T) {
	pub, priv := newKey(t)
	withKeys(t, pub, nil, nil)
	m := Manifest{Channel: Beta, Version: "v1.2.3-beta.4", Published: time.Date(2026, 12, 5, 1, 2, 3, 4, time.UTC),
		Notes: "Line one.\nLine \x1b[31mtwo\x07.", Lists: map[string]string{"SHA256SUMS.txt": strings.Repeat("AB", 32), "SHA256SUMS-macos.txt": strings.Repeat("cd", 32)}}
	payload, err := NewManifest(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := WrapManifest(payload, sign(stranger(t), payload)); err == nil {
		t.Error("wrapped a manifest signed by a stranger")
	}
	b, err := WrapManifest(payload, sign(priv, payload))
	if err != nil {
		t.Fatal(err)
	}
	r, err := ReadManifest(b, Beta)
	if err != nil {
		t.Fatal(err)
	}
	if r.Tag != "v1.2.3-beta.4" || !r.Published.Equal(time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)) || len(r.Lists) != 2 {
		t.Errorf("%+v", r)
	}
	if r.Notes != "Line one.\nLine [31mtwo." {
		t.Errorf("notes: %q (control characters must go)", r.Notes)
	}
	if _, err := ReadManifest(b, Stable); err == nil {
		t.Error("the beta manifest read as the stable one")
	}
	// The release tool refuses what ABA would refuse.
	for _, bad := range []Manifest{
		{Channel: Stable, Version: "v1.2.3-beta.4", Lists: m.Lists},
		{Channel: Stable, Version: "v1.2.3"},
		{Channel: "nightly", Version: "v1.2.3", Lists: m.Lists},
		{Channel: Stable, Version: "1.2.3", Lists: m.Lists},
		{Channel: Stable, Version: "v1.2.3", Lists: map[string]string{"SHA256SUMS.txt": "abc"}},
		{Channel: Stable, Version: "v1.2.3", Lists: m.Lists, Notes: strings.Repeat("x", maxNotes+1)},
	} {
		if _, err := NewManifest(bad); err == nil {
			t.Errorf("NewManifest(%+v) made it", bad)
		}
	}
}

// Downgrades: a manifest (old, replayed, or pointing back on purpose) that
// names a version older than or equal to what runs is never installed.
func TestFindNeverDowngrades(t *testing.T) {
	s := newFakeSite(t)
	old := s.release("v0.9.0", map[string][]byte{AssetName("v0.9.0"): []byte("old program")}, "")
	s.manifest(Stable, old, "")
	r, err := Find(context.Background(), Stable)
	if err != nil {
		t.Fatal(err)
	}
	for _, running := range []string{"v0.9.0", "v0.10.0", "v0.9.1-beta.1", "v1.0.0"} {
		if Newer(running, r.Tag) {
			t.Errorf("running %s, would install %s", running, r.Tag)
		}
	}
}
