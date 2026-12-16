package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSite is a stand-in for the update site: an HTTPS server of the test's
// own, files at the paths the real site has them, releases and manifests
// signed with a key of the test's own (the only one trusted meanwhile).
type fakeSite struct {
	t    *testing.T
	priv ed25519.PrivateKey
	srv  *httptest.Server

	mu    sync.Mutex
	files map[string][]byte           // path -> content
	funcs map[string]http.HandlerFunc // path -> answer of its own
	hits  []string                    // paths asked for
}

func newFakeSite(t *testing.T) *fakeSite {
	t.Helper()
	pub, priv := newKey(t)
	withKeys(t, pub, nil, nil)
	s := &fakeSite{t: t, priv: priv, files: map[string][]byte{}, funcs: map[string]http.HandlerFunc{}}
	s.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits = append(s.hits, r.URL.Path)
		b, ok := s.files[r.URL.Path]
		fn := s.funcs[r.URL.Path]
		s.mu.Unlock()
		if fn != nil {
			fn(w, r)
			return
		}
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(b)
	}))
	oldSite, oldTransport := site, transport
	t.Cleanup(func() { site, transport = oldSite, oldTransport; s.srv.Close() })
	site, transport = s.srv.URL, s.srv.Client().Transport
	return s
}

// put serves b at path.
func (s *fakeSite) put(path string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[path] = b
}

// handle answers path with fn.
func (s *fakeSite) handle(path string, fn http.HandlerFunc) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.funcs[path] = fn
}

// asked reports whether path was asked for.
func (s *fakeSite) asked(path string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, h := range s.hits {
		if h == path {
			return true
		}
	}
	return false
}

// release publishes release tag's files with this system's signed checksum
// list, and returns the release as a manifest would name it. tamper names
// a file (or the list, or its .sig) served changed after signing.
func (s *fakeSite) release(tag string, files map[string][]byte, tamper string) *Release {
	s.t.Helper()
	var names []string
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	var sums strings.Builder
	for _, name := range names {
		h := sha256.Sum256(files[name])
		fmt.Fprintf(&sums, "%s  %s\n", hex.EncodeToString(h[:]), name)
	}
	all := map[string][]byte{sumsName: []byte(sums.String())}
	all[sumsName+".sig"] = sign(s.priv, all[sumsName])
	for name, b := range files {
		all[name] = b
	}
	listSum := sha256.Sum256(all[sumsName])
	if tamper != "" {
		all[tamper] = append([]byte("tampered "), all[tamper]...)
	}
	for name, b := range all {
		s.put("/releases/"+tag+"/"+name, b)
	}
	return &Release{Tag: tag, Lists: map[string]string{sumsName: hex.EncodeToString(listSum[:])}}
}

// manifest signs a manifest for channel naming r (with s's key, or with
// key if given) and serves it at the channel's path.
func (s *fakeSite) manifest(channel string, r *Release, notes string) {
	s.t.Helper()
	s.put(ManifestPath(channel), s.signedManifest(Manifest{Channel: channel, Version: r.Tag, Published: time.Now(), Notes: notes, Lists: r.Lists}, s.priv))
}

func (s *fakeSite) signedManifest(m Manifest, key ed25519.PrivateKey) []byte {
	s.t.Helper()
	payload, err := NewManifest(m)
	if err != nil {
		s.t.Fatal(err)
	}
	b, err := wrapUnchecked(payload, sign(key, payload))
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

// wrapUnchecked is WrapManifest without its signature check, to serve
// manifests ABA must refuse.
func wrapUnchecked(payload, sig []byte) ([]byte, error) {
	return []byte(fmt.Sprintf(`{"manifest": %q, "signature": %q}`, b64(payload), strings.TrimSpace(string(sig)))), nil
}

// stranger is a key ABA doesn't trust.
func stranger(t *testing.T) ed25519.PrivateKey {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}
