package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/vulnix0x4/a-better-antivirus/internal/plainerr"
)

// A signed release with no sockets, servers or actual programs.
type memoryRelease map[string][]byte

func (m memoryRelease) RoundTrip(req *http.Request) (*http.Response, error) {
	data, ok := m[req.URL.Path]
	if !ok {
		return nil, fmt.Errorf("unexpected request for %s", req.URL.Path)
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), ContentLength: int64(len(data))}, nil
}

func signedFixture(t *testing.T, extra string) (*Release, memoryRelease) {
	t.Helper()
	pub, priv := newKey(t)
	withKeys(t, pub, nil, nil)
	const tag = "v9.9.9"
	const base = "/releases/" + tag + "/"
	body := []byte("verified program")
	list := []byte(fmt.Sprintf("%x  %s\n%s", sha256.Sum256(body), AssetName(tag), extra))
	files := memoryRelease{
		base + AssetName(tag):    body,
		base + sumsName:          list,
		base + sumsName + ".sig": sign(priv, list),
	}
	old := transport
	transport = files
	t.Cleanup(func() { transport = old })
	return &Release{Tag: tag, Lists: map[string]string{sumsName: fmt.Sprintf("%x", sha256.Sum256(list))}}, files
}

func TestOfflineSignedListValidation(t *testing.T) {
	fakeApp(t, true)
	for _, bad := range []string{
		fmt.Sprintf("%x *%s\n", sha256.Sum256([]byte("verified program")), AssetName("v9.9.9")),
		strings.Repeat("x", 64) + "  " + "database.bin",
		"short  " + AppAssetName("v9.9.9"),
	} {
		t.Run(strings.Fields(bad)[1], func(t *testing.T) {
			r, _ := signedFixture(t, bad)
			dir := t.TempDir()
			if _, err := Download(t.Context(), r, dir, Stable); err == nil {
				t.Fatal("accepted invalid signed list")
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatalf("files staged: %v %v", files, err)
			}
			if _, err := CheckRelease(t.Context(), r, nil, func(string) bool { return true }); err == nil {
				t.Fatal("release check accepted invalid list")
			}
		})
	}
}

func TestOfflineStagingAfterFailedCleanup(t *testing.T) {
	fakeApp(t, true)
	r, files := signedFixture(t, "")
	ctx := context.Background()
	if checked, err := CheckRelease(ctx, r, nil, nil); err != nil || len(checked) != 2 {
		t.Fatalf("valid fixture: %v %v", checked, err)
	}
	dir := t.TempDir()
	out := filepath.Join(dir, "aba-"+r.Tag+".exe")
	stale := AppBeside(out)
	if err := os.Mkdir(stale, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stale, "busy"), []byte("stale"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Download(ctx, r, dir, Stable); err == nil {
		t.Fatal("accepted stale companion")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatalf("published program before companions were ready: %v", err)
	}
	if err := os.RemoveAll(stale); err != nil {
		t.Fatal(err)
	}
	if got, err := Download(ctx, r, dir, Stable); err != nil || got != out || read(t, got) != "verified program" {
		t.Fatalf("failed retry: %s %v", got, err)
	}
	files["/releases/"+r.Tag+"/"+AssetName(r.Tag)] = []byte("changed")
	if _, err := Download(ctx, r, dir, Stable); err == nil || read(t, out) != "verified program" {
		t.Fatalf("tampered retry: %v", err)
	}
}

type signatureStatus int

func (s signatureStatus) RoundTrip(req *http.Request) (*http.Response, error) {
	if !strings.HasSuffix(req.URL.Path, ".sig") {
		return memoryRelease{req.URL.Path: []byte("list")}.RoundTrip(req)
	}
	return &http.Response{StatusCode: int(s), Body: http.NoBody}, nil
}

func TestOfflineUpdateGuidance(t *testing.T) {
	r, files := signedFixture(t, "")
	files[ManifestPath(Stable)] = []byte(`{"manifest":"YQ==","signature":"invalid"}`)
	if got, err := Find(t.Context(), Stable); got != nil || plainerr.Classify(err) != plainerr.UpdateVerify {
		t.Fatalf("manifest error was not classified as verification failure: %v, %v", got, err)
	}
	for status, want := range map[int]plainerr.Cause{403: plainerr.UpdateVerify, 404: plainerr.UpdateVerify, 503: plainerr.UpdateDownload} {
		transport = signatureStatus(status)
		dir := t.TempDir()
		path, err := Download(t.Context(), r, dir, Stable)
		if path != "" || plainerr.Classify(err) != want || !strings.Contains(plainerr.Explain(err), "aba update --check") {
			t.Fatalf("%d: %q, %v, %q", status, path, err, plainerr.Explain(err))
		}
		if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
			t.Fatalf("staged after signature error: %v, %v", files, err)
		}
	}
}
