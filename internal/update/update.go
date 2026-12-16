// Package update finds, verifies and installs new ABA releases.
//
// Releases come from ABA's update site, https://update.abetterantivirus.com
// (Host), and from nowhere else (docs/update-site.md). The site isn't
// trusted, only the release key:
//
//   - which version is the newest comes from a manifest per channel
//     (/stable/latest.json, /beta/latest.json) that must carry a valid
//     ed25519 signature from the release key (manifest.go);
//   - a release's files are in /releases/<version>/, with its checksum lists
//     (SHA256SUMS.txt, and -linux / -macos), each of which must carry a valid
//     signature from the release key too (SHA256SUMS*.txt.sig). Only then is a
//     file's SHA-256 checked against the signed list.
//
// The public halves of the release keys are compiled into this binary
// (PublicKey, NextKeys). A compromised site, a swapped file or a
// TLS-intercepting proxy can't get code installed without a private key,
// and no version older than the running one is ever installed.
package update

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/install"
	"github.com/vulnix0x4/a-better-antivirus/internal/plainerr"
)

const (
	// Host is the update site: the only place ABA takes releases from.
	Host      = "update.abetterantivirus.com"
	userAgent = "aba-updater"
	maxExe    = 200 << 20
	maxSmall  = 1 << 20
)

// site is where the update site is reached. It is always https://Host:
// only this package's own tests point it at a stand-in server (nothing in a
// built ABA can change it: no setting, flag or environment variable).
var site = "https://" + Host

// PublicKey verifies release signatures (base64 ed25519). The private half
// signs each release's checksum lists and the channel manifests.
var PublicKey = "VLEZ7MWwcu4LFSYPzA71J9M0WWbqQryOGki0GSvuihU="

// NextKeys are release keys accepted besides PublicKey: the public halves of
// keys made ahead of time and kept offline, so that ABA can move to one of
// them if PublicKey is lost or stolen. A version that ships with a next key
// already trusts releases signed by it; the release that rotates makes that
// key PublicKey and puts the old one in RevokedKeys (docs/release-security.md).
// The first, the backup key, was made 2026-12-02 and is kept by the
// maintainer, never on GitHub; since 2026-12-05 it signs the releases built
// on the maintainer's own machine (docs/update-site.md). The second, the
// spare, was made 2026-12-05 and is kept offline, unused, for when the
// backup key has to go too.
var NextKeys = []string{
	"SC7IC0R0KPMKpJ3WN8sxEIO1RnQYPUrJAtif/8SvdTE=", // the backup key: signs releases from the update site (v0.12.2 on)
	"ul/gh0qnU2YnidyWEM1Z9uVRjeFMdLs5AUgfKAefmg0=", // the spare: offline, never used yet (added in v0.12.2)
}

// RevokedKeys are release keys that must never be accepted again, even if
// they're still listed above (a key that leaked). base64, like PublicKey.
var RevokedKeys []string

// TrustedKeys is every release key a signature may come from: PublicKey and
// NextKeys, minus RevokedKeys and anything that isn't a well-formed ed25519
// public key.
func TrustedKeys() []ed25519.PublicKey {
	revoked := map[string]bool{}
	for _, k := range RevokedKeys {
		revoked[strings.TrimSpace(k)] = true
	}
	var out []ed25519.PublicKey
	seen := map[string]bool{}
	for _, k := range append([]string{PublicKey}, NextKeys...) {
		k = strings.TrimSpace(k)
		if k == "" || revoked[k] || seen[k] {
			continue
		}
		b, err := base64.StdEncoding.DecodeString(k)
		if err != nil || len(b) != ed25519.PublicKeySize {
			continue
		}
		seen[k] = true
		out = append(out, ed25519.PublicKey(b))
	}
	return out
}

// Release is one published version, as a signed channel manifest describes
// it (ReadManifest), or just its version (published).
type Release struct {
	Tag       string    // vX.Y.Z or vX.Y.Z-beta.N
	Published time.Time // when it was published (display only)
	Notes     string    // what's new, in a few lines (display only)
	// Lists is the SHA-256 of each checksum list of the release, from the
	// signed manifest (nil for a release looked up by its version alone).
	Lists map[string]string
}

// ReleaseURL is the folder on the update site that holds a release's
// files: https://update.abetterantivirus.com/releases/v1.2.3/.
func ReleaseURL(tag string) string { return "https://" + Host + "/releases/" + tag + "/" }

// fileURL is where one of r's files is fetched from.
func (r *Release) fileURL(name string) string {
	return site + "/releases/" + url.PathEscape(r.Tag) + "/" + url.PathEscape(name)
}

// AssetName is the release file for this PC's operating system and
// architecture: aba_v1.2.3_windows_amd64.exe.
func AssetName(tag string) string {
	name := fmt.Sprintf("aba_%s_%s_%s", tag, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// AppAssetName is the desktop app's release file for this PC
// (aba-app_v1.2.3_windows_amd64.exe, aba-app_v1.2.3_linux_arm64), or ""
// where there is no app.
func AppAssetName(tag string) string {
	if !hasApp {
		return ""
	}
	name := fmt.Sprintf("aba-app_%s_%s_%s", tag, runtime.GOOS, runtime.GOARCH)
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return name
}

// AppBeside is where Download puts the desktop app that goes with the
// downloaded exe: Apply installs them together.
func AppBeside(exe string) string { return strings.TrimSuffix(exe, ".exe") + ".app.exe" }

// Newer reports whether release tag is newer than the running version
// (ParseVersion: vX.Y.Z or vX.Y.Z-beta.N, a beta before its release).
// Dev/CI builds and anything else never update.
func Newer(current, tag string) bool {
	c, ok1 := ParseVersion(current)
	t, ok2 := ParseVersion(tag)
	return ok1 && ok2 && t.Compare(c) > 0
}

// Updatable reports whether this build can update itself at all: a
// release or a beta.
func Updatable(current string) bool { _, ok := ParseVersion(current); return ok }

// Download fetches the release exe for this PC into dir, after verifying the
// signed checksum list. It returns the path of the verified file. The
// release's other verified files come with it: its bait places
// (baits.PlacesFileName), to PlacesBeside, and the desktop app
// (AppAssetName), to AppBeside, unless it was left out of this install on
// purpose: Apply installs them together.
//
// channel is the PC's update channel: Find chose r for it, and Download
// checks again (a beta only on the beta channel).
func Download(ctx context.Context, r *Release, dir, channel string) (string, error) {
	if err := Allowed(channel, r); err != nil {
		return "", err
	}
	name := AssetName(r.Tag)
	sums, err := signedSums(ctx, r)
	if err != nil {
		return "", err
	}
	if _, ok := sums[name]; !ok {
		return "", plainerr.Wrap(plainerr.UpdateVerify, fmt.Errorf("release %s has no %s", r.Tag, name))
	}
	body, err := fetchListed(ctx, r, sums, name, maxExe)
	if err != nil {
		return "", err
	}
	var places, app []byte
	if _, ok := sums[baits.PlacesFileName]; ok { // a release with the bait places
		if places, err = fetchListed(ctx, r, sums, baits.PlacesFileName, maxSmall); err != nil {
			return "", err
		}
	}
	if appName := AppAssetName(r.Tag); appName != "" && appWanted() {
		if _, ok := sums[appName]; ok { // a release with the app
			if app, err = fetchListed(ctx, r, sums, appName, maxExe); err != nil {
				return "", err
			}
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	out := filepath.Join(dir, "aba-"+r.Tag+".exe")
	// Clear absent companions explicitly. Apply discovers them by name,
	// so a leftover from an earlier attempt must never count as verified.
	for _, file := range []struct {
		path string
		data []byte
	}{
		{PlacesBeside(out), places},
		{AppBeside(out), app},
	} {
		if file.data == nil {
			if err := os.Remove(file.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return "", err
			}
		} else if file.path == AppBeside(out) {
			if err := writeFile(file.path, file.data, 0o755); err != nil {
				return "", err
			}
		} else if err := install.WriteList(file.path, file.data); err != nil {
			return "", err
		}
	}
	// Publish the program only once all its companions are ready.
	if err := writeFile(out, body, 0o755); err != nil {
		return "", err
	}
	return out, nil
}

// PlacesBeside is where Download puts the bait places that go with the
// downloaded exe.
func PlacesBeside(exe string) string { return strings.TrimSuffix(exe, ".exe") + ".places.txt" }

// Places fetches the bait places of release tag (the one this program came
// with), checked against the release's signed checksum list: how an install
// that doesn't have them gets them (updated by a version from before the
// file, or a broken install).
func Places(ctx context.Context, tag string) ([]byte, error) {
	r, sums, err := published(ctx, tag)
	if err != nil {
		return nil, err
	}
	return fetchListed(ctx, r, sums, baits.PlacesFileName, maxSmall)
}

// published is release tag (the running version's own) and its signed
// checksum list for this system, looked up by the version alone.
func published(ctx context.Context, tag string) (*Release, checksums, error) {
	if !Updatable(tag) {
		return nil, nil, fmt.Errorf("%s is not a published version", tag)
	}
	r := &Release{Tag: tag}
	sums, err := signedSums(ctx, r)
	if err != nil {
		return nil, nil, err
	}
	return r, sums, nil
}

// signedSums fetches the release's checksum list for this system, and
// returns it only if its signature is a release key's (and, for a release
// from a manifest, it's the very list the signed manifest names).
func signedSums(ctx context.Context, r *Release) (checksums, error) {
	if _, ok := ParseVersion(r.Tag); !ok {
		return nil, fmt.Errorf("refusing %q: not a release version", r.Tag)
	}
	if r.Lists != nil {
		if _, ok := r.Lists[sumsName]; !ok {
			return nil, fmt.Errorf("release %s has no files for this system (no %s)", r.Tag, sumsName)
		}
	}
	sums, err := get(ctx, r.fileURL(sumsName), maxSmall)
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", r.Tag, err)
	}
	sig, err := get(ctx, r.fileURL(sumsName+".sig"), maxSmall)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, plainerr.Wrap(plainerr.UpdateVerify, fmt.Errorf("release %s is not signed (no accessible %s.sig): %w", r.Tag, sumsName, err))
		}
		return nil, fmt.Errorf("downloading %s.sig for %s: %w", sumsName, r.Tag, err)
	}
	if err := VerifySignature(sums, sig); err != nil {
		return nil, plainerr.Wrap(plainerr.UpdateVerify, err)
	}
	if want, ok := r.Lists[sumsName]; ok && !hashIs(sums, want) {
		return nil, plainerr.Wrap(plainerr.UpdateVerify, fmt.Errorf("%s isn't the one the signed manifest names: not installing", sumsName))
	}
	entries, err := parseSums(sums)
	if err != nil {
		return nil, plainerr.Wrap(plainerr.UpdateVerify, err)
	}
	return entries, nil
}

// fetchListed downloads one of the release's files and returns it only if
// its hash is the one in the signed list.
func fetchListed(ctx context.Context, r *Release, sums checksums, name string, limit int64) ([]byte, error) {
	want, ok := sums[name]
	if !ok {
		return nil, fmt.Errorf("%s is not in the signed checksum list", name)
	}
	body, err := get(ctx, r.fileURL(name), limit)
	if err != nil {
		return nil, err
	}
	if !hashIs(body, want) {
		return nil, plainerr.Wrap(plainerr.UpdateVerify, fmt.Errorf("%s: checksum mismatch, not installing", name))
	}
	return body, nil
}

// hashIs reports whether b's SHA-256 is want (hex, any case).
func hashIs(b []byte, want string) bool {
	got := sha256.Sum256(b)
	return strings.EqualFold(hex.EncodeToString(got[:]), want)
}

// writeFile writes b to path all at once: a reader sees the old file or the
// new one, never half of it.
func writeFile(path string, b []byte, mode os.FileMode) error {
	tmp := path + ".part-" + rand.Text()
	defer os.Remove(tmp)
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	if err := install.CheckWritten(tmp, int64(len(b))); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	// An antivirus that flags it takes it away (or empties it) right after.
	return install.CheckWritten(path, int64(len(b)))
}

// VerifySignature checks sig (base64 ed25519, optional trailing newline)
// over msg, against every trusted release key (TrustedKeys).
func VerifySignature(msg, sig []byte) error {
	keys := TrustedKeys()
	if len(keys) == 0 {
		return errors.New("bad built-in release key")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(sig)))
	if err != nil || len(raw) != ed25519.SignatureSize {
		return errors.New("release signature is malformed")
	}
	for _, pub := range keys {
		if ed25519.Verify(pub, msg, raw) {
			return nil
		}
	}
	return errors.New("release signature is INVALID: not installing")
}

type checksums map[string]string

// Validate the whole list before looking up even an optional file. A bad
// entry must not be mistaken for an absent file or shadow another entry.
func parseSums(sums []byte) (checksums, error) {
	out := checksums{}
	for _, line := range strings.Split(string(sums), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) != 2 || len(f[0]) != 64 || strings.Trim(f[0], "0123456789abcdefABCDEF") != "" {
			return nil, fmt.Errorf("invalid checksum line %q", line)
		}
		name := strings.TrimPrefix(f[1], "*")
		if name == "" || strings.ContainsAny(name, "/\\") || name == "." || name == ".." {
			return nil, fmt.Errorf("invalid checksum file name %q", name)
		}
		if _, ok := out[name]; ok {
			return nil, fmt.Errorf("duplicate checksum for %q", name)
		}
		out[name] = strings.ToLower(f[0])
	}
	if len(out) == 0 {
		return nil, errors.New("checksum list contains no files")
	}
	return out, nil
}

// onSite reports whether u is on the update site: https, the site's host
// exactly (and port, for a test's stand-in), nothing else.
func onSite(u *url.URL) bool {
	s, err := url.Parse(site)
	return err == nil && u.Scheme == "https" && u.User == nil && u.Host != "" && strings.EqualFold(u.Host, s.Host)
}

// transport is what requests go through (nil: Go's default). Only this
// package's tests change it, to trust a stand-in server's certificate.
var transport http.RoundTripper

// client fetches from the update site, and follows a redirect only to
// another page of the update site itself (a few at most): the site can't
// send ABA anywhere else.
func client(timeout time.Duration) *http.Client {
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return errors.New("too many redirects")
			}
			if !onSite(req.URL) {
				return fmt.Errorf("refusing a redirect off the update site, to %q", req.URL.Redacted())
			}
			return nil
		},
	}
}

func get(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	u, err := url.Parse(rawURL)
	if err != nil || !onSite(u) {
		return nil, fmt.Errorf("refusing to download from %q: updates come only from https://%s", rawURL, Host)
	}
	timeout := time.Minute
	if limit > maxSmall {
		timeout = 5 * time.Minute
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	resp, err := client(timeout).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpError{u.Path, resp.StatusCode}
	}
	if resp.ContentLength > limit {
		return nil, fmt.Errorf("%s: response too large", u.Path)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("%s: response too large", u.Path)
	}
	return b, nil
}

// httpError is an answer other than 200 OK.
type httpError struct {
	path string
	code int
}

func (e *httpError) Error() string { return fmt.Sprintf("%s: HTTP %d", e.path, e.code) }

// Is: a file the site doesn't have (a bucket answers 403 or 404 for one)
// is fs.ErrNotExist.
func (e *httpError) Is(target error) bool {
	return target == fs.ErrNotExist && (e.code == http.StatusNotFound || e.code == http.StatusForbidden)
}
