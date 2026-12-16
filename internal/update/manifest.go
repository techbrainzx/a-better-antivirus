package update

// The channel manifests: which release is the newest on each channel.
//
//	https://update.abetterantivirus.com/stable/latest.json
//	https://update.abetterantivirus.com/beta/latest.json
//
// Each is a small JSON file holding the manifest itself (base64, the exact
// bytes that were signed) and its ed25519 signature by a release key. One
// file, so that a cache or a publish half-way through can never pair a
// manifest with another one's signature.
//
//	{"manifest": "<base64>", "signature": "<base64>"}
//
// The manifest, once its signature checks out:
//
//	{
//	  "kind": "aba-update-manifest",
//	  "schema": 1,
//	  "channel": "stable",
//	  "version": "v1.2.3",
//	  "published": "2026-12-05T12:00:00Z",
//	  "notes": "What's new, in a few lines.",
//	  "lists": {"SHA256SUMS.txt": "<sha256>", "SHA256SUMS-linux.txt": "<sha256>", ...}
//	}
//
// "lists" names the release's checksum lists (one per system: a release
// without one system's files doesn't list that system's) and their
// SHA-256. The lists are in /releases/<version>/ with the files, each
// signed on its own as well (signedSums): the manifest only says which
// version to take, and the version is in every file name of its lists.
//
// What a manifest can't do: install anything older than what runs (Newer),
// give a stable PC a beta (the stable manifest may only name a release, and
// Download checks the channel again), or point anywhere but the update site
// (file addresses aren't in it at all). What it can do, if someone keeps
// serving an old signed one: hold PCs back on the version they have. That's
// the price of a site that isn't trusted; a signed manifest can't be made
// to expire without the release key signing new ones on a schedule.
//
// Newer versions of ABA may add fields to the manifest (older ones ignore
// them); "schema" changes only for a manifest older versions must refuse.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"
	"unicode"

	"github.com/vulnix0x4/a-better-antivirus/internal/plainerr"
)

const (
	// ManifestKind is the "kind" every manifest carries: a signature made
	// over something else (a checksum list) is never read as a manifest.
	ManifestKind   = "aba-update-manifest"
	manifestSchema = 1
	maxManifest    = 64 << 10
	maxNotes       = 4000
)

// Lists are the checksum lists a release may have, one per system:
// SHA256SUMS.txt holds the Windows files (and only them, see
// installer/verify.ps1).
var Lists = []string{"SHA256SUMS.txt", "SHA256SUMS-linux.txt", "SHA256SUMS-macos.txt"}

// Manifest is a channel manifest's content (the signed part).
type Manifest struct {
	Kind      string            `json:"kind"`
	Schema    int               `json:"schema"`
	Channel   string            `json:"channel"`
	Version   string            `json:"version"`
	Published time.Time         `json:"published"`
	Notes     string            `json:"notes,omitempty"`
	Lists     map[string]string `json:"lists"`
}

// signedManifest is the file on the site: the manifest's bytes and their
// signature.
type signedManifest struct {
	Manifest  string `json:"manifest"`
	Signature string `json:"signature"`
}

// ManifestPath is where channel's manifest is on the update site:
// /stable/latest.json or /beta/latest.json.
func ManifestPath(channel string) string { return "/" + Channel(channel) + "/latest.json" }

// NewManifest makes the bytes to sign for a manifest (the release tool's
// half of ReadManifest). It refuses one ReadManifest would refuse.
func NewManifest(m Manifest) ([]byte, error) {
	m.Kind, m.Schema = ManifestKind, manifestSchema
	m.Published = m.Published.UTC().Truncate(time.Second)
	if err := m.check(m.Channel); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WrapManifest makes the file to publish from the manifest's bytes and the
// signature (base64, as scripts/sign writes it). It checks the signature
// first: a manifest that ABA would refuse is never written.
func WrapManifest(manifest, sig []byte) ([]byte, error) {
	if err := VerifySignature(manifest, sig); err != nil {
		return nil, err
	}
	b, err := json.MarshalIndent(signedManifest{
		Manifest:  base64.StdEncoding.EncodeToString(manifest),
		Signature: strings.TrimSpace(string(sig)),
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// ReadManifest checks a channel manifest, as fetched from channel's
// ManifestPath, and returns the release it names. It must be signed with a
// release key, be a manifest of this schema, for that very channel, and
// name a version and checksum lists the updater accepts.
func ReadManifest(b []byte, channel string) (*Release, error) {
	m, err := OpenManifest(b)
	if err != nil {
		return nil, plainerr.Wrap(plainerr.UpdateVerify, err)
	}
	if err := m.check(channel); err != nil {
		return nil, plainerr.Wrap(plainerr.UpdateVerify, err)
	}
	return &Release{Tag: m.Version, Published: m.Published, Notes: cleanNotes(m.Notes), Lists: m.Lists}, nil
}

// OpenManifest checks a manifest file's signature and returns what it says,
// without checking what it says (ReadManifest does).
func OpenManifest(b []byte) (*Manifest, error) {
	if len(b) > maxManifest {
		return nil, errors.New("update manifest: too large")
	}
	var sm signedManifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sm); err != nil {
		return nil, fmt.Errorf("update manifest: %w", err)
	}
	payload, err := base64.StdEncoding.DecodeString(sm.Manifest)
	if err != nil || len(payload) == 0 {
		return nil, errors.New("update manifest: malformed")
	}
	if err := VerifySignature(payload, []byte(sm.Signature)); err != nil {
		return nil, fmt.Errorf("update manifest: %w", err)
	}
	var m Manifest
	if err := json.Unmarshal(payload, &m); err != nil {
		return nil, fmt.Errorf("update manifest: %w", err)
	}
	return &m, nil
}

// check: a manifest the updater may act on, found at channel's path.
func (m *Manifest) check(channel string) error {
	switch {
	case m.Kind != ManifestKind:
		return fmt.Errorf("update manifest: not a manifest (kind %q)", m.Kind)
	case m.Schema != manifestSchema:
		return fmt.Errorf("update manifest: schema %d, this version reads %d", m.Schema, manifestSchema)
	case channel != Stable && channel != Beta:
		return fmt.Errorf("update manifest: no channel %q", channel)
	case m.Channel != channel:
		return fmt.Errorf("update manifest: for the %q channel, found where the %s channel's belongs", m.Channel, channel)
	}
	v, ok := ParseVersion(m.Version)
	switch {
	case !ok || strings.TrimSpace(m.Version) != m.Version:
		return fmt.Errorf("update manifest: %q is not a release version", m.Version)
	case v.Beta > 0 && channel != Beta:
		return fmt.Errorf("update manifest: the %s channel's manifest names the beta %s", channel, m.Version)
	case len(m.Lists) == 0:
		return fmt.Errorf("update manifest: %s has no checksum lists", m.Version)
	case len(m.Notes) > maxNotes:
		return errors.New("update manifest: the notes are too long")
	}
	for name, sum := range m.Lists {
		if !known(name) {
			return fmt.Errorf("update manifest: unknown checksum list %q", name)
		}
		if len(sum) != 64 || strings.Trim(strings.ToLower(sum), "0123456789abcdef") != "" {
			return fmt.Errorf("update manifest: %s: %q is not a SHA-256", name, sum)
		}
	}
	return nil
}

func known(list string) bool {
	for _, l := range Lists {
		if l == list {
			return true
		}
	}
	return false
}

// cleanNotes keeps the notes to plain text: no control characters (a
// terminal would act on them) but line breaks and tabs.
func cleanNotes(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.IsControl(r) && r != unicode.ReplacementChar {
			return r
		}
		return -1
	}, s))
}

// manifest fetches and checks channel's manifest. found is false when the
// site has none for that channel (no beta was ever published).
func manifest(ctx context.Context, channel string) (r *Release, found bool, err error) {
	r, _, err = PublishedManifest(ctx, channel)
	return r, r != nil || err != nil, err
}

// PublishedManifest returns the verified release and the exact bytes served
// for the channel. The publisher compares them with the file it uploaded.
// A channel with no published manifest returns nil, nil, nil.
func PublishedManifest(ctx context.Context, channel string) (*Release, []byte, error) {
	if channel != Stable && channel != Beta {
		return nil, nil, fmt.Errorf("no channel %q", channel)
	}
	b, err := get(ctx, site+ManifestPath(channel), maxManifest)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	r, err := ReadManifest(b, channel)
	if err != nil {
		return nil, nil, err
	}
	return r, b, nil
}
