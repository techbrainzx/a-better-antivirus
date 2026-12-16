package update

// Checking a whole release, every system's files: what the release tool
// (scripts/updatesite) runs on a release before it goes up, and on the
// update site once it's there, with the same checks the updater makes.

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sort"
	"strings"
)

// Fetcher gets one of a release's files by name, at most limit bytes. A
// file that isn't there is an error that is fs.ErrNotExist.
type Fetcher func(ctx context.Context, name string, limit int64) ([]byte, error)

// Checked is one file CheckRelease went through.
type Checked struct {
	List, Name, SHA256 string
	Size               int
	Missing            bool // not there, and allowed not to be (missingOK)
}

// VerifiedChecksums returns the full file inventory only after authenticating
// its exact bytes with the updater's current trust and revocation policy.
func VerifiedChecksums(sums, signature []byte) (map[string]string, error) {
	if err := VerifySignature(sums, signature); err != nil {
		return nil, err
	}
	return parseSums(sums)
}

// CheckRelease checks every file of release r for every system: each
// checksum list its manifest names has the SHA-256 the manifest gives and
// a release key's signature, and every file a list names is there, with
// the hash the list gives. With fetch nil, the files come from the update
// site, fetched the way the updater fetches them. missingOK may allow a
// listed file not to be there (a file that was never re-published).
func CheckRelease(ctx context.Context, r *Release, fetch Fetcher, missingOK func(name string) bool) ([]Checked, error) {
	if _, ok := ParseVersion(r.Tag); !ok {
		return nil, fmt.Errorf("%q is not a release version", r.Tag)
	}
	if len(r.Lists) == 0 {
		return nil, fmt.Errorf("release %s names no checksum lists", r.Tag)
	}
	if fetch == nil {
		fetch = func(ctx context.Context, name string, limit int64) ([]byte, error) {
			return get(ctx, r.fileURL(name), limit)
		}
	}
	var lists []string
	for l := range r.Lists {
		if !known(l) {
			return nil, fmt.Errorf("unknown checksum list %q", l)
		}
		lists = append(lists, l)
	}
	sort.Strings(lists)
	var out []Checked
	for _, list := range lists {
		sums, err := fetch(ctx, list, maxSmall)
		if err != nil {
			return out, fmt.Errorf("%s: %w", list, err)
		}
		sig, err := fetch(ctx, list+".sig", maxSmall)
		if err != nil {
			return out, fmt.Errorf("%s.sig: %w", list, err)
		}
		if err := VerifySignature(sums, sig); err != nil {
			return out, fmt.Errorf("%s: %w", list, err)
		}
		if !hashIs(sums, r.Lists[list]) {
			return out, fmt.Errorf("%s isn't the one the manifest names", list)
		}
		out = append(out, Checked{List: list, Name: list, SHA256: strings.ToLower(r.Lists[list]), Size: len(sums)})
		entries, err := parseSums(sums)
		if err != nil {
			return out, fmt.Errorf("%s: %w", list, err)
		}
		for _, name := range slices.Sorted(maps.Keys(entries)) {
			want := entries[name]
			b, err := fetch(ctx, name, maxExe)
			if errors.Is(err, fs.ErrNotExist) && missingOK != nil && missingOK(name) {
				out = append(out, Checked{List: list, Name: name, SHA256: want, Missing: true})
				continue
			}
			if err != nil {
				return out, fmt.Errorf("%s: %w", name, err)
			}
			if !hashIs(b, want) {
				return out, fmt.Errorf("%s: checksum mismatch (%s says %s)", name, list, want)
			}
			out = append(out, Checked{List: list, Name: name, SHA256: want, Size: len(b)})
		}
	}
	return out, nil
}

// Latest is the release channel's manifest on the update site names, or
// nil if the site has no manifest for that channel. Unlike Find, it
// doesn't ask whether the release has this system's files.
func Latest(ctx context.Context, channel string) (*Release, error) {
	if c := strings.TrimSpace(channel); c != Stable && c != Beta {
		return nil, fmt.Errorf("no channel %q", channel)
	}
	r, _, err := manifest(ctx, channel)
	return r, err
}

// Exists reports whether the update site has any file of release tag (any
// system's checksum list).
func Exists(ctx context.Context, tag string) (bool, error) {
	if _, ok := ParseVersion(tag); !ok {
		return false, fmt.Errorf("%q is not a release version", tag)
	}
	r := &Release{Tag: tag}
	for _, l := range Lists {
		_, err := get(ctx, r.fileURL(l), maxSmall)
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false, err
		}
	}
	return false, nil
}
