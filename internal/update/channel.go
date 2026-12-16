package update

// Update channels (docs/beta.md). Everyone is on "stable" unless they ask
// for "beta": a beta PC also takes betas, a few days before everyone else.
// Both are signed with the same keys and checked the same way (signedSums,
// fetchListed); the channel only decides which release is offered.
//
// Versions:
//
//	v1.2.3          a release (named by /stable/latest.json)
//	v1.2.3-beta.4   a beta of v1.2.3 (only ever named by /beta/latest.json)
//
// A beta comes before its release (v1.2.3-beta.4 < v1.2.3), so a beta PC
// moves on to the release when it ships, and a PC switched back to stable
// waits for a release at least as new as the beta it runs. Nothing else
// (v1.2.3-rc1, pre-0.8.0-1, dev builds) is a version the updater offers or
// takes.

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	Stable = "stable"
	Beta   = "beta"
)

// Channel is the channel a config value means ("" or anything unknown is
// stable).
func Channel(v string) string {
	if strings.EqualFold(strings.TrimSpace(v), Beta) {
		return Beta
	}
	return Stable
}

// Version is a release version: Core, and Beta (0 for the release itself).
type Version struct {
	Core [3]int
	Beta int
}

// ParseVersion reads vX.Y.Z or vX.Y.Z-beta.N (N from 1): the "v" is
// required and numbers have no leading zeros. Nothing else is allowed.
func ParseVersion(v string) (Version, bool) {
	var out Version
	v, ok := strings.CutPrefix(strings.TrimSpace(v), "v")
	if !ok {
		return out, false
	}
	if core, pre, ok := strings.Cut(v, "-"); ok {
		n, ok := strings.CutPrefix(pre, "beta.")
		if !ok || !plainNumber(n) || n == "0" {
			return out, false
		}
		out.Beta, _ = strconv.Atoi(n)
		v = core
	}
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, p := range parts {
		if !plainNumber(p) {
			return out, false
		}
		out.Core[i], _ = strconv.Atoi(p)
	}
	return out, true
}

// plainNumber: digits only, at most 6, no leading zero (no sign, no
// spaces, no overflow, one way to write each number).
func plainNumber(s string) bool {
	return s != "" && len(s) <= 6 && strings.Trim(s, "0123456789") == "" && (s == "0" || s[0] != '0')
}

// Compare orders versions: -1, 0 or 1. A beta comes before its release.
func (a Version) Compare(b Version) int {
	for i := range a.Core {
		if a.Core[i] != b.Core[i] {
			if a.Core[i] < b.Core[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case a.Beta == b.Beta:
		return 0
	case a.Beta == 0: // the release, after any of its betas
		return 1
	case b.Beta == 0:
		return -1
	case a.Beta < b.Beta:
		return -1
	}
	return 1
}

// IsBeta reports whether tag is a beta version (vX.Y.Z-beta.N).
func IsBeta(tag string) bool { v, ok := ParseVersion(tag); return ok && v.Beta > 0 }

// IsStable reports whether tag is a release version (vX.Y.Z).
func IsStable(tag string) bool { v, ok := ParseVersion(tag); return ok && v.Beta == 0 }

// Allowed reports whether a PC on channel may install release r: a
// release version at all, and a beta only on the beta channel.
func Allowed(channel string, r *Release) error {
	if _, ok := ParseVersion(r.Tag); !ok {
		return fmt.Errorf("refusing %q: not a release version", r.Tag)
	}
	if IsBeta(r.Tag) && Channel(channel) != Beta {
		return fmt.Errorf("refusing %s: a beta, and this PC is on the stable channel", r.Tag)
	}
	return nil
}

// offers reports whether channel takes release r.
func offers(channel string, r *Release) bool { return Allowed(channel, r) == nil }

// complete: r has this system's signed checksum list (its manifest names
// it). A release made without this system's files isn't one this PC can
// take.
func complete(r *Release) bool { _, ok := r.Lists[sumsName]; return ok }

// Find asks the update site for the newest release channel offers that has
// this system's files: on stable the stable manifest's release, on beta the
// newer of the beta manifest's and the stable one's (a beta PC also takes
// releases, and moves on to one even if the beta manifest was left behind).
func Find(ctx context.Context, channel string) (*Release, error) {
	channel = Channel(channel)
	stable, _, serr := manifest(ctx, Stable)
	if serr == nil && stable == nil {
		serr = errors.New("the update site has no release")
	}
	if channel == Stable {
		if serr != nil {
			return nil, fmt.Errorf("check for updates: %w", serr)
		}
		if !complete(stable) {
			return nil, fmt.Errorf("check for updates: the latest release %s has no files for this system yet", stable.Tag)
		}
		return stable, nil
	}
	beta, _, berr := manifest(ctx, Beta)
	var list []Release
	for _, r := range []*Release{stable, beta} {
		if r != nil {
			list = append(list, *r)
		}
	}
	if best := Newest(Beta, list); best != nil {
		return best, nil
	}
	for _, err := range []error{berr, serr} {
		if err != nil {
			return nil, fmt.Errorf("check for updates: %w", err)
		}
	}
	return nil, errors.New("check for updates: no release with files for this system")
}

// Newest picks the newest release channel offers from list that has this
// system's files (nil if none).
func Newest(channel string, list []Release) *Release {
	var best *Release
	var bestV Version
	for i := range list {
		r := &list[i]
		if !offers(channel, r) || !complete(r) {
			continue
		}
		v, _ := ParseVersion(r.Tag)
		if best == nil || v.Compare(bestV) > 0 {
			best, bestV = r, v
		}
	}
	return best
}
