package baits

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// First-in-line fake profiles.
//
// Many stealers walk a browser's data folder in the order the folder lists
// and take every profile they find there. The fake "Profile 23" lists after
// "Default", the real one, so a stealer like that has read the real
// passwords and cookies before it gets to the bait. A "first" bait is a
// second fake profile whose folder lists before every real profile: a
// stealer that walks the folder opens it first, and is frozen inside that
// open, before it has read anything real.
//
// "Lists before" is decided by listing the folder, never by guessing: the
// order is the file system's own, the one every program walking the folder
// gets (by name on NTFS; by a hash of the name on APFS and ext4; by when the
// folder was made on Btrfs). Each name of the pool is tried by making its
// folder for a moment and listing the browser's folder; the first that comes
// before every real profile is kept. A browser never opens a folder that
// isn't in its own list of profiles, and its update snapshot (see
// SnapshotCopies) copies only "Default" and "Profile <number>": none of the
// pool's names are either.

// firstPool is the pool the names of the first-in-line profiles come from.
const firstPool = "first-profile"

// probeFirst makes the folder name in dir for a moment and lists dir in the
// file system's own order (not sorted), as the person u. A variable so tests
// can stand in for a file system with another order.
var probeFirst = func(u config.UserInfo, dir, name string) (listed []string, err error) {
	err = asProbe(u, dir, func() error {
		p := filepath.Join(dir, name)
		if err := os.Mkdir(p, 0o700); err != nil {
			return err
		}
		defer os.Remove(p)
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer d.Close()
		listed, err = d.Readdirnames(-1)
		return err
	})
	return listed, err
}

// listsBefore reports whether name comes before every rival in listed (the
// folder's own order). A folder with no rival in it says nothing either
// way: false.
func listsBefore(listed []string, name string, rival func(string) bool) bool {
	seen, rivals := false, 0
	for _, n := range listed {
		switch {
		case n == name:
			seen = true
		case rival(n):
			if !seen {
				return false
			}
			rivals++
		}
	}
	return seen && rivals > 0
}

// pickFirst is the first of names (in this install's order) that lists
// before every rival in dir, as the person u; else the first name not taken
// there (a second fake profile still, just not first in line), "" if every
// name is.
func pickFirst(u config.UserInfo, dir string, names []string, taken func(string) bool, rival func(string) bool) string {
	fallback := ""
	for _, n := range names {
		if taken(n) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			continue
		}
		if fallback == "" {
			fallback = n
		}
		if listed, err := probeFirst(u, dir, n); err == nil && listsBefore(listed, n, rival) {
			return n
		}
	}
	return fallback
}

// chromiumProfile reports whether name is a profile folder a Chromium
// browser makes: "Default", "Profile <anything>", "Guest Profile",
// "System Profile".
func chromiumProfile(name string) bool {
	return name == "Default" || strings.HasPrefix(name, "Profile ") || name == "Guest Profile" || name == "System Profile"
}

// inOrder is names in this install's order for what: the same names, turned
// round by the install's variant, so the pick differs from one PC to the
// next while every name stays a candidate.
func inOrder(u config.UserInfo, what string, names []string) []string {
	if len(names) == 0 {
		return nil
	}
	k := variantN(u, what, len(names))
	return append(append([]string(nil), names[k:]...), names[:k]...)
}

// FirstInLine reports whether the fake profile of embedded bait s lists
// before every real profile in its browser's folder now (as the person u):
// false for any other bait, and when there's no real profile to come
// before. It lists the folder (nothing is made or opened).
func FirstInLine(s Spec, u config.UserInfo) bool {
	if s.Inside == nil {
		return false
	}
	dir, own := s.Inside(u), ProfileFolder(u, s.ID)
	rival := chromiumProfile
	if s.profilesFile() == firefoxIndex {
		dir, own = j(dir, s.ProfileDir), firefoxFolder(u, s.ID)
		used := firefoxProfiles(s.Inside(u))
		rival = func(n string) bool { return used[n] }
	}
	d, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer d.Close()
	listed, err := d.Readdirnames(-1)
	if err != nil {
		return false
	}
	return listsBefore(listed, own, func(n string) bool { return n != own && rival(n) })
}
