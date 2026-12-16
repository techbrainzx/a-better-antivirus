package baits

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// Inner baits (an experiment, off unless its switch is on).
//
// A token grabber reads every file of Discord's "Local Storage/leveldb"
// folder in the order the folder lists. ABA's Discord decoys are folders of
// their own, for Discord apps you don't have: a grabber gets to them after
// it has read your real Discord's folder. An inner bait is one fake table
// file inside that real folder, named so that it lists before every real
// file there: the grabber opens it first, and the instant guard freezes it
// inside that open, before it has read a real file.
//
// It must never harm the real store (docs/test-runs/2026-12-14-discord-
// inner-bait.md has the whole analysis). LevelDB only ever acts on files
// whose names it parses as its own (db/filename.cc ParseFileName: CURRENT,
// LOCK, LOG, LOG.old, MANIFEST-<n>, and <n>.log/.ldb/.sst/.dbtmp, <n> the
// digits up to the first non-digit). Opening, recovery, the clean-up of
// files it no longer needs (DeleteObsoleteFiles), RepairDB and DestroyDB
// all skip any other name. A file named "000000.ldb" would be table number
// 0 to it: deleted on every start, and taken into the database by a
// RepairDB (a fake token over the real one: logged out). So the bait's name
// starts with LevelDB's six digits and "0" (no LevelDB file ever has number
// 0: the first file is MANIFEST-000001), which lists it before every real
// file by name, and goes on with "-" before ".ldb", which LevelDB doesn't
// parse: it isn't one of LevelDB's files at all, and LevelDB never opens,
// counts, deletes or repairs it. Grabbers pick files by their ending
// (".ldb", ".log"), so they still read it.
//
// The order a folder lists in is the file system's own: by name on NTFS
// (and in any program that sorts), by a hash of the name on APFS and ext4,
// by when it was made on Btrfs. So the name is picked by trying: each name
// of the pool is made for a moment (an empty file, made only if the name is
// free) and the folder listed; the first that comes before every real table
// and log file is kept (see firstinline.go, which does the same for fake
// browser profiles).

// InnerDiscord is the experimental switch for the inner bait in Discord's
// own login folder (`aba experiment discord-inner-bait on`).
const InnerDiscord = "discord-inner-bait"

// innerSwitches are the experimental switches the places file may name.
var innerSwitches = map[string]bool{InnerDiscord: true}

// innerPool is how many names an inner bait may try: enough that one lists
// first in a hashed folder of a dozen files nearly always (each try has
// about one chance in the number of files there).
const innerPool = 40

// innerNames are the names inner bait what may have, in this install's
// order: "000000-<n>.ldb".
func innerNames(u config.UserInfo, what string) []string {
	names := make([]string, innerPool)
	for i := range names {
		names[i] = fmt.Sprintf("000000-%d.ldb", i+1)
	}
	return inOrder(u, "inner-"+what, names)
}

// LevelDBParses reports whether LevelDB takes name for one of its own
// files, as its ParseFileName (db/filename.cc) does: only such a file is
// ever opened, deleted or repaired by it.
func LevelDBParses(name string) bool {
	switch name {
	case "CURRENT", "LOCK", "LOG", "LOG.old":
		return true
	}
	rest := name
	if r, ok := strings.CutPrefix(name, "MANIFEST-"); ok {
		d, r2, ok := decimal(r)
		return ok && d && r2 == ""
	}
	_, rest, ok := decimal(rest)
	if !ok {
		return false
	}
	switch rest {
	case ".log", ".sst", ".ldb", ".dbtmp":
		return true
	}
	return false
}

// decimal is LevelDB's ConsumeDecimalNumber: the digits s starts with (at
// least one, and no more than a 64-bit number holds), and the rest.
func decimal(s string) (digits bool, rest string, ok bool) {
	var v uint64
	i := 0
	for ; i < len(s) && s[i] >= '0' && s[i] <= '9'; i++ {
		d := uint64(s[i] - '0')
		if v > (^uint64(0)-d)/10 {
			return false, s, false
		}
		v = v*10 + d
	}
	return i > 0, s[i:], i > 0
}

// innerRival reports whether name is one of the real store's files a token
// grabber reads (LevelDB's tables and logs), which the bait must list
// before.
func innerRival(name string) bool {
	if !LevelDBParses(name) {
		return false
	}
	switch strings.ToLower(filepath.Ext(name)) {
	case ".ldb", ".log", ".sst":
		return true
	}
	return false
}

// ErrInnerNotReady is in the error for an inner bait that can't be planted
// now: the app isn't installed for the person, or hasn't made its folder.
var ErrInnerNotReady = errors.New("not ready")

// InnerReady is the folder inner bait s goes in for the person u, or why it
// can't go there now (""): only into the real app's own folder, which it
// has made itself (ABA never makes it), while its program is installed.
func InnerReady(s Spec, u config.UserInfo) (dir, why string) {
	if s.Within == nil {
		return "", "not an inner bait"
	}
	dir = s.Within(u)
	if dir == "" {
		return "", "no folder for it"
	}
	if s.Host != nil && firstExisting(s.Host(u)) == "" {
		return dir, "the app isn't installed"
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return dir, "the app hasn't made its folder (" + dir + ")"
	}
	if !PlainDir(fi) {
		return dir, "its folder is a link (" + dir + ")"
	}
	return dir, ""
}

// probeInner makes an empty file called name in dir for a moment (only if
// nothing has that name) and lists dir in the file system's own order, as
// the person u. A variable so tests can stand in for a file system with
// another order.
var probeInner = func(u config.UserInfo, dir, name string) (listed []string, err error) {
	err = asProbe(u, dir, func() error {
		p := filepath.Join(dir, name)
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		f.Close()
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

// pickInner is the first of names that lists before every real table and
// log file in dir; else the first that's free (the bait is still there,
// just not first in line); "" if none is.
func pickInner(u config.UserInfo, dir string, names []string) string {
	fallback := ""
	for _, n := range names {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			continue
		}
		listed, err := probeInner(u, dir, n)
		if err != nil {
			continue
		}
		if fallback == "" {
			fallback = n
		}
		if listsBefore(listed, n, innerRival) {
			return n
		}
	}
	return fallback
}

// PlantInner plants inner bait s for the person u: one file, under a name
// that lists first in the app's folder, made only if nothing has that name
// (never over a file of the app's). Its state records that one file, which
// is all `Remove` ever deletes.
func PlantInner(s Spec, u config.UserInfo, g *Gen) (*config.BaitState, error) {
	dir, why := InnerReady(s, u)
	if why != "" {
		return nil, fmt.Errorf("%s: %s: %w", s.Name, why, ErrInnerNotReady)
	}
	files := s.Files(u)
	if len(files) != 1 {
		return nil, fmt.Errorf("%s: an inner bait is one file", s.Name)
	}
	name := pickInner(u, dir, innerNames(u, s.ID))
	if name == "" {
		return nil, fmt.Errorf("%s: no free name in %s", s.Name, dir)
	}
	f := files[0]
	f.Path, f.Alt = filepath.Join(dir, name), nil
	one := s
	one.Files = func(config.UserInfo) []FileSpec { return []FileSpec{f} }
	return Create(one, u, g)
}

// InnerFirst reports whether inner bait bs's file lists before every real
// table and log file in its folder now (nothing is made or opened; false
// when there's no real file to come before).
func InnerFirst(bs *config.BaitState) bool {
	if bs == nil || len(bs.Files) == 0 {
		return false
	}
	dir, own := filepath.Split(bs.Files[0].Path)
	d, err := os.Open(dir)
	if err != nil {
		return false
	}
	defer d.Close()
	listed, err := d.Readdirnames(-1)
	if err != nil {
		return false
	}
	return listsBefore(listed, own, innerRival)
}

// IsInner reports whether bait id (a state ID) is an inner bait.
func IsInner(id string) bool {
	s, ok := ByStateID(id)
	return ok && s.Within != nil
}

// InnerSpecs are the catalog's inner baits for switch name.
func InnerSpecs(name string) []Spec {
	var out []Spec
	for _, s := range Catalog {
		if s.Within != nil && s.Experimental == name {
			out = append(out, s)
		}
	}
	return out
}

// Re-planting.
//
// The app may delete the bait (LevelDB never does, see above, but a
// reset of Discord's storage takes the folder with it). ABA plants it
// again, but not in a loop with the app: the first time at once, then after
// 1, 2, 4… minutes, at most innerMaxWait apart, counted again from nothing
// after a quiet day.

// innerMaxWait is the longest an inner bait waits to be planted again.
const innerMaxWait = 6 * time.Hour

// innerQuiet is how long without a re-plant starts the count again.
const innerQuiet = 24 * time.Hour

// InnerWait is how long after its last re-plant inner bait bs waits before
// it's planted again, as of now (0: now).
func InnerWait(bs *config.BaitState, now time.Time) time.Duration {
	streak := bs.ReplantStreak
	if bs.ReplantedAt.IsZero() || now.Sub(bs.ReplantedAt) >= innerQuiet {
		streak = 0
	}
	if streak == 0 {
		return 0
	}
	wait := time.Minute << min(streak-1, 20)
	if wait > innerMaxWait || wait <= 0 {
		wait = innerMaxWait
	}
	if left := bs.ReplantedAt.Add(wait).Sub(now); left > 0 {
		return left
	}
	return 0
}

// NoteInnerReplant counts a re-plant of bs at now.
func NoteInnerReplant(bs *config.BaitState, now time.Time) {
	if bs.ReplantedAt.IsZero() || now.Sub(bs.ReplantedAt) >= innerQuiet {
		bs.ReplantStreak = 0
	}
	bs.ReplantStreak++
	bs.Replants++
	bs.ReplantedAt = now
}
