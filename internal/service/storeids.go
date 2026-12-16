package service

import (
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// storeIDs says which real store file (Chrome's Login Data, a wallet…) an
// opened file is, by the file's identity on disk, not by the name it was
// opened by. A name is only what the opener chose: an 8.3 short name
// (…\USERDA~1\Default\LOGIND~2), a hard link the person's own account can
// make to Login Data in any folder (no administrator needed), a folder link
// into "User Data", the file or its whole folder renamed or moved first and
// read after (a wallet's folder, a profile while the browser is closed).
// The test (beta.19, Windows 11) read Chrome's and Edge's real Login Data by
// their short names and ABA heard nothing.
//
// A file is known by its own identity; failing that, by the identity of a
// folder of it that is a watched folder (a renamed wallet folder whose files
// came after the last look). Asked only for an audited open whose name
// matched nothing ABA watches (Windows: only files that carry ABA's audit
// rule are logged at all, and the rule moves with a renamed file), so the
// usual open costs nothing. The identities are taken again when one isn't
// found and they are older than storeIDsFresh, or the file opened was made,
// renamed or linked since they were taken (changed): a browser that makes
// Login Data anew (a new file renamed over the old one) gives it a new
// identity, and a profile made since has files the last list didn't have;
// a file made anew and read at once through a link made at once is newer
// than the list however fresh the list is. An identity
// that stops being a watched file's or folder's (renamed away, replaced) is
// kept for storeIDsRetired: a link to the old file still reaches the old
// file's passwords, and a renamed folder is still the wallet.
type storeIDs struct {
	mu   sync.Mutex
	ids  map[string]storeID // identity -> which file or folder
	at   time.Time
	look storeLook
	miss map[string]time.Time // names lately found to be none of them
}

// storeLook is how storeIDs finds the watched files and folders, and
// identities. Every one of them may be nil.
type storeLook struct {
	files, dirs func() []string                // the watched store files and their folders now
	fileID      func(string) (string, bool)    // a watched file's identity (attributes only: never an audited open)
	dirID       func(string) (string, bool)    // a folder's identity (attributes only)
	nameID      func(string) (string, bool)    // the identity of what an opened name leads to (bounded in time)
	changed     func(string) (time.Time, bool) // when what an opened name leads to was last made, renamed or linked (attributes only)
	skip        func(string) bool              // files that aren't real data (ABA's baits in a store's folder)
}

// storeID is a watched file or folder an identity was (until: when it
// stopped being that one's; zero while it is).
type storeID struct {
	path  string
	dir   bool
	until time.Time
}

const (
	// storeIDsFresh: how old the identities may be before a miss takes them
	// again (at most once per this long, however many misses).
	storeIDsFresh = 5 * time.Second
	// storeIDsMiss: how long a name found to be none of them isn't asked
	// again (a flood of opens of one other audited file costs one look per
	// this).
	storeIDsMiss = 2 * time.Second
	// storeIDsRetired: how long a former identity counts.
	storeIDsRetired = 24 * time.Hour
	storeIDsMax     = 8192
	// storeIDsUp: how many folders up from an opened file are compared
	// with the watched folders.
	storeIDsUp = 8
)

// set says how to look, and takes the identities now.
func (x *storeIDs) set(l storeLook, now time.Time) {
	x.mu.Lock()
	x.look = l
	x.mu.Unlock()
	x.index(now)
}

// index takes every watched file's and folder's identity again.
func (x *storeIDs) index(now time.Time) {
	x.mu.Lock()
	l := x.look
	x.mu.Unlock()
	ids := map[string]storeID{}
	add := func(list func() []string, idOf func(string) (string, bool), dir bool) {
		if list == nil || idOf == nil {
			return
		}
		for _, p := range list() {
			if !dir && l.skip != nil && l.skip(p) {
				continue
			}
			if id, ok := idOf(p); ok && len(ids) < storeIDsMax {
				if _, taken := ids[id]; !taken {
					ids[id] = storeID{path: p, dir: dir}
				}
			}
		}
	}
	add(l.files, l.fileID, false)
	add(l.dirs, l.dirID, true)
	x.mu.Lock()
	for id, was := range x.ids {
		if _, still := ids[id]; still || len(ids) >= storeIDsMax {
			continue
		}
		if was.until.IsZero() {
			was.until = now
		}
		if now.Sub(was.until) < storeIDsRetired {
			ids[id] = was
		}
	}
	x.ids, x.at, x.miss = ids, now, map[string]time.Time{}
	x.mu.Unlock()
}

// which is the watched file that name (as an open was logged) is, by its
// identity or a folder of it; ok false when it's none of them, or can't be
// told. For a file in a watched folder that was renamed, it's the file's
// place in the folder under the folder's watched name.
func (x *storeIDs) which(name string, now time.Time) (string, bool) {
	x.mu.Lock()
	nameID, changed, n, at := x.look.nameID, x.look.changed, len(x.ids), x.at
	x.mu.Unlock()
	if nameID == nil {
		return "", false
	}
	// (missed: by the name and the file it leads to now, so a name made
	// again for another file is asked about again)
	fileID, _ := nameID(name)
	key := strings.ToLower(name) + "|" + fileID
	x.mu.Lock()
	t, missed := x.miss[key]
	x.mu.Unlock()
	stale := now.Sub(at) >= storeIDsFresh
	if !stale && fileID != "" && changed != nil {
		c, ok := changed(name)
		stale = ok && !c.Before(at.Add(-time.Second)) // (a second of slack: the file system's clock and this one)
	}
	if (missed && now.Sub(t) < storeIDsMiss) || (n == 0 && !stale) {
		return "", false
	}
	if p, ok := x.find(name, fileID, nameID, now, stale); ok {
		return p, true
	}
	x.mu.Lock()
	if x.miss == nil || len(x.miss) > storeIDsMax {
		x.miss = map[string]time.Time{}
	}
	x.miss[key] = now
	x.mu.Unlock()
	return "", false
}

func (x *storeIDs) get(id string) (storeID, bool) {
	if id == "" {
		return storeID{}, false
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	f, ok := x.ids[id]
	return f, ok
}

func (x *storeIDs) find(name, fileID string, nameID func(string) (string, bool), now time.Time, stale bool) (string, bool) {
	if f, ok := x.get(fileID); ok && !f.dir {
		return f.path, true
	}
	if stale {
		x.index(now)
		if f, ok := x.get(fileID); ok && !f.dir {
			return f.path, true
		}
	}
	// A folder of it, nearest first: the file under the folder's watched
	// name.
	rel, up := filepath.Base(name), filepath.Dir(name)
	for i := 0; i < storeIDsUp && up != filepath.Dir(up); i++ {
		id, _ := nameID(up)
		if f, ok := x.get(id); ok && f.dir {
			return filepath.Join(f.path, rel), true
		}
		rel, up = filepath.Join(filepath.Base(up), rel), filepath.Dir(up)
	}
	return "", false
}
