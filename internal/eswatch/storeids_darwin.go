package eswatch

// The real stores by identity (see Watcher.SyncStoreFiles).
//
// eslogger names a file as the opener reached it: a hard link the person's
// own account made to Login Data in another folder, the file or its whole
// folder renamed or moved first (a wallet's folder, a profile while the
// browser is closed), is a name no store prefix matches. Every file in an
// event comes with its stat though: the device and inode say which file it
// is whatever its name. The watched files' and folders' inodes are looked
// for in the raw line (one pass over it, no JSON read and no file opened
// for a line that has none), and a folder renamed is followed by name from
// its rename event on, so a file written in it since is still the store's.

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"time"
)

// storeIDs is what the watcher knows of the stores by identity. Its maps
// are never changed once made (a change makes new ones): line reads them
// without the lock.
type storeIDs struct {
	ids     map[uint64]storeNode  // inode -> the file or folder
	byPath  map[string]uint64     // a watched file's path -> its inode
	aliases map[string]storeAlias // a watched folder's new name (lower case) -> the folder
}

// storeNode is a store's file or folder: dev and inode, until when it
// counts (zero: it's there now; else renamed away or made anew).
type storeNode struct {
	dev   uint64
	path  string
	dir   bool
	until time.Time
}

// storeAlias is a watched folder's new name.
type storeAlias struct {
	name, path string
	until      time.Time
}

const (
	// storeFormerFor: how long a file or folder that stopped being a
	// store's under its name counts as one.
	storeFormerFor = 24 * time.Hour
	storeIDsMax    = 8192
)

var inoKey = []byte(`"st_ino":`)

// hit says whether line mentions a watched file's or folder's inode.
func (x storeIDs) hit(line []byte) bool {
	if len(x.ids) == 0 {
		return false
	}
	for off := 0; off < len(line); {
		i := bytes.Index(line[off:], inoKey)
		if i < 0 {
			return false
		}
		j := off + i + len(inoKey)
		k := j
		var n uint64
		for k < len(line) && line[k] >= '0' && line[k] <= '9' {
			n = n*10 + uint64(line[k]-'0')
			k++
		}
		if k > j {
			if _, ok := x.ids[n]; ok {
				return true
			}
		}
		off = k
	}
	return false
}

// which is the watched file (dir: folder) st is.
func (x storeIDs) which(st fileStat, dir bool) (string, bool) {
	n, ok := x.ids[st.Ino]
	if !ok || n.dev != uint64(st.Dev) || n.dir != dir || (!n.until.IsZero() && time.Now().After(n.until)) {
		return "", false
	}
	return n.path, true
}

// known says whether p is a watched file's own name.
func (x storeIDs) known(p string) bool {
	_, ok := x.byPath[p]
	return ok
}

// unalias is p named through the watched folder it's in under a new name
// ("" when it isn't in one).
func (x storeIDs) unalias(p string) string {
	if len(x.aliases) == 0 {
		return ""
	}
	lp := strings.ToLower(p)
	if len(lp) != len(p) {
		return "" // (a name whose lower case is another length: not followed)
	}
	now := time.Now()
	for k, a := range x.aliases {
		if now.After(a.until) {
			continue
		}
		if lp == k || strings.HasPrefix(lp, k+"/") {
			return a.path + p[len(k):]
		}
	}
	return ""
}

// SyncStoreFiles sets the real stores' files and their folders, by
// identity: one read under any other name is handed to OnStoreOpen as the
// file it is (Event.Path; Event.Alias: the name it was read by). A file or
// folder that's no longer there counts for storeFormerFor more.
func (w *Watcher) SyncStoreFiles(files, dirs []string) {
	now := time.Now()
	ids, byPath := map[uint64]storeNode{}, map[string]uint64{}
	add := func(p string, dir bool) {
		fi, err := os.Lstat(p)
		if err != nil || fi.IsDir() != dir || (!dir && !fi.Mode().IsRegular()) || len(ids) >= storeIDsMax {
			return
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			ids[st.Ino] = storeNode{dev: uint64(uint32(st.Dev)), path: p, dir: dir}
			if !dir {
				byPath[p] = st.Ino
			}
		}
	}
	for _, f := range files {
		add(onDataVolume(f), false)
	}
	for _, d := range dirs {
		add(onDataVolume(d), true)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	for ino, was := range w.storeID.ids {
		if _, still := ids[ino]; still || len(ids) >= storeIDsMax {
			continue
		}
		if was.until.IsZero() {
			was.until = now.Add(storeFormerFor)
		}
		if now.Before(was.until) {
			ids[ino] = was
		}
	}
	w.storeID.ids, w.storeID.byPath = ids, byPath
	w.rebuildStores()
}

// storeSeen: the watched file p was opened by its name and is st, which
// may be a file made anew under it (a browser renames a new Login Data
// over the old): from now on that's p, and the old one counts for
// storeFormerFor (a link to it still has the old passwords).
func (w *Watcher) storeSeen(p string, st fileStat) {
	w.mu.Lock()
	defer w.mu.Unlock()
	old, ok := w.storeID.byPath[p]
	if !ok || old == st.Ino || len(w.storeID.ids) >= storeIDsMax {
		return
	}
	ids := make(map[uint64]storeNode, len(w.storeID.ids)+1)
	for k, v := range w.storeID.ids {
		ids[k] = v
	}
	if n, ok := ids[old]; ok && n.until.IsZero() {
		n.until = time.Now().Add(storeFormerFor)
		ids[old] = n
	}
	ids[st.Ino] = storeNode{dev: uint64(st.Dev), path: p}
	byPath := make(map[string]uint64, len(w.storeID.byPath))
	for k, v := range w.storeID.byPath {
		byPath[k] = v
	}
	byPath[p] = st.Ino
	w.storeID.ids, w.storeID.byPath = ids, byPath
}

// storeRenames follows a watched folder renamed or moved (by its inode, or
// already followed under a new name): its files are named through the new
// name from now on. A file renamed onto a watched file's name (a browser's
// new Login Data, or a store made anew to be read through a link made at
// once) is that file from the rename on, by the inode the event gives; and
// a link made to a watched file says which file it is now (one made anew
// under the name, never opened by it since).
func (w *Watcher) storeRenames(e *rawEvent, ss [][]byte, sid storeIDs) {
	if raw, ok := e.Event["link"]; ok {
		var x struct {
			Source file `json:"source"`
		}
		if json.Unmarshal(raw, &x) == nil && x.Source.Stat != nil {
			if p := onDataVolume(x.Source.Path); sid.known(p) {
				w.storeSeen(p, *x.Source.Stat)
			}
		}
		return
	}
	raw, ok := e.Event["rename"]
	if !ok {
		return
	}
	var x map[string]json.RawMessage
	if json.Unmarshal(raw, &x) != nil {
		return
	}
	var src file
	json.Unmarshal(x["source"], &src)
	dst := onDataVolume(renameTarget(x["destination"]))
	if src.Stat == nil || dst == "" {
		return
	}
	if sid.known(dst) {
		if _, isDir := sid.which(*src.Stat, true); !isDir {
			w.storeSeen(dst, *src.Stat) // (made anew under the name)
			return
		}
	}
	dir, ok := sid.which(*src.Stat, true)
	if !ok {
		dir = sid.unalias(onDataVolume(src.Path)) // (renamed again)
		if dir == "" || !named(ss, dir) {
			return
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	al := make(map[string]storeAlias, len(w.storeID.aliases)+1)
	now := time.Now()
	for k, v := range w.storeID.aliases {
		if now.Before(v.until) {
			al[k] = v
		}
	}
	if len(al) >= 256 {
		return
	}
	al[strings.ToLower(dst)] = storeAlias{name: dst, path: dir, until: now.Add(storeFormerFor)}
	w.storeID.aliases = al
	w.rebuildStores()
	if w.Logf != nil {
		w.Logf("eslogger: %s (a store's folder) was renamed to %s; reads there are its", dir, dst)
	}
}

// rebuildStores makes the store matcher: the prefixes and the watched
// folders' new names. (w.mu held.)
func (w *Watcher) rebuildStores() {
	n := append([][]byte(nil), w.stores...)
	var names []string
	for _, a := range w.storeID.aliases {
		names = append(names, a.name)
	}
	n = append(n, needlesFold(names)...)
	w.storeM = newMatcher(n)
}

// stats is every file in the event with its stat, by name.
func (e *rawEvent) stats() map[string]fileStat {
	out := map[string]fileStat{}
	for _, raw := range e.Event {
		var x map[string]json.RawMessage
		if json.Unmarshal(raw, &x) != nil {
			continue
		}
		for _, k := range []string{"file", "source", "target", "file1", "file2"} {
			var f file
			if len(x[k]) > 0 && json.Unmarshal(x[k], &f) == nil && f.Path != "" && f.Stat != nil {
				out[onDataVolume(f.Path)] = *f.Stat
			}
		}
	}
	return out
}
