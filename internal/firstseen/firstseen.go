// Package firstseen keeps when ABA first saw each program run: an arrival
// no program can set back.
//
// Some rules judge a program by how long it has been where it is (an
// unsigned program in Program Files that has been there for days was
// installed normally; one that arrived a moment ago with nothing to show
// an installer put it there is a stealer given administrator rights). The
// file's own times are no witness to that: whoever can write the file can
// set them (Windows' SetFileTime, a Mac's creation time), and writing over
// an old file keeps its creation time. So the age those rules use is the
// smaller of what the file's times say and how long ago ABA first saw this
// very file run (classify's Floor). A program the person has used for
// weeks is old because ABA watched it be old.
//
// "This very file" is the file's identity and a mark of its last change no
// program can set back: on Windows the drive's change journal number
// (USN), on macOS and Linux the inode and the time its details last
// changed. A file ABA never saw run, or whose mark changed since
// (overwritten, replaced, moved in), arrived just now, whatever its times
// say; so did one whose mark can't be read (no change journal on that
// drive). A program with a valid signature is the same program for as long
// as the same signer signs what's at its path: an app that updates itself
// in place keeps its age.
//
// Where ABA sees programs run: its record of process starts (noted a
// minute later, never in the record's own path) and each look a rule
// takes. Nothing walks the disk. Kept in ABA's data folder (only SYSTEM
// or root can write there), capped (Max), written whole and renamed into
// place.
package firstseen

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Max is how many programs are kept: the ones seen run longest ago go
// first (the least recently run).
const Max = 8192

// fileMax: a bigger file isn't read back (it can't be one ABA wrote).
const fileMax = 8 << 20

// recheck: a program heard starting again within this of its last look
// isn't looked at again (a rule's own look compares the mark anyway).
const recheck = 10 * time.Minute

// entry is one program path.
type entry struct {
	// Mark: the file's identity and change mark when last looked at
	// ("" none could be read); MarkFirst: when ABA first saw a file with
	// that mark there.
	Mark      string `json:"m,omitempty"`
	MarkFirst int64  `json:"mf"`
	// First: when ABA first saw a program run at this path; Signer: who
	// signs it, as a rule last found ("" none found yet).
	First  int64  `json:"f"`
	Signer string `json:"s,omitempty"`
	// Last: when it was last seen run or looked at (for Max).
	Last int64 `json:"l"`
	// looked: when its mark was last read (not kept).
	looked int64
}

type onDisk struct {
	Began int64             `json:"began"`
	Files map[string]*entry `json:"files"`
}

// Store is the record. Its methods are safe to call at once.
type Store struct {
	saveMu sync.Mutex // keep concurrent saves in snapshot order
	mu     sync.Mutex
	file   string
	began  time.Time
	m      map[string]*entry
	dirty  bool

	// Now and MarkOf are the clock and the reader of a file's mark
	// (variables for tests).
	Now    func() time.Time
	MarkOf func(path string) (string, bool)
	// SignerOf (nil: none) is who validly signs the file at path ("" no
	// one), asked once, when ABA first sees a program run there: an app
	// that updates itself before any rule looks at it keeps its time.
	SignerOf func(path string) string
}

// Open reads the record kept in file (none, or unreadable: a new one,
// begun now; ABA knows of nothing having run before).
func Open(file string) *Store {
	s := &Store{file: file, m: map[string]*entry{}, Now: time.Now, MarkOf: Mark}
	s.began = s.Now()
	if fi, err := os.Lstat(file); err == nil && fi.Mode().IsRegular() && fi.Size() <= fileMax {
		if b, err := os.ReadFile(file); err == nil {
			var d onDisk
			if json.Unmarshal(b, &d) == nil && d.Began > 0 && d.Began <= s.began.Unix() {
				s.began = time.Unix(d.Began, 0)
				now := s.began.Unix()
				if t := s.Now().Unix(); t > now {
					now = t
				}
				for k, e := range d.Files {
					if e == nil || k == "" || e.First <= 0 || e.First > now || e.MarkFirst > now || e.First < d.Began || e.MarkFirst != 0 && e.MarkFirst < d.Began {
						continue // (not what ABA wrote)
					}
					if e.MarkFirst == 0 {
						e.MarkFirst = e.First
					}
					s.m[k] = e
				}
				s.trim()
				return s
			}
		}
	}
	s.dirty = true
	return s
}

// Began is when the record was begun: nothing ABA saw run is older than
// that to it (the first days after ABA arrives, or after this record
// first came with an update).
func (s *Store) Began() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.began
}

func key(path string) string { return paths.Key(path) }

// Ran notes that a program at path started (from the record of process
// starts).
func (s *Store) Ran(path string) {
	if path == "" || !filepath.IsAbs(path) {
		return
	}
	k := key(path)
	now := s.Now()
	s.mu.Lock()
	e := s.m[k]
	if e != nil && now.Unix()-e.looked < int64(recheck/time.Second) {
		s.dirty = s.dirty || e.Last != now.Unix()
		e.Last = now.Unix()
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()
	mark, ok := s.MarkOf(path)
	signer := ""
	if e == nil && s.SignerOf != nil {
		signer = s.SignerOf(path)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m[k] == nil && signer != "" {
		s.note(k, mark, ok, now).Signer = signer
		return
	}
	s.note(k, mark, ok, now)
}

// note records what was found at k now: the program ran (or a rule looked).
func (s *Store) note(k, mark string, ok bool, now time.Time) *entry {
	t := now.Unix()
	e := s.m[k]
	if e == nil {
		e = &entry{First: t, MarkFirst: t, Last: t, looked: t}
		if ok {
			e.Mark = mark
		}
		s.m[k] = e
		s.trim()
	} else if ok && e.Mark != mark {
		// Another file there now. A signed program's time there goes on
		// (who signs it is told at each look: Signed); anything else's
		// starts again.
		e.Mark, e.MarkFirst = mark, t
		if e.Signer == "" {
			e.First = t
		}
	}
	e.Last, e.looked = t, t
	s.dirty = true
	return e
}

// Unsigned is when ABA first saw this very file at path (its mark
// unchanged since) run: now for a file never seen, changed since, or
// whose mark can't be read. For a program with no valid signature.
func (s *Store) Unsigned(path string) time.Time {
	now := s.Now()
	if path == "" {
		return now
	}
	mark, ok := s.MarkOf(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(path)
	e := s.m[k]
	if !ok {
		if e != nil {
			s.dirty = s.dirty || e.Last != now.Unix()
			e.Last = now.Unix()
		}
		return now
	}
	if e != nil && e.Mark == mark && e.Signer == "" && e.MarkFirst > 0 {
		e.Last, e.looked = now.Unix(), now.Unix()
		s.dirty = true
		return time.Unix(e.MarkFirst, 0)
	}
	// Never seen, or another file since; or a path a signed program had,
	// now holding one without a valid signature: a program of its own,
	// arrived just now.
	if e != nil {
		e.Signer, e.Mark = "", "" // (all of it new from here: see note)
	}
	s.note(k, mark, true, now)
	return now
}

// Signed is when ABA first saw a program run at path that signer signs
// (validly): an update in place keeps it, another signer's program there
// arrived just now.
func (s *Store) Signed(path, signer string) time.Time {
	now := s.Now()
	if path == "" || signer == "" {
		return s.Unsigned(path)
	}
	mark, ok := s.MarkOf(path)
	s.mu.Lock()
	defer s.mu.Unlock()
	k := key(path)
	e := s.m[k]
	switch {
	case e == nil:
		e = s.note(k, mark, ok, now)
		e.Signer = signer
		return now
	case strings.EqualFold(e.Signer, signer):
	case e.Signer == "" && ok && e.Mark == mark:
		// The very file seen run before its signer was known (its time
		// there is that file's: see note).
		e.Signer = signer
	case e.Signer == "":
		// Changed since it was seen run, and who signed what was there
		// then isn't known: its time there starts now.
		e.Signer, e.First = signer, now.Unix()
	default:
		// Another signer's program at that path.
		e.Signer, e.First = signer, now.Unix()
	}
	s.note(k, mark, ok, now)
	return time.Unix(e.First, 0)
}

// trim keeps at most Max programs (holding s.mu).
func (s *Store) trim() {
	if len(s.m) <= Max {
		return
	}
	type kl struct {
		k string
		l int64
	}
	all := make([]kl, 0, len(s.m))
	for k, e := range s.m {
		all = append(all, kl{k, e.Last})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].l < all[j].l })
	for _, x := range all[:len(all)-Max] {
		delete(s.m, x.k)
	}
}

// Save writes the record if anything changed since it was last written.
func (s *Store) Save() error {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	d := onDisk{Began: s.began.Unix(), Files: make(map[string]*entry, len(s.m))}
	for k, e := range s.m {
		c := *e
		d.Files[k] = &c
	}
	s.dirty = false
	s.mu.Unlock()
	b, err := json.Marshal(d)
	if err == nil {
		err = writeAtomic(s.file, b)
	}
	if err != nil {
		s.mu.Lock()
		s.dirty = true
		s.mu.Unlock()
	}
	return err
}

// writeAtomic writes b to path whole: a new file (only its owner can
// read it), on disk, then renamed into place.
func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	_, err = tmp.Write(b)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(name, path)
	}
	if err != nil {
		os.Remove(name)
	}
	return err
}
