// Package trusted keeps a short record of the bait touches ABA let pass
// without an alert because it trusts the program outright: the system's own
// scanner or search, one of your rules, your scanner, the genuine app in its
// own decoy, a browser backing up its profile. The activity chart counts those
// touches (Home's chart) but keeps no names; without this record nothing
// could say which program they were.
//
// One entry per program, reason and day, with a count: a scanner going
// through a hundred baits is one entry. The file is in ABA's data folder
// (administrators only), never sent anywhere, and stays small: days older
// than Keep go, at most MaxEntries entries (the oldest go first), and a
// file past maxFile is refused when read (and started again).
//
// The service notes touches in memory (Recorder.Note: a short lock, no
// disk) and writes them out with its other counts, about once a minute.
package trusted

import (
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// Version of the file.
const Version = 1

// Keep is how many days the record keeps (as the activity chart: the chart
// shows 30).
const Keep = 35

// MaxEntries caps the entries (the oldest go first).
const MaxEntries = 400

// MaxBaits is how many different baits an entry names; past that only a
// number (More).
const MaxBaits = 20

// maxFile: a file bigger than this isn't ABA's. MaxEntries entries at their
// longest (every field cut, see clip) stay under it; Save drops the oldest
// until they do.
const maxFile = 1 << 20

// maxOthers: how many baits past MaxBaits an entry tells apart.
const maxOthers = 100

// maxCount caps a count (a program reading a bait in a loop).
const maxCount = 10_000_000

// Field lengths (runes).
const (
	maxPath   = 400
	maxDetail = 200
	maxBait   = 60
)

// Why an entry's program was trusted: a word the app and the CLI turn into
// plain words.
const (
	WhySystem   = "system"   // the system's own scanner or search (Defender, Windows Search, Spotlight…)
	WhyRule     = "rule"     // one of your trust rules
	WhyScanner  = "scanner"  // you said it is your scanner
	WhyHome     = "home"     // the genuine app, in its own decoy
	WhySnapshot = "snapshot" // a browser backing up its profile folders
	WhyAnswered = "answered" // part of a run you already answered
	WhyOther    = "other"    // a program ABA trusts for another reason (Detail says which)
)

// Entry is one program's trusted touches for one reason on one day.
type Entry struct {
	Date    string    `json:"date"` // 2006-01-02, local time
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Program string    `json:"program"` // file name
	Path    string    `json:"path"`    // the program's file
	Why     string    `json:"why"`     // Why*
	Detail  string    `json:"detail,omitempty"`
	Count   int       `json:"count"`
	// Baits: the different baits it touched (their IDs), at most MaxBaits;
	// More is how many others (told apart by a short fingerprint each,
	// Others: at most maxOthers, then More only grows).
	Baits  []string `json:"baits"`
	More   int      `json:"more,omitempty"`
	Others []uint32 `json:"others,omitempty"`
}

// Log is the file.
type Log struct {
	Version int `json:"version"`
	// Since is when this record started: touches before it were only
	// counted (the activity chart), never listed.
	Since   time.Time `json:"since"`
	Entries []Entry   `json:"entries"` // oldest first
}

// File is where the record is.
func File() string { return filepath.Join(paths.DataDir(), "trusted-touches.json") }

// DayOf is t's day in t's own time zone.
func DayOf(t time.Time) string { return t.Format("2006-01-02") }

// New is an empty record started at now.
func New(now time.Time) *Log { return &Log{Version: Version, Since: now, Entries: []Entry{}} }

// Load reads the record at path (os.ErrNotExist when there's none).
func Load(path string) (*Log, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s is too big to be ABA's (%d bytes or more)", path, maxFile)
	}
	var l Log
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if l.Version != Version {
		return nil, fmt.Errorf("%s: version %d, not %d", path, l.Version, Version)
	}
	l.tidy(time.Now())
	return &l, nil
}

// encode is the file's bytes: the oldest entries go until it fits maxFile.
func (l *Log) encode() ([]byte, error) {
	for {
		b, err := json.Marshal(l)
		if err != nil || len(b) <= maxFile || len(l.Entries) == 0 {
			return b, err
		}
		l.Entries = l.Entries[max(1, len(l.Entries)/8):]
	}
}

// Save writes the record to path (owner only, in ABA's data folder, replaced
// whole: as the activity chart).
func Save(path string, l *Log) error {
	b, err := l.encode()
	if err != nil {
		return err
	}
	return write(path, b)
}

// write puts b at path: the data folder made if need be, the file replaced
// whole and owner only (a variable for the tests).
var write = func(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return paths.WritePrivateAtomic(path, b)
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if r := []rune(s); len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

// base is the file name in a Windows or Unix path.
func base(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[i+1:]
	}
	return p
}

// Add notes one trusted touch at t: the program (its file), why (Why*),
// the words behind it (detail) and the bait's ID.
func (l *Log) Add(t time.Time, program, why, detail, bait string) {
	if program == "" {
		program = "?"
	}
	if why == "" {
		why = WhyOther
	}
	program, detail, bait = clip(program, maxPath), clip(detail, maxDetail), clip(bait, maxBait)
	date := DayOf(t)
	var e *Entry
	for i := len(l.Entries) - 1; i >= 0; i-- { // (today's are at the end)
		x := &l.Entries[i]
		if x.Date == date && x.Why == why && strings.EqualFold(x.Path, program) {
			e = x
			break
		}
		if x.Date < date {
			break
		}
	}
	if e == nil {
		l.Entries = append(l.Entries, Entry{Date: date, First: t, Last: t, Program: base(program), Path: program, Why: why, Detail: detail, Baits: []string{}})
		e = &l.Entries[len(l.Entries)-1]
		if n := len(l.Entries); n > 1 && l.Entries[n-2].Date > date { // (a clock that went back)
			sort.SliceStable(l.Entries, func(i, j int) bool { return l.Entries[i].Date < l.Entries[j].Date })
			for i := range l.Entries {
				if l.Entries[i].Date == date && l.Entries[i].Why == why && l.Entries[i].Path == program {
					e = &l.Entries[i]
				}
			}
		}
	}
	if e.Count < maxCount {
		e.Count++
	}
	if t.Before(e.First) {
		e.First = t
	}
	if t.After(e.Last) {
		e.Last = t
	}
	if bait != "" && !containsFold(e.Baits, bait) {
		if len(e.Baits) < MaxBaits {
			e.Baits = append(e.Baits, bait)
		} else if h := fingerprint(bait); !slices.Contains(e.Others, h) && e.More < maxCount {
			if len(e.Others) < maxOthers {
				e.Others = append(e.Others, h)
			}
			e.More++ // (past maxOthers a bait may be counted twice: rare, and only "N more")
		}
	}
	if len(l.Entries) > MaxEntries {
		l.Entries = append([]Entry{}, l.Entries[len(l.Entries)-MaxEntries:]...)
	}
}

func fingerprint(bait string) uint32 {
	f := fnv.New32a()
	f.Write([]byte(strings.ToLower(bait)))
	return f.Sum32()
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// tidy drops days older than Keep, broken entries, and the oldest past
// MaxEntries.
func (l *Log) tidy(now time.Time) {
	cut := DayOf(now.AddDate(0, 0, -(Keep - 1)))
	out := l.Entries[:0]
	for _, e := range l.Entries {
		if _, err := time.Parse("2006-01-02", e.Date); err != nil || e.Date < cut || e.Count <= 0 {
			continue
		}
		e.Count, e.More = min(e.Count, maxCount), max(0, min(e.More, maxCount))
		if len(e.Others) > maxOthers {
			e.Others = e.Others[:maxOthers]
		}
		if len(e.Baits) > MaxBaits {
			e.More += len(e.Baits) - MaxBaits
			e.Baits = e.Baits[:MaxBaits]
		}
		if e.Baits == nil {
			e.Baits = []string{}
		}
		e.Path, e.Program, e.Detail = clip(e.Path, maxPath), clip(e.Program, maxPath), clip(e.Detail, maxDetail)
		out = append(out, e)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Date < out[j].Date })
	if len(out) > MaxEntries {
		out = out[len(out)-MaxEntries:]
	}
	if out == nil {
		out = []Entry{}
	}
	l.Entries = out
}

// Recent is the entries of the n days ending with now's, newest first.
func (l *Log) Recent(n int, now time.Time) []Entry {
	out := []Entry{}
	if l == nil || n <= 0 {
		return out
	}
	cut, end := DayOf(now.AddDate(0, 0, 1-n)), DayOf(now)
	for _, e := range l.Entries {
		if e.Date >= cut && e.Date <= end {
			out = append(out, e)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// Recorder is the service's record: noted in memory, written out by Flush
// (every minute or so, and as the service stops).
type Recorder struct {
	mu     sync.Mutex
	path   string
	log    *Log
	dirty  bool
	failed bool // a write failed (said once)
	// writing: a Flush is writing (only one at a time; Note never waits
	// for it).
	writing sync.Mutex
	// Errf is told what went wrong reading or writing (nil: nothing).
	Errf func(format string, args ...any)
}

// Open loads the record at path for the service, or starts one (new when
// there's none or the file isn't ABA's).
func Open(path string, now time.Time, errf func(format string, args ...any)) *Recorder {
	r := &Recorder{path: path, Errf: errf}
	l, err := Load(path)
	switch {
	case err == nil:
		r.log = l
	case errors.Is(err, os.ErrNotExist):
		r.log, r.dirty = New(now), true
	default:
		r.log, r.dirty = New(now), true
		r.errf("trusted touches: %v: starting it again", err)
	}
	return r
}

func (r *Recorder) errf(f string, a ...any) {
	if r.Errf != nil {
		r.Errf(f, a...)
	}
}

// Note records one trusted touch at t, in memory only: a short lock, no
// disk (it runs on the path of every bait read).
func (r *Recorder) Note(t time.Time, program, why, detail, bait string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.log.Add(t.Local(), program, why, detail, bait)
	r.dirty = true
	r.mu.Unlock()
}

// Flush writes the record if anything changed since it was last written.
// The file is written outside the lock Note takes: a slow disk never holds
// up a touch. A failed write is said once (and tried again next time).
func (r *Recorder) Flush() {
	if r == nil {
		return
	}
	r.writing.Lock()
	defer r.writing.Unlock()
	r.mu.Lock()
	if !r.dirty {
		r.mu.Unlock()
		return
	}
	r.log.tidy(time.Now().Local())
	b, err := r.log.encode()
	r.dirty = false
	r.mu.Unlock()
	if err == nil {
		err = write(r.path, b)
	}
	if err != nil {
		r.mu.Lock()
		r.dirty = true
		said := r.failed
		r.failed = true
		r.mu.Unlock()
		if !said {
			r.errf("trusted touches: %v", err)
		}
		return
	}
	r.mu.Lock()
	r.failed = false
	r.mu.Unlock()
}

// Snapshot is a copy of the record as it is now.
func (r *Recorder) Snapshot() *Log {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	cp := *r.log
	cp.Entries = make([]Entry, len(r.log.Entries))
	for i, e := range r.log.Entries {
		e.Baits = append([]string{}, e.Baits...)
		e.Others = append([]uint32(nil), e.Others...)
		cp.Entries[i] = e
	}
	return &cp
}
