package service

// The caught program's own files, looked at before the alert (to judge it)
// on Windows: its signature, its fingerprint (for trust rules pinned to
// one file, and to know ABA's own program), the DLLs it loaded from its
// own folder. They're the program's choice, so they're looked at the way
// package safefile does (no links followed, nothing on another computer,
// never waiting on an oplock it holds) and every look is bounded in time.
// What can't be looked at is never trusted for it: a fingerprint that
// couldn't be read matches no rule, a file that couldn't be read isn't
// ABA's own. A signature the program kept ABA from checking (holding the
// file, a link, a stream) counts as none; one that couldn't be checked for
// a reason it had no hand in (too slow, ABA too busy) is Unknown, and only
// a slow one can earn an administrator's program a pass (see engine).
// One look per file at a time (see once).

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
	"github.com/vulnix0x4/a-better-antivirus/internal/safefile"
)

const (
	verifyWait = 5 * time.Second
	statWait   = 2 * time.Second
	// baitStatWait: asking a file's identity on the event loop (is this
	// path a bait under another name?).
	baitStatWait = 500 * time.Millisecond
	hashWait     = 4 * time.Second
	// maxHash: a bigger program isn't fingerprinted before the alert (a
	// padded stealer can be gigabytes): no trust rule pinned to a hash
	// matches it.
	maxHash = 512 << 20
	// maxVerify: a bigger file's signature isn't checked before the alert
	// (that reads all of it: 1.5 GB took a second on a warm cache): it's
	// Unknown (provenance.UncheckedBig), not unsigned. A DLL that big next
	// to a signed program was padded to be (no genuine one comes near):
	// that's held against it.
	maxVerify = 512 << 20
	// factsFor: what's found is kept that long, per file state (its change
	// journal number moves with any change: safefile.Stamp.Key).
	factsFor = 24 * time.Hour
	// sideLoadList bounds listing a program's DLLs. Checking the ones from
	// its own folder takes what the engine allows (a few seconds, or up to
	// half a minute while the program is held frozen: engine.sideLoadLong);
	// normally a fraction of a second.
	sideLoadList = 2 * time.Second
)

// beforeSignature, when set, runs before each signature check (tests:
// a slow disk).
var beforeSignature atomic.Pointer[func(path string)]

type fileFacts struct {
	sig  *provenance.Result
	hash string
	at   time.Time
}

var (
	factsMu sync.Mutex
	facts   = map[string]*fileFacts{}
)

// statOf is safefile.Stat, bounded, one at a time per path.
func statOf(p string) (safefile.Stamp, string) { return statWithin(p, statWait) }

// statWithin is statOf within d.
func statWithin(p string, d time.Duration) (safefile.Stamp, string) {
	type res struct {
		st   safefile.Stamp
		skip string
	}
	r, skip := once("stat|"+strings.ToLower(p), d, func() res {
		st, skip := safefile.Stat(p)
		return res{st, skip}
	})
	if skip != "" {
		return safefile.Stamp{}, skip
	}
	return r.st, r.skip
}

// cached is what's known about the file in the state st describes; nil
// when nothing can be kept for it (see safefile.Stamp.Key).
func cached(st safefile.Stamp) *fileFacts {
	key := st.Key()
	if key == "" {
		return nil
	}
	factsMu.Lock()
	defer factsMu.Unlock()
	for k, e := range facts {
		if time.Since(e.at) > factsFor {
			delete(facts, k)
		}
	}
	f := facts[key]
	if f == nil {
		f = &fileFacts{at: time.Now()}
		if len(facts) < 4096 {
			facts[key] = f
		}
	}
	return f
}

// verifyFile checks p's signature safely, within verifyWait.
func (s *server) verifyFile(p string) provenance.Result {
	r, _ := s.verifyWithin(p, verifyWait)
	return r
}

// verifyLong is verifyFile with up to d, waiting (within d) for a look to
// be free when they're all taken.
func (s *server) verifyLong(p string, d time.Duration) provenance.Result {
	until := time.Now().Add(d)
	for {
		r, _ := s.verifyWithin(p, time.Until(until))
		if r.Unchecked != provenance.UncheckedBusy || time.Until(until) < 250*time.Millisecond {
			return r
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// verifyWithin is verifyFile within d, with the state of the file it's
// about (empty if that couldn't be had).
func (s *server) verifyWithin(p string, d time.Duration) (provenance.Result, safefile.Stamp) {
	st, skip := statOf(p)
	if skip != "" {
		return safefile.Unchecked(skip), st
	}
	if st.Size > maxVerify {
		return provenance.Result{Unknown: true, Unchecked: provenance.UncheckedBig, Error: "not checked: too big to check before the alert"}, st
	}
	f := cached(st)
	if f != nil {
		factsMu.Lock()
		if f.sig != nil {
			r := *f.sig
			factsMu.Unlock()
			// (Kept from before: a cancellation found since still counts.)
			return provenance.Current(r, p), st
		}
		factsMu.Unlock()
	}
	lf, skip := once("sig|"+st.Ident()+"|"+strings.ToLower(p), d, func() safefile.Facts {
		if f := beforeSignature.Load(); f != nil && *f != nil {
			(*f)(p)
		}
		return safefile.Look(p, safefile.Options{NoHash: true})
	})
	switch {
	case skip != "":
		return safefile.Unchecked(skip), st
	case lf.Missing:
		return safefile.Unchecked(safefile.SkipGone), st
	case lf.Signature == nil:
		return safefile.Unchecked(lf.Skip), st
	}
	r := *lf.Signature
	// (Only for the very file that was looked at: one changed in between
	// gets its result, not the cache's entry.)
	if f != nil && lf.Stamp() == st {
		factsMu.Lock()
		f.sig = &r
		factsMu.Unlock()
	}
	return r, st
}

// rememberHash keeps the fingerprint a look found (the one after an alert,
// with more time than matching a rule gets) for the file in the state it
// was read in.
func rememberHash(lf safefile.Facts) {
	if lf.SHA256 == "" {
		return
	}
	if f := cached(lf.Stamp()); f != nil {
		factsMu.Lock()
		f.hash = lf.SHA256
		factsMu.Unlock()
	}
}

// lookHash reads p (in the state st) safely within hashWait: its SHA-256
// ("" if it can't, or it's bigger than maxHash), and the state of what was
// read.
func lookHash(p string, st safefile.Stamp) safefile.Facts {
	lf, _ := once("hash|"+st.Ident()+"|"+strings.ToLower(p), hashWait, func() safefile.Facts {
		return safefile.Look(p, safefile.Options{NoSignature: true, MaxHash: maxHash, Deadline: time.Now().Add(hashWait)})
	})
	return lf
}

// hashFile is p's SHA-256 (for trust rules pinned to one file), kept per
// file state.
func (s *server) hashFile(p string) string {
	st, skip := statOf(p)
	if skip != "" {
		return ""
	}
	f := cached(st)
	if f != nil {
		factsMu.Lock()
		if f.hash != "" {
			h := f.hash
			factsMu.Unlock()
			return h
		}
		factsMu.Unlock()
	}
	lf := lookHash(p, st)
	if lf.Stamp() != st {
		return "" // (changed meanwhile: not the file the rule would be matched against)
	}
	if f != nil && lf.SHA256 != "" {
		factsMu.Lock()
		f.hash = lf.SHA256
		factsMu.Unlock()
	}
	return lf.SHA256
}

// self is what ABA's own programs are: learnt once it could be (a first
// try that fails is tried again next time).
var self struct {
	sync.Mutex
	of                string // which files (selfExe|cliExe) it's about
	known             bool
	selfID, cliID     string
	selfSize, cliSize int64
	selfHash, cliHash string
}

func (s *server) ownFiles() (selfID, cliID string, selfSize, cliSize int64, selfHash, cliHash string) {
	self.Lock()
	defer self.Unlock()
	if of := s.selfExe + "|" + s.cliExe; self.of != of {
		self.of, self.known = of, false
	}
	if !self.known {
		// (ABA's own install paths, by the plain route: see safefile.Own.)
		own := func(p string) safefile.Facts {
			if p == "" {
				return safefile.Facts{}
			}
			f, _ := once("own|"+strings.ToLower(p), hashWait, func() safefile.Facts { return safefile.Own(p) })
			return f
		}
		a, b := own(s.selfExe), own(s.cliExe)
		self.selfID, self.cliID, self.selfSize, self.cliSize, self.selfHash, self.cliHash = a.ID, b.ID, a.Size, b.Size, a.SHA256, b.SHA256
		self.known = a.ID != "" && a.SHA256 != "" && (s.cliExe == "" || (b.ID != "" && b.SHA256 != ""))
	}
	return self.selfID, self.cliID, self.selfSize, self.cliSize, self.selfHash, self.cliHash
}

// isSelf: the very file of the service or the installed CLI (by identity),
// or a copy of either (the same size, then the same SHA-256: `aba test`'s
// reader is a copy in Temp). A file of another size is never read, so a
// huge padded program costs nothing here; one that can't be looked at
// safely in time isn't ABA's. Never kept: a copy could be rewritten in
// place (reading a file of ABA's size is quick).
func (s *server) isSelf(image string) bool {
	selfID, cliID, selfSize, cliSize, selfHash, cliHash := s.ownFiles()
	st, skip := statOf(image)
	switch {
	case skip != "":
		return false
	case st.ID != "" && (st.ID == selfID || st.ID == cliID):
		return true
	case st.Size != selfSize && st.Size != cliSize:
		return false
	}
	lf := lookHash(image, st)
	return lf.SHA256 != "" && lf.ID == st.ID && (lf.SHA256 == selfHash || lf.SHA256 == cliHash)
}

// sideLoaded looks for a DLL loaded from the program's own folder (or
// below it) that nothing vouches for: DLL sideloading, a stealer riding
// inside a signed program started from a folder it controls. The DLLs are
// named by Windows (procinfo.Modules), not by the program's own list, and
// checked safely, within d in all.
//
// dll is the first one held against it, why says why: not signed, a
// signature that doesn't check out, one the program kept ABA from checking
// (held, a link, a stream, gone, padded too big to check, its contents not
// on this PC), or one with no signature of its own that ABA ran out of time
// before checking. unsure says what couldn't be told for reasons it had no
// hand in (a slow check, ABA too busy, a list it couldn't finish): that's
// said, not held against it (a genuine app on a slow PC reading its own
// decoy).
func (s *server) sideLoaded(pid uint32, image string, d time.Duration) (dll, why, unsure string) {
	dir := strings.ToLower(filepath.Dir(image)) + `\`
	if len(dir) < 4 {
		return "", "", ""
	}
	files, complete := procinfo.ModulesWithin(pid, sideLoadList)
	until := time.Now().Add(d)
	embedded := func(p string, d time.Duration) (bool, int64, string) {
		type res struct {
			signed bool
			size   int64
			skip   string
		}
		r, skip := once("pe|"+strings.ToLower(p), d, func() res {
			signed, size, skip := safefile.EmbeddedSignature(p)
			return res{signed, size, skip}
		})
		if skip != "" {
			return false, 0, skip
		}
		return r.signed, r.size, r.skip
	}
	return judgeDLLs(files, complete, image, until, embedded, s.verifyWithin)
}

// judgeDLLs is sideLoaded's verdict on files (what the program had
// loaded; complete: all of it): the ones from image's folder, first a look
// at their headers (which have a signature of their own), then their
// signatures, those without one first (checking those is quick: a Windows
// catalog, or nothing), then the signed ones smallest first, all until
// then. A stealer can't hide its small unsigned DLL behind big signed ones
// that take the time: one with no signature of its own that couldn't be
// checked (out of time, slow, busy) counts against the program.
func judgeDLLs(files []string, complete bool, image string, until time.Time,
	embedded func(p string, d time.Duration) (bool, int64, string),
	verify func(p string, d time.Duration) (provenance.Result, safefile.Stamp)) (dll, why, unsure string) {
	dir := strings.ToLower(filepath.Dir(image)) + `\`
	var bare, own []string     // no signature of their own (or not known yet); their own
	known := map[string]bool{} // in bare: known to have none
	var unsures []string
	note := func(f, why string) {
		if len(unsures) < 3 {
			unsures = append(unsures, "it couldn't check "+filepath.Base(f)+" ("+why+")")
		}
	}
	outOfTime := false
	sizes := map[string]int64{}
	for _, f := range files {
		if !strings.HasPrefix(strings.ToLower(f), dir) || paths.Same(f, image) {
			continue
		}
		left := time.Until(until)
		if left <= 0 {
			outOfTime = true
			bare = append(bare, f) // (not looked at: checked below if there's time, which there isn't)
			continue
		}
		signed, size, skip := embedded(f, min(left, time.Second))
		sizes[f] = size
		switch r := safefile.Unchecked(skip); {
		case skip == "" && signed:
			own = append(own, f)
		case skip == "":
			bare = append(bare, f)
			known[f] = true
		case !r.Unknown || r.Unchecked == provenance.UncheckedCloud:
			// (Held, a link, gone…: the program's doing. Its contents not on
			// this PC: a DLL that's loaded can't be a real cloud file.)
			return f, dllWhy(r), ""
		default:
			bare = append(bare, f) // (slow or busy: its signature is asked next)
		}
	}
	sort.SliceStable(own, func(i, j int) bool { return sizes[own[i]] < sizes[own[j]] })
	for i, f := range append(append([]string(nil), bare...), own...) {
		left := time.Until(until)
		if left <= 0 {
			for _, g := range bare[min(i, len(bare)):] {
				if known[g] {
					return g, "it carries no signature of its own, and ABA ran out of time before it could check it any further", ""
				}
			}
			outOfTime = true
			break
		}
		r, st := verify(f, min(left, verifyWait))
		switch {
		case r.Valid:
		case !r.Unknown:
			return f, dllWhy(r), ""
		case r.Unchecked == provenance.UncheckedBig:
			return f, fmt.Sprintf("it's padded to %d MB, too big to check before the alert", st.Size>>20), ""
		case r.Unchecked == provenance.UncheckedCloud:
			return f, dllWhy(r), ""
		case known[f]:
			return f, "it carries no signature of its own, and ABA couldn't check it any further (" + strings.TrimPrefix(r.Error, "not checked: ") + ")", ""
		default:
			note(f, strings.TrimPrefix(r.Error, "not checked: "))
		}
	}
	if outOfTime {
		unsures = append(unsures, "it ran out of time checking the DLLs it loaded from its own folder")
	}
	if !complete {
		unsures = append(unsures, "it couldn't finish listing what it had loaded")
	}
	return "", "", strings.Join(unsures, "; ")
}

// dllWhy says why a DLL's signature r is held against it.
func dllWhy(r provenance.Result) string {
	switch {
	case r.Unchecked == provenance.UncheckedCloud:
		return "its contents aren't on this PC, which a DLL that's loaded can't really be"
	case r.Signed:
		return "its signature doesn't check out"
	case strings.HasPrefix(r.Error, "not checked: "):
		return "ABA couldn't check it: " + strings.TrimPrefix(r.Error, "not checked: ")
	}
	return "it isn't signed"
}
