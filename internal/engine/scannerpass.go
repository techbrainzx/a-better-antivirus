package engine

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// A scan's pass ("This is my scanner": config.IgnoreRule.Scanner).
//
// Your scanner's rule covers its bait reads only while its run is still
// just scanning. The first sign it is something else ends the pass for
// that run, and from then on everything it does is judged as for any
// program, the baits it read before included (each read again is judged;
// the alert says how many it had read under the pass):
//
//   - it (or a program it started) wrote, deleted, renamed or swapped a
//     bait, changed an app: anything but a read;
//   - it, or a program it started, looked up a name or made a connection
//     the network watch saw, wherever to (scannerContacted). Its covered
//     reads are a first strike like any other (scannerReadQuiet), so the
//     watch looks at it; a scanner that asks the internet loses its pass
//     for that run (strict, on purpose: a test-machine question);
//   - someone is connected remotely while it reads (steered from outside);
//   - something that started it is a catch ABA froze or is holding.
//
// When a run's pass ends, the bait reads it made under it are judged as
// what they were together, a sweep: one catch listing them, with the
// verdict a sweep gets (judgeScannerRuns), not only a sentence in a later
// alert.
//
// A run is a process (its number and when it started); a program it
// started is part of it, and a pass that ended for a helper ends for the
// program that started it when that one lives in the same folder (a
// scanner's own helpers live beside it).

// scannerRun is a run seen under a scanner's pass, or whose pass ended.
type scannerRun struct {
	ended string    // why the pass ended ("" still on)
	read  []string  // baits it read under the pass
	paths []string  // their files, as read
	image string    // its program
	at    time.Time // last seen
}

// scannerKeep is how long a run is remembered here.
const scannerKeep = 24 * time.Hour

// scannerView is cls for one access (access, by pid started at ct,
// running image): with ScannerPass set when it's a bait read by a run
// whose pass is still on, so your scanner rules may cover it. Any other
// access ends that run's pass. note is what the verdict says when a pass
// has ended ("" none). cls without scanner rules is returned as it is.
func (e *Engine) scannerView(cls *classify.Classifier, access string, real bool, pid uint32, ct int64, image string) (out *classify.Classifier, note string) {
	if cls == nil || pid == 0 || !cls.HasScannerRule() {
		return cls, ""
	}
	if access != "read" {
		e.endScannerPass(pid, ct, image, "it did more than read ("+access+")")
		return cls, e.scannerNote(pid, ct)
	}
	if real {
		return cls, "" // (your real data isn't a bait: only bait reads are a scan's)
	}
	if note := e.scannerNote(pid, ct); note != "" {
		return cls, note
	}
	if _, _, _, connected := e.remoteSession(image); connected {
		e.endScannerPass(pid, ct, image, "someone was connected remotely while it read")
		return cls, e.scannerNote(pid, ct)
	}
	for i, a := range e.ancestors(pid) {
		if i >= ancestorDepth {
			break
		}
		e.mu.Lock()
		inc := e.incidentOf(a.PID, a.CreateTime)
		e.mu.Unlock()
		if inc != nil && froze(inc.alert) {
			e.endScannerPass(pid, ct, image, "something that started it is a catch ("+filepath.Base(a.Image)+")")
			return cls, e.scannerNote(pid, ct)
		}
	}
	c := *cls
	c.ScannerPass = true
	// (Other code loaded into it, seen at this read: the pass ends for the
	// run as for a contact, and its covered reads are judged together
	// once this access is: judgeScannerRuns.)
	c.ScannerCodeRefused = func(why string) {
		e.endScannerPass(pid, ct, image, "other code was loaded into it ("+why+")")
	}
	return &c, ""
}

// scannerReadQuiet notes a bait read the pass covered (judged with the
// others if the pass ends), and makes it a first strike like any read let
// go: the network watch looks at the run, and a contact by it ends the
// pass (scannerContacted) or is a second strike.
func (e *Engine) scannerReadQuiet(pid uint32, ct int64, image, baitID, path string) {
	if pid == 0 || baitID == "" {
		return
	}
	e.mu.Lock()
	r := e.scannerRunLocked(pid, ct)
	r.image = image
	known := false
	for _, b := range r.read {
		known = known || b == baitID
	}
	if !known {
		r.read, r.paths = append(r.read, baitID), append(r.paths, path)
	}
	e.mu.Unlock()
	e.scannerLive.Store(true)
	e.noteFirstStrike(classify.Verdict{Tier: config.TierInfo}, pid, ct, image, baitID, path, nil)
}

// scannerContacted ends the pass of the run c's program is (or was
// started by) when that run is under one: any name looked up or
// connection made, wherever to. Reports whether it did.
func (e *Engine) scannerContacted(c Contact) bool {
	e.mu.Lock()
	live := false
	for _, r := range e.scannerRuns {
		live = live || r.ended == "" && len(r.read) > 0
	}
	e.mu.Unlock()
	if !live {
		return false
	}
	ct := e.Ops.CreateTime(c.PID)
	if ct == 0 {
		return false
	}
	chain := []procinfo.Ancestor{{PID: c.PID, CreateTime: ct}}
	for i, a := range e.ancestors(c.PID) {
		if i >= strikeDepth || a.CreateTime == 0 {
			break
		}
		chain = append(chain, a)
	}
	for i, a := range chain {
		e.mu.Lock()
		r := e.scannerRuns[strikeKey{a.PID, a.CreateTime}]
		on := r != nil && r.ended == "" && len(r.read) > 0
		image := ""
		if r != nil {
			image = r.image
		}
		e.mu.Unlock()
		if !on {
			continue
		}
		what := "connected to " + c.Addr.String()
		switch {
		case c.Lookup:
			what = "looked up " + c.Name
		case c.Name != "":
			what = "connected to " + c.Name + " (" + c.Addr.String() + ")"
		}
		who := "it"
		if i > 0 {
			who = "a program it started (pid " + fmt.Sprint(c.PID) + ")"
		}
		e.endScannerPass(a.PID, a.CreateTime, image, who+" "+what+" while it scanned")
		e.judgeScannerRuns()
		return true
	}
	return false
}

// scannerPassOnLocked reports whether run k is under your scanner's pass
// (it read a bait under it, the pass hasn't ended) and still running
// (under e.mu): the network watch keeps it (pruneStrikes). One that has
// exited is dropped.
func (e *Engine) scannerPassOnLocked(k strikeKey) bool {
	r := e.scannerRuns[k]
	return r != nil && r.ended == "" && len(r.read) > 0 && e.Ops.CreateTime(k.pid) == k.ct
}

// scannerRunLocked is run (pid, ct)'s record, made if new (under e.mu).
func (e *Engine) scannerRunLocked(pid uint32, ct int64) *scannerRun {
	now := time.Now()
	if e.scannerRuns == nil {
		e.scannerRuns = map[strikeKey]*scannerRun{}
	}
	if len(e.scannerRuns) > 4096 {
		for k, r := range e.scannerRuns {
			if now.Sub(r.at) > scannerKeep {
				delete(e.scannerRuns, k)
			}
		}
	}
	k := strikeKey{pid, ct}
	r := e.scannerRuns[k]
	if r == nil {
		r = &scannerRun{}
		e.scannerRuns[k] = r
	}
	r.at = now
	return r
}

// endScannerPass ends the pass of run (pid, ct) for good, and of what
// started it when that lives in the same folder (its own helper).
func (e *Engine) endScannerPass(pid uint32, ct int64, image, why string) {
	if pid == 0 {
		return
	}
	keys := []strikeKey{{pid, ct}}
	if image != "" {
		for i, a := range e.ancestors(pid) {
			if i >= 2 || a.Image == "" || !paths.Same(filepath.Dir(a.Image), filepath.Dir(image)) {
				break
			}
			keys = append(keys, strikeKey{a.PID, a.CreateTime})
		}
	}
	e.mu.Lock()
	newly := false
	for _, k := range keys {
		r := e.scannerRunLocked(k.pid, k.ct)
		if r.ended == "" {
			r.ended, newly = why, true
			if r.image == "" {
				r.image = image
			}
			if len(r.read) > 0 {
				e.scannerJudge = append(e.scannerJudge, k) // (judgeScannerRuns)
			}
		}
	}
	e.mu.Unlock()
	if newly {
		e.Ops.Logf("%s (pid %d): the pass you gave your scanner ended for this run: %s; everything it does is judged from now on", filepath.Base(image), pid, why)
	}
}

// scannerNote is what a verdict about run (pid, ct) says when its pass
// (or that of a run that started it) has ended: "" when none has.
func (e *Engine) scannerNote(pid uint32, ct int64) string {
	look := func(k strikeKey) (string, int) {
		e.mu.Lock()
		defer e.mu.Unlock()
		if r := e.scannerRuns[k]; r != nil && r.ended != "" {
			return r.ended, len(r.read)
		}
		return "", 0
	}
	why, n := look(strikeKey{pid, ct})
	if why == "" {
		for i, a := range e.ancestors(pid) {
			if i >= ancestorDepth {
				break
			}
			if why, n = look(strikeKey{a.PID, a.CreateTime}); why != "" {
				break
			}
		}
	}
	if why == "" {
		return ""
	}
	s := "you said this is your scanner, but this run is no longer only scanning: " + strings.TrimSpace(why)
	if n > 0 {
		s += fmt.Sprintf(" (it had read %d bait(s) as a scan before that)", n)
	}
	return s
}

// judgeScannerRuns judges the bait reads of each run whose pass ended
// since (endScannerPass) as what they were together: each is judged
// again, in order, now that no pass covers it, so they make one catch
// listing them all, with the verdict they get together (a sweep, when
// they went through several apps' data); a run already caught since (the
// write that ended its pass) gets them added to that catch. Called where
// no access is being judged (HandleAccess, after; the network watch's).
func (e *Engine) judgeScannerRuns() {
	for {
		e.mu.Lock()
		if len(e.scannerJudge) == 0 {
			e.mu.Unlock()
			return
		}
		k := e.scannerJudge[0]
		e.scannerJudge = e.scannerJudge[1:]
		r := e.scannerRuns[k]
		var read, files []string
		var image string
		if r != nil {
			read, files, image = append([]string(nil), r.read...), append([]string(nil), r.paths...), r.image
		}
		e.mu.Unlock()
		if len(files) == 0 {
			continue
		}
		e.Ops.Logf("%s (pid %d): its %d bait read(s) under your scanner's pass are judged together now", filepath.Base(image), k.pid, len(read))
		for _, f := range files {
			e.handle(&detect.Access{Time: time.Now(), Op: detect.OpRead, Path: f, PID: k.pid, Created: k.ct, Image: image}, nil)
		}
	}
}

// procEnviron, procCodeFiles, procCodeMaps: a process's environment, its
// code files (Windows) and what it has mapped as code (macOS), for
// the classifier (your scanner's run: classify's scannerCodeWhy). Tests
// put made-up processes' in their place.
var (
	procEnviron   = procinfo.Environ
	procCodeFiles = procinfo.CodeFiles
	procCodeMaps  = procinfo.CodeMappings
)
