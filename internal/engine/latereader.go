package engine

import (
	"path/filepath"
	"strings"
	"time"
)

// A read whose word comes after its reader has ended (macOS: eslogger's
// events can trail the process by seconds) is the reader's, judged for the
// program that made it by what ABA saw of it while it ran (exitedView), not
// put down to whatever started it. Before, the Mac's watcher handed such a
// read to the nearest live ancestor (the shell that ran clamscan), and a
// known scanner's last read became "Possible stealer" in the user's shell
// (final Mac run, check 5b).

// KnownReader reports whether the reader pid (started at ct, running
// image), ended by the time its read of path is judged, is known for what
// it is: a run of your scanner whose pass was on, or a program your rules
// or ABA's own cover for that bait (a listed scanner, an answer you gave).
// Then its late read is judged as its own and is quiet like its others.
// why says which. Unknown (false): the watcher may fall back as before.
func (e *Engine) KnownReader(pid uint32, ct int64, image, path string) (known bool, why string) {
	if pid == 0 || ct == 0 || image == "" {
		return false, ""
	}
	baitID, ok := e.IsBait(path)
	if !ok {
		return false, ""
	}
	e.mu.Lock()
	run := e.scannerPassOnRecordedLocked(strikeKey{pid, ct})
	cls := e.classifier
	e.mu.Unlock()
	if run {
		return true, "a run of your scanner, under its pass"
	}
	if cls == nil {
		return false, ""
	}
	// (Asked on the Mac watch's reading goroutine, which handles nothing
	// else meanwhile: the signature check has lateReaderSig at most. One
	// that takes longer counts as not checked, as any slow check does: not
	// known by it, judged as before. It goes on in the background, and its
	// answer is kept for the judging that follows.)
	v := e.exitedView(cls, pid, ct).Final(image, pid, e.baitRef(baitID), e.Ops.VerifyWithin(image, lateReaderSig))
	if !v.Ignored {
		return false, ""
	}
	return true, strings.Join(v.Reasons, "; ")
}

// lateReaderSig: the longest KnownReader waits for a signature check (on
// the Mac it is asked on the watch's reading goroutine; the check, codesign,
// has no limit of its own there).
var lateReaderSig = 2 * time.Second

// scannerPassOnRecordedLocked: run k read baits under your scanner's pass
// and that pass never ended, whether or not it still runs (under e.mu).
func (e *Engine) scannerPassOnRecordedLocked(k strikeKey) bool {
	r := e.scannerRuns[k]
	return r != nil && r.ended == "" && len(r.read) > 0
}

// lateScannerRead: a bait read by a run of your scanner that had ended by
// the time it was judged, while its pass was on: covered like its other
// reads (its code and start were checked at those, while it ran; there is
// nothing left to look at now). Reports whether it was.
func (e *Engine) lateScannerRead(pid uint32, ct int64, image, baitID, path string) bool {
	if pid == 0 || ct == 0 {
		return false
	}
	e.mu.Lock()
	on := e.scannerPassOnRecordedLocked(strikeKey{pid, ct})
	e.mu.Unlock()
	if !on {
		return false
	}
	e.Ops.Logf("%s (pid %d) had ended when its read of %s was judged: covered by your scanner's pass for that run, like its other reads", filepath.Base(image), pid, path)
	e.scannerReadQuiet(pid, ct, image, baitID, path)
	return true
}

// JoinsOwnCatch reports whether a bait read by pid (started at ct), which
// had ended by the time its word came, joins that run's own alert instead
// of being put down to the program above it (sp, running simg): when that
// is a shell window you type into, and the run's alert is on record or
// being made. One run, one alert: put down to the window, the same run gave
// a second alert naming the shell (Mac look on 4h: osqueryi ended while
// its first read was judged). The window is left running either way; a
// program above it that isn't such a window is put down to as before.
func (e *Engine) JoinsOwnCatch(pid uint32, ct int64, sp uint32, simg string) bool {
	if pid == 0 || ct == 0 || sp == 0 || simg == "" {
		return false
	}
	e.makingMu.Lock()
	making := e.making[procKey{pid, ct}] != nil
	e.makingMu.Unlock()
	e.mu.Lock()
	inc := e.incidentOf(pid, ct)
	caught := inc != nil && inc.createTime == ct && time.Since(inc.last) < window
	cls := e.classifier
	e.mu.Unlock()
	if (!making && !caught) || cls == nil {
		return false
	}
	_, typed := typedWindowOf(cls, sp, simg)
	return typed
}
