package engine

// A Chromium browser's update snapshot (issue #81).
//
// On the first start after a version update, Chrome, Edge and Brave on a work
// or school PC back up every folder of their data named "Default" or
// "Profile <number>" into Snapshots\<the version they were>, so that they
// can go back to it (see baits.SnapshotCopies). They find those folders by
// listing the data folder, not from their list of profiles, so the fake
// profile is copied too: the genuine browser, started by you, reads its
// Login Data and Web Data. That's no code running inside it, and no alert.
//
// It's told apart by what it leaves: the read is a copy, and the copy is
// there, fresh, in the browser's own snapshot folder, the size of the bait
// (on Windows with its time too: CopyFile keeps it). Each copy explains one
// read: code running inside the browser that reads the fake profile at the
// same moment is a second read, which nothing explains. A stealer that knew
// all this could make such a copy itself; one that knows ABA can as well
// skip the profiles the browser doesn't list. Only the browser's main
// process, just started, can have made it, and only a browser that ran as a
// browser: never one created suspended, started hidden, driven by another
// program or started by a program that is itself suspect (see snapshotReader).

import (
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/baits"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// snapshotWait is the most ABA spends on one read looking for the copy that
// explains it, waiting included (the event log usually brings word of the
// read after the copy is made). The browser's decision lock is held meanwhile.
const snapshotWait = 2 * time.Second

// snapshotFresh is how far apart the read and the copy's creation may be.
const snapshotFresh = 10 * time.Second

// snapshotRun is how long after the browser started its snapshot may be
// read, and how long before the read the snapshot's folder may have been
// made: the browser makes it first, then copies its data, profile after
// profile (a big History file takes a while). TakeSnapshot runs once, on the
// browser process's main thread, before the browser does anything else.
const snapshotRun = 2 * time.Minute

// snapshotReader reports whether the read oa may be a browser's update
// snapshot, before any copy is looked for: the browser's main process, which
// started moments before (oa.Time is when it read: word from the event log
// can come minutes late), ran as a browser (not created suspended, started
// hidden or by a program ABA would stop) and isn't driven by another program
// (--headless, remote debugging, a window far off screen; started without a
// window at sign-in is fine). Windows tells ABA all this about the browser
// (host); on a Mac, ABA asks about the reader itself; elsewhere, never.
func (e *Engine) snapshotReader(oa *detect.Access, host *hostPlan) bool {
	at := oa.Time
	if at.IsZero() {
		at = time.Now()
	}
	if host != nil {
		inst := host.inst
		if host.gone || inst == nil || inst.CreatedSuspended || len(inst.Hidden) > 0 || host.starter == starterUntrusted {
			return false
		}
		return oa.PID == inst.Main && !driven(inst.Flags) && freshStart(procStart(inst.MainCreate), at)
	}
	if runtime.GOOS != "darwin" {
		return false
	}
	cmd := e.Ops.CommandLine(oa.PID)
	if cmd == "" || strings.Contains(cmd, "--type=") || driven(procinfo.BrowserFlags(cmd)) {
		return false // (not the browser process: a helper of it)
	}
	return freshStart(procStart(e.Ops.CreateTime(oa.PID)), at)
}

// driven: a browser's switches (procinfo.BrowserFlags) include one that lets
// another program drive it (procinfo.Driving) or hides its window far off
// the screen; --no-startup-window alone is neither.
func driven(flags []string) bool {
	for _, f := range flags {
		if procinfo.Driving(f) || strings.HasPrefix(f, "--window-position") {
			return true
		}
	}
	return false
}

// freshStart: at is within snapshotRun of a process start (a little before
// it too: clocks differ).
func freshStart(start, at time.Time) bool {
	return !start.IsZero() && !at.Before(start.Add(-5*time.Second)) && at.Sub(start) <= snapshotRun
}

// snapshotCopy returns the browser's update-snapshot copy of path (a file of
// the fake profile baitID) that explains a read of it at time at, or "" if
// there's none. A copy explains one read only.
func (e *Engine) snapshotCopy(baitID, path string, at time.Time) string {
	s, ok := baits.ByStateID(baitID)
	e.mu.Lock()
	cfg := e.cfg
	wait := e.snapWait
	e.mu.Unlock()
	if !ok || s.Inside == nil || cfg == nil {
		return ""
	}
	if at.IsZero() {
		at = time.Now()
	}
	deadline := time.Now().Add(wait)
	u := e.baitUser(baitID)
	for {
		c, running := e.matchSnapshot(s, u, path, at, deadline)
		if c != "" {
			return c
		}
		if !running || !time.Now().Before(deadline) {
			// (No snapshot being taken: nothing to wait for.)
			return ""
		}
		time.Sleep(min(200*time.Millisecond, time.Until(deadline)+time.Millisecond))
	}
}

// matchSnapshot looks once for the copy snapshotCopy is after, giving up at
// deadline (after the first folder: there are at most
// baits.MaxSnapshotFolders). running: a snapshot folder was made around the read, so the copy
// may yet come.
//
// Everything is looked at for its attributes only, the safe way (on
// Windows package safefile: a local drive, no link in a file's or a
// folder's own place, links on the way only to other local folders, never
// waiting on an oplock), each look bounded by deadline (or a moment, if
// that's passed): a folder that never answers can't hold up the verdict.
func (e *Engine) matchSnapshot(s baits.Spec, u config.UserInfo, path string, at, deadline time.Time) (copyPath string, running bool) {
	within := func() time.Duration { return max(time.Until(deadline), 300*time.Millisecond) }
	facts := func(p string) (fileInfo, bool) {
		type res struct {
			fi fileInfo
			ok bool
		}
		r, done := withinValue(within(), func() res { fi, ok := fileFacts(p); return res{fi, ok} })
		return r.fi, done && r.ok
	}
	folder := func(p string) (time.Time, bool) {
		type res struct {
			t  time.Time
			ok bool
		}
		r, done := withinValue(within(), func() res { t, ok := dirBorn(p); return res{t, ok} })
		return r.t, done && r.ok
	}
	bait, ok := facts(path)
	if !ok {
		return "", false
	}
	for i, c := range baits.SnapshotCopies(s, u, path) {
		if i > 0 && !time.Now().Before(deadline) {
			return "", false
		}
		b, ok := folder(c.Version)
		if !ok {
			continue
		}
		if b.IsZero() || at.Sub(b) > snapshotRun || b.Sub(at) > snapshotFresh {
			continue // an older snapshot (or a folder from the future)
		}
		running = true
		if _, ok := folder(c.Folder); !ok {
			continue
		}
		cp, ok := facts(c.Path)
		if !ok || cp.size != bait.size || cp.id == bait.id {
			continue
		}
		if runtime.GOOS == "windows" && !cp.mtime.Equal(bait.mtime) {
			continue // Windows' CopyFile keeps the time the original was written
		}
		if cp.born.IsZero() || cp.born.Sub(at) > snapshotFresh || at.Sub(cp.born) > snapshotFresh {
			continue
		}
		if e.useSnapshot(paths.Key(c.Path) + "|" + cp.born.UTC().Format(time.RFC3339Nano)) {
			return c.Path, true
		}
	}
	return "", running
}

// useSnapshot marks the copy key as having explained a read, and reports
// whether it hadn't already. Marks older than snapshotUsed are let go: a copy
// that old is too old to explain a read anyway, even one the event log
// brings word of minutes late.
func (e *Engine) useSnapshot(key string) bool {
	const snapshotUsed = 30 * time.Minute
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.snapUsed == nil {
		e.snapUsed = map[string]time.Time{}
	}
	for k, t := range e.snapUsed {
		if time.Since(t) > snapshotUsed {
			delete(e.snapUsed, k)
		}
	}
	if _, used := e.snapUsed[key]; used {
		return false
	}
	e.snapUsed[key] = time.Now()
	return true
}

// fileInfo is what ABA needs to know about a file to tell a copy of a bait
// from the bait itself (see fileFacts).
type fileInfo struct {
	size  int64
	mtime time.Time
	born  time.Time
	id    string // the file itself, whatever its name: two names for one file share it
}

// snapshotWhy says what the browser did, for ABA's log.
func snapshotWhy(image, path, copyPath string) string {
	return alerts.BrowserName(image) + " copied " + path + " to " + copyPath + ": its own backup of every profile folder on its first start after a version update (work or school PCs), not code running inside it; no alert"
}
