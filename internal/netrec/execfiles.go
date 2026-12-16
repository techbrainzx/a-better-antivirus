package netrec

import (
	"bytes"
	"os"
	"strings"
	"time"
)

// What a process ran, when it ended too soon to look.
//
// Linux's exec reports say only which process ran a new program, not which:
// the record looks at /proc the moment one comes (Execed). A program that
// starts something and quits at once (a starter: it runs `sh -c "… cat
// your-passwords"` and exits within a few milliseconds) is often gone by
// then. Keeping what the process ran before (the system's systemd-executor,
// which ran it) would name a protected program as what started the reader,
// so such an exec is never dropped: the process is marked unseen (see
// proc.unseen), and its program is filled in from the files the system
// reports being run (ExecFile: fanotify's exec opens, which hold the file
// itself, so its name outlives the process).
//
// The kernel reports a program's exec open even when the exec then fails
// (an argument list too long: checked in the Linux test, 2026-12-10). So a
// stealer that ran, then tried to run /usr/bin/firefox in a way that fails,
// would have two files heard for its one exec: the second is taken as the
// interpreter only when the first is a script (#!); any other second file,
// or a third, leaves the process unknown, judged as nobody vouches for it,
// never named by a file it didn't run.

// execFile is a program file a process was heard to start running, not yet
// matched to that exec's report (the two come by different ways, in either
// order).
type execFile struct {
	pid    uint32
	at     time.Time
	path   string
	script bool // (its file starts with #!: see scriptFile)
}

// Limits on the exec files kept waiting for their exec report.
const (
	maxExecFiles = 512
	// execMatch: an exec file and its exec report are this close in time
	// at most (the file is opened as the exec begins; the report comes as
	// it ends; each is read when it can be).
	execMatch = 2 * time.Second
)

// ExecUnseen records that the process pid, running at at, started running
// a program the record couldn't see (it had ended before ABA looked at it).
// comm is the short name the process gave itself, "" if none: shown as a
// hint, never taken for its program (any program can call itself anything).
// The process is no longer taken to run what it ran before (see Lineage);
// an exec file heard for it fills in what it ran (ExecFile). It reports
// false when the record has no process pid then.
func (r *Record) ExecUnseen(pid uint32, at time.Time, comm string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.find(pid, at, time.Time{})
	if p == nil {
		return false
	}
	prev := ""
	if !p.forked {
		prev = p.path // (what it ran before: its file, heard late, is never this exec's)
	}
	p.image, p.path, p.forked, p.cmdline, p.started = "", "", false, "", nil
	p.unseen, p.comm, p.execAt, p.prev = true, comm, at, prev
	p.heard, p.script, p.mixed = 0, false, false
	// Its file may have come first.
	keep := r.files[:0]
	for _, f := range r.files {
		if f.pid == pid && near2(f.at, at) {
			if f.path != prev {
				p.ranFile(f.path, f.script)
			}
			continue
		}
		keep = append(keep, f)
	}
	r.files = keep
	return true
}

// ExecFile records that the process pid started running the program file
// path at about at (heard from the file's side: a fanotify exec open). It
// names what an unseen process ran (ExecUnseen), or waits a moment for that
// exec's report. The system's loader (ld-linux…), opened for every program,
// is never a program of its own.
func (r *Record) ExecFile(pid uint32, at time.Time, path string) {
	if path == "" || loader(path) {
		return
	}
	r.ExecFileOf(pid, at, path, scriptFile(path))
}

// ExecFileOf is ExecFile for a file whose first bytes were read already
// (script: it starts with #!, see scriptFile), as the exec watch does
// through the file the report holds open.
func (r *Record) ExecFileOf(pid uint32, at time.Time, path string, script bool) {
	if path == "" || loader(path) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.find(pid, at, time.Time{}); p != nil && !p.execAt.IsZero() && near2(p.execAt, at) {
		switch {
		case p.unseen && path != p.prev:
			p.ranFile(path, script)
			return
		case p.unseen || p.ranIt(path):
			return // (the exec seen before this one's file, heard late)
		}
		// Not this process's last exec's: the next one's, ahead of its
		// report (systemd-executor runs the program a moment after its own).
	}
	now := r.now()
	keep := r.files[:0]
	for _, f := range r.files {
		if now.Sub(f.at) < 2*execMatch {
			keep = append(keep, f)
		}
	}
	r.files = append(keep, execFile{pid: pid, at: at, path: path, script: script})
	if len(r.files) > maxExecFiles {
		r.files = r.files[len(r.files)-maxExecFiles:]
	}
}

// ranFile fills in what the unseen process p ran from one of the files its
// exec opened, in the order the system opens them: the file that was run,
// then, for a script, its interpreter (`#!/bin/sh`), which is then the
// program and the script its command line, as Execed keeps a script host's.
// More than that for one exec (a file after a program that isn't a script,
// or a third file) means an exec that failed was heard too: which ran can't
// be told, and p is left unknown (see the top of this file).
func (p *proc) ranFile(path string, script bool) {
	switch {
	case p.mixed || p.ranIt(path):
	case p.heard == 0:
		p.path, p.image = path, baseName(path)
		p.heard, p.script = 1, script
	case p.heard == 1 && p.script:
		p.cmdline = path + " " + p.path
		p.path, p.image = path, baseName(path)
		p.heard = 2
	default:
		p.path, p.image, p.cmdline = "", "", ""
		p.mixed = true
	}
}

// scriptFile: the file at path starts with #! (a script, run through the
// interpreter it names). A file that can't be read is not one.
var scriptFile = func(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var b [2]byte
	n, _ := f.ReadAt(b[:], 0)
	return IsScript(b[:n])
}

// IsScript: a file's first bytes say it is a script (#!).
func IsScript(head []byte) bool { return bytes.HasPrefix(head, []byte("#!")) }

// ranIt: path is what the seen process p last ran (its program, or the
// script on its command line).
func (p *proc) ranIt(path string) bool {
	return path == p.path || (p.cmdline != "" && strings.Contains(" "+p.cmdline+" ", " "+path+" "))
}

// loader: the system's program loader, which the system opens to run every
// program that needs it, never what was run.
func loader(path string) bool {
	b := baseName(path)
	return strings.HasPrefix(b, "ld-linux") || strings.HasPrefix(b, "ld-musl") || b == "ld.so" || strings.HasPrefix(b, "ld64.so")
}

func near2(a, b time.Time) bool {
	d := a.Sub(b)
	return d > -execMatch && d < execMatch
}

// dropFiles forgets the exec files heard for the process p that were its
// exec at at, seen through /proc (a file of a later exec stays).
func (r *Record) dropFiles(p *proc, at time.Time) {
	keep := r.files[:0]
	for _, f := range r.files {
		if f.pid == p.pid && near2(f.at, at) && p.ranIt(f.path) {
			continue
		}
		keep = append(keep, f)
	}
	r.files = keep
}

// ExecedSince records that the process pid that started at start now runs
// the program image (a full path): macOS's exec reports, which carry the
// program itself, for a process first heard as it was forked (with its
// parent's program). Nothing is recorded for a process the record doesn't
// have.
func (r *Record) ExecedSince(pid uint32, start time.Time, image string) {
	if image == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.procs[pid] {
		if !p.start.IsZero() && near(p.start, start) {
			p.image, p.path, p.forked, p.cmdline = baseName(image), "", false, ""
			if strings.ContainsAny(image, `\/`) {
				p.path = image
			}
			p.unseen, p.comm, p.prev = false, "", ""
			p.heard, p.script, p.mixed = 0, false, false
		}
	}
}
