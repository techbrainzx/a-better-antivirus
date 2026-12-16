package service

// Reads through this PC's own file share (package loopback).
//
// A program that opens \\localhost\C$\Users\you\…\Login Data (or the PC's
// own name or address, a drive letter mapped to one, any share of a folder
// on it) never opens Login Data itself: the file server does, as the
// System process, and the Security log names System. The program's own
// open of the network path is what names it: the fast watch's Kernel-File
// Create events have it, with the program's process ID, before the server
// ever opens the file. Those opens are kept here for a short while, so the
// bait path (whose opener is System) and the Security log's System reads
// can ask which program on this PC it was.

import (
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/fastread"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
)

// loopOpen is a program's open of a file on this PC through its own share.
type loopOpen struct {
	at    time.Time
	pid   uint32
	local string // the file on this PC
	via   string // \\localhost\C$
}

const (
	loopKeep = 30 * time.Second // how long an open is kept
	loopMax  = 512              // and how many at most (the oldest go)
	// loopBefore, loopAfter: the window around a read the file server
	// made in which a program's open of the same file is its asker (the
	// program's open comes first; the Security log's time is the server's).
	loopBefore = 10 * time.Second
	loopAfter  = time.Second
)

// loopEvent: an open of a network path (on the session's thread; network
// opens only). One through this PC's own share is kept, and handed to the
// guard like any open when it's of a real store's file.
func (f *fastWatch) loopEvent(e fastEvent, name []byte, out chan<- fastOpen) {
	h := f.loop.Load()
	if h == nil {
		return
	}
	local, via, ok := h.Local(fastread.String(name))
	if !ok {
		return
	}
	f.noteLoop(loopOpen{at: e.at, pid: e.pid, local: local, via: via})
	if !fastread.Reads(fastread.CreateOptions(e.version, e.ptr, e.data)) || f.toNT == nil {
		return
	}
	nt := f.toNT(local)
	if nt == "" {
		return
	}
	if p, ok := f.match.Load().MatchString(nt); ok {
		f.matched.Add(1)
		f.send(out, fastOpen{at: e.at, nt: p, pid: e.pid, via: via})
	}
}

func (f *fastWatch) noteLoop(o loopOpen) {
	f.lmu.Lock()
	defer f.lmu.Unlock()
	keep := f.loops[:0]
	for _, x := range f.loops {
		if o.at.Sub(x.at) < loopKeep {
			keep = append(keep, x)
		}
	}
	if len(keep) >= loopMax {
		keep = keep[1:]
	}
	f.loops = append(keep, o)
}

// loopOpeners are the programs on this PC that opened path through its own
// share around at (when the file server read it), waiting up to wait for
// the fast watch's report of one (it's handed over every 100 ms). Every one
// found is named: two programs that both did are both the readers, never
// one picked by time. None when the fast watch isn't running.
func (f *fastWatch) loopOpeners(path string, at time.Time, wait time.Duration) (pids []uint32, via string) {
	if !f.on() || f.loop.Load() == nil {
		return nil, ""
	}
	want := strings.ToLower(paths.LongName(path))
	deadline := time.Now().Add(wait)
	for {
		f.lmu.Lock()
		seen := map[uint32]bool{}
		for _, o := range f.loops {
			if o.at.Before(at.Add(-loopBefore)) || o.at.After(at.Add(loopAfter)) || seen[o.pid] {
				continue
			}
			l := o.local
			if strings.Contains(l, "~") {
				l = paths.LongName(l)
			}
			if strings.EqualFold(l, want) {
				seen[o.pid] = true
				pids, via = append(pids, o.pid), o.via
			}
		}
		f.lmu.Unlock()
		if len(pids) > 0 || !time.Now().Before(deadline) {
			return pids, via
		}
		time.Sleep(10 * time.Millisecond)
	}
}
