// Package procinfo inspects and controls processes: image path, command line,
// parent chain, process trees, suspend/resume/kill, hashes and open connections.
//
// This file is the part that's the same on every operating system: walking
// process trees and freezing or killing them, built on a handful of
// primitives. The primitives themselves (list processes, name a process's
// executable, suspend, resume, kill, hold frozen, list connections…) are in
// the *_<os>.go files.
package procinfo

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"io"
	"os"
	"sort"
)

// Entry is one row of a process snapshot.
type Entry struct {
	PID        uint32
	PPID       uint32
	Exe        string // file name only
	CreateTime int64  // when it started, in the operating system's own units (only ever compared); 0 if unavailable
}

// Parent describes one ancestor.
type Parent struct {
	PID         uint32 `json:"pid"`
	Image       string `json:"image,omitempty"`
	CommandLine string `json:"commandLine,omitempty"`
	Exited      bool   `json:"exited,omitempty"`
	// Signer is who vouches for its file, when the signature is valid
	// (filled in while the caught program is frozen; "" otherwise).
	Signer string `json:"signer,omitempty"`
	// SHA256 is its file's fingerprint, read while the caught program is
	// frozen ("" when it wasn't).
	SHA256 string `json:"sha256,omitempty"`
}

// ParentChain walks up to depth ancestors, stopping at PID reuse.
func ParentChain(snap map[uint32]Entry, pid uint32, depth int) []Parent {
	var out []Parent
	cur, ok := snap[pid]
	if !ok {
		return nil
	}
	for i := 0; i < depth; i++ {
		pp, ok := snap[cur.PPID]
		if !ok || cur.PPID == 0 || cur.PPID == cur.PID {
			if cur.PPID != 0 {
				out = append(out, Parent{PID: cur.PPID, Exited: true})
			}
			break
		}
		// A parent created after the child means the PID was reused.
		if pp.CreateTime != 0 && cur.CreateTime != 0 && pp.CreateTime > cur.CreateTime {
			out = append(out, Parent{PID: cur.PPID, Exited: true})
			break
		}
		p := Parent{PID: pp.PID, Image: pp.Exe}
		if img, err := ImagePath(pp.PID); err == nil {
			p.Image = img
		}
		p.CommandLine, _ = CommandLine(pp.PID)
		out = append(out, p)
		cur = pp
	}
	return out
}

// Tree returns pid and all its descendants (parents first), guarding against PID reuse.
func Tree(snap map[uint32]Entry, pid uint32) []uint32 {
	children := map[uint32][]uint32{}
	for _, e := range snap {
		if e.PID != e.PPID {
			children[e.PPID] = append(children[e.PPID], e.PID)
		}
	}
	for k := range children {
		sort.Slice(children[k], func(i, j int) bool { return children[k][i] < children[k][j] })
	}
	seen := map[uint32]bool{}
	out := []uint32{}
	var walk func(uint32)
	walk = func(p uint32) {
		if seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
		parent := snap[p]
		for _, c := range children[p] {
			ce := snap[c]
			if parent.CreateTime != 0 && ce.CreateTime != 0 && ce.CreateTime < parent.CreateTime {
				continue // older than "parent": PID reuse, not a real child
			}
			walk(c)
		}
	}
	walk(pid)
	return out
}

// SuspendTree freezes pid and its descendants. It re-snapshots once to catch
// children spawned while we were freezing. Returns the PIDs frozen.
func SuspendTree(pid uint32) ([]uint32, error) {
	var frozen []uint32
	done := map[uint32]bool{}
	var firstErr error
	// Freeze the reader itself immediately: every millisecond counts, and the
	// process snapshot below takes a while on a busy machine.
	if !systemPID(pid) && pid != uint32(os.Getpid()) {
		done[pid] = true
		if err := freezeOne(pid); err != nil {
			firstErr = err
		} else {
			frozen = append(frozen, pid)
		}
	}
	for pass := 0; pass < 2; pass++ {
		snap, err := Snapshot()
		if err != nil {
			return frozen, err
		}
		for _, p := range Tree(snap, pid) {
			if done[p] || systemPID(p) || p == uint32(os.Getpid()) {
				continue
			}
			done[p] = true
			if err := freezeOne(p); err != nil {
				if firstErr == nil && p == pid {
					firstErr = err
				}
				continue
			}
			frozen = append(frozen, p)
		}
	}
	return frozen, firstErr
}

// KillTree terminates pid and its descendants (children first).
func KillTree(pid uint32) error {
	snap, err := Snapshot()
	if err != nil {
		return err
	}
	tree := Tree(snap, pid)
	var firstErr error
	for i := len(tree) - 1; i >= 0; i-- {
		if tree[i] == uint32(os.Getpid()) {
			continue
		}
		if err := Kill(tree[i]); err != nil && firstErr == nil && tree[i] == pid {
			firstErr = err
		}
	}
	return firstErr
}

// FileSHA256 hashes a file (used on the reader's executable, never on baits).
func FileSHA256(path string) (string, error) {
	// (Never a device or a pipe the path was made to lead to: see paths.OpenRegular.)
	f, err := paths.OpenRegular(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Conn is one socket owned by a process.
type Conn struct {
	PID    uint32 `json:"pid"`
	Proto  string `json:"proto"` // tcp | tcp6 | udp | udp6
	Local  string `json:"local"`
	Remote string `json:"remote,omitempty"`
	State  string `json:"state,omitempty"`
}

// HoldName identifies a process for holds: its PID and creation time.
func HoldName(pid uint32, createTime int64) string {
	return fmt.Sprintf("%d-%x", pid, uint64(createTime))
}

// SuspendTreeExcept freezes pid and its descendants, leaving out the
// processes in skip (already frozen: suspensions stack, so freezing one twice
// would need two unfreezes) and any that ok (if given) turns down. Returns
// the PIDs it froze.
func SuspendTreeExcept(pid uint32, skip map[uint32]bool, ok func(pid uint32) bool) []uint32 {
	var frozen []uint32
	done := map[uint32]bool{}
	for pass := 0; pass < 2; pass++ {
		snap, err := Snapshot()
		if err != nil {
			return frozen
		}
		for _, p := range Tree(snap, pid) {
			if done[p] || skip[p] || systemPID(p) || p == uint32(os.Getpid()) {
				continue
			}
			done[p] = true
			if ok != nil && !ok(p) {
				continue
			}
			if freezeOne(p) == nil {
				frozen = append(frozen, p)
			}
		}
	}
	return frozen
}

// Ancestor is one process up the chain from a reader.
type Ancestor struct {
	PID        uint32
	Image      string
	CreateTime int64
	// Exited: it has exited (known from ABA's record of what started what,
	// not from the running processes). Its PID may be someone else's by
	// now: nothing is done to it by PID, only its file is looked at.
	Exited bool
	// CmdLine is its command line, where it was kept: only for a COM
	// surrogate (dllhost.exe /Processid:{…}: which Windows component it
	// hosts), read while it ran; "" otherwise.
	CmdLine string
	// Claimed: it really started the one below it in the chain, which
	// named another program as its parent (this path, or "PID n"): on
	// Windows any program may, to look started by Explorer or a terminal.
	// "" when the one below was started by its named parent.
	Claimed string
	// Unconfirmed: it's only the parent the one below it named, and ABA
	// didn't see that start (it was running before ABA's record of
	// process starts began): Windows (see Claimed). It earns nothing a
	// rule gives for being started by it.
	Unconfirmed bool
	// Recorded: it's known as a starter only from ABA's record of process
	// starts (the chain beyond what runs now as Windows has it: one that
	// had exited, or what the record says started one that had). With
	// Unconfirmed, only the record's start reports say it (ReportOnly).
	Recorded bool
	// Unseen: it ran a program ABA couldn't see (it had ended before ABA
	// looked, and no file it ran named it: netrec.Record.ExecUnseen).
	// Image is then "", never what it ran before; Comm is the short name
	// it gave itself, a hint only (any program can call itself anything).
	Unseen bool
	Comm   string
}

// ReportOnly reports whether a's place in the chain is only the word of
// ABA's record's start reports, which any program can write to (Windows):
// the kernel's own record of process starts doesn't confirm it, or wasn't
// running. Such a link is named only: never judged, frozen, cut off,
// blamed or trusted on that word.
func ReportOnly(a Ancestor) bool { return a.Recorded && a.Unconfirmed }

// ReportSure is chain up to its first ReportOnly link, and that link (nil:
// none): what may be judged, frozen, cut off, blamed or trusted, and the
// one only to be named. Every place that acts through a starter cuts its
// chain here.
func ReportSure(chain []Ancestor) ([]Ancestor, *Ancestor) {
	for i, a := range chain {
		if ReportOnly(a) {
			u := a
			return chain[:i], &u
		}
	}
	return chain, nil
}

// Ancestors walks up from pid: its parent, grandparent… (at most depth),
// stopping where the chain can't be trusted (the parent exited and its PID
// was reused).
func Ancestors(pid uint32, depth int) []Ancestor {
	snap, err := Snapshot()
	if err != nil {
		return nil
	}
	var out []Ancestor
	cur, ok := snap[pid]
	for i := 0; ok && i < depth; i++ {
		pp, found := snap[cur.PPID]
		if !found || cur.PPID == 0 || cur.PPID == cur.PID {
			break
		}
		if pp.CreateTime != 0 && cur.CreateTime != 0 && pp.CreateTime > cur.CreateTime {
			break // created after its "child": a reused PID
		}
		img, _ := ImagePath(pp.PID)
		out = append(out, Ancestor{PID: pp.PID, Image: img, CreateTime: pp.CreateTime})
		cur = pp
	}
	return out
}

// siblingsIn lists the processes in snap that pid's parent started within
// `within` (in CreateTime units) of pid, before or after it, pid left out:
// but only when that parent has exited (it isn't in snap, or its PID now
// belongs to a process younger than pid). While the parent runs, it can be
// found and frozen with all it started (see Ancestors); once it's gone,
// what it left behind running side by side has nothing else in common.
// (A loader that starts a hollowed miner and a hollowed watchdog that
// restarts it, then exits, is the case: freezing only the miner leaves the
// watchdog to bring it back.) Without creation times nothing is returned:
// the PID alone can't tell a sibling from a stranger.
func siblingsIn(snap map[uint32]Entry, pid uint32, within int64) []uint32 {
	me, ok := snap[pid]
	if !ok || me.CreateTime == 0 || me.PPID == 0 || me.PPID == me.PID {
		return nil
	}
	if pp, alive := snap[me.PPID]; alive && (pp.CreateTime == 0 || pp.CreateTime <= me.CreateTime) {
		return nil // the parent still runs
	}
	var out []uint32
	for _, e := range snap {
		if e.PID == pid || e.PID == e.PPID || e.PPID != me.PPID || e.CreateTime == 0 {
			continue
		}
		if d := e.CreateTime - me.CreateTime; d > within || d < -within {
			continue
		}
		out = append(out, e.PID)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// ManyPieces starts what InjectedCode says when a process had its memory
// mapped in more pieces than any program needs and the walk gave up: a sign
// for the program that read a bait, not for its neighbours.
const ManyPieces = "it has its memory mapped in so many pieces"

// FullExe is e's program as its full path, where the system says it and e
// is still the process the snapshot saw; its file name alone otherwise. A
// start record seeded with file names alone named an already running
// Terminal shell "zsh", which was then judged as a file that is gone (Mac
// night 2026-12-10).
func FullExe(e Entry) string {
	if p, err := ImagePath(e.PID); err == nil && p != "" {
		if ct, err := CreateTime(e.PID); err == nil && ct == e.CreateTime {
			return p
		}
	}
	return e.Exe
}
