package engine

import (
	"fmt"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// A program that has a tool read a bait for it, and quits.
//
// An unsigned program in /tmp starts `sh -c 'cat <bait>'` and exits; cat is
// done in milliseconds. By the time ABA judges the read, all of it has
// exited, and the verdict is about the starter, found in ABA's record of
// process starts (macOS and Linux: the record behind classify's
// takenOver; Windows: the network record's Lineage behind the launcher
// rule, for a runtime, Git's cat or a tool reading an app's data). The
// alert used to be about the tool: "cat · Signed by Apple", "How it got
// here" about the system, and "Not mine" on cat. The starter is the program
// at work, so it's what the alert is about: its file, its signature, where
// it came from, what "Not mine" puts on the blocklist and in quarantine;
// the tool is shown as what it opened the bait with (Process.Opener, as
// for a starter still running on macOS).
//
// The starter is gone (nothing of it to freeze or end by its number), but
// other copies of its file may be running: those are frozen with it, on
// every system, as Windows always did for a launcher's (starterCopies),
// and the alert says how many, or that none was left running only when
// ABA looked. What's cut off is its file. The tool's own processes (all
// the other cats, the terminal you type in) are never touched by this.

// shownStarter is what the alert about oa (its reader image, judged v)
// is about instead of the reader: the starter that had exited, when the
// verdict is about it and the reader is gone too; or, when the reader is
// a system tool still running and held frozen (in frozen), the starter
// the verdict is about, running (Exited false: its PID and start time) or
// not. nil: the reader, as before.
func (e *Engine) shownStarter(cls *classify.Classifier, v classify.Verdict, oa *detect.Access, image string, gone, test bool, frozen []uint32) (*procinfo.Ancestor, provenance.Result) {
	if test || cls == nil || v.Tier != config.TierCritical || v.Host || v.KeepRunning || v.NoStop || v.Agent != "" || v.Typed {
		return nil, provenance.Result{}
	}
	s := v.ExitedStarter
	held := false
	if s == nil && gone {
		// The tool had exited, and the program that had it read the bait
		// runs on (photo-sync.exe started findstr.exe on the bait and
		// kept running, holding findstr's process: test beta.19). That
		// program is the catch, frozen by its number (the chain above
		// froze it already), its copies with it.
		s = v.Starter
	}
	if !gone && e.Ops.CreateTime(oa.PID) != 0 {
		// The reader still running: what the alert is about (what was
		// stopped, what "Kill it" ends), unless it's a system tool held
		// frozen for its starter.
		if !hasPID(frozen, oa.PID) || image == "" || !cls.SystemBinary(image) {
			return nil, provenance.Result{}
		}
		held = true
		if s == nil {
			s = v.Starter
		}
	}
	if s == nil {
		return nil, provenance.Result{}
	}
	img := s.Image
	if img == "" || !strings.ContainsAny(img, `/\`) || (image != "" && paths.Same(img, image)) {
		return nil, provenance.Result{}
	}
	if cls.SystemBinary(img) || cls.ProtectedProcess(img) || !cls.UserWritable(img) || e.selfFile(img) {
		return nil, provenance.Result{}
	}
	sig := e.Ops.Verify(img)
	if sig.Valid {
		return nil, provenance.Result{}
	}
	cp := *s
	if !held && !gone || s.Exited || s.PID == 0 || s.CreateTime == 0 || e.Ops.CreateTime(s.PID) != s.CreateTime {
		cp.Exited = true // (gone, or its number someone else's by now: by its file only)
	}
	return &cp, sig
}

// heldStarter is the PID of a starter still running, frozen (in frozen)
// for the tool it had read the bait, held frozen with it or exited: ended
// with it. 0: none.
func heldStarter(s *procinfo.Ancestor, frozen []uint32) uint32 {
	if s == nil || s.Exited || !hasPID(frozen, s.PID) {
		return 0
	}
	return s.PID
}

// heldStarterProcess is the alert's program for a starter still running
// that had a system tool (image, held frozen) read the bait for it.
func heldStarterProcess(s *procinfo.Ancestor, sig provenance.Result, image, user string) *alerts.Process {
	return &alerts.Process{PID: s.PID, CreateTime: s.CreateTime, Image: s.Image, User: user, Signature: sig, Opener: image, OpenerFrozen: true}
}

// carriedStarter is v's exited starter for a verdict rebuilt from v (a
// sweep, a sweep split over several programs, a way around being watched:
// sweepVerdict, teamVerdict, kindSweepVerdict, evasive), which keep v's
// reasons: the starter v blamed is still the program at work. Only when v
// was itself critical about it; never for what v said is a command you
// typed, a coding agent at work or a browser (the rebuilt verdict doesn't
// carry those: shownStarter couldn't tell).
func carriedStarter(v classify.Verdict) *procinfo.Ancestor {
	if v.ExitedStarter == nil || !carries(v) {
		return nil
	}
	return v.ExitedStarter
}

// carriedLive is carriedStarter for a starter still running
// (Verdict.Starter).
func carriedLive(v classify.Verdict) *procinfo.Ancestor {
	if v.Starter == nil || !carries(v) {
		return nil
	}
	return v.Starter
}

func carries(v classify.Verdict) bool {
	return v.Tier == config.TierCritical && !v.Typed && v.Agent == "" && !v.NoStop && !v.Host && !v.KeepRunning && !v.Ignored && !v.Builtin
}

// starterProcess is the alert's program for an exited starter (see
// shownStarter): its file and signature, the reader (image) as what it
// opened the bait with. No PID: it's gone, and its number may be someone
// else's by now (nothing is ever done to it by number: "Not mine" says
// there's nothing left to stop).
func starterProcess(s *procinfo.Ancestor, sig provenance.Result, image, user string) *alerts.Process {
	return &alerts.Process{Image: s.Image, User: user, Signature: sig, Opener: image, Exited: true}
}

// starterReasons puts the verdict's reasons in the starter's order: what
// happened (the first, which names the starter, its file and that nobody
// vouches for it), the starter's own signature, then the reader's, by its
// name ("cat: signed by Apple Inc.": said bare, it would read as the
// starter's). The verdict's own slice is never changed.
func starterReasons(reasons []string, s *procinfo.Ancestor, sig provenance.Result, reader string) []string {
	if len(reasons) == 0 {
		return reasons
	}
	name := baseName(s.Image)
	own := name + ": " + sig.String()
	tool := baseName(reader)
	out := []string{reasons[0], own}
	for _, r := range reasons[1:] {
		switch {
		case r == own || r == "":
		case name != "" && strings.Contains(r, name):
			// (The verdict's own reason about the starter, under a sweep's
			// or a trick's: rebuilt verdicts put theirs first.)
			out = append(out, r)
		case tool != "" && !strings.HasPrefix(r, tool+": "):
			out = append(out, tool+": "+r)
		default:
			out = append(out, r)
		}
	}
	return out
}

// copiesDone is what starterCopies did about the other running copies
// of an exited starter's file.
type copiesDone struct {
	more  []uint32 // frozen now, with what they started
	names []string // for the freeze's words
	// frozen: copies frozen for this alert (here, or above with it, as a
	// Windows launcher's are); left: copies still running, not frozen.
	frozen, left int
}

// starterCopies freezes the other running copies of img, the file of the
// caught program (a starter that had exited, or the reader itself that had:
// shownStarter or ownFile vouched for it: unsigned, in your folders, never
// the system's, a protected one or ABA's), when freeze (the protection
// level freezes): every one, whoever runs it (sameFileCopy). What it
// couldn't freeze is counted as left running, so the alert never says
// nothing was. frozen is what's frozen for this alert already.
func (e *Engine) starterCopies(cls *classify.Classifier, img string, freeze bool, frozen []uint32, skip uint32) copiesDone {
	var c copiesDone
	if freeze {
		for _, p := range e.Ops.RunningImage(img) {
			if hasPID(frozen, p) || hasPID(c.more, p) || !e.sameFileCopy(cls, p, img) {
				continue
			}
			if got := e.freezeCopy(p, append(append([]uint32{}, frozen...), c.more...)); len(got) > 0 {
				c.more = append(c.more, got...)
				c.names = append(c.names, fmt.Sprintf("%s (pid %d), another copy of it still running", baseName(img), p))
			}
		}
	}
	c.frozen, c.left = e.copiesOf(img, skip, append(append([]uint32{}, frozen...), c.more...))
	return c
}

// sameFileCopy: a running copy (pid) of a caught program's own file (img,
// vouched for by the caller: unsigned, in your folders, never a system,
// protected, signed or ABA file) is frozen with the catch whoever runs it:
// you, an administrator or root, typed at a terminal or started by
// anything else. The catch is about the file; a copy run as administrator
// is no more innocent (the owner's decision, 2026-12-10). Never a
// protected process, ABA itself, or one frozen for an alert of its own (a
// second freeze would outlast one unfreeze). The relaunch rule (the
// the block list) leaves what this froze alone.
//
// The file is checked here too, whatever the caller vouched for (every
// path: a live catch, a quit starter, a quit program of your own, a held
// reader, a launcher, the elevation trick's program): a copy of a system,
// protected, signed or ABA program (cmd.exe, PowerShell, fodhelper.exe, a
// signed installer, bash) is never frozen by this rule, so your own shells
// and the system's tools never are.
func (e *Engine) sameFileCopy(cls *classify.Classifier, pid uint32, img string) bool {
	ct := e.Ops.CreateTime(pid)
	if ct == 0 || img == "" || !e.touchable(pid, img) || e.isOwn(pid, ct) || e.isFrozen(pid, ct) {
		return false
	}
	return e.ownFile(cls, img, e.verifyLive(pid, ct, img))
}

// freezeCopy freezes a copy and what it started, elevated or not, sparing
// what is frozen already (and ABA itself).
func (e *Engine) freezeCopy(pid uint32, frozen []uint32) []uint32 {
	return e.Ops.SuspendTreeSparing(pid, func(p uint32, _ string) bool { return hasPID(frozen, p) })
}

// copiesOf counts the running processes of img other than skip: those
// frozen for this alert (in frozen) and those left running (not frozen at
// all: one frozen for an alert of its own isn't running either).
func (e *Engine) copiesOf(img string, skip uint32, frozen []uint32) (inFrozen, left int) {
	for _, p := range e.Ops.RunningImage(img) {
		switch {
		case p == skip:
		case hasPID(frozen, p):
			inFrozen++
		default:
			if ct := e.Ops.CreateTime(p); ct != 0 && !e.isFrozen(p, ct) {
				left++
			}
		}
	}
	return inFrozen, left
}

// ownFile: copies of image running are the caught program itself (a file
// of its own nobody vouches for, in your folders), not a tool everyone
// runs (cat, bash): only for such a file does ABA count what was left
// running.
func (e *Engine) ownFile(cls *classify.Classifier, image string, sig provenance.Result) bool {
	return cls != nil && image != "" && strings.ContainsAny(image, `/\`) && !sig.Valid && cls.UserWritable(image) &&
		!cls.SystemBinary(image) && !cls.ProtectedProcess(image) && !e.selfFile(image)
}
