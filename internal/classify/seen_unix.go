//go:build darwin || linux

package classify

import "github.com/vulnix0x4/a-better-antivirus/internal/procinfo"

// traceSeen is trace for the reader of a bait read. gone: it had exited
// by the time the engine judged it (Classifier.Exited), and its number may
// be another program's by now. Then it's what was seen of it while it ran
// (the service traces every reader the moment it opens a bait), and never
// the chain of whatever has its number now: that one must never be judged,
// or frozen, in its place. Nothing seen of it, its number free: worked out
// from ABA's record of process starts, as before. Its number someone
// else's: ABA can't tell which program it was. links is what trace saw
// (see ScriptBehindTool).
//
// recs is what started it as ABA's record of process starts has it, when
// it had exited (Classifier.record; nil otherwise): where nothing was seen
// of it while it ran and the live chain ends at it (its number free, no
// parent left to read), the chain goes on from there. (C3, 2026-12-14:
// curl, run by a script at a honey host, was over before Linux looked, and
// was judged alone: "suspicious", the script left running.)
func traceSeen(image string, pid uint32, gone bool, kept string, recs []procinfo.Ancestor) (origin, []link) {
	if gone {
		traceMu.Lock()
		t, ok := traceCache[pid]
		traceMu.Unlock()
		if ok && t.image == image {
			return t.o, t.links
		}
		if view.Started(pid) != 0 {
			return judge(nil, true), nil
		}
	}
	o := traceKept(image, pid, kept)
	traceMu.Lock()
	t := traceCache[pid]
	traceMu.Unlock()
	if gone && len(recs) > 0 && len(t.links) == 1 && t.links[0].pid == pid && t.started == 0 {
		if more := recordLinks(recs, 15); len(more) > 0 {
			links := append(append([]link(nil), t.links...), more...)
			o = rejudge(links)
			traceMu.Lock()
			t.o, t.links = o, links
			traceCache[pid] = t
			traceMu.Unlock()
			return o, links
		}
	}
	return o, t.links
}

// record is what started the reader pid, when it's the one being judged as
// having exited: the engine's view of it from ABA's record of process
// starts (see Classifier.Exited). nil otherwise.
func (c *Classifier) record(pid uint32) []procinfo.Ancestor {
	if !c.gone(pid) || c.Ancestors == nil {
		return nil
	}
	return c.Ancestors(pid)
}

// gone: pid is the reader the engine judges as one that had exited (see
// traceSeen).
func (c *Classifier) gone(pid uint32) bool { return c != nil && pid != 0 && pid == c.Exited }

// kept is the command line ABA's record of process starts kept for pid as
// it started, when it is the reader that had exited ("" otherwise): the
// engine's exitedView hands it over as CommandLine (its recordedCmd: the
// service's StartCommandLine, netrec's KeptCommandLine), never read off the
// PID, perhaps someone else's by now. See recordedCode.
func (c *Classifier) kept(pid uint32) string {
	if !c.gone(pid) || c.CommandLine == nil {
		return ""
	}
	return c.CommandLine(pid)
}
