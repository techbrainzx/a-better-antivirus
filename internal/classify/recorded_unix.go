//go:build darwin || linux

package classify

import (
	"path/filepath"
	"strings"
	"sync/atomic"

	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// What started a process that its starter left behind.
//
// The chain behind a read is the running processes, each one's parent. A
// process whose parent exits is taken over by the system (launchd, init,
// or the session's service manager): its chain then ends there, and what
// started it looked like the system starting a tool in the background (a
// warning). A program nobody vouches for that starts a tool on a bait and
// exits at once (or starts it through a fork that exits) would get that
// warning in place of its own catch. So where the system took a process
// over, the chain goes on from ABA's record of process starts (the same one
// that finds what a caught program left running): its real starter, and
// what started that, judged as if they still ran. Exited ones by their file
// alone (their command line is gone with them, and their PID may be
// someone else's now); the first that still runs, and the rest from it,
// as the live chain sees them. Where the record can't say for sure, the
// chain ends as before.

// recordedBy is what started a process, from ABA's record of process
// starts, as the service hands it over (SetStartRecord): nil until then.
var recordedBy atomic.Pointer[func(pid uint32, createTime int64) []procinfo.Ancestor]

// SetStartRecord hands the classifier what ABA's record of process starts
// says started a process (pid, created at createTime as procinfo gives it),
// parent first: running ones with their create time, exited ones marked
// so. The service calls it once its record runs.
func SetStartRecord(f func(pid uint32, createTime int64) []procinfo.Ancestor) {
	recordedBy.Store(&f)
}

// fromStartRecord is view.Recorded: what SetStartRecord was given.
func fromStartRecord(pid uint32, createTime int64) []procinfo.Ancestor {
	f := recordedBy.Load()
	if f == nil || *f == nil {
		return nil
	}
	return (*f)(pid, createTime)
}

// takenOver: the chain behind pid (running, its live parent parent) goes
// on from the record, where the system took pid over from a starter that
// has exited: the record's starter, and what started it (room links at
// most). nil where the record says nothing else (the system started it
// itself, or the record can't say).
func takenOver(pid, parent uint32, room int) []link {
	if room <= 0 || view.Recorded == nil {
		return nil
	}
	ct := view.Started(pid)
	if ct == 0 && view.Began != nil {
		// It has exited too (a shell one-liner that ran cat and ended with
		// it, all before ABA heard of the read): the record still knows it
		// by when it started. (Mac night 2026-12-10: macOS's /bin/sh starts
		// bash again after its starter quit, so the last word on its parent
		// was launchd.)
		ct = view.Began(pid)
	}
	if ct == 0 {
		return nil
	}
	recs := view.Recorded(pid, ct)
	if len(recs) == 0 || recs[0].PID == parent || recs[0].PID <= 1 {
		return nil
	}
	return recordLinks(recs, room)
}

// recordLinks are the links for what the record says started a process
// (recs, parent first), room at most.
func recordLinks(recs []procinfo.Ancestor, room int) []link {
	var out []link
	for _, a := range recs {
		if a.PID <= 1 || len(out) >= room {
			break // (the system itself)
		}
		if a.Unseen && a.Image == "" {
			// A program that quit before ABA could see which it was
			// (Linux: netrec's ExecUnseen, and no file it ran named it):
			// a link of its own, never the program it ran before, judged
			// as one nobody vouches for (see unseenWhy). Nothing past it
			// is its: it's where the chain ends.
			a.Exited = true
			out = append(out, link{rec: &a, name: unseenName})
			break
		}
		if !strings.HasPrefix(a.Image, "/") {
			break // (a program the record has no path for)
		}
		if !a.Exited && a.CreateTime != 0 && view.Started(a.PID) == a.CreateTime {
			// Still running: as the live chain sees it, and on from it.
			out = append(out, walk(a.PID, a.Image, room-len(out))...)
			break
		}
		a.Exited = true // (everything past the first one still running is)
		out = append(out, exitedLink(a))
	}
	return out
}

// runsOn reports whether the program of l, a link that had exited, still
// runs further up the chain (a fork of it quit, the program runs on): then
// it isn't a starter that had exited (Verdict.ExitedStarter), whatever
// the fork did.
func runsOn(links []link, l *link) bool {
	for i := range links {
		if x := &links[i]; x.rec == nil && x.pid > 1 && x.image == l.image {
			return true
		}
	}
	return false
}

// unseenName is the name of a link for a program that quit before ABA could
// see which it was (no file: see takenOver).
const unseenName = "a program that quit before ABA could see it"

// unseen: l is a program that quit before ABA could see which it was.
func (l *link) unseen() bool { return l.rec != nil && l.rec.Unseen && l.image == "" }

// unseenWhy is the reason for a reader (me) started by such a program (l):
// judged as one nobody vouches for (Linux night 2026-12-10, try 29: a 3 ms
// starter had been named as the systemd-executor it was forked from). Its
// short name is only a hint: any program can call itself anything.
func unseenWhy(me string, l *link) string {
	why := me + " was started by a program that quit before ABA could see which it was"
	if c := l.rec.Comm; c != "" {
		why += " (it called itself \"" + c + "\", a name any program can give itself)"
	}
	return why + ": nobody vouches for it. Stealers start a system tool to read for them and quit at once"
}

// inMemory: image is a program run from memory (Linux: memfd_create, then
// exec of /proc/self/fd/N), with no file on disk: "/memfd:name (deleted)".
func inMemory(image string) bool { return strings.HasPrefix(image, "/memfd:") }

// memoryName is the name a program run from memory gave its memory file
// ("updater5"): a hint only, any program can choose it.
func memoryName(image string) string {
	return strings.TrimSuffix(strings.TrimPrefix(image, "/memfd:"), " (deleted)")
}

// recordedCode is what a shell or an interpreter that had exited before ABA
// looked ran (l: the reader itself, or one in its chain), from the command
// line ABA's record of process starts kept for it as it started (cmd: the
// one netrec's KeptCommandLine gives), never from its PID, perhaps someone
// else's by now, and never from a live command line. Linux and macOS keep
// a script host's command (the service's lookExec, commandSeen).
//   - A script given by its full path is named, and judged as a running
//     one is (a script nobody vouches for in a folder you can write to).
//   - One given by a name relative to its folder, which the record doesn't
//     keep, is "a script" without a name: nobody vouches for it, and no
//     folder is guessed.
//   - One that read its code from its input (CodeFromInput: curl … | sh,
//     echo … | base64 -d | sh) had exited, so nobody was typing into it:
//     what ran came through its input. The chain stops there, as the
//     put-down to it does on macOS (scriptBehindGone).
//   - Code on its command line (-c, -e) is whoever started it's, as for a
//     running one: nothing changes.
func recordedCode(l *link, cmd string) {
	if l.kind != kindShell && l.kind != kindInterp || l.code != codeNone {
		return
	}
	args := splitCommand(cmd)
	if len(args) == 0 {
		return
	}
	var operand string
	var code int
	if l.kind == kindShell {
		operand, code, _ = shellCode(args)
	} else {
		operand, code = interpCode(l.name, args, "")
	}
	// Only a script or its input; code on its command line ("sh -c …") is
	// its starter's, judged as before.
	if code != codeScript && code != codeInput {
		return
	}
	l.code, l.ran = code, true
	if l.code == codeScript && filepath.IsAbs(operand) {
		l.script = filepath.Clean(operand)
		l.scriptOK = scriptVouched(l.script)
		l.scriptRO = l.scriptOK || view.RootOnly(l.script)
	}
}

// ranWhy is why a link known from ABA's record (recordedCode) is to blame
// (by: "<reader> was started by ", "" for the reader itself).
func ranWhy(by, reader string, l *link) string {
	done := ", and had finished before ABA looked"
	switch {
	case l.code == codeInput && by == "":
		return l.name + " ran commands fed to it through its input (the \"curl … | sh\" way), not a file ABA can check" + done + ": nobody vouches for those"
	case l.code == codeInput:
		return by + l.name + " running commands fed to it through its input (the \"curl … | sh\" way)" + done + ": nobody vouches for those, and what " + reader + " reads, they get"
	case l.script == "" && by == "":
		return l.name + " ran a script ABA can't name (its command gave it relative to a folder ABA's record doesn't keep)" + done + ": nobody vouches for it"
	case l.script == "":
		return by + "a script ABA can't name (run by " + l.name + ", its command gave it relative to a folder ABA's record doesn't keep)" + done + ": nobody vouches for it, and what " + reader + " reads, that script gets"
	case by == "":
		return l.name + " ran " + l.script + ", a script nobody vouches for in a folder you can write to" + done + ": typical of stealers hidden in packages and downloads"
	}
	return by + l.script + " (run by " + l.name + "), a script nobody vouches for in a folder you can write to" + done + ": what " + reader + " reads, that script gets"
}

// endedTerminalShells: a shell known from ABA's record to have read its
// commands from its input (recordedCode) and started by a program that
// hands out terminals to people (a terminal app, login, sshd, tmux: see
// personAbove) was that terminal's own shell, closed since (a command left
// running after its window closed): whether a person typed into it can't be
// told any more, so it's judged as it was before ABA kept its command. One
// started by anything else (a shell that piped into it, a script, an app)
// got its input from that program.
func endedTerminalShells(links []link) {
	for i := range links {
		l := &links[i]
		if l.ran && l.code == codeInput && i+1 < len(links) && givesTerminals(&links[i+1]) {
			l.code, l.ran = codeNone, false
		}
	}
}

// givesTerminals: u hands out terminals to people: a terminal app or sshd
// (an app, not the service manager), login, tmux or screen.
func givesTerminals(u *link) bool {
	return (u.name == "tmux" || u.name == "screen" || u.name == "login") && vouched(u) || u.actsAs() != "" && !managers[u.name]
}
