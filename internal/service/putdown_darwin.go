package service

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// scriptBehindGone is the script host that ran a reader that had already
// exited (pid), when one is on its chain before any process still running:
// a shell or an interpreter that ran a script file (bash backup.sh), seen
// while it ran (procinfo.Recent: its arguments, when it started). That one
// is the reader to judge (pid itself when the reader is that host), exited too (its script, its command: a backup you
// said was yours), never the terminal's shell further up, which would make
// a script's run look like a command typed there. A shell that ran code
// from its input (`echo … | base64 -d | sh`, `curl … | bash`: the paste
// scam's shape) is that host too: it had exited, so nobody typed into it
// (Mac night: a fast pasted rsync was put down to the Terminal's shell and
// went unwarned as a typed copy). 0 when there's none: a
// command typed into a terminal (ditto …, sh -c '…') is put down to the
// terminal's shell, as before (liveAncestor).
func scriptBehindGone(pid uint32) (host uint32, image string, created int64) {
	if pid == 0 || procinfo.Alive(pid, 0) {
		return 0, "", 0
	}
	cur := pid
	for depth := 0; depth < 8; depth++ {
		r, ok := procinfo.Recent(cur)
		if !ok {
			return 0, "", 0
		}
		if r.Start != 0 && (classify.ScriptIn(r.Image, r.Args, r.Cwd) != "" || cur != pid && classify.CodeFromInput(r.Image, r.Args)) {
			return cur, r.Image, r.Start
		}
		if classify.ProgramOfItsOwn(r.Image) {
			// A program of its own read the bait (an unsigned program in
			// Downloads) or started what did (an unsigned updater that had
			// cat read it and quit): that one is the catch (as the reader,
			// or by the exited-starter rule), never a script further up
			// that ran it (Mac night: the catch named the .command file,
			// and the updater's other running copy wasn't frozen). A tool
			// on the way (xargs, cat) isn't one: the script still is.
			return 0, "", 0
		}
		parent := r.PPID
		if parent <= 1 || procinfo.Alive(parent, 0) {
			return 0, "", 0 // (what's still running started it: liveAncestor)
		}
		cur = parent
	}
	return 0, "", 0
}
