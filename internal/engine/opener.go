package engine

import (
	"github.com/vulnix0x4/a-better-antivirus/internal/caught"
	"github.com/vulnix0x4/a-better-antivirus/internal/detect"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// scopeToOpener: the bait was opened by a program that had ended before
// its read was heard (oa.Opener), and the read was put down to what
// started it (oa.PID: the shell you typed it in), which was left running.
// The report of what it took is about the program that read, and what it
// started, from when it started: never about the shell, whose other
// commands are not its (re-check of the final candidate on the Mac, row
// 13+: a quick reader's alert said it had opened Discord, Chrome, the
// keychain and Safari, a virus scanner's reads from the same shell minutes
// earlier). A starter frozen with it (a script's bash, judged part of it)
// stays in, as before. Its start not known: the report "can't tell" for
// what it may have opened, never "it opened".
func scopeToOpener(c *caught.Case, oa *detect.Access, frozen []uint32) {
	if c == nil || oa == nil || oa.OpenerPID == 0 || oa.OpenerPID == oa.PID || c.PID != oa.PID || hasPID(frozen, oa.PID) {
		return
	}
	c.PID, c.Exited, c.Tree, c.Conns = oa.OpenerPID, true, nil, nil
	if oa.Opener != "" {
		c.Image = oa.Opener
	}
	c.Start = procinfo.CreateTimeAt(oa.OpenerCreated)
	c.CopyCommand = ""
}
