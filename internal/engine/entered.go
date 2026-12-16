package engine

import (
	"runtime"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/pasted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// How the person's account and Run-box history are read (tests swap them).
var (
	userSID     = procinfo.UserID
	readHistory = pasted.ReadHistory
)

// entered is the command, entered by hand, that the caught program pid
// (running image; p its details so far; gone: it had exited, created at ct)
// came from: Windows' Run box or File Explorer's address bar, as the
// history of the person whose desktop started it holds it; on macOS and
// Linux, a one-line download-and-run command a terminal's shell started.
// nil without a real match (see package pasted).
func (e *Engine) entered(pid uint32, image string, p *alerts.Process, gone bool, ct int64) *alerts.Entered {
	if runtime.GOOS != "windows" {
		if gone {
			return nil
		}
		if cmd, ok := pasted.Unix(classify.TerminalCommand(pid, image)); ok {
			return &alerts.Entered{Where: pasted.Terminal, Command: cmd}
		}
		return nil
	}
	var chain []procinfo.Ancestor
	if gone {
		chain = e.exitedAncestors(pid, ct)
	} else {
		chain = e.ancestors(pid)
	}
	// Only what Windows' own running tree, or the kernel's own record,
	// says started it: a link only the record's start reports name never
	// ties the catch to the person's desktop and their Run box
	// (procinfo.ReportOnly).
	chain, _ = reportSure(chain)
	links := []pasted.Link{{Image: image, CmdLine: p.CommandLine, Exited: gone}}
	for _, a := range chain {
		links = append(links, pasted.Link{Image: a.Image, CmdLine: a.CmdLine, Exited: a.Exited})
	}
	at := pasted.DesktopIndex(links)
	if at < 1 {
		return nil
	}
	// The launcher's command line, where it still runs (an exited one's
	// is the record's, when it kept it).
	if l := &links[at-1]; l.CmdLine == "" && at-1 > 0 && !l.Exited {
		a := chain[at-2]
		if cl := e.Ops.CommandLine(a.PID); cl != "" && e.Ops.CreateTime(a.PID) == a.CreateTime {
			l.CmdLine = cl
		}
	}
	// Whose desktop it is: the history read is that person's, never
	// SYSTEM's or someone else's signed in too.
	shell := chain[at-1]
	if shell.Exited || e.Ops.CreateTime(shell.PID) != shell.CreateTime {
		return nil
	}
	sid, err := userSID(shell.PID)
	if err != nil {
		return nil
	}
	f := pasted.WindowsFor(links, sid, readHistory)
	if f == nil {
		return nil
	}
	return &alerts.Entered{Where: f.Where, Command: f.Command}
}
