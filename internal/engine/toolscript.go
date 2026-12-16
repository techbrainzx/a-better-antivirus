package engine

import (
	"runtime"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/paths"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// toolScript is the script behind a tool that opened a bait: bash ran
// ~/Downloads/grab.sh, which ran cat; cmd ran grab.bat, which ran xcopy;
// powershell -File steal.ps1 ran certutil. What the tool reads, that script
// gets: the alert names it (alerts.Hosted with By, the program that ran it),
// "Not mine" quarantines it, and the tool and its launcher stay in the
// "ran inside" chain. nil when there's none: a tool typed into a terminal
// or a PowerShell window, one an ordinary program started, a script the
// system vouches for (see classify.ScriptBehindTool, scriptUpChain).
//
// pid ran image; gone: it had exited by the alert (created at ct).
func (e *Engine) toolScript(pid uint32, image string, gone bool, ct int64) *alerts.Hosted {
	if runtime.GOOS != "windows" {
		s, by := classify.ScriptBehindTool(pid, image, gone)
		if s == "" {
			return nil
		}
		return &alerts.Hosted{Kind: hosted.KindScript, Path: s, Unchecked: true, By: by.Image, ByPID: by.PID, ByStart: by.CreateTime}
	}
	if !hosted.Tool(image) {
		// cmd /c "copy … " and type: cmd.exe is the tool.
		if gone || baseNameLower(image) != "cmd.exe" || !hosted.PassesOn(image, e.Ops.CommandLine(pid)) {
			return nil
		}
	}
	var chain []procinfo.Ancestor
	if gone {
		chain = e.exitedAncestors(pid, ct)
	} else {
		chain = e.ancestors(pid)
	}
	chain, _ = reportSure(chain) // (no script named through a link only the start reports name)
	e.mu.Lock()
	cls := e.classifier
	e.mu.Unlock()
	var cwd, sid string
	t, by := scriptUpChain(chain, func(a procinfo.Ancestor) string {
		if a.Exited {
			// (Kept by ABA's record while it ran: a scheduled task's
			// program, powershell -File backup.ps1, that has finished too.)
			return a.CmdLine
		}
		cl := e.Ops.CommandLine(a.PID)
		if cl == "" || e.Ops.CreateTime(a.PID) != a.CreateTime {
			return "" // (gone since: its PID may be someone else's)
		}
		return cl
	}, func(img, cl string, a procinfo.Ancestor) *hosted.Target {
		cwd, sid = "", ""
		if !a.Exited {
			cwd = procinfo.CurrentDir(a.PID)
			sid, _ = procinfo.UserID(a.PID)
		}
		return hosted.Machine(img, cl, cwd, sid, false)
	})
	if t == nil || !hosted.Absolute(t.Path) || (cls != nil && !cls.UserWritable(t.Path)) {
		return nil // (a script in Program Files or Windows: the system's, or an administrator's)
	}
	h := toHosted(t)
	h.Cwd, h.UserSID = cwd, sid
	h.By, h.ByPID, h.ByStart, h.ByCmd = by.Image, by.PID, by.CreateTime, by.CmdLine
	return h
}

// toolGoBetweens is how far up from the tool the script's program may be.
const toolGoBetweens = 4

// scriptUpChain walks up from a Windows tool (chain: what started it,
// parent first) to the script that ran it: the first program running one
// (cmd /c grab.bat, powershell -File x.ps1, wscript x.vbs, python x.py),
// past go-betweens that only pass a command on (cmd /c "xcopy …",
// powershell -Command, forfiles) or are tools themselves. Anything else
// ends the walk: a cmd or PowerShell window someone types into, Explorer,
// an ordinary program, one that has exited whose command line ABA's record
// didn't keep (it keeps a scheduled task's).
// cmdline is a running ancestor's command line ("" not known); find what
// it was told to run. by carries the command line it ran with.
func scriptUpChain(chain []procinfo.Ancestor, cmdline func(procinfo.Ancestor) string, find func(img, cl string, a procinfo.Ancestor) *hosted.Target) (*hosted.Target, procinfo.Ancestor) {
	for i, a := range chain {
		if i >= toolGoBetweens || a.Image == "" || a.Exited && a.CmdLine == "" {
			break
		}
		cl := cmdline(a)
		if cl == "" {
			break
		}
		// (Its program in quotes when its path has blanks and none: see
		// quotedProgram.)
		ql := quotedProgram(cl)
		if hosted.Host(a.Image) {
			if t := find(a.Image, ql, a); t != nil {
				if t.Kind == hosted.KindScript && t.Path != "" && !t.Remote {
					a.CmdLine = cl
					return t, a
				}
				if t.Kind != hosted.KindCode {
					break // (a DLL, a web address: not a script of someone's)
				}
			}
		}
		if hosted.PassesOn(a.Image, ql) || hosted.Tool(a.Image) {
			continue
		}
		break
	}
	return nil, procinfo.Ancestor{}
}

func baseNameLower(p string) string {
	b := []byte(baseName(p))
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// untrustedScriptOK: a program caught for being from a marked folder (u)
// is named for a script that ran it only when that script is in the folder
// too: one outside it (whatever started the program) isn't what's
// untrusted. Anything goes when nothing marked is involved (u nil).
func untrustedScriptOK(u *classify.UntrustedMark, h *alerts.Hosted) bool {
	return u == nil || u.Folder == "" || paths.Under(h.Path, u.Folder)
}

// quotedProgram is a Windows command line with its program in quotes: one
// whose path has blanks and no quotes (C:\Program Files\PowerShell\7\pwsh.exe
// -File "…\backup.ps1", a scheduled task's) starts all the same, since
// CreateProcess tries each blank in turn, and its script is then found
// after the whole program path (internal/cmdline), not after "C:\Program".
func quotedProgram(cl string) string {
	prog, rest, ok := cmdline.Program(cl)
	if !ok || strings.HasPrefix(strings.TrimLeft(cl, " \t"), `"`) || !strings.ContainsAny(prog, " \t") {
		return cl
	}
	return `"` + prog + `" ` + rest
}
