package engine

import (
	"path/filepath"
	"runtime"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// chainFrozen is one program the walk up a caught program's chain froze
// with it (handle: "chain of … frozen with it"): pids is what that freeze
// took (it and what it had started that wasn't frozen yet), own whether its
// file is an unsigned one from the person's folders (a loader: cut off and
// ended with it), mark how "Not mine" and "End it" deal with it
// (judgeAbove).
type chainFrozen struct {
	pid   uint32
	ct    int64
	image string
	pids  []uint32
	own   bool
	mark  aboveMark
}

// aboveMark is how a process frozen above the caught program is dealt
// with: above, let go (never ended) by "Not mine" and "End it"; runs and
// what, what a host up there was running (config.Run*, and the file, web
// address or command), whether it's let go or ended.
type aboveMark struct {
	above bool
	runs  string
	what  string
}

// aboveCaught is how what the walk froze ABOVE the caught program (caught:
// its PIDs, the reader and the program the alert is about, the starter
// held with it or the host running its script) is dealt with: the programs
// further up the chain than it, and what each had started besides. "Not
// mine" and "End it" end the caught program, its copies and what it
// started; up the chain, they let go only what has nothing of its own to
// run or runs what's vouched for (judgeAbove): on a real PC the program
// above can be the person's own PowerShell or terminal (test beta.19: "Not
// mine" on certutil ended the PowerShell above photo-sync1.exe). A host
// running what nobody vouches for (wscript running invoice.js from
// Downloads, mshta given a web address, rundll32 running a DLL from
// AppData, powershell -EncodedCommand) is the stealer's own loader: ended
// with it, like an unsigned program from the person's folders (own), and
// what it was running is named. The walk stops at the first one let go
// (handle): nothing above it is touched.
func aboveCaught(chain []chainFrozen, caught []uint32) map[uint32]aboveMark {
	start := 0
	for i, c := range chain {
		if hasPID(caught, c.pid) {
			start = i + 1
		}
	}
	out := map[uint32]aboveMark{}
	for _, c := range chain[start:] {
		if len(c.pids) == 0 {
			continue
		}
		m := c.mark
		if c.own {
			m = aboveMark{}
		}
		for _, p := range c.pids {
			switch {
			case hasPID(caught, p):
			case p == c.pid:
				if m.above || m.runs != "" {
					out[p] = m
				}
			case m.above:
				out[p] = aboveMark{above: true} // (what it had started besides: let go with it)
			}
		}
	}
	return out
}

// judgeAbove says how a program frozen above the caught one (c, not an
// unsigned one from the person's folders: that's ended) is dealt with.
// Let go: one with nothing of its own to run (a shell or terminal you
// type into, Explorer, an app that only opened it).
//
// What it runs is read from ABA's record of process starts, made when it
// started: never from its command line as it is now, which the program
// can rewrite (a stealer's host could pass for your backup.ps1). Where
// the two disagree, the record's is said and the difference logged.
func (e *Engine) judgeAbove(c chainFrozen) aboveMark {
	rec := e.Ops.RecordedCommandLine(c.pid, c.ct)
	live := e.Ops.CommandLine(c.pid)
	line := rec
	if rec == "" {
		line = live
	}
	runs, what := hostRuns(c.pid, c.image, line)
	if runs == "" {
		return aboveMark{above: true}
	}
	switch {
	case rec == "":
		e.Ops.Logf("%s (pid %d) above the caught program: no record of how it started; it runs something (%s), not named", filepath.Base(c.image), c.pid, runs)
		what = ""
	case live != "" && !classify.SameCommandLine(rec, live):
		lr, lw := hostRuns(c.pid, c.image, live)
		if lr != runs || lw != what {
			e.Ops.Logf("%s (pid %d) above the caught program: its command line now (%q) isn't the one it started with (%q): going by the record", filepath.Base(c.image), c.pid, live, rec)
		}
	}
	if rec == "" {
		runs = config.RunUnknown
	}
	return aboveMark{runs: runs, what: what}
}

// hostRuns is what the host program image (process pid) runs when started
// with line (config.Run*, and the file, web address or command; "" for
// nothing of its own). A Windows host program by package hosted, a
// shell or interpreter on macOS and Linux by classify.
func hostRuns(pid uint32, image, line string) (runs, what string) {
	if strings.TrimSpace(line) == "" {
		return "", ""
	}
	if hosted.Host(image) {
		t := findHosted(image, line)
		if t == nil {
			return "", ""
		}
		switch t.Kind {
		case hosted.KindScript, hosted.KindFile:
			return config.RunScript, t.Path
		case hosted.KindDLL, hosted.KindCPL:
			return config.RunDLL, t.Path
		case hosted.KindURL:
			return config.RunURL, t.Path
		default: // (inline or encoded code, a COM object)
			return config.RunCommand, ""
		}
	}
	if runtime.GOOS == "windows" {
		return "", ""
	}
	kind, w := classify.RunsOf(pid, image, cmdline.Unix(line), "")
	switch kind {
	case "script":
		return config.RunScript, w
	case "command":
		return config.RunCommand, w
	}
	return "", ""
}

// findHosted is what a Windows host program was told to run by line, from
// the line alone (nothing is looked at): with this PC's own folders on
// Windows, as written elsewhere (tests).
var findHosted = func(image, line string) *hosted.Target {
	if runtime.GOOS == "windows" {
		return hosted.Machine(image, line, "", "", false)
	}
	return hosted.Find(image, line, hosted.Env{})
}

// stranger reports whether img is a program nobody vouches for: unsigned,
// in a folder you can write to, not the system's, and not ABA's own
// process (by its number and start time, never by a file like ABA's).
func (e *Engine) stranger(cls *classify.Classifier, a procinfo.Ancestor) bool {
	img := a.Image
	return img != "" && strings.ContainsAny(img, `/\`) && cls.UserWritable(img) && !cls.SystemBinary(img) &&
		!e.isOwn(a.PID, a.CreateTime) && !e.ancestorSig(a).Valid
}
