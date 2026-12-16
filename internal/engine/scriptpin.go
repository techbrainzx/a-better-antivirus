package engine

import (
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/vulnix0x4/a-better-antivirus/internal/alerts"
	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/hosted"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// hostScript is the script file a script host runs, named from its process
// alone (no file opened): macOS and Linux from its arguments
// (classify.HostedScript), Windows from its command line (package hosted).
// A variable for tests.
var hostScript = func(e *Engine, pid uint32, image string) string {
	if runtime.GOOS != "windows" {
		return classify.HostedScript(pid, image)
	}
	if !hosted.Host(image) {
		return ""
	}
	cl := e.Ops.CommandLine(pid)
	if cl == "" {
		return ""
	}
	sid, _ := procinfo.UserID(pid)
	if t := hosted.Machine(image, cl, procinfo.CurrentDir(pid), sid, false); t != nil && t.Kind == hosted.KindScript && hosted.Absolute(t.Path) {
		return t.Path
	}
	return ""
}

// scriptOf is classify's ScriptOf: the script the host pid runs, its links
// followed (bounded: a script on a share that doesn't answer is "", not
// known, never taken as unchanged).
func (e *Engine) scriptOf(pid uint32, image string) string {
	if !classify.CodeHost(image) {
		return ""
	}
	s := hostScript(e, pid, image)
	if s == "" {
		return ""
	}
	r, ok := withinValue(e.stepWait, func() string {
		if p, err := filepath.EvalSymlinks(s); err == nil {
			return p
		}
		return s
	})
	if !ok {
		return ""
	}
	return r
}

// scriptPinner is the service's: it saves a rule's script pin
// (config.IgnoreRule.Script, ScriptSHA256) and reloads.
type scriptPinner interface {
	PinScript(rule config.IgnoreRule, script, sum string) error
}

// pinsAsked are the old rules already being pinned (by rule ID): once each.
var pinsAsked sync.Map

// pinOld pins each rule an older ABA made for a script host (its exact
// command, no script fingerprint) that covers this read to the script as
// it is now, at this first run since the update, with one line in the
// log: from then on, an edited script is a new alert. A rule for a host
// that ran no script (a command typed into it) stays as it is. Off the
// read's way: the script is read in the background.
func (e *Engine) pinOld(cls *classify.Classifier, image string, pid uint32, signer string, sigKnown bool) {
	if !classify.CodeHost(image) {
		return
	}
	pinner, ok := e.Ops.(scriptPinner)
	if !ok {
		return
	}
	old := cls.Unpinned(image, pid, signer, sigKnown)
	if len(old) == 0 {
		return
	}
	script := e.scriptOf(pid, image)
	cl := e.Ops.CommandLine(pid)
	for _, r := range old {
		if _, dup := pinsAsked.LoadOrStore(r.ID(), true); dup {
			continue
		}
		go func(r config.IgnoreRule) {
			defer func() {
				if x := recover(); x != nil {
					e.Ops.Logf("pinning a rule's script: %v", x)
				}
			}()
			sum, what := "", ""
			switch {
			case script != "":
				sum, what = e.Ops.Hash(script), script
			case cl != "" && classify.GivenCode(image, cl) && len(cl) <= classify.MaxPinnedCommand && classify.BuiltAtRunTime(image, cl) == "":
				sum, what = classify.CodeSum(cl), "its command"
			default:
				return // (a typed command, or code from its input: as it was)
			}
			if sum == "" {
				pinsAsked.Delete(r.ID()) // (couldn't read it this time: next run)
				e.Ops.Logf("rule from an older ABA for %s: couldn't read %s to remember it yet", filepath.Base(r.Path), what)
				return
			}
			if script == "" {
				what = ""
			}
			if err := pinner.PinScript(r, what, strings.ToLower(sum)); err != nil {
				pinsAsked.Delete(r.ID())
				e.Ops.Logf("rule from an older ABA for %s: remembering its script: %v", filepath.Base(r.Path), err)
				return
			}
			short := sum
			if len(short) > 12 {
				short = short[:12]
			}
			name := "the command it runs"
			if script != "" {
				name = script
			}
			e.Ops.Logf("rule from an older ABA for %s (%s) now remembers %s as it is at this first run since the update (fingerprint %s): an edit from now on is a new alert", filepath.Base(r.Path), r.CommandLine, name, short)
		}(r)
	}
}

// recordedCmd is the command line the record kept for pid, the process
// that started at ct ("" none, or no record): a copy tool that quit before
// ABA saw it is still judged by its exact command (a backup you said was
// yours: tool, sources, destination).
func (e *Engine) recordedCmd(pid uint32, ct int64) string {
	if ct == 0 {
		return ""
	}
	return e.Ops.RecordedCommandLine(pid, ct)
}

// exitedScript: a script host that had exited (pid, started at ct) has
// its script named from what was seen of it: a sandbox path resolved
// while it ran; else its command as seen or recorded, in the folder it was
// started in, links followed (npm's /usr/local/bin/npm is a link to
// npm-cli.js: by the command's own name alone, "It's mine" on npm run never
// lasted once node had ended, final Mac test). Never reopen its PID,
// perhaps someone else's by now.
func (e *Engine) exitedScript(v *classify.Classifier, pid uint32, ct int64, seen seenReader) {
	so := v.ScriptOf
	if so == nil {
		return
	}
	v.ScriptOf = func(p uint32, img string) string {
		if p != pid {
			return so(p, img)
		}
		if img == seen.image {
			return seen.deployedScript
		}
		if v.CommandLine == nil || !classify.CodeHost(img) {
			return ""
		}
		s := classify.ScriptInCommand(img, v.CommandLine(pid), recordedDir(pid, ct))
		if s == "" {
			return ""
		}
		r, ok := withinValue(e.stepWait, func() string {
			if p, err := filepath.EvalSymlinks(s); err == nil {
				return p
			}
			return s
		})
		if !ok {
			return ""
		}
		return r
	}
}

// recordedDir is the folder process pid (started at ct) was started in,
// as seen while it ran ("" not known). Per system (recdir_*.go); a
// variable for tests.
var recordedDir = func(pid uint32, ct int64) string { return "" }

// exitedHost fills in, for a script host that had exited before ABA looked
// (bash running a backup script that finished at once), its command as the
// record kept it when it started, and the script that command names (looked
// at after the alert, like any script): what It's mine remembers it by. A
// relative script is named from the folder it was started in, never "/".
func (e *Engine) exitedHost(cls *classify.Classifier, p *alerts.Process, pid uint32, ct int64, image string) {
	if !classify.CodeHost(image) || cls.CommandLine == nil {
		return
	}
	if p.CommandLine == "" {
		p.CommandLine = cls.CommandLine(pid)
	}
	if p.Hosted == nil && p.CommandLine != "" {
		s := classify.ScriptInCommand(image, p.CommandLine, recordedDir(pid, ct))
		if runtime.GOOS == "linux" && strings.HasPrefix(s, "/app/") {
			// A virtual path by itself could name an unrelated host file.
			s = ""
			if cls.Exited == pid && cls.ScriptOf != nil {
				s = cls.ScriptOf(pid, image)
			}
		}
		if s != "" && (filepath.IsAbs(s) || hosted.Absolute(s)) {
			p.Hosted = &alerts.Hosted{Kind: hosted.KindScript, Path: s, Unchecked: true}
		}
	}
}
