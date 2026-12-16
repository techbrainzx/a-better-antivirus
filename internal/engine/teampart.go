package engine

import (
	"runtime"
	"strings"
	"time"

	"github.com/vulnix0x4/a-better-antivirus/internal/classify"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// teamPart reports whether m, another program of the sweep split over
// several programs that the caught reader (pid, started at ct; gone: it
// had exited) is part of, is part of this catch: frozen with it.
//
// Being in the same sweep only says that they read baits in the same few
// minutes. The person's own browser that opened the password list on the
// Desktop a moment before, while a stealer went through the fake browser
// profiles, was frozen with the stealer, and ending the catch ended every
// one of its windows (PC test 2026-12-14, N1). So a program whose own read
// was judged to look legitimate (noted quietly: a browser opening a file
// you picked, Notepad your password list) goes with the catch only when
// something ties it to it: it's a program nobody vouches for, or it was
// started by the same program as the caught one (or by the caught one, or
// started it), as ABA's record of process starts says, by number and start
// time. A common starter that is the system's own (the desktop, a system
// service, a shell) ties nothing together. And it's spared only when it was
// already running before the caught program started and before the
// sweep's first read, and wasn't started to be driven by another program
// (anything started for the occasion goes with the catch). Every other member is frozen
// with it as before (Windows' own tools reading apps' data for a loader
// ABA can't see). Its read still counts toward the sweep either way.
func (e *Engine) teamPart(cls *classify.Classifier, pid uint32, ct int64, gone bool, m teamRead) bool {
	// (combined build: stranger takes the process now: its running code, its file once that number is someone else's)
	if e.stranger(cls, procinfo.Ancestor{PID: m.pid, CreateTime: m.createTime, Image: m.image}) {
		return true
	}
	var mine []procinfo.Ancestor
	if gone {
		mine = e.exitedAncestors(pid, ct)
	} else {
		mine = e.ancestors(pid)
	}
	mine, _ = reportSure(mine) // (combined build: only what the system confirms; reportSure, the starter-rule step)
	mine = append([]procinfo.Ancestor{{PID: pid, CreateTime: ct}}, mine...)
	up, _ := reportSure(e.ancestors(m.pid))
	theirs := append([]procinfo.Ancestor{{PID: m.pid, CreateTime: m.createTime, Image: m.image}}, up...)
	for _, a := range mine {
		if a.CreateTime == 0 {
			continue
		}
		for _, b := range theirs {
			if b.PID != a.PID || b.CreateTime != a.CreateTime {
				continue
			}
			if b.PID == m.pid || a.PID == pid {
				return true // one started the other
			}
			img := b.Image
			if img == "" {
				img = a.Image
			}
			if img != "" && (cls.SystemBinary(img) || classify.IsShell(img)) {
				break // (the desktop, a service, a shell: everyone's)
			}
			return true
		}
	}
	e.mu.Lock()
	inc := e.incidentOf(m.pid, m.createTime)
	quiet := inc != nil && inc.quiet
	first := time.Time{}
	for _, r := range e.team {
		if first.IsZero() || r.at.Before(first) {
			first = r.at
		}
	}
	e.mu.Unlock()
	if !quiet {
		return true
	}
	// Spared only when it was already running before all this (the
	// person's own browser was open long before), and nothing was started
	// to be driven by another program.
	if m.createTime == 0 || ct == 0 || m.createTime >= ct {
		return true
	}
	if at := procinfo.CreateTimeAt(m.createTime); at.IsZero() || (!first.IsZero() && !at.Before(first)) {
		return true
	}
	cmd := e.Ops.RecordedCommandLine(m.pid, m.createTime)
	if cmd == "" {
		cmd = e.Ops.CommandLine(m.pid)
	}
	if startedToBeDriven(cmd) {
		return true
	}
	e.mu.Lock()
	environ := e.classifier.Environ
	e.mu.Unlock()
	if environ != nil {
		env := environ(m.pid)
		if env == nil && envReadable && !e.envLimited.Load() {
			return true // (the careful case: see envReadable)
		}
		if envDriven(env, func() bool { return e.ownHelper(m.pid, m.image) }) {
			return true
		}
	}
	if c, ok := e.Ops.(codePutIn); ok {
		if _, found := c.CodePutIn(m.pid, m.image); found {
			return true
		}
	}
	return false
}

// codePutIn is an Ops that can look inside a running app for code put into
// it from outside (procinfo.CodePutIn).
type codePutIn interface {
	CodePutIn(pid uint32, image string) (string, bool)
}

// envDriven: its environment turns on a way for another program to drive
// it (Firefox's remote control; an Electron app run as plain Node, or with
// its debugger on), or puts code into it at its start (macOS). Only a value that is there counts: a program can
// rewrite its own environment after it starts, so one that is missing
// proves nothing, and none of these is set by anything honest the person
// starts a browser or an editor with.
// ownHelper says whether it's a helper its own app started for itself:
// it was started by a program of the same install (VS Code runs its
// language helpers as plain Node that way).
func envDriven(env []string, ownHelper func() bool) bool {
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		switch strings.ToUpper(k) {
		case "MOZ_MARIONETTE":
			// Firefox turns its remote control on when this is there at
			// all, whatever its value (not confirmed in Mozilla's source:
			// the careful case, which costs nobody honest anything).
			return true
		case "MOZ_REMOTE_ALLOW_SYSTEM_ACCESS", "MOZ_AUTOMATION":
			if v != "" && v != "0" {
				return true
			}
		case "ELECTRON_RUN_AS_NODE":
			// Electron runs as plain Node when this is set to anything (even
			// "0"); on Windows when it's there at all, even empty
			// (shell/app/electron_main_{linux,mac,win}.cc, IsEnvSet).
			if (v != "" || runtime.GOOS == "windows") && !ownHelper() {
				return true
			}
		case "DYLD_INSERT_LIBRARIES": // (macOS: code put into it at its start)
			if v != "" {
				return true
			}
		case "NODE_OPTIONS":
			for _, a := range strings.Fields(v) {
				if inspectSwitch(a) {
					return true
				}
			}
		}
	}
	return false
}

// inspectSwitch: a's the switch that opens a Node or Electron program's
// built-in debugger (--inspect, --inspect-brk, --inspect-wait, with a port
// or not; --inspect-port alone doesn't open it).
func inspectSwitch(a string) bool {
	a = strings.ToLower(strings.Trim(a, `"'`))
	name, _, _ := strings.Cut(a, "=")
	switch name {
	case "--inspect", "--inspect-brk", "--inspect-wait", "--inspect-brk-node":
		return true
	}
	return false
}

// startedToBeDriven: its command line has a switch that lets another
// program drive it (remote debugging, a window nobody sees, an editor's
// built-in debugger). Only a switch that drives it (procinfo.Driving):
// one that starts it with no window (Edge's startup boost, Chrome running
// in the background after you sign in) doesn't.
func startedToBeDriven(cmd string) bool {
	for _, f := range procinfo.BrowserFlags(cmd) {
		if procinfo.Driving(f) {
			return true
		}
	}
	for _, a := range strings.Fields(strings.ToLower(cmd)) {
		if a = strings.Trim(a, `"`); a == "-marionette" || a == "--marionette" || inspectSwitch(a) {
			return true
		}
	}
	return false
}

// ownHelper: process pid (running image) was started by a program of the
// same install, still running: an app's helper it started for itself.
func (e *Engine) ownHelper(pid uint32, image string) bool {
	anc, _ := reportSure(e.ancestors(pid)) // (combined build: only what the system confirms; reportSure, the starter-rule step)
	if len(anc) == 0 || anc[0].Exited || anc[0].Image == "" || image == "" {
		return false
	}
	return sameInstall(anc[0].Image, image)
}

// sameInstall: two programs of one app's install: the same folder, or on
// macOS the same app (its helpers are apps inside it).
func sameInstall(a, b string) bool {
	root := func(p string) string {
		if i := strings.Index(p, ".app/"); i >= 0 {
			return p[:i+4]
		}
		return p[:max(strings.LastIndexAny(p, `/\`), 0)] // (either system's names)
	}
	ra, rb := root(a), root(b)
	return ra != "" && strings.EqualFold(ra, rb)
}

// envReadable: ABA reads every ordinary program's environment here, so one
// it can't read is the careful case. Windows (the service, as SYSTEM, reads
// any program that isn't a protected one, which browsers and editors
// aren't) and Linux (root reads them all). Not macOS: Apple's own programs
// (Safari, TextEdit, Finder) don't show theirs, so that would freeze the
// person's own app with every catch there.
var envReadable = runtime.GOOS != "darwin"

// SetEnvironLimited says ABA can't read every program's environment here
// (Linux: no power to look into other programs). Then one it can't read is
// only unknown, never a sign by itself: the other signs decide.
func (e *Engine) SetEnvironLimited(limited bool) { e.envLimited.Store(limited) }
