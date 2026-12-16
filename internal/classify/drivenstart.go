package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/cmdline"
	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/procinfo"
)

// DriveSwitch is the switch on command line cmd that opens the program to
// another program, which can then run anything in it ("" when there is
// none): a Node or Electron app's built-in debugger (--inspect,
// --inspect-brk, --inspect-wait; VS Code's --inspect-extensions and
// --inspect-brk-extensions, which open the debugger of the part that runs
// its add-ons), a browser's remote debugging or automation (the switches
// procinfo.Driving names, but for no window or an add-on: other programs
// take those for their own things, LibreOffice's --headless converting a
// file). --inspect-port alone doesn't open the debugger:
// it only says which port it will use once something opens it, which a
// program running as you can do to any Node program anyway.
func DriveSwitch(cmd string) string {
	for _, a := range cmdline.Args(cmd) {
		a = strings.Trim(a, `"'`)
		name, _, _ := strings.Cut(strings.ToLower(a), "=")
		switch name {
		case "--inspect", "--inspect-brk", "--inspect-wait", "--inspect-brk-node",
			"--inspect-extensions", "--inspect-brk-extensions",
			"-marionette", "--marionette":
			return a
		case "--":
			return "" // (what follows is the program's, not its switches)
		}
		for _, f := range procinfo.BrowserFlags(a) {
			if procinfo.Driving(f) && !strings.HasPrefix(f, "--headless") && !strings.Contains(f, "extension") {
				return a
			}
		}
	}
	return ""
}

// byDriveSwitch: a program started with a switch that lets another program
// drive it (DriveSwitch) is judged as a driven app, whatever app it is and
// however it was started: whoever has the port runs their code in it, and
// what they read reads as the app's own work (VS Code started from File
// Explorer with --inspect=9229 on the password list read as "you opened
// it yourself", final Windows run 2026-12-15, line 8). Nothing anybody
// opens a file with has one.
//
// Only the switch on the program's own command line, as it was started:
// an app's own helper processes (an Electron app's parts, --type=...) and
// what an app starts from its own install (VS Code's Extension Development
// Host, a second Code started by Code) get such switches from the app
// itself, and the app is judged on its own. A debug session you start in
// VS Code is another program (node.exe, python) with VS Code as its
// starter: judged by what it runs, as before, never VS Code. Your rules,
// the built-in exceptions, coding agents (their own takeover check), a
// browser (the driven-browser rule) and a verdict already critical stay as
// they are. So does a script runtime: the switch is for apps.
func (c *Classifier) byDriveSwitch(v Verdict, image string, pid uint32) Verdict {
	if pid == 0 || v.Tier == config.TierCritical || v.Ignored || v.Builtin || v.Agent != "" || v.Host || v.DecoyOwner {
		return v
	}
	if ScriptHost(image) {
		// A script runtime (node, deno, bun, python…) is judged by the
		// script it runs and who started it, as before: "node --inspect
		// server.js" is a developer debugging their own project. (An
		// Electron app run as Node has its own rule, which holds as ever.)
		return v
	}
	cmd := c.commandOf(pid)
	sw := DriveSwitch(cmd)
	if sw == "" {
		return v
	}
	for _, a := range cmdline.Args(cmd) {
		if strings.HasPrefix(strings.ToLower(strings.Trim(a, `"'`)), "--type=") {
			return v // (one of the app's own parts)
		}
	}
	if c.startedByOwnInstall(pid, image) {
		return v
	}
	out := v
	out.Tier = config.TierCritical
	out.Yours = false
	out.Reasons = append([]string{filepath.Base(image) + " was started with " + sw +
		", which lets another program take it over and run its own code in it: nothing a file is opened with has it"}, v.Reasons...)
	return out
}

// startedByOwnInstall: the program that started pid (running image) is
// still running and comes from the same install (the same folder, or on a
// Mac the same app bundle).
func (c *Classifier) startedByOwnInstall(pid uint32, image string) bool {
	if c.Ancestors == nil || image == "" {
		return false
	}
	anc := c.Ancestors(pid)
	if len(anc) == 0 || anc[0].Exited || anc[0].Image == "" || anc[0].Unconfirmed || anc[0].Claimed != "" {
		return false
	}
	if driveInstall(anc[0].Image) != driveInstall(image) {
		return false
	}
	// (Not its command-line launcher, which runs as plain Node from the
	// same install and hands what it's given on, switches and all: "code
	// --inspect=9229 file" is the person's or a script's, not the app's.)
	for _, a := range cmdline.Args(c.commandOf(anc[0].PID)) {
		if strings.HasSuffix(strings.ToLower(strings.ReplaceAll(strings.Trim(a, `"'`), `\`, "/")), "/cli.js") {
			return false
		}
	}
	return true
}

// driveInstall is the folder a program's install lives in: its app bundle
// on a Mac, its own folder elsewhere (case folded).
func driveInstall(p string) string {
	p = strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	if i := strings.Index(p, ".app/"); i >= 0 {
		return p[:i+len(".app")]
	}
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[:i]
	}
	return p
}
