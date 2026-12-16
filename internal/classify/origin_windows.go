package classify

import (
	"path/filepath"
	"strings"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
	"github.com/vulnix0x4/a-better-antivirus/internal/provenance"
)

// Starter judges who's behind pid (running image) on Windows, the way the
// bait rules judge a reader: the hidden-desktop trap asks it of the program
// that started a browser out of sight (headless, off the screen, or with a
// port another program drives it through). What differs from a bait read:
//
//   - An interactive shell a terminal started (PowerShell or cmd you type
//     into) is a command typed at a terminal: a developer starting a
//     browser by hand. (For a bait read the shell's own reads are judged:
//     there, whatever is pasted into it runs inside it. Here the browser it
//     starts is what's looked at, and its own rule still catches a program
//     a pasted command downloaded and ran.)
//   - Your rules, and coding agents ABA trusts, say it's trusted.
func (c *Classifier) Starter(pid uint32, image string) Starter {
	var sig provenance.Result
	if c.Verify != nil {
		sig = c.Verify(image)
	}
	if name, ok := c.typedShellItself(pid, image, &sig); ok {
		return Starter{Tier: config.TierWarn, Typed: true, Reasons: []string{
			filepath.Base(image) + " was typed into (" + name + "): a command you typed yourself", sig.String()}}
	}
	v := c.Final(image, pid, Bait{ID: "hidden-desktop"}, sig)
	s := Starter{Tier: v.Tier, Reasons: v.Reasons, Typed: v.Typed}
	switch {
	case v.Ignored && v.ByRule:
		s.Trusted = "your rule"
	case v.Ignored:
		s.Trusted = "a built-in exception"
	case v.Agent != "":
		s.Trusted = "run by " + v.Agent + ", a coding agent ABA trusts"
	case v.NoStop:
		s.Trusted = "never stopped (" + firstOf(v.Reasons) + ")"
	}
	return s
}

// typedShellItself: image is an interactive shell (PowerShell, cmd, Git's
// bash) that a terminal started, through Git's own launchers of the same
// shell at most, and its name with the terminal's.
func (c *Classifier) typedShellItself(pid uint32, image string, sig *provenance.Result) (string, bool) {
	links, ok := c.winChain(pid, image, sig, true)
	if !ok || len(links) < 2 {
		return "", false
	}
	me := &links[0]
	if !winShells[me.name] || !me.shell() || me.exited {
		return "", false
	}
	if how, _ := shellRun(me.name, me.args); how != runInteractive {
		return "", false
	}
	for k := 1; k < len(links); k++ {
		h := &links[k]
		if h.terminalHost() {
			return me.name + " in " + filepath.Base(h.image), true
		}
		if !(winShells[h.name] && h.git() && !h.exited) {
			return "", false
		}
		if how, _ := shellRun(h.name, h.args); how != runInteractive {
			return "", false
		}
	}
	return "", false
}

func firstOf(xs []string) string {
	if len(xs) == 0 {
		return ""
	}
	return xs[0]
}

// TypedWindow reports whether pid (running image) is a shell window
// someone opened and types into, and names it ("cmd.exe in
// WindowsTerminal.exe"): when a program started from one is caught, the
// window itself isn't part of it and is left running (the engine's walk
// up from the caught program stops there). Decided from facts ABA can
// check, never from the shell's name alone:
//
//   - the genuine shell (Microsoft's cmd and PowerShell, Git's bash),
//     still running, with no script or command on its command line (cmd
//     /c, /k, powershell -File, -Command, -EncodedCommand, bash -c or a
//     script file all mean it runs something for whoever started it);
//   - its standard input a console, not a pipe or a file a program feeds
//     it through, and not started out of sight (told to hide its window,
//     or on a desktop nobody sees);
//   - started by a terminal (Windows Terminal, the console host,
//     Explorer: the Run box, the Start menu, a shortcut; Git Bash's own
//     window), by an editor ABA knows (VS Code's terminal pane…), or by
//     another such window (cmd typed "powershell"), and that terminal not
//     opened by a program nobody vouches for (see
//     terminalStartedByStranger).
//
// Whatever runs inside a window it decides on (a batch file typed at the
// prompt runs inside cmd) is left with it; what that starts is judged on
// its own, as the next command is.
func (c *Classifier) TypedWindow(pid uint32, image string) (string, bool) {
	if pid == 0 || image == "" || !winShells[strings.ToLower(filepath.Base(image))] {
		return "", false
	}
	var sig provenance.Result
	if c.Verify != nil {
		sig = c.Verify(image)
	}
	links, ok := c.winChain(pid, image, &sig, true)
	if !ok || len(links) < 2 {
		return "", false
	}
	for k := 0; k < len(links); k++ {
		h := &links[k]
		if k > 0 && (h.terminalHost() || (h.agent != nil && !h.agent.cli)) {
			if c.terminalStartedByStranger(links, k) > 0 {
				return "", false
			}
			return links[0].name + " in " + filepath.Base(h.image), true
		}
		if !winShells[h.name] || !h.shell() || h.exited {
			return "", false
		}
		if how, _ := shellRun(h.name, h.args); how != runInteractive {
			return "", false
		}
		if c.ShellInput != nil {
			in := c.ShellInput(h.pid)
			// (Git's bash in Git Bash's own window reads a pipe: that's
			// how its terminal talks to it.)
			if len(in.Hidden) > 0 || (in.Fed != "" && !c.inMintty(links, k)) {
				return "", false
			}
		}
	}
	return "", false
}

// inMintty: links[k] is Git's bash under Git Bash's own window (mintty),
// through Git's own bash launchers at most.
func (c *Classifier) inMintty(links []winLink, k int) bool {
	if !links[k].git() {
		return false
	}
	for j := k + 1; j < len(links); j++ {
		h := &links[j]
		if gitTerminals[h.name] && h.git() {
			return true
		}
		if !(winShells[h.name] && h.git() && !h.exited) {
			return false
		}
	}
	return false
}
