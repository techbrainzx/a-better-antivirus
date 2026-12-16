//go:build darwin || linux

package classify

import (
	"path/filepath"

	"github.com/vulnix0x4/a-better-antivirus/internal/config"
)

// TypedWindow reports whether pid (running image) is a shell window
// someone opened and types into, and names it ("zsh in Terminal"): when a
// program started from one is caught, the shell isn't part of it and is
// left running (see the Windows version for the rule). From facts ABA
// reads off the chain (see inspect), never the shell's name alone:
//
//   - a shell with no script or command on its command line (bash
//     script.sh, sh -c, a --rcfile that isn't root's all mean it runs
//     something for whoever started it), still running;
//   - its standard input a terminal (not a pipe or a file), and a
//     controlling terminal;
//   - started by a program in its own right (Terminal, iTerm, GNOME
//     Terminal, Konsole, tmux, an editor's terminal, sshd), through other
//     such shells and tools like login, su or sudo at most, never by a
//     shell or an interpreter handed code;
//   - and nothing on its chain that makes it critical itself (a program
//     nobody vouches for that opened the terminal, a script in your
//     folders: see judge).
func (c *Classifier) TypedWindow(pid uint32, image string) (string, bool) {
	if pid == 0 || image == "" || kinds[filepath.Base(image)] != kindShell {
		return "", false
	}
	links := chain(pid, image)
	if len(links) < 2 {
		return "", false
	}
	me := &links[0]
	if !typedShellLink(me) || me.tty == 0 {
		return "", false
	}
	host, login := "", false
	for k := 1; k < len(links) && host == ""; k++ {
		l := &links[k]
		switch {
		case l.pid == 0:
			return "", false // (it has exited: what it was can't be asked)
		case typedShellLink(l):
		case l.kind == kindShell || l.kind == kindInterp:
			return "", false
		case l.kind == kindTool:
			login = login || l.name == "login"
		default:
			host = l.name
		}
	}
	if host == "" && login {
		host = "login" // (signed in at a text console)
	}
	if host == "" {
		return "", false
	}
	if o := judge(links, false); o.tier == config.TierCritical {
		return "", false
	}
	return me.name + " in " + host, true
}

// shellNames are the shells IsShell names.
var shellNames = func() map[string]bool {
	m := map[string]bool{}
	for n, k := range kinds {
		if k == kindShell {
			m[n] = true
		}
	}
	return m
}()

// typedShellLink: a shell reading what's typed at a terminal.
func typedShellLink(l *link) bool {
	return l.kind == kindShell && l.code == codeInput && l.terminal != "" && l.pid != 0
}
