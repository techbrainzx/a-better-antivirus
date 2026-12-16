//go:build darwin || linux

package classify

// Whose terminal a shell reads from.
//
// A shell reading its commands from a terminal is taken for one someone
// types into (see trace: what it runs is a warning, and may go through
// your files). But any program can make a terminal of its own and feed a
// shell through it: a background job running `script` or `expect`, an
// interpreter's pty module, the service manager starting a shell on a
// fresh terminal (systemd-run --pty). Nobody sits at those. A terminal is
// a person's only where the chain above the shell leads to a program that
// hands out terminals to people (a terminal app, login, sshd, a tmux a
// person started), through nothing but shells typed into and tools run at
// that same terminal (su, sudo, script typed at it). Where it doesn't, the
// shell is judged as started in the background: a warning still, but
// neither "typed" nor allowed to go through your files.
//
// A terminal multiplexer (tmux, screen) hands out terminals too, but its
// session server outlives whoever started it, and a background job may
// start one detached and type into it (tmux send-keys, screen -X stuff).
// So it's a person's only where what started the server is: the client
// typed at a terminal, past the server's own forks (the chain gets above
// the system that took the server over from the record: takenOver).
// A server whose start ABA didn't see (it was running before ABA was
// installed) counts as nobody's until it's started again.

// multiplexers are the terminal multiplexers, by program name.
var multiplexers = set("tmux", "screen", "zellij", "dtach", "abduco")

// heldTerminals clears the terminal of each shell in links whose terminal
// no person is at (keeping it as unheld), from the top of the chain down:
// a shell under one that isn't typed into isn't either.
func heldTerminals(links []link) []link {
	for i := len(links) - 1; i >= 0; i-- {
		l := &links[i]
		if l.kind == kindShell && l.code == codeInput && l.terminal != "" && !personAbove(links, i) {
			l.unheld, l.terminal = l.terminal, ""
		}
	}
	return links
}

// personAbove reports whether the chain above links[i] leads to a program
// that hands out terminals to people (see heldTerminals).
func personAbove(links []link, i int) bool {
	for j := i + 1; j < len(links); j++ {
		u := &links[j]
		switch {
		case multiplexers[u.name]:
			for j+1 < len(links) && links[j+1].name == u.name {
				j++ // (its own forks, and the client that asked for it)
			}
			continue // on up to what started it: a typed shell, or nobody
		case u.kind == kindShell && u.code == codeInput && u.terminal != "":
			continue // a shell typed into: on up to its terminal
		case u.name == "login" && vouched(u):
			return true // (signed in at a text console, or Terminal's login)
		case u.kind == kindTool && u.tty != 0:
			continue // su, sudo, script run at a terminal
		case u.actsAs() != "":
			return !managers[u.name] // (systemd, launchd: no person)
		}
		return false // an interpreter, a tool with no terminal, an exited link
	}
	return false // nothing above it: the system took it over, or it's gone
}
