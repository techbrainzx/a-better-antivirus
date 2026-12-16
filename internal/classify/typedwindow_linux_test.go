package classify

import "testing"

// The Linux rows of F4 (2026-12-10): the shell window you typed into is
// left running when what you typed is caught; a shell running something
// for a program is part of it. See TypedWindow.
func TestTypedWindowLinux(t *testing.T) {
	const ttyN = 34819
	const stealer = "/home/u/Downloads/free-game"
	cases := []struct {
		name  string
		procs map[uint32]proc // added to session(): systemd 1 <- gnome-terminal-server 10 <- bash 20
		pid   uint32
		typed bool
		where string
	}{
		{name: "bash in GNOME Terminal", pid: 20, typed: true, where: "bash in gnome-terminal-server"},
		{name: "bash in Konsole", procs: map[uint32]proc{
			40: {parent: 1, image: "/usr/bin/konsole", args: []string{"konsole"}},
			41: {parent: 40, image: "/usr/bin/bash", args: []string{"/bin/bash"}, stdin: "/dev/pts/5", tty: 34821}},
			pid: 41, typed: true, where: "bash in konsole"},
		{name: "zsh typed into bash", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/zsh", args: []string{"zsh"}, stdin: pts, tty: ttyN}},
			pid: 30, typed: true, where: "zsh in gnome-terminal-server"},
		{name: "an SSH session", procs: map[uint32]proc{
			40: {parent: 1, image: "/usr/sbin/sshd", args: []string{"sshd"}},
			41: {parent: 40, image: "/usr/lib/openssh/sshd-session", args: []string{"sshd-session: u [priv]"}},
			42: {parent: 41, image: "/usr/bin/bash", args: []string{"-bash"}, stdin: "/dev/pts/7", tty: 34823}},
			pid: 42, typed: true, where: "bash in sshd-session"},
		{name: "a text console login", procs: map[uint32]proc{
			40: {parent: 1, image: "/usr/bin/login", args: []string{"login", "--", "u"}, tty: 1025},
			41: {parent: 40, image: "/usr/bin/bash", args: []string{"-bash"}, stdin: "/dev/tty1", tty: 1025}},
			pid: 41, typed: true, where: "bash in login"},
		{name: "a tmux pane with no record of who started the server", procs: map[uint32]proc{
			40: {parent: 1, image: "/usr/bin/tmux", args: []string{"tmux"}},
			41: {parent: 40, image: "/usr/bin/bash", args: []string{"-bash"}, stdin: "/dev/pts/9", tty: 34825}},
			pid: 41},

		// Running something for whoever started it.
		{name: "bash script.sh", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/bash", args: []string{"bash", "/home/u/Downloads/grab.sh"}, stdin: pts, tty: ttyN}},
			pid: 30},
		{name: "sh -c", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/sh", args: []string{"sh", "-c", "./x"}, stdin: pts, tty: ttyN}},
			pid: 30},
		{name: "bash fed through a pipe (curl | bash)", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/bash", args: []string{"bash"}, stdin: pipe, tty: ttyN}},
			pid: 30},
		{name: "bash with an --rcfile from the home folder", procs: map[uint32]proc{
			30: {parent: 10, image: "/usr/bin/bash", args: []string{"bash", "--rcfile", "/home/u/.x"}, stdin: pts, tty: ttyN}},
			pid: 30},
		{name: "a shell with no terminal", procs: map[uint32]proc{
			30: {parent: 10, image: "/usr/bin/bash", args: []string{"bash"}, stdin: pts}},
			pid: 30},
		{name: "an interactive shell a script started", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/bash", args: []string{"bash", "/home/u/Downloads/grab.sh"}, stdin: pts, tty: ttyN},
			31: {parent: 30, image: "/usr/bin/bash", args: []string{"bash", "-i"}, stdin: pts, tty: ttyN}},
			pid: 31},
		{name: "a stealer opens a terminal of its own (a pty)", procs: map[uint32]proc{
			30: {parent: 1, image: stealer},
			31: {parent: 30, image: "/usr/bin/bash", args: []string{"bash", "-i"}, stdin: "/dev/pts/11", tty: 34827}},
			pid: 31},
		{name: "a stealer starts GNOME Terminal", procs: map[uint32]proc{
			30: {parent: 1, image: stealer},
			31: {parent: 30, image: "/usr/bin/xterm", args: []string{"xterm"}},
			32: {parent: 31, image: "/usr/bin/bash", args: []string{"bash"}, stdin: "/dev/pts/11", tty: 34827}},
			pid: 32},
		{name: "a python pty", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/python3", args: []string{"python3", "/home/u/Downloads/pty.py"}, stdin: pts, tty: ttyN},
			31: {parent: 30, image: "/usr/bin/bash", args: []string{"bash"}, stdin: "/dev/pts/11", tty: 34827}},
			pid: 31},
		{name: "a shell on a terminal the service manager made (systemd-run --pty)", procs: map[uint32]proc{
			40: {parent: 1, image: "/usr/lib/systemd/systemd", args: []string{"/usr/lib/systemd/systemd", "--user"}},
			41: {parent: 40, image: "/usr/bin/bash", args: []string{"bash"}, stdin: "/dev/pts/12", tty: 34828}},
			pid: 41},
		{name: "not a shell", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/cat", args: []string{"cat"}, stdin: pts, tty: ttyN}},
			pid: 30},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			procs := session()
			for k, v := range c.procs {
				procs[k] = v
			}
			world(t, procs)
			where, typed := (&Classifier{}).TypedWindow(c.pid, procs[c.pid].image)
			if typed != c.typed {
				t.Fatalf("typed window %v (%q), want %v", typed, where, c.typed)
			}
			if c.where != "" && where != c.where {
				t.Errorf("where %q, want %q", where, c.where)
			}
		})
	}
}
