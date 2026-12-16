package classify

import "testing"

// The macOS rows of F4 (2026-12-10): the shell window you typed into is
// left running when what you typed is caught; a shell running something
// for a program is part of it. See TypedWindow.
func TestTypedWindowDarwin(t *testing.T) {
	const ttyN = 0x10000003
	const stealer = dl + "FreeGame"
	login := "/usr/bin/login"
	cases := []struct {
		name  string
		procs map[uint32]proc // added to session(): launchd 1 <- Terminal 10 <- zsh 20
		pid   uint32
		typed bool
		where string
	}{
		{name: "zsh in Terminal", pid: 20, typed: true, where: "zsh in Terminal"},
		{name: "zsh through login in Terminal", procs: map[uint32]proc{
			30: {parent: 10, image: login, args: []string{"login", "-pfl", "a", "/bin/zsh"}, tty: ttyN},
			31: {parent: 30, image: "/bin/zsh", args: []string{"-zsh"}, stdin: tty, tty: ttyN}},
			pid: 31, typed: true, where: "zsh in Terminal"},
		{name: "bash typed into zsh", procs: map[uint32]proc{
			30: {parent: 20, image: "/bin/bash", args: []string{"bash"}, stdin: tty, tty: ttyN}},
			pid: 30, typed: true, where: "bash in Terminal"},
		{name: "a root shell through sudo -s", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/sudo", args: []string{"sudo", "-s"}, tty: ttyN},
			31: {parent: 30, image: "/bin/zsh", args: []string{"/bin/zsh"}, stdin: tty, tty: ttyN}},
			pid: 31, typed: true},
		{name: "an SSH session", procs: map[uint32]proc{
			40: {parent: 1, image: "/usr/sbin/sshd"},
			41: {parent: 40, image: "/usr/libexec/sshd-session"},
			42: {parent: 41, image: "/bin/zsh", args: []string{"-zsh"}, stdin: "/dev/ttys007", tty: 0x10000007}},
			pid: 42, typed: true, where: "zsh in sshd-session"},
		{name: "a signed editor's terminal", procs: map[uint32]proc{
			40: {parent: 1, image: "/Applications/Signed.app/Contents/MacOS/Signed"},
			41: {parent: 40, image: "/bin/zsh", args: []string{"-l"}, stdin: tty, tty: ttyN}},
			pid: 41, typed: true},

		// Running something for whoever started it.
		{name: "bash script.sh", procs: map[uint32]proc{
			30: {parent: 20, image: "/bin/bash", args: []string{"bash", dl + "grab.sh"}, stdin: tty, tty: ttyN}},
			pid: 30},
		{name: "sh -c", procs: map[uint32]proc{
			30: {parent: 20, image: "/bin/sh", args: []string{"sh", "-c", "./x"}, stdin: tty, tty: ttyN}},
			pid: 30},
		{name: "zsh fed through a pipe", procs: map[uint32]proc{
			30: {parent: 20, image: "/bin/zsh", args: []string{"zsh"}, stdin: "pipe", tty: ttyN}},
			pid: 30},
		{name: "a shell with no terminal", procs: map[uint32]proc{
			30: {parent: 10, image: "/bin/zsh", args: []string{"zsh"}, stdin: tty}},
			pid: 30},
		{name: "an interactive shell a script started", procs: map[uint32]proc{
			30: {parent: 20, image: "/bin/bash", args: []string{"bash", dl + "grab.sh"}, stdin: tty, tty: ttyN},
			31: {parent: 30, image: "/bin/bash", args: []string{"bash", "-i"}, stdin: tty, tty: ttyN}},
			pid: 31},
		{name: "an interactive shell osascript started", procs: map[uint32]proc{
			30: {parent: 1, image: "/usr/bin/osascript", args: []string{"osascript", "-e", "do shell script"}},
			31: {parent: 30, image: "/bin/zsh", args: []string{"zsh", "-i"}, stdin: tty, tty: ttyN}},
			pid: 31},
		{name: "a stealer opens a terminal of its own (a pty)", procs: map[uint32]proc{
			30: {parent: 1, image: stealer},
			31: {parent: 30, image: "/bin/zsh", args: []string{"zsh", "-i"}, stdin: "/dev/ttys009", tty: 0x10000009}},
			pid: 31},
		{name: "a stealer's pty through script(1)", procs: map[uint32]proc{
			30: {parent: 1, image: stealer},
			31: {parent: 30, image: "/usr/bin/script", args: []string{"script", "-q", "/dev/null"}, tty: 0x10000009},
			32: {parent: 31, image: "/bin/bash", args: []string{"bash"}, stdin: "/dev/ttys009", tty: 0x10000009}},
			pid: 32},
		{name: "a python pty", procs: map[uint32]proc{
			30: {parent: 20, image: "/usr/bin/python3", args: []string{"python3", dl + "pty.py"}, stdin: tty, tty: ttyN},
			31: {parent: 30, image: "/bin/bash", args: []string{"bash"}, stdin: "/dev/ttys009", tty: 0x10000009}},
			pid: 31},
		{name: "not a shell", procs: map[uint32]proc{
			30: {parent: 20, image: "/bin/cat", args: []string{"cat"}, stdin: tty, tty: ttyN}},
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
